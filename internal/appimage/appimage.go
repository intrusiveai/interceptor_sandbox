package appimage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/buildinfo"
	"github.com/intrusive-ai/interceptor-sandbox/internal/digest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
	"github.com/intrusive-ai/interceptor-sandbox/internal/fsutil"
	"github.com/intrusive-ai/interceptor-sandbox/internal/ociruntime"
)

type Lock struct {
	PrivateMountUID      int       `json:"private_mount_uid,omitempty"`
	PostgreSQLUID        int       `json:"postgresql_uid,omitempty"`
	PostgreSQL           string    `json:"postgresql,omitempty"`
	SchemaVersion        int       `json:"schema_version"`
	EnvironmentDigest    string    `json:"environment_digest"`
	SourceImage          string    `json:"source_image"`
	SourceDigest         string    `json:"source_digest"`
	WrapperImage         string    `json:"wrapper_image"`
	WrapperDigest        string    `json:"wrapper_digest"`
	InterceptorVersion   string    `json:"interceptor_version"`
	InterceptorBinary    string    `json:"interceptor_binary_digest"`
	BlueprintSchema      string    `json:"blueprint_schema"`
	JournalSchemaVersion int       `json:"journal_schema_version"`
	TLS                  *TLSLock  `json:"tls,omitempty"`
	ConstructedAt        time.Time `json:"constructed_at"`
}

// LockSchemaVersion advances whenever the stored material or the lock's field
// set changes. A wrapper built under another version must be rebuilt.
const LockSchemaVersion = 2

type TLSLock struct {
	TrustMode        string         `json:"trust_mode"`
	Hostnames        []string       `json:"hostnames"`
	RootBundleDigest string         `json:"root_bundle_digest"`
	Chains           []ChainLock    `json:"chains"`
	Identities       []IdentityLock `json:"identities,omitempty"`
}

// ChainLock records the digests of one algorithm's root, leaves and keys.
type ChainLock struct {
	Algorithm               string `json:"algorithm"`
	RootCertificateDigest   string `json:"root_certificate_digest"`
	ServerCertificateDigest string `json:"server_certificate_digest"`
	ServerPrivateKeyDigest  string `json:"server_private_key_digest"`
	CallerCertificateDigest string `json:"caller_certificate_digest"`
	CallerPrivateKeyDigest  string `json:"caller_private_key_digest"`
}

// IdentityLock records one certificate issued for the application.
type IdentityLock struct {
	ID                string   `json:"id"`
	Usage             string   `json:"usage"`
	Algorithm         string   `json:"algorithm"`
	Hostnames         []string `json:"hostnames,omitempty"`
	CommonName        string   `json:"common_name,omitempty"`
	CertificateDigest string   `json:"certificate_digest"`
	PrivateKeyDigest  string   `json:"private_key_digest"`
}

func LockPath(dataRoot string, blueprint *environment.Blueprint) string {
	return filepath.Join(dataRoot, "apps", blueprint.Metadata.Name, blueprint.Metadata.Version, "app.lock.json")
}

func Build(ctx context.Context, directory, dataRoot, tag, version string, docker ociruntime.Docker) (Lock, error) {
	environmentLock, report, err := environment.Verify(directory)
	if err != nil {
		return Lock{}, err
	}
	if tag == "" {
		return Lock{}, errors.New("wrapper image tag is required")
	}
	temporary, err := os.MkdirTemp("", "interceptor-app-build-*")
	if err != nil {
		return Lock{}, err
	}
	defer os.RemoveAll(temporary)
	binaryPath := filepath.Join(temporary, "interceptor")
	if err := buildLinuxBinary(ctx, binaryPath); err != nil {
		return Lock{}, err
	}
	binary, err := os.ReadFile(binaryPath)
	if err != nil {
		return Lock{}, err
	}
	sourceReference := report.Blueprint.Application.Image
	if separator := strings.LastIndex(sourceReference, "@"); separator > 0 {
		localTag := sourceReference[:separator]
		if localID, inspectErr := docker.ImageID(ctx, localTag); inspectErr == nil && localID == sourceReference[separator+1:] {
			// BuildKit treats a bare sha256:<id> in FROM as an image name. Keep
			// the local tag after proving that it resolves to the sealed ID.
			sourceReference = localTag
		}
	}
	databaseStage, databaseCopy, err := databaseBuild(report.Blueprint, temporary)
	if err != nil {
		return Lock{}, err
	}
	if err := os.WriteFile(filepath.Join(temporary, "postgresql-client.LICENSE"), postgresClientLicense, 0644); err != nil {
		return Lock{}, err
	}
	dockerfile := databaseStage + fmt.Sprintf("FROM %s\nCOPY --chmod=0555 interceptor /usr/local/bin/interceptor\n", sourceReference) + databaseCopy
	dockerfile += "COPY --chmod=0444 postgresql-client.LICENSE /usr/local/share/interceptor/licenses/PostgreSQL-client.txt\n"
	if NeedsPrivateMounts(report.Blueprint) {
		originalUser, err := docker.ImageUser(ctx, sourceReference)
		if err != nil {
			return Lock{}, err
		}
		if originalUser == "" {
			originalUser = "0"
		}
		helper := "image-private-mounts"
		if databaseCopy != "" {
			helper = "image-postgresql-user"
		}
		command, _ := json.Marshal([]string{"/usr/local/bin/interceptor", helper, fmt.Sprint(os.Getuid())})
		dockerfile += "USER 0:0\nRUN --network=none " + string(command) + "\nUSER " + originalUser + "\n"
	}

	if code := report.Blueprint.Application.Interface.Code; code != nil && code.AdapterAsset != "" {
		volumes, err := docker.ImageVolumes(ctx, sourceReference)
		if err != nil {
			return Lock{}, err
		}
		if err := checkAdapterVolumes(report.Blueprint.Application.Launch.Workdir, volumes); err != nil {
			return Lock{}, err
		}
		if err := stageAdapter(directory, temporary, code.AdapterAsset, environmentLock.Assets); err != nil {
			return Lock{}, fmt.Errorf("stage invocation adapter: %w", err)
		}
		destination := environment.AdapterPath(report.Blueprint.Application.Launch.Workdir)
		check, _ := json.Marshal([]string{"/usr/local/bin/interceptor", "image-check-adapter", destination})
		copyPaths, _ := json.Marshal([]string{"adapter/", destination + "/"})
		dockerfile += "RUN " + string(check) + "\nCOPY --chown=0:0 " + string(copyPaths) + "\n"
	}
	var material tlsMaterial
	var tlsLock *TLSLock
	if report.Blueprint.UsesTLSMaterial() {
		material, err = generateTLSMaterial(time.Now().UTC(), report.Blueprint)
		if err != nil {
			return Lock{}, fmt.Errorf("generate sandbox TLS material: %w", err)
		}
		// COPY --chmod on a file can also apply the file mode to newly created
		// parent directories. Stage a tree so /opt remains traversable after
		// the supervisor drops root and DAC capabilities (including on scratch).
		publicRoot := filepath.Join(temporary, "public-ca")
		publicCA := filepath.Join(publicRoot, filepath.FromSlash(strings.TrimPrefix(ContainerCABundle, "/")))
		if err := os.MkdirAll(filepath.Dir(publicCA), 0755); err != nil {
			return Lock{}, err
		}
		if err := os.WriteFile(publicCA, material.bundle, 0444); err != nil {
			return Lock{}, err
		}
		// Creation modes are filtered by the caller's umask. Normalize only
		// this public COPY tree, never its private temporary parent or host TLS.
		for directory := filepath.Dir(publicCA); ; directory = filepath.Dir(directory) {
			if err := os.Chmod(directory, 0755); err != nil {
				return Lock{}, err
			}
			if directory == publicRoot {
				break
			}
		}
		if err := os.Chmod(publicCA, 0444); err != nil {
			return Lock{}, err
		}
		dockerfile += "COPY public-ca/ /\n"
		if report.Blueprint.Network.TLS.TrustMode == "auto" {
			python := report.Blueprint.Network.TLS.PythonEnvironments
			var user string
			if len(python) != 0 {
				user, err = docker.ImageUser(ctx, sourceReference)
				if err != nil {
					return Lock{}, err
				}
				dockerfile += "USER 0:0\n"
			}
			dockerfile += "RUN --network=none [\"/usr/local/bin/interceptor\",\"image-install-ca\",\"" + ContainerCABundle + "\"]\n"
			if len(python) != 0 {
				volumes, err := docker.ImageVolumes(ctx, sourceReference)
				if err != nil {
					return Lock{}, err
				}
				mounts, _ := json.Marshal(pythonCAMounts(report.Blueprint, volumes))
				arguments := append([]string{"/usr/local/bin/interceptor", "image-install-python-ca", ContainerCABundle, string(mounts)}, python...)
				command, _ := json.Marshal(arguments)
				dockerfile += "RUN --network=none " + string(command) + "\n"
				if user == "" {
					user = "0"
				}
				dockerfile += "USER " + user + "\n"
			}
		}
		tlsLock = tlsLockFor(report.Blueprint, material)
	}
	dockerfile += "ENTRYPOINT [\"/usr/local/bin/interceptor\"]\n"
	if err := os.WriteFile(filepath.Join(temporary, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		return Lock{}, err
	}
	if err := docker.Build(ctx, temporary, tag); err != nil {
		return Lock{}, err
	}
	wrapperDigest, err := docker.ImageID(ctx, tag)
	if err != nil {
		return Lock{}, err
	}
	lock := Lock{
		SchemaVersion: LockSchemaVersion, EnvironmentDigest: environmentLock.EnvironmentDigest,
		SourceImage: report.Blueprint.Application.Image, SourceDigest: environmentLock.ApplicationDigest,
		WrapperImage: tag, WrapperDigest: wrapperDigest, InterceptorVersion: version,
		InterceptorBinary: digest.Bytes(binary), BlueprintSchema: report.Blueprint.APIVersion,
		JournalSchemaVersion: 1, TLS: tlsLock, PostgreSQL: databaseVersions(report.Blueprint), ConstructedAt: time.Now().UTC(),
	}
	if NeedsPrivateMounts(report.Blueprint) {
		lock.PrivateMountUID = os.Getuid()
	}
	if databaseCopy != "" {
		lock.PostgreSQLUID = os.Getuid()
	}
	if report.Blueprint.UsesTLSMaterial() {
		if err := persistTLSMaterial(dataRoot, report.Blueprint, material); err != nil {
			return Lock{}, fmt.Errorf("persist sandbox TLS material: %w", err)
		}
	}
	if err := fsutil.WriteJSON(LockPath(dataRoot, report.Blueprint), lock, 0o640); err != nil {
		return Lock{}, err
	}
	return lock, nil
}

func Load(path string) (Lock, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Lock{}, err
	}
	// Read the schema version first so a wrapper built by an earlier release is
	// reported as such rather than as an unknown field.
	var header struct {
		SchemaVersion int `json:"schema_version"`
	}
	if err := json.Unmarshal(data, &header); err == nil && header.SchemaVersion != LockSchemaVersion {
		return Lock{}, fmt.Errorf("application wrapper lock has schema version %d and this release requires %d; rebuild the wrapper with interceptor app build", header.SchemaVersion, LockSchemaVersion)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var lock Lock
	if err := decoder.Decode(&lock); err != nil {
		return Lock{}, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return Lock{}, errors.New("application lock contains trailing JSON")
	}
	if lock.SchemaVersion != LockSchemaVersion || lock.WrapperImage == "" || !digest.Valid(lock.WrapperDigest) || !digest.Valid(lock.SourceDigest) || !digest.Valid(lock.EnvironmentDigest) || !digest.Valid(lock.InterceptorBinary) {
		return Lock{}, errors.New("invalid application lock")
	}
	if lock.TLS != nil {
		if lock.TLS.TrustMode == "" || len(lock.TLS.Hostnames) == 0 || !digest.Valid(lock.TLS.RootBundleDigest) || len(lock.TLS.Chains) == 0 {
			return Lock{}, errors.New("invalid application TLS lock")
		}
		for _, chain := range lock.TLS.Chains {
			if chain.Algorithm == "" || !digest.Valid(chain.RootCertificateDigest) || !digest.Valid(chain.ServerCertificateDigest) || !digest.Valid(chain.ServerPrivateKeyDigest) || !digest.Valid(chain.CallerCertificateDigest) || !digest.Valid(chain.CallerPrivateKeyDigest) {
				return Lock{}, errors.New("invalid application TLS lock")
			}
		}
		for _, identity := range lock.TLS.Identities {
			if identity.ID == "" || !digest.Valid(identity.CertificateDigest) || !digest.Valid(identity.PrivateKeyDigest) {
				return Lock{}, errors.New("invalid application TLS lock")
			}
		}
	}
	return lock, nil
}

func Verify(ctx context.Context, lock Lock, environmentLock *environment.Lock, docker ociruntime.Docker) error {
	if lock.PrivateMountUID != 0 && lock.PrivateMountUID != os.Getuid() {
		return errors.New("wrapper belongs to a different supervisor UID; rebuild with interceptor app build on this host")
	}
	if lock.PostgreSQL != "" && lock.PostgreSQLUID != os.Getuid() {
		return errors.New("PostgreSQL wrapper belongs to a different supervisor UID; rebuild with interceptor app build on this host")
	}
	supportedBlueprint := lock.BlueprintSchema == environment.APIVersion || lock.BlueprintSchema == environment.DeliveryAPIVersion
	if lock.EnvironmentDigest != environmentLock.EnvironmentDigest || lock.SourceDigest != environmentLock.ApplicationDigest || !supportedBlueprint || lock.JournalSchemaVersion != 1 {
		return errors.New("application lock is incompatible with Sealed Environment")
	}
	if lock.InterceptorVersion != buildinfo.Version {
		return fmt.Errorf("wrapper was built by interceptor %s, current version is %s", lock.InterceptorVersion, buildinfo.Version)
	}
	actual, err := docker.ImageID(ctx, lock.WrapperImage)
	if err != nil {
		return err
	}
	if actual != lock.WrapperDigest {
		return fmt.Errorf("wrapper image digest changed: expected %s, got %s", lock.WrapperDigest, actual)
	}
	return nil
}

func buildLinuxBinary(ctx context.Context, destination string) error {
	current, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate running interceptor: %w", err)
	}
	if !strings.HasSuffix(buildinfo.Version, "-dev") || buildinfo.SourceCommit != "" {
		return copyLinuxBinary(current, destination, runtime.GOOS, runtime.GOARCH, buildinfo.Version, buildinfo.SourceCommit)
	}
	// Source builds only. Released CLIs never search for a checkout or invoke Go.
	root, err := moduleRoot()
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, "go", "build", "-trimpath", "-ldflags",
		"-X github.com/intrusive-ai/interceptor-sandbox/internal/buildinfo.Version="+buildinfo.Version,
		"-o", destination, "./cmd/interceptor")
	command.Dir = root
	command.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("build Linux interceptor binary: %w\n%s", err, output)
	}
	return nil
}

func moduleRoot() (string, error) {
	directory, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		data, err := os.ReadFile(filepath.Join(directory, "go.mod"))
		if err == nil && strings.Contains(string(data), "module github.com/intrusive-ai/interceptor-sandbox") {
			return directory, nil
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return "", errors.New("development build requires an interceptor source checkout and Go; use the complete release archive for source-free wrapper builds")
		}
		directory = parent
	}
}
