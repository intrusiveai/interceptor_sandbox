package appimage

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/digest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
	"github.com/intrusive-ai/interceptor-sandbox/internal/fsutil"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	ContainerCABundle = "/opt/interceptor/tls/ca.pem"
	// ContainerTLSRoot holds the chains Interceptor presents. It is mounted
	// read-only for sandboxd.
	ContainerTLSRoot = "/run/interceptor-tls"
	// ContainerApplicationTLSRoot holds the identities issued for the
	// application, at <id>/certificate.pem and <id>/private-key.pem.
	ContainerApplicationTLSRoot = "/run/interceptor-app-tls"

	identityCertificateFile = "certificate.pem"
	identityKeyFile         = "private-key.pem"
)

type identityMaterial struct {
	definition  environment.ApplicationIdentity
	certificate []byte
	privateKey  []byte
}

type tlsMaterial struct {
	// bundle is every declared root, in declared order.
	bundle     []byte
	chains     []tlsprofile.ChainFiles
	identities []identityMaterial
}

func TLSMaterialDirectory(dataRoot string, blueprint *environment.Blueprint) string {
	return filepath.Join(dataRoot, "apps", blueprint.Metadata.Name, blueprint.Metadata.Version, "tls")
}

// ApplicationTLSDirectory holds the identities issued for the application. It
// is separate from the chains Interceptor presents so that only it is exposed
// to the application.
func ApplicationTLSDirectory(dataRoot string, blueprint *environment.Blueprint) string {
	return filepath.Join(dataRoot, "apps", blueprint.Metadata.Name, blueprint.Metadata.Version, "app-tls")
}

func bundlePath(dataRoot string, blueprint *environment.Blueprint) string {
	return filepath.Join(TLSMaterialDirectory(dataRoot, blueprint), "ca.pem")
}

// certificateHostnames are the names every server leaf covers.
func certificateHostnames(blueprint *environment.Blueprint) []string {
	if names := blueprint.SimulatedHostnames(); len(names) != 0 {
		return names
	}
	return []string{environment.PlaceholderHostname}
}

// generateTLSMaterial creates one independent chain per declared algorithm and
// the application identities issued from them. Each root key exists only in
// this function and is discarded when it returns.
func generateTLSMaterial(now time.Time, blueprint *environment.Blueprint) (tlsMaterial, error) {
	var material tlsMaterial
	hostnames := certificateHostnames(blueprint)
	issuers := map[string]*tlsprofile.Issuer{}
	for _, algorithm := range blueprint.Network.TLS.Algorithms() {
		files, issuer, err := tlsprofile.IssueChain(algorithm, hostnames, now)
		if err != nil {
			return tlsMaterial{}, err
		}
		issuers[algorithm] = issuer
		material.chains = append(material.chains, files)
		material.bundle = append(material.bundle, files.Root...)
	}
	for _, identity := range blueprint.Network.TLS.ApplicationIdentities {
		issuer := issuers[identity.Algorithm]
		if issuer == nil {
			return tlsMaterial{}, fmt.Errorf("application identity %s uses undeclared certificate algorithm %q", identity.ID, identity.Algorithm)
		}
		commonName := identity.CommonName
		if identity.Usage == tlsprofile.UsageServer {
			commonName = identity.Hostnames[0]
		}
		certificate, key, err := issuer.Issue(identity.Usage, commonName, identity.Hostnames)
		if err != nil {
			return tlsMaterial{}, fmt.Errorf("application identity %s: %w", identity.ID, err)
		}
		material.identities = append(material.identities, identityMaterial{definition: identity, certificate: certificate, privateKey: key})
	}
	return material, nil
}

func persistTLSMaterial(dataRoot string, blueprint *environment.Blueprint, material tlsMaterial) error {
	directory := TLSMaterialDirectory(dataRoot, blueprint)
	applicationDirectory := ApplicationTLSDirectory(dataRoot, blueprint)
	// A rebuild replaces every chain; stale algorithms must not survive it.
	for _, stale := range []string{directory, applicationDirectory} {
		if err := os.RemoveAll(stale); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	if err := fsutil.WriteFile(bundlePath(dataRoot, blueprint), material.bundle, 0o600); err != nil {
		return err
	}
	for _, files := range material.chains {
		if err := files.Write(directory); err != nil {
			return err
		}
	}
	if len(material.identities) == 0 {
		return nil
	}
	// The application reads its identities through its group, as it reads the
	// other files the supervisor shares with it.
	if err := os.MkdirAll(applicationDirectory, 0o750); err != nil {
		return err
	}
	for _, identity := range material.identities {
		target := filepath.Join(applicationDirectory, identity.definition.ID)
		if err := os.MkdirAll(target, 0o750); err != nil {
			return err
		}
		if err := os.Chmod(target, 0o750); err != nil {
			return err
		}
		if err := fsutil.WriteFile(filepath.Join(target, identityCertificateFile), identity.certificate, 0o640); err != nil {
			return err
		}
		if err := fsutil.WriteFile(filepath.Join(target, identityKeyFile), identity.privateKey, 0o640); err != nil {
			return err
		}
	}
	return os.Chmod(applicationDirectory, 0o750)
}

func tlsLockFor(blueprint *environment.Blueprint, material tlsMaterial) *TLSLock {
	lock := &TLSLock{TrustMode: blueprint.Network.TLS.TrustMode, Hostnames: certificateHostnames(blueprint), RootBundleDigest: digest.Bytes(material.bundle)}
	for _, files := range material.chains {
		lock.Chains = append(lock.Chains, ChainLock{
			Algorithm: files.Algorithm, RootCertificateDigest: digest.Bytes(files.Root),
			ServerCertificateDigest: digest.Bytes(files.Server), ServerPrivateKeyDigest: digest.Bytes(files.ServerKey),
			CallerCertificateDigest: digest.Bytes(files.Caller), CallerPrivateKeyDigest: digest.Bytes(files.CallerKey),
		})
	}
	for _, identity := range material.identities {
		lock.Identities = append(lock.Identities, IdentityLock{
			ID: identity.definition.ID, Usage: identity.definition.Usage, Algorithm: identity.definition.Algorithm,
			Hostnames: identity.definition.Hostnames, CommonName: identity.definition.CommonName,
			CertificateDigest: digest.Bytes(identity.certificate), PrivateKeyDigest: digest.Bytes(identity.privateKey),
		})
	}
	return lock
}

// VerifyTLSMaterial checks the stored material against the application lock
// and the Environment: every digest, each chain against its hostnames, and each
// private key against its certificate.
func VerifyTLSMaterial(dataRoot string, blueprint *environment.Blueprint, lock Lock) error {
	if !blueprint.UsesTLSMaterial() {
		if lock.TLS != nil {
			return errors.New("application lock contains TLS material for a TLS-disabled Environment")
		}
		return nil
	}
	if lock.TLS == nil || lock.TLS.TrustMode != blueprint.Network.TLS.TrustMode {
		return errors.New("application lock TLS configuration does not match the Environment")
	}
	hostnames := certificateHostnames(blueprint)
	if !slices.Equal(lock.TLS.Hostnames, hostnames) {
		return errors.New("application lock TLS hostnames do not match the Environment")
	}
	algorithms := blueprint.Network.TLS.Algorithms()
	if len(lock.TLS.Chains) != len(algorithms) {
		return errors.New("application lock certificate algorithms do not match the Environment")
	}
	bundle, err := os.ReadFile(bundlePath(dataRoot, blueprint))
	if err != nil {
		return fmt.Errorf("read sandbox CA bundle: %w", err)
	}
	if digest.Bytes(bundle) != lock.TLS.RootBundleDigest {
		return errors.New("sandbox CA bundle digest does not match the application lock")
	}
	roots := map[string][]byte{}
	var expectedBundle []byte
	for index, algorithm := range algorithms {
		locked := lock.TLS.Chains[index]
		if locked.Algorithm != algorithm {
			return errors.New("application lock certificate algorithms do not match the Environment")
		}
		files, err := tlsprofile.ReadChain(TLSMaterialDirectory(dataRoot, blueprint), algorithm)
		if err != nil {
			return err
		}
		if digest.Bytes(files.Root) != locked.RootCertificateDigest || digest.Bytes(files.Server) != locked.ServerCertificateDigest || digest.Bytes(files.ServerKey) != locked.ServerPrivateKeyDigest ||
			digest.Bytes(files.Caller) != locked.CallerCertificateDigest || digest.Bytes(files.CallerKey) != locked.CallerPrivateKeyDigest {
			return fmt.Errorf("sandbox TLS material for %s does not match the application lock", algorithm)
		}
		if err := tlsprofile.VerifyChainFiles(files, hostnames); err != nil {
			return fmt.Errorf("verify sandbox TLS material: %w", err)
		}
		roots[algorithm] = files.Root
		expectedBundle = append(expectedBundle, files.Root...)
	}
	if !bytes.Equal(bundle, expectedBundle) {
		return errors.New("sandbox CA bundle does not contain exactly the declared roots")
	}
	identities := blueprint.Network.TLS.ApplicationIdentities
	if len(lock.TLS.Identities) != len(identities) {
		return errors.New("application lock identities do not match the Environment")
	}
	for index, identity := range identities {
		locked := lock.TLS.Identities[index]
		if locked.ID != identity.ID || locked.Usage != identity.Usage || locked.Algorithm != identity.Algorithm || locked.CommonName != identity.CommonName || !slices.Equal(locked.Hostnames, identity.Hostnames) {
			return fmt.Errorf("application lock identity %s does not match the Environment", identity.ID)
		}
		directory := filepath.Join(ApplicationTLSDirectory(dataRoot, blueprint), identity.ID)
		certificate, err := os.ReadFile(filepath.Join(directory, identityCertificateFile))
		if err != nil {
			return fmt.Errorf("read application identity %s: %w", identity.ID, err)
		}
		key, err := os.ReadFile(filepath.Join(directory, identityKeyFile))
		if err != nil {
			return fmt.Errorf("read application identity %s: %w", identity.ID, err)
		}
		if digest.Bytes(certificate) != locked.CertificateDigest || digest.Bytes(key) != locked.PrivateKeyDigest {
			return fmt.Errorf("application identity %s does not match the application lock", identity.ID)
		}
		if err := tlsprofile.VerifyIdentity(roots[identity.Algorithm], certificate, key, identity.Usage, identity.Hostnames); err != nil {
			return fmt.Errorf("verify application identity %s: %w", identity.ID, err)
		}
	}
	return nil
}

// validateCABundle accepts one or more PEM certificates and nothing else.
func validateCABundle(ca []byte) error {
	count := 0
	for rest := ca; ; count++ {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if len(bytes.TrimSpace(rest)) != 0 || count == 0 {
				return errors.New("CA file must contain only PEM certificates")
			}
			return nil
		}
		if block.Type != "CERTIFICATE" {
			return errors.New("CA file must contain only PEM certificates")
		}
	}
}

// InstallSystemCA appends the generated public roots to a recognized system PEM
// bundle while building the wrapper image. Runtime trust variables remain the
// portable fallback for images without one of these stores.
func InstallSystemCA(caPath string) error {
	ca, err := os.ReadFile(caPath)
	if err != nil {
		return err
	}
	if err := validateCABundle(ca); err != nil {
		return err
	}
	for _, candidate := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem"} {
		info, statErr := os.Stat(candidate)
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		existing, readErr := os.ReadFile(candidate)
		if readErr != nil {
			return readErr
		}
		if bytes.Contains(existing, bytes.TrimSpace(ca)) {
			return nil
		}
		combined := append(bytes.TrimRight(existing, "\n"), '\n')
		combined = append(combined, ca...)
		return os.WriteFile(candidate, combined, info.Mode().Perm())
	}
	return nil
}
