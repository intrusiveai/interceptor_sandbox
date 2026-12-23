package appimage

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

// blueprintFor declares one service that owns the given hostnames.
func blueprintFor(hostnames ...string) *environment.Blueprint {
	return &environment.Blueprint{
		Metadata: environment.Metadata{Name: "test", Version: "1"},
		Network:  environment.NetworkSimulation{TLS: environment.TLSConfig{Enabled: true, TrustMode: "auto"}},
		Services: []environment.Service{{ID: "one", Hostnames: hostnames}},
	}
}

func certificateFrom(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("expected a PEM certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func TestGeneratedTLSMaterialIsBoundAndVerifiable(t *testing.T) {
	blueprint := blueprintFor("api.sandbox.local")
	blueprint.AttackerServices = []environment.AttackerService{{ID: "two", Hostnames: []string{"c2.sandbox.local"}}}
	blueprint.Network.TLS.CertificateAlgorithms = []string{"ecdsa-p256", "ml-dsa-65"}
	blueprint.Network.TLS.ApplicationIdentities = []environment.ApplicationIdentity{
		{ID: "listener", Usage: "server", Algorithm: "ml-dsa-65", Hostnames: []string{"app.sandbox.local"}},
		{ID: "caller", Usage: "client", Algorithm: "ecdsa-p256", CommonName: "orders-service"},
	}
	material, err := generateTLSMaterial(time.Now().UTC(), blueprint)
	if err != nil {
		t.Fatal(err)
	}
	if len(material.chains) != 2 || !bytes.Equal(material.bundle, append(append([]byte(nil), material.chains[0].Root...), material.chains[1].Root...)) {
		t.Fatal("the CA bundle must hold exactly the declared roots in declared order")
	}
	for _, chain := range material.chains {
		ca, leaf := certificateFrom(t, chain.Root), certificateFrom(t, chain.Server)
		if len(ca.SubjectKeyId) == 0 || !bytes.Equal(leaf.AuthorityKeyId, ca.SubjectKeyId) {
			t.Fatalf("%s server authority key identifier must identify the generated CA", chain.Algorithm)
		}
		for _, hostname := range []string{"api.sandbox.local", "c2.sandbox.local"} {
			if err := leaf.VerifyHostname(hostname); err != nil {
				t.Fatalf("%s leaf: %v", chain.Algorithm, err)
			}
		}
	}
	if algorithm := certificateFrom(t, material.identities[0].certificate).PublicKeyAlgorithm; algorithm != x509.MLDSA {
		t.Fatalf("application identity uses %v, expected ML-DSA", algorithm)
	}
	root := t.TempDir()
	if err := persistTLSMaterial(root, blueprint, material); err != nil {
		t.Fatal(err)
	}
	lock := Lock{TLS: tlsLockFor(blueprint, material)}
	if err := VerifyTLSMaterial(root, blueprint, lock); err != nil {
		t.Fatalf("generated TLS material did not verify: %v", err)
	}
	// The application's identities are stored apart from Interceptor's chains.
	identity := filepath.Join(ApplicationTLSDirectory(root, blueprint), "caller", identityKeyFile)
	if _, err := os.Stat(identity); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(filepath.Join(TLSMaterialDirectory(root, blueprint), "identities")); len(entries) != 0 {
		t.Fatal("application identities must not be stored with Interceptor's chains")
	}
	for name, path := range map[string]string{
		"server private key":   filepath.Join(tlsprofile.ChainDirectory(TLSMaterialDirectory(root, blueprint), "ml-dsa-65"), "server-key.pem"),
		"identity private key": identity,
		"CA bundle":            filepath.Join(TLSMaterialDirectory(root, blueprint), "ca.pem"),
	} {
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("changed"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := VerifyTLSMaterial(root, blueprint, lock); err == nil {
			t.Fatalf("modified %s was accepted", name)
		}
		if err := os.WriteFile(path, original, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Changing the Environment's algorithms invalidates the wrapper.
	blueprint.Network.TLS.CertificateAlgorithms = []string{"ecdsa-p256"}
	if err := VerifyTLSMaterial(root, blueprint, lock); err == nil {
		t.Fatal("material for different certificate algorithms was accepted")
	}
}

func TestInboundOnlyMaterialUsesThePlaceholderName(t *testing.T) {
	blueprint := blueprintFor()
	material, err := generateTLSMaterial(time.Now(), blueprint)
	if err != nil {
		t.Fatal(err)
	}
	if err := certificateFrom(t, material.chains[0].Server).VerifyHostname(environment.PlaceholderHostname); err != nil {
		t.Fatal(err)
	}
}

func TestLockFromAnEarlierReleaseAsksForARebuild(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.lock.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"tls":{"root_certificate_digest":"sha256:00"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "rebuild the wrapper") {
		t.Fatalf("expected a rebuild instruction, got %v", err)
	}
}

func TestSystemCAInstallerAcceptsEveryDeclaredRoot(t *testing.T) {
	blueprint := blueprintFor("api.sandbox.local")
	blueprint.Network.TLS.CertificateAlgorithms = []string{"ecdsa-p256", "ml-dsa-65"}
	material, err := generateTLSMaterial(time.Now(), blueprint)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateCABundle(material.bundle); err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string][]byte{"trailing data": append(append([]byte(nil), material.bundle...), "trailing"...), "a private key": material.chains[0].ServerKey, "nothing": nil} {
		if err := validateCABundle(invalid); err == nil {
			t.Fatalf("a bundle containing %s was accepted", name)
		}
	}
}

func TestGeneratedTLSMaterialPythonStrictVerification(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python is required to exercise OpenSSL strict certificate verification")
	}
	material, err := generateTLSMaterial(time.Now().UTC(), blueprintFor("api.sandbox.local"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for name, data := range map[string][]byte{"ca.pem": material.bundle, "server.pem": material.chains[0].Server, "key.pem": material.chains[0].ServerKey} {
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Memory BIOs exercise a real TLS handshake without opening a listener.
	// Enable strict verification on older CI Pythons as well as 3.13+ defaults.
	const handshake = `
import ssl, sys
from pathlib import Path
root = Path(sys.argv[1])
client_context = ssl.create_default_context(cafile=str(root / 'ca.pem'))
client_context.verify_flags |= ssl.VERIFY_X509_STRICT
server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server_context.load_cert_chain(root / 'server.pem', root / 'key.pem')
ci, co, si, so = (ssl.MemoryBIO() for _ in range(4))
client = client_context.wrap_bio(ci, co, server_hostname='api.sandbox.local')
server = server_context.wrap_bio(si, so, server_side=True)
complete = set()
for _ in range(20):
    for peer in (client, server):
        try:
            peer.do_handshake()
            complete.add(peer)
        except ssl.SSLWantReadError:
            pass
    if co.pending: si.write(co.read())
    if so.pending: ci.write(so.read())
    if len(complete) == 2:
        break
else:
    raise AssertionError('TLS handshake did not complete')
print('Verified TLS with strict certificate and hostname checks on Python', sys.version.split()[0])
`
	output, err := exec.Command(python, "-c", handshake, root).CombinedOutput()
	if err != nil {
		t.Fatalf("strict Python TLS handshake: %v\n%s", err, output)
	}
	t.Log(string(output))
}

func TestSeamTLSIdentityAndPrivateMountRequirement(t *testing.T) {
	b := &environment.Blueprint{Network: environment.NetworkSimulation{HTTPSSeams: []environment.HTTPSSeam{{ID: "trace", Hostname: "tracing.sandbox.test"}}}}
	if !NeedsPrivateMounts(b) {
		t.Fatal("seam wrapper lacks private mounts")
	}
	if databaseVersions(b) != "" {
		t.Fatal("seam introduced a database dependency")
	}
	b.Network.TLS.Enabled = true
	material, err := generateTLSMaterial(time.Now(), b)
	if err != nil {
		t.Fatal(err)
	}
	cert := certificateFrom(t, material.chains[0].Server)
	if err := cert.VerifyHostname("tracing.sandbox.test"); err != nil {
		t.Fatal(err)
	}
	if err := cert.VerifyHostname("undeclared.example"); err == nil {
		t.Fatal("certificate covers undeclared destination")
	}
}

// Every algorithm a Blueprint can declare is generated, locked, verified and
// loaded, and its chain completes a handshake with a client that trusts the
// generated bundle.
func TestEveryCertificateAlgorithmCompletesAHandshake(t *testing.T) {
	blueprint := blueprintFor("api.sandbox.local")
	for _, algorithm := range tlsprofile.Current().CertificateAlgorithms {
		blueprint.Network.TLS.CertificateAlgorithms = append(blueprint.Network.TLS.CertificateAlgorithms, algorithm.Name)
	}
	if len(blueprint.Network.TLS.CertificateAlgorithms) != 10 {
		t.Fatalf("the catalog has %d certificate algorithms, expected 10", len(blueprint.Network.TLS.CertificateAlgorithms))
	}
	generated, err := generateTLSMaterial(time.Now(), blueprint)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := persistTLSMaterial(root, blueprint, generated); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTLSMaterial(root, blueprint, Lock{TLS: tlsLockFor(blueprint, generated)}); err != nil {
		t.Fatal(err)
	}
	material, err := tlsprofile.LoadMaterial(TLSMaterialDirectory(root, blueprint), blueprint.Network.TLS.Algorithms(), nil)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(generated.bundle)
	for _, algorithm := range tlsprofile.Current().CertificateAlgorithms {
		level, err := tlsprofile.DefaultLevel(algorithm.Name)
		if err != nil {
			t.Fatal(err)
		}
		layer := &tlsprofile.Layer{Material: material, Level: func(string) (tlsprofile.Level, string) { return level, "" }}
		client, server := net.Pipe()
		go func() { _, _ = layer.Accept(t.Context(), server, tlsprofile.Target{Interface: "one", Protocol: "tls"}) }()
		secured := tls.Client(client, &tls.Config{RootCAs: roots, ServerName: "api.sandbox.local"})
		if err := secured.HandshakeContext(t.Context()); err != nil {
			t.Errorf("%s: %v", algorithm.Name, err)
		} else if len(secured.ConnectionState().VerifiedChains) == 0 {
			t.Errorf("%s: the chain was not verified", algorithm.Name)
		}
		client.Close()
	}
}
