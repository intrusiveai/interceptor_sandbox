package tlsprofile

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// CallerCommonName is the subject of the client certificate Interceptor
	// presents when an application listener requests one.
	CallerCommonName = "interceptor-caller"

	UsageServer = "server"
	UsageClient = "client"

	rootFile      = "root.pem"
	serverFile    = "server.pem"
	serverKeyFile = "server-key.pem"
	callerFile    = "caller.pem"
	callerKeyFile = "caller-key.pem"
)

func generateKey(algorithm string) (crypto.Signer, error) {
	switch algorithm {
	case "rsa-2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa-3072":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "rsa-4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	case "ecdsa-p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ecdsa-p521":
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "ed25519":
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	case "ml-dsa-44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "ml-dsa-65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "ml-dsa-87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, fmt.Errorf("certificate algorithm %q is not in the catalog", algorithm)
}

// Issuer is one certificate authority whose root and leaves all use the same
// algorithm. Its private key exists only in memory and is never serialized, so
// it is discarded when the Issuer is.
type Issuer struct {
	algorithm string
	root      *x509.Certificate
	rootPEM   []byte
	key       crypto.Signer
	now       time.Time
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func NewIssuer(algorithm string, now time.Time) (*Issuer, error) {
	key, err := generateKey(algorithm)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Interceptor Sandbox Environment CA (" + algorithm + ")"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("create %s root certificate: %w", algorithm, err)
	}
	// CreateCertificate generates the SubjectKeyId without updating the template.
	// Parse the result so issued leaves receive an AuthorityKeyId.
	root, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Issuer{algorithm: algorithm, root: root, key: key, now: now, rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

func (i *Issuer) Algorithm() string { return i.algorithm }
func (i *Issuer) RootPEM() []byte   { return i.rootPEM }

// Issue creates a leaf of the issuer's algorithm for server or client use.
func (i *Issuer) Issue(usage, commonName string, hostnames []string) (certificatePEM, keyPEM []byte, err error) {
	key, err := generateKey(i.algorithm)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: commonName},
		NotBefore: i.now.Add(-time.Hour), NotAfter: i.now.AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	switch usage {
	case UsageServer:
		if len(hostnames) == 0 {
			return nil, nil, errors.New("a server certificate requires at least one hostname")
		}
		template.DNSNames = append([]string(nil), hostnames...)
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if _, isRSA := key.(*rsa.PrivateKey); isRSA {
			// Static RSA key transport needs the encipherment usage.
			template.KeyUsage |= x509.KeyUsageKeyEncipherment
		}
	case UsageClient:
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	default:
		return nil, nil, fmt.Errorf("certificate usage %q is not server or client", usage)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, i.root, key.Public(), i.key)
	if err != nil {
		return nil, nil, fmt.Errorf("create %s %s certificate: %w", i.algorithm, usage, err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// ChainFiles is the serialized material of one algorithm: its root, the server
// leaf for the simulated hostnames, and the caller client certificate.
type ChainFiles struct {
	Algorithm string
	Root      []byte
	Server    []byte
	ServerKey []byte
	Caller    []byte
	CallerKey []byte
}

// IssueChain creates the root, server leaf and caller certificate of one
// algorithm and returns the issuer so further leaves can be issued before its
// key is discarded.
func IssueChain(algorithm string, hostnames []string, now time.Time) (ChainFiles, *Issuer, error) {
	issuer, err := NewIssuer(algorithm, now)
	if err != nil {
		return ChainFiles{}, nil, err
	}
	files := ChainFiles{Algorithm: algorithm, Root: issuer.RootPEM()}
	if files.Server, files.ServerKey, err = issuer.Issue(UsageServer, hostnames[0], hostnames); err != nil {
		return ChainFiles{}, nil, err
	}
	if files.Caller, files.CallerKey, err = issuer.Issue(UsageClient, CallerCommonName, nil); err != nil {
		return ChainFiles{}, nil, err
	}
	return files, issuer, nil
}

// ChainDirectory is where one algorithm's material lives under a material root.
func ChainDirectory(root, algorithm string) string { return filepath.Join(root, "chains", algorithm) }

// Write stores the chain under root with owner-only permissions.
func (c ChainFiles) Write(root string) error {
	directory := ChainDirectory(root, c.Algorithm)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	for name, content := range c.files() {
		if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (c ChainFiles) files() map[string][]byte {
	return map[string][]byte{rootFile: c.Root, serverFile: c.Server, serverKeyFile: c.ServerKey, callerFile: c.Caller, callerKeyFile: c.CallerKey}
}

// ReadChain loads one algorithm's material from a material root.
func ReadChain(root, algorithm string) (ChainFiles, error) {
	files := ChainFiles{Algorithm: algorithm}
	directory := ChainDirectory(root, algorithm)
	for name, target := range map[string]*[]byte{rootFile: &files.Root, serverFile: &files.Server, serverKeyFile: &files.ServerKey, callerFile: &files.Caller, callerKeyFile: &files.CallerKey} {
		content, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			return ChainFiles{}, fmt.Errorf("read %s TLS material: %w", algorithm, err)
		}
		*target = content
	}
	return files, nil
}

// chain is one algorithm's loaded material.
type chain struct {
	root   *x509.Certificate
	server tls.Certificate
	caller tls.Certificate
}

// Material is the certificate material one session uses.
type Material struct {
	chains map[string]chain
	// order preserves the declared algorithm order; the first is what
	// interceptor-default presents as a server.
	order []string
	// applicationRoots verifies certificates the application presents: the
	// sandbox roots plus the Blueprint's application trust bundle.
	applicationRoots *x509.CertPool
}

// Algorithms returns the declared certificate algorithms in declared order.
func (m *Material) Algorithms() []string { return append([]string(nil), m.order...) }

func parseCertificate(data []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, errors.New("expected exactly one PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// NewMaterial builds session material from serialized chains. applicationTrust
// is an optional PEM bundle of further roots for certificates the application
// presents.
func NewMaterial(files []ChainFiles, applicationTrust []byte) (*Material, error) {
	material := &Material{chains: map[string]chain{}, applicationRoots: x509.NewCertPool()}
	for _, entry := range files {
		if _, known := CertificateAlgorithmByName(entry.Algorithm); !known {
			return nil, fmt.Errorf("certificate algorithm %q is not in the catalog", entry.Algorithm)
		}
		root, err := parseCertificate(entry.Root)
		if err != nil {
			return nil, fmt.Errorf("%s root certificate: %w", entry.Algorithm, err)
		}
		server, err := tls.X509KeyPair(entry.Server, entry.ServerKey)
		if err != nil {
			return nil, fmt.Errorf("%s server certificate: %w", entry.Algorithm, err)
		}
		caller, err := tls.X509KeyPair(entry.Caller, entry.CallerKey)
		if err != nil {
			return nil, fmt.Errorf("%s caller certificate: %w", entry.Algorithm, err)
		}
		material.chains[entry.Algorithm] = chain{root: root, server: server, caller: caller}
		material.order = append(material.order, entry.Algorithm)
		material.applicationRoots.AddCert(root)
	}
	if len(applicationTrust) != 0 && !material.applicationRoots.AppendCertsFromPEM(applicationTrust) {
		return nil, errors.New("application trust bundle contains no PEM certificate")
	}
	return material, nil
}

// LoadMaterial reads the declared algorithms' chains from a material root.
func LoadMaterial(root string, algorithms []string, applicationTrust []byte) (*Material, error) {
	files := make([]ChainFiles, 0, len(algorithms))
	for _, algorithm := range algorithms {
		entry, err := ReadChain(root, algorithm)
		if err != nil {
			return nil, err
		}
		files = append(files, entry)
	}
	return NewMaterial(files, applicationTrust)
}

var (
	ephemeralMu     sync.Mutex
	ephemeralChains = map[string]ChainFiles{}
)

// EphemeralHostname is the name on certificates used only by in-process engine
// checks.
const EphemeralHostname = "engine-check.interceptor.test"

// EphemeralChain returns throwaway material for one algorithm. Blueprint
// validation needs certificates to ask the engine whether a level can complete,
// before any wrapper has been built. Keys are generated once per process.
func EphemeralChain(algorithm string) (ChainFiles, error) {
	ephemeralMu.Lock()
	defer ephemeralMu.Unlock()
	if files, ok := ephemeralChains[algorithm]; ok {
		return files, nil
	}
	files, _, err := IssueChain(algorithm, []string{EphemeralHostname}, time.Now())
	if err != nil {
		return ChainFiles{}, err
	}
	ephemeralChains[algorithm] = files
	return files, nil
}

// EphemeralMaterial returns throwaway material for the given algorithms.
func EphemeralMaterial(algorithms ...string) (*Material, error) {
	files := make([]ChainFiles, 0, len(algorithms))
	for _, algorithm := range algorithms {
		entry, err := EphemeralChain(algorithm)
		if err != nil {
			return nil, err
		}
		files = append(files, entry)
	}
	return NewMaterial(files, nil)
}

// VerifyChainFiles checks that a chain's leaves verify against its root for the
// given hostnames and that each private key matches its certificate.
func VerifyChainFiles(files ChainFiles, hostnames []string) error {
	root, err := parseCertificate(files.Root)
	if err != nil {
		return fmt.Errorf("%s root certificate: %w", files.Algorithm, err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	server, err := tls.X509KeyPair(files.Server, files.ServerKey)
	if err != nil {
		return fmt.Errorf("%s server keypair: %w", files.Algorithm, err)
	}
	for _, hostname := range hostnames {
		if _, err := server.Leaf.Verify(x509.VerifyOptions{DNSName: hostname, Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			return fmt.Errorf("%s server certificate for %s: %w", files.Algorithm, hostname, err)
		}
	}
	caller, err := tls.X509KeyPair(files.Caller, files.CallerKey)
	if err != nil {
		return fmt.Errorf("%s caller keypair: %w", files.Algorithm, err)
	}
	if _, err := caller.Leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("%s caller certificate: %w", files.Algorithm, err)
	}
	return nil
}

// VerifyIdentity checks an issued application identity against the root of its
// algorithm.
func VerifyIdentity(rootPEM, certificatePEM, keyPEM []byte, usage string, hostnames []string) error {
	root, err := parseCertificate(rootPEM)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	pair, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return err
	}
	if usage == UsageClient {
		_, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		return err
	}
	for _, hostname := range hostnames {
		if _, err := pair.Leaf.Verify(x509.VerifyOptions{DNSName: hostname, Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			return err
		}
	}
	return nil
}
