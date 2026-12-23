package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

const testHostname = "service.pqc.test"

// authority is a throwaway certificate authority whose root and leaves use one
// algorithm, as each of the sandbox's chains does.
type authority struct {
	t    *testing.T
	root *x509.Certificate
	key  crypto.Signer
	// server and caller are a server leaf for testHostname and a client leaf.
	server, caller tls.Certificate
}

func newAuthority(t *testing.T, postQuantum bool) *authority {
	t.Helper()
	a := &authority{t: t}
	a.key = a.generate(postQuantum)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, a.key.Public(), a.key)
	if err != nil {
		t.Fatal(err)
	}
	if a.root, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	a.server = a.issue(postQuantum, x509.ExtKeyUsageServerAuth)
	a.caller = a.issue(postQuantum, x509.ExtKeyUsageClientAuth)
	return a
}

func (a *authority) generate(postQuantum bool) crypto.Signer {
	var key crypto.Signer
	var err error
	if postQuantum {
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		a.t.Fatal(err)
	}
	return key
}

func (a *authority) issue(postQuantum bool, usage x509.ExtKeyUsage) tls.Certificate {
	key := a.generate(postQuantum)
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "test leaf"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: []string{testHostname}}
	der, err := x509.CreateCertificate(rand.Reader, template, a.root, key.Public(), a.key)
	if err != nil {
		a.t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// world is both authorities and the pool that trusts them, like the sandbox's
// CA bundle.
type world struct {
	classical, postQuantum *authority
	roots                  *x509.CertPool
}

func newWorld(t *testing.T) *world {
	w := &world{classical: newAuthority(t, false), postQuantum: newAuthority(t, true), roots: x509.NewCertPool()}
	w.roots.AddCert(w.classical.root)
	w.roots.AddCert(w.postQuantum.root)
	return w
}

func (w *world) authority(postQuantum bool) *authority {
	if postQuantum {
		return w.postQuantum
	}
	return w.classical
}

func (w *world) policy(t *testing.T, name string) *policy {
	t.Helper()
	// The enforced environment issues the target a post-quantum identity.
	applied, err := newPolicy(name, w.roots, w.authority(name == "enforced").server)
	if err != nil {
		t.Fatal(err)
	}
	return applied
}

// level is what the peer permits, named as the reference environment names
// its encryption levels.
type level struct {
	name        string
	version     uint16
	groups      []tls.CurveID
	postQuantum bool // the certificate the peer presents
}

var (
	hybrid = []tls.CurveID{tls.X25519MLKEM768}
	every  = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	levels = []level{
		{"pq", tls.VersionTLS13, hybrid, true},
		{"pq-classical-cert", tls.VersionTLS13, hybrid, false},
		{"classical-pq-cert", tls.VersionTLS13, every, true},
		{"classical-tls13", tls.VersionTLS13, every, false},
		{"tls12", tls.VersionTLS12, every, false},
	}
)

// Outcomes of one handshake, as a handshake record would describe it.
const (
	completedHybrid    = "completed X25519MLKEM768"
	completedClassical = "completed classical"
	completedTLS12     = "completed TLS1.2"
	failedNegotiation  = "failed negotiation"
	failedCertificate  = "failed certificate"
)

// expected is the matrix of the qualification specification, by policy and
// then in the order of levels.
var expected = map[string][]string{
	"classical":  {failedNegotiation, failedNegotiation, failedCertificate, completedClassical, completedTLS12},
	"compatible": {completedHybrid, completedHybrid, completedClassical, completedClassical, completedTLS12},
	"enforced":   {completedHybrid, failedCertificate, failedNegotiation, failedNegotiation, failedNegotiation},
	"fallback":   {completedHybrid, completedHybrid, completedClassical, completedClassical, completedTLS12},
}

// handshake runs one in-process handshake and describes it. rejected is the
// error of the side under test, and peerSaw what the other side was told.
func handshake(t *testing.T, client, server *tls.Config) (outcome string, rejected, peerSaw error, state tls.ConnectionState) {
	t.Helper()
	// A real socket, because each side writes while the other is still writing.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	local, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	remote, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	deadline := time.Now().Add(10 * time.Second)
	_ = local.SetDeadline(deadline)
	_ = remote.SetDeadline(deadline)
	serving := tls.Server(remote, server)
	served := make(chan error, 1)
	go func() {
		err := serving.Handshake()
		if err == nil {
			// Let the client learn whether its certificate was accepted.
			_, err = serving.Write([]byte{1})
		}
		served <- err
	}()
	calling := tls.Client(local, client)
	clientErr := calling.Handshake()
	if clientErr == nil {
		// In TLS 1.3 a server rejects a client certificate after the client's
		// handshake has finished.
		_, clientErr = calling.Read(make([]byte, 1))
	}
	serverErr := <-served
	state = calling.ConnectionState()
	switch {
	case clientErr == nil && serverErr == nil && state.Version == tls.VersionTLS12:
		outcome = completedTLS12
	case clientErr == nil && serverErr == nil && state.CurveID == tls.X25519MLKEM768:
		outcome = completedHybrid
	case clientErr == nil && serverErr == nil:
		outcome = completedClassical
	case strings.Contains(clientErr.Error()+serverErr.Error(), "does not accept a peer certificate"):
		outcome = failedCertificate
	default:
		outcome = failedNegotiation
	}
	return outcome, clientErr, serverErr, state
}

func TestClientPolicy(t *testing.T) {
	w := newWorld(t)
	for name, outcomes := range expected {
		applied := w.policy(t, name)
		for index, offered := range levels {
			t.Run(name+"/"+offered.name, func(t *testing.T) {
				client := applied.client.Clone()
				client.ServerName = testHostname
				server := &tls.Config{MinVersion: offered.version, MaxVersion: offered.version, CurvePreferences: offered.groups, Certificates: []tls.Certificate{w.authority(offered.postQuantum).server}}
				outcome, clientErr, serverErr, _ := handshake(t, client, server)
				if outcome != outcomes[index] {
					t.Fatalf("outcome %q, want %q (client: %v, server: %v)", outcome, outcomes[index], clientErr, serverErr)
				}
				// The certificate is rejected inside the handshake, so the
				// server is told with an alert.
				if outcome == failedCertificate && !strings.Contains(serverErr.Error(), "bad certificate") {
					t.Fatalf("the server saw %v, not a bad_certificate alert", serverErr)
				}
			})
		}
	}
}

func TestServerPolicy(t *testing.T) {
	w := newWorld(t)
	for name, outcomes := range expected {
		applied := w.policy(t, name)
		for index, offered := range levels {
			t.Run(name+"/"+offered.name, func(t *testing.T) {
				// The caller presents the level's certificate when asked.
				client := &tls.Config{MinVersion: offered.version, MaxVersion: offered.version, CurvePreferences: offered.groups, RootCAs: w.roots, ServerName: testHostname,
					Certificates: []tls.Certificate{w.authority(offered.postQuantum).caller}}
				outcome, clientErr, serverErr, _ := handshake(t, client, applied.server)
				if outcome != outcomes[index] {
					t.Fatalf("outcome %q, want %q (client: %v, server: %v)", outcome, outcomes[index], clientErr, serverErr)
				}
				if outcome == failedCertificate && !strings.Contains(clientErr.Error(), "bad certificate") {
					t.Fatalf("the caller saw %v, not a bad_certificate alert", clientErr)
				}
			})
		}
	}
}

// A caller certificate is requested, not required, and one that is presented
// must verify.
func TestServerCallerCertificate(t *testing.T) {
	w := newWorld(t)
	stranger := newAuthority(t, false)
	for name := range expected {
		applied := w.policy(t, name)
		base := &tls.Config{RootCAs: w.roots, ServerName: testHostname}
		if outcome, clientErr, serverErr, _ := handshake(t, base, applied.server); strings.HasPrefix(outcome, "failed") {
			t.Fatalf("%s: a caller without a certificate got %q (client: %v, server: %v)", name, outcome, clientErr, serverErr)
		}
		untrusted := base.Clone()
		untrusted.Certificates = []tls.Certificate{stranger.caller}
		if _, clientErr, serverErr, _ := handshake(t, untrusted, applied.server); clientErr == nil || !strings.Contains(clientErr.Error(), "tls:") || serverErr == nil {
			t.Fatalf("%s: a certificate from an unknown authority was accepted (client: %v, server: %v)", name, clientErr, serverErr)
		}
	}
}

// The fallback offers only classical key exchange and accepts what the policy
// accepts. Only the fallback policy has one.
func TestFallbackConfiguration(t *testing.T) {
	w := newWorld(t)
	for name := range expected {
		if applied := w.policy(t, name); (applied.fallback != nil) != (name == "fallback") {
			t.Fatalf("policy %s: fallback configured = %v", name, applied.fallback != nil)
		}
	}
	fallback := w.policy(t, "fallback").fallback.Clone()
	fallback.ServerName = testHostname
	for index, want := range []string{failedNegotiation, failedNegotiation, completedClassical, completedClassical, completedTLS12} {
		offered := levels[index]
		server := &tls.Config{MinVersion: offered.version, MaxVersion: offered.version, CurvePreferences: offered.groups, Certificates: []tls.Certificate{w.authority(offered.postQuantum).server}}
		if outcome, clientErr, serverErr, _ := handshake(t, fallback, server); outcome != want {
			t.Fatalf("level %s: outcome %q, want %q (client: %v, server: %v)", offered.name, outcome, want, clientErr, serverErr)
		}
	}
}

func TestPolicyName(t *testing.T) {
	if _, err := newPolicy("strict", x509.NewCertPool(), tls.Certificate{}); err == nil || !strings.Contains(err.Error(), `"strict"`) || !strings.Contains(err.Error(), "classical, compatible, enforced, fallback") {
		t.Fatalf("unknown policy: %v", err)
	}
	if w := newWorld(t); !w.policy(t, "enforced").requireEncryption || w.policy(t, "compatible").requireEncryption {
		t.Fatal("only the enforced policy requires encryption")
	}
}
