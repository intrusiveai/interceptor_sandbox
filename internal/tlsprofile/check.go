package tlsprofile

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"
)

// checkAlgorithms are the certificates the catalog-wide check server can
// present. It tries them in order and presents the first the client hello can
// use, so a level's key exchanges and suites decide the outcome.
var checkAlgorithms = []string{"ecdsa-p256", "ed25519", "rsa-2048"}

func everyKeyExchange() []tls.CurveID {
	groups := make([]tls.CurveID, 0, len(keyExchangeSet))
	for _, entry := range keyExchangeSet {
		groups = append(groups, entry.id)
	}
	return groups
}

func everyControllableSuite() []uint16 {
	var suites []uint16
	for _, entry := range Current().CipherSuites {
		if entry.Controllable {
			suites = append(suites, entry.id)
		}
	}
	return suites
}

// loopbackPair returns the two ends of a loopback connection. An in-memory pipe
// is unbuffered and deadlocks when both peers write at once, which TLS 1.3
// does after a hello retry.
func loopbackPair() (net.Conn, net.Conn, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer listener.Close()
	local, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		return nil, nil, err
	}
	remote, err := listener.Accept()
	if err != nil {
		local.Close()
		return nil, nil, err
	}
	return local, remote, nil
}

// Check asks the engine whether a level can complete a handshake in a role. It
// replaces a hand-written compatibility matrix: as a server the level meets a
// client that offers the entire catalog and can present a caller certificate,
// and as a client it meets a server that accepts the entire catalog. The
// returned error carries the level ID and the engine's original text.
func Check(level Level, role string) error {
	if !level.Negotiates() {
		return nil
	}
	resolved, err := level.Resolved()
	if err != nil {
		return err
	}
	fail := func(err error) error {
		return fmt.Errorf("encryption level %q cannot complete a handshake as a %s: %w", level.ID, role, err)
	}
	local, remote, err := loopbackPair()
	if err != nil {
		return fail(err)
	}
	defer local.Close()
	defer remote.Close()
	deadline := time.Now().Add(HandshakeTimeout)
	_ = local.SetDeadline(deadline)
	_ = remote.SetDeadline(deadline)
	if role == RoleServer {
		material, err := EphemeralMaterial(resolved.Certificate)
		if err != nil {
			return fail(err)
		}
		layer := &Layer{Material: material}
		peer := &tls.Config{
			MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS13, CurvePreferences: everyKeyExchange(), CipherSuites: everyControllableSuite(),
			RootCAs: material.applicationRoots, ServerName: EphemeralHostname, Certificates: []tls.Certificate{material.chains[resolved.Certificate].caller},
		}
		result := make(chan error, 1)
		go func() {
			result <- tls.Client(remote, peer).Handshake()
		}()
		configuration, err := layer.serverConfig(resolved, nil, &serverState{})
		if err != nil {
			return fail(err)
		}
		if err := tls.Server(local, configuration).HandshakeContext(context.Background()); err != nil {
			return fail(err)
		}
		if err := <-result; err != nil {
			return fail(err)
		}
		return nil
	}
	algorithms := []string{}
	if resolved.Certificate != "" && resolved.ID != DefaultLevelID {
		algorithms = append(algorithms, resolved.Certificate)
	}
	material, err := EphemeralMaterial(algorithms...)
	if err != nil {
		return fail(err)
	}
	layer := &Layer{Material: material}
	peer := &tls.Config{
		MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS13, CurvePreferences: everyKeyExchange(), CipherSuites: everyControllableSuite(),
		ClientAuth: tls.RequestClientCert, SessionTicketsDisabled: true,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			var chosen *tls.Certificate
			for _, algorithm := range checkAlgorithms {
				files, err := EphemeralChain(algorithm)
				if err != nil {
					return nil, err
				}
				certificate, err := tls.X509KeyPair(files.Server, files.ServerKey)
				if err != nil {
					return nil, err
				}
				chosen = &certificate
				if hello.SupportsCertificate(chosen) == nil {
					// The check server's throwaway root is trusted for this
					// handshake only; verification itself stays on.
					material.applicationRoots.AppendCertsFromPEM(files.Root)
					break
				}
			}
			return chosen, nil
		},
	}
	result := make(chan error, 1)
	go func() { result <- tls.Server(remote, peer).Handshake() }()
	connection, _, err := layer.connect(context.Background(), local, DialRequest{ServerName: EphemeralHostname, Level: resolved})
	if err != nil {
		return fail(err)
	}
	defer connection.Close()
	if err := <-result; err != nil {
		return fail(err)
	}
	return nil
}
