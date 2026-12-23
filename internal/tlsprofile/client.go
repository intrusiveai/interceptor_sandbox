package tlsprofile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// LateAlertWait is how long a probe waits for the application to reject the
// client certificate after the client's side of a TLS 1.3 handshake finished.
const LateAlertWait = time.Second

// DialRequest names one declared application listener and the level to offer.
type DialRequest struct {
	Interface  string
	Address    string
	ServerName string
	Protocol   string
	ALPN       []string
	Level      Level
	// LevelSource is the operation whose request named the level; empty when
	// the listener's default applies.
	LevelSource string
}

type clientState struct {
	presented bool
	unsupport error
	// verified is the application's chain once the engine accepted it. A
	// handshake can still fail afterwards.
	verified []*x509.Certificate
}

// clientConfig builds the engine configuration that applies a resolved level
// exactly, in the client role. Verification of the application's certificate
// is never disabled.
func (l *Layer) clientConfig(level Level, serverName string, alpn []string, state *clientState) (*tls.Config, error) {
	configuration, err := level.config()
	if err != nil {
		return nil, err
	}
	if l.Material == nil {
		return nil, errors.New("the session has no TLS certificate material")
	}
	configuration.ServerName = serverName
	configuration.RootCAs = l.Material.applicationRoots
	configuration.NextProtos = alpn
	configuration.VerifyConnection = func(connection tls.ConnectionState) error {
		state.verified = connection.PeerCertificates
		return nil
	}
	// interceptor-default names the certificate it presents as a server; as a
	// client it presents none.
	if level.Certificate == "" || level.ID == DefaultLevelID {
		return configuration, nil
	}
	material, ok := l.Material.chains[level.Certificate]
	if !ok {
		return nil, fmt.Errorf("encryption level %q: no certificate material for %q", level.ID, level.Certificate)
	}
	configuration.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		// The level's certificate is presented even when the application did not
		// advertise support for it; the engine then fails rather than silently
		// sending none.
		state.presented, state.unsupport = true, request.SupportsCertificate(&material.caller)
		return &material.caller, nil
	}
	return configuration, nil
}

// ClientConn is a connection Interceptor opened to an application listener,
// together with the record of its handshake.
type ClientConn struct {
	*tls.Conn
	mu      sync.Mutex
	record  Record
	proof   evidence
	pending bool
	settled bool
}

// Read notes the first thing the application sends. In TLS 1.3 a server
// rejects a client certificate only after the client's handshake finished, so
// a fatal alert that arrives before any application data is this handshake's
// failure.
func (c *ClientConn) Read(buffer []byte) (int, error) {
	count, err := c.Conn.Read(buffer)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending && !c.settled {
		c.observe(count, err)
	}
	return count, err
}

func (c *ClientConn) observe(count int, err error) {
	if count > 0 {
		c.settled = true
		return
	}
	if _, alert := remoteAlert(err); alert {
		c.settled = true
		c.record.Outcome, c.record.Negotiated = OutcomeFailed, nil
		c.record.Failure = c.proof.classify(err)
	}
}

// Settle returns the final handshake record. When the outcome still depends on
// whether the application rejects the presented certificate and nothing has
// been read yet, it waits up to wait for that alert.
func (c *ClientConn) Settle(wait time.Duration) Record {
	c.mu.Lock()
	needsWait := c.pending && !c.settled && wait > 0
	c.mu.Unlock()
	if needsWait {
		_ = c.Conn.SetReadDeadline(time.Now().Add(wait))
		var probe [1]byte
		count, err := c.Conn.Read(probe[:])
		_ = c.Conn.SetReadDeadline(time.Time{})
		c.mu.Lock()
		c.observe(count, err)
		c.mu.Unlock()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.settled = true
	return c.record
}

// Dial connects to a declared application listener at a level and performs the
// handshake. When the handshake does not complete it returns the record of the
// failure together with the engine's original error.
func (l *Layer) Dial(ctx context.Context, request DialRequest) (*ClientConn, Record, error) {
	ctx, cancel := context.WithTimeout(ctx, l.timeout())
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", request.Address)
	if err != nil {
		record := l.clientRecord(request)
		record.Outcome, record.Failure = OutcomeFailed, evidence{role: RoleClient}.classify(err)
		return nil, record, err
	}
	return l.connect(ctx, raw, request)
}

func (l *Layer) clientRecord(request DialRequest) Record {
	return Record{
		RecordVersion: RecordVersion, Interface: request.Interface, Role: RoleClient, Protocol: request.Protocol,
		EncryptionStart: StartDirect, ConnectionID: l.connectionID(), Level: request.Level.ID, LevelSource: request.LevelSource,
	}
}

// connect performs the client handshake over an established transport.
func (l *Layer) connect(ctx context.Context, raw net.Conn, request DialRequest) (*ClientConn, Record, error) {
	record := l.clientRecord(request)
	fail := func(err error, proof evidence) (*ClientConn, Record, error) {
		_ = raw.Close()
		record.Outcome, record.Failure = OutcomeFailed, proof.classify(err)
		return nil, record, err
	}
	deadline := time.Now().Add(l.timeout())
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	state := &clientState{}
	configuration, err := l.clientConfig(request.Level, request.ServerName, request.ALPN, state)
	if err != nil {
		return fail(err, evidence{role: RoleClient})
	}
	_ = raw.SetDeadline(deadline)
	wire := &wireConn{Conn: raw}
	secured := tls.Client(wire, configuration)
	err = secured.HandshakeContext(ctx)
	proof := evidence{role: RoleClient, wire: wire, unsupport: state.unsupport}
	if state.presented {
		record.PresentedByInterceptor = request.Level.Certificate
	}
	if err != nil {
		var verification *tls.CertificateVerificationError
		if errors.As(err, &verification) {
			record.PresentedByApplication = presented(verification.UnverifiedCertificates, false)
		} else {
			record.PresentedByApplication = presented(state.verified, true)
		}
		return fail(err, proof)
	}
	_ = raw.SetDeadline(time.Time{})
	connection := secured.ConnectionState()
	record.Outcome, record.Negotiated = OutcomeCompleted, negotiated(connection)
	record.PresentedByApplication = presented(connection.PeerCertificates, true)
	// Only TLS 1.3 reports a rejected client certificate after the client's
	// handshake has finished.
	pending := state.presented && connection.Version == tls.VersionTLS13
	return &ClientConn{Conn: secured, record: record, proof: proof, pending: pending}, record, nil
}
