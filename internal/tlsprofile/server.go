package tlsprofile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// maxPendingHandshakes bounds handshakes in progress on one listener.
const maxPendingHandshakes = 256

// ErrRefused is returned when a level's behavior refused the handshake.
var ErrRefused = errors.New("handshake refused by the encryption level")

// Layer is the shared TLS layer of one session.
type Layer struct {
	// Material is the session's certificate material.
	Material *Material
	// Level returns the resolved level currently in effect for an interface and
	// what selected it. It is called once per connection, under the layer's lock,
	// and must not call back into the layer.
	Level func(iface string) (Level, string)
	// Record stores one server-role handshake record and the client hello it
	// retained. A returned error closes the connection.
	Record func(ctx context.Context, record Record, clientHello []byte) error
	// Arrive, when set, ties a connection to what the session is doing as the
	// connection arrives. Record receives the context it returns, and the
	// function it returns is called once no record can follow.
	Arrive func(ctx context.Context) (context.Context, func())
	// Timeout overrides the handshake deadline. It may only shorten it.
	Timeout time.Duration

	next     atomic.Uint64
	mu       sync.Mutex
	admitted map[string]map[*Admission]struct{}
}

// Target identifies what a server-role handshake is for.
type Target struct {
	// Interface is the service the listener belongs to. It is empty on the
	// shared front door, where Resolve selects it by server name.
	Interface string
	Protocol  string
	// Start is direct for a listener that starts with TLS and upgrade for a
	// protocol that switches to TLS.
	Start string
	ALPN  []string
	// Resolve maps a server name to its owning interface and protocol. quiet
	// marks a name that has no level and produces no record, such as an HTTPS
	// seam.
	Resolve func(serverName string) (iface, protocol string, quiet bool)
	// Admission is set by a protocol that already admitted the connection
	// before it started TLS. Otherwise Accept admits the connection itself.
	Admission *Admission
	// OnFailure, when set, is told of every connection that did not complete.
	OnFailure func(error)
}

func (l *Layer) timeout() time.Duration {
	if l.Timeout > 0 && l.Timeout < HandshakeTimeout {
		return l.Timeout
	}
	return HandshakeTimeout
}

func (l *Layer) connectionID() string { return fmt.Sprintf("conn-%06d", l.next.Add(1)) }

func (l *Layer) level(iface string) (Level, string) {
	if iface != "" && l.Level != nil {
		return l.Level(iface)
	}
	first := ""
	if l.Material != nil && len(l.Material.order) > 0 {
		first = l.Material.order[0]
	}
	level, _ := DefaultLevel(first)
	return level, ""
}

// arrival is what is fixed about a connection before anything is read from it.
// The application can learn how its handshake ended, and finish the work that
// opened the connection, before the record is stored.
type arrival struct {
	connectionID string
	ctx          context.Context
	settled      func()
}

// arrive numbers connections in the order they arrive. Storing a record does
// not depend on the connection's own deadline or on its listener still being
// open.
func (l *Layer) arrive(ctx context.Context) arrival {
	arrived := arrival{connectionID: l.connectionID(), ctx: context.WithoutCancel(ctx), settled: func() {}}
	if l.Arrive != nil {
		arrived.ctx, arrived.settled = l.Arrive(arrived.ctx)
	}
	return arrived
}

// Admission is one connection's place in an interface, taken the moment the
// connection is known to belong to it. The level in effect then applies for the
// life of the connection, because a switch closes every admitted connection.
type Admission struct {
	level    Level
	source   string
	layer    *Layer
	iface    string
	closer   io.Closer
	arrival  arrival
	switched atomic.Bool
}

// Admit reads an interface's current level and starts tracking the connection
// in one step, so a switch either precedes the connection or closes it. A
// connection that belongs to no interface is not tracked.
func (l *Layer) Admit(ctx context.Context, iface string, connection io.Closer) *Admission {
	return l.admit(l.arrive(ctx), iface, connection)
}

func (l *Layer) admit(arrived arrival, iface string, connection io.Closer) *Admission {
	l.mu.Lock()
	defer l.mu.Unlock()
	admission := &Admission{layer: l, iface: iface, closer: connection, arrival: arrived}
	admission.level, admission.source = l.level(iface)
	if iface == "" {
		return admission
	}
	if l.admitted == nil {
		l.admitted = map[string]map[*Admission]struct{}{}
	}
	if l.admitted[iface] == nil {
		l.admitted[iface] = map[*Admission]struct{}{}
	}
	l.admitted[iface][admission] = struct{}{}
	return admission
}

// Offers reports whether the connection's level offers encryption. An
// upgrade-style protocol asks this before it advertises an upgrade.
func (a *Admission) Offers() bool { return a.level.Behavior != BehaviorWithhold }

// Release stops tracking a connection that has ended and has no record to come.
func (a *Admission) Release() {
	a.arrival.settled()
	a.leave()
}

// leave ends the connection's place in its interface, after which no switch
// can close it.
func (a *Admission) leave() {
	a.layer.mu.Lock()
	defer a.layer.mu.Unlock()
	delete(a.layer.admitted[a.iface], a)
}

// Switch changes an interface's level and closes every connection admitted
// before the change, whatever state it is in. It returns how many it closed.
// Connections admitted afterwards see the new level.
func (l *Layer) Switch(iface string, change func()) int {
	l.mu.Lock()
	change()
	admitted := l.admitted[iface]
	delete(l.admitted, iface)
	for admission := range admitted {
		admission.switched.Store(true)
	}
	l.mu.Unlock()
	for admission := range admitted {
		_ = admission.closer.Close()
	}
	return len(admitted)
}

// OpenConnections reports how many connections of an interface are tracked.
func (l *Layer) OpenConnections(iface string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.admitted[iface])
}

// Plaintext records a connection that did not become encrypted: one that
// proceeded in plaintext, one the application ended when encryption was
// withheld, or one refused because the level required encryption. The target
// names the connection's admission.
func (l *Layer) Plaintext(target Target, outcome string) error {
	record := l.serverRecord(target, target.Admission)
	record.Outcome = outcome
	if outcome == OutcomePlaintext {
		// Encryption never starts on this connection, whatever the protocol.
		record.EncryptionStart = StartNone
	}
	return l.record(target.Admission, record, nil)
}

// Overflow records and closes a connection that arrived while the interface
// was at its connection bound, so no attempt goes unrecorded.
func (l *Layer) Overflow(ctx context.Context, raw net.Conn, target Target, bound string) error {
	admission := l.Admit(ctx, target.Interface, raw)
	defer admission.Release()
	record := l.serverRecord(target, admission)
	record.Outcome, record.Failure = OutcomeFailed, &Failure{Category: CategoryOther, Origin: OriginLocal, Detail: "connection closed before a handshake: " + bound}
	return errors.Join(l.record(admission, record, nil), raw.Close())
}

func (l *Layer) serverRecord(target Target, admission *Admission) Record {
	start := target.Start
	if start == "" {
		start = StartDirect
	}
	return Record{
		RecordVersion: RecordVersion, Interface: target.Interface, Role: RoleServer, Protocol: target.Protocol,
		EncryptionStart: start, ConnectionID: admission.arrival.connectionID, Level: admission.level.ID, LevelSource: admission.source,
	}
}

func (l *Layer) record(admission *Admission, record Record, clientHello []byte) error {
	defer admission.arrival.settled()
	if l.Record == nil {
		return nil
	}
	return l.Record(admission.arrival.ctx, record, clientHello)
}

// serverState is what the engine callbacks observe during one server handshake.
type serverState struct {
	asked     bool
	unsupport error
	chain     []*x509.Certificate
	verified  bool
	verifyErr error
}

// serverConfig builds the engine configuration that applies a resolved level
// exactly, in the server role.
func (l *Layer) serverConfig(level Level, alpn []string, state *serverState) (*tls.Config, error) {
	configuration, err := level.config()
	if err != nil {
		return nil, err
	}
	if l.Material == nil {
		return nil, errors.New("the session has no TLS certificate material")
	}
	material, ok := l.Material.chains[level.Certificate]
	if !ok {
		return nil, fmt.Errorf("encryption level %q: no certificate material for %q", level.ID, level.Certificate)
	}
	configuration.NextProtos = alpn
	configuration.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		// The level's certificate is presented whether or not the application
		// can use it; the engine then fails as a real server would.
		state.asked, state.unsupport = true, hello.SupportsCertificate(&material.server)
		return &material.server, nil
	}
	if level.ClientAuth == ClientAuthRequest || level.ClientAuth == ClientAuthRequire {
		configuration.ClientAuth = tls.RequestClientCert
		if level.ClientAuth == ClientAuthRequire {
			configuration.ClientAuth = tls.RequireAnyClientCert
		}
		// Verification is done here rather than by the engine so that the chain
		// is retained whether or not it verifies.
		configuration.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			state.chain = nil
			for _, der := range raw {
				certificate, err := x509.ParseCertificate(der)
				if err != nil {
					state.verifyErr = err
					return &certificateError{err: fmt.Errorf("parse application certificate: %w", err)}
				}
				state.chain = append(state.chain, certificate)
			}
			if len(state.chain) == 0 {
				return nil
			}
			options := x509.VerifyOptions{Roots: l.Material.applicationRoots, Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
			for _, intermediate := range state.chain[1:] {
				options.Intermediates.AddCert(intermediate)
			}
			if _, err := state.chain[0].Verify(options); err != nil {
				state.verifyErr = err
				if level.ClientAuth == ClientAuthRequire {
					return &certificateError{err: fmt.Errorf("verify application certificate: %w", err)}
				}
				return nil
			}
			state.verified = true
			return nil
		}
	}
	return configuration, nil
}

// Accept performs the server side of one connection: it reads and retains the
// client hello, applies the interface's current level, records the outcome and
// returns the connection only when the handshake completed. It serves both a
// listener that starts with TLS and a protocol that upgrades, which passes the
// connection it already holds.
func (l *Layer) Accept(ctx context.Context, raw net.Conn, target Target) (*tls.Conn, error) {
	var arrived arrival
	if target.Admission == nil {
		arrived = l.arrive(ctx)
	}
	deadline := time.Now().Add(l.timeout())
	_ = raw.SetDeadline(deadline)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	retained, message, readErr := readClientHello(raw)
	var hello *clientHello
	if readErr == nil {
		if parsed, err := parseClientHello(message); err == nil {
			hello = &parsed
		}
	}
	quiet := false
	if target.Resolve != nil && hello != nil {
		var protocol string
		target.Interface, protocol, quiet = target.Resolve(hello.serverName)
		if protocol != "" {
			target.Protocol = protocol
		}
	}
	admission := target.Admission
	if admission == nil {
		admission = l.admit(arrived, target.Interface, raw)
	}
	defer admission.arrival.settled()
	level := admission.level
	record := l.serverRecord(target, admission)
	if hello != nil {
		record.Offered = hello.offered()
	}
	finish := func(err error) (*tls.Conn, error) {
		if target.Admission == nil {
			admission.leave()
		}
		if admission.switched.Load() {
			// The switch closed the connection; how the engine reported that says
			// nothing about the application.
			record.Outcome, record.Failure = OutcomeFailed, &Failure{Category: CategoryOther, Origin: OriginLocal, Detail: "the service's encryption level was switched before the handshake completed"}
		}
		if !quiet {
			if recordErr := l.record(admission, record, retained); recordErr != nil {
				err = errors.Join(err, recordErr)
			}
		}
		_ = raw.Close()
		if target.OnFailure != nil {
			target.OnFailure(err)
		}
		return nil, err
	}
	if readErr != nil {
		if errors.Is(readErr, errNotTLS) {
			record.Outcome = OutcomePlaintextRejected
			return finish(readErr)
		}
		record.Outcome, record.Failure = OutcomeFailed, evidence{role: RoleServer}.classify(readErr)
		return finish(readErr)
	}
	switch level.Behavior {
	case BehaviorRefuse:
		// The refusal never depends on what was offered.
		record.Outcome = OutcomeRefusedByLevel
		_, _ = raw.Write([]byte{recordTypeAlert, 3, 3, 0, 2, 2, alertHandshakeFailure})
		return finish(ErrRefused)
	case BehaviorWithhold:
		err := fmt.Errorf("encryption level %q withholds encryption, which a connection that starts with TLS cannot do", level.ID)
		record.Outcome, record.Failure = OutcomeFailed, &Failure{Category: CategoryOther, Origin: OriginLocal, Detail: err.Error()}
		return finish(err)
	}
	state := &serverState{}
	configuration, err := l.serverConfig(level, target.ALPN, state)
	if err != nil {
		record.Outcome, record.Failure = OutcomeFailed, &Failure{Category: CategoryOther, Origin: OriginLocal, Detail: err.Error()}
		return finish(err)
	}
	wire := &wireConn{Conn: raw, replay: retained}
	secured := tls.Server(wire, configuration)
	err = secured.HandshakeContext(ctx)
	if state.asked {
		record.PresentedByInterceptor = level.Certificate
	}
	record.PresentedByApplication = presented(state.chain, state.verified)
	if err != nil {
		proof := evidence{role: RoleServer, level: level, hello: hello, wire: wire, unsupport: state.unsupport}
		proof.missingRequired = level.ClientAuth == ClientAuthRequire && len(state.chain) == 0 && state.asked && state.unsupport == nil
		record.Outcome, record.Failure = OutcomeFailed, proof.classify(err)
		return finish(err)
	}
	record.Outcome, record.Negotiated = OutcomeCompleted, negotiated(secured.ConnectionState())
	if !quiet {
		// The record is stored before protocol code sees the connection.
		if err := l.record(admission, record, retained); err != nil {
			if target.Admission == nil {
				admission.Release()
			}
			_ = raw.Close()
			return nil, err
		}
	}
	_ = raw.SetDeadline(time.Time{})
	if target.Admission == nil {
		wire.closed = admission.Release
	}
	return secured, nil
}

// listener hands out only connections whose handshake completed.
type listener struct {
	net.Listener
	layer   *Layer
	target  Target
	ready   chan *tls.Conn
	done    chan struct{}
	once    sync.Once
	pending chan struct{}
}

// Listen wraps a listener for a protocol that starts with TLS. Handshakes run
// off the accept loop with the layer's deadline.
func (l *Layer) Listen(inner net.Listener, target Target) net.Listener {
	wrapped := &listener{Listener: inner, layer: l, target: target, ready: make(chan *tls.Conn), done: make(chan struct{}), pending: make(chan struct{}, maxPendingHandshakes)}
	go wrapped.accept()
	return wrapped
}

func (w *listener) accept() {
	for {
		raw, err := w.Listener.Accept()
		if err != nil {
			w.once.Do(func() { close(w.done) })
			return
		}
		select {
		case w.pending <- struct{}{}:
		default:
			_ = w.layer.Overflow(context.Background(), raw, w.target, fmt.Sprintf("%d handshakes were already in progress on this listener", maxPendingHandshakes))
			continue
		}
		go func() {
			defer func() { <-w.pending }()
			secured, err := w.layer.Accept(context.Background(), raw, w.target)
			if err != nil {
				return
			}
			select {
			case w.ready <- secured:
			case <-w.done:
				_ = secured.Close()
			}
		}()
	}
}

func (w *listener) Accept() (net.Conn, error) {
	select {
	case connection := <-w.ready:
		return connection, nil
	case <-w.done:
		return nil, net.ErrClosed
	}
}

func (w *listener) Close() error {
	err := w.Listener.Close()
	w.once.Do(func() { close(w.done) })
	return err
}
