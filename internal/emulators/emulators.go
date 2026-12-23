// Package emulators holds what every protocol emulator shares: how one is
// declared, how its connections meet the shared TLS layer, and how its commands
// become evidence. Each protocol lives in its own sub-package and supplies a
// Kind; the kinds sub-package lists them all.
//
// An emulator provides complete encryption coverage and only basic protocol
// coverage. It holds no encryption settings and no journaled state.
package emulators

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/intrusive-ai/interceptor-sandbox/internal/digest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/recording"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	// MaxConnections bounds one emulator's concurrent connections.
	MaxConnections = 64
	// MaxMessageBytes bounds one protocol message unless a protocol states
	// otherwise.
	MaxMessageBytes = 1 << 20
)

// IdleTimeout closes a connection that sends nothing. It is a variable only so
// that a test can shorten it.
var IdleTimeout = 30 * time.Second

// Kind describes one kind of emulator.
type Kind struct {
	// Name is the Blueprint service kind.
	Name string
	// Protocol labels the emulator's handshake records and service requests.
	Protocol string
	// Start reports whether a connection starts with TLS ("direct") or with an
	// in-protocol upgrade ("upgrade"). Options select it for some protocols.
	Start func(options map[string]any) (string, error)
	// Fixtures is true when the kind requires a sealed fixture file.
	Fixtures bool
	// Validate checks a definition's options and fixture and returns any other
	// sealed assets the fixture names. It runs at Blueprint validation and again
	// before the emulator starts.
	Validate func(Definition) (assets []string, err error)
	// ALPN optionally lists the application protocols a stream emulator accepts.
	ALPN func(Definition) []string
	// Stream builds an emulator that owns its listener's connections.
	Stream func(Definition, *Runtime) (ConnectionHandler, error)
	// HTTP builds an emulator served by hostname on the shared HTTPS front door.
	// Exactly one of Stream and HTTP is set.
	HTTP func(Definition, *Runtime) (http.Handler, error)
}

// FixedStart is the Start of a protocol with one way to begin encryption.
func FixedStart(start string) func(map[string]any) (string, error) {
	return func(map[string]any) (string, error) { return start, nil }
}

// Definition is one declared emulator service.
type Definition struct {
	ID        string
	Kind      string
	Listen    string
	Hostnames []string
	Options   map[string]any
	// FixturePath is the fixture's path as the Blueprint wrote it and Fixture
	// its content.
	FixturePath string
	Fixture     []byte
	// ReadAsset reads another sealed asset the fixture names, by its path
	// relative to the Blueprint.
	ReadAsset func(path string) ([]byte, error)
	// Credentials holds the value of every Blueprint credential this service
	// accepts, by credential ID.
	Credentials map[string]string
}

// Account is one synthetic login a fixture declares.
type Account struct {
	Username           string `yaml:"username"`
	PasswordCredential string `yaml:"password_credential"`
}

// DecodeFixture parses the definition's fixture strictly into target. Errors
// name the file, the field and the reason.
func (d Definition) DecodeFixture(target any) error {
	if len(d.Fixture) == 0 {
		return fmt.Errorf("service %s fixtures %s: the file is empty", d.ID, d.FixturePath)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(d.Fixture))
	decoder.KnownFields(true)
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("service %s fixtures %s: %w", d.ID, d.FixturePath, err)
	}
	return nil
}

// FixtureError names the fixture file in a problem with one of its fields.
func (d Definition) FixtureError(field, format string, arguments ...any) error {
	return fmt.Errorf("service %s fixtures %s: %s %s", d.ID, d.FixturePath, field, fmt.Sprintf(format, arguments...))
}

// DecodeOptions parses the definition's options strictly into target, which
// declares every option the kind accepts.
func (d Definition) DecodeOptions(target any) error {
	if len(d.Options) == 0 {
		return nil
	}
	encoded, err := yaml.Marshal(d.Options)
	if err == nil {
		decoder := yaml.NewDecoder(bytes.NewReader(encoded))
		decoder.KnownFields(true)
		err = decoder.Decode(target)
	}
	if err != nil {
		return fmt.Errorf("service %s options: %w", d.ID, err)
	}
	return nil
}

// OptionError names the service in a problem with one of its options.
func (d Definition) OptionError(option, format string, arguments ...any) error {
	return fmt.Errorf("service %s options.%s %s", d.ID, option, fmt.Sprintf(format, arguments...))
}

// Password returns the secret of a fixture account. The account's credential
// must be a Blueprint credential that this service accepts.
func (d Definition) Password(field string, account Account) (string, error) {
	if account.Username == "" {
		return "", d.FixtureError(field+".username", "is required")
	}
	value, accepted := d.Credentials[account.PasswordCredential]
	if !accepted {
		known := make([]string, 0, len(d.Credentials))
		for id := range d.Credentials {
			known = append(known, id)
		}
		sort.Strings(known)
		return "", d.FixtureError(field+".password_credential", "%q is not a Blueprint credential whose accepted_by is %s (credentials it accepts: %v)", account.PasswordCredential, d.ID, known)
	}
	return value, nil
}

// Runtime is what a running emulator is given by the sandbox.
type Runtime struct {
	Service  string
	Protocol string
	// Start is "direct" or "upgrade".
	Start string
	// Layer is the shared TLS layer. An emulator never configures TLS itself.
	Layer *tlsprofile.Layer
	// Activity runs one protocol command under the sandbox's activity
	// exclusion, with a context attributed to the current observation window.
	Activity func(ctx context.Context, run func(context.Context) error) error
	Recorder *recording.Writer
	// MaxBlobBytes bounds any stored payload.
	MaxBlobBytes int64
}

// Target names this emulator on the shared TLS layer.
func (r *Runtime) Target(alpn ...string) tlsprofile.Target {
	return tlsprofile.Target{Interface: r.Service, Protocol: r.Protocol, Start: r.Start, ALPN: alpn}
}

func (r *Runtime) append(ctx context.Context, kind string, provenance recording.Provenance, semantic map[string]any) error {
	semantic["service"], semantic["protocol"] = r.Service, r.Protocol
	_, err := r.Recorder.AppendContext(ctx, recording.Draft{Channel: recording.Evaluation, Layer: "service_ingress", Kind: kind, Provenance: provenance, Semantic: semantic})
	if err == nil {
		err = r.Recorder.Flush()
	}
	return err
}

// Command handles one protocol command: under the activity exclusion it stores
// a service_request event naming the command, then runs the handler. detail
// adds protocol facts to the event and must never hold a password, an
// authentication proof or a payload; use Payload for the latter.
func (r *Runtime) Command(ctx context.Context, command string, detail map[string]any, run func(context.Context) error) error {
	return r.Activity(ctx, func(ctx context.Context) error {
		semantic := map[string]any{"command": command}
		for key, value := range detail {
			semantic[key] = value
		}
		if err := r.append(ctx, "service_request", recording.Application, semantic); err != nil {
			return err
		}
		if run == nil {
			return nil
		}
		return run(ctx)
	})
}

// Unsupported records that the application used something outside the
// emulator's coverage. The caller answers with the protocol's ordinary "not
// supported" error and never with invented data.
func (r *Runtime) Unsupported(ctx context.Context, command, reason string) error {
	return r.Activity(ctx, func(ctx context.Context) error {
		return r.append(ctx, "coverage_gap", recording.SandboxControl, map[string]any{"command": command, "reason": reason})
	})
}

// Payload describes content that is recorded by digest and size only.
func Payload(content []byte) map[string]any {
	return map[string]any{"digest": digest.Bytes(content), "size": len(content)}
}

// ConnectionHandler serves one accepted connection until it ends. It returns
// when the conversation is over; the caller closes the connection.
type ConnectionHandler interface {
	ServeConnection(ctx context.Context, connection *Conn) error
}

// ConnectionHandlerFunc adapts a function to a ConnectionHandler.
type ConnectionHandlerFunc func(ctx context.Context, connection *Conn) error

func (f ConnectionHandlerFunc) ServeConnection(ctx context.Context, connection *Conn) error {
	return f(ctx, connection)
}

// Conn is one application connection to an emulator. Reads and writes go to the
// encrypted connection once there is one. Every read is bounded by the idle
// timeout.
type Conn struct {
	runtime   *Runtime
	target    tlsprofile.Target
	raw       net.Conn
	active    net.Conn
	encrypted bool
	proceeded bool
	limit     time.Time
}

func (c *Conn) Read(buffer []byte) (int, error) {
	_ = c.active.SetReadDeadline(c.deadline())
	return c.active.Read(buffer)
}

func (c *Conn) Write(buffer []byte) (int, error) {
	_ = c.active.SetWriteDeadline(c.deadline())
	return c.active.Write(buffer)
}

// SetDeadline bounds the whole remaining conversation. Reads and writes are
// otherwise bounded by the idle timeout.
func (c *Conn) SetDeadline(deadline time.Time) { c.limit = deadline }

func (c *Conn) deadline() time.Time {
	idle := time.Now().Add(IdleTimeout)
	if !c.limit.IsZero() && c.limit.Before(idle) {
		return c.limit
	}
	return idle
}

// Encrypted reports whether the connection completed a TLS handshake.
func (c *Conn) Encrypted() bool { return c.encrypted }

// Offered reports whether an upgrade-style protocol should advertise
// encryption on this connection. It is false at a level that withholds it.
func (c *Conn) Offered() bool {
	return c.target.Admission == nil || c.target.Admission.Offers()
}

// Upgrade performs the TLS handshake of an upgrade-style protocol after the
// emulator has told the application to begin. The handshake record is stored
// before Upgrade returns. On failure the connection is closed.
//
// The handler must not have read past the application's upgrade request: until
// the connection is encrypted, read exactly framed messages straight from the
// Conn, never through a buffered reader.
func (c *Conn) Upgrade(ctx context.Context) error {
	if c.encrypted {
		return errors.New("the connection is already encrypted")
	}
	secured, err := c.runtime.Layer.Accept(ctx, c.raw, c.target)
	if err != nil {
		return err
	}
	c.active, c.encrypted = secured, true
	return nil
}

// ProceedUnencrypted reports an attempt to continue without encryption: a
// login, or a command the protocol expects after encryption. It returns true
// when the level withholds encryption, so the conversation continues and is
// recorded as plaintext. It returns false when the level requires encryption:
// the attempt is recorded as rejected and the emulator must refuse it with the
// protocol's ordinary error. It records each outcome once per connection.
func (c *Conn) ProceedUnencrypted(ctx context.Context) (bool, error) {
	if c.encrypted {
		return true, nil
	}
	if c.proceeded {
		return !c.Offered(), nil
	}
	c.proceeded = true
	if c.Offered() {
		return false, c.runtime.Layer.Plaintext(c.target, tlsprofile.OutcomePlaintextRejected)
	}
	if err := c.runtime.Layer.Plaintext(c.target, tlsprofile.OutcomePlaintext); err != nil {
		return false, err
	}
	return true, nil
}

func (c *Conn) finish(ctx context.Context) {
	if c.target.Admission != nil {
		defer c.target.Admission.Release()
	}
	// The application ended a conversation in which encryption was withheld
	// without logging in or sending a command.
	if c.runtime.Start == tlsprofile.StartUpgrade && !c.encrypted && !c.proceeded && !c.Offered() {
		_ = c.runtime.Layer.Plaintext(c.target, tlsprofile.OutcomePlaintextDeclined)
	}
	_ = c.active.Close()
	_ = c.raw.Close()
}

// Server accepts an emulator's connections.
type Server struct {
	listener net.Listener
	runtime  *Runtime
	handler  ConnectionHandler
	target   tlsprofile.Target
	slots    chan struct{}
	cancel   context.CancelFunc
	wait     sync.WaitGroup
	mu       sync.Mutex
	open     map[net.Conn]struct{}
}

// Listen starts an emulator on its loopback address. A direct-start protocol's
// handler receives connections whose handshake completed; an upgrade-start
// protocol's handler receives them unencrypted and calls Conn.Upgrade.
func Listen(address string, runtime *Runtime, handler ConnectionHandler, alpn ...string) (*Server, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("start %s emulator %s: %w", runtime.Protocol, runtime.Service, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	server := &Server{listener: listener, runtime: runtime, handler: handler, target: runtime.Target(alpn...), slots: make(chan struct{}, MaxConnections), cancel: cancel, open: map[net.Conn]struct{}{}}
	server.wait.Add(1)
	go server.accept(ctx)
	return server, nil
}

// Addr is the address the emulator listens on.
func (s *Server) Addr() net.Addr { return s.listener.Addr() }

func (s *Server) accept(ctx context.Context) {
	defer s.wait.Done()
	for {
		raw, err := s.listener.Accept()
		if err != nil {
			return
		}
		select {
		case s.slots <- struct{}{}:
		default:
			_ = s.runtime.Layer.Overflow(ctx, raw, s.target, fmt.Sprintf("the service already had %d connections open", MaxConnections))
			continue
		}
		s.mu.Lock()
		s.open[raw] = struct{}{}
		s.mu.Unlock()
		s.wait.Add(1)
		go func() {
			defer s.wait.Done()
			defer func() {
				s.mu.Lock()
				delete(s.open, raw)
				s.mu.Unlock()
				<-s.slots
			}()
			s.serve(ctx, raw)
		}()
	}
}

func (s *Server) serve(ctx context.Context, raw net.Conn) {
	connection := &Conn{runtime: s.runtime, target: s.target, raw: raw, active: raw}
	if s.runtime.Start == tlsprofile.StartUpgrade {
		// Admitted on arrival, so a level switch also closes a connection that
		// has not yet upgraded or logged in: what it was offered no longer holds.
		connection.target.Admission = s.runtime.Layer.Admit(ctx, s.target.Interface, raw)
	} else {
		// The layer stores the handshake record, whatever the outcome, and
		// closes the connection when the handshake does not complete.
		secured, err := s.runtime.Layer.Accept(ctx, raw, s.target)
		if err != nil {
			return
		}
		connection.active, connection.encrypted = secured, true
	}
	defer connection.finish(ctx)
	_ = s.handler.ServeConnection(ctx, connection)
}

// Close stops the emulator and ends its connections.
func (s *Server) Close() error {
	s.cancel()
	err := s.listener.Close()
	s.mu.Lock()
	for connection := range s.open {
		_ = connection.Close()
	}
	s.mu.Unlock()
	s.wait.Wait()
	return err
}
