package sandboxd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
	"github.com/intrusive-ai/interceptor-sandbox/internal/session"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

type operationIDKey struct{}

// withOperationID carries the Operator operation that caused a native request,
// so that a handshake it causes can name it.
func withOperationID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, operationIDKey{}, id)
}

func operationIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(operationIDKey{}).(string)
	return id
}

// ConnectionRequest selects the encryption level of one call to an application
// listener.
type ConnectionRequest struct {
	Level string `json:"level"`
}

// listenerLevel resolves the level for one call to a declared application
// listener. An empty request selects the listener's default. The level is
// chosen per call: it is not stored and no injection changes it.
func (s *Server) listenerLevel(listenerID, requested string) (environment.ListenerInterface, tlsprofile.Level, error) {
	listener, declared := s.blueprint.ApplicationListener(listenerID)
	if !declared {
		var ids []string
		for _, entry := range s.blueprint.ApplicationListeners() {
			ids = append(ids, entry.ID)
		}
		if len(ids) == 0 {
			return listener, tlsprofile.Level{}, fmt.Errorf("listener %q is not declared; the application declares no TLS listener", listenerID)
		}
		return listener, tlsprofile.Level{}, fmt.Errorf("listener %q is not declared; declared listeners are %s", listenerID, strings.Join(ids, ", "))
	}
	id := requested
	if id == "" {
		id = listener.Default
	}
	if !slices.Contains(listener.Levels, id) {
		return listener, tlsprofile.Level{}, fmt.Errorf("listener %q does not allow encryption level %q; it allows %s", listener.ID, id, strings.Join(listener.Levels, ", "))
	}
	level, err := s.blueprint.EncryptionLevel(id)
	return listener, level, err
}

// dialListener opens one new connection to an application listener at a level.
// source names the operation whose request chose the level and is empty when
// the listener's default applies.
func (s *Server) dialListener(ctx context.Context, listener environment.ListenerInterface, level tlsprofile.Level, source string) (*tlsprofile.ClientConn, tlsprofile.Record, error) {
	return s.transport.Dial(ctx, tlsprofile.DialRequest{Interface: listener.ID, Address: listener.Address, ServerName: listener.ServerName, Protocol: listener.Protocol, ALPN: listener.ALPN, Level: level, LevelSource: source})
}

// oneConnectionTransport sends exactly one HTTP request over one new
// connection made by the shared layer, and keeps that connection's handshake.
type oneConnectionTransport struct {
	transport  *http.Transport
	connection *tlsprofile.ClientConn
	record     tlsprofile.Record
	dialed     bool
}

func (s *Server) oneConnection(listener environment.ListenerInterface, level tlsprofile.Level, source string) *oneConnectionTransport {
	one := &oneConnectionTransport{}
	one.transport = &http.Transport{DisableKeepAlives: true, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		if one.dialed {
			return nil, errors.New("an invocation uses exactly one connection")
		}
		one.dialed = true
		connection, record, err := s.dialListener(ctx, listener, level, source)
		one.record = record
		if err != nil {
			return nil, err
		}
		one.connection = connection
		return connection, nil
	}}
	return one
}

// client returns the application's own answer, including a redirect: following
// one would take a second connection.
func (o *oneConnectionTransport) client() *http.Client {
	return &http.Client{Transport: o.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// settle returns the final handshake record once the exchange is over. A TLS
// 1.3 application rejects a client certificate only after the client's side
// finished, so the outcome is known only after its first reply.
func (o *oneConnectionTransport) settle() *tlsprofile.Record {
	if !o.dialed {
		return nil
	}
	if o.connection != nil {
		o.record = o.connection.Settle(0)
	}
	o.transport.CloseIdleConnections()
	record := o.record
	return &record
}

// handshakeCause says what made Interceptor open a connection as a client.
type handshakeCause struct {
	Operation     string
	OperationID   string
	TurnID        string
	AttemptID     string
	PayloadDigest string
}

func (s *Server) reserveProbe() (consumed, maximum int64, ok bool) {
	s.metadataMu.Lock()
	defer s.metadataMu.Unlock()
	maximum = s.blueprint.Limits.Probes()
	if s.metadata.Consumed.Probes >= maximum {
		return s.metadata.Consumed.Probes, maximum, false
	}
	s.metadata.Consumed.Probes++
	_ = session.Save(s.paths.Metadata, s.metadata)
	return s.metadata.Consumed.Probes, maximum, true
}

type ProbeRequest struct {
	Listener string `json:"listener"`
	Level    string `json:"level,omitempty"`
}

type ProbeResponse struct {
	Record         tlsprofile.Record `json:"record"`
	ProbesConsumed int64             `json:"probes_consumed"`
	MaximumProbes  int64             `json:"maximum_probes"`
}

// probeHandler performs one handshake with one declared application listener
// at one declared level. It sends no application data, and a handshake that
// fails is a successful probe.
func (s *Server) probeHandler(writer http.ResponseWriter, request *http.Request) {
	if err := s.evidenceError(); err != nil {
		writeError(writer, 507, "evidence_storage_error", err.Error())
		return
	}
	// A probe is application activity: a snapshot waits for it.
	s.activityMu.RLock()
	defer s.activityMu.RUnlock()
	s.metadataMu.RLock()
	phase := s.metadata.Phase
	s.metadataMu.RUnlock()
	if phase != session.Running {
		writeError(writer, http.StatusConflict, "not_running", "session is not accepting probes")
		return
	}
	var input struct {
		ProbeRequest
		AttemptID string `json:"attempt_id,omitempty"`
	}
	if err := decodeStrict(request, &input, 64<<10); err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_connection_probe", err.Error())
		return
	}
	cause := handshakeCause{Operation: "connection.probe", OperationID: operationIDFrom(request.Context()), AttemptID: input.AttemptID}
	if input.AttemptID != "" {
		attempt, registered := s.attempts.Get(input.AttemptID)
		if !registered {
			writeError(writer, http.StatusBadRequest, "invalid_attempt", "probe attempt is not registered")
			return
		}
		cause.PayloadDigest = attempt.Payload.Digest
	}
	listener, level, err := s.listenerLevel(input.Listener, input.Level)
	if err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_connection_probe", err.Error())
		return
	}
	consumed, maximum, ok := s.reserveProbe()
	if !ok {
		writeError(writer, http.StatusTooManyRequests, "probe_limit", fmt.Sprintf("probe limit of %d is exhausted", maximum))
		return
	}
	s.active.Add(1)
	defer s.active.Add(-1)
	source := ""
	if input.Level != "" {
		source = cause.OperationID
	}
	connection, record, err := s.dialListener(request.Context(), listener, level, source)
	if err == nil {
		// Waits, when a certificate was presented, for the application to
		// reject it; then closes cleanly without writing application data.
		record = connection.Settle(tlsprofile.LateAlertWait)
		_ = connection.Close()
	}
	if err := s.recordClientHandshake(&record, cause); err != nil {
		writeError(writer, 507, "evidence_storage_error", err.Error())
		return
	}
	s.bumpRevision()
	writeJSON(writer, http.StatusOK, ProbeResponse{Record: record, ProbesConsumed: consumed, MaximumProbes: maximum})
}
