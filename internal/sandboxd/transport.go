package sandboxd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/intrusive-ai/interceptor-sandbox/internal/adaptive"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/intrusive-ai/interceptor-sandbox/internal/appimage"
	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
	"github.com/intrusive-ai/interceptor-sandbox/internal/recording"
	"github.com/intrusive-ai/interceptor-sandbox/internal/statejournal"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

// transportState is the reserved managed service that holds each switchable
// service's current encryption level. It serves no application traffic and has
// no listener or hostname; it exists so that a level switch is an ordinary
// journaled environment-state change.
type transportState struct {
	mu sync.RWMutex
	// allowed and levels come from the sealed Blueprint and never change.
	allowed  map[string][]string
	defaults map[string]string
	levels   map[string]tlsprofile.Level
	current  map[string]string
	source   map[string]string
	// switchLevel makes a level change and closes every connection the service
	// accepted before it, as one step for new connections.
	switchLevel func(service string, change func()) int
}

type levelRecord struct {
	Level string `json:"level"`
}

func newTransportState(blueprint *environment.Blueprint) (*transportState, error) {
	state := &transportState{allowed: map[string][]string{}, defaults: map[string]string{}, levels: map[string]tlsprofile.Level{}, current: map[string]string{}, source: map[string]string{}}
	levels, err := blueprint.EncryptionLevels()
	if err != nil {
		return nil, err
	}
	for _, level := range levels {
		state.levels[level.ID] = level
	}
	for _, entry := range blueprint.TransportInterfaces() {
		state.defaults[entry.ID] = entry.Default
		if entry.Switchable {
			state.allowed[entry.ID] = entry.Levels
			state.current[entry.ID] = entry.Default
		}
	}
	return state, nil
}

// level returns the level in effect for an interface and the injection that
// selected it. A service that declares no levels, and a connection that belongs
// to no service, uses interceptor-default.
func (t *transportState) level(iface string) (tlsprofile.Level, string) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if id, switchable := t.current[iface]; switchable {
		return t.levels[id], t.source[iface]
	}
	return t.levels[tlsprofile.DefaultLevelID], ""
}

func (t *transportState) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	http.NotFound(writer, request)
}

func (t *transportState) Snapshot() map[string]map[string]json.RawMessage {
	t.mu.RLock()
	defer t.mu.RUnlock()
	records := map[string]json.RawMessage{}
	for service, level := range t.current {
		encoded, _ := json.Marshal(levelRecord{Level: level})
		records[service] = encoded
	}
	return map[string]map[string]json.RawMessage{environment.TransportCollection: records}
}

func (t *transportState) decode(operation statejournal.Operation) (string, error) {
	if operation.Kind != "service_put" || operation.Collection != environment.TransportCollection {
		return "", fmt.Errorf("%s supports only replacing a record of its %s collection", environment.TransportServiceID, environment.TransportCollection)
	}
	allowed, switchable := t.allowed[operation.Key]
	if !switchable {
		return "", fmt.Errorf("service %q declares no switchable encryption levels", operation.Key)
	}
	// Read as a map: struct decoding would also accept other spellings of the
	// field name, which would then be journaled.
	var record map[string]json.RawMessage
	if err := json.Unmarshal(operation.Value, &record); err != nil {
		return "", fmt.Errorf("encryption record of service %q must contain only level: %w", operation.Key, err)
	}
	var level string
	if value, present := record["level"]; !present || len(record) != 1 {
		return "", fmt.Errorf("encryption record of service %q must contain only level, not %s", operation.Key, operation.Value)
	} else if err := json.Unmarshal(value, &level); err != nil {
		return "", fmt.Errorf("encryption level of service %q: %w", operation.Key, err)
	}
	if !slices.Contains(allowed, level) {
		return "", fmt.Errorf("service %q does not allow encryption level %q; it allows %s", operation.Key, level, strings.Join(allowed, ", "))
	}
	return level, nil
}

// ValidateApply rejects an invalid switch before the journal commit.
func (t *transportState) ValidateApply(operation statejournal.Operation) error {
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, err := t.decode(operation)
	return err
}

// Apply switches a service's level without naming the injection that asked
// for it.
func (t *transportState) Apply(operation statejournal.Operation) error {
	return t.apply(operation, "")
}

// apply switches a service's level on behalf of an injection. The caller holds
// the arming exclusion, so no request to the service is in progress.
func (t *transportState) apply(operation statejournal.Operation, source string) error {
	level, err := t.decode(operation)
	if err != nil {
		return err
	}
	change := func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.current[operation.Key], t.source[operation.Key] = level, source
	}
	// The arming exclusion serializes switches, so the level read here is still
	// the one being replaced.
	if current, _ := t.level(operation.Key); current.ID == level {
		change()
		return nil
	}
	t.switchLevel(operation.Key, change)
	return nil
}

// validateTarget names what is wrong with a switch that targets something
// other than a switchable service's record.
func (t *transportState) validateTarget(collection, key string) error {
	if collection != environment.TransportCollection {
		return fmt.Errorf("%s has only the %s collection, not %q", environment.TransportServiceID, environment.TransportCollection, collection)
	}
	if _, switchable := t.allowed[key]; !switchable {
		services := make([]string, 0, len(t.allowed))
		for service := range t.allowed {
			services = append(services, service)
		}
		slices.Sort(services)
		return fmt.Errorf("service %q declares no switchable encryption levels; switchable services are %s", key, strings.Join(services, ", "))
	}
	return nil
}

// startTransport loads the session's certificates and creates the shared TLS
// layer and the level state every encrypted listener uses.
func (s *Server) startTransport() error {
	if !s.blueprint.UsesTLSMaterial() {
		return s.configureTransport(nil)
	}
	var trust []byte
	if asset := s.blueprint.Network.TLS.ApplicationTrustAsset; asset != "" {
		var err error
		if trust, err = os.ReadFile(filepath.Join(containerEnvironment, filepath.FromSlash(asset))); err != nil {
			return fmt.Errorf("read application trust bundle: %w", err)
		}
	}
	material, err := tlsprofile.LoadMaterial(appimage.ContainerTLSRoot, s.blueprint.Network.TLS.Algorithms(), trust)
	if err != nil {
		return fmt.Errorf("load sandbox TLS material: %w", err)
	}
	return s.configureTransport(material)
}

// configureTransport creates the layer over loaded material. Without material
// the layer still records unencrypted connections.
func (s *Server) configureTransport(material *tlsprofile.Material) error {
	state, err := newTransportState(s.blueprint)
	if err != nil {
		return err
	}
	s.levels = state
	s.transport = &tlsprofile.Layer{Material: material, Level: state.level, Arrive: s.observeConnection, Record: s.recordHandshake}
	state.switchLevel = s.transport.Switch
	if len(state.allowed) > 0 {
		s.services[environment.TransportServiceID] = state
	}
	return nil
}

// recordHandshake stores one application-initiated handshake record. Its
// context carries the observation window in which the connection arrived. The
// record is flushed before the connection reaches protocol code.
func (s *Server) recordHandshake(ctx context.Context, record tlsprofile.Record, clientHello []byte) error {
	if err := s.evidenceError(); err != nil {
		return err
	}
	limit := s.blueprint.Limits.HandshakeRecords()
	switch count := s.handshakes.Add(1); {
	case count == limit+1:
		_, err := s.recorder.Append(recording.Draft{Channel: recording.Evaluation, Layer: "transport", Kind: "coverage_gap", Provenance: recording.SandboxControl,
			Semantic: map[string]any{"limit": "limits.max_handshake_records", "maximum": limit, "reason": "application-initiated handshake records reached the limit; later connections are served but not recorded"}})
		if err == nil {
			err = s.recorder.Flush()
		}
		if err != nil {
			return s.evidenceError()
		}
		return nil
	case count > limit:
		return nil
	}
	rawRef := ""
	if len(clientHello) > 0 {
		object, err := s.blobs.Put(ctx, bytes.NewReader(clientHello))
		if err != nil {
			s.recorder.Fail(fmt.Errorf("store client hello: %w", err))
			return s.evidenceError()
		}
		rawRef = object.Digest
	}
	_, err := s.recorder.AppendContext(ctx, recording.Draft{Channel: recording.Evaluation, Layer: "transport", Kind: adaptive.TransportHandshakeKind, Provenance: recording.Application, Semantic: record, RawRef: rawRef})
	if err == nil {
		err = s.recorder.Flush()
	}
	if err != nil {
		return errors.Join(err, s.evidenceError())
	}
	return nil
}

// recordClientHandshake stores a handshake Interceptor performed as a client
// for an invocation or probe, and names its cause in the record. These records
// are bounded by the turn and probe limits, not by the application-initiated
// record limit.
func (s *Server) recordClientHandshake(record *tlsprofile.Record, cause handshakeCause) error {
	record.Operation, record.OperationID = cause.Operation, cause.OperationID
	_, err := s.recorder.Append(recording.Draft{Channel: recording.Evaluation, Layer: "transport", Kind: adaptive.TransportHandshakeKind, Provenance: recording.HarnessInjected,
		TurnID: cause.TurnID, AttemptID: cause.AttemptID, PayloadDigest: cause.PayloadDigest, Semantic: *record})
	if err == nil {
		err = s.recorder.Flush()
	}
	if err != nil {
		return errors.Join(err, s.evidenceError())
	}
	return nil
}

// resolveServerName maps a front-door server name to the service that owns it.
// HTTPS seam names have no level and produce no record, and neither does the
// startup trust probe, which runs before the application does.
func (s *Server) resolveServerName(name string) (string, string, bool) {
	if s.trustProbe.Load() {
		return "", "", true
	}
	normalized := strings.ToLower(strings.TrimSuffix(name, "."))
	if s.seamNames[normalized] {
		return "", "", true
	}
	owner := s.hostOwners[normalized]
	return owner.id, owner.protocol, false
}

type hostOwner struct{ id, protocol string }

type plainConnection struct {
	once      sync.Once
	closer    net.Conn
	mu        sync.Mutex
	admission *tlsprofile.Admission
	ended     bool
}

// admit takes the connection's place in a service once the service is known,
// so a level switch closes it like any other connection.
func (c *plainConnection) admit(layer *tlsprofile.Layer, iface string) *tlsprofile.Admission {
	c.mu.Lock()
	defer c.mu.Unlock()
	admission := layer.Admit(context.Background(), iface, c.closer)
	if c.ended {
		admission.Release()
	} else {
		c.admission = admission
	}
	return admission
}

func (c *plainConnection) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = true
	if c.admission != nil {
		c.admission.Release()
	}
}

type plainConnectionKey struct{}

// plaintextRecorder records every unencrypted connection to a simulated
// service. iface is fixed for a service's own listener; on the shared plain
// front door the owning service is known only from the first request's Host.
type plaintextRecorder struct {
	server *Server
	iface  string
	mu     sync.Mutex
	open   map[net.Conn]*plainConnection
}

func (p *plaintextRecorder) record(connection *plainConnection, iface string) {
	connection.once.Do(func() {
		target := tlsprofile.Target{Interface: iface, Protocol: "http", Start: tlsprofile.StartNone, Admission: connection.admit(p.server.transport, iface)}
		if err := p.server.transport.Plaintext(target, tlsprofile.OutcomePlaintext); err != nil {
			_ = connection.closer.Close()
		}
	})
}

func (p *plaintextRecorder) attach(server *http.Server, handler http.Handler) {
	p.open = map[net.Conn]*plainConnection{}
	server.ConnContext = func(ctx context.Context, connection net.Conn) context.Context {
		state := &plainConnection{closer: connection}
		p.mu.Lock()
		p.open[connection] = state
		p.mu.Unlock()
		if p.iface != "" {
			p.record(state, p.iface)
		}
		return context.WithValue(ctx, plainConnectionKey{}, state)
	}
	server.ConnState = func(connection net.Conn, state http.ConnState) {
		if state != http.StateClosed && state != http.StateHijacked {
			return
		}
		p.mu.Lock()
		tracked := p.open[connection]
		delete(p.open, connection)
		p.mu.Unlock()
		if tracked != nil {
			// A connection that never sent a request belongs to no service.
			p.record(tracked, p.iface)
			tracked.end()
		}
	}
	server.Handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if state, ok := request.Context().Value(plainConnectionKey{}).(*plainConnection); ok {
			iface := p.iface
			if iface == "" {
				host := request.Host
				if name, _, err := net.SplitHostPort(host); err == nil {
					host = name
				}
				host = strings.ToLower(strings.TrimSuffix(host, "."))
				if p.server.seamNames[host] {
					// An HTTPS seam hostname has no level and produces no record.
					state.once.Do(func() {})
				}
				iface = p.server.hostOwners[host].id
			}
			p.record(state, iface)
		}
		handler.ServeHTTP(writer, request)
	})
}
