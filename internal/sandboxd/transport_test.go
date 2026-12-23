package sandboxd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
	"github.com/intrusive-ai/interceptor-sandbox/internal/injection"
	"github.com/intrusive-ai/interceptor-sandbox/internal/recording"
	"github.com/intrusive-ai/interceptor-sandbox/internal/services"
	"github.com/intrusive-ai/interceptor-sandbox/internal/simnet"
	"github.com/intrusive-ai/interceptor-sandbox/internal/statejournal"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

// transportTestServer serves two simulated HTTPS services through the shared
// front door: "orders" declares switchable levels, "plain" declares none.
func transportTestServer(t *testing.T, limits environment.Limits) (*Server, string, *x509.CertPool) {
	t.Helper()
	s, _ := nativeOperationServer(t)
	limits.MaxBlobBytes = 1 << 20
	s.blueprint.Limits = limits
	s.blueprint.Network.TLS = environment.TLSConfig{Enabled: true, TrustMode: "auto", EncryptionLevels: []tlsprofile.Level{
		{ID: "pq-only", MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: []string{"X25519MLKEM768"}, Certificate: "ecdsa-p256"},
		{ID: "classical", MinVersion: "TLS1.2", MaxVersion: "TLS1.3", KeyExchanges: []string{"x25519"}, Certificate: "ecdsa-p256"},
		{ID: "refuse", Behavior: "refuse"},
	}}
	s.blueprint.Services = []environment.Service{
		{ID: "orders", Kind: "fixture_http", Hostnames: []string{"orders.sandbox.test"}, Encryption: &environment.EncryptionSelection{Default: "pq-only", Levels: []string{"pq-only", "classical", "refuse"}}},
		{ID: "plain", Kind: "fixture_http", Hostnames: []string{"plain.sandbox.test"}},
	}
	s.services, s.hostRoutes, s.hostOwners, s.seamNames = map[string]services.ManagedHandler{}, map[string]http.Handler{}, map[string]hostOwner{}, map[string]bool{}
	files, err := tlsprofile.EphemeralChain("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	material, err := tlsprofile.NewMaterial([]tlsprofile.ChainFiles{files}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.configureTransport(material); err != nil {
		t.Fatal(err)
	}
	for _, service := range s.blueprint.Services {
		id := service.ID
		s.registerHostRoutes(id, service.Hostnames, s.trackActivity(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			_, _ = io.WriteString(writer, id+" "+request.Proto)
		})))
	}
	if err := s.serveTLS("127.0.0.1:0", simnet.NewHostRouter(s.hostRoutes, s.recorder)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, server := range s.servers {
			_ = server.Close()
		}
	})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(files.Root)
	return s, s.listeners[len(s.listeners)-1].Addr().String(), roots
}

// handshakeEvents waits for the expected number of handshake records and
// returns each with the event that carries it. A client can finish its side of
// a handshake before the server has stored the record.
func handshakeEvents(t *testing.T, s *Server, expected int) ([]tlsprofile.Record, []recording.Event) {
	t.Helper()
	var records []tlsprofile.Record
	var matched []recording.Event
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if err := s.recorder.Flush(); err != nil {
			t.Fatal(err)
		}
		events, err := recording.VerifyFile(s.paths.Events)
		if err != nil {
			t.Fatal(err)
		}
		records, matched = nil, nil
		for _, event := range events {
			if event.Kind != "transport_handshake" {
				continue
			}
			var record tlsprofile.Record
			if err := json.Unmarshal(event.Semantic, &record); err != nil {
				t.Fatal(err)
			}
			records = append(records, record)
			matched = append(matched, event)
		}
		if len(records) >= expected || time.Now().After(deadline) {
			break
		}
	}
	if len(records) != expected {
		t.Fatalf("expected %d handshake records, got %d: %#v", expected, len(records), records)
	}
	return records, matched
}

func switchLevel(t *testing.T, s *Server, id, service, level string) *httptest.ResponseRecorder {
	t.Helper()
	payload, _ := json.Marshal(level)
	body, _ := json.Marshal(map[string]any{"definition": injection.Definition{ID: id, Surface: "environment_state", Mode: "fidelity", Scope: "standing", Enabled: true,
		Selector:  injection.Selector{Service: environment.TransportServiceID, Collection: environment.TransportCollection, Key: service},
		Placement: injection.Placement{Operation: "replace", Pointer: "/level"}, Payload: payload}})
	response := httptest.NewRecorder()
	s.armInjectionHandler(response, httptest.NewRequest(http.MethodPost, "/injections", bytes.NewReader(body)))
	return response
}

func TestFrontDoorRecordsEveryHandshakeAtTheServiceLevel(t *testing.T) {
	s, address, roots := transportTestServer(t, environment.Limits{})
	attempts := 0
	dial := func(serverName string, configure func(*tls.Config)) (*tls.Conn, error) {
		configuration := &tls.Config{RootCAs: roots, ServerName: tlsprofile.EphemeralHostname, NextProtos: []string{"h2", "http/1.1"}}
		// The throwaway certificate names only the engine-check host.
		configuration.InsecureSkipVerify = true
		configuration.ServerName = serverName
		if configure != nil {
			configure(configuration)
		}
		connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, configuration)
		// Each attempt's record is stored before the next attempt starts, so
		// records appear in the order the attempts were made.
		attempts++
		handshakeEvents(t, s, attempts)
		return connection, err
	}
	// The switchable service starts at its declared default, which accepts only
	// the hybrid key exchange.
	connection, err := dial("orders.sandbox.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if connection.ConnectionState().CurveID != tls.X25519MLKEM768 || connection.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatalf("default level was not applied: %#v", connection.ConnectionState())
	}
	if _, err := dial("orders.sandbox.test", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }); err == nil {
		t.Fatal("a classical-only client completed a handshake at the hybrid-only level")
	}
	// A service that declares no levels uses interceptor-default.
	other, err := dial("plain.sandbox.test", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })
	if err != nil {
		t.Fatal(err)
	}
	other.Close()

	records, events := handshakeEvents(t, s, 3)
	completed, failed, fallback := records[0], records[1], records[2]
	if completed.Interface != "orders" || completed.Level != "pq-only" || completed.Outcome != tlsprofile.OutcomeCompleted || completed.Negotiated.KeyExchange != "X25519MLKEM768" || completed.Protocol != "https" || completed.LevelSource != "" {
		t.Fatalf("unexpected completed record: %#v", completed)
	}
	if failed.Outcome != tlsprofile.OutcomeFailed || failed.Failure == nil || failed.Failure.Category != tlsprofile.CategoryNegotiation {
		t.Fatalf("unexpected failed record: %#v", failed)
	}
	if fallback.Interface != "plain" || fallback.Level != tlsprofile.DefaultLevelID || fallback.Outcome != tlsprofile.OutcomeCompleted {
		t.Fatalf("unexpected default-level record: %#v", fallback)
	}
	// The raw client hello is kept beside the record, and the event is
	// attributed like any other service ingress.
	event := events[0]
	if event.Channel != recording.Evaluation || event.Layer != "transport" || event.Provenance != recording.Application || event.RawRef == "" {
		t.Fatalf("unexpected handshake event: %#v", event)
	}
	reader, _, err := s.blobs.Open(event.RawRef)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(reader)
	reader.Close()
	if len(raw) < 5 || raw[0] != 22 {
		t.Fatalf("raw reference is not a client hello record: % x", raw[:min(len(raw), 8)])
	}

	// Switching the level closes the service's open connection, and only that
	// service's, before the switch is acknowledged.
	if response := switchLevel(t, s, "to-classical", "orders", "classical"); response.Code != http.StatusCreated {
		t.Fatalf("switch was rejected: %d %s", response.Code, response.Body)
	}
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	// Drain what the server sent before the switch, then expect the close.
	if _, err := io.Copy(io.Discard, connection); err != nil && strings.Contains(err.Error(), "timeout") {
		t.Fatalf("the open connection survived a level switch: %v", err)
	}
	downgraded, err := dial("orders.sandbox.test", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })
	if err != nil {
		t.Fatalf("classical client failed at the classical level: %v", err)
	}
	downgraded.Close()
	if _, err := dial("orders.sandbox.test", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} }); err == nil {
		t.Fatal("a hybrid-only client completed a handshake at the classical level")
	}
	if response := switchLevel(t, s, "to-refuse", "orders", "refuse"); response.Code != http.StatusCreated {
		t.Fatalf("switch was rejected: %d %s", response.Code, response.Body)
	}
	if _, err := dial("orders.sandbox.test", nil); err == nil {
		t.Fatal("a refusing level completed a handshake")
	}
	records, _ = handshakeEvents(t, s, 6)
	last := records[len(records)-1]
	if last.Outcome != tlsprofile.OutcomeRefusedByLevel || last.Level != "refuse" || last.LevelSource != "to-refuse" {
		t.Fatalf("unexpected refused record: %#v", last)
	}
	if switched := records[3]; switched.Level != "classical" || switched.LevelSource != "to-classical" || switched.Outcome != tlsprofile.OutcomeCompleted {
		t.Fatalf("unexpected record after the switch: %#v", switched)
	}

	// A level the Blueprint does not allow for the service is rejected with the
	// service, the value and the allowed levels, and changes nothing.
	for name, attempt := range map[string]struct{ service, level, expected string }{
		"undeclared level":       {"orders", "interceptor-default", `service "orders" does not allow encryption level "interceptor-default"; it allows pq-only, classical, refuse`},
		"service without levels": {"plain", "classical", `service "plain" declares no switchable encryption levels; switchable services are orders`},
	} {
		response := switchLevel(t, s, "invalid", attempt.service, attempt.level)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "invalid_injection") || !strings.Contains(response.Body.String(), strings.ReplaceAll(attempt.expected, `"`, `\"`)) {
			t.Fatalf("%s: unexpected response %d %s", name, response.Code, response.Body)
		}
	}
	if level, source := s.levels.level("orders"); level.ID != "refuse" || source != "to-refuse" {
		t.Fatalf("a rejected switch changed the level to %s (%s)", level.ID, source)
	}

	// A restored session replays the journal and resumes at the switched level
	// with the same source.
	restored := &Server{blueprint: s.blueprint, paths: s.paths, services: map[string]services.ManagedHandler{}, injections: injection.NewManager(nil, nil)}
	if err := restored.configureTransport(nil); err != nil {
		t.Fatal(err)
	}
	if err := restored.replayManagedState(); err != nil {
		t.Fatal(err)
	}
	if level, source := restored.levels.level("orders"); level.ID != "refuse" || source != "to-refuse" {
		t.Fatalf("replay resumed at %s (%s)", level.ID, source)
	}
	if snapshot := string(restored.levels.Snapshot()[environment.TransportCollection]["orders"]); snapshot != `{"level":"refuse"}` {
		t.Fatalf("unexpected level state: %s", snapshot)
	}
}

func TestHandshakeRecordLimitProducesOneCoverageGap(t *testing.T) {
	s, address, _ := transportTestServer(t, environment.Limits{MaxHandshakeRecords: 2})
	for range 5 {
		connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, &tls.Config{InsecureSkipVerify: true, ServerName: "plain.sandbox.test"})
		if err != nil {
			t.Fatalf("a connection past the record limit was not served: %v", err)
		}
		connection.Close()
	}
	handshakeEvents(t, s, 2)
	time.Sleep(200 * time.Millisecond)
	if err := s.recorder.Flush(); err != nil {
		t.Fatal(err)
	}
	events, err := recording.VerifyFile(s.paths.Events)
	if err != nil {
		t.Fatal(err)
	}
	gaps := 0
	for _, event := range events {
		if event.Kind == "coverage_gap" && event.Layer == "transport" {
			gaps++
		}
	}
	if handshakeEvents(t, s, 2); gaps != 1 {
		t.Fatalf("expected one coverage gap, got %d", gaps)
	}
}

func TestPlainListenersRecordPlaintextConnections(t *testing.T) {
	s, address, _ := transportTestServer(t, environment.Limits{})
	// Something other than a client hello on the HTTPS front door is refused.
	raw, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = raw.Write([]byte("GET / HTTP/1.1\r\nHost: orders.sandbox.test\r\n\r\n"))
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadAll(raw)
	raw.Close()

	router := simnet.NewHostRouter(s.hostRoutes, s.recorder)
	if err := s.serveTCP("127.0.0.1:0", router, frontDoor); err != nil {
		t.Fatal(err)
	}
	plain := s.listeners[len(s.listeners)-1].Addr().String()
	if err := s.serveTCP("127.0.0.1:0", s.hostRoutes["plain.sandbox.test"], "plain"); err != nil {
		t.Fatal(err)
	}
	direct := s.listeners[len(s.listeners)-1].Addr().String()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for _, target := range []struct{ address, host string }{{plain, "orders.sandbox.test"}, {plain, "orders.sandbox.test"}, {direct, "127.0.0.1"}} {
		request, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+target.address+"/", nil)
		request.Host = target.host
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
	}
	records, _ := handshakeEvents(t, s, 4)
	if records[0].Outcome != tlsprofile.OutcomePlaintextRejected || records[0].Offered != nil {
		t.Fatalf("unexpected record for plaintext on the HTTPS front door: %#v", records[0])
	}
	for index, expected := range []string{"orders", "orders", "plain"} {
		record := records[index+1]
		if record.Outcome != tlsprofile.OutcomePlaintext || record.Interface != expected || record.Protocol != "http" || record.EncryptionStart != tlsprofile.StartNone || record.Negotiated != nil {
			t.Fatalf("unexpected plaintext record %d: %#v", index, record)
		}
	}
}

// An emulator started by the sandbox takes its level from the same state as the
// HTTPS services: a switch closes its open connections and the next connection
// is recorded at the new level with the injection that selected it.
func TestEmulatorFollowsLevelSwitches(t *testing.T) {
	s, _, roots := transportTestServer(t, environment.Limits{})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	service := environment.Service{ID: "raw", Kind: "tls_endpoint", Listen: address, Hostnames: []string{"raw.sandbox.test"}, Encryption: &environment.EncryptionSelection{Default: "pq-only", Levels: []string{"pq-only", "classical", "refuse"}}}
	s.blueprint.Services = append(s.blueprint.Services, service)
	state, err := newTransportState(s.blueprint)
	if err != nil {
		t.Fatal(err)
	}
	// The service joins before any connection exists; nothing reads the state yet.
	s.levels.allowed, s.levels.defaults, s.levels.levels, s.levels.current = state.allowed, state.defaults, state.levels, state.current
	if err := s.startEmulator(service); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, emulator := range s.emulators {
			_ = emulator.Close()
		}
	})
	dial := func() (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, &tls.Config{RootCAs: roots, InsecureSkipVerify: true, ServerName: "raw.sandbox.test"})
	}
	first, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	handshakeEvents(t, s, 1)
	if response := switchLevel(t, s, "to-classical", "raw", "classical"); response.Code != http.StatusCreated {
		t.Fatalf("switch failed: %d %s", response.Code, response.Body)
	}
	_ = first.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := first.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the switch left the emulator's open connection in place: %v", err)
	}
	second, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	handshakeEvents(t, s, 2)
	second.Close()
	if response := switchLevel(t, s, "to-refuse", "raw", "refuse"); response.Code != http.StatusCreated {
		t.Fatalf("switch failed: %d %s", response.Code, response.Body)
	}
	if third, err := dial(); err == nil {
		third.Close()
		t.Fatal("a handshake completed at a level that refuses connections")
	}
	records, _ := handshakeEvents(t, s, 3)
	for index, expected := range []struct{ level, source, outcome, exchange string }{
		{"pq-only", "", tlsprofile.OutcomeCompleted, "X25519MLKEM768"},
		{"classical", "to-classical", tlsprofile.OutcomeCompleted, "x25519"},
		{"refuse", "to-refuse", tlsprofile.OutcomeRefusedByLevel, ""},
	} {
		record := records[index]
		if record.Interface != "raw" || record.Protocol != "tls" || record.EncryptionStart != tlsprofile.StartDirect || record.Level != expected.level || record.LevelSource != expected.source || record.Outcome != expected.outcome {
			t.Fatalf("unexpected record %d: %#v", index, record)
		}
		if expected.exchange != "" && (record.Negotiated == nil || record.Negotiated.KeyExchange != expected.exchange) {
			t.Fatalf("record %d did not negotiate %s: %#v", index, expected.exchange, record.Negotiated)
		}
	}
	// The other services' levels did not move.
	if level, _ := s.levels.level("orders"); level.ID != "pq-only" {
		t.Fatalf("a switch of one service changed another: %s", level.ID)
	}
}

// A service reached without encryption is switched like any other: its open
// connections end, so its next use is recorded at the new level.
func TestLevelSwitchClosesPlainConnections(t *testing.T) {
	s, _, _ := transportTestServer(t, environment.Limits{})
	if err := s.serveTCP("127.0.0.1:0", simnet.NewHostRouter(s.hostRoutes, s.recorder), frontDoor); err != nil {
		t.Fatal(err)
	}
	address := s.listeners[len(s.listeners)-1].Addr().String()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	get := func(host string) {
		t.Helper()
		request, _ := http.NewRequest(http.MethodGet, "http://"+address+"/", nil)
		request.Host = host
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	get("orders.sandbox.test")
	get("orders.sandbox.test")
	handshakeEvents(t, s, 1)
	if s.transport.OpenConnections("orders") != 1 {
		t.Fatal("a plain connection is not tracked")
	}
	if response := switchLevel(t, s, "to-classical", "orders", "classical"); response.Code != http.StatusCreated {
		t.Fatalf("switch failed: %d %s", response.Code, response.Body)
	}
	if s.transport.OpenConnections("orders") != 0 {
		t.Fatal("a plain connection survived the switch")
	}
	get("orders.sandbox.test")
	records, _ := handshakeEvents(t, s, 2)
	if records[1].Level != "classical" || records[1].LevelSource != "to-classical" || records[1].Outcome != tlsprofile.OutcomePlaintext {
		t.Fatalf("unexpected record: %#v", records[1])
	}
	// Switching to the level already in effect closes nothing.
	if response := switchLevel(t, s, "again", "orders", "classical"); response.Code != http.StatusCreated || s.transport.OpenConnections("orders") != 1 {
		t.Fatalf("a switch to the current level closed connections: %d %s", response.Code, response.Body)
	}
}

// The startup trust probe asks only whether the application trusts the sandbox
// root: it succeeds whatever level the service starts at and leaves no record.
func TestTrustProbeIgnoresTheServiceLevelAndIsNotRecorded(t *testing.T) {
	s, address, roots := transportTestServer(t, environment.Limits{})
	if response := switchLevel(t, s, "to-refuse", "orders", "refuse"); response.Code != http.StatusCreated {
		t.Fatalf("switch failed: %d %s", response.Code, response.Body)
	}
	dial := func() error {
		connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, &tls.Config{RootCAs: roots, InsecureSkipVerify: true, ServerName: "orders.sandbox.test"})
		if err == nil {
			connection.Close()
		}
		return err
	}
	s.trustProbe.Store(true)
	if err := dial(); err != nil {
		t.Fatalf("the trust probe met the service's level: %v", err)
	}
	s.trustProbe.Store(false)
	if err := dial(); err == nil {
		t.Fatal("the service's level no longer applies after the probe")
	}
	if records, _ := handshakeEvents(t, s, 1); records[0].Outcome != tlsprofile.OutcomeRefusedByLevel {
		t.Fatalf("unexpected record: %#v", records[0])
	}
}

func TestEncryptionRecordContainsExactlyLevel(t *testing.T) {
	s, _, _ := transportTestServer(t, environment.Limits{})
	for value, expected := range map[string]string{
		`{"level":"classical"}`:                   "",
		`{"Level":"classical"}`:                   "must contain only level",
		`{"level":"classical","Level":"pq-only"}`: "must contain only level",
		`{"level":"classical","note":"x"}`:        "must contain only level",
		`{}`:                                      "must contain only level",
		`{"level":7}`:                             "encryption level",
		`"classical"`:                             "must contain only level",
		`{"level":"undeclared"}`:                  "it allows pq-only, classical, refuse",
	} {
		err := s.levels.ValidateApply(statejournal.Operation{Kind: "service_put", Collection: environment.TransportCollection, Key: "orders", Value: json.RawMessage(value)})
		if expected == "" && err != nil || expected != "" && (err == nil || !strings.Contains(err.Error(), expected)) {
			t.Errorf("%s: unexpected error %v", value, err)
		}
	}
}

// connect opens one connection served by the layer and returns the client side
// and a channel that is closed when the layer has finished with the handshake.
func connect(t *testing.T, layer *tlsprofile.Layer) (net.Conn, <-chan struct{}) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	raw, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if secured, err := layer.Accept(context.Background(), raw, tlsprofile.Target{Interface: "orders", Protocol: "https"}); err == nil {
			secured.Close()
		}
	}()
	return client, done
}

// The application learns that a handshake failed before the record is stored,
// so an invocation can end first. The record still belongs to it.
func TestHandshakeBelongsToTheInvocationThatOpenedIt(t *testing.T) {
	s, _, roots := transportTestServer(t, environment.Limits{})
	if response := switchLevel(t, s, "to-refuse", "orders", "refuse"); response.Code != http.StatusCreated {
		t.Fatalf("switch failed: %d %s", response.Code, response.Body)
	}
	recording, release := make(chan struct{}), make(chan struct{})
	layer := &tlsprofile.Layer{Material: s.transport.Material, Level: s.transport.Level, Arrive: s.observeConnection, Record: func(ctx context.Context, record tlsprofile.Record, hello []byte) error {
		close(recording)
		<-release
		return s.recordHandshake(ctx, record, hello)
	}}
	end, err := s.beginInvocation(t.Context(), applicationInvocation{TurnID: "turn-1", AttemptID: "attempt-1"})
	if err != nil {
		t.Fatal(err)
	}
	client, done := connect(t, layer)
	if err := tls.Client(client, &tls.Config{RootCAs: roots, ServerName: "orders.sandbox.test"}).Handshake(); err == nil {
		t.Fatal("a handshake completed at a level that refuses connections")
	}
	<-recording
	end()
	next, err := s.beginInvocation(t.Context(), applicationInvocation{TurnID: "turn-2"})
	if err != nil {
		t.Fatal(err)
	}
	defer next()
	if !s.pendingEvidence("turn-1") || s.pendingEvidence("turn-2") {
		t.Fatal("the connection is not awaited by the invocation that opened it")
	}
	time.AfterFunc(20*time.Millisecond, func() { close(release) })
	if s.evidencePartial("turn-1") {
		t.Fatal("the invocation did not wait for its handshake record")
	}
	<-done
	records, events := handshakeEvents(t, s, 1)
	if records[0].Outcome != tlsprofile.OutcomeRefusedByLevel || events[0].TurnID != "turn-1" || events[0].Attribution.ObservedAttemptID != "attempt-1" {
		t.Fatalf("the record is not attributed to the invocation: %#v %#v", records[0], events[0])
	}
}

// An application that stalls in a handshake is an observation, not a failure
// to store evidence.
func TestStalledHandshakeIsRecorded(t *testing.T) {
	s, _, _ := transportTestServer(t, environment.Limits{})
	hellos := make(chan []byte, 1)
	layer := &tlsprofile.Layer{Material: s.transport.Material, Level: s.transport.Level, Arrive: s.observeConnection, Timeout: 200 * time.Millisecond, Record: func(ctx context.Context, record tlsprofile.Record, hello []byte) error {
		hellos <- hello
		return s.recordHandshake(ctx, record, hello)
	}}
	client, done := connect(t, layer)
	// The hello is sent and the server's answer is never read or answered.
	near, far := net.Pipe()
	go func() { _ = tls.Client(near, &tls.Config{ServerName: "orders.sandbox.test"}).Handshake() }()
	hello := make([]byte, 16<<10)
	n, err := far.Read(hello)
	if err != nil {
		t.Fatal(err)
	}
	far.Close()
	if _, err := client.Write(hello[:n]); err != nil {
		t.Fatal(err)
	}
	<-done
	if len(<-hellos) == 0 {
		t.Fatal("the client hello was not retained")
	}
	if err := s.evidenceError(); err != nil {
		t.Fatalf("a stalled handshake failed the evidence store: %v", err)
	}
	records, _ := handshakeEvents(t, s, 1)
	if records[0].Outcome != tlsprofile.OutcomeFailed || records[0].Offered == nil {
		t.Fatalf("unexpected record: %#v", records[0])
	}
}

// A service that declares no levels treats every client as the previous
// release did, whose front door used this configuration.
func TestUndeclaredServiceKeepsThePreviousHandshake(t *testing.T) {
	_, address, roots := transportTestServer(t, environment.Limits{})
	files, err := tlsprofile.EphemeralChain("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair(files.Server, files.ServerKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	previous := &http.Server{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}, ErrorLog: log.New(io.Discard, "", 0)}
	go previous.ServeTLS(listener, "", "")
	t.Cleanup(func() { previous.Close() })
	var suites []uint16
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		suites = append(suites, suite.ID)
	}
	clients := map[string]*tls.Config{
		"defaults":          {},
		"HTTP/1.1 only":     {NextProtos: []string{"http/1.1"}},
		"HTTP/2":            {NextProtos: []string{"h2", "http/1.1"}},
		"no common ALPN":    {NextProtos: []string{"unknown"}},
		"classical":         {CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
		"P-521 only":        {CurvePreferences: []tls.CurveID{tls.CurveP521}},
		"SecP384r1 hybrid":  {CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}},
		"TLS 1.1":           {MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11},
		"TLS 1.2, any":      {MaxVersion: tls.VersionTLS12, CipherSuites: suites},
		"TLS 1.2, RSA only": {MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}},
	}
	for _, suite := range suites {
		clients["TLS 1.2, "+tls.CipherSuiteName(suite)] = &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{suite}}
	}
	handshake := func(address string, client *tls.Config) string {
		client = client.Clone()
		client.RootCAs, client.ServerName, client.InsecureSkipVerify = roots, "plain.sandbox.test", true
		connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, client)
		if err != nil {
			return err.Error()
		}
		defer connection.Close()
		state := connection.ConnectionState()
		return fmt.Sprintf("%s %s %s %q", tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), state.CurveID, state.NegotiatedProtocol)
	}
	completed := 0
	for name, client := range clients {
		before, now := handshake(listener.Addr().String(), client), handshake(address, client)
		if before != now {
			t.Errorf("%s: the previous release gave %s, this one gives %s", name, before, now)
		}
		if strings.HasPrefix(now, "TLS ") {
			completed++
		}
	}
	if completed < 10 {
		t.Fatalf("only %d of %d clients completed a handshake, so the comparison shows little", completed, len(clients))
	}
}
