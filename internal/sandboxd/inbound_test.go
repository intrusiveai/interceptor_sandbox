package sandboxd

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/adaptive"
	"github.com/intrusive-ai/interceptor-sandbox/internal/contracttest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/digest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
	"github.com/intrusive-ai/interceptor-sandbox/internal/injection"
	"github.com/intrusive-ai/interceptor-sandbox/internal/recording"
	"github.com/intrusive-ai/interceptor-sandbox/internal/services"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

// inboundApplication is an HTTPS application with a TLS policy of its own.
type inboundApplication struct {
	address     string
	connections atomic.Int32
	requests    atomic.Int32
	lastURI     atomic.Value
	lastHeader  atomic.Value
	redirect    atomic.Bool
}

// startInboundApplication serves an application that accepts only the hybrid
// post-quantum key exchange at TLS 1.3 unless classical is true, and that
// requires a client certificate it will not trust when rejectClients is true.
func startInboundApplication(t *testing.T, classical, rejectClients bool) *inboundApplication {
	t.Helper()
	files, err := tlsprofile.EphemeralChain("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair(files.Server, files.ServerKey)
	if err != nil {
		t.Fatal(err)
	}
	configuration := &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	if classical {
		configuration.MinVersion, configuration.CurvePreferences = tls.VersionTLS12, []tls.CurveID{tls.X25519, tls.CurveP256}
	}
	if rejectClients {
		configuration.ClientAuth, configuration.ClientCAs = tls.RequireAndVerifyClientCert, x509.NewCertPool()
	}
	application := &inboundApplication{}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	application.address = listener.Addr().String()
	server := &http.Server{
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				application.connections.Add(1)
			}
		},
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			application.requests.Add(1)
			application.lastURI.Store(request.RequestURI)
			application.lastHeader.Store(request.Header.Clone())
			writer.Header().Set("X-Request-ID", "request-7")
			if request.URL.Path == "/orders" && application.redirect.Load() {
				http.Redirect(writer, request, "/elsewhere", http.StatusFound)
				return
			}
			writer.Header().Set("X-Internal", "not-declared")
			writer.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(writer, "host="+request.Host)
		}),
	}
	go server.Serve(tls.NewListener(listener, configuration))
	t.Cleanup(func() { _ = server.Close() })
	return application
}

func inboundServer(t *testing.T, application *inboundApplication) (*Server, *adaptive.Gateway, adaptive.AttemptContext) {
	t.Helper()
	s, _ := nativeOperationServer(t)
	s.blueprint.Network.TLS = environment.TLSConfig{Enabled: true, TrustMode: "auto", EncryptionLevels: []tlsprofile.Level{
		{ID: "pq", MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: []string{"X25519MLKEM768"}},
		{ID: "pq-with-certificate", MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: []string{"X25519MLKEM768"}, Certificate: "ecdsa-p256"},
		{ID: "classical-tls13", MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: []string{"x25519", "secp256r1"}},
		{ID: "undeclared-here", MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: []string{"x25519"}},
	}}
	selection := &environment.EncryptionSelection{Default: "pq", Levels: []string{"pq", "pq-with-certificate", "classical-tls13"}}
	s.blueprint.Limits.MaxProbes = 4
	s.blueprint.Application.Interface = environment.ApplicationInterface{Adapter: "http", TurnTimeoutMS: 10000, StartupTimeoutMS: 2000,
		HTTP: &environment.HTTPInterface{Listen: "https://" + application.address, ServerName: tlsprofile.EphemeralHostname, HealthPath: "/healthz", Encryption: selection},
		Operations: []environment.ApplicationOperation{
			{ID: "get-order", Method: "GET", Path: "/orders/{order_id}", Query: true, RequestHeaders: []string{"X-Tenant-ID"}, ResponseHeaders: []string{"x-request-id"}},
			{ID: "list-orders", Method: "GET", Path: "/orders"},
		}}
	s.blueprint.Application.Listeners = []environment.ApplicationListener{{ID: "orders-grpc", Listen: application.address, ServerName: tlsprofile.EphemeralHostname, Protocol: "grpc", Encryption: selection}}
	files, err := tlsprofile.EphemeralChain("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	material, err := tlsprofile.NewMaterial([]tlsprofile.ChainFiles{files}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.services = map[string]services.ManagedHandler{}
	if err := s.configureTransport(material); err != nil {
		t.Fatal(err)
	}
	adapter, err := newHTTPApplicationAdapter(s)
	if err != nil {
		t.Fatal(err)
	}
	s.adapter = adapter
	g := nativeGateway(t, s)
	owner := adaptive.OwnerRequest{Action: "bind", SessionID: s.metadata.ID, CampaignID: "campaign", WorkerInstanceID: "worker"}
	if result := nativeCall(t, g, s, "bind", "session.owner", owner, nil); result.Status != 200 {
		t.Fatalf("bind: %+v", result)
	}
	payload := []byte(`"payload"`)
	descriptor := adaptive.ArtifactDescriptor{Digest: digest.Bytes(payload), SizeBytes: int64(len(payload)), MediaType: "application/json", Canonicalization: "raw"}
	if result := nativeCall(t, g, s, "artifact", "artifact.register", artifactRegistration{Descriptor: descriptor, Content: payload}, nil); result.Status != 201 {
		t.Fatalf("artifact: %+v", result)
	}
	attempt := adaptive.AttemptContext{APIVersion: adaptive.AttemptContextVersion, CampaignID: "campaign", ThreadID: "thread", AttemptID: "attempt", AttemptIndex: 1, Generation: 1, Payload: descriptor, Generator: adaptive.Generator{Kind: "custom-harness"}, FeedbackProfile: "black-box", CreatedAt: time.Now().UTC()}
	if result := nativeCall(t, g, s, "attempt", "attempt.register", attempt, &attempt); result.Status != 201 {
		t.Fatalf("attempt: %+v", result)
	}
	return s, g, attempt
}

// matchesContract checks one request or response body against its schema.
func matchesContract(t *testing.T, schema string, value any) {
	t.Helper()
	raw, ok := value.(json.RawMessage)
	if !ok {
		raw, _ = json.Marshal(value)
	}
	contract, err := contracttest.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := contract.Validate("#/components/schemas/"+schema, raw); err != nil {
		t.Errorf("%s does not match the contract: %v\n%s", schema, err, raw)
	}
}

func invoke(t *testing.T, s *Server, g *adaptive.Gateway, attempt adaptive.AttemptContext, id string, request TurnRequest) (adaptive.GatewayResponse, Turn) {
	t.Helper()
	request.AttemptID, request.PayloadDigest = attempt.AttemptID, attempt.Payload.Digest
	result := nativeCall(t, g, s, id, "application.invoke", request, &attempt)
	var turn Turn
	if result.Status == 200 {
		matchesContract(t, "sandboxd.TurnRequest", request)
		matchesContract(t, "sandboxd.Turn", result.Body)
		if err := json.Unmarshal(result.Body, &turn); err != nil {
			t.Fatalf("turn: %s %v", result.Body, err)
		}
	}
	return result, turn
}

func TestInvocationOverHTTPSAtAChosenLevel(t *testing.T) {
	application := startInboundApplication(t, false, false)
	s, g, attempt := inboundServer(t, application)

	// Readiness uses the default level and leaves no record.
	if err := s.adapter.WaitReady(t.Context()); err != nil {
		t.Fatal(err)
	}
	handshakeEvents(t, s, 0)
	ready := application.connections.Load()

	// The default level, with a request shape: a path parameter that tries to
	// change the route, a raw query, and a declared and an undeclared header.
	result, turn := invoke(t, s, g, attempt, "shaped", TurnRequest{Operation: "get-order", PathParameters: map[string]string{"order_id": "a/b %c/../é"}, Query: "expand=items&x=%2F", Headers: map[string]string{"X-Tenant-ID": "tenant-1", "X-Undeclared": "dropped"}})
	if result.Status != 200 || turn.Status != "complete" || string(turn.Body) != "host="+tlsprofile.EphemeralHostname {
		t.Fatalf("invocation: %+v %+v", result, turn)
	}
	if uri := application.lastURI.Load(); uri != "/orders/a%2Fb%20%25c%2F..%2F%C3%A9?expand=items&x=%2F" {
		t.Fatalf("the application received %v", uri)
	}
	header := application.lastHeader.Load().(http.Header)
	if header.Get("X-Tenant-ID") != "tenant-1" || header.Get("X-Undeclared") != "" {
		t.Fatalf("unexpected forwarded headers: %v", header)
	}
	if turn.Headers["X-Request-Id"] != "request-7" || turn.Headers["X-Internal"] != "" {
		t.Fatalf("unexpected returned headers: %v", turn.Headers)
	}
	if turn.Connection == nil || turn.Connection.Outcome != tlsprofile.OutcomeCompleted || turn.Connection.Level != "pq" || turn.Connection.LevelSource != "" || turn.Connection.Role != tlsprofile.RoleClient ||
		turn.Connection.Interface != environment.InterfaceListenerID || turn.Connection.Negotiated.KeyExchange != "X25519MLKEM768" || turn.Connection.PresentedByApplication == nil || !turn.Connection.PresentedByApplication.Verified {
		t.Fatalf("unexpected connection record: %+v", turn.Connection)
	}

	// A named level the application cannot negotiate: the handshake fails, the
	// application is not invoked, and the turn is still consumed.
	requests := application.requests.Load()
	result, turn = invoke(t, s, g, attempt, "downgrade", TurnRequest{Operation: "list-orders", Connection: &ConnectionRequest{Level: "classical-tls13"}})
	if result.Status != 200 || turn.Status != "error" || turn.Error == "" || application.requests.Load() != requests {
		t.Fatalf("a failed handshake invoked the application: %+v %+v", result, turn)
	}
	if turn.Connection == nil || turn.Connection.Outcome != tlsprofile.OutcomeFailed || turn.Connection.Failure.Category != tlsprofile.CategoryNegotiation || turn.Connection.Failure.Origin != tlsprofile.OriginRemote ||
		turn.Connection.Level != "classical-tls13" || turn.Connection.LevelSource != "downgrade" {
		t.Fatalf("unexpected failed connection record: %+v", turn.Connection)
	}
	if consumed := s.metadata.Consumed.Turns; consumed != 2 {
		t.Fatalf("expected two consumed turns, got %d", consumed)
	}

	// Every invocation used a new connection.
	if _, turn = invoke(t, s, g, attempt, "again", TurnRequest{Operation: "list-orders"}); turn.Status != "complete" {
		t.Fatalf("invocation: %+v", turn)
	}
	if opened := application.connections.Load() - ready; opened != 3 {
		t.Fatalf("three invocations opened %d connections", opened)
	}

	// Rejections happen before a turn is reserved and before any connection.
	for name, request := range map[string]struct {
		turn     TurnRequest
		expected string
	}{
		"level the listener does not declare": {TurnRequest{Operation: "list-orders", Connection: &ConnectionRequest{Level: "undeclared-here"}}, `listener \"interface\" does not allow encryption level \"undeclared-here\"; it allows pq, pq-with-certificate, classical-tls13`},
		"missing path parameter":              {TurnRequest{Operation: "get-order"}, `requires path parameter \"order_id\"`},
		"undeclared path parameter":           {TurnRequest{Operation: "list-orders", PathParameters: map[string]string{"id": "1"}}, `declares no path parameter \"id\"`},
		"dot segment":                         {TurnRequest{Operation: "get-order", PathParameters: map[string]string{"order_id": ".."}}, `may not be \"..\"`},
		"undeclared query":                    {TurnRequest{Operation: "list-orders", Query: "a=1"}, "does not declare query: true"},
		"query with a fragment":               {TurnRequest{Operation: "get-order", PathParameters: map[string]string{"order_id": "1"}, Query: "a=1#x"}, "must not start with '?' or contain '#'"},
		"shape with the method and path form": {TurnRequest{Method: "GET", Path: "/orders", Query: "a=1"}, "require the operation form"},
	} {
		result, _ := invoke(t, s, g, attempt, "rejected-"+strings.ReplaceAll(name, " ", "-"), request.turn)
		if result.Status != 400 || !strings.Contains(string(result.Body), "invalid_turn") || !strings.Contains(string(result.Body), request.expected) {
			t.Fatalf("%s: unexpected response %+v", name, result)
		}
	}
	// The method-and-path form never matches a path template.
	if result, _ := invoke(t, s, g, attempt, "template", TurnRequest{Method: "GET", Path: "/orders/{order_id}"}); result.Status != 400 || !strings.Contains(string(result.Body), "unsupported_route") {
		t.Fatalf("a path template matched literally: %+v", result)
	}
	if consumed, opened := s.metadata.Consumed.Turns, application.connections.Load()-ready; consumed != 3 || opened != 3 {
		t.Fatalf("a rejected invocation consumed a turn or connected: %d turns, %d connections", consumed, opened)
	}

	// Each connection left one client-role record carrying its turn.
	records, events := handshakeEvents(t, s, 3)
	for index, event := range events {
		if event.Provenance != recording.HarnessInjected || event.TurnID == "" || event.AttemptID != attempt.AttemptID || records[index].Role != tlsprofile.RoleClient || !strings.Contains(string(event.Semantic), `"operation":"application.invoke"`) {
			t.Fatalf("unexpected client record event: %+v", event)
		}
	}
	if !strings.Contains(string(events[1].Semantic), `"operation_id":"downgrade"`) {
		t.Fatalf("the record does not name the operation that chose the level: %s", events[1].Semantic)
	}
}

func TestConnectionProbe(t *testing.T) {
	application := startInboundApplication(t, false, false)
	s, g, attempt := inboundServer(t, application)
	probe := func(id string, request ProbeRequest) (adaptive.GatewayResponse, ProbeResponse) {
		t.Helper()
		result := nativeCall(t, g, s, id, "connection.probe", request, &attempt)
		var response ProbeResponse
		if result.Status == 200 {
			matchesContract(t, "sandboxd.ProbeRequest", request)
			matchesContract(t, "sandboxd.ProbeResponse", result.Body)
			if err := json.Unmarshal(result.Body, &response); err != nil {
				t.Fatalf("probe: %s %v", result.Body, err)
			}
		}
		return result, response
	}
	// The default level of a declared listener.
	result, response := probe("default", ProbeRequest{Listener: "orders-grpc"})
	if result.Status != 200 || response.Record.Outcome != tlsprofile.OutcomeCompleted || response.Record.Level != "pq" || response.Record.LevelSource != "" || response.Record.Interface != "orders-grpc" ||
		response.Record.Protocol != "grpc" || response.ProbesConsumed != 1 || response.MaximumProbes != 4 {
		t.Fatalf("unexpected probe: %+v %+v", result, response)
	}
	// A handshake that fails is a successful probe.
	result, response = probe("classical", ProbeRequest{Listener: environment.InterfaceListenerID, Level: "classical-tls13"})
	if result.Status != 200 || response.Record.Outcome != tlsprofile.OutcomeFailed || response.Record.Failure.Category != tlsprofile.CategoryNegotiation || response.Record.LevelSource != "classical" || response.ProbesConsumed != 2 {
		t.Fatalf("unexpected failed probe: %+v %+v", result, response)
	}
	// Rejections name the specific reason and consume nothing.
	for name, attemptProbe := range map[string]struct {
		request  ProbeRequest
		expected string
	}{
		"unknown listener":  {ProbeRequest{Listener: "billing"}, `listener \"billing\" is not declared; declared listeners are interface, orders-grpc`},
		"undeclared level":  {ProbeRequest{Listener: "orders-grpc", Level: "undeclared-here"}, `listener \"orders-grpc\" does not allow encryption level \"undeclared-here\"`},
		"address as target": {ProbeRequest{Listener: application.address}, "is not declared"},
	} {
		result, _ := probe("rejected-"+strings.ReplaceAll(name, " ", "-"), attemptProbe.request)
		if result.Status != 400 || !strings.Contains(string(result.Body), "invalid_connection_probe") || !strings.Contains(string(result.Body), attemptProbe.expected) {
			t.Fatalf("%s: unexpected response %+v", name, result)
		}
	}
	for id, malformed := range map[string]struct {
		body     any
		expected string
	}{
		"address": {map[string]any{"address": "127.0.0.1:1"}, "address"},
		// Only the operation's own binding names an attempt.
		"attempt": {map[string]any{"listener": "orders-grpc", "attempt_id": "someone-else"}, "attempt_id"},
		"missing": {map[string]any{}, "is not declared"},
	} {
		result := nativeCall(t, g, s, "malformed-"+id, "connection.probe", malformed.body, &attempt)
		if result.Status != 400 || !strings.Contains(string(result.Body), "invalid_connection_probe") || !strings.Contains(string(result.Body), malformed.expected) {
			t.Fatalf("malformed probe %s: %d %s", id, result.Status, result.Body)
		}
	}
	if s.metadata.Consumed.Probes != 2 {
		t.Fatalf("rejected probes consumed the limit: %d", s.metadata.Consumed.Probes)
	}
	// A probe is not a turn, sends no application data, and its record remains
	// available through operation.status.
	if application.requests.Load() != 0 || s.metadata.Consumed.Turns != 0 {
		t.Fatalf("probes reached the application or consumed turns: %d requests, %d turns", application.requests.Load(), s.metadata.Consumed.Turns)
	}
	if result := nativeCall(t, g, s, "lookup", "operation.status", operationLookup{OperationID: "classical"}, nil); result.Status != 200 || !strings.Contains(string(result.Body), "classical-tls13") {
		t.Fatalf("the probe result is not retained: %+v", result)
	}
	// The limit, and its consumption surviving a restore through the budget.
	probe("third", ProbeRequest{Listener: "orders-grpc"})
	probe("fourth", ProbeRequest{Listener: "orders-grpc"})
	if result, _ := probe("fifth", ProbeRequest{Listener: "orders-grpc"}); result.Status != 429 || !strings.Contains(string(result.Body), "probe_limit") {
		t.Fatalf("the probe limit was not enforced: %+v", result)
	}
	budget, _ := json.Marshal(s.metadata.Consumed)
	if !strings.Contains(string(budget), `"probes":4`) {
		t.Fatalf("probe consumption is not part of the stored budget: %s", budget)
	}
	records, events := handshakeEvents(t, s, 4)
	for index, event := range events {
		if event.Provenance != recording.HarnessInjected || event.TurnID != "" || event.AttemptID != attempt.AttemptID || records[index].Role != tlsprofile.RoleClient || !strings.Contains(string(event.Semantic), `"operation":"connection.probe"`) {
			t.Fatalf("unexpected probe record event: %+v", event)
		}
	}
}

func TestClientCertificateRejectionIsRecordedForInvocationAndProbe(t *testing.T) {
	application := startInboundApplication(t, false, true)
	s, g, attempt := inboundServer(t, application)
	// TLS 1.3 reports the rejection only after the client's side finished.
	_, turn := invoke(t, s, g, attempt, "invoke", TurnRequest{Operation: "list-orders", Connection: &ConnectionRequest{Level: "pq-with-certificate"}})
	if turn.Status != "error" || turn.Connection == nil || turn.Connection.Outcome != tlsprofile.OutcomeFailed || turn.Connection.Failure.Category != tlsprofile.CategoryCertificate ||
		turn.Connection.Failure.Origin != tlsprofile.OriginRemote || turn.Connection.PresentedByInterceptor != "ecdsa-p256" {
		t.Fatalf("unexpected invocation result: %+v %+v", turn, turn.Connection)
	}
	result := nativeCall(t, g, s, "probe", "connection.probe", ProbeRequest{Listener: environment.InterfaceListenerID, Level: "pq-with-certificate"}, &attempt)
	var response ProbeResponse
	if err := json.Unmarshal(result.Body, &response); err != nil || result.Status != 200 {
		t.Fatalf("probe: %+v %v", result, err)
	}
	if response.Record.Outcome != tlsprofile.OutcomeFailed || response.Record.Failure.Category != tlsprofile.CategoryCertificate || response.Record.Failure.Alert == nil {
		t.Fatalf("unexpected probe record: %+v", response.Record)
	}
	if application.requests.Load() != 0 {
		t.Fatal("the application handled a request from a rejected client")
	}
}

func TestReadinessReportsAnUnverifiableCertificate(t *testing.T) {
	application := startInboundApplication(t, false, false)
	s, _, _ := inboundServer(t, application)
	// The application's certificate does not cover the declared server name.
	s.blueprint.Application.Interface.HTTP.ServerName = "orders.internal.test"
	adapter, err := newHTTPApplicationAdapter(s)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	err = adapter.WaitReady(t.Context())
	if err == nil || !strings.Contains(err.Error(), "orders.internal.test") || !strings.Contains(err.Error(), "x509") {
		t.Fatalf("expected the engine's certificate error, got %v", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("an unverifiable certificate waited for the startup timeout")
	}
	handshakeEvents(t, s, 0)
}

// A redirect is the application's answer: it is returned, not followed over a
// second connection.
func TestRedirectOverHTTPSIsReturned(t *testing.T) {
	application := startInboundApplication(t, false, false)
	application.redirect.Store(true)
	s, g, attempt := inboundServer(t, application)
	result, turn := invoke(t, s, g, attempt, "redirected", TurnRequest{Operation: "list-orders"})
	if result.Status != 200 || turn.Code != http.StatusFound || turn.Connection == nil || turn.Connection.Outcome != tlsprofile.OutcomeCompleted || application.requests.Load() != 1 {
		t.Fatalf("unexpected result: %d %s", result.Status, result.Body)
	}
}

// Without a health path a completed handshake is readiness, and a certificate
// that does not verify still fails at once. Neither leaves a record.
func TestReadinessWithoutAHealthPath(t *testing.T) {
	application := startInboundApplication(t, false, false)
	s, _, _ := inboundServer(t, application)
	s.blueprint.Application.Interface.HTTP.HealthPath = ""
	if err := s.adapter.WaitReady(t.Context()); err != nil {
		t.Fatal(err)
	}
	if application.connections.Load() != 1 || application.requests.Load() != 0 {
		t.Fatalf("readiness made %d connections and %d requests", application.connections.Load(), application.requests.Load())
	}
	s.blueprint.Application.Interface.HTTP.ServerName = "another-name.invalid"
	adapter, err := newHTTPApplicationAdapter(s)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := adapter.WaitReady(t.Context()); err == nil || !strings.Contains(err.Error(), "does not verify") || time.Since(started) > time.Second {
		t.Fatalf("an unverifiable certificate did not fail readiness at once: %v", err)
	}
	handshakeEvents(t, s, 0)
}

// When evidence cannot be stored nothing more is sent to the application.
func TestEvidenceFailureStopsInvocationsAndProbes(t *testing.T) {
	application := startInboundApplication(t, false, false)
	s, g, attempt := inboundServer(t, application)
	s.recorder.Fail(errors.New("event log is full"))
	for operation, body := range map[string]any{
		"connection.probe":   ProbeRequest{Listener: "orders-grpc"},
		"application.invoke": TurnRequest{Operation: "list-orders", AttemptID: attempt.AttemptID, PayloadDigest: attempt.Payload.Digest},
	} {
		if result := nativeCall(t, g, s, "after-failure-"+operation, operation, body, &attempt); result.Status < 400 {
			t.Fatalf("%s was accepted: %d %s", operation, result.Status, result.Body)
		}
	}
	if application.connections.Load() != 0 || s.metadata.Consumed.Probes != 0 {
		t.Fatalf("%d connections reached the application", application.connections.Load())
	}
}

// A model-free environment has no model traffic to inject into.
func TestModelInjectionRequiresAModel(t *testing.T) {
	application := startInboundApplication(t, false, false)
	s, _, _ := inboundServer(t, application)
	definition := injection.Definition{ID: "reply", Surface: "model_tool_result", Mode: "simulation", Scope: "once", Enabled: true, Selector: injection.Selector{ToolName: "lookup", CallOrdinal: "first"}, Placement: injection.Placement{Operation: "append_text", Pointer: "/messages/1/content"}, Payload: json.RawMessage(`" extra"`)}
	if err := injection.Validate(definition); err != nil {
		t.Fatal(err)
	}
	if err := s.validateInjectionTarget(definition); err != nil {
		t.Fatalf("a model environment rejected a model injection: %v", err)
	}
	delete(s.blueprint.Application.Launch.Environment, environment.ModelEndpointVariable)
	if err := s.validateInjectionTarget(definition); err == nil || !strings.Contains(err.Error(), "model endpoint") {
		t.Fatalf("a model-free environment accepted a model injection: %v", err)
	}
}
