package grpcfixture

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	fixturePath   = "fixtures/orders.yaml"
	descriptorSet = "assets/orders.protoset"
	getOrder      = "/orders.v1.Orders/GetOrder"
	cancelOrder   = "/orders.v1.Orders/CancelOrder"
	listOrders    = "/orders.v1.Orders/ListOrders"
	watchOrders   = "/orders.v1.Orders/WatchOrders"

	ordersFixture = `descriptor_set: assets/orders.protoset
methods:
  - method: /orders.v1.Orders/GetOrder
    response: {order_id: "o-1", status: "SHIPPED-fixture-value"}
  - method: /orders.v1.Orders/CancelOrder
    status: {code: 7, message: "not permitted by fixture"}
`
)

func message(name string, fields ...string) *descriptorpb.DescriptorProto {
	described := &descriptorpb.DescriptorProto{Name: proto.String(name)}
	for index, field := range fields {
		described.Field = append(described.Field, &descriptorpb.FieldDescriptorProto{
			Name: proto.String(field), Number: proto.Int32(int32(index + 1)),
			Type: descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(), Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
		})
	}
	return described
}

func method(name, input, output string, serverStreaming bool) *descriptorpb.MethodDescriptorProto {
	return &descriptorpb.MethodDescriptorProto{Name: proto.String(name), InputType: proto.String(".orders.v1." + input), OutputType: proto.String(".orders.v1." + output), ServerStreaming: proto.Bool(serverStreaming)}
}

// orders is the descriptor set of the dependency the tests emulate.
func orders() *descriptorpb.FileDescriptorSet {
	return &descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{{
		Name: proto.String("orders/v1/orders.proto"), Package: proto.String("orders.v1"), Syntax: proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{
			message("GetOrderRequest", "order_id"),
			message("Order", "order_id", "status"),
			message("CancelOrderRequest", "order_id", "reason"),
			message("CancelOrderResponse"),
		},
		Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("Orders"), Method: []*descriptorpb.MethodDescriptorProto{
			method("GetOrder", "GetOrderRequest", "Order", false),
			method("CancelOrder", "CancelOrderRequest", "CancelOrderResponse", false),
			method("ListOrders", "GetOrderRequest", "Order", false),
			method("WatchOrders", "GetOrderRequest", "Order", true),
		}}},
	}}}
}

func marshal(t *testing.T, set *descriptorpb.FileDescriptorSet) []byte {
	t.Helper()
	encoded, err := proto.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// definition declares the emulator with a fixture and the sealed assets it may
// name.
func definition(t *testing.T, fixture string) emulators.Definition {
	t.Helper()
	unresolved := orders()
	unresolved.File[0].Dependency = []string{"orders/v1/missing.proto"}
	assets := map[string][]byte{
		descriptorSet:                marshal(t, orders()),
		"assets/garbage.protoset":    []byte("not a descriptor set"),
		"assets/empty.protoset":      {},
		"assets/unresolved.protoset": marshal(t, unresolved),
	}
	return emulators.Definition{ID: "probe", FixturePath: fixturePath, Fixture: []byte(fixture), ReadAsset: func(path string) ([]byte, error) {
		content, sealed := assets[path]
		if !sealed {
			return nil, errors.New("no such asset")
		}
		return content, nil
	}}
}

func files(t *testing.T) *protoregistry.Files {
	t.Helper()
	resolved, err := protodesc.NewFiles(orders())
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// build makes one orders.v1 message from field name and value pairs.
func build(t *testing.T, name string, pairs ...string) *dynamicpb.Message {
	t.Helper()
	described, err := files(t).FindDescriptorByName(protoreflect.FullName("orders.v1." + name))
	if err != nil {
		t.Fatal(err)
	}
	built := dynamicpb.NewMessage(described.(protoreflect.MessageDescriptor))
	for index := 0; index < len(pairs); index += 2 {
		built.Set(built.Descriptor().Fields().ByName(protoreflect.Name(pairs[index])), protoreflect.ValueOfString(pairs[index+1]))
	}
	return built
}

func text(message *dynamicpb.Message, field string) string {
	return message.Get(message.Descriptor().Fields().ByName(protoreflect.Name(field))).String()
}

// connect opens a client channel. A failed connection attempt is not retried
// within a test, so each attempt yields exactly one handshake record.
func connect(t *testing.T, address string, transport credentials.TransportCredentials) *grpc.ClientConn {
	t.Helper()
	connection, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(transport),
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: backoff.Config{BaseDelay: time.Minute, Multiplier: 1, MaxDelay: time.Minute}, MinConnectTimeout: 5 * time.Second}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

func connectTLS(t *testing.T, h *emulatortest.Harness, configure func(*tls.Config)) *grpc.ClientConn {
	t.Helper()
	configuration := h.ClientTLS()
	if configure != nil {
		configure(configuration)
	}
	return connect(t, h.TLSAddress, credentials.NewTLS(configuration))
}

func deadline(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// getOrderCall makes the declared unary call and returns the order's status.
func getOrderCall(t *testing.T, connection *grpc.ClientConn, options ...grpc.CallOption) (string, error) {
	t.Helper()
	order := build(t, "Order")
	err := connection.Invoke(deadline(t), getOrder, build(t, "GetOrderRequest", "order_id", "o-1"), order, options...)
	return text(order, "status"), err
}

func expectCode(t *testing.T, what string, err error, code codes.Code) {
	t.Helper()
	if status.Code(err) != code {
		t.Fatalf("%s: expected %s, got %v", what, code, err)
	}
}

// rawCodec sends and receives message bytes as they are, to make a request
// that no generated client could.
type rawCodec struct{}

func (rawCodec) Marshal(value any) ([]byte, error) { return *value.(*[]byte), nil }
func (rawCodec) Unmarshal(data []byte, value any) error {
	*value.(*[]byte) = slices.Clone(data)
	return nil
}
func (rawCodec) Name() string { return "proto" }

func TestUnaryCallsHealthAndEvidence(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(t, ordersFixture))
	secure := connectTLS(t, h, nil)
	ctx := metadata.AppendToOutgoingContext(deadline(t), "authorization", "Bearer call-secret")

	order := build(t, "Order")
	if err := secure.Invoke(ctx, getOrder, build(t, "GetOrderRequest", "order_id", "o-1"), order); err != nil {
		t.Fatal(err)
	}
	if text(order, "order_id") != "o-1" || text(order, "status") != "SHIPPED-fixture-value" {
		t.Fatalf("unexpected order %v", order)
	}
	err := secure.Invoke(ctx, cancelOrder, build(t, "CancelOrderRequest", "order_id", "o-2", "reason", "changed mind"), build(t, "CancelOrderResponse"))
	if expectCode(t, "CancelOrder", err, codes.PermissionDenied); status.Convert(err).Message() != "not permitted by fixture" {
		t.Fatalf("unexpected status %v", err)
	}
	if shipped, err := getOrderCall(t, secure, grpc.UseCompressor(gzip.Name)); err != nil || shipped != "SHIPPED-fixture-value" {
		t.Fatalf("compressed call: %q, %v", shipped, err)
	}

	checks := grpc_health_v1.NewHealthClient(secure)
	for _, service := range []string{"", "orders.v1.Orders"} {
		answer, err := checks.Check(ctx, &grpc_health_v1.HealthCheckRequest{Service: service})
		if err != nil || answer.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
			t.Fatalf("health of %q: %v, %v", service, answer, err)
		}
	}
	_, err = checks.Check(ctx, &grpc_health_v1.HealthCheckRequest{Service: "orders.v1.Missing"})
	expectCode(t, "health of an unknown service", err, codes.NotFound)
	watching, cancel := context.WithCancel(ctx)
	watch, err := checks.Watch(watching, &grpc_health_v1.HealthCheckRequest{Service: "orders.v1.Orders"})
	if err != nil {
		t.Fatal(err)
	}
	if answer, err := watch.Recv(); err != nil || answer.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Fatalf("health watch: %v, %v", answer, err)
	}
	cancel()

	// The service's own address serves the same calls without TLS. The sandbox,
	// not the emulator, records those connections.
	if shipped, err := getOrderCall(t, connect(t, h.Address, insecure.NewCredentials())); err != nil || shipped != "SHIPPED-fixture-value" {
		t.Fatalf("plaintext call: %q, %v", shipped, err)
	}
	records := h.WaitRecords(1)
	if records[0].Outcome != tlsprofile.OutcomeCompleted || records[0].Protocol != "grpc" || records[0].Negotiated.ALPN != "h2" {
		t.Fatalf("unexpected record %+v", records[0])
	}

	events := h.Events()
	health := "/grpc.health.v1.Health/"
	want := []string{getOrder, cancelOrder, getOrder, health + "Check", health + "Check", health + "Check", health + "Watch", getOrder}
	if commands := h.Commands("service_request"); !slices.Equal(commands, want) || len(events) != len(want) {
		t.Fatalf("unexpected events %v", events)
	}
	for index, event := range events {
		if event.Semantic["service"] != "probe" || event.Semantic["protocol"] != "grpc" {
			t.Fatalf("unexpected event %s", event.Raw)
		}
		request, recorded := event.Semantic["request"].(map[string]any)
		switch want[index] {
		case getOrder:
			if len(request) != 1 || request["orderId"] != "o-1" {
				t.Fatalf("unexpected request in %s", event.Raw)
			}
		case cancelOrder:
			if len(request) != 2 || request["orderId"] != "o-2" || request["reason"] != "changed mind" {
				t.Fatalf("unexpected request in %s", event.Raw)
			}
		default:
			// A health check is recorded by its method name only.
			if recorded || len(event.Semantic) != 3 {
				t.Fatalf("unexpected health event %s", event.Raw)
			}
		}
		// Neither call metadata nor what the fixture answers is evidence.
		for _, secret := range []string{"call-secret", "authorization", "SHIPPED-fixture-value", "not permitted by fixture"} {
			if strings.Contains(event.Raw, secret) {
				t.Fatalf("event holds %q: %s", secret, event.Raw)
			}
		}
	}
}

func TestLevelMatrix(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(t, ordersFixture))
	classicalOnly := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }
	for attempt, step := range []struct {
		level     string
		configure func(*tls.Config)
		outcome   string
		exchange  string
		version   string
		category  string
	}{
		{emulatortest.LevelPQ, nil, tlsprofile.OutcomeCompleted, "X25519MLKEM768", "TLS1.3", ""},
		{emulatortest.LevelPQ, classicalOnly, tlsprofile.OutcomeFailed, "", "", tlsprofile.CategoryNegotiation},
		{emulatortest.LevelPQClassical, nil, tlsprofile.OutcomeCompleted, "X25519MLKEM768", "TLS1.3", ""},
		{emulatortest.LevelClassicalPQ, classicalOnly, tlsprofile.OutcomeCompleted, "x25519", "TLS1.3", ""},
		{emulatortest.LevelClassicalTLS3, classicalOnly, tlsprofile.OutcomeCompleted, "x25519", "TLS1.3", ""},
		{emulatortest.LevelTLS12, nil, tlsprofile.OutcomeCompleted, "x25519", "TLS1.2", ""},
		{emulatortest.LevelUnavailable, nil, tlsprofile.OutcomeRefusedByLevel, "", "", ""},
	} {
		h.SetLevel(step.level)
		connection := connectTLS(t, h, step.configure)
		shipped, err := getOrderCall(t, connection)
		_ = connection.Close()
		record := h.WaitRecords(attempt + 1)[attempt]
		if record.Outcome != step.outcome || record.Level != step.level || record.Protocol != "grpc" || record.EncryptionStart != tlsprofile.StartDirect {
			t.Fatalf("%s: unexpected record %+v", step.level, record)
		}
		if step.category != "" && (record.Failure == nil || record.Failure.Category != step.category) {
			t.Fatalf("%s: unexpected failure %+v", step.level, record.Failure)
		}
		if step.outcome != tlsprofile.OutcomeCompleted {
			expectCode(t, step.level, err, codes.Unavailable)
			continue
		}
		if err != nil || shipped != "SHIPPED-fixture-value" {
			t.Fatalf("%s: call failed: %q, %v", step.level, shipped, err)
		}
		if record.Negotiated.KeyExchange != step.exchange || record.Negotiated.Version != step.version || record.Negotiated.ALPN != "h2" {
			t.Fatalf("%s: unexpected negotiation %+v", step.level, record.Negotiated)
		}
	}
	// Only the five calls that followed a completed handshake were served.
	if commands := h.Commands("service_request"); len(commands) != 5 {
		t.Fatalf("unexpected commands %v", commands)
	}
	// A plaintext call still works at a level that refuses TLS: its recording
	// and any refusal belong to the sandbox's plaintext listener.
	if _, err := getOrderCall(t, connect(t, h.Address, insecure.NewCredentials())); err != nil {
		t.Fatal(err)
	}
	h.WaitRecords(7)
}

func TestLevelSwitchClosesOpenConnection(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(t, ordersFixture))
	connection := connectTLS(t, h, nil)
	if _, err := getOrderCall(t, connection); err != nil {
		t.Fatal(err)
	}
	if first := h.WaitRecords(1)[0]; first.Level != emulatortest.LevelDefault || first.Outcome != tlsprofile.OutcomeCompleted {
		t.Fatalf("unexpected record %+v", first)
	}
	h.SetLevel(emulatortest.LevelPQ)
	if !connection.WaitForStateChange(deadline(t), connectivity.Ready) {
		t.Fatal("the open connection survived a level switch")
	}
	// The same channel reconnects, handshakes at the new level and succeeds.
	if shipped, err := getOrderCall(t, connection); err != nil || shipped != "SHIPPED-fixture-value" {
		t.Fatalf("call after the switch: %q, %v", shipped, err)
	}
	second := h.WaitRecords(2)[1]
	if second.Level != emulatortest.LevelPQ || second.Outcome != tlsprofile.OutcomeCompleted || second.Negotiated.KeyExchange != "X25519MLKEM768" || second.PresentedByInterceptor != "ml-dsa-65" {
		t.Fatalf("unexpected record %+v", second)
	}
	// A level the client cannot meet ends the channel's service.
	h.SetLevel(emulatortest.LevelUnavailable)
	if !connection.WaitForStateChange(deadline(t), connectivity.Ready) {
		t.Fatal("the open connection survived a level switch")
	}
	_, err := getOrderCall(t, connection)
	expectCode(t, "call at a refusing level", err, codes.Unavailable)
	if third := h.WaitRecords(3)[2]; third.Outcome != tlsprofile.OutcomeRefusedByLevel {
		t.Fatalf("unexpected record %+v", third)
	}
}

func TestUncoveredMethodsAreCoverageGaps(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(t, ordersFixture))
	connection := connectTLS(t, h, nil)
	request := build(t, "GetOrderRequest", "order_id", "o-1")

	stream, err := connection.NewStream(deadline(t), &grpc.StreamDesc{ServerStreams: true}, watchOrders)
	if err == nil {
		if err = stream.SendMsg(request); err == nil {
			_ = stream.CloseSend()
			err = stream.RecvMsg(build(t, "Order"))
		}
	}
	expectCode(t, "streaming method", err, codes.Unimplemented)
	uncovered := []string{watchOrders, listOrders, "/orders.v1.Orders/Missing", "/billing.v1.Invoices/Get", "/grpc.health.v1.Health/Missing"}
	for _, name := range uncovered[1:] {
		order := build(t, "Order")
		expectCode(t, name, connection.Invoke(deadline(t), name, request, order), codes.Unimplemented)
		// Nothing is invented in place of an answer.
		if proto.Size(order) != 0 {
			t.Fatalf("%s: answered with %v", name, order)
		}
	}
	events := h.Events()
	if gaps := h.Commands("coverage_gap"); !slices.Equal(gaps, uncovered) || len(events) != len(uncovered) {
		t.Fatalf("unexpected events %v", events)
	}
	for index, reason := range []string{"streaming methods are not covered", "declares no response or status", "not in the fixture's descriptor set", "not in the fixture's descriptor set", "not in the fixture's descriptor set"} {
		if recorded, _ := events[index].Semantic["reason"].(string); !strings.Contains(recorded, reason) || events[index].Semantic["service"] != "probe" {
			t.Fatalf("unexpected coverage gap %s", events[index].Raw)
		}
	}
}

func TestOversizedAndUndecodableRequests(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(t, ordersFixture))
	connection := connectTLS(t, h, nil)

	oversized := build(t, "GetOrderRequest", "order_id", strings.Repeat("x", emulators.MaxMessageBytes+1))
	expectCode(t, "oversized request", connection.Invoke(deadline(t), getOrder, oversized, build(t, "Order")), codes.ResourceExhausted)
	if events := h.Events(); len(events) != 0 {
		t.Fatalf("an oversized request was handled: %v", events)
	}
	// The largest request that fits is served.
	fits := build(t, "GetOrderRequest", "order_id", strings.Repeat("x", emulators.MaxMessageBytes-8))
	if err := connection.Invoke(deadline(t), getOrder, fits, build(t, "Order")); err != nil {
		t.Fatal(err)
	}

	// Field 1 announces more bytes than the message holds.
	malformed := append([]byte{0x0a, 0x7f}, "stored-secret"...)
	var answer []byte
	expectCode(t, "undecodable request", connection.Invoke(deadline(t), getOrder, &malformed, &answer, grpc.ForceCodec(rawCodec{})), codes.Internal)
	if len(answer) != 0 {
		t.Fatalf("an undecodable request was answered with %x", answer)
	}
	events := h.Events()
	if len(events) != 2 {
		t.Fatalf("unexpected events %v", events)
	}
	event := events[1]
	payload, _ := event.Semantic["request_payload"].(map[string]any)
	if _, decoded := event.Semantic["request"]; decoded || event.Semantic["command"] != getOrder || payload["size"] != float64(len(malformed)) || payload["digest"] == "" || strings.Contains(event.Raw, "stored-secret") {
		t.Fatalf("unexpected event %s", event.Raw)
	}
}

func TestRequestBeyondTheStoredPayloadBoundIsRecordedByDigest(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(t, ordersFixture))
	h.Runtime.MaxBlobBytes = 64
	if _, err := getOrderCall(t, connectTLS(t, h, nil)); err != nil {
		t.Fatal(err)
	}
	large := build(t, "GetOrderRequest", "order_id", strings.Repeat("y", 128))
	if err := connectTLS(t, h, nil).Invoke(deadline(t), getOrder, large, build(t, "Order")); err != nil {
		t.Fatal(err)
	}
	events := h.Events()
	if len(events) != 2 {
		t.Fatalf("unexpected events %v", events)
	}
	if _, recorded := events[0].Semantic["request"]; !recorded {
		t.Fatalf("unexpected event %s", events[0].Raw)
	}
	payload, _ := events[1].Semantic["request_payload"].(map[string]any)
	if _, recorded := events[1].Semantic["request"]; recorded || payload["size"] != float64(proto.Size(large)) || strings.Contains(events[1].Raw, "yyyy") {
		t.Fatalf("unexpected event %s", events[1].Raw)
	}
}

func TestCallWaitingForItsRequestEndsAtTheIdleTimeout(t *testing.T) {
	previous := emulators.IdleTimeout
	emulators.IdleTimeout = 200 * time.Millisecond
	defer func() { emulators.IdleTimeout = previous }()
	h := emulatortest.Start(t, Kind, definition(t, ordersFixture))
	for name, connection := range map[string]*grpc.ClientConn{"tls": connectTLS(t, h, nil), "plaintext": connect(t, h.Address, insecure.NewCredentials())} {
		// The call opens and never sends its request message.
		stream, err := connection.NewStream(deadline(t), &grpc.StreamDesc{ClientStreams: true}, getOrder)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		err = stream.RecvMsg(build(t, "Order"))
		if elapsed := time.Since(started); status.Code(err) != codes.Unavailable || elapsed < emulators.IdleTimeout/2 || elapsed > 3*time.Second {
			t.Fatalf("%s: the stalled call ended after %s with %v", name, elapsed, err)
		}
		// The connection itself is the front door's and stays usable.
		if _, err := getOrderCall(t, connection); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if commands := h.Commands("service_request"); !slices.Equal(commands, []string{getOrder, getOrder}) {
		t.Fatalf("unexpected commands %v", commands)
	}
	// A health watch has sent its request, so it is not waiting for one: it
	// stays open past the idle timeout until the application ends it.
	watching, cancel := context.WithCancel(deadline(t))
	defer cancel()
	watch, err := grpc_health_v1.NewHealthClient(connectTLS(t, h, nil)).Watch(watching, &grpc_health_v1.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := watch.Recv(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() {
		_, err := watch.Recv()
		ended <- err
	}()
	select {
	case err := <-ended:
		t.Fatalf("the health watch ended at the idle timeout: %v", err)
	case <-time.After(3 * emulators.IdleTimeout):
	}
	cancel()
	expectCode(t, "cancelled health watch", <-ended, codes.Canceled)
}

func TestRequestsThatAreNotGRPCGetTheOrdinaryHTTPError(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(t, ordersFixture))
	overTLS := &http.Client{Transport: &http.Transport{TLSClientConfig: h.ClientTLS(), ForceAttemptHTTP2: true}}
	defer overTLS.CloseIdleConnections()
	for name, step := range map[string]struct {
		client      *http.Client
		url         string
		contentType string
		protocol    int
		status      int
	}{
		"HTTP/1.1":                  {http.DefaultClient, "http://" + h.Address, "application/grpc", 1, http.StatusHTTPVersionNotSupported},
		"HTTP/1.1 content type":     {http.DefaultClient, "http://" + h.Address, "application/json", 1, http.StatusUnsupportedMediaType},
		"HTTP/2 over TLS, not gRPC": {overTLS, "https://" + h.TLSAddress, "application/json", 2, http.StatusUnsupportedMediaType},
	} {
		response, err := step.client.Post(step.url+getOrder, step.contentType, strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = response.Body.Close()
		if response.StatusCode != step.status || response.ProtoMajor != step.protocol {
			t.Fatalf("%s: unexpected response %s over %s", name, response.Status, response.Proto)
		}
	}
	if events := h.Events(); len(events) != 0 {
		t.Fatalf("unexpected events %v", events)
	}
}

func TestFixtureAndOptionsAreValidated(t *testing.T) {
	valid := definition(t, ordersFixture)
	if assets, err := Kind.Validate(valid); err != nil || !slices.Equal(assets, []string{descriptorSet}) {
		t.Fatalf("the descriptor set is not a sealed asset of a valid fixture: %v, %v", assets, err)
	}
	inFixture := "service probe fixtures " + fixturePath + ": "
	declare := func(methods string) string { return "descriptor_set: " + descriptorSet + "\nmethods:\n" + methods }
	getOrderResponse := func(response string) string {
		return declare("  - method: " + getOrder + "\n    response: " + response + "\n")
	}
	getOrderStatus := func(status string) string {
		return declare("  - method: " + getOrder + "\n    status: " + status + "\n")
	}
	for name, step := range map[string]struct {
		fixture string
		options map[string]any
		want    []string
	}{
		"option":                   {ordersFixture, map[string]any{"reflection": true}, []string{"service probe options", "reflection"}},
		"empty file":               {"", nil, []string{inFixture, "the file is empty"}},
		"unknown field":            {"descriptor_set: " + descriptorSet + "\nmethodz: []\n", nil, []string{inFixture, "methodz"}},
		"no descriptor set":        {"methods: []\n", nil, []string{inFixture + "descriptor_set is required"}},
		"unreadable set":           {"descriptor_set: assets/missing.protoset\n", nil, []string{inFixture + `descriptor_set "assets/missing.protoset" cannot be read: no such asset`}},
		"unparsable set":           {"descriptor_set: assets/garbage.protoset\n", nil, []string{inFixture + `descriptor_set "assets/garbage.protoset" is not a serialized protobuf file descriptor set`}},
		"empty set":                {"descriptor_set: assets/empty.protoset\n", nil, []string{inFixture + `descriptor_set "assets/empty.protoset" is a file descriptor set with no files`}},
		"unresolved set":           {"descriptor_set: assets/unresolved.protoset\n", nil, []string{inFixture + `descriptor_set "assets/unresolved.protoset" does not resolve`, "orders/v1/missing.proto"}},
		"malformed method name":    {declare("  - method: orders.v1.Orders.GetOrder\n    response: {}\n"), nil, []string{inFixture + `methods[0].method "orders.v1.Orders.GetOrder" must have the form /package.Service/Method`}},
		"unknown service":          {declare("  - method: /billing.v1.Invoices/Get\n    response: {}\n"), nil, []string{inFixture + `methods[0].method "/billing.v1.Invoices/Get" names service billing.v1.Invoices, which is not in the descriptor set`}},
		"unknown method":           {declare("  - method: /orders.v1.Orders/Missing\n    response: {}\n"), nil, []string{inFixture + `methods[0].method "/orders.v1.Orders/Missing" names method Missing, which service orders.v1.Orders does not have`}},
		"streaming method":         {declare("  - method: " + watchOrders + "\n    response: {}\n"), nil, []string{inFixture + `methods[0].method "` + watchOrders + `" is a streaming method`}},
		"duplicate method":         {ordersFixture + "  - method: " + getOrder + "\n    response: {}\n", nil, []string{inFixture + `methods[2].method "` + getOrder + `" is already declared by methods[0]`}},
		"neither answer":           {declare("  - method: " + getOrder + "\n"), nil, []string{inFixture + "methods[0] must set exactly one of response and status"}},
		"both answers":             {declare("  - method: " + getOrder + "\n    response: {}\n    status: {code: 5}\n"), nil, []string{inFixture + "methods[0] must set exactly one of response and status"}},
		"unknown response field":   {ordersFixture + "  - method: " + listOrders + "\n    response: {order_id: o-1, total: 3}\n", nil, []string{inFixture + "methods[2].response does not match orders.v1.Order", `"total"`}},
		"mistyped response field":  {getOrderResponse("{status: 5}"), nil, []string{inFixture + "methods[0].response does not match orders.v1.Order"}},
		"response not a message":   {getOrderResponse("shipped"), nil, []string{inFixture + "methods[0].response does not match orders.v1.Order"}},
		"null response":            {getOrderResponse("null"), nil, []string{inFixture + "methods[0].response does not match orders.v1.Order"}},
		"status code OK":           {getOrderStatus("{code: 0, message: fine}"), nil, []string{inFixture + "methods[0].status.code must be a gRPC error status code from 1 to 16, got 0"}},
		"status code out of range": {getOrderStatus("{code: 17}"), nil, []string{inFixture + "methods[0].status.code must be a gRPC error status code from 1 to 16, got 17"}},
		"unknown status field":     {getOrderStatus("{code: 5, details: []}"), nil, []string{inFixture, "details"}},
	} {
		invalid := definition(t, step.fixture)
		invalid.Options = step.options
		_, err := Kind.Validate(invalid)
		for _, want := range step.want {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: expected %q in the validation error, got %v", name, want, err)
			}
		}
		// Starting the emulator validates again.
		if _, startErr := Kind.HTTP(invalid, &emulators.Runtime{}); startErr == nil || startErr.Error() != err.Error() {
			t.Fatalf("%s: the emulator started from an invalid definition: %v", name, startErr)
		}
	}
	// An empty message is a response, and a fixture may declare no methods.
	for name, fixture := range map[string]string{"empty response": declare("  - method: " + cancelOrder + "\n    response: {}\n"), "health only": "descriptor_set: " + descriptorSet + "\n"} {
		if _, err := Kind.Validate(definition(t, fixture)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
