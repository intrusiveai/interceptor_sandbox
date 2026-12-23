package adaptive_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/intrusive-ai/interceptor-sandbox/internal/adaptive"
	"github.com/intrusive-ai/interceptor-sandbox/internal/contracttest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/digest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

// The manifest tells Operator what can be tested and nothing about what is
// currently in effect or where anything listens.
func TestCapabilityManifestDescribesTransportWithoutAddressesOrState(t *testing.T) {
	selection := &environment.EncryptionSelection{Default: "pq", Levels: []string{"pq", "tls12", "unavailable"}}
	blueprint := &environment.Blueprint{
		Metadata: environment.Metadata{Name: "orders", Version: "1"},
		Application: environment.Application{
			// No MODEL_BASE_URL: a model-free environment.
			Launch: environment.Launch{Environment: map[string]string{"SERVICE_NAME": "orders"}},
			Interface: environment.ApplicationInterface{Adapter: "http",
				HTTP:       &environment.HTTPInterface{Listen: "https://127.0.0.1:8443", ServerName: "orders.internal.test", Encryption: &environment.EncryptionSelection{Default: "pq", Levels: []string{"pq", "tls12"}}},
				Operations: []environment.ApplicationOperation{{ID: "get-order", Method: "GET", Path: "/orders/{order_id}", Query: true, RequestHeaders: []string{"X-Tenant-ID"}, ResponseHeaders: []string{"X-Request-ID"}}}},
			Listeners: []environment.ApplicationListener{{ID: "orders-grpc", Listen: "127.0.0.1:9443", ServerName: "orders.internal.test", Protocol: "grpc"}},
		},
		Network: environment.NetworkSimulation{DNS: environment.DNSConfig{Enabled: true, UnknownPolicy: "nxdomain"}, TLS: environment.TLSConfig{Enabled: true, TrustMode: "auto", CertificateAlgorithms: []string{"ml-dsa-65", "ecdsa-p256"},
			EncryptionLevels: []tlsprofile.Level{
				{ID: "pq", MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: []string{"X25519MLKEM768"}, Certificate: "ml-dsa-65"},
				{ID: "tls12", MinVersion: "TLS1.2", MaxVersion: "TLS1.2", KeyExchanges: []string{"x25519"}, Certificate: "ecdsa-p256"},
				{ID: "unavailable", Behavior: "refuse"},
			}}},
		Services: []environment.Service{
			{ID: "tickets", Kind: "stateful_http", Listen: "127.0.0.1:18101", Hostnames: []string{"tickets.sandbox.test"}},
			{ID: "cache", Kind: "redis", Listen: "127.0.0.1:6379", Hostnames: []string{"cache.sandbox.test"}, Fixtures: "assets/cache.yaml", Encryption: selection},
			{ID: "database", Kind: "postgresql", Listen: "127.0.0.1:15432", Hostnames: []string{"database.sandbox.test"}, Encryption: selection},
		},
		Credentials: []environment.Credential{{ID: "cache-password", Value: "do-not-export", AcceptedBy: "cache"}},
		Adaptive:    environment.AdaptiveConfig{FeedbackProfiles: []string{"black-box"}, MaxAttempts: 10, MaxArtifacts: 20},
		Limits:      environment.Limits{MaxTurns: 4, MaxSnapshots: 2, MaxBlobBytes: 1024, MaxProbes: 30},
	}
	binding := digest.Bytes([]byte("binding"))
	manifest, err := adaptive.BuildCapabilityManifest(blueprint, binding, binding)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := adaptive.BuildCapabilityManifest(blueprint, binding, binding)
	if manifest.Digest == "" || manifest.Digest != again.Digest {
		t.Fatal("the manifest digest is not deterministic")
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	validator, err := contracttest.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := validator.Validate("#/components/schemas/adaptive.CapabilityManifest", encoded); err != nil {
		t.Fatalf("the manifest does not match the contract: %v", err)
	}
	for _, forbidden := range []string{"127.0.0.1", "8443", "9443", "6379", "do-not-export", "assets/cache.yaml", "orders.internal.test", "sandbox.test", "model_response", "model_tool_result", "current"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("the manifest exposes %q: %s", forbidden, encoded)
		}
	}

	transport := manifest.Network.Transport
	if transport == nil || transport.Engine.Name == "" || len(transport.KeyExchanges) == 0 || len(transport.CipherSuites) == 0 || len(transport.ObserveOnly.Client) == 0 {
		t.Fatalf("the catalog is not exported: %+v", transport)
	}
	if len(transport.CertificateAlgorithms) != 2 || transport.CertificateAlgorithms[0].Name != "ecdsa-p256" || transport.CertificateAlgorithms[1].Name != "ml-dsa-65" {
		t.Fatalf("declared certificate algorithms are not exported in order: %+v", transport.CertificateAlgorithms)
	}
	var ids []string
	for _, level := range transport.Levels {
		ids = append(ids, level.ID)
		// Applied form: every default is expanded to concrete names.
		if level.Behavior == "" || level.Negotiates() && (level.ClientAuth == "" || level.MinVersion == "" || len(level.KeyExchanges) == 0) {
			t.Fatalf("level %s is not exported in applied form: %+v", level.ID, level)
		}
	}
	if strings.Join(ids, ",") != "interceptor-default,pq,tls12,unavailable" {
		t.Fatalf("unexpected levels %v", ids)
	}

	if len(manifest.Listeners) != 2 || manifest.Listeners[0].ID != "interface" || manifest.Listeners[0].Protocol != "https" || manifest.Listeners[0].Encryption.Default != "pq" ||
		manifest.Listeners[1].ID != "orders-grpc" || strings.Join(manifest.Listeners[1].ALPN, ",") != "h2" || manifest.Listeners[1].Encryption.Default != "interceptor-default" {
		t.Fatalf("unexpected listeners: %+v", manifest.Listeners)
	}
	if manifest.Limits.MaximumProbes != 30 {
		t.Fatalf("unexpected probe limit %d", manifest.Limits.MaximumProbes)
	}
	operation := manifest.Operations[0]
	if strings.Join(operation.PathParameters, ",") != "order_id" || !operation.Query || strings.Join(operation.RequestHeaders, ",") != "X-Tenant-ID" || strings.Join(operation.ResponseHeaders, ",") != "X-Request-ID" {
		t.Fatalf("the request shape is not exported: %+v", operation)
	}

	services := map[string]adaptive.ServiceCapability{}
	for _, service := range manifest.Services {
		services[service.ID] = service
	}
	cache, database, tickets, state := services["cache"], services["database"], services["tickets"], services[environment.TransportServiceID]
	if cache.Kind != "redis" || cache.Encryption == nil || cache.Encryption.Protocol != "redis" || cache.Encryption.EncryptionStart != "direct" || !*cache.Encryption.Switchable || cache.Encryption.Default != "pq" ||
		strings.Join(cache.Transports, ",") != "redis,redis+tls" || len(cache.InjectionSurfaces) != 0 {
		t.Fatalf("unexpected emulator capability: %+v %+v", cache, cache.Encryption)
	}
	if database.Encryption == nil || database.Encryption.Protocol != "postgresql" || database.Encryption.EncryptionStart != "upgrade" {
		t.Fatalf("unexpected PostgreSQL encryption: %+v", database.Encryption)
	}
	if tickets.Encryption == nil || *tickets.Encryption.Switchable || strings.Join(tickets.Encryption.Levels, ",") != "interceptor-default" {
		t.Fatalf("a service without declared levels must be fixed at the built-in level: %+v", tickets.Encryption)
	}
	if state.Role != "transport" || len(state.Endpoints) != 1 || state.Endpoints[0].Kind != "state-collection" || state.Endpoints[0].Collection != "encryption" ||
		strings.Join(state.Endpoints[0].Keys, ",") != "cache,database" || strings.Join(state.Endpoints[0].MutableFields, ",") != "level" || !slices.Contains(state.InjectionSurfaces, "environment_state") {
		t.Fatalf("unexpected transport service: %+v", state)
	}
	if !slices.Contains(manifest.Feedback.Kinds, "transport_handshake") || !slices.Contains(manifest.CrossVMOperations, "connection.probe") {
		t.Fatal("the manifest does not announce handshake feedback and probes")
	}
	// No field states a conclusion about the application.
	for _, conclusion := range []string{"compatib", "enforc", "complian", "verdict", "score"} {
		if strings.Contains(strings.ToLower(string(encoded)), conclusion) {
			t.Fatalf("the manifest contains %q", conclusion)
		}
	}
}
