package environment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const transportNetwork = `network:
  dns: {enabled: true, unknown_policy: nxdomain}
  tls:
    enabled: true
    trust_mode: auto
    certificate_algorithms: [ecdsa-p256, ml-dsa-65]
    application_identities:
      - {id: orders-server, usage: server, algorithm: ml-dsa-65, hostnames: [orders.internal.test]}
      - {id: orders-client, usage: client, algorithm: ecdsa-p256, common_name: orders}
    encryption_levels:
      - {id: pq, min_version: TLS1.3, max_version: TLS1.3, key_exchanges: [X25519MLKEM768], certificate: ml-dsa-65}
      - {id: classical-tls13, min_version: TLS1.3, max_version: TLS1.3, key_exchanges: [x25519, secp256r1], certificate: ecdsa-p256}
      - {id: tls12, min_version: TLS1.2, max_version: TLS1.2, key_exchanges: [x25519], certificate: ecdsa-p256}
      - {id: mutual, min_version: TLS1.3, max_version: TLS1.3, key_exchanges: [X25519MLKEM768], certificate: ecdsa-p256, client_auth: require}
      - {id: no-encryption, behavior: withhold}
      - {id: unavailable, behavior: refuse}
`

// transportEnvironment writes the test Blueprint with its interface and its
// fixture service edited, and the network section appended.
func transportEnvironment(t *testing.T, edit map[string]string, extra string) string {
	t.Helper()
	directory := testBlueprint(t, extra)
	path := filepath.Join(directory, BlueprintFile)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(body)
	for old, replacement := range edit {
		if !strings.Contains(content, old) {
			t.Fatalf("test Blueprint has no %q to edit", old)
		}
		content = strings.Replace(content, old, replacement, 1)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return directory
}

const (
	plainInterface   = "      listen: http://127.0.0.1:8080\n"
	secureInterface  = "      listen: https://127.0.0.1:8443\n      server_name: orders.internal.test\n      encryption: {default: pq, levels: [pq, classical-tls13, tls12]}\n"
	fixtureFixtures  = "    fixtures: assets/fixtures.yaml\n"
	fixtureSwitching = fixtureFixtures + "    encryption: {default: pq, levels: [pq, classical-tls13, tls12, mutual, unavailable]}\n"
	modelEndpoint    = "      MODEL_BASE_URL: http://127.0.0.1:18080/v1\n"
	invokeOperation  = "      - {id: invoke, method: POST, path: /invoke}\n"
)

func TestTransportDeclarationsAreAccepted(t *testing.T) {
	directory := transportEnvironment(t, map[string]string{
		plainInterface:  secureInterface,
		fixtureFixtures: fixtureSwitching,
		modelEndpoint:   "      SERVICE_NAME: orders\n",
		invokeOperation: invokeOperation + "      - {id: get-order, method: GET, path: \"/orders/{order_id}/items/{item}\", query: true, request_headers: [X-Tenant-ID], response_headers: [X-Request-ID]}\n",
	}, transportNetwork+`application_listeners_placeholder: 0
`)
	// The placeholder key above is rejected: unknown fields stay errors.
	if _, err := Validate(directory); err == nil || !strings.Contains(err.Error(), "application_listeners_placeholder") {
		t.Fatalf("an unknown top-level field was accepted: %v", err)
	}
	directory = transportEnvironment(t, map[string]string{
		plainInterface:     secureInterface,
		fixtureFixtures:    fixtureSwitching,
		modelEndpoint:      "      SERVICE_NAME: orders\n",
		invokeOperation:    invokeOperation + "      - {id: get-order, method: GET, path: \"/orders/{order_id}/items/{item}\", query: true, request_headers: [X-Tenant-ID], response_headers: [X-Request-ID]}\n",
		"  persistence:\n": "  listeners:\n    - {id: orders-grpc, listen: \"127.0.0.1:9443\", server_name: orders.internal.test, protocol: grpc, encryption: {default: pq, levels: [pq, tls12]}}\n    - {id: orders-raw, listen: \"127.0.0.1:9444\", server_name: orders.internal.test}\n  persistence:\n",
	}, transportNetwork+`  http: {enabled: true}
limits:
  max_handshake_records: 50
  max_probes: 20
services_placeholder: 0
`)
	if _, err := Validate(directory); err == nil || !strings.Contains(err.Error(), "services_placeholder") {
		t.Fatalf("an unknown top-level field was accepted: %v", err)
	}
	body, _ := os.ReadFile(filepath.Join(directory, BlueprintFile))
	if err := os.WriteFile(filepath.Join(directory, BlueprintFile), []byte(strings.Replace(string(body), "services_placeholder: 0\n", "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Validate(directory)
	if err != nil {
		t.Fatalf("a valid transport declaration was rejected: %v", err)
	}
	blueprint := report.Blueprint
	if blueprint.UsesModel() {
		t.Fatal("an environment without MODEL_BASE_URL is treated as a model environment")
	}
	if !blueprint.InterfaceUsesTLS() || blueprint.Limits.HandshakeRecords() != 50 || blueprint.Limits.Probes() != 20 {
		t.Fatalf("unexpected interface or limits: %+v", blueprint.Limits)
	}
	listeners := blueprint.ApplicationListeners()
	if len(listeners) != 3 || listeners[0].ID != InterfaceListenerID || listeners[0].Address != "127.0.0.1:8443" || listeners[0].Default != "pq" ||
		listeners[1].ID != "orders-grpc" || listeners[1].Protocol != "grpc" || strings.Join(listeners[1].ALPN, ",") != "h2" ||
		listeners[2].ID != "orders-raw" || listeners[2].Protocol != "tls" || listeners[2].Default != "interceptor-default" {
		t.Fatalf("unexpected listeners: %+v", listeners)
	}
	services := blueprint.TransportInterfaces()
	if len(services) != 1 || services[0].ID != "fixture" || !services[0].Switchable || services[0].Protocol != "https" || services[0].Start != "direct" || services[0].Default != "pq" {
		t.Fatalf("unexpected service transport: %+v", services)
	}
	levels, err := blueprint.EncryptionLevels()
	if err != nil || len(levels) != 7 || levels[1].ID != "interceptor-default" || levels[1].Certificate != "ecdsa-p256" || len(levels[1].KeyExchanges) == 0 || len(levels[1].CipherSuites) == 0 {
		t.Fatalf("levels are not exported in applied form: %+v %v", levels, err)
	}
	operation := blueprint.Application.Interface.Operations[1]
	if strings.Join(operation.PathParameters(), ",") != "order_id,item" || !operation.ForwardsRequestHeader("x-tenant-id") || operation.ForwardsRequestHeader("X-Other") {
		t.Fatalf("unexpected request shape: %+v", operation)
	}
}

// An environment that uses none of the additions keeps its sealed form: no new
// field appears in it, so its digest does not change.
func TestEnvironmentWithoutTransportDeclarationsIsUnchanged(t *testing.T) {
	directory := testBlueprint(t, "network:\n  dns: {enabled: true, unknown_policy: nxdomain}\n  tls: {enabled: true, trust_mode: auto}\n")
	report, err := Validate(directory)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(report.Blueprint)
	if err != nil {
		t.Fatal(err)
	}
	for _, added := range []string{"encryption", "certificate_algorithms", "application_identities", "application_trust_asset", "listeners", "max_handshake_records", "max_probes", "server_name", "request_headers", "response_headers", `"query"`} {
		if strings.Contains(string(encoded), added) {
			t.Fatalf("an unchanged environment now serializes %s: %s", added, encoded)
		}
	}
	blueprint := report.Blueprint
	if !blueprint.UsesModel() || strings.Join(blueprint.Network.TLS.Algorithms(), ",") != DefaultCertificateAlgorithm || blueprint.Limits.HandshakeRecords() != 10_000 || blueprint.Limits.Probes() != 2_000 {
		t.Fatal("defaults are not applied through the accessors")
	}
	services := blueprint.TransportInterfaces()
	if len(services) != 1 || services[0].Switchable || services[0].Default != "interceptor-default" {
		t.Fatalf("a service without encryption must use the built-in level and not be switchable: %+v", services)
	}
}

func TestTransportDeclarationsAreRejectedWithTheReason(t *testing.T) {
	levels := func(extra string) string { return transportNetwork + extra }
	for name, test := range map[string]struct {
		edit     map[string]string
		extra    string
		expected string
	}{
		"levels without TLS":                {nil, "network:\n  tls:\n    encryption_levels:\n      - {id: unavailable, behavior: refuse}\n", "require enabled: true"},
		"unknown key exchange":              {nil, levels("      - {id: bad, min_version: TLS1.3, max_version: TLS1.3, key_exchanges: [X25519Kyber768], certificate: ecdsa-p256}\n"), "X25519Kyber768"},
		"key exchange in the wrong case":    {nil, levels("      - {id: bad, min_version: TLS1.3, max_version: TLS1.3, key_exchanges: [X25519], certificate: ecdsa-p256}\n"), "X25519"},
		"post-quantum exchange at TLS 1.2":  {nil, levels("      - {id: bad, min_version: TLS1.2, max_version: TLS1.2, key_exchanges: [X25519MLKEM768], certificate: ecdsa-p256}\n"), `encryption level "bad" cannot complete a handshake as a server: tls:`},
		"ML-DSA certificate at TLS 1.2":     {nil, levels("      - {id: bad, min_version: TLS1.2, max_version: TLS1.2, key_exchanges: [x25519], certificate: ml-dsa-65}\n"), "ML-DSA certificates require TLS 1.3"},
		"finite-field cipher suite":         {nil, levels("      - {id: bad, min_version: TLS1.2, max_version: TLS1.2, key_exchanges: [x25519], cipher_suites: [TLS_DHE_RSA_WITH_AES_128_GCM_SHA256], certificate: ecdsa-p256}\n"), "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"},
		"cipher suites at TLS 1.3":          {nil, levels("      - {id: bad, min_version: TLS1.3, max_version: TLS1.3, key_exchanges: [x25519], cipher_suites: [TLS_AES_128_GCM_SHA256], certificate: ecdsa-p256}\n"), "cipher_suites"},
		"undeclared certificate algorithm":  {nil, levels("      - {id: bad, min_version: TLS1.3, max_version: TLS1.3, key_exchanges: [x25519], certificate: rsa-2048}\n"), "rsa-2048"},
		"redefined built-in level":          {nil, levels("      - {id: interceptor-default, behavior: refuse}\n"), "redefines the built-in level"},
		"duplicate level":                   {nil, levels("      - {id: pq, behavior: refuse}\n"), `"pq" is duplicated`},
		"refuse with parameters":            {nil, levels("      - {id: bad, behavior: refuse, min_version: TLS1.3}\n"), "bad"},
		"default outside the levels":        {map[string]string{fixtureFixtures: fixtureFixtures + "    encryption: {default: tls12, levels: [pq]}\n"}, transportNetwork, `default "tls12" is not one of its levels`},
		"undefined level":                   {map[string]string{fixtureFixtures: fixtureFixtures + "    encryption: {default: pq, levels: [pq, hybrid]}\n"}, transportNetwork, `names "hybrid", which network.tls.encryption_levels does not define`},
		"withhold on a TLS-first service":   {map[string]string{fixtureFixtures: fixtureFixtures + "    encryption: {default: pq, levels: [pq, no-encryption]}\n"}, transportNetwork, "withholds encryption, which is valid only for a service whose protocol starts unencrypted"},
		"service encryption without TLS":    {map[string]string{fixtureFixtures: fixtureFixtures + "    encryption: {default: interceptor-default, levels: [interceptor-default]}\n"}, "", "requires network.tls enabled and a declared hostname"},
		"client authentication as a client": {map[string]string{plainInterface: strings.Replace(secureInterface, "tls12]", "tls12, mutual]", 1)}, transportNetwork, "mutual"},
		"https interface without a name":    {map[string]string{plainInterface: "      listen: https://127.0.0.1:8443\n"}, transportNetwork, "server_name must be a DNS name when listen is an https URL"},
		"https interface without TLS":       {map[string]string{plainInterface: "      listen: https://127.0.0.1:8443\n      server_name: orders.internal.test\n"}, "", "requires network.tls enabled"},
		"server name on a plain interface":  {map[string]string{plainInterface: plainInterface + "      server_name: orders.internal.test\n"}, transportNetwork, "valid only when listen is an https URL"},
		"reserved service ID":               {map[string]string{"  - id: fixture\n": "  - id: interface\n"}, transportNetwork, `uses the reserved ID "interface"`},
		"listener ID of a service":          {map[string]string{"  persistence:\n": "  listeners:\n    - {id: fixture, listen: \"127.0.0.1:9443\", server_name: orders.internal.test}\n  persistence:\n"}, transportNetwork, `"fixture" conflicts with`},
		"listener protocol":                 {map[string]string{"  persistence:\n": "  listeners:\n    - {id: orders, listen: \"127.0.0.1:9443\", server_name: orders.internal.test, protocol: mysql}\n  persistence:\n"}, transportNetwork, `protocol "mysql" is not https, grpc or tls`},
		"identity algorithm":                {nil, strings.Replace(transportNetwork, "usage: client, algorithm: ecdsa-p256", "usage: client, algorithm: ed25519", 1), `"ed25519" is not declared in network.tls.certificate_algorithms`},
		"server identity without a name":    {nil, strings.Replace(transportNetwork, ", hostnames: [orders.internal.test]", "", 1), "with usage server requires hostnames"},
		"probe limit":                       {nil, transportNetwork + "limits:\n  max_probes: 100001\n", "limits.max_probes must be between 1 and 100000"},
		"placeholder inside a segment":      {map[string]string{invokeOperation: "      - {id: invoke, method: GET, path: \"/orders/order-{id}\"}\n"}, "", "order-{id}"},
		"repeated placeholder":              {map[string]string{invokeOperation: "      - {id: invoke, method: GET, path: \"/orders/{id}/items/{id}\"}\n"}, "", "id"},
		"colliding templates":               {map[string]string{invokeOperation: "      - {id: invoke, method: GET, path: \"/orders/{id}\"}\n      - {id: other, method: GET, path: \"/orders/{order}\"}\n"}, "", "matches the same requests as operation invoke"},
		"reserved request header":           {map[string]string{invokeOperation: "      - {id: invoke, method: POST, path: /invoke, request_headers: [Host]}\n"}, "", "Host"},
		"emulator without closed DNS":       {map[string]string{"    kind: fixture_http\n": "    kind: tls_endpoint\n", fixtureFixtures: ""}, "network:\n  tls: {enabled: true, trust_mode: auto}\n", "tls_endpoint requires network.dns and network.tls to be enabled"},
		"emulator with an unknown option":   {map[string]string{"    kind: fixture_http\n": "    kind: tls_endpoint\n", fixtureFixtures: "    options: {starttls: true}\n"}, transportNetwork, "starttls"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Validate(transportEnvironment(t, test.edit, test.extra))
			if err == nil || !strings.Contains(err.Error(), test.expected) {
				t.Fatalf("expected a rejection naming %q, got: %v", test.expected, err)
			}
		})
	}
}

// The roots that decide whether an application's certificate verifies are part
// of the seal: changing them, by any route, requires resealing.
func TestApplicationTrustAssetIsSealed(t *testing.T) {
	first, err := tlsprofile.EphemeralChain("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	second, err := tlsprofile.EphemeralChain("ml-dsa-65")
	if err != nil {
		t.Fatal(err)
	}
	directory := transportEnvironment(t, nil, strings.Replace(transportNetwork, "    trust_mode: auto\n", "    trust_mode: auto\n    application_trust_asset: assets/roots.pem\n", 1))
	asset := filepath.Join(directory, "assets", "roots.pem")
	write := func(path string, content []byte) {
		t.Helper()
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rejected := func(expected string) {
		t.Helper()
		if _, err := Validate(directory); err == nil || !strings.Contains(err.Error(), "application_trust_asset") || !strings.Contains(err.Error(), expected) {
			t.Fatalf("expected a trust asset error with %q, got %v", expected, err)
		}
	}
	rejected("no such file")
	write(asset, []byte("not a certificate"))
	rejected("roots.pem")
	write(asset, first.Root)
	if _, _, err := Seal(directory, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	write(asset, second.Root)
	if _, _, err := Verify(directory); err == nil {
		t.Fatal("changed trust roots still match the seal")
	}
	// A link would be sealed by name only.
	if err := os.Remove(asset); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(directory, "assets", "target.pem"), first.Root)
	if err := os.Symlink("target.pem", asset); err != nil {
		t.Fatal(err)
	}
	rejected("regular file")
}
