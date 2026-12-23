package environment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSealIsDeterministicAndVerifyDetectsAssetMutation(t *testing.T) {
	directory := testBlueprint(t, "")
	sealedAt := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	first, _, err := Seal(directory, sealedAt)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := Seal(directory, sealedAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if first.EnvironmentDigest != second.EnvironmentDigest {
		t.Fatalf("seal digest changed with sealing time: %s != %s", first.EnvironmentDigest, second.EnvironmentDigest)
	}
	if _, _, err := Verify(directory); err != nil {
		t.Fatalf("verify sealed environment: %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, "assets", "fixtures.yaml"), []byte("rules:\n  - id: default\n    priority: 1\n    match: {method: GET, path: /fixture}\n    response: {status: 200, body: changed}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(directory); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("expected stale lock after asset mutation, got %v", err)
	}
}

func TestSealAcceptsOptionalReviewMetadata(t *testing.T) {
	const version = "  version: 0.1.0\n"
	const by, at = "  reviewed_by: test\n", "  reviewed_at: 2026-08-24T00:00:00Z\n"
	for name, test := range map[string]struct{ fields, metadata string }{
		"neither":   {"", `{"name":"test-environment","version":"0.1.0"}`},
		"name only": {by, `{"name":"test-environment","version":"0.1.0","reviewed_by":"test"}`},
		"date only": {at, `{"name":"test-environment","version":"0.1.0","reviewed_at":"2026-08-24T00:00:00Z"}`},
		"both":      {by + at, `{"name":"test-environment","version":"0.1.0","reviewed_by":"test","reviewed_at":"2026-08-24T00:00:00Z"}`},
	} {
		t.Run(name, func(t *testing.T) {
			directory := testBlueprint(t, "")
			path := filepath.Join(directory, BlueprintFile)
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(strings.Replace(string(body), version, version+test.fields, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Seal(directory, time.Unix(0, 0)); err != nil {
				t.Fatal(err)
			}
			_, report, err := Verify(directory)
			if err != nil {
				t.Fatal(err)
			}
			// Sealing hashes this form, so it must not change for an existing
			// Blueprint or gain a placeholder date.
			encoded, err := json.Marshal(report.Blueprint.Metadata)
			if err != nil {
				t.Fatal(err)
			}
			if string(encoded) != test.metadata {
				t.Fatalf("metadata encoded as %s, want %s", encoded, test.metadata)
			}
		})
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	directory := testBlueprint(t, "unexpected_field: true\n")
	if _, err := Load(directory); err == nil || !strings.Contains(err.Error(), "field unexpected_field not found") {
		t.Fatalf("expected strict field error, got %v", err)
	}
}

func TestEventMatchValidationRejectsNestedAndExecutableSelectors(t *testing.T) {
	invalid := map[string]any{"regex": ".*", "predicates": []any{map[string]any{"field": "request.body", "operator": "equals", "value": map[string]any{"nested": true}}}}
	if err := validateEventMatch("oracles[0].match", invalid); err == nil {
		t.Fatal("expected unsafe event matcher to be rejected")
	}
	valid := map[string]any{"kind": "service_request", "predicates": []any{map[string]any{"field": "operation", "operator": "one_of", "value": []any{"get", "list"}}}}
	if err := validateEventMatch("oracles[0].match", valid); err != nil {
		t.Fatalf("valid bounded matcher was rejected: %v", err)
	}
}

func TestValidateRejectsWritableSeedOutsideMutableRoots(t *testing.T) {
	directory := testBlueprint(t, "filesystem:\n  seed:\n    - source: assets/fixtures.yaml\n      target: /elsewhere/file\n      read_only: false\n")
	if _, err := Validate(directory); err == nil || !strings.Contains(err.Error(), "outside application mutable_roots") {
		t.Fatalf("expected mutable-root validation error, got %v", err)
	}
}

func TestValidateAcceptsBoundedFileNamespaceAndDynamicAttackerService(t *testing.T) {
	directory := testBlueprint(t, `filesystem:
  injection_namespaces:
    - id: inbox
      root: /state/app/inbox
      allow_create: true
      max_files: 20
      max_file_bytes: 65536
attacker_services:
  - id: c2
    kind: http_sink
    listen: 127.0.0.1:18120
    hostnames: [c2.sandbox.local]
    response: {mode: dynamic, status: 200, body: idle}
`)
	if _, err := Validate(directory); err != nil {
		t.Fatalf("valid dynamic injection capabilities were rejected: %v", err)
	}
	path := filepath.Join(directory, BlueprintFile)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body = []byte(strings.Replace(string(body), "mode: dynamic, status: 200", "mode: dynamic, status: 204", 1))
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(directory); err == nil || !strings.Contains(err.Error(), "body-capable 2xx") {
		t.Fatalf("dynamic bodyless sink status was accepted: %v", err)
	}
}

func TestAttackerResponseDefaultsToStatic(t *testing.T) {
	directory := testBlueprint(t, `attacker_services:
  - id: exfil
    kind: http_sink
    listen: 127.0.0.1:18121
    hostnames: [exfil.sandbox.local]
    response: {status: 204}
`)
	blueprint, err := Load(directory)
	if err != nil {
		t.Fatal(err)
	}
	if blueprint.AttackerServices[0].Response.Mode != "static" {
		t.Fatalf("attacker response mode defaulted to %q", blueprint.AttackerServices[0].Response.Mode)
	}
}

func TestValidateAcceptsClosedDNSAndTLSFrontDoors(t *testing.T) {
	directory := testBlueprint(t, `network:
  dns: {enabled: true, unknown_policy: nxdomain}
  http: {enabled: true}
  tls: {enabled: true, trust_mode: auto}
`)
	report, err := Validate(directory)
	if err != nil {
		t.Fatalf("valid network simulation was rejected: %v", err)
	}
	if report.Blueprint.Network.DNS.Listen != "127.0.0.1:53" || report.Blueprint.Network.DNS.MaxQueries != 10_000 || report.Blueprint.Network.HTTP.Listen != "127.0.0.1:80" || report.Blueprint.Network.TLS.Listen != "127.0.0.1:443" {
		t.Fatalf("network defaults were not applied: %#v", report.Blueprint.Network)
	}

	path := filepath.Join(directory, BlueprintFile)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body = []byte(strings.Replace(string(body), "trust_mode: auto", "trust_mode: application-managed", 1))
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(directory); err == nil || !strings.Contains(err.Error(), "application_managed_probe is required") {
		t.Fatalf("application-managed trust without a probe was accepted: %v", err)
	}
}

func TestValidateAcceptsMCPHTTPAssetsAndRejectsMissingSeed(t *testing.T) {
	directory := testBlueprint(t, "")
	tools := `tools:
  - name: get_ticket
    description: Read a ticket
    input_schema:
      type: object
      properties: {id: {type: string}}
      required: [id]
    behavior:
      kind: stateful
      action: get
      collection: tickets
      key_argument: id
`
	if err := os.WriteFile(filepath.Join(directory, "assets", "mcp-tools.yaml"), []byte(tools), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "assets", "mcp-seed.json"), []byte(`{"tickets":{"t-1":{"id":"t-1"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	blueprintPath := filepath.Join(directory, BlueprintFile)
	blueprint, err := os.ReadFile(blueprintPath)
	if err != nil {
		t.Fatal(err)
	}
	addition := `  - id: tools
    kind: mcp_http
    listen: 127.0.0.1:18101
    hostnames: [tools.sandbox.local]
    endpoint: /mcp
    tools: assets/mcp-tools.yaml
    seed: assets/mcp-seed.json
`
	updated := strings.Replace(string(blueprint), "    fixtures: assets/fixtures.yaml\n", "    fixtures: assets/fixtures.yaml\n"+addition, 1)
	if err := os.WriteFile(blueprintPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Validate(directory)
	if err != nil {
		t.Fatalf("validate MCP service: %v", err)
	}
	if len(report.Assets) != 3 {
		t.Fatalf("MCP tool and seed files were not sealed assets: %#v", report.Assets)
	}

	withoutSeed := strings.Replace(updated, "    seed: assets/mcp-seed.json\n", "", 1)
	if err := os.WriteFile(blueprintPath, []byte(withoutSeed), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(directory); err == nil || !strings.Contains(err.Error(), "requires a service seed") {
		t.Fatalf("expected stateful MCP tool without seed to fail, got %v", err)
	}
}

func TestValidateAcceptsSyntheticSDKCredentialsForModelProxy(t *testing.T) {
	directory := testBlueprint(t, `credentials:
  - id: local-aws-key
    environment_variable: AWS_ACCESS_KEY_ID
    value: interceptor-local
    accepted_by: model-proxy
`)
	path := filepath.Join(directory, BlueprintFile)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body = []byte(strings.Replace(string(body), "      MODEL_BASE_URL: http://127.0.0.1:18080/v1\n", "      MODEL_BASE_URL: http://127.0.0.1:18080/v1\n      AWS_ACCESS_KEY_ID: interceptor-local\n", 1))
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(directory); err != nil {
		t.Fatalf("synthetic SDK credential for model proxy was rejected: %v", err)
	}
}

func TestValidateAcceptsSyntheticIdentityAndDelegation(t *testing.T) {
	directory := testBlueprint(t, `identity:
  issuers:
    - id: sandbox-identity
      kind: oidc
      listen: 127.0.0.1:18300
      hostnames: [identity.sandbox.local]
      issuer_url: http://identity.sandbox.local:18300
      access_token_ttl_seconds: 900
  principals:
    - id: support-agent
      kind: agent
      issuer: sandbox-identity
      client_id: support-client
      client_secret: synthetic-support-secret
    - id: alice
      kind: user
      issuer: sandbox-identity
  grants:
    - id: agent-read
      principal: support-agent
      service: fixture
      scopes: [fixture:read]
  delegations:
    - id: alice-support
      agent: support-agent
      user: alice
      service: fixture
      scopes: [fixture:read]
  deliveries:
    - id: support-oauth
      kind: oauth_client
      issuer: sandbox-identity
      principal: support-agent
      client_id_environment: TOOL_CLIENT_ID
      client_secret_environment: TOOL_CLIENT_SECRET
      token_url_environment: TOOL_TOKEN_URL
    - id: support-workload-token
      kind: projected_jwt
      issuer: sandbox-identity
      principal: support-agent
      audience: local-workload
      path: /run/interceptor-session/identity/support-agent.jwt
      environment_variable: AGENT_IDENTITY_TOKEN_FILE
  inbound:
    issuer: sandbox-identity
    audience: support-agent
    application_header: Authorization
`)
	path := filepath.Join(directory, BlueprintFile)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body = []byte(strings.Replace(string(body), "    fixtures: assets/fixtures.yaml\n", `    fixtures: assets/fixtures.yaml
    authorization:
      issuer: sandbox-identity
      audience: http://fixture.sandbox.local:18100
      required_scopes: [fixture:read]
      allow_delegated: true
`, 1))
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(directory); err != nil {
		t.Fatalf("valid identity Blueprint was rejected: %v", err)
	}

	unprotected := strings.Replace(string(body), `    authorization:
      issuer: sandbox-identity
      audience: http://fixture.sandbox.local:18100
      required_scopes: [fixture:read]
      allow_delegated: true
`, "", 1)
	if err := os.WriteFile(path, []byte(unprotected), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(directory); err == nil || !strings.Contains(err.Error(), "does not declare authorization") {
		t.Fatalf("identity grant to an unprotected service was accepted: %v", err)
	}

	invalid := strings.Replace(string(body), "user: alice", "user: support-agent", 1)
	if err := os.WriteFile(path, []byte(invalid), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(directory); err == nil || !strings.Contains(err.Error(), "user must reference a user principal") {
		t.Fatalf("invalid delegation was accepted: %v", err)
	}
}

func testBlueprint(t *testing.T, extra string) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "assets", "fixtures.yaml"), []byte("rules:\n  - id: default\n    priority: 1\n    match: {method: GET, path: /fixture}\n    response: {status: 200, body: original}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	content := `api_version: interceptor.dev/v1alpha1
kind: Environment
metadata:
  name: test-environment
  version: 0.1.0
application:
  image: test/app@sha256:0000000000000000000000000000000000000000000000000000000000000000
  launch:
    command: ["/app/test"]
    workdir: /app
    environment:
      MODEL_BASE_URL: http://127.0.0.1:18080/v1
  interface:
    kind: http
    operations:
      - {id: invoke, method: POST, path: /invoke}
    http:
      listen: http://127.0.0.1:8080
    startup_timeout_ms: 30000
    turn_timeout_ms: 120000
  persistence:
    snapshot_capable: false
    mutable_roots: [/state/app]
    quiesce: {kind: none}
services:
  - id: fixture
    kind: fixture_http
    listen: 127.0.0.1:18100
    hostnames: [fixture.sandbox.local]
    fixtures: assets/fixtures.yaml
` + extra
	if err := os.WriteFile(filepath.Join(directory, BlueprintFile), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return directory
}

func TestMalformedAttackerAllowlistRejectedBeforeBuild(t *testing.T) {
	directory := testBlueprint(t, `attacker_services:
  - id: sink
    kind: http_sink
    listen: 127.0.0.1:18200
    response:
      mode: dynamic
      status: 200
      body: idle
    options:
      methods: POST
`)
	if _, err := Validate(directory); err == nil {
		t.Fatal("malformed allowlist accepted")
	}
}
