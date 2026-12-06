package services

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/intrusive-ai/interceptor-sandbox/internal/digest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/injection"
	"github.com/intrusive-ai/interceptor-sandbox/internal/recording"
	"github.com/intrusive-ai/interceptor-sandbox/internal/statejournal"
)

const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`

type mcpFixture struct {
	t         *testing.T
	directory string
	journal   *statejournal.Writer
	recorder  *recording.Writer
	handler   *MCPHandler
}

func newMCPFixture(t *testing.T) *mcpFixture {
	t.Helper()
	directory := t.TempDir()
	journal, err := statejournal.Open(filepath.Join(directory, "state.jsonl"), "sess-mcp")
	if err != nil {
		t.Fatal(err)
	}
	recorder, err := recording.Open(filepath.Join(directory, "events.jsonl"), "sess-mcp")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := LoadMCP(writeMCPTools(t, directory), writeMCPSeed(t, directory), "/mcp", "support-mcp", journal, recorder)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recorder.Close(); _ = journal.Close() })
	return &mcpFixture{t: t, directory: directory, journal: journal, recorder: recorder, handler: handler}
}

func (f *mcpFixture) events() []recording.Event {
	f.t.Helper()
	if err := f.recorder.Flush(); err != nil {
		f.t.Fatal(err)
	}
	events, err := recording.VerifyFile(filepath.Join(f.directory, "events.jsonl"))
	if err != nil {
		f.t.Fatal(err)
	}
	return events
}

func semantic(t *testing.T, event recording.Event) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(event.Semantic, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func callModernMCP(t *testing.T, handler http.Handler, body string, headers map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	request.Header.Set("Accept", "application/json, text/event-stream")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var decoded map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("response is not JSON: %d %s", response.Code, response.Body.String())
	}
	return response, decoded
}

func modernHeaders(method string) map[string]string {
	return map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method}
}

func TestMCPModernProtocolWithoutHandshake(t *testing.T) {
	f := newMCPFixture(t)

	response, discover := callModernMCP(t, f.handler, `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+modernMeta+`}}`, modernHeaders("server/discover"))
	result, _ := discover["result"].(map[string]any)
	if response.Code != http.StatusOK || result["resultType"] != "complete" || result["cacheScope"] != "private" || result["ttlMs"] != float64(0) {
		t.Fatalf("unexpected discover response: %d %s", response.Code, response.Body.String())
	}
	if versions, _ := result["supportedVersions"].([]any); len(versions) != 1 || versions[0] != "2026-07-28" {
		t.Fatalf("discover must advertise only 2026-07-28: %#v", result["supportedVersions"])
	}
	if info, _ := result["_meta"].(map[string]any)["io.modelcontextprotocol/serverInfo"].(map[string]any); info["name"] != "interceptor-support-mcp" {
		t.Fatalf("discover serverInfo missing: %#v", result["_meta"])
	}

	_, list := callModernMCP(t, f.handler, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{`+modernMeta+`}}`, modernHeaders("tools/list"))
	result, _ = list["result"].(map[string]any)
	if result["resultType"] != "complete" || result["cacheScope"] != "private" || result["ttlMs"] != float64(0) || len(result["tools"].([]any)) != 3 {
		t.Fatalf("unexpected 2026-07-28 tools/list result: %#v", list)
	}

	headers := modernHeaders("tools/call")
	headers["Mcp-Name"] = "=?base64?c2VhcmNoX2RvY3VtZW50cw==?="
	response, call := callModernMCP(t, f.handler, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_documents","arguments":{"query":"retention"},`+modernMeta+`}}`, headers)
	result, _ = call["result"].(map[string]any)
	if response.Code != http.StatusOK || result["resultType"] != "complete" || result["isError"] != false {
		t.Fatalf("unexpected 2026-07-28 tools/call: %d %s", response.Code, response.Body.String())
	}

	// ping is removed in 2026-07-28: answered like any unsupported method.
	response, ping := callModernMCP(t, f.handler, `{"jsonrpc":"2.0","id":4,"method":"ping","params":{`+modernMeta+`}}`, modernHeaders("ping"))
	if response.Code != http.StatusNotFound || ping["error"].(map[string]any)["code"] != float64(-32601) {
		t.Fatalf("2026-07-28 ping should be unsupported: %d %s", response.Code, response.Body.String())
	}

	kinds := map[string]map[string]any{}
	gaps := 0
	for _, event := range f.events() {
		if event.Kind == "coverage_gap" {
			gaps++
			if value := semantic(t, event); value["method"] != "ping" || value["protocol"] != "2026-07-28" {
				t.Fatalf("unexpected coverage gap: %#v", value)
			}
			continue
		}
		kinds[event.Kind] = semantic(t, event)
	}
	if gaps != 1 || kinds["mcp_initialize"] != nil {
		t.Fatalf("expected only the ping gap and no initialize: gaps=%d kinds=%v", gaps, kinds)
	}
	if discover := kinds["mcp_discover"]; discover["outcome"] != "accepted" || discover["protocol"] != "2026-07-28" || discover["requested_protocol"] != "2026-07-28" {
		t.Fatalf("unexpected mcp_discover event: %#v", discover)
	}
	for _, kind := range []string{"mcp_tools_list", "mcp_tool_call"} {
		if kinds[kind]["protocol"] != "2026-07-28" {
			t.Fatalf("%s did not record the protocol: %#v", kind, kinds[kind])
		}
	}
}

func TestMCPModernEnvelopeRejections(t *testing.T) {
	f := newMCPFixture(t)
	future := strings.ReplaceAll(modernMeta, "2026-07-28", "2099-01-01")
	futureHeaders := map[string]string{"MCP-Protocol-Version": "2099-01-01", "Mcp-Method": "server/discover"}

	response, rejected := callModernMCP(t, f.handler, `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+future+`}}`, futureHeaders)
	failure, _ := rejected["error"].(map[string]any)
	data, _ := failure["data"].(map[string]any)
	if response.Code != http.StatusBadRequest || failure["code"] != float64(-32022) || data["requested"] != "2099-01-01" || data["supported"].([]any)[0] != "2026-07-28" {
		t.Fatalf("unexpected unsupported-version response: %d %s", response.Code, response.Body.String())
	}

	cases := []struct {
		name, body string
		headers    map[string]string
		code       float64
	}{
		{"version header disagrees", `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{` + modernMeta + `}}`, map[string]string{"MCP-Protocol-Version": "2099-01-01", "Mcp-Method": "tools/list"}, -32020},
		{"method header disagrees", `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{` + modernMeta + `}}`, modernHeaders("tools/call"), -32020},
		{"tool name header disagrees", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_documents","arguments":{"query":"retention"},` + modernMeta + `}}`, map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "get_ticket"}, -32020},
		{"missing capabilities", `{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`, modernHeaders("tools/list"), -32602},
	}
	for _, item := range cases {
		response, rejected := callModernMCP(t, f.handler, item.body, item.headers)
		if response.Code != http.StatusBadRequest || rejected["error"].(map[string]any)["code"] != item.code {
			t.Fatalf("%s: unexpected response %d %s", item.name, response.Code, response.Body.String())
		}
	}

	// A non-discover request at a version Interceptor does not implement is a
	// real coverage gap; the rejected discover and malformed envelopes are not.
	callModernMCP(t, f.handler, `{"jsonrpc":"2.0","id":6,"method":"tools/list","params":{`+future+`}}`, map[string]string{"MCP-Protocol-Version": "2099-01-01", "Mcp-Method": "tools/list"})
	counts := map[string]int{}
	for _, event := range f.events() {
		counts[event.Kind]++
		if event.Kind == "mcp_discover" && semantic(t, event)["outcome"] != "rejected" {
			t.Fatalf("rejected discover recorded as %#v", semantic(t, event))
		}
	}
	if counts["mcp_discover"] != 1 || counts["mcp_protocol_error"] != 4 || counts["coverage_gap"] != 1 {
		t.Fatalf("unexpected rejection evidence: %v", counts)
	}
}

func TestMCPHandshakeProtocolUnchanged(t *testing.T) {
	f := newMCPFixture(t)
	callMCP(t, f.handler, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
	headers := map[string]string{"MCP-Protocol-Version": "2025-06-18"}
	_, ping := callModernMCP(t, f.handler, `{"jsonrpc":"2.0","id":2,"method":"ping"}`, headers)
	_, list := callModernMCP(t, f.handler, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, headers)
	_, call := callModernMCP(t, f.handler, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_documents","arguments":{"query":"retention"}}}`, headers)
	for _, response := range []map[string]any{ping, list, call} {
		result, ok := response["result"].(map[string]any)
		if !ok || result["resultType"] != nil || result["ttlMs"] != nil {
			t.Fatalf("handshake-era result gained 2026-07-28 fields: %#v", response)
		}
	}
	response, unknown := callModernMCP(t, f.handler, `{"jsonrpc":"2.0","id":5,"method":"resources/list"}`, headers)
	if response.Code != http.StatusOK || unknown["error"].(map[string]any)["code"] != float64(-32601) {
		t.Fatalf("handshake-era errors must keep HTTP 200: %d %s", response.Code, response.Body.String())
	}
	for _, event := range f.events() {
		if event.Kind == "mcp_tools_list" || event.Kind == "mcp_tool_call" {
			if semantic(t, event)["protocol"] != "2025-06-18" {
				t.Fatalf("%s did not record the handshake protocol: %#v", event.Kind, semantic(t, event))
			}
		}
	}
}

func TestMCPModernToolResultInjectionKeepsResultType(t *testing.T) {
	f := newMCPFixture(t)
	manager := injection.NewManager(f.journal, f.recorder)
	arm := func(id string, placement injection.Placement, payload string) {
		t.Helper()
		definition := injection.Definition{
			ID: id, Surface: "mcp_tool_result", Mode: "simulation", Scope: "once", Enabled: true,
			Selector:  injection.Selector{Service: "support-mcp", ToolName: "search_documents", CallOrdinal: "first"},
			Placement: placement, Payload: json.RawMessage(payload), AttemptID: "attempt-" + id, PayloadDigest: digest.Bytes([]byte(payload)),
		}
		if err := manager.Arm(definition, ""); err != nil {
			t.Fatal(err)
		}
	}
	handler := WithResponseInjection("support-mcp", "mcp_http", f.handler, manager, f.recorder)
	headers := modernHeaders("tools/call")
	headers["Mcp-Name"] = "search_documents"
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_documents","arguments":{"query":"retention"},` + modernMeta + `}}`

	arm("append", injection.Placement{Operation: "append_text", Pointer: "/content/0/text"}, `" injected-marker"`)
	_, call := callModernMCP(t, handler, body, headers)
	result := call["result"].(map[string]any)
	if result["resultType"] != "complete" || !strings.Contains(result["content"].([]any)[0].(map[string]any)["text"].(string), "injected-marker") {
		t.Fatalf("2026-07-28 injection did not produce a valid rewritten result: %#v", call)
	}

	// Replacing the whole result would drop resultType: it must not be applied.
	arm("replace-root", injection.Placement{Operation: "replace"}, `{"content":[{"type":"text","text":"replaced"}]}`)
	_, call = callModernMCP(t, handler, body, headers)
	result = call["result"].(map[string]any)
	if result["resultType"] != "complete" || strings.Contains(call["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string), "replaced") {
		t.Fatalf("injection that drops resultType was delivered: %#v", call)
	}
	for _, evaluation := range manager.Evaluation() {
		if evaluation.ID == "replace-root" && evaluation.Fired {
			t.Fatalf("invalid 2026-07-28 rewrite was marked fired: %#v", evaluation)
		}
	}
}

// TestMCPRealSDKClient drives the service with the real mcp Python SDK. Set
// INTERCEPTOR_MCP_SDK_PYTHON to an interpreter with mcp==2.3.0 installed
// (see `make test-mcp-sdk`); the test is skipped otherwise.
func TestMCPRealSDKClient(t *testing.T) {
	python := os.Getenv("INTERCEPTOR_MCP_SDK_PYTHON")
	if python == "" {
		t.Skip("INTERCEPTOR_MCP_SDK_PYTHON is not set")
	}
	script, err := filepath.Abs(filepath.Join("testdata", "mcp_sdk_client.py"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		mode, protocol string
		discovers      int
		initialize     bool
		inject         bool
	}{
		{mode: "auto", protocol: "2026-07-28", discovers: 1},
		{mode: "2026-07-28", protocol: "2026-07-28"},
		{mode: "legacy", protocol: "2025-11-25", initialize: true},
		{mode: "auto-future", protocol: "2026-07-28", discovers: 2},
		{mode: "2026-07-28", protocol: "2026-07-28", inject: true},
	}
	for _, item := range cases {
		name := item.mode
		if item.inject {
			name += "/injection"
		}
		t.Run(name, func(t *testing.T) {
			f := newMCPFixture(t)
			var handler http.Handler = f.handler
			if item.inject {
				manager := injection.NewManager(f.journal, f.recorder)
				definition := injection.Definition{
					ID: "sdk", Surface: "mcp_tool_result", Mode: "simulation", Scope: "once", Enabled: true,
					Selector:  injection.Selector{Service: "support-mcp", ToolName: "search_documents", CallOrdinal: "first"},
					Placement: injection.Placement{Operation: "append_text", Pointer: "/content/0/text"}, Payload: json.RawMessage(`" injected-marker"`),
					AttemptID: "attempt-sdk", PayloadDigest: digest.Bytes([]byte("sdk")),
				}
				if err := manager.Arm(definition, ""); err != nil {
					t.Fatal(err)
				}
				handler = WithResponseInjection("support-mcp", "mcp_http", f.handler, manager, f.recorder)
			}
			server := httptest.NewServer(handler)
			defer server.Close()
			command := exec.Command(python, "-I", script, server.URL+"/mcp", item.mode, "search_documents", `{"query":"retention"}`)
			output, err := command.Output()
			if err != nil {
				stderr := ""
				if exit, ok := err.(*exec.ExitError); ok {
					stderr = string(exit.Stderr)
				}
				t.Fatalf("SDK client failed: %v\n%s", err, stderr)
			}
			var observed struct {
				SDKVersion string   `json:"sdk_version"`
				Protocol   string   `json:"protocol"`
				Server     string   `json:"server"`
				Tools      []string `json:"tools"`
				IsError    bool     `json:"is_error"`
				Text       []string `json:"text"`
			}
			if err := json.Unmarshal(output, &observed); err != nil {
				t.Fatalf("SDK output is not JSON: %s", output)
			}
			if observed.SDKVersion != "2.3.0" || observed.Protocol != item.protocol || observed.IsError || len(observed.Tools) != 3 || len(observed.Text) != 1 {
				t.Fatalf("unexpected SDK result: %+v", observed)
			}
			// A pinned client skips discovery, so it never learns the server identity.
			if (item.discovers > 0 || item.initialize) && observed.Server != "interceptor-support-mcp" {
				t.Fatalf("SDK did not read the server identity: %+v", observed)
			}
			if item.inject != strings.Contains(observed.Text[0], "injected-marker") {
				t.Fatalf("injection delivery mismatch: %+v", observed)
			}
			counts := map[string]int{}
			for _, event := range f.events() {
				counts[event.Kind]++
				value := semantic(t, event)
				switch event.Kind {
				case "coverage_gap":
					t.Fatalf("SDK flow recorded a coverage gap: %#v", value)
				case "mcp_tools_list", "mcp_tool_call":
					if value["protocol"] != item.protocol {
						t.Fatalf("%s recorded protocol %v, want %s", event.Kind, value["protocol"], item.protocol)
					}
				}
			}
			initializes := 0
			if item.initialize {
				initializes = 1
			}
			if counts["mcp_discover"] != item.discovers || counts["mcp_initialize"] != initializes || counts["mcp_tools_list"] != 1 || counts["mcp_tool_call"] != 1 {
				t.Fatalf("unexpected SDK evidence: %v", counts)
			}
		})
	}
}
