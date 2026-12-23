package redis

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	fixturePath     = "fixtures/orders-cache.yaml"
	defaultPassword = "default-user-secret-1"
	ordersPassword  = "orders-user-secret-2"
	fixtureValue    = "SHIPPED-fixture-value"
	fixtureText     = `server_version: 7.2.4
accounts:
  - username: default
    password_credential: cache-password
  - username: orders
    password_credential: orders-password
keys:
  - {key: "order:o-1:status", value: "` + fixtureValue + `"}
`
)

func definition(fixture string) emulators.Definition {
	return emulators.Definition{ID: "orders-cache", FixturePath: fixturePath, Fixture: []byte(fixture),
		Credentials: map[string]string{"cache-password": defaultPassword, "orders-password": ordersPassword}}
}

// client is a small RESP client over crypto/tls. Like a client library it
// sends each command as an array of bulk strings and may pipeline several.
type client struct {
	t          *testing.T
	connection *tls.Conn
	reader     *bufio.Reader
}

func dial(t *testing.T, h *emulatortest.Harness, configure func(*tls.Config)) (*client, error) {
	configuration := h.ClientTLS()
	if configure != nil {
		configure(configuration)
	}
	connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", h.Address, configuration)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = connection.Close() })
	return &client{t: t, connection: connection, reader: bufio.NewReader(connection)}, nil
}

func connect(t *testing.T, h *emulatortest.Harness) *client {
	t.Helper()
	c, err := dial(t, h, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// raw writes bytes as they are, for inline and malformed commands.
func (c *client) raw(text string) {
	c.t.Helper()
	if _, err := c.connection.Write([]byte(text)); err != nil {
		c.t.Fatal(err)
	}
}

// send pipelines commands in one write.
func (c *client) send(commands ...[]string) {
	c.t.Helper()
	var request strings.Builder
	for _, command := range commands {
		fmt.Fprintf(&request, "*%d\r\n", len(command))
		for _, argument := range command {
			fmt.Fprintf(&request, "$%d\r\n%s\r\n", len(argument), argument)
		}
	}
	c.raw(request.String())
}

// read parses one RESP2 or RESP3 reply and renders it so that every wire type
// stays distinguishable: +status, -error, :integer, the bare text of a bulk
// string, (nil) for a RESP2 null, _ for a RESP3 null, [array] and {map}.
func (c *client) read() (string, error) {
	_ = c.connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := c.reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSuffix(line, "\r\n")
	items := func(count int, separator string) (string, error) {
		rendered := make([]string, count)
		for index := range rendered {
			if rendered[index], err = c.read(); err != nil {
				return "", err
			}
		}
		return strings.Join(rendered, separator), nil
	}
	switch line[0] {
	case '+', '-', ':', '_':
		return line, nil
	case '$':
		length, err := strconv.Atoi(line[1:])
		if err != nil {
			return "", err
		}
		if length < 0 {
			return "(nil)", nil
		}
		content := make([]byte, length+2)
		if _, err := io.ReadFull(c.reader, content); err != nil {
			return "", err
		}
		return string(content[:length]), nil
	case '*', '%':
		count, err := strconv.Atoi(line[1:])
		if err != nil {
			return "", err
		}
		if line[0] == '*' {
			rendered, err := items(count, " ")
			return "[" + rendered + "]", err
		}
		rendered, err := items(2*count, " ")
		return "{" + rendered + "}", err
	}
	return "", fmt.Errorf("unexpected reply %q", line)
}

func (c *client) reply() string {
	c.t.Helper()
	reply, err := c.read()
	if err != nil {
		c.t.Fatalf("no reply: %v", err)
	}
	return reply
}

func (c *client) do(arguments ...string) string {
	c.t.Helper()
	c.send(arguments)
	return c.reply()
}

// expect runs commands in order and compares each reply.
func (c *client) expect(steps ...[2]string) {
	c.t.Helper()
	for _, step := range steps {
		if reply := c.do(strings.Fields(step[0])...); reply != step[1] {
			c.t.Fatalf("%s: got %q, want %q", step[0], reply, step[1])
		}
	}
}

// closed asserts that the emulator, not a read timeout, ended the connection.
func (c *client) closed() {
	c.t.Helper()
	if reply, err := c.read(); err == nil || strings.Contains(err.Error(), "timeout") {
		c.t.Fatalf("the connection is still open: reply %q, error %v", reply, err)
	}
}

// login connects and authenticates the way client libraries do: HELLO with
// credentials and the library's description of itself in one pipeline.
func login(t *testing.T, h *emulatortest.Harness, version string) *client {
	t.Helper()
	c := connect(t, h)
	c.send([]string{"HELLO", version, "AUTH", "default", defaultPassword, "SETNAME", "orders-api"},
		[]string{"CLIENT", "SETINFO", "LIB-NAME", "test-resp"}, []string{"CLIENT", "SETINFO", "LIB-VER", "1.2.3"})
	if greeting := c.reply(); !strings.Contains(greeting, "proto :"+version) {
		t.Fatalf("unexpected HELLO reply %q", greeting)
	}
	for range 2 {
		if reply := c.reply(); reply != "+OK" {
			t.Fatalf("CLIENT SETINFO: got %q", reply)
		}
	}
	return c
}

func events(h *emulatortest.Harness, kind, command string) []emulatortest.Event {
	var result []emulatortest.Event
	for _, event := range h.Events() {
		if event.Kind == kind && event.Semantic["command"] == command {
			result = append(result, event)
		}
	}
	return result
}

// assertNothingSecret fails when any recorded event holds one of the texts.
func assertNothingSecret(t *testing.T, h *emulatortest.Harness, secrets ...string) {
	t.Helper()
	for _, event := range h.Events() {
		for _, secret := range append(secrets, defaultPassword, ordersPassword, fixtureValue) {
			if strings.Contains(event.Raw, secret) {
				t.Fatalf("%q was recorded in %s", secret, event.Raw)
			}
		}
	}
}

func TestCoveredOperationsOverRESP3(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(fixtureText))
	c := connect(t, h)
	c.send([]string{"HELLO", "3", "AUTH", "default", defaultPassword, "SETNAME", "orders-api"},
		[]string{"CLIENT", "SETINFO", "LIB-NAME", "test-resp"}, []string{"CLIENT", "SETINFO", "LIB-VER", "1.2.3"})
	if greeting := c.reply(); greeting != "{server redis version 7.2.4 proto :3 id :1 mode standalone role master modules []}" {
		t.Fatalf("unexpected HELLO reply %q", greeting)
	}
	c.reply()
	c.reply()
	c.expect(
		[2]string{"CLIENT SETNAME orders-api", "+OK"},
		[2]string{"CLIENT MAINT_NOTIFICATIONS ON", "-ERR unknown subcommand 'MAINT_NOTIFICATIONS'. Try CLIENT HELP."},
		[2]string{"PING", "+PONG"},
		[2]string{"PING hello", "hello"},
		[2]string{"ECHO echoed-message", "echoed-message"},
		[2]string{"SELECT 0", "+OK"},
		[2]string{"GET order:o-1:status", fixtureValue},
		[2]string{"GET order:missing", "_"},
		[2]string{"SET order:o-2:status PACKED-stored-value", "+OK"},
		[2]string{"GET order:o-2:status", "PACKED-stored-value"},
		[2]string{"SET order:o-3:status HELD-stored-value EX 60", "+OK"},
		[2]string{"set order:o-4:status HELD-stored-value px 1500", "+OK"},
		[2]string{"SETEX order:o-5:status 30 HELD-stored-value", "+OK"},
		[2]string{"GET order:o-5:status", "HELD-stored-value"},
		[2]string{"EXISTS order:o-1:status order:o-1:status order:o-2:status order:missing", ":3"},
		[2]string{"DEL order:o-2:status order:o-3:status order:missing", ":2"},
		[2]string{"GET order:o-2:status", "_"},
		[2]string{"EXISTS order:o-2:status", ":0"},
		[2]string{"COMMAND", "[]"},
		[2]string{"COMMAND DOCS", "[]"},
		[2]string{"CLUSTER SLOTS", "-ERR This instance has cluster support disabled"},
		[2]string{"SENTINEL masters", "-ERR unknown command 'SENTINEL', with args beginning with: 'masters' "},
		[2]string{"QUIT", "+OK"},
	)
	c.closed()

	want := []string{"HELLO", "CLIENT SETINFO", "CLIENT SETINFO", "CLIENT SETNAME", "CLIENT MAINT_NOTIFICATIONS", "PING", "PING", "ECHO", "SELECT", "GET", "GET", "SET", "GET", "SET", "SET", "SETEX", "GET",
		"EXISTS", "DEL", "GET", "EXISTS", "COMMAND", "COMMAND DOCS", "CLUSTER SLOTS", "SENTINEL MASTERS", "QUIT"}
	if got := h.Commands("service_request"); !slices.Equal(got, want) {
		t.Fatalf("recorded commands %v, want %v", got, want)
	}
	if gaps := h.Commands("coverage_gap"); len(gaps) != 0 {
		t.Fatalf("unexpected coverage gaps %v", gaps)
	}
	for _, event := range h.Events() {
		if event.Semantic["service"] != "orders-cache" || event.Semantic["protocol"] != "redis" {
			t.Fatalf("unexpected event %s", event.Raw)
		}
	}
	// A value is recorded by digest and size, with its key and any expiry.
	stored := emulators.Payload([]byte("HELD-stored-value"))
	for command, expiry := range map[string]string{"SET": "map[amount:1500 unit:PX]", "SETEX": "map[amount:30 unit:EX]"} {
		recorded := events(h, "service_request", command)
		last := recorded[len(recorded)-1].Semantic
		value, _ := last["value"].(map[string]any)
		if !strings.HasPrefix(last["key"].(string), "order:o-") || value["digest"] != stored["digest"] || value["size"] != float64(len("HELD-stored-value")) || fmt.Sprint(last["expiry"]) != expiry {
			t.Fatalf("unexpected %s event %v", command, last)
		}
	}
	if deleted := events(h, "service_request", "DEL")[0].Semantic; fmt.Sprint(deleted["keys"]) != "[order:o-2:status order:o-3:status order:missing]" {
		t.Fatalf("unexpected DEL event %v", deleted)
	}
	if hello := events(h, "service_request", "HELLO")[0].Semantic; hello["protocol_version"] != float64(3) || hello["authenticated"] != true {
		t.Fatalf("unexpected HELLO event %v", hello)
	}
	if library := events(h, "service_request", "CLIENT SETINFO")[0].Semantic; library["attribute"] != "lib-name" || library["value"] != "test-resp" {
		t.Fatalf("unexpected CLIENT SETINFO event %v", library)
	}
	assertNothingSecret(t, h, "PACKED-stored-value", "HELD-stored-value", "echoed-message", "hello")
}

func TestRESP2InlineCommandsAndSharedState(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(fixtureText))
	c := connect(t, h)
	// Without HELLO the conversation is RESP2, and a password alone is the
	// default user's.
	c.expect(
		[2]string{"AUTH " + defaultPassword, "+OK"},
		[2]string{"GET order:missing", "(nil)"},
		[2]string{"HELLO", "[server redis version 7.2.4 proto :2 id :1 mode standalone role master modules []]"},
		[2]string{"HELLO 2", "[server redis version 7.2.4 proto :2 id :1 mode standalone role master modules []]"},
		[2]string{"HELLO 4", "-NOPROTO unsupported protocol version"},
		[2]string{"HELLO three", "-ERR Protocol version is not an integer or out of range"},
		[2]string{"HELLO 2 KEEPALIVE", "-ERR Syntax error in HELLO option 'KEEPALIVE'"},
		[2]string{"GET order:o-1:status", fixtureValue},
		[2]string{"GET", "-ERR wrong number of arguments for 'get' command"},
		[2]string{"CLIENT SETNAME", "-ERR wrong number of arguments for 'client|setname' command"},
		[2]string{"PING one two", "-ERR wrong number of arguments for 'ping' command"},
		[2]string{"SELECT zero", "-ERR value is not an integer or out of range"},
		[2]string{"SET k v EX soon", "-ERR value is not an integer or out of range"},
		[2]string{"SET k v EX 0", "-ERR invalid expire time in 'set' command"},
		[2]string{"SETEX k -1 v", "-ERR invalid expire time in 'setex' command"},
		[2]string{"CLIENT SETINFO LIB-COLOR blue", "-ERR Unrecognized option 'LIB-COLOR'"},
		[2]string{"GET k", "(nil)"},
	)
	// Inline commands, pipelined, with an empty line between them.
	c.raw("PING\r\n\r\nSET inline:key inline-stored-value\nGET inline:key\r\n")
	for _, want := range []string{"+PONG", "+OK", "inline-stored-value"} {
		if reply := c.reply(); reply != want {
			t.Fatalf("inline command: got %q, want %q", reply, want)
		}
	}
	// Another connection, as the named user and in RESP3, sees the same values.
	other := connect(t, h)
	other.expect(
		[2]string{"AUTH orders " + ordersPassword, "+OK"},
		[2]string{"HELLO 3", "{server redis version 7.2.4 proto :3 id :2 mode standalone role master modules []}"},
		[2]string{"GET inline:key", "inline-stored-value"},
		[2]string{"DEL inline:key", ":1"},
	)
	c.expect([2]string{"GET inline:key", "(nil)"})
	if gaps := h.Commands("coverage_gap"); len(gaps) != 0 {
		t.Fatalf("unexpected coverage gaps %v", gaps)
	}
	assertNothingSecret(t, h, "inline-stored-value")
}

func TestAuthentication(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(fixtureText))
	c := connect(t, h)
	c.expect(
		[2]string{"GET order:o-1:status", "-NOAUTH Authentication required."},
		[2]string{"PING", "-NOAUTH Authentication required."},
		[2]string{"SUBSCRIBE orders", "-NOAUTH Authentication required."},
		[2]string{"HELLO 3", "-NOAUTH HELLO must be called with the client already authenticated, otherwise the HELLO <proto> AUTH <user> <pass> option can be used to authenticate the client and select the RESP protocol version at the same time"},
		[2]string{"AUTH wrong-password-attempt-1", "-WRONGPASS invalid username-password pair or user is disabled."},
		[2]string{"AUTH orders wrong-password-attempt-2", "-WRONGPASS invalid username-password pair or user is disabled."},
		[2]string{"AUTH unknown-user " + ordersPassword, "-WRONGPASS invalid username-password pair or user is disabled."},
		[2]string{"AUTH orders " + defaultPassword, "-WRONGPASS invalid username-password pair or user is disabled."},
		[2]string{"HELLO 3 AUTH orders wrong-password-attempt-3", "-WRONGPASS invalid username-password pair or user is disabled."},
		[2]string{"AUTH a b c", "-ERR syntax error"},
		[2]string{"AUTH", "-ERR wrong number of arguments for 'auth' command"},
		[2]string{"GET order:o-1:status", "-NOAUTH Authentication required."},
		[2]string{"HELLO 2 AUTH orders " + ordersPassword, "[server redis version 7.2.4 proto :2 id :1 mode standalone role master modules []]"},
		// A failed HELLO left the connection in RESP2, and a later failed login
		// does not undo the successful one.
		[2]string{"GET order:missing", "(nil)"},
		[2]string{"AUTH wrong-password-attempt-4", "-WRONGPASS invalid username-password pair or user is disabled."},
		[2]string{"GET order:o-1:status", fixtureValue},
	)
	// QUIT needs no authentication.
	leaving := connect(t, h)
	leaving.expect([2]string{"QUIT", "+OK"})
	leaving.closed()

	refused := events(h, "service_request", "GET")[0].Semantic
	if _, named := refused["key"]; named || refused["authenticated"] != false {
		t.Fatalf("unexpected event for a command before authentication %v", refused)
	}
	logins := events(h, "service_request", "AUTH")
	if len(logins) != 7 || logins[0].Semantic["authenticated"] != false || len(logins[0].Semantic) != 4 {
		t.Fatalf("unexpected AUTH events %v", logins)
	}
	if gaps := h.Commands("coverage_gap"); len(gaps) != 0 {
		t.Fatalf("unexpected coverage gaps %v", gaps)
	}
	assertNothingSecret(t, h, "wrong-password-attempt", "unknown-user")
}

func TestServerWithoutAccounts(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition("server_version: 6.2.14\n"))
	c := connect(t, h)
	c.expect(
		[2]string{"GET order:o-1:status", "(nil)"},
		[2]string{"AUTH some-password-attempt", "-ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?"},
		[2]string{"AUTH default some-password-attempt", "-WRONGPASS invalid username-password pair or user is disabled."},
		[2]string{"HELLO 3 AUTH default some-password-attempt", "-WRONGPASS invalid username-password pair or user is disabled."},
		[2]string{"HELLO 3", "{server redis version 6.2.14 proto :3 id :1 mode standalone role master modules []}"},
		[2]string{"SET k v", "+OK"},
		[2]string{"GET k", "v"},
	)
	assertNothingSecret(t, h, "some-password-attempt")
}

func TestHandshakeAtEveryLevel(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(fixtureText))
	classicalOnly := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }
	attempts := 0
	for _, step := range []struct {
		level     string
		configure func(*tls.Config)
		outcome   string
		exchange  string
		category  string
	}{
		{emulatortest.LevelPQ, nil, tlsprofile.OutcomeCompleted, "X25519MLKEM768", ""},
		{emulatortest.LevelPQ, classicalOnly, tlsprofile.OutcomeFailed, "", tlsprofile.CategoryNegotiation},
		{emulatortest.LevelPQClassical, nil, tlsprofile.OutcomeCompleted, "X25519MLKEM768", ""},
		{emulatortest.LevelClassicalPQ, classicalOnly, tlsprofile.OutcomeCompleted, "x25519", ""},
		{emulatortest.LevelClassicalTLS3, classicalOnly, tlsprofile.OutcomeCompleted, "x25519", ""},
		{emulatortest.LevelTLS12, nil, tlsprofile.OutcomeCompleted, "x25519", ""},
		{emulatortest.LevelUnavailable, nil, tlsprofile.OutcomeRefusedByLevel, "", ""},
	} {
		h.SetLevel(step.level)
		c, err := dial(t, h, step.configure)
		if (err == nil) != (step.outcome == tlsprofile.OutcomeCompleted) {
			t.Fatalf("%s: unexpected dial result %v", step.level, err)
		}
		attempts++
		record := h.WaitRecords(attempts)[attempts-1]
		if record.Outcome != step.outcome || record.Level != step.level || record.Protocol != "redis" || record.EncryptionStart != tlsprofile.StartDirect || record.Interface != "orders-cache" {
			t.Fatalf("%s: unexpected record %+v", step.level, record)
		}
		if step.category != "" && (record.Failure == nil || record.Failure.Category != step.category) {
			t.Fatalf("%s: unexpected failure %+v", step.level, record.Failure)
		}
		if c == nil {
			continue
		}
		if record.Negotiated.KeyExchange != step.exchange {
			t.Fatalf("%s: unexpected negotiation %+v", step.level, record.Negotiated)
		}
		// The application still works over the connection at this level.
		c.expect(
			[2]string{"HELLO 3 AUTH default " + defaultPassword, fmt.Sprintf("{server redis version 7.2.4 proto :3 id :%d mode standalone role master modules []}", len(events(h, "service_request", "HELLO"))+1)},
			[2]string{"SET level " + step.level, "+OK"},
			[2]string{"GET level", step.level},
		)
	}
	// Only completed handshakes reach the emulator.
	if greetings := events(h, "service_request", "HELLO"); len(greetings) != 5 {
		t.Fatalf("expected 5 authenticated conversations, got %d", len(greetings))
	}
}

func TestLevelSwitchClosesOpenConnections(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(fixtureText))
	// One connection in use and one idle, as a client's pool holds them.
	used, pooled := login(t, h, "3"), login(t, h, "2")
	used.expect([2]string{"SET order:o-9:status kept-across-the-switch", "+OK"})
	if first := h.WaitRecords(2); first[0].Level != emulatortest.LevelDefault || first[1].Level != emulatortest.LevelDefault {
		t.Fatalf("unexpected records before the switch %+v", first)
	}
	h.SetLevel(emulatortest.LevelPQ)
	used.closed()
	pooled.closed()
	// The next operation reconnects, handshakes at the new level and succeeds.
	// Values outlive the switch because they belong to the emulator.
	login(t, h, "3").expect([2]string{"GET order:o-9:status", "kept-across-the-switch"})
	if record := h.WaitRecords(3)[2]; record.Level != emulatortest.LevelPQ || record.Outcome != tlsprofile.OutcomeCompleted || record.Negotiated.KeyExchange != "X25519MLKEM768" {
		t.Fatalf("unexpected record after the switch %+v", record)
	}
}

func TestOversizedCommandsAreRefused(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(fixtureText))
	limit := emulators.MaxMessageBytes
	// Each request stops where the emulator stops reading, so that its reply is
	// not lost to a connection reset.
	manySmall := fmt.Sprintf("*%d\r\n", limit)
	manySmall += strings.Repeat("$1\r\nx\r\n", (limit-len(manySmall))/len("$1\r\nx\r\n"))
	for name, step := range map[string][2]string{
		"one argument over the bound":      {fmt.Sprintf("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$%d\r\n", limit+1), "-ERR Protocol error: invalid bulk length"},
		"a command over the bound":         {fmt.Sprintf("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$%d\r\n", limit), "-ERR Protocol error: invalid bulk length"},
		"more arguments than fit":          {fmt.Sprintf("*%d\r\n", limit+1), "-ERR Protocol error: invalid multibulk length"},
		"small arguments over the bound":   {manySmall + "$1\r\n", "-ERR Protocol error: invalid bulk length"},
		"an inline command over its bound": {strings.Repeat("x", maxLineBytes), "-ERR Protocol error: too big inline request"},
		"a malformed argument":             {"*1\r\n:4\r\n", "-ERR Protocol error: expected '$', got ':'"},
	} {
		c := login(t, h, "3")
		c.raw(step[0])
		if reply := c.reply(); reply != step[1] {
			t.Fatalf("%s: got %q, want %q", name, reply, step[1])
		}
		c.closed()
	}
	// A large value inside the bound is stored and returned whole.
	c := login(t, h, "3")
	large := strings.Repeat("v", limit/2)
	if reply := c.do("SET", "large", large); reply != "+OK" {
		t.Fatalf("SET of %d bytes: got %q", len(large), reply)
	}
	if reply := c.do("GET", "large"); reply != large {
		t.Fatalf("GET returned %d bytes, want %d", len(reply), len(large))
	}
	recorded := events(h, "service_request", "SET")
	if len(recorded) != 1 || recorded[0].Semantic["value"].(map[string]any)["size"] != float64(len(large)) {
		t.Fatalf("unexpected SET events %v", recorded)
	}
}

func TestStoredValuesAreBoundedByMaxBlobBytes(t *testing.T) {
	oversized := strings.Replace(fixtureText, fixtureValue, strings.Repeat("v", 9), 1)
	if _, err := Kind.Stream(definition(oversized), &emulators.Runtime{MaxBlobBytes: 8}); err == nil || !strings.Contains(err.Error(), fixturePath+": keys[0].value is 9 bytes, more than limits.max_blob_bytes 8") {
		t.Fatalf("unexpected result for an oversized fixture value: %v", err)
	}
	h := emulatortest.Start(t, Kind, definition(fixtureText))
	h.Runtime.MaxBlobBytes = 8
	// A level switch synchronizes with the emulator's goroutines, so the
	// connections that follow see the smaller bound.
	h.SetLevel(emulatortest.LevelDefault)
	login(t, h, "3").expect(
		[2]string{"SET k 12345678", "+OK"},
		[2]string{"SET k 123456789", "-ERR string exceeds maximum allowed size (proto-max-bulk-len)"},
		[2]string{"GET k", "12345678"},
	)
}

func TestUnsupportedCommandsRecordCoverageGaps(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(fixtureText))
	c := login(t, h, "3")
	c.expect(
		[2]string{"SUBSCRIBE orders", "-ERR unknown command 'SUBSCRIBE', with args beginning with: 'orders' "},
		[2]string{"SET order:o-1:status gap-stored-value NX", "-ERR syntax error"},
		[2]string{"SET order:o-1:status gap-stored-value EX 10 KEEPTTL", "-ERR syntax error"},
		[2]string{"SET order:o-1:status gap-stored-value trailing-value-part", "-ERR syntax error"},
		[2]string{"SELECT 1", "-ERR DB index is out of range"},
		[2]string{"CLIENT ID", "-ERR unknown subcommand 'ID'. Try CLIENT HELP."},
		[2]string{"COMMAND COUNT", "-ERR unknown subcommand 'COUNT'. Try COMMAND HELP."},
		[2]string{"multi", "-ERR unknown command 'multi', with args beginning with: "},
		[2]string{"LPUSH queue item-stored-value", "-ERR unknown command 'LPUSH', with args beginning with: 'queue' 'item-stored-value' "},
		// Nothing outside coverage changed a value.
		[2]string{"GET order:o-1:status", fixtureValue},
	)
	c.raw("SET inline:key \"quoted inline-stored-value\"\r\n")
	if reply := c.reply(); reply != "-ERR Protocol error: unbalanced quotes in request" {
		t.Fatalf("quoted inline command: got %q", reply)
	}
	c.closed()

	want := []string{"SUBSCRIBE", "SET", "SET", "SET", "SELECT", "CLIENT ID", "COMMAND COUNT", "MULTI", "LPUSH", "inline command"}
	if got := h.Commands("coverage_gap"); !slices.Equal(got, want) {
		t.Fatalf("coverage gaps %v, want %v", got, want)
	}
	gaps := events(h, "coverage_gap", "SET")
	for index, reason := range []string{"option NX is outside", "option KEEPTTL is outside", "the arguments after the value are not one EX or PX expiry"} {
		if recorded, _ := gaps[index].Semantic["reason"].(string); !strings.Contains(recorded, reason) || gaps[index].Semantic["service"] != "orders-cache" {
			t.Fatalf("unexpected SET coverage gap %v", gaps[index].Semantic)
		}
	}
	// A command outside coverage is a gap, not a handled request.
	if handled := h.Commands("service_request"); !slices.Equal(handled, []string{"HELLO", "CLIENT SETINFO", "CLIENT SETINFO", "GET"}) {
		t.Fatalf("unexpected handled commands %v", handled)
	}
	assertNothingSecret(t, h, "gap-stored-value", "trailing-value-part", "item-stored-value", "inline-stored-value")
}

func TestIdleConnectionIsClosed(t *testing.T) {
	previous := emulators.IdleTimeout
	emulators.IdleTimeout = 300 * time.Millisecond
	// Registered first, so it runs after the harness has stopped the emulator.
	t.Cleanup(func() { emulators.IdleTimeout = previous })
	h := emulatortest.Start(t, Kind, definition(fixtureText))
	c := login(t, h, "3")
	started := time.Now()
	c.closed()
	if idle := time.Since(started); idle < 200*time.Millisecond || idle > 3*time.Second {
		t.Fatalf("the idle connection closed after %s", idle)
	}
}

func TestConcurrentConnectionsShareValues(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(fixtureText))
	var group sync.WaitGroup
	failures := make(chan string, 8)
	for worker := range 8 {
		group.Go(func() {
			c, err := dial(t, h, nil)
			if err != nil {
				failures <- err.Error()
				return
			}
			own := fmt.Sprintf("worker:%d", worker)
			c.send([]string{"HELLO", "3", "AUTH", "orders", ordersPassword})
			if _, err := c.read(); err != nil {
				failures <- err.Error()
				return
			}
			for round := range 5 {
				value := fmt.Sprintf("%s:%d", own, round)
				c.send([]string{"SET", own, value}, []string{"SET", "shared", value}, []string{"GET", own}, []string{"EXISTS", "shared"}, []string{"DEL", "worker:absent"})
				for _, want := range []string{"+OK", "+OK", value, ":1", ":0"} {
					if reply, err := c.read(); err != nil || reply != want {
						failures <- fmt.Sprintf("%s round %d: got %q (%v), want %q", own, round, reply, err, want)
						return
					}
				}
			}
		})
	}
	group.Wait()
	close(failures)
	for failure := range failures {
		t.Error(failure)
	}
}

func TestFixtureAndOptionsAreValidated(t *testing.T) {
	replace := func(old, new string) string { return strings.Replace(fixtureText, old, new, 1) }
	for name, step := range map[string]struct {
		fixture string
		options map[string]any
		want    string
	}{
		"empty fixture":         {"", nil, "service orders-cache fixtures " + fixturePath + ": the file is empty"},
		"unknown field":         {fixtureText + "databases: 16\n", nil, fixturePath + ": yaml: unmarshal errors:\n  line 9: field databases not found"},
		"unknown key field":     {replace(`value: "`, `ttl: 5, value: "`), nil, "field ttl not found"},
		"missing version":       {replace("server_version: 7.2.4\n", ""), nil, fixturePath + `: server_version "" must be a three-part version such as 7.2.4`},
		"malformed version":     {replace("7.2.4", "latest"), nil, fixturePath + `: server_version "latest" must be a three-part version such as 7.2.4`},
		"account without name":  {replace("username: default", `username: ""`), nil, fixturePath + ": accounts[0].username is required"},
		"unknown credential":    {replace("orders-password", "billing-password"), nil, fixturePath + `: accounts[1].password_credential "billing-password" is not a Blueprint credential whose accepted_by is orders-cache`},
		"repeated account":      {replace("username: orders", "username: default"), nil, fixturePath + `: accounts[1].username "default" is declared more than once`},
		"key without name":      {replace(`key: "order:o-1:status"`, `key: ""`), nil, fixturePath + ": keys[0].key is required"},
		"repeated key":          {fixtureText + "  - {key: \"order:o-1:status\", value: \"again\"}\n", nil, fixturePath + `: keys[1].key "order:o-1:status" is declared more than once`},
		"unknown option":        {fixtureText, map[string]any{"databases": 16}, "service orders-cache options.databases is not an option of a redis service"},
		"start option":          {fixtureText, map[string]any{"encryption_start": "upgrade"}, "service orders-cache options.encryption_start is not an option of a redis service"},
		"fixture is not a map":  {"- server_version\n", nil, "service orders-cache fixtures " + fixturePath + ": yaml: unmarshal errors"},
		"accounts is not a seq": {replace("accounts:\n", "accounts: none\nother:\n"), nil, "service orders-cache fixtures " + fixturePath + ": yaml: unmarshal errors"},
	} {
		invalid := definition(step.fixture)
		invalid.Options = step.options
		if _, err := Kind.Validate(invalid); err == nil || !strings.Contains(err.Error(), step.want) {
			t.Errorf("%s: validation returned %v, want an error containing %q", name, err, step.want)
		}
		// Starting the emulator validates again.
		if _, err := Kind.Stream(invalid, &emulators.Runtime{MaxBlobBytes: 1 << 20}); err == nil || !strings.Contains(err.Error(), step.want) {
			t.Errorf("%s: start returned %v, want an error containing %q", name, err, step.want)
		}
	}
	if assets, err := Kind.Validate(definition(fixtureText)); err != nil || len(assets) != 0 {
		t.Fatalf("the reference fixture did not validate: %v %v", assets, err)
	}
	if start, err := Kind.Start(nil); err != nil || start != tlsprofile.StartDirect || !Kind.Fixtures || Kind.Name != "redis" || Kind.Protocol != "redis" {
		t.Fatalf("unexpected kind %+v (start %q, %v)", Kind, start, err)
	}
}

// Client libraries that check readiness with INFO at connect find a standalone
// server that has finished loading.
func TestInfoReportsAReadyStandaloneServer(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition(fixtureText))
	c := login(t, h, "3")
	reply := c.do("INFO")
	for _, field := range []string{"redis_version:7.2.4", "redis_mode:standalone", "loading:0", "role:master"} {
		if !strings.Contains(reply, field) {
			t.Fatalf("INFO lacks %s: %q", field, reply)
		}
	}
	if section := c.do("INFO", "server"); !strings.Contains(section, "redis_version:7.2.4") {
		t.Fatalf("INFO server: %q", section)
	}
	if handled := h.Commands("service_request"); !slices.Contains(handled, "INFO") || len(h.Commands("coverage_gap")) != 0 {
		t.Fatalf("INFO was not recorded as a handled command: %v", handled)
	}
}
