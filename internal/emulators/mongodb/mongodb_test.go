package mongodb

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	ordersPassword    = "s3cret-Orders-Pw"
	reportingPassword = "r3porting-Pw-9"
	fixturePath       = "fixtures/orders-docs.yaml"
	ordersFixture     = `
server_version: "7.0.5"
accounts:
  - username: orders_app
    password_credential: orders-docs-password
  - username: reporting
    password_credential: reporting-password
    auth_database: orders
collections:
  - database: orders
    collection: orders
    documents:
      - {_id: "o-1", status: "SHIPPED-stored-value", items: 2, tags: [fragile, gift], total: 19.5, big: 5000000000, paid: true, note: null, customer: {name: Ada, tier: 3}}
      - {_id: "o-2", status: "PENDING-stored-value", items: 2}
      - {_id: "o-3", status: "SHIPPED-stored-value", items: 1}
  - database: orders
    collection: archive
`
)

func definition(fixture string) emulators.Definition {
	return emulators.Definition{ID: "orders-docs", FixturePath: fixturePath, Fixture: []byte(fixture),
		Credentials: map[string]string{"orders-docs-password": ordersPassword, "reporting-password": reportingPassword}}
}

func start(t *testing.T) *emulatortest.Harness {
	t.Helper()
	return emulatortest.Start(t, Kind, definition(ordersFixture))
}

// login connects and authenticates as the orders account.
func login(t *testing.T, h *emulatortest.Harness) *client {
	t.Helper()
	c := connect(t, h)
	if err := c.authenticate("SCRAM-SHA-256", "admin", "orders_app", ordersPassword, true); err != nil {
		t.Fatal(err)
	}
	return c
}

func field[T any](t *testing.T, fields any, key string) T {
	t.Helper()
	value, present := optional[T](fields.(document), key)
	if !present {
		t.Fatalf("field %s is missing or of another type in %v", key, fields)
	}
	return value
}

// ids lists the _id of each document of a batch.
func ids(t *testing.T, batch []any) string {
	t.Helper()
	var result []string
	for _, entry := range batch {
		result = append(result, field[string](t, entry, "_id"))
	}
	return strings.Join(result, ",")
}

func failsWith(t *testing.T, err error, expected code) {
	t.Helper()
	var failure *serverError
	if !errors.As(err, &failure) || failure.code != expected.number || failure.name != expected.name {
		t.Fatalf("expected %s (%d), got %v", expected.name, expected.number, err)
	}
}

// assertNoSecrets fails when evidence holds a password, any part of an
// authentication exchange, or a stored or inserted value.
func assertNoSecrets(t *testing.T, h *emulatortest.Harness, secrets ...string) {
	t.Helper()
	for _, event := range h.Events() {
		for _, secret := range secrets {
			if len(secret) >= 8 && strings.Contains(event.Raw, secret) {
				t.Fatalf("evidence holds %q: %s", secret, event.Raw)
			}
		}
	}
}

func TestConnectAuthenticateAndOperate(t *testing.T) {
	h := start(t)
	c := connect(t, h)

	// A driver's first message: a legacy isMaster that also asks which
	// mechanisms its account supports and tries to authenticate early.
	greeting, err := c.legacy("admin.$cmd", document{{"isMaster", int32(1)}, {"helloOk", true},
		{"client", document{{"driver", document{{"name", "test"}, {"version", "1"}}}}},
		{"compression", []any{"zstd", "snappy"}}, {"saslSupportedMechs", "admin.orders_app"},
		{"speculativeAuthenticate", document{{"saslStart", int32(1)}, {"mechanism", "SCRAM-SHA-256"}, {"payload", binData{data: []byte("n,,n=orders_app,r=abc")}}, {"db", "admin"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if !field[bool](t, greeting, "ismaster") || !field[bool](t, greeting, "helloOk") ||
		field[int32](t, greeting, "maxWireVersion") != 21 || field[int32](t, greeting, "minWireVersion") != 0 ||
		field[int32](t, greeting, "maxMessageSizeBytes") != emulators.MaxMessageBytes ||
		field[int32](t, greeting, "maxBsonObjectSize") != maxDocumentBytes || field[int32](t, greeting, "maxWriteBatchSize") != maxWriteBatch ||
		!equal(field[[]any](t, greeting, "saslSupportedMechs"), []any{"SCRAM-SHA-256", "SCRAM-SHA-1"}) {
		t.Fatalf("unexpected legacy greeting %v", greeting)
	}
	modern, err := c.command("admin", document{{"hello", int32(1)}, {"saslSupportedMechs", "admin.nobody"},
		{"topologyVersion", document{{"counter", int64(0)}}}, {"maxAwaitTimeMS", int32(10000)}})
	if err != nil || !field[bool](t, modern, "isWritablePrimary") {
		t.Fatalf("unexpected hello %v, %v", modern, err)
	}
	// Nothing may suggest a replica set, sessions, compression, an awaitable
	// hello, or an answer to speculative authentication.
	for _, reply := range []document{greeting, modern} {
		for _, absent := range []string{"setName", "hosts", "primary", "msg", "compression", "logicalSessionTimeoutMinutes", "topologyVersion", "speculativeAuthenticate"} {
			if _, present := reply.get(absent); present {
				t.Fatalf("the greeting holds %s: %v", absent, reply)
			}
		}
	}
	if _, present := modern.get("saslSupportedMechs"); present {
		t.Fatalf("mechanisms were listed for an undeclared account: %v", modern)
	}

	// Before login only the handshake commands are served.
	_, err = c.find("orders", "orders")
	failsWith(t, err, unauthorized)
	_, err = c.command("admin", document{{"buildInfo", int32(1)}})
	failsWith(t, err, unauthorized)
	if _, err := c.command("admin", document{{"ping", int32(1)}}); err != nil {
		t.Fatal(err)
	}
	if err := c.authenticate("SCRAM-SHA-256", "admin", "orders_app", ordersPassword, false); err != nil {
		t.Fatal(err)
	}

	build, err := c.command("admin", document{{"buildInfo", int32(1)}})
	if err != nil || field[string](t, build, "version") != "7.0.5" || !equal(field[[]any](t, build, "versionArray"), []any{int32(7), int32(0), int32(5), int32(0)}) {
		t.Fatalf("unexpected buildInfo %v, %v", build, err)
	}

	// Fixture values arrive with their BSON types and in fixture order.
	batch, err := c.find("orders", "orders", element{"filter", document{}})
	if err != nil || ids(t, batch) != "o-1,o-2,o-3" {
		t.Fatalf("unexpected find %v, %v", batch, err)
	}
	// Compared as encoded, so that an int32 cannot pass for a double.
	if expected := (document{{"_id", "o-1"}, {"status", "SHIPPED-stored-value"}, {"items", int32(2)}, {"tags", []any{"fragile", "gift"}}, {"total", 19.5},
		{"big", int64(5000000000)}, {"paid", true}, {"note", nil}, {"customer", document{{"name", "Ada"}, {"tier", int32(3)}}}}); !bytes.Equal(batch[0].(document).encode(), expected.encode()) {
		t.Fatalf("unexpected document %v", batch[0])
	}
	for _, query := range []struct {
		name     string
		options  []element
		expected string
	}{
		{"equality", []element{{"filter", document{{"status", "SHIPPED-stored-value"}}}}, "o-1,o-3"},
		{"two fields", []element{{"filter", document{{"status", "SHIPPED-stored-value"}, {"items", 1.0}}}}, "o-3"},
		{"array member", []element{{"filter", document{{"tags", "gift"}}}}, "o-1"},
		{"whole array", []element{{"filter", document{{"tags", []any{"fragile", "gift"}}}}}, "o-1"},
		{"nested document", []element{{"filter", document{{"customer", document{{"name", "Ada"}, {"tier", int64(3)}}}}}}, "o-1"},
		{"null or missing", []element{{"filter", document{{"note", nil}}}}, "o-1,o-2,o-3"},
		{"no match", []element{{"filter", document{{"status", "LOST"}}}}, ""},
		{"limit", []element{{"filter", document{{"items", int32(2)}}}, {"limit", int32(1)}, {"singleBatch", true}}, "o-1"},
		{"options without effect", []element{{"limit", int64(0)}, {"batchSize", int32(3)}, {"skip", int32(0)}, {"sort", document{}}, {"projection", document{}},
			{"noCursorTimeout", false}, {"comment", "c"}, {"maxTimeMS", int32(500)}, {"lsid", document{{"id", binData{subtype: 4, data: make([]byte, 16)}}}},
			{"$readPreference", document{{"mode", "primaryPreferred"}}}, {"$clusterTime", document{}}, {"apiVersion", "1"}}, "o-1,o-2,o-3"},
	} {
		if batch, err := c.find("orders", "orders", query.options...); err != nil || ids(t, batch) != query.expected {
			t.Fatalf("%s: unexpected find %v, %v", query.name, batch, err)
		}
	}

	// Inserts arrive as a document sequence or inside the body, and last for
	// the session.
	first := document{{"_id", "o-4"}, {"status", "INSERTED-secret-value"}, {"when", opaque{kind: 0x09, data: make([]byte, 8)}}}
	second := document{{"_id", int32(5)}, {"status", "INSERTED-secret-value"}}
	inserted, err := c.command("orders", document{{"insert", "orders"}, {"ordered", true}, {"writeConcern", document{{"w", "majority"}}}}, element{"documents", []any{first, second}})
	if err != nil || field[int32](t, inserted, "n") != 2 {
		t.Fatalf("unexpected insert %v, %v", inserted, err)
	}
	unidentified := document{{"status", "INSERTED-without-id"}}
	if inserted, err = c.command("orders", document{{"insert", "archive"}, {"documents", []any{unidentified}}}); err != nil || field[int32](t, inserted, "n") != 1 {
		t.Fatalf("unexpected insert %v, %v", inserted, err)
	}
	if batch, err = c.find("orders", "archive"); err != nil || len(batch) != 1 || batch[0].(document)[0].key != "_id" ||
		field[opaque](t, batch[0], "_id").kind != kindObjectID || field[string](t, batch[0], "status") != "INSERTED-without-id" {
		t.Fatalf("unexpected find %v, %v", batch, err)
	}
	// An _id is unique: a number equal to a stored one is a duplicate whatever
	// its type, and an unordered insert continues past it.
	third := document{{"_id", "o-6"}}
	duplicate, err := c.command("orders", document{{"insert", "orders"}, {"ordered", false}}, element{"documents", []any{document{{"_id", 5.0}}, third}})
	if err != nil || field[int32](t, duplicate, "n") != 1 {
		t.Fatalf("unexpected insert %v, %v", duplicate, err)
	}
	if writeError := field[[]any](t, duplicate, "writeErrors")[0]; field[int32](t, writeError, "index") != 0 || field[int32](t, writeError, "code") != duplicateKey {
		t.Fatalf("unexpected write error %v", writeError)
	}
	if duplicate, err = c.command("orders", document{{"insert", "orders"}, {"documents", []any{document{{"_id", "o-1"}}, document{{"_id", "o-7"}}}}}); err != nil ||
		field[int32](t, duplicate, "n") != 0 || len(field[[]any](t, duplicate, "writeErrors")) != 1 {
		t.Fatalf("unexpected ordered insert %v, %v", duplicate, err)
	}
	if batch, err = c.find("orders", "orders", element{"filter", document{{"status", "INSERTED-secret-value"}}}); err != nil || len(batch) != 2 ||
		!equal(batch[0], first) || !equal(batch[1], second) {
		t.Fatalf("unexpected find %v, %v", batch, err)
	}
	// Another connection sees the same collection.
	if batch, err = login(t, h).find("orders", "orders"); err != nil || len(batch) != 6 {
		t.Fatalf("unexpected find %v, %v", batch, err)
	}
	if _, err := c.command("admin", document{{"endSessions", []any{}}}); err != nil {
		t.Fatal(err)
	}

	// Evidence: every command by name, finds and inserts with their database,
	// collection and document count, inserted documents by digest and size.
	if gaps := h.Commands("coverage_gap"); len(gaps) != 0 {
		t.Fatalf("unexpected coverage gaps %v", gaps)
	}
	var finds, inserts, rejected []map[string]any
	for _, event := range h.Events() {
		if event.Semantic["service"] != "orders-docs" || event.Semantic["protocol"] != "mongodb" {
			t.Fatalf("unexpected event %s", event.Raw)
		}
		switch {
		case event.Semantic["error"] != nil:
			rejected = append(rejected, event.Semantic)
		case event.Semantic["command"] == "find":
			finds = append(finds, event.Semantic)
		case event.Semantic["command"] == "insert":
			inserts = append(inserts, event.Semantic)
		}
	}
	if len(rejected) != 2 || rejected[0]["command"] != "find" || rejected[0]["error"] != "Unauthorized" || rejected[1]["command"] != "buildInfo" {
		t.Fatalf("unexpected rejected commands %v", rejected)
	}
	if len(finds) != 13 || finds[0]["database"] != "orders" || finds[0]["collection"] != "orders" || finds[0]["documents"] != float64(3) || finds[7]["documents"] != float64(0) {
		t.Fatalf("unexpected find evidence %v", finds)
	}
	payloads, _ := inserts[0]["payloads"].([]any)
	if len(inserts) != 4 || inserts[0]["database"] != "orders" || inserts[0]["collection"] != "orders" || inserts[0]["documents"] != float64(2) || len(payloads) != 2 {
		t.Fatalf("unexpected insert evidence %v", inserts)
	}
	for index, entry := range []document{first, second} {
		expected := emulators.Payload(entry.encode())
		if recorded, _ := payloads[index].(map[string]any); recorded["digest"] != expected["digest"] || recorded["size"] != float64(len(entry.encode())) {
			t.Fatalf("unexpected payload evidence %v, expected %v", payloads[index], expected)
		}
	}
	commands := strings.Join(h.Commands("service_request"), " ")
	if !strings.HasPrefix(commands, "isMaster hello find buildInfo ping saslStart saslContinue saslContinue buildInfo find ") || !strings.HasSuffix(commands, " endSessions") {
		t.Fatalf("unexpected commands %s", commands)
	}
	assertNoSecrets(t, h, append(c.exchanged, reportingPassword, "stored-value", "INSERTED", "n,,n=orders_app,r=abc")...)
}

func TestAuthentication(t *testing.T) {
	h := start(t)
	var exchanged []string
	for _, mechanism := range []string{"SCRAM-SHA-256", "SCRAM-SHA-1"} {
		for _, skipEmpty := range []bool{false, true} {
			c := connect(t, h)
			if err := c.authenticate(mechanism, "orders", "reporting", reportingPassword, skipEmpty); err != nil {
				t.Fatalf("%s, skipEmptyExchange %v: %v", mechanism, skipEmpty, err)
			}
			if batch, err := c.find("orders", "orders"); err != nil || len(batch) != 3 {
				t.Fatalf("%s: unexpected find %v, %v", mechanism, batch, err)
			}
			exchanged = append(exchanged, c.exchanged...)
		}
	}
	started := h.Events()[0].Semantic
	if started["command"] != "saslStart" || started["mechanism"] != "SCRAM-SHA-256" || started["username"] != "reporting" || started["database"] != "orders" {
		t.Fatalf("unexpected saslStart evidence %v", started)
	}

	// Anything but a declared account's own password in its own database is
	// the ordinary authentication failure, and leaves the connection logged out.
	for name, attempt := range map[string]struct{ mechanism, database, username, password string }{
		"wrong password":           {"SCRAM-SHA-256", "admin", "orders_app", "not-the-password"},
		"wrong password, SHA-1":    {"SCRAM-SHA-1", "admin", "orders_app", "not-the-password"},
		"another account's secret": {"SCRAM-SHA-256", "admin", "orders_app", reportingPassword},
		"undeclared account":       {"SCRAM-SHA-256", "admin", "intruder", ordersPassword},
		"wrong database":           {"SCRAM-SHA-256", "orders", "orders_app", ordersPassword},
	} {
		c := connect(t, h)
		failsWith(t, c.authenticate(attempt.mechanism, attempt.database, attempt.username, attempt.password, true), authenticationFailed)
		_, err := c.find("orders", "orders")
		failsWith(t, err, unauthorized)
		// The same connection may try again and succeed.
		if err := c.authenticate("SCRAM-SHA-256", "admin", "orders_app", ordersPassword, false); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := c.find("orders", "orders"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		exchanged = append(exchanged, c.exchanged...)
	}

	c := connect(t, h)
	_, err := c.command("admin", document{{"saslContinue", int32(1)}, {"conversationId", int32(1)}, {"payload", binData{}}})
	failsWith(t, err, protocolError)
	// A proof is needed: the empty round alone does not log in.
	if _, err = c.command("admin", document{{"saslStart", int32(1)}, {"mechanism", "SCRAM-SHA-256"}, {"payload", binData{data: []byte("n,,n=orders_app,r=abcdefgh")}}}); err != nil {
		t.Fatal(err)
	}
	_, err = c.command("admin", document{{"saslContinue", int32(1)}, {"conversationId", int32(1)}, {"payload", binData{}}})
	failsWith(t, err, authenticationFailed)
	_, err = c.find("orders", "orders")
	failsWith(t, err, unauthorized)

	// Other mechanisms are outside coverage.
	_, err = c.command("$external", document{{"saslStart", int32(1)}, {"mechanism", "PLAIN"}, {"payload", binData{data: []byte("\x00orders_app\x00" + ordersPassword)}}})
	failsWith(t, err, mechanismUnavailable)
	if gaps := h.Commands("coverage_gap"); !slices.Equal(gaps, []string{"saslStart"}) {
		t.Fatalf("unexpected coverage gaps %v", gaps)
	}
	assertNoSecrets(t, h, append(exchanged, ordersPassword, "not-the-password")...)
}

func TestWithoutAccountsNoLoginIsNeeded(t *testing.T) {
	h := emulatortest.Start(t, Kind, definition("server_version: 8.0.4\ncollections:\n  - {database: app, collection: notes, documents: [{_id: 1}]}\n"))
	c := connect(t, h)
	greeting, err := c.command("admin", document{{"hello", int32(1)}})
	if err != nil || field[int32](t, greeting, "maxWireVersion") != 25 {
		t.Fatalf("unexpected hello %v, %v", greeting, err)
	}
	if batch, err := c.find("app", "notes", element{"filter", document{{"_id", int64(1)}}}); err != nil || len(batch) != 1 {
		t.Fatalf("unexpected find %v, %v", batch, err)
	}
	failsWith(t, c.authenticate("SCRAM-SHA-256", "admin", "orders_app", ordersPassword, true), authenticationFailed)
}

func TestEveryLevel(t *testing.T) {
	h := start(t)
	classicalOnly := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }
	for attempt, step := range []struct {
		level     string
		configure func(*tls.Config)
		outcome   string
		exchange  string
		category  string
	}{
		{emulatortest.LevelPQ, nil, tlsprofile.OutcomeCompleted, "X25519MLKEM768", ""},
		{emulatortest.LevelPQ, classicalOnly, tlsprofile.OutcomeFailed, "", tlsprofile.CategoryNegotiation},
		{emulatortest.LevelClassicalTLS3, classicalOnly, tlsprofile.OutcomeCompleted, "x25519", ""},
		{emulatortest.LevelTLS12, nil, tlsprofile.OutcomeCompleted, "x25519", ""},
		{emulatortest.LevelUnavailable, nil, tlsprofile.OutcomeRefusedByLevel, "", ""},
	} {
		h.SetLevel(step.level)
		c, err := dial(h, step.configure)
		if (err == nil) != (step.outcome == tlsprofile.OutcomeCompleted) {
			t.Fatalf("%s: unexpected dial result %v", step.level, err)
		}
		record := h.WaitRecords(attempt + 1)[attempt]
		if record.Outcome != step.outcome || record.Level != step.level || record.Protocol != "mongodb" || record.EncryptionStart != tlsprofile.StartDirect {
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
		// The protocol works over whatever was negotiated.
		if _, err := c.legacy("admin.$cmd", document{{"ismaster", int32(1)}}); err != nil {
			t.Fatalf("%s: %v", step.level, err)
		}
		if err := c.authenticate("SCRAM-SHA-256", "admin", "orders_app", ordersPassword, true); err != nil {
			t.Fatalf("%s: %v", step.level, err)
		}
		if batch, err := c.find("orders", "orders"); err != nil || len(batch) != 3 {
			t.Fatalf("%s: unexpected find %v, %v", step.level, batch, err)
		}
		c.connection.Close()
	}
}

func TestLevelSwitchClosesOpenConnections(t *testing.T) {
	h := start(t)
	open := login(t, h)
	if _, err := open.command("orders", document{{"insert", "archive"}, {"documents", []any{document{{"_id", "kept"}}}}}); err != nil {
		t.Fatal(err)
	}
	h.WaitRecords(1)
	h.SetLevel(emulatortest.LevelPQ)
	if _, err := open.find("orders", "orders"); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("the open connection survived a level switch: %v", err)
	}
	// As a driver does, reconnect and repeat the operation: it handshakes at
	// the new level and finds the session's state intact.
	if batch, err := login(t, h).find("orders", "archive"); err != nil || ids(t, batch) != "kept" {
		t.Fatalf("unexpected find %v, %v", batch, err)
	}
	if record := h.WaitRecords(2)[1]; record.Outcome != tlsprofile.OutcomeCompleted || record.Level != emulatortest.LevelPQ || record.Negotiated.KeyExchange != "X25519MLKEM768" {
		t.Fatalf("unexpected record %+v", record)
	}
}

// closed reports whether the emulator has closed the connection.
func (c *client) closed() bool {
	_ = c.connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.connection.Read(make([]byte, 1))
	return err != nil && !strings.Contains(err.Error(), "timeout")
}

func TestSizeLimits(t *testing.T) {
	h := start(t)
	// The largest document hello admits fits a message and is stored.
	c := login(t, h)
	padding := func(size int) document {
		entry := document{{"_id", int32(size)}, {"padding", ""}}
		entry[1].value = strings.Repeat("x", size-len(entry.encode()))
		return entry
	}
	if inserted, err := c.command("orders", document{{"insert", "archive"}}, element{"documents", []any{padding(maxDocumentBytes)}}); err != nil || field[int32](t, inserted, "n") != 1 {
		t.Fatalf("unexpected insert %v, %v", inserted, err)
	}
	if batch, err := c.find("orders", "archive"); err != nil || len(batch) != 1 {
		t.Fatalf("unexpected find %v, %v", len(batch), err)
	}
	_, err := c.command("orders", document{{"insert", "archive"}}, element{"documents", []any{padding(maxDocumentBytes + 1)}})
	failsWith(t, err, bsonObjectTooLarge)
	// A result that needs a second batch is outside coverage, not truncated.
	if _, err := c.command("orders", document{{"insert", "archive"}}, element{"documents", []any{padding(64 << 10)}}); err != nil {
		t.Fatal(err)
	}
	_, err = c.find("orders", "archive")
	failsWith(t, err, badValue)
	if gaps := h.Commands("coverage_gap"); !slices.Equal(gaps, []string{"find"}) {
		t.Fatalf("unexpected coverage gaps %v", gaps)
	}
	if batch, err := c.find("orders", "archive", element{"limit", int32(1)}); err != nil || len(batch) != 1 {
		t.Fatalf("unexpected find %v, %v", len(batch), err)
	}
	batch := make([]any, maxWriteBatch+1)
	for index := range batch {
		batch[index] = document{{"_id", int32(index)}}
	}
	_, err = c.command("orders", document{{"insert", "archive"}}, element{"documents", batch})
	failsWith(t, err, invalidLength)
	if inserted, err := c.command("orders", document{{"insert", "archive"}}, element{"documents", batch[:maxWriteBatch]}); err != nil || field[int32](t, inserted, "n") != maxWriteBatch {
		t.Fatalf("unexpected insert %v, %v", inserted, err)
	}
	// A message over the limit closes the connection before it is read.
	header := binary.LittleEndian.AppendUint32(nil, emulators.MaxMessageBytes+1)
	header = binary.LittleEndian.AppendUint32(append(header, 1, 0, 0, 0, 0, 0, 0, 0), opMsg)
	if _, err := c.connection.Write(header); err != nil {
		t.Fatal(err)
	}
	if !c.closed() {
		t.Fatal("the connection survived an oversized message")
	}
	// So does one too short to be a message.
	c = connect(t, h)
	if _, err := c.connection.Write(append(binary.LittleEndian.AppendUint32(nil, 8), make([]byte, 12)...)); err != nil {
		t.Fatal(err)
	}
	if !c.closed() {
		t.Fatal("the connection survived an undersized message")
	}
	assertNoSecrets(t, h, strings.Repeat("x", 64))
}

func TestOutsideCoverage(t *testing.T) {
	h := start(t)
	c := login(t, h)
	handled := len(h.Commands("service_request"))
	steps := []struct {
		database string
		command  document
		code     code
		gap      string
	}{
		{"orders", document{{"aggregate", "orders"}, {"pipeline", []any{}}, {"cursor", document{}}}, commandNotFound, "aggregate"},
		{"admin", document{{"listDatabases", int32(1)}}, commandNotFound, "listDatabases"},
		{"orders", document{{strings.Repeat("x", 200), int32(1)}}, commandNotFound, strings.Repeat("x", maxLabelBytes)},
		{"orders", document{{"find", "orders"}, {"sort", document{{"status", int32(1)}}}}, badValue, "find"},
		{"orders", document{{"find", "orders"}, {"skip", int32(1)}}, badValue, "find"},
		{"orders", document{{"find", "orders"}, {"projection", document{{"status", int32(1)}}}}, badValue, "find"},
		{"orders", document{{"find", "orders"}, {"batchSize", int32(2)}}, badValue, "find"},
		{"orders", document{{"find", "orders"}, {"limit", int32(-1)}}, badValue, "find"},
		{"orders", document{{"find", "orders"}, {"hint", "_id_"}}, badValue, "find"},
		{"orders", document{{"find", "orders"}, {"filter", document{{"items", document{{"$gt", int32(1)}}}}}}, badValue, "find"},
		{"orders", document{{"find", "orders"}, {"filter", document{{"$or", []any{document{{"items", int32(1)}}}}}}}, badValue, "find"},
		{"orders", document{{"find", "orders"}, {"filter", document{{"customer.name", "Ada"}}}}, badValue, "find"},
		{"orders", document{{"find", "orders"}, {"filter", document{{"status", opaque{kind: kindRegex, data: []byte("^S\x00\x00")}}}}}, badValue, "find"},
		{"orders", document{{"find", "customers"}}, namespaceNotFound, "find"},
		{"billing", document{{"find", "orders"}}, namespaceNotFound, "find"},
		{"orders", document{{"find", int32(1)}}, namespaceNotFound, "find"},
		{"orders", document{{"insert", "customers"}, {"documents", []any{document{{"_id", "c-1"}}}}}, namespaceNotFound, "insert"},
		{"orders", document{{"insert", "orders"}, {"documents", []any{document{{"_id", "o-9"}}}}, {"txnNumber", int64(1)}}, badValue, "insert"},
	}
	for index, step := range steps {
		_, err := c.command(step.database, step.command)
		failsWith(t, err, step.code)
		if gaps := h.Commands("coverage_gap"); len(gaps) != index+1 || gaps[index] != step.gap {
			t.Fatalf("%v: unexpected coverage gaps %v", step.command, gaps)
		}
	}
	gaps := len(steps)
	// None of them changed or revealed anything, and none counts as handled.
	if batch, err := c.find("orders", "orders"); err != nil || ids(t, batch) != "o-1,o-2,o-3" {
		t.Fatalf("unexpected find %v, %v", batch, err)
	}
	if now := len(h.Commands("service_request")); now != handled+1 {
		t.Fatalf("%d commands outside coverage were recorded as handled", now-handled-1)
	}

	// The legacy format carries the first hello only.
	for _, query := range []struct {
		collection string
		query      document
	}{
		{"orders.$cmd", document{{"find", "orders"}}},
		{"orders.$cmd", document{{"isMaster", int32(1)}}},
		{"orders.orders", document{}},
	} {
		_, err := c.legacy(query.collection, query.query)
		failsWith(t, err, unsupportedOpQuery)
		gaps++
		if recorded := h.Commands("coverage_gap"); len(recorded) != gaps || recorded[gaps-1] != "OP_QUERY" {
			t.Fatalf("%s: unexpected coverage gaps %v", query.collection, recorded)
		}
	}

	// What cannot be answered in the protocol closes the connection.
	for _, unanswerable := range []struct {
		opcode  int32
		payload []byte
		gap     string
	}{
		{opCompressed, make([]byte, 9), "OP_COMPRESSED"},
		{2002, make([]byte, 9), "opcode 2002"},
		{opMsg, msg(flagMoreToCome, document{{"insert", "orders"}, {"$db", "orders"}}, element{"documents", []any{document{{"_id", "unacknowledged"}}}}), "OP_MSG"},
		{opMsg, msg(1<<5, document{{"ping", int32(1)}, {"$db", "admin"}}), "OP_MSG"},
	} {
		c := login(t, h)
		if err := c.send(unanswerable.opcode, unanswerable.payload); err != nil {
			t.Fatal(err)
		}
		if !c.closed() {
			t.Fatalf("%s: the connection stayed open", unanswerable.gap)
		}
		gaps++
		if recorded := h.Commands("coverage_gap"); len(recorded) != gaps || recorded[gaps-1] != unanswerable.gap {
			t.Fatalf("%s: unexpected coverage gaps %v", unanswerable.gap, recorded)
		}
	}
	for _, event := range h.Events() {
		if event.Kind == "coverage_gap" && (event.Semantic["service"] != "orders-docs" || event.Semantic["reason"] == "") {
			t.Fatalf("unexpected coverage gap %s", event.Raw)
		}
	}
	// A message the emulator cannot parse closes the connection too.
	c = login(t, h)
	if err := c.send(opMsg, []byte{0, 0, 0, 0, 0, 9, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if !c.closed() {
		t.Fatal("the connection survived a malformed message")
	}
	if batch, err := login(t, h).find("orders", "orders"); err != nil || len(batch) != 3 {
		t.Fatalf("unexpected find %v, %v", batch, err)
	}
}

func TestIdleConnectionIsClosed(t *testing.T) {
	previous := emulators.IdleTimeout
	emulators.IdleTimeout = 200 * time.Millisecond
	// Registered before the emulator starts, so it runs after the emulator stops.
	t.Cleanup(func() { emulators.IdleTimeout = previous })
	h := start(t)
	c := login(t, h)
	started := time.Now()
	if !c.closed() {
		t.Fatal("the idle connection stayed open")
	}
	if idle := time.Since(started); idle < 100*time.Millisecond || idle > 3*time.Second {
		t.Fatalf("the idle connection was closed after %v", idle)
	}
}

func TestFixtureAndOptionsAreValidated(t *testing.T) {
	collection := func(documents string) string {
		return "server_version: 7.0.5\ncollections:\n  - database: orders\n    collection: orders\n    documents: " + documents + "\n"
	}
	for name, invalid := range map[string]struct {
		fixture string
		options map[string]any
		problem string
	}{
		"empty":               {"", nil, "the file is empty"},
		"unknown field":       {"server_version: 7.0.5\nreplica_set: rs0\n", nil, "field replica_set not found"},
		"no version":          {"accounts: []\n", nil, `server_version "" must be a release such as 7.0.5`},
		"partial version":     {"server_version: \"7.0\"\n", nil, `server_version "7.0" must be a release such as 7.0.5`},
		"unsupported version": {"server_version: 3.6.23\n", nil, `server_version "3.6.23" is not in a release series the emulator reports (4.0, 4.2, 4.4, 5.0, 6.0, 7.0, 8.0)`},
		"no username":         {"server_version: 7.0.5\naccounts:\n  - password_credential: orders-docs-password\n", nil, "accounts[0].username is required"},
		"unknown credential":  {"server_version: 7.0.5\naccounts:\n  - {username: a, password_credential: other}\n", nil, `accounts[0].password_credential "other" is not a Blueprint credential whose accepted_by is orders-docs`},
		"repeated account":    {"server_version: 7.0.5\naccounts:\n  - {username: a, password_credential: orders-docs-password}\n  - {username: a, password_credential: reporting-password, auth_database: admin}\n", nil, `accounts[1].username "a" is declared twice for auth_database "admin"`},
		"database name":       {"server_version: 7.0.5\ncollections:\n  - {database: a.b, collection: c}\n", nil, `collections[0].database "a.b" must be a database name`},
		"collection name":     {"server_version: 7.0.5\ncollections:\n  - {database: a}\n", nil, `collections[0].collection "" must be a collection name`},
		"repeated collection": {"server_version: 7.0.5\ncollections:\n  - {database: a, collection: c}\n  - {database: a, collection: c}\n", nil, "collections[1] declares a.c, which an earlier entry already declares"},
		"not a document":      {collection(`["text"]`), nil, "collections[0].documents[0] must be a mapping of field names to values"},
		"no _id":              {collection(`[{status: NEW}]`), nil, "collections[0].documents[0]._id is required"},
		"repeated _id":        {collection(`[{_id: 1}, {_id: 1.0}]`), nil, "collections[0].documents[1]._id repeats the _id of an earlier document in orders.orders"},
		"repeated field":      {collection(`[{_id: 1, status: NEW, status: OLD}]`), nil, "collections[0].documents[0].status is declared twice"},
		"unsupported value":   {collection(`[{_id: 1, history: [{at: 2024-01-02}]}]`), nil, "collections[0].documents[0].history[0].at on line 5 must be a string, boolean, null, number that fits 64 bits, list or mapping"},
		"number too large":    {collection(`[{_id: 18446744073709551615}]`), nil, "collections[0].documents[0]._id on line 5 must be"},
		"field name":          {collection(`[{_id: 1, 2: two}]`), nil, "collections[0].documents[0] has a field name on line 5 that is not a non-empty string"},
		"oversized document":  {collection(`[{_id: 1, padding: "` + strings.Repeat("x", maxDocumentBytes) + `"}]`), nil, "bytes as BSON, over the 1032192 bytes the emulator serves in one document"},
		"unknown option":      {ordersFixture, map[string]any{"replica_set": "rs0"}, "service orders-docs options: "},
	} {
		broken := definition(invalid.fixture)
		broken.Options = invalid.options
		_, err := Kind.Validate(broken)
		if err == nil || !strings.Contains(err.Error(), invalid.problem) || (invalid.options == nil && !strings.HasPrefix(err.Error(), "service orders-docs fixtures "+fixturePath+": ")) {
			t.Errorf("%s: unexpected validation result %v", name, err)
		}
		if _, again := Kind.Stream(broken, &emulators.Runtime{}); again == nil || again.Error() != errorText(err) {
			t.Errorf("%s: starting the emulator did not validate again: %v", name, again)
		}
	}
	if assets, err := Kind.Validate(definition(ordersFixture)); err != nil || assets != nil {
		t.Fatalf("the valid fixture did not validate: %v, %v", assets, err)
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
