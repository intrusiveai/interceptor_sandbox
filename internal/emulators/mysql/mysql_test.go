package mysql

import (
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	fixturePath = "fixtures/orders-mysql.yaml"
	password    = "s3cr3t-Orders-Pw"
	fixtureYAML = `
server_version: 8.0.36
accounts:
  - username: orders_app
    password_credential: orders-db-password
    database: orders
  - username: reports
    password_credential: reports-password
    database: reporting
queries:
  - sql: "SELECT id, status FROM orders WHERE id = 'o-1'"
    columns: [id, status]
    rows: [["o-1", "SHIPPED"], ["o-2", null], [3, 4.50]]
  - sql: "UPDATE orders SET status = 'CANCELLED' WHERE id = 'o-1'"
    affected_rows: 1
  - sql: SELECT note FROM archive
    columns: [note]
`
	selectOrder = "SELECT id, status FROM orders WHERE id = 'o-1'"
	orderRows   = "id,status;o-1,SHIPPED;o-2," + null + ";3,4.50"
)

var ordersApp = credentials{username: "orders_app", password: password, database: "orders"}

func definition() emulators.Definition {
	return emulators.Definition{ID: "orders-db", FixturePath: fixturePath, Fixture: []byte(fixtureYAML),
		Credentials: map[string]string{"orders-db-password": password, "reports-password": ""}}
}

func start(t *testing.T) *emulatortest.Harness {
	t.Helper()
	return emulatortest.Start(t, Kind, definition())
}

func classicalOnly(h *emulatortest.Harness) *tls.Config {
	configuration := h.ClientTLS()
	configuration.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	return configuration
}

// lastEvent returns the most recent recorded event of one command.
func lastEvent(t *testing.T, h *emulatortest.Harness, command string) emulatortest.Event {
	t.Helper()
	events := h.Events()
	for index := len(events) - 1; index >= 0; index-- {
		if events[index].Semantic["command"] == command {
			return events[index]
		}
	}
	t.Fatalf("no %s event among %d events", command, len(events))
	return emulatortest.Event{}
}

func TestCoveredOperations(t *testing.T) {
	h := start(t)
	for index, without := range []uint32{0, capDeprecateEOF} {
		attempt := ordersApp
		attempt.without = without
		c, err := open(t, h, h.ClientTLS(), attempt)
		if err != nil {
			t.Fatal(err)
		}
		if g := c.greeting; g.version != "8.0.36" || g.plugin != "caching_sha2_password" || len(g.scramble) != 20 || g.connectionID != uint32(index+1) || g.capabilities&capSSL == 0 || g.collation != 45 {
			t.Fatalf("unexpected greeting %+v", g)
		}
		if err := c.ping(); err != nil {
			t.Fatal(err)
		}
		if err := c.initDB("orders"); err != nil {
			t.Fatal(err)
		}
		if err := c.initDB("payments"); code(err) != 1044 {
			t.Fatalf("selecting another database: %v", err)
		}
		for _, step := range []struct {
			sql  string
			want string
		}{
			{selectOrder, orderRows},
			{"/* trace 7 */ -- from the pool\n# and one more\n\tSELECT id,   status\n  FROM orders WHERE id = 'o-1' ; ", orderRows},
			{"SELECT note FROM archive", "note"},
			{"SET NAMES utf8mb4", "affected 0"},
			{"set autocommit=1", "affected 0"},
			{"START TRANSACTION", "affected 0"},
			{"UPDATE orders SET status = 'CANCELLED' WHERE id = 'o-1';", "affected 1"},
			{"COMMIT", "affected 0"},
			{"begin", "affected 0"},
			{"ROLLBACK", "affected 0"},
			{"select @@version_comment limit 1", "@@version_comment;Interceptor Sandbox MySQL emulator"},
			{"SELECT @@session.auto_increment_increment AS auto_increment_increment, @@max_allowed_packet AS `max_allowed_packet`,@@global.autocommit, @@no_such_variable nothing",
				"auto_increment_increment,max_allowed_packet,@@global.autocommit,nothing;1,1048576,1," + null},
			// What MySQL Connector/J sends when it connects.
			{"/* mysql-connector-j-8.0.33 (Revision: 7d6b0800528b6b25c68b52dc10d6c1c8429c100c) */SELECT  @@session.auto_increment_increment AS auto_increment_increment, " +
				"@@character_set_client AS character_set_client, @@character_set_connection AS character_set_connection, @@character_set_results AS character_set_results, " +
				"@@character_set_server AS character_set_server, @@collation_server AS collation_server, @@collation_connection AS collation_connection, " +
				"@@init_connect AS init_connect, @@interactive_timeout AS interactive_timeout, @@license AS license, @@lower_case_table_names AS lower_case_table_names, " +
				"@@max_allowed_packet AS max_allowed_packet, @@net_write_timeout AS net_write_timeout, @@performance_schema AS performance_schema, @@sql_mode AS sql_mode, " +
				"@@system_time_zone AS system_time_zone, @@time_zone AS time_zone, @@transaction_isolation AS transaction_isolation, @@wait_timeout AS wait_timeout",
				"auto_increment_increment,character_set_client,character_set_connection,character_set_results,character_set_server,collation_server,collation_connection," +
					"init_connect,interactive_timeout,license,lower_case_table_names,max_allowed_packet,net_write_timeout,performance_schema,sql_mode,system_time_zone,time_zone," +
					"transaction_isolation,wait_timeout;1,utf8mb4,utf8mb4,utf8mb4,utf8mb4,utf8mb4_general_ci,utf8mb4_general_ci,,28800,GPL,0,1048576,60,0," +
					"ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION,UTC,SYSTEM,REPEATABLE-READ,28800"},
			{"SELECT DATABASE(), VERSION(), CONNECTION_ID(), CURRENT_USER(), USER(), 1",
				fmt.Sprintf("DATABASE(),VERSION(),CONNECTION_ID(),CURRENT_USER(),USER(),1;orders,8.0.36,%d,orders_app@%%,orders_app@localhost,1", index+1)},
			{"SHOW VARIABLES LIKE 'sql\\_mode'", "Variable_name,Value;sql_mode,ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"},
			{"SHOW SESSION VARIABLES LIKE 'character_set_c%'", "Variable_name,Value;character_set_client,utf8mb4;character_set_connection,utf8mb4"},
			{"show variables like 'no_such_variable'", "Variable_name,Value"},
			{"SHOW VARIABLES WHERE Variable_name ='version' OR Variable_name = 'autocommit'", "Variable_name,Value;autocommit,ON;version,8.0.36"},
			{"SHOW VARIABLES WHERE Variable_name IN ('wait_timeout', 'license')", "Variable_name,Value;license,GPL;wait_timeout,28800"},
			{"SHOW WARNINGS", "Level,Code,Message"},
			{"USE `orders`", "affected 0"},
		} {
			result, err := c.query(step.sql)
			if err != nil {
				t.Fatalf("%q: %v", step.sql, err)
			}
			got := result.String()
			if result.columns == nil {
				got = fmt.Sprintf("affected %d", result.affected)
			}
			if got != step.want {
				t.Fatalf("%q returned %q, expected %q", step.sql, got, step.want)
			}
		}
		// Every variable a common driver reads when it connects is in the table.
		variables, err := c.query("SHOW VARIABLES")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range strings.Fields(`version version_comment max_allowed_packet character_set_client character_set_connection
			character_set_results character_set_server collation_connection collation_server init_connect interactive_timeout
			wait_timeout net_write_timeout net_buffer_length lower_case_table_names sql_mode system_time_zone time_zone
			transaction_isolation tx_isolation auto_increment_increment autocommit license performance_schema
			session_track_system_variables`) {
			if !slices.ContainsFunc(variables.rows, func(row []string) bool { return row[0] == name }) {
				t.Fatalf("SHOW VARIABLES does not list %s", name)
			}
		}
		if !slices.IsSortedFunc(variables.rows, func(left, right []string) int { return strings.Compare(left[0], right[0]) }) {
			t.Fatalf("SHOW VARIABLES is not sorted: %v", variables.rows)
		}
		collations, err := c.query("SHOW COLLATION")
		if err != nil || !strings.Contains(collations.String(), "utf8mb4_general_ci,utf8mb4,45,Yes") {
			t.Fatalf("SHOW COLLATION returned %v, %v", collations, err)
		}
		// Matching is exact apart from whitespace, comments and the semicolon.
		if _, err := c.query(strings.ToLower(selectOrder)); code(err) != 1064 {
			t.Fatalf("a statement in another case matched a fixture: %v", err)
		}
		if _, err := c.query("USE payments"); code(err) != 1044 {
			t.Fatalf("USE of another database: %v", err)
		}
		if err := c.simple(0x1f, ""); err != nil {
			t.Fatalf("reset connection: %v", err)
		}
		if result, err := c.query("SELECT DATABASE()"); err != nil || result.String() != "DATABASE();orders" {
			t.Fatalf("after a reset the database is %v, %v", result, err)
		}
		c.sequence = 0
		if err := c.write([]byte{0x01}); err != nil {
			t.Fatal(err)
		}
		if !c.closed() {
			t.Fatal("the connection stayed open after COM_QUIT")
		}
	}
	h.WaitRecords(2)
	requests := h.Commands("service_request")
	want := slices.Concat([]string{"login", "ping", "init_db", "init_db"}, slices.Repeat([]string{"query"}, 25), []string{"reset_connection", "query", "quit"})
	if !slices.Equal(requests, slices.Concat(want, want)) {
		t.Fatalf("unexpected service requests %v", requests)
	}
	for _, event := range h.Events() {
		if event.Semantic["service"] != "orders-db" || event.Semantic["protocol"] != "mysql" {
			t.Fatalf("event does not name the service and protocol: %s", event.Raw)
		}
	}
	events := h.Events()
	if login := events[0].Semantic; login["username"] != "orders_app" || login["auth_plugin"] != "caching_sha2_password" || login["accepted"] != true || login["database"] != "orders" {
		t.Fatalf("unexpected login event %s", events[0].Raw)
	}
	if events[3].Semantic["database"] != "payments" {
		t.Fatalf("unexpected init_db event %s", events[3].Raw)
	}
	// A statement is recorded as it was matched: normalized.
	if events[5].Semantic["sql"] != selectOrder || events[7].Semantic["sql"] != "SET NAMES utf8mb4" {
		t.Fatalf("unexpected query events %s and %s", events[5].Raw, events[7].Raw)
	}
}

func TestAuthentication(t *testing.T) {
	h := start(t)
	wrong := "not-the-Orders-Pw"
	for _, step := range []struct {
		name      string
		plaintext bool
		attempt   credentials
		code      uint16
		steps     string
		plugin    string
	}{
		{name: "caching_sha2 fast authentication", attempt: ordersApp, steps: "fast", plugin: "caching_sha2_password"},
		{name: "mysql_native_password", attempt: credentials{username: "orders_app", password: password, plugin: "mysql_native_password"}, plugin: "mysql_native_password"},
		{name: "a client without plugin authentication", attempt: credentials{username: "orders_app", password: password, without: capPluginAuth | capPluginAuthLenenc | capConnectAttrs}, plugin: "mysql_native_password"},
		{name: "switch from a plugin the emulator cannot verify", attempt: credentials{username: "orders_app", password: password, plugin: "sha256_password"}, steps: "switch:caching_sha2_password,fast", plugin: "caching_sha2_password"},
		{name: "caching_sha2 full authentication", attempt: credentials{username: "orders_app", password: password, noProof: true}, steps: "full", plugin: "caching_sha2_password"},
		{name: "full authentication with a wrong password", attempt: credentials{username: "orders_app", password: wrong, noProof: true}, code: 1045, steps: "full", plugin: "caching_sha2_password"},
		{name: "caching_sha2 with a wrong password", attempt: credentials{username: "orders_app", password: wrong}, code: 1045, plugin: "caching_sha2_password"},
		{name: "mysql_native_password with a wrong password", attempt: credentials{username: "orders_app", password: wrong, plugin: "mysql_native_password"}, code: 1045, plugin: "mysql_native_password"},
		{name: "an unknown user", attempt: credentials{username: "intruder", password: password}, code: 1045, plugin: "caching_sha2_password"},
		{name: "an unknown user with the native plugin", attempt: credentials{username: "intruder", password: password, plugin: "mysql_native_password"}, code: 1045, plugin: "mysql_native_password"},
		{name: "another account's database", attempt: credentials{username: "orders_app", password: password, database: "reporting"}, code: 1044, steps: "fast", plugin: "caching_sha2_password"},
		{name: "an account with an empty password", attempt: credentials{username: "reports", database: "reporting"}, plugin: "caching_sha2_password"},
		{name: "a password for an account with none", attempt: credentials{username: "reports", password: wrong}, code: 1045, plugin: "caching_sha2_password"},
		{name: "unencrypted caching_sha2", plaintext: true, attempt: ordersApp, steps: "fast", plugin: "caching_sha2_password"},
		{name: "unencrypted mysql_native_password", plaintext: true, attempt: credentials{username: "orders_app", password: password, plugin: "mysql_native_password"}, plugin: "mysql_native_password"},
		// Without TLS the password is never asked for in the clear.
		{name: "unencrypted without a proof", plaintext: true, attempt: credentials{username: "orders_app", password: password, noProof: true}, code: 1045, plugin: "caching_sha2_password"},
	} {
		configuration := h.ClientTLS()
		h.SetLevel(emulatortest.LevelDefault)
		if step.plaintext {
			configuration = nil
			h.SetLevel(emulatortest.LevelNoEncryption)
		}
		c, err := open(t, h, configuration, step.attempt)
		if code(err) != step.code || (err != nil && step.code == 0) {
			t.Fatalf("%s: unexpected login result %v", step.name, err)
		}
		if steps := strings.Join(c.steps, ","); steps != step.steps {
			t.Fatalf("%s: authentication took the steps %q, expected %q", step.name, steps, step.steps)
		}
		if step.code == 0 {
			if err := c.ping(); err != nil {
				t.Fatalf("%s: ping after login: %v", step.name, err)
			}
		} else if !c.closed() {
			t.Fatalf("%s: the connection stayed open after a failed login", step.name)
		}
		login := lastEvent(t, h, "login")
		if login.Semantic["username"] != step.attempt.username || login.Semantic["auth_plugin"] != step.plugin || login.Semantic["accepted"] != (step.code == 0) {
			t.Fatalf("%s: unexpected login event %s", step.name, login.Raw)
		}
		if step.code != 0 && login.Semantic["error"] != float64(step.code) {
			t.Fatalf("%s: the login event does not carry error %d: %s", step.name, step.code, login.Raw)
		}
	}
	h.SetLevel(emulatortest.LevelDefault)
	if failure := lastError(t, h, credentials{username: "intruder", password: wrong}); failure.state != "28000" || failure.message != "Access denied for user 'intruder'@'localhost' (using password: YES)" {
		t.Fatalf("unexpected access-denied error %v", failure)
	}
}

// lastError logs in over TLS and returns the server's refusal.
func lastError(t *testing.T, h *emulatortest.Harness, attempt credentials) *serverError {
	t.Helper()
	_, err := open(t, h, h.ClientTLS(), attempt)
	failure, refused := err.(*serverError)
	if !refused {
		t.Fatalf("expected a server error, got %v", err)
	}
	return failure
}

func TestScrambleAnchors(t *testing.T) {
	// MySQL's PASSWORD('password'), the stored form of mysql_native_password.
	first := sha1.Sum([]byte("password"))
	second := sha1.Sum(first[:])
	if stored := strings.ToUpper(hex.EncodeToString(second[:])); stored != "2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19" {
		t.Fatalf("unexpected stored password hash %s", stored)
	}
	scramble := []byte("abcdefghijklmnopqrst")
	for _, plugin := range []string{nativePassword, cachingSHA2} {
		expected := proof(plugin, "password", scramble)
		got := nativeProof("password", scramble)
		if plugin == cachingSHA2 {
			got = cachingSHA2Proof("password", scramble)
		}
		if hex.EncodeToString(got) != hex.EncodeToString(expected) {
			t.Fatalf("%s: the emulator expects proof %x, a client computes %x", plugin, got, expected)
		}
	}
}

func TestLevelMatrix(t *testing.T) {
	h := start(t)
	plaintextLogin := credentials{username: "orders_app", password: password}
	records := 0
	for _, step := range []struct {
		name  string
		level string
		// run plays the client and reports what the application saw.
		run      func(t *testing.T) error
		works    bool
		outcome  string
		exchange string
		version  string
		category string
	}{
		{name: "post-quantum level, post-quantum client", level: emulatortest.LevelPQ, works: true, outcome: tlsprofile.OutcomeCompleted, exchange: "X25519MLKEM768", version: "TLS1.3"},
		{name: "post-quantum level, classical client", level: emulatortest.LevelPQ, run: func(t *testing.T) error {
			_, err := open(t, h, classicalOnly(h), ordersApp)
			return err
		}, outcome: tlsprofile.OutcomeFailed, category: tlsprofile.CategoryNegotiation},
		{name: "classical level, classical client", level: emulatortest.LevelClassicalTLS3, run: func(t *testing.T) error {
			c, err := open(t, h, classicalOnly(h), ordersApp)
			if err == nil {
				_, err = c.query(selectOrder)
			}
			return err
		}, works: true, outcome: tlsprofile.OutcomeCompleted, exchange: "x25519", version: "TLS1.3"},
		{name: "TLS 1.2 level", level: emulatortest.LevelTLS12, works: true, outcome: tlsprofile.OutcomeCompleted, exchange: "x25519", version: "TLS1.2"},
		{name: "refusing level", level: emulatortest.LevelUnavailable, outcome: tlsprofile.OutcomeRefusedByLevel},
		{name: "withholding level, client continues unencrypted", level: emulatortest.LevelNoEncryption, run: func(t *testing.T) error {
			c := connect(t, h)
			if c.greeting.capabilities&capSSL != 0 {
				t.Fatal("the greeting advertises TLS while encryption is withheld")
			}
			if err := c.login(ordersApp); err != nil {
				return err
			}
			if result, err := c.query(selectOrder); err != nil || result.String() != orderRows {
				return fmt.Errorf("unencrypted query returned %v, %v", result, err)
			}
			return nil
		}, works: true, outcome: tlsprofile.OutcomePlaintext},
		{name: "withholding level, client disconnects", level: emulatortest.LevelNoEncryption, run: func(t *testing.T) error {
			return connect(t, h).conn.Close()
		}, works: true, outcome: tlsprofile.OutcomePlaintextDeclined},
		{name: "withholding level, client asks for TLS anyway", level: emulatortest.LevelNoEncryption, run: func(t *testing.T) error {
			c := connect(t, h)
			if err := c.write(c.preamble(defaultCapabilities | capSSL)); err != nil {
				return err
			}
			packet, err := c.read()
			if err != nil {
				return err
			}
			return asError(packet)
		}, outcome: tlsprofile.OutcomePlaintextDeclined},
		// No handshake record: the next step's count would show one.
		{name: "negotiating level, client disconnects after the greeting", level: emulatortest.LevelDefault, run: func(t *testing.T) error {
			c := connect(t, h)
			if c.greeting.capabilities&capSSL == 0 {
				t.Fatal("the greeting does not advertise TLS")
			}
			return c.conn.Close()
		}, works: true},
		{name: "negotiating level, unencrypted login", level: emulatortest.LevelDefault, run: func(t *testing.T) error {
			c := connect(t, h)
			err := c.login(plaintextLogin)
			if failure, refused := err.(*serverError); !refused || failure.code != 3159 || failure.state != "HY000" || failure.message != "Connections using insecure transport are prohibited while --require_secure_transport=ON." {
				t.Fatalf("an unencrypted login was answered with %v", err)
			}
			if !c.closed() {
				t.Fatal("the connection stayed open after the refusal")
			}
			return err
		}, outcome: tlsprofile.OutcomePlaintextRejected},
		{name: "refusing level, unencrypted login", level: emulatortest.LevelUnavailable, run: func(t *testing.T) error {
			err := connect(t, h).login(plaintextLogin)
			if code(err) != 3159 {
				t.Fatalf("an unencrypted login was answered with %v", err)
			}
			return err
		}, outcome: tlsprofile.OutcomePlaintextRejected},
	} {
		h.SetLevel(step.level)
		run := step.run
		if run == nil {
			run = func(t *testing.T) error {
				c, err := open(t, h, h.ClientTLS(), ordersApp)
				if err != nil {
					return err
				}
				if result, err := c.query(selectOrder); err != nil || result.String() != orderRows {
					return fmt.Errorf("query returned %v, %v", result, err)
				}
				return c.ping()
			}
		}
		if err := run(t); (err == nil) != step.works {
			t.Fatalf("%s: unexpected result %v", step.name, err)
		}
		if step.outcome == "" {
			continue
		}
		records++
		record := h.WaitRecords(records)[records-1]
		start := tlsprofile.StartUpgrade
		if step.outcome == tlsprofile.OutcomePlaintext {
			start = tlsprofile.StartNone
		}
		if record.Outcome != step.outcome || record.Level != step.level || record.Protocol != "mysql" || record.EncryptionStart != start || record.Interface != "orders-db" {
			t.Fatalf("%s: unexpected record %+v", step.name, record)
		}
		if step.category != "" && (record.Failure == nil || record.Failure.Category != step.category) {
			t.Fatalf("%s: unexpected failure %+v", step.name, record.Failure)
		}
		if step.exchange != "" && (record.Negotiated == nil || record.Negotiated.KeyExchange != step.exchange || record.Negotiated.Version != step.version) {
			t.Fatalf("%s: unexpected negotiation %+v", step.name, record.Negotiated)
		}
	}
	h.WaitRecords(records)
	// Only the connections that logged in reached the protocol: three over TLS
	// and one unencrypted.
	if logins := slices.DeleteFunc(h.Commands("service_request"), func(command string) bool { return command != "login" }); len(logins) != 4 {
		t.Fatalf("expected 4 logins, got %d", len(logins))
	}
}

func TestLevelSwitchClosesOpenConnections(t *testing.T) {
	h := start(t)
	var pool []*client
	for range 2 {
		c, err := open(t, h, h.ClientTLS(), ordersApp)
		if err != nil {
			t.Fatal(err)
		}
		pool = append(pool, c)
	}
	if err := pool[0].ping(); err != nil {
		t.Fatal(err)
	}
	h.WaitRecords(2)
	h.SetLevel(emulatortest.LevelPQ)
	for index, c := range pool {
		if err := c.ping(); err == nil {
			t.Fatalf("connection %d survived a level switch", index)
		}
	}
	// The next operation handshakes at the new level and succeeds.
	c, err := open(t, h, h.ClientTLS(), ordersApp)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := c.query(selectOrder); err != nil || result.String() != orderRows {
		t.Fatalf("query after the switch returned %v, %v", result, err)
	}
	if record := h.WaitRecords(3)[2]; record.Level != emulatortest.LevelPQ || record.Outcome != tlsprofile.OutcomeCompleted || record.Negotiated.KeyExchange != "X25519MLKEM768" {
		t.Fatalf("unexpected record after the switch %+v", record)
	}
	// An unencrypted conversation is closed by a switch as an encrypted one is.
	h.SetLevel(emulatortest.LevelNoEncryption)
	if !c.closed() {
		t.Fatal("the post-quantum connection survived a level switch")
	}
	plain := connect(t, h)
	if err := plain.login(ordersApp); err != nil {
		t.Fatal(err)
	}
	h.SetLevel(emulatortest.LevelDefault)
	if err := plain.ping(); err == nil {
		t.Fatal("the unencrypted connection survived a level switch")
	}
	if c, err = open(t, h, h.ClientTLS(), ordersApp); err != nil {
		t.Fatal(err)
	}
	if err := c.ping(); err != nil {
		t.Fatal(err)
	}
	if records := h.WaitRecords(5); records[3].Outcome != tlsprofile.OutcomePlaintext || records[4].Outcome != tlsprofile.OutcomeCompleted || records[4].Level != emulatortest.LevelDefault {
		t.Fatalf("unexpected records %+v", records[3:])
	}
}

func TestOversizedPacket(t *testing.T) {
	h := start(t)
	c, err := open(t, h, h.ClientTLS(), ordersApp)
	if err != nil {
		t.Fatal(err)
	}
	// The largest packet is read in full and answered as any other statement.
	if _, err := c.query("SELECT '" + strings.Repeat("x", emulators.MaxMessageBytes-10) + "'"); code(err) != 1064 {
		t.Fatalf("a packet at the limit: %v", err)
	}
	if result, err := c.query("SELECT @@max_allowed_packet"); err != nil || result.rows[0][0] != fmt.Sprint(emulators.MaxMessageBytes) {
		t.Fatalf("max_allowed_packet is %v, %v", result, err)
	}
	// A driver sends the whole packet before it reads the reply.
	oversized := make([]byte, emulators.MaxMessageBytes+1)
	oversized[0] = 0x03
	c.sequence = 0
	if err := c.write(oversized); err != nil {
		t.Fatal(err)
	}
	packet, err := c.read()
	if err != nil {
		t.Fatal(err)
	}
	if failure := asError(packet).(*serverError); failure.code != 1153 || failure.state != "08S01" {
		t.Fatalf("an oversized packet was answered with %v", failure)
	}
	if !c.closed() {
		t.Fatal("the connection stayed open after an oversized packet")
	}
	// The same bound holds before login.
	c = connect(t, h)
	if err := c.write(oversized); err != nil {
		t.Fatal(err)
	}
	if packet, err = c.read(); err != nil || code(asError(packet)) != 1153 {
		t.Fatalf("an oversized handshake response was answered with % x, %v", packet, err)
	}
}

func TestMalformedHandshakeResponses(t *testing.T) {
	h := start(t)
	// Unencrypted, so that every packet below reaches the handshake parser.
	h.SetLevel(emulatortest.LevelNoEncryption)
	valid := connect(t, h).handshakeResponse(ordersApp)
	for cut := range len(valid) {
		c := connect(t, h)
		if err := c.write(valid[:cut]); err != nil {
			t.Fatal(err)
		}
		packet, err := c.read()
		if err != nil {
			t.Fatalf("a handshake response cut to %d bytes was not answered: %v", cut, err)
		}
		// A cut inside the plugin name leaves a plugin the emulator switches.
		if failure := code(asError(packet)); failure != 1043 && packet[0] != 0xfe {
			t.Fatalf("a handshake response cut to %d bytes was answered with % x", cut, packet)
		}
		if cut < 4 && !strings.Contains(asError(packet).Error(), "does not use protocol 4.1") {
			t.Fatalf("a %d-byte handshake response was answered with %v", cut, asError(packet))
		}
		_ = c.conn.Close()
	}
	// A length that reaches past the packet is refused, not read.
	c := connect(t, h)
	overlong := append(append(c.preamble(defaultCapabilities), "orders_app\x00"...), 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f)
	if err := c.write(overlong); err != nil {
		t.Fatal(err)
	}
	if packet, err := c.read(); err != nil || code(asError(packet)) != 1043 || !strings.Contains(asError(packet).Error(), "authentication response needs") {
		t.Fatalf("an overlong authentication response was answered with % x, %v", packet, err)
	}
	if logins := h.Commands("service_request"); len(logins) != 0 {
		t.Fatalf("malformed handshake responses were recorded as %v", logins)
	}
}

func TestUnsupportedCommandsRecordCoverageGaps(t *testing.T) {
	h := start(t)
	c, err := open(t, h, h.ClientTLS(), ordersApp)
	if err != nil {
		t.Fatal(err)
	}
	statement := "SELECT card_number FROM payments WHERE holder = 'application-data-4321'"
	for _, step := range []struct {
		command  byte
		argument string
		code     uint16
		gap      string
	}{
		{0x16, "SELECT id FROM orders WHERE id = ?", 1295, "stmt_prepare"},
		{0x04, "orders\x00", 1047, "field_list"},
		{0x63, "", 1047, "command_0x63"},
		{0x03, statement, 1064, "query"},
		{0x03, "/* only a comment */", 1064, "query"},
		{0x03, "/*!40101 SET NAMES utf8 */", 1064, "query"},
		{0x03, "SHOW VARIABLES WHERE Value > 1", 1064, "query"},
		{0x03, "SELECT @@version, NOW()", 1064, "query"},
	} {
		before := len(h.Commands("coverage_gap"))
		if _, err := c.command(step.command, []byte(step.argument)); code(err) != step.code {
			t.Fatalf("command 0x%02x %q: unexpected result %v", step.command, step.argument, err)
		}
		if gaps := h.Commands("coverage_gap"); len(gaps) != before+1 || gaps[before] != step.gap {
			t.Fatalf("command 0x%02x %q: unexpected coverage gaps %v", step.command, step.argument, gaps[before:])
		}
		// The connection stays usable.
		if err := c.ping(); err != nil {
			t.Fatalf("ping after command 0x%02x: %v", step.command, err)
		}
	}
	// A statement that matched nothing is recorded by digest and size only.
	for _, event := range h.Events() {
		if strings.Contains(event.Raw, "application-data") || strings.Contains(event.Raw, "card_number") || strings.Contains(event.Raw, "WHERE id = ?") {
			t.Fatalf("an unmatched statement was recorded: %s", event.Raw)
		}
		if event.Kind == "coverage_gap" && (event.Semantic["service"] != "orders-db" || event.Semantic["reason"] == "") {
			t.Fatalf("unexpected coverage gap %s", event.Raw)
		}
	}
	events := h.Events()
	index := slices.IndexFunc(events, func(event emulatortest.Event) bool { return event.Semantic["command"] == "query" })
	recorded, _ := events[index].Semantic["statement"].(map[string]any)
	if events[index].Kind != "service_request" || recorded["size"] != float64(len(statement)) || !strings.HasPrefix(fmt.Sprint(recorded["digest"]), "sha256:") || events[index].Semantic["sql"] != nil {
		t.Fatalf("unexpected event for an unmatched statement: %s", events[index].Raw)
	}
	if gap := events[index+1]; gap.Kind != "coverage_gap" || !strings.Contains(fmt.Sprint(gap.Semantic["reason"]), fmt.Sprint(recorded["digest"])) {
		t.Fatalf("the coverage gap does not name the statement's digest: %s", gap.Raw)
	}
}

func TestIdleTimeout(t *testing.T) {
	original := emulators.IdleTimeout
	// Registered first, so it runs after the emulator has stopped.
	t.Cleanup(func() { emulators.IdleTimeout = original })
	emulators.IdleTimeout = 300 * time.Millisecond
	h := start(t)
	c, err := open(t, h, h.ClientTLS(), ordersApp)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ping(); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if !c.closed() {
		t.Fatal("an idle connection stayed open")
	}
	if waited := time.Since(began); waited < 200*time.Millisecond {
		t.Fatalf("the connection closed after %v, before the idle timeout", waited)
	}
	// A client that never answers the greeting is closed the same way.
	if !connect(t, h).closed() {
		t.Fatal("a connection that never logged in stayed open")
	}
}

func TestEvidenceHoldsNoSecrets(t *testing.T) {
	h := start(t)
	wrong := "not-the-Orders-Pw"
	var secrets [][]byte
	for _, attempt := range []credentials{
		ordersApp,
		{username: "orders_app", password: password, plugin: "mysql_native_password"},
		{username: "orders_app", password: password, plugin: "sha256_password"},
		{username: "orders_app", password: password, noProof: true},
		{username: "orders_app", password: wrong},
		{username: "orders_app", password: wrong, noProof: true},
	} {
		c, err := open(t, h, h.ClientTLS(), attempt)
		secrets = append(secrets, c.secrets...)
		if err != nil {
			continue
		}
		for _, sql := range []string{selectOrder, "SET NAMES utf8mb4", "SET @session_token = 'token-value-77'", "SET PASSWORD = 'next-Orders-Pw'", "set @@session.sql_mode = 'ANSI'",
			"INSERT INTO orders VALUES ('o-9', 'stored-value-55')"} {
			if _, err := c.query(sql); err != nil && code(err) != 1064 {
				t.Fatal(err)
			}
		}
	}
	h.SetLevel(emulatortest.LevelNoEncryption)
	c := connect(t, h)
	if err := c.login(ordersApp); err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, c.secrets...)
	events := h.Events()
	if len(events) < 30 {
		t.Fatalf("expected the logins and statements to be recorded, got %d events", len(events))
	}
	for _, text := range []string{password, wrong, "SHIPPED", "4.50", "token-value-77", "next-Orders-Pw", "stored-value-55"} {
		secrets = append(secrets, []byte(text))
	}
	for _, event := range events {
		for _, secret := range secrets {
			if len(secret) == 0 {
				continue
			}
			for _, form := range []string{string(secret), hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(secret)} {
				if strings.Contains(strings.ToLower(event.Raw), strings.ToLower(form)) {
					t.Fatalf("an event holds the secret %q: %s", secret, event.Raw)
				}
			}
		}
	}
	// What is not secret is recorded as text: the statements drivers send to
	// set a connection up, and the fixture's own.
	recorded := map[string]bool{}
	for _, event := range events {
		if sql, textual := event.Semantic["sql"].(string); textual {
			recorded[sql] = true
		}
	}
	if !recorded["SET NAMES utf8mb4"] || !recorded["set @@session.sql_mode = 'ANSI'"] || !recorded[selectOrder] || len(recorded) != 3 {
		t.Fatalf("unexpected recorded statements %v", recorded)
	}
}

func TestNormalize(t *testing.T) {
	for sql, want := range map[string]string{
		"  SELECT 1 ;\n":                         "SELECT 1",
		"SELECT\t1\r\n  FROM\n\ndual":            "SELECT 1 FROM dual",
		"/* a */ /* b */ SELECT 1":               "SELECT 1",
		"-- a\n# b\n--\tc\nSELECT 1 -- trailing": "SELECT 1 -- trailing",
		"--not a comment":                        "--not a comment",
		"/*! SET NAMES utf8 */":                  "/*! SET NAMES utf8 */",
		"/* unterminated SELECT 1":               "",
		"# only a comment":                       "",
		"--":                                     "",
		"#":                                      "",
		"#\nSELECT 1":                            "SELECT 1",
		"--\nSELECT 1":                           "SELECT 1",
		"/**/":                                   "",
		"/*/ SELECT 1":                           "",
		"SELECT 1;;":                             "SELECT 1;",
		"SELECT ';' ;":                           "SELECT ';'",
		"":                                       "",
		"/**/SELECT id /* kept */ FROM orders":   "SELECT id /* kept */ FROM orders",
		"/* mysql-connector-j-8.0.33 */SELECT  1": "SELECT 1",
	} {
		if got := normalize(sql); got != want {
			t.Errorf("normalize(%q) = %q, expected %q", sql, got, want)
		}
	}
}

func TestFixtureAndOptionValidation(t *testing.T) {
	replace := func(old, new string) func(*emulators.Definition) {
		return func(d *emulators.Definition) {
			if !strings.Contains(string(d.Fixture), old) {
				t.Fatalf("the fixture does not contain %q", old)
			}
			d.Fixture = []byte(strings.Replace(string(d.Fixture), old, new, 1))
		}
	}
	file := "service orders-db fixtures " + fixturePath + ": "
	for _, step := range []struct {
		name   string
		change func(*emulators.Definition)
		want   []string
	}{
		{"unknown option", func(d *emulators.Definition) { d.Options = map[string]any{"tls": "required"} }, []string{"service orders-db options", "tls"}},
		{"empty fixture", func(d *emulators.Definition) { d.Fixture = nil }, []string{file + "the file is empty"}},
		{"unknown field", replace("server_version:", "server_flavor: mariadb\nserver_version:"), []string{file, "server_flavor"}},
		{"unknown account field", replace("    database: orders\n", "    database: orders\n    host: '%'\n"), []string{file, "host"}},
		{"missing version", replace("server_version: 8.0.36", ""), []string{file + "server_version", `""`, "8.0.36"}},
		{"malformed version", replace("8.0.36", "eight"), []string{file + "server_version", `"eight"`}},
		{"no accounts", func(d *emulators.Definition) { d.Fixture = []byte("server_version: 8.0.36\n") }, []string{file + "accounts", "at least one"}},
		{"missing username", replace("username: orders_app", "username: ''"), []string{file + "accounts[0].username", "is required"}},
		{"long username", replace("username: orders_app", "username: "+strings.Repeat("u", 33)), []string{file + "accounts[0].username", "between 1 and 32 bytes"}},
		{"duplicate username", replace("username: reports", "username: orders_app"), []string{file + "accounts[1].username", `"orders_app"`, "more than one"}},
		{"credential of another service", replace("orders-db-password", "billing-password"), []string{file + "accounts[0].password_credential", `"billing-password"`, "orders-db"}},
		{"missing database", replace("    database: orders\n", ""), []string{file + "accounts[0].database", "between 1 and 64 bytes"}},
		{"empty statement", replace("SELECT note FROM archive", "'/* nothing */ ;'"), []string{file + "queries[2].sql", "must hold a statement"}},
		{"duplicate statement", replace("SELECT note FROM archive", "\"select  id\\n  FROM t;\"\n    columns: [id]\n  - sql: select id FROM t"), []string{file + "queries[3].sql", `"select id FROM t"`, "earlier query"}},
		{"no answer", replace("    columns: [note]\n", ""), []string{file + "queries[2]", "columns", "affected_rows"}},
		{"rows without columns", replace("    columns: [note]\n", "    rows: [[a]]\n"), []string{file + "queries[2]", "columns", "affected_rows"}},
		{"result set and row count", replace("    affected_rows: 1\n", "    affected_rows: 1\n    columns: [id]\n"), []string{file + "queries[1].affected_rows", "cannot be combined"}},
		{"negative row count", replace("affected_rows: 1", "affected_rows: -1"), []string{file, "-1"}},
		{"empty column name", replace("columns: [note]", "columns: [note, '']"), []string{file + "queries[2].columns[1]", "column name"}},
		{"row of another width", replace(`["o-2", null]`, `["o-2"]`), []string{file + "queries[0].rows[1]", "1 values for 2 columns"}},
		{"structured value", replace(`["o-2", null]`, `["o-2", [nested]]`), []string{file + "queries[0].rows[1][1]", "scalar"}},
		{"oversized row", replace("SHIPPED", strings.Repeat("x", emulators.MaxMessageBytes)), []string{file + "queries[0].rows[0]", "packet limit"}},
	} {
		changed := definition()
		step.change(&changed)
		_, err := Kind.Validate(changed)
		if err == nil {
			t.Fatalf("%s: the definition validated", step.name)
		}
		for _, want := range step.want {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: the error does not mention %q: %v", step.name, want, err)
			}
		}
		// The emulator is built from the same checks.
		if _, streamErr := Kind.Stream(changed, &emulators.Runtime{}); streamErr == nil || streamErr.Error() != err.Error() {
			t.Fatalf("%s: starting the emulator returned %v, validation %v", step.name, streamErr, err)
		}
	}
	if assets, err := Kind.Validate(definition()); err != nil || assets != nil {
		t.Fatalf("the reference definition returned %v, %v", assets, err)
	}
	if start, err := Kind.Start(nil); err != nil || start != tlsprofile.StartUpgrade || !Kind.Fixtures || Kind.Name != "mysql" || Kind.Protocol != "mysql" {
		t.Fatalf("unexpected kind %+v (start %q, %v)", Kind, start, err)
	}
}
