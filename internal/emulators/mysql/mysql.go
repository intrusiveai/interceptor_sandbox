// Package mysql emulates a MySQL server far enough for a client library to
// connect, upgrade the connection to TLS, authenticate and run text-protocol
// statements that a fixture answers. It is not a database: it parses no SQL
// and answers only what the fixture and one table of server defaults declare.
// Nothing an application writes is kept: a statement the fixture gives a row
// count returns that count and changes nothing.
package mysql

import (
	"context"
	"crypto/rand"
	"fmt"
	"maps"
	"regexp"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

// MySQL's own limits on the names an application sends.
const (
	maxUsernameBytes = 32
	maxDatabaseBytes = 64
)

// Drivers parse the server version, so it must start as MySQL's does.
var versionPattern = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}[0-9A-Za-z.+_-]{0,40}$`)

type fixture struct {
	ServerVersion string `yaml:"server_version"`
	Accounts      []struct {
		emulators.Account `yaml:",inline"`
		Database          string `yaml:"database"`
	} `yaml:"accounts"`
	Queries []struct {
		SQL          string        `yaml:"sql"`
		Columns      []string      `yaml:"columns"`
		Rows         [][]yaml.Node `yaml:"rows"`
		AffectedRows *uint64       `yaml:"affected_rows"`
	} `yaml:"queries"`
}

type account struct {
	password string
	database string
}

// emulator is one declared mysql service.
type emulator struct {
	runtime  *emulators.Runtime
	version  string
	accounts map[string]account
	// variables is the table of defaults with this server's version.
	variables   map[string]string
	queries     map[string]result
	connections atomic.Uint32
}

// build checks a definition's options and fixture and returns the emulator
// they describe.
func build(definition emulators.Definition, runtime *emulators.Runtime) (*emulator, error) {
	var options struct{}
	if err := definition.DecodeOptions(&options); err != nil {
		return nil, err
	}
	var parsed fixture
	if err := definition.DecodeFixture(&parsed); err != nil {
		return nil, err
	}
	if !versionPattern.MatchString(parsed.ServerVersion) {
		return nil, definition.FixtureError("server_version", "%q must be a MySQL version such as 8.0.36", parsed.ServerVersion)
	}
	built := &emulator{runtime: runtime, version: parsed.ServerVersion, accounts: map[string]account{}, queries: map[string]result{}, variables: maps.Clone(defaults)}
	built.variables["version"] = built.version
	if len(parsed.Accounts) == 0 {
		return nil, definition.FixtureError("accounts", "must declare at least one account")
	}
	name := func(field, value string, limit int) error {
		if value == "" || len(value) > limit || strings.ContainsRune(value, 0) {
			return definition.FixtureError(field, "%q must be between 1 and %d bytes without a NUL", value, limit)
		}
		return nil
	}
	for index, entry := range parsed.Accounts {
		field := fmt.Sprintf("accounts[%d]", index)
		password, err := definition.Password(field, entry.Account)
		if err == nil {
			err = name(field+".username", entry.Username, maxUsernameBytes)
		}
		if err == nil {
			err = name(field+".database", entry.Database, maxDatabaseBytes)
		}
		if err != nil {
			return nil, err
		}
		if _, duplicate := built.accounts[entry.Username]; duplicate {
			return nil, definition.FixtureError(field+".username", "%q is declared by more than one account", entry.Username)
		}
		built.accounts[entry.Username] = account{password: password, database: entry.Database}
	}
	for index, entry := range parsed.Queries {
		field := fmt.Sprintf("queries[%d]", index)
		sql := normalize(entry.SQL)
		if sql == "" {
			return nil, definition.FixtureError(field+".sql", "must hold a statement")
		}
		if _, duplicate := built.queries[sql]; duplicate {
			return nil, definition.FixtureError(field+".sql", "%q matches the same statements as an earlier query", sql)
		}
		answer := result{columns: entry.Columns}
		switch {
		case entry.AffectedRows != nil && (entry.Columns != nil || entry.Rows != nil):
			return nil, definition.FixtureError(field+".affected_rows", "cannot be combined with columns or rows: a statement returns either a result set or a row count")
		case entry.AffectedRows != nil:
			answer.affected = *entry.AffectedRows
		case len(entry.Columns) == 0:
			return nil, definition.FixtureError(field, "must declare either columns (with optional rows) or affected_rows")
		}
		for column, label := range entry.Columns {
			if label == "" {
				return nil, definition.FixtureError(fmt.Sprintf("%s.columns[%d]", field, column), "must be a column name")
			}
		}
		for number, values := range entry.Rows {
			row := fmt.Sprintf("%s.rows[%d]", field, number)
			if len(values) != len(entry.Columns) {
				return nil, definition.FixtureError(row, "has %d values for %d columns", len(values), len(entry.Columns))
			}
			encoded := make([]*string, len(values))
			for column, value := range values {
				switch {
				case value.Kind != yaml.ScalarNode:
					return nil, definition.FixtureError(fmt.Sprintf("%s[%d]", row, column), "must be a scalar or null: every value is returned as text")
				case value.ShortTag() != "!!null":
					encoded[column] = text(value.Value)
				}
			}
			if size := len(encodeRow(encoded)); size > emulators.MaxMessageBytes {
				return nil, definition.FixtureError(row, "is %d bytes on the wire, over the %d-byte packet limit", size, emulators.MaxMessageBytes)
			}
			answer.rows = append(answer.rows, encoded)
		}
		built.queries[sql] = answer
	}
	return built, nil
}

// Kind is the mysql emulator.
var Kind = emulators.Kind{
	Name:     "mysql",
	Protocol: "mysql",
	Start:    emulators.FixedStart(tlsprofile.StartUpgrade),
	Fixtures: true,
	Validate: func(definition emulators.Definition) ([]string, error) {
		_, err := build(definition, nil)
		return nil, err
	},
	Stream: func(definition emulators.Definition, runtime *emulators.Runtime) (emulators.ConnectionHandler, error) {
		built, err := build(definition, runtime)
		if err != nil {
			return nil, err
		}
		return built, nil
	},
}

// session is one client connection.
type session struct {
	*emulator
	conn *emulators.Conn
	id   uint32
	// scramble is the connection's authentication challenge.
	scramble []byte
	// sequence numbers the next packet sent in the current exchange.
	sequence byte
	// capabilities are those the greeting offered and, after the handshake
	// response, those the client also asked for.
	capabilities uint32
	// username is the logged-in account, granted the one database it may
	// select and database the one it has selected.
	username, granted, database string
}

func (e *emulator) ServeConnection(ctx context.Context, connection *emulators.Conn) error {
	// The challenge is text so that no byte of it can be mistaken for the NUL
	// that ends it in the greeting.
	s := &session{emulator: e, conn: connection, id: e.connections.Add(1), scramble: []byte(rand.Text()[:scrambleSize])}
	if err := s.greet(); err != nil {
		return err
	}
	if accepted, err := s.login(ctx); err != nil || !accepted {
		return err
	}
	for {
		if done, err := s.command(ctx); err != nil || done {
			return err
		}
	}
}

const (
	comQuit            = 0x01
	comInitDB          = 0x02
	comQuery           = 0x03
	comPing            = 0x0e
	comStmtPrepare     = 0x16
	comResetConnection = 0x1f
)

// uncovered names the commands outside the emulator's coverage that drivers
// are known to send, for the coverage gap.
var uncovered = map[byte]string{
	0x04: "field_list", 0x09: "statistics", 0x11: "change_user", 0x12: "binlog_dump", 0x17: "stmt_execute",
	0x18: "stmt_send_long_data", 0x19: "stmt_close", 0x1a: "stmt_reset", 0x1b: "set_option", 0x1c: "stmt_fetch",
}

// command handles the next command and reports whether the client quit.
func (s *session) command(ctx context.Context) (bool, error) {
	payload, err := s.read()
	if err != nil {
		return true, err
	}
	if len(payload) == 0 {
		return false, s.unsupported(ctx, "empty", errUnknownCommand, stateCommunication, "the command packet is empty")
	}
	ok := func(context.Context) error { return s.send(okPacket(headerOK, 0)) }
	switch code, argument := payload[0], payload[1:]; code {
	case comQuit:
		return true, s.runtime.Command(ctx, "quit", nil, nil)
	case comPing:
		return false, s.runtime.Command(ctx, "ping", nil, ok)
	case comResetConnection:
		// There is no session state to reset: the selected database survives a
		// reset on a real server too.
		return false, s.runtime.Command(ctx, "reset_connection", nil, ok)
	case comInitDB:
		database := string(argument)
		return false, s.runtime.Command(ctx, "init_db", map[string]any{"database": recorded(database)}, func(context.Context) error {
			return s.send(s.selectDatabase(database))
		})
	case comQuery:
		return false, s.query(ctx, argument)
	case comStmtPrepare:
		return false, s.unsupported(ctx, "stmt_prepare", errUnsupportedPS, stateGeneral, "prepared statements are outside its coverage; send the statement with the text protocol")
	default:
		name, known := uncovered[code]
		if !known {
			name = fmt.Sprintf("command_0x%02x", code)
		}
		return false, s.unsupported(ctx, name, errUnknownCommand, stateCommunication, fmt.Sprintf("command 0x%02x (%s) is outside its coverage", code, name))
	}
}

// unsupported records a coverage gap and answers with the protocol's ordinary
// error for it.
func (s *session) unsupported(ctx context.Context, command string, code uint16, state, reason string) error {
	if err := s.runtime.Unsupported(ctx, command, reason); err != nil {
		return err
	}
	return s.send(errorPacket(code, state, "mysql emulator %s: %s", s.runtime.Service, reason))
}

// selectDatabase makes database the session's default when it is the
// account's, and returns the reply.
func (s *session) selectDatabase(database string) []byte {
	if database != s.granted {
		return databaseDenied(s.username, database)
	}
	s.database = database
	return okPacket(headerOK, 0)
}

func databaseDenied(username, database string) []byte {
	return errorPacket(errDatabaseDenied, stateSyntax, "Access denied for user '%s'@'%%' to database '%s'", username, database)
}

// recorded is how a name the application sent appears in evidence. A real one
// is short; anything longer is recorded by digest and size, as a payload is.
func recorded(name string) any {
	if len(name) <= maxDatabaseBytes {
		return name
	}
	return emulators.Payload([]byte(name))
}
