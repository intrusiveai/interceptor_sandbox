// Package redis emulates one standalone Redis server: enough of RESP2 and RESP3
// for a client library to connect, authenticate and read and write string
// values. Values live in memory for the session, shared by every connection.
// An expiry time is accepted and recorded, but values never expire.
package redis

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

// Kind is the redis emulator.
var Kind = emulators.Kind{
	Name:     "redis",
	Protocol: "redis",
	Start:    emulators.FixedStart(tlsprofile.StartDirect),
	Fixtures: true,
	Validate: func(definition emulators.Definition) ([]string, error) {
		_, err := load(definition, nil)
		return nil, err
	},
	Stream: func(definition emulators.Definition, runtime *emulators.Runtime) (emulators.ConnectionHandler, error) {
		server, err := load(definition, runtime)
		if err != nil {
			return nil, err
		}
		return server, nil
	},
}

type fixture struct {
	ServerVersion string              `yaml:"server_version"`
	Accounts      []emulators.Account `yaml:"accounts"`
	Keys          []struct {
		Key   string `yaml:"key"`
		Value string `yaml:"value"`
	} `yaml:"keys"`
}

var versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// emulator is one running Redis server: its fixture's accounts and the string
// values its connections share.
type emulator struct {
	runtime *emulators.Runtime
	version string
	// passwords holds each account's password by username. With no accounts the
	// server asks for no authentication.
	passwords   map[string]string
	connections atomic.Int64

	mu     sync.Mutex
	values map[string][]byte
}

// load checks a definition and builds its emulator. Validation has no runtime,
// so the stored-payload bound is checked only when the emulator starts.
func load(definition emulators.Definition, runtime *emulators.Runtime) (*emulator, error) {
	if len(definition.Options) > 0 {
		option := slices.Sorted(maps.Keys(definition.Options))[0]
		return nil, definition.OptionError(option, "is not an option of a redis service, which has none")
	}
	var parsed fixture
	if err := definition.DecodeFixture(&parsed); err != nil {
		return nil, err
	}
	if !versionPattern.MatchString(parsed.ServerVersion) {
		return nil, definition.FixtureError("server_version", "%q must be a three-part version such as 7.2.4", parsed.ServerVersion)
	}
	result := &emulator{runtime: runtime, version: parsed.ServerVersion, passwords: map[string]string{}, values: map[string][]byte{}}
	for index, account := range parsed.Accounts {
		field := fmt.Sprintf("accounts[%d]", index)
		password, err := definition.Password(field, account)
		if err != nil {
			return nil, err
		}
		if _, repeated := result.passwords[account.Username]; repeated {
			return nil, definition.FixtureError(field+".username", "%q is declared more than once", account.Username)
		}
		result.passwords[account.Username] = password
	}
	for index, entry := range parsed.Keys {
		field := fmt.Sprintf("keys[%d]", index)
		if entry.Key == "" {
			return nil, definition.FixtureError(field+".key", "is required")
		}
		if _, repeated := result.values[entry.Key]; repeated {
			return nil, definition.FixtureError(field+".key", "%q is declared more than once", entry.Key)
		}
		if runtime != nil && int64(len(entry.Value)) > runtime.MaxBlobBytes {
			return nil, definition.FixtureError(field+".value", "is %d bytes, more than limits.max_blob_bytes %d", len(entry.Value), runtime.MaxBlobBytes)
		}
		result.values[entry.Key] = []byte(entry.Value)
	}
	return result, nil
}

// accepts reports whether a login matches a fixture account.
func (e *emulator) accepts(username string, password []byte) bool {
	expected, declared := e.passwords[username]
	return declared && subtle.ConstantTimeCompare([]byte(expected), password) == 1
}

func (e *emulator) get(key string) ([]byte, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	value, found := e.values[key]
	return value, found
}

func (e *emulator) set(key string, value []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.values[key] = value
}

// count reports how many of the keys hold a value, counting a repeated key each
// time as Redis does, and removes them when asked.
func (e *emulator) count(keys []string, remove bool) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	held := 0
	for _, key := range keys {
		if _, found := e.values[key]; found {
			held++
			if remove {
				delete(e.values, key)
			}
		}
	}
	return held
}

// session is one connection's conversation.
type session struct {
	*emulator
	id            int
	reader        *bufio.Reader
	writer        *bufio.Writer
	protocol      int
	authenticated bool
	quit          bool
}

func (e *emulator) ServeConnection(ctx context.Context, connection *emulators.Conn) error {
	s := &session{emulator: e, id: int(e.connections.Add(1)), protocol: 2, authenticated: len(e.passwords) == 0,
		reader: bufio.NewReaderSize(connection, maxLineBytes), writer: bufio.NewWriter(connection)}
	defer s.writer.Flush()
	for !s.quit {
		// The replies to pipelined commands leave together, once no further
		// command is waiting.
		if s.reader.Buffered() == 0 {
			if err := s.writer.Flush(); err != nil {
				return err
			}
		}
		arguments, err := readCommand(s.reader)
		var refused protocolError
		if errors.As(err, &refused) {
			s.fail("ERR %s", refused)
			if refused == quotedInline {
				return e.runtime.Unsupported(ctx, "inline command", "quoted arguments in an inline command are outside the emulator's coverage")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if len(arguments) == 0 {
			continue
		}
		if err := s.handle(ctx, arguments); err != nil {
			return err
		}
	}
	return nil
}

// brief bounds client text that is recorded or echoed in an error, to the
// length a Redis server echoes.
func brief(text []byte) string { return string(text[:min(len(text), 128)]) }

// commandName is the name a command is recorded under. For a command that is a
// family of subcommands it includes the subcommand, as Redis names them.
func commandName(arguments [][]byte) string {
	name := strings.ToUpper(brief(arguments[0]))
	switch name {
	case "CLIENT", "COMMAND", "CLUSTER", "SENTINEL":
		if len(arguments) > 1 {
			name += " " + strings.ToUpper(brief(arguments[1]))
		}
	}
	return name
}

// arities gives each covered command its number of arguments, the command
// itself included, the way Redis states it: a negative number is a minimum.
var arities = map[string]int{
	"HELLO": -1, "AUTH": -2, "PING": -1, "ECHO": 2, "SELECT": 2, "QUIT": -1,
	"GET": 2, "SET": -3, "SETEX": 4, "DEL": -2, "EXISTS": -2,
	"CLIENT": -2, "CLIENT SETINFO": 4, "CLIENT SETNAME": 3, "CLUSTER": -2,
}

// uncoveredSetOptions are the SET options a Redis server has and this emulator
// does not. A coverage gap names only these: anything else after the value may
// be part of a value.
var uncoveredSetOptions = []string{"NX", "XX", "GET", "KEEPTTL", "EXAT", "PXAT"}

const (
	wrongPassword = "WRONGPASS invalid username-password pair or user is disabled."
	outOfCoverage = "the command is outside the redis emulator's coverage"
	// unknownSubcommand takes the subcommand and its family.
	unknownSubcommand = "ERR unknown subcommand '%s'. Try %s HELP."
)

// handled records one handled command and then answers it.
func (s *session) handled(ctx context.Context, name string, detail map[string]any, answer func()) error {
	return s.runtime.Command(ctx, name, detail, func(context.Context) error {
		answer()
		return nil
	})
}

// refuse records a handled command that is answered with an ordinary error.
func (s *session) refuse(ctx context.Context, name string, detail map[string]any, format string, arguments ...any) error {
	return s.handled(ctx, name, detail, func() { s.fail(format, arguments...) })
}

// unsupported answers a command outside coverage with the error a Redis server
// gives and records the coverage gap.
func (s *session) unsupported(ctx context.Context, name, reason, format string, arguments ...any) error {
	s.fail(format, arguments...)
	return s.runtime.Unsupported(ctx, name, reason)
}

// unknown is a standalone server's answer to a command it does not have.
func (s *session) unknown(arguments [][]byte) {
	var following strings.Builder
	for _, argument := range arguments[1:] {
		if following.Len() >= 128 {
			break
		}
		fmt.Fprintf(&following, "'%.*s' ", 128-following.Len(), argument)
	}
	s.fail("ERR unknown command '%s', with args beginning with: %s", brief(arguments[0]), following.String())
}

func (s *session) handle(ctx context.Context, arguments [][]byte) error {
	name := commandName(arguments)
	if !s.authenticated && name != "HELLO" && name != "AUTH" && name != "QUIT" {
		return s.refuse(ctx, name, map[string]any{"authenticated": false}, "NOAUTH Authentication required.")
	}
	if arity, covered := arities[name]; covered && len(arguments) != arity && (arity > 0 || len(arguments) < -arity) {
		return s.refuse(ctx, name, nil, "ERR wrong number of arguments for '%s' command", strings.ReplaceAll(strings.ToLower(name), " ", "|"))
	}
	switch name {
	case "HELLO":
		return s.hello(ctx, arguments[1:])
	case "AUTH":
		if len(arguments) > 3 {
			return s.refuse(ctx, name, nil, "ERR syntax error")
		}
		// A password alone is the default user's.
		username, password := "default", arguments[1]
		if len(arguments) == 3 {
			username, password = string(arguments[1]), arguments[2]
		}
		accepted := s.accepts(username, password)
		// The arguments are never recorded, only whether they were accepted.
		return s.handled(ctx, name, map[string]any{"authenticated": accepted}, func() {
			switch {
			case accepted:
				s.authenticated = true
				s.status("OK")
			case len(s.passwords) == 0 && len(arguments) == 2:
				s.fail("ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?")
			default:
				s.fail(wrongPassword)
			}
		})
	case "PING":
		switch len(arguments) {
		case 1:
			return s.handled(ctx, name, nil, func() { s.status("PONG") })
		case 2:
			return s.handled(ctx, name, map[string]any{"message": emulators.Payload(arguments[1])}, func() { s.bulk(arguments[1]) })
		}
		return s.refuse(ctx, name, nil, "ERR wrong number of arguments for 'ping' command")
	case "ECHO":
		return s.handled(ctx, name, map[string]any{"message": emulators.Payload(arguments[1])}, func() { s.bulk(arguments[1]) })
	case "SELECT":
		database, err := strconv.Atoi(string(arguments[1]))
		if err != nil {
			return s.refuse(ctx, name, nil, "ERR value is not an integer or out of range")
		}
		if database != 0 {
			return s.unsupported(ctx, name, fmt.Sprintf("the emulator has only database 0, not database %d", database), "ERR DB index is out of range")
		}
		return s.handled(ctx, name, map[string]any{"database": database}, func() { s.status("OK") })
	case "GET":
		key := string(arguments[1])
		return s.handled(ctx, name, map[string]any{"key": key}, func() {
			if value, found := s.get(key); found {
				s.bulk(value)
			} else {
				s.null()
			}
		})
	case "SET":
		return s.store(ctx, name, arguments[1], arguments[2], arguments[3:])
	case "SETEX":
		return s.store(ctx, name, arguments[1], arguments[3], [][]byte{[]byte("EX"), arguments[2]})
	case "DEL", "EXISTS":
		keys := make([]string, 0, len(arguments)-1)
		for _, key := range arguments[1:] {
			keys = append(keys, string(key))
		}
		return s.handled(ctx, name, map[string]any{"keys": keys}, func() { s.integer(s.count(keys, name == "DEL")) })
	case "QUIT":
		return s.handled(ctx, name, nil, func() {
			s.quit = true
			s.status("OK")
		})
	case "CLIENT SETNAME":
		return s.handled(ctx, name, nil, func() { s.status("OK") })
	case "CLIENT SETINFO":
		attribute := strings.ToLower(string(arguments[2]))
		if attribute != "lib-name" && attribute != "lib-ver" {
			return s.refuse(ctx, name, nil, "ERR Unrecognized option '%s'", brief(arguments[2]))
		}
		// What a client library says about itself tells which library connected.
		return s.handled(ctx, name, map[string]any{"attribute": attribute, "value": brief(arguments[3])}, func() { s.status("OK") })
	case "CLIENT MAINT_NOTIFICATIONS":
		// Client libraries offer this Redis Enterprise feature at connect and
		// carry on without it when a server answers as this one would.
		return s.refuse(ctx, name, nil, unknownSubcommand, brief(arguments[1]), "CLIENT")
	case "INFO":
		// Client libraries read this at connect to learn that the server is
		// ready. The reply carries what they look for and nothing else.
		return s.handled(ctx, name, nil, func() {
			s.bulk([]byte("# Server\r\nredis_version:" + s.version + "\r\nredis_mode:standalone\r\n\r\n# Persistence\r\nloading:0\r\n\r\n# Replication\r\nrole:master\r\n"))
		})
	case "COMMAND", "COMMAND DOCS", "COMMAND INFO", "COMMAND LIST":
		// The emulator publishes no command table, which clients tolerate.
		return s.handled(ctx, name, nil, func() { s.list() })
	}
	switch family, _, _ := strings.Cut(name, " "); family {
	case "CLUSTER":
		return s.refuse(ctx, name, nil, "ERR This instance has cluster support disabled")
	case "SENTINEL":
		return s.handled(ctx, name, nil, func() { s.unknown(arguments) })
	case "CLIENT", "COMMAND":
		return s.unsupported(ctx, name, outOfCoverage, unknownSubcommand, brief(arguments[1]), family)
	}
	s.unknown(arguments)
	return s.runtime.Unsupported(ctx, name, outOfCoverage)
}

// hello handles HELLO [version [AUTH username password] [SETNAME name]].
func (s *session) hello(ctx context.Context, options [][]byte) error {
	protocol, authenticated, detail := s.protocol, s.authenticated, map[string]any{}
	if len(options) > 0 {
		version, err := strconv.Atoi(string(options[0]))
		if err != nil {
			return s.refuse(ctx, "HELLO", detail, "ERR Protocol version is not an integer or out of range")
		}
		detail["protocol_version"] = version
		if version != 2 && version != 3 {
			return s.refuse(ctx, "HELLO", detail, "NOPROTO unsupported protocol version")
		}
		protocol, options = version, options[1:]
	}
	for len(options) > 0 {
		switch option := strings.ToUpper(string(options[0])); {
		case option == "AUTH" && len(options) >= 3:
			authenticated = s.accepts(string(options[1]), options[2])
			detail["authenticated"] = authenticated
			if !authenticated {
				return s.refuse(ctx, "HELLO", detail, wrongPassword)
			}
			options = options[3:]
		case option == "SETNAME" && len(options) >= 2:
			options = options[2:]
		default:
			return s.refuse(ctx, "HELLO", detail, "ERR Syntax error in HELLO option '%s'", brief(options[0]))
		}
	}
	if !authenticated {
		detail["authenticated"] = false
		return s.refuse(ctx, "HELLO", detail, "NOAUTH HELLO must be called with the client already authenticated, otherwise the HELLO <proto> AUTH <user> <pass> option can be used to authenticate the client and select the RESP protocol version at the same time")
	}
	return s.handled(ctx, "HELLO", detail, func() {
		s.protocol, s.authenticated = protocol, true
		s.properties("server", "redis", "version", s.version, "proto", protocol, "id", s.id, "mode", "standalone", "role", "master", "modules", []string{})
	})
}

// store handles SET and SETEX. The expiry is recorded and otherwise ignored.
func (s *session) store(ctx context.Context, name string, key, value []byte, options [][]byte) error {
	detail := map[string]any{"key": string(key), "value": emulators.Payload(value)}
	if len(options) > 0 {
		unit := strings.ToUpper(string(options[0]))
		if len(options) != 2 || unit != "EX" && unit != "PX" {
			reason := "the arguments after the value are not one EX or PX expiry"
			for _, option := range options {
				if known := strings.ToUpper(brief(option)); slices.Contains(uncoveredSetOptions, known) {
					reason = fmt.Sprintf("option %s is outside the redis emulator's coverage, which is one EX or PX expiry", known)
					break
				}
			}
			return s.unsupported(ctx, name, reason, "ERR syntax error")
		}
		amount, err := strconv.ParseInt(string(options[1]), 10, 64)
		if err != nil {
			return s.refuse(ctx, name, detail, "ERR value is not an integer or out of range")
		}
		if amount <= 0 {
			return s.refuse(ctx, name, detail, "ERR invalid expire time in '%s' command", strings.ToLower(name))
		}
		detail["expiry"] = map[string]any{"unit": unit, "amount": amount}
	}
	return s.handled(ctx, name, detail, func() {
		if int64(len(value)) > s.runtime.MaxBlobBytes {
			s.fail("ERR string exceeds maximum allowed size (proto-max-bulk-len)")
			return
		}
		s.set(string(key), value)
		s.status("OK")
	})
}
