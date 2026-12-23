// Package mongodb emulates one standalone MongoDB server: enough of the wire
// protocol for a driver to connect, authenticate with SCRAM, and run simple
// finds and inserts against the collections a fixture declares.
//
// Collections live in memory. What an application inserts is visible to later
// finds in the same session only: nothing is journaled, and a restored session
// starts again from the fixture.
package mongodb

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"gopkg.in/yaml.v3"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	// maxDocumentBytes leaves the 16 KiB that drivers allow a command around the
	// largest document, so that such a command still fits one message.
	maxDocumentBytes = emulators.MaxMessageBytes - 16<<10
	// maxWriteBatch keeps the evidence of one insert, which lists every
	// document's digest, small. Drivers split larger batches themselves.
	maxWriteBatch = 100
	// maxLabelBytes bounds a client-chosen name in evidence.
	maxLabelBytes = 64
)

// wireVersions maps each supported release series to the wire version its
// hello reports, from which drivers decide what the server can do.
var wireVersions = map[string]int32{"4.0": 7, "4.2": 8, "4.4": 9, "5.0": 13, "6.0": 17, "7.0": 21, "8.0": 25}

type fixture struct {
	ServerVersion string `yaml:"server_version"`
	Accounts      []struct {
		emulators.Account `yaml:",inline"`
		AuthDatabase      string `yaml:"auth_database"`
	} `yaml:"accounts"`
	Collections []struct {
		Database   string      `yaml:"database"`
		Collection string      `yaml:"collection"`
		Documents  []yaml.Node `yaml:"documents"`
	} `yaml:"collections"`
}

type account struct {
	// user is the account as SCRAM names it: "<auth database>.<username>".
	user, username, password string
}

type collection struct {
	documents []document
}

// holds reports whether a document with this _id is stored.
func (c *collection) holds(id any) bool {
	return slices.ContainsFunc(c.documents, func(stored document) bool {
		existing, _ := stored.get("_id")
		return equal(existing, id)
	})
}

// configuration is a validated fixture.
type configuration struct {
	version      string
	versionArray []any
	wireVersion  int32
	accounts     []account
	// collections is keyed by "<database>.<collection>".
	collections map[string]*collection
}

func load(definition emulators.Definition) (*configuration, error) {
	var none struct{}
	if err := definition.DecodeOptions(&none); err != nil {
		return nil, err
	}
	var parsed fixture
	if err := definition.DecodeFixture(&parsed); err != nil {
		return nil, err
	}
	result := &configuration{version: parsed.ServerVersion, collections: map[string]*collection{}}
	parts := strings.Split(parsed.ServerVersion, ".")
	for _, part := range parts {
		number, err := strconv.ParseUint(part, 10, 16)
		if err != nil || len(parts) != 3 {
			return nil, definition.FixtureError("server_version", "%q must be a release such as 7.0.5", parsed.ServerVersion)
		}
		result.versionArray = append(result.versionArray, int32(number))
	}
	result.versionArray = append(result.versionArray, int32(0))
	wireVersion, supported := wireVersions[strings.Join(parts[:2], ".")]
	if !supported {
		known := make([]string, 0, len(wireVersions))
		for name := range wireVersions {
			known = append(known, name)
		}
		slices.Sort(known)
		return nil, definition.FixtureError("server_version", "%q is not in a release series the emulator reports (%s)", parsed.ServerVersion, strings.Join(known, ", "))
	}
	result.wireVersion = wireVersion

	for index, declared := range parsed.Accounts {
		field := fmt.Sprintf("accounts[%d]", index)
		password, err := definition.Password(field, declared.Account)
		if err != nil {
			return nil, err
		}
		if password == "" {
			return nil, definition.FixtureError(field+".password_credential", "%q has an empty value, which MongoDB does not accept as a password", declared.PasswordCredential)
		}
		database := declared.AuthDatabase
		if database == "" {
			database = "admin"
		}
		entry := account{user: database + "." + declared.Username, username: declared.Username, password: password}
		if slices.ContainsFunc(result.accounts, func(other account) bool { return other.user == entry.user }) {
			return nil, definition.FixtureError(field+".username", "%q is declared twice for auth_database %q", declared.Username, database)
		}
		result.accounts = append(result.accounts, entry)
	}

	for index, declared := range parsed.Collections {
		field := fmt.Sprintf("collections[%d]", index)
		if declared.Database == "" || strings.ContainsAny(declared.Database, "/\\. \"$\x00") {
			return nil, definition.FixtureError(field+".database", "%q must be a database name: not empty, and without any of / \\ . \" $ or a space", declared.Database)
		}
		if declared.Collection == "" || strings.ContainsAny(declared.Collection, "$\x00") {
			return nil, definition.FixtureError(field+".collection", "%q must be a collection name: not empty, and without $", declared.Collection)
		}
		namespace := declared.Database + "." + declared.Collection
		if _, repeated := result.collections[namespace]; repeated {
			return nil, definition.FixtureError(field, "declares %s, which an earlier entry already declares", namespace)
		}
		stored := &collection{}
		for position := range declared.Documents {
			field := fmt.Sprintf("%s.documents[%d]", field, position)
			value, err := fromYAML(definition, field, &declared.Documents[position])
			if err != nil {
				return nil, err
			}
			entry, isDocument := value.(document)
			if !isDocument {
				return nil, definition.FixtureError(field, "must be a mapping of field names to values")
			}
			id, identified := entry.get("_id")
			if !identified {
				return nil, definition.FixtureError(field+"._id", "is required")
			}
			if stored.holds(id) {
				return nil, definition.FixtureError(field+"._id", "repeats the _id of an earlier document in %s", namespace)
			}
			if size := len(entry.encode()); size > maxDocumentBytes {
				return nil, definition.FixtureError(field, "is %d bytes as BSON, over the %d bytes the emulator serves in one document", size, maxDocumentBytes)
			}
			stored.documents = append(stored.documents, entry)
		}
		result.collections[namespace] = stored
	}
	return result, nil
}

// fromYAML converts a fixture value to BSON. An integer becomes an int32 when
// it fits one and an int64 otherwise; any other number becomes a double.
func fromYAML(definition emulators.Definition, field string, node *yaml.Node) (any, error) {
	switch node.Kind {
	case yaml.MappingNode:
		result := document{}
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index]
			if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" || key.Value == "" || strings.ContainsRune(key.Value, 0) {
				return nil, definition.FixtureError(field, "has a field name on line %d that is not a non-empty string", key.Line)
			}
			if _, repeated := result.get(key.Value); repeated {
				return nil, definition.FixtureError(field+"."+key.Value, "is declared twice")
			}
			value, err := fromYAML(definition, field+"."+key.Value, node.Content[index+1])
			if err != nil {
				return nil, err
			}
			result = append(result, element{key.Value, value})
		}
		return result, nil
	case yaml.SequenceNode:
		result := make([]any, len(node.Content))
		for index, item := range node.Content {
			value, err := fromYAML(definition, fmt.Sprintf("%s[%d]", field, index), item)
			if err != nil {
				return nil, err
			}
			result[index] = value
		}
		return result, nil
	case yaml.ScalarNode:
		var scalar any
		if err := node.Decode(&scalar); err != nil {
			return nil, definition.FixtureError(field, "is not a readable value: %v", err)
		}
		switch typed := scalar.(type) {
		case nil, string, bool, float64:
			return typed, nil
		case int:
			if typed >= math.MinInt32 && typed <= math.MaxInt32 {
				return int32(typed), nil
			}
			return int64(typed), nil
		case int64:
			return typed, nil
		}
	}
	return nil, definition.FixtureError(field, "on line %d must be a string, boolean, null, number that fits 64 bits, list or mapping (quote a date to store it as a string)", node.Line)
}

// Kind is the mongodb emulator.
var Kind = emulators.Kind{
	Name:     "mongodb",
	Protocol: "mongodb",
	Start:    emulators.FixedStart(tlsprofile.StartDirect),
	Fixtures: true,
	Validate: func(definition emulators.Definition) ([]string, error) {
		_, err := load(definition)
		return nil, err
	},
	Stream: func(definition emulators.Definition, runtime *emulators.Runtime) (emulators.ConnectionHandler, error) {
		loaded, err := load(definition)
		if err != nil {
			return nil, err
		}
		server := &emulator{configuration: loaded, runtime: runtime, maxDocument: maxDocumentBytes, verifiers: map[string]map[string]*verifier{}}
		if runtime.MaxBlobBytes > 0 && runtime.MaxBlobBytes < maxDocumentBytes {
			server.maxDocument = int(runtime.MaxBlobBytes)
		}
		for _, entry := range loaded.accounts {
			server.verifiers[entry.user] = map[string]*verifier{}
			for _, variant := range mechanisms {
				salt := make([]byte, variant.saltBytes)
				rand.Read(salt)
				derived, err := variant.verifier(entry.username, entry.password, salt)
				if err != nil {
					return nil, fmt.Errorf("service %s: derive the %s key of account %s: %w", definition.ID, variant.name, entry.user, err)
				}
				server.verifiers[entry.user][variant.name] = derived
			}
		}
		return server, nil
	},
}

// emulator is one running server.
type emulator struct {
	*configuration
	runtime *emulators.Runtime
	// verifiers is keyed by account ("<auth database>.<username>") and then by
	// mechanism name. Salts are drawn when the emulator starts.
	verifiers map[string]map[string]*verifier
	// maxDocument is the largest document accepted and the size hello reports.
	maxDocument int
	replies     atomic.Int32
	// mu guards every collection's documents.
	mu sync.Mutex
}

// session is one connection.
type session struct {
	*emulator
	connection    *emulators.Conn
	authenticated bool
	// sasl is the authentication exchange in progress, if any.
	sasl *conversation
}

func (e *emulator) ServeConnection(ctx context.Context, connection *emulators.Conn) error {
	current := &session{emulator: e, connection: connection, authenticated: len(e.accounts) == 0}
	for {
		request, err := readRequest(connection)
		if err == nil {
			err = current.handle(ctx, request)
		}
		if gap := (*outside)(nil); errors.As(err, &gap) {
			_ = e.runtime.Unsupported(ctx, gap.feature, gap.reason)
		}
		if err != nil {
			return err
		}
	}
}

// handle answers one command. A command inside coverage is recorded and
// answered under the activity exclusion, including one that fails; a command
// or option outside coverage records a coverage gap instead.
func (s *session) handle(ctx context.Context, request *request) error {
	command, database := request.command, request.database
	name := ""
	if len(command) > 0 {
		name = command[0].key
	}
	if !request.legacy {
		database, _ = optional[string](command, "$db")
	}
	var (
		detail map[string]any
		answer func() document
		failed *failure
	)
	recorded := label(name)
	run, covered := commands[name]
	switch {
	case request.legacy && (!greetings[name] || database != "admin"):
		failed = unsupportedOpQuery.uncovered("only the first hello or isMaster, sent to admin.$cmd, is accepted in the legacy format",
			"Unsupported OP_QUERY command: %s. The client driver may require an upgrade.", recorded)
		recorded = "OP_QUERY"
	case !covered:
		failed = commandNotFound.uncovered("the command is outside the emulator's coverage", "no such command: '%s'", recorded)
	case database == "":
		failed = badValue.fail("OP_MSG requests require a $db argument")
	case !s.authenticated && !beforeLogin[name]:
		failed = unauthorized.fail("command %s requires authentication", name)
	default:
		detail, answer, failed = run(s, database, command)
	}
	respond := func(body document) error {
		_, err := s.connection.Write(request.reply(s.replies.Add(1), body))
		return err
	}
	if failed != nil && failed.gap != "" {
		if err := s.runtime.Unsupported(ctx, recorded, failed.gap); err != nil {
			return err
		}
		return respond(failed.reply())
	}
	if detail == nil {
		detail = map[string]any{}
	}
	if failed != nil {
		detail["error"], answer = failed.name, failed.reply
	}
	detail["database"] = label(database)
	return s.runtime.Command(ctx, recorded, detail, func(context.Context) error { return respond(answer()) })
}
