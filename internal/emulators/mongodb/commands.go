package mongodb

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
)

// code is a MongoDB error code and its name.
type code struct {
	number int32
	name   string
}

var (
	badValue             = code{2, "BadValue"}
	unauthorized         = code{13, "Unauthorized"}
	typeMismatch         = code{14, "TypeMismatch"}
	invalidLength        = code{16, "InvalidLength"}
	protocolError        = code{17, "ProtocolError"}
	authenticationFailed = code{18, "AuthenticationFailed"}
	namespaceNotFound    = code{26, "NamespaceNotFound"}
	commandNotFound      = code{59, "CommandNotFound"}
	mechanismUnavailable = code{334, "MechanismUnavailable"}
	unsupportedOpQuery   = code{352, "UnsupportedOpQueryCommand"}
	bsonObjectTooLarge   = code{10334, "BSONObjectTooLarge"}
)

const duplicateKey = 11000

// failure is the error reply to a command. gap says what was outside the
// emulator's coverage, and is empty for an ordinary failure.
type failure struct {
	code
	message string
	gap     string
}

func (c code) fail(format string, arguments ...any) *failure {
	return &failure{code: c, message: fmt.Sprintf(format, arguments...)}
}

func (c code) uncovered(gap, format string, arguments ...any) *failure {
	return &failure{code: c, message: fmt.Sprintf(format, arguments...), gap: gap}
}

func (f *failure) reply() document {
	return document{{"ok", 0.0}, {"errmsg", f.message}, {"code", f.number}, {"codeName", f.name}}
}

// label bounds a client-chosen name before it is recorded or echoed.
func label(name string) string {
	if len(name) > maxLabelBytes {
		return name[:maxLabelBytes]
	}
	return name
}

// optional reads a field when it is present with the expected type.
func optional[T any](fields document, key string) (T, bool) {
	value, _ := fields.get(key)
	typed, present := value.(T)
	return typed, present
}

// A handler checks one command and returns what to record about it and how to
// answer it. The answer is produced under the activity exclusion, after the
// command has been recorded, so that is where shared state changes.
type handler func(s *session, database string, command document) (detail map[string]any, answer func() document, failed *failure)

func answered(reply document) func() document { return func() document { return reply } }

var (
	commands = map[string]handler{
		"hello": hello, "isMaster": hello, "ismaster": hello,
		"ping": acknowledge, "endSessions": acknowledge,
		"buildInfo": buildInfo, "buildinfo": buildInfo,
		"saslStart": saslStart, "saslContinue": saslContinue,
		"find": find, "insert": insert,
	}
	greetings   = map[string]bool{"hello": true, "isMaster": true, "ismaster": true}
	beforeLogin = map[string]bool{"hello": true, "isMaster": true, "ismaster": true, "ping": true, "saslStart": true, "saslContinue": true}
	// tolerated lists the options that drivers attach to any command and that
	// change no result here.
	tolerated = map[string]bool{"$db": true, "lsid": true, "$readPreference": true, "$clusterTime": true, "comment": true,
		"maxTimeMS": true, "apiVersion": true, "apiStrict": true, "apiDeprecationErrors": true}
)

func uncoveredOption(command, option string) *failure {
	return badValue.uncovered(fmt.Sprintf("option %s, or the value sent for it, is outside coverage", label(option)),
		"the emulator does not support %s option '%s' with this value", command, label(option))
}

func undeclared(namespace string) *failure {
	return namespaceNotFound.uncovered(fmt.Sprintf("collection %s is not declared in the fixture", label(namespace)), "ns not found: %s", label(namespace))
}

// hello describes a standalone server with no sessions, no compression and no
// awaitable form, so its topologyVersion and maxAwaitTimeMS are ignored. So is
// speculativeAuthenticate: left unanswered, it makes the driver authenticate
// with the ordinary exchange.
func hello(s *session, _ string, command document) (map[string]any, func() document, *failure) {
	reply := document{{"helloOk", true}}
	// A server answers in the vocabulary it was asked in.
	if command[0].key == "hello" {
		reply = append(reply, element{"isWritablePrimary", true})
	} else {
		reply = append(reply, element{"ismaster", true})
	}
	reply = append(reply,
		element{"maxBsonObjectSize", int32(s.maxDocument)},
		element{"maxMessageSizeBytes", int32(emulators.MaxMessageBytes)},
		element{"maxWriteBatchSize", int32(maxWriteBatch)},
		element{"minWireVersion", int32(0)},
		element{"maxWireVersion", s.wireVersion},
		element{"readOnly", false})
	if user, asked := optional[string](command, "saslSupportedMechs"); asked && s.verifiers[user] != nil {
		names := make([]any, len(mechanisms))
		for index, supported := range mechanisms {
			names[index] = supported.name
		}
		reply = append(reply, element{"saslSupportedMechs", names})
	}
	return nil, answered(append(reply, element{"ok", 1.0})), nil
}

func acknowledge(*session, string, document) (map[string]any, func() document, *failure) {
	return nil, answered(document{{"ok", 1.0}}), nil
}

func buildInfo(s *session, _ string, _ document) (map[string]any, func() document, *failure) {
	return nil, answered(document{{"version", s.version}, {"versionArray", s.versionArray}, {"bits", int32(64)}, {"debug", false},
		{"maxBsonObjectSize", int32(s.maxDocument)}, {"ok", 1.0}}), nil
}

func saslReply(done bool, payload string) func() document {
	return answered(document{{"conversationId", int32(1)}, {"done", done}, {"payload", binData{data: []byte(payload)}}, {"ok", 1.0}})
}

// saslStart opens a SCRAM exchange for an account of the database the command
// is sent to. The evidence names the mechanism and, once it is known to be a
// declared account, the username; never the payload.
func saslStart(s *session, database string, command document) (map[string]any, func() document, *failure) {
	s.sasl = nil
	name, _ := optional[string](command, "mechanism")
	index := slices.IndexFunc(mechanisms, func(supported *mechanism) bool { return supported.name == name })
	if index < 0 {
		return nil, nil, mechanismUnavailable.uncovered(fmt.Sprintf("authentication mechanism %s is outside coverage", label(name)),
			"Unsupported mechanism '%s' on authentication database '%s'", label(name), label(database))
	}
	detail := map[string]any{"mechanism": name}
	payload, _ := optional[binData](command, "payload")
	username, binding, bare, valid := clientFirst(string(payload.data))
	known := s.verifiers[database+"."+username][name]
	if !valid || known == nil {
		return detail, nil, authenticationFailed.fail("Authentication failed.")
	}
	serverFirst, pending := known.challenge(binding, bare, rand.Text())
	options, _ := optional[document](command, "options")
	pending.skipEmpty, _ = optional[bool](options, "skipEmptyExchange")
	s.sasl, detail["username"] = pending, username
	return detail, saslReply(false, serverFirst), nil
}

// saslContinue checks the client's proof. Unless the client asked to skip it,
// one more empty round follows before the exchange is done.
func saslContinue(s *session, _ string, command document) (map[string]any, func() document, *failure) {
	pending := s.sasl
	if pending == nil {
		return nil, nil, protocolError.fail("No SASL session state found")
	}
	payload, _ := optional[binData](command, "payload")
	serverFinal, accepted := "", len(payload.data) == 0
	if !pending.proven {
		serverFinal, accepted = pending.prove(string(payload.data))
	}
	if !accepted {
		s.sasl = nil
		return nil, nil, authenticationFailed.fail("Authentication failed.")
	}
	done := pending.proven || pending.skipEmpty
	pending.proven = true
	if done {
		s.sasl, s.authenticated = nil, true
	}
	return map[string]any{"authenticated": done}, saslReply(done, serverFinal), nil
}

// uncoveredCondition names the first condition of a filter that is more than
// equality on a top-level field.
func uncoveredCondition(filter document) string {
	for _, condition := range filter {
		if strings.HasPrefix(condition.key, "$") {
			return "operator " + label(condition.key)
		}
		if strings.Contains(condition.key, ".") {
			return "a dotted field path"
		}
		switch value := condition.value.(type) {
		case document:
			for _, field := range value {
				if strings.HasPrefix(field.key, "$") {
					return "operator " + label(field.key)
				}
			}
		case opaque:
			if value.kind == kindRegex {
				return "a regular expression"
			}
		}
	}
	return ""
}

// matches applies an equality filter as MongoDB does: a field matches a value
// it equals, an array field also matches a value it contains, and null also
// matches a missing field.
func matches(candidate, filter document) bool {
	for _, condition := range filter {
		value, present := candidate.get(condition.key)
		if !present && condition.value != nil {
			return false
		}
		if equal(value, condition.value) {
			continue
		}
		items, _ := value.([]any)
		if !slices.ContainsFunc(items, func(item any) bool { return equal(item, condition.value) }) {
			return false
		}
	}
	return true
}

// find returns every match in one batch. Whatever would reorder, reshape or
// split the result is outside coverage.
func find(s *session, database string, command document) (map[string]any, func() document, *failure) {
	name, _ := command[0].value.(string)
	namespace := database + "." + name
	var filter document
	limit, batchSize := int64(0), int64(math.MaxInt64)
	for _, option := range command[1:] {
		neutral := tolerated[option.key]
		switch option.key {
		case "filter":
			filter, neutral = option.value.(document)
		case "limit":
			limit, neutral = integer(option.value)
			neutral = neutral && limit >= 0
		case "batchSize":
			batchSize, neutral = integer(option.value)
			neutral = neutral && batchSize >= 0
		case "singleBatch":
			_, neutral = option.value.(bool)
		case "skip":
			skipped, isNumber := integer(option.value)
			neutral = isNumber && skipped == 0
		case "sort", "projection":
			fields, isDocument := option.value.(document)
			neutral = isDocument && len(fields) == 0
		case "tailable", "awaitData", "noCursorTimeout", "allowPartialResults", "allowDiskUse", "returnKey", "showRecordId":
			neutral = option.value == false
		}
		if !neutral {
			return nil, nil, uncoveredOption("find", option.key)
		}
	}
	if condition := uncoveredCondition(filter); condition != "" {
		return nil, nil, badValue.uncovered("a filter with "+condition+" is outside coverage", "the emulator supports only equality on top-level fields in a find filter, not %s", condition)
	}
	stored := s.collections[namespace]
	if stored == nil {
		return nil, nil, undeclared(namespace)
	}
	batch := []any{}
	s.mu.Lock()
	for _, candidate := range stored.documents {
		if limit > 0 && int64(len(batch)) == limit {
			break
		}
		if matches(candidate, filter) {
			batch = append(batch, candidate)
		}
	}
	s.mu.Unlock()
	reply := document{{"cursor", document{{"firstBatch", batch}, {"id", int64(0)}, {"ns", namespace}}}, {"ok", 1.0}}
	if int64(len(batch)) > batchSize || len((&request{}).reply(0, reply)) > emulators.MaxMessageBytes {
		return nil, nil, badValue.uncovered("a result that does not fit one batch needs a cursor, which is outside coverage",
			"the emulator returns a find result in a single batch, and these %d documents do not fit the batch", len(batch))
	}
	return map[string]any{"collection": name, "documents": len(batch)}, answered(reply), nil
}

// insert appends documents to a declared collection for the rest of the
// session. The evidence holds each document's digest and size, not its content.
func insert(s *session, database string, command document) (map[string]any, func() document, *failure) {
	name, _ := command[0].value.(string)
	namespace := database + "." + name
	ordered := true
	var documents []any
	for _, option := range command[1:] {
		neutral := tolerated[option.key]
		switch option.key {
		case "documents":
			documents, neutral = option.value.([]any)
		case "ordered":
			ordered, neutral = option.value.(bool)
		case "writeConcern":
			_, neutral = option.value.(document)
		case "bypassDocumentValidation":
			_, neutral = option.value.(bool)
		}
		if !neutral {
			return nil, nil, uncoveredOption("insert", option.key)
		}
	}
	stored := s.collections[namespace]
	if stored == nil {
		return nil, nil, undeclared(namespace)
	}
	if len(documents) == 0 || len(documents) > maxWriteBatch {
		return nil, nil, invalidLength.fail("Write batch sizes must be between 1 and %d. Got %d operations.", maxWriteBatch, len(documents))
	}
	entries, payloads := make([]document, len(documents)), make([]any, len(documents))
	for index, item := range documents {
		entry, isDocument := item.(document)
		if !isDocument {
			return nil, nil, typeMismatch.fail("BSON field 'insert.documents.%d' is the wrong type, expected type 'object'", index)
		}
		encoded := entry.encode()
		if len(encoded) > s.maxDocument {
			return nil, nil, bsonObjectTooLarge.fail("object to insert too large. size in bytes: %d, max size: %d", len(encoded), s.maxDocument)
		}
		entries[index], payloads[index] = entry, emulators.Payload(encoded)
	}
	detail := map[string]any{"collection": name, "documents": len(entries), "payloads": payloads}
	return detail, func() document {
		s.mu.Lock()
		defer s.mu.Unlock()
		inserted, writeErrors := int32(0), []any(nil)
		for index, entry := range entries {
			id, identified := entry.get("_id")
			if !identified {
				// A server gives a document without an _id a new ObjectId, first.
				id = newObjectID()
				entry = append(document{{"_id", id}}, entry...)
			}
			if stored.holds(id) {
				writeErrors = append(writeErrors, document{{"index", int32(index)}, {"code", int32(duplicateKey)},
					{"errmsg", "E11000 duplicate key error collection: " + namespace + " index: _id_"}})
				if ordered {
					break
				}
				continue
			}
			stored.documents = append(stored.documents, entry)
			inserted++
		}
		reply := document{{"n", inserted}}
		if writeErrors != nil {
			reply = append(reply, element{"writeErrors", writeErrors})
		}
		return append(reply, element{"ok", 1.0})
	}, nil
}

// newObjectID is a creation time followed by random bytes.
func newObjectID() opaque {
	id := make([]byte, 12)
	binary.BigEndian.PutUint32(id, uint32(time.Now().Unix()))
	rand.Read(id[4:])
	return opaque{kind: kindObjectID, data: id}
}
