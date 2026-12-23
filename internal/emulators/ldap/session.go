package ldap

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

// Protocol operations (RFC 4511 section 4.1.1), by BER tag.
const (
	opBind             byte = 0x60
	opBindResponse     byte = 0x61
	opUnbind           byte = 0x42
	opSearch           byte = 0x63
	opSearchEntry      byte = 0x64
	opSearchDone       byte = 0x65
	opModify           byte = 0x66
	opModifyResponse   byte = 0x67
	opAdd              byte = 0x68
	opAddResponse      byte = 0x69
	opDelete           byte = 0x4a
	opDeleteResponse   byte = 0x6b
	opModifyDN         byte = 0x6c
	opModifyDNResponse byte = 0x6d
	opCompare          byte = 0x6e
	opCompareResponse  byte = 0x6f
	opAbandon          byte = 0x50
	opExtended         byte = 0x77
	opExtendedResponse byte = 0x78

	tagControls     byte = 0xa0
	tagSimple       byte = 0x80
	tagSASL         byte = 0xa3
	tagRequestName  byte = 0x80
	tagResponseName byte = 0x8a

	scopeBase int64 = 0
	scopeOne  int64 = 1

	oidStartTLS              = "1.3.6.1.4.1.1466.20037"
	oidNoticeOfDisconnection = "1.3.6.1.4.1.1466.20036"
	vendorName               = "Interceptor Sandbox LDAP emulator"
	coverage                 = "the emulator covers simple bind, search, StartTLS, unbind and abandon"
)

// requests are the operations that are answered, with the name each is
// recorded under and the tag of its response.
var requests = map[byte]struct {
	command  string
	response byte
}{
	opBind:     {"bind", opBindResponse},
	opSearch:   {"search", opSearchDone},
	opModify:   {"modify", opModifyResponse},
	opAdd:      {"add", opAddResponse},
	opDelete:   {"delete", opDeleteResponse},
	opModifyDN: {"modify_dn", opModifyDNResponse},
	opCompare:  {"compare", opCompareResponse},
	opExtended: {"extended", opExtendedResponse},
}

var scopes = []string{"base", "one", "sub"}

type resultCode int64

const (
	success                      resultCode = 0
	operationsError              resultCode = 1
	protocolError                resultCode = 2
	sizeLimitExceeded            resultCode = 4
	authMethodNotSupported       resultCode = 7
	unavailableCriticalExtension resultCode = 12
	confidentialityRequired      resultCode = 13
	inappropriateMatching        resultCode = 18
	noSuchObject                 resultCode = 32
	invalidCredentials           resultCode = 49
	insufficientAccessRights     resultCode = 50
	unwillingToPerform           resultCode = 53
)

var resultNames = map[resultCode]string{
	success: "success", operationsError: "operationsError", protocolError: "protocolError", sizeLimitExceeded: "sizeLimitExceeded",
	authMethodNotSupported: "authMethodNotSupported", unavailableCriticalExtension: "unavailableCriticalExtension",
	confidentialityRequired: "confidentialityRequired", inappropriateMatching: "inappropriateMatching", noSuchObject: "noSuchObject",
	invalidCredentials: "invalidCredentials", insufficientAccessRights: "insufficientAccessRights", unwillingToPerform: "unwillingToPerform",
}

// String is the code's RFC 4511 name, as evidence records it.
func (c resultCode) String() string { return resultNames[c] }

// message is one request as far as every operation shares it.
type message struct {
	id   int64
	tag  byte
	body []byte
	// critical is the first control the client marked critical, if any.
	critical string
}

func parseMessage(body []byte) (message, error) {
	fields := &reader{rest: body}
	id, err := fields.integer(tagInteger, "message ID")
	if err != nil {
		return message{}, err
	}
	operation, err := fields.next()
	if err != nil {
		return message{}, fmt.Errorf("protocol operation: %w", err)
	}
	parsed := message{id: id, tag: operation.tag, body: operation.content}
	if !fields.more() {
		return parsed, nil
	}
	controls, err := fields.expect(tagControls, "controls")
	if err != nil {
		return message{}, err
	}
	for list := controls.reader(); list.more(); {
		control, err := list.expect(tagSequence, "control")
		if err != nil {
			return message{}, err
		}
		parts := control.reader()
		oid, err := parts.text(tagOctetString, "control type")
		if err != nil {
			return message{}, err
		}
		if !parts.more() {
			continue
		}
		// Criticality is optional and precedes the optional value.
		if next, err := parts.next(); err != nil {
			return message{}, fmt.Errorf("control %s: %w", oid, err)
		} else if next.tag == tagBoolean {
			critical, err := next.boolean("control " + oid + " criticality")
			if err != nil {
				return message{}, err
			}
			if critical && parsed.critical == "" {
				parsed.critical = oid
			}
		}
	}
	return parsed, nil
}

// result encodes a response that carries an LDAPResult, followed by any fields
// specific to the response.
func result(id int64, response byte, code resultCode, diagnostic string, fields ...[]byte) []byte {
	parts := append([][]byte{encodeInteger(tagEnumerated, int64(code)), encodeText(tagOctetString, ""), encodeText(tagOctetString, diagnostic)}, fields...)
	return encode(tagSequence, encodeInteger(tagInteger, id), encode(response, parts...))
}

// answer is how one request is recorded and answered.
type answer struct {
	command string
	detail  map[string]any
	code    resultCode
	text    string
	// gap says why the request is outside coverage, when it is.
	gap string
	// attempt marks a request that tries to proceed without encryption.
	attempt bool
	// entries are complete messages sent before the result.
	entries [][]byte
	// fields follow the LDAPResult in the response.
	fields [][]byte
	// upgrade starts the TLS handshake after the response.
	upgrade bool
}

type server struct {
	runtime   *emulators.Runtime
	directory *directory
}

// session is one connection's conversation.
type session struct {
	*server
	conn *emulators.Conn
	// bound is the account the connection is bound as, by its bind DN in
	// compared form. It is empty for an anonymous connection.
	bound string
}

func (s *server) ServeConnection(ctx context.Context, connection *emulators.Conn) error {
	active := &session{server: s, conn: connection}
	for {
		closed := false
		body, err := readMessage(connection)
		if err == nil {
			closed, err = active.handle(ctx, body)
		}
		var malformed fault
		if errors.As(err, &malformed) {
			// RFC 4511 section 4.4.1: the server says why before it hangs up on
			// a client it cannot follow.
			_, _ = connection.Write(result(0, opExtendedResponse, protocolError, err.Error(), encodeText(tagResponseName, oidNoticeOfDisconnection)))
		}
		if closed || err != nil {
			return err
		}
	}
}

// handle serves one request and reports whether it ended the conversation.
func (s *session) handle(ctx context.Context, body []byte) (bool, error) {
	request, err := parseMessage(body)
	if err != nil {
		return false, err
	}
	switch request.tag {
	case opUnbind:
		return true, s.runtime.Command(ctx, "unbind", nil, nil)
	case opAbandon:
		// Every operation is answered before the next is read, so there is
		// never one left to abandon.
		return false, s.runtime.Command(ctx, "abandon", nil, nil)
	}
	operation, known := requests[request.tag]
	if !known {
		return false, faultf("BER tag 0x%02x is not an LDAP request", request.tag)
	}
	reply := answer{command: operation.command}
	switch request.tag {
	case opBind:
		reply, err = s.bind(request)
	case opSearch:
		reply, err = s.search(request)
	case opExtended:
		reply, err = s.extended(request)
	default:
		if !s.refuse(request, &reply, false) {
			reply.code, reply.gap = unwillingToPerform, fmt.Sprintf("%s is outside coverage: %s", operation.command, coverage)
		}
	}
	if err != nil {
		return false, err
	}
	if err := s.respond(ctx, request, operation.response, reply); err != nil {
		return false, err
	}
	if reply.upgrade {
		return false, s.conn.Upgrade(ctx)
	}
	return false, nil
}

// refuse answers a request that is not to be evaluated: one that needs the
// encryption the connection lacks, or one with a critical control. open is true
// for the requests the protocol expects before StartTLS.
func (s *session) refuse(request message, reply *answer, open bool) bool {
	if !open && !s.conn.Encrypted() {
		reply.attempt = true
		// Whether the level requires encryption is fixed for the connection, so
		// the refusal is known here; respond records the attempt.
		if s.conn.Offered() {
			reply.code, reply.text = confidentialityRequired, "StartTLS is required before this operation"
			return true
		}
	}
	if request.critical != "" {
		reply.code, reply.gap = unavailableCriticalExtension, fmt.Sprintf("critical control %s is outside coverage: the emulator implements no controls", request.critical)
		return true
	}
	return false
}

// respond records a request and sends its answer. A request outside coverage
// is recorded as a coverage gap, any other as a service request.
func (s *session) respond(ctx context.Context, request message, response byte, reply answer) error {
	if reply.text == "" {
		reply.text = reply.gap
	}
	send := func(ctx context.Context) error {
		if reply.attempt {
			if _, err := s.conn.ProceedUnencrypted(ctx); err != nil {
				return err
			}
		}
		_, err := s.conn.Write(bytes.Join(append(reply.entries, result(request.id, response, reply.code, reply.text, reply.fields...)), nil))
		return err
	}
	if reply.gap != "" {
		if err := s.runtime.Unsupported(ctx, reply.command, reply.gap); err != nil {
			return err
		}
		return send(ctx)
	}
	if reply.detail == nil {
		reply.detail = map[string]any{}
	}
	reply.detail["result"] = reply.code.String()
	return s.runtime.Command(ctx, reply.command, reply.detail, send)
}

func (s *session) bind(request message) (answer, error) {
	fields := &reader{rest: request.body}
	version, err := fields.integer(tagInteger, "bind version")
	if err != nil {
		return answer{}, err
	}
	name, err := fields.text(tagOctetString, "bind name")
	if err != nil {
		return answer{}, err
	}
	credentials, err := fields.next()
	if err != nil {
		return answer{}, fmt.Errorf("bind authentication: %w", err)
	}
	// The password is compared and never kept.
	reply := answer{command: "bind", detail: map[string]any{"bind_dn": name}}
	if s.refuse(request, &reply, false) {
		return reply, nil
	}
	// A bind that fails leaves the connection anonymous (RFC 4511 section 4.2.1).
	s.bound = ""
	switch {
	case version != 3:
		reply.code, reply.text = protocolError, fmt.Sprintf("LDAP version %d is not supported; version 3 is", version)
	case credentials.tag == tagSASL:
		mechanism, err := credentials.reader().text(tagOctetString, "SASL mechanism")
		if err != nil {
			return answer{}, err
		}
		reply.code, reply.gap = authMethodNotSupported, fmt.Sprintf("SASL mechanism %q is outside coverage: only simple binds are covered", mechanism)
	case credentials.tag != tagSimple:
		return answer{}, faultf("BER tag 0x%02x is not a bind authentication choice", credentials.tag)
	case name == "" && len(credentials.content) == 0:
		reply.detail["method"] = "anonymous"
	default:
		reply.detail["method"], reply.code, reply.text = "simple", invalidCredentials, "the bind DN and password are not those of a declared account"
		account := strings.Join(splitDN(name), ",")
		// An empty password never authenticates: with a DN it is the
		// unauthenticated bind of RFC 4513 section 5.1.2.
		if password, declared := s.directory.accounts[account]; declared && len(credentials.content) > 0 && subtle.ConstantTimeCompare(credentials.content, []byte(password)) == 1 {
			reply.code, reply.text, s.bound = success, "", account
		}
	}
	return reply, nil
}

func (s *session) search(request message) (answer, error) {
	fields := &reader{rest: request.body}
	base, err := fields.text(tagOctetString, "search base")
	if err != nil {
		return answer{}, err
	}
	scope, err := fields.integer(tagEnumerated, "search scope")
	if err != nil {
		return answer{}, err
	}
	if scope < 0 || scope >= int64(len(scopes)) {
		return answer{}, faultf("search scope %d is not base (0), one level (1) or subtree (2)", scope)
	}
	// Aliases do not exist here and a search takes no measurable time, so the
	// alias and time-limit settings change nothing.
	if _, err := fields.integer(tagEnumerated, "search alias dereferencing"); err != nil {
		return answer{}, err
	}
	sizeLimit, err := fields.integer(tagInteger, "search size limit")
	if err != nil {
		return answer{}, err
	}
	if _, err := fields.integer(tagInteger, "search time limit"); err != nil {
		return answer{}, err
	}
	typesFlag, err := fields.expect(tagBoolean, "search typesOnly")
	if err != nil {
		return answer{}, err
	}
	typesOnly, err := typesFlag.boolean("search typesOnly")
	if err != nil {
		return answer{}, err
	}
	encodedFilter, err := fields.next()
	if err != nil {
		return answer{}, fmt.Errorf("search filter: %w", err)
	}
	query, err := parseFilter(encodedFilter, 0)
	if err != nil {
		return answer{}, err
	}
	requested, err := fields.expect(tagSequence, "search attributes")
	if err != nil {
		return answer{}, err
	}
	selected := selection{all: !requested.reader().more(), names: map[string]bool{}}
	for list := requested.reader(); list.more(); {
		name, err := list.text(tagOctetString, "search attribute")
		if err != nil {
			return answer{}, err
		}
		switch name {
		case "*":
			selected.all = true
		case "+":
			selected.operational = true
		default:
			// "1.1" asks for no attributes and, like any other name, selects
			// only an attribute called that.
			selected.names[strings.ToLower(name)] = true
		}
	}

	reply := answer{command: "search", detail: map[string]any{"base": base, "scope": scopes[scope], "filter": query.String(), "entries": 0}}
	rootDSE := base == "" && scope == scopeBase
	if s.refuse(request, &reply, rootDSE) {
		return reply, nil
	}
	baseDN, candidates := splitDN(base), s.directory.entries
	switch {
	case rootDSE:
		candidates = []entry{s.rootDSE()}
	case s.bound == "":
		reply.code, reply.text = insufficientAccessRights, "an anonymous connection may read only the root DSE"
		return reply, nil
	case !s.directory.contains(baseDN):
		reply.code, reply.text = noSuchObject, fmt.Sprintf("%q is not in the directory under %q", base, s.directory.baseDN)
		return reply, nil
	}
	if kind := query.uncovered(); kind != "" {
		reply.code, reply.gap = inappropriateMatching, fmt.Sprintf("%s filters are outside coverage: %s", kind, query)
		return reply, nil
	}
	for _, candidate := range candidates {
		depth := len(candidate.rdns) - len(baseDN)
		if !under(candidate.rdns, baseDN) || (scope == scopeBase && depth != 0) || (scope == scopeOne && depth != 1) || !query.matches(candidate) {
			continue
		}
		if sizeLimit > 0 && int64(len(reply.entries)) == sizeLimit {
			// As servers do: the entries within the limit, then the error.
			reply.code = sizeLimitExceeded
			break
		}
		reply.entries = append(reply.entries, encode(tagSequence, encodeInteger(tagInteger, request.id), candidate.encode(selected, typesOnly)))
	}
	reply.detail["entries"] = len(reply.entries)
	return reply, nil
}

// selection is the attributes a search asked for.
type selection struct {
	all, operational bool
	names            map[string]bool
}

func (e entry) encode(selected selection, typesOnly bool) []byte {
	var attributes [][]byte
	for _, candidate := range e.attributes {
		if !selected.all && !selected.names[candidate.key] && !(selected.operational && e.operational) {
			continue
		}
		var values [][]byte
		for _, value := range candidate.values {
			if !typesOnly {
				values = append(values, encodeText(tagOctetString, value))
			}
		}
		attributes = append(attributes, encode(tagSequence, encodeText(tagOctetString, candidate.name), encode(tagSet, values...)))
	}
	return encode(opSearchEntry, encodeText(tagOctetString, e.dn), encode(tagSequence, attributes...))
}

// rootDSE describes the server itself. StartTLS is listed only where this
// connection could use it.
func (s *session) rootDSE() entry {
	root := entry{operational: true, attributes: []attribute{
		newAttribute("objectClass", "top"),
		newAttribute("namingContexts", s.directory.baseDN),
		newAttribute("supportedLDAPVersion", "3"),
		newAttribute("vendorName", vendorName),
	}}
	if s.runtime.Start == tlsprofile.StartUpgrade && s.conn.Offered() {
		root.attributes = append(root.attributes, newAttribute("supportedExtension", oidStartTLS))
	}
	return root
}

func (s *session) extended(request message) (answer, error) {
	name, err := (&reader{rest: request.body}).text(tagRequestName, "extended request name")
	if err != nil {
		return answer{}, err
	}
	if name != oidStartTLS {
		// The request's value is never read: for a password modify it holds
		// passwords.
		reply := answer{command: "extended", detail: map[string]any{"oid": name}}
		if !s.refuse(request, &reply, false) {
			reply.code, reply.gap = unwillingToPerform, fmt.Sprintf("extended operation %s is outside coverage: %s", name, coverage)
		}
		return reply, nil
	}
	reply := answer{command: "starttls"}
	switch {
	case s.refuse(request, &reply, true):
	case s.conn.Encrypted():
		reply.code, reply.text = operationsError, "TLS is already established on this connection"
	case !s.conn.Offered():
		// How a server without TLS answers (RFC 4511 section 4.14.1).
		reply.code, reply.text = protocolError, "StartTLS is not supported"
	default:
		reply.upgrade, reply.fields = true, [][]byte{encodeText(tagResponseName, oidStartTLS)}
	}
	return reply, nil
}
