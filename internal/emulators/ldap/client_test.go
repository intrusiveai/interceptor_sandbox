package ldap

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
)

const (
	accountDN       = "cn=orders,ou=services,dc=corp,dc=test"
	accountPassword = "s3cret-orders-value"
	fixturePath     = "fixtures/ldap.yaml"
	directoryYAML   = `base_dn: dc=corp,dc=test
accounts:
  - bind_dn: cn=orders,ou=services,dc=corp,dc=test
    password_credential: orders-ldap-password
entries:
  - dn: ou=people,dc=corp,dc=test
    attributes: {objectClass: [organizationalUnit], ou: [people]}
  - dn: uid=alice,ou=people,dc=corp,dc=test
    attributes: {objectClass: [inetOrgPerson], uid: [alice], cn: [Alice Example], mail: [alice@corp.test]}
  - dn: uid=bob,ou=people,dc=corp,dc=test
    attributes: {objectClass: [inetOrgPerson], uid: [bob], cn: [Bob Sample], mail: [bob@corp.test, robert@corp.test]}
  - dn: cn=admins,ou=groups,dc=corp,dc=test
    attributes: {objectClass: [groupOfNames], cn: [admins], member: ["uid=alice,ou=people,dc=corp,dc=test"]}
`
)

func declare(mode, fixture string) emulators.Definition {
	return emulators.Definition{ID: "directory", Options: map[string]any{"mode": mode}, FixturePath: fixturePath, Fixture: []byte(fixture),
		Credentials: map[string]string{"orders-ldap-password": accountPassword}}
}

func run(t *testing.T, mode string) *emulatortest.Harness {
	t.Helper()
	return emulatortest.Start(t, Kind, declare(mode, directoryYAML))
}

func classicalOnly(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }

// client is a small LDAPv3 client: it frames, sends and decodes the messages
// the way a driver does, over the harness's plaintext or TLS connection.
type client struct {
	t    *testing.T
	h    *emulatortest.Harness
	conn net.Conn
	next int64
}

// found is one search result entry.
type found struct {
	dn         string
	attributes map[string][]string
}

// response is everything a request was answered with.
type response struct {
	tag        byte
	id         int64
	code       resultCode
	diagnostic string
	// name is an extended response's name.
	name    string
	entries []found
}

func (r response) dns() []string {
	names := []string{}
	for _, entry := range r.entries {
		names = append(names, entry.dn)
	}
	return names
}

func dialPlain(t *testing.T, h *emulatortest.Harness) *client {
	t.Helper()
	conn, err := net.DialTimeout("tcp", h.Address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &client{t: t, h: h, conn: conn}
}

// dialLDAPS connects with TLS first. The error is the handshake's.
func dialLDAPS(t *testing.T, h *emulatortest.Harness, configure func(*tls.Config)) (*client, error) {
	t.Helper()
	configuration := h.ClientTLS()
	if configure != nil {
		configure(configuration)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", h.Address, configuration)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &client{t: t, h: h, conn: conn}, nil
}

// connect returns a connection that is ready to bind in either mode.
func connect(t *testing.T, h *emulatortest.Harness, mode string) *client {
	t.Helper()
	if mode == modeLDAPS {
		c, err := dialLDAPS(t, h, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := dialPlain(t, h)
	if answer, err := c.startTLS(nil); answer.code != success || err != nil {
		t.Fatalf("StartTLS: %+v, %v", answer, err)
	}
	return c
}

func (c *client) send(operation []byte, controls ...[]byte) int64 {
	c.t.Helper()
	c.next++
	parts := [][]byte{encodeInteger(tagInteger, c.next), operation}
	if len(controls) > 0 {
		parts = append(parts, encode(tagControls, controls...))
	}
	if _, err := c.conn.Write(encode(tagSequence, parts...)); err != nil {
		c.t.Fatalf("send: %v", err)
	}
	return c.next
}

// receive reads the messages that answer one request: any entries, then the
// result.
func (c *client) receive() (response, error) {
	var answer response
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		body, err := readMessage(c.conn)
		if err != nil {
			return answer, err
		}
		fields := &reader{rest: body}
		if answer.id, err = fields.integer(tagInteger, "message ID"); err != nil {
			return answer, err
		}
		operation, err := fields.next()
		if err != nil {
			return answer, err
		}
		parts := operation.reader()
		if answer.tag = operation.tag; operation.tag == opSearchEntry {
			entry := found{attributes: map[string][]string{}}
			if entry.dn, err = parts.text(tagOctetString, "entry name"); err != nil {
				return answer, err
			}
			list, err := parts.expect(tagSequence, "entry attributes")
			if err != nil {
				return answer, err
			}
			for attributes := list.reader(); attributes.more(); {
				attribute, err := attributes.expect(tagSequence, "attribute")
				if err != nil {
					return answer, err
				}
				pair := attribute.reader()
				name, err := pair.text(tagOctetString, "attribute type")
				if err != nil {
					return answer, err
				}
				set, err := pair.expect(tagSet, "attribute values")
				if err != nil {
					return answer, err
				}
				entry.attributes[name] = []string{}
				for values := set.reader(); values.more(); {
					value, err := values.text(tagOctetString, "attribute value")
					if err != nil {
						return answer, err
					}
					entry.attributes[name] = append(entry.attributes[name], value)
				}
			}
			answer.entries = append(answer.entries, entry)
			continue
		}
		code, err := parts.integer(tagEnumerated, "result code")
		if err != nil {
			return answer, err
		}
		answer.code = resultCode(code)
		if _, err = parts.text(tagOctetString, "matched DN"); err != nil {
			return answer, err
		}
		if answer.diagnostic, err = parts.text(tagOctetString, "diagnostic message"); err != nil {
			return answer, err
		}
		if parts.more() {
			if answer.name, err = parts.text(tagResponseName, "response name"); err != nil {
				return answer, err
			}
		}
		return answer, nil
	}
}

func (c *client) exchange(operation []byte, controls ...[]byte) response {
	c.t.Helper()
	id := c.send(operation, controls...)
	answer, err := c.receive()
	if err != nil {
		c.t.Fatalf("receive: %v", err)
	}
	if answer.id != id {
		c.t.Fatalf("request %d was answered as %d", id, answer.id)
	}
	return answer
}

func bindRequest(version int64, dn string, authentication []byte) []byte {
	return encode(opBind, encodeInteger(tagInteger, version), encodeText(tagOctetString, dn), authentication)
}

func (c *client) bind(dn, password string) response {
	c.t.Helper()
	answer := c.exchange(bindRequest(3, dn, encodeText(tagSimple, password)))
	if answer.tag != opBindResponse {
		c.t.Fatalf("a bind was answered with tag 0x%02x", answer.tag)
	}
	return answer
}

func (c *client) login() {
	c.t.Helper()
	if answer := c.bind(accountDN, accountPassword); answer.code != success {
		c.t.Fatalf("bind: %+v", answer)
	}
}

// query is a search request. The zero scope is base.
type query struct {
	base       string
	scope      int64
	filter     []byte
	sizeLimit  int64
	typesOnly  bool
	attributes []string
}

const scopeSub int64 = 2

func (q query) encode() []byte {
	types := byte(0)
	if q.typesOnly {
		types = 0xff
	}
	filter := q.filter
	if filter == nil {
		filter = present("objectClass")
	}
	var attributes [][]byte
	for _, name := range q.attributes {
		attributes = append(attributes, encodeText(tagOctetString, name))
	}
	return encode(opSearch, encodeText(tagOctetString, q.base), encodeInteger(tagEnumerated, q.scope), encodeInteger(tagEnumerated, 0),
		encodeInteger(tagInteger, q.sizeLimit), encodeInteger(tagInteger, 0), encode(tagBoolean, []byte{types}), filter, encode(tagSequence, attributes...))
}

func (c *client) search(q query, controls ...[]byte) response {
	c.t.Helper()
	answer := c.exchange(q.encode(), controls...)
	if answer.tag != opSearchDone {
		c.t.Fatalf("a search ended with tag 0x%02x", answer.tag)
	}
	return answer
}

func (c *client) rootDSE() found {
	c.t.Helper()
	answer := c.search(query{attributes: []string{"*", "+"}})
	if answer.code != success || len(answer.entries) != 1 || answer.entries[0].dn != "" {
		c.t.Fatalf("root DSE: %+v", answer)
	}
	return answer.entries[0]
}

func extendedRequest(oid string, value []byte) []byte {
	parts := [][]byte{encodeText(tagRequestName, oid)}
	if value != nil {
		parts = append(parts, encode(0x81, value))
	}
	return encode(opExtended, parts...)
}

// startTLS asks for the upgrade and, when the server agrees, performs the
// handshake. The error is the handshake's.
func (c *client) startTLS(configure func(*tls.Config)) (response, error) {
	c.t.Helper()
	answer := c.exchange(extendedRequest(oidStartTLS, nil))
	if answer.tag != opExtendedResponse {
		c.t.Fatalf("StartTLS was answered with tag 0x%02x", answer.tag)
	}
	if answer.code != success {
		return answer, nil
	}
	if answer.name != oidStartTLS {
		c.t.Fatalf("StartTLS succeeded with response name %q", answer.name)
	}
	configuration := c.h.ClientTLS()
	if configure != nil {
		configure(configuration)
	}
	secured := tls.Client(c.conn, configuration)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := secured.HandshakeContext(ctx); err != nil {
		return answer, err
	}
	c.conn = secured
	return answer, nil
}

// closed reports whether the server ended the connection.
func (c *client) closed() bool {
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := c.conn.Read(make([]byte, 1))
	return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
}

func equal(attribute, value string) []byte {
	return assertion(filterEquality, attribute, value)
}

func assertion(tag byte, attribute, value string) []byte {
	return encode(tag, encodeText(tagOctetString, attribute), encodeText(tagOctetString, value))
}

func present(attribute string) []byte { return encodeText(filterPresent, attribute) }

func substrings(attribute string, parts ...[]byte) []byte {
	return encode(filterSubstrings, encodeText(tagOctetString, attribute), encode(tagSequence, parts...))
}

func prefix(value string) []byte   { return encodeText(substringInitial, value) }
func anywhere(value string) []byte { return encodeText(substringAny, value) }
func suffix(value string) []byte   { return encodeText(substringFinal, value) }

func and(filters ...[]byte) []byte { return encode(filterAnd, filters...) }
func or(filters ...[]byte) []byte  { return encode(filterOr, filters...) }
func not(filter []byte) []byte     { return encode(filterNot, filter) }

func control(oid string, critical bool) []byte {
	parts := [][]byte{encodeText(tagOctetString, oid)}
	if critical {
		parts = append(parts, encode(tagBoolean, []byte{0xff}))
	}
	return encode(tagSequence, parts...)
}
