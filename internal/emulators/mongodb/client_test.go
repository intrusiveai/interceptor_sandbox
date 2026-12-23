package mongodb

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
)

// client is a small MongoDB driver: it frames OP_MSG and the legacy OP_QUERY
// itself and runs the client side of both SCRAM mechanisms from the password,
// sharing only the BSON codec with the emulator. Known-answer tests check that
// codec and the emulator's SCRAM against published vectors.
type client struct {
	connection *tls.Conn
	requests   int32
	// exchanged holds every authentication message and secret this client
	// sent or received, none of which may appear in evidence.
	exchanged []string
}

// serverError is a command reply with ok: 0.
type serverError struct {
	code    int32
	name    string
	message string
}

func (e *serverError) Error() string {
	return fmt.Sprintf("%s (%d): %s", e.name, e.code, e.message)
}

func dial(h *emulatortest.Harness, configure func(*tls.Config)) (*client, error) {
	configuration := h.ClientTLS()
	if configure != nil {
		configure(configuration)
	}
	connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", h.Address, configuration)
	if err != nil {
		return nil, err
	}
	_ = connection.SetDeadline(time.Now().Add(20 * time.Second))
	return &client{connection: connection}, nil
}

func connect(t *testing.T, h *emulatortest.Harness) *client {
	t.Helper()
	c, err := dial(h, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.connection.Close() })
	return c
}

func (c *client) send(opcode int32, payload []byte) error {
	c.requests++
	message := binary.LittleEndian.AppendUint32(nil, uint32(headerBytes+len(payload)))
	message = binary.LittleEndian.AppendUint32(message, uint32(c.requests))
	message = binary.LittleEndian.AppendUint32(message, 0)
	message = binary.LittleEndian.AppendUint32(message, uint32(opcode))
	_, err := c.connection.Write(append(message, payload...))
	return err
}

func (c *client) receive() (opcode int32, payload []byte, err error) {
	header := make([]byte, headerBytes)
	if _, err := io.ReadFull(c.connection, header); err != nil {
		return 0, nil, err
	}
	if responseTo := int32(binary.LittleEndian.Uint32(header[8:])); responseTo != c.requests {
		return 0, nil, fmt.Errorf("the reply answers request %d, not %d", responseTo, c.requests)
	}
	payload = make([]byte, binary.LittleEndian.Uint32(header)-headerBytes)
	_, err = io.ReadFull(c.connection, payload)
	return int32(binary.LittleEndian.Uint32(header[12:])), payload, err
}

// result decodes a reply document and turns ok: 0 into a serverError.
func result(raw []byte) (document, error) {
	encoded, rest, err := splitDocument(raw)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("the reply is not one document: %v", err)
	}
	reply, err := decodeDocument(encoded, 0)
	if err != nil {
		return nil, err
	}
	if ok, _ := optional[float64](reply, "ok"); ok != 1 {
		failure := &serverError{}
		failure.code, _ = optional[int32](reply, "code")
		failure.name, _ = optional[string](reply, "codeName")
		failure.message, _ = optional[string](reply, "errmsg")
		return reply, failure
	}
	return reply, nil
}

// msg frames an OP_MSG: the body, then each sequence as a kind 1 section.
func msg(flags uint32, body document, sequences ...element) []byte {
	payload := append(binary.LittleEndian.AppendUint32(nil, flags), 0)
	payload = append(payload, body.encode()...)
	for _, sequence := range sequences {
		section := append([]byte(sequence.key), 0)
		for _, item := range sequence.value.([]any) {
			section = append(section, item.(document).encode()...)
		}
		payload = append(payload, 1)
		payload = binary.LittleEndian.AppendUint32(payload, uint32(4+len(section)))
		payload = append(payload, section...)
	}
	return payload
}

// command runs one command with OP_MSG.
func (c *client) command(database string, body document, sequences ...element) (document, error) {
	if err := c.send(opMsg, msg(0, append(body, element{"$db", database}), sequences...)); err != nil {
		return nil, err
	}
	opcode, payload, err := c.receive()
	if err != nil {
		return nil, err
	}
	if opcode != opMsg || len(payload) < 5 || binary.LittleEndian.Uint32(payload) != 0 || payload[4] != 0 {
		return nil, fmt.Errorf("the reply is not a plain OP_MSG: opcode %d, % x", opcode, payload[:min(len(payload), 5)])
	}
	return result(payload[5:])
}

// legacy runs one command with OP_QUERY against a collection, the way a
// driver sends its first hello.
func (c *client) legacy(collection string, query document) (document, error) {
	payload := append(binary.LittleEndian.AppendUint32(nil, 0), collection...)
	payload = append(payload, 0)
	payload = binary.LittleEndian.AppendUint32(payload, 0)
	payload = binary.LittleEndian.AppendUint32(payload, 0xFFFFFFFF) // numberToReturn -1
	if err := c.send(opQuery, append(payload, query.encode()...)); err != nil {
		return nil, err
	}
	opcode, reply, err := c.receive()
	if err != nil {
		return nil, err
	}
	if opcode != opReply || len(reply) < 20 || binary.LittleEndian.Uint64(reply[4:]) != 0 || binary.LittleEndian.Uint32(reply[16:]) != 1 {
		return nil, fmt.Errorf("the reply is not an OP_REPLY with one document and no cursor: opcode %d", opcode)
	}
	return result(reply[20:])
}

// authenticate runs a whole SCRAM exchange and verifies the server's signature.
func (c *client) authenticate(mechanism, database, username, password string, skipEmpty bool) error {
	newHash, secret := sha256.New, password
	if mechanism == "SCRAM-SHA-1" {
		digest := md5.Sum([]byte(username + ":mongo:" + password))
		newHash, secret = sha1.New, hex.EncodeToString(digest[:])
	}
	mac := func(key []byte, message string) []byte {
		keyed := hmac.New(newHash, key)
		keyed.Write([]byte(message))
		return keyed.Sum(nil)
	}
	c.exchanged = append(c.exchanged, password, secret)
	step := func(body document) (payload string, done bool, err error) {
		reply, err := c.command(database, body)
		if err != nil {
			return "", false, err
		}
		data, _ := optional[binData](reply, "payload")
		done, _ = optional[bool](reply, "done")
		c.exchanged = append(c.exchanged, string(data.data))
		return string(data.data), done, nil
	}
	say := func(message string) binData {
		c.exchanged = append(c.exchanged, message)
		return binData{data: []byte(message)}
	}

	bare := "n=" + username + ",r=" + rand.Text()
	start := document{{"saslStart", int32(1)}, {"mechanism", mechanism}, {"payload", say("n,," + bare)}, {"autoAuthorize", int32(1)}}
	if skipEmpty {
		start = append(start, element{"options", document{{"skipEmptyExchange", true}}})
	}
	serverFirst, done, err := step(start)
	if err != nil {
		return err
	}
	fields := map[byte]string{}
	for _, attribute := range strings.Split(serverFirst, ",") {
		if len(attribute) > 2 {
			fields[attribute[0]] = attribute[2:]
		}
	}
	salt, saltError := base64.StdEncoding.DecodeString(fields['s'])
	iterations, countError := strconv.Atoi(fields['i'])
	if done || saltError != nil || countError != nil || !strings.HasPrefix(fields['r'], bare[strings.Index(bare, "r=")+2:]) {
		return fmt.Errorf("unexpected server-first message %q", serverFirst)
	}
	salted, err := pbkdf2.Key(newHash, secret, salt, iterations, newHash().Size())
	if err != nil {
		return err
	}
	clientKey := mac(salted, "Client Key")
	storedKey := hashOf(newHash, clientKey)
	withoutProof := "c=biws,r=" + fields['r']
	signed := bare + "," + serverFirst + "," + withoutProof
	proof := mac(storedKey, signed)
	for index := range proof {
		proof[index] ^= clientKey[index]
	}
	c.exchanged = append(c.exchanged, base64.StdEncoding.EncodeToString(proof))
	final := document{{"saslContinue", int32(1)}, {"conversationId", int32(1)}, {"payload", say(withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof))}}
	serverFinal, done, err := step(final)
	if err != nil {
		return err
	}
	if serverFinal != "v="+base64.StdEncoding.EncodeToString(mac(mac(salted, "Server Key"), signed)) {
		return errors.New("the server's signature does not verify")
	}
	if done != skipEmpty {
		return fmt.Errorf("the exchange reported done=%v after the proof with skipEmptyExchange=%v", done, skipEmpty)
	}
	if !done {
		if _, done, err = step(document{{"saslContinue", int32(1)}, {"conversationId", int32(1)}, {"payload", binData{}}}); err != nil || !done {
			return fmt.Errorf("the empty final round did not finish the exchange: done=%v, %v", done, err)
		}
	}
	return nil
}

func hashOf(newHash func() hash.Hash, content []byte) []byte {
	digest := newHash()
	digest.Write(content)
	return digest.Sum(nil)
}

// find returns the single batch of a find.
func (c *client) find(database, collection string, options ...element) ([]any, error) {
	reply, err := c.command(database, append(document{{"find", collection}}, options...))
	if err != nil {
		return nil, err
	}
	cursor, _ := optional[document](reply, "cursor")
	batch, found := optional[[]any](cursor, "firstBatch")
	id, _ := optional[int64](cursor, "id")
	if namespace, _ := optional[string](cursor, "ns"); !found || id != 0 || namespace != database+"."+collection {
		return nil, fmt.Errorf("unexpected cursor %v", cursor)
	}
	return batch, nil
}
