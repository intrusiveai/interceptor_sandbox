package mysql

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
)

// client is a small MySQL client: the connection phase with both
// authentication plugins and the text protocol, written from the protocol
// documentation rather than from the emulator's own encoders.
type client struct {
	conn     net.Conn
	sequence byte
	greeting greeting
	// capabilities are the flags the client sent in its handshake response.
	capabilities uint32
	encrypted    bool
	// steps names the authentication exchanges that followed the handshake
	// response, and secrets holds every challenge and proof that crossed the
	// connection, so that a test can show none was recorded.
	steps   []string
	secrets [][]byte
}

type greeting struct {
	version      string
	connectionID uint32
	scramble     []byte
	capabilities uint32
	collation    byte
	status       uint16
	plugin       string
}

// credentials is one login attempt.
type credentials struct {
	username, password, database string
	// plugin is the plugin the client names; the greeting's when empty.
	plugin string
	// without clears capability flags the client otherwise sets.
	without uint32
	// noProof sends an empty authentication response although there is a
	// password, as a client does that expects to be asked for it.
	noProof bool
}

type serverError struct {
	code    uint16
	state   string
	message string
}

func (e *serverError) Error() string {
	return fmt.Sprintf("ERROR %d (%s): %s", e.code, e.state, e.message)
}

// code is the MySQL error code of err, or 0.
func code(err error) uint16 {
	var failure *serverError
	if errors.As(err, &failure) {
		return failure.code
	}
	return 0
}

func (c *client) read() ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(c.conn, header); err != nil {
		return nil, err
	}
	if header[3] != c.sequence {
		return nil, fmt.Errorf("packet has sequence %d, expected %d", header[3], c.sequence)
	}
	c.sequence++
	payload := make([]byte, int(header[0])|int(header[1])<<8|int(header[2])<<16)
	_, err := io.ReadFull(c.conn, payload)
	return payload, err
}

func (c *client) write(payload []byte) error {
	frame := append([]byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), c.sequence}, payload...)
	c.sequence++
	_, err := c.conn.Write(frame)
	return err
}

func asError(packet []byte) error {
	if len(packet) < 9 || packet[0] != 0xff || packet[3] != '#' {
		return fmt.Errorf("malformed error packet % x", packet)
	}
	return &serverError{code: binary.LittleEndian.Uint16(packet[1:]), state: string(packet[4:9]), message: string(packet[9:])}
}

func nulString(data []byte) (string, []byte, error) {
	value, rest, found := strings.Cut(string(data), "\x00")
	if !found {
		return "", nil, fmt.Errorf("no NUL in % x", data)
	}
	return value, []byte(rest), nil
}

// connect opens a connection and reads the server greeting.
func connect(t *testing.T, h *emulatortest.Harness) *client {
	t.Helper()
	conn, err := net.DialTimeout("tcp", h.Address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	c := &client{conn: conn}
	packet, err := c.read()
	if err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	if packet[0] != 10 {
		t.Fatalf("greeting has protocol version %d", packet[0])
	}
	var rest []byte
	if c.greeting.version, rest, err = nulString(packet[1:]); err != nil {
		t.Fatal(err)
	}
	// connection id, scramble part 1, filler, lower capabilities, collation,
	// status, upper capabilities, scramble length, reserved.
	if len(rest) < 4+8+1+2+1+2+2+1+10 {
		t.Fatalf("greeting is truncated: % x", packet)
	}
	c.greeting.connectionID = binary.LittleEndian.Uint32(rest)
	c.greeting.scramble = append([]byte{}, rest[4:12]...)
	c.greeting.capabilities = uint32(binary.LittleEndian.Uint16(rest[13:])) | uint32(binary.LittleEndian.Uint16(rest[18:]))<<16
	c.greeting.collation, c.greeting.status = rest[15], binary.LittleEndian.Uint16(rest[16:])
	length := int(rest[20])
	rest = rest[31:]
	// The second part is the rest of the scramble and its terminating NUL.
	second := max(13, length-8)
	if len(rest) < second || rest[second-1] != 0 {
		t.Fatalf("greeting's scramble is malformed: % x", packet)
	}
	c.greeting.scramble = append(c.greeting.scramble, rest[:second-1]...)
	if c.greeting.plugin, _, err = nulString(rest[second:]); err != nil {
		t.Fatal(err)
	}
	c.secrets = append(c.secrets, c.greeting.scramble)
	return c
}

// Capability flags, by their values in the protocol documentation.
const (
	capLongPassword     uint32 = 0x00000001
	capConnectWithDB    uint32 = 0x00000008
	capProtocol41       uint32 = 0x00000200
	capSSL              uint32 = 0x00000800
	capTransactions     uint32 = 0x00002000
	capSecureConnection uint32 = 0x00008000
	capPluginAuth       uint32 = 0x00080000
	capConnectAttrs     uint32 = 0x00100000
	capPluginAuthLenenc uint32 = 0x00200000
	capDeprecateEOF     uint32 = 0x01000000

	// defaultCapabilities are the flags a current driver sets.
	defaultCapabilities = capLongPassword | capProtocol41 | capTransactions | capSecureConnection |
		capPluginAuth | capPluginAuthLenenc | capConnectAttrs | capDeprecateEOF
)

func (c *client) preamble(flags uint32) []byte {
	packet := binary.LittleEndian.AppendUint32(nil, flags)
	packet = binary.LittleEndian.AppendUint32(packet, 1<<24-1)
	return append(append(packet, 45), make([]byte, 23)...)
}

// startTLS sends the SSL request and performs the TLS handshake.
func (c *client) startTLS(configuration *tls.Config) error {
	if err := c.write(c.preamble(defaultCapabilities | capSSL)); err != nil {
		return err
	}
	secured := tls.Client(c.conn, configuration)
	if err := secured.Handshake(); err != nil {
		return err
	}
	c.conn, c.encrypted = secured, true
	return nil
}

func xor(left, right []byte) []byte {
	result := make([]byte, len(left))
	for index := range left {
		result[index] = left[index] ^ right[index]
	}
	return result
}

// proof computes the authentication response of a plugin.
func proof(plugin, password string, scramble []byte) []byte {
	if password == "" {
		return nil
	}
	switch plugin {
	case "mysql_native_password":
		stage1 := sha1.Sum([]byte(password))
		stage2 := sha1.Sum(stage1[:])
		digest := sha1.New()
		digest.Write(scramble)
		digest.Write(stage2[:])
		return xor(stage1[:], digest.Sum(nil))
	case "caching_sha2_password":
		stage1 := sha256.Sum256([]byte(password))
		stage2 := sha256.Sum256(stage1[:])
		digest := sha256.New()
		digest.Write(stage2[:])
		digest.Write(scramble)
		return xor(stage1[:], digest.Sum(nil))
	}
	// A plugin this client cannot compute: the server must switch it.
	return []byte("unverifiable")
}

// handshakeResponse builds the packet that starts a login.
func (c *client) handshakeResponse(attempt credentials) []byte {
	c.capabilities = defaultCapabilities &^ attempt.without
	if attempt.database != "" {
		c.capabilities |= capConnectWithDB
	}
	if c.encrypted {
		c.capabilities |= capSSL
	}
	plugin := attempt.plugin
	if plugin == "" {
		plugin = c.greeting.plugin
	}
	if c.capabilities&capPluginAuth == 0 {
		plugin = "mysql_native_password"
	}
	response := proof(plugin, attempt.password, c.greeting.scramble)
	if attempt.noProof {
		response = nil
	}
	c.secrets = append(c.secrets, response)
	packet := append(append(c.preamble(c.capabilities), attempt.username...), 0)
	// Both encodings of a short response are one length byte and the bytes.
	packet = append(append(packet, byte(len(response))), response...)
	if c.capabilities&capConnectWithDB != 0 {
		packet = append(append(packet, attempt.database...), 0)
	}
	if c.capabilities&capPluginAuth != 0 {
		packet = append(append(packet, plugin...), 0)
	}
	if c.capabilities&capConnectAttrs != 0 {
		attributes := "\x0c_client_name\x0btest-client\x04_pid\x0512345"
		packet = append(append(packet, byte(len(attributes))), attributes...)
	}
	return packet
}

// login sends the handshake response and completes authentication.
func (c *client) login(attempt credentials) error {
	if err := c.write(c.handshakeResponse(attempt)); err != nil {
		return err
	}
	for {
		packet, err := c.read()
		if err != nil {
			return err
		}
		switch {
		case packet[0] == 0x00:
			return nil
		case packet[0] == 0xff:
			return asError(packet)
		case packet[0] == 0xfe:
			name, data, err := nulString(packet[1:])
			if err != nil {
				return err
			}
			c.steps = append(c.steps, "switch:"+name)
			scramble := strings.TrimSuffix(string(data), "\x00")
			response := proof(name, attempt.password, []byte(scramble))
			c.secrets = append(c.secrets, []byte(scramble), response)
			if err := c.write(response); err != nil {
				return err
			}
		case len(packet) == 2 && packet[0] == 0x01 && packet[1] == 0x03:
			c.steps = append(c.steps, "fast")
		case len(packet) == 2 && packet[0] == 0x01 && packet[1] == 0x04:
			c.steps = append(c.steps, "full")
			if !c.encrypted {
				return errors.New("the server asked for the password over an unencrypted connection")
			}
			if err := c.write(append([]byte(attempt.password), 0)); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unexpected authentication packet % x", packet)
		}
	}
}

// open connects, upgrades to TLS when a configuration is given, and logs in.
func open(t *testing.T, h *emulatortest.Harness, configuration *tls.Config, attempt credentials) (*client, error) {
	t.Helper()
	c := connect(t, h)
	if configuration != nil {
		if c.greeting.capabilities&capSSL == 0 {
			t.Fatal("the greeting does not advertise TLS")
		}
		if err := c.startTLS(configuration); err != nil {
			return c, err
		}
	}
	return c, c.login(attempt)
}

// command sends one command and returns the first packet of the reply.
func (c *client) command(code byte, argument []byte) ([]byte, error) {
	c.sequence = 0
	if err := c.write(append([]byte{code}, argument...)); err != nil {
		return nil, err
	}
	packet, err := c.read()
	if err != nil {
		return nil, err
	}
	if packet[0] == 0xff {
		return nil, asError(packet)
	}
	return packet, nil
}

// simple runs a command whose reply is one OK packet.
func (c *client) simple(code byte, argument string) error {
	packet, err := c.command(code, []byte(argument))
	if err == nil && (len(packet) != 7 || packet[0] != 0x00) {
		err = fmt.Errorf("expected an OK packet, got % x", packet)
	}
	return err
}

func (c *client) ping() error { return c.simple(0x0e, "") }

func (c *client) initDB(database string) error { return c.simple(0x02, database) }

func lengthEncoded(data []byte) (uint64, []byte, error) {
	if len(data) == 0 {
		return 0, nil, errors.New("missing length-encoded integer")
	}
	size := map[byte]int{0xfc: 2, 0xfd: 3, 0xfe: 8}[data[0]]
	if size == 0 {
		return uint64(data[0]), data[1:], nil
	}
	if len(data) < 1+size {
		return 0, nil, fmt.Errorf("truncated length-encoded integer % x", data)
	}
	wide := make([]byte, 8)
	copy(wide, data[1:1+size])
	return binary.LittleEndian.Uint64(wide), data[1+size:], nil
}

func lengthEncodedString(data []byte) (string, []byte, error) {
	size, rest, err := lengthEncoded(data)
	if err != nil || uint64(len(rest)) < size {
		return "", nil, fmt.Errorf("truncated length-encoded string % x: %v", data, err)
	}
	return string(rest[:size]), rest[size:], nil
}

// table is the reply to a statement: a result set, or an affected row count.
type table struct {
	columns  []string
	rows     [][]string
	affected uint64
}

// null is how a SQL NULL appears in a parsed row.
const null = "<NULL>"

func (r table) String() string {
	lines := []string{strings.Join(r.columns, ",")}
	for _, row := range r.rows {
		lines = append(lines, strings.Join(row, ","))
	}
	return strings.Join(lines, ";")
}

// isEnd reports whether a packet ends a result set's columns or rows in the
// framing this client negotiated, and insists on that framing.
func (c *client) isEnd(packet []byte) (bool, error) {
	if packet[0] != 0xfe {
		return false, nil
	}
	if expected := map[bool]int{true: 7, false: 5}[c.capabilities&capDeprecateEOF != 0]; len(packet) != expected {
		return false, fmt.Errorf("result set is ended by a %d-byte packet, expected %d bytes: % x", len(packet), expected, packet)
	}
	return true, nil
}

// query runs a text-protocol statement.
func (c *client) query(sql string) (table, error) {
	var result table
	packet, err := c.command(0x03, []byte(sql))
	if err != nil {
		return result, err
	}
	if packet[0] == 0x00 {
		result.affected, _, err = lengthEncoded(packet[1:])
		return result, err
	}
	count, _, err := lengthEncoded(packet)
	if err != nil {
		return result, err
	}
	for range count {
		if packet, err = c.read(); err != nil {
			return result, err
		}
		var name string
		// catalog, schema, table, original table, name.
		for range 5 {
			if name, packet, err = lengthEncodedString(packet); err != nil {
				return result, err
			}
		}
		if _, packet, err = lengthEncodedString(packet); err != nil {
			return result, err
		}
		if len(packet) != 13 || packet[0] != 0x0c || packet[7] != 0xfd {
			return result, fmt.Errorf("column %s is not a VAR_STRING definition: % x", name, packet)
		}
		result.columns = append(result.columns, name)
	}
	if c.capabilities&capDeprecateEOF == 0 {
		if packet, err = c.read(); err != nil {
			return result, err
		}
		if end, err := c.isEnd(packet); err != nil || !end {
			return result, fmt.Errorf("column definitions are not followed by EOF: % x (%v)", packet, err)
		}
	}
	for {
		if packet, err = c.read(); err != nil {
			return result, err
		}
		if end, err := c.isEnd(packet); err != nil || end {
			return result, err
		}
		row := make([]string, count)
		for index := range row {
			if len(packet) > 0 && packet[0] == 0xfb {
				row[index], packet = null, packet[1:]
				continue
			}
			if row[index], packet, err = lengthEncodedString(packet); err != nil {
				return result, err
			}
		}
		result.rows = append(result.rows, row)
	}
}

// closed reports whether the server closed the connection, as opposed to
// leaving it open and silent.
func (c *client) closed() bool {
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := c.conn.Read(make([]byte, 1))
	var timeout net.Error
	return err != nil && !(errors.As(err, &timeout) && timeout.Timeout())
}
