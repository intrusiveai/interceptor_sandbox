package kafka

// A small Kafka client for the tests. It encodes and decodes every message
// itself, with its own primitives, so that it checks the emulator's wire format
// rather than mirroring it.

import (
	"bytes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
)

// firstFlexible is the first version of each API that uses the flexible
// encoding, from the Kafka protocol definitions.
var firstFlexible = map[int16]int16{0: 9, 1: 12, 2: 6, 3: 9, 8: 8, 9: 6, 10: 3, 11: 6, 12: 4, 13: 4, 14: 4, 18: 3, 19: 5, 22: 2, 36: 2}

func isFlexible(key, version int16) bool {
	first, known := firstFlexible[key]
	return known && version >= first
}

// enc encodes a request body.
type enc struct {
	data []byte
	flex bool
}

func (e *enc) i8(v int8)   { e.data = append(e.data, byte(v)) }
func (e *enc) i16(v int16) { e.data = binary.BigEndian.AppendUint16(e.data, uint16(v)) }
func (e *enc) i32(v int32) { e.data = binary.BigEndian.AppendUint32(e.data, uint32(v)) }
func (e *enc) i64(v int64) { e.data = binary.BigEndian.AppendUint64(e.data, uint64(v)) }
func (e *enc) boolean(v bool) {
	if v {
		e.i8(1)
	} else {
		e.i8(0)
	}
}

func (e *enc) uvarint(v uint64) {
	for v >= 0x80 {
		e.data = append(e.data, byte(v)|0x80)
		v >>= 7
	}
	e.data = append(e.data, byte(v))
}

// str writes a string; nil is null.
func (e *enc) str(v *string) {
	switch {
	case e.flex && v == nil:
		e.uvarint(0)
	case e.flex:
		e.uvarint(uint64(len(*v)) + 1)
	case v == nil:
		e.i16(-1)
	default:
		e.i16(int16(len(*v)))
	}
	if v != nil {
		e.data = append(e.data, *v...)
	}
}

func (e *enc) text(v string) { e.str(&v) }

// blob writes a byte string; nil is null.
func (e *enc) blob(v []byte) {
	switch {
	case e.flex && v == nil:
		e.uvarint(0)
	case e.flex:
		e.uvarint(uint64(len(v)) + 1)
	case v == nil:
		e.i32(-1)
	default:
		e.i32(int32(len(v)))
	}
	e.data = append(e.data, v...)
}

// arr writes an array length; -1 is null.
func (e *enc) arr(count int) {
	if e.flex {
		e.uvarint(uint64(count + 1))
	} else {
		e.i32(int32(count))
	}
}

func (e *enc) tags() {
	if e.flex {
		e.data = append(e.data, 0)
	}
}

// dec decodes a response body and fails the test when it is cut short.
type dec struct {
	t    *testing.T
	data []byte
	flex bool
}

func (d *dec) take(count int) []byte {
	d.t.Helper()
	if count < 0 || count > len(d.data) {
		d.t.Fatalf("the response is cut short: %d bytes wanted, %d left", count, len(d.data))
	}
	taken := d.data[:count]
	d.data = d.data[count:]
	return taken
}

func (d *dec) i8() int8      { d.t.Helper(); return int8(d.take(1)[0]) }
func (d *dec) i16() int16    { d.t.Helper(); return int16(binary.BigEndian.Uint16(d.take(2))) }
func (d *dec) i32() int32    { d.t.Helper(); return int32(binary.BigEndian.Uint32(d.take(4))) }
func (d *dec) i64() int64    { d.t.Helper(); return int64(binary.BigEndian.Uint64(d.take(8))) }
func (d *dec) boolean() bool { d.t.Helper(); return d.i8() != 0 }

func (d *dec) uvarint() uint64 {
	d.t.Helper()
	var value uint64
	for shift := 0; ; shift += 7 {
		next := d.take(1)[0]
		value |= uint64(next&0x7f) << shift
		if next < 0x80 {
			return value
		}
	}
}

// size reads a length prefix; -1 is null.
func (d *dec) size(prefix int) int {
	d.t.Helper()
	switch {
	case d.flex:
		return int(d.uvarint()) - 1
	case prefix == 2:
		return int(d.i16())
	}
	return int(d.i32())
}

func (d *dec) str() *string {
	d.t.Helper()
	length := d.size(2)
	if length < 0 {
		return nil
	}
	value := string(d.take(length))
	return &value
}

func (d *dec) text() string {
	d.t.Helper()
	value := d.str()
	if value == nil {
		d.t.Fatal("a string that must not be null is null")
	}
	return *value
}

func (d *dec) blob() []byte {
	d.t.Helper()
	length := d.size(4)
	if length < 0 {
		return nil
	}
	return d.take(length)
}

func (d *dec) arr() int { d.t.Helper(); return d.size(4) }

// tags reads the tagged fields that end a structure. The emulator sends none.
func (d *dec) tags() {
	d.t.Helper()
	if d.flex {
		if count := d.uvarint(); count != 0 {
			d.t.Fatalf("unexpected tagged fields: %d", count)
		}
	}
}

// done checks that the whole response was understood.
func (d *dec) done() {
	d.t.Helper()
	if len(d.data) != 0 {
		d.t.Fatalf("the response has %d bytes the client did not expect", len(d.data))
	}
}

// client is one connection.
type client struct {
	t           *testing.T
	conn        *tls.Conn
	correlation int32
}

func dial(t *testing.T, h *emulatortest.Harness, configure func(*tls.Config)) (*client, error) {
	t.Helper()
	configuration := h.ClientTLS()
	if configure != nil {
		configure(configuration)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", h.Address, configuration)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { conn.Close() })
	return &client{t: t, conn: conn}, nil
}

func connect(t *testing.T, h *emulatortest.Harness) *client {
	t.Helper()
	c, err := dial(t, h, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// send writes one request and returns its correlation ID.
func (c *client) send(key, version int16, body func(*enc)) int32 {
	c.t.Helper()
	c.correlation++
	request := &enc{}
	request.i16(key)
	request.i16(version)
	request.i32(c.correlation)
	request.text("test-client") // the client ID is never in the flexible encoding
	request.flex = isFlexible(key, version)
	request.tags()
	if body != nil {
		body(request)
	}
	if err := c.frame(request.data); err != nil {
		c.t.Fatalf("send API %d version %d: %v", key, version, err)
	}
	return c.correlation
}

func (c *client) frame(body []byte) error {
	_, err := c.conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
	return err
}

// receive reads one size-framed message.
func (c *client) receive() ([]byte, error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var prefix [4]byte
	if _, err := io.ReadFull(c.conn, prefix[:]); err != nil {
		return nil, err
	}
	frame := make([]byte, binary.BigEndian.Uint32(prefix[:]))
	_, err := io.ReadFull(c.conn, frame)
	return frame, err
}

// response reads the response to one request.
func (c *client) response(key, version int16, correlation int32) (*dec, error) {
	frame, err := c.receive()
	if err != nil {
		return nil, err
	}
	d := &dec{t: c.t, data: frame}
	if got := d.i32(); got != correlation {
		return nil, fmt.Errorf("response to request %d carries correlation ID %d", correlation, got)
	}
	// Only a flexible version's response header has tagged fields, and never
	// the header of an ApiVersions response.
	d.flex = isFlexible(key, version)
	if key != 18 {
		d.tags()
	}
	return d, nil
}

// try sends a request and returns its response body, or the error that ended
// the connection.
func (c *client) try(key, version int16, body func(*enc)) (*dec, error) {
	c.t.Helper()
	return c.response(key, version, c.send(key, version, body))
}

func (c *client) call(key, version int16, body func(*enc)) *dec {
	c.t.Helper()
	d, err := c.try(key, version, body)
	if err != nil {
		c.t.Fatalf("API %d version %d: %v", key, version, err)
	}
	return d
}

// closed reports whether the emulator ended the connection without sending
// anything more.
func (c *client) closed() bool {
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.conn.Read(make([]byte, 1))
	var timeout net.Error
	return err != nil && !(errors.As(err, &timeout) && timeout.Timeout())
}

type versionRange struct{ min, max int16 }

// apiVersions returns the error code and the offered versions by API key. An
// answer to a version the broker does not know comes in version 0.
func (c *client) apiVersions(version int16) (int16, map[int16]versionRange) {
	c.t.Helper()
	correlation := c.send(18, version, func(e *enc) {
		if version >= 3 {
			e.text("test-client")
			e.text("1.0")
			e.tags()
		}
	})
	d, err := c.response(18, version, correlation)
	if err != nil {
		c.t.Fatal(err)
	}
	code := d.i16()
	if code == errUnsupportedVersion {
		d.flex, version = false, 0
	}
	offered := map[int16]versionRange{}
	for range d.arr() {
		key := d.i16()
		offered[key] = versionRange{d.i16(), d.i16()}
		d.tags()
	}
	if version >= 1 {
		d.i32()
	}
	d.tags()
	d.done()
	return code, offered
}

type topicMetadata struct {
	code       int16
	id         [16]byte
	partitions int
}

type clusterMetadata struct {
	host       string
	port       int32
	node       int32
	controller int32
	cluster    string
	topics     map[string]topicMetadata
}

// metadata asks for the named topics, or for all topics when names is nil.
func (c *client) metadata(version int16, names []string) clusterMetadata {
	c.t.Helper()
	d := c.call(3, version, func(e *enc) {
		if names == nil {
			e.arr(-1)
		} else {
			e.arr(len(names))
		}
		for _, name := range names {
			if version >= 10 {
				e.data = append(e.data, make([]byte, 16)...)
			}
			e.text(name)
			e.tags()
		}
		if version >= 4 {
			e.boolean(true)
		}
		if version >= 8 {
			e.boolean(false)
			e.boolean(false)
		}
		e.tags()
	})
	result := clusterMetadata{topics: map[string]topicMetadata{}}
	if version >= 3 {
		d.i32()
	}
	if brokers := d.arr(); brokers != 1 {
		c.t.Fatalf("metadata lists %d brokers", brokers)
	}
	result.node, result.host, result.port = d.i32(), d.text(), d.i32()
	if rack := d.str(); rack != nil {
		c.t.Fatalf("unexpected rack %q", *rack)
	}
	d.tags()
	if version >= 2 {
		result.cluster = d.text()
	}
	result.controller = d.i32()
	for range d.arr() {
		entry := topicMetadata{code: d.i16()}
		name := d.text()
		if version >= 10 {
			copy(entry.id[:], d.take(16))
		}
		if d.boolean() {
			c.t.Fatalf("topic %s is reported as internal", name)
		}
		entry.partitions = d.arr()
		for index := range entry.partitions {
			if code, partition, leader := d.i16(), d.i32(), d.i32(); code != 0 || int(partition) != index || leader != result.node {
				c.t.Fatalf("topic %s partition %d: code %d, index %d, leader %d", name, index, code, partition, leader)
			}
			if version >= 7 {
				d.i32()
			}
			for range 2 {
				if count, replica := d.arr(), d.i32(); count != 1 || replica != result.node {
					c.t.Fatalf("topic %s partition %d: replicas %d, first %d", name, index, count, replica)
				}
			}
			if version >= 5 {
				if offline := d.arr(); offline != 0 {
					c.t.Fatalf("topic %s partition %d has %d offline replicas", name, index, offline)
				}
			}
			d.tags()
		}
		if version >= 8 {
			d.i32()
		}
		d.tags()
		result.topics[name] = entry
	}
	if version >= 8 {
		d.i32()
	}
	d.tags()
	d.done()
	return result
}

func (c *client) saslHandshake(version int16, mechanism string) (int16, []string) {
	c.t.Helper()
	d := c.call(17, version, func(e *enc) { e.text(mechanism) })
	code := d.i16()
	var offered []string
	for range d.arr() {
		offered = append(offered, d.text())
	}
	d.done()
	return code, offered
}

// saslAuthenticate sends one SASL message and returns the error code, the
// error message and the mechanism's answer.
func (c *client) saslAuthenticate(version int16, token []byte) (int16, string, []byte) {
	c.t.Helper()
	d := c.call(36, version, func(e *enc) {
		e.blob(token)
		e.tags()
	})
	code, message := d.i16(), ""
	if text := d.str(); text != nil {
		message = *text
	}
	answer := d.blob()
	if version >= 1 {
		if lifetime := d.i64(); lifetime != 0 {
			c.t.Fatalf("unexpected session lifetime %d", lifetime)
		}
	}
	d.tags()
	d.done()
	return code, message, answer
}

// exchange sends one SASL message and returns the answer. With version -1 the
// message goes as bytes framed by size alone, as after a version 0 handshake.
func (c *client) exchange(version int16, token []byte) (int16, string, []byte, error) {
	c.t.Helper()
	if version >= 0 {
		code, message, answer := c.saslAuthenticate(version, token)
		return code, message, answer, nil
	}
	if err := c.frame(token); err != nil {
		return 0, "", nil, err
	}
	answer, err := c.receive()
	return 0, "", answer, err
}

// plain logs in with SASL PLAIN.
func (c *client) plain(version int16, username, password string) (int16, string, error) {
	c.t.Helper()
	code, message, _, err := c.exchange(version, []byte("\x00"+username+"\x00"+password))
	return code, message, err
}

func mac(algorithm func() hash.Hash, key []byte, message string) []byte {
	h := hmac.New(algorithm, key)
	h.Write([]byte(message))
	return h.Sum(nil)
}

// scram logs in with SCRAM (RFC 5802) and checks the server's signature.
func (c *client) scram(version int16, mechanism, username, password string) (int16, string, error) {
	c.t.Helper()
	algorithm := sha256.New
	if mechanism == "SCRAM-SHA-512" {
		algorithm = sha512.New
	}
	bare := "n=" + strings.NewReplacer("=", "=3D", ",", "=2C").Replace(username) + ",r=clientnonce"
	code, message, first, err := c.exchange(version, []byte("n,,"+bare))
	if err != nil || code != 0 {
		return code, message, err
	}
	fields := map[string]string{}
	for _, field := range strings.Split(string(first), ",") {
		fields[field[:1]] = field[2:]
	}
	salt, err := base64.StdEncoding.DecodeString(fields["s"])
	if err != nil || fields["i"] != "4096" || !strings.HasPrefix(fields["r"], "clientnonce") || len(fields["r"]) < len("clientnonce")+16 {
		c.t.Fatalf("unexpected first SCRAM answer %q", first)
	}
	salted, err := pbkdf2.Key(algorithm, password, salt, 4096, algorithm().Size())
	if err != nil {
		c.t.Fatal(err)
	}
	clientKey := mac(algorithm, salted, "Client Key")
	stored := algorithm()
	stored.Write(clientKey)
	unproven := "c=biws,r=" + fields["r"]
	signed := bare + "," + string(first) + "," + unproven
	proof := mac(algorithm, stored.Sum(nil), signed)
	for index := range proof {
		proof[index] ^= clientKey[index]
	}
	code, message, final, err := c.exchange(version, []byte(unproven+",p="+base64.StdEncoding.EncodeToString(proof)))
	if err != nil || code != 0 {
		return code, message, err
	}
	if want := "v=" + base64.StdEncoding.EncodeToString(mac(algorithm, mac(algorithm, salted, "Server Key"), signed)); string(final) != want {
		c.t.Fatalf("the server's SCRAM signature is %q, want %q", final, want)
	}
	return 0, "", nil
}

// login chooses a mechanism and authenticates the way current clients do.
func (c *client) login(mechanism, username, password string) {
	c.t.Helper()
	if code, _ := c.saslHandshake(1, mechanism); code != 0 {
		c.t.Fatalf("handshake for %s: code %d", mechanism, code)
	}
	var code int16
	var err error
	if mechanism == "PLAIN" {
		code, _, err = c.plain(1, username, password)
	} else {
		code, _, err = c.scram(1, mechanism, username, password)
	}
	if code != 0 || err != nil {
		c.t.Fatalf("login as %s with %s: code %d, %v", username, mechanism, code, err)
	}
}

func (c *client) initProducerID(version int16, transactional *string) (code int16, id int64, epoch int16) {
	c.t.Helper()
	d := c.call(22, version, func(e *enc) {
		e.str(transactional)
		e.i32(60000)
		if version >= 3 {
			e.i64(-1)
			e.i16(-1)
		}
		e.tags()
	})
	d.i32()
	code, id, epoch = d.i16(), d.i64(), d.i16()
	d.tags()
	d.done()
	return code, id, epoch
}

// kv is one record.
type kv struct {
	offset     int64
	key, value []byte
}

func (r kv) String() string { return fmt.Sprintf("%d:%q=%q", r.offset, r.key, r.value) }

func zigzag(data []byte, value int64) []byte {
	return binary.AppendUvarint(data, uint64(value<<1)^uint64(value>>63))
}

func nullableField(data, value []byte) []byte {
	if value == nil {
		return zigzag(data, -1)
	}
	return append(zigzag(data, int64(len(value))), value...)
}

// buildBatch encodes records as one record batch in message format 2.
func buildBatch(attributes int16, records ...kv) []byte {
	var body []byte
	for index, entry := range records {
		record := []byte{0}
		record = zigzag(record, 0)
		record = zigzag(record, int64(index))
		record = nullableField(record, entry.key)
		record = nullableField(record, entry.value)
		record = zigzag(record, 0)
		body = append(zigzag(body, int64(len(record))), record...)
	}
	return sealBatch(attributes, int32(len(records)), body)
}

// sealBatch puts a batch header around an encoded (or compressed) record body.
func sealBatch(attributes int16, count int32, body []byte) []byte {
	checked := &enc{}
	checked.i16(attributes)
	checked.i32(count - 1)
	checked.i64(1700000000000)
	checked.i64(1700000000000)
	checked.i64(-1)
	checked.i16(-1)
	checked.i32(-1)
	checked.i32(count)
	checked.data = append(checked.data, body...)
	batch := &enc{}
	batch.i64(0)
	batch.i32(int32(4 + 1 + 4 + len(checked.data)))
	batch.i32(-1)
	batch.i8(2)
	batch.i32(int32(crc32.Checksum(checked.data, crc32.MakeTable(crc32.Castagnoli))))
	return append(batch.data, checked.data...)
}

func unzigzag(t *testing.T, data []byte) (int64, []byte) {
	t.Helper()
	value, size := binary.Uvarint(data)
	if size <= 0 {
		t.Fatal("a record is cut short")
	}
	return int64(value>>1) ^ -int64(value&1), data[size:]
}

// parseBatches decodes the uncompressed record batches of a fetch response,
// checking each batch's checksum and that offsets are consecutive.
func parseBatches(t *testing.T, data []byte) []kv {
	t.Helper()
	var records []kv
	for len(data) > 0 {
		if len(data) < 61 {
			t.Fatalf("%d bytes are left after the last whole batch", len(data))
		}
		base := int64(binary.BigEndian.Uint64(data))
		length := int(binary.BigEndian.Uint32(data[8:])) + 12
		batch := data[:length]
		data = data[length:]
		if batch[16] != 2 {
			t.Fatalf("batch at offset %d has magic %d", base, batch[16])
		}
		if binary.BigEndian.Uint32(batch[17:]) != crc32.Checksum(batch[21:], crc32.MakeTable(crc32.Castagnoli)) {
			t.Fatalf("batch at offset %d fails its checksum", base)
		}
		count := int(binary.BigEndian.Uint32(batch[57:]))
		if last := int(binary.BigEndian.Uint32(batch[23:])); last != count-1 {
			t.Fatalf("batch at offset %d has %d records and last offset delta %d", base, count, last)
		}
		body := batch[61:]
		for index := 0; index < count; index++ {
			var length, delta, size int64
			length, body = unzigzag(t, body)
			record := body[:length]
			body = body[length:]
			record = record[1:] // attributes
			_, record = unzigzag(t, record)
			delta, record = unzigzag(t, record)
			entry := kv{offset: base + delta}
			if size, record = unzigzag(t, record); size >= 0 {
				entry.key, record = record[:size], record[size:]
			}
			if size, record = unzigzag(t, record); size >= 0 {
				entry.value, record = record[:size], record[size:]
			}
			if headers, rest := unzigzag(t, record); headers != 0 || len(rest) != 0 {
				t.Fatalf("record %d has %d headers and %d trailing bytes", entry.offset, headers, len(rest))
			}
			if int(delta) != index {
				t.Fatalf("record %d of the batch at %d has offset delta %d", index, base, delta)
			}
			records = append(records, entry)
		}
		if len(body) != 0 {
			t.Fatalf("batch at offset %d has %d bytes after its records", base, len(body))
		}
	}
	return records
}

// produce sends one batch to one partition. It returns the partition's error
// code and the offset its first record was given.
func (c *client) produce(version int16, topic string, partition int32, batch []byte) (int16, int64) {
	c.t.Helper()
	d := c.call(0, version, c.produceBody(nil, 1, topic, partition, batch))
	if topics, name, partitions, index := d.arr(), d.text(), d.arr(), d.i32(); topics != 1 || name != topic || partitions != 1 || index != partition {
		c.t.Fatalf("produce response names %d topics, %s, %d partitions, %d", topics, name, partitions, index)
	}
	code, base := d.i16(), d.i64()
	if appendTime := d.i64(); appendTime != -1 {
		c.t.Fatalf("unexpected log append time %d", appendTime)
	}
	if version >= 5 {
		if start := d.i64(); (code == 0) != (start == 0) {
			c.t.Fatalf("log start offset %d with code %d", start, code)
		}
	}
	d.i32()
	d.done()
	return code, base
}

func (c *client) produceBody(transactional *string, acks int16, topic string, partition int32, batch []byte) func(*enc) {
	return func(e *enc) {
		e.str(transactional)
		e.i16(acks)
		e.i32(30000)
		e.arr(1)
		e.text(topic)
		e.arr(1)
		e.i32(partition)
		e.blob(batch)
	}
}

func (c *client) listOffsets(version int16, topic string, partition int32, timestamp int64) (int16, int64) {
	c.t.Helper()
	d := c.call(2, version, func(e *enc) {
		e.i32(-1)
		if version >= 2 {
			e.i8(0)
		}
		e.arr(1)
		e.text(topic)
		e.arr(1)
		e.i32(partition)
		if version >= 4 {
			e.i32(-1)
		}
		e.i64(timestamp)
	})
	if version >= 2 {
		d.i32()
	}
	if topics, name, partitions, index := d.arr(), d.text(), d.arr(), d.i32(); topics != 1 || name != topic || partitions != 1 || index != partition {
		c.t.Fatalf("list offsets response names %d topics, %s, %d partitions, %d", topics, name, partitions, index)
	}
	code := d.i16()
	d.i64()
	offset := d.i64()
	if version >= 4 {
		d.i32()
	}
	d.done()
	return code, offset
}

type fetchRequest struct {
	topic     string
	partition int32
	offset    int64
	// maxWait is in milliseconds.
	maxWait, minBytes, maxBytes int32
	sessionEpoch                int32
}

type fetchResult struct {
	top, code int16
	high      int64
	records   []byte
}

func (c *client) fetch(version int16, request fetchRequest) fetchResult {
	c.t.Helper()
	if request.maxBytes == 0 {
		request.maxBytes = 1 << 20
	}
	d := c.call(1, version, func(e *enc) {
		e.i32(-1)
		e.i32(request.maxWait)
		e.i32(request.minBytes)
		e.i32(request.maxBytes)
		e.i8(0)
		if version >= 7 {
			e.i32(0)
			e.i32(request.sessionEpoch)
		}
		e.arr(1)
		e.text(request.topic)
		e.arr(1)
		e.i32(request.partition)
		if version >= 9 {
			e.i32(-1)
		}
		e.i64(request.offset)
		if version >= 5 {
			e.i64(-1)
		}
		e.i32(request.maxBytes)
		if version >= 7 {
			e.arr(0)
		}
		if version >= 11 {
			e.text("")
		}
	})
	var result fetchResult
	d.i32()
	if version >= 7 {
		result.top = d.i16()
		if session := d.i32(); session != 0 {
			c.t.Fatalf("unexpected fetch session %d", session)
		}
	}
	if topics := d.arr(); topics == 0 {
		d.done()
		return result
	}
	if name, partitions, index := d.text(), d.arr(), d.i32(); name != request.topic || partitions != 1 || index != request.partition {
		c.t.Fatalf("fetch response names %s, %d partitions, %d", name, partitions, index)
	}
	result.code, result.high = d.i16(), d.i64()
	if stable := d.i64(); stable != result.high {
		c.t.Fatalf("last stable offset %d differs from the high watermark %d", stable, result.high)
	}
	if version >= 5 {
		d.i64()
	}
	if aborted := d.arr(); aborted != -1 {
		c.t.Fatalf("unexpected aborted transactions: %d", aborted)
	}
	if version >= 11 {
		if replica := d.i32(); replica != -1 {
			c.t.Fatalf("unexpected preferred read replica %d", replica)
		}
	}
	result.records = d.blob()
	d.done()
	return result
}

func (c *client) findCoordinator(version int16, key string, keyType int8) (code int16, node int32, host string, port int32) {
	c.t.Helper()
	d := c.call(10, version, func(e *enc) {
		e.text(key)
		if version >= 1 {
			e.i8(keyType)
		}
		e.tags()
	})
	if version >= 1 {
		d.i32()
	}
	code = d.i16()
	if version >= 1 {
		if message := d.str(); (message == nil) != (code == 0) {
			c.t.Fatalf("find coordinator: code %d with message %v", code, message)
		}
	}
	node, host, port = d.i32(), d.text(), d.i32()
	d.tags()
	d.done()
	return code, node, host, port
}

type joinRequest struct {
	group, member string
	instance      *string
	metadata      []byte
}

type joinResult struct {
	code       int16
	generation int32
	protocol   string
	leader     string
	member     string
	// members maps each member the leader is to assign to its metadata.
	members map[string][]byte
}

func (c *client) joinGroup(version int16, request joinRequest) joinResult {
	c.t.Helper()
	d := c.call(11, version, func(e *enc) {
		e.text(request.group)
		e.i32(10000)
		if version >= 1 {
			e.i32(10000)
		}
		e.text(request.member)
		if version >= 5 {
			e.str(request.instance)
		}
		e.text("consumer")
		e.arr(2)
		for _, name := range []string{"range", "roundrobin"} {
			e.text(name)
			e.blob(append([]byte(name+":"), request.metadata...))
			e.tags()
		}
		e.tags()
	})
	result := joinResult{members: map[string][]byte{}}
	if version >= 2 {
		d.i32()
	}
	result.code, result.generation = d.i16(), d.i32()
	if version >= 7 {
		if protocolType := d.str(); (protocolType == nil) != (result.code != 0) || (protocolType != nil && *protocolType != "consumer") {
			c.t.Fatalf("join group: code %d with protocol type %v", result.code, protocolType)
		}
		if protocol := d.str(); protocol != nil {
			result.protocol = *protocol
		}
	} else {
		result.protocol = d.text()
	}
	result.leader, result.member = d.text(), d.text()
	for range d.arr() {
		id := d.text()
		if version >= 5 {
			if instance := d.str(); (instance == nil) != (request.instance == nil) {
				c.t.Fatalf("join group: member %s has static identity %v", id, instance)
			}
		}
		result.members[id] = d.blob()
		d.tags()
	}
	d.tags()
	d.done()
	return result
}

func (c *client) syncGroup(version int16, group string, generation int32, member string, assignment []byte) (int16, []byte) {
	c.t.Helper()
	protocolType, protocol := "consumer", "range"
	d := c.call(14, version, func(e *enc) {
		e.text(group)
		e.i32(generation)
		e.text(member)
		if version >= 3 {
			e.str(nil)
		}
		if version >= 5 {
			e.str(&protocolType)
			e.str(&protocol)
		}
		if assignment == nil {
			e.arr(0)
		} else {
			e.arr(1)
			e.text(member)
			e.blob(assignment)
			e.tags()
		}
		e.tags()
	})
	if version >= 1 {
		d.i32()
	}
	code := d.i16()
	if version >= 5 {
		gotType, gotName := d.str(), d.str()
		if code == 0 && (gotType == nil || *gotType != protocolType || gotName == nil || *gotName != protocol) {
			c.t.Fatalf("sync group answers protocol %v/%v", gotType, gotName)
		}
	}
	assigned := d.blob()
	d.tags()
	d.done()
	return code, assigned
}

func (c *client) heartbeat(version int16, group string, generation int32, member string) int16 {
	c.t.Helper()
	d := c.call(12, version, func(e *enc) {
		e.text(group)
		e.i32(generation)
		e.text(member)
		if version >= 3 {
			e.str(nil)
		}
		e.tags()
	})
	if version >= 1 {
		d.i32()
	}
	code := d.i16()
	d.tags()
	d.done()
	return code
}

// leaveGroup returns the member's error code.
func (c *client) leaveGroup(version int16, group, member string) int16 {
	c.t.Helper()
	d := c.call(13, version, func(e *enc) {
		e.text(group)
		if version < 3 {
			e.text(member)
		} else {
			e.arr(1)
			e.text(member)
			e.str(nil)
			e.tags()
		}
		e.tags()
	})
	if version >= 1 {
		d.i32()
	}
	code := d.i16()
	if version >= 3 {
		if members, id, instance := d.arr(), d.text(), d.str(); code != 0 || members != 1 || id != member || instance != nil {
			c.t.Fatalf("leave group: code %d, %d members, %s, %v", code, members, id, instance)
		}
		code = d.i16()
		d.tags()
	}
	d.tags()
	d.done()
	return code
}

func (c *client) offsetCommit(version int16, group string, generation int32, member, topic string, partition int32, offset int64, metadata *string) int16 {
	c.t.Helper()
	d := c.call(8, version, func(e *enc) {
		e.text(group)
		e.i32(generation)
		e.text(member)
		if version >= 7 {
			e.str(nil)
		}
		if version >= 2 && version <= 4 {
			e.i64(-1)
		}
		e.arr(1)
		e.text(topic)
		e.arr(1)
		e.i32(partition)
		e.i64(offset)
		if version >= 6 {
			e.i32(0)
		}
		if version == 1 {
			e.i64(-1)
		}
		e.str(metadata)
		e.tags()
		e.tags()
		e.tags()
	})
	if version >= 3 {
		d.i32()
	}
	if topics, name, partitions, index := d.arr(), d.text(), d.arr(), d.i32(); topics != 1 || name != topic || partitions != 1 || index != partition {
		c.t.Fatalf("offset commit response names %d topics, %s, %d partitions, %d", topics, name, partitions, index)
	}
	code := d.i16()
	d.tags()
	d.tags()
	d.tags()
	d.done()
	return code
}

type committedOffset struct {
	offset   int64
	metadata string
	code     int16
}

// offsetFetch asks for one partition's committed offset, or for every offset
// the group committed when topic is empty.
func (c *client) offsetFetch(version int16, group, topic string, partition int32) map[topicPartition]committedOffset {
	c.t.Helper()
	d := c.call(9, version, func(e *enc) {
		e.text(group)
		if topic == "" {
			e.arr(-1)
		} else {
			e.arr(1)
			e.text(topic)
			e.arr(1)
			e.i32(partition)
			e.tags()
		}
		if version >= 7 {
			e.boolean(false)
		}
		e.tags()
	})
	result := map[topicPartition]committedOffset{}
	if version >= 3 {
		d.i32()
	}
	for range d.arr() {
		name := d.text()
		for range d.arr() {
			index := d.i32()
			entry := committedOffset{offset: d.i64()}
			if version >= 5 {
				d.i32()
			}
			entry.metadata, entry.code = d.text(), d.i16()
			d.tags()
			result[topicPartition{name, index}] = entry
		}
		d.tags()
	}
	if version >= 2 {
		if code := d.i16(); code != 0 {
			c.t.Fatalf("offset fetch: group error %d", code)
		}
	}
	d.tags()
	d.done()
	return result
}

// same reports whether two record lists hold the same keys and values at the
// same offsets.
func same(got []kv, want ...kv) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range got {
		if got[index].offset != want[index].offset || !bytes.Equal(got[index].key, want[index].key) || !bytes.Equal(got[index].value, want[index].value) ||
			(got[index].key == nil) != (want[index].key == nil) || (got[index].value == nil) != (want[index].value == nil) {
			return false
		}
	}
	return true
}
