package ldap

import (
	"fmt"
	"io"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
)

// Universal BER tags LDAP uses. Every other tag is specific to its message.
const (
	tagBoolean     byte = 0x01
	tagInteger     byte = 0x02
	tagOctetString byte = 0x04
	tagEnumerated  byte = 0x0a
	tagSequence    byte = 0x30
	tagSet         byte = 0x31
)

// fault is a client's violation of the protocol's encoding. The session
// answers it with a Notice of Disconnection and ends.
type fault string

func (f fault) Error() string { return string(f) }

func faultf(format string, arguments ...any) error {
	return fault(fmt.Sprintf(format, arguments...))
}

// readMessage reads exactly one LDAPMessage and returns the content of its
// outer SEQUENCE. It never reads past the message, so the bytes that follow a
// StartTLS request are left for the TLS handshake.
func readMessage(source io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(source, header[:]); err != nil {
		return nil, err
	}
	if header[0] != tagSequence {
		return nil, faultf("an LDAP message starts with a SEQUENCE (0x30), not 0x%02x", header[0])
	}
	length := uint64(header[1])
	if header[1] >= 0x80 {
		var octets [4]byte
		count := int(header[1] & 0x7f)
		if count == 0 || count > len(octets) {
			return nil, faultf("an LDAP message length must be definite and at most %d octets long, not 0x%02x", len(octets), header[1])
		}
		if _, err := io.ReadFull(source, octets[:count]); err != nil {
			return nil, err
		}
		length = 0
		for _, octet := range octets[:count] {
			length = length<<8 | uint64(octet)
		}
	}
	if length > emulators.MaxMessageBytes {
		return nil, faultf("an LDAP message of %d bytes exceeds the %d-byte limit", length, emulators.MaxMessageBytes)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(source, body); err != nil {
		return nil, err
	}
	return body, nil
}

// element is one decoded BER value.
type element struct {
	tag     byte
	content []byte
}

// reader walks the BER values that make up a constructed value's content.
type reader struct{ rest []byte }

func (e element) reader() *reader { return &reader{rest: e.content} }

func (r *reader) more() bool { return len(r.rest) > 0 }

func (r *reader) next() (element, error) {
	if len(r.rest) < 2 {
		return element{}, faultf("a BER value is cut short: %d bytes remain", len(r.rest))
	}
	tag, length, offset := r.rest[0], uint64(r.rest[1]), 2
	if tag&0x1f == 0x1f {
		return element{}, faultf("BER tag 0x%02x uses the multi-byte form, which LDAP never does", tag)
	}
	if length >= 0x80 {
		count := int(length & 0x7f)
		if count == 0 || count > 4 || len(r.rest) < offset+count {
			return element{}, faultf("BER tag 0x%02x has an indefinite, oversized or cut-short length (0x%02x)", tag, r.rest[1])
		}
		length = 0
		for _, octet := range r.rest[offset : offset+count] {
			length = length<<8 | uint64(octet)
		}
		offset += count
	}
	if length > uint64(len(r.rest)-offset) {
		return element{}, faultf("BER tag 0x%02x declares %d bytes but %d remain", tag, length, len(r.rest)-offset)
	}
	end := offset + int(length)
	value := element{tag: tag, content: r.rest[offset:end]}
	r.rest = r.rest[end:]
	return value, nil
}

// expect reads the next value, which must carry the tag. what names the field
// in the error.
func (r *reader) expect(tag byte, what string) (element, error) {
	value, err := r.next()
	if err != nil {
		return element{}, fmt.Errorf("%s: %w", what, err)
	}
	if value.tag != tag {
		return element{}, faultf("%s must have BER tag 0x%02x, not 0x%02x", what, tag, value.tag)
	}
	return value, nil
}

func (r *reader) text(tag byte, what string) (string, error) {
	value, err := r.expect(tag, what)
	return string(value.content), err
}

func (r *reader) integer(tag byte, what string) (int64, error) {
	value, err := r.expect(tag, what)
	if err != nil {
		return 0, err
	}
	if len(value.content) == 0 || len(value.content) > 8 {
		return 0, faultf("%s must be an integer of 1 to 8 bytes, not %d", what, len(value.content))
	}
	// Two's complement, most significant byte first.
	number := int64(int8(value.content[0]))
	for _, octet := range value.content[1:] {
		number = number<<8 | int64(octet)
	}
	return number, nil
}

func (e element) boolean(what string) (bool, error) {
	if len(e.content) != 1 {
		return false, faultf("%s must be a one-byte boolean, not %d bytes", what, len(e.content))
	}
	return e.content[0] != 0, nil
}

// encode writes one BER value whose content is the parts in order.
func encode(tag byte, parts ...[]byte) []byte {
	size := 0
	for _, part := range parts {
		size += len(part)
	}
	encoded := make([]byte, 0, size+6)
	encoded = append(encoded, tag)
	switch {
	case size < 0x80:
		encoded = append(encoded, byte(size))
	case size <= 0xff:
		encoded = append(encoded, 0x81, byte(size))
	case size <= 0xffff:
		encoded = append(encoded, 0x82, byte(size>>8), byte(size))
	default:
		encoded = append(encoded, 0x84, byte(size>>24), byte(size>>16), byte(size>>8), byte(size))
	}
	for _, part := range parts {
		encoded = append(encoded, part...)
	}
	return encoded
}

func encodeText(tag byte, text string) []byte { return encode(tag, []byte(text)) }

func encodeInteger(tag byte, number int64) []byte {
	size := 1
	for rest := number; rest > 0x7f || rest < -0x80; rest >>= 8 {
		size++
	}
	content := make([]byte, size)
	for index := size - 1; index >= 0; index-- {
		content[index] = byte(number)
		number >>= 8
	}
	return encode(tag, content)
}
