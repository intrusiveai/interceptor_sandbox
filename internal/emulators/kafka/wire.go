package kafka

import (
	"encoding/binary"
	"fmt"
)

// A Kafka message is written in one of two encodings, chosen by the version of
// its API. The older one prefixes strings with 16 bits and byte strings and
// arrays with 32 bits. The "flexible" one prefixes all three with a variable
// length integer holding the length plus one, and ends every structure with a
// set of tagged fields. reader and writer hide the difference, so that one
// description of a message serves every version of it.

// reader decodes one request. The first failure is kept and every later read
// returns a zero value, so that a message is checked once, after it is read.
type reader struct {
	data     []byte
	flexible bool
	err      error
}

func (r *reader) fail(format string, arguments ...any) {
	if r.err == nil {
		r.err = fmt.Errorf(format, arguments...)
	}
}

func (r *reader) take(count int) []byte {
	if r.err != nil {
		return nil
	}
	if count < 0 || count > len(r.data) {
		r.fail("a field of %d bytes does not fit the %d bytes that remain", count, len(r.data))
		return nil
	}
	taken := r.data[:count]
	r.data = r.data[count:]
	return taken
}

func (r *reader) int8() int8 {
	if taken := r.take(1); taken != nil {
		return int8(taken[0])
	}
	return 0
}

func (r *reader) bool() bool { return r.int8() != 0 }

func (r *reader) int16() int16 {
	if taken := r.take(2); taken != nil {
		return int16(binary.BigEndian.Uint16(taken))
	}
	return 0
}

func (r *reader) int32() int32 {
	if taken := r.take(4); taken != nil {
		return int32(binary.BigEndian.Uint32(taken))
	}
	return 0
}

func (r *reader) int64() int64 {
	if taken := r.take(8); taken != nil {
		return int64(binary.BigEndian.Uint64(taken))
	}
	return 0
}

func (r *reader) uvarint() uint64 {
	if r.err != nil {
		return 0
	}
	value, size := binary.Uvarint(r.data)
	if size <= 0 {
		r.fail("a variable-length integer is cut short or too long")
		return 0
	}
	r.data = r.data[size:]
	return value
}

// length reads the prefix of a string (2 bytes in the older encoding), a byte
// string or an array (4 bytes). It returns -1 for null. No length can exceed
// what remains of the message, because every element takes at least one byte.
func (r *reader) length(prefix int) int {
	length := -1
	switch {
	case r.flexible:
		if stored := r.uvarint(); stored <= uint64(len(r.data))+1 {
			length = int(stored) - 1
		} else {
			length = len(r.data) + 1
		}
	case prefix == 2:
		length = int(r.int16())
	default:
		length = int(r.int32())
	}
	if length < -1 || length > len(r.data) {
		r.fail("a length of %d does not fit the %d bytes that remain", length, len(r.data))
		return -1
	}
	return length
}

func (r *reader) nullableString() *string {
	length := r.length(2)
	if length < 0 {
		return nil
	}
	value := string(r.take(length))
	return &value
}

func (r *reader) string() string {
	value := r.nullableString()
	if value == nil {
		r.fail("a required string is null")
		return ""
	}
	return *value
}

// bytes returns nil for null. The result aliases the message.
func (r *reader) bytes() []byte {
	length := r.length(4)
	if length < 0 {
		return nil
	}
	return r.take(length)
}

// array returns an array's element count, or -1 for null.
func (r *reader) array() int { return r.length(4) }

// each reads an array and calls element once for every element of it. It
// returns the element count, or -1 for a null array.
func (r *reader) each(element func()) int {
	count := r.array()
	for index := 0; index < count && r.err == nil; index++ {
		element()
	}
	return count
}

// tags skips the tagged fields that end a structure in the flexible encoding.
// The emulator reads none of them.
func (r *reader) tags() {
	if !r.flexible {
		return
	}
	for count := r.uvarint(); count > 0 && r.err == nil; count-- {
		r.uvarint()
		size := r.uvarint()
		if size > uint64(len(r.data)) {
			r.fail("a tagged field of %d bytes does not fit the %d bytes that remain", size, len(r.data))
			return
		}
		r.take(int(size))
	}
}

// writer encodes one response.
type writer struct {
	data     []byte
	flexible bool
}

func (w *writer) int8(value int8) { w.data = append(w.data, byte(value)) }

func (w *writer) bool(value bool) {
	if value {
		w.int8(1)
	} else {
		w.int8(0)
	}
}

func (w *writer) int16(value int16) { w.data = binary.BigEndian.AppendUint16(w.data, uint16(value)) }
func (w *writer) int32(value int32) { w.data = binary.BigEndian.AppendUint32(w.data, uint32(value)) }
func (w *writer) int64(value int64) { w.data = binary.BigEndian.AppendUint64(w.data, uint64(value)) }

// length writes the prefix that reader.length reads; -1 writes null.
func (w *writer) length(length, prefix int) {
	switch {
	case w.flexible:
		w.data = binary.AppendUvarint(w.data, uint64(length+1))
	case prefix == 2:
		w.int16(int16(length))
	default:
		w.int32(int32(length))
	}
}

func (w *writer) string(value string) {
	w.length(len(value), 2)
	w.data = append(w.data, value...)
}

func (w *writer) nullableString(value *string) {
	if value == nil {
		w.length(-1, 2)
		return
	}
	w.string(*value)
}

func (w *writer) bytes(value []byte) {
	w.length(len(value), 4)
	w.data = append(w.data, value...)
}

// array writes an array's element count; -1 writes a null array.
func (w *writer) array(count int) { w.length(count, 4) }

// tags ends a structure in the flexible encoding. The emulator sends no tagged
// fields.
func (w *writer) tags() {
	if w.flexible {
		w.data = append(w.data, 0)
	}
}
