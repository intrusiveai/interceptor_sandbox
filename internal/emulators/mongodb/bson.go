package mongodb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
)

// maxDepth is MongoDB's own limit on nested documents and arrays.
const maxDepth = 100

// A document is BSON's ordered list of fields. Order matters: the first field
// of a command is its name.
//
// A value is one of string, bool, nil, int32, int64, float64, document, []any
// (an array), binData, or opaque for every type the emulator carries without
// reading.
type document []element

type element struct {
	key   string
	value any
}

type binData struct {
	subtype byte
	data    []byte
}

// opaque is a value such as an ObjectId or a date: its type and its encoded
// bytes, kept so that it is stored, compared and returned exactly.
type opaque struct {
	kind byte
	data []byte
}

const (
	kindDouble   = 0x01
	kindString   = 0x02
	kindDocument = 0x03
	kindArray    = 0x04
	kindBinary   = 0x05
	kindObjectID = 0x07
	kindBool     = 0x08
	kindNull     = 0x0A
	kindRegex    = 0x0B
	kindInt32    = 0x10
	kindInt64    = 0x12
)

func (d document) get(key string) (any, bool) {
	for _, field := range d {
		if field.key == key {
			return field.value, true
		}
	}
	return nil, false
}

func (d document) encode() []byte { return appendDocument(nil, d) }

func appendDocument(out []byte, fields document) []byte {
	start := len(out)
	out = append(out, 0, 0, 0, 0)
	for _, field := range fields {
		out = appendElement(out, field.key, field.value)
	}
	out = append(out, 0)
	binary.LittleEndian.PutUint32(out[start:], uint32(len(out)-start))
	return out
}

func appendElement(out []byte, key string, value any) []byte {
	kind := len(out)
	out = append(append(append(out, 0), key...), 0)
	switch typed := value.(type) {
	case float64:
		out[kind] = kindDouble
		out = binary.LittleEndian.AppendUint64(out, math.Float64bits(typed))
	case string:
		out[kind] = kindString
		out = binary.LittleEndian.AppendUint32(out, uint32(len(typed)+1))
		out = append(append(out, typed...), 0)
	case document:
		out[kind] = kindDocument
		out = appendDocument(out, typed)
	case []any:
		out[kind] = kindArray
		items := make(document, len(typed))
		for index, item := range typed {
			items[index] = element{strconv.Itoa(index), item}
		}
		out = appendDocument(out, items)
	case binData:
		out[kind] = kindBinary
		out = binary.LittleEndian.AppendUint32(out, uint32(len(typed.data)))
		out = append(append(out, typed.subtype), typed.data...)
	case bool:
		out[kind] = kindBool
		if typed {
			out = append(out, 1)
		} else {
			out = append(out, 0)
		}
	case nil:
		out[kind] = kindNull
	case int32:
		out[kind] = kindInt32
		out = binary.LittleEndian.AppendUint32(out, uint32(typed))
	case int64:
		out[kind] = kindInt64
		out = binary.LittleEndian.AppendUint64(out, uint64(typed))
	case opaque:
		out[kind] = typed.kind
		out = append(out, typed.data...)
	default:
		panic(fmt.Sprintf("mongodb: field %q holds a %T, which is not a BSON value", key, value))
	}
	return out
}

var errTruncated = errors.New("the BSON is truncated")

// splitDocument returns the bytes of the document that data starts with.
func splitDocument(data []byte) (raw, rest []byte, err error) {
	if len(data) < 5 {
		return nil, nil, errTruncated
	}
	size := int(binary.LittleEndian.Uint32(data))
	if size < 5 || size > len(data) || data[size-1] != 0 {
		return nil, nil, fmt.Errorf("a BSON document states %d bytes where %d are available and must end in a zero byte", size, len(data))
	}
	return data[:size], data[size:], nil
}

// decodeDocument decodes the bytes of exactly one document.
func decodeDocument(raw []byte, depth int) (document, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("the BSON nests deeper than %d levels", maxDepth)
	}
	body := raw[4 : len(raw)-1]
	var fields document
	for len(body) > 0 {
		key, rest, found := cstring(body[1:])
		if !found {
			return nil, errTruncated
		}
		value, rest, err := decodeValue(body[0], rest, depth)
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", key, err)
		}
		fields, body = append(fields, element{key, value}), rest
	}
	return fields, nil
}

func cstring(data []byte) (text string, rest []byte, found bool) {
	end := bytes.IndexByte(data, 0)
	if end < 0 {
		return "", nil, false
	}
	return string(data[:end]), data[end+1:], true
}

// lengthPrefixed is the encoded size of a value that starts with a 32-bit
// length: the 4 bytes of that length, the bytes it counts, and extra bytes it
// does not count (minus 4 when the length counts itself). It is negative when
// the length cannot be right.
func lengthPrefixed(data []byte, extra int) int {
	if len(data) < 4 {
		return -1
	}
	if length := int(int32(binary.LittleEndian.Uint32(data))); length >= 0 && length <= len(data) {
		return 4 + length + extra
	}
	return -1
}

func decodeValue(kind byte, data []byte, depth int) (value any, rest []byte, err error) {
	size := 0
	switch kind {
	case kindNull, 0x06, 0x7F, 0xFF: // null, undefined, max key, min key
	case kindBool:
		size = 1
	case kindInt32:
		size = 4
	case kindDouble, kindInt64, 0x09, 0x11: // also datetime and timestamp
		size = 8
	case kindObjectID:
		size = 12
	case 0x13: // decimal128
		size = 16
	case kindString, 0x0D, 0x0E: // also JavaScript code and symbol
		size = lengthPrefixed(data, 0)
	case kindBinary:
		size = lengthPrefixed(data, 1)
	case 0x0C: // database pointer
		size = lengthPrefixed(data, 12)
	case kindDocument, kindArray, 0x0F: // also code with scope, whose length counts itself
		size = lengthPrefixed(data, -4)
	case kindRegex:
		if _, afterPattern, found := cstring(data); found {
			if _, afterOptions, found := cstring(afterPattern); found {
				size = len(data) - len(afterOptions)
				break
			}
		}
		size = -1
	default:
		return nil, nil, fmt.Errorf("BSON type 0x%02x is not known", kind)
	}
	if size < 0 || size > len(data) {
		return nil, nil, errTruncated
	}
	encoded, rest := data[:size], data[size:]
	switch kind {
	case kindDouble:
		return math.Float64frombits(binary.LittleEndian.Uint64(encoded)), rest, nil
	case kindString:
		if size < 5 || encoded[size-1] != 0 {
			return nil, nil, errors.New("a BSON string must end in a zero byte")
		}
		return string(encoded[4 : size-1]), rest, nil
	case kindDocument, kindArray:
		raw, _, err := splitDocument(encoded)
		if err != nil {
			return nil, nil, err
		}
		fields, err := decodeDocument(raw, depth+1)
		if err != nil || kind == kindDocument {
			return fields, rest, err
		}
		items := make([]any, len(fields))
		for index, field := range fields {
			items[index] = field.value
		}
		return items, rest, nil
	case kindBinary:
		return binData{subtype: encoded[4], data: bytes.Clone(encoded[5:])}, rest, nil
	case kindBool:
		return encoded[0] != 0, rest, nil
	case kindNull:
		return nil, rest, nil
	case kindInt32:
		return int32(binary.LittleEndian.Uint32(encoded)), rest, nil
	case kindInt64:
		return int64(binary.LittleEndian.Uint64(encoded)), rest, nil
	}
	return opaque{kind: kind, data: bytes.Clone(encoded)}, rest, nil
}

// whole reads a BSON integer.
func whole(value any) (int64, bool) {
	switch typed := value.(type) {
	case int32:
		return int64(typed), true
	case int64:
		return typed, true
	}
	return 0, false
}

// integer reads a number that drivers may send as any numeric type, such as a
// limit.
func integer(value any) (int64, bool) {
	if typed, isDouble := value.(float64); isDouble && typed == math.Trunc(typed) && math.Abs(typed) < 1<<53 {
		return int64(typed), true
	}
	return whole(value)
}

func number(value any) (float64, bool) {
	if typed, isDouble := value.(float64); isDouble {
		return typed, true
	}
	typed, isWhole := whole(value)
	return float64(typed), isWhole
}

// equal compares two values as a MongoDB equality match does: numbers by value
// whatever their type, documents field by field in order, everything else by
// type and content.
func equal(a, b any) bool {
	switch x := a.(type) {
	case nil:
		return b == nil
	case string:
		y, same := b.(string)
		return same && x == y
	case bool:
		y, same := b.(bool)
		return same && x == y
	case int32, int64, float64:
		xWhole, xIsWhole := whole(a)
		if yWhole, yIsWhole := whole(b); xIsWhole && yIsWhole {
			return xWhole == yWhole
		}
		xNumber, _ := number(a)
		yNumber, numeric := number(b)
		return numeric && xNumber == yNumber
	case document:
		y, same := b.(document)
		if !same || len(x) != len(y) {
			return false
		}
		for index := range x {
			if x[index].key != y[index].key || !equal(x[index].value, y[index].value) {
				return false
			}
		}
		return true
	case []any:
		y, same := b.([]any)
		if !same || len(x) != len(y) {
			return false
		}
		for index := range x {
			if !equal(x[index], y[index]) {
				return false
			}
		}
		return true
	case binData:
		y, same := b.(binData)
		return same && x.subtype == y.subtype && bytes.Equal(x.data, y.data)
	case opaque:
		y, same := b.(opaque)
		return same && x.kind == y.kind && bytes.Equal(x.data, y.data)
	}
	return false
}
