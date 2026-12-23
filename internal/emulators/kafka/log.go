package kafka

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"sort"
)

// A record batch (message format 2) starts with a fixed header. Only these
// fields of it matter here; all integers are big-endian.
//
//	 0  base offset (8)      set by the broker when the batch is appended
//	 8  batch length (4)     bytes that follow this field
//	12  leader epoch (4)     set by the broker
//	16  magic (1)            2
//	17  checksum (4)         CRC-32C of everything from offset 21 on
//	21  attributes (2)
//	23  last offset delta (4)
//	57  record count (4)
//	61  records
//
// The checksum starts after the fields the broker sets, so a stored batch keeps
// the checksum its producer computed.
const (
	batchHeaderBytes    = 61
	batchLengthOffset   = 8
	batchEpochOffset    = 12
	batchMagicOffset    = 16
	batchChecksumOffset = 17
	batchChecked        = 21
	batchLastDelta      = 23
	batchRecordCount    = 57

	attributeTransactional = 1 << 4
	attributeControl       = 1 << 5
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// record is one fixture record. A nil key or value is a Kafka null.
type record struct {
	key, value []byte
}

func appendNullable(data, value []byte) []byte {
	if value == nil {
		return binary.AppendVarint(data, -1)
	}
	return append(binary.AppendVarint(data, int64(len(value))), value...)
}

// encodeBatch builds an uncompressed batch that holds the records in order, as
// a producer without idempotence would have sent them at the given time.
func encodeBatch(timestamp int64, records []record) []byte {
	data := make([]byte, batchHeaderBytes)
	for index, entry := range records {
		body := []byte{0} // record attributes
		body = binary.AppendVarint(body, 0)
		body = binary.AppendVarint(body, int64(index))
		body = appendNullable(body, entry.key)
		body = appendNullable(body, entry.value)
		body = binary.AppendVarint(body, 0) // no headers
		data = append(binary.AppendVarint(data, int64(len(body))), body...)
	}
	binary.BigEndian.PutUint32(data[batchLengthOffset:], uint32(len(data)-batchLengthOffset-4))
	data[batchMagicOffset] = 2
	binary.BigEndian.PutUint32(data[batchLastDelta:], uint32(len(records)-1))
	binary.BigEndian.PutUint64(data[27:], uint64(timestamp)) // base timestamp
	binary.BigEndian.PutUint64(data[35:], uint64(timestamp)) // max timestamp
	// No producer ID, epoch or sequence: all three are -1.
	for index := 43; index < batchRecordCount; index++ {
		data[index] = 0xff
	}
	binary.BigEndian.PutUint32(data[batchRecordCount:], uint32(len(records)))
	binary.BigEndian.PutUint32(data[batchChecksumOffset:], crc32.Checksum(data[batchChecked:], castagnoli))
	return data
}

// inspectBatch checks what a producer sent for one partition: exactly one
// intact batch in message format 2. It returns the batch's record count, or the
// error a broker answers with and why; outside marks a batch that is sound but
// beyond the emulator's coverage. Records are never decoded, so a compressed
// batch is stored and served as it arrived.
func inspectBatch(data []byte) (records int32, code int16, reason string, outside bool) {
	if len(data) == 0 {
		return 0, errInvalidRecord, "the partition has no record batch", false
	}
	if len(data) < batchHeaderBytes {
		return 0, errCorruptMessage, fmt.Sprintf("%d bytes are fewer than a record batch header", len(data)), false
	}
	if magic := data[batchMagicOffset]; magic != 2 {
		return 0, errInvalidRecord, fmt.Sprintf("message format %d is outside coverage, which is record batches in format 2", magic), true
	}
	length := int64(int32(binary.BigEndian.Uint32(data[batchLengthOffset:]))) + batchLengthOffset + 4
	if length < batchHeaderBytes || length > int64(len(data)) {
		return 0, errCorruptMessage, fmt.Sprintf("the batch states %d bytes and %d arrived", length, len(data)), false
	}
	if length < int64(len(data)) {
		return 0, errInvalidRecord, "the partition has more than one record batch", false
	}
	if binary.BigEndian.Uint32(data[batchChecksumOffset:]) != crc32.Checksum(data[batchChecked:], castagnoli) {
		return 0, errCorruptMessage, "the batch does not match its checksum", false
	}
	attributes := binary.BigEndian.Uint16(data[batchChecked:])
	if attributes&attributeControl != 0 {
		return 0, errInvalidRecord, "a producer may not send a control batch", false
	}
	if attributes&attributeTransactional != 0 {
		return 0, errTransactionalIDNotAuthorized, "transactions are outside coverage", true
	}
	records = int32(binary.BigEndian.Uint32(data[batchRecordCount:]))
	if last := int32(binary.BigEndian.Uint32(data[batchLastDelta:])); records < 1 || last != records-1 {
		return 0, errInvalidRecord, fmt.Sprintf("the batch states %d records and a last offset delta of %d", records, last), false
	}
	return records, errNone, "", false
}

// batch is one stored record batch and the offsets of its records.
type batch struct {
	first, last int64
	data        []byte
}

// partition is the in-memory log of one topic partition. It starts at offset 0
// and nothing is ever removed from it.
type partition struct {
	batches []batch
	end     int64
}

// append stores an inspected batch at the end of the log and returns the offset
// of its first record. The batch is copied, so the caller's message is not
// changed.
func (p *partition) append(data []byte, records int32) int64 {
	stored := append([]byte(nil), data...)
	binary.BigEndian.PutUint64(stored, uint64(p.end))
	binary.BigEndian.PutUint32(stored[batchEpochOffset:], leaderEpoch)
	first := p.end
	p.end += int64(records)
	p.batches = append(p.batches, batch{first: first, last: p.end - 1, data: stored})
	return first
}

// read returns whole batches from the one that holds offset, up to limit bytes.
// With force it returns the first batch whatever its size, as a broker does so
// that a consumer with a small limit still makes progress.
func (p *partition) read(offset int64, limit int, force bool) (data []byte, count int) {
	start := sort.Search(len(p.batches), func(index int) bool { return p.batches[index].last >= offset })
	for _, entry := range p.batches[start:] {
		if len(data)+len(entry.data) > limit && !(force && count == 0) {
			break
		}
		data = append(data, entry.data...)
		count++
	}
	return data, count
}
