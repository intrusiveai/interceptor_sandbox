package mysql

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
)

// Capability flags the emulator understands. A client flag outside this set is
// ignored, so nothing the emulator does not implement is ever in effect.
const (
	// clientLongPassword is also what tells MariaDB connectors that the server
	// is MySQL: a MariaDB server clears it to announce its own extensions.
	clientLongPassword     uint32 = 1 << 0
	clientConnectWithDB    uint32 = 1 << 3
	clientProtocol41       uint32 = 1 << 9
	clientSSL              uint32 = 1 << 11
	clientTransactions     uint32 = 1 << 13
	clientSecureConnection uint32 = 1 << 15
	clientPluginAuth       uint32 = 1 << 19
	clientConnectAttrs     uint32 = 1 << 20
	clientPluginAuthLenenc uint32 = 1 << 21
	clientDeprecateEOF     uint32 = 1 << 24

	serverCapabilities = clientLongPassword | clientConnectWithDB | clientProtocol41 | clientTransactions |
		clientSecureConnection | clientPluginAuth | clientConnectAttrs | clientPluginAuthLenenc | clientDeprecateEOF
)

const (
	headerOK       = 0x00
	headerMoreData = 0x01
	headerEOF      = 0xfe
	headerError    = 0xff
	nullValue      = 0xfb

	// statusAutocommit is the only server status the emulator reports: it keeps
	// no transaction state.
	statusAutocommit uint16 = 0x0002
	// collationID is utf8mb4_general_ci, which every driver generation knows.
	collationID    = 45
	typeVarString  = 0xfd
	dynamicDecimal = 0x1f
	// sslRequestSize is the fixed size of the packet that asks for TLS: the
	// handshake response cut off before the user name.
	sslRequestSize = 32
)

// The ordinary MySQL errors the emulator answers with.
const (
	errHandshake       = 1043
	errDatabaseDenied  = 1044
	errAccessDenied    = 1045
	errUnknownCommand  = 1047
	errSyntax          = 1064
	errPacketTooLarge  = 1153
	errUnsupportedPS   = 1295
	errSecureTransport = 3159

	stateGeneral       = "HY000"
	stateCommunication = "08S01"
	stateAccessDenied  = "28000"
	stateSyntax        = "42000"
)

func appendInteger(buffer []byte, value uint64) []byte {
	switch {
	case value < 251:
		return append(buffer, byte(value))
	case value < 1<<16:
		return binary.LittleEndian.AppendUint16(append(buffer, 0xfc), uint16(value))
	case value < 1<<24:
		return append(buffer, 0xfd, byte(value), byte(value>>8), byte(value>>16))
	}
	return binary.LittleEndian.AppendUint64(append(buffer, 0xfe), value)
}

func appendString(buffer []byte, value string) []byte {
	return append(appendInteger(buffer, uint64(len(value))), value...)
}

// okPacket also ends a result set for a client that deprecated EOF packets,
// with the EOF header.
func okPacket(header byte, affectedRows uint64) []byte {
	packet := appendInteger([]byte{header}, affectedRows)
	packet = append(packet, 0) // last insert id
	packet = binary.LittleEndian.AppendUint16(packet, statusAutocommit)
	return append(packet, 0, 0) // warnings
}

func eofPacket() []byte {
	return binary.LittleEndian.AppendUint16([]byte{headerEOF, 0, 0}, statusAutocommit)
}

func errorPacket(code uint16, state, format string, arguments ...any) []byte {
	packet := binary.LittleEndian.AppendUint16([]byte{headerError}, code)
	return fmt.Appendf(append(packet, '#'), "%s%s", state, fmt.Sprintf(format, arguments...))
}

func columnDefinition(name string, width int) []byte {
	packet := appendString(nil, "def")
	packet = append(packet, 0, 0, 0) // schema, table and original table: none
	packet = appendString(packet, name)
	packet = append(packet, 0, 0x0c) // no original name, then the fixed-length part
	packet = binary.LittleEndian.AppendUint16(packet, collationID)
	packet = binary.LittleEndian.AppendUint32(packet, uint32(width))
	return append(packet, typeVarString, 0, 0, dynamicDecimal, 0, 0)
}

// result is the answer to one statement: a text result set when it has
// columns, otherwise an OK carrying the affected row count. A nil value in a
// row is SQL NULL.
type result struct {
	columns  []string
	rows     [][]*string
	affected uint64
}

func text(value string) *string { return &value }

func encodeRow(row []*string) []byte {
	var packet []byte
	for _, value := range row {
		if value == nil {
			packet = append(packet, nullValue)
			continue
		}
		packet = appendString(packet, *value)
	}
	return packet
}

// packets frames a result the way the client asked for in its capabilities.
func (r result) packets(capabilities uint32) [][]byte {
	if r.columns == nil {
		return [][]byte{okPacket(headerOK, r.affected)}
	}
	end := eofPacket()
	if capabilities&clientDeprecateEOF != 0 {
		end = okPacket(headerEOF, 0)
	}
	packets := [][]byte{appendInteger(nil, uint64(len(r.columns)))}
	for index, name := range r.columns {
		// A utf8mb4 column's length counts four bytes per character.
		width := 1
		for _, row := range r.rows {
			if row[index] != nil {
				width = max(width, len(*row[index]))
			}
		}
		packets = append(packets, columnDefinition(name, 4*width))
	}
	if capabilities&clientDeprecateEOF == 0 {
		packets = append(packets, end)
	}
	for _, row := range r.rows {
		packets = append(packets, encodeRow(row))
	}
	return append(packets, end)
}

// read returns the next packet's payload. It reads exactly one framed packet
// straight from the connection, so that a TLS client hello that follows an SSL
// request is left for the shared layer.
func (s *session) read() ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(s.conn, header[:]); err != nil {
		return nil, err
	}
	size := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	s.sequence = header[3] + 1
	if size > emulators.MaxMessageBytes {
		// A client reads the reply only after it has sent the whole packet, and
		// closing on unread data would reset the connection under the error.
		_, _ = io.CopyN(io.Discard, s.conn, int64(size))
		_ = s.send(errorPacket(errPacketTooLarge, stateCommunication, "Got a packet bigger than 'max_allowed_packet' bytes (%d > %d)", size, emulators.MaxMessageBytes))
		return nil, fmt.Errorf("mysql emulator %s: connection %d sent a %d-byte packet, over the %d-byte limit", s.runtime.Service, s.id, size, emulators.MaxMessageBytes)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(s.conn, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// send writes packets in one write, continuing the exchange's sequence.
func (s *session) send(payloads ...[]byte) error {
	var frame []byte
	for _, payload := range payloads {
		frame = append(frame, byte(len(payload)), byte(len(payload)>>8), byte(len(payload)>>16), s.sequence)
		frame = append(frame, payload...)
		s.sequence++
	}
	_, err := s.conn.Write(frame)
	return err
}

// fields reads the fields of one packet. Once a field is missing every later
// read returns nothing, and err names the first one that was.
type fields struct {
	rest []byte
	err  error
}

func (f *fields) take(field string, size int) []byte {
	if f.err == nil && size > len(f.rest) {
		f.err = fmt.Errorf("%s needs %d bytes and %d remain", field, size, len(f.rest))
	}
	if f.err != nil {
		return nil
	}
	taken := f.rest[:size]
	f.rest = f.rest[size:]
	return taken
}

// terminated reads a string that runs to its NUL or, as some clients end
// their last field, to the end of the packet.
func (f *fields) terminated(field string) string {
	end := bytes.IndexByte(f.rest, 0)
	if end < 0 {
		return string(f.take(field, len(f.rest)))
	}
	value := f.take(field, end)
	f.take(field, 1)
	return string(value)
}

// length reads a length-encoded integer that counts bytes of this packet.
func (f *fields) length(field string) int {
	first := f.take(field, 1)
	if first == nil {
		return 0
	}
	size := 8
	switch first[0] {
	case 0xfc:
		size = 2
	case 0xfd:
		size = 3
	case 0xfe:
	default:
		return int(first[0])
	}
	var wide [8]byte
	copy(wide[:], f.take(field, size))
	if value := binary.LittleEndian.Uint64(wide[:]); value <= uint64(len(f.rest)) {
		return int(value)
	}
	// More than the packet holds: the field that follows reports it.
	return len(f.rest) + 1
}
