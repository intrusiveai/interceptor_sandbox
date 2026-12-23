package mongodb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
)

const (
	headerBytes = 16

	opReply      = 1
	opQuery      = 2004
	opCompressed = 2012
	opMsg        = 2013

	flagChecksumPresent = 1 << 0
	flagMoreToCome      = 1 << 1
	// A client that sets exhaustAllowed only permits a streamed reply; the
	// emulator never sends one.
	flagExhaustAllowed = 1 << 16

	// replyAwaitCapable is set on every OP_REPLY a MongoDB server sends.
	replyAwaitCapable = 1 << 3
)

// request is one command as it arrived.
type request struct {
	id int32
	// legacy is true for a command that arrived as OP_QUERY and is answered with
	// OP_REPLY. Its database comes from the collection it was sent to and is
	// empty when that is not a database's command collection.
	legacy   bool
	database string
	command  document
}

// outside is a use of the wire protocol that the emulator does not speak and
// cannot answer in it: the gap is recorded and the connection closed.
type outside struct{ feature, reason string }

func (o *outside) Error() string { return o.feature + ": " + o.reason }

func readRequest(reader io.Reader) (*request, error) {
	var header [headerBytes]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	length := int(int32(binary.LittleEndian.Uint32(header[0:])))
	if length < headerBytes || length > emulators.MaxMessageBytes {
		return nil, fmt.Errorf("a message of %d bytes is outside the %d to %d bytes the emulator accepts", length, headerBytes, emulators.MaxMessageBytes)
	}
	payload := make([]byte, length-headerBytes)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	result := &request{id: int32(binary.LittleEndian.Uint32(header[4:]))}
	var err error
	switch opcode := int32(binary.LittleEndian.Uint32(header[12:])); opcode {
	case opMsg:
		result.command, err = parseMsg(payload)
	case opQuery:
		result.legacy = true
		result.database, result.command, err = parseQuery(payload)
	case opCompressed:
		err = &outside{"OP_COMPRESSED", "compression is never advertised"}
	default:
		err = &outside{fmt.Sprintf("opcode %d", opcode), "only OP_MSG and the legacy OP_QUERY hello are accepted"}
	}
	return result, err
}

// parseMsg returns the body of an OP_MSG with each document sequence added to
// it as an array field, which is how a server reads one.
func parseMsg(payload []byte) (document, error) {
	if len(payload) < 4 {
		return nil, errTruncated
	}
	flags := binary.LittleEndian.Uint32(payload)
	payload = payload[4:]
	if flags&flagMoreToCome != 0 {
		return nil, &outside{"OP_MSG", "the moreToCome flag (an unacknowledged or streamed command) is outside coverage"}
	}
	if unknown := flags &^ (flagChecksumPresent | flagExhaustAllowed); unknown != 0 {
		return nil, &outside{"OP_MSG", fmt.Sprintf("flag bits 0x%x are not known", unknown)}
	}
	if flags&flagChecksumPresent != 0 {
		// TLS already protects the message, so the checksum is not verified.
		if len(payload) < 4 {
			return nil, errTruncated
		}
		payload = payload[:len(payload)-4]
	}
	var body, sequences document
	for len(payload) > 0 {
		kind, section := payload[0], payload[1:]
		switch kind {
		case 0:
			raw, rest, err := splitDocument(section)
			if err != nil {
				return nil, err
			}
			if body != nil {
				return nil, errors.New("an OP_MSG holds more than one body section")
			}
			if body, err = decodeDocument(raw, 0); err != nil {
				return nil, err
			}
			payload = rest
		case 1:
			size := lengthPrefixed(section, -4)
			if size < 4 || size > len(section) {
				return nil, errTruncated
			}
			identifier, documents, found := cstring(section[4:size])
			if !found {
				return nil, errTruncated
			}
			items := []any{}
			for len(documents) > 0 {
				raw, rest, err := splitDocument(documents)
				if err != nil {
					return nil, err
				}
				item, err := decodeDocument(raw, 1)
				if err != nil {
					return nil, err
				}
				items, documents = append(items, item), rest
			}
			sequences, payload = append(sequences, element{identifier, items}), section[size:]
		default:
			return nil, fmt.Errorf("an OP_MSG holds a section of kind %d", kind)
		}
	}
	if len(body) == 0 {
		return nil, errors.New("an OP_MSG holds no command")
	}
	for _, sequence := range sequences {
		if _, repeated := body.get(sequence.key); repeated {
			return nil, fmt.Errorf("an OP_MSG holds %q in both its body and a document sequence", sequence.key)
		}
	}
	return append(body, sequences...), nil
}

// parseQuery returns the query of an OP_QUERY and the database whose command
// collection it was sent to.
func parseQuery(payload []byte) (string, document, error) {
	if len(payload) < 4 {
		return "", nil, errTruncated
	}
	collection, rest, found := cstring(payload[4:])
	if !found || len(rest) < 8 {
		return "", nil, errTruncated
	}
	// The flags, numberToSkip and numberToReturn are not used.
	raw, _, err := splitDocument(rest[8:])
	if err != nil {
		return "", nil, err
	}
	query, err := decodeDocument(raw, 0)
	database, isCommand := strings.CutSuffix(collection, ".$cmd")
	if !isCommand {
		database = ""
	}
	return database, query, err
}

// reply frames the answer to a request in the format the request arrived in.
func (r *request) reply(id int32, body document) []byte {
	prefix := 5 // OP_MSG: flag bits and the kind of its one section
	opcode := int32(opMsg)
	if r.legacy {
		prefix, opcode = 20, opReply
	}
	message := make([]byte, headerBytes+prefix, headerBytes+prefix+256)
	binary.LittleEndian.PutUint32(message[4:], uint32(id))
	binary.LittleEndian.PutUint32(message[8:], uint32(r.id))
	binary.LittleEndian.PutUint32(message[12:], uint32(opcode))
	if r.legacy {
		// The cursor ID and startingFrom stay zero; one document is returned.
		binary.LittleEndian.PutUint32(message[headerBytes:], replyAwaitCapable)
		binary.LittleEndian.PutUint32(message[headerBytes+16:], 1)
	}
	message = appendDocument(message, body)
	binary.LittleEndian.PutUint32(message, uint32(len(message)))
	return message
}
