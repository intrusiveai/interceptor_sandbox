package redis

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
)

// maxLineBytes is the longest inline command or length line a Redis server
// accepts. It is also the size of a connection's read buffer.
const maxLineBytes = 64 << 10

// protocolError is a command a Redis server refuses to parse. The client is
// told why and the connection is closed.
type protocolError string

func (e protocolError) Error() string { return "Protocol error: " + string(e) }

// quotedInline refuses an inline command with quoted arguments. Client
// libraries never send one, so the quoting rules are outside coverage.
const quotedInline = protocolError("unbalanced quotes in request")

// readCommand reads one command in either form a server accepts: the array of
// bulk strings client libraries send, or one inline line. The whole command is
// bounded by emulators.MaxMessageBytes. An empty command has no arguments.
func readCommand(reader *bufio.Reader) ([][]byte, error) {
	first, err := reader.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] != '*' {
		line, err := readLine(reader, "too big inline request")
		if err != nil {
			return nil, err
		}
		if bytes.ContainsAny(line, `"'`) {
			return nil, quotedInline
		}
		// The line belongs to the read buffer, which the next read reuses.
		return bytes.Fields(bytes.Clone(line)), nil
	}
	line, err := readLine(reader, "too big mbulk count string")
	if err != nil {
		return nil, err
	}
	count, err := strconv.Atoi(string(line[1:]))
	if err != nil || count > emulators.MaxMessageBytes {
		return nil, protocolError("invalid multibulk length")
	}
	size := len(line) + 2
	var arguments [][]byte
	// A count of zero or less is an empty command.
	for range count {
		if line, err = readLine(reader, "too big bulk count string"); err != nil {
			return nil, err
		}
		if len(line) == 0 || line[0] != '$' {
			return nil, protocolError(fmt.Sprintf("expected '$', got '%s'", line[:min(len(line), 1)]))
		}
		length, err := strconv.Atoi(string(line[1:]))
		if err != nil || length < 0 || length > emulators.MaxMessageBytes {
			return nil, protocolError("invalid bulk length")
		}
		// Every argument counts toward the bound, so neither one large argument
		// nor very many small ones can exceed it.
		if size += len(line) + 2 + length + 2; size > emulators.MaxMessageBytes {
			return nil, protocolError("invalid bulk length")
		}
		argument := make([]byte, length+2)
		if _, err := io.ReadFull(reader, argument); err != nil {
			return nil, err
		}
		arguments = append(arguments, argument[:length])
	}
	return arguments, nil
}

// readLine returns the next line without its ending. The result is valid only
// until the next read.
func readLine(reader *bufio.Reader, tooLong protocolError) ([]byte, error) {
	line, err := reader.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		return nil, tooLong
	}
	if err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(line[:len(line)-1], []byte("\r")), nil
}

func (s *session) status(text string) { s.writer.WriteString("+" + text + "\r\n") }

// fail writes an error reply. An error is one line, so line breaks in echoed
// input become spaces, as a Redis server writes them.
func (s *session) fail(format string, arguments ...any) {
	text := strings.NewReplacer("\r", " ", "\n", " ").Replace(fmt.Sprintf(format, arguments...))
	s.writer.WriteString("-" + text + "\r\n")
}

func (s *session) integer(value int) { fmt.Fprintf(s.writer, ":%d\r\n", value) }

func (s *session) bulk(value []byte) { fmt.Fprintf(s.writer, "$%d\r\n%s\r\n", len(value), value) }

// null is the reply for a missing value, which each protocol version spells
// differently.
func (s *session) null() {
	if s.protocol == 3 {
		s.writer.WriteString("_\r\n")
		return
	}
	s.writer.WriteString("$-1\r\n")
}

func (s *session) list(items ...string) {
	fmt.Fprintf(s.writer, "*%d\r\n", len(items))
	for _, item := range items {
		s.bulk([]byte(item))
	}
}

// properties writes names and their values as a RESP3 map or, in RESP2, as the
// flat array that stands for one. A value is text, a number or a list.
func (s *session) properties(pairs ...any) {
	if s.protocol == 3 {
		fmt.Fprintf(s.writer, "%%%d\r\n", len(pairs)/2)
	} else {
		fmt.Fprintf(s.writer, "*%d\r\n", len(pairs))
	}
	for _, pair := range pairs {
		switch value := pair.(type) {
		case string:
			s.bulk([]byte(value))
		case int:
			s.integer(value)
		case []string:
			s.list(value...)
		}
	}
}
