// Package tlsendpoint emulates any protocol that starts with TLS and has no
// emulator of its own. It completes the handshake and nothing else, so it
// yields handshake records only: it cannot show whether the application still
// works over the connection.
package tlsendpoint

import (
	"context"
	"io"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	// After the handshake at most this much is read and discarded, for at most
	// this long, and nothing is written.
	maxDiscardBytes = 64 << 10
	discardTimeout  = 2 * time.Second
)

type options struct {
	ALPN []string `yaml:"alpn"`
}

func decode(definition emulators.Definition) (options, error) {
	var parsed options
	if err := definition.DecodeOptions(&parsed); err != nil {
		return options{}, err
	}
	for index, protocol := range parsed.ALPN {
		if protocol == "" || len(protocol) > 255 {
			return options{}, definition.OptionError("alpn", "entry %d must be between 1 and 255 bytes", index)
		}
	}
	return parsed, nil
}

// Kind is the tls_endpoint emulator.
var Kind = emulators.Kind{
	Name:     "tls_endpoint",
	Protocol: "tls",
	Start:    emulators.FixedStart(tlsprofile.StartDirect),
	Validate: func(definition emulators.Definition) ([]string, error) {
		_, err := decode(definition)
		return nil, err
	},
	ALPN: func(definition emulators.Definition) []string {
		parsed, _ := decode(definition)
		return parsed.ALPN
	},
	Stream: func(definition emulators.Definition, runtime *emulators.Runtime) (emulators.ConnectionHandler, error) {
		if _, err := decode(definition); err != nil {
			return nil, err
		}
		return emulators.ConnectionHandlerFunc(func(ctx context.Context, connection *emulators.Conn) error {
			connection.SetDeadline(time.Now().Add(discardTimeout))
			received, _ := io.Copy(io.Discard, io.LimitReader(connection, maxDiscardBytes))
			// The content is never kept, only how much arrived.
			return runtime.Command(ctx, "connection", map[string]any{"bytes_received": received}, nil)
		}), nil
	},
}
