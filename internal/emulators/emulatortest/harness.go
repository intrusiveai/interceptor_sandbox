// Package emulatortest runs one protocol emulator against the shared TLS layer
// with throwaway certificates, the way the sandbox runs it, so that an
// emulator's tests exercise real handshakes, level switches and evidence.
package emulatortest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/recording"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

// Levels every harness offers, by ID. They mirror the reference environment's
// levels; "default" is interceptor-default.
const (
	LevelDefault       = tlsprofile.DefaultLevelID
	LevelPQ            = "pq"
	LevelPQClassical   = "pq-classical-cert"
	LevelClassicalPQ   = "classical-pq-cert"
	LevelClassicalTLS3 = "classical-tls13"
	LevelTLS12         = "tls12"
	LevelNoEncryption  = "no-encryption"
	LevelUnavailable   = "unavailable"
)

var classical = []string{"x25519", "secp256r1", "secp384r1", "secp521r1"}

// Harness is one running emulator.
type Harness struct {
	t *testing.T
	// Address is the emulator's listening address (its plaintext address for an
	// HTTP emulator) and ServerName the hostname its certificates cover.
	Address    string
	ServerName string
	// Roots trusts every certificate algorithm the harness presents.
	Roots   *x509.CertPool
	Runtime *emulators.Runtime
	// Handler is set for an emulator served on the shared HTTPS front door, and
	// TLSAddress is where the harness serves it over TLS.
	Handler    http.Handler
	TLSAddress string

	layer    *tlsprofile.Layer
	levels   map[string]tlsprofile.Level
	mu       sync.Mutex
	current  string
	records  []tlsprofile.Record
	activity sync.RWMutex
	recorder *recording.Writer
	events   string
}

func resolved(t *testing.T, level tlsprofile.Level) tlsprofile.Level {
	t.Helper()
	result, err := level.Resolved()
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// Start validates and runs an emulator. The definition needs only the fields
// the emulator reads; ID, Listen and Hostnames are filled in.
func Start(t *testing.T, kind emulators.Kind, definition emulators.Definition) *Harness {
	t.Helper()
	algorithms := []string{"ecdsa-p256", "ml-dsa-65"}
	material, err := tlsprofile.EphemeralMaterial(algorithms...)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	for _, algorithm := range algorithms {
		files, err := tlsprofile.EphemeralChain(algorithm)
		if err != nil {
			t.Fatal(err)
		}
		roots.AppendCertsFromPEM(files.Root)
	}
	fallback, err := tlsprofile.DefaultLevel("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	h := &Harness{t: t, ServerName: tlsprofile.EphemeralHostname, Roots: roots, current: LevelDefault, levels: map[string]tlsprofile.Level{LevelDefault: resolved(t, fallback)}}
	for _, level := range []tlsprofile.Level{
		{ID: LevelPQ, MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: []string{"X25519MLKEM768"}, Certificate: "ml-dsa-65"},
		{ID: LevelPQClassical, MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: []string{"X25519MLKEM768"}, Certificate: "ecdsa-p256"},
		{ID: LevelClassicalPQ, MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: classical, Certificate: "ml-dsa-65"},
		{ID: LevelClassicalTLS3, MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: classical, Certificate: "ecdsa-p256"},
		{ID: LevelTLS12, MinVersion: "TLS1.2", MaxVersion: "TLS1.2", KeyExchanges: classical, Certificate: "ecdsa-p256"},
		{ID: LevelNoEncryption, Behavior: tlsprofile.BehaviorWithhold},
		{ID: LevelUnavailable, Behavior: tlsprofile.BehaviorRefuse},
	} {
		if err := level.Validate(algorithms); err != nil {
			t.Fatal(err)
		}
		h.levels[level.ID] = resolved(t, level)
	}
	h.events = filepath.Join(t.TempDir(), "events.jsonl")
	if h.recorder, err = recording.Open(h.events, "emulator-test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.recorder.Close() })
	h.layer = &tlsprofile.Layer{Material: material,
		Level: func(string) (tlsprofile.Level, string) {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.levels[h.current], ""
		},
		Record: func(_ context.Context, record tlsprofile.Record, _ []byte) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.records = append(h.records, record)
			return nil
		},
	}
	if definition.ID == "" {
		definition.ID = "emulator"
	}
	definition.Kind, definition.Listen, definition.Hostnames = kind.Name, "127.0.0.1:0", []string{h.ServerName}
	if _, err := kind.Validate(definition); err != nil {
		t.Fatalf("definition did not validate: %v", err)
	}
	start, err := kind.Start(definition.Options)
	if err != nil {
		t.Fatal(err)
	}
	h.Runtime = &emulators.Runtime{Service: definition.ID, Protocol: kind.Protocol, Start: start, Layer: h.layer, Recorder: h.recorder, MaxBlobBytes: 1 << 20,
		Activity: func(ctx context.Context, run func(context.Context) error) error {
			h.activity.RLock()
			defer h.activity.RUnlock()
			return run(ctx)
		}}
	if kind.HTTP != nil {
		h.startHTTP(kind, definition)
		return h
	}
	handler, err := kind.Stream(definition, h.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	var alpn []string
	if kind.ALPN != nil {
		alpn = kind.ALPN(definition)
	}
	server, err := emulators.Listen(definition.Listen, h.Runtime, handler, alpn...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	h.Address = server.Addr().String()
	return h
}

// startHTTP serves an HTTP emulator the way the sandbox does: over HTTP/2 on a
// TLS listener owned by the shared layer, and without TLS on its own address.
func (h *Harness) startHTTP(kind emulators.Kind, definition emulators.Definition) {
	handler, err := kind.HTTP(definition, h.Runtime)
	if err != nil {
		h.t.Fatal(err)
	}
	h.Handler = handler
	serve := func(listener net.Listener) string {
		server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, Protocols: new(http.Protocols)}
		server.Protocols.SetHTTP1(true)
		server.Protocols.SetHTTP2(true)
		server.Protocols.SetUnencryptedHTTP2(true)
		go server.Serve(listener)
		h.t.Cleanup(func() { _ = server.Close() })
		return listener.Addr().String()
	}
	secure, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	h.TLSAddress = serve(h.layer.Listen(secure, h.Runtime.Target("h2", "http/1.1")))
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	h.Address = serve(plain)
}

// SetLevel switches the emulator's encryption level as the sandbox does: with
// no command in progress, and closing the emulator's open connections.
func (h *Harness) SetLevel(id string) {
	h.t.Helper()
	h.activity.Lock()
	defer h.activity.Unlock()
	if _, known := h.levels[id]; !known {
		h.t.Fatalf("unknown level %q", id)
	}
	h.layer.Switch(h.Runtime.Service, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.current = id
	})
}

// ClientTLS is a client configuration that trusts the harness and names it.
// Callers narrow it to model an application's policy.
func (h *Harness) ClientTLS() *tls.Config {
	return &tls.Config{RootCAs: h.Roots, ServerName: h.ServerName}
}

// Records returns the handshake records stored so far.
func (h *Harness) Records() []tlsprofile.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.records)
}

// WaitRecords waits until count handshake records exist and returns them. A
// client can finish its side of a handshake before the record is stored.
func (h *Harness) WaitRecords(count int) []tlsprofile.Record {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		records := h.Records()
		if len(records) >= count {
			if len(records) > count {
				h.t.Fatalf("expected %d handshake records, got %d: %+v", count, len(records), records)
			}
			return records
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("expected %d handshake records, got %d: %+v", count, len(records), records)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Event is one recorded service_request or coverage_gap.
type Event struct {
	Kind     string
	Semantic map[string]any
	// Raw is the stored event, for asserting that nothing secret was recorded.
	Raw string
}

// Events returns every event the emulator recorded, in order.
func (h *Harness) Events() []Event {
	h.t.Helper()
	if err := h.recorder.Flush(); err != nil {
		h.t.Fatal(err)
	}
	stored, err := recording.VerifyFile(h.events)
	if err != nil {
		h.t.Fatal(err)
	}
	var result []Event
	for _, event := range stored {
		if event.Kind != "service_request" && event.Kind != "coverage_gap" {
			continue
		}
		entry := Event{Kind: event.Kind, Raw: string(event.Semantic)}
		if err := json.Unmarshal(event.Semantic, &entry.Semantic); err != nil {
			h.t.Fatal(err)
		}
		result = append(result, entry)
	}
	return result
}

// Commands returns the command of every recorded event of one kind.
func (h *Harness) Commands(kind string) []string {
	var result []string
	for _, event := range h.Events() {
		if event.Kind == kind {
			command, _ := event.Semantic["command"].(string)
			result = append(result, command)
		}
	}
	return result
}
