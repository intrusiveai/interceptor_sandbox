package tlsendpoint

import (
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

func dial(h *emulatortest.Harness, configure func(*tls.Config)) (*tls.Conn, error) {
	configuration := h.ClientTLS()
	if configure != nil {
		configure(configuration)
	}
	return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", h.Address, configuration)
}

func TestHandshakeOnlyAtEveryLevel(t *testing.T) {
	h := emulatortest.Start(t, Kind, emulators.Definition{Options: map[string]any{"alpn": []any{"example-protocol"}}})
	classicalOnly := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }
	attempts := 0
	for _, step := range []struct {
		level     string
		configure func(*tls.Config)
		outcome   string
		exchange  string
		category  string
	}{
		{emulatortest.LevelPQ, nil, tlsprofile.OutcomeCompleted, "X25519MLKEM768", ""},
		{emulatortest.LevelPQ, classicalOnly, tlsprofile.OutcomeFailed, "", tlsprofile.CategoryNegotiation},
		{emulatortest.LevelClassicalTLS3, classicalOnly, tlsprofile.OutcomeCompleted, "x25519", ""},
		{emulatortest.LevelTLS12, nil, tlsprofile.OutcomeCompleted, "x25519", ""},
		{emulatortest.LevelUnavailable, nil, tlsprofile.OutcomeRefusedByLevel, "", ""},
	} {
		h.SetLevel(step.level)
		connection, err := dial(h, func(c *tls.Config) {
			c.NextProtos = []string{"example-protocol"}
			if step.configure != nil {
				step.configure(c)
			}
		})
		if (err == nil) != (step.outcome == tlsprofile.OutcomeCompleted) {
			t.Fatalf("%s: unexpected dial result %v", step.level, err)
		}
		attempts++
		record := h.WaitRecords(attempts)[attempts-1]
		if record.Outcome != step.outcome || record.Level != step.level || record.Protocol != "tls" || record.EncryptionStart != tlsprofile.StartDirect {
			t.Fatalf("%s: unexpected record %+v", step.level, record)
		}
		if step.category != "" && (record.Failure == nil || record.Failure.Category != step.category) {
			t.Fatalf("%s: unexpected failure %+v", step.level, record.Failure)
		}
		if connection == nil {
			continue
		}
		if record.Negotiated.KeyExchange != step.exchange || record.Negotiated.ALPN != "example-protocol" {
			t.Fatalf("%s: unexpected negotiation %+v", step.level, record.Negotiated)
		}
		// The endpoint discards what it is sent, writes nothing and closes.
		if _, err := connection.Write([]byte("an application secret")); err != nil {
			t.Fatal(err)
		}
		_ = connection.CloseWrite()
		if received, _ := io.ReadAll(connection); len(received) != 0 {
			t.Fatalf("the endpoint wrote %d bytes", len(received))
		}
		connection.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(h.Events()) < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	events := h.Events()
	if len(events) != 3 {
		t.Fatalf("expected one event per completed connection, got %d", len(events))
	}
	for _, event := range events {
		if event.Semantic["command"] != "connection" || event.Semantic["bytes_received"] != float64(len("an application secret")) || strings.Contains(event.Raw, "secret") {
			t.Fatalf("unexpected event %s", event.Raw)
		}
	}
}

func TestLevelSwitchClosesOpenConnections(t *testing.T) {
	h := emulatortest.Start(t, Kind, emulators.Definition{})
	connection, err := dial(h, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	h.WaitRecords(1)
	h.SetLevel(emulatortest.LevelPQ)
	_ = connection.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := connection.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("the open connection survived a level switch: %v", err)
	}
}

func TestOptionsAreValidated(t *testing.T) {
	for name, options := range map[string]map[string]any{
		"unknown option": {"mode": "x"},
		"empty protocol": {"alpn": []any{""}},
	} {
		if _, err := Kind.Validate(emulators.Definition{ID: "probe", Options: options}); err == nil || !strings.Contains(err.Error(), "service probe options") {
			t.Fatalf("%s: unexpected validation result %v", name, err)
		}
	}
}
