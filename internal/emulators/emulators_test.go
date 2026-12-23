package emulators_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

// upgradeKind is an upgrade-style protocol that never upgrades: it holds each
// connection open until the application or a level switch ends it.
var upgradeKind = emulators.Kind{
	Name:     "upgrade_test",
	Protocol: "upgrade-test",
	Start:    emulators.FixedStart(tlsprofile.StartUpgrade),
	Validate: func(emulators.Definition) ([]string, error) { return nil, nil },
	Stream: func(emulators.Definition, *emulators.Runtime) (emulators.ConnectionHandler, error) {
		return emulators.ConnectionHandlerFunc(func(_ context.Context, connection *emulators.Conn) error {
			_, err := io.Copy(io.Discard, connection)
			return err
		}), nil
	},
}

// What a connection was offered when it arrived stops being true at a level
// switch, so the switch closes it even before it has upgraded or logged in.
func TestLevelSwitchClosesConnectionsThatHaveNotUpgraded(t *testing.T) {
	harness := emulatortest.Start(t, upgradeKind, emulators.Definition{ID: "upgrade"})
	connection, err := net.Dial("tcp", harness.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	// The emulator holds the connection: nothing arrives and it stays open.
	_ = connection.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := connection.Read(make([]byte, 1)); err == nil || !err.(net.Error).Timeout() {
		t.Fatalf("the connection did not stay open before the switch: %v", err)
	}
	harness.SetLevel(emulatortest.LevelNoEncryption)
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := connection.Read(make([]byte, 1)); err == nil {
		t.Fatal("unexpected data after the switch")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("a level switch left a not-yet-upgraded connection open")
	}
}
