package tlsprofile

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var classicalExchanges = []string{"x25519", "secp256r1", "secp384r1", "secp521r1"}

type captured struct {
	record Record
	hello  []byte
}

type harness struct {
	t        *testing.T
	layer    *Layer
	material *Material
	mu       sync.Mutex
	levels   map[string]Level
	sources  map[string]string
	records  []captured
	fail     error
}

func newHarness(t *testing.T, algorithms ...string) *harness {
	t.Helper()
	material, err := EphemeralMaterial(algorithms...)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, material: material, levels: map[string]Level{}, sources: map[string]string{}}
	h.layer = &Layer{Material: material, Timeout: 700 * time.Millisecond,
		Level: func(iface string) (Level, string) {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.levels[iface], h.sources[iface]
		},
		Record: func(_ context.Context, record Record, hello []byte) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.fail != nil {
				return h.fail
			}
			h.records = append(h.records, captured{record: record, hello: bytes.Clone(hello)})
			return nil
		}}
	return h
}

func (h *harness) set(iface string, level Level, source string) {
	h.t.Helper()
	if err := level.Validate(h.material.Algorithms()); err != nil {
		h.t.Fatal(err)
	}
	resolved, err := level.Resolved()
	if err != nil {
		h.t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.levels[iface], h.sources[iface] = resolved, source
}

// serve starts a TLS-first listener for one interface that echoes one line.
func (h *harness) serve(iface string) string {
	h.t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	wrapped := h.layer.Listen(inner, Target{Interface: iface, Protocol: "tls", Start: StartDirect})
	h.t.Cleanup(func() { wrapped.Close() })
	go func() {
		for {
			connection, err := wrapped.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, _ = io.Copy(connection, connection)
			}()
		}
	}()
	return inner.Addr().String()
}

// wait returns the next record, which the server side stores asynchronously.
func (h *harness) wait(count int) []captured {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		if len(h.records) >= count {
			result := slices.Clone(h.records)
			h.mu.Unlock()
			return result
		}
		h.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	h.t.Fatalf("expected %d handshake records, have %d", count, len(h.records))
	return nil
}

func (h *harness) roots() *x509.CertPool { return h.material.applicationRoots }

func (h *harness) client(configuration *tls.Config) *tls.Config {
	if configuration.RootCAs == nil {
		configuration.RootCAs = h.roots()
	}
	configuration.ServerName = EphemeralHostname
	return configuration
}

func dialEcho(address string, configuration *tls.Config) error {
	connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, configuration)
	if err != nil {
		return err
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := connection.Write([]byte("ping")); err != nil {
		return err
	}
	reply := make([]byte, 4)
	_, err = io.ReadFull(connection, reply)
	return err
}

var (
	levelPQ        = Level{ID: "pq", MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: []string{"X25519MLKEM768"}, Certificate: "ml-dsa-65"}
	levelClassical = Level{ID: "classical-tls13", MinVersion: "TLS1.3", MaxVersion: "TLS1.3", KeyExchanges: classicalExchanges, Certificate: "ecdsa-p256"}
	levelTLS12     = Level{ID: "tls12", MinVersion: "TLS1.2", MaxVersion: "TLS1.2", KeyExchanges: classicalExchanges, Certificate: "ecdsa-p256"}
)

func TestServerCompletedRecord(t *testing.T) {
	h := newHarness(t, "ml-dsa-65", "ecdsa-p256")
	h.set("orders", levelPQ, "switch-1")
	address := h.serve("orders")
	if err := dialEcho(address, h.client(&tls.Config{NextProtos: []string{"x-test"}})); err != nil {
		t.Fatal(err)
	}
	got := h.wait(1)[0]
	record := got.record
	if record.RecordVersion != 1 || record.Role != RoleServer || record.Interface != "orders" || record.Protocol != "tls" || record.EncryptionStart != StartDirect {
		t.Fatalf("unexpected identity fields: %+v", record)
	}
	if record.Level != "pq" || record.LevelSource != "switch-1" || record.Outcome != OutcomeCompleted || record.Failure != nil {
		t.Fatalf("unexpected outcome: %+v", record)
	}
	if record.Negotiated == nil || record.Negotiated.Version != "TLS1.3" || record.Negotiated.KeyExchange != "X25519MLKEM768" || !strings.HasPrefix(record.Negotiated.CipherSuite, "TLS_") {
		t.Fatalf("unexpected negotiated parameters: %+v", record.Negotiated)
	}
	if record.PresentedByInterceptor != "ml-dsa-65" || record.PresentedByApplication != nil {
		t.Fatalf("unexpected certificates: %+v", record)
	}
	offered := record.Offered
	if offered == nil || offered.ServerName != EphemeralHostname || !slices.Contains(offered.Versions, "TLS1.3") || !slices.Contains(offered.KeyExchanges, "X25519MLKEM768") ||
		!slices.Contains(offered.KeyExchanges, "x25519") || len(offered.KeyShares) == 0 || len(offered.SignatureSchemes) == 0 || len(offered.CipherSuites) == 0 || !slices.Equal(offered.ALPN, []string{"x-test"}) {
		t.Fatalf("offered parameters are incomplete: %+v", offered)
	}
	for _, share := range offered.KeyShares {
		if !slices.Contains(offered.KeyExchanges, share) {
			t.Fatalf("key share %s was not among the offered key exchanges %v", share, offered.KeyExchanges)
		}
	}
	// The retained hello is the exact first flight and parses to the same offer.
	if len(got.hello) == 0 || got.hello[0] != recordTypeHandshake {
		t.Fatalf("client hello was not retained: %x", got.hello)
	}
	_, message, err := readClientHello(bytes.NewReader(got.hello))
	if err != nil {
		t.Fatal(err)
	}
	reparsed, err := parseClientHello(message)
	if err != nil || reparsed.serverName != EphemeralHostname {
		t.Fatalf("retained hello does not parse: %v %+v", err, reparsed)
	}
	if record.ConnectionID == "" {
		t.Fatal("connection ID is missing")
	}
}

func TestServerFailureCategories(t *testing.T) {
	h := newHarness(t, "ml-dsa-65", "ecdsa-p256")
	address := h.serve("orders")

	// negotiation: the application offers no key exchange the level permits.
	h.set("orders", levelPQ, "")
	err := dialEcho(address, h.client(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}))
	if err == nil {
		t.Fatal("a classical-only client completed a post-quantum-only level")
	}
	record := h.wait(1)[0].record
	if record.Outcome != OutcomeFailed || record.Failure.Category != CategoryNegotiation || record.Failure.Origin != OriginLocal || record.Failure.Detail == "" {
		t.Fatalf("unexpected negotiation failure: %+v", record.Failure)
	}
	if record.Failure.Alert == nil || record.Failure.Alert.Code != alertHandshakeFailure || record.Failure.Alert.Description == "" {
		t.Fatalf("the engine's alert was not identified: %+v", record.Failure.Alert)
	}
	if record.Offered == nil || slices.Contains(record.Offered.KeyExchanges, "X25519MLKEM768") {
		t.Fatalf("offer was not recorded for a failed handshake: %+v", record.Offered)
	}

	// negotiation by version.
	h.set("orders", levelTLS12, "")
	if err := dialEcho(address, h.client(&tls.Config{MinVersion: tls.VersionTLS13})); err == nil {
		t.Fatal("a TLS 1.3-only client completed a TLS 1.2-only level")
	}
	record = h.wait(2)[1].record
	if record.Failure == nil || record.Failure.Category != CategoryNegotiation {
		t.Fatalf("unexpected version failure: %+v", record.Failure)
	}

	// certificate: the application rejects the chain Interceptor presents.
	h.set("orders", levelClassical, "")
	if err := dialEcho(address, h.client(&tls.Config{RootCAs: x509.NewCertPool()})); err == nil {
		t.Fatal("a client that trusts nothing completed the handshake")
	}
	record = h.wait(3)[2].record
	if record.Failure == nil || record.Failure.Category != CategoryCertificate || record.Failure.Origin != OriginRemote || record.Failure.Alert == nil {
		t.Fatalf("unexpected certificate failure: %+v", record.Failure)
	}
	if record.PresentedByInterceptor != "ecdsa-p256" {
		t.Fatalf("presented certificate was not recorded: %+v", record)
	}

	// aborted: the application sends its hello and disconnects.
	raw, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	local, remote := net.Pipe()
	go func() { _ = tls.Client(remote, &tls.Config{ServerName: EphemeralHostname}).Handshake() }()
	hello, _, err := readClientHello(local)
	local.Close()
	remote.Close()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = raw.Write(hello)
	raw.Close()
	record = h.wait(4)[3].record
	if record.Failure == nil || record.Failure.Category != CategoryAborted || record.Failure.Origin != OriginRemote || record.Failure.Alert != nil {
		t.Fatalf("unexpected aborted failure: %+v", record.Failure)
	}

	// timeout: the application connects and never completes its hello.
	raw, err = net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = raw.Write(hello[:20])
	record = h.wait(5)[4].record
	if record.Failure == nil || record.Failure.Category != CategoryTimeout {
		t.Fatalf("unexpected timeout failure: %+v", record.Failure)
	}

	// Records keep the order of the attempts.
	seen := map[string]bool{}
	for _, entry := range h.wait(5) {
		if seen[entry.record.ConnectionID] {
			t.Fatalf("connection ID %s repeats", entry.record.ConnectionID)
		}
		seen[entry.record.ConnectionID] = true
	}
}

func TestServerRefuseAndPlaintextRejected(t *testing.T) {
	h := newHarness(t, "ecdsa-p256")
	address := h.serve("orders")
	h.set("orders", Level{ID: "unavailable", Behavior: BehaviorRefuse}, "switch-9")
	err := dialEcho(address, h.client(&tls.Config{}))
	if code, ok := remoteAlert(err); !ok || code != alertHandshakeFailure {
		t.Fatalf("refuse did not send a handshake_failure alert: %v", err)
	}
	got := h.wait(1)[0]
	if got.record.Outcome != OutcomeRefusedByLevel || got.record.Level != "unavailable" || got.record.LevelSource != "switch-9" || got.record.Failure != nil || got.record.Negotiated != nil {
		t.Fatalf("unexpected refuse record: %+v", got.record)
	}
	if got.record.Offered == nil || len(got.record.Offered.KeyExchanges) == 0 || len(got.hello) == 0 {
		t.Fatal("a refused handshake must still record and retain the client hello")
	}

	h.set("orders", levelClassical, "")
	raw, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = raw.Write([]byte("GET / HTTP/1.1\r\nHost: example\r\n\r\n"))
	record := h.wait(2)[1].record
	if record.Outcome != OutcomePlaintextRejected || record.Offered != nil || record.Failure != nil {
		t.Fatalf("non-TLS bytes on a TLS-first listener: %+v", record)
	}
}

func TestServerClientAuthentication(t *testing.T) {
	h := newHarness(t, "ecdsa-p256", "ml-dsa-65")
	address := h.serve("orders")
	caller := h.material.chains["ml-dsa-65"].caller
	stranger, err := EphemeralMaterial("ed25519")
	if err != nil {
		t.Fatal(err)
	}

	require := levelClassical
	require.ID, require.ClientAuth = "mutual", ClientAuthRequire
	h.set("orders", require, "")
	if err := dialEcho(address, h.client(&tls.Config{Certificates: []tls.Certificate{caller}})); err != nil {
		t.Fatalf("a verifiable client certificate was refused: %v", err)
	}
	record := h.wait(1)[0].record
	chain := record.PresentedByApplication
	if record.Outcome != OutcomeCompleted || chain == nil || !chain.Verified || len(chain.Certificates) != 1 {
		t.Fatalf("unexpected mutual TLS record: %+v", record)
	}
	if got := chain.Certificates[0]; got.PublicKeyAlgorithm != "ml-dsa-65" || !strings.Contains(got.Subject, CallerCommonName) || len(got.SHA256) != 64 || got.SignatureAlgorithm == "" {
		t.Fatalf("unexpected presented certificate: %+v", got)
	}

	// require with no certificate fails with category certificate.
	if err := dialEcho(address, h.client(&tls.Config{})); err == nil {
		t.Fatal("require accepted a client without a certificate")
	}
	record = h.wait(2)[1].record
	if record.Outcome != OutcomeFailed || record.Failure.Category != CategoryCertificate || record.PresentedByApplication != nil {
		t.Fatalf("unexpected missing-certificate record: %+v %+v", record, record.Failure)
	}

	// require with an unverifiable certificate fails and still records the chain.
	if err := dialEcho(address, h.client(&tls.Config{Certificates: []tls.Certificate{stranger.chains["ed25519"].caller}})); err == nil {
		t.Fatal("require accepted an unverifiable certificate")
	}
	record = h.wait(3)[2].record
	if record.Outcome != OutcomeFailed || record.Failure.Category != CategoryCertificate || record.PresentedByApplication == nil || record.PresentedByApplication.Verified {
		t.Fatalf("unexpected unverifiable-certificate record: %+v %+v", record, record.Failure)
	}

	// request records what was presented and continues.
	request := levelClassical
	request.ID, request.ClientAuth = "optional", ClientAuthRequest
	h.set("orders", request, "")
	if err := dialEcho(address, h.client(&tls.Config{Certificates: []tls.Certificate{stranger.chains["ed25519"].caller}})); err != nil {
		t.Fatalf("request must continue with an unverifiable certificate: %v", err)
	}
	record = h.wait(4)[3].record
	if record.Outcome != OutcomeCompleted || record.PresentedByApplication == nil || record.PresentedByApplication.Verified {
		t.Fatalf("unexpected request record: %+v", record)
	}
	if err := dialEcho(address, h.client(&tls.Config{})); err != nil {
		t.Fatalf("request must continue without a certificate: %v", err)
	}
	if record = h.wait(5)[4].record; record.Outcome != OutcomeCompleted || record.PresentedByApplication != nil {
		t.Fatalf("unexpected request record without a certificate: %+v", record)
	}
}

// TestLevelIsAppliedExactly shows, field by field, that a handshake needing
// something the level omits fails and one needing only what it lists completes.
func TestLevelIsAppliedExactly(t *testing.T) {
	h := newHarness(t, "ecdsa-p256", "rsa-2048")
	address := h.serve("orders")
	exact := Level{ID: "exact", MinVersion: "TLS1.2", MaxVersion: "TLS1.2", KeyExchanges: []string{"secp384r1"},
		CipherSuites: []string{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"}, Certificate: "ecdsa-p256"}
	h.set("orders", exact, "")
	match := func() *tls.Config {
		return h.client(&tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP384}, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}})
	}
	if err := dialEcho(address, match()); err != nil {
		t.Fatalf("a client that needs only what the level lists failed: %v", err)
	}
	record := h.wait(1)[0].record
	if n := record.Negotiated; n == nil || n.Version != "TLS1.2" || n.KeyExchange != "secp384r1" || n.CipherSuite != "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" {
		t.Fatalf("unexpected negotiated parameters: %+v", n)
	}
	differ := map[string]func(*tls.Config){
		"version":      func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS13, tls.VersionTLS13 },
		"key exchange": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} },
		"cipher suite": func(c *tls.Config) { c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256} },
	}
	count := 1
	for name, change := range differ {
		configuration := match()
		change(configuration)
		if err := dialEcho(address, configuration); err == nil {
			t.Errorf("a client needing a different %s completed the handshake", name)
		}
		count++
		if got := h.wait(count)[count-1].record; got.Outcome != OutcomeFailed || got.Failure.Category != CategoryNegotiation {
			t.Errorf("different %s: %+v %+v", name, got, got.Failure)
		}
	}
	// The certificate is exactly the one named: a client that can only verify
	// RSA signatures cannot use the level's ECDSA chain.
	static := Level{ID: "static-rsa", MinVersion: "TLS1.2", MaxVersion: "TLS1.2", CipherSuites: []string{"TLS_RSA_WITH_AES_128_GCM_SHA256"}, Certificate: "rsa-2048"}
	h.set("orders", static, "")
	if err := dialEcho(address, h.client(&tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}})); err != nil {
		t.Fatalf("static RSA level: %v", err)
	}
	count++
	if n := h.wait(count)[count-1].record.Negotiated; n == nil || n.KeyExchange != KeyExchangeRSA {
		t.Fatalf("static RSA key transport was not recorded as rsa: %+v", n)
	}
}

func TestEvidenceFailureClosesTheConnection(t *testing.T) {
	h := newHarness(t, "ecdsa-p256")
	address := h.serve("orders")
	h.set("orders", levelClassical, "")
	h.mu.Lock()
	h.fail = errors.New("event log is full")
	h.mu.Unlock()
	if err := dialEcho(address, h.client(&tls.Config{})); err == nil {
		t.Fatal("a connection was served although its record could not be stored")
	}
	if open := h.layer.OpenConnections("orders"); open != 0 {
		t.Fatalf("%d connections remain open", open)
	}
}

func TestSwitchClosesOnlyItsOwnInterface(t *testing.T) {
	h := newHarness(t, "ecdsa-p256")
	h.set("orders", levelClassical, "")
	h.set("billing", levelClassical, "")
	orders, billing := h.serve("orders"), h.serve("billing")
	open := func(address string) *tls.Conn {
		connection, err := tls.Dial("tcp", address, h.client(&tls.Config{}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { connection.Close() })
		return connection
	}
	first, second := open(orders), open(billing)
	h.wait(2)
	if h.layer.OpenConnections("orders") != 1 || h.layer.OpenConnections("billing") != 1 {
		t.Fatal("open connections are not tracked per interface")
	}
	if closed := h.layer.Switch("orders", func() {}); closed != 1 {
		t.Fatalf("closed %d connections of the switched interface", closed)
	}
	_ = first.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := first.Read(make([]byte, 1)); err == nil {
		t.Fatal("the switched interface's connection is still open")
	}
	_ = second.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := second.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(second, make([]byte, 4)); err != nil {
		t.Fatalf("another interface's connection was closed: %v", err)
	}
	if closed := h.layer.Switch("orders", func() {}); closed != 0 {
		t.Fatalf("a second close found %d connections", closed)
	}
}

func TestResolveByServerName(t *testing.T) {
	h := newHarness(t, "ecdsa-p256", "ml-dsa-65")
	h.set("orders", levelPQ, "a")
	h.set("billing", levelTLS12, "b")
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string]string{"orders.test": "orders", "billing.test": "billing"}
	wrapped := h.layer.Listen(inner, Target{Protocol: "https", Start: StartDirect, Resolve: func(name string) (string, string, bool) {
		return owners[name], "", name == "seam.test"
	}})
	defer wrapped.Close()
	go func() {
		for {
			connection, err := wrapped.Accept()
			if err != nil {
				return
			}
			connection.Close()
		}
	}()
	dial := func(name string) {
		// The ephemeral certificate does not cover these names; only the
		// handshake parameters matter here.
		connection, err := tls.Dial("tcp", inner.Addr().String(), &tls.Config{ServerName: name, InsecureSkipVerify: true})
		if err == nil {
			connection.Close()
		}
	}
	dial("orders.test")
	dial("billing.test")
	dial("unknown.test")
	records := h.wait(3)
	dial("seam.test")
	time.Sleep(100 * time.Millisecond)
	if got := len(h.wait(3)); got != 3 {
		t.Fatalf("a quiet server name produced a record: %d records", got)
	}
	byName := map[string]Record{}
	for _, entry := range records {
		byName[entry.record.Offered.ServerName] = entry.record
	}
	if got := byName["orders.test"]; got.Interface != "orders" || got.Level != "pq" || got.Negotiated.KeyExchange != "X25519MLKEM768" {
		t.Fatalf("orders: %+v", got)
	}
	if got := byName["billing.test"]; got.Interface != "billing" || got.Level != "tls12" || got.Negotiated.Version != "TLS1.2" {
		t.Fatalf("billing: %+v", got)
	}
	if got := byName["unknown.test"]; got.Interface != "" || got.Level != DefaultLevelID || got.Outcome != OutcomeCompleted {
		t.Fatalf("undeclared server name: %+v", got)
	}
}

// peer starts an ordinary engine server standing in for an application
// listener and returns its address.
func (h *harness) peer(configuration *tls.Config, behave func(*tls.Conn)) string {
	h.t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { inner.Close() })
	go func() {
		for {
			raw, err := inner.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				connection := tls.Server(raw, configuration)
				_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
				if connection.Handshake() != nil {
					return
				}
				if behave != nil {
					behave(connection)
					return
				}
				_, _ = io.Copy(io.Discard, connection)
			}()
		}
	}()
	return inner.Addr().String()
}

func (h *harness) dial(address string, level Level, source string) (*ClientConn, Record, error) {
	h.t.Helper()
	if err := level.Validate(h.material.Algorithms()); err != nil {
		h.t.Fatal(err)
	}
	resolved, err := level.Resolved()
	if err != nil {
		h.t.Fatal(err)
	}
	return h.layer.Dial(context.Background(), DialRequest{Interface: "interface", Address: address, ServerName: EphemeralHostname, Protocol: "https", ALPN: []string{"http/1.1"}, Level: resolved, LevelSource: source})
}

func TestClientRecords(t *testing.T) {
	h := newHarness(t, "ecdsa-p256", "ml-dsa-65")
	server := h.material.chains["ecdsa-p256"].server
	classicalOnly := &tls.Config{Certificates: []tls.Certificate{server}, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, NextProtos: []string{"http/1.1"}}
	address := h.peer(classicalOnly, nil)

	inbound := levelClassical
	inbound.Certificate = ""
	connection, record, err := h.dial(address, inbound, "op-1")
	if err != nil {
		t.Fatal(err)
	}
	record = connection.Settle(0)
	connection.Close()
	if record.Role != RoleClient || record.Interface != "interface" || record.Level != "classical-tls13" || record.LevelSource != "op-1" || record.Outcome != OutcomeCompleted || record.Offered != nil {
		t.Fatalf("unexpected client record: %+v", record)
	}
	if n := record.Negotiated; n == nil || n.Version != "TLS1.3" || n.ALPN != "http/1.1" || !slices.Contains(classicalExchanges, n.KeyExchange) {
		t.Fatalf("unexpected negotiated parameters: %+v", n)
	}
	if chain := record.PresentedByApplication; chain == nil || !chain.Verified || chain.Certificates[0].PublicKeyAlgorithm != "ecdsa-p256" || record.PresentedByInterceptor != "" {
		t.Fatalf("unexpected certificates: %+v", record)
	}

	// negotiation: an alert in direct response to the client hello.
	offer := levelPQ
	offer.Certificate = ""
	_, record, err = h.dial(address, offer, "")
	if err == nil {
		t.Fatal("a classical-only listener completed a post-quantum-only offer")
	}
	if record.Outcome != OutcomeFailed || record.Failure.Category != CategoryNegotiation || record.Failure.Origin != OriginRemote || record.Failure.Alert == nil || record.Failure.Detail != err.Error() {
		t.Fatalf("unexpected negotiation failure: %+v", record.Failure)
	}

	// certificate: the listener presents a chain that does not verify.
	stranger, err := EphemeralMaterial("ed25519")
	if err != nil {
		t.Fatal(err)
	}
	untrusted := h.peer(&tls.Config{Certificates: []tls.Certificate{stranger.chains["ed25519"].server}}, nil)
	_, record, err = h.dial(untrusted, inbound, "")
	if err == nil {
		t.Fatal("an unverifiable application certificate was accepted")
	}
	if record.Failure.Category != CategoryCertificate || record.Failure.Origin != OriginLocal || record.PresentedByApplication == nil || record.PresentedByApplication.Verified {
		t.Fatalf("unexpected certificate failure: %+v %+v", record.Failure, record.PresentedByApplication)
	}

	// aborted and timeout.
	closing, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closing.Close()
	hold := make(chan struct{})
	defer close(hold)
	var mode sync.Mutex
	abort := true
	go func() {
		for {
			raw, err := closing.Accept()
			if err != nil {
				return
			}
			mode.Lock()
			closeNow := abort
			mode.Unlock()
			if closeNow {
				raw.Close()
				continue
			}
			go func() { <-hold; raw.Close() }()
		}
	}()
	if _, record, _ = h.dial(closing.Addr().String(), inbound, ""); record.Failure == nil || record.Failure.Category != CategoryAborted {
		t.Fatalf("unexpected aborted failure: %+v", record.Failure)
	}
	mode.Lock()
	abort = false
	mode.Unlock()
	if _, record, _ = h.dial(closing.Addr().String(), inbound, ""); record.Failure == nil || record.Failure.Category != CategoryTimeout {
		t.Fatalf("unexpected timeout failure: %+v", record.Failure)
	}
}

// TestClientCertificateRejectionAfterHandshake covers TLS 1.3, where a server
// rejects a client certificate only after the client's handshake has finished.
func TestClientCertificateRejectionAfterHandshake(t *testing.T) {
	h := newHarness(t, "ecdsa-p256", "ml-dsa-65")
	server := h.material.chains["ecdsa-p256"].server
	// The listener requires a client certificate and trusts no issuer.
	rejecting := &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: x509.NewCertPool()}
	address := h.peer(rejecting, nil)
	level := levelClassical
	level.Certificate = "ml-dsa-65"

	// As a probe: no application data is sent, so the layer waits for the alert.
	connection, first, err := h.dial(address, level, "probe-1")
	if err != nil {
		t.Fatalf("the client side of a TLS 1.3 handshake finishes before the rejection: %v", err)
	}
	if first.Outcome != OutcomeCompleted {
		t.Fatalf("unexpected provisional record: %+v", first)
	}
	record := connection.Settle(LateAlertWait)
	connection.Close()
	if record.Outcome != OutcomeFailed || record.Negotiated != nil || record.Failure == nil || record.Failure.Category != CategoryCertificate || record.Failure.Origin != OriginRemote || record.Failure.Alert == nil {
		t.Fatalf("a late certificate rejection was not recorded as this handshake's failure: %+v %+v", record, record.Failure)
	}
	if record.PresentedByInterceptor != "ml-dsa-65" {
		t.Fatalf("presented certificate missing: %+v", record)
	}

	// As an invocation: the rejection is seen by the first read.
	connection, _, err = h.dial(address, level, "turn-1")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = connection.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	_ = connection.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := connection.Read(make([]byte, 16)); err == nil {
		t.Fatal("the listener answered a request it should have rejected")
	}
	record = connection.Settle(0)
	connection.Close()
	if record.Outcome != OutcomeFailed || record.Failure == nil || record.Failure.Category != CategoryCertificate {
		t.Fatalf("invocation: %+v %+v", record, record.Failure)
	}

	// A listener that accepts the certificate leaves the record completed.
	accepting := &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: h.roots()}
	connection, _, err = h.dial(h.peer(accepting, func(c *tls.Conn) { _, _ = c.Write([]byte("ok")) }), level, "")
	if err != nil {
		t.Fatal(err)
	}
	record = connection.Settle(LateAlertWait)
	connection.Close()
	if record.Outcome != OutcomeCompleted || record.PresentedByInterceptor != "ml-dsa-65" {
		t.Fatalf("accepted certificate: %+v %+v", record, record.Failure)
	}

	// The default level presents no client certificate.
	fallback, err := DefaultLevel("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	optional := &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequestClientCert}
	connection, record, err = h.layer.Dial(context.Background(), DialRequest{Interface: "interface", Address: h.peer(optional, nil), ServerName: EphemeralHostname, Protocol: "https", Level: fallback})
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	if record.PresentedByInterceptor != "" || record.Level != DefaultLevelID {
		t.Fatalf("the default level presented a client certificate: %+v", record)
	}
}

func TestRecordsCarryNoSecrets(t *testing.T) {
	h := newHarness(t, "ecdsa-p256")
	h.set("orders", levelClassical, "")
	address := h.serve("orders")
	const canary = "canary-secret-payload-7f3a"
	connection, err := tls.Dial("tcp", address, h.client(&tls.Config{}))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = connection.Write([]byte(canary))
	_, _ = io.ReadFull(connection, make([]byte, len(canary)))
	connection.Close()
	got := h.wait(1)[0]
	if bytes.Contains(got.hello, []byte(canary)) {
		t.Fatal("application payload reached the retained client hello")
	}
	if len(got.hello) > MaxHandshakeBytes {
		t.Fatalf("retained %d bytes before the handshake completed", len(got.hello))
	}
}

// pausedConn holds back everything the client writes after its first flight
// until it is released.
type pausedConn struct {
	net.Conn
	writes  int
	release chan struct{}
}

func (c *pausedConn) Write(data []byte) (int, error) {
	if c.writes++; c.writes > 1 {
		<-c.release
	}
	return c.Conn.Write(data)
}

// A connection that arrived before a switch must not finish its handshake after
// it, and what the switch did must not read as something the application did.
func TestSwitchClosesAConnectionThatIsStillHandshaking(t *testing.T) {
	h := newHarness(t, "ecdsa-p256")
	h.set("orders", levelTLS12, "")
	h.set("next", levelClassical, "")
	raw, err := net.Dial("tcp", h.serve("orders"))
	if err != nil {
		t.Fatal(err)
	}
	paused := &pausedConn{Conn: raw, release: make(chan struct{})}
	finished := make(chan error, 1)
	go func() {
		secured := tls.Client(paused, h.client(&tls.Config{}))
		if err := secured.Handshake(); err != nil {
			finished <- err
			return
		}
		_, err := secured.Read(make([]byte, 1))
		finished <- err
	}()
	for deadline := time.Now().Add(3 * time.Second); h.layer.OpenConnections("orders") == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a connection still handshaking is not tracked")
		}
	}
	closed := h.layer.Switch("orders", func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.levels["orders"], h.sources["orders"] = h.levels["next"], "switch-1"
	})
	close(paused.release)
	if closed != 1 {
		t.Fatalf("the switch closed %d connections", closed)
	}
	if err := <-finished; err == nil {
		t.Fatal("the connection continued at the level that was switched away from")
	}
	record := h.wait(1)[0].record
	if record.Level != "tls12" || record.LevelSource != "" || record.Outcome != OutcomeFailed || record.Failure.Category != CategoryOther || record.Failure.Origin != OriginLocal || !strings.Contains(record.Failure.Detail, "switched") {
		t.Fatalf("unexpected record: %+v %+v", record, record.Failure)
	}
	if err := dialEcho(h.serve("orders"), h.client(&tls.Config{})); err != nil {
		t.Fatal(err)
	}
	if next := h.wait(2)[1].record; next.Level != "classical-tls13" || next.LevelSource != "switch-1" || next.Outcome != OutcomeCompleted {
		t.Fatalf("the next connection did not use the new level: %+v", next)
	}
}

// Many handshakes against many switches: every connection that is still open
// afterwards was accepted at the last level.
func TestConcurrentHandshakesAndSwitches(t *testing.T) {
	h := newHarness(t, "ecdsa-p256")
	h.layer.Timeout = 5 * time.Second
	h.set("orders", levelTLS12, "")
	h.set("next", levelClassical, "")
	address := h.serve("orders")
	var wait sync.WaitGroup
	open := make(chan *tls.Conn, 200)
	for range 8 {
		wait.Go(func() {
			for range 25 {
				if connection, err := tls.Dial("tcp", address, h.client(&tls.Config{})); err == nil {
					open <- connection
				}
			}
		})
	}
	for range 40 {
		h.layer.Switch("orders", func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.levels["orders"], h.levels["next"] = h.levels["next"], h.levels["orders"]
		})
		time.Sleep(2 * time.Millisecond)
	}
	wait.Wait()
	close(open)
	last, _ := h.layer.Level("orders")
	want := uint16(tls.VersionTLS12)
	if last.ID == "classical-tls13" {
		want = tls.VersionTLS13
	}
	for connection := range open {
		_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
		_, err := connection.Write([]byte("ping"))
		if err == nil {
			_, err = io.ReadFull(connection, make([]byte, 4))
		}
		if version := connection.ConnectionState().Version; err == nil && version != want {
			t.Errorf("a connection at version %#x outlived the switch to %s", version, last.ID)
		}
		connection.Close()
	}
}

func TestPlaintextAndOverflowRecords(t *testing.T) {
	h := newHarness(t, "ecdsa-p256")
	h.set("directory", Level{ID: "no-encryption", Behavior: BehaviorWithhold}, "switch-1")
	for index, expected := range []struct{ outcome, start string }{{OutcomePlaintext, StartNone}, {OutcomePlaintextDeclined, StartUpgrade}, {OutcomePlaintextRejected, StartUpgrade}} {
		local, remote := net.Pipe()
		defer remote.Close()
		target := Target{Interface: "directory", Protocol: "ldap", Start: StartUpgrade, Admission: h.layer.Admit(t.Context(), "directory", local)}
		// What a connection was offered is fixed when it arrives.
		if target.Admission.Offers() {
			t.Fatal("a level that withholds encryption offered it")
		}
		if err := h.layer.Plaintext(target, expected.outcome); err != nil {
			t.Fatal(err)
		}
		record := h.wait(index + 1)[index].record
		if record.Outcome != expected.outcome || record.EncryptionStart != expected.start || record.Level != "no-encryption" || record.LevelSource != "switch-1" || record.Offered != nil || record.Failure != nil {
			t.Fatalf("unexpected record: %+v", record)
		}
		target.Admission.Release()
	}
	local, remote := net.Pipe()
	if err := h.layer.Overflow(t.Context(), local, Target{Interface: "directory", Protocol: "ldap", Start: StartUpgrade}, "64 connections are open"); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Read(make([]byte, 1)); err == nil {
		t.Fatal("a connection over the bound stayed open")
	}
	record := h.wait(4)[3].record
	if record.Outcome != OutcomeFailed || record.Failure.Category != CategoryOther || !strings.Contains(record.Failure.Detail, "64 connections are open") || h.layer.OpenConnections("directory") != 0 {
		t.Fatalf("unexpected record: %+v %+v", record, record.Failure)
	}
}

// The application's chain is kept when the handshake fails after it verified:
// before TLS 1.3 a server rejects a client certificate during the handshake.
func TestVerifiedChainIsRecordedWhenTheHandshakeFailsLater(t *testing.T) {
	h := newHarness(t, "ecdsa-p256")
	rejecting := &tls.Config{Certificates: []tls.Certificate{h.material.chains["ecdsa-p256"].server}, MaxVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: x509.NewCertPool()}
	_, record, err := h.dial(h.peer(rejecting, nil), levelTLS12, "")
	if err == nil {
		t.Fatal("the listener accepted a certificate it does not trust")
	}
	if record.Outcome != OutcomeFailed || record.Failure.Origin != OriginRemote || record.PresentedByInterceptor != "ecdsa-p256" || record.PresentedByApplication == nil || !record.PresentedByApplication.Verified {
		t.Fatalf("unexpected record: %+v %+v", record, record.Failure)
	}
}

// The applied form is part of the capability digest, so it must not follow the
// engine's processor-dependent order or the order a level was written in.
func TestResolvedLevelsAreSorted(t *testing.T) {
	fallback, err := DefaultLevel("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	declared, err := Level{ID: "wide", MinVersion: "TLS1.0", MaxVersion: "TLS1.2", KeyExchanges: []string{"x25519", "secp384r1", "secp256r1"}, Certificate: "ecdsa-p256"}.Resolved()
	if err != nil {
		t.Fatal(err)
	}
	for _, level := range []Level{fallback, declared} {
		if !slices.IsSorted(level.KeyExchanges) || !slices.IsSorted(level.CipherSuites) || len(level.CipherSuites) == 0 {
			t.Fatalf("level %s is not in sorted order: %v %v", level.ID, level.KeyExchanges, level.CipherSuites)
		}
	}
}
