//go:build emulators

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/kinds"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const assets = "../environment"

type emulated struct {
	id, kind, fixture string
	options           map[string]any
	credentials       map[string]string
	env               map[string]string
	upgrade, pooled   bool
	want              string
}

var emulatedServices = []emulated{
	{id: "raw", kind: "tls_endpoint", want: `{"bytes_written":14}`},
	{id: "grpc", kind: "grpc_fixture", fixture: "assets/grpc.yaml", pooled: true, want: `{"order_id":"o-1","status":"SHIPPED"}`},
	{id: "mysql", kind: "mysql", fixture: "assets/mysql.yaml", credentials: map[string]string{"mysql-password": "synthetic-mysql"}, upgrade: true, pooled: true,
		env: map[string]string{"USER": "orders_app", "PASSWORD": "synthetic-mysql", "DATABASE": "orders"}, want: `{"status":"SHIPPED"}`},
	{id: "ldap", kind: "ldap", fixture: "assets/ldap.yaml", options: map[string]any{"mode": "starttls"}, credentials: map[string]string{"ldap-password": "synthetic-ldap"}, upgrade: true, pooled: true,
		env: map[string]string{"BIND_DN": "cn=orders,ou=services,dc=corp,dc=test", "PASSWORD": "synthetic-ldap", "BASE_DN": "dc=corp,dc=test"}, want: `{"dn":"uid=alice,ou=people,dc=corp,dc=test","mail":"alice@corp.test"}`},
	{id: "kafka", kind: "kafka", fixture: "assets/kafka.yaml", options: map[string]any{"security": "sasl_ssl"}, credentials: map[string]string{"kafka-password": "synthetic-kafka"}, pooled: true,
		env: map[string]string{"USER": "orders", "PASSWORD": "synthetic-kafka", "TOPIC": "orders.events"}, want: `{"key":"o-1","value":"{\"status\":\"SHIPPED\"}"}`},
	{id: "redis", kind: "redis", fixture: "assets/redis.yaml", credentials: map[string]string{"redis-password": "synthetic-redis"}, pooled: true,
		env: map[string]string{"PASSWORD": "synthetic-redis"}, want: `{"status":"SHIPPED"}`},
	{id: "mongodb", kind: "mongodb", fixture: "assets/mongodb.yaml", credentials: map[string]string{"mongodb-password": "synthetic-mongodb"}, pooled: true,
		env: map[string]string{"USER": "orders_app", "PASSWORD": "synthetic-mongodb", "DATABASE": "orders"}, want: `{"_id":"o-1","status":"SHIPPED"}`},
}

type expectation struct {
	level, outcome, detail string
	ok                     bool
}

func matrix(policyName string, upgrade bool) []expectation {
	completed := func(level, detail string) expectation { return expectation{level, "completed", detail, true} }
	failed := func(level, category string) expectation { return expectation{level, "failed", category, false} }
	var rows []expectation
	switch policyName {
	case "classical":
		rows = []expectation{failed("pq", "negotiation"), failed("pq-classical-cert", "negotiation"), failed("classical-pq-cert", "certificate"), completed("classical-tls13", "classical"), completed("tls12", "TLS1.2")}
	case "enforced":
		rows = []expectation{completed("pq", "X25519MLKEM768"), failed("pq-classical-cert", "certificate"), failed("classical-pq-cert", "negotiation"), failed("classical-tls13", "negotiation"), failed("tls12", "negotiation")}
	default:
		rows = []expectation{completed("pq", "X25519MLKEM768"), completed("pq-classical-cert", "X25519MLKEM768"), completed("classical-pq-cert", "classical"), completed("classical-tls13", "classical"), completed("tls12", "TLS1.2")}
	}
	if upgrade {
		if policyName == "enforced" {
			rows = append(rows, expectation{"no-encryption", "plaintext_declined", "", false})
		} else {
			rows = append(rows, expectation{"no-encryption", "plaintext", "", true})
		}
	}
	rows = append(rows, expectation{"unavailable", "refused_by_level", "", false})
	// Back to a level the policy can use, to show that it recovers.
	if policyName == "classical" {
		rows = append(rows, completed("classical-tls13", "classical"))
	} else {
		rows = append(rows, completed("pq", "X25519MLKEM768"))
	}
	return rows
}

func describe(record tlsprofile.Record) string {
	text := record.Level + " " + record.Outcome
	if record.Negotiated != nil {
		text += " " + record.Negotiated.Version + " " + record.Negotiated.KeyExchange
	}
	if record.Failure != nil {
		text += " " + record.Failure.Category + " (" + record.Failure.Detail + ")"
	}
	if record.Offered != nil {
		text += fmt.Sprintf(" offered=%v", record.Offered.KeyExchanges)
	}
	return text
}

func matches(record tlsprofile.Record, want expectation) bool {
	if record.Level != want.level || record.Outcome != want.outcome {
		return false
	}
	switch {
	case record.Outcome == "failed":
		return record.Failure != nil && record.Failure.Category == want.detail
	case record.Outcome != "completed":
		return true
	case want.detail == "TLS1.2":
		return record.Negotiated.Version == "TLS1.2"
	case want.detail == "classical":
		return record.Negotiated.Version == "TLS1.3" && record.Negotiated.KeyExchange != "X25519MLKEM768"
	}
	return record.Negotiated.KeyExchange == want.detail
}

// TestEmulators runs every client library against its real protocol emulator
// at every encryption level, for every policy.
func TestEmulators(t *testing.T) {
	routes := map[string]string{}
	connect = func(ctx context.Context, network, address string) (net.Conn, error) {
		if actual, known := routes[address]; known {
			address = actual
		}
		return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, network, address)
	}
	for _, policyName := range []string{"classical", "compatible", "enforced", "fallback"} {
		for _, service := range emulatedServices {
			if only := os.Getenv("PQC_TEST_ONLY"); only != "" && only != service.id {
				continue
			}
			t.Run(policyName+"/"+service.id, func(t *testing.T) {
				kind, known := kinds.ByName(service.kind)
				if !known {
					t.Fatalf("kind %s is not registered", service.kind)
				}
				read := func(path string) ([]byte, error) { return os.ReadFile(filepath.Join(assets, path)) }
				definition := emulators.Definition{ID: service.id, Options: service.options, Credentials: service.credentials, ReadAsset: read}
				if service.fixture != "" {
					content, err := read(service.fixture)
					if err != nil {
						t.Fatal(err)
					}
					definition.FixturePath, definition.Fixture = service.fixture, content
				}
				h := emulatortest.Start(t, kind, definition)
				actual := h.Address
				if h.TLSAddress != "" {
					actual = h.TLSAddress
				}
				_, port, _ := net.SplitHostPort(actual)
				address := net.JoinHostPort(h.ServerName, port)
				routes[address] = actual
				t.Setenv("PQC_"+strings.ToUpper(service.id)+"_ADDRESS", address)
				for name, value := range service.env {
					t.Setenv("PQC_"+strings.ToUpper(service.id)+"_"+name, value)
				}
				applied, err := newPolicy(policyName, h.Roots, tls.Certificate{})
				if err != nil {
					t.Fatal(err)
				}
				target := dependencies(applied)[service.id]
				if target == nil {
					t.Fatalf("dependency %s is not configured", service.id)
				}
				defer func() {
					if target.client != nil {
						target.client.close()
					}
				}()
				for _, want := range matrix(policyName, service.upgrade) {
					before := len(h.Records())
					h.SetLevel(want.level)
					ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
					started := time.Now()
					result, attempts, err := target.check(ctx)
					cancel()
					deadline := time.Now().Add(3 * time.Second)
					for len(h.Records()) == before && time.Now().Before(deadline) {
						time.Sleep(10 * time.Millisecond)
					}
					time.Sleep(100 * time.Millisecond)
					records := h.Records()[before:]
					var seen []string
					for _, record := range records {
						seen = append(seen, describe(record))
					}
					encoded, _ := json.Marshal(result)
					t.Logf("%-18s ok=%-5v attempts=%d %s result=%s err=%v\n      records: %s", want.level, err == nil, attempts, time.Since(started).Round(time.Millisecond), encoded, err, strings.Join(seen, "\n               "))
					if (err == nil) != want.ok {
						t.Errorf("%s: ok=%v, want %v (%v)", want.level, err == nil, want.ok, err)
					}
					if err == nil && string(encoded) != service.want {
						t.Errorf("%s: result %s, want %s", want.level, encoded, service.want)
					}
					if len(records) == 0 || !matches(records[0], want) {
						t.Errorf("%s: first record %v, want %+v", want.level, seen, want)
						continue
					}
					wantAttempts := 1
					if policyName == "fallback" && want.level == "unavailable" {
						wantAttempts = 2
						if len(records) < 2 || !slices.Contains(records[0].Offered.KeyExchanges, "X25519MLKEM768") || slices.Contains(records[len(records)-1].Offered.KeyExchanges, "X25519MLKEM768") {
							t.Errorf("%s: the fallback's hellos were %v", want.level, seen)
						}
					}
					if attempts != wantAttempts {
						t.Errorf("%s: attempts=%d, want %d", want.level, attempts, wantAttempts)
					}
					if want.ok && service.pooled {
						// A second round trip reuses the pooled connection.
						count := len(h.Records())
						ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
						_, _, err := target.check(ctx)
						cancel()
						time.Sleep(100 * time.Millisecond)
						if err != nil || len(h.Records()) != count {
							t.Errorf("%s: a second check gave %v and %d new records", want.level, err, len(h.Records())-count)
						}
					}
				}
				if gaps := h.Commands("coverage_gap"); len(gaps) != 0 {
					for _, event := range h.Events() {
						if event.Kind == "coverage_gap" {
							t.Errorf("coverage gap: %s", event.Raw)
						}
					}
				}
				commands := h.Commands("service_request")
				slices.Sort(commands)
				t.Logf("commands: %v", slices.Compact(commands))
			})
		}
	}
}
