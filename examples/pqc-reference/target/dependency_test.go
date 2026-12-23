package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// service is a local HTTPS server standing in for a dependency. It counts the
// handshakes it completes and can refuse a hello that offers the hybrid key
// exchange, as a server that cannot parse one would.
type service struct {
	*httptest.Server
	handshakes   atomic.Int64
	refuseHybrid atomic.Bool
}

// newService starts the server and points the named dependency at it by
// hostname, through the connect seam.
func newService(t *testing.T, id string, identity *tls.Certificate) *service {
	t.Helper()
	s := &service{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{"order_id":"o-1","status":"SHIPPED"}`))
	}))
	if identity == nil {
		s.Start()
	} else {
		s.TLS = &tls.Config{
			Certificates:     []tls.Certificate{*identity},
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				if s.refuseHybrid.Load() && slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768) {
					return nil, errors.New("the hybrid key exchange is refused")
				}
				return nil, nil
			},
			VerifyConnection: func(tls.ConnectionState) error {
				s.handshakes.Add(1)
				return nil
			},
		}
		s.StartTLS()
	}
	t.Cleanup(s.Close)
	actual := s.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(actual)
	named := net.JoinHostPort(testHostname, port)
	dial := connect
	connect = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == named {
			address = actual
		}
		return dial(ctx, network, address)
	}
	t.Cleanup(func() { connect = dial })
	t.Setenv("PQC_"+strings.ToUpper(id)+"_ADDRESS", named)
	return s
}

func checkOnce(t *testing.T, target *dependency) (int, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	_, attempts, err := target.check(ctx)
	return attempts, err
}

func TestCheckReusesAndReconnects(t *testing.T) {
	w := newWorld(t)
	s := newService(t, "api", &w.classical.server)
	target := dependencies(w.policy(t, "compatible"))["api"]
	for range 2 {
		if attempts, err := checkOnce(t, target); err != nil || attempts != 1 {
			t.Fatalf("check: attempts=%d, %v", attempts, err)
		}
	}
	if got := s.handshakes.Load(); got != 1 {
		t.Fatalf("two checks made %d handshakes, want one pooled connection", got)
	}
	// The server closes the pooled connection, as a level switch does.
	s.CloseClientConnections()
	if attempts, err := checkOnce(t, target); err != nil || attempts != 1 {
		t.Fatalf("check after the server closed the connection: attempts=%d, %v", attempts, err)
	}
	if got := s.handshakes.Load(); got != 2 {
		t.Fatalf("%d handshakes after reconnecting, want 2", got)
	}
	// A handshake that fails on the new connection is reported, not retried.
	s.CloseClientConnections()
	s.refuseHybrid.Store(true)
	attempts, err := checkOnce(t, target)
	if err == nil || attempts != 1 || !strings.Contains(err.Error(), "tls:") {
		t.Fatalf("check against a refusing server: attempts=%d, %v", attempts, err)
	}
}

func TestCheckFallsBack(t *testing.T) {
	w := newWorld(t)
	s := newService(t, "api", &w.classical.server)
	s.refuseHybrid.Store(true)
	target := dependencies(w.policy(t, "fallback"))["api"]
	// Every check starts from the policy again, so each falls back anew.
	for range 2 {
		if attempts, err := checkOnce(t, target); err != nil || attempts != 2 {
			t.Fatalf("check: attempts=%d, %v", attempts, err)
		}
	}
	if got := s.handshakes.Load(); got != 2 {
		t.Fatalf("%d classical handshakes completed, want 2", got)
	}
	// With nothing to fall back from, the pooled connection is hybrid.
	s.refuseHybrid.Store(false)
	for range 2 {
		if attempts, err := checkOnce(t, target); err != nil || attempts != 1 {
			t.Fatalf("check: attempts=%d, %v", attempts, err)
		}
	}
	if got := s.handshakes.Load(); got != 3 {
		t.Fatalf("%d handshakes completed, want 3", got)
	}
}

func TestCheckWithoutTLSIgnoresPolicy(t *testing.T) {
	w := newWorld(t)
	newService(t, "plain", nil)
	target := dependencies(w.policy(t, "enforced"))["plain"]
	if attempts, err := checkOnce(t, target); err != nil || attempts != 1 {
		t.Fatalf("check: attempts=%d, %v", attempts, err)
	}
}
