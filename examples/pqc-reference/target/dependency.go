package main

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dialTimeout = 5 * time.Second
	// requestTimeout bounds one request of a client library that takes no
	// context.
	requestTimeout = 10 * time.Second
)

// link is how one client reaches its dependency: the TLS configuration its
// connections use and the dialer they all go through. It counts what happens
// on them, which is how a failed round trip is told apart: one that opened no
// connection met a pooled connection the server had closed, and one that
// opened a connection without completing a handshake did not get encryption.
type link struct {
	// config is nil for a dependency reached without TLS.
	config            *tls.Config
	requireEncryption bool
	dials, handshakes atomic.Int64
}

func newLink(config *tls.Config, requireEncryption bool) *link {
	l := &link{requireEncryption: requireEncryption}
	if config != nil {
		l.config = config.Clone()
		l.config.VerifyConnection = func(tls.ConnectionState) error {
			l.handshakes.Add(1)
			return nil
		}
	}
	return l
}

// tls returns the configuration for a connection to the named server.
func (l *link) tls(serverName string) *tls.Config {
	config := l.config.Clone()
	config.ServerName = serverName
	return config
}

// connect opens every outbound TCP connection. It is a variable only so that a
// test can direct a hostname to a local listener.
var connect = (&net.Dialer{Timeout: dialTimeout}).DialContext

// DialContext opens a TCP connection. It is the dialer of every client library.
func (l *link) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	l.dials.Add(1)
	return connect(ctx, network, address)
}

// dialTLS is DialContext followed by the handshake, for a client library whose TLS
// support is a dialer.
func (l *link) dialTLS(ctx context.Context, network, address string) (net.Conn, error) {
	connection, err := l.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	secured := tls.Client(connection, l.tls(hostOf(address)))
	if err := secured.HandshakeContext(ctx); err != nil {
		_ = connection.Close()
		return nil, err
	}
	return secured, nil
}

func hostOf(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}

// settings reads one dependency's PQC_<ID>_<NAME> environment variables.
type settings string

func (s settings) get(name string) string {
	return os.Getenv("PQC_" + strings.ToUpper(string(s)) + "_" + name)
}

// address is the dependency's host:port. A dependency without one is not
// configured.
func (s settings) address() string { return s.get("ADDRESS") }

// client is one dependency's client library and the connections it pools.
type client interface {
	// roundTrip performs one exchange with the dependency and returns its
	// result.
	roundTrip(ctx context.Context) (any, error)
	close()
}

// dependency is one outbound dependency and the client that stays connected
// to it between checks.
type dependency struct {
	settings settings
	// open builds the client library's client. It connects when first used.
	open func(settings, *link) (client, error)
	// config is the TLS configuration of the dependency's connections and
	// fallback the one tried after a failed handshake. Both are nil for a
	// dependency reached without TLS, and fallback wherever the policy has none.
	config, fallback  *tls.Config
	requireEncryption bool

	mu     sync.Mutex
	link   *link
	client client
}

// check performs one round trip and reports how many times it was attempted:
// once, or twice when the policy fell back to classical key exchange.
func (d *dependency) check(ctx context.Context) (any, int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	result, dialed, secured, err := d.attempt(ctx)
	if err != nil && !dialed {
		// The round trip met a connection the server had closed, as a level
		// switch does, and opened no other. That says nothing about
		// encryption, so it is tried once more on a new connection.
		result, dialed, secured, err = d.attempt(ctx)
	}
	if err == nil || d.fallback == nil || !dialed || secured {
		return result, 1, err
	}
	// No handshake completed. The fallback is used for this one round trip
	// only, so the next new connection starts from the policy again.
	retry, err := d.open(d.settings, newLink(d.fallback, d.requireEncryption))
	if err != nil {
		return nil, 2, err
	}
	defer retry.close()
	result, err = retry.roundTrip(ctx)
	return result, 2, err
}

// attempt performs a round trip on the pooled client, building it first when
// there is none, and reports whether a connection was opened and whether a
// handshake completed. A client whose round trip failed is closed, so that no
// reconnection of the library's own outlives the check.
func (d *dependency) attempt(ctx context.Context) (result any, dialed, secured bool, err error) {
	if d.client == nil {
		d.link = newLink(d.config, d.requireEncryption)
		if d.client, err = d.open(d.settings, d.link); err != nil {
			return nil, false, false, err
		}
	}
	dials, handshakes := d.link.dials.Load(), d.link.handshakes.Load()
	result, err = d.client.roundTrip(ctx)
	if err != nil {
		d.client.close()
		d.client = nil
	}
	return result, d.link.dials.Load() > dials, d.link.handshakes.Load() > handshakes, err
}
