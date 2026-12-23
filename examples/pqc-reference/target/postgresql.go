package main

import (
	"context"
	"net"
	"strconv"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// postgresClient reads one order's status through a pgx pool, which keeps the
// connection between queries.
type postgresClient struct{ pool *pgxpool.Pool }

func openPostgreSQL(s settings, l *link) (client, error) {
	host, portText, err := net.SplitHostPort(s.address())
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	config, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, err
	}
	connection := config.ConnConfig
	connection.Host, connection.Port = host, uint16(port)
	connection.User, connection.Password, connection.Database = s.get("USER"), s.get("PASSWORD"), s.get("DATABASE")
	connection.DialFunc = l.DialContext
	connection.TLSConfig = l.tls(host)
	connection.Fallbacks = nil
	if !l.requireEncryption {
		// pgx's sslmode=prefer: try TLS first, then the same server without it.
		connection.Fallbacks = []*pgconn.FallbackConfig{{Host: host, Port: uint16(port)}}
	}
	// Check a pooled connection before each use, so that one the server has
	// closed is replaced instead of failing the query.
	config.ShouldPing = func(context.Context, pgxpool.ShouldPingParams) bool { return true }
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		return nil, err
	}
	return &postgresClient{pool: pool}, nil
}

func (c *postgresClient) roundTrip(ctx context.Context) (any, error) {
	var status string
	if err := c.pool.QueryRow(ctx, "SELECT status FROM orders WHERE id = 'o-1'").Scan(&status); err != nil {
		return nil, err
	}
	return map[string]string{"status": status}, nil
}

func (c *postgresClient) close() { c.pool.Close() }
