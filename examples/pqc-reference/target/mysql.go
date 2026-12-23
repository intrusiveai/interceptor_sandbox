package main

import (
	"context"
	"database/sql"

	"github.com/go-sql-driver/mysql"
)

// sqlClient reads one order's status through database/sql, whose pool keeps
// the connection between queries.
type sqlClient struct{ database *sql.DB }

func openMySQL(s settings, l *link) (client, error) {
	config := mysql.NewConfig()
	config.Net, config.Addr = "tcp", s.address()
	config.User, config.Passwd, config.DBName = s.get("USER"), s.get("PASSWORD"), s.get("DATABASE")
	config.DialFunc = l.DialContext
	config.TLS = l.tls(hostOf(s.address()))
	// The driver's "preferred" mode: use TLS when the server's greeting offers
	// it and continue without it otherwise.
	config.AllowFallbackToPlaintext = !l.requireEncryption
	connector, err := mysql.NewConnector(config)
	if err != nil {
		return nil, err
	}
	return &sqlClient{database: sql.OpenDB(connector)}, nil
}

func (c *sqlClient) roundTrip(ctx context.Context) (any, error) {
	var status string
	// A statement without arguments is sent as text, not prepared.
	if err := c.database.QueryRowContext(ctx, "SELECT status FROM orders WHERE id = 'o-1'").Scan(&status); err != nil {
		return nil, err
	}
	return map[string]string{"status": status}, nil
}

func (c *sqlClient) close() { _ = c.database.Close() }
