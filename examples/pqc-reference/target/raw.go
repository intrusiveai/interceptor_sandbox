package main

import "context"

// rawClient connects to a service that speaks only TLS, writes a few bytes and
// closes. Such a service reads and then hangs up, so nothing is pooled.
type rawClient struct {
	address string
	link    *link
}

func openRaw(s settings, l *link) (client, error) {
	return &rawClient{address: s.address(), link: l}, nil
}

func (c *rawClient) roundTrip(ctx context.Context) (any, error) {
	connection, err := c.link.dialTLS(ctx, "tcp", c.address)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	written, err := connection.Write([]byte("pqc-reference\n"))
	if err != nil {
		return nil, err
	}
	return map[string]int{"bytes_written": written}, nil
}

func (c *rawClient) close() {}
