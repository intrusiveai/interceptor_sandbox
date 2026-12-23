package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const maxBodyBytes = 1 << 20

// httpClient reads one order from an HTTP service through net/http, which
// keeps the connection alive between requests.
type httpClient struct {
	transport *http.Transport
	url       string
}

// openHTTP serves both the HTTPS dependency and the one reached without TLS.
func openHTTP(scheme string) func(settings, *link) (client, error) {
	return func(s settings, l *link) (client, error) {
		transport := &http.Transport{DialContext: l.DialContext}
		if scheme == "https" {
			transport.TLSClientConfig = l.tls(hostOf(s.address()))
		}
		return &httpClient{transport: transport, url: scheme + "://" + s.address() + "/orders/o-1"}, nil
	}
}

func (c *httpClient) roundTrip(ctx context.Context) (any, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, err
	}
	response, err := c.transport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBodyBytes))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || !json.Valid(body) {
		return nil, fmt.Errorf("GET %s returned status %d and %q, not an order", c.url, response.StatusCode, body)
	}
	return json.RawMessage(body), nil
}

func (c *httpClient) close() { c.transport.CloseIdleConnections() }
