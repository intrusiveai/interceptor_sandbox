package main

import (
	"context"

	"github.com/redis/go-redis/v9"
)

// redisClient reads one key through go-redis, whose pool keeps the connection
// between commands.
type redisClient struct{ client *redis.Client }

func openRedis(s settings, l *link) (client, error) {
	return &redisClient{client: redis.NewClient(&redis.Options{
		Addr:     s.address(),
		Username: s.get("USER"),
		Password: s.get("PASSWORD"),
		// go-redis's own TLS support is the same dial followed by a handshake.
		Dialer: l.dialTLS,
		// One connection attempt per command, so that a failed handshake is
		// reported as it happened rather than retried.
		MaxRetries: -1,
	})}, nil
}

func (c *redisClient) roundTrip(ctx context.Context) (any, error) {
	status, err := c.client.Get(ctx, "order:o-1:status").Result()
	if err != nil {
		return nil, err
	}
	return map[string]string{"status": status}, nil
}

func (c *redisClient) close() { _ = c.client.Close() }
