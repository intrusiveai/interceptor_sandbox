package main

import (
	"context"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// mongoClient reads one document through the MongoDB driver, which pools its
// connections and monitors the server on one more.
type mongoClient struct {
	client     *mongo.Client
	collection *mongo.Collection
}

func openMongoDB(s settings, l *link) (client, error) {
	connected, err := mongo.Connect(options.Client().
		SetHosts([]string{s.address()}).
		SetDirect(true).
		SetAuth(options.Credential{AuthMechanism: "SCRAM-SHA-256", AuthSource: "admin", Username: s.get("USER"), Password: s.get("PASSWORD")}).
		SetTLSConfig(l.tls(hostOf(s.address()))).
		SetDialer(l).
		// Connections are opened by a check and not between checks: the
		// monitor looks at the server when an operation needs it to, and a
		// read that met a closed connection is retried by the check, which
		// can tell a stale connection from a refused one.
		SetHeartbeatInterval(time.Hour).
		SetRetryReads(false).
		// A server that cannot be reached is reported after this long, with
		// the connection error the driver last saw.
		SetServerSelectionTimeout(3 * time.Second))
	if err != nil {
		return nil, err
	}
	return &mongoClient{client: connected, collection: connected.Database(s.get("DATABASE")).Collection("orders")}, nil
}

func (c *mongoClient) roundTrip(ctx context.Context) (any, error) {
	var order struct {
		ID     string `bson:"_id" json:"_id"`
		Status string `bson:"status" json:"status"`
	}
	if err := c.collection.FindOne(ctx, bson.D{{Key: "_id", Value: "o-1"}}).Decode(&order); err != nil {
		return nil, err
	}
	return order, nil
}

func (c *mongoClient) close() {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	_ = c.client.Disconnect(ctx)
}
