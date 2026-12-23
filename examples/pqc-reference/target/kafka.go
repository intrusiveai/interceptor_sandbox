package main

import (
	"context"
	"fmt"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/twmb/franz-go/pkg/kversion"
	"github.com/twmb/franz-go/pkg/sasl/plain"
)

// kafkaClient fetches the first record of a topic through a franz-go client,
// which keeps its broker connection between requests.
type kafkaClient struct {
	client *kgo.Client
	topic  string
}

func openKafka(s settings, l *link) (client, error) {
	connected, err := kgo.NewClient(
		kgo.SeedBrokers(s.address()),
		// franz-go's own TLS support is the same dial followed by a handshake.
		kgo.Dialer(l.dialTLS),
		kgo.SASL(plain.Auth{User: s.get("USER"), Pass: s.get("PASSWORD")}.AsMechanism()),
		// Speak as a Kafka 4.0 client, so that the first request on a
		// connection is one such a broker answers instead of a newer
		// ApiVersions that it must first turn down.
		kgo.MaxVersions(kversion.V4_0_0()),
		kgo.DisableClientMetrics(),
	)
	if err != nil {
		return nil, err
	}
	return &kafkaClient{client: connected, topic: s.get("TOPIC")}, nil
}

func (c *kafkaClient) roundTrip(ctx context.Context) (any, error) {
	partition := kmsg.NewFetchRequestTopicPartition()
	partition.PartitionMaxBytes = maxBodyBytes
	topic := kmsg.NewFetchRequestTopic()
	topic.Topic, topic.Partitions = c.topic, []kmsg.FetchRequestTopicPartition{partition}
	request := kmsg.NewPtrFetchRequest()
	request.MaxWaitMillis, request.MinBytes, request.MaxBytes = 1000, 1, maxBodyBytes
	request.Topics = []kmsg.FetchRequestTopic{topic}
	// One request to the one broker, sent once: a broker that cannot be
	// reached is reported as it happened rather than retried.
	response, err := c.client.SeedBrokers()[0].Request(ctx, request)
	if err != nil {
		return nil, err
	}
	fetched := response.(*kmsg.FetchResponse)
	if err := kerr.ErrorForCode(fetched.ErrorCode); err != nil {
		return nil, err
	}
	if len(fetched.Topics) != 1 || len(fetched.Topics[0].Partitions) != 1 {
		return nil, fmt.Errorf("fetch of %s partition 0 returned %d topics, not that partition", c.topic, len(fetched.Topics))
	}
	records, _ := kgo.ProcessFetchPartition(kgo.ProcessFetchPartitionOpts{Topic: c.topic}, &fetched.Topics[0].Partitions[0], kgo.DefaultDecompressor(), nil)
	if records.Err != nil {
		return nil, records.Err
	}
	if len(records.Records) == 0 {
		return nil, fmt.Errorf("fetch of %s partition 0 from offset 0 returned no record", c.topic)
	}
	first := records.Records[0]
	return map[string]string{"key": string(first.Key), "value": string(first.Value)}, nil
}

func (c *kafkaClient) close() { c.client.Close() }
