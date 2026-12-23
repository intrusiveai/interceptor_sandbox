// Package kafka emulates one Apache Kafka broker for the applications that
// connect to it over TLS, with or without SASL authentication.
//
// It covers what a client needs to connect, authenticate, produce, fetch and
// run a consumer group of one member: API-version negotiation, metadata, SASL
// PLAIN and SCRAM, producer ID initialization for idempotent producers, produce,
// list offsets, fetch, and the classic consumer-group calls. Transactions,
// administration, access control, the newer consumer-group protocol, topics the
// fixture does not declare and a second member in a group are outside coverage:
// none is advertised, and each use is answered with the protocol's ordinary
// error and recorded as a coverage gap.
//
// Topics, their logs, groups and committed offsets live in memory for the
// session only. A restored session starts again from the fixture.
package kafka

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	securitySSL     = "ssl"
	securitySASLSSL = "sasl_ssl"

	maxPartitions = 16

	// The emulator is a cluster of one broker, which leads every partition and
	// coordinates every group.
	nodeID      = 1
	leaderEpoch = 0
	clusterID   = "SW50ZXJjZXB0b3JLYWZrYQ"
)

// A topic name is what a broker accepts: up to 249 of these characters, and
// neither "." nor "..".
var topicName = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,249}$`)

type options struct {
	Security string `yaml:"security"`
}

type fixture struct {
	Accounts []emulators.Account `yaml:"accounts"`
	Topics   []topicFixture      `yaml:"topics"`
}

type topicFixture struct {
	Name string `yaml:"name"`
	// Partitions defaults to 1.
	Partitions *int            `yaml:"partitions"`
	Records    []recordFixture `yaml:"records"`
}

// recordFixture is one record a topic starts with. It goes to partition 0
// unless it names another.
type recordFixture struct {
	Key       *string `yaml:"key"`
	Value     *string `yaml:"value"`
	Partition int     `yaml:"partition"`
}

// declaredTopic is one validated fixture topic: its records by partition.
type declaredTopic struct {
	name       string
	partitions [][]record
}

// configuration is a validated definition.
type configuration struct {
	security string
	// host and port are what the broker advertises as its own address.
	host string
	port int32
	// passwords holds each account's secret by username.
	passwords map[string]string
	topics    []declaredTopic
}

func nullable(value *string) []byte {
	if value == nil {
		return nil
	}
	return []byte(*value)
}

// decode checks a definition's options and fixture.
func decode(definition emulators.Definition) (configuration, error) {
	var parsed options
	if err := definition.DecodeOptions(&parsed); err != nil {
		return configuration{}, err
	}
	if parsed.Security != securitySSL && parsed.Security != securitySASLSSL {
		return configuration{}, definition.OptionError("security", "is %q and must be %q or %q", parsed.Security, securitySSL, securitySASLSSL)
	}
	result := configuration{security: parsed.Security, passwords: map[string]string{}}

	// Clients reconnect to the address the broker advertises, so it must lead
	// back to this service.
	if len(definition.Hostnames) == 0 {
		return configuration{}, fmt.Errorf("service %s has no hostname for the broker to advertise", definition.ID)
	}
	result.host = definition.Hostnames[0]
	_, listenPort, err := net.SplitHostPort(definition.Listen)
	if err != nil {
		return configuration{}, fmt.Errorf("service %s listen %q has no port for the broker to advertise: %w", definition.ID, definition.Listen, err)
	}
	port, err := strconv.ParseUint(listenPort, 10, 16)
	if err != nil {
		return configuration{}, fmt.Errorf("service %s listen %q has no port for the broker to advertise: %w", definition.ID, definition.Listen, err)
	}
	result.port = int32(port)

	var content fixture
	if err := definition.DecodeFixture(&content); err != nil {
		return configuration{}, err
	}
	if parsed.Security == securitySASLSSL && len(content.Accounts) == 0 {
		return configuration{}, definition.FixtureError("accounts", "must declare at least one account when options.security is %s", securitySASLSSL)
	}
	if parsed.Security == securitySSL && len(content.Accounts) != 0 {
		return configuration{}, definition.FixtureError("accounts", "must be absent when options.security is %s, which accepts every connection without a login", securitySSL)
	}
	for index, account := range content.Accounts {
		field := fmt.Sprintf("accounts[%d]", index)
		password, err := definition.Password(field, account)
		if err != nil {
			return configuration{}, err
		}
		if _, repeated := result.passwords[account.Username]; repeated {
			return configuration{}, definition.FixtureError(field+".username", "%q is declared more than once", account.Username)
		}
		result.passwords[account.Username] = password
	}
	names := map[string]bool{}
	for index, topic := range content.Topics {
		field := fmt.Sprintf("topics[%d]", index)
		if !topicName.MatchString(topic.Name) || topic.Name == "." || topic.Name == ".." {
			return configuration{}, definition.FixtureError(field+".name", "%q must be 1 to 249 letters, digits, '.', '_' or '-', and not \".\" or \"..\"", topic.Name)
		}
		if names[topic.Name] {
			return configuration{}, definition.FixtureError(field+".name", "%q is declared more than once", topic.Name)
		}
		names[topic.Name] = true
		count := 1
		if topic.Partitions != nil {
			count = *topic.Partitions
		}
		if count < 1 || count > maxPartitions {
			return configuration{}, definition.FixtureError(field+".partitions", "is %d and must be between 1 and %d", count, maxPartitions)
		}
		declared := declaredTopic{name: topic.Name, partitions: make([][]record, count)}
		for position, entry := range topic.Records {
			field := fmt.Sprintf("%s.records[%d]", field, position)
			if entry.Key == nil && entry.Value == nil {
				return configuration{}, definition.FixtureError(field, "needs a key or a value")
			}
			if entry.Partition < 0 || entry.Partition >= count {
				return configuration{}, definition.FixtureError(field+".partition", "is %d and the topic has partitions 0 to %d", entry.Partition, count-1)
			}
			declared.partitions[entry.Partition] = append(declared.partitions[entry.Partition], record{key: nullable(entry.Key), value: nullable(entry.Value)})
		}
		result.topics = append(result.topics, declared)
	}
	return result, nil
}

// Kind is the kafka emulator.
var Kind = emulators.Kind{
	Name:     "kafka",
	Protocol: "kafka",
	Start:    emulators.FixedStart(tlsprofile.StartDirect),
	Fixtures: true,
	Validate: func(definition emulators.Definition) ([]string, error) {
		_, err := decode(definition)
		return nil, err
	},
	Stream: func(definition emulators.Definition, runtime *emulators.Runtime) (emulators.ConnectionHandler, error) {
		return newBroker(definition, runtime)
	},
}

// topic is one declared topic and its partition logs.
type topic struct {
	name       string
	id         [16]byte
	partitions []*partition
}

// topicID derives a topic's ID from its name, so that it is the same in every
// session. Newer metadata versions carry it; no covered call addresses a topic
// by it.
func topicID(name string) (id [16]byte) {
	sum := sha256.Sum256([]byte("kafka topic " + name))
	copy(id[:], sum[:])
	// Mark it as a random (version 4) UUID, which is what brokers assign.
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return id
}

// broker is the state all of one emulator's connections share.
type broker struct {
	runtime  *emulators.Runtime
	security string
	host     string
	port     int32
	accounts map[string]*account

	mu sync.Mutex
	// names lists the declared topics in fixture order.
	names  []string
	topics map[string]*topic
	// appended is closed and replaced whenever a batch is appended, to wake the
	// fetches that wait for data.
	appended  chan struct{}
	producers int64
	groups    map[string]*group
}

func newBroker(definition emulators.Definition, runtime *emulators.Runtime) (*broker, error) {
	parsed, err := decode(definition)
	if err != nil {
		return nil, err
	}
	result := &broker{runtime: runtime, security: parsed.security, host: parsed.host, port: parsed.port,
		accounts: map[string]*account{}, topics: map[string]*topic{}, appended: make(chan struct{}), groups: map[string]*group{}}
	for username, password := range parsed.passwords {
		if result.accounts[username], err = newAccount(password); err != nil {
			return nil, fmt.Errorf("service %s account %q: %w", definition.ID, username, err)
		}
	}
	started := time.Now().UnixMilli()
	for _, declared := range parsed.topics {
		entry := &topic{name: declared.name, id: topicID(declared.name)}
		for _, records := range declared.partitions {
			log := &partition{}
			if len(records) > 0 {
				log.append(encodeBatch(started, records), int32(len(records)))
			}
			entry.partitions = append(entry.partitions, log)
		}
		result.names = append(result.names, declared.name)
		result.topics[declared.name] = entry
	}
	return result, nil
}

// log returns a declared partition's log. The caller holds b.mu.
func (b *broker) log(name string, index int32) *partition {
	entry := b.topics[name]
	if entry == nil || index < 0 || int(index) >= len(entry.partitions) {
		return nil
	}
	return entry.partitions[index]
}

// declared reports whether the fixture declares a partition. Topics never
// change after start, so no lock is needed.
func (b *broker) declared(name string, index int32) bool {
	entry := b.topics[name]
	return entry != nil && index >= 0 && int(index) < len(entry.partitions)
}

func (b *broker) ServeConnection(ctx context.Context, connection *emulators.Conn) error {
	s := &session{broker: b, connection: connection, authenticated: b.security == securitySSL}
	defer b.detach(s)
	for {
		frame, err := s.readFrame(ctx)
		if err != nil {
			return err
		}
		if s.legacy {
			err = s.legacyToken(ctx, frame)
		} else {
			err = s.request(ctx, frame)
		}
		if err != nil {
			return err
		}
	}
}
