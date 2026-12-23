package kafka

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/digest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	testPassword = "s3cret-kafka-pass"
	testAccounts = `
accounts:
  - username: orders
    password_credential: orders-kafka-password
`
	testTopics = `
topics:
  - name: orders.events
    partitions: 2
    records:
      - {key: "o-1", value: '{"status":"SHIPPED"}'}
      - {value: "no key"}
      - {key: "o-9", value: "second partition", partition: 1}
  - name: audit
`
)

// offered is the contract: the versions of each API the emulator advertises.
var offered = map[int16]versionRange{
	0: {3, 7}, 1: {4, 11}, 2: {1, 5}, 3: {1, 10}, 8: {1, 8}, 9: {1, 7}, 10: {0, 3}, 11: {0, 7},
	12: {0, 4}, 13: {0, 4}, 14: {0, 5}, 17: {0, 1}, 18: {0, 4}, 22: {0, 4}, 36: {0, 2},
}

func definition(security string) emulators.Definition {
	result := emulators.Definition{ID: "orders-kafka", Options: map[string]any{"security": security}, FixturePath: "fixtures/kafka.yaml", Fixture: []byte(testTopics)}
	if security == securitySASLSSL {
		result.Fixture = []byte(testAccounts + testTopics)
		result.Credentials = map[string]string{"orders-kafka-password": testPassword}
	}
	return result
}

func start(t *testing.T, security string) *emulatortest.Harness {
	t.Helper()
	return emulatortest.Start(t, Kind, definition(security))
}

// waitGaps waits for the coverage gaps of the given commands, in order.
func waitGaps(t *testing.T, h *emulatortest.Harness, want ...string) []emulatortest.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var gaps []emulatortest.Event
		var commands []string
		for _, event := range h.Events() {
			if event.Kind == "coverage_gap" {
				gaps = append(gaps, event)
				commands = append(commands, event.Semantic["command"].(string))
			}
		}
		if slices.Equal(commands, want) {
			return gaps
		}
		if time.Now().After(deadline) {
			t.Fatalf("coverage gaps are %v, want %v", commands, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// requests returns the recorded service requests of one command.
func requests(h *emulatortest.Harness, command string) []emulatortest.Event {
	var result []emulatortest.Event
	for _, event := range h.Events() {
		if event.Kind == "service_request" && event.Semantic["command"] == command {
			result = append(result, event)
		}
	}
	return result
}

func TestEveryOfferedVersion(t *testing.T) {
	h := start(t, securitySSL)
	c := connect(t, h)

	for version := int16(0); version <= 4; version++ {
		if code, got := c.apiVersions(version); code != 0 || !reflect.DeepEqual(got, offered) {
			t.Fatalf("ApiVersions %d: code %d, %v", version, code, got)
		}
	}

	var id [16]byte
	for version := offered[3].min; version <= offered[3].max; version++ {
		all := c.metadata(version, nil)
		if all.host != h.ServerName || all.port != 0 || all.node != 1 || all.controller != 1 || (version >= 2 && all.cluster != clusterID) {
			t.Fatalf("Metadata %d: unexpected cluster %+v", version, all)
		}
		if len(all.topics) != 2 || all.topics["orders.events"].partitions != 2 || all.topics["audit"].partitions != 1 || all.topics["audit"].code != 0 {
			t.Fatalf("Metadata %d: unexpected topics %+v", version, all.topics)
		}
		if version >= 10 {
			if id = all.topics["audit"].id; id == [16]byte{} || id == all.topics["orders.events"].id {
				t.Fatalf("Metadata %d: unexpected topic IDs %+v", version, all.topics)
			}
		}
		named := c.metadata(version, []string{"audit", "missing"})
		if len(named.topics) != 2 || named.topics["audit"].partitions != 1 || named.topics["audit"].id != id || named.topics["missing"].code != errUnknownTopicOrPartition || named.topics["missing"].partitions != 0 {
			t.Fatalf("Metadata %d: unexpected named topics %+v", version, named.topics)
		}
		if none := c.metadata(version, []string{}); len(none.topics) != 0 {
			t.Fatalf("Metadata %d: an empty list returned %+v", version, none.topics)
		}
	}

	last := int64(0)
	for version := offered[22].min; version <= offered[22].max; version++ {
		code, producer, epoch := c.initProducerID(version, nil)
		if code != 0 || producer <= last || epoch != 0 {
			t.Fatalf("InitProducerId %d: code %d, producer %d, epoch %d", version, code, producer, epoch)
		}
		last = producer
	}

	var want []kv
	for version := offered[0].min; version <= offered[0].max; version++ {
		first := kv{offset: int64(len(want)), key: []byte(fmt.Sprintf("key-%d", version)), value: []byte(fmt.Sprintf("produced with version %d", version))}
		second := kv{offset: first.offset + 1, value: []byte{}}
		if code, base := c.produce(version, "audit", 0, buildBatch(0, first, second)); code != 0 || base != first.offset {
			t.Fatalf("Produce %d: code %d, base offset %d", version, code, base)
		}
		want = append(want, first, second)
	}
	for version := offered[1].min; version <= offered[1].max; version++ {
		result := c.fetch(version, fetchRequest{topic: "audit"})
		if result.code != 0 || result.high != int64(len(want)) || !same(parseBatches(t, result.records), want...) {
			t.Fatalf("Fetch %d: code %d, high watermark %d, records %v", version, result.code, result.high, parseBatches(t, result.records))
		}
		fixture := parseBatches(t, c.fetch(version, fetchRequest{topic: "orders.events"}).records)
		if !same(fixture, kv{0, []byte("o-1"), []byte(`{"status":"SHIPPED"}`)}, kv{1, nil, []byte("no key")}) {
			t.Fatalf("Fetch %d: unexpected fixture records %v", version, fixture)
		}
		if other := parseBatches(t, c.fetch(version, fetchRequest{topic: "orders.events", partition: 1}).records); !same(other, kv{0, []byte("o-9"), []byte("second partition")}) {
			t.Fatalf("Fetch %d: unexpected fixture records in partition 1: %v", version, other)
		}
	}
	for version := offered[2].min; version <= offered[2].max; version++ {
		earliestCode, earliest := c.listOffsets(version, "audit", 0, -2)
		latestCode, latest := c.listOffsets(version, "audit", 0, -1)
		if earliestCode != 0 || latestCode != 0 || earliest != 0 || latest != int64(len(want)) {
			t.Fatalf("ListOffsets %d: earliest %d (code %d), latest %d (code %d)", version, earliest, earliestCode, latest, latestCode)
		}
	}
	for version := offered[10].min; version <= offered[10].max; version++ {
		if code, node, host, port := c.findCoordinator(version, "any-group", 0); code != 0 || node != 1 || host != h.ServerName || port != 0 {
			t.Fatalf("FindCoordinator %d: code %d, node %d at %s:%d", version, code, node, host, port)
		}
	}

	// One group per JoinGroup version; the other group calls step through
	// their own versions alongside, so that every offered version is used.
	at := func(key, step int16) int16 { return min(offered[key].min+step, offered[key].max) }
	for step := int16(0); step <= offered[11].max; step++ {
		group, note := fmt.Sprintf("group-%d", step), "a note"
		joined := c.joinGroup(step, joinRequest{group: group, metadata: []byte("subscription")})
		if step >= 4 {
			// From version 4 the first answer only assigns the member's ID.
			if joined.code != errMemberIDRequired || joined.member == "" || len(joined.members) != 0 {
				t.Fatalf("JoinGroup %d: first answer %+v", step, joined)
			}
			joined = c.joinGroup(step, joinRequest{group: group, member: joined.member, metadata: []byte("subscription")})
		}
		member := joined.member
		if joined.code != 0 || joined.generation != 1 || joined.protocol != "range" || member == "" || joined.leader != member ||
			len(joined.members) != 1 || string(joined.members[member]) != "range:subscription" {
			t.Fatalf("JoinGroup %d: %+v", step, joined)
		}
		assignment := []byte(fmt.Sprintf("assignment-%d", step))
		if code, assigned := c.syncGroup(at(14, step), group, 1, member, assignment); code != 0 || !bytes.Equal(assigned, assignment) {
			t.Fatalf("SyncGroup %d: code %d, assignment %q", at(14, step), code, assigned)
		}
		// A member that asks again without assignments gets the stored one.
		if code, assigned := c.syncGroup(at(14, step), group, 1, member, nil); code != 0 || !bytes.Equal(assigned, assignment) {
			t.Fatalf("SyncGroup %d again: code %d, assignment %q", at(14, step), code, assigned)
		}
		if code, _ := c.syncGroup(at(14, step), group, 9, member, assignment); code != errIllegalGeneration {
			t.Fatalf("SyncGroup %d in a wrong generation: code %d", at(14, step), code)
		}
		for want, attempt := range map[int16][2]any{0: {int32(1), member}, errIllegalGeneration: {int32(2), member}, errUnknownMemberID: {int32(1), "stranger"}} {
			if code := c.heartbeat(at(12, step), group, attempt[0].(int32), attempt[1].(string)); code != want {
				t.Fatalf("Heartbeat %d as %v: code %d, want %d", at(12, step), attempt, code, want)
			}
		}
		commit, fetch := at(8, step), at(9, step)
		if code := c.offsetCommit(commit, group, 1, member, "orders.events", 1, 40+int64(step), &note); code != 0 {
			t.Fatalf("OffsetCommit %d: code %d", commit, code)
		}
		if code := c.offsetCommit(commit, group, 2, member, "orders.events", 1, 99, nil); code != errIllegalGeneration {
			t.Fatalf("OffsetCommit %d in a wrong generation: code %d", commit, code)
		}
		key := topicPartition{"orders.events", 1}
		if got := c.offsetFetch(fetch, group, "orders.events", 1); len(got) != 1 || got[key] != (committedOffset{40 + int64(step), note, 0}) {
			t.Fatalf("OffsetFetch %d: %+v", fetch, got)
		}
		if got := c.offsetFetch(fetch, group, "orders.events", 0); got[topicPartition{"orders.events", 0}] != (committedOffset{-1, "", 0}) {
			t.Fatalf("OffsetFetch %d of a partition with no committed offset: %+v", fetch, got)
		}
		if fetch >= 2 {
			if got := c.offsetFetch(fetch, group, "", 0); len(got) != 1 || got[key].offset != 40+int64(step) {
				t.Fatalf("OffsetFetch %d of every partition: %+v", fetch, got)
			}
		}
		leave := at(13, step)
		if code := c.leaveGroup(leave, group, member); code != 0 {
			t.Fatalf("LeaveGroup %d: code %d", leave, code)
		}
		if code := c.leaveGroup(leave, group, member); code != errUnknownMemberID {
			t.Fatalf("LeaveGroup %d twice: code %d", leave, code)
		}
		if code := c.heartbeat(at(12, step), group, 1, member); code != errUnknownMemberID {
			t.Fatalf("Heartbeat %d after leaving: code %d", at(12, step), code)
		}
		// The group's offsets outlive its member.
		if got := c.offsetFetch(fetch, group, "orders.events", 1); got[key].offset != 40+int64(step) {
			t.Fatalf("OffsetFetch %d after leaving: %+v", fetch, got)
		}
	}

	// Every request was recorded under its API's name, and only the lookups of
	// an undeclared topic were outside coverage.
	recorded := map[string]bool{}
	for _, event := range h.Events() {
		if event.Kind != "service_request" || event.Semantic["protocol"] != "kafka" || event.Semantic["service"] != "orders-kafka" {
			if event.Kind != "coverage_gap" || event.Semantic["command"] != "metadata" || !strings.Contains(event.Semantic["reason"].(string), "does not declare topic missing") {
				t.Fatalf("unexpected event %s", event.Raw)
			}
			continue
		}
		recorded[event.Semantic["command"].(string)] = true
	}
	for _, command := range []string{"api_versions", "metadata", "init_producer_id", "produce", "fetch", "list_offsets", "find_coordinator", "join_group", "sync_group", "heartbeat", "offset_commit", "offset_fetch", "leave_group"} {
		if !recorded[command] {
			t.Fatalf("no %s request was recorded", command)
		}
	}
}

func TestSASL(t *testing.T) {
	h := start(t, securitySASLSSL)
	mechanismsOffered := []string{"PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512"}

	// Each SaslAuthenticate version, and the bare framing that follows a
	// version 0 handshake (-1), with each mechanism.
	for _, version := range []int16{-1, 0, 1, 2} {
		for _, mechanism := range mechanismsOffered {
			c := connect(t, h)
			if code, _ := c.apiVersions(3); code != 0 {
				t.Fatalf("ApiVersions before login: code %d", code)
			}
			handshake := int16(1)
			if version < 0 {
				handshake = 0
			}
			if code, offered := c.saslHandshake(handshake, mechanism); code != 0 || !slices.Equal(offered, mechanismsOffered) {
				t.Fatalf("SaslHandshake %d for %s: code %d, %v", handshake, mechanism, code, offered)
			}
			var code int16
			var err error
			if mechanism == "PLAIN" {
				code, _, err = c.plain(version, "orders", testPassword)
			} else {
				code, _, err = c.scram(version, mechanism, "orders", testPassword)
			}
			if code != 0 || err != nil {
				t.Fatalf("%s with SaslAuthenticate %d: code %d, %v", mechanism, version, code, err)
			}
			if topics := c.metadata(5, nil).topics; len(topics) != 2 {
				t.Fatalf("%s with SaslAuthenticate %d: metadata after login lists %v", mechanism, version, topics)
			}
			// A login cannot be repeated on the connection.
			if code, _ := c.saslHandshake(1, mechanism); code != errIllegalSaslState {
				t.Fatalf("a second handshake: code %d", code)
			}
		}
	}
	waitGaps(t, h, slices.Repeat([]string{"sasl_handshake"}, 12)...)

	failures := 0
	refused := func(name string, attempt func(c *client) (int16, string, error), message string) {
		t.Helper()
		c := connect(t, h)
		code, got, err := attempt(c)
		if err != nil || code != errSaslAuthenticationFailed || got != message || !c.closed() {
			t.Fatalf("%s: code %d, message %q, %v", name, code, got, err)
		}
		failures++
	}
	scramMessage := "Authentication failed during authentication due to invalid credentials with SASL mechanism SCRAM-SHA-256"
	refused("PLAIN with a wrong password", func(c *client) (int16, string, error) {
		c.saslHandshake(1, "PLAIN")
		return c.plain(1, "orders", "wrong-password")
	}, "Authentication failed: Invalid username or password")
	refused("PLAIN as an undeclared user", func(c *client) (int16, string, error) {
		c.saslHandshake(1, "PLAIN")
		return c.plain(2, "stranger", testPassword)
	}, "Authentication failed: Invalid username or password")
	refused("SCRAM with a wrong password", func(c *client) (int16, string, error) {
		c.saslHandshake(1, "SCRAM-SHA-256")
		return c.scram(1, "SCRAM-SHA-256", "orders", "wrong-password")
	}, scramMessage)
	refused("SCRAM as an undeclared user", func(c *client) (int16, string, error) {
		c.saslHandshake(1, "SCRAM-SHA-256")
		return c.scram(2, "SCRAM-SHA-256", "stranger", testPassword)
	}, scramMessage)

	// After a version 0 handshake a failed login ends the connection unanswered.
	legacy := connect(t, h)
	legacy.saslHandshake(0, "PLAIN")
	if _, _, err := legacy.plain(-1, "orders", "wrong-password"); err == nil {
		t.Fatal("a failed login after a version 0 handshake was answered")
	}

	// Anything but ApiVersions and the SASL calls ends an unauthenticated connection.
	early := connect(t, h)
	if _, err := early.try(3, 5, func(e *enc) { e.arr(-1); e.boolean(true) }); err == nil {
		t.Fatal("metadata was answered before login")
	}
	if events := requests(h, "metadata"); events[len(events)-1].Semantic["refused"] != "the connection has not authenticated" {
		t.Fatalf("unexpected event %s", events[len(events)-1].Raw)
	}
	skipped := connect(t, h)
	if code, message, _ := skipped.saslAuthenticate(1, []byte("\x00orders\x00"+testPassword)); code != errIllegalSaslState || message == "" || !skipped.closed() {
		t.Fatalf("SaslAuthenticate without a handshake: code %d, %q", code, message)
	}
	other := connect(t, h)
	if code, offered := other.saslHandshake(1, "GSSAPI"); code != errUnsupportedSaslMechanism || !slices.Equal(offered, mechanismsOffered) || !other.closed() {
		t.Fatalf("handshake for GSSAPI: code %d, %v", code, offered)
	}
	gaps := waitGaps(t, h, slices.Repeat([]string{"sasl_handshake"}, 13)...)
	if reason := gaps[12].Semantic["reason"]; reason != `SASL mechanism "GSSAPI" is not offered` {
		t.Fatalf("unexpected gap %q", reason)
	}

	// Logins are recorded by mechanism, user and outcome only.
	succeeded, failed := 0, 0
	for _, event := range requests(h, "sasl_authenticate") {
		if event.Semantic["authenticated"] == true && event.Semantic["username"] == "orders" {
			succeeded++
		}
		if event.Semantic["authenticated"] == false {
			failed++
		}
	}
	if succeeded != 12 || failed != failures+1 {
		t.Fatalf("%d successful and %d failed logins were recorded", succeeded, failed)
	}
	for _, event := range h.Events() {
		for _, secret := range []string{testPassword, "wrong-password", "clientnonce", "biws", "p=", "v="} {
			if strings.Contains(event.Raw, secret) {
				t.Fatalf("an event holds authentication data (%q): %s", secret, event.Raw)
			}
		}
	}
}

func TestSASLIsRefusedWithoutIt(t *testing.T) {
	h := start(t, securitySSL)
	c := connect(t, h)
	if code, offered := c.saslHandshake(1, "PLAIN"); code != errIllegalSaslState || len(offered) != 0 {
		t.Fatalf("handshake: code %d, %v", code, offered)
	}
	if code, message, _ := c.saslAuthenticate(1, []byte("\x00orders\x00"+testPassword)); code != errIllegalSaslState || message == "" {
		t.Fatalf("authenticate: code %d, %q", code, message)
	}
	// The connection needs no login and stays usable.
	if topics := c.metadata(1, nil).topics; len(topics) != 2 {
		t.Fatalf("metadata lists %v", topics)
	}
	waitGaps(t, h, "sasl_handshake", "sasl_authenticate")
}

func TestLevelMatrix(t *testing.T) {
	h := start(t, securitySASLSSL)
	classicalOnly := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }
	attempts := 0
	for _, step := range []struct {
		level     string
		configure func(*tls.Config)
		outcome   string
		exchange  string
		version   string
		category  string
	}{
		{emulatortest.LevelPQ, nil, tlsprofile.OutcomeCompleted, "X25519MLKEM768", "TLS1.3", ""},
		{emulatortest.LevelPQ, classicalOnly, tlsprofile.OutcomeFailed, "", "", tlsprofile.CategoryNegotiation},
		{emulatortest.LevelClassicalTLS3, classicalOnly, tlsprofile.OutcomeCompleted, "x25519", "TLS1.3", ""},
		{emulatortest.LevelTLS12, nil, tlsprofile.OutcomeCompleted, "x25519", "TLS1.2", ""},
		{emulatortest.LevelUnavailable, nil, tlsprofile.OutcomeRefusedByLevel, "", "", ""},
	} {
		h.SetLevel(step.level)
		c, err := dial(t, h, step.configure)
		if (err == nil) != (step.outcome == tlsprofile.OutcomeCompleted) {
			t.Fatalf("%s: unexpected dial result %v", step.level, err)
		}
		attempts++
		record := h.WaitRecords(attempts)[attempts-1]
		if record.Outcome != step.outcome || record.Level != step.level || record.Protocol != "kafka" || record.EncryptionStart != tlsprofile.StartDirect {
			t.Fatalf("%s: unexpected record %+v", step.level, record)
		}
		if step.category != "" && (record.Failure == nil || record.Failure.Category != step.category) {
			t.Fatalf("%s: unexpected failure %+v", step.level, record.Failure)
		}
		if c == nil {
			continue
		}
		if record.Negotiated.KeyExchange != step.exchange || record.Negotiated.Version != step.version {
			t.Fatalf("%s: unexpected negotiation %+v", step.level, record.Negotiated)
		}
		// The application works over the connection: it logs in, writes and reads.
		c.login("SCRAM-SHA-512", "orders", testPassword)
		value := []byte("at level " + step.level)
		code, base := c.produce(7, "audit", 0, buildBatch(0, kv{value: value}))
		if records := parseBatches(t, c.fetch(11, fetchRequest{topic: "audit", offset: base}).records); code != 0 || !same(records, kv{base, nil, value}) {
			t.Fatalf("%s: produce code %d, fetched %v", step.level, code, records)
		}
	}
}

func TestLevelSwitchClosesOpenConnections(t *testing.T) {
	h := start(t, securitySASLSSL)
	c := connect(t, h)
	c.login("PLAIN", "orders", testPassword)
	joined := c.joinGroup(3, joinRequest{group: "orders-app"})
	if code, _ := c.syncGroup(3, "orders-app", joined.generation, joined.member, []byte("assignment")); joined.code != 0 || code != 0 {
		t.Fatalf("join code %d, sync code %d", joined.code, code)
	}
	if code, _ := c.produce(7, "audit", 0, buildBatch(0, kv{value: []byte("before the switch")})); code != 0 {
		t.Fatalf("produce code %d", code)
	}
	h.WaitRecords(1)

	h.SetLevel(emulatortest.LevelPQ)
	if !c.closed() {
		t.Fatal("the open connection survived a level switch")
	}

	// The application reconnects at the new level and carries on: it is still
	// its group's member and the log still holds what it wrote.
	again := connect(t, h)
	if record := h.WaitRecords(2)[1]; record.Outcome != tlsprofile.OutcomeCompleted || record.Level != emulatortest.LevelPQ || record.Negotiated.KeyExchange != "X25519MLKEM768" {
		t.Fatalf("unexpected record after the switch %+v", record)
	}
	again.login("PLAIN", "orders", testPassword)
	if code := again.heartbeat(3, "orders-app", joined.generation, joined.member); code != 0 {
		t.Fatalf("heartbeat after the switch: code %d", code)
	}
	if records := parseBatches(t, again.fetch(11, fetchRequest{topic: "audit"}).records); !same(records, kv{0, nil, []byte("before the switch")}) {
		t.Fatalf("fetched %v after the switch", records)
	}
}

func TestOversizedMessage(t *testing.T) {
	h := start(t, securitySSL)
	c := connect(t, h)
	// The largest message is accepted: here a produce request padded to the
	// limit with a batch of zero bytes, which is refused as message format 0.
	empty := &enc{}
	c.produceBody(nil, 1, "audit", 0, []byte{})(empty)
	header := 2 + 2 + 4 + 2 + len("test-client")
	batch := make([]byte, emulators.MaxMessageBytes-header-len(empty.data))
	if code, _ := c.produce(7, "audit", 0, batch); code != errInvalidRecord {
		t.Fatalf("a message at the limit: code %d", code)
	}
	// A message one byte larger ends the connection as soon as it is announced.
	if err := binary.Write(c.conn, binary.BigEndian, uint32(emulators.MaxMessageBytes+1)); err != nil {
		t.Fatal(err)
	}
	if !c.closed() {
		t.Fatal("a message over the limit left the connection open")
	}
	gap := waitGaps(t, h, "produce", "request")[1]
	if reason := gap.Semantic["reason"]; reason != fmt.Sprintf("a message of %d bytes is outside the limit of %d", emulators.MaxMessageBytes+1, emulators.MaxMessageBytes) {
		t.Fatalf("unexpected gap %q", reason)
	}
}

func TestUnsupportedRequests(t *testing.T) {
	h := start(t, securitySSL)
	var want []string
	reason := func(contains string) {
		t.Helper()
		gaps := waitGaps(t, h, want...)
		if got := gaps[len(gaps)-1].Semantic["reason"].(string); !strings.Contains(got, contains) || gaps[len(gaps)-1].Semantic["service"] != "orders-kafka" {
			t.Fatalf("gap %q does not mention %q", got, contains)
		}
	}

	// An API that is not offered, and a version that is not, end the
	// connection as a broker does: no response layout is known for either.
	c := connect(t, h)
	if _, err := c.try(19, 5, func(e *enc) { e.arr(0); e.i32(1000); e.boolean(false); e.tags() }); err == nil {
		t.Fatal("CreateTopics was answered")
	}
	want = append(want, "api_key_19")
	reason("API key 19 (version 5) is not offered")
	c = connect(t, h)
	if _, err := c.try(1, 13, nil); err == nil {
		t.Fatal("Fetch 13 was answered")
	}
	want = append(want, "fetch")
	reason("version 13 is not offered (versions 4 to 11 are)")

	// ApiVersions in an unknown version is answered in version 0 with the
	// versions that are offered, and the connection carries on.
	c = connect(t, h)
	if code, got := c.apiVersions(9); code != errUnsupportedVersion || !reflect.DeepEqual(got, offered) {
		t.Fatalf("ApiVersions 9: code %d, %v", code, got)
	}
	want = append(want, "api_versions")
	reason("version 9 is not offered (versions 0 to 4 are)")
	if code, _ := c.apiVersions(4); code != 0 {
		t.Fatalf("ApiVersions 4 after the refusal: code %d", code)
	}

	// A request that cannot be read ends the connection.
	if _, err := c.try(3, 5, func(e *enc) { e.arr(3); e.text("audit") }); err == nil {
		t.Fatal("a truncated metadata request was answered")
	}
	want = append(want, "metadata")
	reason("the request could not be read as version 5")

	c = connect(t, h)
	transactional := "orders-transaction"
	if code, id, epoch := c.initProducerID(4, &transactional); code != errTransactionalIDNotAuthorized || id != -1 || epoch != -1 {
		t.Fatalf("a transactional producer: code %d, producer %d, epoch %d", code, id, epoch)
	}
	want = append(want, "init_producer_id")
	reason("transactions are outside coverage")
	if code, node, _, _ := c.findCoordinator(3, transactional, 1); code != errTransactionalIDNotAuthorized || node != -1 {
		t.Fatalf("a transaction coordinator: code %d, node %d", code, node)
	}
	want = append(want, "find_coordinator")
	reason("transactions are outside coverage")

	batch := buildBatch(0, kv{value: []byte("value")})
	d := c.call(0, 7, c.produceBody(&transactional, -1, "audit", 0, batch))
	d.arr()
	d.text()
	d.arr()
	d.i32()
	if code := d.i16(); code != errTransactionalIDNotAuthorized {
		t.Fatalf("a transactional produce: code %d", code)
	}
	want = append(want, "produce")
	reason("transactions are outside coverage")

	// Topics the fixture does not declare are not created.
	if code, _ := c.produce(7, "undeclared", 0, batch); code != errUnknownTopicOrPartition {
		t.Fatalf("produce to an undeclared topic: code %d", code)
	}
	want = append(want, "produce")
	reason("the fixture does not declare undeclared[0]")
	if code, _ := c.produce(7, "audit", 1, batch); code != errUnknownTopicOrPartition {
		t.Fatalf("produce to an undeclared partition: code %d", code)
	}
	want = append(want, "produce")
	reason("the fixture does not declare audit[1]")
	if result := c.fetch(11, fetchRequest{topic: "undeclared", maxWait: 5000, minBytes: 1}); result.code != errUnknownTopicOrPartition || result.high != -1 || len(result.records) != 0 {
		t.Fatalf("fetch from an undeclared topic: %+v", result)
	}
	want = append(want, "fetch")
	reason("the fixture does not declare undeclared[0]")
	if code, offset := c.listOffsets(5, "undeclared", 0, -1); code != errUnknownTopicOrPartition || offset != -1 {
		t.Fatalf("list offsets of an undeclared topic: code %d, offset %d", code, offset)
	}
	want = append(want, "list_offsets")
	reason("the fixture does not declare undeclared[0]")
	if code := c.offsetCommit(8, "group", -1, "", "undeclared", 0, 1, nil); code != errUnknownTopicOrPartition {
		t.Fatalf("commit for an undeclared topic: code %d", code)
	}
	want = append(want, "offset_commit")
	reason("the fixture does not declare undeclared[0]")
	if got := c.offsetFetch(7, "group", "undeclared", 0)[topicPartition{"undeclared", 0}]; got != (committedOffset{-1, "", errUnknownTopicOrPartition}) {
		t.Fatalf("offset fetch for an undeclared topic: %+v", got)
	}
	want = append(want, "offset_fetch")
	reason("the fixture does not declare undeclared[0]")

	// Offsets are found only at the two ends of a log.
	if code, offset := c.listOffsets(5, "audit", 0, 1700000000000); code != errUnsupportedForMessageFormat || offset != -1 {
		t.Fatalf("list offsets by timestamp: code %d, offset %d", code, offset)
	}
	want = append(want, "list_offsets")
	reason("an offset lookup by timestamp (1700000000000) is outside coverage")

	// A fetch that continues a fetch session finds none.
	if result := c.fetch(11, fetchRequest{topic: "audit", sessionEpoch: 3}); result.top != errFetchSessionIDNotFound {
		t.Fatalf("fetch in a session: %+v", result)
	}
	waitGaps(t, h, want...)
}

func TestIdleTimeout(t *testing.T) {
	previous := emulators.IdleTimeout
	emulators.IdleTimeout = 300 * time.Millisecond
	t.Cleanup(func() { emulators.IdleTimeout = previous })
	h := start(t, securitySSL)
	c := connect(t, h)
	if topics := c.metadata(10, nil).topics; len(topics) != 2 {
		t.Fatalf("metadata lists %v", topics)
	}
	started := time.Now()
	if !c.closed() {
		t.Fatal("the idle connection was not closed")
	}
	if idle := time.Since(started); idle < 200*time.Millisecond || idle > 3*time.Second {
		t.Fatalf("the connection was closed after %s", idle)
	}
}

func TestFetchWaitIsBounded(t *testing.T) {
	previous := maxFetchWait
	maxFetchWait = 400 * time.Millisecond
	t.Cleanup(func() { maxFetchWait = previous })
	h := start(t, securitySSL)
	c := connect(t, h)

	// With nothing to read, a fetch waits as long as it asked, up to the bound.
	for _, wait := range []int32{150, 60000} {
		started := time.Now()
		result := c.fetch(11, fetchRequest{topic: "audit", maxWait: wait, minBytes: 1})
		expected := min(time.Duration(wait)*time.Millisecond, maxFetchWait)
		if waited := time.Since(started); result.code != 0 || result.high != 0 || len(result.records) != 0 || waited < expected-20*time.Millisecond || waited > expected+2*time.Second {
			t.Fatalf("an empty fetch waiting %d ms returned %+v after %s", wait, result, waited)
		}
	}
	// A fetch that needs no bytes does not wait.
	started := time.Now()
	if c.fetch(4, fetchRequest{topic: "audit", maxWait: 60000}); time.Since(started) > 300*time.Millisecond {
		t.Fatalf("a fetch for at least 0 bytes waited %s", time.Since(started))
	}
}

func TestFetch(t *testing.T) {
	h := start(t, securitySSL)
	c := connect(t, h)

	// A waiting fetch returns as soon as another connection produces.
	producer := connect(t, h)
	produced := make(chan int16, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		code, _ := producer.produce(7, "audit", 0, buildBatch(0, kv{value: []byte("first")}, kv{value: []byte("second")}))
		produced <- code
	}()
	started := time.Now()
	result := c.fetch(11, fetchRequest{topic: "audit", maxWait: 5000, minBytes: 1})
	if records := parseBatches(t, result.records); time.Since(started) > 4*time.Second || !same(records, kv{0, nil, []byte("first")}, kv{1, nil, []byte("second")}) {
		t.Fatalf("the waiting fetch returned %v after %s", records, time.Since(started))
	}
	if code := <-produced; code != 0 {
		t.Fatalf("produce code %d", code)
	}

	// Batches are returned whole: an offset inside a batch returns that batch,
	// a limit ends the response between batches, and the first batch is sent
	// whatever the limit.
	for index := 0; index < 3; index++ {
		producer.produce(7, "audit", 0, buildBatch(0, kv{value: bytes.Repeat([]byte{'x'}, 100)}))
	}
	size := len(buildBatch(0, kv{value: bytes.Repeat([]byte{'x'}, 100)}))
	for _, step := range []struct {
		offset   int64
		limit    int32
		from, to int64
	}{
		{offset: 1, limit: 1 << 20, from: 0, to: 4},
		{offset: 2, limit: int32(size), from: 2, to: 2},
		{offset: 2, limit: int32(2*size + 10), from: 2, to: 3},
		{offset: 3, limit: 1, from: 3, to: 3},
		{offset: 5, limit: 1 << 20, from: 5, to: 4},
	} {
		result := c.fetch(11, fetchRequest{topic: "audit", offset: step.offset, maxBytes: step.limit})
		records := parseBatches(t, result.records)
		if result.code != 0 || result.high != 5 || len(records) != int(step.to-step.from+1) || (len(records) > 0 && records[0].offset != step.from) {
			t.Fatalf("fetch from %d limited to %d bytes: code %d, high watermark %d, %d records", step.offset, step.limit, result.code, result.high, len(records))
		}
	}
	for _, offset := range []int64{-1, 6} {
		if result := c.fetch(11, fetchRequest{topic: "audit", offset: offset, maxWait: 20000, minBytes: 1}); result.code != errOffsetOutOfRange {
			t.Fatalf("fetch from offset %d: code %d", offset, result.code)
		}
	}

	// A fetch is recorded with what it asked for and what it was sent.
	events := requests(h, "fetch")
	fact := events[len(events)-7].Semantic["partitions"].([]any)[0].(map[string]any)
	if fact["topic"] != "audit" || fact["partition"] != 0.0 || fact["offset"] != 1.0 || fact["batches"] != 4.0 || fact["bytes"] != float64(len(result.records)+3*size) {
		t.Fatalf("unexpected fetch event %v", fact)
	}
}

func TestProduce(t *testing.T) {
	h := start(t, securitySSL)
	c := connect(t, h)
	good := buildBatch(0, kv{key: []byte("order-key"), value: []byte("an order's contents")}, kv{value: []byte("more contents")})

	corrupt := bytes.Clone(good)
	corrupt[len(corrupt)-1] ^= 1
	old := bytes.Clone(good)
	old[16] = 1
	short := bytes.Clone(good)
	binary.BigEndian.PutUint32(short[8:], uint32(len(short)))
	miscounted := bytes.Clone(good)
	binary.BigEndian.PutUint32(miscounted[57:], 5)
	binary.BigEndian.PutUint32(miscounted[17:], crc32.Checksum(miscounted[21:], crc32.MakeTable(crc32.Castagnoli)))
	for name, step := range map[string]struct {
		batch []byte
		code  int16
	}{
		"no batch":             {nil, errInvalidRecord},
		"a truncated header":   {good[:40], errCorruptMessage},
		"a wrong checksum":     {corrupt, errCorruptMessage},
		"a truncated batch":    {short, errCorruptMessage},
		"two batches":          {append(bytes.Clone(good), good...), errInvalidRecord},
		"an old format":        {old, errInvalidRecord},
		"a control batch":      {sealBatch(1<<5, 1, good[61:]), errInvalidRecord},
		"a transactional one":  {sealBatch(1<<4, 2, good[61:]), errTransactionalIDNotAuthorized},
		"a wrong record count": {miscounted, errInvalidRecord},
	} {
		if code, base := c.produce(7, "audit", 0, step.batch); code != step.code || base != -1 {
			t.Fatalf("%s: code %d, base offset %d", name, code, base)
		}
	}
	d := c.call(0, 7, c.produceBody(nil, 2, "audit", 0, good))
	d.arr()
	d.text()
	d.arr()
	d.i32()
	if code := d.i16(); code != errInvalidRequiredAcks {
		t.Fatalf("acks 2: code %d", code)
	}
	if _, latest := c.listOffsets(5, "audit", 0, -1); latest != 0 {
		t.Fatalf("a refused batch was stored: the log ends at %d", latest)
	}

	// A producer that wants no acknowledgement gets no response; the response
	// to its next request is the next thing on the connection.
	c.send(0, 7, c.produceBody(nil, 0, "audit", 0, good))
	if _, latest := c.listOffsets(5, "audit", 0, -1); latest != 2 {
		t.Fatalf("after an unacknowledged produce the log ends at %d", latest)
	}
	// It learns of a failure only by losing the connection.
	failing := connect(t, h)
	failing.send(0, 7, failing.produceBody(nil, 0, "undeclared", 0, good))
	if !failing.closed() {
		t.Fatal("a failed unacknowledged produce left the connection open")
	}

	// A compressed batch is stored and served as it arrived: only the offset
	// and leader epoch in front of the checksummed part change.
	compressed := sealBatch(1, 3, []byte("opaque bytes that stand in for gzip output"))
	if code, base := c.produce(3, "audit", 0, compressed); code != 0 || base != 2 {
		t.Fatalf("a compressed batch: code %d, base offset %d", code, base)
	}
	stored := c.fetch(4, fetchRequest{topic: "audit", offset: 3}).records
	if len(stored) != len(compressed) || binary.BigEndian.Uint64(stored) != 2 || !bytes.Equal(stored[16:], compressed[16:]) {
		t.Fatalf("the compressed batch came back as %x", stored)
	}
	if _, latest := c.listOffsets(1, "audit", 0, -1); latest != 5 {
		t.Fatalf("after the compressed batch the log ends at %d", latest)
	}

	// Each produce request is recorded with its topic, partition, record count
	// and the digest and size of its batch, and never with record contents.
	events := requests(h, "produce")
	accepted := events[len(events)-3].Semantic
	fact := accepted["partitions"].([]any)[0].(map[string]any)
	payload := fact["payload"].(map[string]any)
	if accepted["acks"] != 0.0 || fact["topic"] != "audit" || fact["partition"] != 0.0 || fact["record_count"] != 2.0 || payload["digest"] != digest.Bytes(good) || payload["size"] != float64(len(good)) {
		t.Fatalf("unexpected produce event %v", accepted)
	}
	if refused := events[0].Semantic["partitions"].([]any)[0].(map[string]any); refused["record_count"] != nil || refused["error_code"] == nil {
		t.Fatalf("unexpected event for a refused batch %v", refused)
	}
	c.fetch(11, fetchRequest{topic: "orders.events"})
	c.fetch(11, fetchRequest{topic: "audit"})
	for _, event := range h.Events() {
		for _, content := range []string{"order-key", "contents", "opaque", "SHIPPED", "o-1", "no key"} {
			if strings.Contains(event.Raw, content) {
				t.Fatalf("an event holds record contents (%q): %s", content, event.Raw)
			}
		}
	}
	waitGaps(t, h, "produce", "produce", "produce")
}

func TestStoredBatchIsBoundedByTheBlobLimit(t *testing.T) {
	declared := definition(securitySSL)
	declared.Listen, declared.Hostnames = "127.0.0.1:19092", []string{"kafka.orders.test"}
	batch := buildBatch(0, kv{value: []byte("value")})
	for limit, want := range map[int]any{len(batch): nil, len(batch) - 1: float64(errMessageTooLarge)} {
		handler, err := Kind.Stream(declared, &emulators.Runtime{MaxBlobBytes: int64(limit)})
		if err != nil {
			t.Fatal(err)
		}
		request := &enc{}
		(&client{}).produceBody(nil, 1, "audit", 0, batch)(request)
		answer := (&session{broker: handler.(*broker)}).produce(context.Background(), 7, &reader{data: request.data})
		encoded, err := json.Marshal(answer.detail)
		if err != nil {
			t.Fatal(err)
		}
		var detail struct {
			Partitions []map[string]any `json:"partitions"`
		}
		if err := json.Unmarshal(encoded, &detail); err != nil || detail.Partitions[0]["error_code"] != want {
			t.Fatalf("a batch of %d bytes with a limit of %d: %s, %v", len(batch), limit, encoded, err)
		}
	}
}

func TestOneMemberPerGroup(t *testing.T) {
	h := start(t, securitySSL)
	first, second := connect(t, h), connect(t, h)
	join := func(c *client, version int16, request joinRequest) joinResult {
		t.Helper()
		result := c.joinGroup(version, request)
		if result.code == errMemberIDRequired {
			request.member = result.member
			result = c.joinGroup(version, request)
		}
		return result
	}
	member := join(first, 7, joinRequest{group: "orders-app"})
	if member.code != 0 || member.generation != 1 {
		t.Fatalf("the first member: %+v", member)
	}

	// A second member at the same time is outside coverage.
	if refused := second.joinGroup(7, joinRequest{group: "orders-app"}); refused.code != errGroupMaxSizeReached || len(refused.members) != 0 {
		t.Fatalf("a second member: %+v", refused)
	}
	if refused := second.joinGroup(3, joinRequest{group: "orders-app"}); refused.code != errGroupMaxSizeReached {
		t.Fatalf("a second member: %+v", refused)
	}
	gaps := waitGaps(t, h, "join_group", "join_group")
	if reason := gaps[0].Semantic["reason"]; reason != `group "orders-app" already has a member; a second member is outside coverage` {
		t.Fatalf("unexpected gap %q", reason)
	}
	if rejected := second.joinGroup(7, joinRequest{group: "orders-app", member: "made-up"}); rejected.code != errUnknownMemberID {
		t.Fatalf("a join with an unknown member ID: %+v", rejected)
	}
	// Only the member commits while there is one.
	if code := second.offsetCommit(8, "orders-app", -1, "", "audit", 0, 5, nil); code != errUnknownMemberID {
		t.Fatalf("a commit beside the member: code %d", code)
	}
	if code := second.offsetCommit(8, "orders-app", 1, member.member, "audit", 0, 5, nil); code != 0 {
		t.Fatalf("the member's commit from another connection: code %d", code)
	}

	// The same client may start over: joining again begins a new generation.
	if again := join(first, 7, joinRequest{group: "orders-app", member: member.member}); again.code != 0 || again.generation != 2 || again.member != member.member {
		t.Fatalf("the member joining again: %+v", again)
	}
	if code := first.heartbeat(4, "orders-app", 1, member.member); code != errIllegalGeneration {
		t.Fatalf("a heartbeat in the old generation: code %d", code)
	}

	// A member whose client went away without leaving makes room at once.
	first.conn.Close()
	second.conn.Close()
	third := connect(t, h)
	var replacement joinResult
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if replacement = join(third, 7, joinRequest{group: "orders-app"}); replacement.code != errGroupMaxSizeReached || time.Now().After(deadline) {
			break
		}
	}
	if replacement.code != 0 || replacement.generation != 3 || replacement.member == member.member {
		t.Fatalf("the replacement member: %+v", replacement)
	}
	if code := third.heartbeat(4, "orders-app", 3, member.member); code != errUnknownMemberID {
		t.Fatalf("a heartbeat of the replaced member: code %d", code)
	}
	if got := third.offsetFetch(7, "orders-app", "audit", 0)[topicPartition{"audit", 0}]; got.offset != 5 {
		t.Fatalf("the group's offset after the replacement: %+v", got)
	}

	// A member with a static identity is admitted at once, and replaced by a
	// client that presents the same identity.
	identity := "orders-app-1"
	static := third.joinGroup(5, joinRequest{group: "static-app", instance: &identity})
	if static.code != 0 || static.generation != 1 {
		t.Fatalf("the static member: %+v", static)
	}
	fourth := connect(t, h)
	if restarted := fourth.joinGroup(5, joinRequest{group: "static-app", instance: &identity}); restarted.code != 0 || restarted.generation != 2 || restarted.member == static.member {
		t.Fatalf("the restarted static member: %+v", restarted)
	}

	// A consumer that assigns its own partitions commits without a membership.
	if code := fourth.offsetCommit(2, "standalone", -1, "", "audit", 0, 7, nil); code != 0 {
		t.Fatalf("a commit without a membership: code %d", code)
	}
	if got := fourth.offsetFetch(1, "standalone", "audit", 0)[topicPartition{"audit", 0}]; got.offset != 7 {
		t.Fatalf("the standalone offset: %+v", got)
	}
}

func TestEncodedBatchMatchesReference(t *testing.T) {
	// The same three records, encoded by kafka-python 3.0.13
	// (DefaultRecordBatchBuilder: magic 2, no compression, no producer ID).
	const reference = "0000000000000000000000640000000002108be4b50000000000020000018bcfe5687b0000018bcfe5687bffffffffffffffffffffffffffff000000033a000000066f2d31287b22737461747573223a2253484950504544227d0018000002010c7365636f6e64000e000004026b0100"
	encoded := encodeBatch(1700000000123, []record{{[]byte("o-1"), []byte(`{"status":"SHIPPED"}`)}, {nil, []byte("second")}, {[]byte("k"), nil}})
	if got := hex.EncodeToString(encoded); got != reference {
		t.Fatalf("encoded batch is\n%s\nwant\n%s", got, reference)
	}
	if count, code, reason, _ := inspectBatch(encoded); count != 3 || code != 0 {
		t.Fatalf("the reference batch is refused: code %d, %s", code, reason)
	}
}

func TestAdvertisedAddress(t *testing.T) {
	declared := definition(securitySSL)
	declared.Listen, declared.Hostnames = "127.0.0.1:19092", []string{"kafka.orders.test", "kafka-alias.orders.test"}
	parsed, err := decode(declared)
	if err != nil || parsed.host != "kafka.orders.test" || parsed.port != 19092 {
		t.Fatalf("advertised address %s:%d, %v", parsed.host, parsed.port, err)
	}
}

func TestDefinitionsAreValidated(t *testing.T) {
	valid := definition(securitySASLSSL)
	valid.Listen, valid.Hostnames = "127.0.0.1:19092", []string{"kafka.orders.test"}
	if _, err := Kind.Validate(valid); err != nil {
		t.Fatal(err)
	}
	if start, err := Kind.Start(valid.Options); err != nil || start != tlsprofile.StartDirect || !Kind.Fixtures || Kind.Name != "kafka" || Kind.Protocol != "kafka" {
		t.Fatalf("unexpected kind: start %q, %v", start, err)
	}
	const file = "service orders-kafka fixtures fixtures/kafka.yaml: "
	for name, step := range map[string]struct {
		change func(*emulators.Definition)
		want   string
	}{
		"no security":           {func(d *emulators.Definition) { d.Options = nil }, `service orders-kafka options.security is "" and must be "ssl" or "sasl_ssl"`},
		"unknown security":      {func(d *emulators.Definition) { d.Options = map[string]any{"security": "plaintext"} }, `service orders-kafka options.security is "plaintext" and must be "ssl" or "sasl_ssl"`},
		"unknown option":        {func(d *emulators.Definition) { d.Options["mode"] = "x" }, "service orders-kafka options: "},
		"no hostname":           {func(d *emulators.Definition) { d.Hostnames = nil }, "service orders-kafka has no hostname for the broker to advertise"},
		"no listen port":        {func(d *emulators.Definition) { d.Listen = "127.0.0.1" }, `service orders-kafka listen "127.0.0.1" has no port for the broker to advertise`},
		"empty fixture":         {func(d *emulators.Definition) { d.Fixture = nil }, file + "the file is empty"},
		"unknown field":         {func(d *emulators.Definition) { d.Fixture = []byte(testAccounts + "queues: []\n") }, file + "yaml: unmarshal errors:\n  line 5: field queues not found"},
		"no accounts":           {func(d *emulators.Definition) { d.Fixture = []byte(testTopics) }, file + "accounts must declare at least one account when options.security is sasl_ssl"},
		"accounts without SASL": {func(d *emulators.Definition) { d.Options = map[string]any{"security": "ssl"} }, file + "accounts must be absent when options.security is ssl"},
		"no username": {func(d *emulators.Definition) {
			d.Fixture = []byte("accounts:\n  - password_credential: orders-kafka-password\n")
		}, file + "accounts[0].username is required"},
		"unknown credential": {func(d *emulators.Definition) { d.Credentials = map[string]string{"other": "x"} }, file + `accounts[0].password_credential "orders-kafka-password" is not a Blueprint credential whose accepted_by is orders-kafka`},
		"repeated account": {func(d *emulators.Definition) {
			d.Fixture = []byte(testAccounts + "  - {username: orders, password_credential: orders-kafka-password}\n")
		}, file + `accounts[1].username "orders" is declared more than once`},
		"bad topic name": {func(d *emulators.Definition) {
			d.Fixture = []byte(testAccounts + "topics:\n  - name: 'orders events'\n")
		}, file + `topics[0].name "orders events" must be 1 to 249 letters`},
		"dot topic name": {func(d *emulators.Definition) { d.Fixture = []byte(testAccounts + "topics:\n  - name: '..'\n") }, file + `topics[0].name ".." must be`},
		"no topic name":  {func(d *emulators.Definition) { d.Fixture = []byte(testAccounts + "topics:\n  - partitions: 1\n") }, file + `topics[0].name "" must be`},
		"repeated topic": {func(d *emulators.Definition) {
			d.Fixture = []byte(testAccounts + "topics:\n  - name: a\n  - name: a\n")
		}, file + `topics[1].name "a" is declared more than once`},
		"no partitions": {func(d *emulators.Definition) {
			d.Fixture = []byte(testAccounts + "topics:\n  - {name: a, partitions: 0}\n")
		}, file + "topics[0].partitions is 0 and must be between 1 and 16"},
		"too many partitions": {func(d *emulators.Definition) {
			d.Fixture = []byte(testAccounts + "topics:\n  - {name: a, partitions: 17}\n")
		}, file + "topics[0].partitions is 17 and must be between 1 and 16"},
		"record partition": {func(d *emulators.Definition) {
			d.Fixture = []byte(testAccounts + "topics:\n  - {name: a, records: [{value: v, partition: 1}]}\n")
		}, file + "topics[0].records[0].partition is 1 and the topic has partitions 0 to 0"},
		"empty record": {func(d *emulators.Definition) {
			d.Fixture = []byte(testAccounts + "topics:\n  - {name: a, records: [{value: v}, {}]}\n")
		}, file + "topics[0].records[1] needs a key or a value"},
		"structured value": {func(d *emulators.Definition) {
			d.Fixture = []byte(testAccounts + "topics:\n  - {name: a, records: [{value: {status: SHIPPED}}]}\n")
		}, file + "yaml: unmarshal errors:"},
	} {
		changed := valid
		changed.Options = map[string]any{"security": "sasl_ssl"}
		step.change(&changed)
		if _, err := Kind.Validate(changed); err == nil || !strings.Contains(err.Error(), step.want) {
			t.Fatalf("%s: unexpected validation result: %v", name, err)
		}
		// The emulator checks again before it starts.
		if _, err := Kind.Stream(changed, nil); err == nil || !strings.Contains(err.Error(), step.want) {
			t.Fatalf("%s: the emulator started: %v", name, err)
		}
	}
}
