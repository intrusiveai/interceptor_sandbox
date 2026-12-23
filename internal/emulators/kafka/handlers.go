package kafka

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
)

// A fetch that finds no data waits for some, for as long as the consumer asks
// but never longer than this. It is a variable only so that a test can shorten
// it.
var maxFetchWait = 5 * time.Second

// undeclared names what a request used that the fixture does not declare.
type undeclared []string

func (u *undeclared) add(name string, partition int32) {
	*u = append(*u, fmt.Sprintf("%s[%d]", name, partition))
}

// gap describes the use as one coverage gap, naming at most a few.
func (u undeclared) gap() string {
	if len(u) == 0 {
		return ""
	}
	listed, more := []string(u), ""
	if len(listed) > 8 {
		listed, more = listed[:8], fmt.Sprintf(" and %d more", len(u)-8)
	}
	return fmt.Sprintf("the fixture does not declare %s%s; topics are not created on demand", strings.Join(listed, ", "), more)
}

func (s *session) metadata(_ context.Context, version int16, r *reader) *reply {
	b := s.broker
	// A null list asks for every topic.
	names, detail := b.names, map[string]any{"all_topics": true}
	requested := []string{}
	count := r.each(func() {
		if version >= 10 {
			r.take(16) // topic ID: no offered version addresses a topic by it
		}
		name := r.nullableString()
		if name == nil {
			r.fail("a topic has no name")
			return
		}
		requested = append(requested, *name)
		r.tags()
	})
	if count >= 0 {
		names, detail = requested, map[string]any{"topics": requested}
	}
	if version >= 4 {
		r.bool() // allow topic creation: topics are never created
	}
	if version >= 8 {
		// Authorized operations are not reported; "unknown" is answered below.
		r.bool()
		r.bool()
	}
	r.tags()
	var unknown []string
	for _, name := range names {
		if b.topics[name] == nil {
			unknown = append(unknown, name)
		}
	}
	answer := &reply{detail: detail}
	if len(unknown) > 0 {
		answer.gap = fmt.Sprintf("the fixture does not declare topic %s; topics are not created on demand", strings.Join(unknown, ", "))
	}
	answer.respond = func(w *writer) {
		if version >= 3 {
			w.int32(0) // throttle time
		}
		w.array(1)
		w.int32(nodeID)
		w.string(b.host)
		w.int32(b.port)
		w.nullableString(nil) // rack
		w.tags()
		if version >= 2 {
			cluster := clusterID
			w.nullableString(&cluster)
		}
		w.int32(nodeID) // controller
		w.array(len(names))
		for _, name := range names {
			entry := b.topics[name]
			if entry == nil {
				entry = &topic{}
				w.int16(errUnknownTopicOrPartition)
			} else {
				w.int16(errNone)
			}
			w.string(name)
			if version >= 10 {
				w.data = append(w.data, entry.id[:]...)
			}
			w.bool(false) // internal
			w.array(len(entry.partitions))
			for index := range entry.partitions {
				w.int16(errNone)
				w.int32(int32(index))
				w.int32(nodeID) // leader
				if version >= 7 {
					w.int32(leaderEpoch)
				}
				// The one broker is every partition's only replica.
				for range 2 {
					w.array(1)
					w.int32(nodeID)
				}
				if version >= 5 {
					w.array(0) // offline replicas
				}
				w.tags()
			}
			if version >= 8 {
				w.int32(math.MinInt32) // topic authorized operations: unknown
			}
			w.tags()
		}
		if version >= 8 {
			w.int32(math.MinInt32) // cluster authorized operations: unknown
		}
		w.tags()
	}
	return answer
}

func (s *session) findCoordinator(_ context.Context, version int16, r *reader) *reply {
	key, keyType := r.string(), int8(0)
	if version >= 1 {
		keyType = r.int8()
	}
	r.tags()
	answer := &reply{detail: map[string]any{"key": key, "key_type": keyType}}
	code, message := errNone, ""
	switch {
	case keyType == 1:
		code, message = errTransactionalIDNotAuthorized, "transactions are outside coverage"
	case keyType != 0:
		code, message = errInvalidRequest, fmt.Sprintf("coordinator key type %d is outside coverage", keyType)
	}
	answer.gap = message
	answer.respond = func(w *writer) {
		b := s.broker
		node, host, port := int32(nodeID), b.host, b.port
		if code != errNone {
			node, host, port = -1, "", -1
		}
		if version >= 1 {
			w.int32(0) // throttle time
		}
		w.int16(code)
		if version >= 1 {
			if code == errNone {
				w.nullableString(nil)
			} else {
				w.nullableString(&message)
			}
		}
		w.int32(node)
		w.string(host)
		w.int32(port)
		w.tags()
	}
	return answer
}

func (s *session) initProducerID(_ context.Context, version int16, r *reader) *reply {
	transactional := r.nullableString() != nil
	r.int32() // transaction timeout
	if version >= 3 {
		// The producer's current ID and epoch. A broker ignores both for a
		// producer without a transactional ID and assigns a new ID.
		r.int64()
		r.int16()
	}
	r.tags()
	answer := &reply{detail: map[string]any{"transactional": transactional}}
	if transactional {
		answer.gap = "transactions are outside coverage"
	}
	answer.respond = func(w *writer) {
		b := s.broker
		code, id, epoch := errNone, int64(-1), int16(-1)
		if transactional {
			code = errTransactionalIDNotAuthorized
		} else {
			b.mu.Lock()
			b.producers++
			id, epoch = b.producers, 0
			b.mu.Unlock()
		}
		w.int32(0) // throttle time
		w.int16(code)
		w.int64(id)
		w.int16(epoch)
		w.tags()
	}
	return answer
}

func (s *session) produce(_ context.Context, version int16, r *reader) *reply {
	b := s.broker
	type produced struct {
		partition int32
		data      []byte
		records   int32
		code      int16
	}
	type producedTopic struct {
		name       string
		partitions []*produced
	}
	transactional := r.nullableString() != nil
	acks := r.int16()
	r.int32() // timeout: an append never waits
	var topics []producedTopic
	r.each(func() {
		entry := producedTopic{name: r.string()}
		r.each(func() {
			entry.partitions = append(entry.partitions, &produced{partition: r.int32(), data: r.bytes()})
		})
		topics = append(topics, entry)
	})
	answer := &reply{silent: acks == 0}
	if r.err != nil {
		return answer
	}

	var missing undeclared
	var outside []string
	if transactional {
		outside = append(outside, "transactions are outside coverage")
	}
	evidence := []map[string]any{}
	for _, entry := range topics {
		for _, part := range entry.partitions {
			fact := map[string]any{"topic": entry.name, "partition": part.partition, "payload": emulators.Payload(part.data)}
			switch {
			case acks < -1 || acks > 1:
				part.code = errInvalidRequiredAcks
			case transactional:
				part.code = errTransactionalIDNotAuthorized
			case !b.declared(entry.name, part.partition):
				part.code = errUnknownTopicOrPartition
				missing.add(entry.name, part.partition)
			case int64(len(part.data)) > b.runtime.MaxBlobBytes:
				part.code = errMessageTooLarge
			default:
				var reason string
				var uncovered bool
				if part.records, part.code, reason, uncovered = inspectBatch(part.data); uncovered {
					outside = append(outside, reason)
				}
			}
			if part.code == errNone {
				fact["record_count"] = part.records
			} else {
				fact["error_code"] = part.code
				// A producer that asked for no response learns of a failure
				// only by losing its connection.
				answer.close = answer.silent
			}
			evidence = append(evidence, fact)
		}
	}
	if reason := missing.gap(); reason != "" {
		outside = append(outside, reason)
	}
	answer.detail = map[string]any{"acks": acks, "partitions": evidence}
	answer.gap = strings.Join(outside, "; ")
	answer.respond = func(w *writer) {
		b.mu.Lock()
		appended := false
		bases := map[*produced]int64{}
		for _, entry := range topics {
			for _, part := range entry.partitions {
				if part.code == errNone {
					bases[part], appended = b.log(entry.name, part.partition).append(part.data, part.records), true
				}
			}
		}
		if appended {
			close(b.appended)
			b.appended = make(chan struct{})
		}
		b.mu.Unlock()

		w.array(len(topics))
		for _, entry := range topics {
			w.string(entry.name)
			w.array(len(entry.partitions))
			for _, part := range entry.partitions {
				base, start := int64(-1), int64(-1)
				if part.code == errNone {
					base, start = bases[part], 0
				}
				w.int32(part.partition)
				w.int16(part.code)
				w.int64(base)
				w.int64(-1) // log append time: records keep their producer's time
				if version >= 5 {
					w.int64(start) // log start offset
				}
			}
		}
		w.int32(0) // throttle time
	}
	return answer
}

func (s *session) listOffsets(_ context.Context, version int16, r *reader) *reply {
	b := s.broker
	type listed struct {
		partition int32
		timestamp int64
		code      int16
	}
	type listedTopic struct {
		name       string
		partitions []*listed
	}
	r.int32() // replica ID
	if version >= 2 {
		r.int8() // isolation level: without transactions both read the same
	}
	var topics []listedTopic
	r.each(func() {
		entry := listedTopic{name: r.string()}
		r.each(func() {
			part := &listed{partition: r.int32()}
			if version >= 4 {
				r.int32() // leader epoch
			}
			part.timestamp = r.int64()
			entry.partitions = append(entry.partitions, part)
		})
		topics = append(topics, entry)
	})
	answer := &reply{}
	if r.err != nil {
		return answer
	}
	var missing undeclared
	var outside []string
	evidence := []map[string]any{}
	for _, entry := range topics {
		for _, part := range entry.partitions {
			switch {
			case !b.declared(entry.name, part.partition):
				part.code = errUnknownTopicOrPartition
				missing.add(entry.name, part.partition)
			case part.timestamp != -1 && part.timestamp != -2:
				// Finding an offset by time would mean decoding stored batches.
				part.code = errUnsupportedForMessageFormat
				outside = append(outside, fmt.Sprintf("an offset lookup by timestamp (%d) is outside coverage, which is the earliest (-2) and latest (-1) offsets", part.timestamp))
			}
			evidence = append(evidence, map[string]any{"topic": entry.name, "partition": part.partition, "timestamp": part.timestamp})
		}
	}
	if reason := missing.gap(); reason != "" {
		outside = append(outside, reason)
	}
	answer.detail = map[string]any{"partitions": evidence}
	answer.gap = strings.Join(outside, "; ")
	answer.respond = func(w *writer) {
		if version >= 2 {
			w.int32(0) // throttle time
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		w.array(len(topics))
		for _, entry := range topics {
			w.string(entry.name)
			w.array(len(entry.partitions))
			for _, part := range entry.partitions {
				offset, epoch := int64(-1), int32(-1)
				if part.code == errNone {
					epoch = leaderEpoch
					// The log starts at 0; the latest offset is the next one to be written.
					if offset = 0; part.timestamp == -1 {
						offset = b.log(entry.name, part.partition).end
					}
				}
				w.int32(part.partition)
				w.int16(part.code)
				w.int64(-1) // timestamp: none for the two special offsets
				w.int64(offset)
				if version >= 4 {
					w.int32(epoch)
				}
			}
		}
	}
	return answer
}

func (s *session) fetch(ctx context.Context, version int16, r *reader) *reply {
	b := s.broker
	type fetched struct {
		partition int32
		offset    int64
		limit     int32
		code      int16
		high      int64
		data      []byte
		batches   int
	}
	type fetchedTopic struct {
		name       string
		partitions []*fetched
	}
	r.int32() // replica ID: -1 for a consumer
	maxWait, minBytes, maxBytes := r.int32(), r.int32(), r.int32()
	readCommitted := r.int8() == 1
	sessionEpoch := int32(-1)
	if version >= 7 {
		r.int32() // fetch session ID
		sessionEpoch = r.int32()
	}
	var topics []fetchedTopic
	r.each(func() {
		entry := fetchedTopic{name: r.string()}
		r.each(func() {
			part := &fetched{partition: r.int32()}
			if version >= 9 {
				r.int32() // leader epoch
			}
			part.offset = r.int64()
			if version >= 5 {
				r.int64() // log start offset, which only a follower sends
			}
			part.limit = r.int32()
			entry.partitions = append(entry.partitions, part)
		})
		topics = append(topics, entry)
	})
	if version >= 7 {
		// Partitions removed from a fetch session.
		r.each(func() {
			r.string()
			r.each(func() { r.int32() })
		})
	}
	if version >= 11 {
		r.string() // rack
	}
	answer := &reply{}
	if r.err != nil {
		return answer
	}

	// The emulator keeps no fetch sessions: it answers every request with
	// session 0, so a consumer sends its full partition list each time. A request
	// that continues a session therefore names one that does not exist.
	failure := errNone
	if sessionEpoch > 0 {
		failure, topics = errFetchSessionIDNotFound, nil
	}

	// Wait outside the activity exclusion, so that a waiting consumer does not
	// hold up a level switch.
	deadline := time.Now().Add(min(time.Duration(maxWait)*time.Millisecond, maxFetchWait))
	var missing undeclared
	for {
		total, failed := 0, failure != errNone
		missing = nil
		b.mu.Lock()
		for _, entry := range topics {
			for _, part := range entry.partitions {
				log := b.log(entry.name, part.partition)
				part.code, part.high, part.data, part.batches = errNone, -1, nil, 0
				switch {
				case log == nil:
					part.code, failed = errUnknownTopicOrPartition, true
					missing.add(entry.name, part.partition)
				case part.offset < 0 || part.offset > log.end:
					part.code, failed = errOffsetOutOfRange, true
				default:
					part.high = log.end
					// The first batch of a response is sent whatever its size.
					part.data, part.batches = log.read(part.offset, int(min(part.limit, maxBytes-int32(total))), total == 0)
					total += len(part.data)
				}
			}
		}
		appended := b.appended
		b.mu.Unlock()
		wait := time.Until(deadline)
		if failed || total >= int(minBytes) || len(topics) == 0 || wait <= 0 {
			break
		}
		timer := time.NewTimer(wait)
		select {
		case <-appended:
		case <-timer.C:
		case <-ctx.Done():
			deadline = time.Now()
		}
		timer.Stop()
	}

	evidence := []map[string]any{}
	for _, entry := range topics {
		for _, part := range entry.partitions {
			fact := map[string]any{"topic": entry.name, "partition": part.partition, "offset": part.offset, "batches": part.batches, "bytes": len(part.data)}
			if part.code != errNone {
				fact["error_code"] = part.code
			}
			evidence = append(evidence, fact)
		}
	}
	answer.detail = map[string]any{"partitions": evidence}
	answer.gap = missing.gap()
	answer.respond = func(w *writer) {
		w.int32(0) // throttle time
		if version >= 7 {
			w.int16(failure)
			w.int32(0) // fetch session ID: none
		}
		w.array(len(topics))
		for _, entry := range topics {
			w.string(entry.name)
			w.array(len(entry.partitions))
			for _, part := range entry.partitions {
				start := int64(0)
				if part.code != errNone {
					start = -1
				}
				w.int32(part.partition)
				w.int16(part.code)
				w.int64(part.high)
				w.int64(part.high) // last stable offset: no transaction is ever open
				if version >= 5 {
					w.int64(start) // log start offset
				}
				// Aborted transactions: none. A broker sends null unless the
				// consumer reads only committed records.
				if readCommitted {
					w.array(0)
				} else {
					w.array(-1)
				}
				if version >= 11 {
					w.int32(-1) // preferred read replica
				}
				w.bytes(part.data)
			}
		}
	}
	return answer
}
