package kafka

import (
	"context"
	"crypto/rand"
	"fmt"
	"sort"
	"time"
)

// The emulator coordinates classic consumer groups of one member. That member
// leads its group: it is told its own subscription, decides its own assignment
// and gets it back. A second member at the same time is outside coverage.

// A client that joins from version 4 on first learns its member ID and joins
// again with it. IDs handed out and not yet used are remembered up to a bound.
const maxPendingMembers = 64

type topicPartition struct {
	topic     string
	partition int32
}

// committed is one offset a group committed.
type committed struct {
	offset   int64
	epoch    int32
	metadata string
}

// member is the one member of a group.
type member struct {
	id string
	// instance is the member's static identity, when it has one.
	instance *string
	// sessions holds the open connections that have spoken for the member. A
	// client may use several, and reconnects after a level switch.
	sessions map[*session]struct{}
	timeout  time.Duration
	seen     time.Time
}

// used notes that a connection spoke for the member.
func (m *member) used(s *session) {
	m.seen = time.Now()
	m.sessions[s] = struct{}{}
}

// present reports whether the member still holds its place: a connection of
// its client is open and it has been heard from within its session timeout. A
// member whose client went away without leaving makes room at once.
func (m *member) present() bool {
	return len(m.sessions) > 0 && time.Since(m.seen) <= m.timeout
}

// replaces reports whether a join without a member ID comes from the client
// that is already the member, starting over.
func (m *member) replaces(s *session, instance *string) bool {
	_, attached := m.sessions[s]
	return attached || (instance != nil && m.instance != nil && *instance == *m.instance)
}

type group struct {
	member  *member
	pending map[string]struct{}
	// generation counts the times the member joined.
	generation   int32
	protocolType string
	protocol     string
	assignment   []byte
	offsets      map[topicPartition]committed
}

// group returns a group, creating it on first use. The caller holds b.mu.
func (b *broker) group(id string) *group {
	found := b.groups[id]
	if found == nil {
		found = &group{pending: map[string]struct{}{}, offsets: map[topicPartition]committed{}}
		b.groups[id] = found
	}
	return found
}

// membership checks that a request comes from a group's member in its current
// generation. The caller holds b.mu.
func (b *broker) membership(groupID, memberID string, generation int32) (*group, int16) {
	found := b.groups[groupID]
	switch {
	case found == nil || found.member == nil || found.member.id != memberID:
		return found, errUnknownMemberID
	case found.generation != generation:
		return found, errIllegalGeneration
	}
	return found, errNone
}

// detach forgets a closed connection.
func (b *broker) detach(s *session) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, found := range b.groups {
		if found.member != nil {
			delete(found.member.sessions, s)
		}
	}
}

// join admits the group's one member, or renews it, and starts a generation.
// It returns the member's ID, which is new when the request had none.
func (g *group) join(s *session, id string, instance *string, timeout time.Duration, twoStep bool) (string, int16) {
	current := g.member
	_, pending := g.pending[id]
	renewing := current != nil && current.id == id
	if id != "" && !renewing && !pending {
		return id, errUnknownMemberID
	}
	if !renewing {
		if current != nil && current.present() && !current.replaces(s, instance) {
			return id, errGroupMaxSizeReached
		}
		if id == "" {
			name := s.clientID
			if name == "" {
				name = "member"
			}
			id = name + "-" + rand.Text()
			// A member with a static identity is admitted at once, as on a broker.
			if twoStep && instance == nil {
				if len(g.pending) >= maxPendingMembers {
					clear(g.pending)
				}
				g.pending[id] = struct{}{}
				return id, errMemberIDRequired
			}
		}
		delete(g.pending, id)
		current = &member{id: id, sessions: map[*session]struct{}{}}
		g.member = current
	}
	current.instance, current.timeout = instance, timeout
	current.used(s)
	g.generation++
	g.assignment = nil
	return id, errNone
}

func (s *session) joinGroup(_ context.Context, version int16, r *reader) *reply {
	b := s.broker
	type offer struct {
		name     string
		metadata []byte
	}
	groupID, timeout := r.string(), r.int32()
	if version >= 1 {
		r.int32() // rebalance timeout: one member never waits for another
	}
	memberID := r.string()
	var instance *string
	if version >= 5 {
		instance = r.nullableString()
	}
	protocolType := r.string()
	var offers []offer
	r.each(func() {
		offers = append(offers, offer{name: r.string(), metadata: r.bytes()})
		r.tags()
	})
	r.tags()
	answer := &reply{detail: map[string]any{"group": groupID, "member_id": memberID, "protocol_type": protocolType}}
	answer.respond = func(w *writer) {
		code, generation, assigned := errNone, int32(-1), memberID
		b.mu.Lock()
		switch {
		case groupID == "":
			code = errInvalidGroupID
		case len(offers) == 0:
			code = errInconsistentGroupProtocol
		default:
			found := b.group(groupID)
			if assigned, code = found.join(s, memberID, instance, time.Duration(timeout)*time.Millisecond, version >= 4); code == errNone {
				// The one member's first choice is the group's protocol.
				generation, found.protocolType, found.protocol = found.generation, protocolType, offers[0].name
			}
		}
		b.mu.Unlock()
		if code == errGroupMaxSizeReached {
			answer.gap = fmt.Sprintf("group %q already has a member; a second member is outside coverage", groupID)
		}

		joined := code == errNone
		if version >= 2 {
			w.int32(0) // throttle time
		}
		w.int16(code)
		w.int32(generation)
		// The protocol type and, from version 7, the protocol name are null
		// unless the member joined.
		switch {
		case !joined && version >= 7:
			w.nullableString(nil)
			w.nullableString(nil)
		case !joined:
			w.string("")
		default:
			if version >= 7 {
				w.string(protocolType)
			}
			w.string(offers[0].name)
		}
		if !joined {
			w.string("") // leader
			w.string(assigned)
			w.array(0)
			w.tags()
			return
		}
		// The member leads, and the members it is to assign are itself.
		w.string(assigned)
		w.string(assigned)
		w.array(1)
		w.string(assigned)
		if version >= 5 {
			w.nullableString(instance)
		}
		w.bytes(offers[0].metadata)
		w.tags()
		w.tags()
	}
	return answer
}

func (s *session) syncGroup(_ context.Context, version int16, r *reader) *reply {
	b := s.broker
	groupID, generation, memberID := r.string(), r.int32(), r.string()
	if version >= 3 {
		r.nullableString() // static identity
	}
	var protocolType, protocol *string
	if version >= 5 {
		protocolType, protocol = r.nullableString(), r.nullableString()
	}
	var assignment []byte
	r.each(func() {
		// The leader sends every member's assignment; its own is the only one.
		if id, data := r.string(), r.bytes(); id == memberID {
			assignment = append([]byte{}, data...)
		}
		r.tags()
	})
	r.tags()
	answer := &reply{detail: map[string]any{"group": groupID, "member_id": memberID, "generation": generation}}
	answer.respond = func(w *writer) {
		b.mu.Lock()
		found, code := b.membership(groupID, memberID, generation)
		var assigned []byte
		switch {
		case code != errNone:
		case (protocolType != nil && *protocolType != found.protocolType) || (protocol != nil && *protocol != found.protocol):
			code = errInconsistentGroupProtocol
		default:
			if assignment != nil {
				found.assignment = assignment
			}
			found.member.used(s)
			assigned = found.assignment
		}
		b.mu.Unlock()

		if version >= 1 {
			w.int32(0) // throttle time
		}
		w.int16(code)
		if version >= 5 {
			if code == errNone {
				w.string(found.protocolType)
				w.string(found.protocol)
			} else {
				w.nullableString(nil)
				w.nullableString(nil)
			}
		}
		w.bytes(assigned)
		w.tags()
	}
	return answer
}

func (s *session) heartbeat(_ context.Context, version int16, r *reader) *reply {
	b := s.broker
	groupID, generation, memberID := r.string(), r.int32(), r.string()
	if version >= 3 {
		r.nullableString() // static identity
	}
	r.tags()
	answer := &reply{detail: map[string]any{"group": groupID, "member_id": memberID, "generation": generation}}
	answer.respond = func(w *writer) {
		b.mu.Lock()
		found, code := b.membership(groupID, memberID, generation)
		if code == errNone {
			found.member.used(s)
		}
		b.mu.Unlock()
		if version >= 1 {
			w.int32(0) // throttle time
		}
		w.int16(code)
		w.tags()
	}
	return answer
}

func (s *session) leaveGroup(_ context.Context, version int16, r *reader) *reply {
	b := s.broker
	type leaver struct {
		id       string
		instance *string
		code     int16
	}
	groupID := r.string()
	var leavers []*leaver
	if version < 3 {
		leavers = append(leavers, &leaver{id: r.string()})
	} else {
		r.each(func() {
			leavers = append(leavers, &leaver{id: r.string(), instance: r.nullableString()})
			r.tags()
		})
	}
	r.tags()
	answer := &reply{detail: map[string]any{"group": groupID}}
	answer.respond = func(w *writer) {
		b.mu.Lock()
		found := b.groups[groupID]
		for _, leaving := range leavers {
			leaving.code = errUnknownMemberID
			if found == nil || found.member == nil {
				continue
			}
			// A static member may leave by its identity alone.
			static := leaving.id == "" && leaving.instance != nil && found.member.instance != nil && *leaving.instance == *found.member.instance
			if leaving.id == found.member.id || static {
				leaving.code, found.member, found.assignment = errNone, nil, nil
			}
		}
		b.mu.Unlock()

		if version >= 1 {
			w.int32(0) // throttle time
		}
		if version < 3 {
			w.int16(leavers[0].code)
			return
		}
		w.int16(errNone)
		w.array(len(leavers))
		for _, leaving := range leavers {
			w.string(leaving.id)
			w.nullableString(leaving.instance)
			w.int16(leaving.code)
			w.tags()
		}
		w.tags()
	}
	return answer
}

func (s *session) offsetCommit(_ context.Context, version int16, r *reader) *reply {
	b := s.broker
	type commit struct {
		partition int32
		committed
		code int16
	}
	type commitTopic struct {
		name       string
		partitions []*commit
	}
	groupID, generation, memberID := r.string(), r.int32(), r.string()
	if version >= 7 {
		r.nullableString() // static identity
	}
	if version >= 2 && version <= 4 {
		r.int64() // retention time: committed offsets last for the session
	}
	var topics []commitTopic
	var missing undeclared
	evidence := []map[string]any{}
	r.each(func() {
		entry := commitTopic{name: r.string()}
		r.each(func() {
			part := &commit{partition: r.int32(), committed: committed{offset: r.int64(), epoch: -1}}
			if version >= 6 {
				part.epoch = r.int32()
			}
			if version == 1 {
				r.int64() // commit timestamp
			}
			if metadata := r.nullableString(); metadata != nil {
				part.metadata = *metadata
			}
			r.tags()
			if !b.declared(entry.name, part.partition) {
				part.code = errUnknownTopicOrPartition
				missing.add(entry.name, part.partition)
			}
			entry.partitions = append(entry.partitions, part)
			evidence = append(evidence, map[string]any{"topic": entry.name, "partition": part.partition, "offset": part.offset})
		})
		r.tags()
		topics = append(topics, entry)
	})
	r.tags()
	answer := &reply{detail: map[string]any{"group": groupID, "member_id": memberID, "generation": generation, "partitions": evidence}, gap: missing.gap()}
	answer.respond = func(w *writer) {
		b.mu.Lock()
		found, code := b.groups[groupID], errNone
		switch {
		case groupID == "":
			code = errInvalidGroupID
		case memberID == "" && generation < 0:
			// A consumer that assigns its own partitions commits without a
			// membership, which a broker allows only while the group has no member.
			if found != nil && found.member != nil && found.member.present() {
				code = errUnknownMemberID
			}
		default:
			if found, code = b.membership(groupID, memberID, generation); code == errNone {
				found.member.used(s)
			}
		}
		for _, entry := range topics {
			for _, part := range entry.partitions {
				if code != errNone {
					part.code = code
				}
				if part.code == errNone {
					b.group(groupID).offsets[topicPartition{entry.name, part.partition}] = part.committed
				}
			}
		}
		b.mu.Unlock()

		if version >= 3 {
			w.int32(0) // throttle time
		}
		w.array(len(topics))
		for _, entry := range topics {
			w.string(entry.name)
			w.array(len(entry.partitions))
			for _, part := range entry.partitions {
				w.int32(part.partition)
				w.int16(part.code)
				w.tags()
			}
			w.tags()
		}
		w.tags()
	}
	return answer
}

func (s *session) offsetFetch(_ context.Context, version int16, r *reader) *reply {
	b := s.broker
	groupID := r.string()
	var wanted []topicPartition
	// From version 2 a null list asks for every offset the group committed.
	count := r.each(func() {
		name := r.string()
		r.each(func() { wanted = append(wanted, topicPartition{name, r.int32()}) })
		r.tags()
	})
	if version >= 7 {
		r.bool() // require stable offsets: without transactions every offset is
	}
	r.tags()
	var missing undeclared
	evidence := []map[string]any{}
	for _, key := range wanted {
		if !b.declared(key.topic, key.partition) {
			missing.add(key.topic, key.partition)
		}
		evidence = append(evidence, map[string]any{"topic": key.topic, "partition": key.partition})
	}
	detail := map[string]any{"group": groupID, "partitions": evidence}
	if count < 0 {
		detail = map[string]any{"group": groupID, "all_partitions": true}
	}
	answer := &reply{detail: detail, gap: missing.gap()}
	answer.respond = func(w *writer) {
		b.mu.Lock()
		found := b.groups[groupID]
		offsets := map[topicPartition]committed{}
		if found != nil {
			offsets = found.offsets
		}
		if count < 0 {
			for key := range offsets {
				wanted = append(wanted, key)
			}
			sort.Slice(wanted, func(i, j int) bool {
				if wanted[i].topic != wanted[j].topic {
					return wanted[i].topic < wanted[j].topic
				}
				return wanted[i].partition < wanted[j].partition
			})
		}
		// Group the partitions by topic, in the order they were asked for.
		var names []string
		byTopic := map[string][]topicPartition{}
		for _, key := range wanted {
			if _, seen := byTopic[key.topic]; !seen {
				names = append(names, key.topic)
			}
			byTopic[key.topic] = append(byTopic[key.topic], key)
		}
		if version >= 3 {
			w.int32(0) // throttle time
		}
		w.array(len(names))
		for _, name := range names {
			w.string(name)
			w.array(len(byTopic[name]))
			for _, key := range byTopic[name] {
				// A partition with no committed offset answers -1 and no error.
				stored, code := committed{offset: -1, epoch: -1}, errNone
				if !b.declared(key.topic, key.partition) {
					code = errUnknownTopicOrPartition
				} else if kept, exists := offsets[key]; exists {
					stored = kept
				}
				w.int32(key.partition)
				w.int64(stored.offset)
				if version >= 5 {
					w.int32(stored.epoch)
				}
				w.string(stored.metadata)
				w.int16(code)
				w.tags()
			}
			w.tags()
		}
		b.mu.Unlock()
		if version >= 2 {
			w.int16(errNone)
		}
		w.tags()
	}
	return answer
}
