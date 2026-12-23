package kafka

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
)

// API keys of the calls the emulator offers.
const (
	keyProduce          int16 = 0
	keyFetch            int16 = 1
	keyListOffsets      int16 = 2
	keyMetadata         int16 = 3
	keyOffsetCommit     int16 = 8
	keyOffsetFetch      int16 = 9
	keyFindCoordinator  int16 = 10
	keyJoinGroup        int16 = 11
	keyHeartbeat        int16 = 12
	keyLeaveGroup       int16 = 13
	keySyncGroup        int16 = 14
	keySaslHandshake    int16 = 17
	keyAPIVersions      int16 = 18
	keyInitProducerID   int16 = 22
	keySaslAuthenticate int16 = 36
)

// Error codes of the Kafka protocol that the emulator answers with.
const (
	errNone                         int16 = 0
	errOffsetOutOfRange             int16 = 1
	errCorruptMessage               int16 = 2
	errUnknownTopicOrPartition      int16 = 3
	errMessageTooLarge              int16 = 10
	errInvalidRequiredAcks          int16 = 21
	errIllegalGeneration            int16 = 22
	errInconsistentGroupProtocol    int16 = 23
	errInvalidGroupID               int16 = 24
	errUnknownMemberID              int16 = 25
	errUnsupportedSaslMechanism     int16 = 33
	errIllegalSaslState             int16 = 34
	errUnsupportedVersion           int16 = 35
	errInvalidRequest               int16 = 42
	errUnsupportedForMessageFormat  int16 = 43
	errTransactionalIDNotAuthorized int16 = 53
	errSaslAuthenticationFailed     int16 = 58
	errFetchSessionIDNotFound       int16 = 70
	errMemberIDRequired             int16 = 79
	errGroupMaxSizeReached          int16 = 81
	errInvalidRecord                int16 = 87
)

// neverFlexible is the first flexible version of an API that is offered only in
// the older encoding.
const neverFlexible = math.MaxInt16

// api is one offered call. Every version from min to max is implemented;
// versions from flexible on use the flexible encoding.
//
// The lowest versions are those of an Apache Kafka 4 broker, because librdkafka
// enables a feature only when it finds particular old versions, plus
// OffsetCommit version 1, which Sarama releases without version negotiation
// send. The highest stop before the versions that address topics by ID, batch
// several groups into a call or belong to the newer consumer-group protocol,
// and cover what those Sarama releases send when pinned to a recent broker.
type api struct {
	key      int16
	name     string
	min, max int16
	flexible int16
	handle   func(s *session, ctx context.Context, version int16, r *reader) *reply
}

var apis []api

func init() {
	apis = []api{
		{keyProduce, "produce", 3, 7, neverFlexible, (*session).produce},
		{keyFetch, "fetch", 4, 11, neverFlexible, (*session).fetch},
		{keyListOffsets, "list_offsets", 1, 5, neverFlexible, (*session).listOffsets},
		{keyMetadata, "metadata", 1, 10, 9, (*session).metadata},
		{keyOffsetCommit, "offset_commit", 1, 8, 8, (*session).offsetCommit},
		{keyOffsetFetch, "offset_fetch", 1, 7, 6, (*session).offsetFetch},
		{keyFindCoordinator, "find_coordinator", 0, 3, 3, (*session).findCoordinator},
		{keyJoinGroup, "join_group", 0, 7, 6, (*session).joinGroup},
		{keyHeartbeat, "heartbeat", 0, 4, 4, (*session).heartbeat},
		{keyLeaveGroup, "leave_group", 0, 4, 4, (*session).leaveGroup},
		{keySyncGroup, "sync_group", 0, 5, 4, (*session).syncGroup},
		{keySaslHandshake, "sasl_handshake", 0, 1, neverFlexible, (*session).saslHandshake},
		{keyAPIVersions, "api_versions", 0, 4, 3, (*session).apiVersions},
		{keyInitProducerID, "init_producer_id", 0, 4, 2, (*session).initProducerID},
		{keySaslAuthenticate, "sasl_authenticate", 0, 2, 2, (*session).saslAuthenticate},
	}
}

func lookup(key int16) (api, bool) {
	for _, entry := range apis {
		if entry.key == key {
			return entry, true
		}
	}
	return api{}, false
}

// reply is how one decoded request is answered.
type reply struct {
	// detail holds the request's facts for its service_request event. It never
	// holds record contents or authentication bytes.
	detail map[string]any
	// gap says why the request is outside coverage, when it is. A respond
	// function may set it.
	gap string
	// respond applies the request to the broker's state and encodes the response
	// body. It runs under the activity exclusion.
	respond func(w *writer)
	// silent is set for a request that gets no response.
	silent bool
	// close ends the connection after the response.
	close bool
}

// session is one connection.
type session struct {
	broker     *broker
	connection *emulators.Conn
	// clientID is the name the client gave in its latest request.
	clientID string

	// authenticated is true from the start when the service needs no login.
	authenticated bool
	// mechanism is the SASL mechanism the client chose, until it authenticates.
	mechanism string
	// legacy is set while the client authenticates the way clients did before
	// SaslAuthenticate existed: SASL bytes framed by size alone.
	legacy bool
	scram  *scramExchange
}

var errConnectionEnded = errors.New("the emulator ended the connection")

// outside records a message the emulator cannot answer and ends the connection,
// which is what a broker does with a request it cannot read.
func (s *session) outside(ctx context.Context, command, reason string) error {
	if err := s.broker.runtime.Unsupported(ctx, command, reason); err != nil {
		return err
	}
	return errConnectionEnded
}

func (s *session) readFrame(ctx context.Context) ([]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(s.connection, prefix[:]); err != nil {
		return nil, err
	}
	size := int32(binary.BigEndian.Uint32(prefix[:]))
	if size < 0 || size > emulators.MaxMessageBytes {
		return nil, s.outside(ctx, "request", fmt.Sprintf("a message of %d bytes is outside the limit of %d", size, emulators.MaxMessageBytes))
	}
	frame := make([]byte, size)
	if _, err := io.ReadFull(s.connection, frame); err != nil {
		return nil, err
	}
	return frame, nil
}

// writeFrame sends one message in a single write.
func (s *session) writeFrame(body []byte) error {
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(body)), uint32(len(body)))
	_, err := s.connection.Write(append(frame, body...))
	return err
}

// request handles one request message.
func (s *session) request(ctx context.Context, frame []byte) error {
	runtime := s.broker.runtime
	r := &reader{data: frame}
	key, version, correlation := r.int16(), r.int16(), r.int32()
	if r.err != nil {
		return s.outside(ctx, "request", fmt.Sprintf("a message of %d bytes is shorter than a request header", len(frame)))
	}
	entry, offered := lookup(key)
	if !offered {
		return s.outside(ctx, fmt.Sprintf("api_key_%d", key), fmt.Sprintf("API key %d (version %d) is not offered", key, version))
	}
	if version < entry.min || version > entry.max {
		reason := fmt.Sprintf("version %d is not offered (versions %d to %d are)", version, entry.min, entry.max)
		if key != keyAPIVersions {
			// The response's layout depends on the version, so there is none to
			// answer with.
			return s.outside(ctx, entry.name, reason)
		}
		// A client that asks with a version the broker does not know is answered
		// in version 0 with the versions it may use, and asks again.
		w := &writer{}
		w.int32(correlation)
		encodeAPIVersions(w, 0, errUnsupportedVersion)
		if err := runtime.Activity(ctx, func(context.Context) error { return s.writeFrame(w.data) }); err != nil {
			return err
		}
		return runtime.Unsupported(ctx, entry.name, reason)
	}
	// The client ID keeps the older encoding in every header version.
	if clientID := r.nullableString(); clientID != nil {
		s.clientID = *clientID
	}
	r.flexible = version >= entry.flexible
	r.tags()

	if !s.authenticated && key != keyAPIVersions && key != keySaslHandshake && key != keySaslAuthenticate {
		// A broker ends a connection that sends anything else before it logs in.
		if err := runtime.Command(ctx, entry.name, map[string]any{"api_version": version, "refused": "the connection has not authenticated"}, nil); err != nil {
			return err
		}
		return errConnectionEnded
	}

	answer := entry.handle(s, ctx, version, r)
	if r.err != nil {
		return s.outside(ctx, entry.name, fmt.Sprintf("the request could not be read as version %d: %v", version, r.err))
	}
	if answer.detail == nil {
		answer.detail = map[string]any{}
	}
	answer.detail["api_version"] = version
	err := runtime.Command(ctx, entry.name, answer.detail, func(context.Context) error {
		w := &writer{}
		w.int32(correlation)
		// The response header of a flexible version ends with tagged fields,
		// except for ApiVersions, whose header never changes.
		w.flexible = r.flexible
		if key != keyAPIVersions {
			w.tags()
		}
		answer.respond(w)
		if answer.silent {
			return nil
		}
		return s.writeFrame(w.data)
	})
	if err == nil && answer.gap != "" {
		err = runtime.Unsupported(ctx, entry.name, answer.gap)
	}
	if err == nil && answer.close {
		err = errConnectionEnded
	}
	return err
}

// encodeAPIVersions writes an ApiVersions response body.
func encodeAPIVersions(w *writer, version, code int16) {
	w.int16(code)
	w.array(len(apis))
	for _, entry := range apis {
		w.int16(entry.key)
		w.int16(entry.min)
		w.int16(entry.max)
		w.tags()
	}
	if version >= 1 {
		w.int32(0) // throttle time
	}
	w.tags()
}

func (s *session) apiVersions(_ context.Context, version int16, r *reader) *reply {
	detail := map[string]any{}
	if version >= 3 {
		// The client library names itself, which identifies the TLS stack in use.
		detail["client_software_name"], detail["client_software_version"] = r.string(), r.string()
		r.tags()
	}
	return &reply{detail: detail, respond: func(w *writer) { encodeAPIVersions(w, version, errNone) }}
}
