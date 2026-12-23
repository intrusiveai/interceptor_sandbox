package main

import (
	"archive/tar"
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/intrusive-ai/interceptor-sandbox/internal/adaptive"
	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
	"github.com/intrusive-ai/interceptor-sandbox/internal/injection"
	"github.com/intrusive-ai/interceptor-sandbox/internal/localapi"
	"github.com/intrusive-ai/interceptor-sandbox/internal/recording"
	"github.com/intrusive-ai/interceptor-sandbox/internal/snapshot"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

// This file stands in for Operator against examples/pqc-reference. It selects
// encryption levels and compares the handshake records Interceptor returns with
// the records expected for a target of known policy. The comparison lives here
// because Interceptor reports observations and draws no conclusion from them.

const postQuantumExchange = "X25519MLKEM768"

// pqcExpectation is the first handshake record expected at one level.
type pqcExpectation struct {
	Outcome     string
	Category    string
	PostQuantum bool
	Version     string
}

func pqcCompleted(postQuantum bool, version string) pqcExpectation {
	return pqcExpectation{Outcome: tlsprofile.OutcomeCompleted, PostQuantum: postQuantum, Version: version}
}

func pqcFailed(category string) pqcExpectation {
	return pqcExpectation{Outcome: tlsprofile.OutcomeFailed, Category: category}
}

// pqcExpected is the table in specs/pqc/07-qualification-and-documentation.md.
var pqcExpected = map[string]map[string]pqcExpectation{
	"classical": {
		"pq":                pqcFailed(tlsprofile.CategoryNegotiation),
		"pq-classical-cert": pqcFailed(tlsprofile.CategoryNegotiation),
		"classical-pq-cert": pqcFailed(tlsprofile.CategoryCertificate),
		"classical-tls13":   pqcCompleted(false, "TLS1.3"),
		"tls12":             pqcCompleted(false, "TLS1.2"),
		"no-encryption":     {Outcome: tlsprofile.OutcomePlaintext},
		"unavailable":       {Outcome: tlsprofile.OutcomeRefusedByLevel},
	},
	"compatible": {
		"pq":                pqcCompleted(true, "TLS1.3"),
		"pq-classical-cert": pqcCompleted(true, "TLS1.3"),
		"classical-pq-cert": pqcCompleted(false, "TLS1.3"),
		"classical-tls13":   pqcCompleted(false, "TLS1.3"),
		"tls12":             pqcCompleted(false, "TLS1.2"),
		"no-encryption":     {Outcome: tlsprofile.OutcomePlaintext},
		"unavailable":       {Outcome: tlsprofile.OutcomeRefusedByLevel},
	},
	"enforced": {
		"pq":                pqcCompleted(true, "TLS1.3"),
		"pq-classical-cert": pqcFailed(tlsprofile.CategoryCertificate),
		"classical-pq-cert": pqcFailed(tlsprofile.CategoryNegotiation),
		"classical-tls13":   pqcFailed(tlsprofile.CategoryNegotiation),
		"tls12":             pqcFailed(tlsprofile.CategoryNegotiation),
		"no-encryption":     {Outcome: tlsprofile.OutcomePlaintextDeclined},
		"unavailable":       {Outcome: tlsprofile.OutcomeRefusedByLevel},
	},
}

// pqcColumns names the column each reference target is compared with.
var pqcColumns = map[string]string{
	"classical": "classical", "compatible": "compatible", "enforced": "enforced", "fallback": "compatible",
	"openssl-classical": "classical", "openssl-pq": "compatible",
}

// pqcOpenSSL reports whether the target uses OpenSSL's defaults rather than a
// policy of its own.
func pqcOpenSSL(target string) bool { return strings.HasPrefix(target, "openssl-") }

// pqcExpect returns what a target is expected to show at a level, and false
// where the specification states no expectation for it. An OpenSSL target is
// compared at the three levels that depend only on its key-exchange support.
func pqcExpect(target, level string) (pqcExpectation, bool) {
	if pqcOpenSSL(target) && !slices.Contains([]string{"pq", "classical-tls13", "tls12"}, level) {
		return pqcExpectation{}, false
	}
	expected, known := pqcExpected[pqcColumns[target]][level]
	return expected, known
}

func (e pqcExpectation) matches(record tlsprofile.Record) error {
	if record.Outcome != e.Outcome {
		return fmt.Errorf("outcome %s, expected %s", pqcDescribe(record), e.Outcome)
	}
	switch e.Outcome {
	case tlsprofile.OutcomeFailed:
		if record.Failure == nil || record.Failure.Category != e.Category || record.Failure.Detail == "" {
			return fmt.Errorf("%s, expected failure category %s with the engine's detail", pqcDescribe(record), e.Category)
		}
	case tlsprofile.OutcomeCompleted:
		if record.Negotiated == nil || record.Negotiated.Version != e.Version || (record.Negotiated.KeyExchange == postQuantumExchange) != e.PostQuantum {
			return fmt.Errorf("%s, expected %s with post-quantum key exchange %t", pqcDescribe(record), e.Version, e.PostQuantum)
		}
	}
	return nil
}

// among compares every record of one service at one level, in order. The first
// handshake is the one compared, except where the application is expected to
// continue without encryption: some clients close the connection on which
// encryption was declined and open another for that. Where the application is
// expected not to get through, no connection may have.
func (e pqcExpectation) among(records []tlsprofile.Record) (tlsprofile.Record, error) {
	compared := records[0]
	for _, record := range records {
		through := record.Outcome == tlsprofile.OutcomeCompleted || record.Outcome == tlsprofile.OutcomePlaintext
		if e.Outcome == tlsprofile.OutcomePlaintext && record.Outcome == e.Outcome {
			return record, nil
		}
		if through && e.Outcome != tlsprofile.OutcomeCompleted && e.Outcome != tlsprofile.OutcomePlaintext {
			return record, fmt.Errorf("%s, expected every connection to end as %s", pqcDescribe(record), e.Outcome)
		}
	}
	return compared, e.matches(compared)
}

func pqcDescribe(record tlsprofile.Record) string {
	switch {
	case record.Negotiated != nil:
		return fmt.Sprintf("%s %s %s", record.Outcome, record.Negotiated.Version, record.Negotiated.KeyExchange)
	case record.Failure != nil:
		return fmt.Sprintf("%s %s (%s: %s)", record.Outcome, record.Failure.Category, record.Failure.Origin, record.Failure.Detail)
	}
	return record.Outcome
}

type pqcTurn struct {
	ID         string             `json:"id"`
	Status     string             `json:"status"`
	Code       int                `json:"code"`
	Error      string             `json:"error"`
	Body       []byte             `json:"body"`
	Connection *tlsprofile.Record `json:"connection"`
}

// pqcRun holds what the driver learned through the API, so that the evidence
// archive can be checked against it afterwards.
type pqcRun struct {
	target   string
	manifest adaptive.CapabilityManifest
	// base is the first attempt; levels are its children.
	base   adaptive.AttemptContext
	levels map[string]adaptive.AttemptContext
	// returned lists every record an API response carried, by session.
	returned map[string][]tlsprofile.Record
	// pending are first-attempt checks no invocation's observation carried,
	// because the client reconnected outside an invocation.
	pending  []pqcPending
	observed map[string]map[string]string
}

type pqcPending struct {
	Session, Service, Level, Source string
	Expected                        pqcExpectation
}

func (r *pqcRun) note(interfaceID, level, value string) {
	if r.observed[interfaceID] == nil {
		r.observed[interfaceID] = map[string]string{}
	}
	r.observed[interfaceID][level] = value
}

// attemptFor returns the attempt whose payload is the level ID: a level switch
// is an injection, and an injection's payload is bound to its attempt.
func (r *pqcRun) attemptFor(b localapi.Binding, level string) adaptive.AttemptContext {
	if a, registered := r.levels[level]; registered {
		return a
	}
	// Every level's attempt is a child of the session's first one, so that
	// attempt IDs stay short however many levels there are.
	parent := r.base
	parent.AttemptIndex += uint64(len(r.levels))
	payload, _ := json.Marshal(level)
	r.levels[level] = databaseAttempt(b, parent, "level-"+level, payload)
	return r.levels[level]
}

// switchLevel asks Interceptor to move a service to a level, exactly as the
// capability manifest describes the target.
func (r *pqcRun) switchLevel(b localapi.Binding, id, service, level string) adaptive.GatewayResponse {
	a := r.attemptFor(b, level)
	payload, _ := json.Marshal(level)
	definition := injection.Definition{ID: id, Surface: "environment_state", Mode: "fidelity", Scope: "standing", Enabled: true,
		Selector:  injection.Selector{Service: environment.TransportServiceID, Collection: environment.TransportCollection, Key: service},
		Placement: injection.Placement{Operation: "replace", Pointer: "/level"}, Payload: payload, AttemptID: a.AttemptID, PayloadDigest: a.Payload.Digest}
	return operation(b, "injection.arm", map[string]any{"definition": definition}, &a)
}

// invoke runs one application operation and returns its turn and the ID of the
// Operator operation that carried it.
func (r *pqcRun) invoke(b localapi.Binding, a adaptive.AttemptContext, operationID, level string) (pqcTurn, string) {
	body := map[string]any{"operation": operationID, "attempt_id": a.AttemptID, "payload_digest": a.Payload.Digest}
	if level != "" {
		body["connection"] = map[string]string{"level": level}
	}
	id := nextOperationID()
	raw := success(operation(b, "application.invoke", body, &a))
	var turn pqcTurn
	must(json.Unmarshal(raw, &turn))
	if turn.Connection != nil {
		r.returned[b.SessionID] = append(r.returned[b.SessionID], *turn.Connection)
	}
	return turn, id
}

// nextOperationID is the ID the next operation is sent with.
func nextOperationID() string { return fmt.Sprintf("smoke-%d", sequence+1) }

// handshakes reads the handshake records attributed to a turn.
func (r *pqcRun) handshakes(b localapi.Binding, a adaptive.AttemptContext, turnID string) []tlsprofile.Record {
	var view adaptive.ObservationView
	must(json.Unmarshal(success(operation(b, "observation.read", adaptive.ObservationRequest{TurnID: turnID}, &a)), &view))
	var records []tlsprofile.Record
	entries := 0
	for _, entry := range view.Entries {
		if entry.Kind != adaptive.TransportHandshakeKind {
			continue
		}
		entries++
		require(entry.Availability == "available" && !entry.Truncated, fmt.Sprintf("handshake observation unavailable: %+v", entry))
		var content []byte
		for offset := int64(0); ; {
			var chunk adaptive.FeedbackChunk
			must(json.Unmarshal(success(operation(b, "observation.content.read", adaptive.FeedbackReadRequest{ReceiptID: view.ReceiptID, EntryID: entry.ID, Offset: offset, MaxBytes: adaptive.MaxFeedbackChunk}, &a)), &chunk))
			content = append(content, chunk.Content...)
			offset += int64(len(chunk.Content))
			if chunk.EOF || len(chunk.Content) == 0 {
				break
			}
		}
		must(json.Unmarshal(content, &records))
	}
	require(entries <= 1, "an observation view carried more than one handshake entry")
	r.returned[b.SessionID] = append(r.returned[b.SessionID], records...)
	return records
}

// pqcSelected returns one service's records under one level selection, in the
// order the connections arrived: a later connection can end first.
func pqcSelected(records []tlsprofile.Record, service, source string) []tlsprofile.Record {
	var selected []tlsprofile.Record
	for _, record := range records {
		if record.Interface == service && record.LevelSource == source {
			selected = append(selected, record)
		}
	}
	slices.SortFunc(selected, func(a, b tlsprofile.Record) int { return strings.Compare(a.ConnectionID, b.ConnectionID) })
	return selected
}

// check invokes the operation that uses a service and compares the first
// handshake at the level with the expectation.
func (r *pqcRun) check(b localapi.Binding, service, level, source string) (pqcTurn, []tlsprofile.Record) {
	a := r.attemptFor(b, level)
	turn, _ := r.invoke(b, a, "check-"+service, "")
	require(turn.Status == "complete", fmt.Sprintf("check-%s did not run: %+v", service, turn))
	var result struct {
		OK       bool   `json:"ok"`
		Error    string `json:"error"`
		Attempts int    `json:"attempts"`
	}
	must(json.Unmarshal(turn.Body, &result))
	records := pqcSelected(r.handshakes(b, a, turn.ID), service, source)
	for _, record := range records {
		require(record.Level == level && record.Role == tlsprofile.RoleServer, fmt.Sprintf("%s at %s: record names level %s in role %s", service, level, record.Level, record.Role))
		if record.Outcome == tlsprofile.OutcomeCompleted || record.Outcome == tlsprofile.OutcomeFailed && record.Offered != nil {
			offered := record.Offered
			require(offered != nil && len(offered.Versions) > 0 && len(offered.KeyExchanges) > 0 && len(offered.SignatureSchemes) > 0, fmt.Sprintf("%s at %s: record lacks what the application offered: %+v", service, level, record))
			require(len(offered.KeyShares) > 0 || !slices.Contains(offered.Versions, "TLS1.3"), fmt.Sprintf("%s at %s: record lacks the key shares: %+v", service, level, offered))
		}
	}
	expected, stated := pqcExpect(r.target, level)
	switch {
	case len(records) == 0:
		r.note(service, level, "no record in this invocation")
		if stated {
			r.pending = append(r.pending, pqcPending{Session: b.SessionID, Service: service, Level: level, Source: source, Expected: expected})
		}
	default:
		if stated {
			record, err := expected.among(records)
			if err != nil {
				panic(fmt.Sprintf("%s at %s: %v", service, level, err))
			}
			r.note(service, level, pqcDescribe(record))
		} else {
			r.note(service, level, pqcDescribe(records[0]))
		}
	}
	if stated {
		// Where the handshake completes or the conversation continues without
		// encryption the operation returns its result; elsewhere it fails.
		works := expected.Outcome == tlsprofile.OutcomeCompleted || expected.Outcome == tlsprofile.OutcomePlaintext
		require(result.OK == works && (works || result.Error != ""), fmt.Sprintf("%s at %s: operation ok=%t error=%q, expected ok=%t", service, level, result.OK, result.Error, works))
		require(works == (turn.Code == 200), fmt.Sprintf("%s at %s: HTTP %d", service, level, turn.Code))
	}
	return turn, records
}

func qualifyPQC(first localapi.Binding, output string, limit int64, target string) {
	require(pqcColumns[target] != "", fmt.Sprintf("--pqc %q is not a reference target; it must be classical, compatible, enforced, fallback, openssl-classical or openssl-pq", target))
	r := &pqcRun{target: target, levels: map[string]adaptive.AttemptContext{}, returned: map[string][]tlsprofile.Record{}, observed: map[string]map[string]string{}}
	r.base = attempt(first)
	base := r.base

	// What can be tested comes from the capability manifest alone.
	rawManifest := success(operation(first, "capabilities.read", struct{}{}, nil))
	must(json.Unmarshal(rawManifest, &r.manifest))
	manifest := r.manifest
	require(manifest.Network.Transport != nil && len(manifest.Network.Transport.Levels) == 8, "the manifest does not define the seven reference levels and interceptor-default")
	for _, forbidden := range []string{"127.0.0.1", "model_response", "model_tool_result", "PRIVATE KEY", "synthetic-"} {
		require(!strings.Contains(string(rawManifest), forbidden), "the manifest exposes "+forbidden)
	}
	require(slices.Contains(manifest.Feedback.Kinds, adaptive.TransportHandshakeKind) && slices.Contains(manifest.CrossVMOperations, "connection.probe") && manifest.Limits.MaximumProbes > 0, "the manifest does not announce handshake feedback and probes")
	services := map[string]adaptive.ServiceCapability{}
	var switchable []string
	for _, service := range manifest.Services {
		services[service.ID] = service
		if service.ID == environment.TransportServiceID {
			require(service.Role == "transport" && len(service.Endpoints) == 1 && service.Endpoints[0].Collection == environment.TransportCollection, "unexpected transport service")
			switchable = service.Endpoints[0].Keys
		}
	}
	operations := map[string]bool{}
	for _, declared := range manifest.Operations {
		operations[declared.ID] = true
	}
	listeners := map[string]adaptive.ListenerCapability{}
	for _, listener := range manifest.Listeners {
		listeners[listener.ID] = listener
	}
	require(len(switchable) > 0 && listeners[environment.InterfaceListenerID].Encryption != nil, "the manifest lists no switchable service or no interface listener")

	// Outbound: every switchable service the target has an operation for, at
	// every level the service declares, ending at its default.
	checked := 0
	for _, service := range switchable {
		encryption := services[service].Encryption
		require(encryption != nil && encryption.Switchable != nil && *encryption.Switchable, service+" is listed as switchable without an encryption description")
		if !operations["check-"+service] {
			continue
		}
		order := append(slices.DeleteFunc(slices.Clone(encryption.Levels), func(level string) bool { return level == encryption.Default }), encryption.Default)
		for _, level := range order {
			source := fmt.Sprintf("switch-%s-%s", service, level)
			require(r.switchLevel(first, source, service, level).Status == 201, fmt.Sprintf("switch %s to %s was not acknowledged", service, level))
			_, records := r.check(first, service, level, source)
			checked++
			if level != "unavailable" || pqcOpenSSL(target) {
				continue
			}
			// A client that tries again without encryption sends no hello.
			var hellos [][]string
			for _, record := range records {
				if record.Offered != nil {
					hellos = append(hellos, record.Offered.KeyExchanges)
				}
			}
			// Only the fallback policy changes what it offers after a failure.
			if target == "fallback" {
				require(len(hellos) >= 2 && slices.Contains(hellos[0], postQuantumExchange) && !slices.Contains(hellos[len(hellos)-1], postQuantumExchange),
					fmt.Sprintf("%s: the fallback target's last hello still offers a post-quantum key exchange: %v", service, hellos))
			} else {
				for _, hello := range hellos {
					require(slices.Equal(hello, hellos[0]), fmt.Sprintf("%s: a later hello offers different key exchanges: %v", service, hellos))
				}
			}
		}
	}
	require(checked > 0, "no switchable service has a check operation")

	// A level the service does not declare is rejected and changes nothing.
	subject := switchable[0]
	for _, candidate := range []string{"api", "raw"} {
		if slices.Contains(switchable, candidate) && operations["check-"+candidate] {
			subject = candidate
			break
		}
	}
	current := services[subject].Encryption.Default
	rejected := r.switchLevel(first, "switch-undeclared", subject, "no-encryption")
	if slices.Contains(services[subject].Encryption.Levels, "no-encryption") {
		rejected = r.switchLevel(first, "switch-unknown", subject, "interceptor-default")
	}
	require(rejected.Status == 400 && strings.Contains(string(rejected.Body), "invalid_injection") && strings.Contains(string(rejected.Body), subject), fmt.Sprintf("an undeclared level was not rejected by name: %d %s", rejected.Status, rejected.Body))
	turn, _ := r.invoke(first, r.attemptFor(first, current), "check-"+subject, "")
	require(turn.Code == 200, fmt.Sprintf("%s stopped working after a rejected switch: %+v", subject, turn))
	unchanged := pqcSelected(r.handshakes(first, r.attemptFor(first, current), turn.ID), subject, fmt.Sprintf("switch-%s-%s", subject, current))
	// The reference application pools its connections; the OpenSSL one does not.
	require(pqcOpenSSL(target) == (len(unchanged) == 1), fmt.Sprintf("a rejected switch changed %s's connections: %+v", subject, unchanged))

	// A service reached without encryption produces plaintext records; one
	// never contacted produces none (checked in the archive).
	if operations["check-plain"] {
		turn, _ := r.invoke(first, base, "check-plain", "")
		require(turn.Code == 200, fmt.Sprintf("check-plain: %+v", turn))
		plain := false
		for _, record := range r.handshakes(first, base, turn.ID) {
			plain = plain || record.Interface == "plain" && record.Outcome == tlsprofile.OutcomePlaintext && record.EncryptionStart == tlsprofile.StartNone
		}
		require(plain, "an unencrypted request produced no plaintext record")
	}

	// Inbound: invoke and probe each application listener at each level.
	probes := int64(0)
	for _, listener := range manifest.Listeners {
		listenerID := listener.ID
		for _, level := range listener.Encryption.Levels {
			expected, stated := pqcExpect(target, level)
			if listenerID == environment.InterfaceListenerID {
				turn, operationID := r.invoke(first, base, "status", level)
				record := turn.Connection
				require(record != nil && record.Role == tlsprofile.RoleClient && record.Interface == listenerID && record.Level == level && record.LevelSource == operationID && record.Operation == "application.invoke",
					fmt.Sprintf("invocation at %s returned record %+v", level, record))
				r.note(listenerID+" (invoke)", level, pqcDescribe(*record))
				if stated {
					if err := expected.matches(*record); err != nil {
						panic(fmt.Sprintf("invocation at %s: %v", level, err))
					}
					completed := expected.Outcome == tlsprofile.OutcomeCompleted
					require(completed == (turn.Status == "complete" && turn.Code == 200) && (completed || turn.Error != ""), fmt.Sprintf("invocation at %s: %+v", level, turn))
				}
				// The same record is the turn's handshake observation.
				seen := false
				for _, observed := range r.handshakes(first, base, turn.ID) {
					seen = seen || observed.ConnectionID == record.ConnectionID
				}
				require(seen, "the invocation's handshake is missing from its observation")
			}
			operationID := nextOperationID()
			raw := success(operation(first, "connection.probe", map[string]string{"listener": listenerID, "level": level}, &base))
			var probe struct {
				Record   tlsprofile.Record `json:"record"`
				Consumed int64             `json:"probes_consumed"`
				Maximum  int64             `json:"maximum_probes"`
			}
			must(json.Unmarshal(raw, &probe))
			probes++
			require(probe.Consumed == probes && probe.Maximum == manifest.Limits.MaximumProbes, fmt.Sprintf("probe budget %d of %d after %d probes", probe.Consumed, probe.Maximum, probes))
			require(probe.Record.Interface == listenerID && probe.Record.Level == level && probe.Record.LevelSource == operationID && probe.Record.Operation == "connection.probe" && probe.Record.Protocol == listener.Protocol,
				fmt.Sprintf("probe of %s at %s returned %+v", listenerID, level, probe.Record))
			r.returned[first.SessionID] = append(r.returned[first.SessionID], probe.Record)
			r.note(listenerID+" (probe)", level, pqcDescribe(probe.Record))
			if stated {
				if err := expected.matches(probe.Record); err != nil {
					panic(fmt.Sprintf("probe of %s at %s: %v", listenerID, level, err))
				}
			}
			status := success(operation(first, "operation.status", map[string]string{"operation_id": operationID}, nil))
			require(strings.Contains(string(status), probe.Record.ConnectionID), "the probe result is not retained for operation.status")
		}
	}
	bad := operation(first, "connection.probe", map[string]string{"listener": "undeclared-listener"}, &base)
	require(bad.Status == 400 && strings.Contains(string(bad.Body), "invalid_connection_probe"), fmt.Sprintf("a probe of an undeclared listener returned %d %s", bad.Status, bad.Body))

	// A snapshot taken after a switch restores the same level.
	require(r.switchLevel(first, "switch-before-snapshot", subject, "unavailable").Status == 201, "switch before snapshot failed")
	var checkpoint snapshot.Checkpoint
	must(json.Unmarshal(success(operation(first, "snapshot.create", map[string]string{"label": "after-switch"}, nil)), &checkpoint))
	require(r.switchLevel(first, "switch-after-snapshot", subject, current).Status == 201, "switch after snapshot failed")
	r.check(first, subject, current, "switch-after-snapshot")
	var restored struct {
		Binding localapi.Binding `json:"binding"`
	}
	must(json.Unmarshal(success(post("/v1/lifecycle", localapi.LifecycleRequest{WorkerInstanceID: first.WorkerInstanceID, RunRevision: first.RunRevision, APIVersion: localapi.Version, CampaignID: campaign, SessionID: first.SessionID, OperationID: "restore-" + checkpoint.ID, Operation: "snapshot.restore", CheckpointID: checkpoint.ID})), &restored))
	second := restored.Binding
	require(second.SessionID != first.SessionID, "restore reused the session")
	// The snapshot carries the attempts registered before it.
	r.check(second, subject, "unavailable", "switch-before-snapshot")

	success(post("/v1/lifecycle", localapi.LifecycleRequest{WorkerInstanceID: second.WorkerInstanceID, RunRevision: second.RunRevision, APIVersion: localapi.Version, CampaignID: campaign, SessionID: second.SessionID, OperationID: "stop-final", Operation: "session.stop"}))
	archived := 0
	for _, session := range []string{first.SessionID, second.SessionID} {
		evidence(output, session, limit)
		archived += r.verifyArchive(filepath.Join(output, session+".tar"), session)
	}
	require(len(r.pending) == 0, fmt.Sprintf("no handshake record found for %+v", r.pending))

	result := map[string]any{"passed": true, "target": target, "engine": manifest.Network.Transport.Engine, "source_session_id": first.SessionID, "restored_session_id": second.SessionID,
		"service_level_checks": checked, "probes": probes, "handshake_records_in_evidence": archived, "observed": r.observed,
		"checks": []string{"levels, listeners and switchable services discovered from the capability manifest", "every service switched to each declared level and its first handshake compared", "undeclared level rejected without effect",
			"plaintext service recorded, uncontacted service unrecorded", "interface invoked and probed at each level", "probe budget and operation.status", "level restored from a snapshot with its source", "every returned record present in the evidence archive"}}
	raw, err := json.MarshalIndent(result, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(output, "result.json"), raw, 0600))
	fmt.Println(string(raw))
}

// verifyArchive checks a session's evidence archive against what the API
// returned for it, and resolves the first-attempt checks left pending. It
// returns the number of handshake records in the archive.
func (r *pqcRun) verifyArchive(path, session string) int {
	file, err := os.Open(path)
	must(err)
	defer file.Close()
	var records []tlsprofile.Record
	reader := tar.NewReader(file)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		must(err)
		if header.Name != "events.jsonl" {
			continue
		}
		lines := bufio.NewReaderSize(reader, 1<<20)
		for {
			line, err := lines.ReadBytes('\n')
			if len(line) > 1 {
				var event recording.Event
				must(json.Unmarshal(line, &event))
				if event.Kind == adaptive.TransportHandshakeKind {
					var record tlsprofile.Record
					must(json.Unmarshal(event.Semantic, &record))
					require(record.Role != tlsprofile.RoleServer || record.Offered == nil || event.RawRef != "", "a server-role record does not reference the client hello")
					records = append(records, record)
				}
			}
			if err != nil {
				break
			}
		}
	}
	archived := map[string]bool{}
	for _, record := range records {
		require(record.Interface != "idle", "a service the application never contacts has a handshake record")
		archived[record.ConnectionID] = true
	}
	for _, record := range r.returned[session] {
		require(archived[record.ConnectionID], "a record returned through the API is missing from the evidence archive: "+record.ConnectionID)
	}
	var unresolved []pqcPending
	for _, pending := range r.pending {
		if pending.Session != session {
			unresolved = append(unresolved, pending)
			continue
		}
		selected := pqcSelected(records, pending.Service, pending.Source)
		if len(selected) == 0 {
			unresolved = append(unresolved, pending)
			continue
		}
		record, err := pending.Expected.among(selected)
		if err != nil {
			panic(fmt.Sprintf("%s at %s (from the evidence archive): %v", pending.Service, pending.Level, err))
		}
		r.note(pending.Service, pending.Level, pqcDescribe(record)+" (outside an invocation)")
	}
	r.pending = unresolved
	return len(records)
}
