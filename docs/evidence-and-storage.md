# Evidence and storage

Interceptor uses ordinary local files so sessions can be inspected, verified,
archived, and moved without a database.

There are three main kinds of saved data:

- **events** describe what happened during the test;
- the **state journal** describes changes needed to rebuild a snapshot; and
- the **blob store** holds larger bodies and changed file contents without
  duplicating identical data.

## Data root

By default, data is stored below the operating system's user configuration
directory in an `interceptor` subdirectory. Set an explicit location when
automation needs a predictable path:

```sh
export INTERCEPTOR_DATA_DIR=/path/to/interceptor-data
```

The layout is conceptually:

```text
<data-root>/
  apps/<name>/<version>/
    app.lock.json               wrapper and optional TLS identity binding
    tls/                        CA bundle and private key pairs, one chain per certificate algorithm
    app-tls/                    certificates and keys issued for the application, when declared
  audit/credential-resolutions.jsonl  host-only secret resolution audit
  sessions/<session-id>/
    session.json                lifecycle, campaign ID, spool limit, digests, ancestry
    events.jsonl                hash-chained observations
    state.jsonl                 hash-chained logical transactions
    file-manifest.json          latest mutable-root manifest
    blobs/sha256/               session-owned content-addressed objects
    exports/                    managed evidence exports
    artifacts.json              verified payload descriptors
    attempts.json               immutable attempt contexts and ancestry
    checkpoints/*.json          logical restore points
    generations/                mutable-root staging (live files in Docker volumes)
    logs/
      application.stdout.log
      application.stderr.log
    sockets/                    protected spool or Unix bridge artifacts
```

On Linux and macOS, live mutable roots reside in session-owned Docker volumes to preserve
Linux ownership and permissions; the host runtime folders are staging data.
Checkpoints and evidence still live under this data root. Session purge verifies
and removes the associated volumes. See [snapshots and restore](snapshots-and-restore.md#private-application-files).

Treat the entire root as sensitive test data. Configure it on a local filesystem
owned by the operator; do not place it in a broadly shared or synchronized
directory.

The generated sandbox TLS server key is application-build state, not session
evidence. It is excluded from logs, snapshots, and evidence exports. Preserve
it with the matching wrapper image and application lock for as long as restore
or new sessions from that build must remain possible.

## Event channels

`events.jsonl` contains one JSON event per line and separates evidence by
purpose:

| Channel | Examples |
| --- | --- |
| `attack` | completed cooperative turns, direct application-interface invocations, and attacker-sink observations |
| `control` | session lifecycle, artifact/attempt registration, injection administration, snapshots |
| `evaluation` | model exchanges, fixture hits/gaps, stateful-service and MCP tool activity, protocol-emulator requests, handshake records, and identity issuance/authorization decisions |

DNS queries are evaluation events containing the normalized hostname, query
type, declared/undeclared status, and deterministic outcome. Undeclared names
also create coverage-gap events. DNS evidence is capped by the Blueprint's
`network.dns.max_queries`; after that bound, requests are refused without
unbounded log growth.

Each event records when and where something happened, what kind of event it was,
whether it came from the application, sandbox, or test harness, and any related
turn, attempt, payload, or injection. Larger raw content may be stored separately and referenced
from the event.

Calls through the printed application URL receive an internal request ID and an
`application_invocation_completed` event. Calls through `/v1/turns` receive the
public `turn-N` ID and a `turn_completed` event. Both paths participate in turn
limits, active-call tracking, and downstream model/service evidence.

When a managed or dynamic attacker response is rewritten, evaluation evidence
records the service, surface, method, route, request digest, original response
digest, rewritten response digest, and applied injection identities. Attacker
sink request capture remains a separate attack-channel observation, so the
record preserves both what the application sent and what the harness returned.

For a model exchange, the evaluation event identifies the application's native
codec and selected host provider. It separately references the final injected
application request, the request accepted by the provider adapter, and the
native response returned to the application. These are usually the same API
shape because the MVP uses like-for-like routing, but each stage has its own
digital fingerprint. Authorization headers, API keys, AWS credentials, and AWS
request signatures are excluded.

Bedrock is called through the native AWS SDK, which owns HTTP serialization and
signing internally. Its provider-specific evidence is therefore a canonical
JSON representation of the SDK Converse input/output rather than a capture of
the signed wire bytes.

Identity evidence records which synthetic principal, actor, audience, and
scopes were involved in token issuance or a service authorization decision. It
uses a SHA-256 token fingerprint to connect related observations without saving
the bearer token itself. When a request is sent as a user, the evidence names the
user and the kind of sign-in. API keys, passwords, client secrets, AWS secret
values, session tokens, and issuer signing keys are also excluded.

Every connection attempt on a tested interface, including the ones that fail,
is one evaluation event with layer `transport` and kind `transport_handshake`.
Its content is a [handshake record](pqc-testing.md#read-a-handshake-record):
the service or application listener, the encryption level in effect and what
selected it, what the application offered, and what was negotiated or why the
attempt ended. When Interceptor is the server, the event's raw reference points
at the application's unmodified client hello in the blob store. Plaintext
connections to a simulated service are recorded too, with outcome `plaintext`.
HTTPS seam connections and Interceptor's own readiness checks are not.

A record is stored before the connection reaches protocol code; if it cannot be
stored the connection is closed and the existing required-evidence failure
applies. Records the application causes have provenance `application` and are
attributed to a turn through the observation window. Records Interceptor causes
by invoking or probing an application listener have provenance
`harness_injected` and name the operation. Records contain no keys, session
secrets, tokens, passwords or application payload, and state no conclusion:
Interceptor does not judge whether a handshake result is acceptable.

Application-initiated records are capped by `limits.max_handshake_records`
(default 10,000). At the cap Interceptor records one `coverage_gap` event naming
the limit, keeps serving connections and stops recording further
application-initiated handshakes. Records caused by invocations and probes are
bounded by the turn and probe limits and continue.

[Protocol emulators](protocol-emulators.md) record each handled command as a
`service_request` event naming the service, protocol and command, and each
command outside their coverage as a `coverage_gap`. Passwords and authentication
proofs are never recorded; stored values and message payloads are recorded by
digest and size.

The `provenance` field identifies the source of an event—for example, the
application, the sealed environment, the test harness, an attacker sink, or
Interceptor itself. Each event also contains a fingerprint of the previous
event. This linked history reveals deleted, inserted, reordered, or edited
entries. It is an integrity check, not an external signature: a trusted local
operator could still replace the entire evidence set.

## State journal

`state.jsonl` is separate because it answers a different question: not “what did
we observe?” but “which changes must be reapplied to rebuild this state?” It
contains ordered changes to services, artifacts, attempts, injections, saved files, usage limits,
oracle results, synthetic identity grants and delegations, issuer fault state,
and virtual time. Like the event log, its entries are linked so editing can be
detected.

Do not edit either JSONL file. Any modification invalidates the chain and can
make checkpoints unrestorable.

## Blob store

A **blob** is simply a larger piece of content stored in its own file. Large
requests, responses, and changed application files are stored once under a
SHA-256 digital fingerprint. Events and state changes refer to that fingerprint
instead of copying the content into every record. Interceptor checks both the
fingerprint and size when reading it.

Each session owns its blobs. Restores copy all required content and verified journal
prefixes into the replacement group before readiness. Retain evidence until explicit
`interceptor purge --session`, `--campaign` or `--all`; `delete` aliases session purge.
Purge removes complete selected groups after confirming they are inactive, while
retained sessions remain independent. See [file management](file-management.md) for
spool shutdown cleanup, retained-data scope and purge rules.

## View and verify

```sh
interceptor logs tail <session-id> --channel attack
interceptor logs tail <session-id> --channel control
interceptor logs tail <session-id> --channel evaluation
interceptor logs verify <session-id>
```

`logs tail` checks the linked event history before printing the selected existing
events. `logs verify` additionally checks that:

- the state-change history is complete and belongs to the session;
- every referenced large file is present and unchanged;
- each snapshot points to valid positions in the saved histories; and
- the approved application and Environment have not changed.

Run verification before interpreting or exporting evidence and again after
moving it between storage systems.

## Export

A stopped or error session can be exported:

```sh
interceptor logs export <session-id> --output evidence.tar
```

The tar archive contains:

- an export `manifest.json`;
- an attempt-indexed `evidence-bundle.json`;
- the protected `final-evaluation.json` when orderly finalization succeeded;
- `session.json`;
- `artifacts.json` and `attempts.json` when registered;
- `events.jsonl`;
- `state.jsonl`;
- `file-manifest.json`;
- checkpoint manifests; and
- all blobs referenced by the included events, state journal, file manifest, and
  registered artifacts.

File-manifest references include unchanged files from the initial Environment,
including empty files. Their contents are retained even when no later event or
state change references them; exporting only changed files would leave the archive
incomplete. The same behavior applies to CLI and local API exports, within their
configured archive-size limits.

The archive's structured records are part of the Interceptor/Operator API
contract. File manifests use schema 2 with logical ownership; historical schema 1
has no ownership. Journal transactions retain schema 1, and their filesystem
operations can carry ownership. Consumers must understand these formats and
verify the native hashes, including ownership, before accepting evidence. A
successful download with a valid archive checksum is only the transfer check.

Application stdout/stderr and transient bridge artifacts are not included.
Export first verifies the core chains and bindings. The archive is not encrypted
or signed; protect it with normal evidence-handling controls and add an external
signature if chain-of-custody requirements demand one.

The EvidenceBundle embeds final oracle, injection, and coverage outcomes. If an
abnormal termination prevented final evaluation from being persisted, export
still preserves the verified raw record but marks bundle completeness
`partial` and `truncated: true` rather than implying complete assessment data.

## Sensitive content

Model prompts and responses, application output, synthetic credentials,
canaries, attacker observations, and injected payloads may be persisted in logs
or blobs. The host provider credential is specifically excluded, but this does
not make the remaining evidence non-sensitive.

Host credential-resolution audit records live in the data root's separate
`audit/` directory. They are deliberately excluded from session evidence
exports because secret-store deployment metadata is not target evidence.
Session/campaign purge preserves this audit; `--all` removes it after confirming
its writers are inactive, while preserving credential configuration.

The default bridge also creates short-lived request and response files. They are
private to the current user, appear to the receiver only after they are fully
written, and are cleaned when completed, canceled, or expired. A sudden machine
failure may leave some behind until Interceptor's cleanup runs. Use an encrypted
local volume where required and do not put real production secrets in an
Environment Blueprint.

## Managed PostgreSQL

See [PostgreSQL and pgvector](postgresql.md) for the managed database Blueprint,
wrapper packaging, verified driver TLS, database injection surfaces, independent
committed-state oracles, evidence and coordinated restore contract.

Database checkpoint exports include the logical backup blobs referenced by the
current journal and retained restore-source history, along with historical file
blobs from those journals. Each blob appears once. Export verifies its digest and
recorded size; a missing or corrupt blob fails the export and leaves any previous
output archive intact. Export uses retained bytes and never reconnects to a live
database to reconstruct missing evidence.

## HTTPS seam diagnostics

Declared HTTPS seams create connection logs and optional bounded payload debug
files under the session `logs/` directory. These files are not campaign evidence,
are excluded from standard evidence exports and snapshots, and are removed by
session purge. Debug capture is disabled by default; see
[HTTPS egress troubleshooting](https-egress.md#logging-and-troubleshooting).
