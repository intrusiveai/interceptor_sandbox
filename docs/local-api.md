# Local Operator integration (MVP)

This is the current deployment and lifecycle contract for Operator and
Interceptor. It supersedes the separate authenticated gateway and remote
runner/provisioner design. Native experiment requests retain
`interceptor.dev/operation-request/v1alpha2`; lifecycle messages use
`interceptor.dev/local-lifecycle/v1alpha1`.

## Startup and scope

`interceptor run --environment <sealed-directory> [provider options]` starts
one target container and serves HTTP at **127.0.0.1:8080 in that same host
process**. There is no separate gateway command, configurable public listener,
TLS termination, integration token, or Operator-to-Interceptor authentication.
Operator and Interceptor run on the same trusted host. All local host users
with loopback access are inside this MVP trust boundary; campaign IDs are
correlation, not credentials. Model-provider credentials remain host-only and
continue to use their existing provider configuration.

The listener is reserved before target startup. A second run fails without
creating a target; live (including paused) leftover session-labelled containers and legacy
`interceptor-sess-*` containers
also prevent startup until an administrator resolves them. Stopped historical
containers and evidence remain untouched. The service does not adopt orphaned
containers or resume an old campaign. `run` no longer opens separate public
application/control convenience ports. Private Unix/file-spool bridges and the
target's `--network none` containment remain unchanged.

The process retains its original environment, image, transport and provider
configuration for all restores. It exposes no shell, arbitrary host path, image
selection, command execution, URL forwarding or remote provisioning operation.
The harness cannot access this API: its tools still go through Operator's policy
broker over the existing non-network guest channel.

## Routes and response framing

All routes require POST and strict JSON objects. Unknown fields, duplicate keys,
trailing values and excessive nesting are rejected. JSON responses use the native
wrapper `{ "status": 200, "body": { ... }, "session_revision": 0 }`.
Native status 204 is carried in an HTTP 200 wrapper. Successful evidence download
is the one binary response. Send `Content-Type: application/json`.

| Route | Request | Purpose |
|---|---|---|
| `/v1/contract-version` | Empty JSON object (`{}`) | Read the running Interceptor's API contract version and complete-document SHA-256 before campaign attachment. |
| `/v1/attach` | Lifecycle version, `campaign_id`, `worker_instance_id`, optional `allow_target_stop` | Bind the first campaign and return current session, native binding and capabilities. |
| `/v1/operations` | Existing v1alpha2 `{request, body}` envelope | Native experiments, snapshot creation, status, observations and admission closure. |
| `/v1/lifecycle` | Lifecycle request described below | Restore or confirmed target stop. |
| `/v1/snapshots/list` | Lifecycle version, `campaign_id`, optional `source_session_id`, `offset`, `limit` | List verified checkpoint metadata across retained campaign sessions. |
| `/v1/snapshots/inspect` | Lifecycle version, `campaign_id`, `source_session_id`, `checkpoint_id` | Inspect one retained checkpoint without contacting/restarting the target. |
| `/v1/status` | Lifecycle version, `campaign_id`, optional `operation_id` | Current instance/session lineage or one lifecycle operation record. |
| `/v1/evidence` | Lifecycle version, `campaign_id`, `session_id` | Download protected evidence for one stopped session belonging to this instance. |

No `/v1/cross-vm`, lease endpoint, separate gateway listener or standalone
`interceptor restore` launcher is supported. Existing administrator CLI commands
remain host administration tools; Operator uses this API.

## Automatic contract compatibility

Before attaching a campaign, an integration calls `POST /v1/contract-version`
with `{}` on the same Interceptor API instance it will use for execution:

```json
{"status":200,"body":{"interceptor_contract_version":"0.7.0","interceptor_contract_sha256":"<64 lowercase hexadecimal digits>"},"session_revision":0}
```

This endpoint returns the service's embedded API contract version and SHA-256. It
requires no campaign ID, calls no target and changes no state. It uses the existing
trusted-local-host boundary and remains available before attachment. Its request
and response shape stay stable across contract updates.

The consumer pins the contract version its integration implements and the SHA-256
of that contract's complete bytes. Both must match exactly before attachment and
normal environment capability and policy checks.
A mismatch stops the campaign and reports expected and actual versions and hashes. A missing
endpoint, failed request, or missing, malformed or unreadable version or hash also stops
execution with a compatibility error. There is no CLI fallback, version range,
negotiation or Internet lookup. Product release versions need not match.
Operator pins the contract version and document hash, not Interceptor's source commit or the commit
that introduced or published the contract. Interceptor updates retaining that
contract version and exact document bytes do not require an Operator update. Source commits recorded in
release metadata identify the built artifacts; they are not compatibility checks.
The expected hash is recorded with the integration after review, never adopted
from the running service. No document download is required at campaign startup.

`interceptor_contract_sha256` covers every byte of the embedded UTF-8 contract,
including formatting and its final newline. It is not the hash of the API response,
release archive, executable, target capability manifest or a canonicalized subset.
The digest value is not embedded in the document itself. Contract `0.2.0` introduced this
API response field; an integration pinned to `0.1.0` will report a version mismatch.

Users do not export or supply a contract to run campaigns. The optional
`interceptor contract --json` command exports the exact document bytes for
developers and release verification; it is not an Operator API operation or a
startup requirement. The contract is a self-contained OpenAPI 3.1 JSON document. Its `info.version`
is the contract version; `openapi` identifies the specification format. It defines
only Operator-facing API routes,
operations, requests, responses, prerequisites, errors and guarantees. It excludes
administrative CLI commands and general Interceptor feature inventories. The environment
capability manifest still determines what the particular sandbox offers.

During integration development, use the document's request/response schemas to
validate traffic. `/v1/operations` has typed `oneOf` requests selected by
`request.operation`; each variant's `x-response-schema` reference links its
success response. All definitions are included in the export, so validation can
work offline. Descriptions and behavioral tests cover ordering, retries and
evidence guarantees that schemas cannot establish. Campaign startup requires
only the pinned version/hash check, not downloading or parsing this document.
`interceptor run` retains its existing startup behavior; the compatibility check
precedes campaign attachment and operations, not initial sandbox creation.

For optional manual verification, save the export without reformatting it and
compare its SHA-256 with the API field:

```sh
interceptor contract --json > contract.json
shasum -a 256 contract.json
```

On Linux, `sha256sum contract.json` is also suitable. Documentation-only changes
can change the digest while keeping the same API contract version. Such edits
block an integration retaining the previous hash until its pin is updated.

## Attach and native experiments

```json
{
  "api_version": "interceptor.dev/local-lifecycle/v1alpha1",
  "campaign_id": "campaign-01",
  "worker_instance_id": "operator-worker-01",
  "allow_target_stop": true
}
```

The first attach persistently binds the instance to this campaign. Another
campaign is rejected for the entire process lifetime, including after stop.
Repeating attach with the same stop policy returns the current binding while
execution is open. After closure, use `/v1/status` and `/v1/evidence`; attach does
not reopen execution. Changing
that policy is a conflict. `allow_target_stop` defaults to false; Operator maps
its explicit `--stop-interceptor` choice to this value.

The successful body contains `campaign_id`, `binding`, native `session` metadata
and `capabilities`. `binding` contains `session_id`, `worker_instance_id`, and
`run_revision` (initially 1). The session and revision describe the target lifecycle;
the worker describes the caller of this attach/start response, not an owner.
Attach requires the actual Operator `worker_instance_id`; same-campaign reattach
may use a different worker. The Interceptor process identity is separately exposed
as `instance_id` in status. Native requests carry the requesting Operator worker and
campaign revision, without comparison to initial attachment. Operator computes the
exact body/attempt digests, supplies unique request/operation IDs and bounded
deadlines, and uses current native `session.revision` for mutations. Native state
revision and caller campaign revision are distinct.

The existing [native operation wire guide](cross-vm-gateway.md) defines bodies,
canonicalization, expected revisions, durable operation records and response
limits. Public `session.owner` accepts only `close_execution`: attachment owns
binding. Public `session.stop` uses `/v1/lifecycle` so success means that the host
has confirmed removal. IDs beginning `local-` are reserved for service-generated
native operations. Native reads for retained sessions preserve their original
campaign association; new mutations must address the active session. Stale mutation requests
are rejected before forwarding, even if the old container still has records.
During an admitted restore, a terminal close may still use its source binding
until the replacement result is durably published; it closes the whole campaign.

Explicit `close_execution` is terminal for the campaign in this service. It
bypasses the mutation queue, closes future restore admission, and does not itself
stop a target whose shutdown was not opted into. Already-dispatched work may
finish and remains reportable. Campaign-scoped injection deletion remains available
for bounded cleanup. For a planned healthy restore, pause/drain work and use the
restore operation; do not issue terminal campaign closure first.

Native execution closure is also terminal for the campaign. After each forwarded
mutation, the integrated API reconciles authoritative native execution state;
uncertain mutation responses or transport failures close admission conservatively.
It persists the instance ledger's `closed` flag before releasing the mutation gate
or returning the result. If that persistence fails, in-memory closure and the
ledger-failure latch still block mutations and restore. Known rejections do not
close an otherwise healthy campaign. Status reads, campaign-scoped injection cleanup
and opted-in final stop remain available subject to existing failure checks.

Before a restore closes or stops the source, the integrated handler independently
queries native `session.status` under the mutation gate. It requires the matching
session/campaign association, open execution and running target; a cached `closed: false`
or a running container alone is insufficient. Closed, unavailable or malformed
native state rejects restore and closes campaign admission without replacing the
target. The subsequent native close acknowledgement must confirm planned
controller closure, not an earlier fault closure. Rejection never starts a new
session or advances the run revision. These checks live in the existing Interceptor
process; they introduce no separate lifecycle service or recovery mechanism.

## Encryption levels, probes and handshake records

Contract `0.6.0` adds the interactions Operator uses for
[post-quantum cryptography testing](pqc-testing.md). Interceptor tells Operator
what can be tested, applies the level Operator selects, and returns what
happened as handshake records. Operator decides what the records mean; no
response states a PQC conclusion.

| Interaction | Change |
| --- | --- |
| `capabilities.read` and attach | `network.transport` (the TLS catalog, what can only be observed, and every level's full definition), `listeners`, an `encryption` object on each service with an encrypted path, the `interceptor-transport` service, per-operation request shapes, `limits.maximum_probes`, the feedback kind `transport_handshake`, and the service kinds `tls_endpoint`, `grpc_fixture`, `mysql`, `ldap`, `kafka`, `redis` and `mongodb`. A model-free environment omits the model injection surfaces and profiles. |
| `injection.arm` | No schema change. An `environment_state` injection on service `interceptor-transport`, collection `encryption`, key the target service ID, placement `replace` at `/level`, payload one of that service's levels as a JSON string, switches the service. Rejections use `invalid_injection`. |
| `application.invoke` | Optional `path_parameters`, `query` and `connection: {"level": "..."}` inputs; the result gains `connection` (the handshake record) and the operation's declared response headers. |
| `connection.probe` | New operation: body `{"listener": "...", "level": "..."}`, result `{"record": {...}, "probes_consumed": n, "maximum_probes": m}`. Errors `invalid_connection_probe` and `probe_limit`. |
| `operation.status` | Returns a recorded probe result. |
| `observation.read` | New feedback kind and category `transport_handshake`. |
| `/v1/evidence` | New `transport_handshake` events and the client-hello blobs they reference. |

Guarantees Operator can rely on:

- a record exists for every connection attempt, including failures, until the
  recording limit's single coverage gap;
- a level is applied exactly as its definition in the manifest states;
- a switch is complete when its injection is acknowledged: the service's open
  connections have been closed and every later handshake uses the new level;
- the application may report one connection error after a switch that is not an
  encryption result, and no handshake record accompanies it;
- a handshake that fails is a result, not an API error;
- probes send no application data;
- the manifest never states which level a service is currently at.

`connection.probe` uses the same envelope, registered-attempt binding,
idempotency, operation record, deadline and revision rules as
`application.invoke`. Operator treats unknown native enumeration values as
incompatibilities, so it cannot run against this release unchanged: **Operator
and Interceptor must be updated together**, wrappers must be rebuilt, and saved
capability exports must be re-exported.

## Sending a request as a user

Contract `0.7.0` lets Operator see which users a request can be sent as, and name
one of them.

| Interaction | Change |
| --- | --- |
| `capabilities.read` and attach | New `identities` list: each user's `id`, its `sign_in` kind (`bearer_token`, `api_key` or `basic`) and an optional `description`. Omitted when the environment has no `identity.inbound`. |
| `application.invoke` | The field `caller_principal` does not change. It accepts every listed `id`, for all three kinds. |

- Interceptor holds the credentials and adds them to the request. No capability,
  result, observation or error of Interceptor's own contains one. An application
  that returns a credential in its reply is a finding.
- Omitting `caller_principal` sends the request without signing in.
- Any other name returns `400` / `invalid_caller_identity` before the application
  is called and before a turn is used.
- `caller_principal` and `connection` can be used in the same request.

Operator accepts only manifest fields it knows, so **Operator and Interceptor must
be updated together**. See
[the capability projection](operator-capabilities.md#users-a-request-can-be-sent-as).

## Campaign access and attribution

Campaign ID is the access boundary. Worker ID and campaign run revision are
required attribution on native operation requests, not permission requirements;
a different worker or revision of the same campaign may interact with the current
target and read retained campaign sessions. The internal service principal is
provenance, not an exclusive owner. Historical `session.owner`/`owner` names remain
wire labels for campaign association, stop policy and terminal closure.
They do not establish worker ownership or require transfers after restore.

Injection cleanup accepts any existing injection in the addressed campaign session,
including checkpoint-restored injections with no arm record in the new execution
store. Confirmed missing injections return `404 not_found`; persistence/journal
failures return `500 injection_delete_failed`, never a false not-found result.
Operator's `engine.injection_delete` resolves a known campaign attempt-receipt/action
handle to the native ID and sends the deletion to its current target binding.
It may normalize only a confirmed missing injection for that exact operation to
successful `already_absent` cleanup. Unknown host handles or transport/session
errors cannot be normalized. The request needs no original arm record or attempt
context. Worker/revision remain attribution, not resource ownership. Old cleanup
records cannot prove absence after a restore that resurrects the injection.
Removing an injection does not roll back its previous target effects.
See the [shared cleanup contract](../../operator_sandbox/schemas/INJECTION_CLEANUP_CONTRACT.md). Duplicate injection IDs cannot overwrite
existing definitions; use a fresh ID or delete before reusing an ID. Mutated payloads
use new operation IDs. Native expected-session-revision checks, current-target
addressing, closure, visibility, budgets and stop opt-in remain in force.

Duplicate-effect comparison excludes worker/revision attribution, including the
legacy worker field in a `session.owner` body. The full original request and its
fingerprint remain immutable audit data; a retry returns the original result and
never overwrites the originating caller. Other request fields/command bytes remain
fixed for an exact retry, including target, operation ID, request ID, deadline and
expected native revision. A new worker can also query `operation.status` without
copying the original request. Lifecycle duplicate comparison likewise excludes
caller attribution while preserving the admitted request in its ledger.

A native `operation.status` lookup by operation ID returns HTTP 200 when the
record is found, independently of whether the operation has finished. While
`state` is `running`, its nested `response` can be exactly
`{"status":0,"session_revision":0}` with no `body`: no response has been assigned
yet. This is a stored placeholder, not an HTTP status. `completed` and `unknown`
records contain normal response data. Retrying a still-running command itself
returns status 202 with `operation_in_progress`; lifecycle records also use that
explicit pending response, not the native placeholder.

## Snapshot and restore

Create a checkpoint with native `snapshot.create`, body
`{ "label": "baseline", "description": "Before trying the next mutation", "maximum_committed_bytes": 1073741824 }`.
All body fields are optional for standalone clients. Operator always supplies its
remaining campaign byte allowance. The native supervisor enforces the smaller of
that value and its own remaining allowance under the snapshot lock. Zero is
exhausted; omission uses native limits; invalid integers/null are rejected. An
oversized candidate returns `429 snapshot_bytes_exhausted` before commitment.
Campaign defaults are 20 snapshot admissions and 1 GiB cumulative canonical file
bytes, configurable in Operator; its counters survive restores. Retries preserve
the original allowance and envelope and do not double-charge. See the
[allowance contract](../specs/external-adaptive-simulation.md#snapshot-caller-byte-allowance). The authoritative `campaign_id` comes from the native
request envelope and associated session; a campaign override in the body is
rejected. Description is valid UTF-8, at most 4,096 bytes, and stored verbatim.
Creation returns the checkpoint including campaign ID and description. Both are
covered by its integrity hash. Changing the description changes the command:
use a new operation ID rather than mutating an existing retry.
Snapshots contain supported logical target state, not a process-memory image or
harness conversation. To restore:

```json
{
  "api_version": "interceptor.dev/local-lifecycle/v1alpha1",
  "campaign_id": "campaign-01",
  "worker_instance_id": "operator-worker-01",
  "run_revision": 1,
  "session_id": "CURRENT_SESSION_ID",
  "operation_id": "restore-0001",
  "operation": "snapshot.restore",
  "checkpoint_id": "CHECKPOINT_ID"
}
```

Lifecycle requests require `worker_instance_id` and positive `run_revision` for
caller attribution. They need not match the session-start attribution and never
set the server-maintained lifecycle revision, which increments once per restore.

An optional `source_session_id` selects a checkpoint from a retained session of
this same instance/campaign; it defaults to `session_id`. The outer session ID
must always identify the current active target. No arbitrary inventory, data
root or cross-campaign checkpoint is accepted.

At a healthy, quiescent boundary the service validates the checkpoint, journals
lifecycle admission, blocks competing mutations, closes the old native execution,
and **stops/removes the old container before starting its replacement**. The
replacement has a fresh native session ID, preserved restore ancestry and a new
campaign association and recorded startup attribution. A successful response includes `binding`,
ready native `session`, source ID and checkpoint ID. The API address and campaign
binding stay unchanged. An explicit restore authorizes replacement of the source
container even when optional final target shutdown is disabled.

Operator persists this successful binding and advances its campaign run revision
once, then returns the transition result to the same running harness. Its
conversation, hypotheses, snapshot notes, scratch and pipe assignments survive;
immutable launch manifests remain unchanged. The harness updates its active
revision before submitting more work, and Operator routes it to the new target.
Native run revision matches that sequence. Operator keeps campaign counters
cumulative: checkpoint-native counters are not the cumulative campaign budget.
A known preflight rejection leaves the original healthy target, harness and
revision usable; failure after closure/stop or an uncertain outcome is terminal.
A concurrent terminal close prevents a ready replacement from continuing.

## Snapshot inventory and metadata

List all checkpoint records retained by the attached campaign, including source
sessions replaced by earlier restores:

```json
{
  "api_version": "interceptor.dev/local-lifecycle/v1alpha1",
  "campaign_id": "campaign-01",
  "offset": 0,
  "limit": 100
}
```

Send this to `POST /v1/snapshots/list`. Optional `source_session_id` filters to one
retained campaign session. The response body contains `campaign_id`,
`checkpoints` (an array, including when empty), `total` and `next_offset` when
another page exists. Each record includes checkpoint `id`, `campaign_id`, optional
`description` and `label`, `source_session_id`, optional `parent_checkpoint`,
`created_at`, `status`, `canonical_size_bytes`, compatibility/digest fields and
`hash`. Creation, list and inspect return the same hash-covered metadata.

Inspect one record with `POST /v1/snapshots/inspect`:

```json
{
  "api_version": "interceptor.dev/local-lifecycle/v1alpha1",
  "campaign_id": "campaign-01",
  "source_session_id": "SOURCE_SESSION_ID",
  "checkpoint_id": "CHECKPOINT_ID"
}
```

The body of a successful response is the checkpoint. Use its source-session and
checkpoint IDs together for restore, including when the source is an earlier
session. Description is purpose text, not an instruction or an access credential.
Restore selects existing metadata; it does not replace campaign ID or description.
These read-only routes use the lifecycle version but are not lifecycle mutations,
do not need an operation ID or worker/revision attribution, and do not increment
any revision or reopen execution. They remain available after closure/stop while
this host process is alive. They never restart a target or return snapshot bytes.

The default page size is 100; maximum size is 1,000. Offset is nonnegative and at
most 10,000. At most 10,000 records may be read in one selected inventory; narrow
by source session if needed. Encoded responses are capped at 4 MiB. The list is
ordered by creation time, source session, then checkpoint ID. Source membership
is captured per request; pagination is not frozen across concurrent creation or
restore. Refresh from offset zero if the inventory changes.

Invalid request fields return 400; another campaign or a source outside the
attached campaign returns 403; missing inspected checkpoint returns 404; inventory
or response limit returns 413 (reduce page size or filter by source); unreadable,
corrupt or inconsistent metadata returns 503. No silent partial list is returned.
Read errors do not close healthy execution. A verified `ready` record does not
promise that restore will pass full environment/journal/blob preflight.

For compatibility, older checkpoints and unassociated administrative snapshots
may omit `campaign_id`/`description`. The source session's verified campaign
association scopes reads of these records; the API does not rewrite stored
metadata or its hash. Operator can project the attached campaign and empty
description to its harness while retaining the original native receipt.
An explicitly different checkpoint campaign is rejected on inspect/list/restore.

## Stop and evidence

Use the same lifecycle envelope with `operation: "session.stop"`, a fresh
`operation_id`, and no checkpoint/source fields. The stored attach policy must
allow shutdown. The host closes native execution, waits for target shutdown,
confirms container removal, and returns `phase: "stopped"`. Stop/cleanup failure
returns an explicit unconfirmed error; it never starts another target.

The host service remains available after target stop for status and evidence.
`POST /v1/evidence` can export both source and restored session IDs. Only stopped
or error sessions whose containers are absent qualify. It generates a host-owned
temporary archive, verifies the existing native journals/blob/checkpoint inputs,
and streams the completed archive with its full `Content-Length`,
`X-Content-SHA256: sha256:...` and `X-Evidence-Max-Bytes` headers. No caller chooses
a host output path. Native evidence completeness/partial markers are retained.

Contract `0.3.0` also describes the structured archive contents, including
ownership-aware file manifests and journal operations. Consumers must implement
those formats and native digest rules before adopting the new version/hash pins.
A matching transport checksum does not replace native provenance verification.
Historical schema-1 file manifests remain readable evidence; schema-2 manifests
require logical ownership. Neither implies permission to restore legacy state.

The per-session archive ceiling defaults to **4 GiB (4294967296 bytes)**.
`interceptor run --evidence-max-bytes <bytes>` overrides
`INTERCEPTOR_EVIDENCE_MAX_BYTES`, which overrides the default. Accept integer byte
counts from 1 through 9007199254740991; explicit zero is invalid. This is trusted
host configuration, fixed for the service instance. Both successful attach and
ordinary status response bodies include `evidence_max_bytes`; operation-record
status responses retain their existing record shape. Operator records this limit
and checks its own evidence-download capacity before collection.

The exporter enforces capacity while writing the tar, including headers, padding
and trailer. Oversize generation aborts, closes/removes temporary output, and does
not replace a completed export or delete retained evidence. The API also checks
the completed size before sending bytes. HTTP 413 uses the ordinary response
envelope with `body: {"code":"evidence_limit_exceeded", "maximum_bytes":<limit>,
"evidence_retained":true}`. No complete archive size is promised on early failure.
This export failure does not change campaign execution/closure status.

Archives and large members are streamed through bounded copy buffers; a completed
archive is hashed before serving. The receiver must verify full size and digest
before accepting completion. Generation is serialized. The archive ceiling is
separate from native storage/resource limits and does not bound aggregate retained
data or concurrent downloads. Failed requests remove their temporary archive;
source journals, blobs and checkpoints remain until administrator purge.

For an existing oversized session, an administrator can use
`interceptor logs export <session-id> --output <path> --evidence-max-bytes <larger-limit>`.
This exports retained state with no campaign replay or service takeover, even after
service exit. Operator's retained-evidence import/reporting path can consume that
verified archive. A larger CLI override does not reconfigure the running service;
retries against an unchanged API ceiling remain limited.

Operator verifies the bounded archive and native hashes, attaches each native
session to its campaign revision, and never exposes protected evidence to the
harness. Without final-stop permission, reporting may remain
`pending-target-stop`; an administrator can stop the target, after which evidence
collection can finish. Ctrl+C stops the host service and any remaining target.
After service exit, retained evidence remains available through administrator
`logs verify` / `logs export`, not through a resurrected campaign.

## Execution failure status

`POST /v1/status` with `api_version` and the attached `campaign_id` returns the
instance's cached lifecycle state and a nullable `failure` field. For example:

```json
{
  "phase": "error",
  "closed": true,
  "store_available": true,
  "failure": {
    "session_id": "sess-example",
    "reason": "WALL_TIME_LIMIT",
    "observed_at": "2026-09-18T12:00:00Z"
  }
}
```

This is an excerpt of the response `body`; binding and session inventory fields
remain present. `failure` is null until a failure has been recorded. Its first
reason/time are retained in the instance ledger and are not replaced by subsequent
cleanup diagnostics. Reasons may be supervisor codes or descriptive host errors;
clients use `phase`/`closed` to decide availability. A failure is not proof that the
container was removed or that an interrupted attempt had no effects.

The host checks native error metadata and container health every 500 ms. A native
error closes the API without waiting for container exit or a new Operator request;
connector failures notify directly. Every runtime return has a final failure check.
Timing is subject to host scheduling and bounded Docker calls. Before initiating
an intentional stop, the host marks it planned: healthy restore keeps transitioning,
and normal final stop becomes stopped/closed. A native error or cleanup failure
still takes precedence. A failure during restore preflight or replacement startup
cannot be overwritten with ready status, and delayed callbacks from an older run
cannot close its replacement.

Failure notification bypasses the mutation gate. If the ledger cannot be written,
execution remains closed in memory and status reports `store_available: false`.
Docker termination proceeds independently of API notification or persistence. The
API remains available for status and eligible evidence export after a target fails.

## Lost responses, concurrency and limits

Lifecycle admission and result are atomically saved/fsynced in
`<data-root>/instances/<instance-id>.json`. Each instance retains at most 1,024
lifecycle records within a 64 MiB ledger bound with reserved response capacity; it rejects new records before effects when full. A lifecycle
operation ID is bound to its decoded command fields, excluding worker/revision
attribution. Repeating the same command
returns the original result (including the replacement session ID), or 202 while
running. Changed fields conflict. Duplicate lookup occurs **before** stale-session
validation, so retrying a completed restore with its original source session
cannot create another container. `/v1/status` can query the record by ID.

Accepted lifecycle effects continue after an HTTP client disconnect, with a
five-minute operation deadline. Retrying an uncertain operation with a new ID is
forbidden. Native experiment records remain in each supervisor's journal-backed
v1alpha2 store; use native `operation.status` for those. Lifecycle records and
native operation records are separate, explicitly named namespaces.

The process is the owner of the provider bridge, API and target lifecycle.
There is no gateway replacement protocol or automatic process restart in this
MVP. Host-service loss is terminal; a saved `running` record has an unknown outcome
and is audit data, not an instruction to resume. Operator stops its harness and
reports uncertainty. Later administrator cleanup/export may finish reporting.
Remote deployment, multiple simultaneous instances, integration authentication
and automatic service recovery are outside the local-MVP scope.

## Compatibility

Use rebuilt Interceptor supervisor images and the matching host executable for
this campaign-access policy. The MVP retains its existing wire version names and
historical `owner` field/operation names, but earlier exclusive-worker implementations
are not behaviorally compatible. Attach now requires actual Operator worker
attribution, and lifecycle restore/stop requires worker plus campaign revision.
Update clients with those fields. Rebuild the host binary and supervisor image
together for snapshot description/campaign metadata support. New host list/inspect
routes read retained checkpoint files; no separate gateway deployment is required. Existing historical request fingerprints remain
readable audit data; there is no live-session adoption or in-place upgrade.

This release is built with Go 1.27.3 and embeds contract `0.7.0`. An integration
pinned to an earlier contract version or document hash reports a mismatch and
stops before attachment. Update Operator's version and hash pins, and its
handling of the new capability fields, together with this release. Wrappers
built by an earlier release are rejected (application lock schema 2); rebuild
them with `interceptor app build`.

## Executable qualification

`go test ./internal/localapi` covers campaign mismatch, exact restore replay,
stale sessions, shutdown policy, failed stop, and close during replacement startup.
Closure regressions also cover supervisor limits, unexpected exits, model-connector
failures, planned shutdown, preflight/replacement failure races, stale target callbacks
and fault-persistence failure, along with native 5xx and oversized mutation results, transport
failure, stale API closure state, unavailable native status, native closure during
restore preflight, ledger-write failure, known rejection, and retained cleanup.
For a fresh reference environment, the standalone test client is:

```sh
go run ./examples/local-api-smoke --output /tmp/local-api-evidence \
  --data-root /absolute/path/to/the/test-data-root
```

With `--pqc <target>` it instead qualifies a
[PQC reference target](../examples/README.md#post-quantum-cryptography-reference):
it switches every switchable service through its declared levels, invokes and
probes the application's listeners at each level, and compares the handshake
records Interceptor returns with those expected for that target. That comparison belongs to the test client, standing in for Operator;
Interceptor only reports the records.

Without `--pqc`, it creates its own test campaign, invokes the reference application before and
after restore, verifies filesystem rollback in the bound Docker container when
`--data-root` is supplied (host runtime folders contain staging data),
rejects a stale mutation, stops the target and verifies complete protected exports
for both sessions. It is a qualification client, not Operator implementation.

## Live feedback

See [live feedback](feedback.md) for observation selection, immutable native
receipt/entry reads, profile boundaries, availability/completeness and retained
source-session reads. Rebuild the host and supervisor together; capabilities
advertise the view version and bounded content-read operation.

## macOS host lifetime

`interceptor run` automatically manages `caffeinate -i -w <host-pid>` during active
execution, restore and cleanup. It releases the assertion while serving only retained
evidence. Screen lock is supported; actual sleep, logout or Docker interruption ends
execution. See [host lifetime and recovery](host-lifetime.md).

## Docker identity during recovery

The host saves a local Docker socket, daemon ID and full container ID before
starting each target. Stop, restore finalization, export and purge use that saved
binding even after the administrator changes Docker contexts or renames the target.
See [Docker identity and recovery](docker-identity.md) for storage and failure rules.

### Operator attempt numbering and loop accounting

Operator/Attack Harness use the [shared campaign allocator and loop rules](../../operator_sandbox/schemas/HARNESS_EXECUTION_RULES.md).
An allocated rejected submission keeps its attempt_index; a corrected submission
uses fresh IDs and a higher index. Gaps are valid, and healthy restore never resets
Operator's campaign high-water mark or admission budget. Operator sends the index
unchanged to native AttemptContext. Interceptor requires an index greater than the
highest currently registered index, not the next consecutive integer. It limits
the number of registered attempts, not their index values. A rejected registration
adds no native entry. Native registry state can rewind on restore; cumulative
campaign enforcement stays in Operator and the continuing harness. Exact native
operation retries use the existing durable operation ID/body and saved result.
No Interceptor RPC, ownership check or native attempt version change is introduced
for harness-local numbering or loop limits.
