# Inbound testing

Interceptor MUST be able to run an application that uses no model, call its API
with ordinary request shapes over TLS at an encryption level the Blueprint
declares, and probe each of the application's TLS listeners without invoking the
application.

## 1. Applications without a model

- `application.launch.environment.MODEL_BASE_URL` becomes optional. When it is
  absent, Blueprint validation MUST NOT require it, `sandboxd` MUST NOT start the
  model proxy, and the host MUST NOT start a model connector, resolve a model
  credential or validate a provider.
- For such an environment `interceptor run` MUST start with no model or
  embeddings option. If any is supplied it MUST fail before creating a target,
  stating that the environment declares no model endpoint and naming every
  supplied option to remove. `--credential-config` is not a model option,
  because HTTPS seams use it too.
- `interceptor run` MUST check in this order: usage, the evidence and spool
  limits, the sealed environment, and then the model options, so that whether
  model options are required or rejected is decided from the verified
  environment.
- When `MODEL_BASE_URL` is present, every existing rule is unchanged, including
  the requirement for at least one `--allow-model`.
- The capability manifest of a model-free environment MUST omit the
  `model_tool_result` and `model_response` surfaces and their profiles.

## 2. Request shapes

HTTP operations MAY declare path parameters, a query string and additional
headers. Everything is opt-in per operation; an operation that declares none
behaves exactly as today.

```yaml
application:
  interface:
    kind: http
    operations:
      - id: get-order
        method: GET
        path: /orders/{order_id}
        query: true
        request_headers: [X-Tenant-ID, Idempotency-Key]
        response_headers: [X-Request-ID, Retry-After]
```

- A path MAY contain `{name}` placeholders that each occupy one whole segment.
  Names MUST match `^[a-z][a-z0-9_]{0,62}$` and be unique within the path.
  Validation MUST reject two operations with the same method whose paths are
  identical after every placeholder is replaced by the same token.
- The path of an operation that declares no placeholder MUST be sent exactly as
  before, with no re-encoding.
- An invocation that names such an operation MUST supply `path_parameters` with
  exactly the declared names. Each value MUST be 1 to 1,024 bytes, MUST NOT be
  `.` or `..`, and MUST be percent-encoded so that it can never add, remove or
  split a path segment.
- `query` (default false) permits the invocation to supply a raw query string of
  at most 8 KiB with no leading `?`, no `#`, and no space or control character.
  It is forwarded unchanged.
- `request_headers` extends the four headers forwarded today. Names are
  case-insensitive. Validation MUST reject hop-by-hop headers, `Host`,
  `Content-Length` and the configured inbound identity header. Headers that are
  not declared continue not to be forwarded.
- `response_headers` extends the three response headers returned today.
- `path_parameters` and `query` are valid only with the `operation` form of an
  invocation. The method-and-path form, and the application URL that forwards
  native requests, keep exact matching and MUST NOT match a path that contains a
  placeholder.
- A missing, extra or invalid path parameter, or a query on an operation that
  does not declare `query: true`, MUST be rejected with `invalid_turn` (HTTP 400)
  before a turn is reserved and before any connection is made.
- The capability manifest MUST list each operation's placeholders, `query` flag
  and declared header names.
- Delivery contracts continue to describe the request and response bodies only.

## 3. Application TLS listeners

```yaml
application:
  interface:
    kind: http
    http:
      listen: https://127.0.0.1:8443
      server_name: orders.internal.test
      health_path: /healthz
      encryption:
        default: pq
        levels: [pq, classical-tls13, tls12]
  listeners:
    - id: orders-grpc
      listen: 127.0.0.1:9443
      server_name: orders.internal.test
      protocol: grpc
      encryption:
        default: pq
        levels: [pq, classical-tls13]
```

- `application.interface.http.listen` MAY be an `https` loopback URL. It then
  MUST name a port and requires `server_name`, a DNS name used for SNI and for
  certificate verification. This listener has the reserved ID `interface`.
  `server_name` and `encryption` MUST be rejected when `listen` is not an
  `https` URL.
- Every application TLS listener requires `network.tls.enabled: true`, which
  provides the sandbox roots and certificates.
- `application.listeners` declares further listeners that start with TLS. Each
  has a unique `id`, a loopback `listen` address, a `server_name` and an optional
  `protocol` of `https`, `grpc` or `tls` (default). They can be probed but not
  invoked, and MAY be declared with any application interface kind.
- `encryption` names the levels at which Interceptor may connect to the listener
  and which one is the default, with the same rules as a service's
  ([03 section 1](03-service-encryption-levels.md#1-declaring-a-services-levels)).
  Here a level describes what Interceptor offers as the client. Levels that
  withhold, refuse or set `client_auth` MUST be rejected. A listener without
  `encryption` is reached at `interceptor-default` only.
- Interceptor offers ALPN `http/1.1` to `https` listeners, `h2` to `grpc`
  listeners and none to `tls` listeners.
- Listeners that upgrade from plaintext are out of scope for inbound testing.
- The application supplies its own certificate, or uses an issued application
  identity. Either way Interceptor verifies it as
  [01 section 4](01-secure-connection-layer.md#4-certificates-and-trust)
  requires. At the default level, a certificate that does not verify MUST fail
  readiness at once with the engine's original error; readiness MUST NOT keep
  retrying until the startup timeout.
- Readiness checks to an `https` interface use the listener's default level and
  are not recorded as handshakes.
- A listener's level is chosen per call. It is not stored, is not snapshot state
  and is not changed by an injection.

## 4. Invocation at a chosen level

- The body of `application.invoke` gains the `path_parameters` and `query` fields
  from section 2 and an optional `connection` object: `{"level": "<level id>"}`.
  `connection` is valid only when the interface listener is `https`, and its
  level MUST be one the Blueprint declares for that listener.
- Without `connection`, an `https` interface is called at its default level.
- Every invocation over an `https` interface MUST use a new connection made by
  the shared layer's dialer, and MUST write one client-role handshake record
  carrying the turn ID. The invocation result gains a `connection` field holding
  that record.
- When the handshake does not complete, the application is not invoked. The
  result has `status: error`, the engine's original error text and the
  `connection` record. The invocation counts against the turn limit as other
  failed invocations do.
- A level the listener does not declare MUST be rejected with `invalid_turn`
  (HTTP 400) before any connection is made and before a turn is reserved, naming
  the listener, the requested level and the levels it allows.
- The record's `level_source` is the operation that named the level; for an
  invocation made through the native control API without an Operator operation
  it is the turn ID.
- A native request that arrives on the application bridge for an `https`
  interface MUST be forwarded over a new connection at the default level and
  recorded with operation `application_bridge`
  ([02 section 2](02-handshake-evidence.md#2-recording-rules)).
- Non-HTTP interface kinds are unchanged and reject `connection`,
  `path_parameters` and `query`.

## 5. Handshake probe

Add native operation `connection.probe`. It performs one handshake with one
declared listener at one declared level and sends no application data.

Operation body, carried in the existing operation envelope:

```json
{
  "listener": "interface",
  "level": "classical-tls13"
}
```

- `listener` MUST be `interface` (when it is `https`) or an
  `application.listeners` ID. No address, port or hostname is accepted.
- `level` is optional and defaults to the listener's default. It MUST be one the
  Blueprint declares for that listener.
- The operation requires a registered attempt in its envelope and follows the
  same envelope, attempt-binding, idempotency, operation-record, deadline and
  revision rules as `application.invoke`.
- Interceptor connects, completes or fails the handshake within the layer's
  deadline, closes the connection cleanly without writing application data,
  writes one client-role handshake record, and returns it.
- When the application asked for a client certificate and Interceptor presented
  the level's `certificate` in a TLS 1.3 handshake, the probe waits up to one
  second for the application to reject it, as
  [01 section 5](01-secure-connection-layer.md#5-layer-responsibilities)
  requires. A probe that presented no certificate MUST NOT wait.
- A handshake that fails is a successful probe: the response status is 200 and
  the body is `{"record": {...}, "probes_consumed": n, "maximum_probes": m}`.
- Errors: `invalid_connection_probe` (HTTP 400) for a malformed body, an unknown
  listener or a level the listener does not declare (with the specific reason);
  `probe_limit` (HTTP 429) when the limit is exhausted, in which case no
  connection is made; and the existing attempt-binding, session-state and
  evidence-storage errors.
- A probe is not a turn. It does not consume the turn limit, creates no turn ID
  and has no observation view. Its record is returned directly and remains
  available through `operation.status`.
- A probe counts as application activity for snapshot quiescence.

## 6. Limits

- Add `limits.max_probes` (default 2,000; 1 to 100,000). Consumption MUST be
  stored with the existing consumed budgets, as `consumed.probes` in session
  metadata (omitted when zero), so that a restored session continues from the
  snapshot's count. The default MUST be applied when the limit is read and MUST
  NOT be written into the Blueprint.
- The capability manifest MUST report the limit as `limits.maximum_probes` when
  the application declares at least one TLS listener, and omit it otherwise.

## 7. Tests

- A model-free environment validates, seals, builds, runs and completes
  invocations with no model option; supplying one fails with the stated message.
- Request shapes: placeholder encoding (including `/`, `%`, `..` and non-ASCII
  values), query forwarding, declared and undeclared headers in both directions,
  every validation rejection, and unchanged behavior for existing operations.
- An `https` interface: readiness, the default level, each declared level, a new
  connection per invocation, a failed handshake result, an unverifiable
  certificate, and an issued application identity for each certificate class.
- `connection.probe` at every declared level against a listener of known policy,
  asserting each record; unknown listener; undeclared level; limit exhaustion;
  restore preserving consumption; and that no application data reaches the
  listener.
- Level validation for listeners: a level that withholds, refuses or sets
  `client_auth` is rejected, and the client-role engine check runs.
- Over both bridge transports through the Operator-facing API.
