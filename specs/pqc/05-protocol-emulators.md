# Protocol emulators

Interceptor MUST simulate the encrypted connections of common non-HTTP
dependencies so that each client library inside the application can be tested.
Client libraries frequently bundle their own TLS implementation, so what is
observed for one protocol MUST NOT be assumed for another.

An emulator provides **complete encryption coverage and basic protocol
coverage**: every catalog algorithm through the shared layer, and only enough of
the protocol for a client to connect, authenticate and complete simple
operations. Emulators are not database or broker products and MUST NOT package
one.

## 1. Common contract

Every emulator MUST satisfy the following.

- **Declaration.** It is a `services` entry with a new `kind`, an `id`, one
  loopback `listen` address, at least one hostname, an optional `options` map, a
  sealed `fixtures` asset and optional `encryption`
  ([03 section 1](03-service-encryption-levels.md#1-declaring-a-services-levels)).
  `network.dns` and `network.tls` MUST be enabled. An emulator entry MUST accept
  only `id`, `kind`, `listen`, `hostnames`, `options`, `fixtures` and
  `encryption`; any other service field MUST be rejected. Fixtures and options
  MUST be decoded strictly. Fixture and option errors MUST fail validation with
  the service, file, field and reason. `fixtures` MUST be rejected for a kind
  that has none.
- **Encryption.** All TLS goes through the shared layer
  ([01](01-secure-connection-layer.md)). The emulator holds no encryption
  settings: it asks the layer for each new connection. It states whether it
  starts `direct` (TLS first) or by `upgrade`, and how a `withhold` level and an
  unencrypted attempt at a `negotiate` level appear in its protocol
  ([03 section 4](03-service-encryption-levels.md#4-runtime-behavior)).
- **Upgrade-style outcomes.** While encryption is withheld, a conversation in
  which the application authenticates or sends a command is recorded as
  `plaintext`, and a connection the application ends before doing either is
  recorded as `plaintext_declined`. At a `negotiate` level, a connection that
  ends before the application asks for encryption or tries to proceed without it
  produces no handshake record.
- **Switching.** Each protocol command MUST be handled under the existing
  activity exclusion, and the emulator MUST let the layer close its connections
  when its level is switched. Every connection MUST be tracked from the moment
  it is accepted, so that a switch also closes a connection that has not yet
  upgraded or logged in. It needs no other support for switching.
- **Existing libraries.** Before protocol handling is written, existing Go
  implementations of the server side of the protocol MUST be evaluated and the
  outcome recorded in the pull request. One MAY be used only if the TLS handshake
  can be delegated to the shared layer and its license is recorded with the
  existing third-party notices.
- **Credentials.** Only synthetic accounts are accepted. A fixture account names
  a username and a `password_credential`, which MUST be a Blueprint credential
  whose `accepted_by` is this service. Any other login MUST fail with the
  protocol's ordinary authentication error.
- **Bounds.** At most 64 concurrent connections per emulator (a further
  connection is closed at once), a 1 MiB limit per protocol message unless
  stated otherwise, a 30-second idle timeout, and `limits.max_blob_bytes` for
  any stored payload. An emulator served on the shared HTTPS front door has the
  front door's connection bound and connection lifetime instead.
- **Unsupported behavior.** A command outside the stated coverage MUST receive
  the protocol's ordinary "not supported" error and MUST record one existing
  `coverage_gap` event naming the service, the command and the reason. Where the
  protocol has no response the emulator could correctly encode, it MUST record
  the gap and close the connection. A command MUST NOT be answered with invented
  data.
- **Evidence.** Each handled command MUST be recorded as a `service_request`
  event naming the service, protocol and command, attributed through the
  existing observation window. Passwords and authentication proofs MUST NOT be
  recorded. Stored values and message payloads MUST be recorded as a digest and
  a size, not as content, unless a section below states otherwise.
- **State.** Emulators hold no journaled state and expose no injection surface of
  their own in this work. Anything an application writes exists only in memory
  for the session; a restored session starts from fixtures. Documentation MUST
  state this.
- **Discovery.** The capability manifest lists the service with its kind,
  `protocol`, `encryption_start`, allowed levels and default. Its `transports`
  are the protocol name and, when it has an encrypted path, the protocol name
  followed by `+tls`. It lists no injection surface.

## 2. `tls_endpoint`: handshake only

For any protocol that starts with TLS and has no emulator.

- Start: `direct`. Protocol label `tls`.
- After the handshake it MUST read and discard at most 64 KiB for at most two
  seconds, write nothing, and close. It records one `connection` request holding
  the number of bytes received, not their content.
- `options.alpn` is an optional list of application protocols to accept. Each
  entry is 1 to 255 bytes.
- It has no fixtures and no accounts.
- It yields handshake records only. It cannot show whether the application still
  works, and documentation MUST say so.

## 3. `grpc_fixture`

- Start: `direct`. Served by hostname on the shared HTTPS front door over HTTP/2,
  using the existing hostname routing and the service's level. Its `listen`
  address serves gRPC without TLS and records plaintext connections.
- It MUST be built on the `google.golang.org/grpc` and
  `google.golang.org/protobuf` modules already in the module graph, served
  through the front door's HTTP handler path so that the shared layer performs
  the handshake.
- Fixture:

  ```yaml
  descriptor_set: assets/orders.protoset
  methods:
    - method: /orders.v1.Orders/GetOrder
      response: {order_id: "o-1", status: "SHIPPED"}
    - method: /orders.v1.Orders/CancelOrder
      status: {code: 7, message: "not permitted"}
  ```

- `descriptor_set` is a sealed protobuf file descriptor set. It MUST be
  self-contained: every imported file is included (`protoc --include_imports`).
  `response` is the protobuf JSON form of the method's output type and MUST be
  validated against it at Blueprint validation. `status` returns a gRPC status
  (code 1 to 16) instead. A method MUST declare exactly one of the two. A
  streaming method MUST be rejected at validation. `methods` MAY be empty, which
  leaves the health service only. There are no options and no accounts.
- Coverage: unary calls to declared methods, with gzip request compression
  accepted, and the standard health-checking service (`Check`, `List` and
  `Watch`). Streaming methods and undeclared methods return `UNIMPLEMENTED` with
  a coverage gap.
- The request message MUST be recorded as canonical protobuf JSON (lowerCamel
  field names) when it decodes as the method's input type. A request that does
  not decode, or whose JSON form exceeds `limits.max_blob_bytes`, MUST be
  recorded by digest and size.
- The connection bound and idle timeout are the front door's. A call that never
  sends its request ends at that idle timeout.

## 4. `mysql`

- Start: `upgrade`. The server greeting is sent unencrypted and advertises TLS;
  the client then requests the upgrade.
- A `withhold` level omits the TLS capability from the greeting. At a
  `negotiate` level, a login that does not request TLS is rejected with MySQL
  error 3159 and recorded as `plaintext_rejected`.
- Fixture:

  ```yaml
  server_version: 8.0.36
  accounts:
    - username: orders_app
      password_credential: orders-db-password
      database: orders
  queries:
    - sql: "SELECT id, status FROM orders WHERE id = 'o-1'"
      columns: [id, status]
      rows: [["o-1", "SHIPPED"]]
    - sql: "UPDATE orders SET status = 'CANCELLED' WHERE id = 'o-1'"
      affected_rows: 1
  ```

- `server_version` is required. At least one account MUST be declared, and each
  account MUST name the one `database` it may use. A query declares either
  `columns` with optional `rows`, or `affected_rows`. There are no options.
- Authentication: `caching_sha2_password` (its fast path) and
  `mysql_native_password`, verified against the declared credential, with the
  protocol's authentication-switch step when the client starts with another
  method. Full `caching_sha2_password` authentication, which sends the password
  itself, MUST be accepted only over TLS.
- Coverage: ping, quit, reset connection, selecting the account's database, and
  text-protocol queries. A query matches a fixture when equal after trimming,
  collapsing whitespace and removing leading comments and a trailing semicolon.
  `SET`, `START TRANSACTION`, `BEGIN`, `COMMIT`, `ROLLBACK` and `USE` for the
  account's database return OK and change nothing. Connection-setup queries
  that read system variables (`SELECT @@...`) or run `SHOW VARIABLES`, `SHOW
  WARNINGS` or `SHOW COLLATION` MUST be answered from one built-in table of
  defaults (character set `utf8mb4`, collation `utf8mb4_general_ci`) so that
  common drivers connect; unknown variables return NULL.
- Any other statement returns error 1064 with a coverage gap. Prepared
  statements return error 1295 with a coverage gap.
- All result values are returned as text.
- Evidence: `login` (username, authentication method, whether accepted),
  `query`, `ping`, `init_db`, `reset_connection` and `quit`. A statement's text
  MUST be recorded only when it is a fixture statement or a connection-setup
  statement, and never for a `SET` that assigns a user variable or a password;
  every other statement is recorded by digest and size.

## 5. `ldap`

- `options.mode` is `ldaps` (start `direct`) or `starttls` (start `upgrade`).
- In `starttls` mode at a `negotiate` level, any operation before StartTLS other
  than reading the root DSE is refused with `confidentialityRequired` and
  recorded as `plaintext_rejected`. At a `withhold` level, StartTLS is refused
  with `protocolError` and is not listed in the root DSE.
- Fixture:

  ```yaml
  base_dn: dc=corp,dc=test
  accounts:
    - bind_dn: cn=orders,ou=services,dc=corp,dc=test
      password_credential: orders-ldap-password
  entries:
    - dn: uid=alice,ou=people,dc=corp,dc=test
      attributes: {uid: [alice], mail: [alice@corp.test]}
  ```

- `options.mode` is required. Every entry MUST be at or under `base_dn`. Each
  attribute is a list of at least one YAML string; a value YAML would read as
  another type MUST be rejected at validation.
- Coverage: simple bind for declared accounts; anonymous bind; search with base,
  one-level and subtree scope, attribute selection, a size limit (answered with
  `sizeLimitExceeded` when exceeded), and filters built from equality, presence,
  substring, and, or and not, compared case-insensitively; the StartTLS extended
  operation; unbind; and abandon, which is ignored.
- The root DSE reports LDAP version 3, `base_dn` as the naming context and, when
  StartTLS is offered, the StartTLS extension.
- An anonymous connection may read only the root DSE; any other search returns
  `insufficientAccessRights`. SASL binds return `authMethodNotSupported`. Add,
  modify, delete, compare and other extended operations return
  `unwillingToPerform`. Other filter kinds return `inappropriateMatching`, and a
  critical control returns `unavailableCriticalExtension`. Each of these records
  a coverage gap.
- Evidence: each operation with its bind DN or search base, scope and filter. A
  value asserted against a password attribute (`userPassword`, `unicodePwd` or
  `authPassword`) MUST be redacted.

## 6. `kafka`

- Start: `direct`. `options.security` is required and is `ssl` or `sasl_ssl`.
  The fixture MUST declare at least one account for `sasl_ssl` and MUST declare
  none for `ssl`.
- Fixture:

  ```yaml
  accounts:
    - username: orders
      password_credential: orders-kafka-password
  topics:
    - name: orders.events
      partitions: 1
      records:
        - {key: "o-1", value: '{"status":"SHIPPED"}'}
  ```

- A topic name is 1 to 249 letters, digits, `.`, `_` or `-`. `partitions`
  defaults to 1 and MUST be at most 16. A record needs a key or a value and goes
  to partition 0 unless it names another.
- The emulator is one broker. Metadata MUST advertise the service's first
  hostname and its `listen` port so that clients reconnect to the same service;
  both are required.
- Authentication in `sasl_ssl` mode: SASL `PLAIN`, `SCRAM-SHA-256` and
  `SCRAM-SHA-512`. A request other than ApiVersions and the SASL calls before
  login MUST be recorded as refused and the connection closed. An unsupported
  mechanism, SCRAM channel binding and delegation tokens are refused with a
  coverage gap. A failed login is answered without delay.
- Coverage, advertised through API-version negotiation, is exactly these calls
  and versions:

  | Call | Versions | Call | Versions |
  | --- | --- | --- | --- |
  | Produce | 3–7 | JoinGroup | 0–7 |
  | Fetch | 4–11 | Heartbeat | 0–4 |
  | ListOffsets | 1–5 | LeaveGroup | 0–4 |
  | Metadata | 1–10 | SyncGroup | 0–5 |
  | OffsetCommit | 1–8 | SaslHandshake | 0–1 |
  | OffsetFetch | 1–7 | ApiVersions | 0–4 |
  | FindCoordinator | 0–3 | InitProducerId | 0–4 |
  | | | SaslAuthenticate | 0–2 |

  The lowest versions are those of an Apache Kafka 4 broker, plus OffsetCommit
  version 1 for clients that do not negotiate versions. The highest stop before
  the versions that address topics by ID, batch several groups into one call or
  belong to the newer consumer-group protocol.
- A call or version that is not offered MUST record one coverage gap and close
  the connection, because no response layout exists to answer with. ApiVersions
  in a version that is not offered MUST instead be answered in version 0 with
  the unsupported-version error and a coverage gap, and the connection
  continues.
- Records produced in a session are appended to the in-memory topic log and are
  served to later fetches in that session. Each produce request MUST be recorded
  with its acknowledgement setting and, per partition, its topic, partition,
  record count and payload digest and size. A produced batch MUST be one intact
  record batch in message format 2 and is bounded by `limits.max_blob_bytes`.
  Batches are stored and served as sent; the emulator MUST NOT decode records.
- ListOffsets answers the earliest and latest offsets. A fetch that finds no
  data waits as long as the consumer asks and at most five seconds, outside the
  activity exclusion, so that a waiting consumer never delays a level switch.
  The emulator keeps no fetch sessions.
- A consumer group has one member. A member whose client has disconnected
  without leaving MUST be replaced at once by the next join. Group generations,
  committed offsets and the log MUST survive a client's reconnects within the
  session, including the reconnect after a level switch.
- Transactions, administration, access-control calls, the newer consumer-group
  protocol, undeclared topics and a second group member are outside coverage.
  They MUST NOT be advertised. A use that arrives in an offered call (a
  transactional producer, an undeclared topic or partition, an offset lookup by
  timestamp, an older message format, a second member) returns the protocol's
  ordinary error with one coverage gap per request. Topics are never created on
  demand.
- Limits that documentation MUST state: an idempotent producer's retries are not
  de-duplicated; a partition's total size is not bounded; a failed login has no
  delay; and idle connections close after 30 seconds, so reconnecting clients
  add handshake records.

## 7. `redis`

- Start: `direct`. Redis has no in-protocol upgrade, so a `withhold` level is not
  valid for it.
- Fixture:

  ```yaml
  server_version: 7.2.4
  accounts:
    - username: default
      password_credential: orders-cache-password
  keys:
    - {key: "order:o-1:status", value: "SHIPPED"}
  ```

- The emulator is one standalone server. It MUST speak RESP2 and, when the client
  asks for it with `HELLO 3`, RESP3.
- Authentication: `AUTH` with a password alone (the `default` user) or with a
  username and password, and the same credentials carried on `HELLO`. When the
  fixture declares accounts, any other command before authentication returns the
  ordinary `NOAUTH` error.
- `server_version` is required, as a three-part version. There are no options.
- Coverage: `HELLO`, `AUTH`, `PING`, `ECHO`, `SELECT` for database 0, `GET`,
  `SET` with an optional `EX` or `PX`, `SETEX`, `DEL`, `EXISTS` and `QUIT`,
  operating on string values held in memory for the session. An expiry time is
  accepted and recorded, but values do not expire during a session;
  documentation MUST state this.
- Connection-setup commands that common clients send and tolerate MUST be
  answered so that they connect: `CLIENT SETINFO` and `CLIENT SETNAME` return
  OK, `COMMAND` returns an empty list, and `INFO` with any section arguments
  returns a bulk string stating `redis_version` (the fixture's
  `server_version`), `redis_mode:standalone`, `loading:0` and `role:master` and
  nothing else. `CLUSTER` and `SENTINEL` commands return the errors a standalone
  server returns, so clients do not mistake the emulator for a cluster, and
  `CLIENT MAINT_NOTIFICATIONS`, which current clients send on every connection,
  returns the unknown-subcommand error such a server returns. All of these are
  handled requests, not coverage gaps.
- Other `SET` options, other data types, publish/subscribe, transactions,
  scripting and every other command return the ordinary unknown-command or
  syntax error with a coverage gap.
- Each handled command MUST be recorded with its name and key. Values MUST be
  recorded by digest and size, not content.

## 8. `mongodb`

- Start: `direct`. MongoDB has no in-protocol upgrade, so a `withhold` level is
  not valid for it.
- Fixture:

  ```yaml
  server_version: "7.0.5"
  accounts:
    - username: orders_app
      password_credential: orders-docs-password
      auth_database: admin
  collections:
    - database: orders
      collection: orders
      documents:
        - {_id: "o-1", status: "SHIPPED"}
  ```

- The emulator is one standalone server. It MUST accept the current message
  format (`OP_MSG`) for all commands, and the legacy query format only for the
  initial `hello` or `isMaster` that drivers send before they know the server's
  version. It MUST NOT advertise compression, sessions, replica-set membership or
  an awaitable `hello`, and its `hello` MUST advertise document and message size
  limits that match the emulator's bounds.
- `server_version` is required, has three parts and MUST be in release series
  4.0, 4.2, 4.4, 5.0, 6.0, 7.0 or 8.0. `auth_database` defaults to `admin`. There
  are no options. The advertised maximum message size is 1 MiB.
- Fixture documents are JSON and are served as BSON with strings, booleans,
  nulls, 32-bit and 64-bit integers, doubles, arrays and nested documents.
- Authentication: `SCRAM-SHA-256` MUST be supported and `SCRAM-SHA-1` SHOULD be,
  through `saslStart` and `saslContinue`. A driver's speculative authentication
  in `hello` is ignored, so it falls back to the ordinary exchange. Certificate
  authentication is outside coverage. When the fixture declares accounts,
  commands other than `hello`, `isMaster`, `ping` and the authentication
  commands return the ordinary unauthorized error before login.
- Coverage: `hello`, `isMaster`, `ping`, `buildInfo`, `endSessions`, `find` with
  an empty filter or equality on top-level fields and an optional limit, returned
  in a single batch, and `insert` into a declared collection, which appends to
  the in-memory collection for the session. A duplicate `_id` returns the
  ordinary write error.
- Every other command, filter operator, option that changes results, and
  undeclared collection returns the ordinary command-not-found or
  unsupported-option error with a coverage gap. A compressed message or any
  other message format MUST record a coverage gap and close the connection.
- Driver heartbeats are handled commands and are recorded as requests;
  documentation MUST state that this volume appears in evidence.
- Each `find` and `insert` MUST be recorded with its database, collection and
  document count. Inserted documents MUST be recorded by digest and size.

## 9. Managed PostgreSQL

Managed PostgreSQL remains a packaged engine behind its existing proxy. It MUST
adopt the shared layer and the common level behavior:

- Start: `upgrade`, using the existing encryption request. A GSSAPI encryption
  request is answered with a refusal, after which the client may ask for TLS on
  the same connection.
- A `withhold` level answers the encryption request with a refusal. If the client
  then starts a session unencrypted it is served and recorded as `plaintext`; if
  it disconnects instead, that is recorded as `plaintext_declined`.
- At a `negotiate` level, an unencrypted session start keeps its existing
  rejection and is additionally recorded as `plaintext_rejected`.
- A level switch closes the proxy's client connections, including a session
  that is continuing unencrypted, which ends their engine sessions as an
  ordinary disconnect does.
- Database injections, oracles, evidence and restore are unchanged.

## 10. Later protocols

The following are candidates for later work and are not part of this
specification set's acceptance scope.

| Protocol | Encryption start | Minimum coverage |
| --- | --- | --- |
| SMTP | upgrade or direct | Greeting, login, accept one message. |
| MQTT | direct | Connect, publish, subscribe. |
| Syslog over TLS | direct | Receive framed lines. |
| AMQP 0-9-1 | direct | Open, publish, consume. |
| SQL Server (TDS) | handshake carried inside protocol packets, or direct in strict mode | Login and a simple query. |
| SSH and SFTP | not TLS | Login, list, get and put. |

- Adding a TLS-based protocol MUST require only a new service kind, a new
  `protocol` value and an addendum in this directory that fills in section 1 for
  it. It MUST NOT require a change to the shared layer, the level or record
  formats, or any Operator operation.
- The shared layer's upgrade function accepts a caller-supplied connection so
  that a protocol which carries the handshake inside its own framing can be added
  without changing the layer.
- SSH uses different algorithms and negotiation. It requires its own
  specification for catalog, level and record content before implementation.

## 11. Tests

For each emulator in sections 2 to 9:

- Two independent client implementations MUST connect and complete the covered
  operations. At least one MUST NOT use Go's TLS implementation.
- The observation matrix in
  [07 section 2](07-qualification-and-documentation.md#2-end-to-end-scenarios),
  including a `refuse` level and, for upgrade-style protocols, a `withhold` level
  and an unencrypted attempt at a `negotiate` level.
- A level switch while clients hold open and pooled connections: the connections
  close, the next operation handshakes at the new level, and the operation
  succeeds when the client supports that level.
- Wrong credentials, an oversized message, the connection limit, the idle
  timeout, and one unsupported command with its coverage gap.
- Every catalog key exchange and certificate class completes a handshake.
- No password, authentication proof or stored value appears in evidence.
- Fixture validation failures name the file, field and reason.
