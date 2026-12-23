# Protocol emulators

Applications depend on more than HTTP services. Their database drivers,
directory clients and message-queue clients often carry their own TLS code, so
what is observed for one protocol cannot be assumed for another. A protocol
emulator lets each of those client libraries connect to something that speaks
its protocol, at an [encryption level](pqc-testing.md) the Blueprint declares.

| Service `kind` | Simulates | Encryption starts |
| --- | --- | --- |
| `tls_endpoint` | Any protocol that starts with TLS; handshake only | With TLS |
| `grpc_fixture` | A gRPC service with fixed responses | With TLS |
| `mysql` | A MySQL server | Unencrypted, then upgrades |
| `ldap` | An LDAPv3 directory | With TLS (`ldaps`) or by upgrade (`starttls`) |
| `kafka` | One Apache Kafka broker | With TLS |
| `redis` | One standalone Redis server | With TLS |
| `mongodb` | One standalone MongoDB server | With TLS |

Managed PostgreSQL is a packaged database engine rather than an emulator, but it
follows the same encryption rules. See [its section](#managed-postgresql) below.

## What an emulator is, and is not

An emulator gives **complete encryption coverage and basic protocol coverage**:
every algorithm in the catalog, and only enough of the protocol for a client to
connect, authenticate and complete simple operations.

- **Emulators are not complete servers.** None is a database or a broker. A
  command outside the listed coverage gets the protocol's ordinary "not
  supported" error, or the connection is closed where the protocol has no such
  answer, and is recorded as a coverage gap. It is never answered with invented
  data.
- **Emulators hold no durable state.** Anything the application writes lives in
  memory for the session only. Nothing is journaled, nothing is part of a
  snapshot, and a restored session starts again from the fixtures.
- **Interceptor reports what happened and does not judge it.** An emulator
  records the handshake and the commands it handled. Whether the application is
  compatible with, or enforces, post-quantum cryptography is for Operator to
  assess.
- **An observation describes the software inside the tested image.** Encryption
  terminated by a load balancer, gateway or service mesh outside the image is
  not covered.
- **These tests show the application's policy: what it offers, accepts and falls
  back to.** TLS 1.3 itself prevents in-flight tampering with a handshake, so
  nothing here simulates an attacker rewriting one.
- **The algorithms and properties that cannot be tested are the same for every
  emulator.** All TLS goes through one engine. Finite-field Diffie-Hellman,
  `x448`, pure `MLKEM512` and `MLKEM768`, SLH-DSA certificates and SSL 3.0 are
  untestable in this release, and the TLS 1.3 cipher suite can be observed but
  not chosen. See the [limits](pqc-testing.md#limits) for the complete list.

## Declaring an emulator

An emulator is an entry in `services`:

```yaml
network:
  dns: {enabled: true}
  tls:
    enabled: true
    trust_mode: auto
    certificate_algorithms: [ecdsa-p256, ml-dsa-65]
    encryption_levels:
      - id: pq
        min_version: TLS1.3
        max_version: TLS1.3
        key_exchanges: [X25519MLKEM768]
        certificate: ml-dsa-65
      - id: classical-tls13
        min_version: TLS1.3
        max_version: TLS1.3
        key_exchanges: [x25519, secp256r1]
        certificate: ecdsa-p256
      - id: unavailable
        behavior: refuse
services:
  - id: orders-cache
    kind: redis
    listen: 127.0.0.1:6380
    hostnames: [orders-cache.internal.test]
    fixtures: assets/orders-cache.yaml
    encryption:
      default: pq
      levels: [pq, classical-tls13, unavailable]
credentials:
  - id: orders-cache-password
    environment_variable: ORDERS_CACHE_PASSWORD
    value: synthetic-cache-password-01
    accepted_by: orders-cache
```

| Field | Meaning |
| --- | --- |
| `id`, `kind` | The service ID and one of the kinds above. |
| `listen` | One loopback `host:port`. The application connects to a declared hostname on this port. |
| `hostnames` | At least one. Each resolves to loopback inside the container and is covered by the sandbox server certificates. |
| `options` | A small map of settings for kinds that have any. Unknown options are rejected. |
| `fixtures` | A sealed YAML asset. Unknown fields are rejected. `tls_endpoint` has none. |
| `encryption` | Optional. The levels the service may run at and its default. Without it the service runs at `interceptor-default` and cannot be switched. |

`network.dns` and `network.tls` must both be enabled. An emulator accepts only
these fields: authorization, seeds, routes, tools and injection settings belong
to the HTTP and MCP service kinds. A fixture or option error fails validation
with the service, the file, the field and the reason.

### Accounts

Only synthetic accounts exist. A fixture account names a username and a
`password_credential`, which must be the ID of a Blueprint credential whose
`accepted_by` is this service. The password itself stays in `credentials`, never
in the fixture. Any other login fails with the protocol's ordinary
authentication error.

### Encryption

An emulator holds no encryption settings of its own. For each new connection it
asks the shared TLS layer which level is in effect, so a
[level switch](pqc-testing.md#switch-a-services-level) needs no emulator
support.

- **A switch closes the service's open connections**: every one, including
  pooled connections and a connection to an upgrade-style service that has not
  yet upgraded or logged in. The application's next use performs a new
  handshake at the new level. An
  application may report one connection error afterwards. That error is not an
  encryption result: no handshake record accompanies it, and the reconnect that
  follows has one.
- A `refuse` level reads and records the client hello and aborts the handshake.
- A `withhold` level is valid only for services that upgrade from plaintext
  (`mysql`, and `ldap` in `starttls` mode). The emulator then does not offer the
  upgrade. If the application logs in or sends a command anyway, the
  conversation continues unencrypted and is recorded as `plaintext`. If it
  disconnects instead, that is recorded as `plaintext_declined`.
- At a level that negotiates, an application that tries to proceed without
  encryption on an upgrade-style service is refused with the protocol's ordinary
  error and recorded as `plaintext_rejected`. A connection that ends before the
  application either asks for encryption or tries to proceed without it produces
  no handshake record.

### Evidence

- Every handshake is a `transport_handshake` event. See
  [how to read a record](pqc-testing.md#read-a-handshake-record).
- Every handled command is a `service_request` event naming the service, the
  protocol and the command, attributed to the active turn the same way HTTP
  service requests are.
- Everything outside coverage is one `coverage_gap` event naming the service and
  the command, with the reason.
- Passwords and authentication proofs are never recorded. Stored values and
  message payloads are recorded by digest and size, not content, except where a
  section below says otherwise.

### Shared bounds

- At most 64 concurrent connections per emulator. A further connection is closed
  at once.
- At most 1 MiB per protocol message.
- A connection that sends nothing for 30 seconds is closed.
- Any stored payload is bounded by `limits.max_blob_bytes`.
- Emulators have no injection surface. Their capability-manifest entries list
  the protocol, how encryption starts, the allowed levels and the default.

## `tls_endpoint`: handshake only

Use this for any protocol that starts with TLS and has no emulator of its own.

```yaml
services:
  - id: metrics-sink
    kind: tls_endpoint
    listen: 127.0.0.1:8883
    hostnames: [metrics.internal.test]
    options:
      alpn: [mqtt]
    encryption:
      default: pq
      levels: [pq, classical-tls13, unavailable]
```

- `options.alpn` is an optional list of application protocols to accept.
- It has no fixtures and no accounts.
- After the handshake it reads and discards at most 64 KiB for at most two
  seconds, writes nothing, and closes.
- It records the handshake and one `connection` request holding the number of
  bytes received, never their content.

**Limit:** it yields handshake records only. Because it never answers, it cannot
show whether the application still works over the connection.

## `grpc_fixture`

```yaml
services:
  - id: orders-rpc
    kind: grpc_fixture
    listen: 127.0.0.1:50051
    hostnames: [orders-rpc.internal.test]
    fixtures: assets/orders-rpc.yaml
    encryption:
      default: pq
      levels: [pq, classical-tls13, unavailable]
```

Fixture:

```yaml
descriptor_set: assets/orders.protoset
methods:
  - method: /orders.v1.Orders/GetOrder
    response: {order_id: "o-1", status: "SHIPPED"}
  - method: /orders.v1.Orders/CancelOrder
    status: {code: 7, message: "not permitted"}
```

- `descriptor_set` is a sealed protobuf file descriptor set. It must include
  every file it imports; build it with `protoc --include_imports
  --descriptor_set_out=...`.
- Each method sets exactly one of `response` and `status`. `response` is the
  protobuf JSON form of the method's output message and is checked against that
  type at validation. `status` returns a gRPC error status (codes 1 to 16)
  instead.
- `methods` may be empty, which leaves only the health service.
- There are no options and no accounts.

How the application reaches it: with TLS, the service is served by hostname on
the shared HTTPS front door (`network.tls.listen`, port 443 by default) over
HTTP/2, at the service's level. Its own `listen` address serves gRPC without
TLS, and a connection there is recorded as `plaintext`.

Coverage:

- unary calls to declared methods;
- the standard health-checking service (`Check`, `List` and `Watch`);
- gzip-compressed requests.

Streaming methods, methods the fixture does not declare and methods missing from
the descriptor set return `UNIMPLEMENTED` with a coverage gap.

Recorded: each call by its full method name. The request message is recorded as
protobuf JSON, with field names in their lowerCamel JSON form (`orderId`). A
request that does not decode as the method's input type, or whose JSON form
exceeds `limits.max_blob_bytes`, is recorded by digest and size.

**Limits:** responses are fixed and do not depend on the request. The connection
bound and connection lifetime are the HTTPS front door's, not the emulator
bounds above.

## `mysql`

```yaml
services:
  - id: orders-db
    kind: mysql
    listen: 127.0.0.1:3306
    hostnames: [orders-db.internal.test]
    fixtures: assets/orders-db.yaml
    encryption:
      default: pq
      levels: [pq, classical-tls13, no-encryption, unavailable]
```

Fixture:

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

- `server_version` is required; drivers parse it.
- At least one account is required. Each names the one `database` it may use.
- A query declares either `columns` with optional `rows`, or `affected_rows`.
  Every value is returned as text; a YAML `null` is SQL `NULL`.

Encryption: the server greeting is sent unencrypted and advertises TLS, and the
client then asks for the upgrade. A `withhold` level leaves TLS out of the
greeting. At a level that negotiates, a login that does not request TLS is
rejected with MySQL error 3159 and recorded as `plaintext_rejected`.

Coverage:

- login with `caching_sha2_password` or `mysql_native_password`, including the
  authentication-switch step;
- ping, quit, reset connection and selecting the account's database;
- text-protocol queries. A query matches a fixture entry when the two are equal
  after leading comments and one trailing semicolon are removed and runs of
  whitespace are collapsed. The emulator parses no SQL;
- the statements drivers send while connecting: `SET`, `START TRANSACTION`,
  `BEGIN`, `COMMIT`, `ROLLBACK`, `USE`, `SELECT @@variable`, `SHOW VARIABLES`,
  `SHOW WARNINGS` and `SHOW COLLATION`. System variables are answered from one
  built-in table of MySQL 8.0 defaults with the `utf8mb4` character set; an
  unknown variable is `NULL`.

Any other statement returns error 1064 with a coverage gap. Prepared statements
return error 1295 with a coverage gap.

Recorded: `login` (the username, the authentication method and whether it was
accepted), `query`, `ping`,
`init_db`, `reset_connection` and `quit`. A statement's text is recorded when it
is one of the fixture's own or a connection-setup statement. Any other statement
may hold application data and is recorded by digest and size only, as is a `SET`
that assigns a user variable or a password.

**Limits:** nothing the application writes is kept. A statement the fixture
gives a row count returns that count and changes nothing, so a later `SELECT`
returns the same fixture rows. Transactions are accepted and have no effect.

## `ldap`

```yaml
services:
  - id: directory
    kind: ldap
    listen: 127.0.0.1:636
    hostnames: [directory.internal.test]
    options:
      mode: ldaps
    fixtures: assets/directory.yaml
    encryption:
      default: pq
      levels: [pq, classical-tls13, unavailable]
```

`options.mode` is required: `ldaps` starts with TLS, `starttls` starts
unencrypted and upgrades through the StartTLS operation.

Fixture:

```yaml
base_dn: dc=corp,dc=test
accounts:
  - bind_dn: cn=orders,ou=services,dc=corp,dc=test
    password_credential: orders-ldap-password
entries:
  - dn: uid=alice,ou=people,dc=corp,dc=test
    attributes:
      uid: [alice]
      mail: [alice@corp.test]
      employeeNumber: ["1042"]
```

- Every entry must be at or under `base_dn`.
- Each attribute is a list of at least one string. Quote values YAML would read
  as a number or a boolean.

Encryption in `starttls` mode: at a level that negotiates, every operation
before StartTLS except reading the root DSE is refused with
`confidentialityRequired`, and the connection gets one `plaintext_rejected`
record. At a `withhold` level, StartTLS is refused with `protocolError` and is
not listed in the root DSE.

Coverage:

- simple bind for declared accounts, and anonymous bind;
- search with base, one-level and subtree scope, attribute selection and a size
  limit, with filters built from equality, presence, substring, and, or and not,
  compared without regard to case;
- the root DSE, which reports LDAP version 3 and `base_dn` as the naming
  context;
- the StartTLS extended operation, unbind, and abandon (which is ignored).

An anonymous connection may read only the root DSE. SASL binds return
`authMethodNotSupported`. Add, modify, delete, compare and other extended
operations return `unwillingToPerform`. Other filter kinds return
`inappropriateMatching`, and a critical control returns
`unavailableCriticalExtension`. Each of these records a coverage gap.

Recorded: each operation with its bind DN or search base, scope and filter. A
value compared against a password attribute (`userPassword`, `unicodePwd` or
`authPassword`) is replaced by `<redacted>`.

**Limits:** the directory is read-only and comes from the fixture alone.

## `kafka`

```yaml
services:
  - id: orders-events
    kind: kafka
    listen: 127.0.0.1:9093
    hostnames: [orders-events.internal.test]
    options:
      security: sasl_ssl
    fixtures: assets/orders-events.yaml
    encryption:
      default: pq
      levels: [pq, classical-tls13, unavailable]
```

`options.security` is required: `ssl` accepts every connection without a login,
and `sasl_ssl` requires one. The fixture must declare at least one account for
`sasl_ssl`. Declaring accounts for `ssl` is a validation error.

Fixture:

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

- A topic name is 1 to 249 letters, digits, `.`, `_` or `-`.
- `partitions` defaults to 1 and may be up to 16.
- A record needs a key or a value. It goes to partition 0 unless it sets
  `partition`.

The emulator is one broker. Its metadata advertises the service's first hostname
and the port of `listen`, so clients reconnect to the same service. Point the
application's bootstrap server at that hostname and port.

Coverage, advertised through API-version negotiation:

| Call | Versions |
| --- | --- |
| ApiVersions | 0–4 |
| Metadata | 1–10 |
| SaslHandshake | 0–1 |
| SaslAuthenticate | 0–2 |
| InitProducerId | 0–4 |
| Produce | 3–7 |
| ListOffsets | 1–5 |
| Fetch | 4–11 |
| FindCoordinator | 0–3 |
| JoinGroup | 0–7 |
| SyncGroup | 0–5 |
| Heartbeat | 0–4 |
| LeaveGroup | 0–4 |
| OffsetFetch | 1–7 |
| OffsetCommit | 1–8 |

- Login uses SASL `PLAIN`, `SCRAM-SHA-256` or `SCRAM-SHA-512`.
- An idempotent producer is given a producer ID. Produced record batches are
  appended to the in-memory topic log and served to later fetches in the same
  session.
- ListOffsets answers the earliest and latest offsets.
- A fetch that finds no data waits as long as the consumer asks, but never more
  than five seconds. A waiting consumer does not delay a level switch.
- The classic consumer-group calls work for one member per group. A member
  whose client disconnected without leaving is replaced at once by the next
  join. Group generations, committed offsets and the log are kept across
  reconnects within the session, including the reconnect after a level switch.

Outside coverage:

- A call or version that is not in the table records one coverage gap and the
  connection is closed, because there is no response layout to answer with.
  This covers transaction calls, administration, access control and the newer
  consumer-group protocol. The one exception is ApiVersions in a version that
  is not offered: it is answered in version 0 with the ordinary
  unsupported-version error and a coverage gap, and the connection continues.
  A client that tries a newer ApiVersions version first therefore records one
  gap per connection.
- A topic or partition the fixture does not declare gets the ordinary
  unknown-topic error and one coverage gap per request. Topics are never
  created on demand.
- A transactional producer, an offset lookup by timestamp, an older message
  format and a second member in a group each get the protocol's ordinary error
  and a coverage gap. A fetch that continues a fetch session gets the ordinary
  session-not-found error, and the consumer falls back to full fetches.
- With `sasl_ssl`, any request before login other than ApiVersions and the SASL
  calls is recorded as refused and the connection is closed. An unsupported
  SASL mechanism, SCRAM channel binding and delegation tokens are refused with
  a coverage gap.

Recorded: each request by name with its API version. An ApiVersions request
records the client library's name and version when the client sends them.
Logins record the mechanism, the username and whether they succeeded. A produce
request is recorded with its acknowledgement setting and, per partition, the
topic, partition, record count and the payload's digest and size. A fetch is
recorded with its topic, partition, offset, batch count and byte count. Group
calls are recorded with the group, member ID and generation. Record contents
and authentication bytes are never recorded.

**Limits:**

- Topics, logs, groups and committed offsets live in memory for the session
  only. A restored session starts again from the fixture.
- Record batches are stored and returned as the producer sent them. The
  emulator does not decode, decompress or de-duplicate them, so a retry by an
  idempotent producer is stored twice.
- Each produced batch is bounded by `limits.max_blob_bytes`. A partition's
  total size is not bounded.
- A failed login is answered at once, with no delay. A client that retries in a
  loop produces many events.
- Idle connections close after 30 seconds like every emulator's. Kafka clients
  reconnect, and each reconnect adds a handshake record.
- The emulator was exercised with librdkafka 2.16, kafka-python 3.0.13, franz-go
  1.22.4 and Sarama. The Java client was not run against it.

## `redis`

```yaml
services:
  - id: orders-cache
    kind: redis
    listen: 127.0.0.1:6380
    hostnames: [orders-cache.internal.test]
    fixtures: assets/orders-cache.yaml
    encryption:
      default: pq
      levels: [pq, classical-tls13, unavailable]
```

Fixture:

```yaml
server_version: 7.2.4
accounts:
  - username: default
    password_credential: orders-cache-password
keys:
  - {key: "order:o-1:status", value: "SHIPPED"}
```

- `server_version` is required, as a three-part version.
- With no accounts, the server asks for no authentication.
- There are no options. Redis has no in-protocol upgrade, so a `withhold` level
  is not valid for it.

The emulator is one standalone server. It speaks RESP2 and, after the client
sends `HELLO 3`, RESP3.

Coverage:

- `HELLO` (with its `AUTH` and `SETNAME` options) and `AUTH`, with a password
  alone for the `default` user or with a username and password;
- `PING`, `ECHO`, `SELECT 0` and `QUIT`;
- `INFO`, with any section arguments, which client libraries read when they
  connect. The reply states the fixture's `redis_version`, `redis_mode:
  standalone`, `loading:0` and `role:master`, and nothing else;
- `GET`, `SET` with an optional `EX` or `PX`, `SETEX`, `DEL` and `EXISTS`, on
  string values shared by every connection of the session;
- the setup commands clients send and tolerate: `CLIENT SETINFO` and `CLIENT
  SETNAME` return OK, and `COMMAND` returns an empty list;
- `CLUSTER` and `SENTINEL` commands get the errors a standalone server gives, so
  clients do not mistake the emulator for a cluster. `CLIENT
  MAINT_NOTIFICATIONS`, a Redis Enterprise feature that current clients ask for
  on every connection, also gets a standalone server's error, and clients carry
  on without it.

When the fixture declares accounts, any other command before authentication
returns the ordinary `NOAUTH` error. Other `SET` options, other data types,
publish/subscribe, transactions, scripting and every other command return the
ordinary unknown-command or syntax error with a coverage gap.

Recorded: each command with its name and key. Values are recorded by digest and
size, not content. `AUTH` records only whether the login was accepted.

**Limits:**

- Values never expire. An expiry time is accepted and recorded, but a value
  stays until it is deleted or the session ends.
- Only database 0 exists.

## `mongodb`

```yaml
services:
  - id: orders-docs
    kind: mongodb
    listen: 127.0.0.1:27017
    hostnames: [orders-docs.internal.test]
    fixtures: assets/orders-docs.yaml
    encryption:
      default: pq
      levels: [pq, classical-tls13, unavailable]
```

Fixture:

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

- `server_version` is required and must be in release series 4.0, 4.2, 4.4, 5.0,
  6.0, 7.0 or 8.0. Drivers decide what the server can do from it.
- `auth_database` defaults to `admin`.
- Documents are written as JSON or YAML and served as BSON with strings,
  booleans, nulls, 32-bit and 64-bit integers, doubles, arrays and nested
  documents.
- There are no options. MongoDB has no in-protocol upgrade, so a `withhold`
  level is not valid for it.

The emulator is one standalone server. It accepts the current message format
(`OP_MSG`) for every command, and the legacy query format only for the first
`hello` or `isMaster` a driver sends. It advertises no compression, sessions or
replica-set membership, and a maximum message size of 1 MiB.

Coverage:

- `hello` and `isMaster`, `ping`, `buildInfo` and `endSessions`;
- login with `SCRAM-SHA-256` or `SCRAM-SHA-1`;
- `find` with an empty filter or equality on top-level fields and an optional
  limit, answered in a single batch;
- `insert` into a declared collection. A duplicate `_id` gives the ordinary
  write error.

When the fixture declares accounts, commands other than `hello`, `isMaster`,
`ping` and the login commands return the ordinary unauthorized error before
login. Every other command, filter operator, option that changes results and
undeclared collection returns the ordinary error with a coverage gap. Compressed
messages and other message formats close the connection after a coverage gap.
Certificate authentication is outside coverage.

Recorded: each command with its database. `find` and `insert` add the collection
and the document count. Inserted documents are recorded by digest and size.

**Limits:**

- Inserted documents are visible to later `find` commands in the same session
  only.
- A result that does not fit one batch needs a cursor, which is outside
  coverage.
- Drivers send regular heartbeat commands, and each one is recorded as a
  request. Expect that volume in the evidence.

## Managed PostgreSQL

A `postgresql` service remains the packaged database described in
[Managed PostgreSQL and pgvector](postgresql.md). Its TLS now goes through the
same shared layer, so it accepts `encryption` and follows the same rules:

- Encryption starts by upgrade, using PostgreSQL's ordinary encryption request.
- A `withhold` level answers that request with a refusal. A client that then
  starts a session unencrypted is served and recorded as `plaintext`; one that
  disconnects is recorded as `plaintext_declined`.
- At a level that negotiates, an unencrypted session start keeps its existing
  rejection and is also recorded as `plaintext_rejected`.
- A level switch closes the proxy's client connections, which ends their
  database sessions as an ordinary disconnect does.

Database injections, oracles, evidence and restore are unchanged.

## Protocols not covered

SMTP, MQTT, syslog over TLS, AMQP, SQL Server (TDS) and SSH have no emulator in
this release. A protocol that starts with TLS can still be given a
`tls_endpoint`, which records its handshake.
