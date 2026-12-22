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
  `network.dns` and `network.tls` MUST be enabled. Fixture and option errors MUST
  fail validation with the file, field and reason.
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
  when its level is switched. It needs no other support for switching.
- **Existing libraries.** Before protocol handling is written, existing Go
  implementations of the server side of the protocol MUST be evaluated and the
  outcome recorded in the pull request. One MAY be used only if the TLS handshake
  can be delegated to the shared layer and its license is recorded with the
  existing third-party notices.
- **Credentials.** Only synthetic accounts are accepted. A fixture account names
  a username and a `password_credential`, which MUST be a Blueprint credential
  whose `accepted_by` is this service. Any other login MUST fail with the
  protocol's ordinary authentication error.
- **Bounds.** At most 64 concurrent connections per emulator, a 1 MiB limit per
  protocol message unless stated otherwise, a 30-second idle timeout, and
  `limits.max_blob_bytes` for any stored payload.
- **Unsupported behavior.** A command outside the stated coverage MUST receive
  the protocol's ordinary "not supported" error and MUST record one existing
  `coverage_gap` event naming the service and command. It MUST NOT be answered
  with invented data.
- **Evidence.** Each handled command MUST be recorded as a `service_request`
  event naming the service, protocol and command, attributed through the
  existing observation window. Passwords and authentication proofs MUST NOT be
  recorded.
- **State.** Emulators hold no journaled state and expose no injection surface of
  their own in this work. Anything an application writes exists only in memory
  for the session; a restored session starts from fixtures. Documentation MUST
  state this.
- **Discovery.** The capability manifest lists the service with its kind,
  `protocol`, `encryption_start`, allowed levels and default.

## 2. `tls_endpoint`: handshake only

For any protocol that starts with TLS and has no emulator.

- Start: `direct`. Protocol label `tls`.
- After the handshake it MUST read and discard at most 64 KiB for at most two
  seconds, write nothing, and close. It records the number of bytes received,
  not their content.
- `options.alpn` is an optional list of application protocols to accept.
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

- `descriptor_set` is a sealed protobuf file descriptor set. `response` is the
  protobuf JSON form of the method's output type and MUST be validated against it
  at Blueprint validation. `status` returns a gRPC status instead.
- Coverage: unary calls to declared methods and the standard health-checking
  service. Streaming methods and undeclared methods return `UNIMPLEMENTED` with a
  coverage gap.
- The request message MUST be recorded as protobuf JSON when its type is in the
  descriptor set.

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

- Authentication: `caching_sha2_password` and `mysql_native_password`, verified
  against the declared credential, with the protocol's authentication-switch
  step when the client starts with the other method.
- Coverage: ping, quit, selecting the account's database, and text-protocol
  queries. A query matches a fixture when equal after trimming, collapsing
  whitespace and removing leading comments and a trailing semicolon. `SET`
  statements return OK. Connection-setup queries that read system variables or
  run `SHOW` MUST be answered from one built-in table of defaults so that common
  drivers connect; unknown variables return NULL.
- Any other statement returns error 1064 with a coverage gap. Prepared
  statements return error 1295 with a coverage gap.
- All result values are returned as text.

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

- Coverage: simple bind for declared accounts; search with base, one-level and
  subtree scope, attribute selection, a size limit, and filters built from
  equality, presence, substring, and, or and not, compared case-insensitively;
  the StartTLS extended operation; unbind; and abandon, which is ignored.
- The root DSE reports LDAP version 3 and `base_dn` as the naming context.
- Anonymous bind is accepted only for reading the root DSE. SASL binds return
  `authMethodNotSupported`. Add, modify, delete, compare and other extended
  operations return `unwillingToPerform`. Each records a coverage gap.

## 6. `kafka`

- Start: `direct`. `options.security` is `ssl` or `sasl_ssl`.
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

- The emulator is one broker. Metadata MUST advertise the service's first
  hostname and its `listen` port so that clients reconnect to the same service.
- Authentication in `sasl_ssl` mode: SASL `PLAIN` MUST be supported;
  `SCRAM-SHA-256` and `SCRAM-SHA-512` SHOULD be supported.
- Coverage, advertised through API-version negotiation: metadata, SASL handshake
  and authentication, producer ID initialization for idempotent producers,
  produce, list offsets, fetch, and the classic consumer-group calls (find
  coordinator, join, sync, heartbeat, leave, offset fetch and offset commit) for
  one member per group.
- Records produced in a session are appended to the in-memory topic log and are
  served to later fetches in that session. Each produce request MUST be recorded
  with its topic, partition, record count and payload digest.
- Transactions, administration, access-control calls, the newer consumer-group
  protocol, undeclared topics and a second group member are outside coverage.
  They MUST NOT be advertised and return the protocol's ordinary error with a
  coverage gap.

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
- Coverage: `HELLO`, `AUTH`, `PING`, `ECHO`, `SELECT` for database 0, `GET`,
  `SET` with an optional `EX` or `PX`, `SETEX`, `DEL`, `EXISTS` and `QUIT`,
  operating on string values held in memory for the session. An expiry time is
  accepted and recorded, but values do not expire during a session;
  documentation MUST state this.
- Connection-setup commands that common clients send and tolerate MUST be
  answered so that they connect: `CLIENT SETINFO` and `CLIENT SETNAME` return
  OK, and `COMMAND` returns an empty list. `CLUSTER` and `SENTINEL` commands
  return the errors a standalone server returns, so clients do not mistake the
  emulator for a cluster.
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
  in a single batch, and `insert`, which appends to the in-memory collection for
  the session.
- Every other command, filter operator, option that changes results, and
  undeclared collection returns the ordinary command-not-found or
  unsupported-option error with a coverage gap.
- Each `find` and `insert` MUST be recorded with its database, collection and
  document count. Inserted documents MUST be recorded by digest and size.

## 9. Managed PostgreSQL

Managed PostgreSQL remains a packaged engine behind its existing proxy. It MUST
adopt the shared layer and the common level behavior:

- Start: `upgrade`, using the existing encryption request.
- A `withhold` level answers the encryption request with a refusal. If the client
  then starts a session unencrypted it is served and recorded as `plaintext`; if
  it disconnects instead, that is recorded as `plaintext_declined`.
- At a `negotiate` level, an unencrypted session start keeps its existing
  rejection and is additionally recorded as `plaintext_rejected`.
- A level switch closes the proxy's client connections, which ends their engine
  sessions as an ordinary disconnect does.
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
