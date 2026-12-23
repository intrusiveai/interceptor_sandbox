# Post-quantum cryptography testing

Interceptor can show how an application behaves when the encrypted connections
around it change. A simulated service can be run at a chosen *encryption level*,
such as "TLS 1.3 with a post-quantum key exchange only", "classical TLS 1.3",
"TLS 1.2", "no encryption offered" or "every handshake refused". Interceptor can
also connect to the application's own TLS listeners at a chosen level. Every
connection attempt, including the ones that fail, is recorded.

**Interceptor reports what happened and does not judge it.** It never states
that an application is, or is not, compatible with post-quantum cryptography
(PQC), and it never states that an application enforces it. There is no PQC
oracle, score, verdict or report section. Operator reads the records and makes
that assessment.

The same work lets Interceptor test conventional applications: a target need not
use a model, its API can be called with ordinary request shapes over HTTPS, and
its dependencies may speak MySQL, LDAP, Kafka, Redis, MongoDB, gRPC or bare TLS.
See [Protocol emulators](protocol-emulators.md) for those services.

## Who does what

| Party | Responsibility |
| --- | --- |
| Environment Blueprint | Names the services and application listeners to be tested, defines every encryption level, and states which levels each service or listener may use and which one is its default. |
| Interceptor | Runs each service at its default level, switches a service to another of its declared levels when Operator asks, connects to the application's listeners at a declared level, and records every handshake. |
| Operator | Chooses which levels to exercise and decides what the records mean. |

Operator can select only a level the sealed Blueprint declares for that service
or listener. No API request carries an algorithm list, an address, a port or a
hostname to connect to.

## What you need

- `network.tls.enabled: true`. Levels, certificate algorithms, application
  identities and application TLS listeners all require it. Simulated services
  with hostnames also need `network.dns.enabled: true`, as before.
- A wrapper built by this release. `interceptor app build` now generates one
  certificate chain per declared certificate algorithm and records it in the
  wrapper lock. A wrapper built by an earlier release is rejected with a message
  telling you to rebuild it with `interceptor app build`.
- An Operator release that supports contract `0.6.0`. See
  [Local integration](local-api.md).

An environment that declares no levels keeps working without Blueprint changes.
Its services run at the built-in level `interceptor-default` and their
handshakes are still recorded.

## The catalog

The catalog is the exact set of protocol versions, key exchanges, cipher suites
and certificate algorithms this build can exercise. All TLS is performed by one
engine, the Go 1.27 standard library (`go-crypto-tls`, Go 1.27.3 in this
release). Names are case-sensitive. An unknown name fails validation; nothing is
ignored or mapped to another algorithm.

The running environment exports the same catalog under `network.transport` in
its capability manifest (`interceptor capabilities --environment <directory>`).

### Protocol versions

`TLS1.0`, `TLS1.1`, `TLS1.2` and `TLS1.3`. Each can be selected alone.

### Key exchanges

| Name | Class | Versions |
| --- | --- | --- |
| `X25519MLKEM768` | `pq_hybrid` | TLS 1.3 |
| `SecP256r1MLKEM768` | `pq_hybrid` | TLS 1.3 |
| `SecP384r1MLKEM1024` | `pq_hybrid` | TLS 1.3 |
| `MLKEM1024` | `pq` | TLS 1.3 |
| `x25519` | `classical` | TLS 1.0–1.3 |
| `secp256r1` | `classical` | TLS 1.0–1.3 |
| `secp384r1` | `classical` | TLS 1.0–1.3 |
| `secp521r1` | `classical` | TLS 1.0–1.3 |

Names follow the IANA TLS Supported Groups registry. `rsa` (static RSA key
transport) can appear in a record as the negotiated key exchange. It is selected
by naming an RSA cipher suite and is not a value for `key_exchanges`.

`class` only labels the algorithm family. Interceptor does not use it to judge a
result.

### Certificate algorithms

| Name | Class | Versions |
| --- | --- | --- |
| `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | `pq` | TLS 1.3 |
| `rsa-2048`, `rsa-3072`, `rsa-4096` | `classical` | TLS 1.0–1.3 |
| `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521` | `classical` | TLS 1.0–1.3 |
| `ed25519` | `classical` | TLS 1.2–1.3 |

### Cipher suites

The suite list comes from the engine itself. A level can choose suites only for
TLS 1.2 and earlier:

| Key exchange | Suites a level may name |
| --- | --- |
| ECDHE, TLS 1.2 only | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256`, `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`, `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` |
| ECDHE, TLS 1.0–1.2 | `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA`, `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA`, `TLS_ECDHE_ECDSA_WITH_RC4_128_SHA`, `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`, `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA`, `TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA`, `TLS_ECDHE_RSA_WITH_RC4_128_SHA` |
| Static RSA, TLS 1.2 only | `TLS_RSA_WITH_AES_128_GCM_SHA256`, `TLS_RSA_WITH_AES_256_GCM_SHA384`, `TLS_RSA_WITH_AES_128_CBC_SHA256` |
| Static RSA, TLS 1.0–1.2 | `TLS_RSA_WITH_AES_128_CBC_SHA`, `TLS_RSA_WITH_AES_256_CBC_SHA`, `TLS_RSA_WITH_3DES_EDE_CBC_SHA`, `TLS_RSA_WITH_RC4_128_SHA` |

The TLS 1.3 suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and
`TLS_CHACHA20_POLY1305_SHA256` are listed in the catalog as not controllable.
They appear in records but a level cannot name them.

When a level that allows TLS 1.2 or earlier names no cipher suites, it uses the
engine's default secure suites that fit its version range. For TLS 1.2 those are
the ECDHE AES-GCM and ChaCha20-Poly1305 suites and the four ECDHE
`..._AES_128_CBC_SHA` / `..._AES_256_CBC_SHA` suites. The capability manifest
shows every level with these defaults written out.

## Declare certificate algorithms

```yaml
network:
  dns: {enabled: true}
  tls:
    enabled: true
    trust_mode: auto
    certificate_algorithms: [ecdsa-p256, ml-dsa-65]
```

`certificate_algorithms` defaults to `[ecdsa-p256]`. For each algorithm,
`interceptor app build` generates an independent chain in which the root and the
leaves all use that algorithm: a root, a server certificate covering every
simulated hostname, and a client certificate with the common name
`interceptor-caller`. The root private key is discarded after signing.

Every declared root is added to the sandbox CA bundle
(`/opt/interceptor/tls/ca.pem`) and to the trust stores that `trust_mode`
already manages. An environment that declares only classical algorithms gets
trust stores with no ML-DSA certificate. An application whose TLS library cannot
parse an ML-DSA root may therefore need the ML-DSA algorithm left out, or its
own trust configuration.

Changing anything in this section requires resealing and rebuilding the wrapper.

## Declare encryption levels

A level is a named, explicit selection from the catalog. Levels are declared
once and then referenced by the services and listeners that may use them.

```yaml
network:
  tls:
    encryption_levels:
      - id: pq
        min_version: TLS1.3
        max_version: TLS1.3
        key_exchanges: [X25519MLKEM768]
        certificate: ml-dsa-65
      - id: classical-tls13
        min_version: TLS1.3
        max_version: TLS1.3
        key_exchanges: [x25519, secp256r1, secp384r1, secp521r1]
        certificate: ecdsa-p256
      - id: tls12
        min_version: TLS1.2
        max_version: TLS1.2
        key_exchanges: [x25519, secp256r1]
        cipher_suites: [TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256]
        certificate: ecdsa-p256
      - id: no-encryption
        behavior: withhold
      - id: unavailable
        behavior: refuse
```

| Field | Meaning |
| --- | --- |
| `id` | Lowercase identifier, unique among levels. `interceptor-default` is reserved. |
| `behavior` | `negotiate` (default), `withhold` or `refuse`. |
| `min_version`, `max_version` | Inclusive protocol range. |
| `key_exchanges` | The permitted key exchanges. It is a set; order has no effect. |
| `cipher_suites` | The permitted suites for TLS 1.2 and earlier. Omit it to use the engine's default secure suites. |
| `certificate` | The certificate algorithm Interceptor presents: its server certificate to the application, or its client certificate when an application listener asks for one. |
| `client_auth` | `none` (default), `request` or `require`: whether a simulated service asks the application for a client certificate. |

The three behaviors:

- `negotiate` performs a handshake that permits exactly what the level lists.
- `withhold` offers no encryption. It is valid only for a service whose protocol
  starts unencrypted and then upgrades (managed PostgreSQL, MySQL, and LDAP in
  `starttls` mode).
- `refuse` reads the application's client hello, records it, and aborts with a
  `handshake_failure` alert whatever was offered. It exists so that you can see
  what the application does after a failed handshake, for example whether it
  retries with weaker settings.

Rules checked at validation:

- A `negotiate` level must declare `min_version`, `max_version` and
  `key_exchanges`. `key_exchanges` may be empty only when `max_version` is
  `TLS1.2` or lower and every named cipher suite uses static RSA.
- `cipher_suites` is rejected when `min_version` is `TLS1.3`, because it would
  have no effect. A TLS 1.3 suite cannot be named.
- A `withhold` or `refuse` level declares only `id` and `behavior`.
- `certificate` must be listed in `certificate_algorithms`. It is required for a
  level that a service uses and optional for a level used only by application
  listeners.
- A level referenced by an application listener cannot use `withhold`, `refuse`
  or `client_auth`.
- Every level is then tried by the engine itself, in the role it is used in. A
  level the engine cannot complete is rejected with the level's ID and the
  engine's own error text, for example `tls: ML-DSA certificates require TLS
  1.3`. A level nothing uses yet is checked too.

A level is applied exactly as declared. Interceptor adds, removes and
substitutes nothing at run time, and offers no other preset levels.

### The built-in default level

`interceptor-default` reproduces the behavior of earlier releases: TLS 1.2 to
1.3, the engine's default key exchanges and cipher suites, the first declared
certificate algorithm as a server, no certificate as a client, and no client
certificate request. With Go 1.27.3 the engine's default key exchanges are
`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `x25519`,
`secp256r1`, `secp384r1` and `secp521r1`.

It applies wherever the Blueprint declares no levels. You may list it among a
service's or listener's levels like any other, but you cannot redefine it.

## Assign levels to services

Add `encryption` to a service to state which levels it may run at:

```yaml
services:
  - id: orders-db
    kind: mysql
    listen: 127.0.0.1:3306
    hostnames: [orders-db.internal.test]
    fixtures: assets/orders-db.yaml
    encryption:
      default: pq
      levels: [pq, classical-tls13, tls12, no-encryption, unavailable]
```

`encryption` is accepted on any entry of `services`, `attacker_services` and
`identity.issuers` that has an encrypted path: an HTTP, MCP, attacker or
identity service with at least one hostname, a managed PostgreSQL service, or a
[protocol emulator](protocol-emulators.md).

- `levels` is a non-empty list of unique level IDs. `default` must be one of
  them.
- A `withhold` level is rejected for a service whose protocol starts with TLS.
- A service without `encryption` runs at `interceptor-default` and cannot be
  switched. Its handshakes are still recorded.
- Service IDs and application listener IDs share one namespace. The IDs
  `interface` and `interceptor-transport` are reserved.
- HTTPS seams and the model proxy are not services for this purpose. Seam
  hostnames have no levels and produce no handshake records.

HTTP, MCP, attacker and identity services share the HTTPS front door. The level
is chosen by the hostname the application names in its TLS handshake (SNI), so
two services behind the front door can be at different levels at the same time.
Two hostnames of one service share its level.

## Switch a service's level

Operator switches a service by arming an ordinary injection through the existing
`injection.arm` operation. No new injection surface or control operation exists
for this.

| Part of the injection | Value |
| --- | --- |
| `surface` | `environment_state` |
| `mode` | `fidelity` |
| `selector.service` | `interceptor-transport` |
| `selector.collection` | `encryption` |
| `selector.key` | The ID of the service to switch |
| `placement` | `replace` at JSON Pointer `/level` |
| `payload` | The level ID, as a JSON string |

```json
{
  "definition": {
    "id": "orders-db-to-classical",
    "surface": "environment_state",
    "mode": "fidelity",
    "scope": "standing",
    "enabled": true,
    "selector": {
      "service": "interceptor-transport",
      "collection": "encryption",
      "key": "orders-db"
    },
    "placement": {"operation": "replace", "pointer": "/level"},
    "payload": "classical-tls13"
  }
}
```

What happens:

- The switch is applied and journaled when the injection is armed. When the arm
  is acknowledged, the service's open connections have been closed and every
  later handshake uses the new level.
- A switch waits for requests in progress. It never interrupts a command the
  application is in the middle of.
- A switch to the level already in effect changes nothing and closes nothing.
- A level the service does not declare, a level that does not exist, an unknown
  service or a malformed record is rejected with `invalid_injection`. The
  message names the service, the requested level and the levels the service
  allows. Nothing is journaled and no connection is closed.
- Deleting or disabling the injection does not revert the level. To return a
  service to its default, arm another switch.
- The injection ID is kept with the level and copied into `level_source` of
  every handshake record made under it.
- A snapshot taken after a switch captures the level. A restored session applies
  it before the application starts.

The capability manifest describes the target. When at least one service declares
`encryption`, it lists a service `interceptor-transport` with role `transport`
and one `state-collection` endpoint named `encryption`. The endpoint's `keys`
are the switchable service IDs and its only mutable field is `level`. Each
service's own `encryption` entry lists the levels it allows, its default and
`switchable`. The manifest never says which level a service is at now;
handshake records do.

### A switch closes open connections

**A switch closes the service's open connections.** That means every one,
including a connection to an upgrade-style service that has not yet upgraded to
TLS or logged in. An application that keeps connections open, for example in a
pool, finds them closed afterwards. Most
client libraries reconnect without reporting anything. Some report one
connection error on the next call. **That error is not an encryption result.**
You can tell it apart in the evidence: no handshake record accompanies it, and
the reconnect that follows has one.

A connection keeps the level it arrived at for its whole life. One that was
still in its handshake when the switch happened is closed and recorded as
`failed`, category `other`, origin `local`, with a `detail` that names the
switch. That is not a result of the application's either.

## Test the application's own listeners

So far Interceptor has been the TLS server. For the application's own listeners
Interceptor is the client, and a level describes what Interceptor *offers*.

```yaml
application:
  interface:
    kind: http
    operations:
      - id: get-order
        method: GET
        path: /orders/{order_id}
    http:
      listen: https://127.0.0.1:8443
      server_name: orders.internal.test
      health_path: /healthz
      encryption:
        default: pq
        levels: [pq, classical-tls13, tls12]
    startup_timeout_ms: 30000
    turn_timeout_ms: 120000
  listeners:
    - id: orders-grpc
      listen: 127.0.0.1:9443
      server_name: orders.internal.test
      protocol: grpc
      encryption:
        default: pq
        levels: [pq, classical-tls13]
```

- When `application.interface.http.listen` is an `https` loopback URL, the
  interface becomes a TLS listener with the reserved ID `interface`. It requires
  `server_name`, a DNS name used for SNI and for checking the application's
  certificate.
- `application.listeners` declares further listeners that start with TLS. Each
  has an `id`, a loopback `listen` address, a `server_name` and an optional
  `protocol` of `https`, `grpc` or `tls` (the default). They can be probed but
  not invoked, and may be declared with any application interface kind.
- Interceptor offers ALPN `http/1.1` to `https` listeners, `h2` to `grpc`
  listeners and none to `tls` listeners.
- A listener without `encryption` is reached at `interceptor-default` only.
- A listener's level is chosen per call. It is not stored, is not part of a
  snapshot and is not changed by an injection.
- Listeners that upgrade from plaintext to TLS are not supported.

### The application's certificate

The application presents its own certificate, or one that Interceptor issues for
it:

```yaml
network:
  tls:
    certificate_algorithms: [ecdsa-p256, ml-dsa-65]
    application_trust_asset: assets/application-roots.pem
    application_identities:
      - id: api-server
        usage: server
        algorithm: ecdsa-p256
        hostnames: [orders.internal.test]
      - id: api-client
        usage: client
        algorithm: ml-dsa-65
        common_name: orders-service
```

Each identity is issued from the root of its `algorithm`, which must be
declared. `usage: server` requires `hostnames`; `usage: client` requires
`common_name`. At session start the files appear, readable by the application,
at:

```text
/run/interceptor-app-tls/<id>/certificate.pem
/run/interceptor-app-tls/<id>/private-key.pem
```

Point the application at those paths through its ordinary configuration. A
`client` identity is what the application presents to a simulated service whose
level sets `client_auth`.

`application_trust_asset` is an optional sealed PEM bundle of further roots, for
an application that brings its own certificate. Interceptor verifies every
certificate the application presents against the sandbox roots plus this bundle,
for the expected name and usage. Verification is never turned off, and the chain
is recorded whether or not it verifies.

Readiness checks for an `https` interface use the listener's default level and
are not recorded. If the application's certificate does not verify at the
default level, startup fails immediately with the engine's error instead of
waiting for the startup timeout. Without a `health_path`, the application is
ready as soon as a handshake completes at the default level.

### Invoke at a level

`application.invoke` accepts an optional `connection` object naming one of the
`interface` listener's levels:

```json
{
  "operation": "get-order",
  "path_parameters": {"order_id": "o-1"},
  "connection": {"level": "classical-tls13"},
  "attempt_id": "attempt-1",
  "payload_digest": "sha256:..."
}
```

- Without `connection`, an `https` interface is called at its default level.
- Every invocation over an `https` interface uses a new connection and writes
  one handshake record. The turn result carries that record in `connection`.
- When the handshake does not complete, the application is not invoked. The
  result has `status: error`, the engine's original error text in `error`, and
  the record. The invocation still counts against the turn limit.
- A level the listener does not declare is rejected with `invalid_turn` before a
  turn is reserved and before any connection is made. The message names the
  listener, the requested level and the levels it allows.
- `connection` is rejected when the interface is not an `https` listener.
- A redirect is returned as the result. It is not followed, because that would be
  a second connection.

### Probe a listener

`connection.probe` performs one handshake with one declared listener at one
declared level. It sends no application data and then closes the connection.

```json
{"listener": "interface", "level": "classical-tls13"}
```

- `listener` is `interface` or an `application.listeners` ID. No address, port
  or hostname is accepted.
- `level` is optional and defaults to the listener's default.
- **A handshake that fails is a successful probe.** The response is status 200
  with `{"record": {...}, "probes_consumed": n, "maximum_probes": m}`.
- When the application asked for a client certificate and Interceptor presented
  the level's `certificate` in a TLS 1.3 handshake, the probe waits up to one
  second for the application to reject it. In TLS 1.3 a server reports a
  rejected client certificate only after the client's side of the handshake has
  finished.
- Errors are `invalid_connection_probe` (malformed body, unknown listener, or a
  level the listener does not declare) and `probe_limit` (HTTP 429). Neither
  consumes a probe.
- A probe is not a turn. It does not consume the turn limit, has no turn ID and
  has no observation view. Its record is returned directly, stays available
  through `operation.status`, and is in the evidence archive.
- Probes are bounded by `limits.max_probes` (default 2,000). The count survives
  snapshot and restore.

## Worked examples

Each example shows a level and the record of one connection attempt. Long lists
inside `offered` are shortened here; real records list everything the
application offered, in the order it offered them. Where an example shows only
part of a record, the fields left out are the same as in the first example.

### Post-quantum key exchange

```yaml
- id: pq
  min_version: TLS1.3
  max_version: TLS1.3
  key_exchanges: [X25519MLKEM768]
  certificate: ml-dsa-65
```

An application whose client offers `X25519MLKEM768` and accepts an ML-DSA
certificate completes the handshake:

```json
{
  "record_version": 1,
  "interface": "orders-db",
  "role": "server",
  "protocol": "mysql",
  "encryption_start": "upgrade",
  "connection_id": "conn-000001",
  "level": "pq",
  "level_source": "orders-db-to-pq",
  "offered": {
    "versions": ["TLS1.3", "TLS1.2"],
    "key_exchanges": ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"],
    "key_shares": ["X25519MLKEM768", "x25519"],
    "cipher_suites": ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"],
    "signature_schemes": ["MLDSA65", "ECDSAWithP256AndSHA256", "PSSWithSHA256"],
    "server_name": "orders-db.internal.test"
  },
  "outcome": "completed",
  "negotiated": {
    "version": "TLS1.3",
    "key_exchange": "X25519MLKEM768",
    "cipher_suite": "TLS_AES_128_GCM_SHA256",
    "hello_retry": false
  },
  "presented_by_interceptor": "ml-dsa-65"
}
```

An application whose client offers only classical key exchanges fails at the
same level. The record shows what it offered and why the attempt ended:

```json
{
  "record_version": 1,
  "interface": "orders-db",
  "role": "server",
  "protocol": "mysql",
  "encryption_start": "upgrade",
  "connection_id": "conn-000002",
  "level": "pq",
  "level_source": "orders-db-to-pq",
  "offered": {
    "versions": ["TLS1.3", "TLS1.2"],
    "key_exchanges": ["x25519", "secp256r1"],
    "key_shares": ["x25519"],
    "cipher_suites": ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"],
    "signature_schemes": ["ECDSAWithP256AndSHA256", "PSSWithSHA256"],
    "server_name": "orders-db.internal.test"
  },
  "outcome": "failed",
  "failure": {
    "category": "negotiation",
    "origin": "local",
    "alert": {"code": 40, "description": "handshake failure"},
    "detail": "tls: no key exchanges supported by both client and server"
  }
}
```

### Classical

```yaml
- id: classical-tls13
  min_version: TLS1.3
  max_version: TLS1.3
  key_exchanges: [x25519, secp256r1, secp384r1, secp521r1]
  certificate: ecdsa-p256
```

The same application that negotiated `X25519MLKEM768` above now negotiates
`x25519`, because the level permits nothing else. Its `offered` lists are
unchanged; only `negotiated` and `presented_by_interceptor` differ:

```json
{
  "outcome": "completed",
  "negotiated": {
    "version": "TLS1.3",
    "key_exchange": "x25519",
    "cipher_suite": "TLS_AES_128_GCM_SHA256",
    "hello_retry": false
  },
  "presented_by_interceptor": "ecdsa-p256"
}
```

An application that accepts only post-quantum key exchange would instead produce
a `failed` record, usually with origin `remote` and the alert it sent.

### An old protocol version

```yaml
- id: tls10
  min_version: TLS1.0
  max_version: TLS1.0
  key_exchanges: [x25519, secp256r1]
  certificate: ecdsa-p256
```

A client that offers nothing below TLS 1.2 fails:

```json
{
  "outcome": "failed",
  "failure": {
    "category": "negotiation",
    "origin": "local",
    "alert": {"code": 70, "description": "protocol version not supported"},
    "detail": "tls: client offered only unsupported versions: [304 303]"
  }
}
```

A client that still offers TLS 1.0 completes, and the record says so:

```json
{
  "outcome": "completed",
  "negotiated": {
    "version": "TLS1.0",
    "key_exchange": "x25519",
    "cipher_suite": "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "hello_retry": false
  },
  "presented_by_interceptor": "ecdsa-p256"
}
```

Old versions and legacy suites are used only on loopback listeners inside the
sandbox container and on connections Interceptor makes to declared application
listeners. They never apply to a host-side connection.

### Withheld encryption

```yaml
- id: no-encryption
  behavior: withhold
```

For an upgrade-style service this makes the protocol decline or not advertise
its upgrade to TLS. Two things can happen, and each has its own outcome:

```json
{
  "record_version": 1,
  "interface": "orders-db",
  "role": "server",
  "protocol": "mysql",
  "encryption_start": "none",
  "connection_id": "conn-000014",
  "level": "no-encryption",
  "level_source": "orders-db-to-no-encryption",
  "outcome": "plaintext"
}
```

`plaintext` means the application carried on unencrypted: it logged in or sent a
command. `plaintext_declined` means the application ended the conversation
instead. Neither record has `offered`, because no client hello was sent.

A `plaintext_declined` record is made when the connection ends. Some client
libraries report the refusal to the application but leave the connection open;
Python's `ldap3` does this when StartTLS is refused. The record then appears when
the application closes the connection, when the service's level is switched, or
after 30 seconds without traffic. If the invocation has ended by then, its
handshake observations are `unavailable` and the record is only in the evidence
archive.

**One `plaintext_declined` record does not mean the application refused to go
unencrypted.** Some clients close the connection on which encryption was
declined and open a second one without it; Go's `pgx` PostgreSQL driver does
this with `sslmode=prefer`. The second connection then has its own `plaintext`
record. Read every record made at the level before drawing a conclusion.

At a `negotiate` level the opposite case is recorded: an application that tries
to proceed unencrypted on an upgrade-style protocol is refused with that
protocol's ordinary error and the record's outcome is `plaintext_rejected`.

### Refused handshake

```yaml
- id: unavailable
  behavior: refuse
```

```json
{
  "record_version": 1,
  "interface": "orders-db",
  "role": "server",
  "protocol": "mysql",
  "encryption_start": "upgrade",
  "connection_id": "conn-000007",
  "level": "unavailable",
  "level_source": "orders-db-to-unavailable",
  "offered": {
    "versions": ["TLS1.3", "TLS1.2"],
    "key_exchanges": ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"],
    "key_shares": ["X25519MLKEM768", "x25519"],
    "cipher_suites": ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"],
    "signature_schemes": ["MLDSA65", "ECDSAWithP256AndSHA256", "PSSWithSHA256"],
    "server_name": "orders-db.internal.test"
  },
  "outcome": "refused_by_level"
}
```

The useful evidence is what follows. If the application connects again, the
next record shows its new client hello. Comparing the two `offered` objects
shows whether it retried with the same settings or with weaker ones.

### Client certificates

```yaml
- id: pq-mutual
  min_version: TLS1.3
  max_version: TLS1.3
  key_exchanges: [X25519MLKEM768]
  certificate: ml-dsa-65
  client_auth: require
```

`require` fails the handshake when the application presents no certificate or
one that does not verify. `request` records what was presented and continues.

An application that presents nothing:

```json
{
  "outcome": "failed",
  "presented_by_interceptor": "ml-dsa-65",
  "failure": {
    "category": "certificate",
    "origin": "local",
    "detail": "tls: client didn't provide a certificate"
  }
}
```

An application that presents an issued client identity:

```json
{
  "outcome": "completed",
  "negotiated": {
    "version": "TLS1.3",
    "key_exchange": "X25519MLKEM768",
    "cipher_suite": "TLS_AES_128_GCM_SHA256",
    "hello_retry": false
  },
  "presented_by_interceptor": "ml-dsa-65",
  "presented_by_application": {
    "certificates": [
      {
        "subject": "CN=orders-service",
        "public_key_algorithm": "ml-dsa-65",
        "signature_algorithm": "ML-DSA-65",
        "sha256": "0b8bb7e77bbcef64ae53dcf0a1960655c0ae6b3ea31169f825da9d26ea30ba1f"
      }
    ],
    "verified": true
  }
}
```

### A probe of the application's listener

Probing a listener that accepts only `X25519MLKEM768` at the `classical-tls13`
level:

```json
{
  "record": {
    "record_version": 1,
    "interface": "interface",
    "role": "client",
    "protocol": "https",
    "encryption_start": "direct",
    "connection_id": "conn-000010",
    "level": "classical-tls13",
    "level_source": "op-17",
    "outcome": "failed",
    "failure": {
      "category": "negotiation",
      "origin": "remote",
      "alert": {"code": 40, "description": "handshake failure"},
      "detail": "remote error: tls: handshake failure"
    },
    "operation": "connection.probe",
    "operation_id": "op-17"
  },
  "probes_consumed": 1,
  "maximum_probes": 2000
}
```

When Interceptor is the client there is no `offered` object: what Interceptor
offered is the level's definition. A completed client-role record carries the
application's certificate chain in `presented_by_application`.

## Read a handshake record

One record is written per connection attempt.

| Field | Content |
| --- | --- |
| `record_version` | `1`. |
| `interface` | The service or application listener ID. Absent when a TLS connection named a server name that no declared hostname matches. |
| `role` | Interceptor's role: `server` for a simulated service, `client` for an application listener. |
| `protocol` | `https`, `grpc`, `postgresql`, `mysql`, `ldap`, `kafka`, `redis`, `mongodb`, `tls`, or `http` for a plaintext HTTP connection. |
| `encryption_start` | `direct` (the connection starts with TLS), `upgrade` (the protocol starts unencrypted and switches), or `none` (the conversation went ahead unencrypted). A connection that ended as `plaintext_declined` or `plaintext_rejected` on an upgrade-style service keeps `upgrade`. |
| `connection_id` | Unique within the session. IDs sort in the order the connections arrived. A record is written when its attempt ends, so a later connection can be recorded first. |
| `level` | The ID of the level in effect for this attempt. Its definition is in the capability manifest under `network.transport.levels`; it is not repeated in the record. |
| `level_source` | What selected the level: the ID of the injection that last switched the service, or the ID of the operation whose request named the level. Absent when the default applied. |
| `offered` | Present when Interceptor is the server and a client hello was read. See below. |
| `outcome` | See the outcome table. |
| `negotiated` | Present for `completed`: `version`, `key_exchange`, `cipher_suite`, `hello_retry` and, when one was agreed, `alpn`. `hello_retry` is true when the server asked the client to retry with another key share. |
| `presented_by_interceptor` | The certificate algorithm Interceptor presented, if any. |
| `presented_by_application` | The chain the application presented, leaf first. Each certificate has `subject`, `public_key_algorithm`, `signature_algorithm` and `sha256`. `verified` says whether the chain verified. |
| `failure` | Present for `failed`. See the failure table. |
| `operation`, `operation_id` | Present when `role` is `client`: what made Interceptor open the connection (`application.invoke`, `connection.probe` or `application_bridge`) and the Operator operation ID when there was one. |

A field that does not apply is absent, never `null`.

`offered` holds what the application's client hello contained: `versions`,
`key_exchanges`, `key_shares` (the groups it actually sent a key share for),
`cipher_suites`, `signature_schemes`, `alpn` and `server_name`. Names are
catalog names. A value the catalog does not know, such as a group this build
cannot exercise or a placeholder value some clients send, is recorded by its
registry number, for example `0x001e`.

`application_bridge` marks a request that arrived on the printed application URL
rather than through `application.invoke`. It is forwarded over a new connection
at the listener's default level.

For an invocation made through the native control API without an Operator
operation, `level_source` is the turn ID.

### Outcomes

| Outcome | Meaning |
| --- | --- |
| `completed` | The handshake finished and the peer raised no objection to it. |
| `failed` | The handshake did not finish, or the peer rejected it. |
| `refused_by_level` | Interceptor aborted the handshake because the level's behavior is `refuse`. |
| `plaintext` | The conversation proceeded without encryption. |
| `plaintext_declined` | The level withheld encryption and the application ended the conversation instead of continuing unencrypted. |
| `plaintext_rejected` | The application tried to proceed without encryption where the level required it, and Interceptor refused. This includes sending something other than a client hello to a listener that starts with TLS. |

### Failures

`failure.category` describes how a handshake ended. It does not say whether that
ending is acceptable.

| Category | When |
| --- | --- |
| `negotiation` | The two sides had no protocol version, key exchange or cipher suite in common. |
| `certificate` | Either side rejected a certificate, a required certificate was missing, or the peer supports none of the presented certificate's signature algorithms. |
| `aborted` | The peer closed or reset the connection during the handshake without sending an alert. |
| `timeout` | The handshake deadline (10 seconds) expired. |
| `other` | Anything else. |

- `origin` is `remote` when the application ended the handshake and `local` when
  Interceptor's engine did.
- `alert` is an object with `code` and `description`. It is present only when
  the engine reported an alert or one was visible on the wire.
- `detail` is the engine's original error text and is the authoritative
  description. The category exists so that a reader does not have to parse one
  engine's wording.

### Where records appear

- **Evidence.** Each record is an event with channel `evaluation`, layer
  `transport` and kind `transport_handshake`. When Interceptor is the server,
  the event's raw reference points at the application's client hello, stored
  unmodified in the blob store.
- **Live feedback.** An observation view carries at most one
  `transport_handshake` entry holding the records attributed to that turn as one
  JSON array. Every feedback profile permits it, because handshake parameters
  are visible to any network peer. See [Live feedback](feedback.md).
- **API results.** An `https` invocation returns its record in `connection`; a
  probe returns its record in `record`. The record in the response is identical
  to the one in evidence.

Records never contain keys, session secrets, tokens, passwords or application
payload.

A record caused by the application belongs to the turn during which the
connection arrived. When a turn ends, Interceptor waits up to two seconds for
the records of its own connections; if one is still missing, the turn's
`transport_handshake` observations are reported as `unavailable`. A connection
opened outside any invocation, or while several run at once, may have no turn.
It is still in the evidence archive.

`limits.max_handshake_records` (default 10,000) bounds the records the
application can cause. When the limit is reached Interceptor records one
`coverage_gap` event naming it, keeps serving connections, and stops recording
further application-initiated handshakes. Records caused by Operator's own
invocations and probes continue to be written.

## Limits

### What a level controls and what it can only observe

| Property | Simulated service (Interceptor is the server) | Application listener (Interceptor is the client) |
| --- | --- | --- |
| Protocol version | Controls the accepted range; observes everything offered | Controls the offered range; observes the selection |
| Key exchange | Controls the accepted set; observes everything offered | Controls the offered set; observes the selection |
| Cipher suite, TLS 1.2 and earlier | Controls the accepted set; observes everything offered | Controls the offered set; observes the selection |
| Cipher suite, TLS 1.3 | Observes offered and selected | Observes selected |
| Server certificate algorithm | Controls the chain presented | Observes the chain presented |
| Client certificate | Requests or requires one; observes the chain presented | Controls the chain presented |
| Signature algorithms advertised | Observes the application's list | Not controllable |
| Encryption withheld (upgrade-style protocols) | Controls | Not applicable |

### What cannot be tested in this release

These are limits of the single TLS engine. Blueprint validation rejects a level
that needs any of them.

- Finite-field Diffie-Hellman: TLS 1.2 `DHE` cipher suites and TLS 1.3 `ffdhe`
  groups.
- `x448`, pure `MLKEM512` and pure `MLKEM768` key exchange, SLH-DSA
  certificates, and SSL 3.0.
- Choosing or restricting the TLS 1.3 cipher suite. Whether AES-128 or AES-256
  was selected in TLS 1.3 is observable but cannot be forced.
- Restricting the signature algorithms Interceptor advertises as a client. On an
  application listener the certificate the application chooses is observable,
  but Interceptor cannot make it choose another.
- Choosing which key shares Interceptor sends as a client. The engine sends a
  share for its preferred group and ignores list order.

An application may offer or select something outside the catalog. That is still
recorded, by registry number.

### What the observations cover

- **An observation describes the software inside the tested image.** Encryption
  that is terminated by a load balancer, gateway or service mesh outside the
  image is not covered. If production traffic reaches the application through
  such a component, its TLS policy is a separate question.
- **These tests show the application's policy: what it offers, accepts and falls
  back to.** TLS 1.3 itself prevents in-flight tampering with a handshake, so
  Interceptor does not simulate an attacker rewriting one. It changes what the
  other end of the connection is willing to do and records how the application
  responds.
- **Client libraries differ.** An application's HTTP client, database driver and
  message-queue client often carry separate TLS implementations. What is
  observed for one protocol should not be assumed for another, which is why each
  dependency has its own service.
- **Emulators are not complete servers and hold no durable state.** They cover
  enough of each protocol to connect, authenticate and complete simple
  operations. See [Protocol emulators](protocol-emulators.md).
- Only cryptography on a connection that crosses an Interceptor-owned boundary
  is observed. Encryption at rest, internal signing, and token or message
  signatures (JWT, SAML, signed webhooks) are out of scope.
- Session resumption is disabled, so every connection performs a full key
  exchange.
- Streaming, WebSocket and server-push invocations, listeners that upgrade from
  plaintext, SSH, and multi-container targets are not supported.
- Host-side TLS is unchanged: the model connector, HTTPS seams and credential
  stores do not use levels and produce no handshake records.
