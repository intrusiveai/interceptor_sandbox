# Secure connection layer

Every TLS connection that Interceptor terminates for the application, and every
TLS connection it opens to the application, MUST go through one shared layer. That
layer owns encryption levels, certificates, the handshake and its evidence, so
each protocol gets identical encryption coverage without reimplementing it.

## 1. Toolchain

- `go.mod` MUST declare `go 1.27.0` and `toolchain go1.27.3` or a later 1.27
  patch release. The release workflow, `scripts/build_release.py` and every other
  pinned toolchain reference MUST name the same version.
- Algorithm selection MUST be expressed through explicit configuration. The
  implementation MUST NOT depend on a `GODEBUG` setting or on engine defaults for
  any behavior a level specifies.
- No new TLS dependency may be added. `crypto/tls`, `crypto/x509`, `crypto/mlkem`
  and `crypto/mldsa` are the engine.

## 2. Algorithm catalog

Add package `internal/tlsprofile`. It MUST expose one catalog that is the single
source for validation, capability export, records and documentation.

Protocol versions: `TLS1.0`, `TLS1.1`, `TLS1.2`, `TLS1.3`.

Key exchanges, named exactly as in the IANA TLS Supported Groups registry:

| Name | Class | Versions |
| --- | --- | --- |
| `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | `pq_hybrid` | TLS 1.3 |
| `MLKEM1024` | `pq` | TLS 1.3 |
| `x25519`, `secp256r1`, `secp384r1`, `secp521r1` | `classical` | TLS 1.0–1.3 |

`rsa` (class `classical`) names static RSA key transport. It is selected by cipher
suite, appears only in records, and is not a valid level value.

Certificate algorithms:

| Name | Class | Versions |
| --- | --- | --- |
| `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | `pq` | TLS 1.3 |
| `rsa-2048`, `rsa-3072`, `rsa-4096`, `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521` | `classical` | TLS 1.0–1.3 |
| `ed25519` | `classical` | TLS 1.2–1.3 |

- `class` is a descriptive label of the algorithm family. Interceptor MUST NOT
  use it to judge a result.
- Cipher suites MUST use IANA names and MUST be derived from the engine's own
  secure and insecure suite lists, not from a hand-maintained table. Each entry
  MUST state its versions, whether it uses `ecdhe` or `rsa` key exchange, and
  whether it is `controllable`. TLS 1.3 suites are listed with
  `controllable: false`.
- Names are case-sensitive. An unknown name MUST be rejected with an error that
  states the name and the field; it MUST NOT be ignored or mapped.
- A value seen on the wire that the catalog does not know MUST be recorded as
  its registry number in the form `0x` followed by four lowercase hexadecimal
  digits. It MUST NOT be dropped or mapped to a known name.
- A conformance test MUST complete a loopback handshake, in both roles, for every
  version, key exchange, controllable cipher suite and certificate algorithm in
  the catalog. An entry the engine cannot complete MUST NOT be in the catalog.

## 3. Encryption levels

An encryption level is a named, explicit selection from the catalog. Levels are
declared once in the Blueprint and referenced by the services
([03](03-service-encryption-levels.md)) and application listeners
([04](04-inbound-testing.md)) that may use them.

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
| `id` | Identifier matching `^[a-z][a-z0-9-]{0,62}$`, unique among levels. |
| `behavior` | `negotiate` (default), `withhold` or `refuse`. |
| `min_version`, `max_version` | Inclusive protocol range. |
| `key_exchanges` | The permitted key exchanges. A set; order has no effect. |
| `cipher_suites` | The permitted TLS 1.2-and-earlier suites. Empty means the engine's default secure suites. Not valid on a level whose `min_version` is `TLS1.3`. |
| `certificate` | The certificate algorithm Interceptor presents: its server chain to the application, or its caller certificate when an application listener requests one. |
| `client_auth` | `none` (default), `request` or `require`: whether a service asks the application for a client certificate. |

Behaviors:

- `negotiate`: perform a handshake that permits exactly what the level lists.
- `withhold`: do not offer encryption. Valid only for a service whose protocol
  starts unencrypted and upgrades.
- `refuse`: read the client hello, record it, and abort with a
  `handshake_failure` alert whatever was offered. It exists so that what the
  application does after a failed handshake can be observed.

Requirements:

- Strict decoding: unknown fields, duplicate keys and wrong types MUST be rejected.
- A `negotiate` level MUST declare `min_version`, `max_version` and
  `key_exchanges`. `min_version` MUST NOT exceed `max_version`. `key_exchanges`
  MAY be empty only when `max_version` is `TLS1.2` or lower and every named
  cipher suite uses `rsa` key exchange.
- `cipher_suites` MUST be rejected on a level whose `min_version` is `TLS1.3`,
  because the engine does not let a TLS 1.3 suite be chosen.
- A `withhold` or `refuse` level MUST declare only `id` and `behavior`.
- `certificate` MUST name an algorithm declared by the environment (section 4).
  It is required for a `negotiate` level that a service uses and optional for a
  level used only by application listeners.
- `withhold`, `refuse` and `client_auth` MUST be rejected on a level referenced by
  an application listener.
- Beyond those structural checks, validity MUST be decided by the engine and not
  by a hand-written compatibility matrix. Blueprint validation MUST run an
  in-process handshake for every declared `negotiate` level in each role the
  Blueprint uses it in: as a server against a client that offers the entire
  catalog and can present a caller certificate, and as a client against a server
  that accepts the entire catalog. A level that nothing references MUST be
  checked too: in the server role, or in the client role when it names no
  `certificate`. A level that cannot complete MUST be rejected with its ID, the
  role and the engine's original error text, for example
  `tls: ML-DSA certificates require TLS 1.3`.
- The built-in level `interceptor-default` reproduces current behavior:
  `TLS1.2`–`TLS1.3`, the engine's default key exchanges and suites, the first
  declared certificate algorithm as a server, no certificate as a client, and
  `client_auth: none`. It applies wherever the Blueprint declares no levels, MAY
  be referenced like any other level, and MUST NOT be redefined.
- `encryption_levels`, `certificate_algorithms`, `application_trust_asset`,
  `application_identities` and every application TLS listener MUST require
  `network.tls.enabled: true`. TLS MAY be enabled in an environment that
  declares no simulated hostname, so that an environment can test only the
  application's own listeners.
- Interceptor MUST NOT offer any other built-in or preset level. A level MUST be
  applied exactly as declared: nothing is added, removed or substituted at run
  time.
- Levels are part of the sealed Blueprint. A level definition that is exported
  MUST be complete, with defaults expanded to concrete catalog names.

## 4. Certificates and trust

Add to the Environment Blueprint:

```yaml
network:
  tls:
    certificate_algorithms: [ecdsa-p256, rsa-2048, ml-dsa-65]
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

- `certificate_algorithms` MUST default to `[ecdsa-p256]`. Entries MUST be unique
  catalog names. The default MUST be applied when the field is read and MUST NOT
  be written into the Blueprint, so that an existing environment's digest and
  seal do not change.
- For each declared algorithm, `interceptor app build` MUST generate an
  independent chain in which the root and the leaf both use that algorithm:
  a root, a server leaf covering every simulated hostname, and a caller client
  certificate with common name `interceptor-caller`. The root private key MUST be
  discarded after signing. When the environment declares no simulated hostname,
  the server leaf MUST be issued for the placeholder name
  `sandbox.interceptor.invalid`, which nothing resolves.
- Every declared root MUST be added to the sandbox CA bundle
  (`/opt/interceptor/tls/ca.pem`, one root per declared algorithm) and to every
  trust store that `trust_mode` already manages. An environment that declares only
  classical algorithms MUST produce trust stores containing no ML-DSA
  certificate.
- `application_identities` are certificates for the application to present.
  `usage` is `server` (requires `hostnames`) or `client` (requires
  `common_name`). Each is issued from the root of its `algorithm`, which MUST be
  declared. IDs MUST be unique identifiers. They MUST be stored in a host
  directory separate from the sandbox's own chains and mounted read-only at
  `/run/interceptor-app-tls/<id>/certificate.pem` and
  `/run/interceptor-app-tls/<id>/private-key.pem`, readable by the application
  through its group (directories `0750`, files `0640`) and by no other
  unprivileged user. The sandbox's own server and caller keys MUST stay in the
  supervisor-only directory and MUST NOT be readable by the application. The
  Blueprint author points the application at those paths through its ordinary
  configuration.
- `application_trust_asset` is an optional sealed PEM bundle, a regular file and
  not a symlink. Interceptor MUST
  verify every certificate the application presents (a server certificate on its
  listener, or a client certificate to a simulated service) against the sandbox
  roots plus this bundle, for the expected name and usage. Verification MUST NOT
  be disabled. The presented chain MUST be recorded whether or not it verifies.
- Generated material MUST be stored with the existing protected host application
  data and mounted read-only for `sandboxd`. The application lock MUST record the
  digest of every root, leaf and key, the declared algorithms and the
  identities; its schema version MUST be 2; `interceptor app verify` MUST
  check each chain against its hostnames and each private key against its
  certificate. A wrapper built before this change MUST be rejected with a message
  that states the lock's schema version, the required version and that the
  wrapper is rebuilt with `interceptor app build`.
- Sealing MUST cover `application_trust_asset`. Changing any field in this section
  MUST require resealing and rebuilding.

## 5. Layer responsibilities

`internal/tlsprofile` MUST provide the following and nothing protocol-specific.

Server role:

- A listener for protocols that start with TLS. It MUST perform the handshake
  itself, with a bounded deadline and without blocking the accept loop, and hand
  the caller only connections whose handshake completed.
- An upgrade function for protocols that start unencrypted, which the protocol
  code calls at the point its protocol switches to TLS. It MUST accept a
  caller-supplied connection.
- Both MUST look up the service's current level when the client hello arrives: by
  SNI for the shared HTTPS front door, by listener for single-service listeners.
  The level is never cached across connections. An absent or undeclared SNI uses
  `interceptor-default`, and existing hostname routing then rejects the request
  as it does today.
- Both MUST retain the raw client hello, apply the level, record the outcome
  ([02](02-handshake-evidence.md)) and honor `refuse`.
- A function that reports whether a service's current level offers encryption,
  and one that records a plaintext outcome, so that upgrade-style protocol code
  can honor `withhold` and record `plaintext`, `plaintext_declined` and
  `plaintext_rejected` without holding any level state itself.
- A service whose protocol is served by hostname on the shared HTTPS front door
  MUST record a connection made to its own plaintext `listen` address with
  outcome `plaintext`.
- A protocol library that performs its own TLS handshake MUST NOT be used unless
  the handshake can be delegated to this layer.

Client role:

- A dialer that connects to a declared application listener at a named level,
  verifies the presented chain as section 4 requires, and returns the connection
  together with its handshake record.
- When the dialer presented a client certificate in a TLS 1.3 handshake, it
  MUST detect a fatal alert that arrives after its own handshake finished and
  before any application data, and report it as the handshake's failure
  ([02 section 2](02-handshake-evidence.md#2-recording-rules)). When no
  application data is going to be sent, it MUST wait up to one second for such an
  alert. It MUST NOT wait when it presented no certificate or when application
  data follows.

Both roles:

- TLS session resumption MUST be disabled so that every connection performs a
  full key exchange.
- Handshakes MUST have a deadline of at most 10 seconds. Bytes retained before a
  handshake completes MUST be bounded at 16 KiB.
- The layer MUST track every open connection of each service from the moment it
  is accepted, including a connection to an upgrade-style service that has not
  yet upgraded or logged in and one that continues unencrypted, so that all of
  them can be closed when the service's level changes
  ([03 section 4](03-service-encryption-levels.md#4-runtime-behavior)).

## 6. Adoption

- The HTTPS front door in `internal/sandboxd` and the managed PostgreSQL proxy in
  `internal/postgresql` MUST be moved onto this layer. No other code may construct
  a server-side TLS configuration for an application-facing listener.
- The HTTPS front door MUST continue to serve HTTP/1.1 and HTTP/2 and to enforce
  matching SNI and `Host`.
- With no Blueprint changes, an existing environment MUST negotiate the same
  versions, key exchanges and certificate as before, apart from differences that
  come from the toolchain upgrade itself.
- `internal/httpsseam`, `internal/credentials` and model-provider transports MUST
  NOT use this layer.

## 7. Tests

- The catalog conformance test in section 2.
- Level validation: every structural rule, unknown names, role restrictions, and
  engine-rejected combinations such as an ML-DSA certificate with
  `max_version: TLS1.2`, each asserting that the level ID and the engine's error
  text reach the user.
- A declared level is applied exactly: for each field, a handshake that needs
  something the level omits fails, and one that needs only what it lists
  completes.
- Certificate generation, lock and verification for every algorithm; rejection of
  an old lock, a substituted key and a missing identity.
- A regression test that `interceptor-default` matches the pre-change handshake
  parameters of the existing HTTPS front door and PostgreSQL proxy.
