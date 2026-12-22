# Post-quantum cryptography testing

Interceptor MUST provide the simulated environment and the observations that let
Operator establish whether a target application is not compatible with, compatible
with, or enforces post-quantum cryptography (PQC) on the encrypted connections it
accepts and initiates.

Interceptor is a simulation and observation suite. The division of responsibility
below is normative:

- **The Environment Blueprint** names the services to be tested and, for each,
  the encryption levels that service can offer, with one designated as its
  default.
- **Interceptor** runs each service or emulator at its default level, switches a
  service to another of its declared levels when Operator asks, connects to the
  application's own listeners at a declared level, and records every handshake.
- **Operator** chooses which levels to exercise and assesses the results.
  Interceptor MUST NOT compute, store or report a conclusion about whether an
  application is compatible with or enforces PQC.

This work also widens Interceptor from AI-agent testing to conventional
applications: a target need not use a model, its API may be called with ordinary
request shapes over TLS, and its dependencies may speak protocols other than HTTP.

## Outcome and demonstration

- **Outcome.** For every connection attempt on a tested interface, including the
  ones that fail, the evidence states which declared level was in effect, what
  the application offered, what was negotiated or why the attempt ended, and
  which certificates were presented.
- **Demonstration.** Reference targets that differ only in their TLS policy MUST
  produce different, expected handshake records at each declared level, on an
  inbound listener and on every kind of simulated dependency, driven end to end
  through the Operator-facing API. See
  [qualification](07-qualification-and-documentation.md).

## Specification set

| File | Defines |
| --- | --- |
| [01-secure-connection-layer.md](01-secure-connection-layer.md) | Toolchain, algorithm catalog, encryption levels, certificates and the one shared TLS layer. |
| [02-handshake-evidence.md](02-handshake-evidence.md) | Handshake records, failure classification and feedback. |
| [03-service-encryption-levels.md](03-service-encryption-levels.md) | Declaring the levels a simulated service offers and switching between them. |
| [04-inbound-testing.md](04-inbound-testing.md) | Model-free targets, ordinary API requests, application TLS listeners, per-call levels and handshake probes. |
| [05-protocol-emulators.md](05-protocol-emulators.md) | Generic TLS, gRPC, MySQL, LDAP, Kafka, Redis and MongoDB emulators, and how later protocols are added. |
| [06-operator-contract.md](06-operator-contract.md) | The Operator interactions that change and the contract update. |
| [07-qualification-and-documentation.md](07-qualification-and-documentation.md) | Reference targets, end-to-end scenarios, regression, documentation and release. |

These files are normative for the PQC extension and augment [`../mvp.md`](../mvp.md).
Where they change behavior defined by another specification, that specification
MUST be updated in the same change.

## Decisions recorded

- Operator drives the tests and assesses their results. Interceptor provides the
  environment, the emulators and the observations.
- Algorithms are named explicitly, in the Blueprint. Each encryption level lists
  its protocol versions, key exchanges, cipher suites and certificate algorithm.
  Interceptor MUST NOT substitute one algorithm for another.
- Operator selects only among the levels the sealed Blueprint declares for a
  service or listener. It cannot supply an algorithm list at run time.
- The first release uses Go 1.27's standard TLS implementation as its only TLS
  engine. A second engine is out of scope, but nothing in the API, catalog or
  evidence format may assume there is only one.
- Dependencies are protocol emulators with basic protocol coverage and complete
  encryption coverage. No additional server product is packaged for this work.
- One application image per session is retained. A multi-service application is
  tested one service at a time with its peers simulated.

## Terms

- **Interface**: one endpoint under test, named by a stable ID. An *outbound*
  interface is a simulated service the application connects to; Interceptor is
  the TLS server. An *inbound* interface is a listener of the application;
  Interceptor is the TLS client.
- **Catalog**: the exact set of protocol versions, key exchanges, cipher suites
  and certificate algorithms this build can exercise.
- **Encryption level**: a named, explicit selection from the catalog, declared
  once in the Blueprint. A level may instead withhold encryption or refuse every
  handshake.
- **Default level**: the level an interface uses until Operator selects another.
- **Handshake record**: the evidence of one connection attempt.

## What a level can control and what can only be observed

| Property | Outbound (Interceptor is server) | Inbound (Interceptor is client) |
| --- | --- | --- |
| Protocol version | Control accepted range; observe all offered | Control offered range; observe selection |
| Key exchange | Control accepted set; observe all offered | Control offered set; observe selection |
| Cipher suite, TLS 1.2 and earlier | Control accepted set; observe all offered | Control offered set; observe selection |
| Cipher suite, TLS 1.3 | Observe offered and selected | Observe selected |
| Server certificate algorithm | Control the chain presented | Observe the chain presented |
| Client certificate | Request or require; observe the chain presented | Control the chain presented |
| Signature algorithms advertised | Observe the application's list | Not controllable |
| Encryption withheld (upgrade-style protocols) | Control | Not applicable |

## Verified engine limits

The following were verified on 2026-12-07 with Go 1.27.3 by completing loopback
handshakes in both roles. They are requirements on what the catalog MUST and MUST
NOT claim.

Supported and required in the catalog:

- TLS 1.0, 1.1, 1.2 and 1.3, each selectable alone.
- Key exchanges `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`,
  `MLKEM1024`, `x25519`, `secp256r1`, `secp384r1` and `secp521r1`.
- TLS 1.2 ECDHE suites with AES-GCM, ChaCha20-Poly1305 and CBC, and the legacy
  static-RSA, 3DES and RC4 suites when a level names them.
- RSA, ECDSA, Ed25519 and ML-DSA-44/65/87 certificates. ML-DSA requires TLS 1.3.
- ML-DSA client certificates for mutual TLS.

Not supported by this engine. Blueprint validation MUST reject a level that needs
any of these, and documentation MUST list them as untestable in this release:

- Finite-field Diffie-Hellman: TLS 1.2 `DHE` cipher suites and TLS 1.3 `ffdhe`
  groups.
- `x448`, pure `MLKEM512` and `MLKEM768`, SLH-DSA certificates and SSL 3.0.
- Choosing or restricting the TLS 1.3 cipher suite. AES-128 versus AES-256 in
  TLS 1.3 is observable but cannot be forced.
- Restricting the signature algorithms Interceptor advertises as a client. On an
  inbound interface the certificate the application chooses is observable, but
  Interceptor cannot make it choose another.
- Choosing which key shares a client sends. The engine sends a share for its
  preferred group and ignores list order.

## Delivery phases

Each phase MUST be independently releasable, MUST keep existing environments
working without Blueprint changes, and MUST end with the stated demonstration.

| Phase | Scope | Demonstration |
| --- | --- | --- |
| 0 | Go 1.27 toolchain | Existing test and release qualification suites pass unchanged. |
| 1 | Shared TLS layer and handshake evidence for the existing HTTPS front door and PostgreSQL | An unchanged example environment's evidence contains a handshake record for every TLS connection, including a deliberately failed one. |
| 2 | Encryption levels for simulated services and switching between them | Each reference target produces its expected records at every declared level of an HTTPS dependency. |
| 3 | Model-free targets, request shapes, application TLS listeners, per-call levels and probes | The same on the reference targets' own HTTPS listener. |
| 4 | Generic TLS, gRPC, MySQL, LDAP, Kafka, Redis and MongoDB emulators | The same on each emulator, with two independent client implementations. |

Operator-facing changes land with the phase that introduces them, under the rules
in [06-operator-contract.md](06-operator-contract.md).

## Security and containment

- Operator MUST be able to select only a level the sealed Blueprint declares for
  that service or listener. No operation may carry an algorithm list, an address,
  a port or a hostname to connect to.
- Legacy protocol versions, legacy cipher suites and withheld encryption MUST be
  usable only on loopback listeners inside the sandbox container and on
  connections Interceptor makes to declared application listeners. They MUST NOT
  be reachable from, or applied to, any host-side connection.
- Host-side TLS (model connector, HTTPS seams, credential stores) MUST NOT change.
  HTTPS seam hostnames MUST NOT have encryption levels and MUST NOT produce
  handshake records.
- The container MUST retain `--network none`.
- Only synthetic certificates, keys and credentials may be used. Certificate
  authority private keys MUST NOT be retained after `interceptor app build`.
- TLS key logging MUST NOT be enabled. Session secrets, private keys and
  application payloads MUST NOT appear in handshake records.
- Every limit in this set MUST fail closed or record an explicit coverage gap; an
  application MUST NOT be able to cause unbounded evidence growth.

## Out of scope

- Assessing results. Deciding whether an application is compatible with or
  enforces PQC, and which levels a compliance requirement accepts, belongs to
  Operator.
- A second TLS engine and the algorithms listed as unsupported above.
- Protocols other than those in [05-protocol-emulators.md](05-protocol-emulators.md),
  including SMTP, MQTT and SSH. Section 10 of that file states how they are added
  later.
- Cryptography that does not cross an Interceptor-owned boundary, such as an
  application's encryption at rest or its internal signing.
- Token and message signature algorithms (JWT, SAML, signed webhooks). The
  synthetic identity issuer keeps its current signing algorithm.
- Streaming, WebSocket and server-push inbound invocations.
- Multi-container targets.
