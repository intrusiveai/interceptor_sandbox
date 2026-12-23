# Decision 0007: post-quantum cryptography testing

Status: accepted

## Context

Operator needs to test whether a target application is not compatible with,
compatible with, or enforces post-quantum cryptography. That takes three things
Interceptor did not have: simulated services whose encryption can be set to a
chosen strength and changed during a session, a way to connect to the
application's own TLS listeners at a chosen strength, and a record of every
handshake, including the ones that fail.

Before this change the HTTPS front door, the PostgreSQL proxy and the inbound
application adapter each configured TLS separately, with fixed settings. Only
HTTP-based services and PostgreSQL could be simulated, although database,
directory and message-queue client libraries often carry their own TLS code. An
environment also had to declare a model endpoint, which most applications
tested for their encryption alone do not have.

## Decision

**One standard TLS engine.** Every TLS connection that Interceptor terminates
for the application or opens to it goes through one shared layer built on the
Go 1.27 standard `crypto/tls`. No second TLS implementation and no fork is
bundled. A second engine would double the trust and maintenance surface of the
one component whose behavior the evidence depends on, and two engines would not
be guaranteed to produce the same handshake for the same named level. The cost
is that the engine's limits become the product's limits: finite-field
Diffie-Hellman, `x448`, pure `MLKEM512` and `MLKEM768`, SLH-DSA certificates and
SSL 3.0 cannot be tested, and the TLS 1.3 cipher suite, hello-retry behavior and
client key shares can be observed but not chosen. Those limits are written into
a catalog and into the capability manifest instead of being hidden, and every
level is checked against the engine at validation, so an untestable level fails
before a session starts. The toolchain moves to Go 1.27 because that release
adds ML-DSA certificates and the remaining ML-KEM key exchanges.

**Levels are declared in the Blueprint and switched as environment state.** An
encryption level is a named, explicit selection of protocol versions, key
exchanges, cipher suites, certificate algorithm and client-certificate policy,
or a behavior (withhold or refuse). The reviewed, sealed Blueprint lists the
levels and which of them each service may use; at run time Operator can select
only among those. The current level of a service is one record in a reserved
managed service, changed through the existing `environment_state` injection.
Reusing that path means no new API operation, selector, journal format or
snapshot mechanism: journaling, snapshot, restore and injection discovery
already work for managed state. A switch closes the service's open connections,
so that a pooled connection cannot keep using the previous level unnoticed. The
level used to call one of the application's own listeners is per call and is
not state.

**Interceptor observes; Operator assesses.** Interceptor records what the
application offered, what was negotiated, or why an attempt ended. It contains
no oracle, score, report section or verdict about post-quantum cryptography,
and no expectation of what a handshake should produce. The meaning of a result
depends on what Operator was testing: a failed handshake at a classical level
is the desired outcome for an application that must enforce post-quantum key
exchange and a defect for one that must stay compatible. Keeping assessment out
of Interceptor keeps one source of truth for that judgement and keeps the
evidence neutral. Handshake records are permitted in every feedback profile
because handshake parameters are visible to any network peer.

**Emulators instead of packaged servers.** MySQL, LDAP, Kafka, Redis, MongoDB,
gRPC and a bare TLS endpoint are emulated in Go on the shared layer rather than
by packaging the real servers. A real server brings its own TLS library, which
could not be set to every catalog level and would behave differently from the
other services at the same named level; it would also add build recipes, image
size, licences and snapshot state for each product. An emulator gives complete
encryption coverage and only basic protocol coverage: enough to connect,
authenticate and complete simple operations. Everything else is answered with
the protocol's ordinary error and recorded as a coverage gap, and emulators
hold no durable state. Managed PostgreSQL remains a packaged engine, because it
already existed with injection, oracle and restore support, and only its TLS
moved to the shared layer.

**Conventional applications.** An environment may declare no model endpoint,
HTTP operations may declare path parameters, a query string and additional
headers, and the application interface may be an `https` listener. Each is
opt-in, so existing environments keep their digest and behavior.

## Consequences

The same named level produces the same handshake behavior on every simulated
service and on calls into the application, and every attempt leaves a record of
one format. Operator can drive a complete test from the capability manifest
alone.

The contract changes (`0.6.0`), the application lock changes (schema 2, so
wrappers are rebuilt) and Operator must be updated together with this release,
because it treats unknown native enumeration values as incompatibilities.

What cannot be tested is bounded by one engine and changes only when that
engine does. Observations describe the software inside the tested image, not
encryption terminated outside it. TLS 1.3 prevents in-flight tampering with a
handshake, so the tests show the application's policy — what it offers, accepts
and falls back to — rather than simulating an attacker rewriting a handshake.
Emulators are not complete servers; an application that needs more of a
protocol than an emulator covers produces coverage gaps, not results.
