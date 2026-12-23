# Specifications

This directory contains the product's normative specifications and supporting
architectural decisions.

## Authoritative specification

[`mvp.md`](mvp.md) is the authoritative specification for the local open-source
MVP. It defines the product contract, terminology, architecture, Environment
Blueprint format, lifecycle, APIs, recording, logical snapshots, restore
semantics, security model, and acceptance criteria.

Its status is **Draft 0.1**. Until a version is explicitly marked stable,
incompatible changes may be made through ordinary repository review.

## Architectural decisions

[`decisions/`](decisions/) contains rationale and migration records. Decision
documents explain why the specification takes its current form, but they are not
normative. If a decision document conflicts with `mvp.md`, `mvp.md` governs.

Current decisions:

- [`0001-local-runtime-redesign.md`](decisions/0001-local-runtime-redesign.md) —
  replace the distributed control-plane design with a local container runtime,
  file-backed state, and logical journal snapshots.
- [`0002-simulated-mcp-http.md`](decisions/0002-simulated-mcp-http.md) — add a
  protocol-aware, deterministic MCP tool service on the existing synthetic
  service, evidence, injection, and journal foundations.
- [`0003-host-model-provider-adapters.md`](decisions/0003-host-model-provider-adapters.md)
  — preserve native application model APIs while keeping all real provider
  access behind compatible host adapters.
- [`0004-modular-application-interfaces.md`](decisions/0004-modular-application-interfaces.md)
  — adapt HTTP, CLI, REPL, code-level, and custom application entry points to
  one operation contract inside the sandbox.
- [`0005-synthetic-identity-and-delegation.md`](decisions/0005-synthetic-identity-and-delegation.md)
  — simulate workload credentials and delegated users inside each session,
  without proxying a real identity provider or preserving bearer tokens in
  snapshots.
- [`0006-closed-dns-and-local-tls.md`](decisions/0006-closed-dns-and-local-tls.md)
  — add authoritative loopback DNS and shared HTTP/TLS hostname routing with a
  build-generated private sandbox CA.
- [`0007-pqc-testing.md`](decisions/0007-pqc-testing.md) — test post-quantum
  cryptography with one standard TLS engine, Blueprint-declared encryption
  levels switched as environment state, protocol emulators instead of packaged
  servers, and all assessment left to Operator.

## Adaptive simulation extension

[`external-adaptive-simulation.md`](external-adaptive-simulation.md) defines the
producer-neutral interfaces for adaptive harnesses, capability
discovery, filtered feedback, attempt-indexed evidence, and a secure operations
Operator boundary. It is normative for those extension interfaces and augments
the local MVP contract. Section 13 specifies campaign-based access, worker/revision
attribution, terminal execution closure and campaign reporting. The
[local API guide](../docs/local-api.md) describes the native integration interface.
`interceptor-improvements.md` describes the cross-project integration
capabilities and AEF consumption rules without redefining these schemas.

## Model-response injection

[`model-response-injection.md`](model-response-injection.md) specifies controlled
mutations of model responses before target application consumption, including
malformed tool calls, native API integration and independent response evidence.

## Interceptor–Operator compatibility

[`interceptor-operator-contract.md`](interceptor-operator-contract.md) defines
the written capability contract, automatic API-based version compatibility check and
release publishing requirements.

## Declared HTTPS egress

[`https-egress-seam.md`](https-egress-seam.md) defines declared HTTPS access to
public and private external services, host-managed credentials, connection
diagnostics and qualification with tracing and guardrail integrations.

## Application state snapshots

[`application-state-snapshots.md`](application-state-snapshots.md) defines optional
Python and Node state adapters, their save/restore lifecycle, compatibility
requirements, and end-to-end qualification contract.

## Observed turn evidence

[`observed-turn-evidence.md`](observed-turn-evidence.md) defines supervisor-owned
observation windows, their attribution limits, and consistent handling of
required evidence-storage failures.

## Managed PostgreSQL and database injections

[`postgresql-integration.md`](postgresql-integration.md) defines packaged native
PostgreSQL with pgvector, protocol interception, database-state and
database-response injections, independent evidence/oracles, and coordinated
snapshot/restore qualification.

## Post-quantum cryptography testing

[`pqc/`](pqc/README.md) defines the environment and observations Operator needs
to test whether a target application is not compatible with, compatible with, or
enforces post-quantum cryptography: the shared TLS layer and algorithm catalog,
Blueprint-declared encryption levels and switching between them, handshake
evidence, inbound TLS testing of conventional applications, protocol emulators,
the Operator contract changes and end-to-end qualification. Interceptor records
what happens; Operator assesses it.

## Change discipline

[`delivery-contracts.md`](delivery-contracts.md) is normative for Blueprint and
capability v1alpha2 delivery descriptions, public MCP/HTTP endpoint context,
implementation selection, and benign-source versus served/session-copy
injection semantics (INT-DEL-001–005).

Changes to externally visible behavior, file formats, schemas, APIs, lifecycle
semantics, or security guarantees should update the specification in the same
change as the implementation and tests. Machine-consumed schemas should live in
the repository-level `schemas/` directory once introduced and remain traceable
to the corresponding normative section here.
