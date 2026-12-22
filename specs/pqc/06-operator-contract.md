# Operator contract

Operator drives PQC tests through the existing local API and assesses their
results itself. This file identifies every Operator interaction that changes, as
the repository rules require before the Interceptor/Operator contract is
modified. Anything not listed here is Interceptor-only and MUST NOT appear in the
contract.

## 1. Division of work at the API

- Interceptor tells Operator what can be tested: the services and application
  listeners, the encryption levels each allows, its default, and the definition
  of every level.
- Operator selects a level for a service by arming an injection, or for an
  application listener by naming the level on an invocation or probe.
- Interceptor returns what happened as handshake records.
- Operator decides what the records mean. No Interceptor response states a PQC
  conclusion.

## 2. Affected Operator interactions

| # | Interaction | Kind of dependency | Change | Phase |
| --- | --- | --- | --- | --- |
| 1 | `/v1/evidence` archive | Consumed output | New `transport_handshake` events and the client-hello blobs they reference. | 1 |
| 2 | `observation.read` | Consumed output | New feedback kind and category `transport_handshake`. | 1 |
| 3 | `capabilities.read` and the capabilities returned by attach | Consumed output | New fields and enumeration values (section 3). | 1 to 4 |
| 4 | `injection.arm` | Behavior Operator depends on | No schema change. A new selectable `environment_state` target switches a service's encryption level; rejections use the existing `invalid_injection` error. | 2 |
| 5 | `application.invoke` | Required input and consumed output | Optional `path_parameters`, `query` and `connection` inputs; `connection` in the result; declared response headers. | 3 |
| 6 | `connection.probe` | New operation Operator must support | One handshake with one declared application listener at one declared level. | 3 |
| 7 | `operation.status` | Consumed output | Returns a recorded probe result. | 3 |

Interceptor-only, and therefore outside the contract: Blueprint fields, sealing,
wrapper build and verification, certificate generation, fixture formats, the Go
toolchain, `interceptor run` options, limit configuration and the internal shared
layer.

## 3. Capability manifest

The native manifest keeps its current API version and gains the following. All of
it MUST be deterministic, sorted and bound into the existing manifest digest.

- `network.transport`: what this environment can exercise.
  - `engine`: implementation name and version.
  - `versions`: protocol version names.
  - `key_exchanges`: `name`, `class` and `versions` for each entry.
  - `cipher_suites`: `name`, `versions`, `key_exchange` and `controllable`.
  - `certificate_algorithms`: `name`, `class` and `versions` for each algorithm
    the environment declares.
  - `observe_only`: the properties that cannot be controlled in each role.
  - `levels`: the complete definition of every encryption level the environment
    uses, including `interceptor-default`, with every default expanded to
    concrete names.
- `listeners`: every declared application listener, each with `id`, `protocol`,
  `alpn` and, when it uses TLS, an `encryption` object with `levels` and
  `default`. The `interface` listener is included for the HTTP interface kind.
- `services`:
  - new `kind` values `tls_endpoint`, `grpc_fixture`, `mysql`, `ldap`, `kafka`,
    `redis` and `mongodb`;
  - an `encryption` object on every service with an encrypted path, holding
    `protocol`, `encryption_start`, `levels`, `default` and `switchable`. The
    existing `transports` list keeps its current meaning;
  - the `interceptor-transport` service with role `transport` and its
    `state-collection` endpoint
    ([03 section 6](03-service-encryption-levels.md#6-discovery)).
- `operations`: `path_parameters`, `query`, `request_headers` and
  `response_headers` for each operation that declares them.
- `limits.maximum_probes`.
- `feedback.kinds` includes `transport_handshake`.
- `cross_vm_operations` includes `connection.probe`.
- A model-free environment omits the model injection surfaces and profiles.

The manifest MUST NOT contain listener addresses or ports, the level a service is
currently at, fixture contents, credentials, certificate or key material, or
anything about model providers. `oracle_types` gains no value.

## 4. Operations

- `connection.probe` MUST be added to the typed `/v1/operations` request variants
  with its own request and response schemas, in the same form as existing
  operations ([04 section 5](04-inbound-testing.md#5-handshake-probe)).
- The `application.invoke` request and result schemas MUST gain the fields in
  [04 sections 2 and 4](04-inbound-testing.md#2-request-shapes).
- The encryption level definition and the handshake record MUST each be defined
  once as a component schema and referenced wherever they appear.
- `injection.Definition` and its selector are unchanged. The `injection.arm`
  description MUST explain how to construct a level switch from the capability
  manifest: the `interceptor-transport` service, the `encryption` collection, the
  target service's ID as the key, and one of that service's `levels` as the
  value.
- New error codes: `invalid_connection_probe` and `probe_limit`. A handshake that
  fails is a result, not an error.

## 5. Observations and evidence

- The observation view schema MUST describe the `transport_handshake` category
  and entry, and that the entry's artifact is a JSON array of handshake records.
- The evidence schemas MUST describe the `transport_handshake` event.
- The handshake record's `record_version`, field set and omission rules are part
  of the contract because Operator parses them. Changing any of them is a
  contract change even though no endpoint changes.
- Descriptions MUST state the guarantees schemas cannot:
  - a record exists for every connection attempt, including failures, until the
    recording limit's coverage gap;
  - a level is applied exactly as its definition in the manifest states;
  - a switch is complete when its injection is acknowledged: the service's open
    connections have been closed and every later handshake uses the new level;
  - the application may report one connection error after a switch that is not an
    encryption result, and no handshake record accompanies it;
  - probes send no application data;
  - Interceptor reports observations only and draws no PQC conclusion.

## 6. Contract document and versioning

- The contract remains one self-contained OpenAPI document with typed requests
  and responses and only local references. `info.version` stays authoritative.
- The version MUST advance to `0.6.0` in the first release that changes any
  interaction in section 2, and MUST advance again in each later release that
  changes the agreement further. Changes released together share one advance.
- Every pull request that changes a wire type MUST update the contract in the
  same change and MUST state the affected interaction from section 2 in its
  description.
- The existing model-drift, route-drift and document-hash tests MUST cover the
  new and changed types. Recorded traffic for every new or changed operation and
  output MUST validate against the contract over both bridge transports.
- `examples/local-api-smoke` MUST exercise a level switch, an invocation at a
  named level, a probe and a handshake observation.

## 7. Operator-side dependency

- Operator needs a separate update: new version and document-hash pins, mapping
  of the new capability fields and enumeration values into its public
  projection, planning which levels to exercise on which interfaces, and
  assessing the handshake records. Operator treats unknown native enumeration
  values as incompatibilities, so it cannot run against this release unchanged.
- No Operator repository change is part of this work. Interceptor and Operator
  MUST be updated together, and administrators MUST rebuild wrappers and
  re-export saved capabilities.
- Attack Harness continues to reach these capabilities only through Operator's
  policy broker.

## 8. Tests

- Contract tests listed in section 6.
- A capability export golden file for a PQC reference environment, and a check
  that an existing environment's manifest changes only by the additions in
  section 3 that apply to every environment.
- Manifest secrecy: no address, current level, credential or key material appears
  in any export.
- Digest determinism across repeated builds of the same sealed environment.
- No response, observation or evidence schema added by this work contains a field
  that states a compatibility or enforcement conclusion.
