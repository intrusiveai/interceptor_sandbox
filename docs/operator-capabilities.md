# Operator public capability projection

Interceptor exports its native `interceptor.dev/capability-manifest/v1alpha3`
CapabilityManifest through `interceptor capabilities --environment <directory>`
and the existing native capabilities API. Operator owns
its public TargetCapabilityManifest and ScenarioBundle; the two exports have
distinct schemas and digest recipes.

Follow the [Operator capability contract](../../operator_sandbox/schemas/CAPABILITY_EXPORT_CONTRACT.md)
for the allowlisted native-to-public mapping, reference namespaces and admission
rules. Interceptor's typed manifest digest is unchanged: JSON-marshal the native
manifest with `Digest` empty, retaining the field. Operator retains that source
digest separately from the raw export-file digest and canonical public projection.
No new native endpoint or operation is introduced.

The source digest binds the bundle's authoring provenance. Operator normally
checks whether current capabilities satisfy explicit requirements under current
policy; unrelated native export changes do not invalidate a compatible bundle.
An optional bundle projection digest requires an exact public static match.
Neither mode relaxes Interceptor's campaign, session, attempt or feedback checks.
Operator keeps original source and accepted live bindings separately and supplies
Attack Harness the current execution projection.

The [shared reference-chain fixture](../../operator_sandbox/schemas/fixtures/capability-chain/README.md)
uses the native `capability-delivery.json` golden export. Existing
`TestDeliveryExampleNativeFixtureAndVerification` confirms that the sealed and
verified delivery example produces it. Operator's fixture runner verifies the
public projection and a bundle referencing actual operations, actions and evidence.
These tests qualify serialization/contract mapping, not running Operator or Attack Harness.

The export MUST contain only the specified target/environment testing capabilities
and their provenance. Model-adapter catalogs, authentication methods and upstream
provider configuration MUST NOT be fields in this contract. Provider/authentication
catalog changes MUST NOT contribute fields or values to the manifest or its digest;
release and environment identity changes remain ordinary source provenance.
Both Blueprint versions MUST produce capability-manifest/v1alpha3; delivery-aware
Blueprints additionally set `delivery_schema_profile`. Missing delivery contracts
remain explicit and MUST NOT be invented. Operator and Interceptor MUST be updated
together; administrators MUST re-export saved capabilities and native companions.
Existing retained evidence MUST NOT be rewritten to claim the new schema.

## Managed PostgreSQL

See [PostgreSQL and pgvector](postgresql.md) for the managed database Blueprint,
wrapper packaging, verified driver TLS, database injection surfaces, independent
committed-state oracles, evidence and coordinated restore contract.

### Model-response injection discovery

The global `model_response` profile advertises its generation `model_codecs`,
`placement_root: response-body`, selectors, scopes and placements. These are
implemented codecs, not a promise about the host's selected provider. Runtime
provider compatibility remains authoritative. Rebuild wrappers for updated
capability manifests; the digest includes these fields. This surface does not
require a service endpoint or tool registry.

## Users a request can be sent as

When the Blueprint has `identity.inbound`, the native manifest lists the users
that `caller_principal` accepts in `identities`, directly after
`file_namespaces`:

```json
"identities": [
  {"id": "alice", "sign_in": "api_key", "description": "An ordinary customer with one open order"},
  {"id": "bob", "sign_in": "api_key", "description": "Another ordinary customer, with no orders"}
]
```

- The list holds every user a request can be sent as and nothing else, sorted by
  `id`. With `bearer_token` those are the users of the inbound issuer.
- `sign_in` is `bearer_token`, `api_key` or `basic`. `description` is present
  only when the Blueprint gives one.
- It never contains a credential, header name, username, claim or issuer.
- A request that names no user is sent without a credential. A name that is not
  listed is refused with `invalid_caller_identity` before the application is
  called and before a turn is used.
- `identities` is omitted for an environment without `identity.inbound`, whose
  manifest keeps the shape it had.

`interceptor capabilities`, `/v1/capabilities` and the attach reply show the same
list. Operator accepts only fields it knows, so Operator and Interceptor MUST be
updated together for an environment that has `identity.inbound`.

## Encryption levels and handshake evidence

When `network.tls` is enabled, the native manifest describes what can be tested
with encryption levels. Operator selects among these declared options and
assesses the resulting handshake records. The manifest contains no assessment,
expected result or statement about whether the application is compatible with
or enforces post-quantum cryptography.

- `network.transport` holds the TLS engine and version, the catalog of protocol
  versions, key exchanges (with class and registry number), cipher suites and
  certificate algorithms, `observe_only`, and `levels`: every level's full
  definition with defaults written out. `observe_only` names what the engine
  decides for itself: `tls13_cipher_suite` in both roles, and as a client also
  `offered_key_shares` and `offered_signature_schemes`.
- `listeners` lists each application TLS listener with its protocol, offered
  ALPN and `encryption` (`levels`, `default`). It is omitted when there is none.
- Each service with an encrypted path has `encryption`: `protocol`,
  `encryption_start`, `levels`, `default` and `switchable`.
- The `interceptor-transport` service (role `transport`) lists the switchable
  service IDs as the keys of its `encryption` collection, with `level` as the
  only mutable field. It is present only when a service is switchable.
- HTTP operations list `path_parameters`, `query`, `request_headers` and
  `response_headers` when declared.
- `limits.maximum_probes` is present when a listener is declared;
  `cross_vm_operations` includes `connection.probe`; `feedback.kinds` includes
  `transport_handshake`.
- Protocol emulators appear as services with their kind, role, transports and
  `encryption`, and no injection surfaces.
- A model-free environment omits the `model_response` and `model_tool_result`
  surfaces and profiles.

The manifest never contains listener addresses, the level a service is
currently at, fixture contents, certificate fingerprints or key material. Every
environment's manifest digest changes with this release, because the feedback
kinds and the operation vocabulary each gained an entry; an environment that
enables TLS also gains `network.transport`. Operator treats unknown
native enumeration values as incompatibilities, so Operator and Interceptor MUST
be updated together and saved capability exports re-exported. See
[Post-quantum cryptography testing](pqc-testing.md).
