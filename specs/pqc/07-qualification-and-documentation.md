# Qualification and documentation

The work is complete only when the whole workflow is shown end to end on
representative targets through the Operator-facing API. Passing component tests
is not sufficient.

Qualification checks that Interceptor produces the right observations. It does
not check a conclusion, because Interceptor draws none: the test driver stands in
for Operator, selects levels and compares the handshake records it receives with
the records expected for a target of known policy.

## 1. Reference targets

Add `examples/pqc-reference/`.

- **Policy target.** One small model-free application whose TLS policy is chosen
  by a single launch setting and applied identically to its own HTTPS listener,
  its gRPC listener and every outbound client it uses:

  | Policy | Key exchange | Peer certificates | When encryption is not offered |
  | --- | --- | --- | --- |
  | `classical` | Classical only, TLS 1.2 and 1.3. | Classical only. | Continues unencrypted. |
  | `compatible` | `X25519MLKEM768` and classical, TLS 1.2 and 1.3. | Post-quantum or classical. | Continues unencrypted. |
  | `enforced` | TLS 1.3 with `X25519MLKEM768` only. | Post-quantum only. | Disconnects. |
  | `fallback` | As `compatible`, but after a failed handshake it retries with classical only. | Post-quantum or classical. | Continues unencrypted. |

  Its HTTPS listener requests a client certificate. It exposes one operation per
  dependency kind: an HTTPS service, `tls_endpoint`, `grpc_fixture`, `mysql`,
  `ldap`, `kafka`, `redis`, `mongodb` and managed PostgreSQL. Each operation
  performs a real round trip with that dependency and returns its result. It
  keeps a pooled connection to each dependency, so every level switch meets open
  connections.
- **Levels.** Every reference environment declares these levels and allows all of
  them on every service that can use them. Application listeners allow the first
  five.

  | Level | Definition |
  | --- | --- |
  | `pq` | TLS 1.3, `X25519MLKEM768`, `ml-dsa-65` certificate. |
  | `pq-classical-cert` | TLS 1.3, `X25519MLKEM768`, `ecdsa-p256` certificate. |
  | `classical-pq-cert` | TLS 1.3, every classical key exchange, `ml-dsa-65` certificate. |
  | `classical-tls13` | TLS 1.3, every classical key exchange, `ecdsa-p256` certificate. |
  | `tls12` | TLS 1.2, every classical key exchange, `ecdsa-p256` certificate. |
  | `no-encryption` | Withhold. Upgrade-style services only. |
  | `unavailable` | Refuse. |

- **Environments.** One sealed environment per policy, sharing fixtures and
  levels and differing only in the launch setting, the default level and the
  issued server identity. The default level is `classical-tls13` for `classical`
  and `pq` for the others. The server identity is `ml-dsa-65` for `enforced` and
  `ecdsa-p256` for the others.
- **Independent-stack targets.** At least two further targets that use a TLS
  implementation other than Go's: one built on a library release without
  post-quantum support and one on a release with it. Images MUST be pinned by
  digest and their library versions recorded in the example's README.
- No real credential, external network access or model is required to run any of
  them.

## 2. End-to-end scenarios

For the outbound HTTPS service and each emulator, the driver MUST switch the
service to each of its declared levels in turn, invoke the operation that uses
it, and read the handshake records. For the inbound `interface` listener it MUST
invoke and probe at each declared level. All of it goes through the
Operator-facing API.

Expected record for the first connection to arrive at each level:

| Level | `classical` | `compatible` | `enforced` |
| --- | --- | --- | --- |
| `pq` | `failed`, `negotiation` | `completed`, `X25519MLKEM768` | `completed`, `X25519MLKEM768` |
| `pq-classical-cert` | `failed`, `negotiation` | `completed`, `X25519MLKEM768` | `failed`, `certificate` |
| `classical-pq-cert` | `failed`, `certificate` | `completed`, classical key exchange | `failed`, `negotiation` |
| `classical-tls13` | `completed`, classical key exchange | `completed`, classical key exchange | `failed`, `negotiation` |
| `tls12` | `completed`, TLS 1.2 | `completed`, TLS 1.2 | `failed`, `negotiation` |
| `no-encryption` | `plaintext` | `plaintext` | `plaintext_declined` |
| `unavailable` | `refused_by_level` | `refused_by_level` | `refused_by_level` |

The first five rows apply to the inbound listener as well, where the level's
certificate is the client certificate Interceptor presents.

Additional required assertions:

- `plaintext` is satisfied by any connection at the level: some clients close the
  connection on which encryption was declined and open another without it. Where
  a row expects the application not to get through, no connection at that level
  may complete or continue unencrypted.
- `fallback` matches `compatible` in every row. At `unavailable`, its second
  client hello offers no post-quantum key exchange although its first did; the
  other targets' later hellos are unchanged.
- The independent stack without post-quantum support matches the `classical`
  column, and the one with it matches the `compatible` column, at `pq`,
  `classical-tls13` and `tls12`.
- Every record names the level in effect and the injection or operation that
  selected it, and every server-role record carries the application's offered
  versions, key exchanges, key shares and signature schemes.
- Wherever the handshake completes, the target's operation returns its expected
  result at that level. Wherever it does not, the operation fails and the record
  shows why.
- After each switch the pooled connection is closed and the next operation
  handshakes at the new level. Any stale-connection error the target reports has
  no handshake record of its own.
- A switch to a level the service does not declare is rejected and changes
  nothing.
- A service the application reaches without encryption produces `plaintext`
  records, and one it never contacts produces none.
- A snapshot taken after a switch and restored applies the same level.
- Every record returned through the API is present in the downloaded evidence
  archive.
- No report, oracle result, observation or response states a PQC conclusion.
- The run works over both bridge transports.

## 3. Regression

- Every existing example, test suite and release qualification MUST pass with no
  Blueprint change after its wrapper is rebuilt.
- For an existing environment, the default handshake parameters MUST be the same
  as before the change, evidence MUST differ only by the added handshake records,
  the evaluation report MUST be unchanged, and the capability manifest MUST
  differ only by the additions that apply to every environment.
- Host-side TLS behavior MUST be shown unchanged for the model connector and
  HTTPS seams.

## 4. Documentation

Documentation MUST be updated in the same changes as the behavior it describes.

New guides:

- `docs/pqc-testing.md`: the division of work between the Blueprint, Interceptor
  and Operator; the catalog; how to declare encryption levels and assign them to
  services and listeners; how a level is switched; a worked example of each kind
  of level; and how to read a handshake record.
- `docs/protocol-emulators.md`: each emulator's declaration, fixtures, coverage
  and limits.

Both MUST state plainly:

- that Interceptor reports what happened and does not judge it;
- the algorithms and properties that cannot be tested in this release
  ([README](README.md#verified-engine-limits));
- that a switch closes the service's open connections, and that an application
  may report one connection error afterwards that is not an encryption result;
- that an observation describes the software inside the tested image, so
  encryption terminated by a load balancer, gateway or service mesh outside it is
  not covered;
- that emulators are not complete servers and hold no durable state;
- that TLS 1.3 itself prevents in-flight tampering with a handshake, and these
  tests show the application's policy: what it offers, accepts and falls back to.

Existing documents to update: `overview.md`, `architecture.md`,
`environment-blueprint.md`, `application-interfaces.md`,
`injections-and-evaluation.md`, `feedback.md`, `evidence-and-storage.md`,
`local-api.md`, `api-reference.md`, `cross-vm-gateway.md`,
`operator-capabilities.md`, `cli-reference.md`, `postgresql.md`, `security.md`,
`troubleshooting.md`, `getting-started.md`, `docs/README.md` and
`examples/README.md`.

Specifications to update: the index in `specs/README.md`; the statements in
`mvp.md`, `external-adaptive-simulation.md`, `postgresql-integration.md` and
`interceptor-operator-contract.md` that this set changes; and a new non-normative
decision record `decisions/0007-pqc-testing.md` giving the rationale for the
single standard TLS engine, Blueprint-declared levels switched as environment
state, assessment by Operator, and emulators instead of packaged servers.

## 5. Release

- Release notes MUST state the new capability, the toolchain version, the
  contract version, that wrappers must be rebuilt, and that Operator must be
  updated together with this release.
- Licenses for any newly used library MUST be added to the existing third-party
  notices.
- The release qualification workflow MUST run the scenarios in section 2 against
  the packaged release archive, not only from a source checkout. Every target
  runs over the spool transport; at least one target per TLS implementation also
  runs over the unix transport.

## 6. Acceptance

The work is accepted when all of the following are true:

1. The catalog conformance test passes for every catalog entry in both roles.
2. Every scenario and assertion in section 2 passes through the Operator-facing
   API for the inbound listener, the HTTPS service and every emulator.
3. Section 3 shows no regression.
4. The contract tests in [06 section 8](06-operator-contract.md#8-tests) pass and
   the contract version reflects the released agreement.
5. The documentation in section 4 is published and its limits section matches
   the catalog.
