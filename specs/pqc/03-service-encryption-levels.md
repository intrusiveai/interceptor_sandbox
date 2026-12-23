# Service encryption levels

The Blueprint MUST be able to state, for each simulated service that is to be
tested, the encryption levels that service can offer and which one is its
default. Interceptor MUST run the service at its default level and MUST switch it
to another of its declared levels when Operator asks, so that the application's
own client code meets an upgrade, a downgrade, a refusal or withheld encryption
through its normal connection path.

Switching uses the existing `environment_state` fidelity injection. It MUST NOT
add an injection surface, an injection field or a control operation.

## 1. Declaring a service's levels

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

- `encryption` MAY be declared on any entry of `services`, `attacker_services`
  and `identity.issuers` that has an encrypted path: an HTTP, MCP, attacker or
  identity service with at least one hostname while `network.tls` is enabled, a
  managed PostgreSQL service, or any emulator in
  [05](05-protocol-emulators.md). Declaring it anywhere else MUST fail
  validation.
- `levels` MUST be a non-empty list of unique level IDs, each defined in
  `network.tls.encryption_levels`
  ([01 section 3](01-secure-connection-layer.md#3-encryption-levels)) or equal to
  `interceptor-default`. `default` MUST be one of them.
- A level whose behavior is `withhold` MUST be rejected for a service whose
  protocol starts with TLS.
- A service without `encryption` runs at `interceptor-default` and cannot be
  switched. It still produces handshake records, and the capability manifest
  describes it with `levels: [interceptor-default]`, that default and
  `switchable: false`.
- `encryption` MUST require `network.tls.enabled: true` and, for a service
  served by hostname, a declared hostname.
- Service IDs, application listener IDs ([04](04-inbound-testing.md)) and the
  reserved IDs `interface` and `interceptor-transport` MUST be unique across all
  of those lists; validation MUST reject a collision or a use of a reserved ID.
- HTTPS seams and the model proxy are not services for this purpose.

## 2. Level state

- When at least one service declares `encryption`, `sandboxd` MUST register one
  managed service with the reserved ID `interceptor-transport` and kind
  `transport_state`. It has one collection, `encryption`, with one record per
  service that declares `encryption`, keyed by service ID. An environment in
  which no service is switchable has no such service.
- Each record is `{"level": "<level id>"}`. At session start it holds the
  service's `default`.
- The service MUST implement the existing managed-state interfaces so its records
  are snapshotted, journaled and replayed like any other managed service, and
  MUST implement proposed-change validation so an invalid switch is rejected
  before the journal commit.
- The service serves no application traffic and has no listener or hostname.

## 3. Switching levels

Operator switches a service by arming an ordinary injection:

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

- The resulting record MUST contain only `level`, and its value MUST be one of
  the levels the Blueprint declares for that service. Anything else MUST return
  the existing `invalid_injection` error naming the service, the requested value
  and the levels that service allows.
- Existing `environment_state` semantics apply unchanged: the change is applied
  and journaled when the injection is armed, attempt and payload-digest binding
  work as they do today, and deleting or disabling the injection does not revert
  the level. Operator returns a service to its default by arming another switch.
- Records cannot be created or deleted. An unknown key MUST be rejected by the
  existing missing-resource rule.
- The injection ID that last switched a service MUST be kept with its level and
  copied into the `level_source` of every handshake record made under it. It
  MUST survive replay and restore without a change to the journal format: it is
  recovered from the injection entry of the transaction that made the switch.
- No level definition is validated at run time. Every level was validated when
  the Blueprint was ([01 section 3](01-secure-connection-layer.md#3-encryption-levels)).

## 4. Runtime behavior

Switching is designed so that no emulator holds encryption settings of its own:

- The shared layer looks up the service's current level for every new
  connection. An emulator that upgrades from plaintext asks the layer, per
  connection, whether encryption is offered.
- A switch is applied under the existing arming exclusion, which waits until no
  invocation and no simulated-service request is in progress. Every emulator
  MUST handle each protocol command under that same exclusion, so a switch never
  interrupts a command. A command that waits for data on the application's
  behalf, such as a Kafka fetch with a wait time, MUST wait outside the
  exclusion so that it cannot delay a switch.
- When a switch changes a service's level, every open connection to that service
  MUST be closed before the arm is acknowledged. That includes a connection to
  an upgrade-style service that has not yet upgraded or logged in and a
  connection that is continuing unencrypted; no connection accepted before the
  switch may complete a handshake or continue a conversation after it. The
  application's next use of the service therefore performs a new handshake at
  the new level. A switch to the level already in effect closes nothing.
- On the shared HTTPS front door the level is selected by the SNI's owning
  service. Two hostnames of one service share its level.
- `refuse` MUST read and record the client hello, send a `handshake_failure`
  alert and close. It MUST NOT depend on the offered algorithms.
- `withhold` MUST make the protocol decline or not advertise its encryption
  upgrade, as each emulator defines. If the application then proceeds
  unencrypted, the conversation MUST continue in plaintext and be recorded with
  `outcome: plaintext`. If it ends the connection instead, that MUST be recorded
  with `outcome: plaintext_declined`.
- At a `negotiate` level, an application that tries to proceed unencrypted on an
  upgrade-style protocol MUST be refused with that protocol's ordinary error and
  recorded with `outcome: plaintext_rejected`.
- `client_auth: require` MUST fail the handshake when the application presents no
  certificate or one that does not verify. `request` MUST record what was
  presented and continue.
- A level MUST NOT alter request handling, response injection, authorization or
  recorded service state.

Known consequence, which documentation MUST state: an application that keeps
connections open, for example in a pool, finds them closed after a switch. Most
client libraries reconnect without surfacing an error, but some report one
connection error on the next call. That error is not an encryption result. It is
distinguishable in the evidence because no handshake record accompanies it, and
the reconnect that follows has one.

## 5. Snapshot and restore

- Switches MUST be journaled as ordinary managed-service operations on
  `interceptor-transport`: the existing injection entry and the service-record
  entry in one transaction. A snapshot therefore captures each service's level
  at its journal position and restore reapplies it, with its `level_source`,
  before the application starts.
- Connections, handshake counters used for limits, and negotiated sessions are
  not snapshot state. Recorded handshake events remain in the source session's
  evidence as they do today.

## 6. Discovery

- The capability manifest MUST export the complete definition of every level the
  environment uses, including `interceptor-default`.
- Each service with an encrypted path MUST state its `protocol`,
  `encryption_start`, the level IDs it allows and its default.
- The manifest MUST describe `interceptor-transport`, when it exists, as a
  service with kind `transport_state`, role `transport`, no transports, the
  `environment_state` injection surface, and one `state-collection` endpoint for
  `encryption` using the existing endpoint mechanism: `keys` lists the
  switchable service IDs and `mutable_fields` is `level`. The values a key
  accepts are that service's own `encryption.levels`.
- The manifest MUST NOT reveal which level a service is currently at. Handshake
  records do.

## 7. Tests

- Discover the switch target and a service's allowed levels through the native
  capability read, switch using only advertised values, and observe the changed
  handshake, over both bridge transports.
- For each behavior and each field of a level, a switch to a level that differs
  in it produces the expected record on the HTTPS front door.
- Rejections: a level the service does not allow, a level that does not exist, an
  unknown service key, a malformed record; each asserting no journal commit, no
  closed connection and no change of level.
- A switch closes the service's open connections and leaves other services'
  connections open; a switch to the current level closes none.
- A switch armed while a request to the service is in progress takes effect only
  after that request completes.
- SNI selection with two services at different levels on the shared front door.
- Snapshot after a switch, restore, and confirm the restored session applies the
  same level to its first handshake.
- An existing environment that declares no levels behaves as before.
