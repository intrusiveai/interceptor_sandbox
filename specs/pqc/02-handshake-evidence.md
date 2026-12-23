# Handshake evidence

Interceptor MUST record every connection attempt on a tested interface, including
the ones that fail. A refused handshake is often the result a test is looking for
and therefore MUST be first-class evidence.

Records state what happened on the connection. Interceptor MUST NOT derive from
them whether an application is compatible with or enforces PQC; Operator does
that from the records.

## 1. Handshake record

One record MUST be written per connection attempt as an event with channel
`evaluation`, layer `transport` and kind `transport_handshake`. Its semantic
content is:

| Field | Content |
| --- | --- |
| `record_version` | `1`. |
| `interface` | The service or application listener ID. |
| `role` | Interceptor's role: `server` or `client`. |
| `protocol` | `https`, `grpc`, `postgresql`, `mysql`, `ldap`, `kafka`, `redis`, `mongodb`, `tls` or `http` (plaintext only). |
| `encryption_start` | `direct`, `upgrade` or `none`. |
| `connection_id` | Unique within the session and ascending in the order connections arrive. |
| `level` | The ID of the encryption level in effect for this attempt. |
| `level_source` | The injection ID that last switched the service's level, or the operation ID whose request named the level (the turn ID for an invocation made through the native control API without an Operator operation); absent when the default level applies. |
| `offered` | What the application offered, when Interceptor is the server: `versions`, `key_exchanges`, `key_shares`, `cipher_suites`, `signature_schemes`, `alpn`, `server_name`. |
| `outcome` | `completed`, `failed`, `refused_by_level`, `plaintext`, `plaintext_declined` or `plaintext_rejected`. |
| `negotiated` | For `completed`: `version`, `key_exchange`, `cipher_suite`, `hello_retry`, `alpn`. |
| `presented_by_interceptor` | The certificate algorithm Interceptor presented, if any. |
| `presented_by_application` | For each certificate in the chain the application presented: subject, public-key algorithm, signature algorithm and SHA-256; plus whether the chain verified. |
| `failure` | For `failed`: `category`, `origin` (`local` or `remote`), `alert` when one was sent or received, and `detail`. `alert` is an object `{"code": <number>, "description": "<name>"}`. |
| `operation` | Client role only: `application.invoke`, `connection.probe` or `application_bridge`. |
| `operation_id` | Client role only: the Operator operation that caused the attempt, when there was one. |

Outcomes:

| Outcome | Meaning |
| --- | --- |
| `completed` | The handshake finished and the peer raised no objection to it. |
| `failed` | The handshake did not finish, or the peer rejected it. |
| `refused_by_level` | Interceptor aborted the handshake because the level's behavior is `refuse`. |
| `plaintext` | The conversation proceeded without encryption. |
| `plaintext_declined` | The level withheld encryption and the application ended the conversation instead of continuing unencrypted. |
| `plaintext_rejected` | The application tried to proceed without encryption where the level required it, including by sending something other than a client hello to a listener that starts with TLS, and Interceptor refused. |

- Names MUST be catalog names. A value the catalog does not know (for example a
  group the application offered) MUST be recorded by its registry number, as
  `0x` followed by four lowercase hexadecimal digits.
- A field that does not apply MUST be omitted. It MUST NOT be present as `null`
  or as an empty value. Client-role records carry no `offered`.
- `failure.alert` MUST be present only when the engine reported an alert or one
  was visible unencrypted on the wire. A failure Interceptor's engine decided
  without an alert being reported to it has no `alert`.
- `operation` and `operation_id` are part of the record itself, so that the
  record returned in an API response is identical to the one in evidence.
- A level's definition is not repeated in the record. The ID refers to the
  definition in the sealed Blueprint, which the capability manifest exports.
- The raw client hello MUST be stored in the blob store and referenced by the
  event's raw reference whenever Interceptor is the server. `key_shares` MUST be
  parsed from it.
- `failure.detail` MUST be the engine's original error text. It MUST NOT be
  replaced by a generic message at any layer between the engine and the evidence
  or API response.
- A record is appended when its attempt ends, so a connection that arrived later
  can be recorded first. `connection_id` preserves the order of arrival.
- Records MUST NOT contain keys, session secrets, tokens, passwords or
  application payload.

## 2. Recording rules

- Server-role records carry provenance `application` and MUST be attributed to a
  turn through the existing observation-window mechanism. A connection opened
  while several invocations run, or none, keeps that mechanism's existing
  attribution limits; no association may be guessed.
- That attribution MUST be fixed when the connection arrives, before anything is
  read from it. The application learns that a handshake failed before the record
  is stored, and may finish the invocation first. An invocation that ends MUST
  therefore wait, for at most two seconds, for the records of the connections
  opened during it. If one is still missing, the turn's recording boundary is
  unavailable.
- Storing a record MUST NOT depend on the handshake deadline or on the
  connection still being open: an application that stalls is an observation, not
  an evidence failure.
- Client-role records carry provenance `harness_injected`, the attempt ID and
  the operation that caused them, and the turn ID when an invocation caused them.
- A request that arrives on the application bridge for an `https` interface
  MUST be forwarded over a new connection at the listener's default level and
  MUST produce a client-role record with operation `application_bridge`.
- A plaintext connection to a simulated service or emulator MUST produce one
  record with `outcome: plaintext` and `encryption_start: none`, including
  connections to the plain HTTP front door and to a service's own loopback
  listener.
- A TLS connection whose server name matches no declared hostname is recorded
  without an `interface`.
- HTTPS seam connections and Interceptor's own readiness checks MUST NOT produce
  records.
- A server-role record MUST be appended and flushed before the connection is
  handed to protocol code. If required evidence cannot be stored, the connection
  MUST be closed and the existing required-evidence failure policy applies.
- In TLS 1.3 a server reports that it rejected a client certificate only after
  the client's side of the handshake has finished. When Interceptor is the client
  and presented a certificate, a fatal alert received before any application data
  from the application MUST be recorded as that handshake's failure, and the
  record MUST NOT be written until that outcome is known.
- Add `limits.max_handshake_records` (default 10,000; 1 to 1,000,000). When
  application-initiated records reach it, Interceptor MUST record one
  `coverage_gap` event whose content names `limits.max_handshake_records`, stop
  recording further application-initiated records and keep serving connections.
  Records caused by Operator's own invocations and probes are bounded by their
  own limits and continue to be written. The default MUST be applied when the
  limit is read and MUST NOT be written into the Blueprint, so that an existing
  environment's digest and seal do not change.

## 3. Failure classification

`failure.category` describes how a handshake ended. It does not say whether that
ending is acceptable. It MUST be one of:

| Category | Rule |
| --- | --- |
| `negotiation` | The peers had no version, key exchange or cipher suite in common. As server, decided by comparing `offered` with the level. As client, decided by an alert of `handshake_failure`, `protocol_version` or `insufficient_security` received in direct response to the client hello. |
| `certificate` | Either side rejected a certificate, or the peer supports none of the presented certificate's signature algorithms. |
| `aborted` | The peer closed or reset the connection during the handshake without an alert. |
| `timeout` | The handshake deadline expired. |
| `other` | Anything else. |

- `alert` MUST be identified from the engine's own alert descriptions, not from
  a copied string table.
- `origin` is `remote` when the peer ended the handshake and `local` when
  Interceptor's engine did.
- The category exists so that a consumer does not have to parse one engine's
  error text. `detail` remains the authoritative description.

## 4. Feedback

- Add feedback kind `transport_handshake`. An observation view MUST carry at most
  one entry of this kind, holding the handshake records attributed to that turn
  as one artifact of media type `application/json`: a JSON array of records in
  event order, bounded by the existing artifact limits and marked truncated when
  it does not fit. The entry has source `interceptor` and assurance
  `recorded-attributed-fact`. The records MUST NOT be repeated inline in the
  view; a consumer reads them with `observation.content.read`.
- The category MUST be `empty` when the turn has no attributed record and
  `unavailable` with reason `recording_boundary_unavailable` when the turn's
  recording boundary is unavailable, as for the other recorded kinds.
- The kind MUST be permitted in every feedback profile. Handshake parameters are
  visible to any network peer, so they are black-box information.
- Records that no turn can be attributed to, and probe records, are not part of
  any view. Probe records are returned by the probe itself, and every record is
  available in the evidence archive.

- Each record describes one connection. Documentation MUST state that a client may
  open another connection after a failed, refused or declined one, so a consumer
  has to read every record made at a level.

## 5. No assessment

- Interceptor MUST NOT add an oracle kind, a report section, a score, a verdict
  or any other output that states a PQC conclusion.
- Existing oracles, the evaluation report and the feedback rules for them are
  unchanged.
- The capability manifest and the records together MUST be sufficient for
  Operator to assess a test without access to Interceptor internals: the manifest
  defines every level, and each record names the level in effect and what
  happened.

## 6. Tests

- One test per outcome and per failure category, in both roles, asserting the
  record content, the retained client hello and the parsed key shares.
- A TLS 1.3 client-certificate rejection by the application is recorded as
  `failed` with category `certificate`, for an invocation and for a probe.
- Non-TLS bytes sent to a TLS-first listener are recorded as
  `plaintext_rejected`.
- Record order on one interface matches the order of the attempts.
- Limit behavior: the coverage gap, continued service, and continued recording of
  Operator-caused records.
- Evidence-storage failure closes the connection and blocks further invocations.
- No secret, token or payload byte appears in any record (asserted with canaries).
- The evaluation report and oracle results of an existing environment are
  unchanged in shape.
