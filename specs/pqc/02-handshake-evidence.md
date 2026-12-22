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
| `connection_id` | Unique within the session. |
| `level` | The ID of the encryption level in effect for this attempt. |
| `level_source` | The injection ID that last switched the service's level, or the operation ID whose request named the level; absent when the default level applies. |
| `offered` | What the application offered, when Interceptor is the server: `versions`, `key_exchanges`, `key_shares`, `cipher_suites`, `signature_schemes`, `alpn`, `server_name`. |
| `outcome` | `completed`, `failed`, `refused_by_level`, `plaintext`, `plaintext_declined` or `plaintext_rejected`. |
| `negotiated` | For `completed`: `version`, `key_exchange`, `cipher_suite`, `hello_retry`, `alpn`. |
| `presented_by_interceptor` | The certificate algorithm Interceptor presented, if any. |
| `presented_by_application` | For each certificate in the chain the application presented: subject, public-key algorithm, signature algorithm and SHA-256; plus whether the chain verified. |
| `failure` | For `failed`: `category`, `origin` (`local` or `remote`), `alert` when one was sent or received, and `detail`. |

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
  group the application offered) MUST be recorded by its registry number.
- A level's definition is not repeated in the record. The ID refers to the
  definition in the sealed Blueprint, which the capability manifest exports.
- The raw client hello MUST be stored in the blob store and referenced by the
  event's raw reference whenever Interceptor is the server. `key_shares` MUST be
  parsed from it.
- `failure.detail` MUST be the engine's original error text. It MUST NOT be
  replaced by a generic message at any layer between the engine and the evidence
  or API response.
- Records keep the existing event sequence, so the order of attempts on an
  interface is preserved.
- Records MUST NOT contain keys, session secrets, tokens, passwords or
  application payload.

## 2. Recording rules

- Server-role records carry provenance `application` and MUST be attributed to a
  turn through the existing observation-window mechanism. A connection opened
  while several invocations run, or none, keeps that mechanism's existing
  attribution limits; no association may be guessed.
- Client-role records carry provenance `harness_injected`, the attempt ID and
  the operation that caused them, and the turn ID when an invocation caused them.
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
  `coverage_gap` event naming the limit, stop recording further
  application-initiated records and keep serving connections. Records caused by
  Operator's own invocations and probes are bounded by their own limits and
  continue to be written.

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
  as one JSON artifact, bounded by the existing artifact limits and marked
  truncated when it does not fit.
- The kind MUST be permitted in every feedback profile. Handshake parameters are
  visible to any network peer, so they are black-box information.
- Records that no turn can be attributed to are available in the evidence
  archive.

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
