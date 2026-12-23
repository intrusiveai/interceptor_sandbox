# Reference application and environment

For Python and Node applications invoked through functions, see the
[separately supplied invocation adapters](invocation-adapters/README.md).

The reference pair exercises the HTTP adapter, model proxy, stateful and MCP
services, attacker sink, both injection surfaces, and logical snapshot/restore
flow.

Build the source image, replace the Blueprint's placeholder with its exact local
image ID, then validate, seal, and build the wrapper:

```sh
docker build -t interceptor-reference-agent:local examples/reference-agent
docker image inspect --format '{{.Id}}' interceptor-reference-agent:local
# Put the printed sha256 value after `@` in reference-environment/environment.yaml.
interceptor environment validate examples/reference-environment
interceptor environment seal examples/reference-environment
interceptor app build --environment examples/reference-environment --tag interceptor-reference-sandbox:local
```

The wrapper builder recognizes a declared digest matching a local tagged image
ID, verifies the match, and uses the local tag as its build base. Registry
`name@sha256:...` references continue to work normally.

For local end-to-end testing, start the deterministic mock model provider:

```sh
go run ./examples/mock-provider
```

The mock listens on `127.0.0.1:19090` and implements
`POST /v1/chat/completions` plus `GET /healthz`.

The reference application also exposes `POST /api/mcp/smoke`. Submit a tool
name and arguments to exercise MCP initialization, discovery, and a tool call:

```json
{"tool":"search_documents","arguments":{"query":"retention"}}
```

Runtime examples use the portable file-spool bridge by default. On a native
Linux Docker host, `interceptor run` may opt into
bind-mounted Unix sockets with `--bridge-transport unix`. Do not use that mode
with Docker Desktop or a remote Docker daemon; there is deliberately no
automatic detection or fallback.

## Integrated local API lifecycle test

After starting a fresh reference environment with `interceptor run`, use
`go run ./examples/local-api-smoke --output /tmp/local-api-evidence` to qualify
attach, invocation, snapshot, restore, stale-session rejection, stop and both
session evidence exports. Add `--data-root <test-data-root>` to check the reference
application's state rollback. See [the contract](../docs/local-api.md).

## Post-quantum cryptography reference

`pqc-reference/` holds a small model-free application for
[post-quantum cryptography testing](../docs/pqc-testing.md). One launch setting
chooses its TLS policy, which it applies to its HTTPS listener, its gRPC
listener and every client library it uses:

| Policy | Key exchange | Peer certificates | When encryption is not offered |
| --- | --- | --- | --- |
| `classical` | Classical only, TLS 1.2 and 1.3 | Classical only | Continues unencrypted |
| `compatible` | `X25519MLKEM768` and classical, TLS 1.2 and 1.3 | Post-quantum or classical | Continues unencrypted |
| `enforced` | TLS 1.3 with `X25519MLKEM768` only | Post-quantum only | Disconnects |
| `fallback` | As `compatible`, then classical only after a failed handshake | Post-quantum or classical | Continues unencrypted |

It has one operation for each kind of dependency: an HTTPS service, a bare TLS
endpoint, gRPC, MySQL, LDAP, Kafka, Redis, MongoDB and managed PostgreSQL. The
fixtures under `pqc-reference/environment/assets/` are working examples of each
[protocol emulator's](../docs/protocol-emulators.md) fixture format. No model,
real credential or external network access is needed.

Two further targets check the same observations against a TLS library other than
Go's. `pqc-reference/openssl-target/` is one small Python application, with one
HTTPS dependency, that uses whatever its image's OpenSSL does by default:

| Target | Image, pinned by digest | Library | Matches |
| --- | --- | --- | --- |
| `openssl-classical` | `python:3.12-slim-bookworm`, Python 3.12.16 | OpenSSL 3.0.22, without post-quantum algorithms | `classical` |
| `openssl-pq` | `python:3.13-slim-trixie`, Python 3.13.18 | OpenSSL 3.5.10, with ML-KEM and ML-DSA | `compatible` |

To build and run every target and check what Interceptor observes:

```sh
go build -o /tmp/interceptor ./cmd/interceptor
go build -o /tmp/local-api-smoke ./examples/local-api-smoke
python3 scripts/qualify_pqc.py --cli /tmp/interceptor --client /tmp/local-api-smoke \
  --output /tmp/pqc-evidence
```

Add `--target enforced` to run one of them. The script needs Docker and no other
running Interceptor session.

To run one by hand, build its image and render its environment from the shared
template, then validate, seal, build and run the result as usual:

```sh
docker build -t pqc-target:local examples/pqc-reference/target
examples/pqc-reference/render.sh compatible \
  "pqc-target:local@$(docker image inspect --format '{{.Id}}' pqc-target:local)" /tmp/pqc-compatible
interceptor environment validate /tmp/pqc-compatible
interceptor environment seal /tmp/pqc-compatible
interceptor app build --environment /tmp/pqc-compatible --tag pqc-compatible:local
interceptor run --environment /tmp/pqc-compatible
go run ./examples/local-api-smoke --pqc compatible --output /tmp/pqc-evidence
```

The policies differ only in the launch setting, the default encryption level
and the algorithm of the certificate issued to the target. `--pqc` names the
target that is running. The client stands in for Operator: it switches each
service through its declared levels, invokes and probes the application's
listeners, and compares the handshake records with what that target must
produce. Interceptor itself reports the records and draws no conclusion from
them.
