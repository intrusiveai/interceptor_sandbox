# CLI reference

## Global behavior

```text
interceptor <command>
```

Commands print errors to stderr and return nonzero on failure. Commands with
`--json` produce machine-readable JSON where noted. There is no global config
file or global flag parser.

This page is primarily a lookup reference. For a guided first run, use
[Getting started](getting-started.md).

`INTERCEPTOR_DATA_DIR` overrides the platform user configuration directory used
for session groups and application locks. `INTERCEPTOR_PROVIDER_BASE_URL`
can supply the default provider URL for `run`; managed restore retains the original configuration.

## Version and help

```sh
interceptor version
interceptor version --json
interceptor contract --json
interceptor help
```

`--version` and `-version` are aliases for `version`; `-h` and `--help` are
aliases for `help`.

`version --json` reports `version`, `source_commit` and
`interceptor_contract_version`. `contract --json` exports the exact bytes of the
complete embedded OpenAPI 3.1 document for the Operator-facing API. Its independent
contract version is `info.version`; `openapi` identifies the document format. Its
SHA-256, including whitespace and the final newline, matches
`interceptor_contract_sha256` returned by `/v1/contract-version`. The document
describes API operations rather than administrative CLI commands or a target's
capability manifest. Both commands work offline
without Docker, a target, or runtime state. They are inspection and release tools;
campaign compatibility uses the [local API](local-api.md#automatic-contract-compatibility)
automatically, with no manual command required from the user.

## Environment commands

```sh
interceptor environment init <directory>
```

Creates a starter `environment.yaml`. It creates the directory if needed and
refuses to overwrite an existing Blueprint.

```sh
interceptor environment validate <directory> [--json]
```

Checks the Blueprint and all referenced files without changing them. JSON output
contains `valid`, `name`, `version`, a list of approved assets, and warnings.

```sh
interceptor environment seal <directory> [--json]
```

Validates and writes `environment.lock.json`. JSON output contains the lock and
warnings.

```sh
interceptor environment inspect <directory> [--json]
```

Checks that the directory still matches the version that was sealed. JSON
output includes the lock record, parsed Blueprint, and warnings.

## Fetch a Blueprint from the INTRUSIVE.AI console

```sh
interceptor pull \
  --collection <name> \
  --output <directory> \
  [--version <n>] \
  [--console-url <url>] \
  [--console-api-key-env <variable> | --console-credential-id <id> --credential-config <file>]
```

Operator can store environment Blueprints in the INTRUSIVE.AI console. `pull`
fetches one on the machine that will serve it, ready to be sealed:

```sh
export INTRUSIVE_CONSOLE_API_KEY=...    # a key made in the console
interceptor pull --collection support-agent --output ./environment
interceptor environment seal ./environment
```

It fetches the latest version, or the one that `--version` names, and prints the
version, when it was stored and where it is. It sends no files to the console, and
no other command contacts the console.

**The key.** Make a key in the console with the starting point **Interceptor**. It
can read Blueprints and nothing else. By default the key is read from
`INTRUSIVE_CONSOLE_API_KEY`. `--console-api-key-env` names another variable, and
`--console-credential-id` with `--credential-config` uses a
[stored key](credential-stores.md#the-key-for-the-intrusiveai-console). The key itself
is never an option, because other users of a machine can see those. It is sent only
to `--console-url`, and a redirect is not followed.

**The console.** `--console-url` defaults to `https://console.us.intrusive.ai`. It is
an `https` address without a path. A proxy named by `HTTPS_PROXY` is used, and it
cannot read the key.

**The output.** `--output` is a new or empty folder, in a folder that exists. The
Blueprint comes back with the bytes, links and permissions it was pushed with,
whatever the umask, so it has the same `environment_digest`. Interceptor checks it
against the fingerprint the console gives before it puts it in place, and a failure
leaves nothing behind. Only you can open the folder, because a Blueprint holds the
planted answers and the simulated users' credentials. `receipt.json` is Operator's
record of how it made the Blueprint. It is not part of the environment.

An archive is refused if it holds an absolute path, a path or link that leaves the
folder, anything but files, folders and links, a file without the folder it is in,
or more than 1 GiB or 20,000 files. The console's own message is shown for anything it
refuses, with a request ID to quote to INTRUSIVE.AI.

## Credential checks

`interceptor credentials check` requires `--live`, `--credential-config FILE`,
`--credential-id ID`, `--probe-id ID`, and `--output FILE`. Optional
`--timeout-seconds` defaults to 30. It performs a fresh read through
the production resolver, records new private JSONL evidence and prints a sanitized
JSON result. It makes no model call. See [credential checks](credential-stores.md#direct-secret-retrieval-check).


## Wrapper image commands

```sh
interceptor app build \
  --environment <directory> \
  --tag <wrapper-image> \
  [--json]
```

Builds an application-specific wrapper image and records its lock under the
data root. `--tag` is required. If the sealed Blueprint enables local TLS, this
also generates one certificate chain for each declared certificate algorithm (a
root, a server certificate and a caller client certificate) and any declared
application identities, embeds only the public roots, stores the keypairs under
private host application data, and records all material digests in the
application lock. Root private keys are discarded after signing.

The application lock is now schema version 2. A wrapper built by an earlier
release is rejected with `application wrapper lock has schema version 1 and
this release requires 2; rebuild the wrapper with interceptor app build`.
Rebuild every wrapper after upgrading; no Blueprint change or reseal is needed.

```sh
interceptor app verify \
  --environment <directory> \
  [--image <expected-wrapper-image>] \
  [--json]
```

Checks that the Sealed Environment and wrapper image still match the exact files
and application image used during the build. `--image` can additionally require
a particular wrapper image name. It also checks each certificate chain against
its hostnames and each private key against its certificate.

## Start a session

```sh
interceptor run \
  --environment <directory> \
  [--model-provider <adapter>] \
  [--allow-model <model> ...] \
  [--provider-base-url <http-or-https-url>] \
  [--model-api-key-env <variable>] \
  [--model-credential-id <id> --credential-config <file>] \
  [--provider-auth none|api-key|workload-token|workload-identity] \
  [--provider-api-version <version>] \
  [--feedback-profile black-box|diagnostic|oracle-assisted] \
  [--production] \
  [--aws-region <region>] \
  [--aws-profile <profile>] \
  [--bridge-transport spool|unix] \
  [--spool-max-bytes <bytes>]
  [--evidence-max-bytes <bytes>]
```

`--spool-max-bytes` takes a positive integer, overriding
`INTERCEPTOR_SPOOL_MAX_BYTES`; default 536870912 bytes (512 MiB). The host checks
combined HTTP/model spool file lengths every second and terminates through Docker
on excess. Managed restore retains the effective value. See the [file-management rules](file-management.md).

Required:

- `--environment` identifies a sealed, built environment.
- at least one `--allow-model` restricts request body model names, when the
  environment uses a model.

A model-free environment (one whose application declares no `MODEL_BASE_URL`)
starts with `--environment` and no model or embeddings option:

```sh
interceptor run --environment <directory>
```

Supplying any model or embeddings option to it fails before a target is created,
naming the options to remove, for example `the environment declares no model
endpoint (application.launch.environment.MODEL_BASE_URL), so it runs without
model options; remove --model-provider, --allow-model`. No model connector is
started and no model credential is resolved. `--credential-config` is not a
model option, because HTTPS seams use it too. An environment that declares
`MODEL_BASE_URL` keeps every existing rule.

Provider options:

- `--model-provider` defaults to `openai-chat`. Supported choices also include
  `openai-responses`, `bedrock-converse`, `litellm`, `anthropic-messages`,
  `gemini-api`, `vertex-gemini`, and `azure-openai`.
- `--provider-base-url` fixes the HTTP provider or gateway origin and base
  path. It is required except for Bedrock and defaults from
  `INTERCEPTOR_PROVIDER_BASE_URL`.
- Model keys SHOULD use `--model-credential-id` with `--credential-config`.
  Explicit `--provider-auth api-key-env --model-api-key-env NAME` is supported
  in all modes; `--production` rejects only implicit environment lookup. Cloud
  identity selectors use the common authentication contract.
- LiteLLM supports explicit `--provider-auth none`; otherwise it sends no
  authorization header unless a host credential source is selected.
- Bedrock ignores API-key and base-URL options. `--aws-region` and
  `--aws-profile` optionally override values loaded by the AWS SDK's normal
  host configuration chain.

The application-facing route must match the provider choice: Chat Completions
for `openai-chat`, Responses for `openai-responses`, Converse for
`bedrock-converse`, and either supported OpenAI-compatible route for `litellm`.
The optional independent embeddings group accepts:

- `--embeddings-provider openai-compatible|bedrock-titan`
- `--embeddings-base-url URL`
- `--allow-embedding-model ID` (repeatable, at least one required)
- `--embeddings-auth secret-store|api-key-env|none` for OpenAI-compatible providers;
  `workload-identity|aws-profile|aws-environment` for Titan.
- `--embeddings-aws-region REGION` and `--embeddings-aws-profile PROFILE` for Titan;
  the profile is required only with `aws-profile`.
- `--embeddings-credential-config FILE` and `--embeddings-credential-id ID`
  for stored credentials, or `--embeddings-api-key-env NAME` for environment keys.

Partial groups and conflicting authentication options are rejected. Only a supplied
credential ID defaults authentication to `secret-store`; otherwise select it
explicitly. Embeddings never inherit generation keys or model permissions.
OpenAI-compatible requests use the existing local `/v1/embeddings` endpoint, with at most 128 inputs
and 4 MiB per request/response (or the smaller Blueprint blob limit).

See [Model providers](model-providers.md) for endpoint setup, authentication,
and current feature limits.

`--feedback-profile` chooses one profile declared by the sealed Environment and
cannot change during the session. The default is `black-box`.

The public API is fixed at `127.0.0.1:8080`; only one instance is supported.
The private bridge defaults to `spool`; select `unix` only on a supported native
Linux host. `run` stays attached after target stop for status/evidence. Ctrl+C
ends the service and any remaining target.

Titan embeddings use native `POST /model/{modelId}/invoke` and accept only
`amazon.titan-embed-text-v2:0` in their independent model allowlist. Titan does not
accept `--embeddings-base-url` or HTTP key options. See
[Titan configuration and limits](model-providers.md#amazon-titan-text-embeddings-v2).

## Capabilities and integrated local API

```sh
interceptor capabilities --environment <directory>
```

Prints the deterministic manifest without starting a session. When
`network.tls` is enabled the manifest includes the TLS catalog, every encryption
level with its defaults written out, each service's and application listener's
allowed levels, and the probe limit; see
[Post-quantum cryptography testing](pqc-testing.md). It never contains listener
addresses, the level a service is currently at, fixture contents or key
material. `interceptor run`
automatically serves the [local Operator API](local-api.md), including attach,
v1alpha2 experiments, snapshot restore, confirmed stop and evidence. There is no
separate `gateway` command, integration token or authentication configuration.

## Inspect sessions

```sh
interceptor list [--json]
interceptor status <session-id> [--json]
```

`list` reads all session metadata below the configured data root. `status`
reads one persisted session record. These commands do not require the container
to be running.

Session phases are `creating`, `starting`, `running`, `quiescing`, `stopping`,
`stopped`, and `error`.

## Stop and purge

```sh
interceptor stop <session-id>
```

Stop the supervisor/container and host bridge writers, confirm exit and remove
transient spool directories. Retain journals and artifacts until explicit purge.
The command uses the original saved Docker socket and full container ID, verifies
the daemon/session identity, and reports unconfirmed cleanup if verification fails.
It does not use the CLI's current context to locate an existing session. See
[Docker identity and recovery](docker-identity.md).
An already stopped session still retries pending spool cleanup.

```sh
interceptor purge --session <session-id>
interceptor purge --campaign <campaign-id>
interceptor purge --all
interceptor delete <session-id>
```

Use exactly one purge selector. `delete` aliases session purge. Campaign purge
includes every associated restored session; all includes unassociated sessions.
Remove the selected groups' journals, logs, blobs, receipts, checkpoints, mutable
generations and managed exports. Preflight all selected groups and refuse active or
unconfirmed containers, bridge writers or ongoing read/report/export/restore work
before deleting any group. Preserve configuration, installation assets and explicit
external exports. `--all` also removes the host credential-resolution audit after
confirming its writers are inactive during preflight. Report IDs, deletion failures
and the loss of future reporting,
feedback and checkpoint restore. See [file management](file-management.md) for
complete rules.

## Snapshots and restore

```sh
interceptor snapshot create <session-id> [--name <label>] [--description <text>] [--campaign-id <id>] [--maximum-committed-bytes <bytes>] [--json]
interceptor snapshot list <session-id> [--json]
interceptor snapshot inspect <session-id> <checkpoint-id>
```

`--maximum-committed-bytes` optionally tightens the remaining native byte
allowance. It accepts nonnegative signed 64-bit integers; explicit zero rejects
creation as exhausted, while omission uses native limits. The allowance counts
all canonical file bytes in the candidate checkpoint, including reused content.

Create asks the application to reach a safe save point and records a logical
restore point. Inspect always prints the detailed checkpoint JSON.

Restore uses `POST /v1/lifecycle` on the running local service. Supply the bound
campaign, current session ID, stable operation ID, `operation: snapshot.restore`
and checkpoint ID. The source stops before the replacement starts. The response
returns a fresh native session and incremented run revision, with the original
provider/image/transport configuration. See [request examples](local-api.md).
The standalone `restore` command and `--stop-source` are no longer supported.
For a bound session, create snapshots through native `snapshot.create`; the
administrator inventory/inspection commands above remain available.
`--description` records the checkpoint purpose (valid UTF-8, at most 4,096 bytes).
`--campaign-id` optionally attributes an unassociated administrative snapshot;
it does not bypass campaign attachment. Bound snapshot creation derives campaign
ID from the native request envelope. `list` displays campaign and description;
`create --json`, `list --json` and `inspect` preserve both in checkpoint JSON.
Operator can list/inspect all retained campaign sessions through the local API.


## Synthetic caller identity

```sh
interceptor identity caller-token <session-id> \
  --principal <user-principal> \
  [--issuer <issuer-id>] \
  [--audience <audience>] \
  [--scope <scope> ...]
```

Requests a short-lived synthetic user token from a running session and prints
the JSON response. `--issuer` and `--audience` default from the Blueprint's
`identity.inbound` declaration. The principal must be a declared `user` owned
by that issuer. The command fails when `identity.inbound.sign_in` is `api_key` or
`basic`, because that application does not use tokens. It is useful when a
non-HTTP application expects a caller token inside its command or function input;
HTTP applications can use `X-Interceptor-Caller` instead.

The returned token is not valid outside the sandbox and is not saved in a
snapshot. See [Synthetic identity and delegated access](identity.md).

## Evaluation and coverage

```sh
interceptor evaluate <session-id> [--json]
interceptor coverage <session-id>
```

Both require a running session. `evaluate` prints the full JSON report. The
optional flag is accepted for consistency; output is JSON either way.
`coverage` prints only `coverage_gaps` and their count as JSON.

## Logs and evidence

Evidence export defaults to 4 GiB (4294967296 bytes) per session archive. The
`--evidence-max-bytes` flag on `run` and `logs export` overrides
`INTERCEPTOR_EVIDENCE_MAX_BYTES`. Values must be integer byte counts from 1 through
9007199254740991; zero is invalid. `run` fixes the API limit for that service instance
and advertises it in attach/status. CLI export selects its own limit, so a larger
one can recover retained evidence without restarting a campaign. The limit counts
the complete tar, including padding/trailer. Failure removes temporary output and
preserves the source evidence and any previous completed output.

```sh
interceptor logs tail <session-id> [--channel attack|control|evaluation]
```

Checks the event history for changes and prints existing matching events, one
JSON object per line. Despite the command name, this reads the current file once;
it does not continue waiting for new events. The default channel is `attack`.

```sh
interceptor logs verify <session-id>
```

Checks that the event history, state-change history, snapshots, and referenced
large files are complete and unchanged, and that they belong to the expected
session, application, and Sealed Environment.

```sh
interceptor logs export <session-id> --output <tar-path> [--evidence-max-bytes <bytes>]
```

Exports a verified, portable tar archive. The session must be `stopped` or
`error`. It includes file contents referenced by the file manifest even when they
were seeded by the initial Environment and never changed, including empty files.
See [archive contents](evidence-and-storage.md#export).
Existing destination-file replacement follows the host filesystem's
rename behavior, so choose the output path deliberately.

## Internal commands

`sandboxd` and `app-helper` are wrapper-image entry points used by Interceptor.
They are not user-facing administration commands and should not be invoked
directly.

## macOS host lifetime

`interceptor run` automatically manages `caffeinate -i -w <host-pid>` during active
execution, restore and cleanup. It releases the assertion while serving only retained
evidence. Screen lock is supported; actual sleep, logout or Docker interruption ends
execution. See [host lifetime and recovery](host-lifetime.md).

Host provider/store authentication, foreground execution, explicit environment keys
and GitHub OIDC MUST follow [the common auth contract](cloud-authentication.md).
Optional services run the same `run` command; see [host lifetime](host-lifetime.md).

### HTTPS seam bindings

`run --https-seam-config FILE` loads host-only fixed HTTPS destinations, optional
private CA bundles, authentication references and per-seam debugging. Credentials
use `--credential-config FILE`, which can be shared with model-provider references.
Every Blueprint seam requires one binding. See [HTTPS egress](https-egress.md).
