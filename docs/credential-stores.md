# Host credential stores

Production model credentials can be resolved on the host without putting
plaintext secrets in an Environment Blueprint, CLI argument, container, or
application environment variable.

Supported built-in backends are AWS Secrets Manager, Azure Key Vault, Google
Cloud Secret Manager, HashiCorp Vault KV v2, and [1Password](ONEPASSWORD.md). AWS, Azure, and Google use
their official Go clients and ambient instance/workload identity. Vault uses
the official client with a protected Vault Agent/Proxy token sink. The resolver
has read-only behavior and cannot list, create, change, rotate, or delete
secrets.

Create a permission-restricted host YAML file containing profiles and stable
credential references:

```yaml
profiles:
  - api_version: interceptor.dev/secret-store-profile/v1alpha1
    kind: SecretStoreProfile
    id: production-gcp
    backend_kind: gcp-secret-manager
    allowed_locator_prefixes:
      - gcp://projects/security-simulation-prod/secrets/interceptor-
    timeout_seconds: 10
    max_value_bytes: 65536
    max_cache_ttl_seconds: 300
credentials:
  - api_version: interceptor.dev/host-credential-ref/v1alpha1
    kind: HostCredentialRef
    credential_id: target-openai-key
    store_profile_id: production-gcp
    locator:
      backend_kind: gcp-secret-manager
      project: security-simulation-prod
      secret_name: interceptor-openai
      version: latest
    value:
      format: json-string-field
      field: api_key
    cache_ttl_seconds: 300
```

Use the stable binding:

```sh
interceptor run \
  --environment ./environment \
  --production \
  --model-provider openai-chat \
  --provider-base-url https://api.openai.com/v1 \
  --model-credential-id target-openai-key \
  --credential-config /etc/interceptor/credentials.yaml \
  --allow-model approved-model
```

Operator integration uses the same-host unauthenticated localhost API; it has
no integration token. This credential resolver applies to model providers and declared
[HTTPS seams](https-egress.md). Seams resolve Basic/header credentials on the host;
SDK placeholders in the container remain synthetic.

Backend locator fields are strict:

| Backend | Locator fields | Bootstrap |
| --- | --- | --- |
| `aws-secrets-manager` | `region`, `secret_id`, optional `version_id` or `version_stage` | AWS SDK instance/task/workload role chain |
| `azure-key-vault` | `vault_url`, `secret_name`, optional `version` | workload identity, then managed identity; no interactive credential |
| `gcp-secret-manager` | `project`, `secret_name`, `version` | application-default workload identity; CRC32C is verified |
| `hashicorp-vault` | `mount`, `path`, optional numeric `version` | fixed HTTPS origin and protected Agent/Proxy token file from the profile |
| `onepassword` | `secret_reference`: `op://vault/item/[section/]field` | Explicit `onepassword-desktop` with `onepassword_account`, or `onepassword-service-account` with host `OP_SERVICE_ACCOUNT_TOKEN`; see [setup](ONEPASSWORD.md). |

Profiles constrain exact regions/origins and locator prefixes, request timeout,
value size, and cache TTL. Values may be a bounded UTF-8 string or one named
top-level JSON string field. Vault requires an explicit JSON field. Binary
values, NUL, templates, commands, recursive references, and caller-selected
locators are rejected. Errors are centrally redacted.

Each resolution appends a permission-restricted host audit record under
`$INTERCEPTOR_DATA_DIR/audit/credential-resolutions.jsonl` (or the default data
root). It contains only credential/profile IDs, opaque backend version,
timestamp, and outcome. Locators, values, bootstrap authentication, and value
digests are never recorded. Failure to persist this audit record fails the
dependent launch. Session/campaign purge preserves this installation-wide audit;
`interceptor purge --all` removes it after confirming its writers are inactive.
Credential configuration and secret-store contents are preserved. See the accepted
[file-management requirements](file-management.md) for purge details.

`--provider-auth api-key-env --model-api-key-env NAME` explicitly selects a host
environment key in either production or development. The implicit compatibility
path remains disabled with `--production`. Bedrock, Vertex Gemini, and Azure OpenAI can instead
use direct workload identity; use `--provider-auth workload-identity` for
Vertex or Azure. No secret-store profile or resolution event is included in a
CapabilityManifest or EvidenceBundle.


## The key for the INTRUSIVE.AI console

The same file can hold the key that [`interceptor pull`](cli-reference.md#fetch-a-blueprint-from-the-intrusiveai-console)
uses to fetch a Blueprint from the console. Add a credential for it, such as one with
`credential_id: console-key`, and name it:

```sh
interceptor pull \
  --collection support-agent \
  --output ./environment \
  --console-credential-id console-key \
  --credential-config /etc/interceptor/credentials.yaml
```

This is a key made in the console, usually not the one a model provider uses.

## Direct secret-retrieval check

Use a fresh product process to check the configured store without making a model
call or launching a sandbox:

```sh
interceptor credentials check --live \
  --credential-config /private/credentials.json --credential-id target-openai-key \
  --probe-id secret-read-01 --output /private/new-evidence.jsonl \
  --timeout-seconds 30
```

The command uses the same production resolver and private resolution audit as normal
model access. It durably records intent before resolution and a structured result
afterward. Every invocation has a fresh resolver; existing evidence files are rejected.
JSON stdout and evidence contain only the probe/credential IDs, timestamps, outcome
and a fresh-resolution flag, never values, hashes, locators or remote error details.
Failures return nonzero. A generic resolution failure does not prove permission
denial, and successful retrieval does not establish model access or the exact AWS
identity mechanism. A separate model request is required to test model access.
The deadline is 1–600 seconds; `--live` is mandatory. Use nonproduction resources
and resource-scoped authentication as in ordinary product execution.


## Aligned host identities

The [common authentication contract](cloud-authentication.md) defines the supported
selectors and required permissions. Store profiles accept `authentication`, AWS
profiles additionally accept `aws_profile`, and Vault supports `vault_proxy` or a
private `vault_token_file` refreshed on uncached reads. Both Operator and Interceptor
credential schema namespaces are accepted, so a single private configuration can
be shared. Select `azure-cli` for `azure/login` OIDC, `aws-environment` for the AWS
OIDC action's exported session, and `workload-identity`/`google-adc` for Google's
external-account credentials file. A model API key never substitutes for store login.
