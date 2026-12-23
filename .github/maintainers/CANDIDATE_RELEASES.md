# Release management

These instructions are for Interceptor Sandbox maintainers publishing and
promoting releases. They are not part of installing or running Interceptor.

Store local qualification reports and testing logs in
`../maintainers/interceptor_sandbox/`, outside this source repository and its
public documentation. Keep reusable qualification tools and tests in this repo.

## Candidate releases and promotion

Push to `candidate-v1.2.3`, including by merging another branch into it, to run
the repository tests and reproducibly build Linux and macOS archives for AMD64
and ARM64. A successful run publishes or replaces the GitHub **Pre-release**
named **Interceptor Sandbox 1.2.3** at tag `v1.2.3`. It then publishes that
candidate's `rc` catalog entry directly to the releases bucket using this
repository's local publisher, and waits for public-delivery verification to pass.
No workflow, checkout, site build, or deployment in the private releases repository
is involved.

Wait for the candidate workflow to finish and complete QA against those exact
downloaded artifacts. Prepare and review `release-notes/v1.2.3.md` using the
[release-notes procedure](RELEASE_NOTES.md), and include it in the candidate
before its final build. Then open a pull request from
`candidate-v1.2.3` to `main`. Bring `main` into the candidate first so that the
merge does not change its file tree. Merging the same-repository pull request
promotes the existing GitHub release without rebuilding or moving its tag. It
also republishes the same artifact identities with the catalog label `release`,
which makes the version eligible for the public website listing. The reviewed
candidate merge is Interceptor's production-promotion gate: reviewers must confirm
QA of the current candidate, not merely passing build checks. Any candidate
rebuild requires qualification of the replacement bytes before promotion.

Candidates may omit notes. Stable promotion requires the nonempty UTF-8 notes
file at the exact candidate source revision. The candidate-to-main PR checks
the file before merge; promotion checks it again and displays its reviewed text
in the GitHub release, with the existing provenance record in a hidden footer.
The tagged catalog job snapshots those same bytes before AWS authentication and
passes them to the local publisher. Public notes and their SHA-256 are generated
by that publisher; never construct the notes URL by hand. Final notes cannot be
replaced, and retries must reuse the same file. Changes to release automation
alone need not appear in user-facing notes.

The executable version is `1.2.3`; pre-release is a GitHub release status rather
than a version suffix. The tag remains on the candidate source commit. Merge,
squash, and rebase merges are supported when their resulting tree is identical
to that commit. Direct pushes to `main` verify code but never promote a release.

## Interceptor integration contract

The Interceptor-owned API contract version is independent of the product release
version. `internal/integrationcontract/contract.json` is the
self-contained OpenAPI 3.1 document. Its `info.version` is the
single source for the Operator-facing API agreement's version, the local API's
`POST /v1/contract-version`, and CLI reporting. Update the document and version
together whenever supported integration capabilities, interfaces or guarantees
change, including optional additions. Retain the version for changes that leave
the agreement unchanged, such as documentation corrections. Update the independent
version and hash pins in the repository-local consumer fixture deliberately when
the contract changes. Validate OpenAPI structure, internal references, Go wire
field coverage and representative requests/responses before qualification.
Operator's implementation and release workflow are maintained separately.

Operator's Interceptor compatibility pins are the contract version and complete
document SHA-256. Do not
require it to pin Interceptor's source commit or the commit that introduced or
published the contract. Publishing another Interceptor release with the same
contract version and exact document bytes does not require an Operator update or
release. Contract edits, even formatting-only changes, require a reviewed hash-pin
update in the consumer before it can execute. Never derive the expected pin from
the service being checked. The source
revisions and artifact checksums retained below establish Interceptor's build
provenance and integrity; they are not additional Operator compatibility pins.

Only Operator-facing API endpoints, operations, inputs, outputs, errors and
guarantees belong in this document. Administrative CLI commands, target-specific
capability values and general Interceptor feature inventories do not. See
[contract scope](../../internal/integrationcontract/README.md).

Contract `0.2.0` introduced `interceptor_contract_sha256` to the identity API. The hash
covers the complete embedded UTF-8 document, including formatting and the final
newline, and matches the exact `contract --json` output. It is distinct from
archive/executable checksums. Documentation-only edits change the document hash
without necessarily changing the API version; both version and hash must match
the consumer's pins before campaign execution. Catalog fields and publication
mechanisms remain unchanged.

Contract `0.3.0` includes the structured evidence archive members Operator parses
and verifies, including file-manifest schema 2 and logical ownership in filesystem
journal operations. Treat changes to these records and their native hash encoding
as API agreement changes even when the HTTP route is unchanged. Qualification
checks downloaded archive contents and native hashes as well as transfer integrity.
Operator must support the declared formats in its independent verifier before
adopting the new version/hash pins; updating the pins alone is insufficient.

Contract `0.4.0` adds selectable attacker-response and identity-state endpoint
metadata. Validate native discovery-to-injection tests and rebuild wrappers so
stored manifest digests include the new definitions. Operator must separately
support `http-route-set` and `state-collection` before updating its pins.

The build reads `info.version` from and embeds that OpenAPI contract, and records `interceptor_contract_version` in
`release.json`. CI runs `contract --json`, `version --json` and plain `version`
from every actual archived Linux/macOS CLI on a compatible native runner. Linux
runners also execute the macOS archives' Linux companions. These checks use an
empty executable search path and no Docker or target. Each report records the
archive checksum, executable checksum, source revision and observed version.
Publication requires all six reports to agree with the archived metadata; the
reports are retained in `candidate.json`. The existing packaged runtime tests
also check the contract over HTTP and compare its document hash with the installed
CLI's full export before attaching and exercising a campaign. The smoke consumer
validates its JSON exchanges against the OpenAPI schemas, including each native
operation's specific response. No runtime schema download is required.

Catalog entries contain `interceptor_contract_version` and omit
`contract_package_version`. Promotion preserves the qualified archive bytes and
contract version; changing a candidate contract requires changed artifacts and
qualification again. The publisher verifies the release record against the
checksummed candidate evidence before catalog generation or promotion. Never
infer a contract version from a product version or an unrelated installation.
After authorized publication, inspect the public catalog; after promotion, reload
the releases page and check **Interceptor / Operator contract: 0.1.0** (or the
version actually released). No site deployment is needed.

The local publisher is a complete reviewed export pinned by
`tools/release-publisher/publisher-source.json`. Upgrade it using a new reviewed
export from the releases maintainers, replace the entire source set (including
removed files), retain provenance, and run `make test-release-publisher`. Never
patch individual vendored files, fetch private publisher code at runtime, or move
an immutable old tag to retrofit a publisher. New publishing tags must contain
the updated publisher. Interceptor publication does not wait for another
repository's validation jobs; shared synthetic publisher tests remain local.

For a local native archive check, use:

```sh
python3 scripts/verify_release_contract.py --archive /path/to/archive.tar.gz \
  --version <product-version> --source <source-commit> \
  --output ../maintainers/interceptor_sandbox/contract-check.json
```

Use `--companion` only on the corresponding native Linux runner to verify a
macOS archive's companion. Local results do not replace the CI matrix or QA
against the published candidate. Campaign compatibility uses the HTTP API, not
these CLI inspection commands.

## GitHub release contents

The managed release contains these immutable release files (v0.1.2 shown):

- `interceptor_sandbox-v0.1.2-linux_amd64.tar.gz`
- `interceptor_sandbox-v0.1.2-linux_amd64-SHA256SUMS`
- `interceptor_sandbox-v0.1.2-linux_arm64.tar.gz`
- `interceptor_sandbox-v0.1.2-linux_arm64-SHA256SUMS`
- `interceptor_sandbox-v0.1.2-darwin_amd64.tar.gz`
- `interceptor_sandbox-v0.1.2-darwin_amd64-SHA256SUMS`
- `interceptor_sandbox-v0.1.2-darwin_arm64.tar.gz`
- `interceptor_sandbox-v0.1.2-darwin_arm64-SHA256SUMS`
- `candidate.json`

Each platform archive has one top-level directory, `interceptor_sandbox/`,
containing `interceptor`, `release.json`, and `LICENSE`. Filenames include the
version as `interceptor_sandbox-v<version>-<os>_<architecture>.tar.gz`; the archive
root has no version suffix. The GitHub release tag and `release.json` must agree
with the filename. Extract different platforms/versions into separate parent directories.
Each matching `-SHA256SUMS` file contains exactly one SHA-256 entry for its archive.
The build produces both files; reproducibility checks compare both, and CI retains
and verifies both before publication. Run `sha256sum -c <checksum-file>` on Linux
or `shasum -a 256 -c <checksum-file>` on macOS from the download directory.
macOS archives additionally contain `interceptor-linux`, built for the same CPU
from the same source revision and release version. `release.json` covers its
filename, Linux platform and SHA-256 as `linux_companion`. Do not split this layout
when distributing or installing macOS releases. Reproducibility comparisons and
whole-archive asset digests include both executables. CI downloads its own archives,
checks the complete inventory/digests, compares each companion to the matching
Linux release executable, and runs native Linux wrapper qualification before
candidate publication. Promotion retains those exact complete archives and checksum files.
`candidate.json` binds the archives to their source commit. Promotion verifies
the exact asset names and GitHub-reported SHA-256 digests.

Versioned filenames and per-platform checksum files apply starting with v0.1.2.
The v0.1.1 release retains unversioned `interceptor_sandbox-<os>_<arch>.tar.gz`
names and the `interceptor_sandbox/` root. The v0.1.0 release retains its original
`<os>-<arch>.tar.gz` assets and flat archive layout. Both older releases retain
their aggregate `SHA256SUMS`. Do not rename, repack, or replace those published files.
New candidates use the new inventory; checksums, catalog URLs, and promotion
checks use the same versioned filenames.

`release-index-entry.json` is mutable publication metadata outside that immutable
set. The workflow derives it from the actual four GitHub archive assets, including
their direct download URLs and digests. Candidate entries use `tags: ["rc"]`;
stable entries retain the exact artifact identities and use `tags: ["release"]`.

## One-time repository setup

Complete these steps with administrator access to
[`intrusiveai/interceptor_sandbox`](https://github.com/intrusiveai/interceptor_sandbox).
All repository settings below belong to this repository unless stated otherwise.
The releases service must already be deployed. Step 5 configures its existing
role and environment; step 6 configures the required GitHub identity format.

### 1. Make the release workflows available on GitHub

1. Merge or push the release-workflow commits to the GitHub default branch,
   `main`.
2. In GitHub's **Code** tab, select `main` and confirm that
   `.github/workflows/verify-release.yml`,
   `.github/workflows/publish-catalog.yml`, `scripts/publish_release.py`, and the
   complete `tools/release-publisher` directory exist.
3. Create candidate branches from a commit containing those files. The catalog
   workflow and local publisher must exist on both the default branch and the
   candidate's eventual `v*` tag for GitHub to dispatch it.

### 2. Allow the workflow's actions

1. Open **Settings → Actions → General** and ensure Actions is enabled.
2. If the repository or organization restricts allowed actions, allow the pinned
   `actions/checkout`, `actions/setup-go`, and `actions/upload-artifact` actions
   (or enable **Allow actions created by GitHub**). Also allow
   `aws-actions/configure-aws-credentials@e1253824e5c10ff9df46874f81ed3ec929e19cfd`.
   Use the exact pins in both workflow files if your policy permits individual
   SHAs rather than GitHub-owned actions generally. Remove the obsolete
   `intrusiveai-engineering/releases/.github/workflows/publish-catalog.yml` exception;
   this repository no longer calls it or needs access to that private repository.
3. Save any changes. If an organization policy locks these settings, have the
   organization owner update the allowlist.

GitHub creates `GITHUB_TOKEN` for each job automatically. **Do not create a secret
named `GITHUB_TOKEN`.** The checked-in workflows request Contents and Actions
write access only for the publishing jobs; the repository's default workflow
permission can remain read-only. The catalog job requests Contents and Pull
requests read access plus `id-token: write` for temporary AWS credentials.

### 3. Decide whether to add `RELEASE_TOKEN`

Start with the automatic `GITHUB_TOKEN` if candidate workflow files are already
on `main` and your tag rules permit it. No token creation is needed in that case.
Add `RELEASE_TOKEN` if a candidate will include workflow changes not yet on
`main`, GitHub rejects its tag write for missing workflow permission, or the tag
rules in step 4 require a permitted maintainer identity.

To add the optional token:

1. In your personal GitHub account, open **Settings → Developer settings →
   Personal access tokens → Fine-grained tokens → Generate new token**.
2. Name it `interceptor-release`, choose an expiration, and select **intrusiveai**
   as the resource owner. Under **Repository access**, choose **Only select
   repositories**, then select **interceptor_sandbox**.
3. Under **Repository permissions**, grant **Contents: Read and write**,
   **Workflows: Read and write**, and **Pull requests: Read-only**. Leave other
   permissions at their defaults. The token owner must have write access to the
   repository and any required tag-rule bypass.
4. Generate and copy the token. If organization approval is required, have an
   organization owner approve it before using it.
5. Return to the repository's **Settings → Secrets and variables → Actions →
   Secrets → New repository secret**. Name the secret exactly `RELEASE_TOKEN`,
   paste the token as its value, and click **Add secret**. Use a repository
   secret, since the GitHub release jobs do not run inside an environment.
6. Renew the token and update this secret before it expires. The workflow selects
   it automatically when present; no YAML edit is needed. Catalog dispatch still
   uses the automatic `GITHUB_TOKEN`, so this optional token needs no Actions
   permission.

See GitHub's [token creation instructions](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-fine-grained-personal-access-token).

### 4. Permit rolling candidate tags and release assets

1. Open **Settings → General → Releases**. Leave **Enable release immutability**
   unchecked; disable it if enabled. If enforced by the organization, ask the
   organization owner to exempt this repository before publishing candidates.
   Rolling candidates replace assets and move their `v*` tag on each update.
2. Open **Settings → Rules → Rulesets** and inspect the rules targeting `v*` tags.
   The publishing identity must be allowed to create and update these tags,
   including moving an existing tag to the next candidate commit.
3. If those rules restrict creation, updates, or force pushes, configure their
   **Bypass list** for the publishing identity. For a personal `RELEASE_TOKEN`,
   add an authorized maintainer team or role containing its owner and select
   **Always allow**. Token permissions alone do not bypass a ruleset. Keep the
   restrictions for other users; do not assume the automatic token can bypass them.
4. Review branch rules for `main` and `candidate-v*` so that only trusted
   maintainers can approve release-workflow changes or push candidate code.
   Preserve direct candidate pushes if you intend to use that supported path.

GitHub describes these controls in [ruleset setup](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository).

### 5. Create the `production` environment and add service values

1. Ask the releases-service administrator to confirm that the existing Interceptor
   role's trust policy has been migrated to the product-local workflow and custom
   subject described in step 6. It must accept only this repository's numeric
   identity, the `production` environment, `v*` tags, the exact
   `.github/workflows/publish-catalog.yml` reference, and audience
   `sts.amazonaws.com`. Keep its existing role ARN. The release-notes rollout must
   also grant this role create-only access to its own
   `docs/release-notes/interceptor_sandbox/*` prefix. The releases maintainers
   deploy that IAM/bucket-policy and site update once; routine publication needs
   no infrastructure or site deployment.
   This is a one-time IAM migration, not a routine release or site deployment.
   Obtain the deployed service values from that administrator.
   If you administer its initialized production Terraform checkout, run these
   read-only commands from the `intrusiveai-engineering/releases` checkout:

   ```sh
   terraform -chdir=infra/service output -raw content_bucket_name
   terraform -chdir=infra/service output -raw cloudfront_distribution_id
   terraform -chdir=infra/service output -json catalog_publisher_role_arns
   ```

   Take the role ARN from the map's `interceptor_sandbox` entry. Read the bucket
   region from the deployed production configuration's `aws_region` value. If the
   role is missing or still trusts a centralized reusable workflow, the service
   administrator must complete the product-local publisher migration first.
   Do not substitute Operator's or Attack Harness's role.
2. In **interceptor_sandbox → Settings → Environments**, open `production`, or
   click **New environment**, enter exactly `production`, and click
   **Configure environment**.
3. Under **Deployment branches and tags**, choose **Selected branches and tags**.
   Click **Add deployment branch or tag rule**, select **Tag**, enter `v*`, and
   add the rule. This is a tag rule, not a `candidate-v*` branch rule. Remove any
   branch rules (including `main`) or other tag patterns from this environment
   after checking for other consumers; it should permit only protected `v*` tags.
4. Retain existing required reviewers. If your release policy requires approval,
   add its maintainers under **Required reviewers** and save. An eligible reviewer
   must approve each waiting catalog run within its 30-minute publication timeout.
5. Under **Environment variables**, click **Add variable** for each row below,
   enter the exact name and deployed value, and save it. These are variables,
   not secrets.

   | Variable | Value to enter |
   | --- | --- |
   | `AWS_REGION` | `us-west-2` |
   | `CONTENT_BUCKET` | `intrusiveai-releases` |
   | `CLOUDFRONT_DISTRIBUTION_ID` | `E1ET1MODBEJLY6` |
   | `CATALOG_PUBLISHER_ROLE_ARN` | `arn:aws:iam::389547485478:role/releases-interceptor_sandbox-catalog-publisher` |

   These are the reviewed production values; confirm them against the deployed
   service before saving. Do not add a record-publisher role or AWS access keys.

Only the local catalog job obtains temporary AWS credentials through GitHub
OIDC. The environment belongs to
`intrusiveai/interceptor_sandbox`, not `intrusiveai-engineering/releases`.
See GitHub's [environment setup instructions](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).

### 6. Set the repository's custom OIDC subject

OIDC lets GitHub obtain temporary AWS credentials. AWS checks a subject string
identifying the repository, environment, tag, and workflow file. The default
GitHub subject does not satisfy the new trust policy.

1. Inventory workflows requesting `id-token: write` and coordinate any other
   cloud roles before changing the subject. In this checkout, run:

   ```sh
   rg -n 'id-token:|environment:' .github/workflows
   ```

   This setting affects **every OIDC job in this repository**, not just releases.
   Include GitHub-managed Dependabot and Dependency Graph jobs in that review;
   they do not declare an environment. Use `context`, which expands to
   `environment:production` for the publisher and the applicable ref/event context
   for jobs without an environment. Requiring the `environment` claim directly
   prevents those managed jobs from starting.
2. Sign in to `gh` with repository administrator access. Run this read-only
   command and retain its output with your configuration change record:

   ```sh
   gh api repos/intrusiveai/interceptor_sandbox/actions/oidc/customization/sub
   ```

3. After the administrator confirms the IAM migration in step 5, run the
   following with `gh` and `jq` installed. Preserve the current immutable-subject
   setting; changing that format is a separate AWS trust migration.

   ```sh
   set -o pipefail
   gh api repos/intrusiveai/interceptor_sandbox/actions/oidc/customization/sub |
     jq '{use_default:false,
          include_claim_keys:["repository_id","repository_owner_id","context","ref","workflow_ref"]}
         + (if has("use_immutable_subject") then
              {use_immutable_subject:.use_immutable_subject} else {} end)' |
     gh api --method PUT \
       repos/intrusiveai/interceptor_sandbox/actions/oidc/customization/sub --input -
   ```

   Keep the exact key order. Use `workflow_ref`, not `job_workflow_ref`: the
   publisher is an ordinary job, not a reusable workflow.
4. Repeat the GET command from step 2 and confirm `use_default` is `false` and
   the five keys appear in the specified order, with the immutable-subject
   setting unchanged. For tag `v0.0.1`, the custom claims must still include:

   ```text
   repository_id:1384022338:repository_owner_id:296295422:environment:production:ref:refs/tags/v0.0.1:workflow_ref:intrusiveai/interceptor_sandbox/.github/workflows/publish-catalog.yml@refs/tags/v0.0.1
   ```

   Compare the complete subject, including any immutable repository prefix
   reported by GitHub, with the deployed AWS trust policy. Retain its repository,
   production environment, release-tag, workflow-path, and audience restrictions.
   Validate role assumption without catalog publication before relying on the
   next release. Confirm a fresh dependency job executes its steps. GitHub-managed
   runs may reject `gh run rerun` with `This workflow run cannot be retried`.
   For security updates, open **Security and quality → Dependabot**, select the
   affected alert, and use **Try again** or **Create Dependabot security update**
   if offered. If neither is available, validation remains pending until GitHub
   starts a fresh job; do not report the configuration change as a passing run.
   For version updates, use **Insights → Dependency graph → Dependabot → Recent update jobs →
   Check for updates**. These controls start new jobs; the old failed runs remain
   in history. See GitHub's [Dependabot retry instructions](https://docs.github.com/en/enterprise-cloud%40latest/code-security/how-tos/secure-your-supply-chain/manage-your-dependency-security/re-run-dependabot-jobs).

The subject binds the workflow file and ref, not its contents. Protect release
tags and review publisher/workflow changes before approving production jobs.
See GitHub's [repository OIDC configuration API](https://docs.github.com/en/rest/actions/oidc#set-the-customization-template-for-an-oidc-subject-claim-for-a-repository).

### 7. Confirm setup with the first candidate

1. Push the intended `candidate-v<version>` branch and open **Actions →
   verify-release-candidates**. Wait for verification and builds to finish and
   for the publish job to dispatch the catalog run.
2. Open the resulting **publish Interceptor release catalog** run. If it is
   waiting for environment approval, use **Review deployments**, select
   `production`, and approve it after reviewing the candidate.
3. Confirm both runs finish successfully. Under **Releases**, verify that
   `v<version>` is marked **Pre-release** and includes all four platform archives
   and `release-index-entry.json`.
4. Open the [public Interceptor catalog](https://releases.intrusive.ai/docs/releases/interceptor_sandbox.json)
   and confirm the version has `tags: ["rc"]` with the same archive URLs and
   digests. It should remain hidden from the stable download listing. A dispatch
   acknowledgement alone does not confirm successful setup.
5. Complete QA of the candidate, record the evidence on its reviewed pull
   request, then merge it into `main`. Approve the stable catalog job if prompted.
   Confirm the GitHub release is no longer a pre-release, its archives and tag
   are unchanged, and its catalog entry now has `tags: ["release"]`. Reload the
   [downloads website](https://releases.intrusive.ai/): the stable version should
   appear without a site build or deployment. Confirm prior catalog history is
   retained. A repeat publication of the same stable entry must be idempotent.

For an existing rolling candidate such as `candidate-v0.0.1`, first bring the
updated `main` into the candidate and let its normal candidate build publish the
new commit. Rerunning an old run executes the old workflow code. Do not manually
move an immutable or stable tag to install the publisher. The updated workflow
and bundle must be in the tagged source before a catalog retry can use them.

## Catalog publication and recovery

The parent release workflow uploads `release-index-entry.json`, dispatches
`.github/workflows/publish-catalog.yml` at the published `v*` tag, correlates the
resulting run, and waits for success. This dispatch stays in **this repository**;
it runs at the release tag to satisfy the AWS trust policy. The tagged job
independently rechecks the source, release state, artifact inventory, URLs, and
digests, and snapshots reviewed stable notes from the tagged candidate source.
It runs `catalog prepare --notes FILE` for stable entries (without `--notes` for
candidates) before acquiring AWS credentials, then passes the same file as the
third argument to `scripts/publish-catalog.sh`. A dispatch
acknowledgement, skipped run, failed run, or timeout does not count as publication.

The public `/docs/releases/interceptor_sandbox.json` catalog retains candidates
and history. Candidates are readable but hidden from the website; only the first
two entries labeled exactly `release` are displayed. The publisher merges one
entry and refuses to demote or replace the artifacts of a final version. Never
upload a locally reconstructed full catalog. The publisher uses conditional S3
writes with bounded retries so a concurrent publication does not overwrite
another writer's changes. It uploads notes first with `If-None-Match: *`, verifies
their stored and public bytes and headers, then writes the catalog. It invalidates
only the notes and catalog paths. Existing historical entries without notes remain
valid; new stable publications require notes. A failed notes upload/public readback
does not publish the catalog entry. An unreferenced notes object may remain after a
later failure; retry with identical inputs.

If GitHub publication succeeds but catalog publication fails, inspect the linked
catalog run and correct that failure without rebuilding stable artifacts. Rerun
the failed parent job, or retry from a reviewed checkout with:

```sh
GITHUB_REPOSITORY=intrusiveai/interceptor_sandbox \
  python3 scripts/publish_release.py catalog-sync \
  --tag v1.2.3 --source FULL_CANDIDATE_COMMIT_SHA
```

The command needs an authenticated GitHub token with Contents and Actions write.
Use the tagged candidate commit, not the `main` merge commit. A stable retry
revalidates the recorded promotion pull request and cannot revert the catalog to
`rc`. Publication waits up to 30 minutes, including environment approval; a known
run is cancelled on timeout. Confirm timed-out runs have stopped before retrying.
For stable releases with notes, verify the catalog's `release_notes.sha256` and
follow its URL to compare the delivered bytes with the reviewed file. The GitHub
`release-index-entry.json` asset remains the artifact-derived input; the local
publisher adds `release_notes` to the public catalog, not to that input asset.
Do not retry an old stable tag with new publisher code or move its tag to retrofit
notes; historical releases continue to use their tagged publication code.

## Failure behavior and local verification

- Failed tests or builds do not publish a candidate.
- An old run cannot replace a newer candidate branch head.
- Interrupted asset replacement leaves a draft; rerun the candidate workflow.
- Missing or changed assets, a changed tag, the wrong candidate head, or a
  different merge tree blocks promotion.
- A stable version cannot be replaced by a later candidate push; use a new version.
- Closed but unmerged pull requests, fork pull requests, ordinary `main` pushes,
  and direct local merges pushed to `main` do not promote.

Run `make test` locally to exercise rolling release replacement, failure recovery,
catalog derivation, candidate-to-stable metadata continuity, and promotion against
a simulated GitHub service. It also runs the local publisher's race tests, vet,
and publication tests using simulated S3 and local HTTP delivery. The integration
test carries Interceptor's generated four-platform entry through candidate
replacement, promotion, and retry with that actual publisher. Local tests do not
publish or configure GitHub, AWS, the releases service, or the public website.

## Post-quantum cryptography qualification

`scripts/qualify_pqc.py` runs the targets in `examples/pqc-reference` against an
extracted release CLI or a development build; CI runs it against the packaged
Linux archives. It takes `--cli`, `--client` (the built
`examples/local-api-smoke`), a new `--output` directory, and optionally
`--target` and `--transport`. Use the default spool transport with Docker
Desktop.

## Nonpublishing release-archive qualification

Use a working branch whose name does **not** start with `candidate-v`. Push only
that working branch, then dispatch `verify-release.yml` with `--ref <working-branch>`.
The workflow must already exist on `main`, but the run uses the selected branch's
workflow and source. Such a dispatch selects verification mode; publication is
also explicitly restricted to candidate branch pushes/dispatches. Do not dispatch
on a candidate branch for a nonpublishing test. A PR into the candidate can also
run verification without publication.

Download `release-candidate-3` from that run for macOS ARM64 (`-2` for AMD64).
Keep the downloaded archive and its matching checksum file together. Inspect its
version, source, and checksum using `scripts/publish_release.py verify-archive`.
On a native macOS host with matching Docker architecture and a local Linux image
containing `/bin/cat`, run:

```sh
go build -o /tmp/interceptor-release-smoke ./examples/local-api-smoke
python3 scripts/qualify_release.py --archive /absolute/path/interceptor_sandbox-v0.1.2-darwin_arm64.tar.gz \
  --version 0.1.2 --source <workflow-head-sha> \
  --image busybox:1.37.0 --client /tmp/interceptor-release-smoke \
  --output /tmp/interceptor-release-qualification
```

Pull the test image beforehand if necessary. Go is used only to prepare the
existing qualification client, not by the extracted release. The output directory must not exist.
The script uses the documented command interface, extracts into a fresh temporary
directory outside the checkout, runs with only Docker on the CLI's `PATH`, builds
and verifies a wrapper, invokes the target, checks evidence, and compares the
actual in-container binary with the packaged executable. It cleans up its isolated
sessions and uniquely named Docker resources and retains result/evidence files.
It does not publish a release. Retain the CI run URL, archive SHA-256, result and
evidence; distinguish native macOS testing from the Linux CI qualification.

For the public CA permission regression, use a local Python image (for example
`python:3.12-slim`) and run the same qualification command twice with
`--public-ca-umask 022` and `--public-ca-umask 077`, each with a separate output
under `../maintainers/interceptor_sandbox/`. Run as a non-root host user. This
builds a TLS-enabled wrapper with the selected umask applied only to the build
subprocess, then verifies supervisor identity, mounted environment access,
public CA modes, private host TLS modes, target execution, and evidence.
The release workflow runs both cases against downloaded archives.

## Updating the local publisher

`tools/release-publisher` is the complete catalog-and-notes export from reviewed
releases commit `bc76ac0e749a04b0ed15c13f3904f6f0a2b73e7c`.
`publisher-source.json` records the source revision and each file's SHA-256.
The private module name is only a local Go import namespace; publication runs
with `GOWORK=off`, `GOPROXY=off`, and `GOTOOLCHAIN=local` and fetches no private code.
The export includes its upstream reference documentation and workflow example;
this file remains the repository-specific maintainer guide. Neither is included
in the standard public documentation or release archives.

1. Obtain a complete catalog-and-notes export for `interceptor_sandbox` from an
   authorized releases maintainer at an explicitly reviewed commit. The
   maintainer runs `scripts/export-publisher.py --revision <full-commit-sha>
   --product interceptor_sandbox --output <new-directory>` in that checkout.
   Never use a `--working-tree` export for a product release.
2. Review the full diff, including removed files, and replace the old bundle
   with the complete new export and its provenance manifest. Do not edit vendor
   files in place or install only the shell script. Adapt the workflow example
   while retaining Interceptor's actual-release and promotion checks.
3. Run `make test`. Go 1.27.3, Bash, jq, curl, and Python 3 are required locally;
   publication additionally needs AWS CLI v2 with conditional `put-object`.
4. Review and commit the bundle, workflow, and any updated setup instructions.
   Include them in the candidate before its publishing tag is built. An existing
   dispatchable workflow on `main` can run the updated workflow at that tag;
   the normal candidate-to-main merge delivers the changes to the default branch.
   Confirm live OIDC and public delivery using step 7; local tests alone cannot
   establish deployment readiness.

## Native release builds

Candidate host binaries compile on matching runners: `ubuntu-24.04` (AMD64),
`ubuntu-24.04-arm` (ARM64), `macos-15-intel` (AMD64) and `macos-15` (ARM64).
The scripts select the native compiler, enable CGO for desktop SDK support and
reject a different requested OS/architecture. macOS uses Xcode's installed SDK
and deployment target 15.0. No Apple SDK URL or checksum repository setting is
needed. Keep the pinned Go version in the workflow and build script aligned.

Each job builds twice and compares bytes, verifies native library requirements,
and checks SDK initialization offline without credentials. Existing archived
contract checks and runtime qualification remain publication gates. Linux uses
the Ubuntu 24.04 libc baseline; macOS links system libraries. The 1Password app
supplies its desktop IPC library at runtime and is not included in the archive.

For a local release build, use a clean committed checkout, the pinned Go version
and a native C compiler. Select only the current host platform. Run the existing
archive and installed-binary checks before publication. CI's four native runners
are required to validate all four release outputs.

Linux jobs also build a static `interceptor-linux` companion. Every archive includes
it alongside `interceptor` and `release.json`; keep all three together. macOS jobs
wait for the corresponding Linux job and import its checksum-verified archive
using `--linux-companion-archive PATH`. The source revision, version, architecture
and contract must match. To build a macOS release locally, first obtain that Linux
archive plus its `-SHA256SUMS` file from the same source revision's native Linux
build. Linux builds do not take this option. The static companion runs inside the
sandbox; the CGO host executable stays on the host.
