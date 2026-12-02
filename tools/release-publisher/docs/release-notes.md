# Publishing release notes

Each new publication tagged `release` must include release notes. Candidates tagged
`rc` may omit notes while they are being qualified. The website shows a **release
notes** link beside a displayed version when its entry contains notes. Existing
catalog entries without notes stay readable and visible; publishing another version
does not rewrite them. The same rules apply to Operator, Interceptor, and Attack
Harness.

## Generate and review notes

For every new qualified release, start with GitHub's automatic release notes in
the product repository, then edit the draft into useful user-facing notes. The
generator primarily lists merged PRs; issue descriptions provide supporting
context and are not the source of the generated summary. Use descriptive PR titles
and apply release-category labels to PRs, not just to their linked issues.

Maintain `.github/release.yml` in each product repository. Adapt category labels
to that repository's conventions and ensure those labels exist. For example:

```yaml
changelog:
  categories:
    - title: Breaking changes
      labels: [breaking-change]
    - title: New features
      labels: [enhancement]
    - title: Fixes
      labels: [bug]
    - title: Other changes
      labels: ["*"]
```

Keep a catch-all category so uncategorized PRs remain available for review. Review
any exclusions for user-visible changes. These PR labels organize the draft;
catalog tags `rc` and `release` still control release status and website visibility.
See [GitHub's configuration reference](https://docs.github.com/en/repositories/releasing-projects-on-github/automatically-generated-release-notes).

Select the target version/source commit and explicitly choose the previous
qualified release tag for the relevant release line. Do not silently compare with
the most recent candidate tag and omit changes already included in that candidate.
For a first release, omit the previous-tag argument and review the full initial
scope. Use **Generate release notes** in GitHub's release editor, or generate a
local draft without creating a GitHub Release using the API:

```sh
product_repo=intrusiveai/operator_sandbox
version=v1.2.3
previous_version=v1.2.2
release_commit=REPLACE_WITH_REVIEWED_COMMIT_SHA
mkdir -p release-notes
gh api --method POST "repos/$product_repo/releases/generate-notes" \
  -f tag_name="$version" \
  -f target_commitish="$release_commit" \
  -f previous_tag_name="$previous_version" \
  -f configuration_file_path=.github/release.yml \
  --jq '.body' > "release-notes/$version.generated.md"
```

Substitute the product and actual release inputs. Commit the category configuration
before generation. For a new tag, `target_commitish` selects the source; for an
existing tag, GitHub ignores it, so verify the tag already identifies the intended
commit. The API returns draft text without saving a release. Authentication needs
repository Contents write access; an Actions generation job uses `GH_TOKEN` with
`contents: write`. Keep this permission scoped to the job that needs it; AWS
publication permissions are unchanged. See the
[generate-notes API reference](https://docs.github.com/en/rest/releases/releases#generate-release-notes-content-for-a-release).

Edit the generated draft into `release-notes/<version>.md`. Explain the changes
users will notice, fixes, breaking changes, and required upgrade steps. Check the
PR/commit range for omissions, including direct commits, and consult issues or
implementation details when needed to explain impact accurately. Remove internal
noise and private-only details; public notes must be understandable without access
to private PR links. Review the final text with the release before applying the
`release` catalog tag. Automatic generation does not establish qualification.
When publishing a GitHub Release, use this same reviewed text rather than generating
a second unreviewed body at publication time. Candidates may omit notes or carry a
draft; promotion requires the reviewed final file.

## Submit the reviewed file

Submit the nonempty UTF-8 text or Markdown file. Notes are delivered
as `text/plain; charset=utf-8`, so Markdown remains readable source text and HTML is
not executed. No Markdown renderer or additional service is required.

Keep the file in the product repository, for example
`release-notes/v1.2.3.md`, or generate it as a reviewed pipeline artifact. The ordinary
product workflow checks out its own release tag and uses its committed local
publisher. When using the supplied workflow template, the notes file must already
exist at that tag; do not move an existing immutable tag to add it. A pipeline may
instead supply an approved generated file to the publisher.

From `tools/release-publisher`, validate before acquiring AWS credentials:

```sh
go run ./cmd/catalog-publisher catalog prepare \
  --product operator_sandbox \
  --entry /absolute/path/release-index-entry.json \
  --notes /absolute/path/release-notes/v1.2.3.md \
  --output /absolute/path/prepared-entry.json
```

After assuming the existing product role, publish the original entry and notes:

```sh
bash scripts/publish-catalog.sh \
  /absolute/path/release-index-entry.json \
  operator_sandbox \
  /absolute/path/release-notes/v1.2.3.md
```

Substitute `interceptor_sandbox` or `attack_harness` for that product's job.
The publisher prepares the entry itself; do not manually construct the notes URL.
A candidate without notes can omit `--notes` or the shell script's third argument.
A `release` entry cannot. Even when an entry already has notes metadata, supply
its notes file so the publisher verifies the actual bytes.

The ordinary workflow example accepts `entry_json` and `notes_file`:

```sh
gh workflow run publish-catalog.yml \
  --repo intrusiveai/operator_sandbox --ref v1.2.3 \
  -f entry_json="$(cat release-index-entry.json)" \
  -f notes_file=release-notes/v1.2.3.md
```

`notes_file` is relative to the product checkout, not to `tools/release-publisher`.
The template validates the entry and snapshots the notes before assuming AWS.
Keep the production environment, protected `refs/tags/v*`, existing role ARN, and
`AWS_REGION`, `CONTENT_BUCKET`, and `CLOUDFRONT_DISTRIBUTION_ID` settings.

## Stored data and publication behavior

The publisher computes SHA-256 over the submitted file's exact bytes and adds:

```json
"release_notes": {
  "url": "/docs/release-notes/operator_sandbox/v1.2.3/<64-lowercase-hex-sha256>.txt",
  "sha256": "<64-lowercase-hex-sha256>"
}
```

This is an optional field in the existing schema-v1 catalog so historical entries
remain valid. New `release` inputs require it; the merge command enforces this
independently of the shell wrapper. The URL must match the entry's product,
version, and digest exactly. Public URLs use the existing releases origin:
`https://releases.intrusive.ai/docs/release-notes/<product>/<version>/<sha256>.txt`.

The publisher snapshots the notes, validates the entry, uploads notes first with
`If-None-Match: *`, checks S3 bytes and headers, invalidates the notes path, and
verifies public bytes. Only then does it conditionally merge/write the catalog,
read it back, invalidate its path, and verify public delivery. Notes are cached as
`public,max-age=31536000,immutable`; catalogs retain revalidation. Both creation
conflicts and catalog re-merge attempts are bounded to five attempts. An existing
notes object succeeds only when its bytes and headers match. Errors stop the job.
A failure after notes upload can leave an unreferenced notes object; retry with the
same verified inputs. Never overwrite a catalog from an old local copy.

Candidate notes may be added or revised before qualification completes. Promotion
must preserve the qualified artifacts and contract versions, while supplying the
reviewed final notes. Once published, existing final notes cannot be replaced or
removed, and final artifacts still cannot be changed or demoted. Identical retries
are safe. A distinct final product version needs its own version-specific notes
path even when its notes text is unchanged.

## One-time rollout and product handoff

1. Review/apply the releases Terraform change. It expands each existing product
   role only to its own `docs/release-notes/<product>/*` objects, requires create-only
   notes writes, and protects notes from deletion by product/site publishers.
   It also denies the site role permission to overwrite notes. CloudFront already
   reads the `docs/` namespace; no new bucket, origin, or distribution is needed.
2. Deploy the updated releases site and deploy script. Both static preview rendering
   and live catalog rendering support notes. Deployment skips notes during upload,
   manifest publication, and obsolete-file cleanup. Site deployments preserve all
   product catalogs and notes.
3. In each product session, replace `tools/release-publisher` with a complete reviewed
   export containing this feature, including provenance, tests, and the workflow
   example. Upgrade before the next publishing tag; older strict catalog decoders
   cannot read `release_notes` once it is present in their catalog. Update the local
   workflow to accept/produce a notes file and pass it to validation/publication.
   Do not fetch this private repository or call its workflows at publication time.
4. Publish a candidate, qualify its artifact bytes through the product's own process,
   then promote with reviewed notes. Confirm candidates stay hidden and the qualified
   version's notes link works on page reload, without another site deployment.

Infrastructure commands from the releases checkout:

```sh
export AWS_PROFILE=Intrusive-Admin
# Refresh an expired SSO session before planning.
aws sso login --profile Intrusive-Admin
terraform -chdir=infra/service plan -input=false \
  -var-file=../environments/production/terraform.tfvars -out=release-notes.tfplan
terraform -chdir=infra/service show release-notes.tfplan
# Apply after reviewing: expect in-place publisher/site IAM and bucket-policy changes.
terraform -chdir=infra/service apply release-notes.tfplan
```

An already initialized service directory does not need another `init` unless its
backend/providers changed. Push the reviewed site changes to `main` to trigger the
existing deployment workflow, or dispatch `deploy-site.yml` for that commit.
Review unexpected plan changes separately. These instructions are a deployment
procedure, not evidence of an applied AWS change.

## Verify a publication

For each product, fetch its catalog, find the exact version, follow its notes URL,
and compare the SHA-256 with both the submitted file and the catalog:

```sh
product=operator_sandbox
version=v1.2.3
curl --fail --silent --show-error \
  "https://releases.intrusive.ai/docs/releases/$product.json" -o catalog.json
notes_url="$(jq -er --arg version "$version" '.releases[] | select(.version == $version) | .release_notes.url' catalog.json)"
curl --fail --silent --show-error "https://releases.intrusive.ai$notes_url" -o published-notes.txt
shasum -a 256 published-notes.txt release-notes/v1.2.3.md
jq -er --arg version "$version" '.releases[] | select(.version == $version) | .release_notes.sha256' catalog.json
```

Also inspect `Content-Type`, `Cache-Control`, and the visible version's link. The
local test suites exercise notes-required validation, byte identity, identical
retries, failed upload/public delivery, final-note replacement rejection,
concurrency, unsafe URLs, older entries without notes, and site deployment
preservation. Report local/CI tests separately from actual OIDC/AWS publication.
