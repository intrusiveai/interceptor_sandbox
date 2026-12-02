# Preparing release notes

Stable releases require reviewed notes in `release-notes/v<version>.md`, committed
to the candidate before its final build. Candidate publication may omit notes.
Release-note preparation does not change the Operator contract.

## Generate the draft

1. Include `.github/release.yml` in the candidate and push it before generation.
   GitHub reads the configuration from the selected release source. The configured
   labels (`enhancement`, `bug`, and `dependencies`) already exist in this repo;
   apply them to merged PRs as appropriate. The catch-all category retains
   unlabeled changes for editorial review. Review breaking changes explicitly,
   regardless of category. Apply `skip-release-notes` only to PRs with no
   user-facing changes, such as release-process-only updates; the generator
   excludes that label. Do not use it for mixed PRs containing product changes.
   When creating such a PR with `gh pr create`, pass `--label skip-release-notes`.
2. Choose the previous **stable release tag**, not the newest candidate. For
   v0.1.6 the baseline is v0.1.5. Check it with `gh release view v0.1.5` and confirm
   it is not a draft or prerelease. Keep draft-generation evidence outside the
   source repository alongside qualification reports.
3. Generate without creating or publishing a GitHub release:

   ```sh
   product_repo=intrusiveai/interceptor_sandbox
   version=v0.1.6
   previous_version=v0.1.5
   release_commit=$(git rev-parse HEAD)
   gh release view "$previous_version" --repo "$product_repo" \
     --json tagName,isDraft,isPrerelease,targetCommitish
   mkdir -p ../maintainers/interceptor_sandbox/release-notes
   gh api --method POST "repos/$product_repo/releases/generate-notes" \
     -f tag_name="$version" \
     -f target_commitish="$release_commit" \
     -f previous_tag_name="$previous_version" \
     -f configuration_file_path=.github/release.yml \
     --jq '.body' > "../maintainers/interceptor_sandbox/release-notes/$version.generated.md"
   ```

   Run from the intended candidate checkout with a Contents-write GitHub token.
   If the tag already exists, GitHub ignores `target_commitish`: verify
   `gh api "repos/$product_repo/commits/$version" --jq .sha` matches the intended
   source before generation. Wait for the candidate publisher if the rolling tag
   is stale. For a first release, omit `previous_tag_name` and review the full
   initial scope. Never silently substitute a recent candidate as the baseline.

## Edit and review

1. Turn the draft into useful notes at `release-notes/v<version>.md`. Explain
   user-visible changes, fixes, breaking changes, and upgrade actions. Check the
   complete commit range, including direct commits; issue descriptions are
   supporting context, not the generated summary. Remove private-only details and
   make the notes understandable without access to private PR links.
2. Remove release-process-only entries from the reviewed text. Do not omit actual
   product changes just because they share a PR with automation. If the release
   contains no user-facing changes, say so in a nonempty file rather than inventing
   enhancements. The initial v0.1.6 notes use this form; review them again if more
   changes enter the candidate.
3. Validate locally:

   ```sh
   python3 scripts/publish_release.py validate-notes --version 0.1.6
   ```

   Commit the reviewed file to the candidate, rebuild, and qualify those final
   artifacts. If notes are edited after a candidate build, the source revision
   changes and the normal rebuild/qualification rules still apply. Review the
   notes as part of the candidate-to-main PR. Automated validation checks bytes,
   not editorial quality or approval.

## Publication and retries

On candidate merge, promotion reads the file from the exact built candidate
revision and records its SHA-256 in the existing GitHub provenance record. GitHub
displays the reviewed text; the record is retained in a hidden HTML comment.
Archives, checksums, and the tag are preserved. No second automatic draft is
generated during promotion.

The tagged `publish-catalog.yml` job verifies release provenance, writes the notes
snapshot under `RUNNER_TEMP`, and runs the local publisher's `catalog prepare`
before AWS role assumption. It supplies those same bytes to `publish-catalog.sh`.
Missing, empty, invalid UTF-8, or changed final notes stop publication. Candidate
jobs omit notes. The publisher generates the public notes URL and digest, verifies
the notes upload/public response, then conditionally updates the catalog.

Retry using the original tag and notes; do not edit stable notes or rebuild stable
artifacts. After publication, check the release site's notes link and compare the
downloaded text with the committed file:

```sh
version=v0.1.6
curl --fail --silent --show-error \
  https://releases.intrusive.ai/docs/releases/interceptor_sandbox.json \
  -o /tmp/interceptor-catalog.json
notes_url=$(jq -er --arg version "$version" \
  '.releases[] | select(.version == $version) | .release_notes.url' /tmp/interceptor-catalog.json)
curl --fail --silent --show-error "https://releases.intrusive.ai$notes_url" \
  -o /tmp/interceptor-published-notes.txt
cmp "release-notes/$version.md" /tmp/interceptor-published-notes.txt
shasum -a 256 /tmp/interceptor-published-notes.txt
jq -er --arg version "$version" \
  '.releases[] | select(.version == $version) | .release_notes.sha256' /tmp/interceptor-catalog.json
```

The one-time releases-service IAM/site rollout must allow only this product's
notes prefix and preserve notes during site deployments. It is managed in the
releases repository; ordinary publication uses only this repo's vendored publisher.
