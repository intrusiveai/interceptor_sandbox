"""Exercise candidate push -> rolling release -> merged PR promotion."""

import copy
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import build_release as builder
import publish_release as release

REPO = "intrusiveai/interceptor_sandbox"
FIRST, SECOND, MERGE = "a" * 40, "b" * 40, "c" * 40
BRANCH = "candidate-v1.2.3"


def pull(source=SECOND, merged=True):
    return {
        "number": 42,
        "merged": merged,
        "head": {"ref": BRANCH, "sha": source, "repo": {"full_name": REPO}},
        "base": {"ref": "main"},
        "merge_commit_sha": MERGE,
    }


class GitHubFixture:
    repository = REPO

    def __init__(self, version="1.2.3"):
        self.version = version
        self.branch = "candidate-v" + version
        self.head = FIRST
        self.tag = None
        self.current = None
        self.uploaded = {}
        self.pr = pull()
        self.tree_matches = True
        self.fail_upload = False
        self.calls = []
        self.notes = b"# Interceptor release\n\nImproved application integration.\n"

    def release(self, tag):
        return copy.deepcopy(self.current)

    def assets(self, item):
        return [
            {
                "id": index,
                "name": name,
                "state": "uploaded",
                "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                "browser_download_url": (
                    f"https://github.com/{self.repository}/releases/download/"
                    f"v{self.version}/{name}"
                ),
            }
            for index, (name, data) in enumerate(sorted(self.uploaded.items()))
        ]

    def upload(self, tag, files, replace=False):
        for index, path in enumerate(files):
            self.uploaded[path.name] = path.read_bytes()
            if self.fail_upload and index == 1:
                raise RuntimeError("simulated upload interruption")

    def api(self, path, method="GET", data=None, missing=False):
        self.calls.append((path, method, copy.deepcopy(data)))
        if path.startswith("contents/release-notes/v" + self.version + ".md?ref="):
            if self.notes is None:
                return None
            return {"type": "file", "encoding": "base64",
                    "content": base64.b64encode(self.notes).decode()}
        if path == "git/ref/heads/" + self.branch:
            return {"object": {"sha": self.head}}
        if path == "git/ref/tags/v" + self.version:
            return {"object": {"sha": self.tag}} if self.tag else None
        if path == "git/refs" and method == "POST":
            self.tag = data["sha"]
            return {}
        if path == "git/refs/tags/v" + self.version and method == "PATCH":
            self.tag = data["sha"]
            return {}
        if path == "releases" and method == "POST":
            self.current = dict(data, id=1)
            return copy.deepcopy(self.current)
        if path == "releases/1" and method == "PATCH":
            self.current.update(data)
            return copy.deepcopy(self.current)
        if path.startswith("releases/assets/") and method == "DELETE":
            self.uploaded.pop(self.deletion_names[int(path.rsplit("/", 1)[1])])
            return None
        if path == "pulls/42":
            return self.pr
        if path == "commits/v" + self.version:
            return {"sha": self.tag}
        if path.startswith("git/commits/"):
            tree = "same-tree"
            if not self.tree_matches and path == "git/commits/" + MERGE:
                tree = "different-tree"
            return {"tree": {"sha": tree}}
        raise AssertionError((path, method, data))

    def download_asset(self, tag, name):
        return self.uploaded[name]

    def prepare_replacement(self):
        self.deletion_names = sorted(self.uploaded)


class CandidateWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.github = GitHubFixture()

    def publish(self, source=FIRST):
        context = release.event_context({}, "push", "refs/heads/" + BRANCH, source, REPO)
        self.assertEqual(context["mode"], "publish")
        files = []
        for name in sorted(release.expected_assets(context["version"])):
            path = self.root / name
            path.write_bytes((name + ":" + source).encode())
            files.append(path)
        inventory = {"version": context["version"], "source_commit": source,
                     "interceptor_contract_version": "0.1.0",
                     "archives": {p.name: release.checksum(p) for p in files if p.name.endswith(".tar.gz")}}
        (self.root / "candidate.json").write_text(json.dumps(inventory))
        self.github.prepare_replacement()
        return release.publish(
            self.github,
            context["branch"],
            context["source"],
            inventory,
            files,
        )

    def test_assemble_validates_and_records_all_platform_archives(self):
        candidates = self.root / "candidates"
        candidates.mkdir()
        verification = self.root / "verification"
        verification.mkdir()
        executable = b"interceptor executable"
        for platform in sorted(builder.PLATFORMS):
            metadata = {
                "version": "1.2.3",
                "source_commit": FIRST,
                "platform": platform,
                "binary_sha256": hashlib.sha256(executable).hexdigest(),
                "toolchain": builder.TOOLCHAIN,
                "interceptor_contract_version": "0.1.0",
                "cgo_enabled": False,
            }
            files = [("interceptor", executable, 0o755)]
            if platform.startswith("darwin/"):
                metadata["linux_companion"] = {"filename": "interceptor-linux",
                    "platform": platform.replace("darwin/", "linux/"),
                    "sha256": hashlib.sha256(executable).hexdigest()}
                files.append(("interceptor-linux", executable, 0o755))
            files.extend((
                    ("release.json", (json.dumps(metadata) + "\n").encode(), 0o644),
                    ("LICENSE", b"license", 0o644),
            ))
            path = candidates / builder.archive_name("1.2.3", platform)
            builder.archive(path,
                            [("interceptor_sandbox/" + name, data, mode) for name, data, mode in files])
            (candidates / builder.checksum_name("1.2.3", platform)).write_text(builder.checksum_line(path))
            for name, execution in [("interceptor", platform)] + ([("interceptor-linux", platform.replace("darwin/", "linux/"))] if platform.startswith("darwin/") else []):
                report = {"archive_sha256": release.checksum(path)[7:], "source_commit": FIRST,
                          "version": "1.2.3", "platform": platform, "interceptor_contract_version": "0.1.0",
                          "executable": name, "binary_sha256": hashlib.sha256(executable).hexdigest(),
                          "execution_platform": execution,
                          "checks": ["contract-json", "version-json", "plain-version", "no-runtime-state"]}
                (verification / (platform.replace("/", "_") + "-" + name + ".json")).write_text(json.dumps(report))
        inventory, files = release.assemble(candidates, self.root / "assembled", verification)
        self.assertEqual(inventory["interceptor_contract_version"], "0.1.0")
        self.assertEqual(len(inventory["contract_verification"]), 6)
        with self.assertRaisesRegex(ValueError, "reports are required"):
            release.assemble(candidates, self.root / "missing-evidence")
        report_path = verification / "darwin_arm64-interceptor.json"
        original_report = report_path.read_text()
        for field in ("source_commit", "archive_sha256", "binary_sha256", "interceptor_contract_version", "execution_platform"):
            report = json.loads(original_report)
            report[field] = "incorrect"
            report_path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "actual archive"):
                release.assemble(candidates, self.root / "bad-evidence", verification)
        report_path.write_text(original_report)
        disagreeing = candidates / builder.archive_name("1.2.3", "darwin/arm64")
        original_archive = disagreeing.read_bytes()
        with release.tarfile.open(disagreeing) as bundle:
            changed = []
            for member in bundle.getmembers():
                data = bundle.extractfile(member).read()
                if member.name.endswith("/release.json"):
                    item = json.loads(data)
                    item["interceptor_contract_version"] = "0.2.0"
                    data = json.dumps(item).encode()
                changed.append((member.name, data, member.mode))
        builder.archive(disagreeing, changed)
        with self.assertRaisesRegex(ValueError, "contract.*identities differ"):
            release.assemble(candidates, self.root / "disagreement", verification)
        disagreeing.write_bytes(original_archive)
        self.assertEqual(inventory["version"], "1.2.3")
        self.assertEqual(inventory["source_commit"], FIRST)
        self.assertEqual({path.name for path in files}, release.expected_assets("1.2.3"))
        self.assertEqual(set(inventory["archives"]), {
            "interceptor_sandbox-v1.2.3-linux_amd64.tar.gz", "interceptor_sandbox-v1.2.3-linux_arm64.tar.gz",
            "interceptor_sandbox-v1.2.3-darwin_amd64.tar.gz", "interceptor_sandbox-v1.2.3-darwin_arm64.tar.gz",
        })
        for platform in builder.PLATFORMS:
            sums = self.root / "assembled" / builder.checksum_name("1.2.3", platform)
            path = self.root / "assembled" / builder.archive_name("1.2.3", platform)
            self.assertEqual(sums.read_text(), f"{release.checksum(path)[7:]}  {path.name}\n")
        self.assertNotIn("SHA256SUMS", {path.name for path in files})
        broken = candidates / builder.checksum_name("1.2.3", "linux/amd64")
        original = broken.read_text()
        broken.write_text("0" * 64 + "  wrong.tar.gz\n")
        with self.assertRaisesRegex(ValueError, "checksum"):
            release.assemble(candidates, self.root / "rejected", verification)
        broken.unlink()
        with self.assertRaisesRegex(ValueError, "matching checksum"):
            release.assemble(candidates, self.root / "rejected", verification)
        broken.write_text(original)
        before = {path.name: path.read_bytes() for path in files}
        self.assertEqual(release.publish(self.github, BRANCH, FIRST, inventory, files), "prerelease-published")
        self.github.pr = pull(FIRST)
        self.assertEqual(release.promote(self.github, 42), "promoted-existing-assets")
        self.assertEqual(self.github.uploaded, before)
        self.assertEqual(self.github.tag, FIRST)

    def test_push_replace_merge_promotes_exact_same_bytes_and_tag(self):
        self.assertEqual(self.publish(), "prerelease-published")
        self.assertTrue(self.github.current["prerelease"])
        self.assertFalse(self.github.current["draft"])
        self.github.head = SECOND
        self.assertEqual(self.publish(SECOND), "prerelease-published")
        self.assertEqual(self.github.tag, SECOND)
        before = dict(self.github.uploaded)
        context = release.event_context(
            {"action": "closed", "pull_request": pull()},
            "pull_request",
            "refs/heads/main",
            MERGE,
            REPO,
        )
        self.assertEqual(context["mode"], "promote")
        self.assertEqual(
            release.promote(self.github, int(context["pr"])),
            "promoted-existing-assets",
        )
        self.assertFalse(self.github.current["prerelease"])
        self.assertEqual(self.github.uploaded, before)
        self.assertEqual(self.github.tag, SECOND)
        self.assertEqual(release.promote(self.github, 42), "already-stable")
        with self.assertRaisesRegex(ValueError, "stable"):
            self.publish(SECOND)

    def test_promotion_rejects_changed_contract_metadata(self):
        self.publish()
        self.github.pr = pull(FIRST)
        record = json.loads(self.github.current["body"].removeprefix(release.MARKER + "\n"))
        record["interceptor_contract_version"] = "0.2.0"
        self.github.current["body"] = release.MARKER + "\n" + json.dumps(record)
        with self.assertRaisesRegex(ValueError, "candidate evidence identity"):
            release.promote(self.github, 42)
        self.assertTrue(self.github.current["prerelease"])

    def test_old_push_never_replaces_newer_branch_head(self):
        self.github.head = SECOND
        self.assertEqual(self.publish(), "superseded")
        self.assertIsNone(self.github.current)

    def test_interrupted_upload_is_draft_and_retry_repairs_it(self):
        self.github.fail_upload = True
        with self.assertRaises(RuntimeError):
            self.publish()
        self.assertTrue(self.github.current["draft"])
        with self.assertRaisesRegex(ValueError, "incomplete"):
            release.promote(self.github, 42)
        self.github.fail_upload = False
        self.assertEqual(self.publish(), "prerelease-published")
        self.assertEqual(set(self.github.uploaded), release.expected_assets("1.2.3"))

    def test_main_merge_must_match_candidate_source_and_tree(self):
        self.publish()
        with self.assertRaisesRegex(ValueError, "head"):
            release.promote(self.github, 42)
        self.github.pr = pull(FIRST)
        self.github.tree_matches = False
        with self.assertRaisesRegex(ValueError, "tree"):
            release.promote(self.github, 42)
        self.assertTrue(self.github.current["prerelease"])

    def test_changed_missing_or_extra_asset_blocks_promotion(self):
        self.publish()
        self.github.pr = pull(FIRST)
        original = dict(self.github.uploaded)
        for change in ("changed", "missing", "extra", "checksum-changed", "checksum-missing"):
            self.github.uploaded = dict(original)
            if change == "changed":
                self.github.uploaded["interceptor_sandbox-v1.2.3-linux_amd64.tar.gz"] = b"unexpected bytes"
            elif change == "missing":
                self.github.uploaded.pop("interceptor_sandbox-v1.2.3-linux_amd64.tar.gz")
            elif change == "checksum-changed":
                self.github.uploaded["interceptor_sandbox-v1.2.3-linux_amd64-SHA256SUMS"] = b"changed"
            elif change == "checksum-missing":
                self.github.uploaded.pop("interceptor_sandbox-v1.2.3-linux_amd64-SHA256SUMS")
            else:
                self.github.uploaded["unexpected.exe"] = b"extra"
            with self.assertRaises(ValueError):
                release.promote(self.github, 42)
            self.assertTrue(self.github.current["prerelease"])

    def test_wrong_tag_unmerged_fork_and_immutable_are_rejected(self):
        self.publish()
        self.github.pr = pull(FIRST)
        self.github.tag = SECOND
        with self.assertRaisesRegex(ValueError, "tag"):
            release.promote(self.github, 42)
        self.github.tag = FIRST
        self.github.pr["merged"] = False
        with self.assertRaises(ValueError):
            release.promote(self.github, 42)
        self.github.pr = pull(FIRST)
        self.github.pr["head"]["repo"]["full_name"] = "someone/fork"
        with self.assertRaises(ValueError):
            release.promote(self.github, 42)
        self.github.current["immutable"] = True
        with self.assertRaisesRegex(ValueError, "immutable"):
            self.publish()

    def test_candidate_version_and_event_routing(self):
        for branch in (
            "candidate-v1.2",
            "candidate-v01.2.3",
            "candidate-v1.2.3-rc1",
            "candidate-v1.2.3/x",
        ):
            with self.assertRaises(ValueError):
                release.candidate_version(branch)
        self.assertEqual(
            release.event_context({}, "push", "refs/heads/main", MERGE, REPO)["mode"],
            "verify",
        )
        self.assertEqual(
            release.event_context(
                {}, "workflow_dispatch", "refs/heads/" + BRANCH, FIRST, REPO
            )["mode"],
            "publish",
        )
        self.assertEqual(
            release.event_context(
                {"deleted": True}, "push", "refs/heads/" + BRANCH, FIRST, REPO
            )["mode"],
            "ignore",
        )
        pr = pull(merged=False)
        self.assertEqual(
            release.event_context(
                {"action": "closed", "pull_request": pr},
                "pull_request",
                "refs/heads/main",
                FIRST,
                REPO,
            )["mode"],
            "ignore",
        )
        self.assertEqual(
            release.event_context(
                {"action": "opened", "pull_request": pr},
                "pull_request",
                "refs/pull/42/merge",
                FIRST,
                REPO,
            )["version"],
            "1.2.3",
        )
        pr["base"]["ref"] = BRANCH
        context = release.event_context(
            {"action": "synchronize", "pull_request": pr},
            "pull_request",
            "refs/pull/42/merge",
            FIRST,
            REPO,
        )
        self.assertEqual((context["mode"], context["version"]), ("verify", "1.2.3"))

    def test_context_cli_produces_actions_outputs(self):
        event = self.root / "event.json"
        event.write_text("{}")
        output = self.root / "output"
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/publish_release.py"), "context"],
            check=True,
            env=dict(
                os.environ,
                GITHUB_EVENT_PATH=str(event),
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/heads/" + BRANCH,
                GITHUB_SHA=FIRST,
                GITHUB_REPOSITORY=REPO,
                GITHUB_OUTPUT=str(output),
            ),
        )
        self.assertIn("mode=publish\nversion=1.2.3\n", output.read_text())

    def test_github_api_does_not_mistake_auth_errors_for_missing_release(self):
        github = release.GitHub(REPO)
        missing = subprocess.CompletedProcess([], 1, "", "gh: Not Found (HTTP 404)")
        with patch.object(subprocess, "run", return_value=missing):
            self.assertIsNone(github.release("v1.2.3"))
        denied = subprocess.CompletedProcess([], 1, "", "gh: Bad credentials (HTTP 401)")
        with patch.object(subprocess, "run", return_value=denied):
            with self.assertRaises(RuntimeError):
                github.release("v1.2.3")


if __name__ == "__main__":
    unittest.main()
