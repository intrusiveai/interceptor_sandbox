"""Reviewed candidate notes must survive promotion and catalog retries exactly."""

import hashlib
import json
import subprocess
import sys
import unittest

import test_candidate_workflow as workflow
import test_release_catalog as catalog

release = workflow.release


class ReleaseNotesTest(unittest.TestCase):
    def setUp(self):
        self.fixture = workflow.CandidateWorkflowTest()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.github = catalog.CatalogGitHub()
        self.fixture.github = self.github
        self.fixture.publish()
        self.github.pr = workflow.pull(workflow.FIRST)

    def test_notes_are_exact_and_bound_to_candidate_source(self):
        notes = "# Changes\r\n\r\nFixed café handling.\r\n".encode()
        self.github.notes = notes
        assets = dict(self.github.uploaded)
        release.promote(self.github, 42)
        self.assertEqual(self.github.uploaded, assets)
        self.assertEqual(self.github.tag, workflow.FIRST)
        body = self.github.current["body"]
        record = release.release_record(body)
        self.assertEqual(body.split(release.RECORD_FOOTER)[0].encode(), notes)
        self.assertEqual(record["release_notes_sha256"], hashlib.sha256(notes).hexdigest())
        self.assertIn(("contents/release-notes/v1.2.3.md?ref=" + workflow.FIRST,
                       "GET", None), self.github.calls)
        release.sync_catalog(self.github, "v1.2.3", workflow.FIRST)
        output = self.fixture.root / "notes.txt"
        release.catalog_context(self.github, "v1.2.3", workflow.FIRST, output)
        self.assertEqual(output.read_bytes(), notes)
        release.promote(self.github, 42)
        self.assertEqual(self.github.current["body"], body)

    def test_missing_empty_invalid_notes_block_promotion_without_mutation(self):
        for notes in (None, b"", b" \n", b"\xff", b"bad\x00text", release.MARKER.encode()):
            with self.subTest(notes=notes):
                self.github.notes = notes
                self.github.calls.clear()
                with self.assertRaises(ValueError):
                    release.promote(self.github, 42)
                self.assertTrue(self.github.current["prerelease"])
                self.assertFalse(any(method != "GET" for _, method, _ in self.github.calls))

    def test_final_notes_or_body_cannot_be_replaced(self):
        release.promote(self.github, 42)
        original = self.github.notes
        self.github.notes = b"different notes"
        with self.assertRaisesRegex(ValueError, "recorded release notes"):
            release.sync_catalog(self.github, "v1.2.3", workflow.FIRST)
        self.assertFalse(self.github.dispatched)
        self.github.notes = original
        self.github.current["body"] = "unexpected change\n" + self.github.current["body"]
        with self.assertRaisesRegex(ValueError, "stable release body"):
            release.sync_catalog(self.github, "v1.2.3", workflow.FIRST)
        self.assertFalse(self.github.dispatched)

    def test_candidate_without_notes_clears_stale_output(self):
        self.github.notes = None
        release.sync_catalog(self.github, "v1.2.3", workflow.FIRST)
        output = self.fixture.root / "notes.txt"
        output.write_bytes(b"stale notes")
        release.catalog_context(self.github, "v1.2.3", workflow.FIRST, output)
        self.assertFalse(output.exists())
        self.assertEqual(self.github.public_catalog["tags"], ["rc"])

    def test_premerge_cli_requires_versioned_notes(self):
        command = [sys.executable, str(workflow.ROOT / "scripts/publish_release.py"),
                   "validate-notes", "--version", "1.2.3"]
        missing = subprocess.run(command, cwd=self.fixture.root, capture_output=True)
        self.assertNotEqual(missing.returncode, 0)
        notes = self.fixture.root / "release-notes/v1.2.3.md"
        notes.parent.mkdir()
        notes.write_bytes(self.github.notes)
        subprocess.run(command, cwd=self.fixture.root, check=True, capture_output=True)
        notes.write_bytes(b" \n")
        invalid = subprocess.run(command, cwd=self.fixture.root, capture_output=True)
        self.assertNotEqual(invalid.returncode, 0)


if __name__ == "__main__":
    unittest.main()
