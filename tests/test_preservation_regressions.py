import contextlib
import csv
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rexc_recon import run
from tools import rex_master_vault_333 as vault


class PreservationRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.output = self.root / "reports"
        self.baseline = self.root / "baseline.json"

    def recon(self, *arguments):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            result = run([
                str(self.evidence), "--output-dir", str(self.output),
                "--baseline", str(self.baseline), *arguments,
            ])
        return result, json.loads(stream.getvalue())

    def run_vault(self, *arguments):
        destination = self.root / "vault"
        argv = [
            "rex_master_vault_333.py", str(self.evidence),
            "--vault-root", str(destination), "--build-label", "BUILD_test",
            *arguments,
        ]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(vault.main(), 0)
        return destination / "BUILD_test"

    def test_empty_vault_dry_run_produces_consistent_manifests(self):
        build = self.run_vault("--dry-run")
        front = build / "00_FRONT_DOOR_START_HERE"
        manifest = json.loads((front / "rex_master_vault_inventory.json").read_text())
        self.assertEqual(manifest["file_count"], 0)
        self.assertTrue(manifest["dry_run"])
        with (front / "rex_master_vault_inventory.csv").open() as source:
            headers = next(csv.reader(source))
        self.assertEqual(len(headers), len(set(headers)))
        self.assertTrue((front / "rex_master_vault_brain_state.json").is_file())
        self.assertFalse((build / "09_ZIPS").exists())

    def test_matching_vault_dry_run_records_risk_without_copying(self):
        source = self.evidence / "rex_note.txt"
        source.write_bytes(b"preserve original evidence\n")
        before = source.read_bytes()
        build = self.run_vault("--dry-run", "--zip")
        manifest = json.loads((build / "00_FRONT_DOOR_START_HERE" / "rex_master_vault_inventory.json").read_text())
        self.assertEqual(manifest["file_count"], 1)
        item = manifest["items"][0]
        self.assertIn("immutability_risk", item)
        self.assertIsInstance(item["risk_flags"], list)
        self.assertFalse(Path(item["destination_path"]).exists())
        self.assertEqual(source.read_bytes(), before)
        self.assertEqual(list(build.rglob("*.zip")), [])

    def test_vault_staging_preserves_original_and_records_copy_hash(self):
        source = self.evidence / "rex_note.txt"
        source.write_bytes(b"copy only\n")
        build = self.run_vault()
        manifest = json.loads((build / "00_FRONT_DOOR_START_HERE" / "rex_master_vault_inventory.json").read_text())
        item = manifest["items"][0]
        copied = Path(item["destination_path"])
        self.assertEqual(source.read_bytes(), b"copy only\n")
        self.assertEqual(copied.read_bytes(), source.read_bytes())
        self.assertEqual(vault.sha256_file(copied), item["sha256"])

    def test_existing_source_output_collision_is_rejected_before_writes(self):
        source = self.evidence / "source.txt"
        source.write_bytes(b"original evidence must survive\n")
        before = source.read_bytes()
        with self.assertRaisesRegex(SystemExit, "[Oo]utput|[Rr]efus|[Ee]xist"):
            self.recon("--output", str(source))
        self.assertEqual(source.read_bytes(), before)
        self.assertFalse(self.output.exists())

    def test_output_aliases_cannot_truncate_source(self):
        source = self.evidence / "source.txt"
        for kind in ("symlink", "hardlink"):
            with self.subTest(kind=kind):
                source.write_bytes(b"preserve aliased source\n")
                alias = self.root / (kind + ".jsonl")
                if kind == "symlink":
                    alias.symlink_to(source)
                else:
                    os.link(source, alias)
                with self.assertRaisesRegex(SystemExit, "[Oo]utput|[Rr]efus|[Ee]xist"):
                    self.recon("--output", str(alias))
                self.assertEqual(source.read_bytes(), b"preserve aliased source\n")
                alias.unlink()

    def test_report_and_baseline_paths_cannot_overlap_even_when_absent(self):
        (self.evidence / "source.txt").write_text("unchanged")
        with self.assertRaisesRegex(SystemExit, "distinct paths"):
            self.recon("--output", str(self.baseline), "--update-baseline")
        self.assertFalse(self.baseline.exists())
        self.assertFalse(self.output.exists())

    def test_source_target_cannot_be_replaced_by_baseline(self):
        source = self.evidence / "source.json"
        source.write_text('{"original": "must survive"}')
        before = source.read_bytes()
        with self.assertRaisesRegex(SystemExit, "source target"):
            run([
                str(source), "--baseline", str(source), "--update-baseline",
                "--output-dir", str(self.output),
            ])
        self.assertEqual(source.read_bytes(), before)
        self.assertFalse(self.output.exists())

    def test_ancestor_output_directory_does_not_exclude_source_tree(self):
        (self.evidence / "source.txt").write_text("must be scanned")
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            self.assertEqual(run([str(self.evidence), "--output-dir", str(self.root)]), 0)
        summary = json.loads(stream.getvalue())
        self.assertEqual(summary["records"], 1)

    def test_filtered_scan_preserves_unassessed_baseline_entries(self):
        (self.evidence / "keep.log").write_text("included")
        ignored = self.evidence / "ignore.txt"
        ignored.write_text("outside filter")
        self.recon("--update-baseline")
        original = json.loads(self.baseline.read_text())["files"]
        # An absent file outside the requested filter is still unassessed.
        ignored.unlink()
        result, summary = self.recon("--pattern", r"\.log$", "--update-baseline", "--fail-on-drift")
        self.assertEqual(result, 0)
        self.assertEqual(summary["missing_since_baseline"], [])
        self.assertIn("ignore.txt", summary["unassessed_baseline"])
        self.assertEqual(json.loads(self.baseline.read_text())["files"], original)

    def test_oversized_file_is_unassessed_and_keeps_prior_hash(self):
        source = self.evidence / "large.txt"
        source.write_text("x" * 2048)
        self.recon("--update-baseline")
        original = json.loads(self.baseline.read_text())["files"]
        result, summary = self.recon("--max-size-mb", "0.001", "--update-baseline", "--fail-on-drift")
        self.assertEqual(result, 0)
        self.assertEqual(summary["skipped_large"], 1)
        self.assertEqual(summary["missing_since_baseline"], [])
        self.assertIn("large.txt", summary["unassessed_baseline"])
        self.assertEqual(json.loads(self.baseline.read_text())["files"], original)

    def test_read_error_keeps_unassessed_baseline_hash(self):
        (self.evidence / "source.txt").write_text("unchanged")
        self.recon("--update-baseline")
        original = json.loads(self.baseline.read_text())["files"]
        with mock.patch("rexc_recon.sha256_file", side_effect=PermissionError("fixture denial")):
            result, summary = self.recon("--update-baseline", "--fail-on-drift")
        self.assertEqual(result, 0)
        self.assertEqual(summary["status_counts"], {"read_error": 1})
        self.assertEqual(summary["missing_since_baseline"], [])
        self.assertEqual(summary["unassessed_baseline"], ["source.txt"])
        self.assertEqual(json.loads(self.baseline.read_text())["files"], original)

    def test_skipped_symlink_keeps_unassessed_baseline_hash(self):
        external = self.root / "external.txt"
        external.write_text("linked source")
        (self.evidence / "linked.txt").symlink_to(external)
        self.recon("--include-symlinks", "--update-baseline")
        original = json.loads(self.baseline.read_text())["files"]
        result, summary = self.recon("--update-baseline", "--fail-on-drift")
        self.assertEqual(result, 0)
        self.assertEqual(summary["missing_since_baseline"], [])
        self.assertEqual(summary["unassessed_baseline"], ["linked.txt"])
        self.assertEqual(json.loads(self.baseline.read_text())["files"], original)

    def test_confirmed_missing_in_scope_is_reported_and_removed_on_update(self):
        source = self.evidence / "missing.log"
        source.write_text("record then remove")
        self.recon("--update-baseline")
        source.unlink()
        result, summary = self.recon("--pattern", r"\.log$", "--update-baseline", "--fail-on-drift")
        self.assertEqual(result, 2)
        self.assertEqual(summary["missing_since_baseline"], ["missing.log"])
        self.assertNotIn("missing.log", json.loads(self.baseline.read_text())["files"])


if __name__ == "__main__":
    unittest.main()
