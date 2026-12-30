#!/usr/bin/env python3
"""Negative tests for the included-source provenance boundary."""

from __future__ import annotations

import csv
import hashlib
import pathlib
import runpy
import tempfile
import unittest


checker = runpy.run_path(str(pathlib.Path(__file__).parent / "check-included-provenance.py"))
validate = checker["validate"]
revision = "a" * 40
license_id = "BSD-3-Clause"


class ProvenanceBoundaryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.module = pathlib.Path(self.temporary.name)
        self.source = self.module / "source.go"
        self.source.write_bytes(b"package sample\n")
        self.row = {
            "path": "source.go",
            "upstream_revision": revision,
            "upstream_sha256": "B" * 64,
            "local_sha256": hashlib.sha256(self.source.read_bytes()).hexdigest().upper(),
            "comparison": "modified",
            "upstream_license": license_id,
            "local_license": license_id,
            "notice_preserved": "true",
        }
        self.write_manifest([self.row])

    def write_manifest(self, rows: list[dict[str, str]]) -> None:
        with (self.module / "PROVENANCE.tsv").open("w", encoding="utf-8", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=checker["FIELDS"], delimiter="\t")
            writer.writeheader()
            writer.writerows(rows)

    def test_valid_source(self) -> None:
        self.assertEqual(validate(self.module, revision, license_id), 1)

    def test_changed_source(self) -> None:
        self.source.write_bytes(b"package altered\n")
        with self.assertRaisesRegex(ValueError, "local source changed"):
            validate(self.module, revision, license_id)

    def test_unlisted_source(self) -> None:
        (self.module / "hidden.go").write_bytes(b"package hidden\n")
        with self.assertRaisesRegex(ValueError, "unlisted or missing"):
            validate(self.module, revision, license_id)

    def test_path_traversal(self) -> None:
        bad = dict(self.row, path="../outside.go")
        self.write_manifest([bad])
        with self.assertRaisesRegex(ValueError, "unsafe or duplicate"):
            validate(self.module, revision, license_id)

    def test_duplicate_row(self) -> None:
        self.write_manifest([self.row, self.row])
        with self.assertRaisesRegex(ValueError, "unsafe or duplicate"):
            validate(self.module, revision, license_id)

    def test_unverified_upstream_hash(self) -> None:
        bad = dict(self.row, upstream_sha256="0")
        self.write_manifest([bad])
        with self.assertRaisesRegex(ValueError, "incomplete upstream provenance"):
            validate(self.module, revision, license_id)

    def test_linked_source(self) -> None:
        outside = self.module.parent / (self.module.name + "-outside.go")
        outside.write_bytes(self.source.read_bytes())
        self.addCleanup(outside.unlink)
        self.source.unlink()
        try:
            self.source.symlink_to(outside)
        except OSError as error:
            self.skipTest(f"symlink creation unavailable: {error}")
        with self.assertRaisesRegex(ValueError, "missing or linked source"):
            validate(self.module, revision, license_id)

    def test_linked_module(self) -> None:
        alias = self.module.parent / (self.module.name + "-alias")
        try:
            alias.symlink_to(self.module, target_is_directory=True)
        except OSError as error:
            self.skipTest(f"symlink creation unavailable: {error}")
        self.addCleanup(alias.unlink)
        with self.assertRaisesRegex(ValueError, "missing or linked module"):
            validate(alias, revision, license_id)

    def test_oversized_source(self) -> None:
        self.source.write_bytes(b"x" * (checker["MAX_SOURCE_BYTES"] + 1))
        with self.assertRaisesRegex(ValueError, "oversized source"):
            validate(self.module, revision, license_id)


class ProvenanceSummaryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.module = pathlib.Path(self.temporary.name)
        with (self.module / "PROVENANCE.tsv").open("w", encoding="utf-8", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=["comparison"], delimiter="\t")
            writer.writeheader()
            writer.writerows({"comparison": value} for value in ("unchanged", "modified", "added"))

    def check(self, text: str) -> None:
        (self.module / "BIGFOOT_ADAPTATIONS.md").write_text(text, encoding="utf-8")
        checker["validate_summary"](self.module)

    def test_matching_summary(self) -> None:
        self.check("hashes of all 3 Go files.\n1 files match the published module, 1 are adapted and 1 are local additions.")

    def test_stale_total(self) -> None:
        with self.assertRaisesRegex(ValueError, "summary differs"):
            self.check("hashes of all 2 Go files.\n1 files match the published module, 1 are adapted and 1 are local additions.")

    def test_wrong_categories(self) -> None:
        with self.assertRaisesRegex(ValueError, "summary differs"):
            self.check("hashes of all 3 Go files.\n0 files match the published module, 1 are adapted and 2 are local additions.")

    def test_missing_summary(self) -> None:
        with self.assertRaisesRegex(ValueError, "summary differs"):
            self.check("No counted summary")


if __name__ == "__main__":
    unittest.main()
