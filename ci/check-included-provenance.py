#!/usr/bin/env python3
"""Check local source inventories for included third-party Go code."""

from __future__ import annotations

import csv
import hashlib
import os
import pathlib
import re
import sys


MAX_MANIFEST_BYTES = 1_000_000
MAX_SOURCE_BYTES = 2_000_000
MAX_FILES = 10_000
HEX_SHA256 = re.compile(r"[0-9A-F]{64}\Z")
FIELDS = (
    "path",
    "upstream_revision",
    "upstream_sha256",
    "local_sha256",
    "comparison",
    "upstream_license",
    "local_license",
    "notice_preserved",
)
MODULES = (
    ("third_party/linkedca", "3c240f010c1bee40dde20487f26e615a2237d270", "Apache-2.0"),
    ("third_party/xcrypto", "988db5b9fb6ef97414c924ef49936378bcf0ca9c", "BSD-3-Clause"),
    ("third_party/nosql", "94ac97cb831706d7277a98e398a0d9115d040eb4", "Apache-2.0"),
    ("crypto/internal/slhcore", "15ed0951bd833dd5699dcceddaf614826e3fcb14", "BSD-3-Clause"),
)


def validate(module: pathlib.Path, revision: str, upstream_license: str) -> int:
    if module.is_symlink() or not module.is_dir():
        raise ValueError(f"missing or linked module: {module}")
    manifest = module / "PROVENANCE.tsv"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError(f"missing or linked manifest: {module}")
    if manifest.stat().st_size > MAX_MANIFEST_BYTES:
        raise ValueError(f"oversized manifest: {module}")
    with manifest.open("r", encoding="utf-8", newline="") as source:
        reader = csv.DictReader(source, delimiter="\t")
        if tuple(reader.fieldnames or ()) != FIELDS:
            raise ValueError(f"unexpected manifest columns: {module}")
        rows = list(reader)
    if not rows or len(rows) > MAX_FILES:
        raise ValueError(f"invalid manifest row count: {module}")
    seen: set[str] = set()
    for row in rows:
        if None in row or any(not isinstance(row[field], str) for field in FIELDS):
            raise ValueError(f"malformed manifest row: {module}")
        name = row["path"]
        parts = pathlib.PurePosixPath(name)
        if (
            not name.endswith(".go")
            or name.startswith("/")
            or "\\" in name
            or ":" in name
            or parts.as_posix() != name
            or any(part in ("", ".", "..") for part in name.split("/"))
            or name in seen
        ):
            raise ValueError(f"unsafe or duplicate source path: {name}")
        seen.add(name)
        if row["upstream_revision"] != revision:
            raise ValueError(f"wrong upstream revision: {name}")
        if not HEX_SHA256.fullmatch(row["local_sha256"]):
            raise ValueError(f"invalid local SHA-256: {name}")
        source_sha = row["upstream_sha256"]
        if row["comparison"] == "added":
            if source_sha or row["upstream_license"] or row["notice_preserved"] != "not_applicable":
                raise ValueError(f"added file claims upstream provenance: {name}")
        elif (
            row["comparison"] not in ("unchanged", "modified", "line_endings")
            or not HEX_SHA256.fullmatch(source_sha)
            or row["upstream_license"] != upstream_license
            or row["notice_preserved"] != "true"
        ):
            raise ValueError(f"incomplete upstream provenance: {name}")
        if row["local_license"] not in ("Apache-2.0", "BSD-3-Clause"):
            raise ValueError(f"unreviewed local license: {name}")
        file = module.joinpath(*parts.parts)
        if file.is_symlink() or not file.is_file():
            raise ValueError(f"missing or linked source: {name}")
        if file.stat().st_size > MAX_SOURCE_BYTES:
            raise ValueError(f"oversized source: {name}")
        if hashlib.sha256(file.read_bytes()).hexdigest().upper() != row["local_sha256"]:
            raise ValueError(f"local source changed: {name}")
    actual: set[str] = set()
    for directory, dirs, files in os.walk(module, followlinks=False):
        current = pathlib.Path(directory)
        for name in dirs:
            if (current / name).is_symlink():
                raise ValueError(f"linked source directory: {current / name}")
        for name in files:
            file = current / name
            if not name.endswith(".go"):
                continue
            relative = file.relative_to(module).as_posix()
            if file.is_symlink() or not file.is_file():
                raise ValueError(f"linked or non-file source: {relative}")
            actual.add(relative)
            if len(actual) > MAX_FILES:
                raise ValueError(f"too many source files: {module}")
    if actual != seen:
        raise ValueError(f"unlisted or missing source files: {module}: {sorted(actual ^ seen)}")
    return len(seen)


def validate_summary(module: pathlib.Path) -> None:
    """Keep the NoSQL adaptation summary tied to its verified inventory."""
    with (module / "PROVENANCE.tsv").open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    summary = (module / "BIGFOOT_ADAPTATIONS.md").read_text(encoding="utf-8")
    total = re.search(r"hashes of all (\d+) Go files\.", summary)
    counts = re.search(
        r"(\d+) files match the published module, (\d+) are adapted and (\d+) are local additions\.",
        summary,
    )
    expected = (
        sum(row["comparison"] == "unchanged" for row in rows),
        sum(row["comparison"] in ("modified", "line_endings") for row in rows),
        sum(row["comparison"] == "added" for row in rows),
    )
    if (
        total is None
        or counts is None
        or int(total.group(1)) != len(rows)
        or tuple(map(int, counts.groups())) != expected
    ):
        raise ValueError(f"adaptation summary differs from provenance inventory: {module}")


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    try:
        for relative, revision, license_id in MODULES:
            count = validate(root / relative, revision, license_id)
            if relative == "third_party/nosql":
                validate_summary(root / relative)
            print(f"{relative}: {count} Go files verified")
    except (OSError, UnicodeError, ValueError) as error:
        print(f"included source provenance: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
