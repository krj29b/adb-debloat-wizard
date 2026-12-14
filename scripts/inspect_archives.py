#!/usr/bin/env python3
"""Independent archive member and payload inspector for wheel and sdist builds."""

from __future__ import annotations

import argparse
import re
import sys
import tarfile
import zipfile
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

SQLITE_MAGIC = b"SQLite format 3\x00"
REQUIRED_LOCALES: tuple[str, ...] = ("de", "en", "es", "fr", "it", "pl")

FORBIDDEN_ARCHIVE_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:"
    r"\.spec(?:/|$)"
    r"|\.venv(?:/|$)"
    r"|__pycache__(?:/|$)"
    r"|.*\.py[oc]$"
    r"|android_audit(?:/|$)"
    r"|audits(?:/|$)"
    r"|audit_result\.(?:json|md)$"
    r"|rollback_.*\.json$"
    r"|dump_meta\.json$"
    r"|.*\.sqlite$"
    r"|.*\.sqlite3(?:[.-].*)?$"
    r"|.*\.db(?:[.-].*)?$"
    r"|.*-(?:wal|shm|journal)$"
    r"|.*\.bak(?:\..*)?$"
    r"|installation\.key$"
    r"|.*\.key$"
    r"|.*\.pem$"
    r"|\.env(?:\..*)?$"
    r"|.*\.(?:local|private)\.ya?ml$"
    r")"
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _validate_raw_member_path(raw_name: str) -> str | None:
    if not raw_name:
        return "Empty archive member path"
    if "\\" in raw_name or raw_name.startswith("/") or _WINDOWS_DRIVE_RE.match(raw_name):
        return f"Unsafe or non-relative archive path: {raw_name}"
    parts = PurePosixPath(raw_name).parts
    if ".." in parts:
        return f"Path traversal in archive member: {raw_name}"
    return None


def _check_member_safety(rel_path: str, header: bytes) -> list[str]:
    errors: list[str] = []
    if FORBIDDEN_ARCHIVE_PATH_RE.search(rel_path):
        errors.append(f"Forbidden member path in archive: {rel_path}")
    if header.startswith(SQLITE_MAGIC):
        errors.append(f"SQLite database magic bytes detected in member: {rel_path}")
    return errors


def _required_wheel_paths() -> tuple[str, ...]:
    return (
        "adb_debloat_wizard/config.yml",
        "adb_debloat_wizard/prompt.md",
        *(f"adb_debloat_wizard/locales/{lang}.yml" for lang in REQUIRED_LOCALES),
    )


def _required_sdist_paths() -> tuple[str, ...]:
    return (
        "config.yml",
        "src/adb_debloat_wizard/prompt.md",
        *(f"src/adb_debloat_wizard/locales/{lang}.yml" for lang in REQUIRED_LOCALES),
    )


def _missing_asset_errors(present: set[str], required: tuple[str, ...], kind: str) -> list[str]:
    return [f"Missing required {kind} asset: {item}" for item in required if item not in present]


def _inspect_wheel(archive_path: Path) -> list[str]:
    errors: list[str] = []
    present: set[str] = set()
    try:
        with zipfile.ZipFile(archive_path) as zf:
            for info in zf.infolist():
                path_err = _validate_raw_member_path(info.filename)
                if path_err is not None:
                    errors.append(path_err)
                    continue
                if info.is_dir():
                    continue
                rel = info.filename.lstrip("./")
                present.add(rel)
                with zf.open(info, "r") as handle:
                    header = handle.read(len(SQLITE_MAGIC))
                errors.extend(_check_member_safety(rel, header))
    except (zipfile.BadZipFile, OSError) as exc:
        return [f"Failed to read wheel {archive_path}: {exc}"]
    errors.extend(_missing_asset_errors(present, _required_wheel_paths(), "wheel"))
    return errors


def _strip_sdist_root(
    raw_name: str, expected_root: str | None
) -> tuple[str | None, str | None, str | None]:
    normalized = raw_name.rstrip("/")
    if normalized.startswith("./"):
        normalized = normalized[2:]
    if not normalized or normalized == ".":
        return expected_root, None, None
    parts = PurePosixPath(normalized).parts
    root = parts[0]
    if expected_root is None:
        expected_root = root
    elif root != expected_root:
        return expected_root, None, f"Unexpected sdist top-level directory '{root}' in: {raw_name}"
    if len(parts) == 1:
        return expected_root, None, None
    return expected_root, "/".join(parts[1:]), None


def _inspect_sdist_member(
    tf: tarfile.TarFile,
    member: tarfile.TarInfo,
    expected_root: str | None,
) -> tuple[str | None, str | None, list[str]]:
    path_err = _validate_raw_member_path(member.name)
    if path_err is not None:
        return expected_root, None, [path_err]
    if not (member.isfile() or member.isdir()):
        return expected_root, None, [f"Unsupported tar member type (link/special): {member.name}"]
    expected_root, rel, root_err = _strip_sdist_root(member.name, expected_root)
    if root_err is not None:
        return expected_root, None, [root_err]
    if member.isdir() or rel is None:
        return expected_root, None, []
    header = b""
    extracted = tf.extractfile(member)
    if extracted is not None:
        with extracted:
            header = extracted.read(len(SQLITE_MAGIC))
    return expected_root, rel, _check_member_safety(rel, header)


def _inspect_sdist(archive_path: Path) -> list[str]:
    errors: list[str] = []
    present: set[str] = set()
    expected_root: str | None = None
    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                expected_root, rel, member_errors = _inspect_sdist_member(tf, member, expected_root)
                errors.extend(member_errors)
                if rel is not None:
                    present.add(rel)
    except (tarfile.TarError, OSError) as exc:
        return [f"Failed to read sdist {archive_path}: {exc}"]
    errors.extend(_missing_asset_errors(present, _required_sdist_paths(), "sdist"))
    return errors


def inspect_archive(archive_path: Path) -> list[str]:
    """Validate a built wheel or source archive without executing package code."""
    if not archive_path.is_file():
        return [f"Archive not found: {archive_path}"]
    name = archive_path.name.lower()
    if name.endswith(".whl"):
        return _inspect_wheel(archive_path)
    if name.endswith(".tar.gz"):
        return _inspect_sdist(archive_path)
    return [f"Unsupported archive format: {archive_path.name}"]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inspect built wheel and sdist archives for prohibited files and missing assets."
    )
    parser.add_argument("archives", nargs="+", type=Path, help="Paths to .whl or .tar.gz archives")
    args = parser.parse_args(list(argv) if argv is not None else None)

    failed = False
    for archive in args.archives:
        errors = inspect_archive(archive)
        if errors:
            failed = True
            print(f"[FAILED] {archive}:", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
        else:
            print(f"[OK] {archive}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
