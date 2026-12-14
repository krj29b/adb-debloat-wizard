#!/usr/bin/env python3
"""Validate release version, tag, commit, changelog, metadata, and built archives."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.inspect_archives import find_wheel_and_sdist, inspect_archive, read_archive_metadata

EXPECTED_PROJECT_NAME = "adb-debloat-wizard"
EXPECTED_LICENSE = "MIT"
DEFAULT_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True, slots=True)
class ReleaseInfo:
    version: str
    is_prerelease: bool
    tag: str
    notes: str


def validate_canonical_version(raw: str) -> Version:
    """Parse and validate a canonical PEP 440 non-dev, non-local version."""
    stripped = raw.strip()
    try:
        parsed = Version(stripped)
    except InvalidVersion as exc:
        raise ValueError(f"Invalid PEP 440 version {raw!r}: {exc}") from exc
    if parsed.local is not None:
        raise ValueError(f"Local version segments are not allowed for releases: {raw!r}")
    if parsed.is_devrelease:
        raise ValueError(f"Development versions are not allowed for releases: {raw!r}")
    if str(parsed) != stripped:
        raise ValueError(f"Version must be canonical PEP 440 ({str(parsed)!r} != {stripped!r})")
    return parsed


def _parse_pep723_metadata(script_path: Path) -> dict[str, Any]:
    lines = script_path.read_text(encoding="utf-8").splitlines()
    block: list[str] = []
    in_block = False
    for line in lines:
        if line.strip() == "# /// script":
            in_block = True
            continue
        if in_block and line.strip() == "# ///":
            return tomllib.loads("\n".join(block))
        if in_block:
            if line.startswith("# "):
                block.append(line[2:])
            elif line == "#":
                block.append("")
            else:
                raise ValueError(f"Malformed PEP 723 metadata line in {script_path}: {line!r}")
    raise ValueError(f"Missing PEP 723 '# /// script' block in {script_path}")


def _validate_project_fields(root: Path, project: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if canonicalize_name(str(project.get("name", ""))) != EXPECTED_PROJECT_NAME:
        errors.append(f"Unexpected project.name: {project.get('name')!r}")
    if project.get("license") != EXPECTED_LICENSE:
        errors.append(
            f"Expected project.license == {EXPECTED_LICENSE!r}, got {project.get('license')!r}"
        )
    if project.get("license-files") != ["LICENSE"]:
        errors.append(
            f"Expected project.license-files == ['LICENSE'], got {project.get('license-files')!r}"
        )
    if not (root / "LICENSE").is_file():
        errors.append("Missing LICENSE file at repository root")
    if not project.get("requires-python"):
        errors.append("Missing project.requires-python")
    if not project.get("urls"):
        errors.append("Missing [project.urls] metadata")
    if not project.get("classifiers"):
        errors.append("Missing project.classifiers metadata")
    return errors


def _validate_wizard_sync(root: Path, project: dict[str, Any]) -> list[str]:
    wizard_path = root / "wizard.py"
    if not wizard_path.is_file():
        return [f"Missing standalone launcher: {wizard_path}"]
    try:
        script_meta = _parse_pep723_metadata(wizard_path)
    except (ValueError, tomllib.TOMLDecodeError) as exc:
        return [str(exc)]

    errors: list[str] = []
    if script_meta.get("requires-python") != project.get("requires-python"):
        errors.append(
            "wizard.py requires-python does not match pyproject.toml: "
            f"{script_meta.get('requires-python')!r} != {project.get('requires-python')!r}"
        )
    if list(script_meta.get("dependencies", [])) != list(project.get("dependencies", [])):
        errors.append("wizard.py dependencies do not match pyproject.toml [project.dependencies]")
    return errors


def extract_changelog_section(changelog_path: Path, version: str) -> str | None:
    """Return the trimmed Markdown body for `## [<version>]` from CHANGELOG.md."""
    if not changelog_path.is_file():
        return None
    header_re = re.compile(rf"^##\s+\[{re.escape(version)}\](?:\s+-.*)?\s*$")
    next_section_re = re.compile(r"^##\s+\[")
    collecting = False
    lines: list[str] = []
    for line in changelog_path.read_text(encoding="utf-8").splitlines():
        if not collecting:
            if header_re.match(line):
                collecting = True
            continue
        if next_section_re.match(line):
            break
        lines.append(line)
    if not collecting:
        return None
    body = "\n".join(lines).strip()
    return body or None


def _validate_archive_metadata(
    archive: Path,
    expected_version: str,
    expected_requires_python: str,
) -> list[str]:
    try:
        meta = read_archive_metadata(archive)
    except (ValueError, OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        return [str(exc)]

    errors: list[str] = []
    name = meta.get("Name", "")
    if canonicalize_name(name) != EXPECTED_PROJECT_NAME:
        errors.append(f"{archive.name}: metadata Name {name!r} != {EXPECTED_PROJECT_NAME!r}")
    if meta.get("Version") != expected_version:
        errors.append(
            f"{archive.name}: metadata Version {meta.get('Version')!r} != {expected_version!r}"
        )
    if meta.get("Requires-Python") != expected_requires_python:
        errors.append(
            f"{archive.name}: Requires-Python {meta.get('Requires-Python')!r} != {expected_requires_python!r}"
        )
    if meta.get("License-Expression") != EXPECTED_LICENSE:
        errors.append(
            f"{archive.name}: License-Expression {meta.get('License-Expression')!r} != {EXPECTED_LICENSE!r}"
        )
    return errors


def validate_dist_directory(
    dist_dir: Path,
    expected_version: str,
    expected_requires_python: str,
) -> list[str]:
    """Ensure dist_dir has strictly one wheel and one sdist matching project metadata."""
    try:
        archives = find_wheel_and_sdist(dist_dir)
    except (FileNotFoundError, ValueError) as exc:
        return [str(exc)]

    errors: list[str] = []
    for archive in archives:
        errors.extend(inspect_archive(archive))
        errors.extend(
            _validate_archive_metadata(archive, expected_version, expected_requires_python)
        )
    return errors


def _validate_git_commit(root: Path, expected_commit: str) -> str | None:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if proc.returncode != 0:
        return f"Failed to resolve HEAD commit: {proc.stderr.strip()}"
    actual = proc.stdout.strip()
    if actual != expected_commit.strip():
        return f"HEAD commit {actual} does not match expected commit {expected_commit}"
    return None


def _resolve_release_notes(
    root: Path, canonical_version: str, allow_unreleased: bool
) -> tuple[str, list[str]]:
    notes = extract_changelog_section(root / "CHANGELOG.md", canonical_version)
    if notes is not None:
        return notes, []
    if allow_unreleased:
        return f"Unreleased staging build for {canonical_version}.", []
    return "", [f"CHANGELOG.md is missing a non-empty section for [{canonical_version}]"]


def validate_release(
    *,
    root: Path = DEFAULT_ROOT,
    tag: str | None = None,
    expected_commit: str | None = None,
    dist_dir: Path | None = None,
    allow_unreleased: bool = False,
) -> tuple[ReleaseInfo | None, list[str]]:
    """Run all release metadata, tag, commit, changelog, and distribution checks."""
    pyproject_path = root / "pyproject.toml"
    if not pyproject_path.is_file():
        return None, [f"Missing pyproject.toml in {root}"]

    project = tomllib.loads(pyproject_path.read_text(encoding="utf-8")).get("project", {})
    try:
        parsed = validate_canonical_version(str(project.get("version", "")))
    except ValueError as exc:
        return None, [str(exc)]

    canonical_version = str(parsed)
    expected_tag = f"v{canonical_version}"
    errors: list[str] = []
    if tag is not None and tag != expected_tag:
        errors.append(f"Release tag {tag!r} does not match project version tag {expected_tag!r}")
    if expected_commit is not None:
        commit_err = _validate_git_commit(root, expected_commit)
        if commit_err is not None:
            errors.append(commit_err)

    errors.extend(_validate_project_fields(root, project))
    errors.extend(_validate_wizard_sync(root, project))
    notes, note_errors = _resolve_release_notes(root, canonical_version, allow_unreleased)
    errors.extend(note_errors)

    if dist_dir is not None:
        errors.extend(
            validate_dist_directory(
                dist_dir, canonical_version, str(project.get("requires-python", ""))
            )
        )

    if errors:
        return None, errors
    return (
        ReleaseInfo(
            version=canonical_version,
            is_prerelease=parsed.is_prerelease,
            tag=expected_tag,
            notes=notes,
        ),
        [],
    )


def _write_outputs(
    info: ReleaseInfo,
    extract_notes: Path | None,
    github_output: Path | None,
) -> None:
    if extract_notes is not None:
        extract_notes.parent.mkdir(parents=True, exist_ok=True)
        extract_notes.write_text(info.notes + "\n", encoding="utf-8")
    if github_output is not None:
        lines = (
            f"version={info.version}",
            f"is_prerelease={'true' if info.is_prerelease else 'false'}",
            f"tag={info.tag}",
        )
        with github_output.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(lines) + "\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate release version, tag, changelog, metadata, and built archives."
    )
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--tag", type=str, default=None)
    parser.add_argument("--expected-commit", type=str, default=None)
    parser.add_argument("--dist-dir", type=Path, default=None)
    parser.add_argument("--allow-unreleased", action="store_true")
    parser.add_argument("--extract-notes", type=Path, default=None)
    parser.add_argument("--github-output", type=Path, default=None)
    args = parser.parse_args(list(argv) if argv is not None else None)

    info, errors = validate_release(
        root=args.root,
        tag=args.tag,
        expected_commit=args.expected_commit,
        dist_dir=args.dist_dir,
        allow_unreleased=args.allow_unreleased,
    )
    if errors or info is None:
        for err in errors:
            print(f"[FAILED] {err}", file=sys.stderr)
        return 1

    _write_outputs(info, args.extract_notes, args.github_output)
    print(f"[OK] Release check passed: version={info.version} prerelease={info.is_prerelease}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
