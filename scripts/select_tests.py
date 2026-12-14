#!/usr/bin/env python3
"""Change-aware targeted pytest selector backed by scripts/tests-impact.toml."""

from __future__ import annotations

import argparse
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence

    from scripts.repo_map import SymbolRecord

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MAPPING_PATH = REPO_ROOT / "scripts" / "tests-impact.toml"


class ImpactMapError(Exception):
    """Raised when the test-impact mapping file is missing, malformed, or stale."""


class GitChangeError(Exception):
    """Raised when Git change detection fails."""


@dataclass(frozen=True, slots=True)
class TestPlan:
    """Resolved test selection plan and fallback metadata."""

    changed_paths: tuple[str, ...]
    selectors: tuple[str, ...]
    full_suite: bool
    reason: str | None = None


def _read_file_symbols(path: Path, display_path: str) -> list[SymbolRecord]:
    repo_root_str = str(REPO_ROOT)
    if repo_root_str not in sys.path:
        sys.path.insert(0, repo_root_str)
    from scripts.repo_map import ParseSourceError, read_symbols

    try:
        return read_symbols(path, display_path=display_path)
    except ParseSourceError as exc:
        raise ImpactMapError(str(exc)) from exc


def _has_valid_segments(parts: list[str]) -> bool:
    if ":" in parts[0]:
        return False
    return all(part not in {"", ".", ".."} for part in parts)


def _validate_rel_posix_path(raw: object, *, allow_dir_prefix: bool) -> str:
    if not isinstance(raw, str) or not raw:
        raise ImpactMapError(f"invalid path key: {raw!r}")
    if any(token in raw for token in ("\\", "//")) or raw.startswith("/"):
        raise ImpactMapError(f"invalid relative POSIX path: {raw!r}")
    if not allow_dir_prefix and raw.endswith("/"):
        raise ImpactMapError(f"expected file path, got directory prefix: {raw!r}")
    if not _has_valid_segments(raw.removesuffix("/").split("/")):
        raise ImpactMapError(f"invalid relative POSIX path: {raw!r}")
    return raw


def _resolve_test_file(rel_file: str, selector: str, repo_root: Path) -> Path:
    root_resolved = repo_root.resolve()
    file_path = (root_resolved / rel_file).resolve()
    try:
        file_path.relative_to(root_resolved)
    except ValueError as exc:
        raise ImpactMapError(f"selector escapes repository root: {selector!r}") from exc
    if not file_path.is_file() or file_path.suffix != ".py":
        raise ImpactMapError(f"selector target file not found: {selector!r}")
    return file_path


def _selector_matches_symbols(parts: list[str], symbols: Sequence[SymbolRecord]) -> bool:
    if len(parts) == 1:
        return any(sym.is_test for sym in symbols)
    if len(parts) == 2:
        return any(sym.name == parts[1] and sym.is_test for sym in symbols)
    qualified = f"{parts[1]}.{parts[2]}"
    return any(
        sym.name == qualified and sym.is_test and sym.kind in {"method", "async_method"}
        for sym in symbols
    )


def _validate_selector(
    selector: object,
    repo_root: Path,
    symbol_cache: dict[str, list[SymbolRecord]],
) -> str:
    if not isinstance(selector, str) or not selector:
        raise ImpactMapError(f"invalid test selector: {selector!r}")
    parts = selector.split("::")
    if len(parts) > 3 or not all(parts):
        raise ImpactMapError(f"invalid test selector syntax: {selector!r}")

    rel_file = _validate_rel_posix_path(parts[0], allow_dir_prefix=False)
    file_path = _resolve_test_file(rel_file, selector, repo_root)
    symbols = symbol_cache.get(rel_file)
    if symbols is None:
        symbols = _read_file_symbols(file_path, rel_file)
        symbol_cache[rel_file] = symbols
    if not _selector_matches_symbols(parts, symbols):
        raise ImpactMapError(f"selector not found in test suite: {selector!r}")
    return selector


def load_impact_map(mapping_path: Path, repo_root: Path) -> dict[str, tuple[str, ...]]:
    """Load and validate ``[impact]`` mappings against live test symbols."""
    try:
        raw_bytes = mapping_path.read_bytes()
    except OSError as exc:
        raise ImpactMapError(f"could not read mapping file: {mapping_path}") from exc
    try:
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ImpactMapError(f"invalid TOML in {mapping_path}: {exc}") from exc

    impact_section = parsed.get("impact")
    if not isinstance(impact_section, dict):
        raise ImpactMapError("mapping file must define an [impact] table")

    symbol_cache: dict[str, list[SymbolRecord]] = {}
    validated: dict[str, tuple[str, ...]] = {}
    for raw_key, raw_selectors in impact_section.items():
        key = _validate_rel_posix_path(raw_key, allow_dir_prefix=True)
        if not isinstance(raw_selectors, list) or not raw_selectors:
            raise ImpactMapError(f"mapping for {key!r} must be a non-empty selector list")
        selectors = tuple(
            _validate_selector(item, repo_root, symbol_cache) for item in raw_selectors
        )
        validated[key] = selectors
    return validated


def _run_git(repo_root: Path, args: Sequence[str]) -> bytes:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=repo_root,
            check=False,
            capture_output=True,
        )
    except OSError as exc:
        raise GitChangeError(f"failed to invoke git: {exc}") from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        detail = f": {err}" if err else ""
        raise GitChangeError(f"git {' '.join(args[:2])} failed{detail}")
    return proc.stdout


def _decode_z_paths(raw: bytes) -> list[str]:
    text = raw.decode("utf-8", errors="strict")
    return [entry.replace("\\", "/") for entry in text.split("\0") if entry]


def changed_paths(repo_root: Path, *, base_ref: str | None = None) -> tuple[str, ...]:
    """Return sorted changed repository-relative POSIX paths across Git states."""
    collected: set[str] = set()
    git_queries: list[list[str]] = [
        [
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            "--ignore-submodules=none",
            "--",
        ],
        [
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            "--ignore-submodules=none",
            "--cached",
            "--",
        ],
        ["ls-files", "--others", "--exclude-standard", "-z"],
    ]
    for query in git_queries:
        collected.update(_decode_z_paths(_run_git(repo_root, query)))

    if base_ref is not None:
        base_commit = (
            _run_git(
                repo_root,
                ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{base_ref}^{{commit}}"],
            )
            .decode("utf-8", errors="strict")
            .strip()
        )
        merge_base = (
            _run_git(repo_root, ["merge-base", base_commit, "HEAD"])
            .decode("utf-8", errors="strict")
            .strip()
        )
        base_diff = _run_git(
            repo_root,
            [
                "diff",
                "--name-only",
                "-z",
                "--no-renames",
                "--no-ext-diff",
                "--ignore-submodules=none",
                f"{merge_base}..HEAD",
                "--",
            ],
        )
        collected.update(_decode_z_paths(base_diff))

    return tuple(sorted(collected))


def deduplicate_selectors(selectors: Iterable[str]) -> tuple[str, ...]:
    """Sort selectors deterministically and drop selectors subsumed by a broader parent."""
    unique = sorted(set(selectors))
    kept: list[str] = []
    for candidate in unique:
        if any(candidate.startswith(f"{parent}::") for parent in kept):
            continue
        kept.append(candidate)
    return tuple(kept)


def _match_path_selectors(
    path: str,
    exact_map: dict[str, tuple[str, ...]],
    prefix_items: Sequence[tuple[str, tuple[str, ...]]],
) -> list[str]:
    matched: list[str] = []
    if path in exact_map:
        matched.extend(exact_map[path])
    for prefix, selectors in prefix_items:
        if path.startswith(prefix):
            matched.extend(selectors)
    return matched


def _collect_impact_matches(
    changed: Sequence[str],
    impact_map: dict[str, tuple[str, ...]],
) -> tuple[list[str], list[str]]:
    exact_map = {k: v for k, v in impact_map.items() if not k.endswith("/")}
    prefix_items = tuple((k, v) for k, v in impact_map.items() if k.endswith("/"))
    matched: list[str] = []
    unmapped: list[str] = []
    for path in changed:
        selectors = _match_path_selectors(path, exact_map, prefix_items)
        if not selectors:
            unmapped.append(path)
        else:
            matched.extend(selectors)
    return matched, unmapped


def plan_tests(
    repo_root: Path = REPO_ROOT,
    *,
    mapping_path: Path | None = None,
    base_ref: str | None = None,
) -> TestPlan:
    """Compute a fail-safe targeted or full-suite test plan from Git changes."""
    map_file = mapping_path or (repo_root / "scripts" / "tests-impact.toml")
    try:
        impact_map = load_impact_map(map_file, repo_root)
    except ImpactMapError as exc:
        return TestPlan((), (), full_suite=True, reason=str(exc))

    try:
        changed = changed_paths(repo_root, base_ref=base_ref)
    except GitChangeError as exc:
        return TestPlan((), (), full_suite=True, reason=str(exc))

    if not changed:
        return TestPlan((), (), full_suite=False, reason=None)

    matched, unmapped = _collect_impact_matches(changed, impact_map)
    if unmapped:
        return TestPlan(
            changed, (), full_suite=True, reason=f"unmapped paths: {', '.join(unmapped)}"
        )

    return TestPlan(changed, deduplicate_selectors(matched), full_suite=False, reason=None)


def build_pytest_command(plan: TestPlan) -> list[str]:
    """Build the compact pytest command through ``uv``."""
    if plan.full_suite:
        return ["uv", "run", "pytest", "-q"]
    return ["uv", "run", "pytest", "-q", *plan.selectors]


def format_plan(plan: TestPlan) -> str:
    """Render a concise human- and agent-readable summary of ``plan``."""
    if not plan.full_suite and not plan.selectors:
        return "No changes detected."
    if plan.full_suite:
        return f"Full unit suite ({plan.reason})"
    lines = ["Targeted tests:", *(f"  {selector}" for selector in plan.selectors)]
    return "\n".join(lines)


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Select or run targeted pytest tests from Git changes."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Print test plan without running.")
    mode.add_argument("--run", action="store_true", help="Execute planned tests via uv pytest.")
    parser.add_argument(
        "--base",
        default=None,
        help="Include commits on HEAD since git merge-base <ref> HEAD.",
    )
    return parser.parse_args(argv)


def main(
    argv: Sequence[str] | None = None,
    *,
    repo_root: Path = REPO_ROOT,
    mapping_path: Path | None = None,
    runner: Callable[[list[str], Path], int] | None = None,
) -> int:
    """CLI entrypoint for test selection and execution."""
    args = _parse_args(argv)
    plan = plan_tests(repo_root, mapping_path=mapping_path, base_ref=args.base)
    print(format_plan(plan))
    if not args.run or (not plan.full_suite and not plan.selectors):
        return 0
    cmd = build_pytest_command(plan)
    if runner is not None:
        return runner(cmd, repo_root)
    return subprocess.run(cmd, cwd=repo_root, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
