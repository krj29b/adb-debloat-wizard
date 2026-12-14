#!/usr/bin/env python3
"""Strict Quality Gate runner for adb-debloat-wizard.

Every step must exit 0. Static analysis and repository hygiene gates run concurrently
with buffered output so diagnostics never interleave, followed by the pytest suite.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

if TYPE_CHECKING:
    from collections.abc import Callable

ROOT = Path(__file__).resolve().parents[1]
RADON_ALLOWED_RANKS = frozenset({"A", "B"})
FORBIDDEN_TRACKED_RE = re.compile(
    r"(?i)(?:^|/)(?:"
    r"android_audit/"
    r"|audits/"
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


@dataclass(frozen=True, slots=True)
class GateResult:
    name: str
    returncode: int
    stdout: str
    stderr: str
    elapsed_s: float


@dataclass(frozen=True, slots=True)
class GateStep:
    name: str
    run: Callable[[], GateResult]


def _command(name: str, cmd: list[str]) -> GateStep:
    def run() -> GateResult:
        t0 = time.monotonic()
        proc = subprocess.run(cmd, cwd=ROOT, check=False, capture_output=True, text=True)
        return GateResult(
            name=name,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            elapsed_s=time.monotonic() - t0,
        )

    return GateStep(name=name, run=run)


def _radon_gate() -> GateResult:
    """Fail when any function, method, or class is graded C or worse by radon."""
    name = "Radon Cyclomatic Complexity Gate (Grade A/B only)"
    t0 = time.monotonic()
    proc = subprocess.run(
        ["uv", "run", "radon", "cc", "src", "wizard.py", "scripts", "-j"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return GateResult(name, proc.returncode, proc.stdout, proc.stderr, time.monotonic() - t0)

    report: dict[str, list[dict[str, object]] | dict[str, str]] = json.loads(proc.stdout)
    offenders: list[str] = []
    for path, blocks in report.items():
        if isinstance(blocks, dict):
            offenders.append(f"{path}: radon error: {blocks.get('error')}")
            continue
        offenders.extend(
            f"{path}:{block['lineno']} {block['name']} rank {block['rank']} "
            f"(complexity {block['complexity']})"
            for block in blocks
            if block["rank"] not in RADON_ALLOWED_RANKS
        )
    block_count = sum(len(b) for b in report.values() if isinstance(b, list))
    lines = [*offenders, f"{block_count} blocks analysed, {len(offenders)} graded C or worse."]
    return GateResult(
        name, 1 if offenders else 0, "\n".join(lines) + "\n", "", time.monotonic() - t0
    )


def _collect_t_keys(source_dir: Path) -> set[str]:
    keys: set[str] = set()
    for py_file in sorted(source_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "t"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                keys.add(node.args[0].value)
    return keys


def _check_locale_parity(locales_dir: Path) -> tuple[list[str], int, int]:
    en_data = yaml.safe_load((locales_dir / "en.yml").read_text(encoding="utf-8")) or {}
    en_keys = set(en_data.keys())
    errors: list[str] = []

    for locale_path in sorted(locales_dir.glob("*.yml")):
        data = yaml.safe_load(locale_path.read_text(encoding="utf-8")) or {}
        keys = set(data.keys())
        missing = sorted(en_keys - keys)
        extra = sorted(keys - en_keys)
        if missing:
            errors.append(f"{locale_path.name}: missing keys: {missing}")
        if extra:
            errors.append(f"{locale_path.name}: extra keys not in en.yml: {extra}")

    used_keys = _collect_t_keys(ROOT / "src")
    missing_in_en = sorted(used_keys - en_keys)
    if missing_in_en:
        errors.append(f"src/ references t() keys missing from en.yml: {missing_in_en}")

    return errors, len(en_keys), len(used_keys)


def _check_git_hygiene() -> list[str]:
    git_ls = subprocess.run(
        ["git", "ls-files"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if git_ls.returncode != 0:
        return []
    return [
        f"Sensitive audit/rollback artifact tracked in git: {tracked}"
        for tracked in git_ls.stdout.splitlines()
        if FORBIDDEN_TRACKED_RE.search(tracked.replace("\\", "/"))
    ]


def _locale_and_hygiene_gate() -> GateResult:
    """Verify 100% locale key parity, t() key coverage, and no tracked sensitive files."""
    name = "Locale Parity & Repo Hygiene Gate"
    t0 = time.monotonic()
    locales_dir = ROOT / "src" / "adb_debloat_wizard" / "locales"
    locale_errors, en_count, used_count = _check_locale_parity(locales_dir)
    errors = [*locale_errors, *_check_git_hygiene()]

    if errors:
        return GateResult(name, 1, "\n".join(errors) + "\n", "", time.monotonic() - t0)

    summary = (
        f"PASS: {len(list(locales_dir.glob('*.yml')))} locales in 100% parity "
        f"({en_count} keys, {used_count} t() calls verified), 0 sensitive files tracked.\n"
    )
    return GateResult(name, 0, summary, "", time.monotonic() - t0)


STATIC_STEPS: tuple[GateStep, ...] = (
    _command(
        "Ruff Format Check",
        ["uv", "run", "ruff", "format", "--check", "src", "tests", "scripts", "wizard.py"],
    ),
    _command(
        "Ruff Lint & McCabe Complexity (<=10)",
        ["uv", "run", "ruff", "check", "src", "tests", "scripts", "wizard.py"],
    ),
    _command("Pyright Type Check", ["uv", "run", "pyright"]),
    GateStep("Radon Cyclomatic Complexity Gate (Grade A/B only)", _radon_gate),
    _command(
        "Unref Dead Code Check", ["uv", "run", "unref", "src", "tests", "scripts", "wizard.py"]
    ),
    GateStep("Locale Parity & Repo Hygiene Gate", _locale_and_hygiene_gate),
)

PYTEST_CMD: tuple[str, ...] = (
    "uv",
    "run",
    "pytest",
    "--cov=adb_debloat_wizard",
    "--cov-report=term-missing",
)


def _emit_result(result: GateResult) -> None:
    print(f"\n=== [GATE] {result.name} ({result.elapsed_s:.2f}s) ===", flush=True)
    if result.stdout:
        print(result.stdout, end="", flush=True)
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr, flush=True)


def _run_static_gates() -> int:
    with ThreadPoolExecutor(max_workers=len(STATIC_STEPS)) as pool:
        futures = [pool.submit(step.run) for step in STATIC_STEPS]
        results = [future.result() for future in futures]

    failed_name: str | None = None
    failed_code = 0
    for result in results:
        _emit_result(result)
        if result.returncode != 0 and failed_name is None:
            failed_name = result.name
            failed_code = result.returncode
    if failed_name is not None:
        print(f"\n[FAILED] Quality Gate halted at: {failed_name}", file=sys.stderr)
        return failed_code
    return 0


def main() -> int:
    t0 = time.monotonic()
    static_rc = _run_static_gates()
    if static_rc != 0:
        return static_rc

    print("\n=== [GATE] Pytest Offline Test Suite ===", flush=True)
    pytest_rc = subprocess.run(list(PYTEST_CMD), cwd=ROOT, check=False).returncode
    if pytest_rc != 0:
        print("\n[FAILED] Quality Gate halted at: Pytest Offline Test Suite", file=sys.stderr)
        return pytest_rc

    total_s = time.monotonic() - t0
    print(f"\n=== [PASSED] All adb-debloat-wizard Quality Gates succeeded in {total_s:.2f}s. ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
