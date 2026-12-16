#!/usr/bin/env python3
"""Strict Quality Gate runner for adb-debloat-wizard.

Every step must exit 0. Static analysis and repository hygiene gates run concurrently
with buffered output so diagnostics never interleave, followed by the pytest suite.
"""

from __future__ import annotations

import ast
import json
import re
import string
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


_FORMATTER = string.Formatter()


def _extract_placeholders(template: str) -> set[str]:
    fields: set[str] = set()
    for _, field_name, _, _ in _FORMATTER.parse(template):
        if field_name is not None:
            fields.add(field_name.split(".", 1)[0].split("[", 1)[0])
    return fields


def _parse_catalog_placeholders(
    locale_name: str, data: dict[str, object]
) -> tuple[dict[str, set[str]], list[str]]:
    placeholders: dict[str, set[str]] = {}
    errors: list[str] = []
    for key, value in data.items():
        try:
            placeholders[str(key)] = _extract_placeholders(str(value))
        except ValueError as exc:
            errors.append(f"{locale_name} [{key}]: invalid format string ({exc})")
    return placeholders, errors


def _extract_t_call(py_file: Path, node: ast.Call) -> tuple[Path, int, str, set[str] | None] | None:
    if (
        isinstance(node.func, ast.Name)
        and node.func.id == "t"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    ):
        has_splat = any(kw.arg is None for kw in node.keywords)
        kwargs = None if has_splat else {kw.arg for kw in node.keywords if kw.arg is not None}
        return py_file, node.lineno, node.args[0].value, kwargs
    return None


def _collect_t_calls(source_dir: Path) -> list[tuple[Path, int, str, set[str] | None]]:
    calls: list[tuple[Path, int, str, set[str] | None]] = []
    for py_file in sorted(source_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                extracted = _extract_t_call(py_file, node)
                if extracted is not None:
                    calls.append(extracted)
    return calls


def _check_t_call_kwargs(
    calls: list[tuple[Path, int, str, set[str] | None]],
    en_keys: set[str],
    en_placeholders: dict[str, set[str]],
) -> list[str]:
    errors: list[str] = []
    missing_keys = sorted({key for _, _, key, _ in calls if key not in en_keys})
    if missing_keys:
        errors.append(f"src/ references t() keys missing from en.yml: {missing_keys}")
    for py_file, lineno, key, passed in calls:
        if key not in en_keys or passed is None:
            continue
        expected = en_placeholders.get(key, set())
        if passed != expected:
            errors.append(
                f"{py_file.name}:{lineno} t({key!r}) kwargs {sorted(passed)} != "
                f"en.yml placeholders {sorted(expected)}"
            )
    return errors


def _compare_locale_catalog(
    locale_name: str,
    data: dict[str, object],
    en_keys: set[str],
    en_placeholders: dict[str, set[str]],
) -> list[str]:
    keys = set(data.keys())
    errors: list[str] = []
    missing = sorted(en_keys - keys)
    extra = sorted(keys - en_keys)
    if missing:
        errors.append(f"{locale_name}: missing keys: {missing}")
    if extra:
        errors.append(f"{locale_name}: extra keys not in en.yml: {extra}")

    placeholders, parse_errors = _parse_catalog_placeholders(locale_name, data)
    errors.extend(parse_errors)
    for key in sorted(keys & en_keys):
        if key in placeholders and placeholders[key] != en_placeholders.get(key, set()):
            errors.append(
                f"{locale_name} [{key}]: placeholders {sorted(placeholders[key])} != "
                f"en.yml {sorted(en_placeholders.get(key, set()))}"
            )
    return errors


def _check_locale_parity(
    locales_dir: Path, source_dir: Path | None = None
) -> tuple[list[str], int, int]:
    en_data = yaml.safe_load((locales_dir / "en.yml").read_text(encoding="utf-8")) or {}
    en_keys = set(en_data.keys())
    en_placeholders, errors = _parse_catalog_placeholders("en.yml", en_data)

    for locale_path in sorted(locales_dir.glob("*.yml")):
        if locale_path.name == "en.yml":
            continue
        data = yaml.safe_load(locale_path.read_text(encoding="utf-8")) or {}
        errors.extend(_compare_locale_catalog(locale_path.name, data, en_keys, en_placeholders))

    calls = _collect_t_calls(ROOT / "src" if source_dir is None else source_dir)
    errors.extend(_check_t_call_kwargs(calls, en_keys, en_placeholders))
    return errors, len(en_keys), len(calls)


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
        f"PASS: {len(list(locales_dir.glob('*.yml')))} locales in 100% key & placeholder parity "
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
