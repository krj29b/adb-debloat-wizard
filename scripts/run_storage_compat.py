#!/usr/bin/env python3
"""Run the storage and recovery compatibility suites and emit a JSON summary."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

COMPAT_SUITES: tuple[str, ...] = (
    "tests/test_storage_compat.py",
    "tests/test_storage_core.py",
    "tests/test_history_cli.py",
    "tests/test_recovery.py",
)


def build_compat_summary(os_name: str) -> dict[str, object]:
    """Build sanitized compatibility summary metadata using the project interpreter."""
    from adb_debloat_wizard import RECOVERY_SCHEMA_VERSION, __version__
    from adb_debloat_wizard.storage import CURRENT_SCHEMA_VERSION

    return {
        "os": os_name,
        "app_version": __version__,
        "sqlite_schema_version": CURRENT_SCHEMA_VERSION,
        "recovery_schema_version": RECOVERY_SCHEMA_VERSION,
        "suites": list(COMPAT_SUITES),
        "status": "passed",
    }


def run_compat_suites(*, os_name: str, output_path: Path) -> dict[str, object]:
    """Execute the four compatibility suites with isolated temporary storage paths."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        env = dict(os.environ)
        env["ADB_DEBLOAT_WIZARD_DATA_DIR"] = str(tmp_path / "data")
        env["ADB_DEBLOAT_WIZARD_KEY_PATH"] = str(tmp_path / "keys" / "installation.key")
        subprocess.run(
            [sys.executable, "-m", "pytest", *COMPAT_SUITES],
            env=env,
            check=True,
        )

    summary = build_compat_summary(os_name)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run storage and recovery compatibility tests and write summary JSON."
    )
    parser.add_argument("--os", required=True, dest="os_name", help="Matrix OS identifier.")
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Destination JSON path for compatibility summary.",
    )
    args = parser.parse_args(argv)
    run_compat_suites(os_name=args.os_name, output_path=args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
