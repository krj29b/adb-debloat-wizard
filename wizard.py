# /// script
# requires-python = ">=3.12"
# dependencies = [
#   "httpx>=0.28",
#   "pydantic>=2.10",
#   "pyyaml>=6.0",
#   "rich>=13.9",
#   "questionary>=2.0",
#   "textual>=8.2,<9",
# ]
# ///
"""Standalone PEP 723 launcher for adb-debloat-wizard."""

from __future__ import annotations

import sys
from pathlib import Path


def _ensure_src_on_path() -> None:
    src_dir = Path(__file__).resolve().parent / "src"
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))


def main() -> None:
    _ensure_src_on_path()
    from adb_debloat_wizard.cli import main as cli_main

    cli_main()


if __name__ == "__main__":
    main()
