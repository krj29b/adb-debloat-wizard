"""Interactive Android ADB privacy/bloatware audit and debloat wizard."""

from __future__ import annotations

import tomllib
from importlib.metadata import PackageNotFoundError, version as _metadata_version
from pathlib import Path

from adb_debloat_wizard.models import RECOVERY_SCHEMA_VERSION

PACKAGE_NAME = "adb-debloat-wizard"

__all__ = ["PACKAGE_NAME", "RECOVERY_SCHEMA_VERSION", "__version__", "get_version"]


def get_version() -> str:
    """Return the package version from installed distribution metadata or pyproject.toml."""
    try:
        return _metadata_version(PACKAGE_NAME)
    except PackageNotFoundError:
        pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
        if pyproject.is_file():
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            raw = data.get("project", {}).get("version")
            if isinstance(raw, str) and raw.strip():
                return raw.strip()
        return "0.0.0+unknown"


__version__ = get_version()
