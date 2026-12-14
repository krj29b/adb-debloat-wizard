"""Configuration resolution across explicit --config, per-user path, and bundled defaults."""

from __future__ import annotations

import os
import sys
from importlib.resources import files
from pathlib import Path

import yaml

from adb_debloat_wizard.models import WrapperConfig

CONFIG_FILENAME = "config.yml"
APP_DIR_NAME = "adb-debloat-wizard"


class ConfigNotFoundError(FileNotFoundError):
    """Raised when an explicit --config path does not exist."""


def _windows_appdata() -> Path:
    raw = os.environ.get("APPDATA", "").strip()
    if raw:
        return Path(raw)
    return Path.home() / "AppData" / "Roaming"


def _posix_xdg_config_home() -> Path:
    raw = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if raw:
        candidate = Path(raw)
        if candidate.is_absolute():
            return candidate
    return Path.home() / ".config"


def resolve_user_config_path() -> Path:
    """Return the OS-specific per-user configuration file path."""
    if sys.platform == "win32":
        return _windows_appdata() / APP_DIR_NAME / CONFIG_FILENAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_DIR_NAME / CONFIG_FILENAME
    return _posix_xdg_config_home() / APP_DIR_NAME / CONFIG_FILENAME


def load_bundled_config_text() -> str:
    """Load the packaged default config.yml contents via importlib.resources."""
    return files("adb_debloat_wizard").joinpath(CONFIG_FILENAME).read_text(encoding="utf-8")


def load_config_text(explicit_path: Path | None = None) -> tuple[str, str]:
    """Resolve configuration text in priority order: explicit > per-user > bundled defaults.

    Unrequested working-directory config.yml files are intentionally ignored because
    they can define executable CLI agent commands.
    """
    if explicit_path is not None:
        if not explicit_path.is_file():
            raise ConfigNotFoundError(f"Configuration file not found: {explicit_path}")
        return explicit_path.read_text(encoding="utf-8"), str(explicit_path)

    user_path = resolve_user_config_path()
    if user_path.is_file():
        return user_path.read_text(encoding="utf-8"), str(user_path)

    return load_bundled_config_text(), "bundled defaults"


def load_wrapper_config(explicit_path: Path | None = None) -> WrapperConfig:
    """Load and validate WrapperConfig from the resolved configuration source."""
    raw_text, _ = load_config_text(explicit_path)
    parsed = yaml.safe_load(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError("Configuration root must be a YAML mapping.")
    return WrapperConfig.model_validate(parsed)


def read_language_from_config(explicit_path: Path | None = None) -> str | None:
    """Read the configured language string safely without failing on missing/bad config."""
    try:
        raw_text, _ = load_config_text(explicit_path)
        parsed = yaml.safe_load(raw_text)
    except (ConfigNotFoundError, OSError, yaml.YAMLError):
        return None
    if isinstance(parsed, dict) and isinstance(parsed.get("language"), str):
        lang = parsed["language"].strip()
        return lang or None
    return None
