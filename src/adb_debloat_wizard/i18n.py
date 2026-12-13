"""Internationalization (i18n) loader and CLI language detection."""

from __future__ import annotations

from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path

import yaml
from rich.console import Console

console = Console()


def default_locales_dir() -> Traversable:
    return files("adb_debloat_wizard").joinpath("locales")


def _read_locale_catalog(base_dir: Path | Traversable, filename: str) -> dict[str, str] | None:
    target = (
        base_dir.joinpath(filename) if isinstance(base_dir, Traversable) else base_dir / filename
    )
    if not target.is_file():
        return None
    data = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    return {str(k): str(v) for k, v in data.items()}


class Translator:
    def __init__(self, lang: str = "en", locales_dir: Path | Traversable | None = None) -> None:
        self.lang = lang.lower().strip() or "en"
        base_dir = locales_dir if locales_dir is not None else default_locales_dir()
        self.locales_dir = base_dir
        self._strings: dict[str, str] = {}
        self.missing_locale = False

        base_catalog = _read_locale_catalog(base_dir, "en.yml")
        if base_catalog is not None:
            self._strings.update(base_catalog)

        if self.lang != "en":
            target_catalog = _read_locale_catalog(base_dir, f"{self.lang}.yml")
            if target_catalog is not None:
                self._strings.update(target_catalog)
            else:
                self.missing_locale = True

    @property
    def language_name(self) -> str:
        return self._strings.get("language_name", "English")

    def t(self, key: str, /, **kwargs: object) -> str:
        template = self._strings.get(key, key)
        return template.format(**kwargs) if kwargs else template


TR = Translator("en")


def set_language(lang: str, warn_missing: bool = True) -> Translator:
    global TR
    TR = Translator(lang)
    if warn_missing and TR.missing_locale:
        console.print(TR.t("errors.missing_locale", lang=lang, locales_dir=TR.locales_dir))
    return TR


def get_translator() -> Translator:
    return TR


def t(key: str, /, **kwargs: object) -> str:
    return TR.t(key, **kwargs)


def _extract_cli_flag(argv: list[str], flag: str) -> str | None:
    for idx, arg in enumerate(argv):
        if arg == flag and idx + 1 < len(argv):
            return argv[idx + 1]
        if arg.startswith(f"{flag}="):
            return arg.split("=", 1)[1]
    return None


def detect_initial_language(argv: list[str]) -> str:
    lang_arg = _extract_cli_flag(argv, "--lang")
    if lang_arg:
        return lang_arg

    config_raw = _extract_cli_flag(argv, "--config")
    config_path = Path(config_raw) if config_raw else Path("config.yml")
    if config_path.exists():
        try:
            raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            return "en"
        if isinstance(raw, dict) and isinstance(raw.get("language"), str):
            return raw["language"]

    return "en"
