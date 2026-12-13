"""Internationalization (i18n) loader and CLI language detection."""

from __future__ import annotations

from pathlib import Path

import yaml
from rich.console import Console

console = Console()
LOCALES_DIR = Path(__file__).resolve().parents[2] / "locales"


class Translator:
    def __init__(self, lang: str = "en", locales_dir: Path = LOCALES_DIR) -> None:
        self.lang = lang.lower().strip() or "en"
        self.locales_dir = locales_dir
        self._strings: dict[str, str] = {}
        self.missing_locale = False

        base_file = locales_dir / "en.yml"
        if base_file.exists():
            data = yaml.safe_load(base_file.read_text(encoding="utf-8")) or {}
            self._strings.update({str(k): str(v) for k, v in data.items()})

        if self.lang != "en":
            target_file = locales_dir / f"{self.lang}.yml"
            if target_file.exists():
                data = yaml.safe_load(target_file.read_text(encoding="utf-8")) or {}
                self._strings.update({str(k): str(v) for k, v in data.items()})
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
