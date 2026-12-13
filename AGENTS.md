# AGENTS.md

Guidance for AI coding agents working in this repository.

## Project Overview

Interactive Android ADB privacy/bloatware audit and debloat wizard built as a PEP 723 standalone Python 3.12+ script ([wizard.py](wizard.py)) managed with `uv`.

### Key Files
- `wizard.py` — Main 6-step CLI (`audit` and `rollback` subcommands), Pydantic v2 models, ADB helpers, agent runner, retry loop, and i18n loader.
- `config.yml` — Default `language`, `active_agent`, and CLI agent definitions (`claude`, `codex`, `agy`, `opencode`, `custom_local`).
- `prompt.md` — Base audit instructions combined at runtime with inline `<file>` dumps, JSON Schema, and output-language constraint.
- `locales/*.yml` — Translation catalogs (`en.yml`, `pl.yml`, `de.yml`, `fr.yml`, `it.yml`). `en.yml` is the canonical fallback.
- `pyproject.toml` / `README.md` — Project metadata and user documentation.

## Running & Verifying Changes

Dependencies are declared inline in `wizard.py` (PEP 723), so always run via `uv run`:

```bash
# CLI help (English / localized)
uv run wizard.py --help
uv run wizard.py --lang pl --help

# Offline dry-run against an existing dump (does not require adb)
uv run wizard.py audit --skip-dump ./android_audit --dry-run

# Rollback preview
uv run wizard.py rollback --dry-run
```

When modifying `locales/*.yml` or `wizard.py`, verify 100% key parity across all locale files and ensure every `t("...")` key in `wizard.py` exists in `locales/en.yml`.

## Architecture & Invariants

1. **Anti-hallucination validation**: `AuditReport.verify_against_dump()` validates every `(profile, package)` pair against `packages_<profile>_*.txt` and `running_services.txt` (including `c:<client_pkg>`). Do not weaken this check.
2. **Strict `safe_to_disable` schema**: `SafePackageFinding` pins `risk: Literal["low"]` so the generated JSON Schema enforces low-risk-only entries on the first attempt.
3. **Agent isolation & Windows compatibility**:
   - `run_agent_once()` executes agents inside an isolated `TemporaryDirectory` (`cwd=tmp_path`).
   - Prefer `input_mode: stdin` or `input_mode: file` (not `arg` with `{prompt}`) so full ADB dumps do not hit Windows' ~32 KB command-line limit.
   - CLI agents that refuse to run outside a Git repo (e.g., `codex exec`) must pass `--skip-git-repo-check`.
   - CLI agents that wrap stdout in a JSON envelope (e.g., `claude`, `agy`) must configure `stdout_envelope_key`.
   - Always write UTF-8 files without BOM (`encoding="utf-8"`).
4. **ADB safety**:
   - Dumping (`dump_android_state`) must remain strictly read-only.
   - Never run `adb shell pm disable-user`, `pm enable`, or `adb reboot` during automated testing.
   - `find_adb()` must stay deferred so `--skip-dump --dry-run` works offline without `adb` installed.
5. **Localization (i18n)**:
   - Never hardcode user-facing strings in `wizard.py`; add keys to `locales/en.yml` and all sibling `locales/*.yml` files, and reference them via `t("key", ...)`.
6. **Privacy**:
   - Never commit `android_audit/`, `audits/`, `audit_result.*`, or `rollback_*.json` (they contain personal app lists and device serial numbers and are excluded in `.gitignore`).
