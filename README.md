# adb-debloat-wizard

Interactive Android ADB privacy/bloatware audit and debloat wizard with Pydantic anti-hallucination validation and rollback support.

## Requirements

- Python 3.12+ and [`uv`](https://docs.astral.sh/uv/)
- Android Platform-Tools (`adb` in `PATH`) — only required when dumping from or modifying a device
- One configured CLI agent in `config.yml` (`agy`, `claude`, `codex`, or custom)

## Usage

### Run a full audit (ADB dump -> AI analysis -> interactive disable)

```bash
uv run wizard.py audit
```

### Analyze an existing dump offline (dry-run)

```bash
uv run wizard.py audit --skip-dump ./android_audit --dry-run
```

### Override the configured agent or language

```bash
uv run wizard.py audit --agent claude --lang pl
```

### Roll back disabled packages

```bash
# Restore from the most recent rollback_*.json
uv run wizard.py rollback

# Preview commands without executing
uv run wizard.py rollback --dry-run
```

## Configuration & Localization

- `config.yml` — sets default `language` (`en`, `pl`, ...), selects `active_agent`, and defines CLI invocation, input/output modes, and timeouts.
- `locales/` — YAML translation files (`en.yml`, `pl.yml`). Add a new language by copying `locales/en.yml` to `locales/<code>.yml` and running with `--lang <code>` (or setting `language: <code>` in `config.yml`). Missing keys automatically fall back to English.
- `prompt.md` — base audit instructions combined with the JSON schema, output language constraint, and dump files at runtime.
