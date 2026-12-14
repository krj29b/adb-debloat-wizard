# adb-debloat-wizard

Interactive Android ADB privacy/bloatware audit and debloat wizard powered by pluggable AI CLI agents, strict Pydantic anti-hallucination validation, multi-profile (Main + Shelter/Work) inspection, and one-command rollback.

## Features

- **Read-only ADB state dump**: Collects installed, enabled, disabled, third-party, and uninstalled packages per Android user profile (`u0`, `u10`, etc.) along with active background services (`running_services.txt`).
- **Pluggable AI backends (CLI + Direct LLM APIs)**: Works with CLI agents (`codex`, `claude`, `agy`, `opencode`, `custom_local`) or direct HTTP APIs (`openai_compat` for OpenAI/OpenRouter/Ollama/vLLM, `anthropic`, and `gemini`) configured in `config.yml`.
- **Anti-hallucination validation**: Every `(profile, package)` returned by the AI is verified against the actual dump files (`packages_*.txt` and `running_services.txt`). `safe_to_disable` entries are schema-locked to `risk: "low"`, and validation errors trigger automatic retries with error feedback.
- **Safety-first interactive selection**: Displays categorized findings (`safe_to_disable`, `move_to_shelter`, `manual_review`) in terminal tables. All checkboxes and write confirmations start unchecked/`False` by default, deterministic eligibility checks exclude already-disabled, absent, or potentially critical packages independently of the AI, and conflicting recommendations are blocked for review.
- **Durable recovery & device binding**: Every change is persisted atomically (`pending` → live verification → `completed`/`failed`/`uncertain`) with a unique transaction ID under `audits/recovery/rollback_<YYYYMMDD_HHMMSS>_<tx_id>.json` before the ADB command runs, bound strictly to the recorded `device_serial`.
- **Provider & bundle transparency**: Previews the target AI provider/endpoint, categories, and byte size before transmitting, supports `--exclude-category` and `--redact` (enforced across retries), and filters CLI subprocess environments to OS essentials plus `pass_env`.
- **Localized UI & reports**: Packaged translations in `src/adb_debloat_wizard/locales/` for English (`en`), Polish (`pl`), German (`de`), French (`fr`), Italian (`it`), and Spanish (`es`), loaded via `importlib.resources` so installed wheels work from any directory.

---

## Requirements

- **Python 3.12+** and [`uv`](https://docs.astral.sh/uv/) (dependencies are declared inline via PEP 723 in `wizard.py`: `httpx`, `pydantic`, `pyyaml`, `rich`, `questionary` — `uv` installs them automatically on first run).
- **Android Platform-Tools (`adb` in `PATH`)** — required only when dumping from a live device, disabling packages, or running `rollback`. Offline dry-runs with `--skip-dump` and `--dry-run` work without `adb`.
  - On Windows: `winget install --id Google.PlatformTools -e`
- **Android device setup** (for live runs): Enable **USB Debugging** in Developer Options, connect via USB in **File Transfer** mode, and accept the RSA debugging prompt on the phone.
- **At least one AI backend**: Either an authenticated CLI agent in `PATH` or an API key environment variable (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`) / local OpenAI-compatible server (e.g., Ollama).

---

## Quick Start

### 1. Run a full audit (ADB dump → AI analysis → interactive disable)

```bash
uv run wizard.py audit
```

### 2. Analyze an existing dump offline (dry-run)

Useful for testing prompts, agents, or reviewing findings without touching a phone or requiring `adb`:

```bash
uv run wizard.py audit --skip-dump ./android_audit --dry-run
```

### 3. Override the configured agent or language

```bash
uv run wizard.py audit --agent claude --lang pl
```

### 4. Apply reversible system-wide hardening (`harden`)

```bash
# Interactive privacy/telemetry settings checklist (snapshots prior values for rollback)
uv run wizard.py harden

# Preview `adb shell settings put` commands without executing
uv run wizard.py harden --dry-run
```

### 5. Roll back disabled packages, restrictions, or settings

```bash
# Restore packages from the most recent rollback_*.json found in the workspace
uv run wizard.py rollback

# Restore from a specific rollback file
uv run wizard.py rollback audits/audit_20261213_080000/rollback_20261213_080512.json

# Preview `adb shell pm enable` commands without executing them
uv run wizard.py rollback --dry-run
```

---

## CLI Reference

### Global Options

```bash
uv run wizard.py [--lang LANG] {audit,harden,rollback} ...
```

| Option | Description |
| :--- | :--- |
| `--lang LANG` | UI and report language code (e.g., `en`, `pl`, `de`, `fr`, `it`, `es`). Overrides `language` in `config.yml`. |

### `audit` Subcommand

```bash
uv run wizard.py audit [OPTIONS]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `--lang LANG` | From `config.yml` (`en`) | Override UI and report language. |
| `--config PATH` | `config.yml` | Path to agent & language configuration file. |
| `--prompt PATH` | Bundled `prompt.md` (or `./prompt.md` if present) | Path to base audit instructions file. |
| `--agent NAME` | `active_agent` in `config.yml` | Override which configured agent to run. |
| `--model NAME` | From agent config | Override the model for direct LLM API agents (e.g., `gpt-4.1`, `claude-sonnet-4-5`). |
| `--skip-dump DIR` | `None` | Skip ADB dump and read existing dump files from `DIR` (defaults to read-only dry-run). |
| `--allow-writes` | `False` | Allow device writes with `--skip-dump` after verifying `dump_meta.json` serial, age, and live package fingerprints. |
| `--exclude-category CAT` | `None` | Exclude an audit category (`users`, `packages`, `services`, `device_admins`, `special_access`, `privacy_settings`) before sending to AI (repeatable). |
| `--redact FIELD` | `None` | Redact a setting or special-access field before sending to AI and across retry prompts (repeatable). |
| `--retries N` | `1` | Number of retry attempts if Pydantic/dump validation fails. |
| `--dry-run` | `False` | Skip device modifications (still sends the previewed audit bundle to the selected AI agent unless cancelled). |
| `--history` / `--no-history` | Opt-out (`False`) | Save (or skip saving) the validated pre-change snapshot to local SQLite history. `--dry-run` skips saving unless `--history` is passed; `--skip-dump` is not auto-saved. |
| `--db PATH` | Per-user default | Override the SQLite history database path. |

### `harden` Subcommand

```bash
uv run wizard.py harden [OPTIONS]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `--lang LANG` | From `config.yml` (`en`) | Override UI language. |
| `--dry-run` | `False` | Print `adb shell settings put` commands without executing them. |

### `rollback` Subcommand

```bash
uv run wizard.py rollback [OPTIONS] [FILE]
```

| Argument / Option | Default | Description |
| :--- | :--- | :--- |
| `FILE` | Latest file in `audits/recovery/` | Optional path to a specific rollback JSON file. |
| `--lang LANG` | From `config.yml` (`en`) | Override UI language. |
| `--dry-run` | `False` | Print planned restore commands without executing them. |

#### Rollback Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | All entries restored (including verified idempotent no-ops), `--dry-run`, or user-cancelled. |
| `1` | Missing/invalid rollback file, missing `adb`, or target device serial unavailable/mismatched. |
| `2` | Rollback finished incomplete (one or more entries `failed`, `conflict`, or `uncertain`). |

### Offline History & Maintenance Subcommands (`devices`, `history`, `show`, `diff`, `db`)

All history inspection, comparison, and maintenance commands work offline without `adb`, provider credentials, or `config.yml`. Empty read queries never create a database or identity key.

```bash
# List recorded devices (identified by random UUID, never raw ADB serial)
uv run wizard.py devices

# List recent audit snapshots (optionally filtered by device UUID or unambiguous prefix)
uv run wizard.py history --device DEVICE_ID --limit 20

# Inspect one recorded snapshot (profiles, coverage, packages, findings)
uv run wizard.py show AUDIT_ID

# Compare the two most recent audits of a device, or any two audits of the same device
uv run wizard.py diff --device DEVICE_ID --last
uv run wizard.py diff AUDIT_ID_1 AUDIT_ID_2

# Run integrity, schema-version, and foreign-key checks
uv run wizard.py db check

# Create a verified online SQLite backup (refuses to overwrite an existing file)
uv run wizard.py db backup /path/to/history-backup.sqlite3

# Preview and manually prune old history rows or delete one device's history
uv run wizard.py db prune --device DEVICE_ID --before 2026-01-01 --dry-run
uv run wizard.py db prune --device DEVICE_ID --delete-device
```

---

## How the 6-Step Workflow Works

1. **Step 1 — Connect Device**: Waits for an authorized ADB device. If multiple devices are connected, prompts you to pick one.
2. **Step 2 — Read-Only ADB Dump**: Creates `audits/audit_<YYYYMMDD_HHMMSS>/` and dumps:
   - `users_ids.txt` (via `pm list users`)
   - `packages_u<id>_enabled.txt`, `packages_u<id>_3rdparty.txt`, `packages_u<id>_disabled.txt`, `packages_u<id>_all_uninstalled.txt` for each profile
   - `running_services.txt` (via `dumpsys activity services`)
   - `device_admins.txt` (active Device/Profile Owners & Admins via `dumpsys device_policy`)
   - `special_access.txt` (Accessibility services, Notification Listeners, and `SYSTEM_ALERT_WINDOW` / `GET_USAGE_STATS` / `REQUEST_INSTALL_PACKAGES` grants per profile)
   - `privacy_settings.txt` (Private DNS, background Wi-Fi/BLE scanning, lockscreen notifications, and crash reporting posture)
   Once this step finishes, you can safely disconnect your phone during AI analysis.
3. **Step 3 — AI Analysis**: Previews the target provider, categories, file count, and byte size and requires explicit confirmation before sending. Combines `prompt.md`, allowed dump files (with any `--redact` fields replaced by `[REDACTED]`), the `AuditReport` JSON Schema, and the output-language instruction. Runs CLI agents inside an isolated temporary directory with a filtered environment (`BASE_SAFE_ENV_VARS` + `pass_env`). Note: `--dry-run` skips device writes but still sends the confirmed audit bundle to the selected AI provider.
4. **Step 4 — Pydantic Validation & Artifacts**: Parses the JSON output (unwrapping `stdout_envelope_key` if configured), rejects duplicate/conflicting `(profile, package)` entries, and validates every `(profile, package)` against the dump. Saves `audit_result.json` and `audit_result.md` inside the audit directory.
5. **Step 5 — Interactive Review**: Displays three tables (`safe_to_disable`, `move_to_shelter`, `manual_review`), flags packages excluded by deterministic eligibility checks, and opens an all-unchecked selector for eligible `safe_to_disable` items.
6. **Step 6 — Durable Execution, Soft Restrictions & Recovery**: Binds strictly to the verified `device_serial`, requires explicit confirmation (`default=False`), checks live per-profile state right before each write, and atomically records each operation (`pending` -> verify -> `completed`/`failed`/`uncertain`) to `audits/recovery/rollback_<timestamp>_<tx_id>.json` before running `pm disable-user`, reversible system-package `pm uninstall -k --user`, `appops set`, or `am set-standby-bucket`.

### Unsupported or Non-Automatic Recovery Cases

- **Unreadable prior state**: If an AppOp mode, standby bucket, setting, or package state returns an ADB error, timeout, or unrecognized output (`unknown`), the wizard skips modifying that target rather than guessing a fallback value.
- **Package enabled-state override fidelity & checkpointed resumption**: When `dumpsys package` reliably reports a package's pre-change per-user override (`enabled=0` manifest default vs. `enabled=1` explicit override), rollback restores that exact state via `pm default-state` or `pm enable`. Multi-step package restorations (`pm install-existing` followed by `pm default-state` / `pm enable` / `pm disable-user`) persist a `restore_checkpoint` before and after each step so an interrupted restore can resume only the verified remaining step on retry, while preserving any conflicting user changes made during a gap. On devices or legacy v1 files where the override cannot be read (`unknown`), the wizard surfaces a notice and guarantees **effective availability** only (via `pm enable` / `pm install-existing`).
- **Drift & conflict protection**: Before restoring any completed entry, rollback checks live device state. If live state already matches the previous state, it marks the entry `rolled_back` with zero writes; if live state differs from both the previous and wizard-applied values (e.g., a later user edit), it preserves the user's change, records `conflict`, and skips writing.
- **Offline rollback preview (`--dry-run`)**: `rollback --dry-run` makes no device connection and never mutates the journal. It clearly distinguishes candidate commands (evaluated against live device state at execution time) from `failed`/`rolled_back` entries, legacy `setting_put` records missing historical intended values, and `pending`/`uncertain`/`conflict` entries requiring live reconciliation or manual review.
- **Legacy v1 preservation**: Before updating a legacy v1 recovery file to v2, the original bytes are preserved once in `<file>.v1.bak`, and every replacement record is schema-validated before committing to disk.
- **Fresh pre-write checks for uninstall fallback**: `pm uninstall -k --user` fallback is skipped for non-system or critical packages and re-verifies the target device, profile eligibility, live effective state, and enabled override immediately before each item's write so stale confirmation snapshots cannot overwrite intervening changes.
- **Uncertain entries after interruption/timeout**: If a write times out, is interrupted, or produces an unexplained third state, reconciliation marks the entry as `uncertain` (marking `failed` only when the previous state is confirmed) for manual inspection instead of blindly overwriting the device.
- **Beta verification scope**: Automated CI validates all workflows against mocked ADB responses; live physical-device / emulator verification, concurrent recovery attempts, and storage-exhaustion recovery remain outside the automated offline suite.

---

## Configuration (`config.yml`)

`config.yml` defines the default `language`, `active_agent`, and each agent's invocation settings:

```yaml
language: en
active_agent: codex

agents:
  codex:
    command: ["codex", "exec", "--sandbox", "read-only", "--skip-git-repo-check", "--ephemeral", "-o", "{output_file}", "-"]
    input_mode: stdin
    output_mode: file
    timeout_seconds: 300
```

### CLI Agent Fields (`kind: cli`, default)

| Field | Values / Default | Description |
| :--- | :--- | :--- |
| `kind` | `"cli"` (default) | Optional for backwards compatibility with CLI agents. |
| `command` | `list[str]` (required) | Executable and arguments. Supports placeholders: `{prompt_file}`, `{output_file}`, `{schema_file}`, `{prompt}`. |
| `input_mode` | `"stdin"` \| `"file"` \| `"arg"` (default: `"stdin"`) | How the prompt is passed to the agent. Prefer `stdin` or `file` over `arg` to avoid hitting Windows' ~32 KB command-line length limit on large dumps. |
| `output_mode` | `"stdout"` \| `"file"` (default: `"stdout"`) | Whether the agent writes its response to stdout or to `{output_file}`. |
| `stdout_envelope_key` | `str \| null` (default: `null`) | JSON key to unwrap when an agent wraps its output in a JSON envelope (e.g., `result` for `claude`, `response` for `agy`). |
| `timeout_seconds` | `10`–`3600` (default: `300`) | Subprocess timeout in seconds. |
| `env` | `dict[str, str]` (default: `{}`) | Extra environment variables passed to the agent process (e.g., `NO_COLOR: "1"`). |
| `pass_env` | `list[str]` (default: `[]`) | Explicit allowlist of parent environment variable names (e.g., `OPENAI_API_KEY`) forwarded to the CLI subprocess; unrelated parent secrets are stripped. |

### Direct LLM API Fields (`kind: openai_compat | anthropic | gemini`)

```yaml
agents:
  openai:
    kind: openai_compat
    model: gpt-4.1-mini
    api_key_env: OPENAI_API_KEY

  ollama:
    kind: openai_compat
    base_url: http://localhost:11434/v1
    model: llama3.3
    api_key_env: null
```

| Field | Values / Default | Description |
| :--- | :--- | :--- |
| `kind` | `"openai_compat"` \| `"anthropic"` \| `"gemini"` | Provider wire format (`openai_compat` works with OpenAI, OpenRouter, Ollama, LM Studio, vLLM, Groq, etc.). |
| `model` | `str` (required) | Model identifier (overridable via `--model`). |
| `base_url` | `str \| null` (default: provider URL) | Override API endpoint (e.g., `http://localhost:11434/v1` for Ollama). |
| `api_key_env` | `str \| null` (default: `null`) | Environment variable name holding the API key (`null` for keyless local servers). Literal `api_key` fields are intentionally rejected to prevent accidental commits. |
| `temperature` | `0.0`–`2.0` (default: `0.0`) | Sampling temperature. |
| `max_tokens` | `256`–`200000` (default: `8192`) | Maximum output tokens. |
| `timeout_seconds` | `10`–`3600` (default: `180`) | HTTP request timeout in seconds. |
| `structured_output` | `bool` (default: `true`) | Requests JSON response mode when supported by the provider. |
| `extra_headers` | `dict[str, str]` (default: `{}`) | Optional extra HTTP headers (e.g., OpenRouter `HTTP-Referer` / `X-Title`). |

Preconfigured entries in `config.yml` include CLI agents (`claude`, `codex`, `agy`, `opencode`, `custom_local`) and API agents (`openai`, `anthropic`, `gemini`, `ollama`).

> **Privacy note for cloud APIs**: Cloud LLM APIs receive your device's package list and running services for analysis. To keep all audit data strictly on-device, use a local `ollama` / `openai_compat` endpoint or `custom_local` CLI agent.

---

## Localization (`src/adb_debloat_wizard/locales/`)

Catalogs are packaged inside `src/adb_debloat_wizard/locales/*.yml`:

- `en.yml` (English — canonical fallback)
- `pl.yml` (Polish)
- `de.yml` (German)
- `fr.yml` (French)
- `it.yml` (Italian)
- `es.yml` (Spanish)

To add a new language:
1. Copy `src/adb_debloat_wizard/locales/en.yml` to `src/adb_debloat_wizard/locales/<code>.yml` and translate the values (preserving `{placeholder}` tokens).
2. Run with `--lang <code>` or set `language: <code>` in `config.yml`. Any missing keys automatically fall back to `en.yml`.

---

## Prompt Customization (`prompt.md`)

The default audit instructions are bundled inside the package at `src/adb_debloat_wizard/prompt.md` (covering leftover data from uninstalled apps, cross-profile duplicates between `u0` and Shelter `u10`, OEM/carrier bloatware & telemetry, and unjustified background services). To customize it, either place a `prompt.md` in your working directory or pass `--prompt path/to/custom.md`. At runtime, the wizard appends the dump files, the strict JSON Schema, and the target report language instruction.

---

## Output Files & Privacy

- `audits/audit_<timestamp>/` — contains the raw ADB dump files, `audit_result.json`, `audit_result.md`, and any `rollback_<timestamp>.json` created during that session.
- **Recovery JSON remains authoritative**: `audits/recovery/rollback_*.json` stays completely independent of SQLite. A missing, locked, corrupt, or newer SQLite database never blocks emergency `rollback`, and historical recommendations never authorize device modifications.
- **Local SQLite History & Key Paths (opt-in)**:
  - **Linux**: `$XDG_DATA_HOME/adb-debloat-wizard/history.sqlite3` (default `~/.local/share/adb-debloat-wizard/history.sqlite3`), installation key in `$XDG_CONFIG_HOME/adb-debloat-wizard/installation.key` (`~/.config/adb-debloat-wizard/installation.key`).
  - **macOS**: `~/Library/Application Support/adb-debloat-wizard/history.sqlite3`, key in `~/Library/Application Support/adb-debloat-wizard/keys/installation.key`.
  - **Windows**: `%LOCALAPPDATA%/adb-debloat-wizard/history.sqlite3`, key in `%LOCALAPPDATA%/adb-debloat-wizard/keys/installation.key`.
  - Override via `ADB_DEBLOAT_WIZARD_DATA_DIR` / `ADB_DEBLOAT_WIZARD_KEY_PATH` or `--db PATH`.
- **History Privacy & Key Recovery**:
  - Device matching hashes the verified ADB serial with HMAC-SHA-256 using the separate `installation.key`; raw serials, API keys, and raw prompt text are excluded from SQLite, and free-text finding reasons are omitted by default (`history.include_reasons: false`).
  - **Standard SQLite files are unencrypted**, and package names themselves reveal personal app usage. Existing raw `audits/`, `android_audit/`, and `rollback_*.json` files still contain device serials and are unaffected by `history` opt-out or `db prune`.
  - Back up `installation.key` separately from `db backup` output: restoring a database without its matching key supports offline browsing by UUID, while automatic device matching stays suspended until the original key is restored.
- **Privacy note**: `audits/`, `android_audit/`, `audit_result.*`, `rollback_*.json`, `*.sqlite3*`, and `installation.key` are listed in `.gitignore` and should never be committed to version control.

---

## Development & Quality Gate

### Project Structure

```text
src/adb_debloat_wizard/
├── __init__.py     # Package metadata
├── adb.py          # Bounded-timeout ADB runner, strict state readers & read-only dump
├── agent.py        # Filtered CLI runner, provider preview, redaction & retry loop
├── cli.py          # Command routing, prompt orchestration & CLI exit-code handling
├── diff.py         # Pure snapshot comparison (profiles, coverage, states, versions, findings)
├── history.py      # Immutable audit snapshot models & dump-to-snapshot conversion
├── i18n.py         # importlib.resources YAML locale loader & --lang detection
├── llm_api.py      # Direct HTTP LLM API clients (OpenAI-compat, Anthropic, Gemini)
├── locales/        # Packaged translation catalogs (en, pl, de, fr, it, es)
├── models.py       # Pydantic v2 models, discriminated-union rollback & dump verification
├── operations.py   # Prompt-free device operation workflows backed by RecoveryJournal
├── planner.py      # Deterministic eligibility checks, conflicts & imported dump guards
├── presentation.py # Rich terminal tables, previews, workflow output & Markdown rendering
├── prompt.md       # Bundled default audit prompt
├── recovery.py     # Atomic pre-write recovery journal, migration & reconciliation
└── storage/        # Local SQLite history engine (database, migrations, identity, history)
wizard.py           # Standalone PEP 723 launcher (delegates to adb_debloat_wizard.cli)
```

You can invoke the CLI either via `uv run wizard.py ...` or via the installed script `uv run adb-debloat-wizard ...`.

Run the full local quality gate (matching `.github/workflows/ci.yml`):

```bash
uv sync
uv run python scripts/quality_gate.py
```

`scripts/quality_gate.py` runs the following checks concurrently before executing the offline test suite:

- **Ruff Format & Lint** (`ruff format --check`, `ruff check` with McCabe complexity `<= 10`)
- **Pyright Type Check** (`pyright` in `standard` mode)
- **Radon Cyclomatic Complexity** (`radon cc` — Grade A/B only)
- **Unref Dead Code Check** (`unref`)
- **Locale Parity & Repo Hygiene** — verifies 100% key parity across `locales/*.yml`, checks all `t(...)` keys in `src/` exist in `locales/en.yml`, and ensures no sensitive audit/rollback files are tracked in Git
- **Pytest Offline Suite** (`pytest --cov=adb_debloat_wizard` with branch coverage)
