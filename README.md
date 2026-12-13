# adb-debloat-wizard

Interactive Android ADB privacy/bloatware audit and debloat wizard powered by pluggable AI CLI agents, strict Pydantic anti-hallucination validation, multi-profile (Main + Shelter/Work) inspection, and one-command rollback.

## Features

- **Read-only ADB state dump**: Collects installed, enabled, disabled, third-party, and uninstalled packages per Android user profile (`u0`, `u10`, etc.) along with active background services (`running_services.txt`).
- **Pluggable AI backends (CLI + Direct LLM APIs)**: Works with CLI agents (`codex`, `claude`, `agy`, `opencode`, `custom_local`) or direct HTTP APIs (`openai_compat` for OpenAI/OpenRouter/Ollama/vLLM, `anthropic`, and `gemini`) configured in `config.yml`.
- **Anti-hallucination validation**: Every `(profile, package)` returned by the AI is verified against the actual dump files (`packages_*.txt` and `running_services.txt`). `safe_to_disable` entries are schema-locked to `risk: "low"`, and validation errors trigger automatic retries with error feedback.
- **Safety-first interactive selection**: Displays categorized findings (`safe_to_disable`, `move_to_shelter`, `manual_review`) in terminal tables. Only `safe_to_disable` packages are offered for disabling, and packages matching critical tokens (e.g., `systemui`, `webview`, `launcher`, `telephony`, `permissioncontroller`, `keychain`, `biometrics`, `com.google.android.gms`, `com.google.android.gsf`, `com.android.settings`) are unchecked by default with an explicit warning.
- **Automatic rollback snapshots**: Every disable run saves a timestamped `rollback_<YYYYMMDD_HHMMSS>.json` file so you can re-enable packages in one command.
- **Localized UI & reports**: Built-in translations for English (`en`), Polish (`pl`), German (`de`), French (`fr`), and Italian (`it`).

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
| `--lang LANG` | UI and report language code (e.g., `en`, `pl`, `de`, `fr`, `it`). Overrides `language` in `config.yml`. |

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
| `--skip-dump DIR` | `None` | Skip ADB dump and read existing dump files from `DIR`. |
| `--retries N` | `1` | Number of retry attempts if Pydantic/dump validation fails. |
| `--dry-run` | `False` | Print `adb shell pm disable-user` commands instead of executing them. |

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
| `FILE` | Latest `rollback_*.json` | Optional path to a specific rollback JSON file. |
| `--lang LANG` | From `config.yml` (`en`) | Override UI language. |
| `--dry-run` | `False` | Print `adb shell pm enable` commands without executing them. |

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
3. **Step 3 — AI Analysis**: Combines `prompt.md`, all dump files (wrapped in `<file name="...">` tags), the `AuditReport` JSON Schema, and the output-language instruction. Runs the selected agent inside an isolated temporary directory.
4. **Step 4 — Pydantic Validation & Artifacts**: Parses the JSON output (unwrapping `stdout_envelope_key` if configured) and validates every `(profile, package)` against the dump. Saves `audit_result.json` and `audit_result.md` inside the audit directory.
5. **Step 5 — Interactive Review**: Displays three tables (`safe_to_disable`, `move_to_shelter`, `manual_review`) and opens a checkbox selector for `safe_to_disable`. Potentially critical package names are automatically unchecked and marked with a warning.
6. **Step 6 — Disable, Soft Restrictions & Rollback Snapshot**: Asks for final confirmation, runs `adb shell pm disable-user --user <uid> <package>` for each selected `safe_to_disable` item (offering reversible `pm uninstall -k --user` fallback for stubs that refuse `disable-user`), writes `rollback_<YYYYMMDD_HHMMSS>.json`, and optionally offers to reboot the device. If `move_to_shelter` items are present, you can also optionally apply **soft restrictions** (`RUN_IN_BACKGROUND ignore`, `RUN_ANY_IN_BACKGROUND ignore`, `READ_CLIPBOARD ignore`, and `am set-standby-bucket ... restricted`) while snapshotting prior values into a typed rollback file so `rollback` restores every action (`pm enable`, `pm install-existing`, `cmd appops set`, `am set-standby-bucket`, `settings put`/`delete`).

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

## Localization (`locales/`)

Catalogs are stored in `locales/*.yml`:

- `en.yml` (English — canonical fallback)
- `pl.yml` (Polish)
- `de.yml` (German)
- `fr.yml` (French)
- `it.yml` (Italian)

To add a new language:
1. Copy `locales/en.yml` to `locales/<code>.yml` and translate the values (preserving `{placeholder}` tokens).
2. Run with `--lang <code>` or set `language: <code>` in `config.yml`. Any missing keys automatically fall back to `en.yml`.

---

## Prompt Customization (`prompt.md`)

The default audit instructions are bundled inside the package at `src/adb_debloat_wizard/prompt.md` (covering leftover data from uninstalled apps, cross-profile duplicates between `u0` and Shelter `u10`, OEM/carrier bloatware & telemetry, and unjustified background services). To customize it, either place a `prompt.md` in your working directory or pass `--prompt path/to/custom.md`. At runtime, the wizard appends the dump files, the strict JSON Schema, and the target report language instruction.

---

## Output Files & Privacy

- `audits/audit_<timestamp>/` — contains the raw ADB dump files, `audit_result.json`, `audit_result.md`, and any `rollback_<timestamp>.json` created during that session.
- **Privacy note**: `audits/`, `android_audit/`, `audit_result.*`, and `rollback_*.json` contain your device serial number and personal installed app list. They are listed in `.gitignore` and should never be committed to version control.

---

## Development & Quality Gate

### Project Structure

```text
src/adb_debloat_wizard/
├── __init__.py   # Package metadata
├── adb.py        # ADB device discovery & read-only state dump
├── agent.py      # AI CLI runner, prompt assembly & retry loop
├── cli.py        # 6-step CLI, Markdown/Rich tables, disable & rollback
├── i18n.py       # YAML locale loader & --lang detection
├── llm_api.py    # Direct HTTP LLM API clients (OpenAI-compat, Anthropic, Gemini)
├── models.py     # Pydantic v2 models & anti-hallucination verification
└── prompt.md     # Bundled default audit prompt
wizard.py         # Standalone PEP 723 launcher (delegates to adb_debloat_wizard.cli)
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
