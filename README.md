![ADB Debloat Wizard](.github/assets/banner.jpg)

# ADB Debloat Wizard

Interactive Android ADB privacy and bloatware audit wizard with multi-profile (Main + Shelter/Work) inspection, verified AI-assisted recommendations, reversible system hardening, and one-command rollback.

---

## Why It's Safe

- **Verified AI findings only**: Every `(profile, package)` recommendation from the AI is validated against your device's actual package dump (`safe_to_disable` entries are schema-locked to `risk: "low"`), and critical or already-inactive packages are filtered out deterministically.
- **Nothing runs automatically**: Every package selector and write confirmation defaults to unchecked / `False`.
- **Transparent before sending**: Previews the target AI destination, categories, and byte size before anything leaves your machine—supporting `--exclude-category`, `--redact`, optional Agent DLP filtering/HTTPS proxy (`--dlp-mode sanitize-required` / `proxy-required`), or 100% local Ollama / custom CLI agents.
- **Automatic rollback journal**: Every package disable, uninstall fallback, AppOps/standby restriction, or setting change is journaled before execution and bound strictly to your device's serial number.
- **Localized UI & reports**: Built-in translations for English (`en`), Polish (`pl`), German (`de`), French (`fr`), Italian (`it`), and Spanish (`es`).

---

## Prerequisites

- **Python 3.12+** and [`uv`](https://docs.astral.sh/uv/) (dependencies are declared in `wizard.py` and `pyproject.toml`; `uv` resolves them automatically).
- **Android Platform-Tools (`adb` in `PATH`)** — needed only for live device dumps, writes, and `rollback` (Windows: `winget install --id Google.PlatformTools -e`). Offline dry-runs and history commands work without `adb`.
- **Android device setup** (for live runs): Enable **USB Debugging**, connect via USB (**File Transfer** mode), and accept the RSA debugging prompt on the phone.
- **One AI backend** (for `audit`): Either an authenticated CLI agent (`codex`, `claude`, `agy`, `opencode`, `custom_local`), an API key (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`), or a local OpenAI-compatible endpoint (`ollama`).

### Installation & Version Check

Once published to PyPI, you can run or install the self-contained package directly (or run from a clone with `uv run wizard.py`):

```bash
# Check installed version (from distribution metadata)
adb-debloat-wizard --version
# Or from a repository clone:
uv run wizard.py --version
```

---

## Primary Use Cases

> Examples below use `uv run wizard.py ...` from a repository clone. If you installed the package, replace `uv run wizard.py` with `adb-debloat-wizard`.

### 1. Audit & safely debloat your phone

Run a read-only ADB dump across all Android user profiles (`u0`, `u10`, etc.), send the previewed bundle to your configured AI agent, inspect categorized findings (`safe_to_disable`, `move_to_shelter`, `manual_review`), and optionally disable or soft-restrict selected packages:

```bash
uv run wizard.py audit
```

Override the AI agent, model, or UI language at runtime:

```bash
uv run wizard.py audit --agent openai --model gpt-4.1-mini --lang pl
```

To preview changes in Textual, run `uv run wizard.py tui --live` and choose a device, or use `uv run wizard.py tui --skip-dump ./android_audit` for an existing dump. Check the destination and data summary before choosing **Send for analysis**. **Cancel** has initial focus. Successful runs save JSON and Markdown under `audits/`. Use `--history` to save a live snapshot. Press **S** on the dashboard or audit screen to adjust session-only settings (language, theme, AI provider, and live history preference) and inspect effective config and storage locations with secrets hidden; changing the provider clears pending approval and requires fresh consent.

Open **Review packages**, press **Space** to select eligible packages and **C** to review all selections by action and profile. Package review defaults to preview mode. To apply changes, start the audit with `--allow-writes`, then press **A** from the grouped selection and review the target before confirming. Imported dumps require matching device and package fingerprints. Local browsing, sending data to an AI provider, and changing a device are always separate steps; if an interactive terminal is unavailable or Textual cannot launch, all CLI subcommands (`audit`, `harden`, `rollback`, `devices`, `history`, `diff`, `doctor`) remain usable directly.

### 2. Apply reversible privacy hardening (no root)

Run `uv run wizard.py tui --harden` to choose a device without using an AI provider. Press **Space** to select options and **C** to review the exact settings. Every confirmation starts on **Cancel**.

Interactively toggle system-wide privacy settings (Quad9 Private DNS, disable background Wi-Fi/BLE scanning, hide sensitive lockscreen notifications, disable crash reporting) with prior values saved for rollback:

```bash
# Preview `adb shell settings put` commands without modifying the phone
uv run wizard.py harden --dry-run

# Apply selected hardening options interactively
uv run wizard.py harden
```

### 3. Undo changes safely (`rollback`)

In Textual, press **B** on the dashboard or run `uv run wizard.py tui --recovery`. Select a journal to preview its target and entries offline. **Cancel** has initial focus. Choosing **Restore on device** can change the recorded device after live checks.

Restore previously disabled or uninstalled packages, AppOps/standby restrictions, or system settings from `audits/recovery/`, with live drift checks so later manual edits on your phone are never overwritten:

```bash
# Preview candidate restore commands offline
uv run wizard.py rollback --dry-run

# Restore from the latest recovery journal (or pass a specific file path)
uv run wizard.py rollback
```

### 4. Track device changes over time (opt-in local history)

Save pre-change audit snapshots locally (opt-out by default) to inspect past runs or compare how packages, states, and recommendations changed across profiles after an OS update:

```bash
# Opt in for this audit run
uv run wizard.py audit --history

# Open recent audits, or press D to browse a device and C to compare audits
uv run wizard.py tui

# Browse recorded devices and audits offline (no phone or adb needed)
uv run wizard.py devices
uv run wizard.py history --device DEVICE_ID --limit 20
uv run wizard.py show AUDIT_ID

# Compare the last two audits of a device (or two specific audit IDs)
uv run wizard.py diff --device DEVICE_ID --last
uv run wizard.py diff AUDIT_ID_1 AUDIT_ID_2

# Check database health, back up, or manually prune old history
uv run wizard.py db check
uv run wizard.py db backup /path/to/history-backup.sqlite3
uv run wizard.py db prune --device DEVICE_ID --before 2026-01-01 --dry-run
```

### 5. Work offline, filter data, or check your environment

Analyze an existing dump directory without touching a connected phone (`--skip-dump` is read-only by default), keep inference local with Ollama, sanitize or proxy prompts via optional Agent DLP (`agent-dlp`), or run read-only diagnostics with `doctor`:

```bash
# Offline dry-run against an existing dump (no adb required)
uv run wizard.py audit --skip-dump ./android_audit --dry-run

# Keep AI analysis 100% on-device via Ollama
uv run wizard.py audit --agent ollama

# Exclude categories, redact fields, or enable Agent DLP sanitization / HTTPS proxy
uv run wizard.py audit --exclude-category device_admins --redact private_dns_specifier
uv run wizard.py audit --dlp-mode sanitize-required
uv run wizard.py audit --agent openai --dlp-mode proxy-required --dlp-ca-bundle /path/to/ca-bundle.pem

# Run read-only environment diagnostics (runtime, config, AI provider, DLP, ADB, SQLite, recovery)
uv run wizard.py doctor
```

---

## Privacy & Safety at a Glance

- **Cloud providers see your package list**: Cloud CLI/API agents receive the confirmed dump bundle (`packages_*.txt`, `running_services.txt`, etc.). Use `--agent ollama`, `custom_local`, `--exclude-category`, `--redact`, or optional `--dlp-mode` (`sanitize-required` / `proxy-required` via `agent-dlp`) when you want stricter minimization.
- **Recovery JSON is always independent**: `audits/recovery/rollback_*.json` does not depend on SQLite—a missing, locked, or corrupt history database never blocks emergency `rollback`.
- **Keep local artifacts private**: `audits/`, `android_audit/`, `audit_result.*`, `rollback_*.json`, `*.sqlite3*`, and `installation.key` contain personal app/device data and are listed in `.gitignore`.

---

## Documentation

| Guide | Contents |
| :--- | :--- |
| [CLI Reference & Audit Workflow](docs/cli-reference.md) | Complete options (`--version`, `audit`, `harden`, `rollback`, `doctor`, `tui`, `devices`, `history`, `show`, `diff`, `import`, `db`) and the 6-step workflow |
| [Configuration, Prompts & Localization](docs/configuration.md) | Config precedence (`--config` → per-user → bundled defaults), `config.yml` fields, custom `prompt.md`, and locales |
| [Recovery Guarantees & Local History](docs/recovery-and-history.md) | Rollback drift/conflict rules, override fidelity, checkpoints, schema compatibility, per-OS SQLite/key paths, backups & key recovery |
| [Privacy Notice](PRIVACY.md) | Data sent to AI providers, minimization flags, and local storage boundaries |
| [Security Policy](SECURITY.md) | Vulnerability reporting, security model, and leaked-secret response |
| [Changelog](CHANGELOG.md) & [License](LICENSE) | Release history, schema baselines, and MIT license |
| [Architecture](docs/architecture.md) | Internal package structure, data flow, recovery state machine, and CI quality gate |
| [Releasing](RELEASING.md) | Maintainer release runbook, Trusted Publisher setup, and incident recovery |
| [AGENTS.md](AGENTS.md) & [DEAD_ENDS.md](DEAD_ENDS.md) | Contributor invariants, verified pitfalls, and platform constraints |

---

## Development

```bash
uv sync
uv run python scripts/quality_gate.py
```

See [docs/architecture.md](docs/architecture.md) and [docs/development/architecture-map.md](docs/development/architecture-map.md) for module ownership and targeted test selection (`uv run python scripts/select_tests.py --dry-run`).
