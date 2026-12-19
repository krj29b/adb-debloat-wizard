# CLI Reference & Audit Workflow

You can run commands directly from a repository clone with `uv run wizard.py ...` or via the installed console script `adb-debloat-wizard ...`.

Back to [README.md](../README.md) · See also [Configuration](configuration.md) · [Recovery & History](recovery-and-history.md) · [Architecture](architecture.md)

---

## Global Options

```bash
uv run wizard.py [--version] [--lang LANG] {audit,harden,rollback,doctor,tui,devices,history,show,diff,import,db} ...
```

| Option | Description |
| :--- | :--- |
| `--version` | Show the installed `adb-debloat-wizard` version and exit. |
| `--lang LANG` | UI and report language code (`en`, `pl`, `de`, `fr`, `it`, `es`). Overrides `language` in `config.yml`. |

---

## `tui`

```bash
uv run wizard.py tui
uv run wizard.py tui --lang pl --config ./config.yml --db ./history.sqlite3
```

Open the read-only dashboard in an interactive terminal. It shows the resolved SQLite path, the configured history preference and up to 20 recent audits, newest first. Press **Enter** on a recent audit to open its snapshot. Press **D** to browse all devices, then **Enter** on a device for its full audit history.

| Key | Action |
| --- | --- |
| **↑** / **↓**, **Enter** | Select and open a row. In a snapshot or comparison, open the full details, including on narrow terminals. |
| **/** | Search the current list, including full IDs and details. **Enter** returns to the results. **Esc** while typing clears the search. |
| **S**, **V** | Cycle through sort columns and reverse the selected order. Clicking a column heading also sorts. |
| **C** | From the device's audit list or an open snapshot, use that audit as **Before**. Select a different audit from the same device and press **Enter** for **After**. |
| **Esc** | Go back to the previous view with its search, selection and scroll position. |
| **R**, **Q** | Refresh the current list or quit. Use `history` for redirected output. |

The dashboard works offline without ADB or an AI provider. Opening it does not enable history, initialize a database, migrate records or create an installation key. To record a future live audit, use `audit --history`. If you selected a custom database, pass the same `--db` path to both commands.

### DLP status and recovery

The dashboard, live device picker and audit preview show the active DLP setting, including command-line overrides. **DLP ON** means an audit requires protection. Proxy mode also shows the loopback URL and expected proxy mode. The dashboard checks local paths without launching Agent DLP or contacting the proxy. Use **R** to refresh. The audit preview performs the full check before enabling **Send for analysis**.

Press **S** on the dashboard or audit screen and choose **DLP mode**. For `sanitize-required`, enter the Agent DLP command or absolute executable path and an optional TOML policy. For `proxy-required`, also set the loopback URL, absolute CA bundle path, expected mode (`dlp-only` or `combined`) and local sanitization preference. Choose a [supported API provider](configuration.md) for proxy mode.

If a DLP check fails, correct the settings or start the proxy, then choose **Apply** to retry the preview. Changing DLP invalidates the previous preview and requires fresh approval. Selecting **DLP OFF** explicitly disables filtering for this session. **Cancel** keeps the previous settings.

### Session settings & CLI fallback

Press **S** on the dashboard (or **S** / **Settings** on the audit preview screen) to open session-only settings:

- **Language** (`en`, `de`, `es`, `fr`, `it`, `pl`), **Theme** (`Dark (Slate)`, `Light`, `High Contrast`), **AI Provider**, and **Live Audit History** preference.
- **Effective configuration & storage**: Displays the resolved config source, active provider summary, DLP mode, history database path, installation key path/status, and recovery directory while keeping API keys, environment values, and key bytes hidden.
- **Session-only & fresh consent**: Changes apply only to the current terminal session and never modify `config.yml` or initialize SQLite. Switching the AI provider on an open audit preview immediately invalidates pending approval and re-prepares the preview so fresh consent is required.
- **Boundary & CLI fallback**: Local browsing (`tui`), sending data to an AI provider (`tui --live` / `tui --skip-dump`), and modifying a device (`--allow-writes`, `--harden`, `--recovery`) are distinct stages with separate confirmations. If stdout/stdin is not an interactive terminal or Textual fails to launch, use the equivalent CLI subcommands (`devices`, `history`, `diff`, `audit`, `harden`, `rollback`) directly—CLI commands do not import Textual.

### Recover from a journal

```bash
uv run wizard.py tui --recovery
uv run wizard.py tui --recovery ./saved/rollback_example.json
```

Press **B** on the dashboard or use `--recovery` to browse the top-level `audits/recovery/rollback_*.json` files, newest first. **R** refreshes the list. **Enter** opens a preview. An explicit path opens that file directly. Direct recovery works independently of provider setup and the history database.

Check the recorded device, transaction and entries. The preview runs offline. **Cancel** has initial focus. To authorize live changes, focus **Restore on device** with **Tab** and press **Enter**. The wizard locks the journal, checks that the reviewed file is current, verifies the recorded serial and reconciles each entry with live state. Reopen a changed or locked journal for fresh review.

**Esc** goes back before confirmation or after completion. During rollback, **Q** waits for the operation to finish before exiting. Review the per-entry outcomes and summary. An incomplete result displays the same code 2 as CLI rollback. For automation or a terminal without Textual, use `rollback` and its process exit code.

### Preview a live audit or an existing dump

```bash
uv run wizard.py tui --live
uv run wizard.py tui --live --history --db ./history.sqlite3
```

`--live` opens a device picker. Choose an authorized serial with **↑** or **↓**, then press **Enter** to capture its state. Use **R** to refresh the list. Even a single device needs explicit selection. The wizard rechecks the serial before reading the device and creates a directory under `audits/` for the dump. A cancelled capture can leave partial files there.

Textual audits default to preview mode. They can send approved data to the agent and save local files. Device changes require separate confirmation. Live audits save a SQLite snapshot only with explicit `--history`, even when `history.enabled` is set. A history failure leaves the exported reports and package preview available.

```bash
uv run wizard.py tui --skip-dump ./android_audit --exclude-category device_admins --redact private_dns_specifier
```

`--skip-dump DIR` opens the imported dump without contacting ADB. Choose either `--live` or `--skip-dump`. Both accept the same provider, model, prompt, retry, exclusion, redaction and DLP options as `audit`. Preparing the preview can run the configured local sanitizer or check the loopback proxy. The wizard waits for approval before sending the audit to the selected agent.

Review the source path, destination, categories, file and byte counts, filters, prompt template hash and attempt limit. **Cancel** has focus by default. Press **Tab** to focus **Send for analysis**, then **Enter** to approve. The wizard uses the reviewed data and template for retries, even if the files change. During analysis, **Esc** requests cancellation and **Q** requests cancellation followed by exit. An in-flight call can finish or time out. Cancellation cannot recall data already sent.

Successful analysis creates `audit_result.json` and `audit_result.md` in the live capture directory or a fresh `audits/audit_*/` directory for an import. Imports leave existing files intact and never save a history snapshot, even with `--history`.

### Review packages

After validation, choose **Review packages**. The table shows each recommendation in its Android profile. All eligible choices start unchecked. A dash marks an item that cannot be selected. The details explain why the planner skipped it.

| Key | Action |
| --- | --- |
| **P**, **R**, **E** | Cycle through profiles, risks and eligibility states. Cycle back to **All** to clear a filter. |
| **S**, **V** | Cycle the sort column or reverse the order. |
| **Enter** | Open the complete package name, action, risk, explanation and any skip reason. |
| **Space** | Toggle the highlighted eligible choice. The same package in two profiles has independent choices. |
| **C** | Review all choices grouped by action and profile, including hidden rows. Press **Space** to remove a choice. |
| **Esc** | Return to the previous view. Leaving the package table clears its choices. Back out to the device picker to start a new capture with fresh consent. |

Saved history remains a separate read-only view. A past snapshot cannot be used as an action plan.

### Confirm device changes

```bash
uv run wizard.py tui --live --allow-writes
uv run wizard.py tui --skip-dump ./android_audit --allow-writes
uv run wizard.py tui --harden
```

With `--allow-writes`, press **C** to see all selected packages, then **A** to review the serial, profiles and requested operations. Approval to send audit data is separate from approval to change the device. Missing dump metadata keeps review in preview mode. Before execution, the wizard checks the reviewed metadata, serial, 24-hour age limit, local and live package fingerprints, and eligibility. If the scope changes, run a fresh audit.

For `--harden`, select an authorized device, toggle settings with **Space**, then press **C** to review the actual keys and values. This path requires no provider. Settings with unreadable prior state are skipped.

Every confirmation starts on **Cancel**. Use **Tab** to focus the requested action, then **Enter** to authorize it. Reversible uninstall fallback for failed disables and reboot each require fresh confirmation. The fallback can be blocked if earlier changes invalidate the capture.

During execution, **Esc** requests a stop and **Q** requests a stop followed by exit. The current write finishes verification and journaling first. **B** opens the resulting recovery record for inspection. After exiting, use `tui --recovery` to inspect it. No interrupted batch resumes automatically.

---

## `audit`

Run the 6-step read-only ADB dump, AI analysis, Pydantic validation, and interactive debloat/restriction workflow.

```bash
uv run wizard.py audit [OPTIONS]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `--lang LANG` | From `config.yml` (`en`) | Override UI and report language. |
| `--config PATH` | Per-user `config.yml` or bundled defaults | Path to agent, language, and history configuration file (unrequested CWD `config.yml` files are ignored). |
| `--prompt PATH` | Bundled `prompt.md` (or `./prompt.md` if present) | Path to base audit instructions file. |
| `--agent NAME` | `active_agent` in `config.yml` | Override which configured agent to run. |
| `--model NAME` | From agent config | Override the model for direct LLM API agents (e.g., `gpt-4.1-mini`, `claude-sonnet-4-5`). |
| `--skip-dump DIR` | `None` | Skip ADB dump and read existing dump files from `DIR` (defaults to read-only dry-run). |
| `--allow-writes` | `False` | Allow device writes with `--skip-dump` after verifying `dump_meta.json` serial, age window, and live package fingerprints. |
| `--exclude-category CAT` | `None` | Exclude an audit category (`users`, `packages`, `services`, `device_admins`, `special_access`, `privacy_settings`) before sending to AI (repeatable). |
| `--redact FIELD` | `None` | Redact a setting or special-access field before sending to AI and across retry prompts (repeatable). |
| `--dlp-mode MODE` | From `config.yml` (`off`) | Optional DLP mode (`off`, `sanitize-required`, or `proxy-required`) via `agent-dlp`. |
| `--dlp-policy PATH` | From `config.yml` (`None`) | Path to a local `agent-dlp` policy TOML file (`--dlp-policy-file`). |
| `--dlp-executable CMD` | From `config.yml` (`agent-dlp`) | Executable name in `PATH` or absolute path to `agent-dlp`. |
| `--dlp-proxy-url URL` | From `config.yml` (`http://127.0.0.1:8080`) | Loopback HTTPS proxy URL used in `proxy-required` mode. |
| `--dlp-ca-bundle PATH` | From `config.yml` (`None`) | Path to the Agent DLP CA certificate bundle (PEM) used in `proxy-required` mode. |
| `--dlp-proxy-no-local-sanitize` | `False` | Skip local `agent-dlp sanitize --stdin` pre-filtering when `dlp.mode` is `proxy-required`. |
| `--retries N` | `1` | Number of retry attempts if Pydantic/dump validation fails. |
| `--dry-run` | `False` | Skip device modifications (still sends the previewed audit bundle to the selected AI agent unless cancelled). |
| `--history` / `--no-history` | Opt-out (`False`) | Save (or skip saving) the validated pre-change snapshot to local SQLite history. `--dry-run` skips saving unless `--history` is passed; `--skip-dump` is not auto-saved. |
| `--db PATH` | Per-user default | Override the SQLite history database path. |

---

## `harden`

Apply reversible system-wide privacy and telemetry settings (`settings put`) with pre-write recovery snapshots.

```bash
uv run wizard.py harden [OPTIONS]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `--lang LANG` | From `config.yml` (`en`) | Override UI language. |
| `--dry-run` | `False` | Print `adb shell settings put` commands without executing them. |

Included options (all unchecked by default):
- Disable background Wi-Fi location scanning (`global.wifi_scan_always_enabled=0`)
- Disable background BLE location scanning (`global.ble_scan_always_enabled=0`)
- Hide sensitive notifications on lock screen (`secure.lock_screen_allow_private_notifications=0`)
- Disable automatic app crash reporting (`global.send_action_app_error=0`)
- Enable Private DNS via Quad9 DoT (`dns.quad9.net`)
- Use GrapheneOS privacy-friendly captive portal endpoint (`global.captive_portal_{http,https}_url`)

---

## `rollback`

Restore disabled/uninstalled packages, AppOps/standby restrictions, or system settings from a recovery journal. Rollback never depends on SQLite history; see [Recovery & History](recovery-and-history.md) for guarantees and edge cases.

```bash
uv run wizard.py rollback [OPTIONS] [FILE]
```

| Argument / Option | Default | Description |
| :--- | :--- | :--- |
| `FILE` | Latest file in `audits/recovery/` | Optional path to a specific `rollback_*.json` file. |
| `--lang LANG` | From `config.yml` (`en`) | Override UI language. |
| `--dry-run` | `False` | Preview candidate restore commands offline without connecting or mutating the journal. |

### Rollback Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | All entries restored (including verified idempotent no-ops), `--dry-run`, or user-cancelled. |
| `1` | Missing/invalid rollback file, missing `adb`, or target device serial unavailable/mismatched. |
| `2` | Rollback finished incomplete (one or more entries `failed`, `conflict`, or `uncertain`). |

---

## `doctor`

Run strictly read-only diagnostics covering 7 checks: Python runtime/package version, configuration source, active AI provider readiness (without making network calls or echoing secrets), **Local DLP** readiness (`off`, `sanitize-required`, or `proxy-required` status/CA/reachability checks), `adb` availability in `PATH`, SQLite history database health (creating neither a database nor an identity key), and `audits/recovery/` journal validity.

```bash
uv run wizard.py doctor [--lang LANG] [--config PATH] [--agent NAME] [--db PATH] [--recovery-dir DIR]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `--lang LANG` | From `config.yml` (`en`) | Override UI language. |
| `--config PATH` | Per-user `config.yml` or bundled defaults | Validate a specific configuration file. |
| `--agent NAME` | `active_agent` in `config.yml` | Check a specific configured agent instead of `active_agent`. |
| `--db PATH` | Per-user default | Inspect a specific SQLite history database read-only. |
| `--recovery-dir DIR` | `audits/recovery` | Scan a specific directory for `rollback_*.json` files. |

Exits `0` when all checks are `OK` or `WARN` (for example, missing `adb` or unset optional API key in offline workflows) and `1` on `ERROR` (missing explicit `--config`, invalid configuration, unknown agent, or unreadable/corrupt SQLite database).

---

## Offline History & Maintenance Commands

All history inspection, comparison, and maintenance commands run offline without `adb`, AI provider credentials, or `config.yml`. Empty read queries never create a database or identity key.

### `devices` & `history` & `show`

```bash
# List recorded devices (identified by random UUID, never raw ADB serial)
uv run wizard.py devices [--lang LANG] [--db PATH]

# List recent audit snapshots (optionally filtered by device UUID or unambiguous prefix)
uv run wizard.py history [--lang LANG] [--db PATH] [--device DEVICE_ID] [--limit 20]

# Inspect one recorded snapshot (profiles, coverage, packages, findings)
uv run wizard.py show [--lang LANG] [--db PATH] AUDIT_ID
```

### `diff`

Compare two recorded snapshots belonging to the same device (by `--device ... --last` or two explicit audit UUIDs/prefixes):

```bash
uv run wizard.py diff [--lang LANG] [--db PATH] --device DEVICE_ID --last
uv run wizard.py diff [--lang LANG] [--db PATH] AUDIT_ID_1 AUDIT_ID_2
```

### `import`

Import an existing dump directory and validated `audit_result.json` report into local SQLite history without enabling live device writes:

```bash
uv run wizard.py import [--lang LANG] [--db PATH] [--device DEVICE_ID | --serial SERIAL] [--captured-at ISO8601] AUDIT_DIR REPORT_JSON
```

| Option / Argument | Default | Description |
| :--- | :--- | :--- |
| `AUDIT_DIR` | Required | Existing dump directory containing package lists and `dump_meta.json` (if available). |
| `REPORT_JSON` | Required | Path to an existing validated `audit_result.json` file. |
| `--device DEVICE_ID` | `None` | Associate the import with an existing recorded device UUID (mutually exclusive with `--serial`). |
| `--serial SERIAL` | From `dump_meta.json` | Explicit raw ADB serial to map via HMAC-SHA-256 (mutually exclusive with `--device`). |
| `--captured-at ISO8601` | From `dump_meta.json` / mtime | Override snapshot capture timestamp (ISO-8601). |

Imports are idempotent and never authorize future device modifications.

### `db check` / `db backup` / `db prune` / `db sync-recovery` / `db recovery-index`

```bash
# Run integrity, schema-version, and foreign-key checks
uv run wizard.py db check [--lang LANG] [--db PATH]

# Create a verified online SQLite backup (refuses to overwrite an existing file)
uv run wizard.py db backup [--lang LANG] [--db PATH] OUTPUT_PATH

# Preview and manually delete old audits or one device's history
uv run wizard.py db prune [--lang LANG] [--db PATH] [--device DEVICE_ID] [--before YYYY-MM-DD] [--delete-device] [--dry-run]

# Index existing audits/recovery/rollback_*.json transactions into the rebuildable recovery_index table
uv run wizard.py db sync-recovery [--lang LANG] [--db PATH] [--recovery-dir DIR]

# List indexed recovery transactions (filtered optionally by device UUID and row limit)
uv run wizard.py db recovery-index [--lang LANG] [--db PATH] [--device DEVICE_ID] [--limit 50]
```

| Option (`db prune`) | Description |
| :--- | :--- |
| `--device DEVICE_ID` | Restrict pruning to one device UUID or unambiguous prefix. |
| `--before VALUE` | Delete audits captured strictly before `YYYY-MM-DD` or a timezone-aware ISO-8601 timestamp. |
| `--delete-device` | Delete the specified `--device` and all of its history rows (cannot be combined with `--before`). |
| `--dry-run` | Preview affected device, audit, profile, package, and finding counts without deleting anything. |

---

## How the 6-Step Audit Workflow Works

1. **Step 1 — Connect Device**: Waits for an authorized ADB device. If multiple devices are connected, prompts you to pick one.
2. **Step 2 — Read-Only ADB Dump**: Creates `audits/audit_<YYYYMMDD_HHMMSS>/` and dumps:
   - `users_ids.txt` (via `pm list users`)
   - `packages_u<id>_enabled.txt`, `packages_u<id>_3rdparty.txt`, `packages_u<id>_disabled.txt`, `packages_u<id>_all_uninstalled.txt` for each profile
   - `running_services.txt` (via `dumpsys activity services`)
   - `device_admins.txt` (active Device/Profile Owners & Admins via `dumpsys device_policy`)
   - `special_access.txt` (Accessibility services, Notification Listeners, and `SYSTEM_ALERT_WINDOW` / `GET_USAGE_STATS` / `REQUEST_INSTALL_PACKAGES` grants per profile)
   - `privacy_settings.txt` (Private DNS, background Wi-Fi/BLE scanning, lockscreen notifications, and crash reporting posture)
   - `dump_meta.json` (device serial, timestamp, and per-profile package SHA-256 fingerprints)

   Once this step finishes, you can safely disconnect your phone during AI analysis.
3. **Step 3 — AI Analysis**: Previews the target provider, categories, file count, and byte size and requires explicit confirmation before sending. Combines `prompt.md`, allowed dump files (with any `--redact` fields replaced by `[REDACTED]`), the `AuditReport` JSON Schema, and the output-language instruction. Runs CLI agents inside an isolated temporary directory with a filtered environment (`BASE_SAFE_ENV_VARS` + `pass_env`). Note: `--dry-run` skips device writes but still sends the confirmed audit bundle to the selected AI provider.
4. **Step 4 — Pydantic Validation & Artifacts**: Parses the JSON output (unwrapping `stdout_envelope_key` if configured), rejects duplicate/conflicting `(profile, package)` entries, and validates every `(profile, package)` against the dump. Saves `audit_result.json` and `audit_result.md` inside the audit directory. If `--history` (or `history.enabled: true`) is active on a live audit, saves the pre-change snapshot to local SQLite history.
5. **Step 5 — Interactive Review**: Displays three tables (`safe_to_disable`, `move_to_shelter`, `manual_review`), flags packages excluded by deterministic eligibility checks, and opens an all-unchecked selector for eligible `safe_to_disable` items (plus an optional selector for soft AppOps/standby restrictions).
6. **Step 6 — Durable Execution, Soft Restrictions & Recovery**: Binds strictly to the verified `device_serial`, requires explicit confirmation (`default=False`), checks live per-profile state right before each write, and atomically records each operation (`pending` → live verification → `completed`/`failed`/`uncertain`) to `audits/recovery/rollback_<timestamp>_<tx_id>.json` before running `pm disable-user`, reversible system-package `pm uninstall -k --user`, `appops set`, or `am set-standby-bucket`.
