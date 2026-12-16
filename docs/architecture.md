# Architecture

`adb-debloat-wizard` is an interactive Android ADB privacy/bloatware audit, soft-hardening, and recovery tool. Its architecture isolates untrusted AI analysis and terminal UI from deterministic safety guards, prompt-free ADB workflows, and crash-resilient recovery journaling.

---

## 1. Core Design Principles

- **Separation of concerns**: Interactive prompts (`cli.py`) and Rich/Markdown rendering (`presentation.py`) are decoupled from deterministic planning (`planner.py`), prompt-free device execution (`operations.py`), durable recovery (`recovery.py`), and bounded ADB I/O (`adb.py`).
- **Fail-closed safety**: Every checkbox and write confirmation defaults to unchecked/`False`, imported dumps (`--skip-dump`) default to read-only, and unknown prior device states skip writes rather than inventing defaults.
- **Anti-hallucination verification**: AI output is validated twice—first against strict Pydantic schemas (`SafePackageFinding.risk == "low"`), then against real per-profile dump files (`AuditReport.verify_against_dump()`), and finally filtered by deterministic eligibility rules in `planner.build_action_plan()`.
- **Strict target binding & atomic journaling**: Every write and rollback binds to an explicit `device_serial` via `require_adb_device()`, and every mutation is written to `audits/recovery/` before the ADB command runs.
- **Offline testability & deferred ADB lookup**: `find_adb()` is called only when live ADB access is required, allowing `--skip-dump --dry-run`, `rollback --dry-run`, and the entire offline test suite to run without `adb` installed.

---

## 2. Package Layout & Module Dependencies

```mermaid
flowchart TD
    Launcher["wizard.py (PEP 723 launcher)"] --> CLI["cli.py (facade & routing)"]
    EntryScript["adb-debloat-wizard (console script)"] --> CLI

    CLI --> Commands["commands/ (parser, audit, actions, history, doctor, devices, progress)"]
    CLI --> TUI["tui/ (Textual dashboard, browser, history_view, audit)"]
    Commands --> Pres["presentation.py (Rich tables & Markdown)"]
    Commands --> I18n["i18n.py (importlib.resources YAML)"]
    Commands --> Workflow["audit_workflow.py (shared audit pipeline)"]
    Commands --> Progress["progress.py (progress & cancellation events)"]
    Commands --> Capture["capture.py (immutable AuditCapture & bundle)"]
    Commands --> Agent["agent.py (isolation & retry)"]
    Commands --> Planner["planner.py (planning & write guards)"]
    Commands --> Ops["operations.py (prompt-free workflows)"]
    Commands --> Recovery["recovery.py (journal & reconciliation)"]
    Commands --> ADB["adb.py (bounded ADB & state readers)"]
    Commands --> History["history.py (immutable snapshots)"]
    Commands --> Diff["diff.py (pure snapshot diff)"]
    Commands --> Storage["storage/ (SQLite history, identity, migrations, browse)"]

    TUI --> Workflow
    TUI --> Progress
    TUI --> Storage
    TUI --> Diff
    Workflow --> Capture
    Workflow --> Agent
    Workflow --> DLP["dlp.py (local sanitizer & verified HTTPS proxy)"]
    Workflow --> Planner
    Workflow --> History

    Storage --> History
    Diff --> History
    History --> Models
    History --> Agent

    Agent --> Capture
    Agent --> DLP
    Agent --> LLM["llm_api.py (OpenAI, Anthropic, Gemini)"]
    Agent --> Progress
    Agent --> Models["models.py (Pydantic v2 schemas)"]
    DLP --> Models
    LLM --> DLP
    Capture --> Models
    LLM --> Models

    Ops --> Recovery
    Ops --> Policy["policy.py (eligibility & critical tokens)"]
    Ops --> ADB
    Ops --> Models

    Planner --> Policy
    Planner --> ADB
    Planner --> Models

    Recovery --> ADB
    Recovery --> Models

    ADB --> Models
    Pres --> Models
    Pres --> Recovery
```

### Module Responsibilities

| Module | Responsibility |
| :--- | :--- |
| `wizard.py` | Thin PEP 723 standalone launcher; prepends `src/` to `sys.path` and calls `adb_debloat_wizard.cli:main`. |
| `src/adb_debloat_wizard/cli.py` | Thin CLI entrypoint and compatibility facade delegating subcommands to `commands/` with early `--lang` detection. |
| `src/adb_debloat_wizard/commands/` | Modular subcommand definitions and handlers (`parser.py`, `audit.py`, `actions.py`, `history.py`, `doctor.py`, `devices.py`, `progress.py`). |
| `src/adb_debloat_wizard/tui/` | Lazily loaded Textual interface (`app.py`, `app.tcss`, `dashboard.py`, `browser.py`, `history_view.py`, `audit.py`) for offline history inspection, snapshot comparison, and imported-audit consent/analysis. |
| `src/adb_debloat_wizard/audit_workflow.py` | Shared audit pipeline stages (capture loading, frozen request preparation, DLP preflight, approved analysis, artifact export, optional live history saving, and action planning) shared by CLI and TUI. |
| `src/adb_debloat_wizard/progress.py` | Metadata-only progress events and thread-safe cancellation tokens used across CLI and Textual workers. |
| `src/adb_debloat_wizard/presentation.py` | Rich terminal panels/tables, provider/bundle previews, `doctor` diagnostics, workflow result summaries, offline `rollback --dry-run` rendering, and `audit_result.md` export. |
| `src/adb_debloat_wizard/i18n.py` | `Translator` backed by `importlib.resources.files("adb_debloat_wizard")` with `en.yml` canonical fallback and CLI/config language detection. |
| `src/adb_debloat_wizard/models.py` | Pydantic v2 schemas: `WrapperConfig`, `DlpConfig`, `AuditReport`, `ProfilePackageInventory`, `DumpMetadata`, `RestoreCheckpoint`, discriminated-union `RollbackEntry`, and `RollbackRecord` (v2). |
| `src/adb_debloat_wizard/capture.py` | Single-pass immutable `AuditCapture` loader (`load_audit_capture`) and sanitized provider bundle builder (`freeze_bundle`). |
| `src/adb_debloat_wizard/agent.py` | Prompt assembly, provider summary, `--exclude-category` / `--redact` enforcement across retries, optional `dlp.py` sanitization/proxy enforcement per attempt, isolated `TemporaryDirectory` CLI execution, and Pydantic validation retry loop. |
| `src/adb_debloat_wizard/dlp.py` | Opt-in Agent DLP integration: local prompt sanitization (`agent-dlp sanitize --stdin`), verified HTTPS proxy readiness (`agent-dlp status --json`, loopback URL, CA SSL context, TCP reachability, verified provider routes), and schema/package contract checks. |
| `src/adb_debloat_wizard/llm_api.py` | Direct `httpx` clients for `openai_compat`, `anthropic`, and `gemini`, explicit proxy/CA transport (`trust_env=False`, zero direct fallback in `proxy-required`), env-var-only key resolution, and sanitized HTTP/network error reporting. |
| `src/adb_debloat_wizard/policy.py` | Centralized `CRITICAL_PACKAGE_TOKENS` screening and uniform `evaluate_package_eligibility()` policy decisions. |
| `src/adb_debloat_wizard/planner.py` | Per-profile package state resolution (`dump_package_state`), conflict filtering (`build_action_plan`), and `--skip-dump --allow-writes` guard (`verify_imported_dump_for_writes`). |
| `src/adb_debloat_wizard/operations.py` | Prompt-free execution workflows: `apply_disable_packages`, `filter_reversible_uninstalls`, `apply_uninstall_fallback`, `apply_restrict_packages`, and `apply_hardening_options`. |
| `src/adb_debloat_wizard/recovery.py` | Exclusive transaction creation (`audits/recovery/`), `RecoveryJournal`, legacy v1 migration & `.v1.bak` backup, forward/rollback live reconciliation, and checkpointed multi-step restoration. |
| `src/adb_debloat_wizard/history.py` | Pure immutable snapshot models (`AuditSnapshot`, `StoredAuditSnapshot`, `DeviceSummary`, `AuditSummary`), strict UTC/profile normalization, and `build_audit_snapshot()`. |
| `src/adb_debloat_wizard/diff.py` | Pure snapshot comparison (`diff_snapshots`) distinguishing complete vs. partial coverage and unavailable profiles without SQLite or ADB calls. |
| `src/adb_debloat_wizard/storage/` | Per-user SQLite history (`database.py`, `migrations.py`, `identity.py`, `history.py`, `browse.py`) with WAL/fallback, read-only browsing, verified backups, HMAC-SHA-256 device matching, and bounded transactions. |
| `src/adb_debloat_wizard/adb.py` | Deferred `find_adb()`, timeout-bounded `run_adb_result()`/`run_adb()`, strict `require_adb_device()`, tri-state `ReadState[T]` readers, read-only `dump_android_state()`, `HARDENING_OPTIONS`, and explicit rollback command dispatch. |
| `scripts/quality_gate.py` | Local/CI quality runner executing static checks concurrently before the offline `pytest` suite. |

```text
src/adb_debloat_wizard/
├── __init__.py       # Package metadata
├── adb.py            # Bounded-timeout ADB runner, strict state readers & read-only dump
├── agent.py          # Filtered CLI runner, provider preview, redaction & retry loop
├── audit_workflow.py # Shared audit pipeline stages (CLI + TUI)
├── capture.py        # Single-pass immutable AuditCapture & sanitized provider bundle builder
├── cli.py            # Thin CLI entrypoint & compatibility facade
├── commands/         # Modular subcommands (parser, audit, actions, history, doctor, devices, progress)
├── config.py         # Config precedence (--config > per-user > bundled defaults)
├── config.yml        # Packaged default agent, language, and DLP settings
├── diff.py           # Pure snapshot comparison (profiles, coverage, states, versions, findings)
├── dlp.py            # Optional Agent DLP local sanitizer & verified HTTPS proxy guards
├── history.py        # Immutable audit snapshot models & dump-to-snapshot conversion
├── i18n.py           # importlib.resources YAML locale loader & --lang detection
├── llm_api.py        # Direct HTTP LLM API clients (OpenAI-compat, Anthropic, Gemini)
├── locales/          # Packaged translation catalogs (en, pl, de, fr, it, es)
├── models.py         # Pydantic v2 models, discriminated-union rollback & dump verification
├── operations.py     # Prompt-free device operation workflows backed by RecoveryJournal
├── planner.py        # Deterministic conflict checks, planning & imported dump guards
├── policy.py         # Centralized critical-package & eligibility policy decisions
├── presentation.py   # Rich terminal tables, previews, workflow output & Markdown rendering
├── progress.py       # Metadata-only progress events & cancellation tokens
├── prompt.md         # Bundled default audit prompt
├── recovery.py       # Atomic pre-write recovery journal, migration & reconciliation
├── storage/          # Local SQLite history engine (database, migrations, identity, history, browse)
└── tui/              # Lazily loaded Textual TUI (app, app.tcss, dashboard, browser, history_view, audit)
wizard.py             # Standalone PEP 723 launcher (delegates to adb_debloat_wizard.cli)
```

For user-facing CLI flags, agent configuration, and recovery/history guides, see [cli-reference.md](cli-reference.md), [configuration.md](configuration.md), and [recovery-and-history.md](recovery-and-history.md).

---

## 3. Command Workflows

### 3.1 `audit` (6-Step Pipeline)

```mermaid
flowchart LR
    S1["1. Connect or Import Dump"] --> S2["2. Read-Only ADB Dump"]
    S2 --> S3["3. Provider Preview & AI Call"]
    S3 --> S4["4. Pydantic + Dump Validation"]
    S4 --> S5["5. Deterministic Plan & Selection"]
    S5 --> S6["6. Journaled Writes & Fallback"]
```

1. **Connect or Import (`_prepare_audit_source`, `_resolve_audit_write_mode`)**:
   - Live runs wait for an authorized device via `wait_for_adb_device()` and dump into `audits/audit_<YYYYMMDD_HHMMSS>/`.
   - Imported dumps (`--skip-dump <dir>`) default to read-only (`effective_dry_run = True`, `serial = None`). Device writes are permitted only when `--allow-writes` is passed **and** `verify_imported_dump_for_writes()` verifies `dump_meta.json` against the live device serial, 24-hour freshness window (`_is_metadata_fresh`), and per-profile package SHA-256 fingerprints (`_fingerprints_match_live`).
2. **Read-Only ADB Dump (`dump_android_state`)**:
   - Collects `users_ids.txt`, per-profile `packages_u<id>_{enabled,3rdparty,disabled,all_uninstalled}.txt`, `running_services.txt`, `device_admins.txt`, `special_access.txt`, `privacy_settings.txt`, and `dump_meta.json` (including local-only OS release/build fingerprint and per-profile package version codes for history diffing).
   - Computes per-profile package fingerprints with `compute_profile_package_fingerprint()`.
   - Loads the dump once into an immutable `AuditCapture` (`load_audit_capture()`), which supplies the frozen sanitized bundle, Pydantic validation context, action plan inputs, and history snapshot without re-reading mutable files on disk.
3. **Provider Preview & AI Analysis (`_confirm_provider_transmission`, `run_agent_with_retry`)**:
   - Previews provider destination/model, categories, file count, excluded categories, redacted fields, and byte size via `print_provider_preview()`, requiring explicit confirmation (`default=False`).
   - Reuses the frozen `AuditCapture` bundle verbatim with `--exclude-category` and `--redact` on the initial prompt and every retry.
4. **Validation & Artifacts (`AuditReport`, `_write_audit_artifacts`)**:
   - Parses JSON (`extract_json_payload`, optional `stdout_envelope_key` unwrapping), validates `AuditReport` against the immutable `AuditCapture` (`context={"audit_dir": audit_dir, "audit_capture": capture}`), and retries up to `--retries` times with validation error feedback.
   - Persists `audit_result.json` and `audit_result.md`.
5. **Deterministic Planning & Selection (`build_action_plan`, `select_packages_to_disable`, `select_packages_to_restrict`)**:
   - Independently of the AI, `build_action_plan()` filters out duplicate/conflicting `(profile, package)` pairs, packages matching `CRITICAL_PACKAGE_TOKENS`, and packages whose recorded state in `ProfilePackageInventory` is not `"enabled"`.
   - Presents findings in Rich tables and prompts with all `questionary` checkboxes unchecked (`checked=False`).
6. **Journaled Execution (`execute_disable`, `execute_restrict`)**:
   - Requires final confirmation (`default=False`), binds to `active_serial`, and executes through `RecoveryJournal` into `audits/recovery/rollback_<timestamp>_<tx_id>.json`:
     - `apply_disable_packages()`: captures `previous_enabled_override` via `read_package_enabled_override()` and runs `pm disable-user`.
     - `_handle_uninstall_fallback()`: for failed disables, `filter_reversible_uninstalls()` screens for system packages; if confirmed, `apply_uninstall_fallback()` re-verifies device serial, eligibility, live effective state, and enabled override immediately before each `pm uninstall -k --user` write (`_verify_fallback_item`).
     - `apply_restrict_packages()`: reads prior AppOps modes (`RUN_IN_BACKGROUND`, `RUN_ANY_IN_BACKGROUND`, `READ_CLIPBOARD`, `ACCESS_BACKGROUND_LOCATION`) and standby bucket (`read_standby_bucket()`), skipping targets whose prior state is `"unknown"`, then applies `"ignore"` / `"restricted"`.

### 3.2 `harden`

1. `select_hardening_options()` presents `HARDENING_OPTIONS` (`wifi_scan`, `ble_scan`, `lockscreen_private`, `crash_reports`, `private_dns_quad9`, `captive_portal_grapheneos`) unchecked by default.
2. In live mode, `execute_hardening()` confirms against `active_serial` and delegates to `apply_hardening_options()`.
3. Each setting reads its prior state via `read_setting_state()`. Settings returning `"unknown"` are skipped; `"value"` and confirmed `"absent"` snapshot `previous_present` and `previous_value` into `SettingRollbackEntry` inside `RecoveryJournal`. Multi-setting options preflight all prior states before writing any member and share a `group_id`.

### 3.3 `rollback`

1. **Discovery & Validation**: If no file path is passed, `discover_latest_recovery_file()` scans `audits/recovery/rollback_*.json` non-recursively by `st_mtime`. `load_recovery_record()` validates v2 JSON or migrates legacy v1 dicts via `migrate_legacy_rollback_dict()`.
2. **Offline Preview (`--dry-run`)**: `print_rollback_dry_run()` makes no ADB calls and never mutates the journal. It states that live checks decide final execution, labels `completed` entries as conditional candidates, and explains `failed`, `rolled_back`, missing-history legacy `setting_put` entries, and `pending`/`uncertain`/`conflict` entries.
3. **Live Execution (`execute_rollback_record`)**:
   - Binds strictly to `record.device_serial` via `require_adb_device()`.
   - Runs `reconcile_record()` on uncheckpointed `pending`/`uncertain` forward entries.
   - Iterates `record.entries` in reverse order, verifies live device state before each restore, executes explicit command sequences from `build_rollback_adb_commands()`, persists checkpoints around multi-step restores, and returns a `RollbackSummary`.
4. **Exit Codes**:
   - `EXIT_OK` (`0`): all entries restored (including verified no-ops), `--dry-run`, or user cancelled.
   - `EXIT_ERROR` (`1`): missing/invalid rollback file, missing `adb`, or missing/mismatched target device serial.
   - `EXIT_ROLLBACK_INCOMPLETE` (`2`): summary ends with any `failed`, `skipped_conflict`, or `skipped_uncertain` outcome.

---

## 4. Core Subsystems

### 4.1 Schemas & Anti-Hallucination (`models.py`)

- **Agent Config**: `WrapperConfig` maps `agents` to a union of `CliAgentConfig` (`kind: Literal["cli"] = "cli"`) and `ApiAgentConfig` (`kind: Literal["openai_compat", "anthropic", "gemini"]`), both configured with `ConfigDict(extra="forbid")`. `ApiAgentConfig` accepts `api_key_env` (env var name) and rejects literal `api_key` keys.
- **Audit Validation**:
  - `SafePackageFinding` pins `risk: Literal["low"] = "low"` in the JSON Schema sent to AI models.
  - `AuditReport.check_no_duplicates_or_conflicts()` rejects duplicate or contradictory `(profile, package)` entries across `safe_to_disable`, `move_to_shelter`, and `manual_review`.
  - `AuditReport.verify_against_dump()` checks every `(profile, package)` against `packages_<profile>_*.txt` and `running_services.txt` (including `c:<client_pkg>` client tokens).
  - `load_profile_inventories()` keeps `ProfilePackageInventory` sets separate (`enabled`, `disabled`, `third_party`, `all_uninstalled`, `running_services`) so disabled or removed packages are never conflated with active ones.
- **Typed Recovery Models**: `RollbackEntry` is a discriminated union keyed by `action` (`extra="forbid"`):
  - `DisableUserRollbackEntry` (`action="disable_user"`, tracks `previous_enabled_override`)
  - `UninstallUserRollbackEntry` (`action="uninstall_user"`, tracks `previous_state` and `previous_enabled_override`)
  - `AppOpsRollbackEntry` (`action="appops_set"`, tracks `op`, `previous_mode`, `intended_mode`)
  - `StandbyBucketRollbackEntry` (`action="standby_bucket"`, tracks `previous_bucket`, `intended_bucket`)
  - `SettingRollbackEntry` (`action="setting_put"`, tracks `namespace`, `key`, `previous_present`, `previous_value`, `intended_value`, and `intended_value_unavailable`)

### 4.2 ADB Runner & Tri-State Readers (`adb.py`)

- **Bounded Timeouts**: Every call flows through `run_adb_result()` using explicit timeouts: `ADB_TIMEOUT_QUICK = 10.0`, `ADB_TIMEOUT_PACKAGE = 30.0`, and `ADB_TIMEOUT_DUMP = 60.0`. Timeouts raise `AdbTimeoutError` in `run_adb()`.
- **Tri-State Observations**: `ReadState[T]` distinguishes `"value"`, `"absent"`, and `"unknown"`. Readers (`read_setting_state`, `read_appop_mode`, `read_standby_bucket`, `read_package_state`, `read_package_enabled_override`) scan output for `_ERROR_MARKERS` and confirm `"absent"` explicitly (for example `_confirm_empty_setting` distinguishes an unset setting from an empty string).
- **Package Override Fidelity**: `read_package_enabled_override()` inspects `dumpsys package <pkg>` (`_extract_active_package_section` and `_parse_package_enabled_override`) to distinguish inherited manifest defaults (`enabled=0` -> `"default"`, restored via `pm default-state`) from explicit overrides (`enabled=1` -> `"enabled"`, restored via `pm enable`), falling back to `"unknown"` (effective-availability-only notice) when unavailable.
- **Explicit Rollback Dispatch**: `build_rollback_adb_args()` uses structural `match` over `RollbackEntry` subclasses (raising `ValueError` on unexpected variants). `build_rollback_adb_commands()` expands `UninstallUserRollbackEntry` into a 1- or 2-step sequence (`pm install-existing` followed by `pm disable-user`, `pm default-state`, or `pm enable` when needed).

### 4.3 Recovery Engine & Entry Lifecycle (`recovery.py`)

```mermaid
stateDiagram-v2
    [*] --> pending : "Pre-write save (RecoveryJournal)"
    pending --> completed : "Live state matches intended"
    pending --> failed : "Live state matches previous"
    pending --> uncertain : "Timeout, error, or unexpected state"
    uncertain --> completed : "Reconcile matches intended"
    uncertain --> failed : "Reconcile matches previous"
    completed --> rolled_back : "Restore verified or already reverted"
    completed --> conflict : "Live state differs from both values"
    completed --> uncertain : "Restore interrupted, failed, or unreadable"
    conflict --> rolled_back : "User-resolved or re-verified previous"
    uncertain --> rolled_back : "Checkpointed resume completes"
```

- **Atomic Exclusive Persistence**: `create_transaction_file()` uses `os.O_CREAT | os.O_EXCL` with `<YYYYMMDD_HHMMSS>_<12-hex-tx_id>` filenames under `audits/recovery/`. `save_record_atomic()` validates the serialized JSON with `RollbackRecord.model_validate_json()` before writing to a temp file and atomically replacing the target via `os.replace()`.
- **Legacy v1 Migration**: `load_recovery_record()` migrates legacy v1 dicts via `migrate_legacy_rollback_dict()`. Before any v2 write to a legacy file, `_preserve_legacy_v1_backup()` copies the original bytes once to `<file>.v1.bak`. Legacy `setting_put` entries set `intended_value_unavailable=True` rather than fabricating an intended value.
- **Pre-Restore Drift Check**: Before restoring a `completed` entry, `_restore_entry()` evaluates live device state:
  - Matches previous state -> mark `rolled_back` (`0` writes).
  - Matches intended state -> execute restore command(s).
  - Differs from both (e.g., manual user edit) -> mark `conflict` (`0` writes, `skipped_conflict`).
  - Unreadable or missing historical `intended_value` -> mark `uncertain` (`0` writes, `skipped_uncertain`).
- **Checkpointed Multi-Step Resumption**: For multi-step restores (`UninstallUserRollbackEntry` with `total_steps > 1`), `_execute_restore_steps()` persists `RestoreCheckpoint(total_steps, completed_steps, in_progress_step)` before and after each step. On retry, `_resolve_checkpointed_restore()` verifies live state against the saved checkpoint and resumes only the remaining step—or marks `conflict` with zero writes if the device changed externally during the gap.

### 4.4 AI Execution, Isolation, Privacy & DLP (`agent.py`, `llm_api.py`, `dlp.py`)

- **CLI Agent Sandbox**: `_run_cli_agent_once()` runs inside an isolated `tempfile.TemporaryDirectory()` (`cwd=tmp_path`) so agents cannot read unrelated repo files or write stray artifacts. `build_agent_env()` forwards only `BASE_SAFE_ENV_VARS` plus explicit per-agent `pass_env` and `env` overrides.
- **Windows Safety**: Prompt files are written UTF-8 without BOM (`encoding="utf-8"`), and `config.yml` defaults prefer `input_mode: stdin` or `file` to avoid Windows' ~32 KB command-line length limit.
- **Direct HTTP APIs (`llm_api.py`)**: `call_llm_api()` resolves the token at call time from `os.environ[agent.api_key_env]`, dispatches to OpenAI-compatible (`/chat/completions`), Anthropic (`/v1/messages`), or Gemini (`:generateContent` with `x-goog-api-key` header), and passes errors through `_sanitize_error_text()` so API keys are replaced with `[REDACTED]`.
- **Optional Agent DLP (`dlp.py`)**: Supports `sanitize-required` (`agent-dlp sanitize --stdin` on every prompt and validation-retry payload, fail-closed with contract verification) and `proxy-required` (rejects CLI agents/unverified routes, checks `agent-dlp status --json` mode/protection/components and loopback TCP reachability, binds `httpx.Client` explicitly with `proxy=...`, `verify=<CA SSLContext>`, `trust_env=False`, zero direct fallback on `ProxyError`/`ConnectError`, and optional defense-in-depth local sanitization).

### 4.5 Localization & Packaging (`i18n.py`, `pyproject.toml`)

- Six translation catalogs (`en.yml`, `pl.yml`, `de.yml`, `fr.yml`, `it.yml`, `es.yml`) and the default `prompt.md` live inside `src/adb_debloat_wizard/` so Hatchling wheels include them out of the box.
- `i18n.Translator` always loads `en.yml` first and overlays the target catalog; missing keys fall back transparently to English.
- Dual execution paths: `uv run wizard.py ...` (PEP 723 standalone script) and `adb-debloat-wizard ...` (installed package entrypoint).

---

## 5. Runtime Artifacts & Privacy Boundaries

Runtime outputs are excluded from version control via `.gitignore` and enforced by `scripts/quality_gate.py` (`FORBIDDEN_TRACKED_RE`):

- **Recovery JSON remains authoritative**: `audits/recovery/rollback_*.json` has zero dependency on SQLite (`recovery.py` and `cli.run_rollback()` never open the history database). A missing, locked, corrupt, or newer database never blocks rollback, and historical findings never authorize device writes.
- **Per-user SQLite history & separate key**: `history.sqlite3` and `installation.key` live in per-user private OS directories (`storage/database.py`) with owner-only permissions and bounded `BEGIN IMMEDIATE` transactions.

```text
audits/
├── audit_<YYYYMMDD_HHMMSS>/
│   ├── users_ids.txt
│   ├── packages_u<id>_{enabled,3rdparty,disabled,all_uninstalled}.txt
│   ├── running_services.txt
│   ├── device_admins.txt
│   ├── special_access.txt
│   ├── privacy_settings.txt
│   ├── dump_meta.json
│   ├── audit_result.json
│   └── audit_result.md
└── recovery/
    ├── rollback_<YYYYMMDD_HHMMSS>_<tx_id>.json
    └── rollback_<YYYYMMDD_HHMMSS>_<tx_id>.json.v1.bak   # created once on v1->v2 update
```

---

## 6. Quality Gate & CI Verification

`scripts/quality_gate.py` runs six static gates concurrently before executing the offline `pytest` suite (`--cov=adb_debloat_wizard`, branch coverage enabled, `fail_under = 80` in `pyproject.toml`):

1. `ruff format --check` (`src`, `tests`, `scripts`, `wizard.py`)
2. `ruff check` (including McCabe complexity `<= 10` and `PLW1510`)
3. `pyright` (`typeCheckingMode = "standard"`)
4. `radon cc` (every function/method/class in `src`, `wizard.py`, `scripts` must be Grade `A` or `B`)
5. `unref` (dead code check)
6. Locale parity & git hygiene (`100%` key and `{placeholder}` parity across all `locales/*.yml`, every `t("...")` key and kwarg set in `src/` verified against `en.yml`, zero sensitive artifacts tracked in Git)

`.github/workflows/ci.yml` runs a `[ubuntu-latest, windows-latest]` × Python `["3.12", "3.13"]` matrix executing `uv lock --check`, `scripts/quality_gate.py`, `scripts/run_storage_compat.py`, CLI smoke checks (`--version`, `--help`, `--lang pl --help`, `audit --help`, `rollback --help`, `doctor`), and wheel + sdist build verification (`twine check --strict`, `scripts/check_release.py --allow-unreleased`, and `scripts/smoke_distribution.py`). A separate `dependency-audit` job exports runtime dependencies and runs `pip-audit --strict --disable-pip --require-hashes`.

For contributor rules and verified pitfalls, see [AGENTS.md](../AGENTS.md) and [DEAD_ENDS.md](../DEAD_ENDS.md).
