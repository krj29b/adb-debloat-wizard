# DEAD_ENDS.md

Curated log of verified dead ends, rejected designs, and Android/Windows/packaging traps discovered in `adb-debloat-wizard`.

Read this file before designing or modifying recovery/rollback logic, ADB state readers, agent execution/configuration, packaging, or Android hardening actions. Do not re-introduce a documented dead end without explicit user approval and verified evidence that the underlying constraint has changed.

---

## Recovery, Rollback & State Integrity

### 1. Flat optional-field `RollbackEntry` and catch-all `pm enable` dispatch
- **Attempt / Trap**: Using a single permissive `RollbackEntry` model with optional action-specific fields and a fallback `else` branch in the rollback command builder.
- **Why it failed**: An incomplete entry (such as an `appops_set` entry missing `op`) silently fell through into a `pm enable` command, and invalid entries after valid ones could partially mutate the device (Audit 001 `B02`).
- **Use instead**: Strict discriminated-union `RollbackEntry` models (`extra="forbid"`) in `src/adb_debloat_wizard/models.py`, explicit action dispatch in `build_rollback_adb_commands()`, and full-record validation before any write. Legacy v1 files migrate only through `migrate_legacy_rollback_dict()`.
- **Ref**: `src/adb_debloat_wizard/models.py`, `src/adb_debloat_wizard/adb.py`, `src/adb_debloat_wizard/recovery.py`, `.spec/audits/audit-001.md` (`B02`).

### 2. In-memory batch journaling and second-resolution filenames
- **Attempt / Trap**: Accumulating recovery entries in memory until after a batch finishes and naming files with second-resolution timestamps (`rollback_<YYYYMMDD_HHMMSS>.json`).
- **Why it failed**: Interruptions, crashes, or timeouts before the final save lost recovery history, and two transactions within the same second could overwrite each other (Audit 001 `B04`, `B08`).
- **Use instead**: Create unique transaction files exclusively (`create_transaction_file` with `tx_id` under `audits/recovery/`) and persist each entry atomically (`pending` -> write -> live-state reconciliation -> `completed`/`failed`/`uncertain`) via `RecoveryJournal` before running the ADB write.
- **Ref**: `src/adb_debloat_wizard/recovery.py`, `.spec/audits/audit-001.md` (`B04`, `B08`).

### 3. Coercing failed, empty, or unfamiliar ADB reads to synthetic defaults
- **Attempt / Trap**: Treating ADB read errors, permission denials, timeouts, or unrecognized output as `null`, `default`, or `active`.
- **Why it failed**: Rollback could later delete an existing setting or overwrite a real non-default mode/bucket with a guessed fallback (Audit 001 `B03`).
- **Use instead**: Return tri-state `ReadState` (`"value"`, `"absent"`, `"unknown"`) from `read_setting_state()`, `read_appop_mode()`, `read_standby_bucket()`, `read_package_state()`, and `read_package_enabled_override()`. Skip writes whenever the prior state is `"unknown"`.
- **Ref**: `src/adb_debloat_wizard/adb.py`, `.spec/audits/audit-001.md` (`B03`).

### 4. Mutating legacy v1 files in place or fabricating `intended_value`
- **Attempt / Trap**: Overwriting legacy v1 recovery files directly or inventing an `intended_value` when migrating legacy `setting_put` entries so post-failure validators pass.
- **Why it failed**: A failed restore transitioned the migrated `setting_put` entry to `uncertain`, whose validator rejected missing `intended_value` on reload—rendering the entire recovery file unreadable and blocking recovery of every other entry inside it (Audit 002 `R01`).
- **Use instead**: Preserve original legacy v1 bytes once in `<file>.v1.bak`, validate serialized JSON against `RollbackRecord` before replacing in `save_record_atomic()`, and mark unavailable legacy history explicitly with `intended_value_unavailable=True`.
- **Ref**: `src/adb_debloat_wizard/recovery.py`, `src/adb_debloat_wizard/models.py`, `.spec/audits/audit-002.md` (`R01`).

### 5. Marking unexpected post-write third states as `failed`
- **Attempt / Trap**: Classifying any post-write live state that does not match `intended_value` as `failed`.
- **Why it failed**: Rollback skips `failed` entries. If an interrupted or partial write produced an unexplained third state, marking it `failed` prevented later reconciliation and review (Audit 002 `R03`).
- **Use instead**: Unify post-write verification with error/timeout reconciliation in `recovery.py`: mark `failed` only when the previous state is confirmed, and retain `uncertain` for unexplained third states or unreadable states.
- **Ref**: `src/adb_debloat_wizard/recovery.py`, `.spec/audits/audit-002.md` (`R03`).

### 6. Blindly restoring `completed` entries without live drift checks
- **Attempt / Trap**: Running the restore command for every `completed` entry without first reading current device state.
- **Why it failed**: If the user had manually reverted the target or changed it to a third state after the wizard ran, rollback could silently overwrite the user's later manual change (Audit 002 `R02`).
- **Use instead**: Inspect live state before restoring each `completed` entry: mark already-reverted targets `rolled_back` with zero writes, preserve user-modified third states as `conflict` (`outcome="skipped_conflict"`) with zero writes, and keep unreadable/insufficient-history entries `uncertain`.
- **Ref**: `src/adb_debloat_wizard/recovery.py`, `.spec/audits/audit-002.md` (`R02`).

### 7. Multi-step package restores without per-step checkpoints
- **Attempt / Trap**: Running multi-command restores (e.g., `pm install-existing` followed by `pm default-state` / `pm enable` / `pm disable-user`) and updating the journal only after all commands finish.
- **Why it failed**: Disconnecting after step 1 left the package in an intermediate state (`enabled=0` manifest default instead of explicit `enabled=1`); on retry, rollback could not tell whether the intermediate state came from its own prior attempt or an outside change (Audit 003 `A301`).
- **Use instead**: Persist `RestoreCheckpoint` metadata on rollback entries before and after each restore step so retries resume only the verified remaining step when live state matches the checkpoint, while preserving conflicting changes with zero writes.
- **Ref**: `src/adb_debloat_wizard/models.py`, `src/adb_debloat_wizard/recovery.py`, `.spec/audits/audit-003.md` (`A301`).

### 8. Reusing pre-confirmation snapshots for `pm uninstall -k --user` fallback
- **Attempt / Trap**: Checking system-package eligibility once before the confirmation prompt and reusing that snapshot (and assumed `enabled` state) when executing `pm uninstall -k --user` fallback.
- **Why it failed**: If a package was disabled, removed, or changed while the user reviewed the confirmation prompt, fallback could record the wrong previous state and corrupt later rollback (Audit 003 `A302`).
- **Use instead**: Re-verify target device binding, non-critical system-package eligibility, live per-profile package state, and `previous_enabled_override` immediately before each fallback write (`_verify_fallback_item` in `src/adb_debloat_wizard/operations.py`).
- **Ref**: `src/adb_debloat_wizard/operations.py`, `.spec/audits/audit-003.md` (`A302`).

### 9. Blanket `pm enable` on package restore
- **Attempt / Trap**: Always issuing `pm enable --user <uid> <pkg>` to restore a previously available package.
- **Why it failed**: Android distinguishes an inherited manifest default (`enabled=0` -> `default`) from an explicit user/system enable override (`enabled=1` -> `enabled`). Blanket `pm enable` turns a manifest-default package into an explicit override (Audit 002 `R04`).
- **Use instead**: Capture `previous_enabled_override` (`"default"`, `"enabled"`, or `"unknown"`) via `read_package_enabled_override()` before mutation and restore with `pm default-state` or `pm enable` when supported, surfacing an effective-availability-only notice when `"unknown"`.
- **Ref**: `src/adb_debloat_wizard/adb.py`, `src/adb_debloat_wizard/recovery.py`, `.spec/audits/audit-002.md` (`R04`).

### 10. Recursive discovery, ignoring `device_serial`, or exiting `0` on incomplete rollback
- **Attempt / Trap**: Recursively globbing for the newest `rollback_*.json`, allowing rollback without binding to `record.device_serial`, or exiting `0` when entries fail/conflict/remain uncertain.
- **Why it failed**: Recursive discovery could pick an unrelated file outside `audits/recovery/`, unpinned rollback could mutate a different connected phone, and exit code `0` masked incomplete recovery from callers (Audit 001 `B01`, Audit 002 `R05`).
- **Use instead**: Discover rollback files non-recursively in `audits/recovery/rollback_*.json` (`discover_latest_recovery_file()`), bind strictly to `record.device_serial` via `require_adb_device()`, and exit with `EXIT_ROLLBACK_INCOMPLETE` (`2`) whenever any entry ends `failed`, `conflict`, or `uncertain`.
- **Ref**: `src/adb_debloat_wizard/recovery.py`, `src/adb_debloat_wizard/adb.py`, `src/adb_debloat_wizard/cli.py`, `.spec/audits/audit-001.md` (`B01`), `.spec/audits/audit-002.md` (`R05`).

### 11. Printing executable-looking commands in offline `rollback --dry-run` for non-restorable entries
- **Attempt / Trap**: Printing raw ADB restore commands for every non-`failed`/non-`rolled_back` entry during offline `rollback --dry-run`.
- **Why it failed**: Offline preview displayed concrete restore commands for legacy `setting_put` entries lacking historical `intended_value` (or `pending`/`uncertain`/`conflict` entries) that live rollback actually skips without writing (Audit 003 `A303`).
- **Use instead**: State clearly in `print_rollback_dry_run()` that live device checks determine final actions, label `completed` entries as conditional candidates, and explain `failed`/`rolled_back`, missing-history legacy settings, and `pending`/`uncertain`/`conflict` entries without printing misleading commands.
- **Ref**: `src/adb_debloat_wizard/presentation.py`, `.spec/audits/audit-003.md` (`A303`).

---

## Android & ADB Platform Constraints

### 12. Revoking install-time permissions (e.g., `INTERNET`) via `pm revoke`
- **Attempt / Trap**: Trying to strip `android.permission.INTERNET` or other install-time permissions on non-root stock Android via `adb shell pm revoke`.
- **Why it failed**: Stock Android without root only permits revoking runtime permissions (location, camera, contacts, notifications) via `pm revoke`; install-time permissions like `INTERNET` cannot be revoked over ADB.
- **Use instead**: Apply non-root behavioral containment: `cmd appops set` (`RUN_IN_BACKGROUND`, `RUN_ANY_IN_BACKGROUND`, `READ_CLIPBOARD`, `WAKE_LOCK`, `ACCESS_BACKGROUND_LOCATION`), `am set-standby-bucket ... restricted`, or system-wide Private DNS (`private_dns_mode` / `private_dns_specifier`).
- **Ref**: `.spec/proposed/non-root-hardening.md`.

### 13. Disabling captive portal checks completely
- **Attempt / Trap**: Setting captive portal detection off (`captive_portal_mode 0`) as a default privacy hardening recommendation.
- **Why it failed**: Disabling captive portal probes breaks login flows on hotel, airport, and public captive Wi-Fi networks.
- **Use instead**: Keep captive portal detection functional or point `captive_portal_http_url` / `captive_portal_https_url` to a privacy-friendly endpoint.
- **Ref**: `.spec/proposed/non-root-hardening.md`.

### 14. Merging per-profile package lists during dump validation
- **Attempt / Trap**: Combining `enabled`, `disabled`, and `all_uninstalled` package files into a single set per profile during `AuditReport` validation.
- **Why it failed**: Already-disabled or uninstalled packages passed membership checks and could be offered for disablement or later re-enabled on rollback despite never having been enabled (Audit 001 `B06`).
- **Use instead**: Keep `ProfilePackageInventory` sets separate (`enabled`, `disabled`, `third_party`, `all_uninstalled`, `running_services`) in `src/adb_debloat_wizard/models.py` and exclude disabled/absent/critical packages deterministically in `planner.build_action_plan()`.
- **Ref**: `src/adb_debloat_wizard/models.py`, `src/adb_debloat_wizard/planner.py`, `.spec/audits/audit-001.md` (`B06`).

### 15. Unbounded ADB subprocess calls
- **Attempt / Trap**: Calling `subprocess.run(["adb", ...])` without explicit per-operation timeouts.
- **Why it failed**: Hung ADB daemons or unresponsive devices block the CLI indefinitely and leave writes un-reconciled (Audit 001 `B10`).
- **Use instead**: Route all ADB commands through `run_adb_result()` / `run_adb()` using bounded constants (`ADB_TIMEOUT_QUICK`, `ADB_TIMEOUT_PACKAGE`, `ADB_TIMEOUT_DUMP`) and reconcile timeouts against live state.
- **Ref**: `src/adb_debloat_wizard/adb.py`, `.spec/audits/audit-001.md` (`B10`).

---

## AI Agents, Security, Packaging & Windows

### 16. Passing large prompts via CLI `arg` (`{prompt}`) on Windows
- **Attempt / Trap**: Configuring CLI agents with `input_mode: arg` and `{prompt}` inline in `command`, or writing files without explicit UTF-8 encoding on Windows.
- **Why it failed**: Device dumps with many packages exceed Windows' ~32 KB command-line length limit, and Windows default codepages corrupt non-ASCII output or inject BOMs if `encoding="utf-8"` is omitted.
- **Use instead**: Prefer `input_mode: stdin` or `input_mode: file` (`{prompt_file}`) in `config.yml`, and always read/write text files with `encoding="utf-8"`.
- **Ref**: `config.yml`, `src/adb_debloat_wizard/agent.py`, `AGENTS.md`.

### 17. Inheriting the parent environment or allowing literal `api_key` in `config.yml`
- **Attempt / Trap**: Passing `os.environ` directly to CLI agent subprocesses or accepting a raw `api_key` field in `ApiAgentConfig`.
- **Why it failed**: Unrelated secrets in the user's shell leaked to third-party CLI agents, and literal `api_key` fields in `config.yml` risk accidental credential commits (Audit 001; LLM API plan).
- **Use instead**: Run CLI agents inside an isolated `TemporaryDirectory` (`cwd=tmp_path`) with `build_agent_env()` (`BASE_SAFE_ENV_VARS` + `pass_env` + `env`), and enforce `extra="forbid"` + `api_key_env` on `ApiAgentConfig` so keys live only in environment variables. Also preview provider destination and bundle categories/bytes before sending, and preserve `--exclude-category` / `--redact` across retries.
- **Ref**: `src/adb_debloat_wizard/agent.py`, `src/adb_debloat_wizard/models.py`, `.spec/llm-api-support-plan.md`, `.spec/audits/audit-001.md`.

### 18. Storing locales or `prompt.md` outside `src/adb_debloat_wizard/`
- **Attempt / Trap**: Keeping `locales/*.yml` or `prompt.md` at the repository root and resolving them relative to `Path(__file__)` or CWD.
- **Why it failed**: Building and installing the wheel outside the source checkout omitted those files, causing `--help` and CLI prompts to display raw translation keys like `cli.audit_help` (Audit 001 `B09`).
- **Use instead**: Package `locales/*.yml` and `prompt.md` inside `src/adb_debloat_wizard/`, load them via `importlib.resources.files(...)`, and verify packaging with an out-of-tree clean-wheel smoke test.
- **Ref**: `src/adb_debloat_wizard/i18n.py`, `src/adb_debloat_wizard/agent.py`, `pyproject.toml`, `.spec/audits/audit-001.md` (`B09`).

### 19. Pre-checking AI suggestions or allowing writes on `--skip-dump` by default
- **Attempt / Trap**: Pre-selecting AI `safe_to_disable` findings in interactive prompts, or allowing `--skip-dump <dir>` to mutate whichever device is currently plugged in.
- **Why it failed**: Accepting defaults could disable packages blindly based on unverified AI labels, and an imported dump from device A could mutate device B or act on stale package lists (Audit 001 `B05`, `B07`).
- **Use instead**: Default all interactive selectors and write confirmations to unchecked / `False`, apply deterministic eligibility checks in `planner.build_action_plan()` independently of the AI, and keep `--skip-dump` read-only unless `--allow-writes` is passed AND `verify_imported_dump_for_writes()` confirms `dump_meta.json` matches live device serial, age window, and per-profile package fingerprints.
- **Ref**: `src/adb_debloat_wizard/cli.py`, `src/adb_debloat_wizard/planner.py`, `.spec/audits/audit-001.md` (`B05`, `B07`).

---

## SQLite Storage, History Maintenance & Packaging

### 20. Applying private permissions/ACLs to existing parent directories
- **Attempt / Trap**: Running `ensure_private_dir(path)` (`chmod 0o700` / `icacls /inheritance:r`) unconditionally on `db_path.parent`, `key_path.parent`, or `dest_path.parent` (e.g., during `backup_database()` or custom `--db` paths).
- **Why it failed**: When the parent directory already existed (such as a user-chosen backup folder or shared directory), `ensure_private_dir` overwrote its mode/ACLs from `0755` to `0700`, breaking access to unrelated files (Audit 004 `S401`). On Windows, `os.mkdir(..., 0o700)` in Python 3.12 also sets explicit `SYSTEM`/`Administrators`/`OWNER RIGHTS` ACEs that `icacls /inheritance:r` alone does not remove.
- **Use instead**: Create only missing directory segments in `ensure_private_dir()` without modifying any existing directory; create private files exclusively with `create_private_file()` (`O_CREAT | O_EXCL` + `restrict_file_permissions()`) before writing secret/database bytes; on Windows, combine `/inheritance:r /remove *S-1-5-18 /remove *S-1-5-32-544 /remove *S-1-3-4 /grant:r` in `_apply_windows_private_acl()`.
- **Ref**: `src/adb_debloat_wizard/storage/database.py`, `src/adb_debloat_wizard/storage/identity.py`, `.spec/audits/audit-004.md` (`S401`).

### 21. Enabling WAL mode before read-only schema version preflight
- **Attempt / Trap**: Opening an existing SQLite database read-write and running `PRAGMA journal_mode = WAL` inside `connect_read_write()` before checking `PRAGMA user_version` in `ensure_schema()`.
- **Why it failed**: Opening a newer unsupported schema (e.g. `user_version = 99`) raised `SchemaVersionError` in `ensure_schema()`, but `connect_read_write()` had already mutated the database's persistent journal mode from `DELETE` to `WAL` and touched file permissions (Audit 004 `S403`).
- **Use instead**: Preflight existing databases via read-only URI (`?mode=ro`) in `_preflight_existing_db_readonly()`, re-check `PRAGMA user_version` on the RW handle before configuring WAL, and retain the locked `BEGIN IMMEDIATE` check in `ensure_schema()`.
- **Ref**: `src/adb_debloat_wizard/storage/database.py`, `src/adb_debloat_wizard/storage/migrations.py`, `.spec/audits/audit-004.md` (`S403`).

### 22. Recalculating prune scope after confirmation without selection digest verification
- **Attempt / Trap**: Previewing `db prune` counts on a read-only connection, prompting the user, and then re-running `WHERE` queries inside `execute_prune()` without verifying the exact matched IDs.
- **Why it failed**: Concurrent inserts or same-count replacements between preview and confirmation silently expanded or altered which rows were deleted (Audit 004 `S402`).
- **Use instead**: Include sorted `audit_ids`, `device_ids`, and a canonical SHA-256 `selection_digest` in `PrunePreview`; verify `_prune_selection_matches()` inside `execute_prune()`'s `BEGIN IMMEDIATE` transaction, raising `PruneSelectionChangedError` (rolling back with zero writes) so the CLI displays the updated preview and requests fresh confirmation outside any lock.
- **Ref**: `src/adb_debloat_wizard/storage/history.py`, `src/adb_debloat_wizard/cli.py`, `.spec/audits/audit-004.md` (`S402`).

### 23. Relying solely on `.gitignore` to keep SQLite migration backups out of release archives
- **Attempt / Trap**: Assuming `.gitignore` rules for `*.sqlite3` and `*.sqlite3-wal` prevent private storage artifacts from entering `sdist`/wheel distributions, and preparing optional history snapshots outside `_persist_audit_history`'s `try/except` block.
- **Why it failed**: `history.sqlite3.pre_v2_<hex>.bak` (and unignored sidecars/keys) could be packaged by Hatchling in an unignored or non-git tree (Audit 004 `S404`), and failures in `compute_prompt_template_hash` or `build_audit_snapshot` interrupted the main audit workflow instead of emitting a warning (Audit 004 `S405`).
- **Use instead**: Enforce an explicit `[tool.hatch.build.targets.sdist] only-include` allowlist plus `[tool.hatch.build] exclude` in `pyproject.toml`, extend `FORBIDDEN_TRACKED_RE` in `scripts/quality_gate.py`, inspect built archives with `scripts/inspect_archives.py` (including SQLite magic-byte checks), and wrap all optional history preparation inside `_persist_audit_history`'s error boundary.
- **Ref**: `pyproject.toml`, `scripts/inspect_archives.py`, `scripts/quality_gate.py`, `src/adb_debloat_wizard/cli.py`, `.spec/audits/audit-004.md` (`S404`, `S405`).

---

## Windows development tools

### 24. MSYS Git expands braces in revision arguments from Windows processes
- **Attempt / Trap**: Resolve `main^{commit}` with MSYS Git 2.56.1 from native Windows Python.
- **Why it failed**: MSYS argument expansion passed `main^commit` to Git. The base-ref test failed even though the branch existed.
- **Use instead**: Use Git for Windows or set `MSYS=noglob` for the testing process. Both preserved the literal revision in PowerShell.
- **Ref**: `scripts/select_tests.py:changed_paths`, `tests/test_repo_tools.py::RepositoryToolTests::test_changed_paths_detects_staged_unstaged_untracked_renames_and_base`.

---

## Entry Template

When adding a newly discovered, verified dead end, keep it concise and factual (do not log typos, transient environment glitches, or trivial one-off bugs):

```markdown
### N. <Short descriptive title>
- **Attempt / Trap**: <What approach, assumption, or command was tried>
- **Why it failed**: <Observed failure mode, constraint, or audit/test finding>
- **Use instead**: <Verified working alternative or invariant>
- **Ref**: <File paths, symbol names, tests, or audit IDs>
```
