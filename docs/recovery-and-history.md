# Recovery Guarantees & Local SQLite History

Back to [README.md](../README.md) · See also [CLI Reference](cli-reference.md) · [Configuration](configuration.md) · [Architecture](architecture.md)

---

## Authoritative Recovery Journal (`audits/recovery/`)

Every write workflow (`audit` disable/uninstall/restrict and `harden`) persists an exclusive transaction file under `audits/recovery/rollback_<YYYYMMDD_HHMMSS>_<tx_id>.json` **before** executing any ADB write command, bound strictly to the verified `device_serial`.

- **Recovery JSON remains authoritative**: `audits/recovery/rollback_*.json` is completely independent of SQLite. A missing, locked, corrupt, or newer SQLite database never blocks emergency `rollback`, and historical recommendations stored in SQLite never authorize a device modification.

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

### Textual recovery

Use `tui --recovery [FILE]` to inspect a journal offline or press **B** on the dashboard. The preview uses the same full-record validation and legacy migration as CLI rollback. Confirmation authorizes the existing rollback workflow for that file and serial. On interruption, inspect the journal again before deciding whether to retry. The CLI fallback is `rollback [FILE] --dry-run` for preview and `rollback [FILE]` for confirmed recovery.

## Local SQLite History (Opt-In)

Local history lets you inspect past snapshots and compare package/state changes across Android profiles (`u0`, `u10`, etc.) offline.

### Opt-In & Write Rules

- **Opt-out by default**: Running `audit` without `--history` (and with `history.enabled: false` in `config.yml`) creates **no** database or key files.
- **Explicit flags**: `--history` and `--no-history` override `config.yml`.
- **Dry-run & imported dumps**: `audit --dry-run` skips history persistence unless `--history` is explicitly passed. `audit --skip-dump ...` is never auto-saved.
- **Textual previews** use the same dry-run rule. Only `tui --live --history` (or enabling live history in **Settings** (`S`) during a live session) saves a snapshot. Toggling live history in TUI session settings never writes to `config.yml` or initializes SQLite until a live audit saves; the Settings view also displays the resolved database, identity key, and recovery directory paths read-only with secrets hidden. Selections stay in memory until separately confirmed. With `--allow-writes`, confirmed package changes share a recovery journal. Use **B** on the result screen to inspect it. The same recovery workflow covers `tui --harden`.
- **Non-fatal persistence**: Snapshots are saved once in a short `BEGIN IMMEDIATE` transaction after report validation and export (`audit_result.json` / `audit_result.md`). If optional history persistence fails, exported reports are kept and a warning is shown without blocking the session.

### Compare saved audits offline

Run `uv run wizard.py tui`, press **D**, and open the device. Highlight the earlier audit, press **C**, and open the later audit. The comparison follows the selected order and uses the same rules as `diff BEFORE_ID AFTER_ID`. A package missing under incomplete coverage is marked uncertain. A profile absent from the second capture is marked unavailable.

Open a package row to inspect saved findings. A missing reason means the explanation was omitted from storage. Browsing and comparing snapshots never authorizes a live change or creates a recovery record.

### Storage & Key Locations

One SQLite database and one separate installation key are stored per operating-system user with owner-only permissions where supported:

| OS | SQLite Database (`history.sqlite3`) | Installation Key (`installation.key`) |
| :--- | :--- | :--- |
| **Linux** | `$XDG_DATA_HOME/adb-debloat-wizard/history.sqlite3` (fallback `~/.local/share/adb-debloat-wizard/`) | `$XDG_CONFIG_HOME/adb-debloat-wizard/installation.key` (fallback `~/.config/adb-debloat-wizard/`) |
| **macOS** | `~/Library/Application Support/adb-debloat-wizard/history.sqlite3` | `~/Library/Application Support/adb-debloat-wizard/keys/installation.key` |
| **Windows** | `%LOCALAPPDATA%/adb-debloat-wizard/history.sqlite3` | `%LOCALAPPDATA%/adb-debloat-wizard/keys/installation.key` |

Overrides:
- `--db PATH` on CLI subcommands overrides the database path.
- `ADB_DEBLOAT_WIZARD_DATA_DIR` overrides the base data directory (placing the key under `<data_dir>/keys/installation.key`).
- `ADB_DEBLOAT_WIZARD_KEY_PATH` overrides the installation key path directly.

### Privacy Boundaries & Disclosures

- **No raw serials, API keys, or prompt bodies in SQLite**: Device matching computes a versioned HMAC-SHA-256 of the verified ADB serial using `installation.key` and assigns a random UUID `device_id`. Prompts are tracked only by SHA-256 template hash (`prompt_template_hash`), and free-text finding reasons are omitted unless `history.include_reasons: true`.
- **Standard SQLite files are unencrypted**: Package names themselves reveal installed personal/work apps.
- **Existing raw files still contain serials**: `audits/`, `android_audit/`, and `rollback_*.json` contain device serials and package lists and are unaffected by history opt-out or `db prune`.
- **Profile coverage awareness in `diff`**: A missing profile in a newer capture (such as a locked/paused Shelter work profile) is reported as one unavailable profile rather than mass package removals, and packages missing under incomplete coverage are labeled `unknown_coverage` instead of `removed`.

### Maintenance, Backups, Schema Compatibility & Key Recovery

- **Supported schema baselines**: Application `0.1.0` uses SQLite history schema `v2` (adding the optional rebuildable `recovery_index` table) and recovery JSON schema `v2` (both versioned independently of the application version). Existing `audits/recovery/rollback_*.json` files remain preserved and compatible across upgrades (legacy v1 journals migrate safely with a one-time `.v1.bak` backup, and v1 SQLite databases migrate automatically with a pre-upgrade `.bak` backup).
- **Explicit legacy imports & recovery index**: `uv run wizard.py import AUDIT_DIR REPORT_JSON` imports validated legacy reports idempotently without enabling live device writes. `uv run wizard.py db sync-recovery` and `db recovery-index` maintain a read-only, rebuildable transaction index outside the recovery write path and flag missing source journals while `audits/recovery/rollback_*.json` remains authoritative.
- **Downgrade rule**: If an older application refuses to open a newer SQLite schema (`SchemaVersionError`), **never edit `PRAGMA user_version`**. Keep the newer database and `installation.key` untouched, and restore a verified compatible backup to a separate path using `--db`.
- **Health check**: `uv run wizard.py db check` opens read-only and verifies `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, schema version, journal mode, row counts, and whether `installation.key` is present. Newer unsupported schema versions are rejected without modifying the file.
- **Backups**: `uv run wizard.py db backup OUTPUT_PATH` uses the SQLite online backup API, verifies integrity and foreign keys on a temporary file before finalizing, and refuses to overwrite an existing destination path.
- **Separate key recovery**: Back up `installation.key` separately from `history.sqlite3`. If a database exists (or is restored) without its matching `installation.key`, offline browsing by UUID (`devices`, `history`, `show`, `diff`) remains available with a warning, while automatic serial matching and new live writes refuse to silently replace the key or fork device history.
- **Manual pruning**: `uv run wizard.py db prune` previews affected devices, cutoff, and row counts (`--dry-run` skips prompts/deletes), asks for explicit confirmation (`default=False`), and deletes only selected SQLite rows in one transaction. Backups, exported reports, raw dumps, and recovery JSON files survive separately.
