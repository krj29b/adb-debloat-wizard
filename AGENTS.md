# AGENTS.md

Guidance for AI coding agents working in this repository.

## Project Overview

Interactive Android ADB privacy/bloatware audit and debloat wizard packaged under `src/adb_debloat_wizard/` with a PEP 723 standalone launcher ([wizard.py](wizard.py)) managed with `uv`.

### Key Modules & Files
- `wizard.py` — Thin PEP 723 launcher adding `src/` to `sys.path` and delegating to `adb_debloat_wizard.cli:main`.
- `src/adb_debloat_wizard/cli.py` — Thin CLI entrypoint and compatibility facade delegating subcommands to `commands/` and `tui/`.
- `src/adb_debloat_wizard/commands/` — Subcommand parsers and handlers (`parser.py`, `audit.py`, `actions.py`, `history.py`, `doctor.py`, `devices.py`, `progress.py`).
- `src/adb_debloat_wizard/tui/` — Lazily loaded Textual dashboard (`app.py`, `app.tcss`, `dashboard.py`, `browser.py`, `history_view.py`, `audit.py`).
- `src/adb_debloat_wizard/audit_workflow.py` — Shared audit stages (capture loading, frozen request prep, DLP preflight, approved analysis, export, optional history saving, action planning) used by CLI and TUI.
- `src/adb_debloat_wizard/capture.py` & `src/adb_debloat_wizard/policy.py` — Single-pass immutable `AuditCapture`/bundle builder and centralized package eligibility policy.
- `src/adb_debloat_wizard/dlp.py` & `src/adb_debloat_wizard/progress.py` — Opt-in Agent DLP (`sanitize-required` / `proxy-required`) guards and metadata-only progress/cancellation tokens.
- `src/adb_debloat_wizard/operations.py` — Prompt-free device operation workflows (`apply_disable_packages`, `apply_uninstall_fallback`, `apply_restrict_packages`, `apply_hardening_options`) backed by `RecoveryJournal`.
- `src/adb_debloat_wizard/presentation.py` — Rich terminal tables, previews, workflow result formatting, and Markdown report rendering.
- `src/adb_debloat_wizard/adb.py` — Bounded-timeout ADB runner, strict target-device checks, tri-state setting/AppOps/standby/package/override readers, read-only state dump, `dump_meta.json` fingerprinting, and explicit rollback command dispatch.
- `src/adb_debloat_wizard/planner.py` — Deterministic eligibility checks, per-profile package state preservation, conflict detection, and imported-dump freshness/target write guards.
- `src/adb_debloat_wizard/recovery.py` — Atomic exclusive transaction creation (`audits/recovery/`), pre-write journaling, live-state reconciliation, strict v2 validation, and validated legacy v1 migration.
- `src/adb_debloat_wizard/history.py`, `src/adb_debloat_wizard/diff.py`, & `src/adb_debloat_wizard/storage/` — Immutable audit snapshots, coverage-aware diffs, and per-user SQLite history with HMAC device identity and schema migrations.
- `src/adb_debloat_wizard/agent.py` — Filtered CLI subprocess environment, provider/bundle preview, redaction across retries, and Pydantic validation retry loop.
- `src/adb_debloat_wizard/llm_api.py` — Direct HTTP LLM API clients (`openai_compat`, `anthropic`, `gemini`) with explicit DLP proxy/CA binding.
- `src/adb_debloat_wizard/models.py` — Pydantic v2 models, discriminated-union rollback schemas, and anti-hallucination dump verification.
- `src/adb_debloat_wizard/i18n.py` — `importlib.resources`-backed YAML locale loader and `--lang` detection.
- `src/adb_debloat_wizard/prompt.md` — Bundled default audit instructions.
- `src/adb_debloat_wizard/locales/*.yml` — Packaged translation catalogs (`en.yml`, `pl.yml`, `de.yml`, `fr.yml`, `it.yml`, `es.yml`). `en.yml` is the canonical fallback.
- `src/adb_debloat_wizard/config.py` — Config precedence (`--config` > per-user OS config > bundled defaults), ignoring unrequested CWD `config.yml`.
- `src/adb_debloat_wizard/config.yml` — Packaged default `language`, `active_agent`, and CLI/API agent definitions (`pass_env` allowlists for CLI agents).
- `scripts/quality_gate.py`, `scripts/run_storage_compat.py`, `scripts/inspect_archives.py`, `scripts/check_release.py`, `scripts/release_manifest.py`, `scripts/smoke_distribution.py` — Quality gate, SQLite/recovery compatibility runner, archive privacy scanner, release metadata checker, manifest/checksum generator, and clean-venv distribution smoke runner.
- `scripts/repo_map.py`, `scripts/select_tests.py`, `scripts/tests-impact.toml` — Static symbol locator and change-aware targeted test planner.
- `DEAD_ENDS.md` — Curated log of failed approaches, audited pitfalls, and platform dead ends to avoid repeating.

## Navigation, Skills & Targeted Testing

- Start repository discovery with [docs/development/architecture-map.md](docs/development/architecture-map.md) and `.agents/skills/architecture-navigation/SKILL.md` (`uv run python scripts/repo_map.py`).
- Use `.agents/skills/targeted-testing/SKILL.md` and [docs/development/test-impact-map.md](docs/development/test-impact-map.md) (`uv run python scripts/select_tests.py`) for local iteration; run `uv run python scripts/quality_gate.py` before commit.
- Follow `.agents/skills/context-efficient-coding/SKILL.md` to minimize context usage.
- Check [DEAD_ENDS.md](DEAD_ENDS.md) before attempting non-obvious workarounds, and log any abandoned approach there.

## Commit Messages and PR Titles

Use Conventional Commits for commit messages and pull request titles. Write `type: description` or include a scope when it adds context, as in `feat(tui): add package review`.

## Running & Verifying Changes

```bash
# Full quality gate (must pass before finishing any change)
uv run python scripts/quality_gate.py

# CLI help (English / localized)
uv run wizard.py --help
uv run wizard.py --lang pl --help

# Offline dry-run against an existing dump (does not require adb)
uv run wizard.py audit --skip-dump ./android_audit --dry-run

# Rollback preview
uv run wizard.py rollback --dry-run

# Clean-wheel smoke test outside the repo checkout
uv build --wheel --out-dir dist
uv venv /tmp/wheel-smoke
uv pip install --python /tmp/wheel-smoke dist/*.whl
```

When modifying `src/adb_debloat_wizard/locales/*.yml` or `src/`, run `uv run python scripts/quality_gate.py` to verify 100% key parity across all locale files and ensure every `t("...")` key exists in `en.yml`.

## Dead Ends (`DEAD_ENDS.md`)

- **Consult before changing core invariants**: Read [DEAD_ENDS.md](DEAD_ENDS.md) before modifying recovery/rollback logic, ADB state readers, agent execution/configuration, packaging, or Android hardening options.
- **Do not repeat rejected designs**: Never re-introduce a documented dead end without explicit user approval and new verified evidence that the underlying constraint changed.
- **Append verified findings**: When you hit and verify a non-obvious architectural, Android/ADB, packaging, or Windows dead end, add a concise entry using the **Entry Template** at the bottom of [DEAD_ENDS.md](DEAD_ENDS.md) (including what was tried, why it failed, the working alternative, and exact file/symbol/test/audit references).
- **Keep it high-signal**: Do not log typos, transient network/environment glitches, or trivial one-off bugs.

## Architecture & Invariants

1. **Anti-hallucination & conflict validation**: `AuditReport.verify_against_dump()` validates every `(profile, package)` pair against `packages_<profile>_*.txt` and `running_services.txt` (including `c:<client_pkg>`), and `check_no_duplicates_or_conflicts()` rejects duplicate or contradictory classifications. Do not weaken these checks.
2. **Strict `safe_to_disable` schema**: `SafePackageFinding` pins `risk: Literal["low"]` so the generated JSON Schema enforces low-risk-only entries on the first attempt.
3. **Recovery guarantees**:
   - All writes and rollbacks bind strictly to the recorded `device_serial` via `require_adb_device()`. Never silently target a different connected device.
   - `RollbackEntry` is a strict discriminated union (`extra="forbid"`). Missing action-specific fields or unknown actions must reject the whole file with zero writes. Legacy v1 files migrate only through `migrate_legacy_rollback_dict()`.
   - State readers (`read_setting_state`, `read_appop_mode`, `read_standby_bucket`, `read_package_state`) return tri-state `ReadState` (`value`, `absent`, `unknown`). Never invent defaults on failed/empty/unfamiliar output; skip writes when prior state is `unknown`.
   - `RecoveryJournal` persists each entry atomically (`pending` -> write -> unified live-state reconciliation -> `completed`/`failed`/`uncertain`) before executing the ADB write. `failed` is set only when the previous state is confirmed; unexpected third states or unreadable states remain `uncertain`.
   - `save_record_atomic()` validates the serialized JSON against `RollbackRecord` before writing and preserves legacy v1 files once in `<file>.v1.bak`. Legacy `setting_put` entries use `intended_value_unavailable=True` instead of fabricating an intended value.
   - Pre-rollback live checks mark already-reverted entries `rolled_back` without writing, preserve user-modified third states as `conflict` (`outcome="skipped_conflict"`), and leave insufficient-history/unreadable entries `uncertain`. Incomplete rollbacks (`failed`, `conflict`, or `uncertain`) exit with code `2` (`EXIT_ROLLBACK_INCOMPLETE`).
   - Package disable/uninstall operations capture `previous_enabled_override` (`default` vs `enabled` vs `unknown`) via `read_package_enabled_override()` to restore exact `pm default-state` / `pm enable` when supported, falling back to effective availability when `"unknown"`.
   - Automatic rollback discovery scans only `audits/recovery/rollback_*.json` (non-recursive).
4. **Explicit & deterministic changes**:
   - Interactive package and confirmation prompts default to unchecked / `False`.
   - `planner.build_action_plan()` preserves per-profile package state (`enabled` vs `disabled` vs `all_uninstalled`) and excludes critical, disabled, or absent packages independently of the AI.
   - `--skip-dump` defaults to read-only unless `--allow-writes` is passed AND `dump_meta.json` matches the live device serial, age window, and package fingerprints.
5. **Agent isolation, privacy & Windows compatibility**:
   - `_run_cli_agent_once()` runs in an isolated `TemporaryDirectory` (`cwd=tmp_path`) with `build_agent_env()` passing only OS essentials + `pass_env` + `env`.
   - Always preview provider destination and bundle categories/bytes before sending, and preserve `--exclude-category` / `--redact` across retries.
   - Prefer `input_mode: stdin` or `file` (not `arg` with `{prompt}`) to avoid Windows' ~32 KB command-line limit, and always write UTF-8 without BOM (`encoding="utf-8"`).
6. **ADB safety & bounded timeouts**:
   - `dump_android_state()` remains strictly read-only. Never run `pm disable-user`, `pm enable`, or `adb reboot` during automated tests.
   - `find_adb()` must stay deferred so offline `--skip-dump` dry-runs work without `adb` installed.
   - Every `run_adb` / `run_adb_result` call uses an operation-specific timeout (`ADB_TIMEOUT_QUICK`, `ADB_TIMEOUT_PACKAGE`, `ADB_TIMEOUT_DUMP`).
7. **Localization & privacy**:
   - Never hardcode user-facing strings in `src/`; add keys to all six `src/adb_debloat_wizard/locales/*.yml` files and reference them via `t("key", ...)`.
   - Never commit `android_audit/`, `audits/`, `audit_result.*`, `rollback_*.json`, or `dist/`.
