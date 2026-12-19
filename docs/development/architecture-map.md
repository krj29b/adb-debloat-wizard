# Repository navigation map

## Module ownership

| Path | Responsibility |
|---|---|
| `wizard.py` | Standalone PEP 723 CLI launcher |
| `src/adb_debloat_wizard/cli.py` | Thin CLI entrypoint and compatibility facade |
| `src/adb_debloat_wizard/commands/` | Subcommand parsers and handlers (`parser.py`, `audit.py`, `actions.py`, `history.py`, `doctor.py`) |
| `src/adb_debloat_wizard/tui/` | Lazily loaded Textual dashboard, navigation in `browser.py`, snapshot and diff tables in `history_view.py`, session settings and themes in `settings.py`, offline DLP status and session controls in `dlp_settings.py` |
| `device_changes.py`, `tui/actions.py` | Reviewed batches, live scope checks, cancellation between journal entries, hardening and separate device confirmations |
| `tui/recovery.py` | Offline journal browser, default-cancel confirmation and worker invoking `recovery.execute_rollback_record()` |
| `tui/devices.py`, `tui/audit.py`, `tui/packages.py` | Read-only device picker and capture, provider consent and workers, per-profile package selection and grouped preview of the validated plan |
| `src/adb_debloat_wizard/audit_workflow.py` | Shared source capture, frozen request preparation, DLP preflight, approved analysis, report export, optional live history and planning |
| `src/adb_debloat_wizard/progress.py`, `commands/progress.py`, `commands/devices.py` | Metadata-only progress events and cancellation checkpoints, CLI rendering and device picker |
| `src/adb_debloat_wizard/storage/browse.py` | Read-only connection and key checks shared by the CLI and dashboard |
| `src/adb_debloat_wizard/operations.py` | Prompt-free disable, uninstall, restrict, and hardening workflows |
| `src/adb_debloat_wizard/presentation.py` | Rich terminal UI and Markdown report rendering |
| `src/adb_debloat_wizard/adb.py` | Bounded ADB runner, tri-state readers, and dumps |
| `src/adb_debloat_wizard/capture.py` | Single-pass immutable `AuditCapture` and sanitized provider bundle builder |
| `src/adb_debloat_wizard/policy.py` | Centralized critical-package screening and uniform package eligibility rules |
| `src/adb_debloat_wizard/planner.py` | Action planning, conflict checks, and imported-dump write guards |
| `src/adb_debloat_wizard/recovery.py` | Atomic recovery journal, reconciliation, and v1 migration |
| `src/adb_debloat_wizard/history.py` | Immutable audit snapshot models and dump conversion |
| `src/adb_debloat_wizard/diff.py` | Pure coverage-aware snapshot diffing |
| `src/adb_debloat_wizard/storage/` | Per-user SQLite history, schema migrations, and HMAC device identity |
| `src/adb_debloat_wizard/agent.py`, `src/adb_debloat_wizard/llm_api.py` | Isolated CLI/API LLM orchestration and retry loop |
| `src/adb_debloat_wizard/dlp.py` | Opt-in Agent DLP local prompt sanitizer (`sanitize-required`) and verified HTTPS proxy transport guards (`proxy-required`) |
| `src/adb_debloat_wizard/models.py` | Pydantic v2 schemas and dump verification |
| `src/adb_debloat_wizard/i18n.py`, `src/adb_debloat_wizard/locales/`, `src/adb_debloat_wizard/prompt.md` | Packaged YAML translations and bundled audit prompt |
| `src/adb_debloat_wizard/config.yml`, `andro-dump.sh` | Packaged default agent/language/DLP config and standalone shell dumper |
| `tests/` | Offline pytest suite (unit, recovery, CLI, tooling) |
| `scripts/repo_map.py`, `scripts/select_tests.py`, `scripts/tests-impact.toml` | Symbol locations and change-aware test planning |
| `scripts/quality_gate.py` | Full local/CI static, hygiene, and pytest gate |

## Documentation routing

- [User README](../../README.md)
- [CLI reference and 6-step workflow](../cli-reference.md)
- [Configuration, prompts, and localization](../configuration.md)
- [Recovery guarantees and local SQLite history](../recovery-and-history.md)
- [System architecture and data flow](../architecture.md)
- [Test selection and fallback](test-impact-map.md)
- [Failed approaches](../../DEAD_ENDS.md)
