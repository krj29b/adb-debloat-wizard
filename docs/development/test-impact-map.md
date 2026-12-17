# Test impact map and targeted selection

## Commands

```bash
uv run python scripts/select_tests.py --dry-run
uv run python scripts/select_tests.py --base main --dry-run
uv run python scripts/select_tests.py --run
```

## Git states inspected

`scripts/select_tests.py` inspects unstaged diffs, staged diffs, and non-ignored untracked files (`git diff` with `--no-renames` and `git ls-files --others --exclude-standard`). With `--base <ref>`, it also diffs `git merge-base <ref> HEAD..HEAD` with `--no-renames` so renamed files contribute both old and new paths.

## Mapping rules and fail-safe fallback

- `scripts/tests-impact.toml` maps exact repository-relative POSIX paths and directory prefixes ending in `/` to pytest selectors.
- Every selector is validated statically via `scripts/repo_map.py` (`read_symbols`). Subsumed selectors (such as `file.py::Class::method` when `file.py::Class` or `file.py` is selected) are deduplicated and sorted.
- A clean working tree prints `No changes detected.` and exits `0` without running tests.
- Any unmapped changed path, missing/invalid mapping file, dead selector, or Git failure prints `Full unit suite (<reason>)` and falls back to `uv run pytest -q`.

## Direct targeted invocation

For the offline Textual dashboard, session settings, and browser, run `uv run pytest -q tests/test_tui_app.py tests/test_tui_settings.py tests/test_tui_history.py tests/test_history_cli.py tests/test_history_and_diff.py`. The two frontends share read-only history access and comparison rules.

For shared audit stages and Textual consent, run `uv run pytest -q tests/test_audit_workflow.py tests/test_tui_audit.py tests/test_planner_and_privacy.py tests/test_llm_api.py tests/test_dlp.py`. These tests use synthetic dumps and fake providers to cover frozen inputs, retry redaction, cancellation, exports and stale progress.

For confirmed device changes, run `uv run pytest -q tests/test_tui_actions.py tests/test_operations_and_cli.py tests/test_recovery.py tests/test_planner_and_privacy.py` with synthetic captures and fake ADB.

For the recovery browser and confirmed rollback, run `uv run pytest -q tests/test_tui_recovery.py tests/test_recovery.py`. Tests use synthetic journals and fake devices.

For live selection and package review, run `uv run pytest -q tests/test_tui_review.py tests/test_tui_audit.py tests/test_history_cli.py tests/test_planner_and_privacy.py`. The fake ADB runner checks read commands and device serials. Tests exercise profile-specific choices, hidden rows, history and conflicting findings.

Run individual test files, classes, or methods directly with compact output (`pyproject.toml` already configures `--tb=short`):

```bash
uv run pytest -q tests/test_recovery.py
uv run pytest -q tests/test_repo_tools.py::RepositoryToolTests::test_repo_map_lists_symbols_and_filters_by_bare_and_qualified_name
```

Targeted runs do not replace pre-commit validation. Run `uv run python scripts/quality_gate.py` before committing.
