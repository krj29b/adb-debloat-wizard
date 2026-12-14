---
name: targeted-testing
description: Plan and run focused regression tests for adb-debloat-wizard changes.
---

From the repository root, run `uv run python scripts/select_tests.py --dry-run`.
Include committed branch changes with `--base main` or the appropriate base ref.
Review the plan and repeat with `--run` to execute through the project runtime.

See `docs/development/test-impact-map.md` for direct selector syntax and mapping rules.
Run broader checks when shared behavior or recovery/security invariants are affected.
Run `uv run python scripts/quality_gate.py` before commit.
