---
name: architecture-navigation
description: Locate adb-debloat-wizard module owners, symbols, callers, tests, and design documentation.
---

Read `docs/development/architecture-map.md` to find the owner and relevant design documents.
From the repository root, run `uv run python scripts/repo_map.py <path> --symbol <Symbol>`
to locate definitions without importing or executing the module. Pass multiple files or omit
`--symbol` to list module declarations and members.
Use `rg -n '<Symbol>' src/ tests/ scripts/` for callers and associated tests.
Read only the relevant source ranges and update `docs/development/architecture-map.md` if ownership changes.
