---
name: context-efficient-coding
description: Reduce context usage during repository navigation, implementation, testing and debugging.
---

# Context-efficient coding

## Repository navigation

- Read the architecture map before exploring.
- Search for symbols before reading source files.
- Read relevant functions/ranges instead of entire modules.
- Inspect `git diff` before re-reading modified files.
- Do not repeatedly load unchanged documentation.

## Command output

- Prefer compact, structured output.
- Run targeted tests before full suites.
- Display failures and summaries first.
- Retrieve complete logs only when necessary.
- Never discard relevant errors or tracebacks.

## Implementation

- Make the smallest correct change.
- Avoid unrelated refactoring.
- Reuse existing helpers and test fixtures.
- Do not repeat code already present in tool output.

## Reporting

Return only:
- Changes made.
- Tests performed.
- Remaining risks.
- Unresolved failures.
