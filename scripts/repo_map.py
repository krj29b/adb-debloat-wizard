#!/usr/bin/env python3
"""Static, zero-import Python symbol locator for repository navigation and test validation."""

from __future__ import annotations

import argparse
import ast
import sys
import tokenize
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True, slots=True)
class SymbolRecord:
    """Static symbol metadata extracted without importing or executing target modules."""

    name: str
    line: int
    kind: str
    is_test: bool


class ParseSourceError(Exception):
    """Raised when a target source file cannot be tokenized or parsed cleanly."""

    def __init__(self, path: str, line: int) -> None:
        self.path = path
        self.line = line
        super().__init__(f"{path}:{line}: could not parse source")


def _is_testcase_base(base: ast.expr) -> bool:
    if isinstance(base, ast.Name):
        return base.id.endswith("TestCase")
    if isinstance(base, ast.Attribute):
        return base.attr.endswith("TestCase")
    return False


def _is_test_class(node: ast.ClassDef) -> bool:
    return node.name.startswith("Test") or any(_is_testcase_base(base) for base in node.bases)


def _build_callable_record(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    prefix: str,
    in_class: bool,
    in_test_class: bool,
) -> SymbolRecord:
    qname = f"{prefix}.{node.name}" if prefix else node.name
    is_async = isinstance(node, ast.AsyncFunctionDef)
    if in_class:
        kind = "async_method" if is_async else "method"
        is_test = in_test_class and node.name.startswith("test_")
    else:
        kind = "async_function" if is_async else "function"
        is_test = node.name.startswith("test_")
    return SymbolRecord(name=qname, line=node.lineno, kind=kind, is_test=is_test)


def _collect_symbols(
    body: Sequence[ast.stmt],
    *,
    prefix: str = "",
    in_class: bool = False,
    in_test_class: bool = False,
) -> list[SymbolRecord]:
    records: list[SymbolRecord] = []
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            records.append(
                _build_callable_record(
                    node,
                    prefix=prefix,
                    in_class=in_class,
                    in_test_class=in_test_class,
                )
            )
        elif isinstance(node, ast.ClassDef):
            qname = f"{prefix}.{node.name}" if prefix else node.name
            is_test_cls = not in_class and _is_test_class(node)
            records.append(
                SymbolRecord(name=qname, line=node.lineno, kind="class", is_test=is_test_cls)
            )
            records.extend(
                _collect_symbols(
                    node.body,
                    prefix=qname,
                    in_class=True,
                    in_test_class=is_test_cls,
                )
            )
    return records


def resolve_repo_path(raw_path: str, repo_root: Path = REPO_ROOT) -> tuple[Path, str]:
    """Resolve a path inside ``repo_root`` and return ``(resolved_path, posix_rel_path)``."""
    root_resolved = repo_root.resolve()
    candidate = Path(raw_path)
    resolved = (
        candidate.resolve() if candidate.is_absolute() else (root_resolved / candidate).resolve()
    )
    try:
        rel_path = resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"{raw_path}: path escapes repository root") from exc
    if not resolved.exists():
        raise FileNotFoundError(f"{raw_path}: file not found")
    if not resolved.is_file():
        raise ValueError(f"{raw_path}: not a file")
    return resolved, rel_path.as_posix()


def read_symbols(path: Path, *, display_path: str | None = None) -> list[SymbolRecord]:
    """Parse ``path`` statically with ``tokenize.open`` + ``ast.parse`` and return symbols."""
    label = display_path or path.as_posix()
    try:
        with tokenize.open(path) as handle:
            source = handle.read()
        tree = ast.parse(source, filename=label)
    except SyntaxError as exc:
        raise ParseSourceError(label, exc.lineno or 1) from None
    except (UnicodeDecodeError, ValueError, OSError):
        raise ParseSourceError(label, 1) from None
    return _collect_symbols(tree.body)


def matches_symbol(record: SymbolRecord, target: str) -> bool:
    """Match either a qualified name (``Class.method``) or bare name (``method``)."""
    return record.name == target or record.name.rsplit(".", maxsplit=1)[-1] == target


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="List static Python symbols and line numbers without importing code."
    )
    parser.add_argument("paths", nargs="+", help="Repository-relative Python file path(s).")
    parser.add_argument("--symbol", default=None, help="Filter by bare or qualified symbol name.")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None, *, repo_root: Path = REPO_ROOT) -> int:
    """CLI entrypoint for static symbol lookup."""
    args = _parse_args(argv)
    exit_code = 0
    for raw_path in args.paths:
        try:
            resolved, rel_posix = resolve_repo_path(raw_path, repo_root=repo_root)
            symbols = read_symbols(resolved, display_path=rel_posix)
        except (ValueError, FileNotFoundError, ParseSourceError) as exc:
            print(str(exc), file=sys.stderr)
            exit_code = 1
            continue

        for record in symbols:
            if args.symbol is None or matches_symbol(record, args.symbol):
                print(f"{rel_posix}:{record.line} {record.kind} {record.name}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
