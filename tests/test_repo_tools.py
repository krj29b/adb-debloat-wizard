from __future__ import annotations

import contextlib
import io
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING

from scripts import repo_map, select_tests

if TYPE_CHECKING:
    from collections.abc import Callable


def _remove_readonly(func: Callable[[str], object], path: str, _exc: BaseException) -> None:
    Path(path).chmod(stat.S_IWRITE)
    func(path)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class RepositoryToolTests(unittest.TestCase):
    """Self-tests for static symbol location and change-aware test selection."""

    def _temp_dir(self) -> Path:
        root = Path(tempfile.mkdtemp(prefix="repo-tools-"))
        self.addCleanup(shutil.rmtree, root, onexc=_remove_readonly)
        return root

    def _init_git_repo(self) -> Path:
        repo = self._temp_dir()
        _git(repo, "init", "-b", "main")
        _git(repo, "config", "user.email", "tests@example.com")
        _git(repo, "config", "user.name", "Repo Tests")
        return repo

    def test_repo_map_lists_symbols_and_filters_by_bare_and_qualified_name(self) -> None:
        repo = self._temp_dir()
        mod_file = repo / "src" / "sample.py"
        _write_text(
            mod_file,
            (
                'raise RuntimeError("must never be imported or executed")\n'
                "\n"
                "def helper() -> None:\n"
                "    pass\n"
                "\n"
                "async def fetch_async() -> None:\n"
                "    pass\n"
                "\n"
                "class Engine:\n"
                "    def run(self) -> None:\n"
                "        pass\n"
                "\n"
                "    async def run_async(self) -> None:\n"
                "        pass\n"
                "\n"
                "class TestSuite:\n"
                "    def helper(self) -> None:\n"
                "        pass\n"
                "\n"
                "    def test_ok(self) -> None:\n"
                "        pass\n"
                "\n"
                "def test_top() -> None:\n"
                "    pass\n"
            ),
        )

        symbols = repo_map.read_symbols(mod_file, display_path="src/sample.py")
        summary = [(sym.name, sym.line, sym.kind, sym.is_test) for sym in symbols]
        self.assertEqual(
            summary,
            [
                ("helper", 3, "function", False),
                ("fetch_async", 6, "async_function", False),
                ("Engine", 9, "class", False),
                ("Engine.run", 10, "method", False),
                ("Engine.run_async", 13, "async_method", False),
                ("TestSuite", 16, "class", True),
                ("TestSuite.helper", 17, "method", False),
                ("TestSuite.test_ok", 20, "method", True),
                ("test_top", 23, "function", True),
            ],
        )

        all_out = io.StringIO()
        with contextlib.redirect_stdout(all_out):
            rc_all = repo_map.main(["src/sample.py"], repo_root=repo)
        self.assertEqual(rc_all, 0)
        self.assertEqual(
            all_out.getvalue().splitlines(),
            [
                "src/sample.py:3 function helper",
                "src/sample.py:6 async_function fetch_async",
                "src/sample.py:9 class Engine",
                "src/sample.py:10 method Engine.run",
                "src/sample.py:13 async_method Engine.run_async",
                "src/sample.py:16 class TestSuite",
                "src/sample.py:17 method TestSuite.helper",
                "src/sample.py:20 method TestSuite.test_ok",
                "src/sample.py:23 function test_top",
            ],
        )

        bare_out = io.StringIO()
        with contextlib.redirect_stdout(bare_out):
            rc_bare = repo_map.main(["src/sample.py", "--symbol", "run"], repo_root=repo)
        self.assertEqual(rc_bare, 0)
        self.assertEqual(bare_out.getvalue().splitlines(), ["src/sample.py:10 method Engine.run"])

        qual_out = io.StringIO()
        with contextlib.redirect_stdout(qual_out):
            rc_qual = repo_map.main(["src/sample.py", "--symbol", "Engine.run"], repo_root=repo)
        self.assertEqual(rc_qual, 0)
        self.assertEqual(qual_out.getvalue().splitlines(), ["src/sample.py:10 method Engine.run"])

    def test_repo_map_parse_error_does_not_leak_source_and_rejects_escaping_paths(self) -> None:
        repo = self._temp_dir()
        outside = self._temp_dir() / "outside.py"
        _write_text(outside, "def secret() -> None:\n    pass\n")

        valid_file = repo / "src" / "good.py"
        _write_text(valid_file, "def valid_fn() -> None:\n    pass\n")

        bad_file = repo / "src" / "broken.py"
        secret_token = "SECRET_TOKEN_DO_NOT_LEAK_12345"
        _write_text(bad_file, f'API_KEY = "{secret_token}"\ndef broken(:\n')

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = repo_map.main(
                ["src/broken.py", "../outside.py", "src/good.py"],
                repo_root=repo,
            )

        self.assertEqual(rc, 1)
        self.assertEqual(stdout.getvalue().splitlines(), ["src/good.py:1 function valid_fn"])
        err_text = stderr.getvalue()
        self.assertIn("src/broken.py:2: could not parse source", err_text)
        self.assertNotIn(secret_token, err_text)
        self.assertIn("path escapes repository root", err_text)

    def test_select_tests_validates_mapping_schema_paths_and_selectors(self) -> None:
        repo = self._temp_dir()
        test_file = repo / "tests" / "test_mod.py"
        _write_text(
            test_file,
            (
                "def helper() -> None:\n"
                "    pass\n"
                "\n"
                "def test_func() -> None:\n"
                "    pass\n"
                "\n"
                "class SampleTests:\n"
                "    pass\n"
                "\n"
                "class TestUnit:\n"
                "    def test_method(self) -> None:\n"
                "        pass\n"
            ),
        )
        # Replace SampleTests with unittest.TestCase style class in a second file to test base detection
        tc_file = repo / "tests" / "test_case_style.py"
        _write_text(
            tc_file,
            (
                "import unittest\n"
                "class MyChecks(unittest.TestCase):\n"
                "    def test_case(self) -> None:\n"
                "        pass\n"
            ),
        )

        valid_map = repo / "valid.toml"
        _write_text(
            valid_map,
            (
                "[impact]\n"
                '"src/a.py" = ["tests/test_mod.py", "tests/test_mod.py::test_func"]\n'
                '"src/sub/" = ["tests/test_mod.py::TestUnit::test_method", "tests/test_case_style.py::MyChecks"]\n'
            ),
        )
        loaded = select_tests.load_impact_map(valid_map, repo)
        self.assertIn("src/a.py", loaded)
        self.assertIn("src/sub/", loaded)

        invalid_payloads = [
            '[other]\n"src/a.py" = ["tests/test_mod.py"]\n',
            '[impact]\n"../escape.py" = ["tests/test_mod.py"]\n',
            '[impact]\n"/abs/path.py" = ["tests/test_mod.py"]\n',
            '[impact]\n"src\\\\win.py" = ["tests/test_mod.py"]\n',
            '[impact]\n"src/a.py" = []\n',
            '[impact]\n"src/a.py" = ["tests/missing.py"]\n',
            '[impact]\n"src/a.py" = ["tests/test_mod.py::does_not_exist"]\n',
            '[impact]\n"src/a.py" = ["tests/test_mod.py::helper"]\n',
            '[impact]\n"src/a.py" = ["tests/test_mod.py::TestUnit::missing_method"]\n',
        ]
        bad_map = repo / "bad.toml"
        for index, payload in enumerate(invalid_payloads):
            _write_text(bad_map, payload)
            with self.subTest(case=index), self.assertRaises(select_tests.ImpactMapError):
                select_tests.load_impact_map(bad_map, repo)

    def test_select_tests_deduplicates_subsumed_selectors_deterministically(self) -> None:
        selectors = [
            "tests/test_b.py::Suite::test_one",
            "tests/test_a.py::ClsExtra::test_keep",
            "tests/test_a.py::Cls",
            "tests/test_b.py::Suite",
            "tests/test_b.py",
            "tests/test_a.py::Cls::test_subsumed",
            "tests/test_a.py::Cls",
        ]
        self.assertEqual(
            select_tests.deduplicate_selectors(selectors),
            (
                "tests/test_a.py::Cls",
                "tests/test_a.py::ClsExtra::test_keep",
                "tests/test_b.py",
            ),
        )

    def test_select_tests_fails_safe_on_unmapped_invalid_mapping_or_git_error(self) -> None:
        repo = self._init_git_repo()
        _write_text(repo / "tests" / "test_one.py", "def test_ok() -> None:\n    pass\n")
        _write_text(repo / "src" / "mapped.py", "x = 1\n")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "initial")

        map_path = repo / "scripts" / "tests-impact.toml"
        _write_text(map_path, '[impact]\n"src/mapped.py" = ["tests/test_one.py"]\n')

        # Unmapped untracked file triggers full-suite fallback (including map_path itself here)
        _write_text(repo / "src" / "unmapped.py", "y = 2\n")
        unmapped_plan = select_tests.plan_tests(repo, mapping_path=map_path)
        self.assertTrue(unmapped_plan.full_suite)
        self.assertIsNotNone(unmapped_plan.reason)
        assert unmapped_plan.reason is not None
        self.assertIn("unmapped paths", unmapped_plan.reason)

        # Missing mapping file fails safe
        missing_plan = select_tests.plan_tests(repo, mapping_path=repo / "missing.toml")
        self.assertTrue(missing_plan.full_suite)
        self.assertIn("could not read mapping file", missing_plan.reason or "")

        # Corrupt TOML fails safe
        _write_text(map_path, "not = [valid toml")
        corrupt_plan = select_tests.plan_tests(repo, mapping_path=map_path)
        self.assertTrue(corrupt_plan.full_suite)
        self.assertIn("invalid TOML", corrupt_plan.reason or "")

        # Valid mapping + non-git directory fails safe
        non_git = self._temp_dir()
        _write_text(non_git / "tests" / "test_one.py", "def test_ok() -> None:\n    pass\n")
        non_git_map = non_git / "tests-impact.toml"
        _write_text(non_git_map, '[impact]\n"src/mapped.py" = ["tests/test_one.py"]\n')
        git_err_plan = select_tests.plan_tests(non_git, mapping_path=non_git_map)
        self.assertTrue(git_err_plan.full_suite)
        self.assertIn("git", git_err_plan.reason or "")

        # Invalid --base ref fails safe
        _write_text(map_path, '[impact]\n"src/mapped.py" = ["tests/test_one.py"]\n')
        bad_base_plan = select_tests.plan_tests(
            repo, mapping_path=map_path, base_ref="nonexistent-branch"
        )
        self.assertTrue(bad_base_plan.full_suite)
        self.assertIn("git", bad_base_plan.reason or "")

    def test_changed_paths_detects_staged_unstaged_untracked_renames_and_base(self) -> None:
        repo = self._init_git_repo()
        _write_text(repo / ".gitignore", "ignored.log\n")
        _write_text(repo / "a.py", "a = 1\n")
        _write_text(repo / "old_committed.py", "c = 1\n")
        _write_text(repo / "old_staged.py", "s = 1\n")
        _write_text(repo / "tracked_unstaged.py", "u = 1\n")
        _write_text(repo / "tracked_staged.py", "t = 1\n")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "base commit")

        # Clean tree check
        self.assertEqual(select_tests.changed_paths(repo), ())

        # Branch commit with edit + committed rename
        _git(repo, "checkout", "-b", "feature")
        _write_text(repo / "a.py", "a = 2\n")
        _git(repo, "mv", "old_committed.py", "new_committed.py")
        _git(repo, "commit", "-am", "feature change and rename")

        # Without --base: working tree is clean
        self.assertEqual(select_tests.changed_paths(repo), ())
        # With --base main: sees committed edit + both old and new paths of committed rename
        self.assertEqual(
            select_tests.changed_paths(repo, base_ref="main"),
            ("a.py", "new_committed.py", "old_committed.py"),
        )

        # Now add working-tree changes: unstaged, staged, staged rename, untracked, and ignored
        _write_text(repo / "tracked_unstaged.py", "u = 2\n")
        _write_text(repo / "tracked_staged.py", "t = 2\n")
        _git(repo, "add", "tracked_staged.py")
        _git(repo, "mv", "old_staged.py", "new_staged.py")
        _write_text(repo / "untracked.py", "x = 1\n")
        _write_text(repo / "ignored.log", "should be ignored\n")

        self.assertEqual(
            select_tests.changed_paths(repo),
            (
                "new_staged.py",
                "old_staged.py",
                "tracked_staged.py",
                "tracked_unstaged.py",
                "untracked.py",
            ),
        )
        self.assertEqual(
            select_tests.changed_paths(repo, base_ref="main"),
            (
                "a.py",
                "new_committed.py",
                "new_staged.py",
                "old_committed.py",
                "old_staged.py",
                "tracked_staged.py",
                "tracked_unstaged.py",
                "untracked.py",
            ),
        )

    def test_cli_dry_run_and_run_exit_code_propagation(self) -> None:
        repo = self._init_git_repo()
        _write_text(repo / "tests" / "test_alpha.py", "def test_a() -> None:\n    pass\n")
        _write_text(repo / "src" / "alpha.py", "x = 1\n")
        map_path = repo / "scripts" / "tests-impact.toml"
        _write_text(map_path, '[impact]\n"src/alpha.py" = ["tests/test_alpha.py"]\n')
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")

        invoked: list[list[str]] = []

        def fake_runner(cmd: list[str], cwd: Path) -> int:
            self.assertEqual(cwd, repo)
            invoked.append(cmd)
            return 5

        # Clean tree --dry-run
        clean_out = io.StringIO()
        with contextlib.redirect_stdout(clean_out):
            rc_clean = select_tests.main(
                ["--dry-run"], repo_root=repo, mapping_path=map_path, runner=fake_runner
            )
        self.assertEqual(rc_clean, 0)
        self.assertEqual(clean_out.getvalue().strip(), "No changes detected.")
        self.assertEqual(invoked, [])

        # Mapped change --dry-run does not execute runner
        _write_text(repo / "src" / "alpha.py", "x = 2\n")
        dry_out = io.StringIO()
        with contextlib.redirect_stdout(dry_out):
            rc_dry = select_tests.main(
                ["--dry-run"], repo_root=repo, mapping_path=map_path, runner=fake_runner
            )
        self.assertEqual(rc_dry, 0)
        self.assertIn("Targeted tests:", dry_out.getvalue())
        self.assertIn("tests/test_alpha.py", dry_out.getvalue())
        self.assertEqual(invoked, [])

        # Mapped change --run invokes pytest command and propagates non-zero exit code
        run_out = io.StringIO()
        with contextlib.redirect_stdout(run_out):
            rc_run = select_tests.main(
                ["--run"], repo_root=repo, mapping_path=map_path, runner=fake_runner
            )
        self.assertEqual(rc_run, 5)
        self.assertEqual(invoked, [["uv", "run", "pytest", "-q", "tests/test_alpha.py"]])

        # Unmapped change --run falls back to full suite and propagates exit code
        invoked.clear()
        _write_text(repo / "src" / "unmapped.py", "z = 1\n")
        fallback_out = io.StringIO()
        with contextlib.redirect_stdout(fallback_out):
            rc_fb = select_tests.main(
                ["--run"], repo_root=repo, mapping_path=map_path, runner=fake_runner
            )
        self.assertEqual(rc_fb, 5)
        self.assertIn("Full unit suite (unmapped paths: src/unmapped.py)", fallback_out.getvalue())
        self.assertEqual(invoked, [["uv", "run", "pytest", "-q"]])

    def test_live_repo_impact_map_is_valid(self) -> None:
        loaded = select_tests.load_impact_map(
            select_tests.DEFAULT_MAPPING_PATH, select_tests.REPO_ROOT
        )
        self.assertIn("scripts/repo_map.py", loaded)
        self.assertEqual(
            loaded["scripts/repo_map.py"],
            ("tests/test_repo_tools.py::RepositoryToolTests",),
        )
