#!/usr/bin/env python3
"""Generate and verify release candidate manifests, SHA256SUMS, and index publications."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
import time
import tomllib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.inspect_archives import find_wheel_and_sdist

DEFAULT_ROOT = Path(__file__).resolve().parents[1]


def sha256_file(path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _ensure_outside_dist(path: Path | None, dist_dir: Path, label: str) -> None:
    if path is None:
        return
    if path.resolve().is_relative_to(dist_dir.resolve()):
        raise ValueError(f"{label} must be written outside dist directory ({dist_dir}): {path}")


def _uv_version() -> str:
    proc = subprocess.run(
        ["uv", "--version"],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if proc.returncode == 0:
        return proc.stdout.strip()
    return "unknown"


def generate_manifest(
    *,
    dist_dir: Path,
    output: Path,
    checksums_output: Path,
    manifest_digest_output: Path | None = None,
    source_sha: str,
    tag: str | None = None,
    workflow_run_id: str | None = None,
    root: Path = DEFAULT_ROOT,
) -> tuple[dict[str, Any], str]:
    """Build manifest JSON and SHA256SUMS for a candidate dist directory."""
    _ensure_outside_dist(output, dist_dir, "Manifest output")
    _ensure_outside_dist(checksums_output, dist_dir, "Checksums output")
    _ensure_outside_dist(manifest_digest_output, dist_dir, "Manifest digest output")

    archives = find_wheel_and_sdist(dist_dir)
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    build_sys = pyproject.get("build-system", {})

    artifacts: list[dict[str, Any]] = []
    checksum_lines: list[str] = []
    for archive in archives:
        digest = sha256_file(archive)
        size = archive.stat().st_size
        kind = "wheel" if archive.name.endswith(".whl") else "sdist"
        artifacts.append(
            {
                "filename": archive.name,
                "kind": kind,
                "size": size,
                "sha256": digest,
            }
        )
        checksum_lines.append(f"{digest}  {archive.name}")

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "project": project["name"],
        "version": project["version"],
        "source_sha": source_sha,
        "tag": tag,
        "workflow_run_id": workflow_run_id,
        "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "python_version": platform.python_version(),
        "build_tools": {
            "uv": _uv_version(),
            "build_backend": build_sys.get("build-backend", ""),
            "build_requires": list(build_sys.get("requires", [])),
        },
        "artifacts": artifacts,
    }

    manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(manifest_text, encoding="utf-8", newline="\n")
    manifest_digest = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()

    checksums_output.parent.mkdir(parents=True, exist_ok=True)
    checksums_output.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8", newline="\n")

    if manifest_digest_output is not None:
        manifest_digest_output.parent.mkdir(parents=True, exist_ok=True)
        manifest_digest_output.write_text(manifest_digest + "\n", encoding="utf-8", newline="\n")

    return manifest, manifest_digest


def _parse_checksums(checksums_path: Path) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw_line in checksums_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(maxsplit=1)
        if len(parts) != 2:
            raise ValueError(f"Malformed SHA256SUMS line: {raw_line!r}")
        digest, filename = parts[0].strip(), parts[1].strip().lstrip("*")
        if filename in parsed:
            raise ValueError(f"Duplicate filename in SHA256SUMS: {filename}")
        parsed[filename] = digest
    return parsed


def _verify_artifact_entries(
    expected_map: dict[str, dict[str, Any]],
    actual_map: dict[str, Path],
) -> list[str]:
    if set(expected_map) != set(actual_map):
        return [
            f"Distribution file mismatch: expected {sorted(expected_map)}, got {sorted(actual_map)}"
        ]

    errors: list[str] = []
    for filename, item in expected_map.items():
        path = actual_map[filename]
        actual_size = path.stat().st_size
        if actual_size != int(item["size"]):
            errors.append(f"{filename}: size {actual_size} != manifest {item['size']}")
        actual_sha = sha256_file(path)
        if actual_sha != str(item["sha256"]):
            errors.append(f"{filename}: sha256 {actual_sha} != manifest {item['sha256']}")
    return errors


def verify_manifest(
    *,
    manifest_path: Path,
    dist_dir: Path,
    expected_manifest_sha256: str | None = None,
    checksums_path: Path | None = None,
) -> list[str]:
    """Verify manifest integrity, exact dist file list, byte sizes, SHA-256, and SHA256SUMS."""
    if not manifest_path.is_file():
        return [f"Manifest not found: {manifest_path}"]
    raw_bytes = manifest_path.read_bytes()
    actual_manifest_digest = hashlib.sha256(raw_bytes).hexdigest()
    if (
        expected_manifest_sha256 is not None
        and actual_manifest_digest != expected_manifest_sha256.strip().lower()
    ):
        return [
            "Manifest SHA-256 mismatch: "
            f"expected {expected_manifest_sha256.strip().lower()}, got {actual_manifest_digest}"
        ]

    try:
        manifest = json.loads(raw_bytes.decode("utf-8"))
        archives = find_wheel_and_sdist(dist_dir)
    except (json.JSONDecodeError, UnicodeDecodeError, FileNotFoundError, ValueError) as exc:
        return [str(exc)]

    expected_map = {str(item["filename"]): item for item in manifest.get("artifacts", [])}
    actual_map = {path.name: path for path in archives}
    errors = _verify_artifact_entries(expected_map, actual_map)
    if checksums_path is not None:
        errors.extend(_verify_checksums_file(checksums_path, expected_map))
    return errors


def _verify_checksums_file(
    checksums_path: Path, expected_map: dict[str, dict[str, Any]]
) -> list[str]:
    try:
        sums = _parse_checksums(checksums_path)
    except (OSError, ValueError) as exc:
        return [str(exc)]
    if set(sums) != set(expected_map):
        return [f"SHA256SUMS filenames {sorted(sums)} do not match manifest {sorted(expected_map)}"]
    return [
        f"SHA256SUMS digest mismatch for {name}: {sums[name]} != {item['sha256']}"
        for name, item in expected_map.items()
        if sums[name] != str(item["sha256"])
    ]


def _fetch_index_release_json(
    client: httpx.Client,
    json_url: str,
    expected_files: set[str],
    retries: int,
    retry_delay: float,
) -> dict[str, dict[str, Any]]:
    last_error = "No response received"
    for attempt in range(1, max(1, retries) + 1):
        try:
            resp = client.get(json_url)
            if resp.status_code == 200:
                payload = resp.json()
                urls = {str(item["filename"]): item for item in payload.get("urls", [])}
                if expected_files.issubset(urls):
                    return urls
                last_error = (
                    f"Missing files in index JSON (attempt {attempt}/{retries}): "
                    f"expected {sorted(expected_files)}, got {sorted(urls)}"
                )
            else:
                last_error = (
                    f"HTTP {resp.status_code} from {json_url} (attempt {attempt}/{retries})"
                )
        except (httpx.HTTPError, ValueError) as exc:
            last_error = f"Index query error (attempt {attempt}/{retries}): {exc}"
        if attempt < retries:
            time.sleep(retry_delay)
    raise RuntimeError(last_error)


def _download_and_verify(
    client: httpx.Client,
    url: str,
    dest: Path,
    expected_size: int,
    expected_sha: str,
) -> None:
    resp = client.get(url)
    resp.raise_for_status()
    dest.write_bytes(resp.content)
    actual_size = dest.stat().st_size
    actual_sha = sha256_file(dest)
    if actual_size != expected_size:
        raise ValueError(f"Downloaded {dest.name} size {actual_size} != manifest {expected_size}")
    if actual_sha != expected_sha:
        raise ValueError(f"Downloaded {dest.name} sha256 {actual_sha} != manifest {expected_sha}")


def verify_index(
    *,
    manifest_path: Path,
    index_url: str,
    retries: int = 12,
    retry_delay: float = 10.0,
    download_dir: Path | None = None,
    transport: httpx.BaseTransport | None = None,
) -> list[str]:
    """Verify published package filenames and SHA-256 digests against PyPI/TestPyPI JSON API."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    project = str(manifest["project"])
    version = str(manifest["version"])
    artifacts: list[dict[str, Any]] = manifest["artifacts"]
    expected_files = {str(item["filename"]) for item in artifacts}
    json_url = f"{index_url.rstrip('/')}/pypi/{project}/{version}/json"

    try:
        with httpx.Client(timeout=30.0, follow_redirects=True, transport=transport) as client:
            urls = _fetch_index_release_json(client, json_url, expected_files, retries, retry_delay)
            errors: list[str] = []
            if download_dir is not None:
                download_dir.mkdir(parents=True, exist_ok=True)
            for item in artifacts:
                fname = str(item["filename"])
                remote = urls[fname]
                remote_sha = str(remote.get("digests", {}).get("sha256", ""))
                if remote_sha != str(item["sha256"]):
                    errors.append(
                        f"{fname}: index sha256 {remote_sha} != manifest {item['sha256']}"
                    )
                    continue
                if download_dir is not None:
                    _download_and_verify(
                        client,
                        str(remote["url"]),
                        download_dir / fname,
                        int(item["size"]),
                        str(item["sha256"]),
                    )
            return errors
    except (RuntimeError, ValueError, httpx.HTTPError, OSError) as exc:
        return [str(exc)]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Release manifest and checksum tool.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate", help="Generate manifest.json and SHA256SUMS")
    p_gen.add_argument("--dist-dir", type=Path, required=True)
    p_gen.add_argument("--output", type=Path, required=True)
    p_gen.add_argument("--checksums-output", type=Path, required=True)
    p_gen.add_argument("--manifest-digest-output", type=Path, default=None)
    p_gen.add_argument("--source-sha", type=str, required=True)
    p_gen.add_argument("--tag", type=str, default=None)
    p_gen.add_argument("--workflow-run-id", type=str, default=None)
    p_gen.add_argument("--root", type=Path, default=DEFAULT_ROOT)

    p_ver = sub.add_parser("verify", help="Verify dist artifacts against manifest")
    p_ver.add_argument("--manifest", type=Path, required=True)
    p_ver.add_argument("--dist-dir", type=Path, required=True)
    p_ver.add_argument("--expected-manifest-sha256", type=str, default=None)
    p_ver.add_argument("--checksums", type=Path, default=None)

    p_idx = sub.add_parser("verify-index", help="Verify published files on PyPI/TestPyPI")
    p_idx.add_argument("--manifest", type=Path, required=True)
    p_idx.add_argument("--index-url", type=str, required=True)
    p_idx.add_argument("--retries", type=int, default=12)
    p_idx.add_argument("--retry-delay", type=float, default=10.0)
    p_idx.add_argument("--download-dir", type=Path, default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    if args.command == "generate":
        try:
            _, digest = generate_manifest(
                dist_dir=args.dist_dir,
                output=args.output,
                checksums_output=args.checksums_output,
                manifest_digest_output=args.manifest_digest_output,
                source_sha=args.source_sha,
                tag=args.tag,
                workflow_run_id=args.workflow_run_id,
                root=args.root,
            )
        except (OSError, ValueError) as exc:
            print(f"[FAILED] {exc}", file=sys.stderr)
            return 1
        print(f"[OK] Generated manifest {args.output} (sha256={digest})")
        return 0

    if args.command == "verify":
        errors = verify_manifest(
            manifest_path=args.manifest,
            dist_dir=args.dist_dir,
            expected_manifest_sha256=args.expected_manifest_sha256,
            checksums_path=args.checksums,
        )
    else:
        errors = verify_index(
            manifest_path=args.manifest,
            index_url=args.index_url,
            retries=args.retries,
            retry_delay=args.retry_delay,
            download_dir=args.download_dir,
        )

    if errors:
        for err in errors:
            print(f"[FAILED] {err}", file=sys.stderr)
        return 1
    print(f"[OK] {args.command} succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
