#!/usr/bin/env python3
"""Repository hygiene gate: EOF, trailing whitespace, merge markers, parsing, size."""

from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

SKIP_DIRS = {
    ".git",
    ".venv",
    "__pycache__",
    "node_modules",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "dist",
    "build",
    "htmlcov",
}
MAX_BYTES = 2 * 1024 * 1024
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".whl", ".gz", ".zip", ".pyc"}
MERGE_MARKERS = ("<<<<<<<", "=======", ">>>>>>>")


def _iter_paths(arguments: list[str]) -> list[Path]:
    if arguments:
        paths: list[Path] = []
        for argument in arguments:
            path = Path(argument)
            if path.is_file():
                paths.append(path)
            elif path.is_dir():
                paths.extend(_walk(path))
        return paths
    return _walk(Path("."))


def _walk(root: Path) -> list[Path]:
    paths: list[Path] = []
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.parts):
            continue
        if path.is_file():
            paths.append(path)
    return paths


def _parse_structured(path: Path, text: str) -> list[str]:
    suffix = path.suffix.lower()
    if suffix == ".json" or path.name == ".secrets.baseline":
        try:
            json.loads(text)
        except json.JSONDecodeError as exc:
            return [f"invalid JSON: {exc}"]
    elif suffix == ".toml":
        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            return [f"invalid TOML: {exc}"]
    elif suffix in {".yaml", ".yml"}:
        if yaml is None:
            return ["PyYAML unavailable; install requirements-dev.txt"]
        try:
            yaml.safe_load(text)
        except yaml.YAMLError as exc:
            return [f"invalid YAML: {exc}"]
    return []


def _check_file(path: Path) -> list[tuple[str, int, str]]:
    data = path.read_bytes()
    if path.suffix.lower() in BINARY_SUFFIXES or b"\x00" in data:
        return []
    issues: list[tuple[str, int, str]] = []
    if len(data) > MAX_BYTES:
        issues.append((str(path), 1, f"file exceeds {MAX_BYTES} bytes"))
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        issues.append((str(path), 1, f"invalid UTF-8: {exc}"))
        return issues
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.rstrip("\r")
        if stripped.endswith((" ", "\t")):
            issues.append((str(path), line_number, "trailing whitespace"))
        if stripped.startswith(MERGE_MARKERS):
            issues.append((str(path), line_number, "merge conflict marker"))
    if data and not data.endswith(b"\n"):
        issues.append((str(path), len(text.splitlines()), "missing EOF newline"))
    for problem in _parse_structured(path, text):
        issues.append((str(path), 1, problem))
    return issues


def main(arguments: list[str] | None = None) -> int:
    paths = _iter_paths(arguments if arguments is not None else sys.argv[1:])
    issues: list[tuple[str, int, str]] = []
    for path in paths:
        issues.extend(_check_file(path))
    for issue_path, line_number, message in issues:
        print(f"{issue_path}:{line_number}: {message}")
    if issues:
        print(f"HYGIENE FAIL issues={len(issues)} checked={len(paths)}")
        return 1
    print(f"HYGIENE PASS checked={len(paths)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
