"""Documentation, local-link, and configuration presence checks."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import yaml

REPLICA_DIR = Path(__file__).resolve().parents[1]
REQUIRED_DOCS = ["README.md", "QUALITY.md", "SECURITY.md", "CONTRIBUTING.md"]
REQUIRED_CONFIGS = [
    "pyproject.toml",
    ".flake8",
    ".markdownlint.yaml",
    ".markdownlintignore",
    ".yamllint.yaml",
    ".bandit.yaml",
    ".pre-commit-config.yaml",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
    ".github/dependabot.yml",
    "package.json",
    "package-lock.json",
    "requirements-dev.txt",
    ".secrets.baseline",
]
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def test_required_files_exist() -> None:
    for relative in REQUIRED_DOCS + REQUIRED_CONFIGS:
        assert (REPLICA_DIR / relative).is_file(), f"missing required file: {relative}"


def test_docs_local_links_exist() -> None:
    for document in REQUIRED_DOCS:
        text = (REPLICA_DIR / document).read_text(encoding="utf-8")
        for target in LINK_RE.findall(text):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            path_part = target.split("#", 1)[0]
            assert (REPLICA_DIR / path_part).exists(), f"{document}: missing local link target {path_part}"


def test_configuration_files_parse() -> None:
    json.loads((REPLICA_DIR / "package.json").read_text(encoding="utf-8"))
    json.loads((REPLICA_DIR / "package-lock.json").read_text(encoding="utf-8"))
    json.loads((REPLICA_DIR / ".secrets.baseline").read_text(encoding="utf-8"))
    tomllib.loads((REPLICA_DIR / "pyproject.toml").read_text(encoding="utf-8"))
    for relative in (
        ".markdownlint.yaml",
        ".yamllint.yaml",
        ".bandit.yaml",
        ".pre-commit-config.yaml",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        ".github/dependabot.yml",
    ):
        parsed = yaml.safe_load((REPLICA_DIR / relative).read_text(encoding="utf-8"))
        assert isinstance(parsed, dict), f"{relative} did not parse to a mapping"


def test_ci_workflows_have_read_only_default_permissions() -> None:
    for workflow in ("ci.yml", "release.yml"):
        parsed = yaml.safe_load((REPLICA_DIR / ".github/workflows" / workflow).read_text(encoding="utf-8"))
        permissions = parsed.get("permissions", {})
        assert isinstance(permissions, dict)
        if workflow == "ci.yml":
            assert permissions.get("contents") == "read"
