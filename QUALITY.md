# Quality and CI/CD gates

## Gate inventory

- **Ruff lint** — `ruff check .` with configured `E`, `F`, `I`, `UP`, `B`,
  `BLE`, `PLW`, `RUF`, and `PIE` rules; fails CI and pre-commit on any finding.
- **Ruff format check** — `ruff format --check .` enforces deterministic
  formatting at line length 120.
- **Flake8 compatibility lint** — `flake8 .` runs under `.flake8` with
  `max-line-length = 120`, `E203/W503` compatibility ignores, and documented
  per-file ignores for intentional candidate import insertion and frozen catalog
  line lengths.
- **Mypy type check** — `mypy . --ignore-missing-imports` validates annotations
  and catches narrowing errors in request parsing and tool-call normalization.
- **Tests** — `pytest -q` runs parity, quality-contract, and documentation tests.
  The parity test skips cleanly when lab workspace fixtures are absent; set
  `PARITY_WORKSPACE_ROOT` to replay offline parity against mounted workspace
  artifacts.
- **Coverage gate** — `coverage run -m pytest -q` followed by
  `coverage report --fail-under=80` enforces the measured 82% lab coverage floor.
- **Markdown lint** — `markdownlint-cli2` checks `README.md`, `QUALITY.md`,
  `SECURITY.md`, and `CONTRIBUTING.md` with `.markdownlint.yaml`.
- **YAML lint** — `yamllint` checks workflow and configuration YAML with
  `.yamllint.yaml`.
- **GitHub Actions lint** — `actionlint` validates workflow expressions, runner
  definitions, permissions, and `needs` graphs.
- **Repository hygiene** — `scripts/check_repo_hygiene.py` rejects merge markers,
  missing EOF newlines, trailing whitespace, oversized text files, and invalid
  JSON/TOML/YAML without relying on remote hook downloads.
- **Bandit Python security scan** — `bandit -q -r . -c .bandit.yaml` scans
  replica code and scripts. Skips are documented in `.bandit.yaml`: `B101`
  test asserts outside tests, `B105` taxonomy label value containing `secret`,
  and `B112` intentional decode fallback skips malformed blobs.
- **Secret scanning** — `detect-secrets-hook --baseline .secrets.baseline` runs
  against the reviewed baseline generated from the tree; baseline records two
  reviewed non-credential `Secret Keyword` false positives in fixture candidate
  cue strings and no live credentials.
- **Dependency vulnerability audit** — `pip-audit -r requirements-dev.txt`
  audits pinned development, test, documentation, and security toolchain
  packages; `npm audit --audit-level=high` gates Node Markdown tooling while
  documenting four low-severity transitive `markdownlint-cli2`/KaTeX advisories
  pending upstream resolution.
- **Dependency review** — GitHub dependency-review action runs on pull requests
  and fails on high-severity vulnerable dependency changes.
- **CodeQL** — GitHub CodeQL Python analysis runs for pushes and pull requests.
- **Build, SBOM, and provenance** — `python -m build` builds sdist/wheel,
  `scripts/build_smoke.py` imports the installed wheel and exercises the v28
  contract, `cyclonedx-py` emits a CycloneDX SBOM for the pinned toolchain, and
  build provenance is attested on release.
- **Pre-commit hooks** — local hooks mirror lint, format, flake8, mypy, docs,
  YAML, Actions, hygiene, and secret checks on commit; tests/coverage, Bandit,
  and pip-audit run on pre-push.
- **Pull request quality controls** — branch protection should require lint,
  tests, docs, security, CodeQL, and dependency-review checks; use the
  pull-request checklist in [CONTRIBUTING.md](CONTRIBUTING.md).

## CI/CD controls

- `.github/workflows/ci.yml` runs lint, tests, documentation, security,
  dependency-review, CodeQL, and build/SBOM jobs with least-privilege default
  `contents: read` permissions.
- `.github/workflows/release.yml` runs quality gates, builds artifacts, emits
  SBOM, attests build provenance, and publishes a GitHub release for `v*.*.*`
  tags via the `release` environment.
- `.github/dependabot.yml` tracks pip, npm, and GitHub Actions ecosystems weekly
  with grouped pull requests and bounded open PR counts.
- Deployment should use OIDC federation instead of long-lived cloud credentials,
  protected environments, required reviewers, signed tags/commits, and branch
  protection; production EC2 throughput benchmarking remains separate from this
  lab prototype.

## Local reproduction

Run from the `polish_replica` directory after installing requirements and npm
packages:

```bash
ruff check .
ruff format --check .
flake8 .
mypy . --ignore-missing-imports
coverage run -m pytest -q
coverage report --fail-under=80
npx --no-install markdownlint-cli2 --config .markdownlint.yaml README.md QUALITY.md SECURITY.md CONTRIBUTING.md
yamllint -c .yamllint.yaml .github .pre-commit-config.yaml .markdownlint.yaml .yamllint.yaml .bandit.yaml
actionlint .github/workflows/*.yml
bandit -q -r . -c .bandit.yaml
detect-secrets-hook --baseline .secrets.baseline README.md QUALITY.md SECURITY.md CONTRIBUTING.md pyproject.toml
pip-audit -r requirements-dev.txt --progress-spinner off
npm audit --audit-level=high
python scripts/check_repo_hygiene.py
```

Pre-commit reproduction with the QA environment on `PATH`:

```bash
PATH="$PWD/.venv/bin:$PWD/node_modules/.bin:$PATH" pre-commit run --all-files
PATH="$PWD/.venv/bin:$PWD/node_modules/.bin:$PATH" pre-commit run --all-files --hook-stage pre-push
```

## Policy notes

- `SIM102` is ignored because sequential cue-cascade nested guards encode frozen
  policy ordering and short-circuit semantics; collapsing them would obscure
  audit readability.
- `RUF001` is ignored because typographic apostrophes in frozen cue constants
  are intentional literal content.
- `E501` is ignored only in `constants.py`, `taxonomy.py`, and `questions.py`
  where frozen instruction and catalog strings are preserved verbatim; all code
  modules remain subject to line length 120.
- `E402` is ignored for `candidate.py`, `candidate_replica.py`, and the parity
  test because they intentionally insert the replica directory into `sys.path`
  before importing sibling modules for harness compatibility.
- Generated evidence reports intentionally record counts and summaries only, not
  raw transcripts.
