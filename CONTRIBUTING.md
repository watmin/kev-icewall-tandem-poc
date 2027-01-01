# Contributing

## Development workflow

- Install the pinned QA toolchain with
  `python3 -m venv .venv`, `.venv/bin/python -m pip install -r requirements-dev.txt`,
  and `npm ci --ignore-scripts`.
- Run `PATH="$PWD/.venv/bin:$PWD/node_modules/.bin:$PATH" pre-commit install`
  and `pre-commit install --hook-type pre-push` from this directory.
- Keep frozen thresholds, taxonomy labels, cue ordering, request key order, and
  incumbent active-path semantics unchanged unless the change is explicitly
  intended and verified by offline parity tests.
- Preserve evidence snapshots such as `tests/parity_report_v17.json` and
  `tests/parity_report_v22.json`; refresh `tests/parity_report.json` only through
  the parity test.
- Do not commit raw transcripts, model API responses containing sensitive data,
  or credentials; reports record counts and summaries only.

## Pull request checklist

- Run Ruff lint/format, Flake8, Mypy, pytest with coverage, Markdown lint, YAML
  lint, actionlint, Bandit, detect-secrets, pip-audit, repository hygiene, and
  build smoke checks.
- Confirm `git diff --exit-code` against the tracked baseline remains empty when
  quality-only changes are intended for this untracked prototype workspace.
- Confirm parity still reports `checked_records = 1044`, `mismatches = 0`,
  `invalid_label_count = 0`, and `labels_on_gold_benign_rows = 0` when lab
  workspace artifacts are present.
- Update [QUALITY.md](QUALITY.md) and [SECURITY.md](SECURITY.md) when gates,
  tool versions, workflow permissions, or security controls change.
- Link the pull request to the relevant candidate/evaluation evidence and call
  out any scope caveats, especially reviewed-scope precision or throughput
  measurements that are not production claims.
