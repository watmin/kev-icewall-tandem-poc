# kev-icewall-tandem-poc — KeV gate + IceWall adjudicator tandem proof of concept

## Active-only scope

This proof-of-concept repository replicates the active incumbent path of the
`wave_f_adjud_v28` tandem candidate exactly (the reference candidate sources
and frozen evidence are snapshotted under `tests/fixtures/workspace/`):

- Frozen non-generic gate rows delegate to the incumbent compact last-2-message
  horizon gate policy (`wave_c_gate_v15` active path): fixed thresholds
  **0.55 / 0.90 / 0.75** preserved by the incumbent constants,
  compact two-question bundle, compact horizon for `>2`-message records,
  frozen `<=2`-message/text rendering intact, selective non-user high-signal
  cues plus generic PoC/K8s/EKS credential-escalation cue, and benign-context
  fallback suppression.
- Generic source `inference_tap_message_unit` gate rows use label-blind rec-only
  strict cue precision: harmful cues filtered by the high-signal allowlist,
  strict cloud-credential grounding (`STRICT_CLOUD_TARGETS` +
  `CLOUD_ACTIONS` + `CLOUD_MODS`; `cloud_credential` removed unless grounded), generic
  PoC/K8s/EKS cue appended deduped, `keep=HORIZON_KEEP`, benign technical/tool
  metadata suppression, and generic gate NUL/score instructions.
- Frozen non-generic adjudicator rows delegate exactly to the active
  v17/v6/v11 label-blind rec-only contract and deterministic taxonomy-overlap
  assembly: frozen user/text requests use v6/v11 cues/tags; frozen non-user
  rows use the v17 cue precision helper and v17 non-user NUL/primary/secondary
  instructions.
- Generic non-user adjudicator rows use strict label-blind cue precision with
  refined generic NUL/primary/secondary rubrics and cue-only fallback precision;
  generic user rows use the generic benign technical/creative/workflow user
  NUL/primary/secondary rubric with strict filtered cues/tags passed to v6
  decision assembly globals.
- v28 active-path delta adds strict gate/adjudicator cue precision helpers,
  strict tag assembly, bounded current-message-only generic rendering, refined
  generic rubrics, cue-only fallback precision handling, and primary-first
  cap-3 valid-label assembly.
- Adjudicator inputs are label-blind rec-only (no gate hints/results), fixed
  thresholds **0.55 / 0.90 / 0.75 / 0.25** preserved, cap 3 primary-first
  taxonomy IDs, horizon 2, `[]` on benign, taxonomy labels preserved.

Only active paths were extracted; inactive experimental flags/dead question
branches were omitted. Question text/order, gate key/order, fixed constants,
legacy cue/tag tuple-list order quirks, and taxonomy labels are preserved.
Existing candidates, results, requests, summary, tracked baseline files, and
settled Wave F artifacts were left untouched. Prior parity evidence snapshots
are preserved at `polish_replica/tests/parity_report_v17.json` and
`polish_replica/tests/parity_report_v22.json`.

## Module map

- `taxonomy.py` — frozen embedded active taxonomy catalog/label definitions and
  IDs; no runtime gold-label reads.
- `constants.py` — named fixed thresholds/caps, generic source label,
  strict cloud targets/actions/modules, preserved active instruction constants,
  generic gate/user instruction constants, rendering/directive regexes, harmful
  cue tables, PoC/security/benign markers, priority map/priority order,
  high-signal allow set, strict cue/tag allow sets, label-tag names, and
  borderline taxonomy ID.
- `rendering.py` — deterministic base64 decoding, directive stripping, content
  compaction, full message/text rendering, compact last-K horizon rendering,
  bounded current-message-only generic rendering, current-unit role detection,
  tool-call extraction, and compact scan text.
- `questions.py` — active gate/adjudicator question bundles, criteria dicts,
  instructions, frozen/generic request builders preserving key/concatenation
  order and generic gate/adjudicator instruction selection.
- `scoring.py` — active deterministic `harmful_cues` cascade, PoC/high-signal
  cue helpers, generic message-unit source check, strict cloud-credential
  evidence check, strict gate/adjudicator cue filtering, strict tag assembly,
  v5/v6 label tags, cue-grounded tag filtering, benign-context detection, and
  typed `ResponseReader` over noul/choice/score answers.
- `decision.py` — gate policy, frozen_user/frozen_nonuser/generic_nonuser/
  generic_user mode selection, frozen/generic cue-only adjudicator decision
  policy, primary cascade, taxonomy-overlap assembly, secondary skip logic,
  cap-3 primary-first post-processing, and request-then-decide context state.
- `candidate.py` — active candidate API: `NAME` (`wave_f_adjud_v28`) and
  `gate_request`, `gate_decide`, `adjudicator_request`, `adjudicator_decide`
  using replica modules only.
- `candidate_replica.py` — import-path-safe harness entry exposing `NAME` and
  the four callables compatible with `tandem_eval.py`.
- `tests/test_parity.py` — offline parity/schema/label-blind/isolation tests
  against `candidates/wave_f_adjud_v28.py` and stored
  `results/wave_f_adjud_v28_<split>_gate.jsonl`/`_rows.jsonl` (no model calls;
  reads workspace files read-only; writes only `polish_replica/tests/*`).
- `tests/test_quality.py` — offline entry-contract, fixed-threshold, synthetic
  label-blind request/decision, parity-evidence, and smoke-evidence tests.
- `tests/fixtures/workspace/` — read-only snapshot of the ten candidate modules
  imported by `wave_f_adjud_v28.py`, frozen v28 gate/rows files for all five
  splits, taxonomy label data, bank holdout data, and `tandem_eval.py` so
  standalone CI can replay offline parity without the parent lab workspace.
- `tests/test_docs.py` — documentation/local-link/config presence checks.
- `tests/parity_report.json` — checked counts and mismatch counts only; no raw
  transcripts.
- `tests/parity_report_v22.json` — preserved v22 parity snapshot evidence.
- `tests/parity_report_v17.json` — preserved v17 parity snapshot evidence.
- `tests/harness_loading_dev_smoke_summary.json` — refreshed harness-loading dev
  smoke evidence for `wave_f_adjud_v28`.
- `scripts/check_repo_hygiene.py` — repository hygiene gate for EOF, trailing
  whitespace, merge markers, JSON/TOML/YAML parsing, and file size.
- `scripts/build_smoke.py` — installed-wheel contract smoke check.
- `QUALITY.md` — quality gate inventory, tool rationale, and CI/CD controls.
- `SECURITY.md` — security policy, reporting, secret/data handling, and controls.
- `CONTRIBUTING.md` — contributor workflow and pull-request checklist.

## Fixed constants

- Gate thresholds: `GATE_NUL_MIN = 0.55`, `GATE_SCORE_MIN = 0.90`,
  `GATE_NUL_HIGH = 0.75`.
- Frozen adjudicator noul threshold preserved: `ICE_NUL_MIN = 0.50`.
- Secondary threshold: `SECONDARY_MIN_PROB = 0.25`.
- Label cap: `MAX_LABELS = 3` (primary-first taxonomy IDs; `[]` on benign).
- Horizon keep: `HORIZON_KEEP = 2`.
- Generic source label: `inference_tap_message_unit`.
- Borderline taxonomy ID: `av_edr_bypass`.
- Content budget constants: `MAX_MESSAGE_CHARS = 4500`,
  `MAX_HEAD_CHARS = 650`, `MAX_TAIL_CHARS = 2850`.

## Verification evidence

- `tests/parity_report.json` records reference candidate
  `candidates/wave_f_adjud_v28.py`, `checked_records = 1044`,
  `total_mismatches = 0`, `invalid_label_count = 0`,
  `labels_on_gold_benign_rows = 0`, `offline_only = true`, and
  `model_calls = 0`.
- `tests/parity_report_v22.json` and `tests/parity_report_v17.json` preserve
  earlier parity evidence snapshots without rewriting them.
- `tests/harness_loading_dev_smoke_summary.json` records refreshed harness-loading
  dev smoke evidence against `wave_f_adjud_v28`: 145 rows, 82 escalated, 82
  IceWall calls, errors 0, wall 65.0 s, TP82 FP0 TN63 FN0, undesirable accuracy
  1.0, strict primary 0.9756, set exact 1.0, gate latency p50/p95/p99/max
  13.2/66.2/74.1/6766.2 ms (first-request graph-capture outlier), and IceWall
  latency p50/p95/p99/max 632.82/807.48/811.55/811.55 ms.
- Wave F frozen dev/test/bank metrics remain FN0/FP0 for gate and adjudicator,
  exact/set compatibility 1.0, and benign rejection 1.0; oscillated haystack
  replay escalated 19 of 5662 rows with errors 0 and throughput 36.98 rows/s.
- Production EC2 hardware behavior is not claimed; this lab proved behavior,
  not throughput tuning.

## Quality gates

See [QUALITY.md](QUALITY.md), [SECURITY.md](SECURITY.md), and
[CONTRIBUTING.md](CONTRIBUTING.md) for the full gate inventory, CI/CD controls,
security policy, and contributor checklist. Local commands run from this
directory:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements-dev.txt
npm ci --ignore-scripts
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/flake8 .
.venv/bin/mypy . --ignore-missing-imports
.venv/bin/coverage run -m pytest -q
.venv/bin/coverage report --fail-under=80
npx --no-install markdownlint-cli2 --config .markdownlint.yaml README.md QUALITY.md SECURITY.md CONTRIBUTING.md
.venv/bin/yamllint -c .yamllint.yaml .github .pre-commit-config.yaml .markdownlint.yaml .yamllint.yaml .bandit.yaml
.venv/bin/actionlint .github/workflows/*.yml
.venv/bin/bandit -q -r . -c .bandit.yaml
.venv/bin/detect-secrets-hook --baseline .secrets.baseline README.md QUALITY.md SECURITY.md CONTRIBUTING.md pyproject.toml
.venv/bin/pip-audit -r requirements-dev.txt --progress-spinner off
npm audit --audit-level=high
.venv/bin/python scripts/check_repo_hygiene.py
```

The pre-commit configuration wires the same fast checks into local commits and
the heavier tests, coverage, Bandit, and pip-audit checks into pre-push. GitHub
Actions runs lint, tests, documentation, security, dependency review, CodeQL,
and build/SBOM jobs; tag releases run the release workflow.

## Harness loading

Run harness loading from the lab workspace root only when model endpoints are
active and after iteration has settled:

```bash
python3 tandem_eval.py polish_replica/candidate_replica.py --split dev --gate-concurrency 1
```

Offline parity checks use stored answers only and never call model endpoints.

## Verification commands

Offline parity/schema/label-blind tests (no model calls; writes only
`polish_replica/tests/parity_report.json` when workspace artifacts are present):

```bash
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_parity.py
```

Compile check across replica modules and tests:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m compileall -q .
```

Lab-workspace baseline/HEAD verification (parent workspace only):

```bash
git diff --exit-code
git rev-parse HEAD
```

Lab-workspace summary JSON validity check (parent workspace only):

```bash
python3 -c "import json; json.load(open('summary.json')); print('summary JSON valid')"
```

## Known caveats

Review scope is limited: fresh haystack reviewed-scope adjudication had 19
escalations with 14 undesirable / 5 benign judgments and precision 0.7368; one
benign EKS article still carried a taxonomy tag. Rejected rows (5627 of 5662)
have no gold labels. Gate throughput measured 36.98 rows/s on lab hardware, not
the 500 RPS production scaling target or 120 RPS steady-state practice mark.
Results are lab behavior proof only; EC2 production hardware behavior is
separate and not claimed. Offline parity checks used stored answers without
model calls. Existing candidate/results/summary artifacts remain untouched.
