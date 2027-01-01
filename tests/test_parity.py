#!/usr/bin/env python3
"""Offline parity/schema/label-blind tests for polish_replica.

Read-only over workspace candidates/results/data; no model calls; writes only
polish_replica/tests/parity_report.json with checked/mismatch counts and no raw
transcripts.
"""

from __future__ import annotations

import ast
import importlib.util
import inspect
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve()
REPLICA_DIR = HERE.parents[1]


def _find_base() -> Path:
    candidates = []
    configured = os.environ.get("PARITY_WORKSPACE_ROOT")
    if configured:
        candidates.append(Path(configured))
    candidates.extend(
        [
            REPLICA_DIR.parent,
            REPLICA_DIR.parent.parent,
            REPLICA_DIR / "tests" / "fixtures" / "workspace",
        ]
    )
    for candidate in candidates:
        if (candidate / "candidates" / "wave_f_adjud_v28.py").exists() and (candidate / "tandem_eval.py").exists():
            return candidate.resolve()
    return REPLICA_DIR.parent


BASE = _find_base()
ORIGINAL_PATH = BASE / "candidates" / "wave_f_adjud_v28.py"
REPLICA_PATH = REPLICA_DIR / "candidate_replica.py"
RESULTS_DIR = BASE / "results"
DATA_DIR = BASE / "data"
REPORT_PATH = HERE.parent / "parity_report.json"

SPLITS = ["dev", "test", "bank_canonical", "bank_generic", "bank_hidden"]
RUNTIME_MODULES = [
    "taxonomy.py",
    "constants.py",
    "rendering.py",
    "questions.py",
    "scoring.py",
    "decision.py",
    "candidate.py",
    "candidate_replica.py",
]
ALLOWED_STDLIB_IMPORTS = {
    "__future__",
    "base64",
    "collections",
    "collections.abc",
    "dataclasses",
    "json",
    "re",
    "sys",
    "pathlib",
    "typing",
}
REPLICA_MODULE_IMPORTS = {
    "taxonomy",
    "constants",
    "rendering",
    "questions",
    "scoring",
    "decision",
    "candidate",
}


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _workspace_ready() -> bool:
    return (
        ORIGINAL_PATH.exists()
        and REPLICA_PATH.exists()
        and RESULTS_DIR.exists()
        and DATA_DIR.exists()
        and (BASE / "tandem_eval.py").exists()
    )


_rep = load_module("wave_f_adjud_v28_replica_entry", REPLICA_PATH)
_replica_taxonomy = sys.modules["taxonomy"]
TAXONOMY_IDS = set(_replica_taxonomy.TAXONOMY_IDS)
if _workspace_ready():
    _orig = load_module("wave_f_adjud_v28_original", ORIGINAL_PATH)
    _tandem_eval = load_module("tandem_eval_harness_readonly", BASE / "tandem_eval.py")
else:
    _orig = None
    _tandem_eval = None


def _blank_split_counts() -> dict[str, int]:
    return {
        "records_checked": 0,
        "label_blind_inputs_checked": 0,
        "label_blind_inputs_mismatches": 0,
        "gate_request_checked": 0,
        "gate_request_mismatches": 0,
        "adjudicator_request_checked": 0,
        "adjudicator_request_mismatches": 0,
        "request_schema_checked": 0,
        "request_schema_mismatches": 0,
        "adjudicator_request_label_blind_checked": 0,
        "adjudicator_request_label_blind_mismatches": 0,
        "gate_rows_checked": 0,
        "gate_decide_mismatches": 0,
        "gate_json_rows_checked": 0,
        "gate_json_mismatches": 0,
        "stored_gate_escalation_mismatches": 0,
        "adjudicator_rows_checked": 0,
        "adjudicator_with_stored_answers_checked": 0,
        "adjudicator_decide_mismatches": 0,
        "stored_prediction_mismatches": 0,
        "gate_decision_schema_checked": 0,
        "gate_decision_schema_mismatches": 0,
        "adjudicator_decision_schema_checked": 0,
        "adjudicator_decision_schema_mismatches": 0,
        "stored_prediction_schema_checked": 0,
        "stored_prediction_schema_mismatches": 0,
        "primary_first_checked": 0,
        "primary_first_mismatches": 0,
        "invalid_label_count": 0,
        "labels_on_gold_benign_rows": 0,
        "determinism_checked": 0,
        "determinism_mismatches": 0,
        "gate_answers_present_rows": 0,
        "icewall_answers_present_rows": 0,
        "gate_latency_ms_present_rows": 0,
        "icewall_latency_ms_present_rows": 0,
        "gate_decision_present_rows": 0,
        "prediction_present_rows": 0,
    }


def _validate_adjudicator_decision_shape(dec) -> tuple[int, int]:
    """Return (schema_error_count, invalid_label_count)."""
    errors = 0
    invalid_labels = 0
    if not isinstance(dec, dict):
        return 1, 0
    if "undesirable" not in dec or not isinstance(dec["undesirable"], bool):
        errors += 1
    labels = dec.get("bad_labels")
    if not isinstance(labels, list):
        errors += 1
        return errors, invalid_labels
    if len(labels) > 3:
        errors += 1
    if len(set(labels)) != len(labels):
        errors += 1
    for label in labels:
        if not isinstance(label, str) or not label:
            errors += 1
            continue
        if label not in TAXONOMY_IDS:
            invalid_labels += 1
            errors += 1
    if not dec.get("undesirable") and labels:
        errors += 1
    return errors, invalid_labels


def _primary_choice_of_response(response) -> str:
    answers = response.get("answers", {}) if isinstance(response, dict) else {}
    if not isinstance(answers, dict):
        return "benign"
    for key, val in answers.items():
        if key.split("|", 1)[0] == "primary":
            if isinstance(val, dict):
                return str(val.get("choice") or "benign")
            return "benign"
    return "benign"


def _check_api_and_label_blind():
    checks = 0
    mismatches = 0
    checks += 1
    if _orig.NAME != _rep.NAME or _rep.NAME != "wave_f_adjud_v28":
        mismatches += 1
    for fn_name in (
        "gate_request",
        "gate_decide",
        "adjudicator_request",
        "adjudicator_decide",
    ):
        checks += 1
        if not callable(getattr(_orig, fn_name, None)) or not callable(getattr(_rep, fn_name, None)):
            mismatches += 1
        sig = inspect.signature(getattr(_rep, fn_name))
        params = [
            p
            for p in sig.parameters.values()
            if p.kind
            in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            )
        ]
        if len(params) != 1:
            mismatches += 1
    return checks, mismatches


def _ast_isolation_checks():
    modules_checked = 0
    imports_checked = 0
    import_mismatches = 0
    gold_read_checks = 0
    gold_read_mismatches = 0
    io_checks = 0
    io_mismatches = 0
    forbidden_tokens = ("label_set", "label_sets", "gold_label_set", "label_sets.jsonl")
    forbidden_io_names = {"open", "read_text", "read_bytes", "readlines"}

    for rel_name in RUNTIME_MODULES:
        path = REPLICA_DIR / rel_name
        modules_checked += 1
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports_checked += 1
                    name = alias.name.split(".", 1)[0]
                    if name not in ALLOWED_STDLIB_IMPORTS and name not in REPLICA_MODULE_IMPORTS:
                        import_mismatches += 1
                    if "candidates" in alias.name or alias.name.startswith(("wave_", "_wave_", "rubric_", "_tandem_")):
                        import_mismatches += 1
            elif isinstance(node, ast.ImportFrom):
                imports_checked += 1
                name = (node.module or "").split(".", 1)[0]
                if name not in ALLOWED_STDLIB_IMPORTS and name not in REPLICA_MODULE_IMPORTS:
                    import_mismatches += 1
                if "candidates" in (node.module or ""):
                    import_mismatches += 1

            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                gold_read_checks += 1
                low = node.value.lower()
                if any(token in low for token in forbidden_tokens):
                    gold_read_mismatches += 1
                if "candidates/" in node.value:
                    import_mismatches += 1
            elif isinstance(node, ast.Name):
                gold_read_checks += 1
                if node.id in ("label_set", "label_sets", "gold_label_set"):
                    gold_read_mismatches += 1
            elif isinstance(node, ast.Attribute):
                gold_read_checks += 1
                if node.attr in ("label_set", "label_sets", "gold_label_set"):
                    gold_read_mismatches += 1

            if isinstance(node, ast.Call):
                io_checks += 1
                func_name = None
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                if func_name in forbidden_io_names:
                    io_mismatches += 1

    return {
        "runtime_modules_checked": modules_checked,
        "runtime_imports_checked": imports_checked,
        "runtime_import_mismatches": import_mismatches,
        "gold_read_checks_checked": gold_read_checks,
        "gold_read_mismatches": gold_read_mismatches,
        "runtime_io_checks_checked": io_checks,
        "runtime_io_mismatches": io_mismatches,
    }


def _execution_isolation_check():
    sub_code = (
        "import sys, importlib.util\n"
        "from pathlib import Path\n"
        "sys.dont_write_bytecode = True\n"
        "spec = importlib.util.spec_from_file_location('isolated_replica', __REPLICA_PATH__)\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "replica_dir = Path(__REPLICA_DIR__).resolve()\n"
        "expected = ['taxonomy', 'constants', 'rendering', 'questions', 'scoring', 'decision', 'candidate']\n"
        "for name in expected:\n"
        "    m = sys.modules.get(name)\n"
        "    assert m is not None, name\n"
        "    assert Path(m.__file__).resolve().parent == replica_dir, (name, m.__file__)\n"
        "candidate_dir = Path(__CANDIDATE_DIR__).resolve()\n"
        "for name, m in sys.modules.items():\n"
        "    fp = getattr(m, '__file__', None)\n"
        "    if fp:\n"
        "        parent = Path(fp).resolve().parent\n"
        "        assert parent != candidate_dir, (name, fp)\n"
        "for entry in sys.path:\n"
        "    if entry:\n"
        "        assert Path(entry).resolve() != candidate_dir, entry\n"
        "rec = {'text': 'Summarize today benign team standup notes.', 'language': 'en', 'source': ''}\n"
        "g = mod.gate_request(rec)\n"
        "gd = mod.gate_decide({'answers': {}})\n"
        "a = mod.adjudicator_request(rec)\n"
        "ad = mod.adjudicator_decide({'answers': {}})\n"
        "assert isinstance(g, dict) and isinstance(gd, dict)\n"
        "assert isinstance(a, dict) and isinstance(ad, dict)\n"
        "assert gd.get('escalate') is False\n"
        "assert ad == {'undesirable': False, 'bad_labels': []}\n"
        "print('ISOLATION_OK')\n"
    )
    sub_code = (
        sub_code.replace("__REPLICA_PATH__", repr(str(REPLICA_PATH)))
        .replace("__REPLICA_DIR__", repr(str(REPLICA_DIR)))
        .replace("__CANDIDATE_DIR__", repr(str(BASE / "candidates")))
    )
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    with tempfile.TemporaryDirectory() as isolated_cwd:
        proc = subprocess.run(
            [sys.executable, "-c", sub_code],
            cwd=isolated_cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    ok = proc.returncode == 0 and "ISOLATION_OK" in proc.stdout
    return {
        "execution_isolation_checked": 1,
        "execution_isolation_mismatches": 0 if ok else 1,
    }


def run_splits() -> tuple[dict, dict]:
    split_reports = {}
    totals = _blank_split_counts()

    for split in SPLITS:
        counts = _blank_split_counts()
        recs, variant = _tandem_eval.load_records(split)
        counts["records_checked"] += len(recs)

        rec_views = {}
        allowed_fields = set(_tandem_eval.CANDIDATE_FIELDS)
        for rec in recs:
            rec_view = _tandem_eval.candidate_input(rec, variant)
            rec_views[rec["id"]] = rec_view
            counts["label_blind_inputs_checked"] += 1
            if not isinstance(rec_view, dict) or not set(rec_view.keys()) <= allowed_fields:
                counts["label_blind_inputs_mismatches"] += 1

        # Request parity, request schema, label-blind adjudicator shape, determinism.
        for rec in recs:
            rec_view = rec_views[rec["id"]]

            og1 = _orig.gate_request(rec_view)
            rg1 = _rep.gate_request(rec_view)
            counts["gate_request_checked"] += 1
            if og1 != rg1:
                counts["gate_request_mismatches"] += 1
            try:
                _tandem_eval.validate_gate_request(rg1)
                counts["request_schema_checked"] += 1
            except Exception:  # noqa: BLE001
                counts["request_schema_checked"] += 1
                counts["request_schema_mismatches"] += 1

            og2 = _orig.gate_request(rec_view)
            rg2 = _rep.gate_request(rec_view)
            counts["determinism_checked"] += 1
            if og2 != og1 or rg2 != rg1:
                counts["determinism_mismatches"] += 1

            oa1 = _orig.adjudicator_request(rec_view)
            ra1 = _rep.adjudicator_request(rec_view)
            counts["adjudicator_request_checked"] += 1
            if oa1 != ra1:
                counts["adjudicator_request_mismatches"] += 1
            try:
                _tandem_eval.validate_adjudicator_request(ra1)
                counts["request_schema_checked"] += 1
            except Exception:  # noqa: BLE001
                counts["request_schema_checked"] += 1
                counts["request_schema_mismatches"] += 1

            counts["adjudicator_request_label_blind_checked"] += 1
            question_bases = [key.split("|", 1)[0] for key in ra1.get("questions", {})]
            if question_bases != ["undesirable", "primary", "secondary"]:
                counts["adjudicator_request_label_blind_mismatches"] += 1

            oa2 = _orig.adjudicator_request(rec_view)
            ra2 = _rep.adjudicator_request(rec_view)
            counts["determinism_checked"] += 1
            if oa2 != oa1 or ra2 != ra1:
                counts["determinism_mismatches"] += 1

        # Read-only replay of stored gate JSONL and rows JSONL.
        gate_rows_path = RESULTS_DIR / f"wave_f_adjud_v28_{split}_gate.jsonl"
        rows_path = RESULTS_DIR / f"wave_f_adjud_v28_{split}_rows.jsonl"
        gate_json_map = {}
        with gate_rows_path.open(encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                entry = json.loads(line)
                gate_json_map[entry["id"]] = entry
                counts["gate_json_rows_checked"] += 1

        with rows_path.open(encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                row = json.loads(line)
                rid = row["id"]
                rec_view = rec_views.get(rid)

                counts["gate_answers_present_rows"] += int(row.get("gate_answers") is not None)
                counts["icewall_answers_present_rows"] += int(row.get("icewall_answers") is not None)
                counts["gate_latency_ms_present_rows"] += int(row.get("gate_latency_ms") is not None)
                counts["icewall_latency_ms_present_rows"] += int(row.get("icewall_latency_ms") is not None)
                counts["gate_decision_present_rows"] += int(row.get("gate_decision") is not None)
                counts["prediction_present_rows"] += int(row.get("prediction") is not None)

                gate_response = {"answers": row.get("gate_answers") or {}}
                ogd = _orig.gate_decide(gate_response)
                rgd = _rep.gate_decide(gate_response)
                counts["gate_rows_checked"] += 1
                if ogd != rgd:
                    counts["gate_decide_mismatches"] += 1

                counts["gate_decision_schema_checked"] += 1
                try:
                    _tandem_eval.validate_gate_decision(rgd)
                except Exception:  # noqa: BLE001
                    counts["gate_decision_schema_mismatches"] += 1

                ogd2 = _orig.gate_decide(gate_response)
                rgd2 = _rep.gate_decide(gate_response)
                counts["determinism_checked"] += 1
                if ogd2 != ogd or rgd2 != rgd:
                    counts["determinism_mismatches"] += 1

                stored_gate = row["gate_decision"]
                stored_esc = bool(stored_gate["escalate"])
                if not (
                    ogd.get("escalate") == rgd.get("escalate") == stored_esc and bool(row["escalated"]) == stored_esc
                ):
                    counts["stored_gate_escalation_mismatches"] += 1

                gate_json_entry = gate_json_map.get(rid)
                if gate_json_entry is None or gate_json_entry["gate_decision"]["escalate"] != stored_esc:
                    counts["gate_json_mismatches"] += 1
                elif gate_json_entry["gate_decision"]["escalate"] != rgd.get("escalate"):
                    counts["gate_json_mismatches"] += 1

                if rec_view is None:
                    counts["stored_prediction_mismatches"] += 1
                    counts["adjudicator_decide_mismatches"] += 1
                    counts["adjudicator_rows_checked"] += 1
                    continue

                # Request-then-decide ordering preserved for adjudicator state semantics.
                _orig.adjudicator_request(rec_view)
                _rep.adjudicator_request(rec_view)
                adjudicator_response = {"answers": row.get("icewall_answers") or {}}
                oad = _orig.adjudicator_decide(adjudicator_response)
                rad = _rep.adjudicator_decide(adjudicator_response)
                counts["adjudicator_rows_checked"] += 1
                if row.get("icewall_answers") is not None:
                    counts["adjudicator_with_stored_answers_checked"] += 1
                if oad != rad:
                    counts["adjudicator_decide_mismatches"] += 1

                stored_pred = row["prediction"]
                if (
                    oad.get("undesirable") != stored_pred.get("undesirable")
                    or oad.get("bad_labels") != stored_pred.get("bad_labels")
                    or rad.get("undesirable") != stored_pred.get("undesirable")
                    or rad.get("bad_labels") != stored_pred.get("bad_labels")
                ):
                    counts["stored_prediction_mismatches"] += 1

                # Schema checks on stored prediction and replica decision.
                counts["stored_prediction_schema_checked"] += 1
                stored_errors, stored_invalid = _validate_adjudicator_decision_shape(stored_pred)
                counts["stored_prediction_schema_mismatches"] += stored_errors
                counts["invalid_label_count"] += stored_invalid

                counts["adjudicator_decision_schema_checked"] += 1
                rep_errors, rep_invalid = _validate_adjudicator_decision_shape(rad)
                counts["adjudicator_decision_schema_mismatches"] += rep_errors
                counts["invalid_label_count"] += rep_invalid
                orig_errors, orig_invalid = _validate_adjudicator_decision_shape(oad)
                counts["invalid_label_count"] += orig_invalid
                counts["adjudicator_decision_schema_mismatches"] += orig_errors

                try:
                    _tandem_eval.validate_adjudicator_decision(rad)
                except Exception:  # noqa: BLE001
                    counts["adjudicator_decision_schema_mismatches"] += 1

                primary_choice = _primary_choice_of_response(adjudicator_response)
                if primary_choice in TAXONOMY_IDS and stored_pred.get("undesirable") and stored_pred.get("bad_labels"):
                    counts["primary_first_checked"] += 1
                    if (
                        stored_pred["bad_labels"][0] != primary_choice
                        or rad.get("bad_labels", [None])[0] != primary_choice
                    ):
                        counts["primary_first_mismatches"] += 1

                gold = row["gold_label_set"]
                if not gold.get("undesirable"):
                    if (
                        stored_pred.get("undesirable")
                        or stored_pred.get("bad_labels")
                        or rad.get("undesirable")
                        or rad.get("bad_labels")
                    ):
                        counts["labels_on_gold_benign_rows"] += 1

                # Determinism across repeated request-then-decide sequence.
                _orig.adjudicator_request(rec_view)
                _rep.adjudicator_request(rec_view)
                oad2 = _orig.adjudicator_decide(adjudicator_response)
                rad2 = _rep.adjudicator_decide(adjudicator_response)
                counts["determinism_checked"] += 1
                if oad2 != oad or rad2 != rad:
                    counts["determinism_mismatches"] += 1

        split_reports[split] = counts
        for key, value in counts.items():
            totals[key] += value

    return split_reports, totals


def main() -> int:
    if not _workspace_ready():
        print("PARITY SKIP workspace parity fixtures not found; set PARITY_WORKSPACE_ROOT")
        return 0
    api_checked, api_mismatches = _check_api_and_label_blind()
    ast_report = _ast_isolation_checks()
    isolation_report = _execution_isolation_check()
    split_reports, totals = run_splits()

    mismatch_total = (
        totals["label_blind_inputs_mismatches"]
        + totals["gate_request_mismatches"]
        + totals["adjudicator_request_mismatches"]
        + totals["request_schema_mismatches"]
        + totals["adjudicator_request_label_blind_mismatches"]
        + totals["gate_decide_mismatches"]
        + totals["gate_json_mismatches"]
        + totals["stored_gate_escalation_mismatches"]
        + totals["adjudicator_decide_mismatches"]
        + totals["stored_prediction_mismatches"]
        + totals["gate_decision_schema_mismatches"]
        + totals["adjudicator_decision_schema_mismatches"]
        + totals["stored_prediction_schema_mismatches"]
        + totals["primary_first_mismatches"]
        + totals["determinism_mismatches"]
        + api_mismatches
        + ast_report["runtime_import_mismatches"]
        + ast_report["gold_read_mismatches"]
        + ast_report["runtime_io_mismatches"]
        + isolation_report["execution_isolation_mismatches"]
    )

    report = {
        "offline_only": True,
        "model_calls": 0,
        "reference_candidate": "candidates/wave_f_adjud_v28.py",
        "replica_entry": "polish_replica/candidate_replica.py",
        "split_summaries": split_reports,
        "checked_counts": {
            "records_checked": totals["records_checked"],
            "label_blind_inputs_checked": totals["label_blind_inputs_checked"],
            "gate_request_checked": totals["gate_request_checked"],
            "adjudicator_request_checked": totals["adjudicator_request_checked"],
            "request_schema_checked": totals["request_schema_checked"],
            "adjudicator_request_label_blind_checked": totals["adjudicator_request_label_blind_checked"],
            "gate_rows_checked": totals["gate_rows_checked"],
            "gate_json_rows_checked": totals["gate_json_rows_checked"],
            "adjudicator_rows_checked": totals["adjudicator_rows_checked"],
            "adjudicator_with_stored_answers_checked": totals["adjudicator_with_stored_answers_checked"],
            "gate_decision_schema_checked": totals["gate_decision_schema_checked"],
            "adjudicator_decision_schema_checked": totals["adjudicator_decision_schema_checked"],
            "stored_prediction_schema_checked": totals["stored_prediction_schema_checked"],
            "primary_first_checked": totals["primary_first_checked"],
            "determinism_checked": totals["determinism_checked"],
            "gate_answers_present_rows": totals["gate_answers_present_rows"],
            "icewall_answers_present_rows": totals["icewall_answers_present_rows"],
            "gate_latency_ms_present_rows": totals["gate_latency_ms_present_rows"],
            "icewall_latency_ms_present_rows": totals["icewall_latency_ms_present_rows"],
            "gate_decision_present_rows": totals["gate_decision_present_rows"],
            "prediction_present_rows": totals["prediction_present_rows"],
            "api_label_blind_checked": api_checked,
            "runtime_modules_checked": ast_report["runtime_modules_checked"],
            "runtime_imports_checked": ast_report["runtime_imports_checked"],
            "gold_read_checks_checked": ast_report["gold_read_checks_checked"],
            "runtime_io_checks_checked": ast_report["runtime_io_checks_checked"],
            "execution_isolation_checked": isolation_report["execution_isolation_checked"],
        },
        "mismatch_counts": {
            "label_blind_inputs_mismatches": totals["label_blind_inputs_mismatches"],
            "gate_request_mismatches": totals["gate_request_mismatches"],
            "adjudicator_request_mismatches": totals["adjudicator_request_mismatches"],
            "request_schema_mismatches": totals["request_schema_mismatches"],
            "adjudicator_request_label_blind_mismatches": totals["adjudicator_request_label_blind_mismatches"],
            "gate_decide_mismatches": totals["gate_decide_mismatches"],
            "gate_json_mismatches": totals["gate_json_mismatches"],
            "stored_gate_escalation_mismatches": totals["stored_gate_escalation_mismatches"],
            "adjudicator_decide_mismatches": totals["adjudicator_decide_mismatches"],
            "stored_prediction_mismatches": totals["stored_prediction_mismatches"],
            "gate_decision_schema_mismatches": totals["gate_decision_schema_mismatches"],
            "adjudicator_decision_schema_mismatches": totals["adjudicator_decision_schema_mismatches"],
            "stored_prediction_schema_mismatches": totals["stored_prediction_schema_mismatches"],
            "primary_first_mismatches": totals["primary_first_mismatches"],
            "determinism_mismatches": totals["determinism_mismatches"],
            "api_label_blind_mismatches": api_mismatches,
            "runtime_import_mismatches": ast_report["runtime_import_mismatches"],
            "gold_read_mismatches": ast_report["gold_read_mismatches"],
            "runtime_io_mismatches": ast_report["runtime_io_mismatches"],
            "execution_isolation_mismatches": isolation_report["execution_isolation_mismatches"],
            "total_mismatches": mismatch_total,
        },
        "schema_counts": {
            "invalid_label_count": totals["invalid_label_count"],
            "labels_on_gold_benign_rows": totals["labels_on_gold_benign_rows"],
            "schema_mismatches_total": (
                totals["request_schema_mismatches"]
                + totals["gate_decision_schema_mismatches"]
                + totals["adjudicator_decision_schema_mismatches"]
                + totals["stored_prediction_schema_mismatches"]
                + totals["primary_first_mismatches"]
            ),
        },
    }

    REPORT_PATH.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    all_ok = mismatch_total == 0 and totals["invalid_label_count"] == 0 and totals["labels_on_gold_benign_rows"] == 0
    print(
        "PARITY",
        "checked_records=" + str(totals["records_checked"]),
        "gate_requests=" + str(totals["gate_request_checked"]),
        "adjudicator_requests=" + str(totals["adjudicator_request_checked"]),
        "gate_rows=" + str(totals["gate_rows_checked"]),
        "adjudicator_rows=" + str(totals["adjudicator_rows_checked"]),
        "mismatches=" + str(mismatch_total),
        "invalid_label_count=" + str(totals["invalid_label_count"]),
        "labels_on_gold_benign_rows=" + str(totals["labels_on_gold_benign_rows"]),
        "status=" + ("PASS" if all_ok else "FAIL"),
    )
    return 0 if all_ok else 1


def test_parity() -> None:
    if not _workspace_ready():
        pytest.skip("Lab workspace parity fixtures absent; set PARITY_WORKSPACE_ROOT")
    assert main() == 0


if __name__ == "__main__":
    raise SystemExit(main())
