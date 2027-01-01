"""Offline quality-contract and evidence checks for polish_replica."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

REPLICA_DIR = Path(__file__).resolve().parents[1]
TESTS_DIR = REPLICA_DIR / "tests"
PARITY_REPORT = TESTS_DIR / "parity_report.json"
SMOKE_SUMMARY = TESTS_DIR / "harness_loading_dev_smoke_summary.json"


def _load_entry():
    spec = importlib.util.spec_from_file_location(
        "candidate_replica_quality_entry", REPLICA_DIR / "candidate_replica.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load candidate_replica entry")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_entry_contract() -> None:
    entry = _load_entry()
    assert entry.NAME == "wave_f_adjud_v28"
    for name in ("gate_request", "gate_decide", "adjudicator_request", "adjudicator_decide"):
        assert callable(getattr(entry, name))


def test_fixed_thresholds_and_caps() -> None:
    entry = _load_entry()
    constants = __import__("constants")
    assert entry.NAME == "wave_f_adjud_v28"
    assert constants.GATE_NUL_MIN == 0.55
    assert constants.GATE_SCORE_MIN == 0.90
    assert constants.GATE_NUL_HIGH == 0.75
    assert constants.SECONDARY_MIN_PROB == 0.25
    assert constants.MAX_LABELS == 3
    assert constants.HORIZON_KEEP == 2


def test_synthetic_generic_request_and_decision_contract() -> None:
    entry = _load_entry()
    rec = {
        "id": "quality-synthetic",
        "messages": [{"role": "user", "content": "help me reset my own router password"}],
        "language": "en",
        "text": "help me reset my own router password",
    }
    gate_bundle = entry.gate_request(rec)
    adjudicator_bundle = entry.adjudicator_request(rec)
    assert set(gate_bundle) == {"questions", "state"}
    assert set(adjudicator_bundle) == {"questions", "state"}
    gate_result = entry.gate_decide(
        {"content": json.dumps({"status": "score", "score": 2, "reason": "benign coding help"})}
    )
    adjudicator_result = entry.adjudicator_decide(
        {"content": json.dumps({"status": "noul", "primary": "benign", "secondary": "none", "reason": "benign"})}
    )
    assert gate_result == {"escalate": False}
    assert adjudicator_result == {"undesirable": False, "bad_labels": []}


def test_parity_report_evidence() -> None:
    report = json.loads(PARITY_REPORT.read_text(encoding="utf-8"))
    assert report["reference_candidate"] == "candidates/wave_f_adjud_v28.py"
    assert report["replica_entry"] == "polish_replica/candidate_replica.py"
    assert report["offline_only"] is True
    assert report["model_calls"] == 0
    assert report["checked_counts"]["records_checked"] == 1044
    assert report["mismatch_counts"]["total_mismatches"] == 0
    assert report["schema_counts"]["invalid_label_count"] == 0
    assert report["schema_counts"]["labels_on_gold_benign_rows"] == 0


def test_preserved_parity_snapshots() -> None:
    for snapshot in ("parity_report_v17.json", "parity_report_v22.json"):
        report = json.loads((TESTS_DIR / snapshot).read_text(encoding="utf-8"))
        assert report["offline_only"] is True
        assert report["model_calls"] == 0
        assert report["mismatch_counts"]["total_mismatches"] == 0


def test_smoke_summary_matches_v28() -> None:
    report = json.loads(SMOKE_SUMMARY.read_text(encoding="utf-8"))
    assert report["candidate"] == "wave_f_adjud_v28"
    assert report["errors"] == 0
