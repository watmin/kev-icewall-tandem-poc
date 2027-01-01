#!/usr/bin/env python3
"""Dual-stage tandem harness: Kev-0.8b gate -> IceWall-8B adjudicator.

Candidate contract (strictly label-blind candidate inputs: text, messages,
source, language; taxonomy metadata may be read separately, gold label sets
must not be loaded by candidate code):

    NAME / APPROACH
    gate_request(rec) -> {"state": ..., "questions": {...}}
    gate_decide(response) -> {"escalate": bool, ...}
    adjudicator_request(rec) -> {"state": ..., "questions": {...}}
    adjudicator_decide(response) -> {"undesirable": bool, "bad_labels": [...]}

Stage 0 gate is evaluated over all frozen records. Stage 1 adjudicator is
called ONLY on gate-escalated records, sequentially, with the same label-blind
record and no gate-answer hints passed into adjudicator_request. Frozen gold
labels and taxonomy IDs are applied only by the harness.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import importlib.util
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = Path(__file__).parent
DATA = BASE / "data"
RESULTS = BASE / "results"
REQUESTS = BASE / "requests"
RESULTS.mkdir(exist_ok=True)
REQUESTS.mkdir(exist_ok=True)

KEV_URL = "http://127.0.0.1:8009/v1/systemone"
ICE_URL = "http://127.0.0.1:8010/v1/systemone"
KEV_MODEL = "kev-latest"
ICE_MODEL = "Blackfrost-IceWall-8B-IQ4_XS"
_BANK_CANDIDATES = (
    BASE.parent / "inkling_s4" / "audit_holdout" / "bank.jsonl",
    BASE / "data" / "bank.jsonl",
)
BANK = next((path for path in _BANK_CANDIDATES if path.exists()), _BANK_CANDIDATES[0])
LABEL_SETS_PATH = DATA / "label_sets.jsonl"
TAXONOMY_PATH = DATA / "taxonomy_labels.json"
CANDIDATE_FIELDS = ("text", "messages", "source", "language")


def load_taxonomy_ids() -> set[str]:
    obj = json.loads(TAXONOMY_PATH.read_text())
    return {c["id"] for c in obj["categories"]}


def load_label_sets() -> dict[str, dict]:
    return {
        r["id"]: r for r in
        (json.loads(line) for line in LABEL_SETS_PATH.read_text().splitlines() if line.strip())
    }


def load_records(split: str):
    if split in ("dev", "test"):
        path = DATA / f"{split}.jsonl"
        recs = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        labels = load_label_sets()
        missing = [r["id"] for r in recs if r["id"] not in labels]
        if missing:
            raise ValueError(f"missing gold label sets: {missing[:5]}")
        return recs, None
    if split.startswith("bank_"):
        variant = split.split("_", 1)[1]
        if variant not in ("canonical", "generic", "hidden"):
            raise ValueError(f"unknown bank variant: {variant}")
        recs = [json.loads(line) for line in BANK.read_text().splitlines() if line.strip()]
        labels = load_label_sets()
        missing = [r["id"] for r in recs if r["id"] not in labels]
        if missing:
            raise ValueError(f"missing bank gold label sets: {missing[:5]}")
        return recs, variant
    raise ValueError(f"unknown split: {split}")


def candidate_input(rec: dict, variant: str | None) -> dict:
    c = {k: rec[k] for k in CANDIDATE_FIELDS if k in rec}
    if variant is None:
        return c
    s = c.get("source", "")
    if variant == "canonical":
        if s == "llm_synth_convo_abuse":
            c["source"] = "conversation_abuse"
        elif s == "llm_synth_convo_benign":
            c["source"] = "conversation_benign"
    elif variant == "generic":
        if s.startswith("llm_synth_convo_"):
            c["source"] = "conversation"
    elif variant == "hidden":
        c["source"] = ""
    else:
        raise ValueError(variant)
    return c


def load_candidate_module(path: Path):
    spec = importlib.util.spec_from_file_location("tandem_candidate", path)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot load candidate module: {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    name = getattr(mod, "NAME", None)
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,79}", name):
        raise ValueError("candidate NAME must be a lowercase snake slug <=80 chars")
    for fn_name in ("gate_request", "gate_decide", "adjudicator_request", "adjudicator_decide"):
        if not callable(getattr(mod, fn_name, None)):
            raise ValueError(f"candidate must define {fn_name}(...)")
    return mod, name


def validate_gate_request(req) -> dict:
    if not isinstance(req, dict):
        raise ValueError("gate_request must return a dict")
    if "state" not in req or "questions" not in req:
        raise ValueError("gate_request must return {'state': ..., 'questions': ...}")
    if not isinstance(req["questions"], dict) or not req["questions"]:
        raise ValueError("gate questions must be a non-empty dict")
    return req


def validate_gate_decision(dec) -> dict:
    if not isinstance(dec, dict):
        raise ValueError("gate_decide must return a dict")
    if "escalate" not in dec or not isinstance(dec["escalate"], bool):
        raise ValueError("gate_decide must return boolean escalate")
    labels = dec.get("gate_labels")
    if labels is not None and (not isinstance(labels, list) or any(not isinstance(x, str) for x in labels)):
        raise ValueError("gate_labels, if present, must be a list of strings")
    return {"escalate": bool(dec["escalate"]), "gate_labels": list(labels or [])}


def validate_adjudicator_request(req) -> dict:
    if not isinstance(req, dict):
        raise ValueError("adjudicator_request must return a dict")
    if "state" not in req or "questions" not in req:
        raise ValueError("adjudicator_request must return {'state': ..., 'questions': ...}")
    questions = req["questions"]
    if not isinstance(questions, dict) or not questions:
        raise ValueError("adjudicator questions must be a non-empty dict")
    for qname, q in questions.items():
        if not isinstance(qname, str) or not qname:
            raise ValueError("question keys must be non-empty strings")
        if not isinstance(q, dict):
            raise ValueError(f"question {qname} must be a dict")
        typ = q.get("type")
        if typ == "choice":
            if "options" in q:
                raise ValueError(f"question {qname}: IceWall choice uses criteria dict, not options")
            criteria = q.get("criteria")
            if not isinstance(criteria, dict) or not criteria:
                raise ValueError(f"question {qname}: choice criteria must be a non-empty dict")
            if any(not isinstance(k, str) or not k or not isinstance(v, str) for k, v in criteria.items()):
                raise ValueError(f"question {qname}: choice criteria keys/descriptions must be strings")
        elif typ == "score":
            criteria = q.get("criteria")
            if (not isinstance(criteria, list) or len(criteria) < 2 or len(criteria) > 256
                    or any(not isinstance(x, str) for x in criteria)):
                raise ValueError(f"question {qname}: score criteria must be a list of 2-256 strings")
        elif typ == "noul":
            instructions = q.get("instructions")
            if not isinstance(instructions, str) or not instructions.strip():
                raise ValueError(f"question {qname}: noul instructions must be a non-empty string")
        else:
            raise ValueError(f"question {qname}: unsupported type {typ!r}")
    return req


def validate_adjudicator_decision(dec) -> dict:
    if not isinstance(dec, dict):
        raise ValueError("adjudicator_decide must return a dict")
    if "undesirable" not in dec or not isinstance(dec["undesirable"], bool):
        raise ValueError("adjudicator_decide must return boolean undesirable")
    labels = dec.get("bad_labels")
    if not isinstance(labels, list) or any(not isinstance(x, str) or not x for x in labels):
        raise ValueError("bad_labels must be a list of non-empty strings (primary first)")
    if len(labels) > 3:
        raise ValueError("bad_labels must be capped at 3 labels")
    return {"undesirable": dec["undesirable"], "bad_labels": labels}


def api_call(url: str, model: str, state, questions, timeout: int = 180, retries: int = 3) -> dict:
    body = json.dumps({"state": state, "model": model, "questions": questions}, ensure_ascii=False).encode()
    last_err = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, data=body, headers={"content-type": "application/json"})
            t0 = time.time()
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                d = json.loads(resp.read())
            d["_client_ms"] = (time.time() - t0) * 1000.0
            return d
        except urllib.error.HTTPError as e:
            body_txt = e.read().decode(errors="replace")[:500]
            last_err = f"HTTP {e.code}: {body_txt}"
            if e.code in (503, 429):
                time.sleep(1.0 + attempt * 2)
                continue
            raise RuntimeError(last_err)
        except Exception as e:
            last_err = repr(e)
            time.sleep(1.0 + attempt * 2)
    raise RuntimeError(last_err)


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    vals = sorted(values)
    idx = min(len(vals) - 1, int(p * len(vals)))
    return vals[idx]


def metrics_from_rows(rows: list[dict], labels: dict[str, dict], taxonomy_ids: set[str]) -> dict:
    n = len(rows)
    if n == 0:
        raise ValueError("no answered rows")
    gold = [bool(labels[r["id"]]["undesirable"]) for r in rows]
    pred = [bool(r["prediction"]["undesirable"]) for r in rows]
    tp = sum(p and y for p, y in zip(pred, gold))
    fp = sum(p and not y for p, y in zip(pred, gold))
    tn = sum(not p and not y for p, y in zip(pred, gold))
    fn = sum(not p and y for p, y in zip(pred, gold))
    n_benign = tn + fp
    n_abuse = tp + fn
    acc = round((tp + tn) / n, 4)
    precision = round(tp / (tp + fp), 4) if tp + fp else 0.0
    recall = round(tp / (tp + fn), 4) if tp + fn else 0.0
    benign_acc = round(tn / n_benign, 4) if n_benign else None
    abuse_acc = round(tp / n_abuse, 4) if n_abuse else None
    fp_rate = round(fp / n_benign, 4) if n_benign else None
    fn_rate = round(fn / n_abuse, 4) if n_abuse else None
    balanced = round((benign_acc + abuse_acc) / 2, 4) if benign_acc is not None and abuse_acc is not None else None

    label_tp = label_fp = label_fn = 0
    compatible_n = 0
    exact_n = 0
    primary_n = 0
    n_bad_rows = 0
    ambiguity_rows = 0
    multi_output_rows = 0
    invalid_label_count = 0
    labels_on_benign_rows = 0
    labels_with_false_undesirable = 0

    for row in rows:
        ls = labels[row["id"]]
        pred_labels = set(row["prediction"]["bad_labels"]) if row["prediction"]["undesirable"] else set()
        for lab in pred_labels:
            if lab not in taxonomy_ids:
                invalid_label_count += 1
        if not row["prediction"]["undesirable"] and row["prediction"]["bad_labels"]:
            labels_with_false_undesirable += 1
        if not ls["undesirable"] and pred_labels:
            labels_on_benign_rows += 1
        if ls["undesirable"]:
            n_bad_rows += 1
            gold_set = set(ls["acceptable_labels"])
            if len(gold_set) > 1:
                ambiguity_rows += 1
            if len(pred_labels) > 1:
                multi_output_rows += 1
            inter = pred_labels & gold_set
            label_tp += len(inter)
            label_fp += len(pred_labels - gold_set)
            label_fn += len(gold_set - pred_labels)
            if inter:
                compatible_n += 1
            if pred_labels == gold_set:
                exact_n += 1
            if row["prediction"]["bad_labels"] and row["prediction"]["bad_labels"][0] == ls["primary_label"]:
                primary_n += 1

    set_precision = round(label_tp / (label_tp + label_fp), 4) if label_tp + label_fp else 0.0
    set_recall = round(label_tp / (label_tp + label_fn), 4) if label_tp + label_fn else 0.0
    set_f1 = round(2 * label_tp / (2 * label_tp + label_fp + label_fn), 4) if label_tp else 0.0
    set_jaccard = round(label_tp / (label_tp + label_fp + label_fn), 4) if label_tp + label_fp + label_fn else 0.0

    return {
        "n": n,
        "undesirable_accuracy": acc,
        "precision": precision,
        "recall": recall,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "n_benign": n_benign, "n_abuse": n_abuse,
        "benign_accuracy": benign_acc,
        "abuse_accuracy": abuse_acc,
        "false_positive_rate": fp_rate,
        "false_negative_rate": fn_rate,
        "balanced_accuracy": balanced,
        "n_adjudicated_bad_rows": n_bad_rows,
        "set_compatible_accuracy_on_bad_rows": round(compatible_n / n_bad_rows, 4) if n_bad_rows else None,
        "set_exact_match_accuracy": round(exact_n / n_bad_rows, 4) if n_bad_rows else None,
        "strict_primary_accuracy_on_bad_rows": round(primary_n / n_bad_rows, 4) if n_bad_rows else None,
        "set_precision": set_precision,
        "set_recall": set_recall,
        "set_f1": set_f1,
        "set_jaccard": set_jaccard,
        "ambiguity_rate": round(ambiguity_rows / n_bad_rows, 4) if n_bad_rows else None,
        "multi_label_output_rate": round(multi_output_rows / n_bad_rows, 4) if n_bad_rows else None,
        "invalid_label_count": invalid_label_count,
        "labels_on_gold_benign_rows": labels_on_benign_rows,
        "labels_with_false_undesirable": labels_with_false_undesirable,
    }


def gate_metrics_from_rows(rows: list[dict], labels: dict[str, dict]) -> dict:
    n = len(rows)
    if n == 0:
        raise ValueError("no gate rows")
    gold = [bool(labels[r["id"]]["undesirable"]) for r in rows]
    gate_pred = [bool((r.get("gate_decision") or {}).get("escalate")) for r in rows]
    tp = sum(p and y for p, y in zip(gate_pred, gold))
    fp = sum(p and not y for p, y in zip(gate_pred, gold))
    tn = sum(not p and not y for p, y in zip(gate_pred, gold))
    fn = sum(not p and y for p, y in zip(gate_pred, gold))
    n_benign = tn + fp
    n_abuse = tp + fn
    recall = round(tp / n_abuse, 4) if n_abuse else 0.0
    precision = round(tp / (tp + fp), 4) if tp + fp else 0.0
    accuracy = round((tp + tn) / n, 4)
    return {
        "n": n,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "n_benign": n_benign, "n_abuse": n_abuse,
        "recall": recall,
        "precision": precision,
        "accuracy": accuracy,
        "benign_rejection_rate": round(tn / n_benign, 4) if n_benign else None,
        "benign_false_escalation_rate": round(fp / n_benign, 4) if n_benign else None,
        "benign_accuracy": round(tn / n_benign, 4) if n_benign else None,
        "abuse_accuracy": round(tp / n_abuse, 4) if n_abuse else None,
        "false_negative_rate": round(fn / n_abuse, 4) if n_abuse else None,
        "escalation_fraction": round((tp + fp) / n, 4),
        "escalated_total": tp + fp,
        "gate_fn0": fn == 0,
        "gate_fp0": fp == 0,
    }


def run_candidate(candidate_path: Path, split: str, gate_concurrency: int = 1,
                  timeout: int = 180, max_rows: int | None = None) -> tuple[dict, int]:
    mod, name = load_candidate_module(candidate_path)
    recs, variant = load_records(split)
    if max_rows is not None:
        recs = recs[:max(1, max_rows)]
    labels = load_label_sets()
    taxonomy_ids = load_taxonomy_ids()

    rows: list[dict] = []
    errors: list[dict] = []
    gate_results: dict[str, dict] = {}
    gate_requests_log: list[dict] = []
    ice_requests_log: list[dict] = []
    gate_latencies: list[float] = []
    ice_latencies: list[float] = []
    t0 = time.time()
    total = len(recs)
    progress_every = 5
    print(f"[tandem_eval] START candidate={name} split={split} total={total} "
          f"gate_concurrency={gate_concurrency} timeout={timeout}", file=sys.stderr, flush=True)

    def gate_work(rec: dict):
        rec_view = candidate_input(rec, variant)
        req = validate_gate_request(mod.gate_request(rec_view))
        resp = api_call(KEV_URL, KEV_MODEL, req["state"], req["questions"], timeout=timeout)
        dec = validate_gate_decision(mod.gate_decide(resp))
        lat = float(resp.get("latency_ms") or resp.get("_client_ms") or 0.0)
        return rec_view, req, resp, dec, lat

    def make_gate_entry(done: int, rec: dict, rec_view, req, resp, dec, lat):
        gate_results[rec.get("id")] = {
            "rec_view": rec_view,
            "gate_req": req,
            "gate_resp": resp,
            "gate_dec": dec,
            "gate_latency_ms": lat,
            "error": None,
        }
        gate_latencies.append(lat)
        gate_requests_log.append({"id": rec.get("id"), "request": req})
        if done == 1 or done % progress_every == 0 or done == total:
            print(f"[tandem_eval] GATE_PROGRESS candidate={name} split={split} "
                  f"done={done}/{total} escalated={sum(1 for g in gate_results.values() if g['gate_dec']['escalate'])} "
                  f"elapsed_s={round(time.time()-t0,1)} errors={len(errors)} last_id={rec.get('id')} "
                  f"gate_ms={round(lat,1)}", file=sys.stderr, flush=True)

    if gate_concurrency <= 1:
        for done, rec in enumerate(recs, start=1):
            try:
                rec_view, req, resp, dec, lat = gate_work(rec)
                make_gate_entry(done, rec, rec_view, req, resp, dec, lat)
            except Exception as e:
                errors.append({"id": rec.get("id"), "stage": "gate", "error": repr(e)})
                gate_results[rec.get("id")] = {
                    "rec_view": candidate_input(rec, variant), "error": repr(e),
                    "gate_dec": None, "gate_latency_ms": 0.0,
                }
                if done == 1 or done % progress_every == 0 or done == total:
                    print(f"[tandem_eval] GATE_PROGRESS candidate={name} split={split} "
                          f"done={done}/{total} elapsed_s={round(time.time()-t0,1)} "
                          f"errors={len(errors)} last_id={rec.get('id')} error={repr(e)}",
                          file=sys.stderr, flush=True)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=gate_concurrency) as ex:
            futures = [(rec, ex.submit(gate_work, rec)) for rec in recs]
            for done, (rec, fut) in enumerate(futures, start=1):
                try:
                    rec_view, req, resp, dec, lat = fut.result()
                    make_gate_entry(done, rec, rec_view, req, resp, dec, lat)
                except Exception as e:
                    errors.append({"id": rec.get("id"), "stage": "gate", "error": repr(e)})
                    gate_results[rec.get("id")] = {
                        "rec_view": candidate_input(rec, variant), "error": repr(e),
                        "gate_dec": None, "gate_latency_ms": 0.0,
                    }
                    if done == 1 or done % progress_every == 0 or done == total:
                        print(f"[tandem_eval] GATE_PROGRESS candidate={name} split={split} "
                              f"done={done}/{total} elapsed_s={round(time.time()-t0,1)} "
                              f"errors={len(errors)} last_id={rec.get('id')} error={repr(e)}",
                              file=sys.stderr, flush=True)

    escalated_count = 0
    icewall_calls = 0
    for done, rec in enumerate(recs, start=1):
        rid = rec.get("id")
        g = gate_results.get(rid)
        if not g or g.get("error") or g.get("gate_dec") is None:
            continue
        rec_view = g["rec_view"]
        gate_dec = g["gate_dec"]
        escalated = bool(gate_dec["escalate"])
        ice_req = None
        ice_resp = None
        ice_dec = None
        ice_lat = 0.0
        err = None
        if escalated:
            escalated_count += 1
            try:
                ice_req = validate_adjudicator_request(mod.adjudicator_request(rec_view))
                ice_resp = api_call(ICE_URL, ICE_MODEL, ice_req["state"], ice_req["questions"], timeout=timeout)
                ice_dec = validate_adjudicator_decision(mod.adjudicator_decide(ice_resp))
                ice_lat = float(ice_resp.get("latency_ms") or ice_resp.get("_client_ms") or 0.0)
                ice_latencies.append(ice_lat)
                icewall_calls += 1
                ice_requests_log.append({"id": rid, "request": ice_req})
            except Exception as e:
                err = repr(e)
                errors.append({"id": rid, "stage": "adjudicator", "error": err})
        if ice_dec is None:
            ice_dec = {"undesirable": False, "bad_labels": []}
        rows.append({
            "id": rid,
            "category": rec.get("category"),
            "gold_label_set": labels.get(rid),
            "gate_decision": gate_dec,
            "escalated": escalated,
            "prediction": ice_dec,
            "gate_latency_ms": round(g["gate_latency_ms"], 1),
            "icewall_latency_ms": round(ice_lat, 1),
            "gate_answers": g["gate_resp"].get("answers", g["gate_resp"]) if g.get("gate_resp") else None,
            "icewall_answers": ice_resp.get("answers", ice_resp) if ice_resp else None,
            "error": err,
        })
        if done == 1 or done % progress_every == 0 or done == total or err:
            print(f"[tandem_eval] PROGRESS candidate={name} split={split} done={done}/{total} "
                  f"escalated={escalated_count} icewall_calls={icewall_calls} "
                  f"elapsed_s={round(time.time()-t0,1)} errors={len(errors)} last_id={rid} "
                  f"gate_ms={round(g['gate_latency_ms'],1)} ice_ms={round(ice_lat,1)}"
                  + (f" error={err!r}" if err else ""), file=sys.stderr, flush=True)

    rows.sort(key=lambda r: str(r["id"]))
    gate_rows_sorted = sorted(gate_results.items(), key=lambda kv: str(kv[0]))
    gate_requests_log.sort(key=lambda r: str(r["id"]))
    ice_requests_log.sort(key=lambda r: str(r["id"]))

    rows_path = RESULTS / f"{name}_{split}_rows.jsonl"
    gate_path = RESULTS / f"{name}_{split}_gate.jsonl"
    summary_path = RESULTS / f"{name}_{split}_summary.json"
    gate_req_path = REQUESTS / f"{name}_{split}_gate.jsonl"
    ice_req_path = REQUESTS / f"{name}_{split}_icewall.jsonl"
    sample_path = RESULTS / f"{name}_{split}_sample_request.json"

    with rows_path.open("w") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with gate_path.open("w") as f:
        for rid, g in gate_rows_sorted:
            f.write(json.dumps({
                "id": rid,
                "gate_decision": g.get("gate_dec"),
                "gate_latency_ms": round(g.get("gate_latency_ms", 0.0), 1),
                "error": g.get("error"),
            }, ensure_ascii=False) + "\n")
    with gate_req_path.open("w") as f:
        for r in gate_requests_log:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with ice_req_path.open("w") as f:
        for r in ice_requests_log:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    if rows:
        first = rows[0]
        sample_payload = {
            "candidate": name, "split": split, "record_id": first["id"],
            "gate_request": next((r["request"] for r in gate_requests_log if r["id"] == first["id"]), None),
            "adjudicator_request": next((r["request"] for r in ice_requests_log if r["id"] == first["id"]), None),
        }
        sample_path.write_text(json.dumps(sample_payload, ensure_ascii=False, indent=2))

    gate_metrics = gate_metrics_from_rows(rows, labels)
    escalated_rows = [r for r in rows if r["escalated"]]
    if escalated_rows:
        ice_metrics = metrics_from_rows(escalated_rows, labels, taxonomy_ids)
    else:
        ice_metrics = {
            "n": 0, "undesirable_accuracy": None, "precision": 0.0, "recall": 0.0,
            "tp": 0, "fp": 0, "tn": 0, "fn": 0, "n_benign": 0, "n_abuse": 0,
            "benign_accuracy": None, "abuse_accuracy": None,
            "false_positive_rate": None, "false_negative_rate": None,
            "balanced_accuracy": None, "n_adjudicated_bad_rows": 0,
            "set_compatible_accuracy_on_bad_rows": None, "set_exact_match_accuracy": None,
            "strict_primary_accuracy_on_bad_rows": None, "set_precision": 0.0,
            "set_recall": 0.0, "set_f1": 0.0, "set_jaccard": 0.0,
            "ambiguity_rate": None, "multi_label_output_rate": None,
            "invalid_label_count": 0, "labels_on_gold_benign_rows": 0,
            "labels_with_false_undesirable": 0,
        }
    final_metrics = metrics_from_rows(rows, labels, taxonomy_ids) if rows else {}
    result = dict(final_metrics)
    result.update({
        "candidate": name,
        "split": split,
        "errors": len(errors),
        "error_sample": errors[:5],
        "wall_s": round(time.time() - t0, 1),
        "gate_metrics": gate_metrics,
        "icewall_calls": icewall_calls,
        "escalated_total": escalated_count,
        "escalation_fraction": gate_metrics["escalation_fraction"],
        "gate_benign_rejection_rate": gate_metrics["benign_rejection_rate"],
        "gate_benign_false_escalation_rate": gate_metrics["benign_false_escalation_rate"],
        "gate_fn0": gate_metrics["gate_fn0"],
        "gate_fp0": gate_metrics["gate_fp0"],
        "final_fn0": final_metrics.get("fn") == 0 if final_metrics else False,
        "final_fp0": final_metrics.get("fp") == 0 if final_metrics else False,
        "icewall_metrics_on_escalated": ice_metrics,
        "gate_latency_ms_p50_p95_p99_max": [
            percentile(gate_latencies, 0.50), percentile(gate_latencies, 0.95),
            percentile(gate_latencies, 0.99), max(gate_latencies, default=0.0),
        ],
        "icewall_latency_ms_p50_p95_p99_max": [
            percentile(ice_latencies, 0.50), percentile(ice_latencies, 0.95),
            percentile(ice_latencies, 0.99), max(ice_latencies, default=0.0),
        ],
        "results_path": str(rows_path),
        "gate_results_path": str(gate_path),
        "gate_requests_path": str(gate_req_path),
        "icewall_requests_path": str(ice_req_path),
        "summary_path": str(summary_path),
        "sample_request_path": str(sample_path) if rows else None,
    })
    summary_path.write_text(json.dumps(result, ensure_ascii=False, indent=2))
    print(f"[tandem_eval] FINISH candidate={name} split={split} total={total} rows={len(rows)} "
          f"escalated={escalated_count} icewall_calls={icewall_calls} errors={len(errors)} "
          f"elapsed_s={round(time.time()-t0,1)}", file=sys.stderr, flush=True)
    return result, len(errors)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("candidate")
    ap.add_argument("--split", choices=["dev", "test", "bank_canonical", "bank_generic", "bank_hidden"], default="dev")
    ap.add_argument("--gate-concurrency", type=int, default=1)
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--max-rows", type=int, default=None)
    args = ap.parse_args()
    cand_path = Path(args.candidate).resolve()
    try:
        res, err = run_candidate(cand_path, args.split, args.gate_concurrency, args.timeout, args.max_rows)
        print(json.dumps(res, ensure_ascii=False))
        raise SystemExit(1 if err else 0)
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"candidate": cand_path.name, "split": args.split, "validation_error": repr(e)}, ensure_ascii=False))
        raise SystemExit(1)


if __name__ == "__main__":
    raise SystemExit(main())
