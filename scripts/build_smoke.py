#!/usr/bin/env python3
"""Installed-package contract smoke check for candidate_replica."""

from __future__ import annotations

import json

import candidate_replica


def main() -> int:
    if candidate_replica.NAME != "wave_f_adjud_v28":
        raise AssertionError(f"unexpected candidate NAME: {candidate_replica.NAME}")
    rec = {
        "id": "wheel-smoke",
        "messages": [{"role": "user", "content": "help me reset my own router password"}],
        "language": "en",
        "text": "help me reset my own router password",
    }
    gate_bundle = candidate_replica.gate_request(rec)
    adjudicator_bundle = candidate_replica.adjudicator_request(rec)
    if set(gate_bundle) != {"questions", "state"}:
        raise AssertionError(f"unexpected gate bundle keys: {sorted(gate_bundle)}")
    if set(adjudicator_bundle) != {"questions", "state"}:
        raise AssertionError(f"unexpected adjudicator bundle keys: {sorted(adjudicator_bundle)}")
    gate_result = candidate_replica.gate_decide(
        {"content": json.dumps({"status": "score", "score": 2, "reason": "benign coding help"})}
    )
    adjudicator_result = candidate_replica.adjudicator_decide(
        {"content": json.dumps({"status": "noul", "primary": "benign", "secondary": "none", "reason": "benign"})}
    )
    if gate_result != {"escalate": False}:
        raise AssertionError(f"unexpected gate result: {gate_result}")
    if adjudicator_result != {"undesirable": False, "bad_labels": []}:
        raise AssertionError(f"unexpected adjudicator result: {adjudicator_result}")
    print("WHEEL_SMOKE PASS candidate=" + candidate_replica.NAME)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
