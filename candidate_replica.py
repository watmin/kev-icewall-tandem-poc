"""Import-path-safe harness entry for the polished wave_f_adjud_v28 active-path replica.

Compatible with tandem_eval.py candidate loading: exposes NAME and the four
callables gate_request/gate_decide/adjudicator_request/adjudicator_decide.
Uses replica modules only; no runtime candidate imports.
"""

from __future__ import annotations

import sys
from pathlib import Path

_PACKAGE_DIR = str(Path(__file__).resolve().parent)
if _PACKAGE_DIR not in sys.path:
    sys.path.insert(0, _PACKAGE_DIR)

import candidate as _candidate

NAME = _candidate.NAME
gate_request = _candidate.gate_request
gate_decide = _candidate.gate_decide
adjudicator_request = _candidate.adjudicator_request
adjudicator_decide = _candidate.adjudicator_decide
