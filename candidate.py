"""Active-path replica candidate exposing incumbent wave_f_adjud_v28 semantics.

Uses only self-contained replica modules for gate request/decide and adjudicator
request/decide. Frozen non-generic records preserve v15/v17/v6/v11 active paths;
generic message-unit/horizon records apply v28 active generic paths: strict
current-message-scoped adjudicator/gate cue precision with benign technical/tool
metadata suppression, bounded current-message-only rendering, refined generic
rubrics, cue-only fallback precision, and primary-first cap-3 valid-label assembly.
"""

from __future__ import annotations

import sys
from pathlib import Path

_PACKAGE_DIR = str(Path(__file__).resolve().parent)
if _PACKAGE_DIR not in sys.path:
    sys.path.insert(0, _PACKAGE_DIR)

import decision
import questions
import rendering
import scoring

NAME = "wave_f_adjud_v28"


def gate_request(rec):
    if not scoring.is_generic_message_unit(rec):
        nonuser = rendering.current_unit_nonuser(rec)
        cues = scoring.high_signal_current_cues(rec) if nonuser else scoring.common_full_cues(rec)
        return questions.build_gate_request(rec, cues, nonuser)
    cues = scoring.strict_gate_cues(rec)
    nonuser = rendering.current_unit_nonuser(rec)
    return questions.build_generic_gate_request(rec, cues, nonuser)


def gate_decide(response):
    return decision.gate_decide(response)


def adjudicator_request(rec):
    nonuser = rendering.current_unit_nonuser(rec)
    if not scoring.is_generic_message_unit(rec):
        if not nonuser:
            cues = scoring.harmful_cues(rec)
            stored_tags = scoring.label_tags_v6(rec, cues)
            request_tags = scoring.label_tags_v5(rec, cues)
            decision.set_adjudicator_context("frozen_user", cues, stored_tags)
            return questions.build_frozen_adjudicator_request(rec, cues, request_tags)
        cues = scoring.gate_family_nonuser_cues(rec)
        tags = scoring.cue_grounded_tags(rec, cues)
        decision.set_adjudicator_context("frozen_nonuser", cues, tags)
        return questions.build_nonuser_adjudicator_request(rec, cues, tags)
    cues = scoring.strict_adjudicator_cues(rec)
    tags = scoring.strict_tags(rec, cues)
    if nonuser:
        decision.set_adjudicator_context("generic_nonuser", cues, tags)
        return questions.build_generic_nonuser_adjudicator_request(rec, cues, tags)
    decision.set_adjudicator_context("generic_user", cues, tags)
    return questions.build_generic_user_adjudicator_request(rec, cues, tags)


def adjudicator_decide(response):
    return decision.adjudicator_decide(response)
