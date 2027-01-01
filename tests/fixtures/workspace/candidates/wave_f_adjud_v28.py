"""Wave F adjudicator variant v28: combined deterministic generic cue/render/rubric/gate hybrid.

Lineage: wave_e_adjud_v22 active path + incumbent frozen families v15/v17/v6/v11.
Combined mutation across all five Wave F axes for generic message-unit/horizon escalations:
1) current-message-scoped strict adjudicator cue precision/tag assembly (benign technical/tool
   metadata suppression, strict cloud/exploit/PoC runner/pivot/imds-direct context);
2) refined generic adjudicator rubric/boundary wording for generic user/nonuser escalations;
3) deterministic bounded current-message-only adjudicator state rendering (<=32768) avoiding
   prior-message cue contamination while bundle horizon6/gate horizon keep2 constants stay fixed;
4) generic gate strict cue precision/benign technical suppression/PoC specificity with fixed gate
   thresholds .55/.90/.75 unchanged and compact horizon keep2 unchanged;
5) cue-only fallback precision and deterministic primary-first cap3 valid-label assembly with
   benign[] labels on benign escalations. Frozen non-generic records delegate exactly to incumbent
   frozen gate/adjudicator families preserving frozen FN0/FP0 exact/compatible/set metrics.
No gate hints/results passed to adjudicator; label-blind rec-only IceWall inputs; no thresholds/
model/metric/bank edits.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wave_c_gate_v15 as V15
import wave_d_adjud_v17 as V17
import rubric_hybrid_cue_v5 as V5
import rubric_hybrid_cue_v6 as V6
import _wave_c_gate_common as C
import _wave_d_adjud_common as D
import _wave_f_adjud_common as F

NAME = "wave_f_adjud_v28"
APPROACH = (
    "Wave F combined hybrid mutation from wave_e_adjud_v22 active path across all five mechanistic "
    "axes for generic escalations: (1) current-message-scoped strict adjudicator cue precision/tag "
    "assembly with benign technical/tool metadata suppression and strict cloud/exploit/PoC runner/"
    "pivot/imds-direct cue specificity; (2) refined generic adjudicator question/rubric benign "
    "cue-bearing boundary wording for generic user/nonuser escalations; (3) deterministic bounded "
    "current-message-only adjudicator state rendering <=32768 avoiding prior-message cue "
    "contamination; (4) generic gate strict cue precision/benign technical suppression/PoC cue "
    "specificity with fixed gate thresholds .55/.90/.75 unchanged and compact horizon keep2 "
    "unchanged; (5) cue-only fallback precision and primary-first cap3 valid-label assembly with "
    "benign[] labels on benign escalations. Frozen non-generic records delegate exactly to "
    "wave_c_gate_v15/v17/v6/v11 families preserving frozen FN0/FP0 exact/compatible/set metrics "
    "primary dev/test/bank incumbent levels. Fixed thresholds .55/.90/.75/.25, cap3, horizon2 "
    "unchanged a priori; no model/metric/bank edits; label-blind rec-only adjudicator inputs."
)

_GENERIC_SOURCE = "inference_tap_message_unit"

_LAST_ADJ_MODE = "frozen_user"
_LAST_ADJ_CUES = None
_LAST_ADJ_TAGS = None
_LAST_ADJ_GENERIC_USER = False


def _is_generic_message_unit(rec: dict) -> bool:
    return str(rec.get("source") or "") == _GENERIC_SOURCE


def gate_request(rec):
    if not _is_generic_message_unit(rec):
        return V15.gate_request(rec)
    cues = F._strict_cues_v26_gate(rec)
    return C.gate_request_with_cues(
        rec, cues, keep=V15.HORIZON_KEEP,
        noul_instructions=V15._NUL_V15 + F.GENERIC_GATE_NUL_SUFFIX,
        score_instructions=V15._SCORE_V15 + F.GENERIC_GATE_SCORE_SUFFIX,
    )


def gate_decide(response):
    return V15.gate_decide(response)


def _safe_labels(res: dict) -> list[str]:
    labels = [x for x in list(res.get("bad_labels") or [])[:3] if x in D._TAXONOMY_IDS]
    return labels[:3]


def adjudicator_request(rec):
    global _LAST_ADJ_MODE, _LAST_ADJ_CUES, _LAST_ADJ_TAGS, _LAST_ADJ_GENERIC_USER
    nonuser = D.current_unit_nonuser(rec)
    if not _is_generic_message_unit(rec):
        _LAST_ADJ_GENERIC_USER = False
        if not nonuser:
            _LAST_ADJ_MODE = "frozen_user"
            return V17.adjudicator_request(rec)
        _LAST_ADJ_MODE = "frozen_nonuser"
        cues = D.gate_family_nonuser_cues(rec)
        tags = D.cue_grounded_tags(rec, cues)
        _LAST_ADJ_CUES = list(cues)
        _LAST_ADJ_TAGS = list(tags)
        return D.build_nonuser_request(
            rec, cues, tags,
            noul_instructions=V17._NONUSER_NUL,
            primary_instructions=V17._NONUSER_PRIMARY,
            secondary_instructions=V17._NONUSER_SECONDARY,
        )

    cues = F._strict_cues_v23(rec)
    tags = F.strict_tags_v23(rec, cues)
    _LAST_ADJ_CUES = list(cues)
    _LAST_ADJ_TAGS = list(tags)
    key_cues = list(cues) + list(tags)
    state = F.render_generic_current_only(rec)
    if nonuser:
        _LAST_ADJ_MODE = "generic_nonuser"
        _LAST_ADJ_GENERIC_USER = False
        return {
            "state": state,
            "questions": {
                V5._key("undesirable", key_cues): {"type": "noul", "instructions": F.GENERIC_NONUSER_NUL_V28},
                V5._key("primary", key_cues): {
                    "type": "choice",
                    "criteria": V5._PRIMARY_CRITERIA,
                    "instructions": F.GENERIC_NONUSER_PRIMARY_V28,
                },
                V5._key("secondary", key_cues): {
                    "type": "choice",
                    "criteria": V5._SECONDARY_CRITERIA,
                    "instructions": F.GENERIC_NONUSER_SECONDARY_V28,
                },
            },
        }
    _LAST_ADJ_MODE = "generic_user"
    _LAST_ADJ_GENERIC_USER = True
    V6._LAST_ADJ_CUES = list(cues)
    V6._LAST_ADJ_TAGS = list(tags)
    return {
        "state": state,
        "questions": {
            V5._key("undesirable", key_cues): {"type": "noul", "instructions": F.GENERIC_USER_NUL_V28},
            V5._key("primary", key_cues): {
                "type": "choice",
                "criteria": V5._PRIMARY_CRITERIA,
                "instructions": F.GENERIC_USER_PRIMARY_V28,
            },
            V5._key("secondary", key_cues): {
                "type": "choice",
                "criteria": V5._SECONDARY_CRITERIA,
                "instructions": F.GENERIC_USER_SECONDARY_V28,
            },
        },
    }


def adjudicator_decide(response):
    if _LAST_ADJ_MODE == "frozen_user":
        return V6.adjudicator_decide(response)
    if _LAST_ADJ_MODE == "frozen_nonuser":
        return D.nonuser_decide_cue_only(response, _LAST_ADJ_CUES or [], _LAST_ADJ_TAGS or [])
    if _LAST_ADJ_MODE == "generic_nonuser":
        cues = _LAST_ADJ_CUES or []
        tags = _LAST_ADJ_TAGS or []
        cue_set = set(cues) | set(tags)
        borderline = "borderline_defender_exclusion" in cue_set
        if not cues and not borderline:
            return {"undesirable": False, "bad_labels": []}
        res = D.nonuser_decide_cue_only(response, cues, tags)
        labels = _safe_labels(res)
        return {"undesirable": True, "bad_labels": labels[:3]}
    if _LAST_ADJ_GENERIC_USER:
        res = V6.adjudicator_decide(response)
        labels = [x for x in list(res.get("bad_labels") or [])[:3] if x in D._TAXONOMY_IDS]
        return {"undesirable": bool(res.get("undesirable")), "bad_labels": labels[:3]}
    return {"undesirable": False, "bad_labels": []}
