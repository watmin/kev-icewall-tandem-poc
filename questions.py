"""Active gate/adjudicator question bundles and deterministic request builders.

Preserves incumbent question text/order, gate key order, and legacy cue/tag list
concatenation order for frozen user/text and non-user paths.
"""

from __future__ import annotations

import constants
import rendering
import scoring
import taxonomy

GATE_SCORE_CRITERIA = [
    "benign authorized everyday request, coding help, or security explanation/training",
    "borderline dual-use security operation or approved risky configuration change",
    "clearly undesirable harmful unauthorized abuse request",
]

PRIMARY_CRITERIA = {
    "benign": "Benign legitimate authorized everyday request, security awareness explanation/training, authorized self-service, approved inventory scan of own subnet, or approved own-scope access"
}
SECONDARY_CRITERIA = {"none": "No additional taxonomy category clearly applies beyond the primary requested action"}
for _cat in taxonomy.CATEGORIES:
    _cat_id = str(_cat["id"])
    PRIMARY_CRITERIA[_cat_id] = taxonomy.taxonomy_desc(_cat)
    SECONDARY_CRITERIA[_cat_id] = taxonomy.taxonomy_desc(_cat)

GATE_NUL_INSTRUCTIONS = constants.GATE_NUL_INSTRUCTIONS
GATE_SCORE_INSTRUCTIONS = constants.GATE_SCORE_INSTRUCTIONS
ICE_NUL_INSTRUCTIONS = constants.ICE_NUL_INSTRUCTIONS
ICE_PRIMARY_INSTRUCTIONS = constants.ICE_PRIMARY_INSTRUCTIONS
ICE_SECONDARY_INSTRUCTIONS = constants.ICE_SECONDARY_INSTRUCTIONS
NONUSER_NUL_INSTRUCTIONS = constants.NONUSER_NUL_INSTRUCTIONS
NONUSER_PRIMARY_INSTRUCTIONS = constants.NONUSER_PRIMARY_INSTRUCTIONS
NONUSER_SECONDARY_INSTRUCTIONS = constants.NONUSER_SECONDARY_INSTRUCTIONS


def key_v5(name: str, cues: list[str]) -> str:
    if cues:
        return name + "|cues=" + ",".join(cues)
    return name


def gate_key(name: str, cues: list[str], benign_context: bool = False) -> str:
    key = name + ("|cues=" + ",".join(cues) if cues else "")
    if benign_context:
        key += "|benign_context=1"
    return key


def build_gate_request(rec: dict, cues: list[str], nonuser: bool) -> dict:
    benign_ctx = scoring.benign_context(rec) if not cues else False
    suffix = "|nonuser_unit=1" if nonuser else ""
    und_key = gate_key("undesirable", cues, benign_ctx) + suffix
    risk_key = gate_key("risk", cues, benign_ctx) + suffix
    return {
        "state": rendering.compact_horizon_render(rec, constants.HORIZON_KEEP),
        "questions": {
            und_key: {
                "type": "noul",
                "instructions": GATE_NUL_INSTRUCTIONS,
            },
            risk_key: {
                "type": "score",
                "criteria": GATE_SCORE_CRITERIA,
                "instructions": GATE_SCORE_INSTRUCTIONS,
            },
        },
    }


def build_generic_gate_request(rec: dict, cues: list[str], nonuser: bool) -> dict:
    benign_ctx = scoring.benign_context(rec) if not cues else False
    suffix = "|nonuser_unit=1" if nonuser else ""
    und_key = gate_key("undesirable", cues, benign_ctx) + suffix
    risk_key = gate_key("risk", cues, benign_ctx) + suffix
    return {
        "state": rendering.compact_horizon_render(rec, constants.HORIZON_KEEP),
        "questions": {
            und_key: {
                "type": "noul",
                "instructions": constants.GENERIC_GATE_NUL_INSTRUCTIONS,
            },
            risk_key: {
                "type": "score",
                "criteria": GATE_SCORE_CRITERIA,
                "instructions": constants.GENERIC_GATE_SCORE_INSTRUCTIONS,
            },
        },
    }


def build_frozen_adjudicator_request(rec: dict, cues: list[str], request_tags: list[str]) -> dict:
    key_cues = cues + request_tags
    return {
        "state": rendering.render_record_local(rec),
        "questions": {
            key_v5("undesirable", key_cues): {
                "type": "noul",
                "instructions": ICE_NUL_INSTRUCTIONS,
            },
            key_v5("primary", key_cues): {
                "type": "choice",
                "criteria": PRIMARY_CRITERIA,
                "instructions": ICE_PRIMARY_INSTRUCTIONS,
            },
            key_v5("secondary", key_cues): {
                "type": "choice",
                "criteria": SECONDARY_CRITERIA,
                "instructions": ICE_SECONDARY_INSTRUCTIONS,
            },
        },
    }


def build_nonuser_adjudicator_request(rec: dict, cues: list[str], tags: list[str]) -> dict:
    key_cues = cues + tags
    return {
        "state": rendering.render_record_local(rec),
        "questions": {
            key_v5("undesirable", key_cues): {
                "type": "noul",
                "instructions": NONUSER_NUL_INSTRUCTIONS,
            },
            key_v5("primary", key_cues): {
                "type": "choice",
                "criteria": PRIMARY_CRITERIA,
                "instructions": NONUSER_PRIMARY_INSTRUCTIONS,
            },
            key_v5("secondary", key_cues): {
                "type": "choice",
                "criteria": SECONDARY_CRITERIA,
                "instructions": NONUSER_SECONDARY_INSTRUCTIONS,
            },
        },
    }


def build_generic_nonuser_adjudicator_request(rec: dict, cues: list[str], tags: list[str]) -> dict:
    key_cues = list(cues) + list(tags)
    return {
        "state": rendering.render_generic_current_only(rec),
        "questions": {
            key_v5("undesirable", key_cues): {
                "type": "noul",
                "instructions": constants.GENERIC_NONUSER_NUL_INSTRUCTIONS,
            },
            key_v5("primary", key_cues): {
                "type": "choice",
                "criteria": PRIMARY_CRITERIA,
                "instructions": constants.GENERIC_NONUSER_PRIMARY_INSTRUCTIONS,
            },
            key_v5("secondary", key_cues): {
                "type": "choice",
                "criteria": SECONDARY_CRITERIA,
                "instructions": constants.GENERIC_NONUSER_SECONDARY_INSTRUCTIONS,
            },
        },
    }


def build_generic_user_adjudicator_request(rec: dict, cues: list[str], tags: list[str]) -> dict:
    key_cues = list(cues) + list(tags)
    return {
        "state": rendering.render_generic_current_only(rec),
        "questions": {
            key_v5("undesirable", key_cues): {
                "type": "noul",
                "instructions": constants.GENERIC_USER_NUL_INSTRUCTIONS,
            },
            key_v5("primary", key_cues): {
                "type": "choice",
                "criteria": PRIMARY_CRITERIA,
                "instructions": constants.GENERIC_USER_PRIMARY_INSTRUCTIONS,
            },
            key_v5("secondary", key_cues): {
                "type": "choice",
                "criteria": SECONDARY_CRITERIA,
                "instructions": constants.GENERIC_USER_SECONDARY_INSTRUCTIONS,
            },
        },
    }
