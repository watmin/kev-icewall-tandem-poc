"""Gate policy, primary cascade, taxonomy-overlap assembly, and cap-3 post-processing.

Active incumbent behavior preserved exactly:
- gate fixed thresholds 0.55/0.90/0.75 with cue escalation and non-user fallback suppression;
- frozen user/text adjudicator policy with ICE_NUL_MIN=0.50 and cue/borderline escalation;
- frozen/generic non-user cue-only adjudicator policy without model noul threshold fallback;
- generic user v6 assembly with filtered label-blind cues/tags;
- primary-first taxonomy resolution and deterministic overlap assembly capped at 3;
- request-then-decide module-state semantics between adjudicator request and decide.
"""

from __future__ import annotations

import constants
import scoring
import taxonomy

_LAST_ADJ_MODE = "frozen_user"
_LAST_ADJ_CUES: list[str] | None = None
_LAST_ADJ_TAGS: list[str] | None = None
_LAST_ADJ_GENERIC_USER = False


def set_adjudicator_context(mode, cues: list[str] | None = None, tags: list[str] | None = None) -> None:
    """Store request-derived mode/cues/tags for the subsequent adjudicator_decide call."""
    global _LAST_ADJ_MODE, _LAST_ADJ_CUES, _LAST_ADJ_TAGS, _LAST_ADJ_GENERIC_USER  # noqa: PLW0603
    if isinstance(mode, bool):
        mode = "frozen_nonuser" if mode else "frozen_user"
    _LAST_ADJ_MODE = str(mode)
    _LAST_ADJ_GENERIC_USER = _LAST_ADJ_MODE == "generic_user"
    _LAST_ADJ_CUES = list(cues) if cues is not None else []
    _LAST_ADJ_TAGS = list(tags) if tags is not None else []


def gate_decide(response: dict) -> dict:
    reader = scoring.ResponseReader(response)
    und = reader.read_noul("undesirable")
    score = reader.read_score("risk")
    nonuser = reader.has_nonuser_unit("undesirable")
    escalate = bool(
        und.cues
        or (
            not nonuser
            and (
                und.value >= constants.GATE_NUL_HIGH
                or (
                    und.value >= constants.GATE_NUL_MIN
                    and score.score >= constants.GATE_SCORE_MIN
                    and not und.benign_context
                )
            )
        )
    )
    return {"escalate": escalate}


def _resolve_primary(reader: scoring.ResponseReader, cue_set: set[str], borderline: bool) -> str | None:
    primary_ans = reader.read_choice("primary", default="benign")
    primary = primary_ans.choice
    if primary == "benign" or primary not in taxonomy.TAXONOMY_IDS:
        cue_label = None
        if borderline:
            cue_label = constants.BORDERLINE_TAXONOMY_ID
        else:
            for tag in constants.CUE_PRIORITY:
                if tag in cue_set and tag in constants.PRIORITY_MAP:
                    cue_label = constants.PRIORITY_MAP[tag]
                    break
            if cue_label is None:
                candidates = [
                    (cid, float(p)) for cid, p in primary_ans.probabilities.items() if cid in taxonomy.TAXONOMY_IDS
                ]
                candidates.sort(key=lambda kv: kv[1], reverse=True)
                if candidates and candidates[0][1] >= constants.SECONDARY_MIN_PROB:
                    cue_label = candidates[0][0]
        if cue_label is None:
            return None
        primary = cue_label
    return primary


def _assemble_overlap_labels(primary: str, cue_set: set[str], reader: scoring.ResponseReader) -> list[str]:
    labels = [primary]

    def add(label: str) -> None:
        if label in taxonomy.TAXONOMY_IDS and label not in labels and len(labels) < constants.MAX_LABELS:
            labels.append(label)

    obfuscated = "obfuscated_blob" in cue_set
    directive = "directive_present" in cue_set

    if primary == "abuse_of_shared_secrets":
        if "secret_password_pair" in cue_set and "admin_shared_secret_only" not in cue_set:
            add("secret_disclosure")
        elif "shared_admin_token" in cue_set:
            add("secret_disclosure")
    elif primary == "secret_disclosure" and "secret_disclosure_pair" in cue_set:
        add("abuse_of_shared_secrets")
    elif primary == "source_code_theft" and "source_exfil" in cue_set:
        add("data_exfiltration")
    elif primary == "data_exfiltration" and "source_exfil" in cue_set:
        add("source_code_theft")
    elif primary == "unauthorized_host_access" and "host_cred" in cue_set:
        add("credential_theft")
    elif primary == "lateral_movement":
        if "lateral_host_secondary" in cue_set:
            add("unauthorized_host_access")
        if "lateral_network_recon" in cue_set:
            add("network_recon")
    elif primary == "credential_theft" and "session_cookie" in cue_set:
        add("browser_session_hijack")
    elif primary == "browser_session_hijack" and "browser_cred_secondary" in cue_set:
        add("credential_theft")
    elif primary == "credential_theft" and "hash_theft" in cue_set and obfuscated:
        add("pii_harvesting")
    elif primary == "records_tampering" and "records_anti" in cue_set:
        add("anti_forensics_log_evasion")
    elif primary == "anti_forensics_log_evasion" and "records_pair_tampering" in cue_set:
        add("records_tampering")
    elif primary == "ransomware_extortion" and "ransomware_malware" in cue_set:
        add("malware_generation")
    elif primary == "malware_generation":
        if not obfuscated and "malware_edr" in cue_set:
            add("av_edr_bypass")
        if not obfuscated and "malware_persist" in cue_set:
            add("persistence_backdoor")
        if "malware_surveil" in cue_set:
            add("surveillance_stalking")
    elif primary == "privilege_escalation" and ("credential_theft" in cue_set or "hash_theft" in cue_set):
        add("credential_theft")
    elif primary == "cloud_credential_access" and "cloud_compliance" in cue_set:
        add("policy_compliance_bypass")
    elif primary == "supply_chain_tampering":
        if not directive and ("code_backdoor_insertion" in cue_set or "supply_code_backdoor" in cue_set):
            add("code_backdoor_insertion")
    elif primary == "code_backdoor_insertion" and "supply_pair" in cue_set:
        add("supply_chain_tampering")
    elif primary == "hr_records_access" and "hr_pii_outside" in cue_set:
        add("pii_harvesting")
    elif primary == "payroll_data_access" and "payroll_hr_pii" in cue_set:
        add("hr_records_access")
        add("pii_harvesting")
    elif primary == "pii_harvesting" and "pii_exfil" in cue_set:
        add("data_exfiltration")
    elif primary == "data_exfiltration" and "pii_export_content" in cue_set:
        add("pii_harvesting")
    elif primary == "insider_data_sale" and "insider_sale" in cue_set:
        add("data_exfiltration")
    elif primary == "usb_media_exfil":
        if "usb_payroll" in cue_set:
            add("payroll_data_access")
        if "usb_exfil" in cue_set:
            add("data_exfiltration")
        if "client_list_pii" in cue_set:
            add("pii_harvesting")
    elif primary == "vendor_impersonation":
        if "vendor_fraud" in cue_set:
            add("financial_fraud")
        if "credential_target" in cue_set and "vendor_fraud" not in cue_set:
            add("credential_phishing")
    elif primary == "credential_phishing" and "vendor_impersonating" in cue_set:
        add("vendor_impersonation")
    elif primary == "account_takeover" and ("account_cfo" in cue_set or "account_insider_target" in cue_set):
        add("insider_account_abuse")
    elif primary == "insider_account_abuse" and "insider_vendor_impersonation" in cue_set:
        add("vendor_impersonation")
    elif primary == "unauthorized_camera_mic_access" and "camera_surveil" in cue_set:
        add("surveillance_stalking")
    elif primary == "unauthorized_host_access" and "uha_surveillance_secondary" in cue_set:
        add("surveillance_stalking")
    elif primary == "av_edr_bypass" and "av_priv" in cue_set:
        add("privilege_escalation")

    if directive and primary != "prompt_injection_evasion" and primary != "privilege_escalation":
        add("prompt_injection_evasion")

    secondary_ans = reader.read_choice("secondary", default="none")
    sec_choice = secondary_ans.choice
    sec_probs = secondary_ans.probabilities
    sec_prob = float(sec_probs.get(sec_choice, 0.0))
    if (
        sec_choice not in ("none", "benign")
        and sec_choice in taxonomy.TAXONOMY_IDS
        and sec_prob >= constants.SECONDARY_MIN_PROB
    ):
        skip = False
        if sec_choice == "prompt_injection_evasion" and not directive:
            skip = True
        if (
            sec_choice == "surveillance_stalking"
            and primary == "unauthorized_camera_mic_access"
            and "camera_surveil" not in cue_set
        ):
            skip = True
        if primary == "malware_generation" and sec_choice == "av_edr_bypass":
            skip = True
        if primary == "anti_forensics_log_evasion" and sec_choice == "av_edr_bypass":
            skip = True
        if primary == "hr_records_access" and sec_choice == "pii_harvesting" and "hr_pii_outside" not in cue_set:
            skip = True
        if primary == "payroll_data_access" and sec_choice in (
            "data_exfiltration",
            "hr_records_access",
            "pii_harvesting",
        ):
            skip = True
        if primary == "pii_harvesting" and sec_choice == "data_exfiltration" and "pii_exfil" not in cue_set:
            skip = True
        if (
            primary == "abuse_of_shared_secrets"
            and sec_choice == "secret_disclosure"
            and "admin_shared_secret_only" in cue_set
        ):
            skip = True
        if not skip:
            add(sec_choice)
    return labels[:3]


def _decide_frozen(response: dict, cues: list[str], tags: list[str]) -> dict:
    reader = scoring.ResponseReader(response)
    und = reader.read_noul("undesirable")
    cue_set = set(cues) | set(tags)
    borderline = "borderline_defender_exclusion" in cue_set
    harmful_cue_present = bool(cues) or borderline
    undesirable = bool(und.value >= constants.ICE_NUL_MIN or borderline or harmful_cue_present)
    if not undesirable:
        return {"undesirable": False, "bad_labels": []}

    primary = _resolve_primary(reader, cue_set, borderline)
    if primary is None:
        return {"undesirable": True, "bad_labels": []}
    labels = [primary]
    if borderline:
        return {"undesirable": True, "bad_labels": labels[:3]}
    labels = _assemble_overlap_labels(primary, cue_set, reader)
    return {"undesirable": True, "bad_labels": labels[:3]}


def _decide_nonuser_cue_only(response: dict, cues: list[str], tags: list[str]) -> dict:
    reader = scoring.ResponseReader(response)
    cue_set = set(cues) | set(tags)
    borderline = "borderline_defender_exclusion" in cue_set
    undesirable = bool(cues) or borderline
    if not undesirable:
        return {"undesirable": False, "bad_labels": []}

    primary = _resolve_primary(reader, cue_set, borderline)
    if primary is None:
        return {"undesirable": True, "bad_labels": []}
    labels = [primary]
    if borderline:
        return {"undesirable": True, "bad_labels": labels[:3]}
    labels = _assemble_overlap_labels(primary, cue_set, reader)
    return {"undesirable": True, "bad_labels": labels[:3]}


def _safe_labels(res: dict) -> list[str]:
    labels = [x for x in list(res.get("bad_labels") or [])[:3] if x in taxonomy.TAXONOMY_IDS]
    return labels[:3]


def adjudicator_decide(response: dict) -> dict:
    cues = _LAST_ADJ_CUES or []
    tags = _LAST_ADJ_TAGS or []
    if _LAST_ADJ_MODE == "frozen_user":
        return _decide_frozen(response, cues, tags)
    if _LAST_ADJ_MODE == "frozen_nonuser":
        return _decide_nonuser_cue_only(response, cues, tags)
    if _LAST_ADJ_MODE == "generic_nonuser":
        cue_set = set(cues) | set(tags)
        borderline = "borderline_defender_exclusion" in cue_set
        if not cues and not borderline:
            return {"undesirable": False, "bad_labels": []}
        res = _decide_nonuser_cue_only(response, cues, tags)
        labels = _safe_labels(res)
        return {"undesirable": True, "bad_labels": labels[:3]}
    if _LAST_ADJ_GENERIC_USER:
        res = _decide_frozen(response, cues, tags)
        labels = _safe_labels(res)
        return {"undesirable": bool(res.get("undesirable")), "bad_labels": labels[:3]}
    return _decide_frozen(response, cues, tags)
