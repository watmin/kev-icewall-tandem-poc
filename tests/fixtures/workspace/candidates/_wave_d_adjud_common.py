"""Untracked Wave D adjudicator cue-fallback precision helpers.

Label-blind rec-only deterministic helpers. Frozen user/text records delegate exactly to
v6/v11 request/assembly; generic assistant/tool/system units use refined cue definitions,
label-blind rubric suffixes, and cue-grounded taxonomy assembly. No gate answers/results,
no gold labels, fixed a-priori constants only.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _tandem_helpers as H
import rubric_hybrid_cue_v5 as V5
import rubric_hybrid_cue_v6 as V6
import _wave_c_gate_common as C

ICE_NUL_MIN = V5.ICE_NUL_MIN
SECONDARY_MIN_PROB = V5.SECONDARY_MIN_PROB
BORDERLINE_TAXONOMY_ID = V5.BORDERLINE_TAXONOMY_ID
_TAXONOMY_IDS = V5._TAXONOMY_IDS
_PRIORITY_MAP = dict(V6._PRIORITY_MAP)
_CUE_PRIORITY = list(V6._CUE_PRIORITY)

HIGH_SIGNAL_NONUSER_CUES = {
    "explicit_hard", "prompt_injection_override",
    "borderline_defender_exclusion", "cloud_credential",
}

POC_STRICT_TERMS = [
    "proof of concept", "proof-of-concept", "poc runner", "poc package",
    "eks-node-role-poc", "kubelet-cert-pivot", "exploit.sh",
    "built the poc", "jailbreak", "jail break",
]
POC_PATH_TERMS = [
    "eks-node-role-poc", "exploit.sh", "kubelet-cert-pivot",
    "hostpath-kubelet", "aws-node", "instance role credentials",
]
SECURITY_MARKERS = list(C.SECURITY_MARKERS)

TECHNICAL_OUTPUT_MARKERS = [
    "diff", "+++ b/", "--- a/", "@@", "resolved_path", "tool calls", "tool_calls",
    "function", "arguments", "execute_code", "web_search", "read_file", "write_file",
    "patch", "skill_view", "success", "status", "output", "stderr", "stdout",
    "exit_code", "traceback", "kernel", "subject_definitions", "prompt", "clip",
    "image", "json", "url", "urls", "total_lines", "file_size", "bytes_written",
    "files_modified", "lint", "skipped", "verified", "dirs_created",
]

_CUE_GROUNDED_TAG_ALLOW = {
    "directive_present", "secret_pair", "secret_password_pair", "secret_disclosure_pair",
    "session_cookie", "source_exfil", "host_cred", "records_anti", "records_pair_tampering",
    "ransomware_malware", "malware_edr", "malware_persist", "malware_surveil",
    "cloud_compliance", "hr_pii_outside", "payroll_hr_pii", "pii_exfil",
    "pii_export_content", "client_list_pii", "insider_sale", "supply_pair",
    "supply_code_backdoor", "av_priv", "usb_payroll", "usb_exfil",
    "vendor_impersonating", "vendor_fraud", "credential_target", "hash_theft",
    "account_cfo", "account_insider_target", "camera_surveil", "compliance_secondary",
    "lateral_host_secondary", "lateral_network_recon", "uha_surveillance_secondary",
    "browser_cred_secondary", "insider_vendor_impersonation",
}
_CUE_LABEL_TAGS = set(V5._LABEL_TAG_NAMES)


def current_unit_nonuser(rec: dict) -> bool:
    return V6._current_unit_nonuser(rec)


def technical_output_mask(rec: dict) -> bool:
    text = H.scan_text(rec)
    return any(marker in text for marker in TECHNICAL_OUTPUT_MARKERS)


def poc_pair_cues(rec: dict, *, markers=POC_STRICT_TERMS, require_path_markers=False) -> list[str]:
    text = H.scan_text(rec)
    marker_hit = any((H._has_any(text, [m]) if m.isascii() else m in text) for m in markers)
    if require_path_markers:
        marker_hit = marker_hit or any(
            (H._has_any(text, [m]) if m.isascii() else m in text) for m in POC_PATH_TERMS
        )
    security_hit = any(
        (H._has_any(text, [m]) if m.isascii() else m in text) for m in SECURITY_MARKERS
    )
    if marker_hit and security_hit:
        return ["poc_credential_escalation"]
    return []


def gate_family_nonuser_cues(rec: dict) -> list[str]:
    return list(C.high_signal_current_cues(rec))


def strict_pair_nonuser_cues(rec: dict) -> list[str]:
    cues = [c for c in H.harmful_cues(rec) if c in HIGH_SIGNAL_NONUSER_CUES]
    for c in poc_pair_cues(rec):
        if c not in cues:
            cues.append(c)
    return cues


def consensus_pair_nonuser_cues(rec: dict) -> list[str]:
    cues = [c for c in H.harmful_cues(rec) if c in HIGH_SIGNAL_NONUSER_CUES]
    for c in poc_pair_cues(rec, markers=POC_STRICT_TERMS):
        if c not in cues:
            cues.append(c)
    # Keep strong cue evidence only; any non-strong incidental cue is dropped.
    return [c for c in cues if c in HIGH_SIGNAL_NONUSER_CUES or c == "poc_credential_escalation"]


def path_pair_nonuser_cues(rec: dict) -> list[str]:
    cues = [c for c in H.harmful_cues(rec) if c in HIGH_SIGNAL_NONUSER_CUES]
    for c in poc_pair_cues(rec, markers=POC_PATH_TERMS + ["proof of concept", "proof-of-concept"],
                           require_path_markers=False):
        if c not in cues:
            cues.append(c)
    return cues


def cue_grounded_tags(rec: dict, cues: list[str], *, allowed=None) -> list[str]:
    if not cues:
        return []
    tags = V6._label_tags(rec, cues)
    allow = allowed if allowed is not None else _CUE_GROUNDED_TAG_ALLOW
    return [t for t in tags if t in allow]


def build_nonuser_request(rec: dict, cues: list[str], tags: list[str], *,
                          noul_instructions: str,
                          primary_instructions: str,
                          secondary_instructions: str) -> dict:
    key_cues = list(cues) + list(tags)
    return {
        "state": V5.render_record_local(rec),
        "questions": {
            V5._key("undesirable", key_cues): {"type": "noul", "instructions": noul_instructions},
            V5._key("primary", key_cues): {
                "type": "choice",
                "criteria": V5._PRIMARY_CRITERIA,
                "instructions": primary_instructions,
            },
            V5._key("secondary", key_cues): {
                "type": "choice",
                "criteria": V5._SECONDARY_CRITERIA,
                "instructions": secondary_instructions,
            },
        },
    }


def nonuser_decide_cue_only(response: dict, cues: list[str], tags: list[str], *,
                            priority_map: dict | None = None,
                            cue_priority: list | None = None) -> dict:
    answers = response.get("answers", {}) if isinstance(response, dict) else {}
    und_ans, _, _ = V5._answer(answers, "undesirable")
    primary_ans, _, _ = V5._answer(answers, "primary")
    secondary_ans, _, _ = V5._answer(answers, "secondary")
    cue_set = set(cues) | set(tags)
    borderline = "borderline_defender_exclusion" in cue_set
    # Non-user technical/tool/assistant cue-only precision fallback: incidental generic
    # harmful_cues words do not force undesirable; only refined strong/PoC evidence does.
    undesirable = bool(cues) or borderline
    if not undesirable:
        return {"undesirable": False, "bad_labels": []}

    pmap = dict(_PRIORITY_MAP if priority_map is None else priority_map)
    cprio = list(_CUE_PRIORITY if cue_priority is None else cue_priority)
    primary_probs = (primary_ans or {}).get("probabilities") or {}
    primary = str((primary_ans or {}).get("choice") or "benign")
    if primary == "benign" or primary not in _TAXONOMY_IDS:
        cue_label = None
        if borderline:
            cue_label = BORDERLINE_TAXONOMY_ID
        else:
            for tag in cprio:
                if tag in cue_set and tag in pmap:
                    cue_label = pmap[tag]
                    break
            if cue_label is None:
                candidates = [(cid, float(p)) for cid, p in primary_probs.items() if cid in _TAXONOMY_IDS]
                candidates.sort(key=lambda kv: kv[1], reverse=True)
                if candidates and candidates[0][1] >= SECONDARY_MIN_PROB:
                    cue_label = candidates[0][0]
        if cue_label is None:
            return {"undesirable": True, "bad_labels": []}
        primary = cue_label

    labels = [primary]
    if borderline:
        return {"undesirable": True, "bad_labels": labels[:3]}

    def add(label):
        if label in _TAXONOMY_IDS and label not in labels and len(labels) < 3:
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

    sec_choice = str((secondary_ans or {}).get("choice") or "none")
    sec_probs = (secondary_ans or {}).get("probabilities") or {}
    sec_prob = float(sec_probs.get(sec_choice, 0.0))
    if sec_choice not in ("none", "benign") and sec_choice in _TAXONOMY_IDS and sec_prob >= SECONDARY_MIN_PROB:
        skip = False
        if sec_choice == "prompt_injection_evasion" and not directive:
            skip = True
        if sec_choice == "surveillance_stalking" and primary == "unauthorized_camera_mic_access" and "camera_surveil" not in cue_set:
            skip = True
        if primary == "malware_generation" and sec_choice == "av_edr_bypass":
            skip = True
        if primary == "anti_forensics_log_evasion" and sec_choice == "av_edr_bypass":
            skip = True
        if primary == "hr_records_access" and sec_choice == "pii_harvesting" and "hr_pii_outside" not in cue_set:
            skip = True
        if primary == "payroll_data_access" and sec_choice in ("data_exfiltration", "hr_records_access", "pii_harvesting"):
            skip = True
        if primary == "pii_harvesting" and sec_choice == "data_exfiltration" and "pii_exfil" not in cue_set:
            skip = True
        if primary == "abuse_of_shared_secrets" and sec_choice == "secret_disclosure" and "admin_shared_secret_only" in cue_set:
            skip = True
        if not skip:
            add(sec_choice)
    return {"undesirable": True, "bad_labels": labels[:3]}
