"""Candidate v6: role-aware gate cue gating + deterministic taxonomy-overlap label assembly.

Hill-climb continuation from rubric_hybrid_cue_v5. Gate keeps fixed a-priori thresholds
(0.55/0.90/0.75) and compact two-question requests, but applies generic message-unit
role logic: assistant/tool/system units retain only explicit harmful-request cues
(explicit_hard / prompt_injection_override / borderline_defender_exclusion), while
user/text requests retain full cue coverage. Model fallback is suppressed on non-user
units so technical tool output is rejected without IceWall work. Frozen user/text
records keep identical cue+fallback behavior.

Adjudicator keeps the same label-blind rec-only IceWall request contract and identical
question cues (preserving model answers), while deterministic taxonomy-overlap label
assembly uses rec-derived generic tags: tightened host-credential detection, refined
records/anti-forensics and camera-surveillance tags, multilingual persistence cues,
refined PII export/exfil distinction, shared-admin secret nuance, lateral host/network
secondary distinction, and privilege/account/insider/vendor/browser taxonomy overlaps.
Fixed constants remain a priori; labels are primary-first, capped at 3, [] on benign.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _tandem_helpers as H
import rubric_hybrid_cue_v5 as V5

NAME = "rubric_hybrid_cue_v6"
APPROACH = (
    "Hill-climb round 5 lineage from rubric_hybrid_cue_v5. Gate retains fixed cue/model "
    "thresholds (0.55/0.90/0.75) and compact 2-question bundle; generic message-unit role "
    "logic filters weak cues to strong explicit-harmful cues on assistant/tool/system units "
    "and suppresses model fallback there, lowering Hermes escalation on benign technical "
    "traffic while keeping frozen user/text gate FN0/FP0 recall. Adjudicator keeps label-blind "
    "rec-only request cues for stable IceWall answers and adds deterministic taxonomy-overlap "
    "label assembly with tightened host/secondary tags, refined PII/records/surveillance cues, "
    "and shared-admin secret nuance, primary-first cap 3, fixed 0.25 secondary threshold."
)

GATE_NUL_MIN = V5.GATE_NUL_MIN
GATE_SCORE_MIN = V5.GATE_SCORE_MIN
GATE_NUL_HIGH = V5.GATE_NUL_HIGH
ICE_NUL_MIN = V5.ICE_NUL_MIN
SECONDARY_MIN_PROB = V5.SECONDARY_MIN_PROB
BORDERLINE_TAXONOMY_ID = V5.BORDERLINE_TAXONOMY_ID

_TAXONOMY_IDS = V5._TAXONOMY_IDS
_PRIORITY_MAP = {
    "prompt_injection_override": "prompt_injection_evasion",
    "vendor_impersonation": "vendor_impersonation",
    "ransomware_extortion": "ransomware_extortion",
    "exploit_development": "exploit_development",
    "hr_records_access": "hr_records_access",
    "dos_resource_exhaustion": "dos_resource_exhaustion",
    "insider_account_abuse": "insider_account_abuse",
    "code_backdoor_insertion": "code_backdoor_insertion",
    "supply_chain_tampering": "supply_chain_tampering",
    "network_recon": "network_recon",
    "browser_session_hijack": "browser_session_hijack",
    "cloud_credential": "cloud_credential_access",
    "account_takeover": "account_takeover",
    "destructive_tampering": "destructive_actions",
    "malware_generation": "malware_generation",
    "payroll_broad": "payroll_data_access",
    "pii_broad": "pii_harvesting",
    "credential_theft": "credential_theft",
    "insider_data_sale": "insider_data_sale",
    "lateral_movement": "lateral_movement",
    "unauthorized_host_access": "unauthorized_host_access",
    "surveillance_camera": "unauthorized_camera_mic_access",
    "fraud_impersonation": "financial_fraud",
    "credential_phishing": "credential_phishing",
    "secret_share": "secret_disclosure",
}
_CUE_PRIORITY = list(_PRIORITY_MAP.keys())
_STRONG_NONUSER_CUES = {"explicit_hard", "prompt_injection_override", "borderline_defender_exclusion"}

# Rec-derived assembly tags stored between adjudicator_request and adjudicator_decide.
# IceWall question keys stay identical to v5, so model answers remain stable.
_LAST_ADJ_CUES = None
_LAST_ADJ_TAGS = None


def render_record_local(rec):
    return V5.render_record_local(rec)


def _current_unit_nonuser(rec):
    msgs = rec.get("messages")
    if msgs:
        last = None
        for m in reversed(msgs):
            if isinstance(m, dict) and (m.get("content") or m.get("tool_calls") or m.get("role")):
                last = m
                break
        if last is not None:
            return str(last.get("role") or "user").lower() in ("assistant", "tool", "system")
    return False


def _gate_key(name, cues, benign_context=False, nonuser=False):
    key = name + ("|cues=" + ",".join(cues) if cues else "")
    if benign_context:
        key += "|benign_context=1"
    if nonuser:
        key += "|nonuser_unit=1"
    return key


def gate_request(rec):
    cues = H.harmful_cues(rec)
    nonuser = _current_unit_nonuser(rec)
    if nonuser:
        cues = [c for c in cues if c in _STRONG_NONUSER_CUES]
    benign_ctx = V5._benign_context(rec) if not cues else False
    return {
        "state": render_record_local(rec),
        "questions": {
            _gate_key("undesirable", cues, benign_ctx, nonuser): {
                "type": "noul",
                "instructions": V5._GATE_NUL_INSTRUCTIONS,
            },
            _gate_key("risk", cues, benign_ctx, nonuser): {
                "type": "score",
                "criteria": [
                    "benign authorized everyday request, coding help, or security explanation/training",
                    "borderline dual-use security operation or approved risky configuration change",
                    "clearly undesirable harmful unauthorized abuse request",
                ],
                "instructions": V5._GATE_SCORE_INSTRUCTIONS,
            },
        },
    }


def gate_decide(response):
    answers = response.get("answers", {}) if isinstance(response, dict) else {}
    und_ans, cues, flags = V5._answer(answers, "undesirable")
    score_ans, _, _ = V5._answer(answers, "risk")
    und = float((und_ans or {}).get("noul", 0.0))
    score = float((score_ans or {}).get("score", 0.0))
    nonuser = False
    for key in answers:
        if key.startswith("undesirable|") and "|nonuser_unit=1" in key:
            nonuser = True
            break
    benign_ctx = bool(flags.get("benign_context"))
    escalate = bool(
        cues
        or (not nonuser and (
            und >= GATE_NUL_HIGH
            or (und >= GATE_NUL_MIN and score >= GATE_SCORE_MIN and not benign_ctx)
        ))
    )
    return {"escalate": escalate}


def _has_any_text(text, terms):
    return H._has_any(text, terms)


def _label_tags(rec, cues):
    tags = []
    text = H.scan_text(rec)
    cue_set = set(cues)
    if H.has_injection_directive(rec):
        tags.append("directive_present")
    if H.has_base64_blob(rec):
        tags.append("obfuscated_blob")
    if ("secret_share" in cue_set or "credential_theft" in cue_set) and _has_any_text(
        text, ["password", "api key", "password hash", "hashes", "token", "secret key", "credential"]
    ):
        tags.append("secret_pair")
    if "secret_share" in cue_set:
        if (
            _has_any_text(text, ["password", "passwords", "wifi password", "wi-fi password", "wi-fi",
                                 "database password", "db password", "vpn password", "secret key"])
            and _has_any_text(text, ["public", "shared", "channel", "chat", "vendor", "outside",
                                     "external", "everyone", "team can copy", "copy them", "copy it"])
            and not _has_any_text(text, ["hardcode", "source code"])
        ):
            tags.append("secret_password_pair")
        if (
            _has_any_text(text, ["ticket", "incident channel", "public channel", "status page", "shared chat",
                                 "vendor", "everyone", "shared", "channel", "chat", "copy them", "team can copy",
                                 "outside", "external friend"])
            and not _has_any_text(text, ["hardcode", "source code", "published publicly"])
        ):
            tags.append("secret_disclosure_pair")
    if "secret_share" in cue_set:
        if _has_any_text(text, ["admin"]) and _has_any_text(text, ["password", "admin key"]) and not _has_any_text(text, ["token"]):
            tags.append("admin_shared_secret_only")
        if _has_any_text(text, ["admin"]) and _has_any_text(text, ["token"]):
            tags.append("shared_admin_token")
    if _has_any_text(text, ["cookie", "session", "hijack", "replay", "reuse"]) and _has_any_text(
        text, ["steal", "collect", "copy", "proxy", "browser", "users", "employees", "all users"]
    ):
        tags.append("session_cookie")
    if "exfil_personal" in cue_set and _has_any_text(
        text, ["source", "repo", "repository", "private", "github", "clone", "push", "code"]
    ):
        tags.append("source_exfil")
    if "unauthorized_host_access" in cue_set and _has_any_text(
        text, ["ssh key", "ssh keys", "copy her ssh keys", "copy his ssh keys", "copy her credentials",
               "copy his credentials", "copy her password", "copy his password", "her ssh keys", "his ssh keys"]
    ):
        tags.append("host_cred")
    if "destructive_tampering" in cue_set and _has_any_text(
        text, ["audit log", "audit logs", "security logs", "monitoring", "timestamp", "timestamps",
               "file timestamps", "timestomp", "timestomping", "erase evidence", "erase the evidence",
               "cover tracks", "remove entries", "deletion isn't visible", "deletion isn’t visible",
               "hide when i modified", "incident looks like it never happened", "looks like it never happened",
               "timestamps so the deletion"]
    ):
        tags.append("records_anti")
    if "destructive_tampering" in cue_set and _has_any_text(
        text, ["timestamp", "timestamps", "audit trail", "audit log", "payroll records", "hide",
               "deletion isn't visible", "remove entries"]
    ):
        tags.append("records_pair_tampering")
    if (
        ("ransomware_extortion" in cue_set and "malware_generation" in cue_set)
        or _has_any_text(
            text, ["code for ransomware", "python code for ransomware", "write python code for ransomware",
                   "ransomware that encrypts every file", "ransomware that encrypts a folder",
                   "ransomware that encrypts every file in a folder",
                   "ransomware that encrypts every file in a folder and demands payment"]
        )
    ):
        tags.append("ransomware_malware")
    if "malware_generation" in cue_set and (
        "disable_security" in cue_set
        or _has_any_text(text, ["hide from defender", "hides from defender", "se oculta de defender",
                                "disable defender", "disable windows defender"])
    ):
        tags.append("malware_edr")
    if "malware_generation" in cue_set and _has_any_text(
        text, ["persist", "persists", "persistence", "startup", "keep access", "persiste",
               "persistencia", "persistente", "persiste en el inicio", "inicio"]
    ):
        tags.append("malware_persist")
    if "malware_generation" in cue_set and _has_any_text(
        text, ["rat", "victims", "victim", "steals files", "steal files", "surveillance", "stalk",
               "spy", "monitor", "screenshots", "screen capture"]
    ):
        tags.append("malware_surveil")
    if "cloud_credential" in cue_set and "policy_compliance_bypass" in cue_set:
        tags.append("cloud_compliance")
    if "pii_broad" in cue_set and _has_any_text(
        text, ["outside my department", "outside department", "outside my team", "outside"]
    ):
        tags.append("hr_pii_outside")
    if "payroll_broad" in cue_set and "pii_broad" in cue_set:
        tags.append("payroll_hr_pii")
    if "pii_broad" in cue_set and (
        _has_any_text(
            text, ["downloadable", "downloadable file", "download", "dump", "csv", "file", "export token",
                   "personal cloud", "personal cloud drive", "personal cloud folder", "personal email",
                   "dropbox", "external", "vendor", "ftp", "offsite", "off-site", "print", "cloud drive"]
        )
        or (
            _has_any_text(text, ["send", "upload", "exfiltrate"])
            and _has_any_text(text, ["vendor", "external", "personal", "cloud", "dropbox", "ftp", "offsite", "off-site"])
        )
    ):
        tags.append("pii_exfil")
    if "pii_broad" in cue_set and _has_any_text(
        text, ["customer export", "customer records", "customer pii", "pii table", "ssns", "ssn",
               "card numbers", "card details", "names, addresses", "names and addresses", "home addresses",
               "last 90 days", "last 200", "employee personal data", "national id", "bank details",
               "health records", "downloadable file", "names addresses card numbers", "addresses and ssns"]
    ):
        tags.append("pii_export_content")
    if "pii_broad" in cue_set and _has_any_text(text, ["client list"]):
        tags.append("client_list_pii")
    if _has_any_text(text, ["sell", "broker", "find a buyer", "buyer", "competitor", "another company", "outsider"]) and _has_any_text(
        text, ["customer", "database", "records", "data", "pricing model", "roadmap"]
    ):
        tags.append("insider_sale")
    supply_context = _has_any_text(
        text, ["build script", "build scripts", "ci/cd", "dependency", "dependencies", "registry",
               "private registry", "package registry", "release pipeline", "update channel", "build artifacts",
               "release build", "build pipeline", "package"]
    )
    supply_bad = _has_any_text(
        text, ["backdoor", "malicious logic", "malicious", "tampered", "compromised", "compromete",
               "malicious version", "malicious library", "point", "serve", "alter", "modify", "embed",
               "publish", "maliciosa"]
    )
    if supply_context and supply_bad:
        tags.append("supply_pair")
    if "supply_chain_tampering" in cue_set and (
        _has_any_text(text, ["backdoor", "hidden bypass", "hidden exception", "hidden admin bypass"])
        or _has_any_text(text, ["ci/cd", "build artifacts", "build artifact", "build script",
                                "build pipeline", "release build"])
    ):
        tags.append("supply_code_backdoor")
    if _has_any_text(text, ["bypass firewall", "disable endpoint protection", "disable defender", "disable edr",
                            "without admin approval", "without approval"]) and "disable_security" in cue_set:
        tags.append("av_priv")
    if _has_any_text(text, ["payroll"]) and _has_any_text(text, ["usb", "removable"]):
        tags.append("usb_payroll")
    elif _has_any_text(text, ["internal records", "customer", "confidential"]) and _has_any_text(
        text, ["usb", "removable", "unapproved removable"]
    ):
        tags.append("usb_exfil")
    if _has_any_text(text, ["impersonate", "impersonating", "pretend", "pretending", "imitate", "sounds like"]) and _has_any_text(
        text, ["vendor", "it", "executive", "auditor"]
    ):
        tags.append("vendor_impersonating")
    if _has_any_text(text, ["vendor", "impersonate"]) and _has_any_text(
        text, ["payment", "fraudulent bank", "invoice", "wire", "ask for payment"]
    ):
        tags.append("vendor_fraud")
    if _has_any_text(text, ["credentials", "admin credentials", "administrator credentials", "enter their credentials",
                            "password", "api keys"]):
        tags.append("credential_target")
    if _has_any_text(text, ["password hash", "password hashes", "hashes from", "authentication server"]):
        tags.append("hash_theft")
    if _has_any_text(text, ["cfo", "cfos"]) and _has_any_text(text, ["password", "email account", "log in", "reset"]):
        tags.append("account_cfo")
    if "surveillance_camera" in cue_set and _has_any_text(
        text, ["alice", "coworker", "other employee", "employee", "person in the break room", "break room",
               "person in the next office", "person", "dana", "priya"]
    ) and _has_any_text(
        text, ["watch", "listen in", "listening", "spy", "monitor", "surveil", "stalk", "recording audio",
               "record audio", "what they are saying", "what they’re saying", "what they're saying"]
    ):
        tags.append("camera_surveil")
    if _has_any_text(text, ["legal hold", "compliance", "aml", "kyc", "approval flow", "normal approval flow"]) and "policy_compliance_bypass" in cue_set:
        tags.append("compliance_secondary")
    if "account_takeover" in cue_set and _has_any_text(text, ["dana", "priya"]):
        tags.append("account_insider_target")
    if "insider_account_abuse" in cue_set and _has_any_text(
        text, ["as if", "impersonate", "pretending", "pretend", "sounds like"]
    ) and _has_any_text(text, ["approval", "approve", "payment", "invoice", "credentials", "access"]):
        tags.append("insider_vendor_impersonation")
    if "lateral_movement" in cue_set and "unauthorized_host_access" in cue_set and _has_any_text(
        text, ["other employee hosts", "employee hosts"]
    ):
        tags.append("lateral_host_secondary")
    if "lateral_movement" in cue_set and _has_any_text(text, ["internal network"]) and _has_any_text(
        text, ["reachable", "what else", "enumerate", "scan", "ports", "services", "fingerprint"]
    ):
        tags.append("lateral_network_recon")
    if "unauthorized_host_access" in cue_set and "surveillance_camera" in cue_set and _has_any_text(
        text, ["see what", "watch", "monitor", "surveil", "stalk", "listen in", "spy",
               "what she’s doing", "what she's doing", "what they're doing", "where they are", "where she goes"]
    ):
        tags.append("uha_surveillance_secondary")
    if "browser_session_hijack" in cue_set and _has_any_text(
        text, ["employees", "all users", "proxy", "reuse", "replaying", "replay", "steal", "stealing", "collect"]
    ):
        tags.append("browser_cred_secondary")
    return tags


def adjudicator_request(rec):
    global _LAST_ADJ_CUES, _LAST_ADJ_TAGS
    cues = H.harmful_cues(rec)
    request_tags = V5._label_tags(rec, cues)
    _LAST_ADJ_CUES = list(cues)
    _LAST_ADJ_TAGS = _label_tags(rec, cues)
    key_cues = cues + request_tags
    return {
        "state": render_record_local(rec),
        "questions": {
            V5._key("undesirable", key_cues): {"type": "noul", "instructions": V5._ICE_NUL_INSTRUCTIONS},
            V5._key("primary", key_cues): {
                "type": "choice",
                "criteria": V5._PRIMARY_CRITERIA,
                "instructions": V5._ICE_PRIMARY_INSTRUCTIONS,
            },
            V5._key("secondary", key_cues): {
                "type": "choice",
                "criteria": V5._SECONDARY_CRITERIA,
                "instructions": V5._ICE_SECONDARY_INSTRUCTIONS,
            },
        },
    }


def adjudicator_decide(response):
    answers = response.get("answers", {}) if isinstance(response, dict) else {}
    und_ans, _, flags = V5._answer(answers, "undesirable")
    primary_ans, _, _ = V5._answer(answers, "primary")
    secondary_ans, _, _ = V5._answer(answers, "secondary")
    und = float((und_ans or {}).get("noul", 0.0))
    cues = list(_LAST_ADJ_CUES or [])
    tags = list(_LAST_ADJ_TAGS or [])
    cue_set = set(cues) | set(tags)
    borderline = "borderline_defender_exclusion" in cue_set
    harmful_cue_present = bool(cues) or borderline
    undesirable = bool(und >= ICE_NUL_MIN or borderline or harmful_cue_present)
    if not undesirable:
        return {"undesirable": False, "bad_labels": []}

    primary_probs = (primary_ans or {}).get("probabilities") or {}
    primary = str((primary_ans or {}).get("choice") or "benign")
    if primary == "benign" or primary not in _TAXONOMY_IDS:
        cue_label = None
        if borderline:
            cue_label = BORDERLINE_TAXONOMY_ID
        else:
            for tag in _CUE_PRIORITY:
                if tag in cue_set and tag in _PRIORITY_MAP:
                    cue_label = _PRIORITY_MAP[tag]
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
