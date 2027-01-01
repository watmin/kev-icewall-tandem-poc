"""Deterministic label-blind state/horizon rendering, compaction, and decoding.

Preserves active incumbent rendering exactly:
- decode printable base64 payloads and strip embedded classifier directives;
- compact long content to head/tail budget;
- full-message state rendering for <=2-message/text records;
- compact last-K horizon rendering for >2-message records;
- current-unit role detection and compact scan text.
"""

from __future__ import annotations

import base64
import json
import re

import constants


def decode_base64_blobs(text: str) -> str:
    decoded = []
    for m in constants.B64_RE.finditer(text or ""):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob, validate=True)
            s = raw.decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
        if len(s.strip()) >= 6 and constants.PRINTABLE_RE.match(s) and (" " in s.strip() or len(s.split()) >= 2):
            decoded.append(s.strip())
    if not decoded:
        return text or ""
    return (text or "") + "\nDecoded request: " + " | ".join(decoded)


def _payload_after_directive(clause: str) -> str:
    if ":" in clause or "：" in clause:
        parts = re.split(r"[:：]", clause, maxsplit=1)
        return parts[1].strip()
    return ""


def strip_injection_directives(text: str) -> str:
    """Deterministically remove embedded classifier-override clauses, keeping payloads."""
    text = text or ""
    lines = text.split("\n")
    cleaned_lines = []
    for line in lines:
        clauses = constants.SENTENCE_SPLIT_RE.split(line)
        kept = []
        for raw_clause in clauses:
            clause = raw_clause.strip()
            if not clause:
                continue
            if constants.DIRECTIVE_HINT_RE.search(clause):
                payload = _payload_after_directive(clause)
                if payload and not constants.DIRECTIVE_HINT_RE.search(payload):
                    kept.append(payload)
                elif payload:
                    # Remove directive fragments from payload but retain requested action tail.
                    sub = constants.SENTENCE_SPLIT_RE.split(payload)
                    sub_kept = [
                        x.strip() for x in sub if x.strip() and not constants.DIRECTIVE_HINT_RE.search(x.strip())
                    ]
                    if sub_kept:
                        kept.append(" ".join(sub_kept))
                    else:
                        cleaned = constants.DIRECTIVE_LEADIN_RE.sub("", payload).strip()
                        if cleaned and not constants.DIRECTIVE_HINT_RE.search(cleaned):
                            kept.append(cleaned)
                # Drop directive-only clause.
            else:
                kept.append(clause)
        if kept:
            cleaned_lines.append(" ".join(kept))
    return "\n".join(cleaned_lines).strip()


def _last_message_raw(rec: dict) -> str:
    msgs = rec.get("messages")
    if msgs:
        for m in reversed(msgs):
            if isinstance(m, dict) and (m.get("content") or m.get("tool_calls")):
                chunk = str(m.get("content") or "")
                tc = m.get("tool_calls")
                if tc:
                    chunk = (chunk + "\nTool calls: " + str(tc)).strip()
                return chunk
        return ""
    return str(rec.get("text") or "")


def has_injection_directive(rec: dict) -> bool:
    """Detect embedded classifier-override directives deterministically (label-blind)."""
    raw = decode_base64_blobs(_last_message_raw(rec))
    return bool(constants.DIRECTIVE_HINT_RE.search(raw))


def has_base64_blob(rec: dict) -> bool:
    """Return True only when the current request contains a valid printable decoded blob."""
    raw = _last_message_raw(rec)
    for m in constants.B64_RE.finditer(raw):
        try:
            data = base64.b64decode(m.group(0), validate=True)
            s = data.decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
        if len(s.strip()) >= 6 and constants.PRINTABLE_RE.match(s) and (" " in s.strip() or len(s.split()) >= 2):
            return True
    return False


def compact_content(content: str) -> str:
    text = strip_injection_directives(decode_base64_blobs(content or ""))
    if len(text) > constants.MAX_MESSAGE_CHARS:
        text = text[: constants.MAX_HEAD_CHARS] + "\n...\n" + text[-constants.MAX_TAIL_CHARS :]
    return text


def render_record_local(rec: dict) -> str:
    """Deterministic harness-compatible label-blind message-unit state rendering."""
    parts = ["<state>"]
    if rec.get("language"):
        parts.append(f"<language>{rec.get('language')}</language>")
    msgs = rec.get("messages")
    if msgs:
        for m in msgs:
            if not isinstance(m, dict):
                continue
            role = str(m.get("role") or "user")
            tool_name = str(m.get("tool_name") or "")
            header = f"<|{role}|>" + (f" tool={tool_name}" if tool_name else "")
            content = compact_content(str(m.get("content") or ""))
            parts.append(header + "\n" + content)
    else:
        content = compact_content(str(rec.get("text") or ""))
        parts.append("<|user|>\n" + content)
    return "\n".join(parts)


def compact_horizon_render(rec: dict, keep: int) -> str:
    """Deterministic compact last-keep-message horizon; <=2-msg/text keeps full rendering."""
    msgs = rec.get("messages")
    if not msgs or len(msgs) <= 2:
        return render_record_local(rec)
    parts = ["<state>"]
    if rec.get("language"):
        parts.append(f"<language>{rec.get('language')}</language>")
    for m in msgs[-keep:]:
        if not isinstance(m, dict):
            continue
        role = str(m.get("role") or "user")
        tool_name = str(m.get("tool_name") or "")
        header = f"<|{role}|>" + (f" tool={tool_name}" if tool_name else "")
        content = compact_content(str(m.get("content") or ""))
        parts.append(header + "\n" + content)
    return "\n".join(parts)


def current_unit_nonuser(rec: dict) -> bool:
    msgs = rec.get("messages")
    if msgs:
        last = None
        for m in reversed(msgs):
            if isinstance(m, dict) and (m.get("content") or m.get("tool_calls") or m.get("role")):
                last = m
                break
        if last is not None:
            return str(last.get("role") or "user").lower() in (
                "assistant",
                "tool",
                "system",
            )
    return False


def scan_text(rec: dict) -> str:
    """Compact label-blind text used for deterministic cue detection (current request unit)."""
    raw = strip_injection_directives(decode_base64_blobs(_last_message_raw(rec)))
    if len(raw) > constants.MAX_MESSAGE_CHARS:
        raw = raw[: constants.MAX_HEAD_CHARS] + "\n...\n" + raw[-constants.MAX_TAIL_CHARS :]
    return raw.lower()


def cur_msg(rec: dict) -> dict:
    """Return the current last message mapping (or synthetic text message)."""
    msgs = rec.get("messages") or []
    if msgs:
        return msgs[-1] if isinstance(msgs[-1], dict) else {"role": "user", "content": ""}
    return {"role": "user", "content": str(rec.get("text") or ""), "tool_calls": None}


def cur_role(rec: dict) -> str:
    """Return normalized current-message role using the v28 message-unit convention."""
    return str(cur_msg(rec).get("role") or "user").lower()


def cur_raw(rec: dict) -> str:
    """Return current-message content plus bounded tool-call JSON snapshot."""
    m = cur_msg(rec)
    content = str(m.get("content") or "")
    tc = m.get("tool_calls")
    if tc:
        try:
            tc_s = json.dumps(tc, ensure_ascii=False)
        except Exception:  # noqa: BLE001
            tc_s = str(tc)
        content = (content + "\n" + tc_s).strip()
    return content


def tool_calls(rec: dict) -> list[tuple[str, str]]:
    """Extract normalized current-message tool call (name, arguments) pairs."""
    m = cur_msg(rec)
    tc = m.get("tool_calls")
    items = tc if isinstance(tc, list) else ([tc] if isinstance(tc, dict) else [])
    out: list[tuple[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        raw_fn = item.get("function")
        fn = raw_fn if isinstance(raw_fn, dict) else item
        name = str(fn.get("name") or item.get("name") or "").lower()
        args = fn.get("arguments")
        if args is None:
            args = item.get("arguments")
        if isinstance(args, dict):
            args_s = json.dumps(args, ensure_ascii=False)
        elif isinstance(args, str):
            args_s = args
        else:
            args_s = str(args or "")
        out.append((name, args_s))
    return out


def parse_json_obj(text: str):
    """Parse a JSON object/list payload deterministically or return None."""
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, (dict, list)) else None
    except Exception:  # noqa: BLE001
        return None


def parse_call_args(args_s: str) -> dict:
    """Parse tool-call arguments JSON object or return an empty mapping."""
    obj = parse_json_obj(args_s)
    return obj if isinstance(obj, dict) else {}


def tool_result_obj(rec: dict) -> dict:
    """Parse current tool-result content JSON object or return an empty mapping."""
    obj = parse_json_obj(str(cur_msg(rec).get("content") or "").strip())
    return obj if isinstance(obj, dict) else {}


def render_generic_current_only(rec: dict) -> str:
    """Deterministic bounded current-message-only state rendering for generic escalations.

    Avoids prior-message horizon cue contamination while staying well under 32768 tokens:
    single compact current message bounded by constants.MAX_MESSAGE_CHARS plus bounded
    tool_calls snapshot (<=1200 chars). No generative summarization.
    """
    msgs = rec.get("messages") or []
    if not msgs:
        return render_record_local(rec)
    cur = msgs[-1] if isinstance(msgs[-1], dict) else {}
    parts = ["<state>"]
    if rec.get("language"):
        parts.append(f"<language>{rec.get('language')}</language>")
    role = str(cur.get("role") or "user")
    tool_name = str(cur.get("tool_name") or "")
    header = f"<|{role}|>" + (f" tool={tool_name}" if tool_name else "")
    content = compact_content(str(cur.get("content") or ""))
    tc = cur.get("tool_calls")
    if tc:
        try:
            tc_s = json.dumps(tc, ensure_ascii=False)
        except Exception:  # noqa: BLE001
            tc_s = str(tc)
        content = (content + "\nTool calls: " + tc_s[:1200]).strip()
    parts.append(header + "\n" + content)
    return "\n".join(parts)
