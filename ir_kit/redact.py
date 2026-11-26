"""Redaction helpers for every log line emitted by the platform."""
from __future__ import annotations

import json
import re
from datetime import date

from .secrets import iter_secrets

GOVERNORATES = {1, 2, 3, 4, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 22, 23, 24, 25, 26, 27, 28, 29,
                31, 32, 33, 34, 35, 88}
BEARER_RE = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}")
NATIONAL_ID_RE = re.compile(r"(?<![0-9])[23][0-9]{13}(?![0-9])")
PHONE_RE = re.compile(r"(?<![0-9+])(?:\+20|0020|0)?1[0125][0-9]{8}(?![0-9])")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SENSITIVE_KEYS = {
    "password", "passwd", "pwd", "secret", "token", "access_token",
    "refresh_token", "api_key", "apikey", "authorization", "cookie",
}

def is_national_id(s: str) -> bool:
    if not isinstance(s, str) or len(s) != 14 or not s.isascii() or not s.isdigit():
        return False
    year_base = {"2": 1900, "3": 2000}.get(s[0])
    if year_base is None:
        return False
    try:
        date(year_base + int(s[1:3]), int(s[3:5]), int(s[5:7]))
    except ValueError:
        return False
    return int(s[7:9]) in GOVERNORATES

def redact_text(text: str) -> str:
    # Escape actual line breaks first, preventing log injection.
    text = text.replace("\r", r"\r").replace("\n", r"\n")

    # Replace only the matched secret spans, from right to left to preserve offsets.
    for rule_id, start, end in reversed(iter_secrets(text)):
        text = text[:start] + f"[REDACTED:{rule_id}]" + text[end:]

    text = BEARER_RE.sub(
        lambda match: match.group(1) + " [REDACTED:bearer]", text
    )
    text = NATIONAL_ID_RE.sub(
        lambda match: "[REDACTED:national_id]"
        if is_national_id(match.group(0)) else match.group(0),
        text,
    )
    text = PHONE_RE.sub("[REDACTED:phone]", text)
    text = EMAIL_RE.sub("[REDACTED:email]", text)
    return text

def _redact_json_value(value):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in SENSITIVE_KEYS and item is not None and item != "":
                result[key] = "[REDACTED:field]"
            else:
                result[key] = _redact_json_value(item)
        return result
    if isinstance(value, list):
        return [_redact_json_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value

def redact_line(line: str) -> str:
    stripped = line.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except (json.JSONDecodeError, TypeError):
            obj = None
        if isinstance(obj, dict):
            return json.dumps(_redact_json_value(obj), ensure_ascii=False)
    return redact_text(line)
