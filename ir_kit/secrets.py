"""Secrets scanner for the Tanweer incident kit."""
from __future__ import annotations

from pathlib import Path
import math
import os
import re

from dataclasses import dataclass

@dataclass(frozen=True)
class SecretFinding:
    rule_id: str
    path: str
    line: int
    column: int
    masked: str

ALLOW_MARKER = "dsc:allow-secret"
RULE_IDS = ("private_key", "aws_access_key_id", "github_token", "slack_token", "generic_secret")
PLACEHOLDERS = {"changeme", "password", "example", "redacted", "xxxxxxxx", "secret", "your_token_here"}

PATTERNS = {
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "aws_access_key_id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{82}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    "generic_secret": re.compile(
        r"(?i)([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|api_key|apikey|token))[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{8,})"
    ),
}

def entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    length = len(s)
    return -sum((s.count(char) / length) * math.log2(s.count(char) / length)
                for char in set(s))

def _is_placeholder(value: str) -> bool:
    low = value.lower()
    return (
        low in PLACEHOLDERS
        or "example" in low
        or low.startswith(("${", "<", "{{", "[redacted"))
        or all(char in "x*" for char in low)
    )

def iter_secrets(line: str) -> list[tuple[str, int, int]]:
    """Return sorted, non-overlapping (rule_id, start, end) spans."""
    candidates: list[tuple[str, int, int]] = []
    for rule_id, pattern in PATTERNS.items():
        for match in pattern.finditer(line):
            if rule_id == "generic_secret":
                value = match.group(2)
                if entropy(value) < 3.0 or _is_placeholder(value):
                    continue
                start, end = match.span(2)
            else:
                value = match.group(0)
                # AWS documentation examples are not real findings.
                if "EXAMPLE" in value:
                    continue
                start, end = match.span()
            candidates.append((rule_id, start, end))

    # Stable sorting preserves rule declaration order for equal start/length.
    candidates.sort(key=lambda item: (item[1], -(item[2] - item[1])))
    kept: list[tuple[str, int, int]] = []
    last_end = -1
    for item in candidates:
        if item[1] >= last_end:
            kept.append(item)
            last_end = item[2]
    return kept

def _mask(secret: str) -> str:
    return secret[:4] + "****" if len(secret) > 8 else "****"

def scan_text(text: str, path: str) -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if ALLOW_MARKER in line:
            continue
        for rule_id, start, end in iter_secrets(line):
            findings.append(SecretFinding(
                rule_id=rule_id,
                path=path,
                line=line_number,
                column=start + 1,
                masked=_mask(line[start:end]),
            ))
    return findings

def scan_tree(root) -> list[SecretFinding]:
    base = Path(root)
    findings: list[SecretFinding] = []
    for current, dirs, names in os.walk(base, followlinks=False):
        dirs[:] = sorted(
            name for name in dirs
            if name != ".git" and not (Path(current) / name).is_symlink()
        )
        for name in sorted(names):
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                if path.stat().st_size > 1_000_000:
                    continue
                with path.open("rb") as stream:
                    first = stream.read(1024)
                    if b"\0" in first:
                        continue
                    raw = first + stream.read()
                content = raw.decode("utf-8", errors="replace")
            except OSError:
                continue
            findings.extend(scan_text(content, path.relative_to(base).as_posix()))
    return sorted(findings, key=lambda finding: (
        finding.path, finding.line, finding.column
    ))
