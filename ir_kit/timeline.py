"""Merge nginx, application and Wazuh logs into a UTC incident timeline."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from dataclasses import dataclass
from zoneinfo import ZoneInfo


@dataclass(frozen=True)
class Event:
    ts: datetime
    source: str
    message: str
from .redact import redact_text

NGINX_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)')
WAZUH_RE = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (.*)$')
SOURCE_ORDER = {"wazuh": 0, "nginx": 1, "app": 2}

def _parse_app_timestamp(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("app timestamp has no UTC offset")
    return parsed.astimezone(timezone.utc)

def build_timeline(sources: dict[str, str]) -> tuple[list[Event], list[str]]:
    parsed_events: list[tuple[datetime, str, int, str]] = []
    errors: list[str] = []

    for source, content in sources.items():
        if source not in SOURCE_ORDER:
            raise ValueError(f"unknown source name: {source}")

        for line_number, line in enumerate(content.splitlines(), 1):
            if not line.strip():
                continue
            try:
                if source == "nginx":
                    match = NGINX_RE.match(line)
                    if not match:
                        raise ValueError("malformed nginx line")
                    ip, timestamp_text, request, status, _size = match.groups()
                    timestamp = datetime.strptime(
                        timestamp_text, "%d/%b/%Y:%H:%M:%S %z"
                    ).astimezone(timezone.utc)
                    message = f'{ip} "{request}" {status}'

                elif source == "app":
                    obj = json.loads(line)
                    if not isinstance(obj, dict):
                        raise ValueError("app record is not an object")
                    timestamp = _parse_app_timestamp(obj["ts"])
                    message = f"{str(obj['level']).upper()} {obj['msg']}"
                    if "user" in obj:
                        message += f" user={obj['user']}"
                    if "doc_id" in obj:
                        message += f" doc_id={obj['doc_id']}"

                else:  # wazuh
                    match = WAZUH_RE.match(line)
                    if not match:
                        raise ValueError("malformed Wazuh line")
                    local_time = datetime.strptime(
                        match.group(1), "%Y-%m-%d %H:%M:%S"
                    )
                    timestamp = local_time.replace(
                        tzinfo=ZoneInfo("Africa/Cairo"), fold=0
                    ).astimezone(timezone.utc)
                    message = match.group(2)

                parsed_events.append((
                    timestamp, source, line_number, redact_text(str(message))
                ))
            except (ValueError, KeyError, TypeError, json.JSONDecodeError, OverflowError):
                errors.append(f"{source}:{line_number}")

    parsed_events.sort(key=lambda item: (
        item[0], SOURCE_ORDER[item[1]], item[2]
    ))

    result: list[Event] = []
    seen: set[tuple[datetime, str, str]] = set()
    for timestamp, source, _line_number, message in parsed_events:
        key = (timestamp, source, message)
        if key in seen:
            continue
        seen.add(key)
        result.append(Event(ts=timestamp, source=source, message=message))
    return result, errors

def render_markdown(events: list[Event]) -> str:
    lines = ["| Time (UTC) | Source | Event |", "|---|---|---|"]
    for event in events:
        stamp = event.ts.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        message = event.message.replace("|", r"\|")
        lines.append(f"| {stamp} | {event.source} | {message} |")
    return "\n".join(lines) + "\n"
