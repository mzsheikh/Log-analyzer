from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from datetime import datetime, timezone
from http import HTTPStatus
from typing import Any, Iterable, Mapping

HTTP_METHODS = {
    "GET",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "TRACE",
    "CONNECT",
}

KNOWN_STATUS_CODES = {status.value for status in HTTPStatus}
STATUS_KEYS = {"status", "status_code", "code", "http_status"}
DURATION_KEYS = {
    "duration",
    "duration_ms",
    "elapsed",
    "elapsed_ms",
    "latency",
    "latency_ms",
    "response_time",
    "response_time_ms",
    "time_ms",
}
TIMESTAMP_KEYS = ("timestamp", "@timestamp", "time", "ts", "date", "datetime")
IP_KEYS = ("ip", "client_ip", "remote_addr", "remoteAddress", "client", "host")
METHOD_KEYS = ("method", "http_method", "verb")
PATH_KEYS = ("path", "url", "uri", "route", "request_uri")
REQUEST_KEYS = ("request", "request_line", "requestLine")

_BARE_NUMBER_RE = re.compile(r"^\d+(?:\.\d+)?$")
_DURATION_RE = re.compile(
    r"^(?P<value>\d+(?:\.\d+)?)(?P<unit>ms|msec|s|sec|secs|second|seconds|us|usec)?$",
    re.IGNORECASE,
)
_STATUS_RE = re.compile(r"^\d{3}$")
_IPISH_RE = re.compile(r"^[0-9a-fA-F:.]+$")
_UUIDISH_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


@dataclass(frozen=True)
class LogEntry:
    line_number: int
    timestamp: datetime
    ip: str | None
    method: str
    path: str
    status: int | None
    duration_ms: float | None
    source_format: str
    anomalies: tuple[str, ...]
    raw_line: str


@dataclass(frozen=True)
class ParsedLine:
    entry: LogEntry | None
    skipped_reason: str | None = None
    anomalies: tuple[str, ...] = ()


def parse_line(raw_line: str, line_number: int = 0) -> ParsedLine:
    """Parse one log line without raising on malformed input."""

    line = raw_line.rstrip("\n")
    stripped = line.strip()
    if not stripped:
        return ParsedLine(entry=None, skipped_reason="blank", anomalies=("blank_line",))

    if stripped.startswith("{"):
        return _parse_json_line(stripped, line_number=line_number, raw_line=line)

    return _parse_text_line(stripped, line_number=line_number, raw_line=line)


def normalize_path(path: str) -> str:
    """Collapse high-cardinality IDs so endpoint summaries stay useful."""

    without_query = path.split("?", 1)[0]
    if not without_query:
        return "/"

    parts = without_query.split("/")
    normalized: list[str] = []
    for part in parts:
        if not part:
            normalized.append(part)
        elif part.isdigit() or _UUIDISH_RE.fullmatch(part) or _looks_like_hex_id(part):
            normalized.append("{id}")
        else:
            normalized.append(part)
    return "/".join(normalized) or "/"


def parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, bool):
        return None

    if isinstance(value, (int, float)):
        return _timestamp_from_epoch(float(value))

    if value is None:
        return None

    text = str(value).strip().strip("[]")
    if not text:
        return None

    if _BARE_NUMBER_RE.fullmatch(text):
        return _timestamp_from_epoch(float(text))

    iso_text = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(iso_text)
    except ValueError:
        parsed = None
    if parsed is not None:
        return _ensure_timezone(parsed)

    for fmt in (
        "%Y/%m/%d %H:%M:%S",
        "%d-%b-%Y %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
    ):
        try:
            return _ensure_timezone(datetime.strptime(text, fmt))
        except ValueError:
            continue

    return None


def parse_duration_ms(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None

    if isinstance(value, (int, float)):
        duration = float(value)
        return duration if duration >= 0 else None

    text = str(value).strip().strip(",;")
    if "=" in text:
        _, text = text.split("=", 1)
        text = text.strip().strip(",;")

    if not text or text == "-":
        return None

    match = _DURATION_RE.fullmatch(text)
    if not match:
        return None

    duration = float(match.group("value"))
    if duration < 0:
        return None

    unit = (match.group("unit") or "ms").lower()
    if unit in {"s", "sec", "secs", "second", "seconds"}:
        return duration * 1000
    if unit in {"us", "usec"}:
        return duration / 1000
    return duration


def _parse_json_line(line: str, *, line_number: int, raw_line: str) -> ParsedLine:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return ParsedLine(entry=None, skipped_reason="json_decode_error", anomalies=("json_decode_error",))

    if not isinstance(payload, dict):
        return ParsedLine(entry=None, skipped_reason="json_not_object", anomalies=("json_not_object",))

    anomalies: list[str] = []
    timestamp = parse_timestamp(_first_present(payload, TIMESTAMP_KEYS))
    if timestamp is None:
        return ParsedLine(entry=None, skipped_reason="missing_timestamp", anomalies=("missing_timestamp",))

    request_line = _first_string(payload, REQUEST_KEYS)
    request_parts = _parse_request_line(request_line) if request_line else None

    method = _normalize_method(_first_string(payload, METHOD_KEYS))
    path = _first_string(payload, PATH_KEYS)
    if request_parts is not None:
        method = method or request_parts[0]
        path = path or request_parts[1]

    if method is None or path is None:
        return ParsedLine(entry=None, skipped_reason="missing_request", anomalies=("missing_request",))

    status = _parse_status_from_payload(payload)
    duration_ms = _parse_duration_from_payload(payload)

    if status is None:
        _append_once(anomalies, "missing_status")
    if duration_ms is None:
        _append_once(anomalies, "missing_duration")

    entry = LogEntry(
        line_number=line_number,
        timestamp=timestamp,
        ip=_first_string(payload, IP_KEYS),
        method=method,
        path=path,
        status=status,
        duration_ms=duration_ms,
        source_format="json",
        anomalies=tuple(anomalies),
        raw_line=raw_line,
    )
    return ParsedLine(entry=entry, anomalies=entry.anomalies)


def _parse_text_line(line: str, *, line_number: int, raw_line: str) -> ParsedLine:
    anomalies: list[str] = []
    try:
        tokens = shlex.split(line)
    except ValueError:
        tokens = line.split()
        _append_once(anomalies, "unbalanced_quotes")

    timestamp_index, timestamp = _consume_timestamp(tokens)
    if timestamp is None:
        return ParsedLine(entry=None, skipped_reason="missing_timestamp", anomalies=("missing_timestamp", *anomalies))

    request = _parse_request_tokens(tokens[timestamp_index:], anomalies)
    if request is None:
        return ParsedLine(entry=None, skipped_reason="missing_request", anomalies=("missing_request", *anomalies))

    method, path, ip, remaining = request
    status, duration_ms = _parse_status_and_duration(remaining, anomalies)

    if status is None:
        _append_once(anomalies, "missing_status")
    if duration_ms is None:
        _append_once(anomalies, "missing_duration")

    entry = LogEntry(
        line_number=line_number,
        timestamp=timestamp,
        ip=ip,
        method=method,
        path=path,
        status=status,
        duration_ms=duration_ms,
        source_format="text",
        anomalies=tuple(anomalies),
        raw_line=raw_line,
    )
    return ParsedLine(entry=entry, anomalies=entry.anomalies)


def _consume_timestamp(tokens: list[str]) -> tuple[int, datetime | None]:
    for width in (3, 2, 1):
        if len(tokens) < width:
            continue
        candidate = " ".join(tokens[:width])
        parsed = parse_timestamp(candidate)
        if parsed is not None:
            return width, parsed
    return 0, None


def _parse_request_tokens(
    tokens: list[str], anomalies: list[str]
) -> tuple[str, str, str | None, list[str]] | None:
    for index, token in enumerate(tokens):
        request_line = _parse_request_line(token)
        if request_line is not None:
            ip = _ip_before(tokens, index)
            method, path = request_line
            return method, path, ip, tokens[index + 1 :]

    method_index = next((idx for idx, token in enumerate(tokens) if _normalize_method(token) is not None), None)
    if method_index is None:
        return None

    if len(tokens) <= method_index + 1:
        _append_once(anomalies, "missing_path")
        return None

    method = _normalize_method(tokens[method_index])
    path = tokens[method_index + 1]
    if method is None or not path or path == "-":
        return None

    return method, path, _ip_before(tokens, method_index), tokens[method_index + 2 :]


def _parse_status_and_duration(tokens: list[str], anomalies: list[str]) -> tuple[int | None, float | None]:
    status: int | None = None
    duration_ms: float | None = None

    for index, token in enumerate(tokens):
        if status is not None and duration_ms is not None:
            break

        key, value = _split_key_value(token)
        if key is not None:
            key = key.lower()
            if status is None and key in STATUS_KEYS:
                if value == "-":
                    _append_once(anomalies, "missing_status")
                else:
                    status = _parse_status_value(value)
                continue
            if duration_ms is None and key in DURATION_KEYS:
                duration_ms = parse_duration_ms(value)
                continue

        cleaned = token.strip().strip(",;")
        if status is None and cleaned == "-":
            _append_once(anomalies, "missing_status")
            continue

        if status is None:
            candidate_status = _parse_status_value(cleaned)
            if candidate_status is not None and _status_wins_ambiguity(candidate_status, tokens[index + 1 :]):
                status = candidate_status
                continue

        if duration_ms is None:
            candidate_duration = parse_duration_ms(cleaned)
            if candidate_duration is not None:
                duration_ms = candidate_duration

    return status, duration_ms


def _parse_status_from_payload(payload: Mapping[str, Any]) -> int | None:
    for key in STATUS_KEYS:
        if key not in payload:
            continue
        value = payload[key]
        if value in (None, "-"):
            return None
        return _parse_status_value(value)
    return None


def _parse_duration_from_payload(payload: Mapping[str, Any]) -> float | None:
    for key in DURATION_KEYS:
        if key not in payload:
            continue
        return parse_duration_ms(payload[key])
    return None


def _parse_request_line(value: str | None) -> tuple[str, str] | None:
    if not value:
        return None
    parts = value.split()
    if len(parts) < 2:
        return None
    method = _normalize_method(parts[0])
    if method is None:
        return None
    return method, parts[1]


def _normalize_method(value: str | None) -> str | None:
    if not value:
        return None
    method = value.upper()
    return method if method in HTTP_METHODS else None


def _parse_status_value(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None

    text = str(value).strip().strip(",;")
    if "=" in text:
        _, text = text.split("=", 1)
        text = text.strip().strip(",;")

    if not _STATUS_RE.fullmatch(text):
        return None

    status = int(text)
    return status if 100 <= status <= 599 else None


def _status_wins_ambiguity(status: int, remaining_tokens: Iterable[str]) -> bool:
    if status in KNOWN_STATUS_CODES or 400 <= status <= 599:
        return True
    return any(parse_duration_ms(token) is not None for token in remaining_tokens)


def _timestamp_from_epoch(value: float) -> datetime | None:
    if value <= 0:
        return None
    if value > 10_000_000_000:
        value = value / 1000
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _ensure_timezone(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _first_present(payload: Mapping[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        if key in payload:
            return payload[key]
    return None


def _first_string(payload: Mapping[str, Any], keys: Iterable[str]) -> str | None:
    value = _first_present(payload, keys)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _split_key_value(token: str) -> tuple[str | None, str]:
    if "=" not in token:
        return None, token
    key, value = token.split("=", 1)
    return key.strip(), value.strip()


def _ip_before(tokens: list[str], index: int) -> str | None:
    for token in reversed(tokens[:index]):
        cleaned = token.strip("[]")
        if cleaned in {"-", ""}:
            continue
        if _IPISH_RE.fullmatch(cleaned) or "." in cleaned:
            return cleaned
    return None


def _looks_like_hex_id(part: str) -> bool:
    if len(part) < 8:
        return False
    return all(char in "0123456789abcdefABCDEF" for char in part)


def _append_once(values: list[str], value: str) -> None:
    if value not in values:
        values.append(value)
