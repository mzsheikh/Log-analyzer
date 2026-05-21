from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from heapq import heappop, heappush
from pathlib import Path
from typing import Any

from .parser import LogEntry, normalize_path, parse_line


@dataclass
class BadLineSample:
    line_number: int
    reason: str
    text: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "line_number": self.line_number,
            "reason": self.reason,
            "text": self.text,
        }


@dataclass
class EndpointStats:
    endpoint: str
    count: int = 0
    error_count: int = 0
    missing_status_count: int = 0
    duration_count: int = 0
    total_duration_ms: float = 0
    max_duration_ms: float | None = None
    durations_ms: list[float] = field(default_factory=list)
    methods: Counter[str] = field(default_factory=Counter)
    statuses: Counter[str] = field(default_factory=Counter)

    def add(self, entry: LogEntry) -> None:
        self.count += 1
        self.methods[entry.method] += 1

        if entry.status is None:
            self.missing_status_count += 1
            self.statuses["missing"] += 1
        else:
            self.statuses[str(entry.status)] += 1
            if entry.status >= 400:
                self.error_count += 1

        if entry.duration_ms is not None:
            self.duration_count += 1
            self.total_duration_ms += entry.duration_ms
            self.durations_ms.append(entry.duration_ms)
            if self.max_duration_ms is None or entry.duration_ms > self.max_duration_ms:
                self.max_duration_ms = entry.duration_ms

    @property
    def avg_duration_ms(self) -> float | None:
        if self.duration_count == 0:
            return None
        return self.total_duration_ms / self.duration_count

    @property
    def p95_duration_ms(self) -> float | None:
        return percentile(self.durations_ms, 95)

    @property
    def error_rate(self) -> float:
        if self.count == 0:
            return 0
        return self.error_count / self.count

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "count": self.count,
            "error_count": self.error_count,
            "error_rate": round(self.error_rate, 4),
            "missing_status_count": self.missing_status_count,
            "duration_count": self.duration_count,
            "avg_duration_ms": _round_or_none(self.avg_duration_ms),
            "p95_duration_ms": _round_or_none(self.p95_duration_ms),
            "max_duration_ms": _round_or_none(self.max_duration_ms),
            "methods": dict(self.methods.most_common()),
            "statuses": dict(self.statuses.most_common()),
        }


@dataclass
class SlowRequest:
    line_number: int
    timestamp: datetime
    ip: str | None
    method: str
    path: str
    status: int | None
    duration_ms: float

    @classmethod
    def from_entry(cls, entry: LogEntry) -> "SlowRequest":
        if entry.duration_ms is None:
            raise ValueError("slow request requires duration_ms")
        return cls(
            line_number=entry.line_number,
            timestamp=entry.timestamp,
            ip=entry.ip,
            method=entry.method,
            path=entry.path,
            status=entry.status,
            duration_ms=entry.duration_ms,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "line_number": self.line_number,
            "timestamp": self.timestamp.isoformat(),
            "ip": self.ip,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 3),
        }


@dataclass
class AnalysisReport:
    file_path: str
    total_lines: int
    parsed_lines: int
    skipped_lines: int
    skipped_reasons: Counter[str]
    anomalies: Counter[str]
    source_formats: Counter[str]
    methods: Counter[str]
    status_codes: Counter[str]
    status_classes: Counter[str]
    client_ips: Counter[str]
    endpoints: list[EndpointStats]
    slowest_requests: list[SlowRequest]
    bad_line_samples: list[BadLineSample]
    first_timestamp: datetime | None
    last_timestamp: datetime | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "total_lines": self.total_lines,
            "parsed_lines": self.parsed_lines,
            "skipped_lines": self.skipped_lines,
            "parsed_ratio": round(self.parsed_lines / self.total_lines, 4) if self.total_lines else 0,
            "first_timestamp": self.first_timestamp.isoformat() if self.first_timestamp else None,
            "last_timestamp": self.last_timestamp.isoformat() if self.last_timestamp else None,
            "skipped_reasons": dict(self.skipped_reasons.most_common()),
            "anomalies": dict(self.anomalies.most_common()),
            "source_formats": dict(self.source_formats.most_common()),
            "methods": dict(self.methods.most_common()),
            "status_codes": dict(self.status_codes.most_common()),
            "status_classes": dict(self.status_classes.most_common()),
            "client_ips": dict(self.client_ips.most_common()),
            "top_endpoints": [endpoint.to_dict() for endpoint in self.endpoints],
            "slowest_requests": [request.to_dict() for request in self.slowest_requests],
            "bad_line_samples": [sample.to_dict() for sample in self.bad_line_samples],
        }


def analyze_file(
    path: str | Path,
    *,
    top_n: int = 10,
    normalize_endpoints: bool = True,
    sample_bad_lines: int = 5,
) -> AnalysisReport:
    file_path = Path(path)
    endpoint_stats: dict[str, EndpointStats] = defaultdict(lambda: EndpointStats(endpoint=""))
    skipped_reasons: Counter[str] = Counter()
    anomalies: Counter[str] = Counter()
    source_formats: Counter[str] = Counter()
    methods: Counter[str] = Counter()
    status_codes: Counter[str] = Counter()
    status_classes: Counter[str] = Counter()
    client_ips: Counter[str] = Counter()
    slowest_heap: list[tuple[float, int, SlowRequest]] = []
    bad_line_samples: list[BadLineSample] = []

    total_lines = 0
    parsed_lines = 0
    first_timestamp: datetime | None = None
    last_timestamp: datetime | None = None

    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            total_lines += 1
            parsed = parse_line(raw_line, line_number=line_number)

            if parsed.entry is None:
                reason = parsed.skipped_reason or "unknown"
                skipped_reasons[reason] += 1
                anomalies.update(parsed.anomalies)
                if len(bad_line_samples) < sample_bad_lines:
                    bad_line_samples.append(
                        BadLineSample(line_number=line_number, reason=reason, text=raw_line.rstrip("\n")[:240])
                    )
                continue

            entry = parsed.entry
            parsed_lines += 1
            anomalies.update(entry.anomalies)
            source_formats[entry.source_format] += 1
            methods[entry.method] += 1

            first_timestamp = min(first_timestamp, entry.timestamp) if first_timestamp else entry.timestamp
            last_timestamp = max(last_timestamp, entry.timestamp) if last_timestamp else entry.timestamp

            if entry.ip:
                client_ips[entry.ip] += 1

            if entry.status is None:
                status_codes["missing"] += 1
                status_classes["missing"] += 1
            else:
                status_codes[str(entry.status)] += 1
                status_classes[_status_class(entry.status)] += 1

            endpoint = normalize_path(entry.path) if normalize_endpoints else entry.path
            stats = endpoint_stats[endpoint]
            if not stats.endpoint:
                stats.endpoint = endpoint
            stats.add(entry)

            if entry.duration_ms is not None:
                slow_request = SlowRequest.from_entry(entry)
                item = (entry.duration_ms, entry.line_number, slow_request)
                heappush(slowest_heap, item)
                if len(slowest_heap) > top_n:
                    heappop(slowest_heap)

    endpoints = sorted(endpoint_stats.values(), key=lambda item: (-item.count, -item.error_count, item.endpoint))[:top_n]
    slowest_requests = [
        request for _, _, request in sorted(slowest_heap, key=lambda item: (-item[0], item[1]))
    ]

    return AnalysisReport(
        file_path=str(file_path),
        total_lines=total_lines,
        parsed_lines=parsed_lines,
        skipped_lines=total_lines - parsed_lines,
        skipped_reasons=skipped_reasons,
        anomalies=anomalies,
        source_formats=source_formats,
        methods=methods,
        status_codes=status_codes,
        status_classes=status_classes,
        client_ips=client_ips,
        endpoints=endpoints,
        slowest_requests=slowest_requests,
        bad_line_samples=bad_line_samples,
        first_timestamp=first_timestamp,
        last_timestamp=last_timestamp,
    )


def percentile(values: list[float], percent: int) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, round((percent / 100) * (len(ordered) - 1))))
    return ordered[rank]


def _status_class(status: int) -> str:
    if 100 <= status <= 599:
        return f"{status // 100}xx"
    return "other"


def _round_or_none(value: float | None) -> float | None:
    if value is None:
        return None
    return round(value, 3)
