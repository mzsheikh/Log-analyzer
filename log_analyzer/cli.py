from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .analyzer import AnalysisReport, analyze_file


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = analyze_file(
            args.log_file,
            top_n=args.top,
            normalize_endpoints=not args.no_normalize,
            sample_bad_lines=args.samples,
        )
    except FileNotFoundError:
        print(f"error: log file not found: {args.log_file}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: could not read {args.log_file}: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(render_text_report(report, top_n=args.top))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-analyzer",
        description="Analyze mixed-format web service logs without crashing on malformed lines.",
    )
    parser.add_argument("log_file", type=Path, help="Path to the log file to analyze.")
    parser.add_argument("--top", type=_positive_int, default=10, help="Number of endpoints/slow requests to show.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON instead of text.")
    parser.add_argument("--no-normalize", action="store_true", help="Do not collapse numeric/UUID path segments.")
    parser.add_argument("--samples", type=_non_negative_int, default=5, help="Malformed-line samples to include.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def render_text_report(report: AnalysisReport, *, top_n: int) -> str:
    lines: list[str] = []
    parsed_pct = (report.parsed_lines / report.total_lines * 100) if report.total_lines else 0
    skipped_pct = (report.skipped_lines / report.total_lines * 100) if report.total_lines else 0

    lines.append("Log Analyzer Report")
    lines.append(f"File: {report.file_path}")
    lines.append(
        f"Lines: {report.total_lines} total | {report.parsed_lines} parsed ({parsed_pct:.1f}%) | "
        f"{report.skipped_lines} skipped ({skipped_pct:.1f}%)"
    )
    lines.append(f"Time range: {_fmt_time(report.first_timestamp)} to {_fmt_time(report.last_timestamp)}")
    lines.append("")

    lines.extend(_counter_section("Formats", report.source_formats))
    lines.extend(_counter_section("Skipped lines", report.skipped_reasons))
    lines.extend(_counter_section("Anomalies", report.anomalies))
    lines.extend(_counter_section("Status classes", report.status_classes))
    lines.extend(_counter_section("Top status codes", report.status_codes, limit=top_n))
    lines.extend(_counter_section("Top client IPs", report.client_ips, limit=top_n))

    lines.append(f"Top {top_n} endpoints")
    endpoint_rows = [
        [
            endpoint.endpoint,
            endpoint.count,
            f"{endpoint.error_rate * 100:.1f}%",
            _fmt_ms(endpoint.avg_duration_ms),
            _fmt_ms(endpoint.p95_duration_ms),
            _fmt_ms(endpoint.max_duration_ms),
            ", ".join(method for method, _ in endpoint.methods.most_common(3)),
        ]
        for endpoint in report.endpoints
    ]
    lines.extend(_table(["endpoint", "count", "error_rate", "avg_ms", "p95_ms", "max_ms", "methods"], endpoint_rows))
    lines.append("")

    lines.append(f"Top {top_n} slowest requests")
    slow_rows = [
        [
            request.line_number,
            _fmt_time(request.timestamp),
            request.ip or "-",
            request.method,
            request.path,
            request.status if request.status is not None else "-",
            f"{request.duration_ms:.1f}",
        ]
        for request in report.slowest_requests
    ]
    lines.extend(_table(["line", "timestamp", "ip", "method", "path", "status", "duration_ms"], slow_rows))
    lines.append("")

    if report.bad_line_samples:
        lines.append("Malformed/Skipped samples")
        sample_rows = [[sample.line_number, sample.reason, sample.text] for sample in report.bad_line_samples]
        lines.extend(_table(["line", "reason", "text"], sample_rows))
        lines.append("")

    return "\n".join(lines).rstrip()


def _counter_section(title: str, counter: Counter[str], *, limit: int | None = None) -> list[str]:
    lines = [title]
    rows = [[key, value] for key, value in counter.most_common(limit)]
    lines.extend(_table(["value", "count"], rows) if rows else ["  none"])
    lines.append("")
    return lines


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    if not rows:
        return ["  none"]

    rendered_rows = [[str(cell) for cell in row] for row in rows]
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rendered_rows))
        for index in range(len(headers))
    ]

    output = ["  " + "  ".join(header.ljust(widths[index]) for index, header in enumerate(headers))]
    output.append("  " + "  ".join("-" * width for width in widths))
    for row in rendered_rows:
        output.append("  " + "  ".join(row[index].ljust(widths[index]) for index in range(len(headers))))
    return output


def _fmt_time(value: Any) -> str:
    if value is None:
        return "-"
    return value.isoformat()


def _fmt_ms(value: float | None) -> str:
    if value is None:
        return "-"
    return f"{value:.1f}"


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed


def _non_negative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be at least 0")
    return parsed
