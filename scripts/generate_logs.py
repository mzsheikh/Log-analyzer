#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
PATHS = [
    "/api/users",
    "/api/users/{id}",
    "/api/login",
    "/api/orders",
    "/api/orders/{id}",
    "/api/search?q={query}",
    "/health",
    "/static/app.js",
]
STATUSES = [200, 200, 200, 201, 204, 301, 400, 401, 403, 404, 429, 500, 502, 503]
USER_AGENTS = [
    "Mozilla/5.0",
    "curl/8.4.0",
    "Internal Worker/1.2",
    "Synthetic Monitor with spaces",
]
REFERRERS = [
    "-",
    "https://example.com/dashboard",
    "https://search.example.test/?q=logs with spaces",
]


def main() -> int:
    args = build_parser().parse_args()
    rng = random.Random(args.seed)
    lines = generate_lines(args.lines, rng)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} lines to {args.output}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate representative mixed-format web service logs.")
    parser.add_argument("--output", type=Path, default=Path("sample.log"), help="Destination log file.")
    parser.add_argument("--lines", type=positive_int, default=1000, help="Number of physical lines to write.")
    parser.add_argument("--seed", type=int, default=7, help="Random seed for reproducible logs.")
    return parser


def generate_lines(count: int, rng: random.Random) -> list[str]:
    lines: list[str] = []
    start = datetime(2024, 3, 15, 14, 23, 1, tzinfo=timezone.utc)

    while len(lines) < count:
        timestamp = start + timedelta(seconds=len(lines))
        roll = rng.random()
        if roll < 0.04:
            lines.append(make_malformed(timestamp, rng))
        elif roll < 0.10:
            lines.append(make_json_line(timestamp, rng))
        elif roll < 0.17:
            lines.append(make_alternate_timestamp_line(timestamp, rng))
        elif roll < 0.23:
            lines.append(make_missing_status_line(timestamp, rng))
        elif roll < 0.30:
            lines.append(make_extra_fields_line(timestamp, rng))
        else:
            lines.append(make_standard_line(timestamp, rng))

    return lines[:count]


def make_standard_line(timestamp: datetime, rng: random.Random) -> str:
    return " ".join(
        [
            iso(timestamp),
            random_ip(rng),
            rng.choice(METHODS),
            random_path(rng),
            str(rng.choice(STATUSES)),
            format_duration(rng),
        ]
    )


def make_alternate_timestamp_line(timestamp: datetime, rng: random.Random) -> str:
    timestamp_text = rng.choice(
        [
            timestamp.strftime("%Y/%m/%d %H:%M:%S"),
            timestamp.strftime("%d-%b-%Y %H:%M:%S"),
            str(int(timestamp.timestamp())),
        ]
    )
    return " ".join(
        [
            timestamp_text,
            random_ip(rng),
            rng.choice(METHODS),
            random_path(rng),
            str(rng.choice(STATUSES)),
            format_duration(rng),
        ]
    )


def make_missing_status_line(timestamp: datetime, rng: random.Random) -> str:
    fields = [iso(timestamp), random_ip(rng), rng.choice(METHODS), random_path(rng)]
    if rng.random() < 0.65:
        fields.append("-")
    fields.append(format_duration(rng))
    return " ".join(fields)


def make_extra_fields_line(timestamp: datetime, rng: random.Random) -> str:
    return (
        f"{iso(timestamp)} {random_ip(rng)} {rng.choice(METHODS)} {random_path(rng)} "
        f"{rng.choice(STATUSES)} {format_duration(rng)} "
        f"\"{rng.choice(USER_AGENTS)}\" \"{rng.choice(REFERRERS)}\" trace_id={rng.randrange(10**8):08d}"
    )


def make_json_line(timestamp: datetime, rng: random.Random) -> str:
    payload = {
        "timestamp": iso(timestamp),
        "client_ip": random_ip(rng),
        "method": rng.choice(METHODS),
        "path": random_path(rng),
        "status_code": rng.choice(STATUSES + ["-"]),
        "response_time": format_duration(rng),
        "user_agent": rng.choice(USER_AGENTS),
    }
    if rng.random() < 0.25:
        payload["request"] = f"{payload.pop('method')} {payload.pop('path')} HTTP/1.1"
    return json.dumps(payload, separators=(",", ":"))


def make_malformed(timestamp: datetime, rng: random.Random) -> str:
    return rng.choice(
        [
            "",
            "Traceback (most recent call last):",
            '  File "/app/server.py", line 42, in handle_request',
            f"{iso(timestamp)} partial-write",
            "DEBUG cache warmed successfully",
            "{not valid json",
        ]
    )


def random_ip(rng: random.Random) -> str:
    return rng.choice(
        [
            f"192.168.1.{rng.randrange(1, 255)}",
            f"10.0.0.{rng.randrange(1, 255)}",
            f"172.16.{rng.randrange(0, 32)}.{rng.randrange(1, 255)}",
            "2001:db8::42",
        ]
    )


def random_path(rng: random.Random) -> str:
    path = rng.choice(PATHS)
    path = path.replace("{id}", str(rng.randrange(1, 5000)))
    path = path.replace("{query}", rng.choice(["users", "checkout", "slow endpoint", "errors"]))
    return path


def format_duration(rng: random.Random) -> str:
    duration_ms = rng.choice([rng.randrange(10, 450), rng.randrange(500, 2500), rng.randrange(3000, 9000)])
    style = rng.choice(["ms", "seconds", "bare"])
    if style == "seconds":
        return f"{duration_ms / 1000:.3f}s"
    if style == "bare":
        return str(duration_ms)
    return f"{duration_ms}ms"


def iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed


if __name__ == "__main__":
    raise SystemExit(main())
