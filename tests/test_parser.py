from datetime import timezone

from log_analyzer.parser import normalize_path, parse_line


def test_parses_standard_line() -> None:
    parsed = parse_line("2024-03-15T14:23:01Z 192.168.1.42 GET /api/users 200 142ms", 1)

    assert parsed.entry is not None
    assert parsed.entry.timestamp.tzinfo == timezone.utc
    assert parsed.entry.ip == "192.168.1.42"
    assert parsed.entry.method == "GET"
    assert parsed.entry.path == "/api/users"
    assert parsed.entry.status == 200
    assert parsed.entry.duration_ms == 142


def test_parses_alternate_timestamp_and_second_duration() -> None:
    parsed = parse_line("2024/03/15 14:23:01 10.0.0.7 POST /api/login 401 0.089s", 2)

    assert parsed.entry is not None
    assert parsed.entry.method == "POST"
    assert parsed.entry.status == 401
    assert parsed.entry.duration_ms == 89


def test_parses_epoch_timestamp_and_bare_duration() -> None:
    parsed = parse_line("1710512581 10.0.0.7 GET /api/users/12 200 53", 3)

    assert parsed.entry is not None
    assert parsed.entry.timestamp.year == 2024
    assert parsed.entry.status == 200
    assert parsed.entry.duration_ms == 53


def test_preserves_missing_status_as_anomaly() -> None:
    parsed = parse_line("2024-03-15T14:23:04Z 192.168.1.42 GET /api/users/12 - 53ms", 4)

    assert parsed.entry is not None
    assert parsed.entry.status is None
    assert parsed.entry.duration_ms == 53
    assert "missing_status" in parsed.entry.anomalies


def test_parses_quoted_extra_fields_without_confusing_columns() -> None:
    parsed = parse_line(
        '2024-03-15T14:23:05Z 10.0.0.9 GET /api/search?q=slow 500 2.500s '
        '"Synthetic Monitor with spaces" "https://example.test/a path"',
        5,
    )

    assert parsed.entry is not None
    assert parsed.entry.path == "/api/search?q=slow"
    assert parsed.entry.status == 500
    assert parsed.entry.duration_ms == 2500


def test_parses_json_request_line() -> None:
    parsed = parse_line(
        '{"timestamp":"2024-03-15T14:23:06Z","client_ip":"10.0.0.2",'
        '"request":"PATCH /api/orders/123 HTTP/1.1","status_code":503,"response_time_ms":701}',
        6,
    )

    assert parsed.entry is not None
    assert parsed.entry.source_format == "json"
    assert parsed.entry.method == "PATCH"
    assert parsed.entry.path == "/api/orders/123"
    assert parsed.entry.status == 503
    assert parsed.entry.duration_ms == 701


def test_malformed_line_is_skipped_with_reason() -> None:
    parsed = parse_line("Traceback (most recent call last):", 7)

    assert parsed.entry is None
    assert parsed.skipped_reason == "missing_timestamp"


def test_normalize_path_collapses_high_cardinality_segments() -> None:
    assert normalize_path("/api/users/123?verbose=true") == "/api/users/{id}"
    assert normalize_path("/api/orders/550e8400-e29b-41d4-a716-446655440000") == "/api/orders/{id}"
