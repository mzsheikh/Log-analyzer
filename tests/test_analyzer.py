import json

from log_analyzer.analyzer import analyze_file
from log_analyzer.cli import main


def test_analyze_file_counts_skips_anomalies_and_endpoint_stats(tmp_path) -> None:
    log_file = tmp_path / "mixed.log"
    log_file.write_text(
        "\n".join(
            [
                "2024-03-15T14:23:01Z 192.168.1.42 GET /api/users/12 200 142ms",
                "2024/03/15 14:23:02 192.168.1.42 GET /api/users/13 - 0.050s",
                '{"timestamp":"2024-03-15T14:23:03Z","client_ip":"10.0.0.7",'
                '"method":"POST","path":"/api/login","status_code":401,"response_time":"89ms"}',
                "Traceback (most recent call last):",
                "",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = analyze_file(log_file, top_n=5)

    assert report.total_lines == 5
    assert report.parsed_lines == 3
    assert report.skipped_lines == 2
    assert report.skipped_reasons["missing_timestamp"] == 1
    assert report.skipped_reasons["blank"] == 1
    assert report.anomalies["missing_status"] == 1
    assert report.source_formats["text"] == 2
    assert report.source_formats["json"] == 1
    assert report.status_codes["missing"] == 1

    endpoints = {endpoint.endpoint: endpoint for endpoint in report.endpoints}
    assert endpoints["/api/users/{id}"].count == 2
    assert endpoints["/api/users/{id}"].missing_status_count == 1
    assert endpoints["/api/login"].error_count == 1


def test_cli_json_output(tmp_path, capsys) -> None:
    log_file = tmp_path / "sample.log"
    log_file.write_text("2024-03-15T14:23:01Z 10.0.0.1 GET /health 200 10ms\n", encoding="utf-8")

    exit_code = main([str(log_file), "--json"])
    output = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert output["total_lines"] == 1
    assert output["parsed_lines"] == 1
    assert output["top_endpoints"][0]["endpoint"] == "/health"
