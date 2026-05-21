# Log Analyzer

A Python CLI for analyzing mixed-format web service logs. It streams a file line by line, parses the usable records, counts malformed/skipped lines, and reports endpoint traffic, error patterns, status classes, slow requests, client IPs, and format anomalies.

## Run on an existing log

From the repo root:

```bash
python3 -m log_analyzer /path/to/server.log
```

Useful options:

```bash
python3 -m log_analyzer /path/to/server.log --top 20
python3 -m log_analyzer /path/to/server.log --json
python3 -m log_analyzer /path/to/server.log --no-normalize
```

Runtime uses the Python standard library only and targets Python 3.8 or newer. No package install is required if you run with `python -m log_analyzer` from the repo root.

## Generate representative test data

```bash
python3 scripts/generate_logs.py --output sample.log --lines 1000 --seed 7
python3 -m log_analyzer sample.log
```

The generator includes normal text logs, alternate timestamp formats, seconds/bare-number durations, missing status codes, quoted extra fields, JSON log lines, blanks, and malformed stack-trace-like lines.

## Install the CLI command

Optional, if you want the `log-analyzer` console script:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
log-analyzer /path/to/server.log
```

## Run tests

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
```

## Output

The default text report includes:

- total, parsed, and skipped line counts
- source format counts (`text`, `json`)
- skipped-line reasons and samples
- anomalies such as missing status or missing duration
- status class and status code counts
- top client IPs
- busiest normalized endpoints with error rate, average latency, p95 latency, and max latency
- slowest individual requests

Use `--json` for machine-readable output.
