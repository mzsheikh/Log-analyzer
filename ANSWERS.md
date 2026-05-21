# Assessment Answers

## 1. How to run

Runtime requires Python 3.8 or newer and no third-party packages.

Analyze a log file from the repo root:

```bash
python3 -m log_analyzer /path/to/server.log
```

Generate a representative log and analyze it:

```bash
python3 scripts/generate_logs.py --output sample.log --lines 1000 --seed 7
python3 -m log_analyzer sample.log
```

Run tests:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
```

## 2. Stack choice

I chose a Python CLI with standard-library runtime dependencies because this task is mostly streaming text parsing, counters, and terminal reporting. Python keeps the parser readable, works on a fresh machine, and avoids making reviewers install a service, database, browser, or UI stack just to inspect an unknown log file.

A worse choice would have been a web dashboard or a pandas-first implementation. A dashboard would add setup friction unrelated to the core parsing problem, and pandas would encourage loading the whole file into memory before understanding malformed rows. Shell tools like awk/sed would also be brittle for quoted fields, JSON lines, and multiple timestamp formats.

## 3. One real edge case

The code handles status codes that are replaced with `-` or missing while still preserving the rest of the request. See `log_analyzer/parser.py:327-329`, where `-` is recorded as a `missing_status` anomaly, and `log_analyzer/parser.py:248-251`, where parsed entries with absent status/duration are kept and annotated instead of dropped.

Example:

```text
2024-03-15T14:23:04Z 192.168.1.42 GET /api/users/12 - 53ms
```

Without this handling, the parser could either skip a usable line or shift `53ms` into the wrong column. That would hide traffic from endpoint totals and make the report look cleaner than the input really was.

## 4. AI usage

I used Codex/GPT-5 (Extra High) in this coding session for the implementation. I asked it to build the Python CLI, tolerant parser, analyzer report, sample-log generator, pytest tests, README, and this answers file from the assessment prompt. 

This solution is completed with 15 mins reading, planning and brainstorming the problem, implemented in 3 mins with AI, 15 mins reviewing the code and 20 mins testing the code with the sample data.

The AI-produced direction included a package layout, parser/analyzer split, generator scenarios, and tests for malformed lines. I changed the parser behavior around incomplete records: instead of treating missing status or missing duration as fatal, the final code keeps records with a timestamp, method, and path, then records anomalies in the report. I made that change because the assessment emphasizes graceful degradation and not silently dropping data.

No other AI tools were used.

I actually specifically asked that choose a language and runtime, which are easy to setup and widely used on different cloud platforms such as AWS lambda functions, ECS, EC2 instances such as linux, mac or windows, Azure services, local machines. Also, since python is an iterpreted language I can debug a downloaded log file easily line by line, file by file. And python is very good with data, logs and supported on various platforms.

## 5. Honest gap

The latency percentiles store duration samples per endpoint and sort them when building the report. That is fine for the stated scale of a few hundred to a few hundred thousand lines, but it is not production-grade for multi-gigabyte logs with extremely high endpoint cardinality. With another day, I would replace that with a bounded streaming percentile approach and add stress tests for memory usage.
