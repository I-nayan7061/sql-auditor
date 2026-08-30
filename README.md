# SQL Auditor (SQL Assessment Engine)

**Web Application Differential & Time-Based Security Assessment Engine**

A Python-based security auditing tool designed for defensive analysis and authorized testing of web applications. It uses multi-vector differential analysis, time-delay verification, and heuristic evaluation to detect anomalies that may indicate SQL injection (SQLi) vulnerabilities.

> [!CAUTION]
> **LEGAL & ETHICAL USE NOTICE**
> This tool is intended exclusively for authorized auditing, defensive analysis, and testing of systems you own or have explicit, documented permission to test. Unauthorized scanning of third-party systems is illegal and strictly prohibited.

---

## Key Features

*   **Baseline Benchmark:** Establishes normal target HTTP metrics (status code, latency, content length, body structure) prior to testing.
*   **Comprehensive Error Signature Matching:** Detects database error leaks across:
    *   MySQL / MariaDB
    *   PostgreSQL
    *   Microsoft SQL Server
    *   Oracle
    *   SQLite
    *   IBM DB2
    *   Generic SQL Engine Leaks
*   **Multi-Vector Syntax Probes:** Probes boundary handling using quotes, backticks, parenthesis closures, comment terminators (`--`, `/**/`), and arithmetic expressions.
*   **Boolean Differential Testing:** Compares paired TRUE vs. FALSE logic states (numeric, string quote, double quote, parenthesis, OR conditions) to uncover boolean-based blind vulnerabilities.
*   **Time-Based Blind SQLi Detection:** Sends database-specific sleep payloads (MySQL, PostgreSQL, MSSQL, Oracle) with **two-stage verification** to filter out transient network jitter.
*   **Configurable Heuristics:** Customizable thresholds for size divergence and content similarity comparisons via `difflib.SequenceMatcher`.
*   **Detailed JSON Reporting & Debug Logging:** Captures raw requests, response snippets, deltas, and heuristic scores in a structured JSON report, with optional verbose (`-v`) terminal debugging.

---

## Requirements

* Python 3.7+
* `requests>=2.31.0`

---

## Installation

1. Clone this repository:
   ```bash
   git clone https://github.com/I-nayan7061/sql-auditor.git
   cd sql-auditor
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

---

## Usage

By default, scanning is restricted to local environments (`localhost`, `127.0.0.1`, `::1`). To scan other authorized hosts, whitelist them with `--allow-host`.

### Basic Assessment

```bash
python main.py --target "http://localhost:8000/api/users?id=1"
```

### Automated Run with Legal Confirmation

Bypass the interactive authorization prompt using `--confirm-authorized`:

```bash
python main.py -t "http://localhost:8000/api/users?id=1" --confirm-authorized
```

### Whitelisting Remote Authorized Targets

```bash
python main.py -t "https://staging.example.com/search?q=test" --allow-host "staging.example.com" --confirm-authorized
```

### Verbose Mode & Custom Heuristic Thresholds

```bash
python main.py -t "http://localhost:8000/products?id=10" \
  --confirm-authorized \
  -v \
  --retries 3 \
  --timeout 10 \
  --size-threshold 0.40 \
  --similarity-threshold 0.65 \
  -o custom_report.json
```

---

## Command-Line Options

| Option | Shorthand | Default | Description |
| :--- | :--- | :--- | :--- |
| `--target` | `-t` | `None` | Target URL with query parameters to audit (prompts if omitted). |
| `--allow-host` | | `localhost, 127.0.0.1, ::1` | Whitelist additional authorized domains/IPs (repeatable). |
| `--timeout` | | `8` | Per-request timeout in seconds. |
| `--retries` | | `2` | Number of retries on request timeout. |
| `--verbose` | `-v` | `False` | Enable debug logging including raw HTTP request URLs and response previews. |
| `--size-threshold` | | `0.35` | Size divergence ratio threshold for anomaly detection. |
| `--similarity-threshold`| | `0.70` | Content similarity ratio below which an anomaly is flagged. |
| `--output` | `-o` | `assessment_report.json` | Path to save the JSON assessment report. |
| `--confirm-authorized`| | `False` | Confirm explicit legal authorization without interactive prompt. |

---

## Report & Output

The scanner provides real-time terminal output flagging anomalies:

```text
======================================================================
SQL ASSESSMENT REPORT FOR: http://localhost:8000/api/users?id=1
Total Probes:       21
Anomalies Flagged:  2
======================================================================
[NORMAL]  [id] Syntax Probe (Single Quote)    | HTTP: 200 | Delta: +0B
[ANOMALY] [id] Boolean Differential (...)     | HTTP: 200 | Delta: +240B
[ANOMALY] [id] Time-Based SQLi (MySQL Sleep)  | HTTP: 200 | Delta: +0B
```

A detailed JSON report (`assessment_report.json`) is generated containing:
* Baseline metrics (`status_code`, `response_time`, `response_size`)
* Probe-by-probe breakdown (`heuristics`, `raw_request`, `raw_response_snippet`, `db_error_matched`, deltas)
