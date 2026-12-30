# SQL Auditor (SQL Assessment Engine)

**Web Application Differential, Time-Based & Heuristic Security Assessment Engine**

A Python-based security auditing tool designed for defensive analysis and authorized testing of web applications. It uses multi-vector differential analysis, statistical baseline calibration, time-delay verification, and heuristic evaluation to detect anomalies that may indicate SQL injection (SQLi) vulnerabilities.

> [!CAUTION]
> **LEGAL & ETHICAL USE NOTICE**
> This tool is intended exclusively for authorized auditing, defensive analysis, and testing of systems you own or have explicit, documented permission to test. Unauthorized scanning of third-party systems is illegal and strictly prohibited.

---

## Key Features

*   **Multi-Sample Statistical Baseline:** Establishes normal target HTTP metrics (status code, average latency, standard deviation $\sigma$, stability ratio) over 3 pre-flight samples to suppress false positives on dynamic pages.
*   **Port-Aware Host Whitelisting & Redirect Protection:** Normalizes allowed hosts and targets with port enforcement (e.g., `--allow-host staging.example.com:8080` permits only port `8080`, while bare hosts like `localhost` permit any port) and blocks out-of-scope HTTP redirects.
*   **Comprehensive Error Signature Matching:** Detects database error leaks across:
    *   MySQL / MariaDB
    *   PostgreSQL
    *   Microsoft SQL Server
    *   Oracle
    *   SQLite
    *   IBM DB2
    *   Generic SQL Engine Leaks
*   **Multi-Vector Syntax Probes:** Probes boundary handling using quotes, backticks, parenthesis closures, comment terminators (`'--`, `/**/`), and arithmetic expressions.
*   **Boolean Differential Testing:** Compares paired TRUE vs. FALSE logic states (numeric, string quote, double quote, parenthesis, OR conditions) using calibrated thresholds, two-stage confirmation, and error inspection across both responses.
*   **Time-Based Blind SQLi Detection:** Sends database-specific sleep payloads (MySQL, PostgreSQL, MSSQL, Oracle) with **dynamic timeout handling**, **jitter-aware delay thresholds**, **single-attempt timing**, and **two-stage verification** (treating timeouts as inconclusive rather than confirmed SQLi).
*   **Non-Destructive UNION Assessment:** Tests column enumeration (single-column NULL-padded and multi-marker column discovery) and marker reflection **outside echoed input** with two-stage confirmation.
*   **Standalone HTML & JSON Reporting:** Exports detailed JSON results and generates XSS-escaped standalone HTML reports with metric summary cards and expandable probe detail panels.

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

### Automated Run with Legal Confirmation & HTML Report

```bash
python main.py -t "http://localhost:8000/api/users?id=1" \
  --confirm-authorized \
  --html report.html \
  -o assessment_report.json
```

### Whitelisting Remote Authorized Targets

```bash
python main.py -t "https://staging.example.com:8080/search?q=test" \
  --allow-host "staging.example.com:8080" \
  --confirm-authorized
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
  --html audit_report.html
```

---

## Command-Line Options

| Option | Shorthand | Default | Description |
| :--- | :--- | :--- | :--- |
| `--target` | `-t` | `None` | Target URL with query parameters to audit (prompts if omitted). |
| `--allow-host` | | `localhost, 127.0.0.1, ::1` | Whitelist additional authorized domains/IPs (repeatable). |
| `--timeout` | | `8` | Per-request base timeout in seconds. |
| `--retries` | | `2` | Number of retries on request timeout. |
| `--verbose` | `-v` | `False` | Enable debug logging including raw HTTP request URLs and response previews. |
| `--size-threshold` | | `0.35` | Size divergence ratio threshold for anomaly detection. |
| `--similarity-threshold`| | `0.70` | Content similarity ratio below which an anomaly is flagged. |
| `--output` | `-o` | `assessment_report.json` | Path to save the JSON assessment report. |
| `--html` | | `None` | Optional path to generate a standalone HTML report. |
| `--confirm-authorized`| | `False` | Confirm explicit legal authorization without interactive prompt. |

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Report & Output

The scanner provides real-time terminal output flagging anomalies:

```text
======================================================================
SQL ASSESSMENT REPORT FOR: http://localhost:8000/api/users?id=1
Total Probes:       22
Anomalies Flagged:  2
======================================================================
[NORMAL]  [id] Syntax Probe (Single Quote)      | HTTP: 200 | Delta: +0B
[ANOMALY] [id] Boolean Differential (...)       | HTTP: 200 | Delta: +240B
[ANOMALY] [id] Time-Based SQLi (MySQL Sleep)    | HTTP: 200 | Delta: +0B
[NORMAL]  [id] UNION Technique Assessment       | HTTP: 200 | Delta: +0B
```
