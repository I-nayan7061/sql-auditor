# SQL Auditor (SQL Assessment Engine)

**Web Application Differential Security Assessment Engine**

A Python-based security auditing tool designed for defensive analysis and authorized testing of web applications. It uses differential analysis and heuristic evaluation to detect anomalies that may indicate SQL injection (SQLi) vulnerabilities.

> [!CAUTION]
> **LEGAL & ETHICAL USE NOTICE**
> This tool is intended exclusively for authorized auditing, defensive analysis, and testing of systems you own or have explicit, documented permission to test. Unauthorized scanning of third-party systems is illegal and strictly prohibited.

## Features

*   **Baseline Establishment:** Evaluates the target URL's normal behavior (status code, response time, response size) before running probes.
*   **Database Error Detection:** Matches response bodies against known error signatures for MySQL, PostgreSQL, Microsoft SQL Server, Oracle, and SQLite.
*   **Heuristic Analysis:** Detects anomalies based on syntax errors, status code divergence, response size changes, time delays, and content similarity drops.
*   **Boolean Differential Testing:** Evaluates TRUE vs. FALSE logic conditions to identify blind SQL injection vulnerabilities.
*   **Detailed JSON Reporting:** Generates comprehensive assessment reports in JSON format for further integration and analysis.

## Requirements

* Python 3.7+
* `requests>=2.31.0`

## Installation

1. Clone this repository or download the source code.
2. Install the required dependencies using `pip`:

```bash
pip install -r requirements.txt
```

## Usage

By default, the tool restricts scanning to local environments (`localhost`, `127.0.0.1`, `::1`). To scan other authorized remote hosts, you must explicitly whitelist them using the `--allow-host` parameter.

### Basic Example

```bash
python main.py --target "http://localhost:8000/api/users?id=1"
```

You will be prompted to confirm that you have explicit permission to test the target. You can bypass this prompt for automation by using the `--confirm-authorized` flag.

```bash
python main.py -t "http://localhost:8000/api/users?id=1" --confirm-authorized
```

### Whitelisting Remote Hosts

If you have permission to test a remote domain, add it to the allowed list:

```bash
python main.py -t "https://staging.example.com/search?q=test" --allow-host "staging.example.com" --confirm-authorized
```

### Command Line Arguments

*   `-t, --target`: Target URL with query parameters to audit. (If omitted, the script will prompt for it interactively).
*   `--allow-host`: Explicitly whitelist additional authorized domain/IP for assessment. Can be specified multiple times.
*   `--timeout`: Per-request timeout in seconds (default: 8).
*   `-o, --output`: Path to output JSON report file (default: `assessment_report.json`).
*   `--confirm-authorized`: Confirm explicit legal authorization to audit the target without prompting.

## Output

The engine prints a live summary to the console, flagging any anomalies (such as parameter logic deviations or database errors) detected during the scan. 

Simultaneously, a detailed report containing full heuristics, time deltas, and probe results is saved to `assessment_report.json` (or the custom path specified by `-o`).
