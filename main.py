import argparse
import difflib
import json
import logging
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("SecAssessmentEngine")

DISCLAIMER_BANNER = """
================================================================================
                    LEGAL & ETHICAL USE NOTICE
  This tool is intended exclusively for authorized auditing, defensive analysis,
  and testing of systems you own or have explicit, documented permission to test.
  Unauthorized scanning of third-party systems is illegal and strictly prohibited.
================================================================================
"""

DEFAULT_ALLOWED_HOSTS: Set[str] = {
    "localhost",
    "127.0.0.1",
    "::1",
}

DATABASE_ERROR_SIGNATURES: Dict[str, List[str]] = {
    "MySQL / MariaDB": [
        r"you have an error in your sql syntax",
        r"warning: mysql",
        r"valid mysql result",
        r"mySqlClient\.",
        r"com\.mysql\.jdbc\.exceptions",
        r"check the manual that corresponds to your (mysql|mariadb) server version",
    ],
    "PostgreSQL": [
        r"postgresql.*error",
        r"warning: pg_query",
        r"valid postgresql result",
        r"pg_query\(\): query failed",
        r"org\.postgresql\.util\.psqlexception",
        r"error: syntax error at or near",
    ],
    "Microsoft SQL Server": [
        r"driver.* sql[\-\_\ ]*server",
        r"ole db provider for sql server",
        r"unclosed quotation mark after the character string",
        r"syntax error in query expression",
        r"microsoft ole db provider for odbc drivers",
        r"cannot initialize the data source object of ole db provider",
    ],
    "Oracle": [
        r"ora-[0-9]{5}",
        r"oracle error",
        r"quoted string not properly terminated",
        r"oracle\.jdbc\.driver",
        r"sql command not properly ended",
    ],
    "SQLite": [
        r"sqlite3\.operationalerror",
        r"sqlite_error",
        r"near \".*\": syntax error",
        r"unrecognized token:",
    ],
    "IBM DB2": [
        r"cli driver.*db2",
        r"db2 sql error",
        r"sqlcode=[0-9\-]+",
    ],
    "Generic / Engine Leak": [
        r"database query failed",
        r"internal server error",
        r"sql syntax.*error",
        r"syntax error.*sql",
        r"unhandled exception.*database",
    ],
}


@dataclass
class Baseline:
    status_code: int
    response_time: float
    response_size: int
    body: str


@dataclass
class HeuristicScore:
    syntax_error_detected: bool = False
    status_code_changed: bool = False
    size_divergence_ratio: float = 0.0
    time_delay_detected: bool = False
    time_delay_confirmed: bool = False
    timed_out: bool = False
    content_similarity_ratio: float = 1.0
    boolean_differential_confirmed: bool = False

    @property
    def is_anomaly(self) -> bool:
        return (
            self.syntax_error_detected
            or self.boolean_differential_confirmed
            or self.time_delay_confirmed
            or self.time_delay_detected
            or self.timed_out
            or self.status_code_changed
            or self.size_divergence_ratio > 0.35
            or self.content_similarity_ratio < 0.70
        )


@dataclass
class ProbeResult:
    parameter: str
    probe_type: str
    probe_value: str
    status_code: int
    response_time: float
    response_size: int
    size_delta: int
    time_delta: float
    db_error_matched: Optional[str]
    heuristics: HeuristicScore
    anomaly_detected: bool


@dataclass
class AssessmentReport:
    target_url: str
    scan_timestamp: float
    baseline: Dict[str, Any]
    probes_run: int
    anomalies_found: int
    results: List[Dict[str, Any]] = field(default_factory=list)


class ScannerEngine:
    def __init__(
        self,
        allowed_hosts: Optional[Set[str]] = None,
        timeout: int = 8,
        retries: int = 2,
        user_agent: str = "SecAssessmentEngine/3.0 (Security Audit Framework)",
    ):
        self.allowed_hosts = set(allowed_hosts) if allowed_hosts else set(DEFAULT_ALLOWED_HOSTS)
        self.timeout = timeout
        self.retries = retries
        self.session = requests.Session()

        retry_strategy = Retry(
            total=retries,
            backoff_factor=0.3,
            status_forcelist=[502, 503, 504],
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self.session.headers.update({"User-Agent": user_agent})

    def validate_url(self, url: str) -> bool:
        parsed = urlparse(url)
        return bool(parsed.scheme in ("http", "https") and parsed.netloc)

    def is_target_allowed(self, url: str) -> bool:
        parsed = urlparse(url)
        hostname = parsed.hostname
        return hostname in self.allowed_hosts

    def send_request(
        self,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[int] = None,
    ) -> Tuple[Optional[requests.Response], float]:
        req_timeout = timeout if timeout is not None else self.timeout
        attempts = 0

        while attempts <= self.retries:
            try:
                start_time = time.perf_counter()
                response = self.session.get(url, params=params, timeout=req_timeout)
                response_time = time.perf_counter() - start_time
                return response, response_time
            except requests.exceptions.Timeout as error:
                attempts += 1
                if attempts <= self.retries:
                    logger.warning(
                        "Timeout on %s (attempt %d/%d), retrying: %s",
                        url,
                        attempts,
                        self.retries + 1,
                        error,
                    )
                    time.sleep(0.2 * attempts)
                    continue
                logger.error(
                    "Request timed out after %d retries on %s: %s",
                    self.retries,
                    url,
                    error,
                )
                return None, 0.0
            except requests.RequestException as error:
                logger.error("Request failure on %s: %s", url, error)
                return None, 0.0

    def establish_baseline(self, url: str) -> Optional[Baseline]:
        response, resp_time = self.send_request(url)
        if response is None:
            return None

        return Baseline(
            status_code=response.status_code,
            response_time=resp_time,
            response_size=len(response.content),
            body=response.text,
        )

    def detect_db_errors(self, body: str) -> Optional[str]:
        for db_name, patterns in DATABASE_ERROR_SIGNATURES.items():
            for pattern in patterns:
                if re.search(pattern, body, re.IGNORECASE):
                    return f"{db_name} [{pattern}]"
        return None

    @staticmethod
    def calculate_similarity_ratio(text_a: str, text_b: str) -> float:
        return difflib.SequenceMatcher(None, text_a, text_b).quick_ratio()

    def evaluate_heuristics(
        self,
        baseline: Baseline,
        response: requests.Response,
        response_time: float,
        boolean_divergence: bool = False,
        time_delay_confirmed: bool = False,
        timed_out: bool = False,
    ) -> Tuple[HeuristicScore, Optional[str]]:
        db_error = self.detect_db_errors(response.text)
        status_changed = response.status_code != baseline.status_code
        size_delta = abs(len(response.content) - baseline.response_size)
        size_divergence_ratio = size_delta / max(baseline.response_size, 1)
        time_delay_detected = (response_time - baseline.response_time) > 3.5
        similarity = self.calculate_similarity_ratio(baseline.body, response.text)

        heuristics = HeuristicScore(
            syntax_error_detected=bool(db_error),
            status_code_changed=status_changed,
            size_divergence_ratio=round(size_divergence_ratio, 4),
            time_delay_detected=time_delay_detected or time_delay_confirmed,
            time_delay_confirmed=time_delay_confirmed,
            timed_out=timed_out,
            content_similarity_ratio=round(similarity, 4),
            boolean_differential_confirmed=boolean_divergence,
        )
        return heuristics, db_error

    def execute_assessment(self, target_url: str) -> Optional[AssessmentReport]:
        if not self.validate_url(target_url):
            logger.error("Validation Error: Invalid URL structure.")
            return None

        if not self.is_target_allowed(target_url):
            logger.error(
                "Scope Error: Target '%s' is not in authorized list (%s).",
                target_url,
                ", ".join(self.allowed_hosts),
            )
            return None

        logger.info("Connecting to target to establish benchmark baseline...")
        baseline = self.establish_baseline(target_url)
        if not baseline:
            logger.error("Failed to establish baseline: Target unreachable.")
            return None

        logger.info(
            "Baseline Established: HTTP %d | %d bytes | Latency: %.4fs",
            baseline.status_code,
            baseline.response_size,
            baseline.response_time,
        )

        parsed_url = urlparse(target_url)
        query_params = parse_qs(parsed_url.query, keep_blank_values=True)

        if not query_params:
            logger.warning("No URL query parameters discovered; testing default parameter 'id=1'")
            base_url = target_url
            test_params = {"id": "1"}
        else:
            base_url = urlunparse(
                (parsed_url.scheme, parsed_url.netloc, parsed_url.path, "", "", "")
            )
            test_params = {k: v[0] if isinstance(v, list) and v else "" for k, v in query_params.items()}

        syntax_probes = [
            ("Single Quote", "'"),
            ("Double Quote", "\""),
            ("Backtick", "`"),
            ("Parenthesis Closure", "')"),
            ("Comment Termination", "'--"),
            ("Inline Comment", "/**/"),
            ("Escaped Quote", "\\'"),
            ("Arithmetic Expression", "1-0"),
        ]

        boolean_probes = [
            ("Numeric AND Equality", " AND 1=1", "Numeric AND Falsehood", " AND 1=2"),
            ("String Single Quote True", "' OR 'a'='a", "String Single Quote False", "' OR 'a'='b"),
            ("String Double Quote True", "\" OR \"a\"=\"a", "String Double Quote False", "\" OR \"a\"=\"b"),
            ("Parenthesis Boolean True", "') OR ('1'='1", "Parenthesis Boolean False", "') OR ('1'='2"),
            ("Numeric OR True", " OR 1=1", "Numeric OR False", " OR 1=2"),
        ]

        time_probes = [
            ("MySQL Sleep String", "' OR (SELECT SLEEP(5))=0-- -", 5.0),
            ("MySQL Sleep Numeric", " AND (SELECT SLEEP(5))", 5.0),
            ("PostgreSQL Sleep String", "'; SELECT pg_sleep(5)--", 5.0),
            ("PostgreSQL Sleep Expression", "' AND (SELECT 1 FROM pg_sleep(5))--", 5.0),
            ("MSSQL WaitFor Delay", "'; WAITFOR DELAY '0:0:5'--", 5.0),
            ("Oracle Sleep Delay", "' AND 1=dbms_pipe.receive_message('RDS', 5)--", 5.0),
            ("Generic Sleep Function", "' OR SLEEP(5)--", 5.0),
            ("Parenthesis Sleep Probe", "') OR (SELECT SLEEP(5))=0--", 5.0),
        ]

        results: List[ProbeResult] = []

        for param_name, orig_val in test_params.items():
            for probe_label, probe in syntax_probes:
                injected = dict(test_params)
                injected[param_name] = f"{orig_val}{probe}"
                resp, resp_time = self.send_request(base_url, params=injected)

                if resp is None:
                    continue

                heuristics, db_error = self.evaluate_heuristics(baseline, resp, resp_time)
                size_delta = len(resp.content) - baseline.response_size
                time_delta = resp_time - baseline.response_time

                results.append(
                    ProbeResult(
                        parameter=param_name,
                        probe_type=f"Syntax Probe ({probe_label})",
                        probe_value=probe,
                        status_code=resp.status_code,
                        response_time=round(resp_time, 4),
                        response_size=len(resp.content),
                        size_delta=size_delta,
                        time_delta=round(time_delta, 4),
                        db_error_matched=db_error,
                        heuristics=heuristics,
                        anomaly_detected=heuristics.is_anomaly,
                    )
                )

            for true_label, true_probe, false_label, false_probe in boolean_probes:
                params_true = dict(test_params)
                params_true[param_name] = f"{orig_val}{true_probe}"
                resp_true, true_time = self.send_request(base_url, params=params_true)

                params_false = dict(test_params)
                params_false[param_name] = f"{orig_val}{false_probe}"
                resp_false, false_time = self.send_request(base_url, params=params_false)

                if resp_true is None or resp_false is None:
                    continue

                diff_ratio = self.calculate_similarity_ratio(resp_true.text, resp_false.text)
                boolean_diverged = (
                    resp_true.status_code != resp_false.status_code
                    or abs(len(resp_true.content) - len(resp_false.content)) > 20
                    or diff_ratio < 0.85
                )

                heuristics_true, db_err = self.evaluate_heuristics(
                    baseline, resp_true, true_time, boolean_divergence=boolean_diverged
                )

                results.append(
                    ProbeResult(
                        parameter=param_name,
                        probe_type=f"Boolean Differential ({true_label} vs {false_label})",
                        probe_value=f"{true_probe} | {false_probe}",
                        status_code=resp_true.status_code,
                        response_time=round(true_time, 4),
                        response_size=len(resp_true.content),
                        size_delta=len(resp_true.content) - baseline.response_size,
                        time_delta=round(true_time - baseline.response_time, 4),
                        db_error_matched=db_err,
                        heuristics=heuristics_true,
                        anomaly_detected=heuristics_true.is_anomaly,
                    )
                )

            for probe_label, probe, expected_delay in time_probes:
                injected = dict(test_params)
                injected[param_name] = f"{orig_val}{probe}"
                resp, resp_time = self.send_request(base_url, params=injected)

                delay_threshold = expected_delay * 0.7
                delay_detected = False
                if resp is not None:
                    delay_detected = (resp_time - baseline.response_time) >= delay_threshold
                else:
                    delay_detected = True

                time_confirmed = False
                timed_out = resp is None

                if delay_detected:
                    logger.info(
                        "Potential time delay detected for %s (%s). Verifying against network variance...",
                        param_name,
                        probe_label,
                    )
                    conf_resp, conf_time = self.send_request(base_url, params=injected)
                    if conf_resp is not None:
                        if (conf_time - baseline.response_time) >= delay_threshold:
                            time_confirmed = True
                            logger.warning(
                                "Confirmed Time-Based SQLi on '%s' with %s (Delay: %.2fs)",
                                param_name,
                                probe_label,
                                conf_time,
                            )
                        else:
                            logger.info(
                                "Transient network variance filtered on '%s' (Confirmation latency: %.2fs)",
                                param_name,
                                conf_time,
                            )
                    else:
                        time_confirmed = True

                if resp is not None:
                    heuristics, db_error = self.evaluate_heuristics(
                        baseline,
                        resp,
                        resp_time,
                        time_delay_confirmed=time_confirmed,
                        timed_out=timed_out,
                    )
                    if delay_detected and not time_confirmed:
                        heuristics.time_delay_detected = False

                    results.append(
                        ProbeResult(
                            parameter=param_name,
                            probe_type=f"Time-Based SQLi ({probe_label})",
                            probe_value=probe,
                            status_code=resp.status_code,
                            response_time=round(resp_time, 4),
                            response_size=len(resp.content),
                            size_delta=len(resp.content) - baseline.response_size,
                            time_delta=round(resp_time - baseline.response_time, 4),
                            db_error_matched=db_error,
                            heuristics=heuristics,
                            anomaly_detected=heuristics.is_anomaly,
                        )
                    )
                elif time_confirmed:
                    heuristics = HeuristicScore(
                        time_delay_detected=True,
                        time_delay_confirmed=True,
                        timed_out=True,
                    )
                    results.append(
                        ProbeResult(
                            parameter=param_name,
                            probe_type=f"Time-Based SQLi ({probe_label})",
                            probe_value=probe,
                            status_code=0,
                            response_time=round(resp_time, 4),
                            response_size=0,
                            size_delta=-baseline.response_size,
                            time_delta=round(resp_time - baseline.response_time, 4),
                            db_error_matched=None,
                            heuristics=heuristics,
                            anomaly_detected=True,
                        )
                    )

        anomalies = [r for r in results if r.anomaly_detected]
        report = AssessmentReport(
            target_url=target_url,
            scan_timestamp=time.time(),
            baseline={
                "status_code": baseline.status_code,
                "response_time": round(baseline.response_time, 4),
                "response_size": baseline.response_size,
            },
            probes_run=len(results),
            anomalies_found=len(anomalies),
            results=[asdict(r) for r in results],
        )

        return report


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Web Application Differential Security Assessment Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--target", "-t",
        type=str,
        help="Target URL with query parameters to audit",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        dest="allowed_hosts",
        help="Explicitly whitelist additional authorized domain/IP for assessment",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=8,
        help="Per-request timeout in seconds (default: 8)",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=2,
        help="Number of retries on request timeout (default: 2)",
    )
    parser.add_argument(
        "--output", "-o",
        type=str,
        default="assessment_report.json",
        help="Path to output JSON report file (default: assessment_report.json)",
    )
    parser.add_argument(
        "--confirm-authorized",
        action="store_true",
        help="Confirm explicit legal authorization to audit the target without prompt",
    )
    return parser.parse_args()


def main() -> None:
    print(DISCLAIMER_BANNER)
    args = parse_arguments()

    target = args.target
    if not target:
        target = input("Enter target URL to audit: ").strip()

    if not target:
        print("No target provided. Exiting.")
        return

    if not args.confirm_authorized:
        confirm = input("Do you have explicit permission to test this target? [y/N]: ").strip().lower()
        if confirm != "y":
            print("Operation aborted: Authorization is required.")
            return

    allowed = set(DEFAULT_ALLOWED_HOSTS)
    if args.allowed_hosts:
        allowed.update(args.allowed_hosts)

    engine = ScannerEngine(allowed_hosts=allowed, timeout=args.timeout, retries=args.retries)
    report = engine.execute_assessment(target)

    if report:
        print("\n" + "=" * 70)
        print(f"ASSESSMENT REPORT FOR: {report.target_url}")
        print(f"Total Probes:       {report.probes_run}")
        print(f"Anomalies Flagged:  {report.anomalies_found}")
        print("=" * 70)

        for item in report.results:
            flag = "[ANOMALY]" if item["anomaly_detected"] else "[NORMAL] "
            error_str = f" | Error: {item['db_error_matched']}" if item["db_error_matched"] else ""
            print(
                f"{flag} [{item['parameter']}] {item['probe_type']:<30} | "
                f"HTTP: {item['status_code']} | Delta: {item['size_delta']:+d}B{error_str}"
            )

        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(asdict(report), f, indent=2)
        logger.info("Full assessment report saved to '%s'", args.output)


if __name__ == "__main__":
    main()