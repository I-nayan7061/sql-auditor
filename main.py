import argparse
import difflib
import json
import logging
import re
import sys
import time
import uuid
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
logger = logging.getLogger("SQLAssessmentEngine")

DISCLAIMER_BANNER = """
================================================================================
                    LEGAL & ETHICAL USE NOTICE
  This tool is the SQL Assessment Engine intended exclusively for authorized
  auditing, defensive analysis, and testing of systems you own or have explicit,
  documented permission to test. Unauthorized scanning of third-party systems
  is illegal and strictly prohibited.
================================================================================
"""

DEFAULT_ALLOWED_HOSTS: Set[str] = {
    "localhost",
    "127.0.0.1",
    "::1",
}

# High-precision database error signatures (excluding loose patterns like 'internal server error' to prevent false positives)
DATABASE_ERROR_SIGNATURES: Dict[str, List[str]] = {
    "MySQL / MariaDB": [
        r"you have an error in your sql syntax",
        r"check the manual that corresponds to your (mysql|mariadb) server version",
        r"mySqlClient\.",
        r"com\.mysql\.jdbc\.exceptions",
        r"warning:\s+mysql[a-z_]*\(",
        r"Column count doesn't match value count at row",
        r"Table '[^']+' doesn't exist",
    ],
    "PostgreSQL": [
        r"postgresql.*error",
        r"org\.postgresql\.util\.psqlexception",
        r"error:\s+syntax error at or near",
        r"pg_query\(\):\s+query failed",
        r"error:\s+unterminated quoted string",
        r"warning:\s+pg_[a-z_]*\(",
    ],
    "Microsoft SQL Server": [
        r"driver.* sql[\-\_\ ]*server",
        r"ole db provider for sql server",
        r"unclosed quotation mark after the character string",
        r"syntax error in query expression",
        r"microsoft ole db provider for odbc drivers",
        r"cannot initialize the data source object of ole db provider",
        r"\[sql server\]Line \d+: Incorrect syntax near",
    ],
    "Oracle": [
        r"\bora-[0-9]{5}\b",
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
        r"\bsqlcode=[0-9\-]+\b",
    ],
    "Generic SQL Engine Leak": [
        r"syntax error in sql statement",
        r"unexpected end of sql command",
        r"sqlstate\[\d+\]",
        r"unhandled exception.*sql(exception|query)",
    ],
}


def calculate_similarity_ratio(text_a: str, text_b: str) -> float:
    return difflib.SequenceMatcher(None, text_a, text_b).quick_ratio()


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
    size_divergence_threshold: float = 0.35
    similarity_threshold: float = 0.70

    @property
    def is_anomaly(self) -> bool:
        return (
            self.syntax_error_detected
            or self.boolean_differential_confirmed
            or self.time_delay_confirmed
            or (self.timed_out and self.time_delay_confirmed)
            or self.status_code_changed
            or self.size_divergence_ratio > self.size_divergence_threshold
            or self.content_similarity_ratio < self.similarity_threshold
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
    raw_request: Optional[str] = None
    raw_response_snippet: Optional[str] = None

@dataclass
class UnionEvidence:
    parameter: str
    detected: bool = False
    confidence: str = "None"
    candidate_column_count: Optional[int] = None
    marker_reflected: bool = False
    response_changed: bool = False
    reproducible: bool = False
    database_error: Optional[str] = None
    reason: str = ""


@dataclass
class AssessmentReport:
    target_url: str
    scan_timestamp: float
    baseline: Dict[str, Any]
    probes_run: int
    anomalies_found: int
    results: List[Dict[str, Any]] = field(default_factory=list)

class UnionDetector:
    def __init__(
            self,
            send_request,
            detect_db_errors,
            similarity_threshold: float = 0.70,
            max_union_columns: int = 10,
    ):

        if max_union_columns < 1:
            raise ValueError("max_union_columns must be at least 1")

        if not 0.0 <= similarity_threshold <= 1.0:
            raise ValueError("similarity_threshold must be between 0.0 and 1.0")

        self.send_request = send_request
        self.detect_db_errors = detect_db_errors
        self.similarity_threshold = similarity_threshold
        self.max_union_columns = max_union_columns

    def _generate_marker(self) -> str:
        """
            Generate a unique marker string for injection testing.
        """
        return f"SQLTEST_{uuid.uuid4().hex[:12].upper()}"

    def _build_test_parameters(
            self,
            parameters: Dict[str, Any],
            parameter: str,
            test_value: str
    ) -> Dict[str, Any]:
        """
        Create a copy of the request parameters with only the selected parameter replaced by the test value.
        """

        if parameter not in parameters:
            raise ValueError(
                f"Parameter '{parameter}' not found in the provided parameters."
            )

        test_params = dict(parameters)
        test_params[parameter] = test_value

        return test_params

    def _analyze_response(
            self,
            baseline: Baseline,
            response: requests.Response,
            marker: str
    ) -> Dict[str, Any]:
        """
        Analyze a Union test response against the baseline
        """
        body = response.text
        marker_reflected = marker in body

        similarity = calculate_similarity_ratio(
            baseline.body,
            body,
        )

        database_error = self.detect_db_errors(body)

        response_changed = (
            response.status_code != baseline.status_code
            or abs(len(body) - baseline.response_size) > 0
            or similarity < self.similarity_threshold
        )

        return {
            "marker_reflected": marker_reflected,
            "response_changed": response_changed,
            "similarity": similarity,
            "size_delta": len(body) - baseline.response_size,
            "database_error": database_error,
        }

    def assess(
            self,
            base_url: str,
            parameter: str,
            original_value: str,
            baseline: Baseline,
            parameters: Optional[Dict[str, Any]] = None,
    ) -> UnionEvidence:
        """
        Assess a parameter for potential UNION-based SQL injection.
        Iteratively tests column enumeration and non-destructive marker reflection.
        """
        test_params = dict(parameters) if parameters else {parameter: original_value}
        if parameter not in test_params:
            test_params[parameter] = original_value

        is_numeric = original_value.isdigit()
        evidence = UnionEvidence(parameter=parameter)

        contexts = []
        if is_numeric:
            contexts.append(("-1 UNION SELECT ", "-- -"))
            contexts.append((f"{original_value} UNION SELECT ", "-- -"))
        else:
            contexts.append((f"-1' UNION SELECT ", "-- -"))
            contexts.append((f"{original_value}' UNION SELECT ", "-- -"))

        for col_count in range(1, self.max_union_columns + 1):
            for prefix, suffix in contexts:
                marker = self._generate_marker()
                cols = [f"'{marker}'"] + ["NULL"] * (col_count - 1)
                payload = f"{prefix}{','.join(cols)}{suffix}"

                try:
                    injected_params = self._build_test_parameters(test_params, parameter, payload)
                except ValueError:
                    continue

                resp, _ = self.send_request(base_url, params=injected_params)
                if resp is None:
                    continue

                analysis = self._analyze_response(baseline, resp, marker)

                if analysis["marker_reflected"]:
                    # Two-stage confirmation with a second independent marker
                    confirm_marker = self._generate_marker()
                    confirm_cols = [f"'{confirm_marker}'"] + ["NULL"] * (col_count - 1)
                    confirm_payload = f"{prefix}{','.join(confirm_cols)}{suffix}"
                    confirm_params = self._build_test_parameters(test_params, parameter, confirm_payload)
                    confirm_resp, _ = self.send_request(base_url, params=confirm_params)

                    reproducible = False
                    if confirm_resp is not None and confirm_marker in confirm_resp.text:
                        reproducible = True

                    evidence.detected = True
                    evidence.confidence = "High" if reproducible else "Medium"
                    evidence.candidate_column_count = col_count
                    evidence.marker_reflected = True
                    evidence.response_changed = True
                    evidence.reproducible = reproducible
                    evidence.database_error = analysis["database_error"]
                    evidence.reason = (
                        f"Probe marker reflected in response with {col_count} UNION column(s) "
                        f"(Reproducible: {reproducible})."
                    )
                    return evidence

                if analysis["database_error"] and not evidence.database_error:
                    evidence.database_error = analysis["database_error"]
                    evidence.response_changed = True

        evidence.reason = "No UNION-based SQL injection detected."
        return evidence

class ScannerEngine:
    def __init__(
        self,
        allowed_hosts: Optional[Set[str]] = None,
        timeout: int = 8,
        retries: int = 2,
        size_divergence_threshold: float = 0.35,
        similarity_threshold: float = 0.70,
        user_agent: str = "SQLAssessmentEngine/3.0 (SQL Injection Audit Framework)",
    ):
        self.allowed_hosts = set(allowed_hosts) if allowed_hosts else set(DEFAULT_ALLOWED_HOSTS)
        self.timeout = timeout
        self.retries = retries
        self.size_divergence_threshold = size_divergence_threshold
        self.similarity_threshold = similarity_threshold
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

        # Construct raw request string for debug logging
        param_str = f"?{urlencode(params)}" if params else ""
        full_req_url = f"{url}{param_str}"
        logger.debug(">> HTTP Request: GET %s (timeout: %ds)", full_req_url, req_timeout)

        while attempts <= self.retries:
            try:
                start_time = time.perf_counter()
                response = self.session.get(url, params=params, timeout=req_timeout)
                response_time = time.perf_counter() - start_time

                # Log raw HTTP response details
                resp_preview = response.text[:250].replace("\r", " ").replace("\n", " ")
                logger.debug(
                    "<< HTTP Response: GET %s -> Status: %d | Latency: %.4fs | Size: %dB | Preview: %r",
                    full_req_url,
                    response.status_code,
                    response_time,
                    len(response.content),
                    resp_preview,
                )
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
                logger.debug("<< HTTP Request Failed (Timeout): GET %s after %d attempts", full_req_url, attempts)
                elapsed_timeout = float(req_timeout * attempts)
                return None, elapsed_timeout
            except requests.RequestException as error:
                logger.error("Request failure on %s: %s", url, error)
                logger.debug("<< HTTP Request Failed (Exception): GET %s | Error: %s", full_req_url, error)
                return None, 0.0

    def establish_baseline(self, url: str) -> Optional[Baseline]:
        response, resp_time = self.send_request(url)
        if response is None:
            return None

        # Stability check against intrinsic dynamic content fluctuations
        second_resp, _ = self.send_request(url)
        if second_resp is not None:
            stability = self.calculate_similarity_ratio(response.text, second_resp.text)
            if stability < self.similarity_threshold:
                logger.warning(
                    "Target page exhibits dynamic content / fluctuations (Stability: %.2f%%). "
                    "Calibrating similarity threshold to suppress false positives.",
                    stability * 100,
                )
                self.similarity_threshold = min(self.similarity_threshold, max(0.20, stability - 0.15))
                self.size_divergence_threshold = max(self.size_divergence_threshold, 0.60)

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
        return calculate_similarity_ratio(text_a, text_b)

    def evaluate_heuristics(
        self,
        baseline: Baseline,
        response: requests.Response,
        response_time: float,
        boolean_divergence: bool = False,
        time_delay_detected: Optional[bool] = None,
        time_delay_confirmed: bool = False,
        timed_out: bool = False,
    ) -> Tuple[HeuristicScore, Optional[str]]:
        db_error = self.detect_db_errors(response.text)
        status_changed = response.status_code != baseline.status_code
        size_delta = abs(len(response.content) - baseline.response_size)
        size_divergence_ratio = size_delta / max(baseline.response_size, 1)

        if time_delay_detected is None:
            time_delay_detected = (response_time - baseline.response_time) > 3.5

        similarity = self.calculate_similarity_ratio(baseline.body, response.text)

        heuristics = HeuristicScore(
            syntax_error_detected=bool(db_error),
            status_code_changed=status_changed,
            size_divergence_ratio=round(size_divergence_ratio, 4),
            time_delay_detected=time_delay_detected,
            time_delay_confirmed=time_delay_confirmed,
            timed_out=timed_out,
            content_similarity_ratio=round(similarity, 4),
            boolean_differential_confirmed=boolean_divergence,
            size_divergence_threshold=self.size_divergence_threshold,
            similarity_threshold=self.similarity_threshold,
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
            ("Arithmetic Expression", "ARITHMETIC_PROBE"),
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

        union_detector = UnionDetector(
            send_request=self.send_request,
            detect_db_errors=self.detect_db_errors,
            similarity_threshold=self.similarity_threshold,
            max_union_columns=10,
        )

        results: List[ProbeResult] = []

        for param_name, orig_val in test_params.items():
            for probe_label, probe in syntax_probes:
                injected = dict(test_params)
                if probe == "ARITHMETIC_PROBE":
                    if orig_val.isdigit():
                        num = int(orig_val)
                        injected[param_name] = f"{num + 1}-1"
                        probe_display = f"{num + 1}-1"
                    else:
                        injected[param_name] = f"{orig_val}+0"
                        probe_display = "+0"
                else:
                    injected[param_name] = f"{orig_val}{probe}"
                    probe_display = probe

                resp, resp_time = self.send_request(base_url, params=injected)

                if resp is None:
                    continue

                heuristics, db_error = self.evaluate_heuristics(baseline, resp, resp_time)
                size_delta = len(resp.content) - baseline.response_size
                time_delta = resp_time - baseline.response_time

                raw_req_str = f"GET {base_url}?{urlencode(injected)}"
                raw_resp_str = resp.text[:300]

                results.append(
                    ProbeResult(
                        parameter=param_name,
                        probe_type=f"Syntax Probe ({probe_label})",
                        probe_value=probe_display,
                        status_code=resp.status_code,
                        response_time=round(resp_time, 4),
                        response_size=len(resp.content),
                        size_delta=size_delta,
                        time_delta=round(time_delta, 4),
                        db_error_matched=db_error,
                        heuristics=heuristics,
                        anomaly_detected=heuristics.is_anomaly,
                        raw_request=raw_req_str,
                        raw_response_snippet=raw_resp_str,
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

                raw_req_str = f"GET {base_url}?{urlencode(params_true)} (vs {urlencode(params_false)})"
                raw_resp_str = resp_true.text[:300]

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
                        raw_request=raw_req_str,
                        raw_response_snippet=raw_resp_str,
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

                raw_req_str = f"GET {base_url}?{urlencode(injected)}"

                if resp is not None:
                    heuristics, db_error = self.evaluate_heuristics(
                        baseline,
                        resp,
                        resp_time,
                        time_delay_detected=delay_detected,
                        time_delay_confirmed=time_confirmed,
                        timed_out=timed_out,
                    )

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
                            raw_request=raw_req_str,
                            raw_response_snippet=resp.text[:300],
                        )
                    )
                else:
                    heuristics = HeuristicScore(
                        time_delay_detected=True,
                        time_delay_confirmed=time_confirmed,
                        timed_out=True,
                        size_divergence_threshold=self.size_divergence_threshold,
                        similarity_threshold=self.similarity_threshold,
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
                            anomaly_detected=time_confirmed,
                            raw_request=raw_req_str,
                            raw_response_snippet="[Request Timed Out on All Retries]",
                        )
                    )

            # Defensive UNION technique assessment
            evidence = union_detector.assess(
                base_url=base_url,
                parameter=param_name,
                original_value=orig_val,
                baseline=baseline,
                parameters=test_params,
            )
            union_heuristics = HeuristicScore(
                syntax_error_detected=bool(evidence.database_error),
                boolean_differential_confirmed=evidence.detected,
                size_divergence_threshold=self.size_divergence_threshold,
                similarity_threshold=self.similarity_threshold,
            )
            results.append(
                ProbeResult(
                    parameter=param_name,
                    probe_type="UNION Technique Assessment",
                    probe_value=f"Cols: {evidence.candidate_column_count or 'None'} | Reflected: {evidence.marker_reflected}",
                    status_code=baseline.status_code,
                    response_time=round(baseline.response_time, 4),
                    response_size=baseline.response_size,
                    size_delta=0,
                    time_delta=0.0,
                    db_error_matched=evidence.database_error,
                    heuristics=union_heuristics,
                    anomaly_detected=evidence.detected,
                    raw_request=f"UNION assessment on parameter '{param_name}' (up to {union_detector.max_union_columns} cols)",
                    raw_response_snippet=evidence.reason,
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
        description="SQL Assessment Engine - Differential & Time-Based Security Audit Framework",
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
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose debug logging (including raw HTTP requests/responses)",
    )
    parser.add_argument(
        "--size-threshold",
        type=float,
        default=0.35,
        help="Size divergence ratio threshold for anomaly detection (default: 0.35)",
    )
    parser.add_argument(
        "--similarity-threshold",
        type=float,
        default=0.70,
        help="Content similarity threshold below which an anomaly is flagged (default: 0.70)",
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

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.setLevel(logging.DEBUG)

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

    engine = ScannerEngine(
        allowed_hosts=allowed,
        timeout=args.timeout,
        retries=args.retries,
        size_divergence_threshold=args.size_threshold,
        similarity_threshold=args.similarity_threshold,
    )
    report = engine.execute_assessment(target)

    if report:
        print("\n" + "=" * 70)
        print(f"SQL ASSESSMENT REPORT FOR: {report.target_url}")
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
        logger.info("Full SQL assessment report saved to '%s'", args.output)


if __name__ == "__main__":
    main()