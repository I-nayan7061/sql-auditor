import html
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import main


def make_response(
    body: str,
    status_code: int = 200,
    headers: dict = None,
    url: str = "http://localhost:8000/items",
) -> requests.Response:
    """Create a realistic in-memory requests.Response with UTF-8 byte content."""
    resp = requests.Response()
    resp.status_code = status_code
    resp.encoding = "utf-8"
    resp._content = body.encode("utf-8")
    resp.url = url
    if headers:
        resp.headers.update(headers)
    return resp


class TestHelpers(unittest.TestCase):
    def test_is_ascii_int(self):
        self.assertTrue(main.is_ascii_int("123"))
        self.assertTrue(main.is_ascii_int("-42"))
        self.assertFalse(main.is_ascii_int("²"))
        self.assertFalse(main.is_ascii_int("٢"))
        self.assertFalse(main.is_ascii_int("1_000"))
        self.assertFalse(main.is_ascii_int("12a"))

    def test_inject_parameter_immutable_and_validates(self):
        original = {"id": "1", "lang": "en"}
        updated = main.inject_parameter(original, "id", "2")
        self.assertEqual(original["id"], "1")
        self.assertEqual(updated["id"], "2")
        with self.assertRaises(ValueError):
            main.inject_parameter(original, "missing", "x")

    def test_parse_target_components_strips_fragment(self):
        base, params, used_default = main.parse_target_components("http://localhost:8000/page#top")
        self.assertEqual(base, "http://localhost:8000/page")
        self.assertEqual(params, {"id": "1"})
        self.assertTrue(used_default)

        base2, params2, used_default2 = main.parse_target_components(
            "http://localhost:8000/search?q=test&page=2#results"
        )
        self.assertEqual(base2, "http://localhost:8000/search")
        self.assertEqual(params2, {"q": "test", "page": "2"})
        self.assertFalse(used_default2)

    def test_similarity_ratio_is_order_sensitive(self):
        # Same bag of characters, reversed order: quick_ratio() would return 1.0
        ratio = main.calculate_similarity_ratio("abcdefghij", "jihgfedcba")
        self.assertLess(ratio, 0.5)

    def test_compare_responses_uses_byte_sizes(self):
        body_ascii = "aaaa"
        body_utf8 = "éééé"  # 4 chars, 8 UTF-8 bytes
        status_changed, size_delta, div_ratio, _ = main.compare_responses(
            200, len(body_ascii.encode("utf-8")), body_ascii,
            200, len(body_utf8.encode("utf-8")), body_utf8,
        )
        self.assertFalse(status_changed)
        self.assertEqual(size_delta, 4)
        self.assertAlmostEqual(div_ratio, 1.0)

    def test_detect_db_errors_precision(self):
        self.assertIsNotNone(main.detect_db_errors("You have an error in your SQL syntax near ''"))
        self.assertIsNotNone(main.detect_db_errors("ERROR:  syntax error at or near \"'\""))
        self.assertIsNotNone(main.detect_db_errors('sqlite3.OperationalError: near "x": syntax error'))
        self.assertIsNotNone(main.detect_db_errors("ORA-00933: SQL command not properly ended"))
        # Normal documentation / prose should not match tightened patterns
        self.assertIsNone(main.detect_db_errors("PostgreSQL connection error during maintenance"))
        self.assertIsNone(main.detect_db_errors("Install the driver for SQL Server on Linux"))


class TestScopeAndRedirects(unittest.TestCase):
    def test_port_aware_allow_list(self):
        with main.ScannerEngine(
            allowed_hosts={"localhost", "::1", "staging.example.com:8080", "https://api.example.com"}
        ) as engine:
            self.assertTrue(engine.is_target_allowed("http://localhost:8000/test"))
            self.assertTrue(engine.is_target_allowed("http://[::1]:9000/test"))
            self.assertTrue(engine.is_target_allowed("http://staging.example.com:8080/items?id=1"))
            self.assertFalse(engine.is_target_allowed("http://staging.example.com:9200/items?id=1"))
            self.assertFalse(engine.is_target_allowed("http://staging.example.com/items?id=1"))
            self.assertTrue(engine.is_target_allowed("https://api.example.com/v1/users"))
            self.assertFalse(engine.is_target_allowed("https://api.example.com:8443/v1/users"))
            self.assertFalse(engine.is_target_allowed("http://[::invalid"))

    def test_empty_allowed_hosts_allows_nothing(self):
        with main.ScannerEngine(allowed_hosts=set()) as engine:
            self.assertFalse(engine.is_target_allowed("http://localhost:8000/"))
            self.assertFalse(engine.is_target_allowed("http://127.0.0.1/"))

    def test_normalize_host_preserves_port_and_ipv6(self):
        self.assertEqual(main.normalize_host("Staging.Example.COM:8080"), "staging.example.com:8080")
        self.assertEqual(main.normalize_host("::1"), "::1")
        self.assertEqual(main.normalize_host("http://[::1]:8000/x"), "[::1]:8000")
        self.assertEqual(main.normalize_host("localhost"), "localhost")

    def test_out_of_scope_redirect_blocked(self):
        with main.ScannerEngine(allowed_hosts={"localhost"}) as engine:
            redirect_resp = make_response(
                "Redirecting",
                status_code=302,
                headers={"Location": "https://evil.example.com/steal"},
            )
            with patch.object(engine.session, "get", return_value=redirect_resp) as mock_get:
                resp, _ = engine.send_request("http://localhost:8000/go", params={"id": "1"})
                self.assertEqual(resp.status_code, 302)
                self.assertEqual(mock_get.call_count, 1)
                self.assertFalse(mock_get.call_args.kwargs["allow_redirects"])

    def test_in_scope_redirect_followed(self):
        with main.ScannerEngine(allowed_hosts={"localhost"}) as engine:
            hop1 = make_response(
                "Moved",
                status_code=302,
                headers={"Location": "/final"},
                url="http://localhost:8000/start",
            )
            hop2 = make_response("OK", status_code=200, url="http://localhost:8000/final")
            with patch.object(engine.session, "get", side_effect=[hop1, hop2]) as mock_get:
                resp, _ = engine.send_request("http://localhost:8000/start")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(mock_get.call_count, 2)


class TestUnionDetector(unittest.TestCase):
    def _baseline(self, body: str = "<html><body>Item 1</body></html>") -> main.Baseline:
        return main.Baseline(
            status_code=200,
            response_time=0.05,
            response_size=len(body.encode("utf-8")),
            body=body,
        )

    def test_echoed_payload_does_not_false_positive(self):
        def fake_send(url, params=None):
            val = params["q"]
            # Simulates a search page that safely HTML-escapes and echoes the user input
            return make_response(f"<html><p>No results for {html.escape(val, quote=True)}</p></html>"), 0.05

        detector = main.UnionDetector(send_request=fake_send, max_union_columns=3)
        evidence = detector.assess(
            base_url="http://localhost:8000/search",
            parameter="q",
            original_value="shoes",
            baseline=self._baseline("<html><p>Results for shoes</p></html>"),
            parameters={"q": "shoes"},
        )
        self.assertFalse(evidence.detected)
        self.assertFalse(evidence.marker_reflected)

    def test_detects_real_union_in_second_column_and_confirms(self):
        def fake_send(url, params=None):
            val = params["id"]
            if "UNION SELECT " in val:
                cols_part = val.split("UNION SELECT ", 1)[1].split("--", 1)[0]
                cols = [c.strip().strip("'") for c in cols_part.split(",")]
                if len(cols) == 2 and cols[1] != "NULL":
                    return make_response(f"<html><body><h1>{cols[1]}</h1></body></html>"), 0.08
            return make_response("<html><body>Not found</body></html>"), 0.05

        detector = main.UnionDetector(send_request=fake_send, max_union_columns=3)
        evidence = detector.assess(
            base_url="http://localhost:8000/item",
            parameter="id",
            original_value="1",
            baseline=self._baseline(),
            parameters={"id": "1"},
        )
        self.assertTrue(evidence.detected)
        self.assertEqual(evidence.confidence, "High")
        self.assertEqual(evidence.candidate_column_count, 2)
        self.assertEqual(evidence.reflected_column_index, 2)
        self.assertTrue(evidence.reproducible)
        self.assertIsNotNone(evidence.winning_payload)
        self.assertEqual(evidence.status_code, 200)


class TestScannerEngine(unittest.TestCase):
    def test_baseline_does_not_mutate_engine_thresholds(self):
        with main.ScannerEngine(similarity_threshold=0.70, size_divergence_threshold=0.35) as engine:
            bodies = [
                "<html>A" + "x" * 200 + "</html>",
                "<html>B" + "y" * 200 + "</html>",
                "<html>C" + "z" * 200 + "</html>",
            ]
            with patch.object(
                engine,
                "send_request",
                side_effect=[(make_response(b), 0.05) for b in bodies],
            ):
                baseline = engine.establish_baseline("http://localhost:8000/", sample_count=3)
                self.assertIsNotNone(baseline)
                eff_sim, eff_size = engine._compute_effective_thresholds(baseline)
                self.assertLess(eff_sim, 0.70)
                self.assertGreaterEqual(eff_size, 0.60)
                # Instance defaults remain untouched
                self.assertEqual(engine.similarity_threshold, 0.70)
                self.assertEqual(engine.size_divergence_threshold, 0.35)

    def test_time_probe_timeout_is_inconclusive_not_confirmed(self):
        with main.ScannerEngine() as engine:
            baseline = main.Baseline(status_code=200, response_time=0.05, response_size=20, body="ok" * 10)
            with patch.object(engine, "send_request", return_value=(None, 9.0)) as mock_send:
                results = engine._run_time_probes(
                    "http://localhost:8000/item", {"id": "1"}, "id", "1", baseline, 0.35, 0.70
                )
                self.assertEqual(len(results), len(main.TIME_PROBES))
                for result in results:
                    self.assertTrue(result.heuristics.timed_out)
                    self.assertFalse(result.heuristics.time_delay_confirmed)
                    self.assertFalse(result.anomaly_detected)
                # Confirm every call disabled inner retries
                for call in mock_send.call_args_list:
                    self.assertEqual(call.kwargs.get("max_retries"), 0)

    def test_boolean_probe_captures_false_branch_db_error_and_requires_confirmation(self):
        with main.ScannerEngine() as engine:
            baseline = main.Baseline(
                status_code=200, response_time=0.05, response_size=20, body="<html>Normal page</html>"
            )
            call_count = {"n": 0}

            def fake_send(url, params=None):
                call_count["n"] += 1
                val = params["id"]
                if "1=2" in val:
                    return make_response("You have an error in your SQL syntax"), 0.05
                return make_response("<html>Normal page</html>"), 0.05

            with patch.object(engine, "send_request", side_effect=fake_send):
                results = engine._run_boolean_probes(
                    "http://localhost:8000/item", {"id": "1"}, "id", "1", baseline, 0.35, 0.70
                )
                numeric_and = results[0]
                self.assertTrue(numeric_and.heuristics.boolean_differential_confirmed)
                self.assertTrue(numeric_and.anomaly_detected)
                self.assertIsNotNone(numeric_and.db_error_matched)

    def test_cli_validation_rejects_invalid_bounds(self):
        for bad_args in (
            ["--timeout", "0"],
            ["--retries", "-1"],
            ["--size-threshold", "-0.1"],
            ["--similarity-threshold", "1.5"],
            ["--similarity-threshold", "nan"],
            ["--size-threshold", "inf"],
        ):
            with self.subTest(bad_args=bad_args):
                with self.assertRaises(SystemExit), patch("sys.stderr", MagicMock()):
                    main.parse_arguments(bad_args)

    def test_generate_html_report_escapes_xss(self):
        report = main.AssessmentReport(
            target_url="http://localhost:8000/?x=<script>alert(1)</script>",
            scan_timestamp=1700000000.0,
            baseline={"status_code": 200, "response_time": 0.05, "response_size": 100, "jitter_std_dev": 0.01},
            probes_run=1,
            anomalies_found=1,
            results=[
                {
                    "parameter": "<img src=x>",
                    "probe_type": "Syntax Probe",
                    "probe_value": "'",
                    "status_code": 500,
                    "response_time": 0.05,
                    "size_delta": 10,
                    "db_error_matched": "SQLite <b>err</b>",
                    "anomaly_detected": True,
                    "raw_request": "GET <script>",
                    "raw_response_snippet": "<svg onload=alert(1)>",
                }
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "nested", "report.html")
            main.generate_html_report(report, out_path)
            with open(out_path, "r", encoding="utf-8") as handle:
                content = handle.read()
            self.assertNotIn("<script>alert(1)</script>", content)
            self.assertNotIn("<svg onload=alert(1)>", content)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", content)


if __name__ == "__main__":
    unittest.main()
