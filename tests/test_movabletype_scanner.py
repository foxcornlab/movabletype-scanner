#!/usr/bin/env python3
"""Tests for movabletype_scanner.py.

Covers version parsing and grading on every band (including the
packed lib/MT.pm $VERSION, the Premium 2.x line, the end-of-life
lines, and the bare-version trap), the wizard-presence combination
(including the MITIGATED verdict), live probing against mock
Movable Type servers (vulnerable, patched, wizard deleted, version
hidden, feed fallback, wizard redirect, non-MT, Premium), local
install inspection (PRODUCT_VERSION, packed fallback, wizard
deleted, missing lib/MT.pm), access-log hunting (plain and gzipped),
inventory mode and CLI exit codes.
"""

import gzip
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import movabletype_scanner as scanner


def make_handler(mode):
    """Build a mock Movable Type (or non-MT) HTTP handler for one mode.

    Modes: vulnerable, patched, mitigated (wizard 404), hidden
    (no version anywhere), feed (version only in the Atom feed),
    redirect (wizard 302s to mt.cgi), premium_vuln, premium_fixed,
    non_mt.
    """
    versions = {
        "vulnerable": "9.3.1",
        "patched": "9.3.3",
        "mitigated": "9.3.1",
        "hidden": None,
        "feed": "9.0.11",
        "redirect": "9.0.11",
        "premium_vuln": "2.19",
        "premium_fixed": "2.21",
        "non_mt": None,
    }
    premium = mode.startswith("premium")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, body, headers=None):
            data = body.encode("utf-8")
            self.send_response(status)
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            version = versions[mode]
            product = "Movable Type Premium" if premium else "Movable Type"
            if path == "/mt/mt-wizard.cgi":
                if mode == "mitigated" or mode == "non_mt":
                    self._send(404, "<html><body>Not Found</body></html>")
                elif mode == "redirect":
                    self._send(302, "", {"Location": "/mt/mt.cgi"})
                else:
                    self._send(200,
                               "<html><head><title>Configuration Wizard"
                               "</title></head><body>Movable Type "
                               "Configuration Wizard</body></html>")
                return
            if path == "/mt/mt-data-api.cgi":
                if mode in ("mitigated", "non_mt"):
                    self._send(404, "not found")
                else:
                    self._send(200, "Movable Type Data API")
                return
            if path == "/mt/mt.cgi":
                if mode == "non_mt":
                    self._send(404, "not found")
                else:
                    body = ("<html><head>"
                            '<meta name="generator" content="%s %s" />'
                            "</head><body>Movable Type sign in</body></html>"
                            % (product, version))
                    self._send(200, body)
                return
            if path == "/atom.xml":
                if mode == "feed":
                    body = ('<?xml version="1.0"?><feed xmlns='
                            '"http://www.w3.org/2005/Atom"><generator '
                            'uri="http://www.sixapart.com/movabletype/">'
                            "Movable Type %s</generator></feed>" % version)
                    self._send(200, body)
                else:
                    self._send(404, "not found")
                return
            if path == "/":
                if mode == "non_mt":
                    self._send(200, "<html><head><title>Welcome</title>"
                                    "</head><body>hello</body></html>")
                    return
                if mode == "feed":
                    body = ('<html><head><title>Blog</title>'
                            '<link rel="alternate" '
                            'type="application/atom+xml" href="/atom.xml" />'
                            "</head><body>posts</body></html>")
                    self._send(200, body)
                    return
                if mode == "hidden":
                    body = ('<html><head><title>Blog</title></head><body>'
                            '<script src="/mt-static/js/mt.js"></script>'
                            "posts</body></html>")
                    self._send(200, body)
                    return
                body = ('<html><head>'
                        '<meta name="generator" content="%s %s" />'
                        "</head><body>posts</body></html>"
                        % (product, version))
                self._send(200, body)
                return
            self._send(404, "not found")

    return Handler


def run_server(mode):
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(mode))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


class TestParseVersion(unittest.TestCase):
    def test_dotted(self):
        self.assertEqual(scanner.parse_version("9.3.1"),
                         ((9, 3, 1), False, False))
        self.assertEqual(scanner.parse_version("Movable Type 9.0.12"),
                         ((9, 0, 12), False, False))

    def test_premium(self):
        version, premium, bare = scanner.parse_version(
            "Movable Type Premium 2.19")
        self.assertEqual(version, (2, 19, 0))
        self.assertTrue(premium)
        self.assertFalse(bare)

    def test_packed_mt_version(self):
        # lib/MT.pm $VERSION: '9.003002' means 9.3.2.
        self.assertEqual(scanner.parse_version("9.003002"),
                         ((9, 3, 2), False, False))
        self.assertEqual(scanner.parse_version("9.000012"),
                         ((9, 0, 12), False, False))
        self.assertEqual(scanner.parse_version("8.008008"),
                         ((8, 8, 8), False, False))

    def test_bare(self):
        version, _premium, bare = scanner.parse_version("9.3")
        self.assertIsNone(version)
        self.assertTrue(bare)

    def test_garbage(self):
        self.assertEqual(scanner.parse_version("no version here"),
                         (None, False, False))
        self.assertEqual(scanner.parse_version(None),
                         (None, False, False))


class TestGradeVersion(unittest.TestCase):
    def test_supported_lines(self):
        self.assertEqual(scanner.grade_version((9, 3, 1))[0], "VULNERABLE")
        # 9.3.2 closes the wizard flaw only; still VULNERABLE overall.
        self.assertEqual(scanner.grade_version((9, 3, 2))[0], "VULNERABLE")
        self.assertEqual(scanner.grade_version((9, 3, 3))[0], "PATCHED")
        self.assertEqual(scanner.grade_version((9, 3, 5))[0], "PATCHED")
        self.assertEqual(scanner.grade_version((9, 0, 11))[0], "VULNERABLE")
        self.assertEqual(scanner.grade_version((9, 0, 12))[0], "VULNERABLE")
        self.assertEqual(scanner.grade_version((9, 0, 13))[0], "PATCHED")
        self.assertEqual(scanner.grade_version((8, 8, 7))[0], "VULNERABLE")
        self.assertEqual(scanner.grade_version((8, 8, 8))[0], "VULNERABLE")
        self.assertEqual(scanner.grade_version((8, 8, 9))[0], "PATCHED")

    def test_eol_lines(self):
        for version in [(3, 3, 0), (4, 2, 1), (5, 1, 0), (6, 0, 0),
                        (7, 9, 3), (8, 0, 14), (8, 4, 3)]:
            verdict, detail = scanner.grade_version(version)
            self.assertEqual(verdict, "VULNERABLE", version)
            rows = scanner.grade_per_cve(version)
            self.assertTrue(any("end-of-life" in r["detail"]
                                for r in rows), version)

    def test_premium_line(self):
        self.assertEqual(
            scanner.grade_version((2, 19, 0), premium=True)[0],
            "VULNERABLE")
        self.assertEqual(
            scanner.grade_version((2, 20, 0), premium=True)[0],
            "VULNERABLE")
        self.assertEqual(
            scanner.grade_version((2, 21, 0), premium=True)[0],
            "PATCHED")

    def test_unknown_lines(self):
        for version, premium in [((2, 19, 0), False), ((3, 2, 1), False),
                                 ((9, 1, 0), False), ((9, 2, 0), False),
                                 ((8, 5, 0), False), ((10, 0, 0), False),
                                 (None, False)]:
            self.assertEqual(
                scanner.grade_version(version, premium)[0], "UNKNOWN",
                (version, premium))

    def test_none(self):
        self.assertEqual(scanner.grade_version(None)[0], "UNKNOWN")


class TestCombineVerdict(unittest.TestCase):
    def test_vulnerable_wizard_absent_is_mitigated(self):
        # 4.x: only the wizard flaw applies, so deleting it mitigates.
        verdict, detail = scanner.combine_verdict(
            scanner.grade_version((4, 2, 1)), "absent",
            per_cve=scanner.grade_per_cve((4, 2, 1)))
        self.assertEqual(verdict, "MITIGATED")
        self.assertIn("mitigates CVE-2026-125615 only", detail)

    def test_wizard_absent_does_not_clear_dec_batch(self):
        verdict, detail = scanner.combine_verdict(
            scanner.grade_version((9, 3, 1)), "absent",
            per_cve=scanner.grade_per_cve((9, 3, 1)))
        self.assertEqual(verdict, "VULNERABLE")
        self.assertIn("22 Dec flaws remain open", detail)

    def test_vulnerable_wizard_present(self):
        verdict, _d = scanner.combine_verdict(
            scanner.grade_version((9, 3, 1)), "present",
            per_cve=scanner.grade_per_cve((9, 3, 1)))
        self.assertEqual(verdict, "VULNERABLE")

    def test_vulnerable_wizard_unknown_assumes_present(self):
        verdict, detail = scanner.combine_verdict(
            scanner.grade_version((9, 3, 1)), "unknown",
            per_cve=scanner.grade_per_cve((9, 3, 1)))
        self.assertEqual(verdict, "VULNERABLE")
        self.assertIn("assumes", detail)

    def test_patched_stays_patched(self):
        for wizard in ("present", "absent", "unknown"):
            verdict, _d = scanner.combine_verdict(
                scanner.grade_version((9, 3, 3)), wizard,
                per_cve=scanner.grade_per_cve((9, 3, 3)))
            self.assertEqual(verdict, "PATCHED")

    def test_unknown_stays_unknown(self):
        verdict, _d = scanner.combine_verdict(
            scanner.grade_version((9, 1, 0)), "present")
        self.assertEqual(verdict, "UNKNOWN")


class TestProbeUrl(unittest.TestCase):
    def _probe(self, mode):
        server, url = run_server(mode)
        try:
            return scanner.probe_url(url)
        finally:
            server.shutdown()
            server.server_close()

    def test_vulnerable(self):
        result = self._probe("vulnerable")
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["version"], "9.3.1")
        self.assertEqual(result["wizard"], "present")

    def test_patched(self):
        result = self._probe("patched")
        self.assertEqual(result["verdict"], "PATCHED")
        self.assertEqual(result["version"], "9.3.3")

    def test_mitigated(self):
        # Wizard and Data API both gone, Listing Framework still
        # open via mt.cgi: overall stays VULNERABLE.
        result = self._probe("mitigated")
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["wizard"], "absent")
        self.assertEqual(result["data_api"], "absent")
        rows = {r["cve"]: r["verdict"] for r in result["per_cve"]}
        self.assertEqual(rows["CVE-2026-144980"], "MITIGATED")
        self.assertEqual(rows["CVE-2026-139968"], "VULNERABLE")

    def test_hidden_version(self):
        result = self._probe("hidden")
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIsNone(result["version"])
        self.assertEqual(result["wizard"], "present")

    def test_feed_fallback(self):
        result = self._probe("feed")
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["version"], "9.0.11")
        self.assertIn("Atom feed", result["version_source"])

    def test_wizard_redirect_counts_present(self):
        result = self._probe("redirect")
        self.assertEqual(result["wizard"], "present")
        self.assertEqual(result["verdict"], "VULNERABLE")

    def test_premium_vuln_and_fixed(self):
        self.assertEqual(self._probe("premium_vuln")["verdict"],
                         "VULNERABLE")
        self.assertEqual(self._probe("premium_fixed")["verdict"],
                         "PATCHED")

    def test_non_mt(self):
        result = self._probe("non_mt")
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("does not look like", result["detail"])

    def test_unreachable(self):
        result = scanner.probe_url("http://127.0.0.1:1")
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("could not reach", result["detail"])


class TestLocal(unittest.TestCase):
    def _mt_home(self, mt_pm_body, wizard=True):
        tmp = tempfile.mkdtemp()
        home = Path(tmp)
        (home / "lib").mkdir()
        (home / "lib" / "MT.pm").write_text(mt_pm_body)
        (home / "mt.cgi").write_text("#!/usr/bin/perl\n")
        (home / "mt-config.cgi").write_text("CGIPath http://x/mt/\n")
        if wizard:
            (home / "mt-wizard.cgi").write_text("#!/usr/bin/perl\n")
        return home

    def test_product_version_vulnerable(self):
        home = self._mt_home(
            "( $VERSION, $SCHEMA_VERSION ) = ( '9.003001', '9.0003' );\n"
            "( $PRODUCT_NAME, $PRODUCT_CODE, $PRODUCT_VERSION,\n"
            "$VERSION_ID, $RELEASE_NUMBER, $PORTAL_URL,,\n"
            "$RELEASE_VERSION_ID, ), = (, '__PRODUCT_NAME__',\n"
            "'__PRODUCT_CODE__',, '9.3.1', '__PRODUCT_VERSION_ID__',,\n"
            "'__RELEASE_NUMBER__', '__PORTAL_URL__',,\n"
            "'__RELEASE_VERSION_ID__',, );\n")
        result = scanner.check_local(str(home))
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["version"], "9.3.1")
        self.assertIn("$PRODUCT_VERSION", result["version_source"])
        self.assertEqual(result["wizard"], "present")

    def test_packed_version_fallback(self):
        # Placeholder PRODUCT_VERSION, packed $VERSION carries it.
        home = self._mt_home(
            "( $VERSION, $SCHEMA_VERSION ) = ( '9.000012', '9.0003' );\n"
            "( $PRODUCT_NAME, $PRODUCT_CODE, $PRODUCT_VERSION,\n"
            "$VERSION_ID, $RELEASE_NUMBER, $PORTAL_URL,,\n"
            "$RELEASE_VERSION_ID, ), = (, '__PRODUCT_NAME__',\n"
            "'__PRODUCT_CODE__',, '__PRODUCT_VERSION__',\n"
            "'__PRODUCT_VERSION_ID__',, '__RELEASE_NUMBER__',\n"
            "'__PORTAL_URL__',, '__RELEASE_VERSION_ID__',, );\n")
        result = scanner.check_local(str(home))
        # 9.0.12: wizard PATCHED, 22 Dec four VULNERABLE.
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["version"], "9.0.12")
        self.assertIn("packed", result["version_source"])

    def test_wizard_deleted_is_mitigated(self):
        home = self._mt_home(
            "( $VERSION, $SCHEMA_VERSION ) = ( '9.003001', '9.0003' );\n"
            "( $PRODUCT_NAME, $PRODUCT_CODE, $PRODUCT_VERSION,\n"
            "$VERSION_ID, $RELEASE_NUMBER, $PORTAL_URL,,\n"
            "$RELEASE_VERSION_ID, ), = (, '__PRODUCT_NAME__',\n"
            "'__PRODUCT_CODE__',, '9.3.1', '__PRODUCT_VERSION_ID__',,\n"
            "'__RELEASE_NUMBER__', '__PORTAL_URL__',,\n"
            "'__RELEASE_VERSION_ID__',, );\n",
            wizard=False)
        result = scanner.check_local(str(home))
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["wizard"], "absent")

    def test_missing_mt_pm(self):
        tmp = tempfile.mkdtemp()
        result = scanner.check_local(tmp)
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("lib/MT.pm", result["detail"])

    def test_missing_dir(self):
        result = scanner.check_local("/nonexistent/mt-home")
        self.assertEqual(result["verdict"], "UNKNOWN")


LOG_SAMPLE = (
    '203.0.113.7 - - [01/Dec/2026:10:11:12 +0900] "GET /mt/mt-wizard.cgi '
    'HTTP/1.1" 200 1234 "-" "curl/8.0"\n'
    '198.51.100.9 - - [01/Dec/2026:10:12:00 +0900] "POST /mt/mt-wizard.cgi'
    '?step=1 HTTP/1.1" 200 567 "-" "python-requests/2.0"\n'
    '203.0.113.7 - - [01/Dec/2026:10:13:44 +0900] "GET /mt/mt.cgi '
    'HTTP/1.1" 200 999 "-" "curl/8.0"\n'
    '198.51.100.9 - - [02/Dec/2026:09:00:00 +0900] "GET /mt/mt-wizard.cgi '
    'HTTP/1.1" 200 1234 "-" "python-requests/2.0"\n'
)


class TestAccessLog(unittest.TestCase):
    def test_hits(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log",
                                        delete=False) as handle:
            handle.write(LOG_SAMPLE)
            path = handle.name
        hits = scanner.hunt_access_log(path)
        self.assertEqual(hits["total"], 3)
        self.assertEqual(len(hits["ips"]), 2)
        self.assertEqual(hits["posts"], 1)
        self.assertEqual(hits["methods"]["GET"], 2)
        self.assertEqual(hits["first"].strftime("%Y-%m-%d"), "2026-12-01")
        self.assertEqual(hits["last"].strftime("%Y-%m-%d"), "2026-12-02")
        self.assertEqual(len(hits["samples"]), 3)

    def test_no_hits(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log",
                                        delete=False) as handle:
            handle.write('127.0.0.1 - - [01/Dec/2026:10:00:00 +0900] '
                         '"GET / HTTP/1.1" 200 1 "-" "-"\n')
            path = handle.name
        self.assertEqual(scanner.hunt_access_log(path)["total"], 0)

    def test_gzipped(self):
        path = os.path.join(tempfile.mkdtemp(), "access.log.gz")
        with gzip.open(path, "wt") as handle:
            handle.write(LOG_SAMPLE)
        self.assertEqual(scanner.hunt_access_log(path)["total"], 3)

    def test_missing_file(self):
        hits = scanner.hunt_access_log("/nonexistent/access.log")
        self.assertIn("could not open", hits["error"])


class TestInventoryAndCli(unittest.TestCase):
    def test_inventory_mixed(self):
        results = scanner.run_inventory([
            {"name": "a", "version": "9.3.1"},
            {"name": "b", "version": "9.3.3"},
            {"name": "c", "version": "9.1.0"},
            {"name": "d"},
        ])
        self.assertEqual([r["verdict"] for r in results],
                         ["VULNERABLE", "PATCHED", "UNKNOWN", "UNKNOWN"])

    def test_cli_version_exit_codes(self):
        self.assertEqual(scanner.main(["--version", "9.3.3"]), 0)
        self.assertEqual(scanner.main(["--version", "9.3.2"]), 1)
        self.assertEqual(scanner.main(["--version", "9.3.1"]), 1)
        self.assertEqual(scanner.main(["--version", "9.1.0"]), 2)
        self.assertEqual(scanner.main(["--version", "9.3"]), 2)
        self.assertEqual(scanner.main([]), 3)

    def test_cli_list(self):
        self.assertEqual(scanner.main(["--list"]), 0)

    def test_cli_json(self):
        self.assertEqual(scanner.main(["--version", "9.3.1", "--json"]), 1)


class TestPerCveAndPosture(unittest.TestCase):
    def _rows(self, version, premium=False, posture=None):
        return {r["cve"]: r["verdict"] for r in
                scanner.grade_per_cve(version, premium, posture)}

    def test_dec1_builds_never_clean(self):
        for version, premium in [((9, 3, 2), False), ((9, 0, 12), False),
                                 ((8, 8, 8), False), ((2, 20, 0), True)]:
            rows = self._rows(version, premium)
            self.assertEqual(rows["CVE-2026-125615"], "PATCHED")
            for cve in ("CVE-2026-139968", "CVE-2026-144980",
                        "CVE-2026-154040", "CVE-2026-150519"):
                self.assertEqual(rows[cve], "VULNERABLE", (version, cve))

    def test_pre_51_not_affected_by_dec_batch(self):
        rows = self._rows((4, 2, 1))
        self.assertEqual(rows["CVE-2026-125615"], "VULNERABLE")
        self.assertEqual(rows["CVE-2026-139968"], "NOT-AFFECTED")

    def test_data_api_deleted_never_clears_listing(self):
        rows = self._rows((9, 3, 2), posture={"data_api": "deleted"})
        self.assertEqual(rows["CVE-2026-144980"], "MITIGATED")
        self.assertEqual(rows["CVE-2026-150519"], "MITIGATED")
        self.assertEqual(rows["CVE-2026-139968"], "VULNERABLE")
        self.assertEqual(rows["CVE-2026-154040"], "VULNERABLE")

    def test_disabled_ui_mitigates_nothing(self):
        rows = self._rows((9, 3, 2),
                          posture={"data_api": "disabled-ui"})
        self.assertEqual(rows["CVE-2026-144980"], "VULNERABLE")

    def test_both_entry_points_closed_is_mitigated_not_patched(self):
        verdict, _d = scanner.grade_version(
            (9, 3, 2), posture={"data_api": "psgi-restricted",
                                "admin_restricted": "yes"})
        self.assertEqual(verdict, "MITIGATED")

    def test_cloud_posture_never_clears_grade(self):
        verdict, detail = scanner.grade_version(
            (9, 3, 2), posture={"cloud": "yes"})
        self.assertEqual(verdict, "VULNERABLE")
        self.assertIn("not proof of safety", detail)

    def test_premium_1x_eol(self):
        rows = self._rows((1, 5, 0), premium=True)
        self.assertTrue(all(v == "VULNERABLE" for v in rows.values()))

    def test_log_hunt_counts_data_api(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log",
                                         delete=False) as handle:
            handle.write(LOG_SAMPLE)
            handle.write(
                '203.0.113.7 - - [23/Dec/2026:10:00:00 +0900] '
                '"GET /mt/mt-data-api.cgi/v4/sites/1/entries '
                'HTTP/1.1" 200 42 "-" "curl/8.0"\n')
            path = handle.name
        hits = scanner.hunt_access_log(path)
        self.assertEqual(hits["data_api_total"], 1)
        self.assertEqual(hits["total"], 3)

    def test_cli_posture(self):
        self.assertEqual(scanner.main(
            ["--version", "9.3.2", "--data-api", "deleted",
             "--admin-restricted", "yes"]), 1)  # MITIGATED exits 1


if __name__ == "__main__":
    unittest.main()
