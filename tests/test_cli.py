import contextlib
import io
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from depscan.cli import main

FAKE_DETAILS = {
    "GHSA-test-1234": {
        "id": "GHSA-test-1234",
        "aliases": ["CVE-2026-0001"],
        "summary": "Flask demo vulnerability",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "flask"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "0.12.3"}],
                    }
                ],
            }
        ],
    }
}


class FakeOsvHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length))
        results = []
        for query in payload.get("queries", []):
            package = query.get("package", {})
            if package.get("name") == "flask" and query.get("version") == "0.12.2":
                results.append({"vulns": [{"id": "GHSA-test-1234"}]})
            else:
                results.append({})
        self._send({"results": results})

    def do_GET(self):
        vuln_id = self.path.rsplit("/", 1)[-1]
        if self.path.startswith("/v1/vulns/") and vuln_id in FAKE_DETAILS:
            self._send(FAKE_DETAILS[vuln_id])
        else:
            self.send_error(404)

    def _send(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class CliTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeOsvHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def run_main(self, argv):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
            code = main(argv)
        return code, buffer.getvalue()

    def test_reports_vulnerable_dependency(self):
        req = self.dir / "requirements.txt"
        req.write_text("flask==0.12.2\nrequests==2.31.0\n", encoding="utf-8")
        json_path = self.dir / "report.json"
        code, output = self.run_main(
            [str(req), "--osv-url", self.url, "--json", str(json_path)]
        )
        self.assertEqual(code, 1)
        self.assertIn("GHSA-test-1234", output)
        self.assertIn("CVE-2026-0001", output)
        self.assertIn("0.12.3", output)

        payload = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["summary"]["vulnerabilities"], 1)
        self.assertEqual(payload["results"][0]["package"]["name"], "flask")

    def test_clean_dependencies_exit_zero(self):
        req = self.dir / "requirements.txt"
        req.write_text("requests==2.31.0\n", encoding="utf-8")
        code, output = self.run_main([str(req), "--osv-url", self.url])
        self.assertEqual(code, 0)
        self.assertIn("sin vulnerabilidades", output)

    def test_unsupported_file(self):
        path = self.dir / "unknown.xyz"
        path.write_text("x", encoding="utf-8")
        code, output = self.run_main([str(path), "--osv-url", self.url])
        self.assertEqual(code, 2)
        self.assertIn("no soportado", output)

    def test_min_severity_filters_output(self):
        req = self.dir / "requirements.txt"
        req.write_text("flask==0.12.2\n", encoding="utf-8")
        code, output = self.run_main(
            [str(req), "--osv-url", self.url, "--min-severity", "critical"]
        )
        self.assertEqual(code, 1)
        self.assertNotIn("GHSA-test-1234", output)


if __name__ == "__main__":
    unittest.main()
