from __future__ import annotations

import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from adminfinder.dns_engine import DNSDiscovery
from adminfinder.models import HostRecord, ScanConfig
from adminfinder.scanner import Scanner

LOGIN_HTML = (
    b"<!doctype html><html><head><title>Admin Login</title></head>"
    b"<body><h1>Admin Login</h1>"
    b"<form method='get' action='/'><input name='user'>"
    b"<input type='password' name='pass'><button>ok</button></form>"
    b"</body></html>"
)
PAGE_HTML = (
    b"<!doctype html><html><head><title>Index Page</title></head><body>"
    b"<h1>Index Page</h1><p>" + (b"unique-page-content " * 40) + b"</p></body></html>"
)
NOT_FOUND = b"<!doctype html><html><head><title>404 Not Found</title></head><body>missing</body></html>"
HOME = b"<!doctype html><html><head><title>Home</title></head><body>home</body></html>"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A003
        return

    def do_HEAD(self):  # noqa: N802
        self._send(self._body()[0], b"", ctype=self._body()[2])

    def do_GET(self):  # noqa: N802
        status, body, ctype = self._body()
        self._send(status, body, ctype=ctype)

    def _body(self) -> tuple[int, bytes, str]:
        path = (self.path or "/").split("?", 1)[0]
        if path.startswith("/__aegis_not_found_"):
            return 404, NOT_FOUND, "text/html"
        if path in {"/admin", "/admin/"}:
            return 404, NOT_FOUND, "text/html"
        if path in {"/index.php/admin", "/index/page/admin"}:
            return 200, LOGIN_HTML, "text/html"
        if path in {"/index/page", "/index/page/"}:
            return 200, PAGE_HTML, "text/html"
        if path in {"/", ""}:
            return 200, HOME, "text/html"
        return 404, NOT_FOUND, "text/html"

    def _send(self, status: int, body: bytes, ctype: str = "text/html") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)


class HierarchicalScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self.httpd.server_address[1])
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def test_discovers_index_php_admin_and_nested_smart_path(self) -> None:
        config = ScanConfig(
            root="127.0.0.1",
            threads=8,
            host_concurrency=4,
            rate=200.0,
            timeout=2.0,
            output_dir=str(Path(self.tmp.name) / "out"),
            live=False,
            ct=False,
            wayback=False,
            search_discovery=False,
            favicon_fingerprint=False,
            js_discovery=False,
            discovery_depth=1,
            time_limit=40.0,
        )
        scanner = Scanner(config)
        scanner._open_ports_for = lambda host: [self.port]  # type: ignore[method-assign]
        host = HostRecord(hostname="127.0.0.1", source="test", ips=["127.0.0.1"])
        dns = DNSDiscovery(scanner.scope, timeout=1.0, threads=1)
        scanner._scan_host(host, dns)
        urls = [item.url.rstrip("/") for item in scanner._findings]
        php_admin = any(u.endswith("/index.php/admin") for u in urls)
        nested = any(u.endswith("/index/page/admin") for u in urls)
        self.assertTrue(php_admin, f"missing /index.php/admin in {urls}")
        self.assertTrue(nested, f"missing /index/page/admin in {urls}")
        by_path = {item.url.rstrip("/").split("127.0.0.1:" + str(self.port), 1)[-1]: item for item in scanner._findings}
        php = next(item for item in scanner._findings if item.url.rstrip("/").endswith("/index.php/admin"))
        nested_f = next(item for item in scanner._findings if item.url.rstrip("/").endswith("/index/page/admin"))
        self.assertIn(php.discovery_source, {"wordlist", "framework"})
        self.assertEqual(nested_f.discovery_source, "smart_path")
        self.assertNotIn("/admin", by_path)


if __name__ == "__main__":
    unittest.main()
