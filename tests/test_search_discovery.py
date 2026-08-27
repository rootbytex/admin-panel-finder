from __future__ import annotations

import unittest

from adminfinder.scope import ScopeEngine
from adminfinder.search_discovery import (
    candidates_from_search_html,
    extract_result_urls,
    normalize_result_url,
    search_queries,
)


DDG = """
<html><body>
<a class="result__a" href="https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Findex.php%2Fadmin">admin</a>
<a href="https://evil.example/login">out of scope</a>
<a href="https://example.com/wp-login.php">wp</a>
</body></html>
"""


class SearchDiscoveryTests(unittest.TestCase):
    def test_queries_are_admin_login_focused(self) -> None:
        qs = search_queries("example.com")
        self.assertTrue(any("inurl:admin" in item for item in qs))
        self.assertTrue(any("inurl:login" in item for item in qs))
        self.assertTrue(all("site:example.com" in item for item in qs))

    def test_normalize_uddg_wrapper(self) -> None:
        raw = "https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fadmin"
        self.assertEqual(normalize_result_url(raw), "https://example.com/admin")

    def test_pipeline_scope_and_dedupe(self) -> None:
        scope = ScopeEngine.default_for("example.com")
        urls = extract_result_urls(DDG)
        self.assertTrue(any("example.com" in item for item in urls))
        paths = candidates_from_search_html(DDG, scope, limit=40)
        keys = {item.lower().rstrip("/") for item in paths}
        self.assertIn("/index.php/admin", keys)
        self.assertIn("/wp-login.php", keys)
        self.assertFalse(any("evil" in item for item in paths))
        oos = [item.hostname for item in scope.out_of_scope]
        self.assertTrue(any("evil.example" in host for host in oos))
