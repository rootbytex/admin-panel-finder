from __future__ import annotations

import unittest

from adminfinder.smart_path import (
    children_for,
    expand_from_bases,
    framework_prefix_paths,
    is_expandable_base,
    path_key,
)


class SmartPathTests(unittest.TestCase):
    def test_admin_404_does_not_block_index_php_admin(self) -> None:
        prefixes = framework_prefix_paths(None, None)
        keys = {path_key(item) for item in prefixes}
        self.assertIn("/index.php/admin", keys)
        self.assertIn("/index.php/login", keys)
        self.assertIn("/index/admin", keys)
        self.assertIn("/index/login", keys)

    def test_children_from_index_page(self) -> None:
        kids = children_for("/index/page", max_depth=1)
        keys = {path_key(item) for item in kids}
        self.assertIn("/index/page/admin", keys)
        self.assertIn("/index/page/login", keys)
        self.assertIn("/index/page/administrator", keys)
        self.assertIn("/index/page/dashboard", keys)

    def test_expand_dedupes_and_caps(self) -> None:
        already = {path_key("/index/page/admin")}
        out = expand_from_bases(
            ["/index/page"],
            already=already,
            max_candidates=3,
            max_depth=1,
        )
        self.assertNotIn(path_key("/index/page/admin"), {path_key(item) for item in out})
        self.assertLessEqual(len(out), 3)

    def test_leaf_admin_is_not_a_base(self) -> None:
        self.assertFalse(is_expandable_base("/admin", status=200, soft_404=False))
        self.assertFalse(is_expandable_base("/index/page", status=404, soft_404=False))
        self.assertTrue(is_expandable_base("/index/page", status=200, soft_404=False))
