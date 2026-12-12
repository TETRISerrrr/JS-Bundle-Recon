"""Регрессионные тесты небольших общих функций."""
import unittest

from js_bundle_recon.utils import (
    combine_base_url, normalize_method, query_parameter_names,
    contains_dynamic_template,
)
from js_bundle_recon.classification import classify_candidate


class HelperTests(unittest.TestCase):
    def test_combine_base_url_keeps_query(self):
        result = combine_base_url("/k/api/", "purchase-item?tenant=${tenant}")
        self.assertEqual(result, "/k/api/purchase-item?tenant=${tenant}")

    def test_normalize_method(self):
        self.assertEqual(normalize_method("post"), "POST")
        self.assertEqual(normalize_method("TRACE"), "UNKNOWN")

    def test_query_parameter_names(self):
        self.assertEqual(
            query_parameter_names("tenant=1&point=2&tenant=3"),
            ["point", "tenant"],
        )

    def test_dynamic_template_detection(self):
        self.assertTrue(contains_dynamic_template("/api/items/${itemId}"))
        self.assertFalse(contains_dynamic_template("/api/items/123"))

    def test_timezone_is_not_a_javascript_route(self):
        category, record = classify_candidate(
            "Europe/Moscow", "bundle.js", 1, None, "regex"
        )
        self.assertIsNone(category)
        self.assertIsNone(record)


if __name__ == "__main__":
    unittest.main()
