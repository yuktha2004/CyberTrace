import unittest

from app.services.url_analyzer import analyze_url


class TestURLAnalyzer(unittest.TestCase):

    def test_empty_url(self):
        result = analyze_url("")

        self.assertEqual(result["threat_category"], "invalid_input")
        self.assertEqual(result["risk_score"], 0)

    def test_malformed_url(self):
        result = analyze_url("http://")

        self.assertEqual(result["threat_category"], "invalid_url")

    def test_https_url_without_configured_indicators(self):
        result = analyze_url("https://example.com")

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(
            result["threat_category"],
            "no_obvious_indicators",
        )

    def test_http_url(self):
        result = analyze_url("http://example.com")

        self.assertGreater(result["risk_score"], 0)
        self.assertIn(
            "The URL uses HTTP rather than HTTPS.",
            result["indicators"],
        )

    def test_ip_address_and_login_term(self):
        result = analyze_url("http://192.0.2.1/login")

        self.assertGreater(result["risk_score"], 0)
        self.assertTrue(result["indicators"])

    def test_result_has_required_fields(self):
        result = analyze_url("https://example.com")

        required_fields = {
            "risk_score",
            "threat_category",
            "summary",
            "explanation",
            "indicators",
        }

        self.assertTrue(required_fields.issubset(result.keys()))


if __name__ == "__main__":
    unittest.main()