import unittest

from techfingerprint.services.input.parser import parse_manual_assets


class ParserTests(unittest.TestCase):
    def test_manual_types(self):
        report = parse_manual_assets([
            "domain:example.com",
            "subdomain:app.example.com",
            "https://app.example.com/login",
            "192.0.2.10",
        ])
        self.assertEqual([asset.type for asset in report.assets], ["domain", "subdomain", "url", "ip"])

    def test_deduplicates_manual_assets(self):
        report = parse_manual_assets(["example.com", "example.com"])
        self.assertEqual(len(report.assets), 1)


if __name__ == "__main__":
    unittest.main()
