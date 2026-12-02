import unittest

from techfingerprint.services.input.validator import validate_report


class ValidatorTests(unittest.TestCase):
    def test_valid_report_with_relations_and_binding(self):
        raw = {
            "assets": [
                {"id": 1, "value": "192.0.2.10", "type": "ip", "ports": [{"port": 443}]},
                {"id": 2, "value": "app.example.com", "type": "subdomain"},
            ],
            "relations": [{"parentAssetId": 1, "childAssetId": 2, "relationType": "HOSTS", "isPrimary": True}],
            "portBindings": [{"assetId": 2, "ipAssetId": 1, "port": 443, "protocol": "tcp", "bindingSource": "MANUAL"}],
        }
        report, issues = validate_report(raw)
        self.assertIsNotNone(report)
        self.assertFalse([issue for issue in issues if issue.severity == "error"])
        self.assertEqual(len(report.port_bindings), 1)

    def test_unresolved_port_roundtrip(self):
        from techfingerprint.services.input.normalizer import normalize_report
        raw = {"assets": [{"id": 1, "type": "domain", "value": "example.com"}],
               "unresolvedPorts": [{"assetId": 1, "port": 443, "protocol": "tcp", "state": "unknown"}]}
        report, issues = validate_report(raw)
        self.assertIsNotNone(report, issues)
        self.assertEqual(normalize_report(report).to_dict()["unresolvedPorts"], raw["unresolvedPorts"])
        self.assertEqual(report.assets[0].ports, [])

    def test_rejects_invalid_port(self):
        report, issues = validate_report({"assets": [{"id": 1, "value": "192.0.2.10", "type": "ip", "ports": [{"port": 70000}]}]})
        self.assertIsNone(report)
        self.assertTrue(any("0 to 65535" in issue.message for issue in issues))

    def test_rejects_bad_reference(self):
        report, issues = validate_report({
            "assets": [{"id": 1, "value": "example.com", "type": "domain"}],
            "relations": [{"parentAssetId": 1, "childAssetId": 99, "relationType": "HOSTS"}],
        })
        self.assertIsNone(report)
        self.assertTrue(any("id=99" in issue.message for issue in issues))


if __name__ == "__main__":
    unittest.main()
