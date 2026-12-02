import unittest

from techfingerprint.services.analysis.classifier import classify_technology


class TechnologyClassifierTests(unittest.TestCase):
    def test_whatweb_metadata_is_not_a_technology(self):
        for name in ("Country", "IP", "Title", "Cookies", "HttpOnly", "Secure", "RedirectLocation", "HTTPServer"):
            self.assertIsNone(classify_technology(name, engine="whatweb", evidence_type="whatweb-plugin"))

    def test_named_web_technology_categories(self):
        for name, category in {"Nginx":"web_server", "jsDelivr":"cdn", "Yandex.Metrika":"analytics", "VK Pixel":"analytics", "Google Tag Manager":"tag_manager", "Open Graph":"web_standard", "Spin.js":"library", "Swiper":"library"}.items():
            self.assertEqual(classify_technology(name), category)

    def test_expected_categories_are_retained(self):
        self.assertEqual(classify_technology("jQuery"), "library")
        self.assertEqual(classify_technology("React"), "framework")
        self.assertEqual(classify_technology("PHP"), "language")
        self.assertEqual(classify_technology("WordPress"), "cms")
        self.assertEqual(classify_technology("Drupal module: views"), "cms_extension")


if __name__ == "__main__":
    unittest.main()
