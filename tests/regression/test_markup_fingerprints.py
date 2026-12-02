"""Passive signatures use structured HTML and banners from local files."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from techfingerprint.services.analysis.analyzers.markup import MarkupAnalyzer
from techfingerprint.services.artifacts.store import Artifact


class MarkupFingerprints(unittest.TestCase):

    def setUp(self):
        self.analyzer = MarkupAnalyzer()
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.path = Path(workspace.name) / 'artifact'

    def artifact(self, text, mime='text/html', *, role='primary', complete=True):
        self.path.write_text(text, encoding='utf-8')
        return Artifact('a1', None, 'https://local.test/resource', mime, 200, self.path,
                        0, {}, complete, {}, 'har', None, role)

    def scan(self, text, mime='text/html', *, role='primary'):
        artifact = self.artifact(text, mime, role=role)
        self.assertTrue(self.analyzer.supports(artifact))
        results = []
        self.analyzer.analyze(artifact, lambda *result: results.append(result))
        return results

    def test_dom_rules_require_related_real_tag_attributes(self):
        cases = [
            ('Alpine.js', None,
             '<div x-data><p x-show="ready">OK</p></div>',
             '<div x-data></div><p x-show="ready">OK</p>'),
            ('htmx', None,
             '<button data-hx-get="/items" data-hx-target="#items">Load</button>',
             '<button hx-get="/items">Load</button><div hx-target="#items"></div>'),
            ('Stimulus', None,
             '<div data-controller="gallery"><button data-action="click->gallery#next"></button></div>',
             '<div data-controller="gallery"><button data-action="click->menu#next"></button></div>'),
            ('Livewire', None,
             '<div wire:id="abc" wire:snapshot=\'{"state":{},"memo":{}}\'></div>',
             '<div wire:id="abc" wire:snapshot="some description"></div><button wire:click="show"></button>'),
            ('Hotwire Turbo', None,
             '<turbo-frame id="details" src="/details"></turbo-frame>',
             '<turbo-frame id="details"></turbo-frame>'),
            ('Angular', '20.0.1',
             '<app-root ng-version="20.0.1" _nghost-ng-c123></app-root>',
             '<div ng-version="20.0.1" data-nghost="fake"></div>'),
        ]
        for name, version, positive, negative in cases:
            with self.subTest(name=name):
                [(found, actual_version, confidence, source, category)] = self.scan(positive)
                expected_category = 'library' if name == 'htmx' else 'framework'
                self.assertEqual((found, actual_version, confidence, category), (name, version, 'likely', expected_category))
                self.assertTrue(source.startswith('HTML directive signature:'))
                self.assertEqual(self.scan(negative), [])

    def test_html_examples_and_inert_content_do_not_count_as_page_integration(self):
        sample = '<script src="https://js.stripe.com/v3/"></script><div x-data x-init="start()"></div>'
        for text in (
            '<!-- ' + sample + ' -->',
            '<code>' + sample + '</code>',
            '<textarea>' + sample + '</textarea>',
            '<template>' + sample + '</template>',
            '<pre>&lt;script src="https://js.stripe.com/v3/"&gt;&lt;/script&gt;</pre>',
            '<p title=\'<div x-data x-init="start()"></div>\'>example</p>',
            '<script type="text/plain" src="https://js.stripe.com/v3/"></script>',
        ):
            with self.subTest(text=text):
                self.assertEqual(self.scan(text), [])

    def test_vendor_scripts_require_documented_host_path_and_when_needed_id_type(self):
        cases = [
            ('Stripe', 'payment', None, 'https://js.stripe.com/v3/', 'https://js.stripe.com/v3/notes'),
            ('PayPal', 'payment', None, 'https://www.paypal.com/sdk/js?client-id=test', 'https://www.paypal.com/sdk/js'),
            ('Google Identity Services', 'identity', None, '//accounts.google.com/gsi/client', 'https://accounts.google.com/gsi/docs'),
            ('Google reCAPTCHA', 'anti_bot', None, 'https://www.google.com/recaptcha/api.js', 'https://www.google.com/recaptcha/api.json'),
            ('Cloudflare Turnstile', 'anti_bot', None, 'https://challenges.cloudflare.com/turnstile/v0/api.js', 'https://www.cloudflare.com/turnstile/v0/api.js'),
            ('Google Analytics', 'analytics', None, 'https://www.googletagmanager.com/gtag/js?id=G-TEST123&x=1', 'https://www.googletagmanager.com/gtag/js?id=AW-TEST123'),
            ('Google Tag Manager', 'tag_manager', None, 'https://www.googletagmanager.com/gtm.js?id=GTM-TEST123', 'https://www.googletagmanager.com/gtm.js?id=G-TEST123'),
            ('Shopify BuyButton.js', 'ecommerce', '3.0.1', 'https://sdks.shopifycdn.com/buy-button/3.0.1/buybutton.js', 'https://sdks.shopifycdn.com/buy-button/3.0.1/buybutton.js.map'),
            ('Intercom', 'customer_support', None, 'https://widget.intercom.io/widget/abcdef12', 'https://widget.intercom.io/widget/abcdef12/help'),
            ('Wix Headless', 'low_code', None,
             'https://manage.wix.com/_api/headless-business-setup/v1/headless-business/site-script.js',
             'https://static.wixstatic.com/_api/headless-business-setup/v1/headless-business/site-script.js'),
        ]
        for name, category, version, positive, negative in cases:
            with self.subTest(name=name):
                [(found, actual_version, confidence, source, actual_category)] = self.scan(
                    f'<script type="module" src="{positive}"></script>'
                )
                self.assertEqual((found, actual_version, confidence, actual_category), (name, version, 'likely', category))
                self.assertTrue(source.startswith('Official script reference:'))
                self.assertNotIn('TEST123', source)
                self.assertNotIn('abcdef12', source)
                self.assertEqual(self.scan(f'<script src="{negative}"></script>'), [])

    def test_script_urls_in_non_executable_contexts_and_lookalike_hosts_are_ignored(self):
        for text in (
            '<a href="https://js.stripe.com/v3/">documentation</a>',
            '<link rel="prefetch" href="https://js.stripe.com/v3/">',
            '<script data-src="https://js.stripe.com/v3/"></script>',
            '<script src="https://js.stripe.com.local.test/v3/"></script>',
            '<script src="https://js.stripe.com@local.test/v3/"></script>',
            '<script src="https://local.test@js.stripe.com/v3/"></script>',
            '<script src="https://js.stripe.com:9443/v3/"></script>',
            '<script src="https://[invalid/v3/"></script>',
            '<script src="data:text/javascript,https://js.stripe.com/v3/"></script>',
            '<script type="module; extra=1" src="https://js.stripe.com/v3/"></script>',
            '<script type="text/javascript; charset=utf-8" src="https://js.stripe.com/v3/"></script>',
            '<script src="https://js.stripe.com/unlisted/stripe.js"></script>',
            '<script src="https://www.googletagmanager.com/gtag/js?id=&amp;id=G-TEST123"></script>',
            '<script src="/local.js" src="https://js.stripe.com/v3/"></script>',
        ):
            with self.subTest(text=text):
                self.assertEqual(self.scan(text), [])

    def test_stripe_named_release_path_identifies_integration_without_build_version(self):
        [(name, version, _, _, _)] = self.scan('<script src="https://js.stripe.com/endive/stripe.js"></script>')
        self.assertEqual((name, version), ('Stripe', None))

    def test_asset_banners_provide_versions_only_at_the_start_of_css_or_js(self):
        cases = [
            ('Bootstrap', '5.3.8', 'text/css',
             '@charset "UTF-8";\n/*!\n * Bootstrap  v5.3.8 (https://getbootstrap.com/)\n * Licensed under MIT\n */\n:root{}',
             '/*! Bootstrap v5.3.8 described in this guide */\n:root{}'),
            ('Font Awesome', '6.7.2', 'text/css',
             '/*! Font Awesome Free 6.7.2 by @fontawesome - https://fontawesome.com */\n.fa{}',
             '/*! Assets based on Font Awesome Free 6.7.2 by @fontawesome - https://fontawesome.com */\n.fa{}'),
            ('Animate.css', '4.1.1', 'text/css',
             '/*!\n * animate.css - https://animate.style/\n * Version - 4.1.1\n */\n:root{}',
             '/*! animate.css - https://animate.style/ */\n/*! Version - 4.1.1 */\n:root{}'),
            ('jQuery UI', '1.14.1', 'application/javascript',
             '/*! jQuery UI - v1.14.1 - 2024-10-30\n * https://jqueryui.com\n */\n(()=>{})();',
             '/*! jQuery UI - v1.14.1 - 2024-10-30\n * https://local.test\n */\n(()=>{})();'),
            ('Tailwind CSS', '4.1.17', 'text/css',
             '/*! tailwindcss v4.1.17 | MIT License | https://tailwindcss.com */\n.flex{display:flex}',
             '/*! tailwindcss v4.1.17 | MIT License | https://local.test */\n.flex{display:flex}'),
        ]
        for name, version, mime, positive, negative in cases:
            with self.subTest(name=name):
                [(found, actual_version, confidence, source, category)] = self.scan(positive, mime, role='dependency')
                expected_category = 'framework' if name == 'Tailwind CSS' else 'library'
                self.assertEqual((found, actual_version, confidence, category), (name, version, 'likely', expected_category))
                self.assertTrue(source.startswith('Local asset banner:'))
                self.assertEqual(self.scan(negative, mime), [])
                self.assertEqual(self.scan('"banner copied into a string";\n' + positive, mime), [])
                self.assertEqual(self.scan('<pre>' + positive + '</pre>'), [])

    def test_incomplete_bodies_other_mimes_and_dependency_html_are_ineligible(self):
        for artifact in (
            self.artifact('', role='dependency'),
            self.artifact('', 'application/json'),
            self.artifact('', 'text/plain'),
            self.artifact('', complete=False),
            self.artifact('', 'text/css', complete=False),
        ):
            with self.subTest(mime=artifact.mime, complete=artifact.complete, role=artifact.role):
                self.assertFalse(self.analyzer.supports(artifact))

    def test_reads_bounded_byte_prefixes_of_artifacts(self):
        stripe = '<script src="https://js.stripe.com/v3/"></script>'
        paypal = '<script src="https://www.paypal.com/sdk/js?client-id=test"></script>'
        html = stripe + '<!--' + ('x' * (2 * 1024 * 1024)) + '-->' + paypal
        self.assertEqual([result[0] for result in self.scan(html)], ['Stripe'])
        self.assertEqual(self.scan('/*!' + ('é' * 5000) + '*/\n'
                                   '/*! Bootstrap v5.3.8 (https://getbootstrap.com/) */', 'text/css'), [])


if __name__ == '__main__':
    unittest.main()
