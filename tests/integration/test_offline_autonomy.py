import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
ORIGIN = 'https://asset.example'


class OfflineAutonomyTests(unittest.TestCase):
    def test_har_cookie_objects_are_attributed_to_the_response_with_no_values_saved(self):
        from techfingerprint.app.cli import main

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture = root / 'capture.har'
            entry = {
                'request': {'url': ORIGIN + '/', 'cookies': [{'name': 'BITBUCKETSESSIONID'}]},
                'response': {'status': 200, 'headers': [], 'cookies': [
                    {'name': 'i_like_gitea', 'value': 'secret-test-cookie-value'},
                    {'name': 'AWSALB', 'value': 'secret-test-cookie-value'},
                    {'name': 'AWSALBCORS', 'value': 'secret-test-cookie-value'},
                    {'name': '_gitlab_session\n'},
                ]},
            }
            capture.write_text(json.dumps({'log': {'entries': [entry]}}), encoding='utf-8')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(['--har', str(capture), '--har-origin', ORIGIN,
                                       '--results-dir', directory]), 0)
            report, = root.glob('*/technologies.json')
            observed = {row['name']: row['source'] for row in json.loads(report.read_text())['technologies']}
            self.assertIn('HAR response.cookies', observed['Gitea'])
            self.assertIn('Fingerprint Catalog, Rapid7 Recog', observed['Gitea'])
            self.assertIn('HAR response.cookies', observed['AWS Application Load Balancer'])
            self.assertNotIn('Bitbucket', observed)
            self.assertNotIn('GitLab', observed)
            for path in report.parent.rglob('*'):
                if path.is_file():
                    self.assertNotIn(b'secret-test-cookie-value', path.read_bytes())

    def test_har_cli_runs_with_socket_dns_and_external_processes_denied(self):
        guarded_cli = textwrap.dedent('''
            import socket
            import sys

            attempts = []

            def deny_network(event, args):
                if event.startswith(('socket.', 'subprocess.', 'os.exec', 'os.posix_spawn', 'os.spawn', 'os.fork')) or event in (
                    'os.system', 'ctypes.dlopen',
                ):
                    attempts.append(event)
                    raise PermissionError('Network and external processes are disabled for offline replay')

            sys.addaudithook(deny_network)
            for operation in (socket.socket, lambda: socket.getaddrinfo('blocked.example', 443)):
                try:
                    operation()
                except PermissionError:
                    pass
                else:
                    raise AssertionError('The network guard did not block the probe')
            if attempts != ['socket.__new__', 'socket.getaddrinfo']:
                raise AssertionError(attempts)
            attempts.clear()

            from techfingerprint.app.cli import main
            status = main(sys.argv[1:])
            if attempts:
                raise AssertionError(attempts)
            raise SystemExit(status)
        ''')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture = root / 'capture.har'
            results = root / 'results'
            capture.write_text(json.dumps({'log': {'entries': [
                self._entry(ORIGIN + '/', 'text/html',
                            '<script src="https://js.chargebee.com/v2/chargebee.js"></script>'),
                self._entry(ORIGIN + '/api.json', 'application/json',
                            '{"openapi":"3.1.0","info":{"title":"Example","version":"2"},"paths":{}}'),
                self._entry('https://js.chargebee.com/v2/chargebee.js', 'application/javascript', ''),
            ]}}), encoding='utf-8')
            env = dict(os.environ, PYTHONPATH=str(ROOT / 'src'), TECH_STACK_DISCOVERY_HOME=str(ROOT))
            env.pop('TECH_STACK_DISCOVERY_EXTRA_FINGERPRINTS', None)
            result = subprocess.run(
                [sys.executable, '-c', guarded_cli, '--har', str(capture), '--har-origin', ORIGIN,
                 '--results-dir', str(results)], cwd=root, env=env, text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report, = results.glob('*/technologies.json')
            exported = {row['name']: row for row in json.loads(report.read_text())['technologies']}
            counts = json.loads((report.parent / 'logs/run.json').read_text())
            self.assertEqual((counts['networkRequests'], counts['matchedResponses']), (0, 2))
            self.assertEqual(exported['OpenAPI']['version'], '3.1.0')
            self.assertIn('Detected by: Tech-Stack-Discovery (Fingerprint Catalog)',
                          exported['Chargebee.js']['source'])

    @staticmethod
    def _entry(url, mime, body):
        return {
            'request': {'url': url, 'method': 'GET'},
            'response': {'status': 200, 'headers': [], 'content': {'mimeType': mime, 'text': body}},
        }
