"""External analyzers end-to-end: CLI scan against a local HTTP server.

The fake ``retire``/``syft`` executables on PATH stand in for the real
scanners (mock results, exit 0). The regression covers the full offline
tool path a real run takes: staging of collected artifacts, argument
shaping, subprocess execution, analyzer-events.jsonl rows, evidence
provenance and the report export.
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import unittest
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from techfingerprint.app.cli import main

HTML = (b'<html><head><script src="/app.js"></script>'
        b'<script src="/package.json"></script></head><body>ok</body></html>')
JS = b'/* React v18.2.0 */\n'
MANIFEST = b'{"dependencies": {"express": "^4.18.2"}}'

RETIRE_SH = r'''#!/bin/sh
out=""; path=""; prev=""
for a in "$@"; do
  case "$prev" in
    --outputpath) out="$a";;
    --path) path="$a";;
  esac
  prev="$a"
done
{ printf '{"data":['; first=1
  for f in "$path"/*; do
    [ -e "$f" ] || continue
    [ $first -eq 1 ] || printf ','
    printf '{"file":"%s","results":[{"component":"React","version":"18.2.0"}]}' "$(basename "$f")"
    first=0
  done
  printf ']}'; } > "$out"
exit 0
'''

SYFT_SH = r'''#!/bin/sh
out=""; dir=""; prev=""
for a in "$@"; do
  case "$prev" in
    -o) case "$a" in syft-json=*) out="${a#syft-json=}";; esac;;
  esac
  case "$a" in dir:*) dir="${a#dir:}";; esac
  prev="$a"
done
{ printf '{"artifacts":['; first=1
  for f in "$dir"/*/*; do
    [ -e "$f" ] || continue
    [ $first -eq 1 ] || printf ','
    printf '{"name":"Express","version":"4.18.2","locations":[{"path":"%s"}]}' "$f"
    first=0
  done
  printf ']}'; } > "$out"
exit 0
'''


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class ExternalAnalyzersEndToEnd(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.requests = []
        bodies = {'/': HTML, '/app.js': JS, '/package.json': MANIFEST}
        types = {'/': 'text/html', '/app.js': 'application/javascript', '/package.json': 'application/json'}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                cls.requests.append(self.path)
                body = bodies.get(self.path, b'')
                self.send_response(200 if body else 404)
                self.send_header('Content-Type', types.get(self.path, 'application/octet-stream'))
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        cls.server = ThreadingHTTPServer(('127.0.0.1', free_port()), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_mocked_scanners_run_end_to_end(self):
        with tempfile.TemporaryDirectory(prefix='ext-e2e-') as tmp:
            root = Path(tmp)
            fakebin = root / 'bin'
            fakebin.mkdir()
            (fakebin / 'retire').write_text(RETIRE_SH)
            (fakebin / 'syft').write_text(SYFT_SH)
            for fake in (fakebin / 'retire', fakebin / 'syft'):
                fake.chmod(0o755)
            policy = replace(CollectionPolicy(), pause_seconds=0, read_timeout=3, connect_timeout=3,
                             offline_tools=True, websocket_read_timeout=1)
            cfg = root / 'settings.json'
            cfg.write_text(json.dumps(asdict(policy)))
            out = root / 'results'
            # The adapters resolve missing tool paths from PATH (shutil.which).
            env = {**os.environ, 'PATH': f'{fakebin}:{os.environ.get("PATH", "")}'}
            with patch.dict(os.environ, env, clear=True):
                code = main(['--asset', f'http://127.0.0.1:{self.server.server_port}/',
                             '--config', str(cfg), '--results-dir', str(out),
                             '--skip-tool-check', '--non-interactive',
                             '--depth', '1', '--artifact-depth', '1'])
            self.assertEqual(code, 0)
            folder = max(p for p in out.iterdir() if p.is_dir())
            logs = folder / 'logs'

            # Only the local server was contacted, in discovery order.
            self.assertEqual(self.requests[0], '/')
            self.assertEqual(set(self.requests), {'/', '/app.js', '/package.json'})

            # The offline jobs ran and completed (analyzer-events contract rows).
            events = [json.loads(line) for line in (logs / 'analyzer-events.jsonl').read_text().splitlines()]
            by_tool = {row['tool']: row['status'] for row in events}
            self.assertEqual(by_tool.get('retire'), 'completed')
            self.assertEqual(by_tool.get('syft'), 'completed')

            # Evidence carries the mock results with their provenance.
            evidence = [json.loads(line) for line in (logs / 'evidence' / 'evidence.jsonl').read_text().splitlines()]
            retire_rows = [row for row in evidence if row['source'] == 'Retire.js local library identification']
            syft_rows = [row for row in evidence if row['source'] == 'Syft local package inventory']
            self.assertTrue(any(row['name'] == 'React' and row['version'] == '18.2.0' for row in retire_rows))
            self.assertTrue(any(row['name'] == 'Express' and row['version'] == '4.18.2' for row in syft_rows))

            # Run summary: no analyzer issues; export contains the findings.
            run_summary = json.loads((logs / 'run.json').read_text())
            self.assertEqual(run_summary['analyzerIssues'], [])
            report = json.loads((folder / 'technologies.json').read_text())
            names = {t['name'] for t in report['technologies']}
            self.assertIn('React', names)
            self.assertIn('Express', names)

    def tearDown(self):
        self.requests.clear()


if __name__ == '__main__':
    unittest.main()
