"""Deterministic golden fixture: one scripted scan via MockTransport.

Runs the full CLI pipeline without network or randomness and stores every
functional output (journals, JSON reports) plus the console text into a
caller-provided directory. Used by ``tests.integration.test_golden_fixture``
to pin the behavior contract byte-for-byte.
"""
import json, sys
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from io import StringIO
from pathlib import Path
from unittest.mock import patch
import httpx

from techfingerprint.cli import main
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy

HTML = lambda body: (200, [('Content-Type', 'text/html')], body.encode())
JS = lambda body: (200, [('Content-Type', 'application/javascript')], body.encode())

def smap(sources, contents):
    return (200, [('Content-Type', 'binary/octet-stream')],
            json.dumps({'version': 3, 'sources': sources, 'mappings': 'AAAA', 'sourcesContent': contents}).encode())

SHELL = '<html><body><div id="app"></div></body></html>'

RESPONSES = {
    # seed page: navigation links, page artifacts, observe-only literal, external host
    'https://site.test/': HTML(
        '<a href="/shop/">shop</a><a href="/about">about</a>'
        '<script src="/assets/app.js"></script>'
        '<link rel="stylesheet" href="/assets/site.css">'
        '<img src="/logo.png">'
        '<script>var u="https://cdn.site.test/lib.js"+"?v=1";</script>'),
    # second page: duplicate artifact refs, deep navigation, redirect link
    'https://site.test/shop/': HTML(
        '<a href="/old">old</a><a href="/items/42">item</a>'
        '<script src="/assets/app.js"></script>'
        '<link rel="stylesheet" href="/assets/site.css">'),
    'https://site.test/about': HTML('<p>about</p>'),
    'https://site.test/items/42': HTML('<p>item page with <script src="/assets/app.js"></script>bundle</p>'),
    # redirect chain (display-level combination target)
    'https://site.test/old': (307, [('Location', 'https://site.test/new')], b''),
    'https://site.test/new': HTML('<p>new page</p>'),
    # static dependencies
    'https://site.test/assets/app.js': JS(
        'console.log("bundle"); //# sourceMappingURL=/assets/app.js.map\n'),
    'https://site.test/assets/app.js.map': smap(
        ['webpack://app/src/index.js'],
        ['/* Swiper 6.8.1 */ core-js@3.4.1; new Spinner().spin();']),
    'https://site.test/assets/site.css': (200, [('Content-Type', 'text/css')], b'body{color:red}'),
    'https://site.test/logo.png': (200, [('Content-Type', 'image/png')], b'\x89PNG fake'),
    # 404 asset with html body
    'https://site.test/assets/missing.js': (404, [('Content-Type', 'text/html')], SHELL.encode()),
    # artifact URL answered with the SPA shell (soft-404)
    'https://site.test/assets/ghost.js': (200, [('Content-Type', 'text/html')], SHELL.encode()),
}

JOURNALS = ('references.jsonl', 'inventory.jsonl', 'evidence/evidence.jsonl',
            'run.json', 'pipeline-events.jsonl', 'analyzer-events.jsonl',
            'scope.jsonl', 'tools.json', 'artifacts/references.jsonl',
            'artifacts/inventory.jsonl', 'artifacts/http/exchanges.jsonl')


def run(out_dir: Path, root_dir: Path | None = None) -> None:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    root = Path(root_dir) if root_dir is not None else out_dir / 'workspace'
    root.mkdir(parents=True, exist_ok=True)
    policy = replace(CollectionPolicy(), pause_seconds=0, read_timeout=2, connect_timeout=2,
                     offline_tools=False, websocket_read_timeout=1)
    cfg = root / 'settings.json'; cfg.write_text(json.dumps(asdict(policy)))
    results = root / 'results'
    before = set(results.iterdir()) if results.exists() else set()
    real = httpx.Client
    seen = []
    def reply(req):
        url = str(req.url); seen.append(url)
        spec = RESPONSES[url]
        return httpx.Response(status_code=spec[0], headers=spec[1], content=spec[2])
    output = StringIO()
    with patch('techfingerprint.services.collection.transport.http.httpx.Client',
               side_effect=lambda *a, **kw: real(*a, transport=httpx.MockTransport(reply), **kw)), \
            redirect_stdout(output):
        code = main(['--asset', 'https://site.test/', '--config', str(cfg),
                     '--results-dir', str(results), '--skip-tool-check', '--non-interactive',
                     '--depth', '2', '--artifact-depth', '2'])
    assert code == 0, code
    folder = (set(results.iterdir()) - before).pop()
    (out_dir / 'console.txt').write_text(output.getvalue())
    (out_dir / 'request-order.txt').write_text('\n'.join(seen))
    logs = folder / 'logs'
    for name in JOURNALS:
        src = logs / name
        if src.exists():
            dst = out_dir / name.replace('/', '__')
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(src.read_text())
    dst = out_dir / 'technologies.json'
    dst.write_text((folder / 'technologies.json').read_text())


if __name__ == '__main__':
    run(Path(sys.argv[1]))
