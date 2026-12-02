import base64
import gzip
import json
import tempfile
import threading
import unittest
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace, asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from websockets.sync.server import serve

from techfingerprint.cli import main, build_parser
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from techfingerprint.infrastructure.workspace import create_workspace, initialize_workspace
from techfingerprint.shared.models import AssetRecord, AssetReport, PortRecord
from techfingerprint.services.input.parser import parse_manual_assets
from techfingerprint.services.input.validator import validate_report
from techfingerprint.shared.models import ServiceEndpoint
from techfingerprint.services.scope.policy import ScopeManager
from techfingerprint.services.collection.infrastructure import InfrastructureCollector
from techfingerprint.services.scope.router import ServiceRouter
from techfingerprint.services.collection.discovery import DiscoveryEngine
from techfingerprint.services.artifacts.store import ArtifactStore
from techfingerprint.services.analysis.engine import EvidenceStore, Evidence
from techfingerprint.services.analysis import prepare_results
from techfingerprint.services.reporting import ReportEngine
from techfingerprint.services.reporting.final_report import validate_technology_report


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line]

@contextmanager
def local_http(callback):
    seen=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            seen.append((self.path,self.headers.get('Cookie','')))
            status,headers,body=callback(self.path,self.headers)
            self.send_response(status)
            for k,v in headers: self.send_header(k,v)
            self.send_header('Content-Length',str(len(body))); self.end_headers()
            try: self.wfile.write(body)
            except (BrokenPipeError,ConnectionResetError): pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    try: yield f'http://127.0.0.1:{server.server_port}',seen
    finally: server.shutdown(); server.server_close(); thread.join()

class UnifiedTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root=Path(self.tmp.name)
        self.policy=replace(CollectionPolicy(),pause_seconds=0,read_timeout=2,connect_timeout=2,offline_tools=False,websocket_read_timeout=1)
    def scan(self,*args,policy=None):
        cfg=self.root/'settings.json'; cfg.write_text(json.dumps(asdict(policy or self.policy)))
        out=self.root/'results'
        before=set(out.iterdir()) if out.exists() else set()
        with redirect_stdout(StringIO()): code=main([*args,'--config',str(cfg),'--results-dir',str(out),'--skip-tool-check','--non-interactive'])
        self.assertEqual(code,0)
        created=set(out.iterdir())-before
        self.assertEqual(len(created),1)
        return created.pop()
    def test_no_scan_profiles_in_cli(self):
        self.assertNotIn('--profile',build_parser().format_help()); self.assertNotIn('--nuclei',build_parser().format_help())
    def test_config_validation(self):
        for kwargs in ({'pause_seconds':-1},{'max_depth':-2},{'max_requests_per_asset':0},{'max_artifact_depth':-2},{'port_scan_ports':'22,-oX'},{'port_scan_ports':'65536'},{'offline_tools':'yes'},{'pause_seconds':float('nan')}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError): replace(self.policy,**kwargs)
    def test_manual_ip_and_port(self):
        r=parse_manual_assets(['127.0.0.1:8443','127.0.0.1:8080','[::1]:9000','ws://127.0.0.1:9000/socket'])
        self.assertEqual([p.port for p in r.assets[0].ports],[8443,8080]); self.assertEqual(r.assets[1].value,'::1'); self.assertEqual(r.assets[2].type,'url')
        self.assertIsNotNone(validate_report(r.to_dict())[0])
    def test_userinfo_rejected(self):
        r=parse_manual_assets(['http://user:secret@example.test/']); self.assertIsNone(validate_report(r.to_dict())[0])
    def test_scope_exact_scheme_host_port(self):
        a=AssetRecord(1,'http://example.test:8080/','url'); s=ScopeManager(ServiceEndpoint(a,a.value))
        self.assertTrue(s.allows('http://example.test:8080/assets/app.js')); self.assertFalse(s.allows('http://example.test:8081/')); self.assertFalse(s.allows('https://example.test:8080/')); self.assertFalse(s.allows('http://other.test:8080/'))
    def test_cookie_redirect_and_recursive_artifacts(self):
        def reply(path,headers):
            if path=='/': return 302,[('Location','/home'),('Set-Cookie','session=PRIVATE; Path=/; HttpOnly'),('Set-Cookie','only=PATHONLY; Path=/assets'),('Set-Cookie','secure=SECUREONLY; Path=/; Secure')],b''
            if path=='/home':
                if 'session=PRIVATE' not in headers.get('Cookie',''): return 403,[],b''
                return 200,[('Content-Type','text/html')],b'<script src="/assets/app.js?v=1"></script><a href="/about">About</a><a href="http://outside.invalid/a">out</a><form action="/do"></form><a href="/action?change=1">action</a>'
            if path=='/assets/app.js?v=1': return 200,[('Content-Type','application/javascript'),('Content-Encoding','gzip')],gzip.compress(b'/* jQuery JavaScript Library v3.7.1 */\nimport("./chunk.js");')
            if path=='/assets/chunk.js': return 200,[('Content-Type','application/javascript')],b'/* React v18.2.0 */\n//# sourceMappingURL=chunk.js.map'
            if path=='/assets/chunk.js.map': return 200,[('Content-Type','application/json')],b'{"version":3,"sources":[],"mappings":""}'
            if path=='/about': return 200,[('Content-Type','text/html')],b'<p>about</p>'
            return 404,[],b''
        with local_http(reply) as (url,seen):
            folder=self.scan('--asset',url,policy=replace(self.policy,max_depth=4)); requests=dict(seen)
        self.assertEqual(set(requests),{'/','/home','/assets/app.js?v=1','/about'})
        self.assertIn('session=PRIVATE',requests['/home']); self.assertNotIn('only=',requests['/home']); self.assertIn('only=PATHONLY',requests['/assets/app.js?v=1']); self.assertNotIn('secure=',str(seen))
        inv=rows(folder/'logs/artifacts/inventory.jsonl'); self.assertEqual(len(inv),4)
        # A fetched bundle's own imports and source maps stay un-fetched at
        # the default artifact-depth boundary (1).
        refs=rows(folder/'logs/artifacts/references.jsonl')
        self.assertTrue(all(r['decision']=='artifact-depth-limit' for r in refs if r['url'].endswith(('/assets/chunk.js','/assets/chunk.js.map'))))
        tech=json.loads((folder/'technologies.json').read_text()); self.assertFalse(validate_technology_report(tech)); self.assertIn(('jQuery','3.7.1'),[(x['name'],x.get('version')) for x in tech['technologies']])
        # The source is what a Dashboard client reads: which tool detected the
        # technology, where it showed up and why — all in English, no extra fields.
        by_name={x['name']:x for x in tech['technologies']}
        self.assertNotIn('findings',by_name['jQuery'])
        self.assertEqual(by_name['jQuery']['source'],f'Where detected: {url}/home\nDetected by: Tech-Stack-Discovery (Static Analyzer)\nDetection method: Library name and version signature in JavaScript code (resource linked from the page)')
        self.assertTrue(any('Detected by: Tech-Stack-Discovery (Header Analyzer)' in x['source'] for x in tech['technologies']))
        self.assertNotIn('PRIVATE',(folder/'logs/artifacts/inventory.jsonl').read_text()); self.assertNotIn('PATHONLY',(folder/'logs/artifacts/http/exchanges.jsonl').read_text())
        self.assertTrue(any(r['decision']=='outside-origin' for r in refs)); self.assertTrue(any(r['decision']=='observe-only' for r in refs))
    def test_self_redirect_unchanged_cookie_stops(self):
        with local_http(lambda p,h:(307,[('Location','/'),('Set-Cookie','test=1')],b'')) as (url,seen):
            folder=self.scan('--asset',url)
        self.assertEqual(len(seen),2); self.assertEqual(json.loads((folder/'logs/run.json').read_text())['coverage'],'partial')
        exchange=rows(folder/'logs/artifacts/http/exchanges.jsonl')[-1]
        self.assertEqual(exchange['stopCode'],'redirect_loop'); self.assertEqual(exchange['status'],307)
        self.assertEqual(exchange['setCookieCount'],1); self.assertTrue(exchange['cookieSent'])
    def test_ordinary_307_cookie_redirect(self):
        def reply(path,headers):
            if path=='/': return 307,[('Location','/home'),('Set-Cookie','session=LOCALSECRET; Path=/; HttpOnly')],b''
            if path=='/home' and 'session=LOCALSECRET' in headers.get('Cookie',''):
                return 200,[('Content-Type','text/html')],b'<script src="/app.js"></script>'
            if path=='/app.js' and 'session=LOCALSECRET' in headers.get('Cookie',''):
                return 200,[('Content-Type','application/javascript')],b'/* React v18.2.0 */'
            return 403,[],b''
        with local_http(reply) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual([p for p,c in seen],['/','/home','/app.js'])
        exchanges=rows(folder/'logs/artifacts/http/exchanges.jsonl')
        self.assertEqual([e['status'] for e in exchanges],[307,200,200])
        self.assertEqual([e['cookieSent'] for e in exchanges],[False,True,True])
        self.assertTrue(all(e['stopCode'] is None for e in exchanges))
        self.assertNotIn('LOCALSECRET',(folder/'logs/artifacts/http/exchanges.jsonl').read_text())
        self.assertIn('React',[e['name'] for e in json.loads((folder/'technologies.json').read_text())['technologies']])
    def test_redirect_diagnostics(self):
        cases=[('loop',lambda p,h:(302,[('Location','/next' if p=='/' else '/')],b''),self.policy,'redirect_loop',2),('limit',lambda p,h:(302,[('Location','/next')],b''),replace(self.policy,max_redirects=0),'redirect_limit',1),('missing',lambda p,h:(307,[],b''),self.policy,'invalid_redirect',1)]
        for name,reply,policy,reason,count in cases:
            with self.subTest(name=name):
                with local_http(reply) as (url,seen): folder=self.scan('--asset',url,policy=policy)
                self.assertEqual(len(seen),count)
                self.assertEqual(rows(folder/'logs/artifacts/http/exchanges.jsonl')[-1]['stopCode'],reason)
    def test_cross_origin_redirect_not_followed(self):
        with local_http(lambda p,h:(200,[],b'outside')) as (other,other_seen):
            with local_http(lambda p,h:(302,[('Location',other)],b'')) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual(len(seen),1); self.assertFalse(other_seen)
        self.assertEqual(rows(folder/'logs/artifacts/http/exchanges.jsonl')[0]['stopCode'],'redirect_outside_scope')
    def test_rate_limit_stops_run(self):
        with local_http(lambda p,h:(200,[],b'ok')) as (other,other_seen):
            with local_http(lambda p,h:(429,[('Retry-After','10')],b'')) as (url,seen): folder=self.scan('--asset',url,'--asset',other)
        self.assertEqual(len(seen),1); self.assertFalse(other_seen); self.assertEqual(json.loads((folder/'logs/run.json').read_text())['assets'][1]['status'],'skipped')
        self.assertEqual(rows(folder/'logs/artifacts/http/exchanges.jsonl')[0]['stopCode'],'rate_limited')
    def test_budget_counts_redirects(self):
        with local_http(lambda p,h:(302,[('Location','/two')],b'') if p=='/' else (200,[('Content-Type','text/html')],b'<script src="/app.js"></script>')) as (url,seen):
            folder=self.scan('--asset',url,policy=replace(self.policy,max_requests_per_asset=1))
        self.assertEqual(len(seen),1); self.assertEqual(json.loads((folder/'logs/run.json').read_text())['coverage'],'partial')
    def test_bounded_body(self):
        with local_http(lambda p,h:(200,[('Content-Type','text/html')],b'X'*128)) as (url,seen): folder=self.scan('--asset',url,policy=replace(self.policy,max_artifact_bytes=16))
        inv=rows(folder/'logs/artifacts/inventory.jsonl'); self.assertEqual(inv[0]['size'],16); self.assertFalse(inv[0]['complete'])
    def test_ip_recon_only_known_ports_and_binding(self):
        with local_http(lambda p,h:(200,[('Content-Type','text/html'),('Server','nginx/1.24.0')],b'<p>Hello</p>')) as (url,seen):
            port=int(url.rsplit(':',1)[1]); path=self.root/'recon.json'; path.write_text(json.dumps({'assets':[{'id':9,'type':'ip','value':'127.0.0.1','ports':[{'port':port,'protocol':'tcp','state':'open','service':'http'},{'port':22,'protocol':'tcp','state':'open','service':'OpenSSH','version':'9.0'}]}]}))
            folder=self.scan('--input',str(path))
        tech=json.loads((folder/'technologies.json').read_text())['technologies']; self.assertTrue(any(x['name']=='OpenSSH' and x['bindToPort']['port']==22 for x in tech)); self.assertTrue(any(x['name']=='nginx' and x['bindToPort']['port']==port for x in tech))
        self.assertTrue(all(x['bindToAsset']['type']=='ip' for x in tech))
    def test_nmap_default_manual_ip_and_explicit_port_config(self):
        class FakeRunner:
            def run(self,args,**kw):
                self.args=args; Path(args[args.index('-oX')+1]).write_text('<nmaprun><host><ports><port protocol="tcp" portid="12345"><state state="open"/><service name="http" product="nginx" version="1.24.0"/></port><port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>'); return SimpleNamespace(returncode=0)
        runner=FakeRunner(); a=AssetRecord(1,'127.0.0.1','ip')
        collector=InfrastructureCollector(self.policy,runner,self.root,'fake-nmap'); ports,reason=collector.ports(a,True)
        self.assertIsNone(reason); self.assertEqual(ports[0].port,12345); self.assertIn('--top-ports',runner.args); self.assertEqual(runner.args[-1],'127.0.0.1'); self.assertEqual(len(ServiceRouter().endpoints(a,ports)),2)
        collector=InfrastructureCollector(replace(self.policy,port_scan_ports='12345'),runner,self.root,'fake-nmap'); collector.ports(a,True); self.assertEqual(runner.args[runner.args.index('-p')+1],'12345')
        self.assertEqual(collector.ports(a,False),([],None))
    def test_ws_handshake_and_message(self):
        def handler(ws): ws.send('hello'); ws.close()
        with serve(handler,'127.0.0.1',0) as server:
            t=threading.Thread(target=server.serve_forever,daemon=True); t.start()
            port=server.socket.getsockname()[1]; folder=self.scan('--asset',f'ws://127.0.0.1:{port}/socket'); server.shutdown(); t.join()
        inv=rows(folder/'logs/artifacts/inventory.jsonl'); self.assertTrue(any(x['source']=='websocket-handshake' for x in inv)); self.assertTrue(any(x['source']=='websocket-message' for x in inv)); self.assertIn('WebSocket',(folder/'technologies.json').read_text())
    def test_har_offline_and_selected_origin(self):
        path=self.root/'capture.har'; body=b'/* React v18.2.0 */'
        def entry(url): return {'request':{'url':url},'response':{'status':200,'headers':[{'name':'Set-Cookie','value':'x=SECRET'}],'content':{'mimeType':'application/javascript','encoding':'base64','text':base64.b64encode(body).decode()}}}
        path.write_text(json.dumps({'log':{'entries':[entry('https://example.test/a.js'),entry('https://else.test/b.js')]}}))
        with patch('httpx.Client',side_effect=AssertionError('network used')): folder=self.scan('--har',str(path),'--har-origin','https://example.test')
        self.assertEqual(json.loads((folder/'logs/run.json').read_text())['networkRequests'],0); self.assertEqual(len(rows(folder/'logs/artifacts/inventory.jsonl')),1); self.assertIn('React',(folder/'technologies.json').read_text()); self.assertNotIn('SECRET',(folder/'logs/artifacts/inventory.jsonl').read_text())
    def test_har_captured_redirect_and_success_same_url(self):
        path=self.root/'capture.har'
        def entry(url,status,mime,body,headers=()):
            return {'request':{'url':url},'response':{'status':status,'headers':[{'name':k,'value':v} for k,v in headers],'content':{'mimeType':mime,'text':body}}}
        root='https://example.test/'
        path.write_text(json.dumps({'log':{'entries':[
            entry(root,307,'text/html','<h1>Redirect</h1>',[('Location',root),('Set-Cookie','session=SECRET')]),
            entry(root,200,'text/html','<script src="/app.js"></script>'),
            entry(root+'app.js',200,'application/javascript','/* React v18.2.0 */')
        ]}}))
        with patch('httpx.Client',side_effect=AssertionError('network used')):
            folder=self.scan('--har',str(path),'--har-origin',root)
        self.assertEqual([a['statusCode'] for a in rows(folder/'logs/artifacts/inventory.jsonl')],[307,200,200])
        self.assertEqual(json.loads((folder/'logs/run.json').read_text())['networkRequests'],0)
        self.assertIn('React',(folder/'technologies.json').read_text())
        self.assertNotIn('SECRET',(folder/'logs/artifacts/inventory.jsonl').read_text())
    def test_content_dedup_preserves_provenance(self):
        store=ArtifactStore(self.root/'artifacts'); a=AssetRecord(1,'http://example.test/','url'); endpoint=ServiceEndpoint(a,a.value)
        first=store.save(endpoint,a.value+'a.js',200,{},'application/javascript',b'same',0); second=store.save(endpoint,a.value+'b.js',200,{},'application/javascript',b'same',1,first.id)
        self.assertEqual(first.path,second.path); self.assertNotEqual(first.id,second.id); self.assertEqual(len(rows(store.root/'inventory.jsonl')),2)
    def test_report_conflicting_versions_and_port_isolation(self):
        a=AssetRecord(1,'127.0.0.1','ip'); report=AssetReport([a]); ws=create_workspace(self.root,report); store=EvidenceStore(ws.logs/'evidence/evidence.jsonl')
        for port,version in ((80,'1.0'),(80,'2.0'),(443,'3.0')):
            store.add(Evidence(1,'ip',a.value,port,'tcp','nginx',version,'likely','web_server','test'))
        with redirect_stdout(StringIO()): self.assertEqual(ReportEngine(ws,prepare_results(store)).write(),2)
        result=json.loads(ws.final_report.read_text()); byport={x['bindToPort']['port']:x.get('version') for x in result['technologies']}; self.assertEqual(byport,{80:None,443:'3.0'}); self.assertFalse(validate_technology_report(result))

if __name__=='__main__': unittest.main()
