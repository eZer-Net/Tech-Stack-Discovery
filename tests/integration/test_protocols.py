import gzip
import json
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from types import SimpleNamespace

from techfingerprint.cli import main
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from techfingerprint.services.artifacts.store import ArtifactStore
from techfingerprint.services.artifacts.source_maps import SourceMapExtractor
from techfingerprint.services.analysis.engine import TechnologyEngine, EvidenceStore
from techfingerprint.shared.models import AssetRecord
from techfingerprint.shared.models import ServiceEndpoint
from techfingerprint.services.collection.infrastructure import InfrastructureCollector
from techfingerprint.infrastructure.runtime.runner import CommandRunner
from tests.integration.test_unified import local_http, rows

class ExtraTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root=Path(self.tmp.name)
        self.policy=replace(CollectionPolicy(),pause_seconds=0,connect_timeout=2,read_timeout=2,offline_tools=False,websocket_read_timeout=1)

    def scan(self,url,policy=None):
        cfg=self.root/'config.json'; cfg.write_text(json.dumps(asdict(policy or self.policy)))
        out=self.root/'results'
        before=set(out.iterdir()) if out.exists() else set()
        with redirect_stdout(StringIO()):
            self.assertEqual(main(['--asset',url,'--config',str(cfg),'--results-dir',str(out),'--skip-tool-check','--non-interactive']),0)
        created=set(out.iterdir())-before
        self.assertEqual(len(created),1)
        return created.pop()

    def tls_context(self):
        if not shutil.which('openssl'): self.skipTest('openssl unavailable')
        cert=self.root/'cert.pem'; key=self.root/'key.pem'
        cfg=self.root/'openssl.cnf'; cfg.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n')
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(key),'-out',str(cert),'-config',str(cfg)],check=True,capture_output=True)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)
        return ctx,replace(self.policy,ca_bundle=str(cert))

    def test_https_certificate_validation_and_tls_metadata(self):
        ctx,policy=self.tls_context()
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body=b'<html>hello</html>'; self.send_response(200); self.send_header('Content-Type','text/html'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
            def log_message(self,*args): pass
        with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
            server.socket=ctx.wrap_socket(server.socket,server_side=True); t=threading.Thread(target=server.serve_forever,daemon=True); t.start()
            try:
                url=f'https://127.0.0.1:{server.server_port}/'; bad=self.scan(url); good=self.scan(url,policy)
            finally: server.shutdown(); t.join()
        self.assertEqual(json.loads((bad/'logs/run.json').read_text())['coverage'],'partial')
        self.assertTrue(any(a['type']=='tls' for a in rows(good/'logs/artifacts/inventory.jsonl')))
        self.assertIn('TLS',(good/'technologies.json').read_text())

    def test_http2_negotiation(self):
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        from h2.events import RequestReceived
        ctx,policy=self.tls_context(); ctx.set_alpn_protocols(['h2']); errs=[]
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0)); listener.listen(); listener.settimeout(5)
            port=listener.getsockname()[1]
            def server():
                try:
                    with ctx.wrap_socket(listener.accept()[0],server_side=True) as conn:
                        conn.settimeout(4); h2=H2Connection(config=H2Configuration(client_side=False,header_encoding='utf-8')); h2.initiate_connection(); conn.sendall(h2.data_to_send())
                        while True:
                            data=conn.recv(65536)
                            if not data: return
                            events=h2.receive_data(data)
                            for ev in events:
                                if isinstance(ev,RequestReceived):
                                    h2.send_headers(ev.stream_id,[(':status','200'),('content-type','text/html'),('content-length','2')]); h2.send_data(ev.stream_id,b'ok',end_stream=True); conn.sendall(h2.data_to_send())
                            conn.sendall(h2.data_to_send())
                except Exception as exc: errs.append(str(exc))
            t=threading.Thread(target=server,daemon=True); t.start(); folder=self.scan(f'https://127.0.0.1:{port}/',policy); t.join(6)
        self.assertFalse(errs,errs); self.assertIn('HTTP/2',(folder/'technologies.json').read_text())

    def test_wss(self):
        from websockets.sync.server import serve
        ctx,policy=self.tls_context()
        def handler(ws): ws.send('hello TLS'); ws.close()
        with serve(handler,'127.0.0.1',0,ssl=ctx) as server:
            t=threading.Thread(target=server.serve_forever,daemon=True); t.start()
            try: folder=self.scan(f'wss://127.0.0.1:{server.socket.getsockname()[1]}/socket',replace(policy,connect_timeout=5))
            finally: server.shutdown(); t.join()
        inv=rows(folder/'logs/artifacts/inventory.jsonl'); self.assertTrue(any(a['source']=='websocket-handshake' for a in inv)); self.assertTrue(any(a['type']=='tls' for a in inv))

    def test_discovered_websocket(self):
        from websockets.sync.server import serve
        from http import HTTPStatus
        def process(connection,request):
            if request.path=='/':
                response=connection.respond(HTTPStatus.OK,f'<script>const address="ws://127.0.0.1:{port}/socket";</script>')
                del response.headers['Content-Type']; response.headers['Content-Type']='text/html'; return response
        def handler(ws): ws.send('hello'); ws.close()
        with serve(handler,'127.0.0.1',0,process_request=process) as server:
            port=server.socket.getsockname()[1]; t=threading.Thread(target=server.serve_forever,daemon=True); t.start()
            try: folder=self.scan(f'http://127.0.0.1:{port}/')
            finally: server.shutdown(); t.join()
        inv=rows(folder/'logs/artifacts/inventory.jsonl'); self.assertTrue(any(a['source']=='websocket-handshake' for a in inv))

    def test_source_map_recovery_and_safe_names(self):
        a=AssetRecord(1,'http://example.test/','url'); e=ServiceEndpoint(a,a.value); store=ArtifactStore(self.root/'artifacts')
        raw=json.dumps({'sources':['../../../../outside.js','other.ts'],'sourcesContent':['/* React v18.2.0 */','more']}).encode(); artifact=store.save(e,a.value+'app.js.map',200,{},'application/json',raw,0)
        used,limited=SourceMapExtractor().extract(artifact,store,self.policy,1000)
        self.assertGreater(used,0); self.assertFalse(limited); self.assertEqual(len(store.items),3)
        self.assertTrue(all(x.path.is_relative_to(store.root) for x in store.items)); self.assertEqual(store.items[1].path.parent.name,'extracted-sources')
        evidence=EvidenceStore(self.root/'evidence.jsonl'); TechnologyEngine(store,evidence,self.policy,CommandRunner(),self.root).analyze(); self.assertTrue(any(x.name=='React' for x in evidence.items))

    def test_optional_tools_parse_local_outputs(self):
        class FakeRunner:
            def __init__(self): self.commands=[]
            def run(self,args,**kwargs):
                self.commands.append(args)
                if args[0]=='retire':
                    target=Path(args[args.index('--path')+1]); file=next(target.glob('*.js')); output=Path(args[args.index('--outputpath')+1]); output.write_text(json.dumps({'data':[{'file':str(file),'results':[{'component':'jquery','version':'3.7.1'}]}]}))
                else:
                    output=Path(next(x for x in args if x.startswith('syft-json=')).split('=',1)[1]); target=Path(next(x[4:] for x in args if x.startswith('dir:'))); manifest=next(target.glob('*/package.json')); output.write_text(json.dumps({'artifacts':[{'name':'vue','version':'3.5.0','locations':[{'path':'/' + str(manifest.relative_to(target))}]}]}))
                return SimpleNamespace(returncode=0)
        a=AssetRecord(1,'http://example.test/','url'); e=ServiceEndpoint(a,a.value); store=ArtifactStore(self.root/'artifacts')
        store.save(e,a.value+'app.js',200,{},'application/javascript',b'/* a */',0); store.save(e,a.value+'package.json',200,{},'application/json',b'{}',0)
        evidence=EvidenceStore(self.root/'evidence.jsonl'); runner=FakeRunner(); TechnologyEngine(store,evidence,replace(self.policy,offline_tools=True),runner,self.root,{'retire':'retire','syft':'syft'}).analyze()
        self.assertEqual(len(runner.commands),2); self.assertIn('--verbose',runner.commands[0]); self.assertTrue(any(x.name=='jQuery' and x.artifact_id for x in evidence.items)); self.assertTrue(any(x.name=='Vue.js' and x.artifact_id==store.items[1].id for x in evidence.items)); self.assertFalse(any('http://example.test' in str(args) for args in runner.commands))

    @unittest.skipUnless(shutil.which('nmap'),'Nmap not installed')
    def test_real_nmap_loopback_explicit_port(self):
        with local_http(lambda p,h:(200,[('Content-Type','text/html')],b'hello')) as (url,seen):
            port=int(url.rsplit(':',1)[1]); policy=replace(self.policy,port_scan_ports=str(port),command_timeout=90)
            ports,error=InfrastructureCollector(policy,CommandRunner(),self.root).ports(AssetRecord(1,'127.0.0.1','ip'),True)
        self.assertIsNone(error); self.assertIn(port,[p.port for p in ports])

if __name__=='__main__': unittest.main()
