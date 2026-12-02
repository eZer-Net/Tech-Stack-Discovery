"""Header and transport evidence: Server, X-Powered-By, protocol upgrades, TLS."""
import json
import re

from techfingerprint.services.analysis.analyzers.base import BaseAnalyzer, category
from techfingerprint.services.analysis.analyzers.header_signatures import replaces_legacy_banner


class HeaderAnalyzer(BaseAnalyzer):

    def __init__(self, replaces_catalog_banner=None):
        self.replaces_catalog_banner = replaces_catalog_banner

    def analyze(self, a, emit):
        header_evidence = ()
        if a.source in ('http', 'har') and getattr(a, 'role', 'primary') == 'primary':
            header_evidence = getattr(a, 'header_evidence', ())
        documented_banners = {(row[0], row[3]) for row in header_evidence}
        for key in ('server', 'x-powered-by'):
            for index, value in enumerate(a.headers.get(key, [])):
                if documented_banners and replaces_legacy_banner(key, value, documented_banners):
                    continue
                if (index < 16 and self.replaces_catalog_banner
                        and self.replaces_catalog_banner(a, key, value)):
                    continue
                m = re.match('^([A-Za-z][A-Za-z0-9 ._-]{0,80}?)(?:/([\\w.\\-]+))?(?:\\s*\\(|$)', value.strip())
                if m:
                    emit(m[1], m[2], 'likely', f'HTTP {key}', category(m[1], 'web_server' if key == 'server' else 'other'))
        for row in header_evidence:
            emit(*row)
        if a.protocol_version in ('HTTP/1.0','HTTP/1.1','HTTP/2','HTTP/3'):
            emit(a.protocol_version,None,'certain' if a.source=='http' else 'likely','Observed HTTP protocol','protocol')
        if a.status == 101:
            emit('WebSocket', None, 'certain', 'WebSocket handshake or captured message', 'protocol')
        if a.mime == 'application/vnd.techstack.tls+json':
            try:
                version = json.loads(a.text()).get('version')
            except ValueError:
                version = None
            if version:
                emit('TLS', version, 'certain', 'Negotiated TLS protocol', 'protocol')
