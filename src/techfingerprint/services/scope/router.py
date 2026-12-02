"""Map authorized assets and known protocol observations to service endpoints."""
from techfingerprint.shared.models import ServiceEndpoint
from techfingerprint.shared.urls import normalize_url

class ServiceRouter:

    def endpoints(self, asset, ports, bindings=()):
        if asset.type == 'url':
            return [ServiceEndpoint(asset, normalize_url(asset.value))]
        if asset.type in ('domain', 'subdomain'):
            if bindings:
                return [ServiceEndpoint(asset, f'{scheme}://{asset.value}:{p}/') for p in sorted(set(bindings)) for scheme in (('https', 'http') if p in (443, 8443, 9443) else ('http', 'https'))]
            return [ServiceEndpoint(asset, f'https://{asset.value}/'), ServiceEndpoint(asset, f'http://{asset.value}/')]
        host = f'[{asset.value}]' if ':' in asset.value else asset.value
        result = []
        for p in ports:
            if p.protocol != 'tcp':
                continue
            service = ' '.join(filter(None, (p.service, p.application_protocol))).casefold()
            if 'https' in service or 'ssl/http' in service:
                schemes = ['https']
            elif 'http' in service or any((x in service for x in ('nginx', 'apache', 'caddy', 'web server'))):
                schemes = ['http', 'https']
            elif not service or all(word in ('unknown', 'tcpwrapped') for word in service.split()) or p.port in (80, 443, 8080, 8443, 8000, 8888, 9000):
                schemes = ['https', 'http']
            else:
                continue
            for scheme in schemes:
                result.append(ServiceEndpoint(asset, f'{scheme}://{host}:{p.port}/', p.port, p.protocol))
        return result
