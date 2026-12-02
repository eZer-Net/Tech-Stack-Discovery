"""Analyzer base class and technology category resolution."""
from techfingerprint.services.analysis.classifier import classify_technology


_VERSION_SUFFIX = r'[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*'
SEMVER = rf'[0-9]+\.[0-9]+\.[0-9]+(?:-{_VERSION_SUFFIX})?(?:\+{_VERSION_SUFFIX})?'


def category(name, default='other'):
    if name.casefold() in ('nginx', 'apache', 'apache http server', 'microsoft-iis', 'caddy', 'openresty'):
        return 'web_server'
    if name in ('webpack', 'Vite', 'Babel'):
        return 'build_tools'
    if name == 'Google Tag Manager':
        return 'analytics'
    return classify_technology(name) or default


class BaseAnalyzer:

    def supports(self, a):
        return True

    def analyze(self, a, emit):
        raise NotImplementedError
