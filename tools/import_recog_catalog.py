"""Normalize a pinned, locally unpacked Rapid7 Recog gem into passive predicates."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
from xml.etree import ElementTree

from techfingerprint.services.analysis.aggregator import canonical_name
from techfingerprint.services.analysis.analyzers.catalog import FingerprintCatalog, value_pattern
from techfingerprint.services.analysis.analyzers.header_signatures import HEADER_SIGNATURES
from techfingerprint.services.analysis.analyzers.markup_signatures import BANNER_SIGNATURES, SCRIPT_SIGNATURES
from techfingerprint.services.analysis.analyzers.signatures import COOKIE_TECH, DOCUMENTED_COOKIE_SIGNATURES
from techfingerprint.services.analysis.analyzers.static import CMS, LIBRARIES, MARKERS


ROOT = Path(__file__).resolve().parents[1]
RELEASE = '3.1.37'
LICENSE = 'BSD-2-Clause'
COPYING = '01fdfefde10cc10049c2924f6d9d4746d398d770af5c133ebced1fc41eaad38a'
COMPONENT_FILE = 'apache_modules.xml'
COMPONENT_DIGEST = '99a88ac6f27350c76cda04dbe297cbe254f5ad2e8ab4bb69b60dbc74f2b41968'
FILES = {
    'html_title.xml': ('html_title', '588e64f5358420d95d605d369c5a9ddc623d6b9674bac9f3ef6a1bc7d16969b3'),
    'http_cookies.xml': ('http_header.cookie', '9462144082f167f33bdbeb5b4a6ca2460995e649d3c82bc892784663d0b98465'),
    'http_servers.xml': ('http_header.server', '010af0e05688945f669fd804520acf65b0160f89fc7702cc7faf12989a213302'),
    'http_xpoweredby.xml': ('http_header.x-powered-by', 'ecb0cfcf854a3d7ea6399db97063acc8d3e3899c2ba51b14f8c24208a73e7017'),
    'http_header.x-fortisandbox-version.xml': ('http_header.x-fortisandbox-version', '041662031e1353b97948ca84a75528441a6a76bce78c4dc4403e28b30060cda1'),
    'http_wwwauth.xml': ('http_header.wwwauth', 'c6d5ce5f4740e5972d1b9b1aad10ae406a862ebe616ba4eda38a8ea0a91c76fa'),
}
HEADERS = {'http_header.server': 'server', 'http_header.x-powered-by': 'x-powered-by'}
GENERIC = {'http', 'httpd', 'http server', 'https', 'web server', 'webserver', 'server',
           'proxy', 'upnp', 'management service', 'cms', 'crm', 'webmail', 'router',
           'web service', 'application server', 'unknown', 'embedded web server',
           'network monitor', 'android debug database'}
# Имена семейств из нескольких строк Recog и известные пересечения с основной базой.
NAMES = {
    'axtls': 'axhttpd', '2wire': '2Wire Gateway', 'xml db': 'Oracle XML DB',
    'mongoose': 'Mongoose Embedded Web Server',
    'bashttpd': 'BAShttpd', 'dokuwiki': 'DokuWiki', 'etherpad': 'Etherpad',
    'monit': 'Monit', 'iis': 'Microsoft IIS', 'httpd': 'Apache HTTP Server',
    'couchdb': 'Apache CouchDB', 'weblogic': 'Oracle WebLogic',
    'tomcat': 'Apache Tomcat', 'jetty': 'Jetty', 'squeezebox': 'Logitech Media Server',
    'phpmyadmin': 'phpMyAdmin', 'qdpm': 'qdPM', 'goahead webserver': 'GoAhead',
    'twisted web': 'Twisted Web', 'twistedweb': 'Twisted Web',
    'glassfish server open source edition': 'GlassFish',
    'cloudfront load balancer': 'Amazon CloudFront', 's3': 'Amazon S3',
    'kestrel web server': 'Kestrel', 'glassfish server': 'GlassFish',
    'object storage service': 'Alibaba Cloud OSS', 'drive': 'Amazon Cloud Drive',
    'cpsrvd': 'cPanel', 'cpanel service daemon': 'cPanel',
    'netweaver application server abap': 'SAP NetWeaver Application Server',
    'netweaver application server java': 'SAP NetWeaver Application Server',
    'netweaver application server': 'SAP NetWeaver Application Server',
    'carbon': 'WSO2 Carbon', 'nexpose': 'Rapid7 Nexpose', 'node': 'Chainpoint Node',
    'java system web server': 'Oracle iPlanet Web Server', 'iplanet web server': 'Oracle iPlanet Web Server',
    'simpledb': 'Amazon SimpleDB', 'snowball': 'AWS Snowball',
    'gateway': 'Kong Gateway', 'sync gateway': 'Couchbase Sync Gateway',
    'internet graphics server': 'SAP Internet Graphics Server',
    'web pn server': 'Citrix Web PN Server',
    'activemq': 'Apache ActiveMQ', 'deploy': 'Octopus Deploy', 'dashboard': 'Kubernetes Dashboard',
    'desktop central': 'ManageEngine Endpoint Central', 'endpoint central': 'ManageEngine Endpoint Central',
    'servicedesk plus msp': 'ManageEngine ServiceDesk Plus', 'rundeck enterprise': 'Rundeck',
    'access manager': 'Oracle Access Manager', 'access manager plus': 'ManageEngine Access Manager Plus',
    'license manager': 'Agilent License Manager', 'device manager': 'AVTECH Device Manager',
    'virtualization manager': 'SolarWinds Virtualization Manager',
    'transportation management': 'Oracle Transportation Management',
    'work server': 'Folding@home Work Server', 'enterprise integrator': 'WSO2 Enterprise Integrator',
    'superset': 'Apache Superset', 'supervisor': 'Supervisor', 'openfire': 'Openfire',
    'email appliance': 'Sophos Email Appliance', 'endpoint protection manager': 'Symantec Endpoint Protection Manager',
    'netweaver internet communication manager': 'SAP NetWeaver Application Server',
    'microsoft httpapi httpd': 'Microsoft HTTP API', 'perl': 'libwww-perl HTTP daemon',
}
GROUPS = {
    'CakePHP': 'framework', 'Twisted Web': 'framework',
    'Zope': 'application_server', 'Artifactory': 'artifact_repository',
    'Mastodon': 'social', 'DokuWiki': 'cms', 'WordPress': 'cms', 'TYPO3': 'cms',
    'Bitbucket': 'devops', 'Fisheye': 'devops', 'Gogs': 'devops', 'Gitea': 'devops',
    'GitLab': 'devops', 'Phabricator': 'devops', 'Redmine': 'project_management',
    'Bugzilla': 'project_management', 'Flyspray': 'project_management',
    'Monit': 'monitoring', 'Observium': 'monitoring', 'PHP': 'language',
    'PowerDNS': 'dns', 'CloudPanel': 'hosting_panel', 'Control Web Panel': 'hosting_panel',
    'Plesk': 'hosting_panel', 'cPanel': 'hosting_panel', 'Miniflux': 'rss_reader',
    'Grafana': 'observability', 'Chronograf': 'observability', 'Prometheus': 'monitoring',
    'LibreNMS': 'monitoring', 'Consul': 'service_discovery', 'Apache ActiveMQ': 'message_broker',
    'Jupyter Server': 'notebook', 'JupyterHub': 'notebook', 'Gerrit': 'devops',
    'SonarQube': 'devops', 'Rundeck': 'orchestration', 'Metabase': 'analytics',
    'Tableau Server': 'analytics', 'Apache Superset': 'analytics', 'Couchbase Server': 'database',
    'Couchbase Sync Gateway': 'database', 'SQL Anywhere': 'database',
    'Amazon SimpleDB': 'database', 'Alibaba Cloud OSS': 'object_storage',
    'mitmproxy': 'reverse_proxy', 'Squid': 'reverse_proxy', 'Tinyproxy': 'reverse_proxy',
    'gSOAP': 'framework', 'GlassFish': 'application_server',
    'Gunicorn': 'application_server', 'uvicorn': 'application_server', 'Nexus Repository Manager': 'artifact_repository',
}
_COOKIE = re.compile(r"\^([A-Za-z0-9!_.-]{4,96})=")
# Эти имена являются общими, относятся к значениям или не подтверждают заявленный продукт.
_COOKIE_AMBIGUOUS = {'st8id', 'parkinglot', '_sn', 'ARPT', 'OBSID', 'RMID', 'SaneID', 'wgSession'}
_VERSION_GROUP = re.compile(r'\(\[([^\[\]]+)\]\+\)')
_VERSION_CHARS = {r'\d.', r'\d\.', r'.\d', r'\.\d', '0-9.', r'0-9\.', '.0-9', r'\.0-9'}
_LITERAL = re.compile(r"(?:[A-Za-z0-9 _:/,!@&'-]|\\[.()+\[\]])+")
_UNESCAPE = re.compile(r'\\([.()+\[\]])')


def read_verified(path, expected):
    data = path.read_bytes()
    if sha256(data).hexdigest() != expected:
        raise ValueError(f'Unreviewed Recog input: {path}')
    return data


def native_names(native):
    known = {item.name for item in (*HEADER_SIGNATURES, *BANNER_SIGNATURES,
                                   *SCRIPT_SIGNATURES, *DOCUMENTED_COOKIE_SIGNATURES)}
    known.update(name for name, _ in COOKIE_TECH.values())
    known.update(set(CMS) | set(LIBRARIES) | set(MARKERS))
    known.update({'ASP.NET Core', 'IIS', 'Microsoft-IIS', 'Microsoft IIS', 'Apache Tomcat',
                  'Tomcat', 'Oracle WebLogic', 'WebLogic', 'WSGI', 'Apache CouchDB',
                  'Sun Java System Web Server', 'IBM HTTP Server', 'Microsoft HTTP API',
                  'nginx', 'Kestrel', 'Caddy'})
    for row in native:
        known.update([row['name'], *row.get('aliases', [])])
    return {canonical_name(name).casefold() for name in known}


def literal(value):
    if value and not _LITERAL.fullmatch(value):
        raise ValueError('unsupported_pattern')
    return _UNESCAPE.sub(r'\1', value)


def banner_atoms(expression, version_position, key, *, channel='header'):
    insensitive = expression.startswith('(?i)')
    if insensitive:
        expression = expression[4:]
    if not expression.startswith('^'):
        raise ValueError('unanchored_pattern')
    expression = expression[1:]
    anchored = expression.endswith('$')
    if anchored:
        expression = expression[:-1]
    # A terminal optional version can be represented by two full predicates.
    optional = re.fullmatch(r'(.*?)\(\?:(.+)\)\?', expression)
    if optional and version_position == '1':
        variants = [optional[1], optional[1] + optional[2]]
    else:
        variants = [expression]
    atoms = []
    for variant in variants:
        version = _VERSION_GROUP.search(variant)
        if not version and not anchored:
            raise ValueError('unbounded_literal')
        if version:
            if version_position != '1' or version[1] not in _VERSION_CHARS:
                raise ValueError('unsupported_version')
            template = literal(variant[:version.start()]) + '{version}' + literal(variant[version.end():])
        else:
            template = literal(variant)
        if not version and not insensitive:
            if sum(char.isalnum() for char in template) < 3:
                raise ValueError('generic_banner')
            atoms.append((channel, key, template))
        else:
            template = ('(?i)' if insensitive else '') + template
            try:
                value_pattern(channel + '_pattern', key, template)
            except ValueError:
                raise ValueError('unsupported_template') from None
            atoms.append((channel + '_pattern', key, template))
    return atoms


def matching_example(atom, example):
    channel, key, value = atom
    if channel == 'cookie':
        return example.text.partition('=')[0] == value
    if channel in ('header', 'title'):
        return example.text == value
    _, compiled = value_pattern(channel, key, value)
    matched = compiled.fullmatch(example.text)
    if matched is None:
        return False
    return matched.groupdict().get('version') == example.get('service.version')


def candidate(node, field, known):
    params = {param.attrib['name']: param.attrib for param in node.findall('param')}
    product = params.get('service.product', {})
    raw = product.get('value', '').strip()
    if product.get('pos') != '0' or not raw or '{' in raw:
        raise ValueError('no_explicit_service_product')
    name = canonical_name(NAMES.get(raw.casefold(), raw))
    vendor = params.get('service.vendor', {}).get('value', '')
    if raw.casefold() == 'cms' and vendor == 'TYPO3':
        name = 'TYPO3'
        raw = name
    if raw.casefold() == 'webmail' and vendor == 'Roundcube':
        name = 'Roundcube'
        raw = name
    if raw.casefold() in GENERIC or name.casefold() in GENERIC:
        raise ValueError('generic_product')
    if name.casefold() in known:
        raise ValueError('native_product_or_alias')
    expression = node.get('pattern', '')
    if node.get('flags'):
        raise ValueError('unsupported_regex_flags')
    if field == 'http_header.cookie':
        match = _COOKIE.fullmatch(expression)
        if not match or match[1] in _COOKIE_AMBIGUOUS:
            raise ValueError('cookie_value_or_ambiguous_name')
        atoms = [('cookie', 'name', match[1])]
    elif field == 'html_title':
        if not expression.startswith('^') or not expression.endswith('$'):
            raise ValueError('unsupported_title_shape')
        title = literal(expression[1:-1])
        # Один title достаточно специфичен лишь при явном названии продукта.
        # Не считаем модели устройств, сообщения об ошибке и общие ярлыки.
        label = re.sub(r'[^a-z0-9]+', '', raw.casefold())
        compact = re.sub(r'[^a-z0-9]+', '', title.casefold())
        if (len(label) < 6 or label not in compact or re.search(
                r'\b(?:default|welcome|error|test page|not found|forbidden|unauthorized)\b',
                title, re.I)):
            raise ValueError('weak_title')
        atoms = [('title', 'document', title)]
    else:
        if (name, expression) in {('Rapid7 Nexpose', '^Security Console$'),
                                  ('ManageEngine Password Manager Pro', '^PMP$'),
                                  ('Expressway', '^CE_C$'), ('Expressway', '^CE_E$')}:
            raise ValueError('generic_banner')
        atoms = banner_atoms(expression, params.get('service.version', {}).get('pos'), HEADERS[field])
    examples = [item for item in node.findall('example') if item.text and not item.get('_encoding')]
    tested = [atom for atom in atoms if any(matching_example(atom, example) for example in examples)]
    if not tested:
        raise ValueError('no_compatible_upstream_example')
    return name, tested


def normalize(snapshot, native):
    read_verified(snapshot / 'COPYING', COPYING)
    excluded = Counter()
    counts = Counter()
    accepted = Counter()
    names = {}
    by_atom = defaultdict(lambda: defaultdict(set))
    known = native_names(native)
    for filename, (field, digest) in FILES.items():
        root = ElementTree.fromstring(read_verified(snapshot / 'recog/xml' / filename, digest))
        if root.tag != 'fingerprints' or root.get('matches') != field:
            raise ValueError(f'Unexpected Recog format: {filename}')
        for node in root.findall('fingerprint'):
            counts[filename] += 1
            if field not in {*HEADERS, 'http_header.cookie', 'html_title'}:
                excluded['unavailable_header'] += 1
                continue
            try:
                name, atoms = candidate(node, field, known)
            except ValueError as exc:
                excluded[str(exc)] += 1
                continue
            accepted[filename] += 1
            canonical = names.setdefault(name.casefold(), name)
            for channel, key, value in atoms:
                signature = (channel.removesuffix('_pattern'), key,
                             value.removeprefix('(?i)').casefold())
                by_atom[signature][canonical].add(((channel, key, value), filename))
    products = defaultdict(dict)
    duplicates = 0
    for observations in by_atom.values():
        if len(observations) != 1:
            excluded['ambiguous_normalized_predicate'] += 1
            continue
        name, entries = next(iter(observations.items()))
        for atom, filename in sorted(entries):
            if atom in products[name]:
                duplicates += 1
            else:
                products[name][atom] = filename
    rows = []
    for name, patterns in sorted(products.items(), key=lambda item: item[0].casefold()):
        source_file = min(patterns.values())
        rows.append(dict(
            name=name, category=GROUPS.get(name, 'web_application' if all(
                atom[0] in ('cookie', 'title') for atom in patterns) else 'web_server'),
            license=LICENSE, source=f'https://github.com/rapid7/recog/blob/main/xml/{source_file}',
            origin='rapid7-recog', upstream_files=sorted(set(patterns.values())), patterns=[[list(atom)] for atom in sorted(patterns)],
        ))
    FingerprintCatalog(native + rows, [])
    return {'schema': 1, 'origin': {
        'project': 'Rapid7 Recog', 'release': RELEASE, 'license': LICENSE, 'license_sha256': COPYING,
        'files': {filename: digest for filename, (_, digest) in FILES.items()},
    }, 'import': {
        'input_rows_by_file': dict(counts), 'accepted_rows_by_file': dict(accepted),
        'excluded_rows': dict(sorted(excluded.items())),
        'duplicate_predicates': duplicates,
        'products': len(rows), 'predicates': sum(len(row['patterns']) for row in rows),
    }, 'products': rows}


def normalize_components(snapshot):
    read_verified(snapshot / 'COPYING', COPYING)
    root = ElementTree.fromstring(
        read_verified(snapshot / 'recog/xml' / COMPONENT_FILE, COMPONENT_DIGEST))
    if root.tag != 'fingerprints' or root.get('matches') != 'apache_modules':
        raise ValueError('Unexpected Apache component catalog')
    rows = {}
    excluded = Counter()
    for node in root.findall('fingerprint'):
        product = node.find('param[@name="service.component.product"]')
        name = product.get('value', '') if product is not None else ''
        expression = node.get('pattern', '')
        if not re.fullmatch(r'mod_[a-z0-9_]+', name):
            excluded['ambiguous_or_non_module_product'] += 1
            continue
        if expression not in (name + r'/(\S+)$', name + r'/?$') or node.get('flags'):
            excluded['unsupported_module_expression'] += 1
            continue
        if not any(example.text and re.fullmatch(expression, example.text)
                   for example in node.findall('example')):
            excluded['no_compatible_upstream_example'] += 1
            continue
        if name not in rows:
            rows[name] = set()
        rows[name].add(expression)
    # Объединяем пары правил только при наличии обеих форм в исходнике.
    products = []
    for name, expressions in sorted(rows.items()):
        if len(expressions) != 2:
            excluded['incomplete_version_pair'] += len(expressions)
            continue
        products.append({
            'name': 'Apache ' + name,
            'category': 'web_server_module',
            'license': LICENSE,
            'source': f'https://github.com/rapid7/recog/blob/main/xml/{COMPONENT_FILE}',
            'origin': 'rapid7-recog',
            'patterns': [[['server_component', 'Apache', name]]],
        })
    FingerprintCatalog(products, [])
    return {
        'schema': 1,
        'origin': {'project': 'Rapid7 Recog', 'release': RELEASE, 'license': LICENSE,
                   'license_sha256': COPYING, 'files': {COMPONENT_FILE: COMPONENT_DIGEST}},
        'import': {'input_rows': len(root.findall('fingerprint')), 'products': len(products),
                   'excluded_rows': dict(excluded)},
        'products': products,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path, help='Unpacked recog-3.1.37 Ruby gem directory')
    parser.add_argument('--native', type=Path, default=ROOT / 'config/fingerprints.json')
    parser.add_argument('--output', type=Path, default=ROOT / 'config/fingerprints_recog.json')
    parser.add_argument('--components-output', type=Path, help='Also write Apache contextual component rules')
    args = parser.parse_args()
    native = json.loads(args.native.read_text(encoding='utf-8'))['products']
    catalog = normalize(args.snapshot, native)
    args.output.write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(catalog['import'], indent=2))
    if args.components_output is not None:
        components = normalize_components(args.snapshot)
        FingerprintCatalog(native + catalog['products'] + components['products'], [])
        args.components_output.write_text(json.dumps(components, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(components['import'], indent=2))


if __name__ == '__main__':
    main()
