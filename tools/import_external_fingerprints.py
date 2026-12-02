"""Convert local Wappalyzer-family and WhatWeb snapshots to optional predicates."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from techfingerprint.services.analysis.aggregator import canonical_name
from techfingerprint.services.analysis.analyzers.catalog import FingerprintCatalog, _read_catalog
from tools.import_recog_catalog import ROOT, banner_atoms, native_names


_FEEDS = {
    'http-archive': 'HTTPArchive/wappalyzer',
    'wappalyzergo': 'projectdiscovery/wappalyzergo',
    'whatweb': 'urbanadventurer/WhatWeb',
}
_BANNERS = {'server', 'x-powered-by'}
_CHANNELS = {'cookies', 'css', 'dns', 'dom', 'headers', 'html', 'js', 'meta', 'probe',
             'robots', 'script', 'scripts', 'scriptSrc', 'text', 'url', 'xhr', 'certIssuer'}
_UNAVAILABLE = {'dns', 'js', 'probe', 'robots', 'xhr', 'certIssuer'}
_URL_LITERAL = re.compile(r'(?:[A-Za-z0-9._/@-]|\\[./-]){8,240}')
_HOST_PATH = re.compile(r'([a-z0-9-]+(?:\.[a-z0-9-]+)+)(/[A-Za-z0-9_@./-]+\.m?js)')
_BRAND_HOST = re.compile(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|org|io|net|dev|ai|tech|co)')


def _compact(text):
    return re.sub('[^a-z0-9]+', '', text.casefold())


def _patterns(value):
    return value if isinstance(value, list) else [value]


def _tags(raw):
    if not isinstance(raw, str) or not 1 <= len(raw) <= 256:
        raise ValueError('empty_or_invalid_pattern')
    pattern, *labels = raw.split(r'\;')
    tags = {}
    for label in labels:
        key, sep, value = label.partition(':')
        if not sep or key in tags or key not in ('confidence', 'version'):
            raise ValueError('unsupported_pattern_tag')
        tags[key] = value
    if tags.get('confidence', '100') != '100':
        raise ValueError('partial_confidence')
    if tags.get('version') not in (None, r'\1'):
        raise ValueError('unsupported_version_expression')
    return pattern, tags.get('version')


def _brand_in(name, expression):
    brand = _compact(name)
    return len(brand) >= 5 and brand in _compact(expression)


def _value_atoms(channel, key, expression, version, name, *, insensitive=True, narrow=False):
    if not _brand_in(name, expression) or (not narrow and not expression.startswith('^')):
        raise ValueError('weak_or_unanchored_value')
    if narrow:
        # Привязка к целому полю сужает исходное совпадение по подстроке.
        expression = '^' + expression.removeprefix('^').removesuffix('$') + '$'
    try:
        return banner_atoms(('(?i)' if insensitive else '') + expression,
                            '1' if version else None, key, channel=channel)
    except ValueError as exc:
        raise ValueError('unsupported_value_shape') from exc


def _script_atoms(expression, version, name):
    # Se estrecha una coincidencia por subcadena de un host y ruta completos
    # a una referencia HTML con autoridad exacta y un archivo ejecutable.
    end = expression.endswith('$')
    expression = expression.removesuffix('$')
    if version or not _URL_LITERAL.fullmatch(expression):
        raise ValueError('unsupported_script_url')
    literal = re.sub(r'\\([./-])', r'\1', expression).removeprefix('//')
    match = _HOST_PATH.fullmatch(literal)
    if match and all(part not in ('', '.', '..') for part in match[2][1:].split('/')):
        return [('script_end' if end else 'script', match[1], match[2])]
    host = literal.removesuffix('/')
    if not end and _BRAND_HOST.fullmatch(host) and host.split('.')[-2] == _compact(name):
        return [('script_host', host, 'declared')]
    raise ValueError('unsupported_script_url')


def _atoms(channel, key, raw, name):
    if channel == 'headers' and key not in _BANNERS:
        raise ValueError('unavailable_header')
    if channel == 'meta' and key != 'generator':
        raise ValueError('unsupported_meta_selector')
    if channel in _UNAVAILABLE:
        raise ValueError('unavailable_' + channel)
    if channel not in ('headers', 'meta', 'scriptSrc', 'cookies'):
        raise ValueError('unsupported_' + channel)
    if (channel == 'cookies' and raw == '' and re.fullmatch(r'[A-Za-z0-9_-]{6,64}', key or '')
            and _brand_in(name, key)):
        return [('cookie', 'name', key)]
    expression, version = _tags(raw)
    if channel == 'cookies':
        raise ValueError('cookie_value_or_weak_name')
    if channel == 'scriptSrc':
        return _script_atoms(expression, version, name)
    if key is None:
        raise ValueError('invalid_value_selector')
    return _value_atoms('header' if channel == 'headers' else 'meta', key, expression, version, name, narrow=True)


def _predicates(row):
    for channel in sorted(_CHANNELS & row.keys()):
        entries = row[channel]
        if isinstance(entries, dict):
            for key, value in sorted(entries.items()):
                for entry in _patterns(value):
                    yield channel, key if channel == 'cookies' else key.lower(), entry
        else:
            for entry in _patterns(entries):
                yield channel, None, entry


def _signature(atom):
    channel, key, value = atom
    return channel.removesuffix('_pattern').removesuffix('_end'), key, value.removeprefix('(?i)').casefold()


def _report(candidates, native, excluded, input_products, input_patterns):
    reserved = {_signature(atom) for row in native for group in row['patterns'] for atom in group
                if len(group) == 1}
    signatures = defaultdict(set)
    script_owners = defaultdict(set)
    for row in native:
        for group in row['patterns']:
            for channel, host, _ in group:
                if channel in ('script', 'script_end', 'script_host', 'module', 'loader'):
                    script_owners[host].add(row['name'])
    for name, (_, atoms) in candidates.items():
        for atom in atoms:
            signatures[_signature(atom)].add(name)
            if atom[0] in ('script', 'script_end', 'script_host'):
                script_owners[atom[1]].add(name)
    products = []
    for name, (metadata, atoms) in sorted(candidates.items(), key=lambda entry: entry[0].casefold()):
        clean = [atom for atom in sorted(atoms) if _signature(atom) not in reserved
                 and len(signatures[_signature(atom)]) == 1]
        unambiguous = [atom for atom in clean if atom[0] != 'script_host' or len(script_owners[atom[1]]) == 1]
        excluded['ambiguous_script_host'] += len(clean) - len(unambiguous)
        clean = unambiguous
        if not clean:
            continue
        if len(clean) > 32:
            excluded['too_many_alternatives'] += 1
            continue
        products.append({'name': name, **metadata, 'patterns': [[list(atom)] for atom in clean]})
    excluded['ambiguous_predicate'] += sum(len(names) > 1 for names in signatures.values())
    excluded['existing_predicate'] += sum(key in reserved for key in signatures)
    FingerprintCatalog(native + products, [])
    return {'products': products, 'input_products': input_products, 'input_patterns': input_patterns,
            'accepted_products': len(products), 'accepted_patterns': sum(len(r['patterns']) for r in products),
            'excluded': {key: value for key, value in sorted(excluded.items()) if value}}


def normalize_wappalyzer(shards, source_root, native, categories=None):
    categories = categories or {}
    excluded = Counter()
    candidates = {}
    known = native_names(native)
    seen = set()
    input_products = input_patterns = 0
    for filename, rows in sorted(shards.items()):
        for original_name, row in sorted(rows.items()):
            input_products += 1
            name = canonical_name(original_name)
            key = name.casefold()
            if not key or len(name) > 160 or not name.isprintable() or not isinstance(row, dict):
                excluded['invalid_product'] += 1
                continue
            if key in known:
                excluded['existing_product'] += 1
                continue
            if key in seen:
                excluded['duplicate_canonical_name'] += 1
                candidates.pop(next((n for n in candidates if n.casefold() == key), name), None)
                continue
            seen.add(key)
            if any(row.get(field) for field in ('requires', 'requiresCategory', 'excludes')):
                excluded['dependency_scope'] += 1
                continue
            if row.get('implies'):
                excluded['implication_not_imported'] += 1
            atoms = set()
            for channel, selector, pattern in _predicates(row):
                input_patterns += 1
                try:
                    atoms.update(_atoms(channel, selector, pattern, name))
                except ValueError as exc:
                    excluded[str(exc)] += 1
            if atoms:
                ids = row.get('cats', [])
                category = str(ids[0]) if isinstance(ids, list) and ids else ''
                metadata = {'source': f'{source_root}/{filename}',
                            'category': categories.get(category, 'other'),
                    'license': 'GPL-3.0', 'origin': 'wappalyzer-local'}
                candidates[name] = metadata, atoms
    return _report(candidates, native, excluded, input_products, input_patterns)


def _plugin_commands(tree):
    match tree:
        case ['program', [['method_add_block',
                           ['call', ['var_ref', ['@const', 'Plugin', _]], _,
                            ['@ident', 'define', _]],
                           ['do_block', None, ['bodystmt', body, None, None, None]]]]]:
            return {statement[1][1]: statement[2][1][0] for statement in body
                    if (len(statement) == 3 and statement[0] == 'command'
                        and statement[1][1] in ('name', 'matches')
                        and statement[2][0] == 'args_add_block'
                        and statement[2][1] and len(statement[2][1]) == 1)}
        case _:
            return {}


def _plugin_literal(tree):
    match tree:
        case ['string_literal', ['string_content', ['@tstring_content', value, _]]]:
            return value
        case ['@int', value, _]:
            return value
        case ['regexp_literal', [['@tstring_content', value, _]], ['@regexp_end', flags, _]]:
            if flags in ('/', '/i'):
                return value.replace(r'\/', '/'), flags == '/i'
    return None


def _plugin_header(match, name):
    if not (isinstance(match, list) and match[0] == 'hash' and match[1]):
        raise ValueError('dynamic_match')
    fields = {}
    for pair in match[1][1]:
        match pair:
            case ['assoc_new', ['symbol_literal', ['symbol', ['@ident', key, _]]], value]:
                fields[key] = _plugin_literal(value)
            case _:
                raise ValueError('dynamic_match')
    selector = fields.get('search')
    if selector not in ('headers[server]', 'headers[x-powered-by]'):
        raise ValueError('unsupported_or_unavailable_whatweb_selector')
    if set(fields) - {'search', 'name', 'regexp', 'version', 'certainty'}:
        raise ValueError('unsupported_whatweb_context')
    if fields.get('certainty', '100') != '100':
        raise ValueError('partial_confidence')
    regex = fields.get('version', fields.get('regexp'))
    if not isinstance(regex, tuple) or ('version' in fields and 'regexp' in fields):
        raise ValueError('unsupported_whatweb_expression')
    expression, insensitive = regex
    return _value_atoms('header', selector[8:-1], expression, 'version' in fields, name,
                        insensitive=insensitive)


def normalize_whatweb(paths, source_root, native):
    excluded = Counter()
    inputs = {}
    for path in paths:
        raw = read_input(path)
        if b'headers[' in raw:
            inputs[path.name] = raw.decode('utf-8', errors='replace')
        else:
            excluded['no_header_selector'] += 1
    # Ripper devuelve el AST sin evaluar el archivo ni cargar el plugin.
    parsed = subprocess.run(
        ['ruby', '-rjson', '-rripper', '-e',
         'puts JSON.generate(JSON.parse(STDIN.read).transform_values { |text| Ripper.sexp(text) })'],
        input=json.dumps(inputs), text=True, capture_output=True, check=True, timeout=30,
    )
    candidates = {}
    known = native_names(native)
    seen = set()
    input_patterns = 0
    for filename, tree in sorted(json.loads(parsed.stdout).items()):
        commands = _plugin_commands(tree)
        raw_name = _plugin_literal(commands.get('name'))
        matches = commands.get('matches')
        if not isinstance(raw_name, str) or not matches or matches[0] != 'array' or not matches[1]:
            excluded['unsupported_plugin_structure'] += 1
            continue
        name = canonical_name(raw_name)
        key = name.casefold()
        if not key or len(name) > 160 or not name.isprintable():
            excluded['invalid_product'] += 1
            continue
        if key in known or key in seen:
            excluded['existing_or_duplicate_product'] += 1
            continue
        seen.add(key)
        atoms = set()
        for rule in matches[1]:
            input_patterns += 1
            try:
                atoms.update(_plugin_header(rule, name))
            except ValueError as exc:
                excluded[str(exc)] += 1
        if atoms:
            category = 'web_server' if all(atom[1] == 'server' for atom in atoms) else 'web_application'
            candidates[name] = ({'source': f'{source_root}/plugins/{filename}', 'category': category,
                                 'license': 'GPL-2.0-or-later', 'origin': 'whatweb-local'}, atoms)
    return _report(candidates, native, excluded, len(paths), input_patterns)


def read_input(path):
    if path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError(f'Oversized snapshot file: {path.name}')
    return path.read_bytes()


def _json_document(raw):
    def unique_keys(pairs):
        doc = {}
        for key, value in pairs:
            if key in doc:
                raise ValueError(f'Duplicate snapshot key: {key}')
            doc[key] = value
        return doc

    return json.loads(raw, object_pairs_hook=unique_keys)


def import_snapshot(snapshot, feed, revision, native, license_path=None):
    if not re.fullmatch(r'[a-f0-9]{40}|v[0-9]+\.[0-9]+\.[0-9]+', revision):
        raise ValueError('Pass an exact upstream commit or release tag')
    base = f'https://github.com/{_FEEDS[feed]}/blob/{revision}'
    go = feed == 'wappalyzergo'
    license_name = 'LICENSE.md' if go else 'LICENSE'
    notice = read_input(license_path or snapshot / license_name)
    if feed == 'whatweb':
        if b'GPL-2.0+' not in notice and (b'GNU GENERAL PUBLIC LICENSE' not in notice
                                          or b'Version 2' not in notice):
            raise ValueError('Unexpected WhatWeb license file')
        files = sorted((snapshot / 'plugins').glob('*.rb'))
        if not files:
            raise ValueError('No WhatWeb plugins found')
        hashes = {path.relative_to(snapshot).as_posix(): sha256(read_input(path)).hexdigest() for path in files}
        hashes[license_name] = sha256(notice).hexdigest()
        return {'schema': 1, 'upstream': {'repository': _FEEDS[feed], 'revision': revision,
                 'engine_license': 'GPL-2.0-or-later', 'data_license': 'GPL-2.0-or-later', 'sha256': hashes},
                **normalize_whatweb(files, base, native)}
    if (b'MIT License' not in notice if go else
            b'GNU GENERAL PUBLIC LICENSE' not in notice or b'Version 3' not in notice):
        raise ValueError('Unexpected upstream license file')
    files = [snapshot / 'fingerprints_data.json'] if go else sorted(
        (snapshot / 'src/technologies').glob('[a-z_].json'))
    if not files:
        raise ValueError('No Wappalyzer fingerprint files found')
    hashes = {license_name: sha256(notice).hexdigest()}
    shards = {}
    for path in files:
        raw = read_input(path)
        rel = path.relative_to(snapshot).as_posix()
        hashes[rel] = sha256(raw).hexdigest()
        obj = _json_document(raw)
        if go and isinstance(obj, dict):
            obj = obj.get('apps')
        if not isinstance(obj, dict):
            raise ValueError(f'Unexpected fingerprint document: {rel}')
        shards[rel] = obj
    category_path = snapshot / ('categories_data.json' if go else 'src/categories.json')
    categories = {}
    if category_path.is_file():
        raw = read_input(category_path)
        category_rows = _json_document(raw)
        if isinstance(category_rows, dict):
            for key, row in category_rows.items():
                label = row.get('name') if isinstance(row, dict) else row
                if isinstance(label, str):
                    slug = re.sub('[^a-z0-9]+', '_', label.lower()).strip('_')
                    if slug:
                        categories[key] = slug[:80]
        hashes[category_path.relative_to(snapshot).as_posix()] = sha256(raw).hexdigest()
    output = normalize_wappalyzer(shards, base, native, categories)
    return {
        'schema': 1,
        'upstream': {'repository': _FEEDS[feed], 'revision': revision,
                     'engine_license': 'MIT' if go else 'GPL-3.0',
                     'data_license': 'GPL-3.0', 'sha256': hashes,
                     'data_upstream': ['HTTPArchive/wappalyzer', 'enthec/webappanalyzer']
                     if go else ['HTTPArchive/wappalyzer']},
        **output,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('feed', choices=_FEEDS)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('revision')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--license-file', type=Path, help='Use a distribution license notice')
    args = parser.parse_args()
    bundled = ROOT / 'config'
    native = [row for name in ('fingerprints.json', 'fingerprints_recog.json',
                               'fingerprints_recog_components.json')
              for row in _read_catalog(bundled / name, 'products')]
    if args.output.resolve().is_relative_to(bundled.resolve()):
        parser.error('Store the converted data outside the packaged config directory')
    try:
        output = import_snapshot(args.snapshot, args.feed, args.revision, native, args.license_file)
        args.output.write_text(json.dumps(output, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    print(json.dumps({key: value for key, value in output.items() if key != 'products'}, indent=2))


if __name__ == '__main__':
    main()
