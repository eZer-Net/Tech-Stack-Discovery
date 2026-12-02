"""Bounded recognition of documented SDK import and loader shapes."""

import re

from techfingerprint.services.analysis.analyzers.base import SEMVER


_MAX_SCRIPT = 64 * 1024
_GA_ID = re.compile(r"""(?:'G-[A-Z0-9]{4,40}'|"G-[A-Z0-9]{4,40}")""")
_IDENTIFIER = re.compile(r'[A-Za-z_$][A-Za-z0-9_$]*')
_LINE_ENDINGS = '\r\n\u2028\u2029'
_LINE_ENDING = re.compile(f'[{_LINE_ENDINGS}]')
_CLOSING_BRACKET = {'(': ')', '[': ']', '{': '}'}
_BACKBONE_RELEASE = re.compile(SEMVER, re.ASCII)
_WIDGETS = {
    'https://www.clarity.ms/tag/': frozenset({'clarity', "'clarity'", '"clarity"'}),
    'https://widget.intercom.io/widget/': frozenset({'Intercom', 'intercomSettings'}),
}


def _quoted(value):
    if value and len(value) > 1 and value[0] in "'\"" and value[-1] == value[0]:
        return value[1:-1]
    return ''


def _quoted_end(text, start, delimiter):
    position = start + 1
    while position < len(text):
        char = text[position]
        if char == delimiter:
            return position + 1
        if char == '\\':
            position += 2
            if text[position-1:position+1] == '\r\n':
                position += 1
            continue
        if char in _LINE_ENDINGS and delimiter != '`':
            return None
        position += 1
    return None


def _tokenize(text, *, max_tokens=None, line_breaks=None):
    """Scan comments and strings in linear time."""
    tokens = []
    index = 0
    previous_end = 0
    while index < len(text):
        char = text[index]
        if char.isspace():
            index += 1
            continue
        if text.startswith('//', index):
            index += 2
            while index < len(text) and text[index] not in _LINE_ENDINGS:
                index += 1
            continue
        if text.startswith('/*', index):
            close = text.find('*/', index + 2)
            if close == -1:
                return []
            index = close + 2
            continue
        if char in ("'", '"', '`'):
            end = _quoted_end(text, index, char)
            if end is None:
                return []
        else:
            identifier = _IDENTIFIER.match(text, index)
            end = identifier.end() if identifier else index + 1
        if line_breaks is not None and _LINE_ENDING.search(text, previous_end, index):
            line_breaks.add(len(tokens))
        tokens.append(text[index:end])
        previous_end = end
        if max_tokens is not None and len(tokens) == max_tokens:
            break
        index = end
    return tokens


def backbone_release(text):
    # Сверяем AMD-обёртку и поля одного объекта экспорта. Имена локальных
    # переменных могут меняться при минификации.
    # MIT · https://github.com/jashkenas/backbone/blob/1.1.2/backbone.js
    if 'Backbone' not in text or 'noConflict' not in text:
        return None
    tokens = _tokenize(text.lstrip('\ufeff'), max_tokens=320)
    if tokens[:3] != ['(', 'function', '(']:
        return None
    amd = next((index for index in range(min(90, len(tokens) - 8))
                if (tokens[index:index + 3] == ['define', '(', '[']
                    and tokens[index + 4:index + 8:2] == [',', ',']
                    and tokens[index + 8] == ']'
                    and tuple(_quoted(tokens[index + offset]) for offset in (3, 5, 7))
                    == ('underscore', 'jquery', 'exports'))), None)
    if amd is None:
        return None
    for index in range(amd + 9, len(tokens) - 3):
        if tokens[index - 1:index + 2] != ['.', 'VERSION', '='] or tokens[index + 3] != ';':
            continue
        receiver = tokens[index - 2]
        version = _quoted(tokens[index + 2])
        if not (_IDENTIFIER.fullmatch(receiver) and len(version) <= 80 and _BACKBONE_RELEASE.fullmatch(version)):
            continue
        if not any(tokens[pos:pos + 3] == ['.', 'Backbone', '='] for pos in range(amd, index - 2)):
            continue
        following = tokens[index + 4:index + 84]
        fields = {following[pos + 2] for pos in range(len(following) - 3)
                  if following[pos:pos + 2] == [receiver, '.'] and following[pos + 3] == '='}
        if {'noConflict', 'emulateHTTP', 'emulateJSON'} <= fields:
            return version
    return None


def _export_name(token):
    return _IDENTIFIER.fullmatch(token) or _quoted(token)


def _binding_end(clause, offset, exporting):
    if offset >= len(clause):
        return None
    if clause[offset] == '*':
        offset += 1
        if clause[offset:offset + 1] == ['as'] and offset + 1 < len(clause):
            name = clause[offset + 1]
            if _IDENTIFIER.fullmatch(name) or (exporting and _quoted(name)):
                return offset + 2
        return offset if exporting else None
    if clause[offset] != '{':
        return None
    offset += 1
    while offset < len(clause):
        token = clause[offset]
        if token == '}':
            return offset + 1
        if not _export_name(token):
            return None
        offset += 1
        if clause[offset:offset + 1] == ['as']:
            if offset + 1 >= len(clause):
                return None
            alias = clause[offset + 1]
            if not (_IDENTIFIER.fullmatch(alias) or (exporting and _quoted(alias))):
                return None
            offset += 2
        if clause[offset:offset + 1] == [',']:
            offset += 1
        elif clause[offset:offset + 1] != ['}']:
            return None


def _specifier_offset(clause, exporting):
    if not clause:
        return None
    if not exporting and _quoted(clause[0]):
        return 0
    if not exporting and _IDENTIFIER.fullmatch(clause[0]):
        offset = _binding_end(clause, 2, False) if clause[1:2] == [','] else 1
    else:
        offset = _binding_end(clause, 0, exporting)
    if offset is not None and offset + 1 < len(clause) and clause[offset] == 'from':
        return offset + 1


def _after_line_break(token):
    return bool(_IDENTIFIER.fullmatch(token) or _quoted(token) or token.isdecimal() or token in (')', ']'))


def _module_specifiers(tokens, line_breaks):
    brackets = []
    for index, token in enumerate(tokens):
        if token in _CLOSING_BRACKET:
            brackets.append(_CLOSING_BRACKET[token])
        elif token in (')', ']', '}'):
            if not brackets or token != brackets.pop():
                return
        if brackets or token not in ('import', 'export'):
            continue
        if (index and tokens[index - 1] not in (';', '}')
                and (index not in line_breaks or not _after_line_break(tokens[index - 1]))):
            continue
        clause = tokens[index + 1:index + 41]
        offset = _specifier_offset(clause, token == 'export')
        if offset is None:
            continue
        following = index + offset + 2
        if following == len(tokens) or tokens[following] == ';' or following in line_breaks:
            yield _quoted(clause[offset])


def _ga4(tokens):
    push = ['dataLayer', '.', 'push', '(', 'arguments', ')']
    bootstrap = any(
        tokens[i:i + 5] == ['function', 'gtag', '(', ')', '{']
        and (tokens[i+5:i+11] == push or tokens[i+5:i+13] == ['window', '.', *push])
        for i, token in enumerate(tokens) if token == 'function'
    )
    if not bootstrap:
        return False
    for i, token in enumerate(tokens[:-5]):
        if (token == 'gtag' and tokens[i+1] == '(' and _quoted(tokens[i+2]) == 'config'
                and tokens[i+3] == ',' and _GA_ID.fullmatch(tokens[i+4])
                and tokens[i+5] in (',', ')')):
            return True
    return False


def _clarity_parameters(tokens):
    # Официальный сниппет передаёт имя тега и ID страницы через аргументы IIFE.
    if tokens[:3] != ['(', 'function', '(']:
        return {}
    try:
        end = tokens.index(')', 3, 28)
    except ValueError:
        return {}
    parameters = tokens[3:end:2]
    if (len(parameters) < 5 or any(not _IDENTIFIER.fullmatch(name) for name in parameters)
            or any(separator != ',' for separator in tokens[4:end:2])
            or tokens[end+1:end+2] != ['{']):
        return {}
    depth = 1
    for index in range(end + 2, len(tokens)):
        token = tokens[index]
        depth += (token == '{') - (token == '}')
        if depth:
            continue
        tail = tokens[index+1:index+14]
        if (tail[:6] != [')', '(', 'window', ',', 'document', ','] or len(tail) < 12
                or _quoted(tail[6]) != 'clarity' or tail[7] != ','
                or _quoted(tail[8]) != 'script' or tail[9] != ',' or tail[11] != ')'
                or not _quoted(tail[10])):
            return {}
        return {parameters[3]: 'script', parameters[4]: _quoted(tail[10])}
    return {}


def _loaders(tokens):
    assigned = {}
    elements = set()
    assigned_sources = []
    inserted = set()
    clarity = _clarity_parameters(tokens)
    for i, token in enumerate(tokens):
        tail = tokens[i + 1:i + 10]
        if tail[:3] == ['.', 'src', '=']:
            assigned_sources.append((token, tail[3:]))
        elif len(tail) >= 7 and tail[0] == '=' and tail[2:5] == ['.', 'createElement', '(']:
            if (_quoted(tail[5]) or clarity.get(tail[5])) == 'script' and tail[6] == ')':
                elements.add(token)
        elif len(tail) >= 2 and tail[0] == '=' and _quoted(tail[1]).startswith(tuple(_WIDGETS)):
            assigned[token] = tail[1:4]
        elif token in ('appendChild', 'insertBefore', 'append') and tail[:1] == ['('] and len(tail) > 1:
            inserted.add(tail[1])
    token_set = set(tokens)
    for element, expression in assigned_sources:
        if element not in elements or element not in inserted or not expression:
            continue
        if '?' in expression:
            branch = expression.index('?')
            if (branch not in (1, 3) or len(expression) <= branch + 2
                    or expression[branch + 2] != ':'
                    or any(not (_IDENTIFIER.fullmatch(part) if i % 2 == 0 else part == '.')
                           for i, part in enumerate(expression[:branch]))):
                continue
            expression = expression[branch + 1:branch + 3]
        value = _quoted(expression[0])
        if not value:
            expression = assigned.get(expression[0], [])
            value = _quoted(expression[0]) if expression else ''
        for base, names in _WIDGETS.items():
            if not value.startswith(base):
                continue
            if value != base and expression[1:2] != ['+']:
                yield value
            elif len(expression) >= 3 and expression[1] == '+':
                project = _quoted(expression[2])
                if base == 'https://www.clarity.ms/tag/':
                    project = project or clarity.get(expression[2])
                if project:
                    yield base + project
                elif _IDENTIFIER.fullmatch(expression[2]) and token_set & names:
                    yield base


def observe_script(text, *, inline=False, module=True, module_hosts=('www.gstatic.com',)):
    """Find patterns in already stored executable JavaScript without running it."""
    if len(text) > _MAX_SCRIPT:
        return
    imports = module and ('import' in text or 'export' in text) and any(host in text for host in module_hosts)
    analytics = inline and 'gtag' in text
    loaders = inline and any(base in text for base in _WIDGETS)
    if not (imports or analytics or loaders):
        return
    line_breaks = set() if imports else None
    tokens = _tokenize(text, line_breaks=line_breaks)
    if imports:
        for url in _module_specifiers(tokens, line_breaks):
            if url:
                yield 'module', url
    if analytics and _ga4(tokens):
        yield 'script_feature', 'Google Analytics GA4 configuration'
    if loaders:
        for url in _loaders(tokens):
            yield 'loader', url
