"""Declared HTML forms: CSRF token harvesting, resolution and submission.

Tokens live in memory only (per origin) and are never logged; values are
reused only to submit the form that declared them.
"""
from heapq import heappush
from urllib.parse import urlencode, urlsplit

from techfingerprint.services.collection.queue import QueueEntry
from techfingerprint.services.collection.routing import FORM_KIND
from techfingerprint.shared.urls import normalize_url, origin

# Field names that carry CSRF tokens on typical frameworks. Values are never
# logged; they are reused only to submit the form that declared them.
KNOWN_CSRF_FIELDS = {
    '_token', 'csrfmiddlewaretoken', 'csrf_token', '_csrf', 'authenticity_token',
    'csrftoken', 'csrf', '_xsrf', 'xsrf_token', 'yii_csrf_token', '_csrf_token',
    '__requestverificationtoken', 'anticsrf', 'lt', 'execution',
}


class FormHandler:
    """CSRF memory and submission decisions for declared forms."""

    def __init__(self, policy, store, state):
        """``state`` is the engine-owned ``CollectionState`` (its ``stats``
        and ``seen`` fields are the shared memory this handler mutates)."""
        self.policy = policy
        self.store = store
        self.state = state
        self.stats = state.stats
        self.seen = state.seen
        self.tokens = {}  # origin -> {csrf field name: value}; memory only

    def harvest_tokens(self, url, text):
        """Remember CSRF-style meta tokens for this origin (memory only)."""
        from techfingerprint.services.collection.discovery import csrf_meta_tokens
        try:
            key = origin(url)
        except (ValueError, TypeError):
            return
        tokens = csrf_meta_tokens(text)
        if tokens:
            self.tokens.setdefault(key, {}).update(tokens)

    def resolve_csrf(self, form_fields, page_url):
        """Attach a CSRF value to the declared token field, when known."""
        try:
            tokens = self.tokens.get(origin(page_url), {})
        except (ValueError, TypeError):
            tokens = {}
        for field in form_fields:
            name = field['name'].casefold()
            known = name in KNOWN_CSRF_FIELDS
            if not known and name not in tokens:
                continue
            if field.get('value'):
                return field['name']
            # Exact name match first; a known CSRF field also accepts the
            # single harvested token of the page (frameworks rename metas).
            value = tokens.get(name)
            if not value and known and tokens:
                value = next(iter(tokens.values()))
            if value:
                field['value'] = value
                return field['name']
        return None

    def handle_form(self, scope, endpoint, artifact, form, page_url, depth, point_only, queued, queue, order, reasons):
        method = form['method']
        fields = [dict(f) for f in form['fields']]
        submission = method if method in ('get', 'post') and self.policy.form_submission == method else None
        csrf_field = self.resolve_csrf(fields, page_url) if fields else None
        next_depth = depth + 1
        depth_blocked = self.policy.max_depth >= 0 and next_depth > self.policy.max_depth
        target = form['url']
        can_submit = submission is not None and not point_only and not depth_blocked
        if can_submit and submission == 'get':
            query = urlencode([(f['name'], f.get('value') or '') for f in fields])
            if query:
                target = form['url'] + ('&' if urlsplit(form['url']).query else '?') + query
            try:
                target = normalize_url(target)
            except (ValueError, TypeError):
                can_submit = False
        # The journal records what actually happened; values are never stored.
        self.store.form(endpoint, artifact.id, form['url'], submission if can_submit else None, fields, csrf_field)
        self.stats['forms_declared'] += 1
        if submission is None:
            return
        if depth_blocked:
            reasons.append('depth limit')
            return
        if not can_submit:
            return
        if not scope.allows(target):
            self.store.reference(artifact, target, FORM_KIND, 'outside-origin', next_depth)
            return
        if target in queued and queued[target] <= (next_depth, 0):
            return
        if target in self.seen:
            return
        queued[target] = (next_depth, 0)
        heappush(queue, QueueEntry(0, next_depth, 0, next(order), True, target, artifact.id, (FORM_KIND, 'POST' if submission == 'post' else 'GET', fields), page_url))
        self.store.reference(artifact, target, FORM_KIND, 'queued', next_depth)
        self.stats['forms_submitted'] += 1
