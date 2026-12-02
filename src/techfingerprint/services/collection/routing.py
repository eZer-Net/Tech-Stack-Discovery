"""URL routing: the classify-and-enqueue decision for every discovered reference.

The router owns the legacy decision chain (route re-binding, page/artifact
classification, scope admission, query rules, budgets, dedup, priorities)
and writes the reference decision row. Decisions are unchanged; the strings
land in references.jsonl exactly as before.

The special reference kinds the engine schedules itself (dictionary probes,
robots paths, sitemap URLs, declared forms, cookie retries) are named here
so routing and the engine agree on them.
"""
from heapq import heappush
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from techfingerprint.services.collection.discovery import is_dependency_reference, is_file_reference
from techfingerprint.services.collection.queue import QueueEntry
from techfingerprint.shared.urls import normalize_url, origin, public_url

PROBE_KIND = 'probe'
ROBOT_KIND = 'robots'
SITEMAP_URL_KIND = 'sitemap-url'
FORM_KIND = 'form'
COOKIE_RETRY_KIND = 'cookie-retry'

# Analytics-only query parameters: a link carrying just these cannot change
# server state, so it is ordinary navigation (campaign-tagged page URLs).
_TRACKING_PARAMS = {'gclid', 'fbclid', 'msclkid', 'dclid', 'yclid', 'twclid', 'igshid', 'mc_cid', 'mc_eid', 'ref', 'ref_src', 'srsltid'}


def _tracking_only_query(query: str) -> bool:
    """True when every query parameter is a known analytics/tracking tag."""
    if not query:
        return False
    try:
        pairs = parse_qsl(query, keep_blank_values=True)
    except ValueError:
        return False
    if not pairs:
        return False
    return all(name.lower() in _TRACKING_PARAMS or name.lower().startswith('utm_') for name, _ in pairs)


class UrlRouter:
    """Enqueue/observe decisions for discovered references of one endpoint."""

    def __init__(self, policy, store, state, probe_budget):
        """``state`` is the engine-owned ``CollectionState`` (its ``stats``
        and ``seen`` fields are the shared memory this router mutates)."""
        self.policy = policy
        self.store = store
        self.state = state
        self.stats = state.stats
        self.seen = state.seen
        self.probe_budget = probe_budget

    def decide(self, scope, target, kind, fetch, artifact, source_url, depth, point_only, dependency, expandable, queued, queue, order, reasons, progress_refs, probe=False, parent_page=True, artifact_depth=0):
        """Route one discovered reference.

        Queue contract: ``queue`` holds ``QueueEntry`` items ordered by the
        legacy tuple (priority, depth, artifact_depth, order, ...);
        ``queued`` maps each normalized URL already enqueued to its
        ``(page depth, artifact depth)`` at enqueue time — a target is
        skipped when seen, when already queued at an equal-or-shallower
        depth pair, or when the queue cap is reached. Decisions are
        appended to ``reasons`` as the pinned diagnostic strings.
        """
        if kind == 'hostname':
            # A bare DNS name in a configuration field is an observation,
            # never a request target.
            decision = 'observe-only' if expandable else 'error-response'
            self.store.reference(artifact, target, kind, decision, depth)
            progress_refs.append(('hostname', target, decision, depth))
            return
        ws_target = scope.allows_websocket(target) and kind == 'literal' and (not urlsplit(target).query)
        if kind == 'route' and origin(target) != scope.origin:
            # A root-relative route declared inside a bundle served from a
            # dependency host (SPA entry chunk on a CDN) belongs to the
            # application the browser is visiting: re-bind it to the scanned
            # origin as ordinary navigation. Same-origin route strings keep
            # the plain-literal observation contract.
            route_scheme, route_host, route_port = scope.origin
            part = urlsplit(target)
            netloc = route_host if route_port in (None, 80, 443) else f'{route_host}:{route_port}'
            rebuilt = normalize_url(urlunsplit((route_scheme, netloc, part.path, part.query, '')))
            if scope.allows(rebuilt):
                target, kind = rebuilt, 'navigation'
        # A source-qualified literal of the scanned origin inside HTML/JS (for
        # example a SPA route "https://host/shop/mk/main" in a bundle) is a
        # real address a browser would navigate to; the fetch flag marks
        # source-absolute and explicit-navigation literals from discovery.
        # A static file URL (script, style, media, source map) is never a
        # page candidate, whatever reference kind named it — the client sees
        # only URLs (pages) in the console, while the file is collected as
        # an artifact of the page it belongs to.
        file_ref = is_file_reference(target)
        page_literal = kind == 'literal' and fetch and not file_ref
        page = (probe or kind in (ROBOT_KIND, SITEMAP_URL_KIND, FORM_KIND)
                or (kind in ('a', 'area', 'iframe', 'navigation') and not file_ref)
                or page_literal
                or urlsplit(target).path.lower().endswith(('.html', '.htm')))
        next_depth = depth + int(page)
        # Artifact chain depth: a page's own artifacts are level 1; a fetched
        # artifact's own imports continue the chain one level deeper. The
        # chain is bounded by max_artifact_depth (0 = pages only, -1 = until
        # no new artifacts appear).
        next_artifact_depth = 0 if page else (1 if parent_page else artifact_depth + 1)
        artifact_depth_allowed = (self.policy.max_artifact_depth < 0
                                  or next_artifact_depth <= self.policy.max_artifact_depth)
        dependency_target = (scope.allows_dependency(target) and not page
                             and is_dependency_reference(target, kind, fetch))
        # Artifacts are collected around their page. References of a fetched
        # artifact stay observations unless the artifact depth budget allows
        # the next chain level; page-like routes on the scanned origin (SPA
        # routes inside bundles) stay navigable.
        if dependency and not scope.allows(target) and (
                not dependency_target or origin(target) != origin(source_url)):
            decision = 'outside-origin'
        elif not parent_page and not probe and not (point_only and (page or ws_target)) \
                and not (page and scope.allows(target)) and not fetch:
            decision = 'observe-only'
        elif not (scope.allows(target) or ws_target or dependency_target):
            decision = 'outside-origin'
        elif not expandable:
            decision = 'error-response'
        else:
            # Declared forms are submitted only through the form handler; a
            # page fetch of the action URL would double the request.
            same_origin_page = page and scope.allows(target) and kind != 'form'
            fetchable = fetch or ws_target or same_origin_page
            query = urlsplit(target).query
            # Query links are ordinary navigation when every parameter is a
            # known analytics/tracking tag (utm_*, gclid, ...). Any other
            # parameter can change state, so the link stays an observation.
            tracking = _tracking_only_query(query)
            query_allowed = (not query
                             or (page and tracking)
                             or (kind in ('literal', 'static-resource') and is_file_reference(target))
                             or kind in ('script', 'static-resource', 'link', 'source-map', 'source-map-header', 'css-import', 'header-link', 'img', 'source', 'css-url'))
            if not fetchable or not query_allowed:
                decision = 'observe-only'
            elif point_only and (page or ws_target):
                decision = 'point-url'
            elif probe and self.stats['probe_requests'] >= self.probe_budget:
                decision = 'probe-budget-limit'
            elif target in self.seen or (target in queued and queued[target] <= (next_depth, next_artifact_depth)):
                decision = 'duplicate'
            elif page and self.policy.max_depth >= 0 and next_depth > self.policy.max_depth:
                decision = 'depth-limit'
                reasons.append('depth limit')
            elif not page and not artifact_depth_allowed:
                # The artifact chain reached its configured depth: the
                # reference is recorded, not fetched — a configured boundary,
                # not a coverage degradation. No extra work: nothing is
                # re-queued or re-analyzed beyond this point.
                decision = 'artifact-depth-limit'
            elif self.policy.max_requests_per_asset >= 0 and target not in queued and len(queue) >= self.policy.max_requests_per_asset:
                decision = 'queue-limit'
                reasons.append('queue limit')
            else:
                decision = 'queued-dependency' if dependency_target else 'queued'
                queued[target] = (next_depth, next_artifact_depth)
                # Budget priority: page navigation of every depth first,
                # then server-declared robots/sitemap paths, then the
                # artifacts collected around their page (scripts, styles,
                # media, and deeper artifact chains), dictionary probes last.
                if probe:
                    priority = 3
                elif kind in (ROBOT_KIND, SITEMAP_URL_KIND):
                    priority = 1
                elif page:
                    priority = 0
                else:
                    priority = 2
                heappush(queue, QueueEntry(priority, next_depth, next_artifact_depth, next(order), page, target, artifact.id, kind if kind in (PROBE_KIND, ROBOT_KIND, SITEMAP_URL_KIND) else None, source_url))
        self.store.reference(artifact, target, kind, decision, next_depth)
        suffix = urlsplit(target).path.lower().rsplit('.', 1)[-1]
        label = 'html' if page else suffix if is_file_reference(target) else kind
        progress_refs.append((label, public_url(target), decision, next_depth))
