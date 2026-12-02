"""Breadth-first collection of responses within the selected host and service.

Any complete response body is now worth analyzing: 4xx/5xx bodies are stored,
inspected locally and their references are scheduled like references from a
200 page. Only HTTP 429 stops network collection (politeness), and only
redirect problems stop a redirect chain.

Built-in path discovery runs inside the same queue and obeys the same budget
and page depth: robots.txt is parsed on every HTTP(S) endpoint, its paths and
sitemap locations are scheduled, and common directory paths are probed from
expanded pages. Declared HTML forms are recorded; GET (and optionally POST)
submissions are sent with resolved CSRF tokens, like a browser would.

The engine orchestrates collaborators from the same service package: the URL
router classifies and enqueues references, the form handler resolves and
submits declared forms, and the transport modules speak HTTP(S) and WS. The
engine renders nothing itself: each navigation step is handed to the caller
through the typed ``on_page`` callback (a silent default keeps collection
usable without a UI). The typed ``CollectionResult`` replaces the legacy
string-substring contract; the diagnostic reason strings are unchanged.
"""
from heapq import heappush, heappop
from contextlib import ExitStack
from itertools import count
from urllib.parse import urljoin, urlsplit
from collections import Counter
import httpx
import json
import re
from techfingerprint.services.collection.transport.http import HttpSession
from techfingerprint.services.collection.budget import BudgetExhausted
from techfingerprint.services.collection.contracts import CollectionResult, CollectionState
from techfingerprint.services.collection.discovery import DiscoveryEngine
from techfingerprint.services.collection.forms import FormHandler
from techfingerprint.services.collection.probe import PathProber, parse_robots, parse_sitemap, ROBOT_PATH
from techfingerprint.services.collection.queue import QueueEntry
from techfingerprint.services.collection.routing import COOKIE_RETRY_KIND, FORM_KIND, PROBE_KIND, ROBOT_KIND, SITEMAP_URL_KIND, UrlRouter
from techfingerprint.services.collection.soft404 import normalize as soft404_normalize, similar as soft404_similar
from techfingerprint.services.collection.transport.websocket import WebSocketCollector
from techfingerprint.services.scope import ScopeManager
from techfingerprint.shared.events import PageProcessed
from techfingerprint.shared.models import ServiceEndpoint
from techfingerprint.shared.urls import is_dependency_content, normalize_url, origin, public_url
from techfingerprint.infrastructure.events import EventWriter
from techfingerprint.services.artifacts import SourceMapExtractor

SITEMAP_KIND = 'sitemap'

# Adaptive path-probe discipline: probing is a FALLBACK, not a replacement for
# navigation. The engine first follows the pages, links and scripts of the
# service itself; dictionary probing starts only when navigation cannot reach
# the page depth the operator asked for, and it stops when the origin clearly
# answers uniformly (the same miss status in a row) or when its sub-budget
# (a quarter of the asset request budget) is spent.
PROBE_MISS_STREAK_LIMIT = 12
PROBE_BUDGET_FLOOR = 10
PROBE_FALLBACK_MIN_PAGES = 3   # navigation found this many pages — no probing
PROBE_FALLBACK_MAX_ROUNDS = 8

# Soft-404 fingerprinting helpers live in ``soft404.py``; the engine keeps
# the adaptive probe discipline constants and the console media filter.

# Media/static extensions whose fetches (including their 404s) are collected
# silently; the console shows only page navigation.
_CONSOLE_MEDIA_EXT = re.compile(
    r'\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp|tiff?|woff2?|ttf|otf|eot|mp4|webm|mp3|m4a|ogg|wav|css|m?js|cjs|map|json|webmanifest|zip|gz|pdf|docx?|xlsx?|pptx?)(?:[?#]|$)',
    re.I)


class CollectionEngine:

    def __init__(self, policy, budget, store, logs, on_page=None):
        self.policy = policy
        self.budget = budget
        self.store = store
        self.logs = logs
        self.on_page = on_page
        self.discovery = DiscoveryEngine()
        self.prober = PathProber(policy) if policy.path_probe_enabled else None
        if self.policy.max_requests_per_asset < 0:
            # Unlimited requests: probe sub-budget follows the fallback round
            # structure; uniform-miss discipline stops it in practice.
            self.probe_budget = max(PROBE_BUDGET_FLOOR, PROBE_FALLBACK_MAX_ROUNDS * max(1, self.policy.path_probe_per_page))
        else:
            self.probe_budget = max(PROBE_BUDGET_FLOOR, self.policy.max_requests_per_asset // 4)
        # The URL router classifies and enqueues every discovered reference;
        # the form handler owns CSRF memory and form submissions. Both
        # mutate the engine-owned CollectionState explicitly.
        self.events = EventWriter(logs)
        # CollectionState is the single owner of the shared mutable
        # memory; the router and form handler receive it explicitly.
        self.state = CollectionState()
        self.router = UrlRouter(policy, store, self.state, self.probe_budget)
        self.forms = FormHandler(policy, store, self.state)
        self._probe_streak = 0
        self._probe_streak_status = None
        self._probe_disabled = False


    @property
    def stats(self):
        """Discovery statistics view for the workflow summary and run.json."""
        return self.state.stats

    # ------------------------------------------------------------------ queue
    def _attempted(self):
        """Snapshot of every attempted (url -> outgoing cookie states) mapping."""
        return {u: frozenset(states) for u, states in self.state.attempted_states.items()}

    def collect(self, endpoint, *, point_only=False):
        reasons = []
        log = self.logs / 'artifacts' / 'http' / 'exchanges.jsonl'
        if urlsplit(endpoint.url).scheme in ('ws', 'wss'):
            if normalize_url(endpoint.url) in self.state.seen:
                return CollectionResult(reasons)
            self.state.seen.add(normalize_url(endpoint.url))
            try:
                WebSocketCollector(self.policy, self.budget, self.store, log).collect(endpoint)
            except Exception as exc:
                reasons.append(f'WebSocket unavailable: {type(exc).__name__}')
            return CollectionResult(reasons)
        scope = ScopeManager(endpoint)
        seed = normalize_url(endpoint.url)
        order = count()
        # priority, page depth, artifact depth, order, page flag, url,
        # parent, meta, referer. The page flag records the enqueue-time
        # decision (page navigation step vs collected artifact): the
        # response Content-Type never re-classifies the fetch — a CSS URL
        # that answers with an HTML catch-all stays an artifact, not a page.
        # Priority is the primary key: page navigation of every depth runs
        # first, then server-declared robots/sitemap paths, then artifact
        # fetches (a page's own scripts, styles and media, and — up to
        # max_artifact_depth — their own imports), dictionary probes last —
        # so the page structure the operator asked for forms fast, while
        # artifacts are collected around their page.
        queue = [QueueEntry(0, 0, 0, next(order), True, seed, None, None, None)]
        queued = {seed: (0, 0)}
        if self.prober is not None and urlsplit(endpoint.url).scheme in ('http', 'https'):
            # Server-declared paths are the cheapest legitimate discovery:
            # fetch robots.txt once per endpoint and follow what it declares.
            try:
                robot_url = normalize_url(urljoin(seed, '/' + ROBOT_PATH))
            except (ValueError, TypeError):
                robot_url = None
            if robot_url and robot_url not in queued:
                queued[robot_url] = (0, 0)
                heappush(queue, QueueEntry(0, 0, 0, next(order), True, robot_url, None, ROBOT_KIND, None))
        seen = self.state.seen
        seed_artifact = None
        seed_norm = None       # normalized seed-page skeleton (soft-404 check)
        navigation_pages = 0   # pages reached through the service's own links
        max_page_depth = 0     # deepest page depth navigation reached
        fallback_rounds = 0
        with ExitStack() as stack:
            session = stack.enter_context(HttpSession(self.policy, scope, self.budget, log))
            dependency_sessions = {}
            while True:
                while queue:
                    entry = heappop(queue)
                    priority, depth, artifact_depth, order_key, page_flag = entry.priority, entry.depth, entry.artifact_depth, entry.order, entry.page
                    url, parent, meta, referer = entry.url, entry.parent, entry.meta, entry.referer
                    kind_meta = meta if isinstance(meta, str) else (meta[0] if isinstance(meta, tuple) else None)
                    if url in seen and kind_meta != COOKIE_RETRY_KIND:
                        continue
                    if queued.get(url) != (depth, artifact_depth):
                        continue
                    if self.policy.max_requests_per_asset >= 0 and self.budget.requests >= self.policy.max_requests_per_asset:
                        reasons.append('request budget exhausted')
                        break
                    if self.budget.bytes >= self.policy.max_total_bytes_per_asset:
                        reasons.append('byte budget exhausted')
                        break
                    if kind_meta == PROBE_KIND and (self._probe_disabled or self.state.stats['probe_requests'] >= self.probe_budget):
                        seen.add(url)
                        continue
                    if scope.allows_websocket(url):
                        try:
                            WebSocketCollector(self.policy, self.budget, self.store, log).collect(ServiceEndpoint(endpoint.asset, url, endpoint.port, endpoint.protocol), depth, parent)
                        except Exception as exc:
                            reasons.append(f'WebSocket unavailable: {type(exc).__name__}')
                        seen.add(url)
                        continue
                    dependency = not scope.allows(url)
                    active = session
                    if dependency:
                        # The queue admits only explicit static dependency references.
                        # Each dependency origin gets an independent cookie jar.
                        key = origin(url)
                        if key not in dependency_sessions:
                            dependency_sessions[key] = stack.enter_context(HttpSession(
                                self.policy, ScopeManager(ServiceEndpoint(endpoint.asset, url)), self.budget, log))
                        active = dependency_sessions[key]
                    try:
                        if isinstance(meta, tuple) and meta[0] == FORM_KIND:
                            # Declared form submission: GET query already encoded in
                            # the URL; POST fields travel in the request body.
                            form_method, form_fields = meta[1], meta[2]
                            if form_method == 'POST':
                                snapshots = active.submit('POST', url, form_fields, previously_attempted=self._attempted(), previously_successful=frozenset(self.state.successful), referer=referer)
                            else:
                                snapshots = active.fetch(url, self._attempted(), frozenset(self.state.successful), navigation=True, referer=referer)
                        elif kind_meta == ROBOT_KIND:
                            snapshots = active.fetch(url, self._attempted(), frozenset(self.state.successful), navigation=True, referer=None)
                        else:
                            navigation = kind_meta in (PROBE_KIND, SITEMAP_URL_KIND, COOKIE_RETRY_KIND)
                            if kind_meta == PROBE_KIND:
                                self.state.stats['probe_requests'] += 1
                            snapshots = active.fetch(url, self._attempted(), frozenset(self.state.successful), navigation=navigation, dependency=dependency, referer=referer)
                        if url == seed:
                            # Materialize the seed chain so a redirect-only endpoint
                            # (every hop ended in follow/reused/blocked with no page
                            # of its own) can skip robots and path probing entirely.
                            snapshots = list(snapshots)
                        last_snapshot = None
                        for snapshot in snapshots:
                            seen.add(snapshot.url)
                            last_snapshot = snapshot
                            self.state.attempted_states.setdefault(snapshot.url, set()).add(snapshot.request_cookie)
                            a = self.store.save(endpoint, snapshot.url, snapshot.status, snapshot.headers, snapshot.mime, snapshot.body, depth, parent, snapshot.complete, protocol_version=snapshot.protocol_version, role='dependency' if dependency else 'primary')
                            artifact_kind = self.store.kind(snapshot.url, snapshot.mime)[0]
                            progress_artifacts = [('js' if artifact_kind == 'javascript' else artifact_kind, a.url)]
                            if dependency:
                                progress_artifacts[0] = (progress_artifacts[0][0] + ' (dependency)', a.url)
                            progress_refs = []
                            if snapshot.tls:
                                body = json.dumps(snapshot.tls).encode()
                                self.store.save(endpoint, snapshot.url, snapshot.status, {}, 'application/vnd.techstack.tls+json', body, depth, a.id, source='tls', role='dependency' if dependency else 'primary')
                                progress_artifacts.append(('tls', a.url))
                            console_page = self._console_page(snapshot, kind_meta, dependency, page_flag)
                            # A page's references queue normally; a fetched
                            # artifact's own references stay observations
                            # (except page-like routes on the scanned origin).
                            parent_page = (page_flag and not dependency and not snapshot.redirect_action
                                           and ('html' in snapshot.mime
                                                or kind_meta in (ROBOT_KIND, SITEMAP_KIND, SITEMAP_URL_KIND)))
                            # Any complete body is analyzable; the status code alone
                            # no longer prevents reference extraction.
                            expandable = snapshot.complete and bool(snapshot.body)
                            # Catch-all detection for collected artifacts: HTTP 200
                            # alone does not mean the requested file exists and
                            # matches its expected type. A script, style, media
                            # or source-map URL that answers with an HTML body
                            # received the site's catch-all/fallback page (SPA
                            # shell, WAF challenge): the artifact is stored, but
                            # its body is not expanded, its links are not
                            # re-queued as page navigation and it never prints
                            # as a page. Linked page fetches are unaffected.
                            catch_all = False
                            if (expandable and not dependency and not page_flag
                                    and 'html' in snapshot.mime
                                    and 200 <= snapshot.status < 300
                                    and kind_meta not in (ROBOT_KIND, SITEMAP_KIND, SITEMAP_URL_KIND)):
                                catch_all = True
                            if catch_all:
                                expandable = False
                                self.state.stats['soft404_responses'] += 1
                                reasons.append('artifact URL answered with an HTML catch-all page; not expanded')
                            if (page_flag and not dependency and not snapshot.redirect_action
                                    and 'html' in snapshot.mime and 200 <= snapshot.status < 300
                                    and kind_meta in (None, COOKIE_RETRY_KIND, FORM_KIND)):
                                navigation_pages += 1
                                max_page_depth = max(max_page_depth, depth)
                            if dependency and not is_dependency_content(snapshot.url, snapshot.mime):
                                if expandable:
                                    reasons.append('dependency returned non-static content')
                                expandable = False
                            if expandable:
                                self.state.successful.add(snapshot.url)
                            redirect_note = (f'Redirect: {snapshot.redirect_target or "unknown target"} [{snapshot.redirect_action}]'
                                             if snapshot.redirect_action else None)
                            if snapshot.stop and redirect_note:
                                redirect_note += f'; {snapshot.stop}'
                            if expandable:
                                used, limited = SourceMapExtractor().extract(a, self.store, self.policy, self.policy.max_total_bytes_per_asset - self.budget.bytes)
                                self.budget.bytes += used
                                if limited:
                                    reasons.append('source map budget exhausted')
                            if not snapshot.complete:
                                reasons.append('incomplete response')
                            if snapshot.stop:
                                reasons.append(('Dependency: ' if dependency else '') + snapshot.stop)
                                if snapshot.stop_code == 'rate_limited':
                                    self._emit_page(a.url, depth, snapshot.status, [], progress_refs, (redirect_note if console_page else None) or snapshot.stop, expanded=False, page=console_page, max_depth=self.policy.max_depth, redirect_target=snapshot.redirect_target, redirect_action=snapshot.redirect_action)
                                    # Politeness stop: hand back the raw reasons
                                    # (dedup is the orchestrator's asset-level job).
                                    return CollectionResult(reasons, stop_requested=True)
                            # Access restrictions and server errors are recorded,
                            # their bodies analyzed, and the queue continues.
                            if not dependency and kind_meta != PROBE_KIND and (snapshot.status in (401, 403) or 500 <= snapshot.status <= 599):
                                reasons.append(f'HTTP {snapshot.status} response')
                            elif dependency and 500 <= snapshot.status <= 599:
                                reasons.append(f'Dependency: HTTP {snapshot.status} response')
                            if url == seed and self.prober is not None and snapshot.status in (401, 403) and 'html' in snapshot.mime:
                                # An origin that restricts its own seed page answers
                                # the wordlist the same way; probing would only burn
                                # budget, so it is skipped for this asset.
                                self.state.stats['probe_skipped_status'] = snapshot.status
                                self._probe_disabled = True
                            probe_soft404 = False
                            if kind_meta == PROBE_KIND and seed_norm is not None and 200 <= snapshot.status < 400:
                                # A probe answering with the seed page's shape
                                # (exact skeleton or >=95% similar) is a
                                # soft-404: SPA catch-alls and WAF challenge
                                # pages reply to every path the same way.
                                probe_norm = soft404_normalize(snapshot.body, snapshot.url)
                                probe_soft404 = probe_norm == seed_norm or soft404_similar(probe_norm, seed_norm)
                            if kind_meta == PROBE_KIND:
                                soft404 = probe_soft404
                                self.state.stats['probe_candidates'] += 1
                                if 200 <= snapshot.status < 400 and not soft404:
                                    self.state.stats['probe_hits'] += 1
                                    self._probe_streak = 0
                                    self._probe_streak_status = None
                                else:
                                    if soft404:
                                        self.state.stats['probe_soft404s'] += 1
                                    if snapshot.status in (404, 410) or soft404:
                                        self.state.stats['probe_misses'] += 1
                                    if soft404:
                                        self._probe_streak_status = 'soft-404'
                                        self._probe_streak += 1
                                    elif snapshot.status == self._probe_streak_status:
                                        self._probe_streak += 1
                                    else:
                                        self._probe_streak, self._probe_streak_status = 1, snapshot.status
                                    if not self._probe_disabled and self._probe_streak >= PROBE_MISS_STREAK_LIMIT:
                                        self._probe_disabled = True
                                        self.state.stats['probe_stopped_early'] = True
                            # Built-in discovery files feed the queue with
                            # server-declared paths and sitemap locations.
                            if kind_meta == ROBOT_KIND and expandable:
                                self._schedule_robots(scope, url, a, snapshot, depth, queued, queue, order, reasons)
                            if kind_meta == SITEMAP_KIND and expandable:
                                self._schedule_sitemap(scope, a, snapshot, depth, queued, queue, order, reasons)
                            if not snapshot.complete or (not expandable and not 400 <= snapshot.status < 500):
                                note = snapshot.stop if snapshot.stop else redirect_note
                                self._emit_page(a.url, depth, snapshot.status, [], progress_refs if console_page else [], note, expanded=False, page=console_page, max_depth=self.policy.max_depth, redirect_target=snapshot.redirect_target, redirect_action=snapshot.redirect_action)
                                if snapshot.stop:
                                    break
                                continue
                            text = snapshot.body.decode('utf-8', errors='replace')
                            refs, truncated = self.discovery.extract(snapshot.url, snapshot.mime, text, snapshot.headers, self.policy.max_references_per_artifact)
                            if truncated:
                                reasons.append('reference budget exhausted')
                            if 'html' in snapshot.mime and expandable:
                                self.forms.harvest_tokens(url, text)
                            for target, kind, fetch in refs:
                                self.router.decide(scope, target, kind, fetch, a, url, depth, point_only, dependency, expandable, queued, queue, order, reasons, progress_refs, parent_page=parent_page, artifact_depth=artifact_depth)
                            # Declared forms: record, resolve CSRF, optionally submit.
                            if 'html' in snapshot.mime and expandable:
                                for form in self.discovery.forms(snapshot.url, snapshot.mime, text):
                                    self.forms.handle_form(scope, endpoint, a, form, url, depth, point_only, queued, queue, order, reasons)
                            note = snapshot.stop or (f'HTTP {snapshot.status}: path probe hit' if kind_meta == PROBE_KIND and 200 <= snapshot.status < 400 and not probe_soft404 else None)
                            if not note and redirect_note:
                                # A redirect hop is one navigation line, not a
                                # page report without references.
                                note = redirect_note
                            probe_miss = (kind_meta in (PROBE_KIND, ROBOT_KIND, SITEMAP_KIND) and not 200 <= snapshot.status < 300) or probe_soft404
                            if not probe_miss:
                                self._emit_page(a.url, depth, snapshot.status, [], progress_refs, note,
                                                expanded=expandable and not snapshot.redirect_action, page=console_page,
                                                max_depth=self.policy.max_depth,
                                                redirect_target=snapshot.redirect_target, redirect_action=snapshot.redirect_action)
                            if url == seed:
                                seed_artifact = a
                                if seed_norm is None and expandable and 'html' in snapshot.mime and 200 <= snapshot.status < 300:
                                    seed_norm = soft404_normalize(snapshot.body, snapshot.url)
                        if url == seed and snapshots and all(s.redirect_action for s in snapshots):
                            # Every hop of the seed chain ended in a redirect
                            # decision (already collected, blocked or looping) and
                            # no page of its own was received: robots and probing
                            # here would only repeat the other endpoint's work.
                            self.state.stats['redirect_only_endpoints'] += 1
                            return CollectionResult(reasons)
                        if (not dependency and kind_meta != COOKIE_RETRY_KIND and last_snapshot is not None
                                and last_snapshot.status in (401, 403) and last_snapshot.set_cookies > 0
                                and last_snapshot.url not in self.state.cookie_retried
                                and (self.policy.max_requests_per_asset < 0
                                     or self.budget.requests < self.policy.max_requests_per_asset)):
                            # A restricted response that also set cookies is a
                            # challenge round-trip: the same URL in the fresh cookie
                            # state can answer differently, exactly like a browser
                            # resending after a 301/307. One retry per URL per asset.
                            self.state.cookie_retried.add(last_snapshot.url)
                            self.store.reference(a, last_snapshot.url, COOKIE_RETRY_KIND, 'queued', depth)
                            heappush(queue, QueueEntry(0, depth, 0, next(order), True, last_snapshot.url, a.id, COOKIE_RETRY_KIND, referer))
                    except BudgetExhausted as exc:
                        reasons.append(str(exc))
                        break
                    except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError) as exc:
                        seen.add(url)
                        reasons.append(f'HTTP collection: {type(exc).__name__}')
                        self._emit_page(public_url(url), depth, None, [], [], f'HTTP collection: {type(exc).__name__}', max_depth=self.policy.max_depth)
                        self.events.error({'assetId': endpoint.asset.id, 'url': public_url(url), 'errorType': type(exc).__name__})

                # Navigation first: dictionary probing is a fallback that
                # starts only when the queue is exhausted and navigation
                # cannot reach the page depth the operator asked for.
                if (self.prober is None or self._probe_disabled
                        or self.state.stats['probe_requests'] >= self.probe_budget
                        or (self.policy.max_requests_per_asset >= 0
                            and self.budget.requests >= self.policy.max_requests_per_asset)
                        or self.budget.bytes >= self.policy.max_total_bytes_per_asset
                        or point_only or seed_artifact is None
                        or fallback_rounds >= PROBE_FALLBACK_MAX_ROUNDS
                        or navigation_pages >= PROBE_FALLBACK_MIN_PAGES
                        or (self.policy.max_depth >= 0
                            and (self.policy.max_depth == 0 or max_page_depth >= self.policy.max_depth))):
                    break
                fallback_rounds += 1
                before = len(queue)
                for candidate in self.prober.candidates(seed_artifact.url):
                    self.router.decide(scope, normalize_url(candidate), PROBE_KIND, True,
                                       seed_artifact, seed, max_page_depth, point_only, False, True,
                                       queued, queue, order, reasons, [], probe=True)
                self.state.stats['probe_fallback_rounds'] += 1
                if len(queue) == before:
                    # Every candidate is a duplicate: probing has nothing left.
                    break
        # Research termination reason: when the operator's requested page
        # depth was not reached and navigation plus dictionary discovery
        # have nothing left to try, record why the run ended shallower.
        probe_exhausted = (self._probe_disabled
                           or fallback_rounds >= PROBE_FALLBACK_MAX_ROUNDS
                           or self.state.stats['probe_requests'] >= self.probe_budget)
        if (not point_only and seed_artifact is not None
                and self.policy.max_depth >= 0
                and max_page_depth < self.policy.max_depth
                and probe_exhausted):
            reasons.append(f'page depth {self.policy.max_depth} not reached: navigation and path discovery exhausted (deepest reached: {max_page_depth})')
        return CollectionResult(list(dict.fromkeys(reasons)))

    # -------------------------------------------------------------- scheduling
    def _schedule_robots(self, scope, robot_url, artifact, snapshot, depth, queued, queue, order, reasons):
        text = snapshot.body.decode('utf-8', errors='replace')
        candidates, sitemaps = parse_robots(text, snapshot.url)
        self.state.stats['robots_paths'] += len(candidates)
        for candidate in candidates:
            try:
                target = normalize_url(candidate)
            except (ValueError, TypeError):
                continue
            next_depth = depth + 1
            if target in queued and queued[target] <= (next_depth, 0):
                continue
            if self.policy.max_depth >= 0 and next_depth > self.policy.max_depth:
                reasons.append('depth limit')
                self.store.reference(artifact, target, 'robots-path', 'depth-limit', next_depth)
                continue
            queued[target] = (next_depth, 0)
            heappush(queue, QueueEntry(1, next_depth, 0, next(order), True, target, artifact.id, ROBOT_KIND, None))
            self.store.reference(artifact, target, 'robots-path', 'queued', next_depth)
        for sitemap in sitemaps:
            try:
                target = normalize_url(sitemap)
            except (ValueError, TypeError):
                continue
            next_depth = depth + 1
            if target in queued and queued[target] <= (next_depth, 0):
                continue
            if self.policy.max_depth >= 0 and next_depth > self.policy.max_depth:
                self.store.reference(artifact, target, SITEMAP_KIND, 'depth-limit', next_depth)
                continue
            queued[target] = (next_depth, 0)
            heappush(queue, QueueEntry(0, next_depth, 0, next(order), True, target, artifact.id, SITEMAP_KIND, None))
            self.store.reference(artifact, target, SITEMAP_KIND, 'queued', next_depth)

    def _schedule_sitemap(self, scope, artifact, snapshot, depth, queued, queue, order, reasons):
        text = snapshot.body.decode('utf-8', errors='replace')
        locs = parse_sitemap(text)
        self.state.stats['sitemap_urls'] += len(locs)
        for loc in locs:
            try:
                target = normalize_url(loc)
            except (ValueError, TypeError):
                continue
            if not scope.allows(target):
                self.store.reference(artifact, target, SITEMAP_URL_KIND, 'outside-origin', depth + 1)
                continue
            next_depth = depth + 1
            if target in queued and queued[target] <= (next_depth, 0):
                continue
            if self.policy.max_depth >= 0 and next_depth > self.policy.max_depth:
                self.store.reference(artifact, target, SITEMAP_URL_KIND, 'depth-limit', next_depth)
                reasons.append('depth limit')
                continue
            queued[target] = (next_depth, 0)
            heappush(queue, QueueEntry(1, next_depth, 0, next(order), True, target, artifact.id, SITEMAP_URL_KIND, None))
            self.store.reference(artifact, target, SITEMAP_URL_KIND, 'queued', next_depth)

    def _console_page(self, snapshot, kind_meta, dependency, page_flag=False):
        """True when this fetch is a navigation step the console shows.

        The decision follows the enqueue-time intent (page flag), not the
        response Content-Type: a CSS or JS artifact that answers with an
        HTML catch-all body stays a collected artifact, never a page block.
        Pages are html and txt documents plus server-declared discovery
        files (robots, sitemaps) and cookie-retry/form navigations.
        Images, styles, scripts and other files are collected silently:
        their findings go to references.jsonl, and pages they lead to
        print their own blocks when navigated to.
        """
        if dependency or kind_meta == PROBE_KIND:
            return False
        if kind_meta in (ROBOT_KIND, SITEMAP_KIND, SITEMAP_URL_KIND, COOKIE_RETRY_KIND, FORM_KIND):
            return True
        if _CONSOLE_MEDIA_EXT.search(urlsplit(snapshot.url).path):
            # A static file URL is collected as an artifact even when it was
            # enqueued as a page candidate and answered with an HTML body
            # (SPA catch-all shell): the console shows URLs (pages) only.
            return False
        if snapshot.status is not None and not 200 <= snapshot.status < 400:
            # Error responses print only for page-like targets; a missing
            # image, style or script is not a navigation event (its 404 is
            # still recorded in references.jsonl and inventory).
            return page_flag
        if not page_flag:
            # Collected artifact (script, style, media, source map): silent.
            return False
        mime = snapshot.mime
        if 'html' in mime:
            return True
        # txt and xml documents (robots.txt, sitemap.xml, .txt pages);
        # everything else (json payloads, archives) stays silent.
        return mime.startswith('text/') or 'xml' in mime


    # ---------------------------------------------------------------- display
    def _emit_page(self, url, depth, status, artifacts, references, note=None, *,
                   expanded=True, page=True, max_depth=None,
                   redirect_target=None, redirect_action=None):
        """Hand one navigation step to the caller's typed event callback.

        The engine renders nothing itself: with ``on_page=None`` (the
        default) collection stays silent, and display errors can never
        affect collection results because the presenter contains them.
        """
        if self.on_page is None:
            return
        self.on_page(PageProcessed(url=url, depth=depth, status=status,
                                   artifacts=artifacts, references=references, note=note,
                                   expanded=expanded, page=page, max_depth=max_depth,
                                   redirect_target=redirect_target,
                                   redirect_action=redirect_action))
