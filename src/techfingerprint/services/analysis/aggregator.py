"""Evidence aggregation: merge observations into the Dashboard shape.

``EvidenceAggregator.aggregate`` stays the merge engine; ``prepare_results``
is the service-level entry that assembles the prepared ``AnalysisResult``
handed to Reporting (technologies, versions, confidence, categories).
"""
from collections import defaultdict
from dataclasses import dataclass, field

import json
import re

from techfingerprint.services.analysis.source_notes import (
    ArtifactProvenance, SourceNotesCatalog, compose_source, describe_finding,
)


_ALIASES = {'nginx': 'nginx', 'apache http server': 'Apache HTTP Server', 'apache': 'Apache HTTP Server', 'nodejs': 'Node.js', 'node.js': 'Node.js', 'postgres': 'PostgreSQL', 'postgresql db': 'PostgreSQL', 'postgresql': 'PostgreSQL', 'mysql': 'MySQL', 'react': 'React', 'react.js': 'React',
            'amazons3': 'Amazon S3', 'amazon s3': 'Amazon S3', 'express.js': 'Express', 'vue': 'Vue.js', 'vue.js': 'Vue.js', 'next.js': 'Next.js', 'nextjs': 'Next.js', 'nuxt': 'Nuxt', 'nuxt.js': 'Nuxt', 'wordpress': 'WordPress', 'drupal': 'Drupal', 'joomla': 'Joomla', 'jquery': 'jQuery', 'jquery ui': 'jQuery UI', 'bootstrap': 'Bootstrap', 'angularjs': 'AngularJS', 'lodash': 'Lodash', 'webpack': 'webpack', 'vite': 'Vite', 'sentry': 'Sentry', 'yandex.metrika': 'Yandex.Metrika', 'yandex metrika': 'Yandex.Metrika', 'vk pixel': 'VK Pixel', 'google hosted libraries': 'Google Hosted Libraries', 'jsdelivr': 'jsDelivr', 'wagtail': 'Wagtail', 'core-js': 'core-js', 'swiper': 'Swiper', 'open graph': 'Open Graph', 'babel': 'Babel', 'spin.js': 'Spin.js'}

_ALIASES['tailwindcss'] = 'Tailwind CSS'


def canonical_name(value: str) -> str:
    cleaned = re.sub('\\s+', ' ', value).strip()
    return _ALIASES.get(cleaned.casefold(), cleaned)


class EvidenceAggregator:
    """Preserve IP port bindings; conflicting versions remain unknown."""

    def aggregate(self, evidence, artifact_urls=None, *, inventory=None, references=None):
        groups = defaultdict(list)
        for e in evidence:
            # Dashboard exposes port bindings only for IP assets. Keep all
            # original service observations in the evidence journal.
            port, protocol = (e.port, e.protocol) if e.asset_type == 'ip' else (None, None)
            key = (e.asset_type, e.asset_value, port, protocol, canonical_name(e.name).casefold())
            groups[key].append(e)
        catalog = SourceNotesCatalog()
        provenance = ArtifactProvenance(artifact_urls, inventory, references)
        scores = {'unsure': 0, 'likely': 1, 'certain': 2}
        result = []
        summary = defaultdict(lambda: defaultdict(list))
        positions = defaultdict(int)
        for key, items in sorted(groups.items(), key=lambda kv: tuple((str(x) for x in kv[0]))):
            best = max(items, key=lambda e: (scores[e.confidence], bool(e.version)))
            versions = {e.version for e in items if e.version}
            version = next(iter(versions)) if len(versions) == 1 else None
            export_version = version if version is not None and len(version) <= 80 else None
            binding = (best.asset_type, best.asset_value)
            row = {'name': canonical_name(best.name), 'confidence': best.confidence, 'source': compose_source(items, catalog, provenance, scores, version), 'bindToAsset': {'type': binding[0], 'value': binding[1]}, 'position': positions[binding]}
            # `version` is optional in the Dashboard import contract: an
            # unknown or conflicting version is conveyed by omitting the key,
            # not by a placeholder string.
            if export_version:
                row['version'] = export_version
            positions[binding] += 1
            if best.asset_type == 'ip' and best.port is not None:
                row['bindToPort'] = {'port': best.port, 'protocol': best.protocol}
            result.append(row)
            label = row['name'] + (f' {export_version}' if export_version else '')
            group = f'{best.port}/{best.protocol} · {best.category}' if best.port is not None else best.category
            summary[best.asset_value][group].append(label)
        return (result, summary)


@dataclass(frozen=True)
class AnalysisResult:
    """Prepared analysis output handed to Reporting.

    ``technologies`` are the Dashboard-shaped records (name, versions,
    confidence, sources/notes); ``categories`` maps each asset value to
    its per-asset technology category summary.
    """
    technologies: list = field(default_factory=list)
    categories: dict = field(default_factory=dict)


def prepare_results(evidence, store=None) -> AnalysisResult:
    """Assemble the prepared analysis results from evidence and artifacts.

    ``evidence`` is an ``EvidenceStore``; ``store`` an optional
    ``ArtifactStore`` supplying artifact URL resolution, the inventory
    journal and reference decisions used for provenance and dedup.
    """
    artifact_urls = {a.id: a.url for a in store.items} if store is not None else {}
    inventory = []
    if store is not None:
        journal = store.root / 'inventory.jsonl'
        if journal.is_file():
            with journal.open(encoding='utf-8') as stream:
                inventory = [json.loads(line) for line in stream if line.strip()]
    result, summary = EvidenceAggregator().aggregate(
        evidence.items, artifact_urls, inventory=inventory,
        references=store.references if store is not None else None,
    )
    return AnalysisResult(technologies=result, categories=summary)
