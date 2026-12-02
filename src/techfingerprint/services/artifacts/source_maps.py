"""Recover embedded sourcesContent without resolving or executing source paths."""
import json
from pathlib import PurePosixPath

class SourceMapExtractor:

    def extract(self, artifact, store, policy, remaining):
        if not artifact.complete or artifact.path.parent.name != 'source-maps' or (not 200 <= artifact.status < 300):
            return (0, False)
        try:
            doc = json.loads(artifact.text())
        except (ValueError, RecursionError):
            return (0, False)
        if not isinstance(doc, dict):
            return (0, False)
        sources, contents = (doc.get('sources'), doc.get('sourcesContent'))
        if not isinstance(sources, list) or not isinstance(contents, list):
            return (0, False)
        count = 0
        used = 0
        truncated = len(contents) > policy.max_references_per_artifact
        for name, body in zip(sources[:policy.max_references_per_artifact], contents[:policy.max_references_per_artifact]):
            if not isinstance(name, str) or not isinstance(body, str):
                continue
            data = body.encode('utf-8', errors='replace')
            if len(data) > policy.max_artifact_bytes or used + len(data) > remaining:
                truncated = True
                continue
            ext = PurePosixPath(name).suffix.lower().lstrip('.')
            if ext not in {'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'css', 'json', 'html', 'vue', 'txt'}:
                ext = 'txt'
            store.save(artifact.endpoint, artifact.url, artifact.status, {}, f'application/vnd.techstack.source+{ext}', data, artifact.depth, artifact.id, source='source-map-embedded', original_name=name[:1024], role=artifact.role)
            used += len(data)
            count += 1
        return (used, truncated)
