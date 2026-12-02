# Technology detection

## 1. Purpose and input

The TechnologyEngine analyzes saved primary artifacts, eligible linked dependencies, service observations and declared form fields. It does not navigate the target itself. HAR uses the same built-in analyzers without external processes.

## 2. Analysis and registration

| Analyzer | Evidence |
|---|---|
| HeaderAnalyzer | HTTP headers, transport and banner signatures |
| StaticAnalyzer | Static JS/CSS/HTML and CMS hints |
| PackageAnalyzer | Package manifests and metadata |
| CookieSignatureAnalyzer | Cookie names and CSRF field names |
| StructuredArtifactAnalyzer | JSON/XML structures, manifests and source maps |
| WebSocketProtocolAnalyzer | Observed subprotocol and protocol evidence |
| MarkupAnalyzer | HTML structure and integration markers |
| CatalogAnalyzer | Declarative fingerprints and exact content digests |
| CMSAnalyzer | Specialized rules for detected CMS families |
| Retire.js / Syft | Local staged files and package metadata in live runs |

## 3. Fingerprint sources and classification

| Catalog | Purpose |
|---|---|
| `config/fingerprints.json` | Native declarative product rules |
| `config/fingerprints_recog.json` | Imported Recog product rules |
| `config/fingerprints_recog_components.json` | Recog component rules |
| `config/fingerprint_packages.json` | Exact package file digests |
| `config/source_notes.json` | Source note labels and interpretation |

Catalog import utilities are in `tools/`; see [third-party notices](../../THIRD_PARTY_NOTICES.md) for provenance and license conditions. Exact SHA-256 matching requires unchanged file content. Bundling or modification can invalidate a digest. An additional local catalog may be specified via `TECH_STACK_DISCOVERY_EXTRA_FINGERPRINTS` (one file).

## 4. Normalization and deduplication

Names are canonicalized using built-in and catalog aliases. Evidence is associated with its asset and service. Aggregation groups non-IP records by asset and name, IP records additionally by port and protocol. It selects the strongest confidence and omits the version when observations conflict or do not establish it.

## 5. Observation, verification, publication

`certain`, `likely`, and `unsure` represent evidence strength, not calibrated probabilities. Inference is scoped to an asset/service; a client library or declared dependency is not automatic proof of a server runtime. Linked dependencies are analyzed for client-side evidence only. Source notes retain the three labels `Where detected`, `Detected by`, `Detection method`. Web security observations describe visible response properties, not vulnerability findings.

## 6. Coverage and limits

No full browser JavaScript execution is performed. Incomplete responses and unavailable resources reduce coverage. Exact digest checks and static rules cannot identify every modified library. HAR may omit bodies or sanitize headers/cookies; absence is not evidence of absence. See [artifacts](artifacts.md) for collection limits and [benchmark](fingerprinting-benchmark.md) for evaluation.
