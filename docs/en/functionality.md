# Functionality

## 1. Purpose and input

Discover technologies, versions and HTTP security observations for explicitly authorized assets. Input is a Recon-compatible JSON report (`assets`, relations and port bindings; see [schema](../../schemas/asset-report.schema.json)), repeatable manual assets (`domain:`, `subdomain:`, `url:`, `ip:`), or an offline HAR with an exact HTTP(S) origin. Manual IPs may include an explicit port. Imported IPs use known open port observations; imported URLs use point inspection rather than general page navigation.

## 2. Capabilities and tools

| Component | Responsibility |
|---|---|
| CollectionEngine | Scoped HTTP, TLS and WebSocket collection, references, forms and path discovery |
| Nmap | TCP service discovery on manually entered IPs |
| ArtifactStore | Content-addressed storage and observation provenance |
| TechnologyEngine | Built-in and declarative technology analysis |
| Retire.js | Local JavaScript library identification |
| Syft | Local package inventory |
| EvidenceAggregator | Canonical names, confidence, versions and bindings |
| ReportEngine | Dashboard JSON validation and serialization |

## 3. Pipeline

```mermaid
flowchart TD
 A[Validate input] --> B[Collect artifacts]
 B --> C[Analyze technologies]
 C --> D[Aggregate evidence]
 D --> E[Export report]
 H[Offline HAR] --> C
```

### 3.1. Object validation
| Property | Description |
|---|---|
| Purpose | Accept explicit assets and construct a run |
| Input | Manual values or Recon JSON |
| Processing | Parse, validate, normalize and initialize workspace |
| Tools | Input service, bootstrap |
| Rules | Explicit assets and known ports; reject invalid configuration |
| Output | Normalized AssetReport |
| Artifacts | input.json, normalized-assets.json, run.json |
| Dependencies | Configuration and live tool readiness |
| Failure handling | Invalid or empty input stops startup with code 2 |

### 3.2. Artifact collection
| Property | Description |
|---|---|
| Purpose | Obtain observations without conflating origins |
| Input | AssetReport, CollectionPolicy |
| Processing | Route endpoints, collect responses and references under budgets |
| Tools | CollectionEngine, Nmap for manual IPs, HTTP/WS transports |
| Rules | Scope policy, two depth limits, deduplication, imported URL point mode |
| Output | Artifact inventory and service observations |
| Artifacts | logs/artifacts/ |
| Dependencies | Validated assets, transport and workspace |
| Failure handling | Record reasons for partial coverage; HTTP 429 can stop subsequent assets |

### 3.3. Technology analysis
| Property | Description |
|---|---|
| Purpose | Derive evidence from saved observations |
| Input | Artifacts, forms, service observations |
| Processing | Generic, linked, specialized and local tool analysis; inference |
| Tools | AnalyzerRegistry, Retire.js, Syft |
| Rules | Distinguish primary and dependency evidence; HAR disables external tools |
| Output | Evidence records |
| Artifacts | evidence/evidence.jsonl, analyzer-events.jsonl, tool outputs |
| Dependencies | Artifact store and catalogs |
| Failure handling | Record analyzer issues; continue where possible |

### 3.4. Aggregation
| Property | Description |
|---|---|
| Purpose | Produce unique Dashboard-oriented records |
| Input | Evidence and artifact provenance |
| Processing | Canonicalize names, group, resolve confidence and version |
| Tools | EvidenceAggregator, SourceNotesCatalog |
| Rules | IP port/protocol bindings retained; conflicting versions omitted |
| Output | AnalysisResult |
| Artifacts | Original evidence remains available |
| Dependencies | Analysis and inventory |
| Failure handling | Unresolved version does not discard the technology |

### 3.5. Report generation
| Property | Description |
|---|---|
| Purpose | Export validated technology records |
| Input | AnalysisResult |
| Processing | Validate, serialize, display category summaries |
| Tools | ReportEngine |
| Rules | Dashboard limit of 1000 records per import |
| Output | technologies.json |
| Artifacts | run.json, pipeline events |
| Dependencies | Aggregation |
| Failure handling | Invalid export saved as unexported-technologies.json; exit 2 |

## 4. Data lifecycle

Asset → endpoint → response/reference → immutable artifact → evidence → aggregated technology → validated report. An observed reference is not proof of a successful request or technology. HAR enters at the artifact stage and uses the same evidence and report model.

## 5. Non-goals and limitations

The project is not a vulnerability scanner or a full browser runtime. Static observations do not prove execution, missing headers do not establish vulnerabilities, and absence of detection does not prove absence of a technology. Scope, inaccessible resources, request limits and incomplete bodies constrain coverage.

## 6. Dashboard integration

Import `technologies.json`, not raw logs. Preserve asset identifiers by value/type and IP port/protocol bindings. See [Output](output.md).
