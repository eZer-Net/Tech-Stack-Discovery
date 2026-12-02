# Architecture

## 1. Overview and principles

Python modular monolith: orchestration is separated from services, infrastructure and UI. Collection stores artifacts, analysis reads them, and Reporting consumes AnalysisResult. Wiring constructs run-local services.

## 2. Source layout

```text
main.py / app.py / tech-stack-discovery # entry points
install.sh / Dockerfile        # runtime setup
config/                        # policies and catalogs
schemas/                       # JSON contracts
examples/                      # example input/output
src/techfingerprint/           # application package
  app/                         # bootstrap, CLI, wiring, workflows
  services/input/              # parse, normalize, validate
  services/scope/              # scope and endpoint routing
  services/collection/         # queue, budget, discovery, transport, forms, probes
  services/artifacts/          # storage, source maps, path catalog
  services/analysis/           # registry, analyzers, adapters, inference, aggregation
  services/reporting/          # export validation and writing
  infrastructure/              # configuration, filesystem, tools, runtime, events, workspace
  ui/                          # console, presenter, views, components
  shared/                      # models, events, URLs, errors
  pipeline/ and artifacts/     # compatibility entry modules
tests/                         # unit, integration, regression, contracts, architecture, fixtures
tools/                         # catalog imports, benchmarks, release manifest
.github/workflows/             # CI and installation audit
```

## 3. Application layer

`app/cli.py` parses arguments; `bootstrap.py` loads policy and checks readiness; `wiring.py` creates services; `workflows/scan.py` coordinates live runs, `har_import.py` ingests offline captures.

## 4. Service layer

Input, Scope, Collection, Artifacts, Analysis and Reporting own separate responsibilities. CollectionPolicy and Budget constrain collection; ServiceRouter maps assets to endpoints; AnalysisResult is the reporting boundary.

## 5. Technology and artifact subsystems

AnalyzerRegistry registers supports/analyze handlers, optional linked handlers and preparation hooks. ArtifactStore stores content and provenance. See [technology detection](technology-detection.md) and [artifacts](artifacts.md).

## 6. Infrastructure layer

Path resolution supports source and installed layouts; ToolManager resolves and installs tools; CommandRunner records processes; workspace creates run directories; filesystem and event writers serialize data.

## 7. UI and shared components

Typed events and presenters connect workflow results to console views. Shared models include AssetReport and ServiceEndpoint; shared URL functions normalize origins and public URLs.

## 8. Dependencies and data flow

```mermaid
flowchart TD
 CLI --> Wiring
 Wiring --> Collection
 Collection --> ArtifactStore
 ArtifactStore --> Analysis
 Analysis --> EvidenceStore
 EvidenceStore --> Aggregation
 Aggregation --> Reporting
 Wiring --> Infrastructure
 CLI --> UI
 Reporting --> UI
```

## 9. Errors and extensibility

Validation failures prevent invalid exports; partial observations remain in logs. Extend analyzer and adapter registration contracts rather than coupling collection to detection. Preserve schemas, provenance and scope boundaries.

## 10. Testing

Run `PYTHONPATH=src python -m unittest discover -v` in an environment with project dependencies. CI defines Ubuntu/macOS and Python 3.10/3.12/3.13; contract and golden tests verify export and observable behavior. Local integration tests can require loopback sockets. See [benchmark](fingerprinting-benchmark.md).
