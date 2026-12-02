# Output

## 1. Overview and layout

Each run creates `Results/scan-<timestamp>_<asset>/` (a suffix resolves collisions). The main import file is separate from diagnostics.

```text
Results/scan-.../
├── technologies.json
└── logs/
    ├── input.json
    ├── normalized-assets.json
    ├── run.json
    ├── tools.json
    ├── pipeline-events.jsonl
    ├── commands.jsonl
    ├── errors.jsonl
    ├── analyzer-events.jsonl
    ├── scope.jsonl
    ├── evidence/evidence.jsonl
    ├── scanners/
    ├── detections/
    ├── assets/
    └── artifacts/
        ├── inventory.jsonl
        ├── references.jsonl
        ├── forms.jsonl
        ├── http/exchanges.jsonl
        ├── network/services.jsonl
        ├── captured-requests.jsonl
        ├── path-catalog-matches.json
        └── <content categories>/
```

Some files are created only when the corresponding event or mode occurs.

## 2. File inventory

| File | Purpose |
|---|---|
| `technologies.json` | Dashboard import |
| `logs/input.json, normalized-assets.json` | Original input and normalized assets |
| `logs/run.json` | Run settings, coverage, counts and issues |
| `logs/tools.json` | Tool readiness inventory |
| `logs/pipeline-events.jsonl, scope.jsonl` | Workflow and scope events |
| `logs/commands.jsonl, errors.jsonl, analyzer-events.jsonl` | Process and analyzer diagnostics |
| `logs/evidence/evidence.jsonl` | Individual observations supporting technology records |
| `logs/artifacts/inventory.jsonl, references.jsonl` | Artifact metadata and reference decisions |
| `logs/artifacts/http/exchanges.jsonl, network/services.jsonl` | HTTP exchanges and network service observations |
| `logs/scanners/` | External analyzer outputs |

## 3. Main import contract

Schema: [technology-report.schema.json](../../schemas/technology-report.schema.json). Root object contains `technologies` (up to 1000 entries). `name` is required (1–160 characters); `version` optional (up to 80); `source` up to 1000; `confidence` is certain/likely/unsure; `position` is a non-negative integer; `bindToAsset` contains type/value; IP records may include `bindToPort` with port/protocol. Illustrative example:

```json
{
  "technologies": [
    {
      "name": "React",
      "confidence": "likely",
      "source": "Where detected: https://example.com/app.js\nDetected by: Static Analyzer\nDetection method: JavaScript signature",
      "bindToAsset": {
        "type": "domain",
        "value": "example.com"
      },
      "position": 0
    }
  ]
}
```

## 4. Diagnostic report

`logs/run.json` records coverage, asset outcomes, reasons, analyzer issues and counts. Evidence journals preserve individual observations; invalid exports are written to `logs/unexported-technologies.json` instead of the final report.

## 5. Offline path report

In HAR mode, `--path-catalog` optionally creates `logs/artifacts/path-catalog-matches.json`. It compares observed paths with a local catalog without network requests; it is not the Dashboard import.

## 6. Journals, metadata and retention

Content-addressed blobs and JSONL retain provenance; original input and raw bodies may contain credentials or personal data. Store results privately and review before sharing. Workspace root is created with mode 0700 on supported systems.

## 7. Partial results and counters

A completed run may have partial coverage. Counts of requests, references, artifacts, evidence and unique technologies are distinct. The initially empty report is not proof of completed aggregation. Inspect run.json and logs after interruptions.
