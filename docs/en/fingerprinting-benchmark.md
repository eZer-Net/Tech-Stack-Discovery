# Fingerprinting benchmark

## 1. Purpose

Evaluate labeled expected detections, excluded detections, versions, provenance and category checks separately from network collection.

## 2. Test corpora

`tests/fixtures/fingerprint_benchmark.json` and `named_fingerprint_benchmark.json` provide labeled replay cases. `public_artifact_benchmark.json` describes public files and saved inventories; those external files and private scan results are not bundled in the source release.

## 3. Execution

From the repository root with dependencies installed:

```bash
PYTHONPATH=src:. python tools/fingerprint_benchmark.py --help
PYTHONPATH=src:. python tools/benchmark_saved_fingerprints.py --help
PYTHONPATH=src:. python tools/benchmark_detection.py
PYTHONPATH=src python -m unittest tests.regression.test_fingerprint_benchmark
```

For saved-inventory replay, supply the relevant local `--scan-root`, `--artifact-root` and optionally `--manifest`. A missing corpus is not a successful detection check.

## 4. Metrics and interpretation

Judged precision and recall refer only to labeled cases; unjudged detections remain separate. Version and source-note matches are checked independently. The microbenchmark reports registry initialization and median/max analysis time on its synthetic corpus; it is not end-to-end network timing.

## 5. Limitations

Results depend on corpus and environment. Do not treat synthetic benchmark results as universal real-world accuracy. Native installation, Docker and live target behavior require separate validation.
