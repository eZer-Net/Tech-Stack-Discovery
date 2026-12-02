# CLI

## 1. Launch and modes

Without input arguments, an interactive terminal prompts for assets. Non-interactive execution requires one of `--input`, `--asset`, `--har`; these are mutually exclusive. Examples use reserved demonstration names; only inspect authorized assets.

```bash
./tech-stack-discovery
./tech-stack-discovery --input examples/recon-import.sample.json --prepare-only --non-interactive
./tech-stack-discovery --asset domain:example.com --non-interactive
./tech-stack-discovery --har capture.har --har-origin https://example.com
```

## 2. Arguments and defaults

| Argument | Purpose | Default |
|---|---|---|
| `--input PATH` | Recon-compatible JSON | `—` |
| `--asset VALUE` | Repeatable manual asset | `—` |
| `--har PATH` | Offline HAR file | `—` |
| `--har-origin ORIGIN` | Exact origin, required with HAR | `—` |
| `--path-catalog PATH` | Offline comparison with captured paths | `—` |
| `--config PATH` | Collection policy JSON | `config/collection.json` |
| `--depth N` | Page navigation depth | `5` |
| `--artifact-depth N` | Artifact chain depth | `1` |
| `--results-dir PATH` | Output base directory | `Results/` |
| `--check-tools` | Check readiness and exit | `false` |
| `--install-missing` | Install missing tools and exit | `false` |
| `--require-all-tools` | Require all tools in readiness mode | `false` |
| `--prepare-only` | Initialize workspace without collection | `false` |
| `--non-interactive, --defaults` | Skip prompts | `false` |
| `--show-tools` | Accepted by parser; no independent action in main | `false` |
| `--version` | Print application version | `—` |
| `--help` | Print help | `—` |

Depths accept a non-negative integer or `unlimited` (`-1` in JSON). Explicit depth flags override the policy. `--skip-tool-check` is a hidden parser option, not the normal startup mode.

## 3. Interactive configuration

Select JSON or manual assets, then Page Navigation Depth and Artifact Depth when not explicitly supplied. Enter retains policy defaults. Page depth 0 restricts navigation to the initial page; artifact depth 0 means pages only, 1 direct dependencies. Unlimited retains other budgets.

## 4. Environment

| Variable | Purpose |
|---|---|
| `TECH_STACK_DISCOVERY_PYTHON` | Launcher interpreter override |
| `TECH_STACK_DISCOVERY_HOME` | Project root override |
| `TECH_STACK_DISCOVERY_RESULTS_DIR` | Default results root |
| `TECH_STACK_DISCOVERY_EXTRA_FINGERPRINTS` | Additional local fingerprint catalog file |
| `NO_COLOR / FORCE_COLOR / TERM / COLORTERM` | Console color behavior |

## 5. Console and automation

The console displays validation, collection, analysis, aggregation and reporting. Evidence counts differ from technology counts; automation should read JSON/JSONL. Use `--non-interactive` to suppress prompts.

## 6. Completion and interruption

Exit 0 means successful completion of the selected workflow, not exhaustive coverage. Exit 2 indicates argument, readiness or export failure. Interruption may prevent final aggregation; inspect `logs/run.json` and saved journals.
