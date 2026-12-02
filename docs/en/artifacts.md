# Artifacts

## 1. Purpose and input

Artifacts originate from HTTP, TLS, WebSocket, HAR and extracted source maps. Observation provenance is retained alongside file content.

## 2. Transport and navigation

Scope permits the exact origin and standard same-host HTTP→HTTPS upgrade. Explicitly linked static resources on child DNS hosts use separate sessions; external links do not authorize navigation. Manual URLs allow ordinary collection; imported URLs use point inspection. WebSocket collects the handshake and a bounded number of incoming messages. Declared forms follow form_submission; POST requires explicit policy selection. Dictionary probing is a navigation fallback; soft-404 limits false hits. HTTP 429 stops network collection.

## 3. Sources and classification

HTML, JavaScript, CSS, JSON, XML, manifests, source maps, extracted sources, TLS, WebSocket, network observations and other bodies are stored by category. Incomplete bodies are marked in inventory.

## 4. Normalization and deduplication

ArtifactStore uses content SHA-256 for blob deduplication while retaining separate observations and references. Public URLs and projected headers limit sensitive metadata exposure, but raw bodies and input files may contain secrets. Do not publish Results.

## 5. Observation, verification and publication

HAR accepts an exact HTTP(S) origin and files up to 50 MiB, ignores other origins, decodes text/base64 and applies budgets. `--path-catalog` compares captured paths without requests. Protocols, sources and completeness are journaled; raw data is not a substitute for Evidence.

## 6. Coverage and budgets

Shipped `config/collection.json` values (not library defaults):

| Key | Value |
|---|---|
| `pause_seconds` | `1.0` |
| `connect_timeout` | `10` |
| `read_timeout` | `30` |
| `max_requests_per_asset` | `-1` |
| `max_depth` | `5` |
| `max_artifact_depth` | `1` |
| `max_redirects` | `5` |
| `max_artifact_bytes` | `15728640` |
| `max_total_bytes_per_asset` | `262144000` |
| `max_references_per_artifact` | `5000` |
| `port_scan_top_ports` | `1000` |
| `port_scan_ports` | `""` |
| `command_timeout` | `300` |
| `websocket_messages` | `3` |
| `websocket_read_timeout` | `2` |
| `user_agent` | `"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"` |
| `offline_tools` | `true` |
| `ca_bundle` | `""` |
| `path_probe_enabled` | `true` |
| `path_probe_wordlist` | `""` |
| `path_probe_per_page` | `40` |
| `form_submission` | `"get"` |

`-1` disables the respective depth/request cap, not other budgets. Sizes are bytes; timeouts and pause are seconds. Policy is validated before execution.
