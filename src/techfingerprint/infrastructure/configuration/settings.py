"""Validated configuration of the single collection pipeline."""
from dataclasses import dataclass, fields
import json
import math
from pathlib import Path
import re

@dataclass(frozen=True)
class CollectionPolicy:
    pause_seconds: float = 1.0
    connect_timeout: int = 10
    read_timeout: int = 30
    max_requests_per_asset: int = -1  # HTTP/WS exchanges per asset; -1 = unlimited (loop guards bound the crawl)
    max_depth: int = 5  # page transitions only; -1 disables page-depth limit
    # How many levels of artifact chains to follow from a page: 1 collects
    # the page's own scripts/styles/media (directly at the URL), 2 also
    # fetches their imports, and so on. 0 collects pages only; -1 follows
    # chains until no new artifacts appear (URL dedup bounds the walk).
    max_artifact_depth: int = 1
    max_redirects: int = 5
    max_artifact_bytes: int = 15 * 1024 * 1024
    max_total_bytes_per_asset: int = 250 * 1024 * 1024
    max_references_per_artifact: int = 5000
    port_scan_top_ports: int = 1000
    port_scan_ports: str = ''
    command_timeout: int = 300
    websocket_messages: int = 3
    websocket_read_timeout: int = 2
    user_agent: str = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36'
    offline_tools: bool = True
    ca_bundle: str = ''
    # Built-in path discovery: robots.txt / sitemap.xml parsing and
    # dictionary probing of common directories. Disabled by default in the
    # dataclass so library consumers opt in; the shipped config enables it.
    path_probe_enabled: bool = False
    # Optional replacement wordlist, one root-relative path per line.
    path_probe_wordlist: str = ''
    # Maximum probe candidates generated per expanded page.
    path_probe_per_page: int = 40
    # Form submissions: 'off', 'get' (safe navigation-like) or 'post'.
    form_submission: str = 'off'

    def __post_init__(self):
        for f in fields(self):
            v = getattr(self, f.name)
            default = f.default
            if isinstance(default, bool):
                if type(v) is not bool:
                    raise ValueError(f'{f.name}: expected boolean')
            elif isinstance(default, str):
                if not isinstance(v, str):
                    raise ValueError(f'{f.name}: expected string')
            elif isinstance(default, int):
                minimum = -1 if f.name in ('max_depth', 'max_artifact_depth', 'max_requests_per_asset') else 0 if f.name in {'max_redirects', 'websocket_messages'} else 1
                # 0 would contradict -1 (unlimited): zero requests is not a
                # meaningful budget, only the explicit -1 disables the cap.
                if type(v) is not int or v < minimum or (f.name == 'max_requests_per_asset' and v == 0):
                    raise ValueError(f'{f.name}: invalid integer')
            elif type(v) not in (int, float) or not math.isfinite(v) or v < 0:
                raise ValueError(f'{f.name}: invalid number')
        if self.port_scan_top_ports > 65535:
            raise ValueError('port_scan_top_ports exceeds 65535')
        if self.port_scan_ports:
            if not re.fullmatch('[0-9,-]+', self.port_scan_ports):
                raise ValueError('Invalid port list')
            for part in self.port_scan_ports.split(','):
                a = part.split('-')
                if len(a) > 2 or not all((x.isdigit() and 1 <= int(x) <= 65535 for x in a)) or int(a[0]) > int(a[-1]):
                    raise ValueError('Invalid port range')
        if self.ca_bundle and (not Path(self.ca_bundle).expanduser().is_file()):
            raise ValueError('ca_bundle must point to a readable PEM file')
        if self.form_submission not in ('off', 'get', 'post'):
            raise ValueError("form_submission must be 'off', 'get' or 'post'")
        if self.path_probe_per_page < 0:
            raise ValueError('path_probe_per_page must be non-negative')
        if self.path_probe_wordlist and (not Path(self.path_probe_wordlist).expanduser().is_file()):
            raise ValueError('path_probe_wordlist must point to a readable file')
        if not self.user_agent or any((c in self.user_agent for c in '\r\n')):
            raise ValueError('Invalid user_agent')

    @classmethod
    def load(cls, path: Path):
        data = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(data, dict):
            raise ValueError('Configuration must be a JSON object')
        # Migrate old default configs; never honor external-origin exceptions.
        if data.pop("resource_origins", ""):
            raise ValueError("resource_origins was removed; linked child-host dependencies are automatic; no origin overrides")
        try:
            return cls(**data)
        except TypeError as exc:
            raise ValueError(str(exc)) from exc
