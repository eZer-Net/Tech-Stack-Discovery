"""Check runtime requirements before reading user input or creating a workspace."""
from importlib import import_module
import sys

MODULES = ("httpx", "httpcore", "h2", "brotli", "zstandard", "websockets")


def runtime_issues():
    issues = []
    if sys.version_info < (3, 10):
        issues.append("Python 3.10+ required")
    for name in MODULES:
        try:
            import_module(name)
        except (ImportError, OSError) as exc:
            issues.append(f"{name}: {exc}")
    return issues
