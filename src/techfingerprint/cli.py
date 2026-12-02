"""Compatibility entry point; the canonical home is ``techfingerprint.app.cli``."""
from techfingerprint.app.cli import build_parser, main, parse_depth

__all__ = ['build_parser', 'main', 'parse_depth']
