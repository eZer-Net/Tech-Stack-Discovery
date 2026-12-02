"""Analyzer submodules grouped by evidence domain.

Signature tables are data: adding a technology means adding a pattern in the
matching module, never a change to the analyzer engine. The package
``__init__`` re-exports the full public surface for compatibility.
"""
from techfingerprint.services.analysis.analyzers.base import BaseAnalyzer, category
from techfingerprint.services.analysis.analyzers.headers import HeaderAnalyzer
from techfingerprint.services.analysis.analyzers.static import (
    CLIENT_EVIDENCE_NAMES,
    CMS,
    IMPLICATIONS,
    LIBRARIES,
    MARKERS,
    CMSAnalyzer,
    StaticAnalyzer,
)
from techfingerprint.services.analysis.analyzers.package import PackageAnalyzer
from techfingerprint.services.analysis.analyzers.signatures import COOKIE_TECH, CookieSignatureAnalyzer
from techfingerprint.services.analysis.registry import AnalyzerRegistry

__all__ = [
    'BaseAnalyzer', 'category', 'HeaderAnalyzer', 'StaticAnalyzer', 'CMSAnalyzer',
    'PackageAnalyzer', 'CookieSignatureAnalyzer', 'AnalyzerRegistry',
    'LIBRARIES', 'MARKERS', 'CMS', 'IMPLICATIONS', 'CLIENT_EVIDENCE_NAMES', 'COOKIE_TECH',
]
