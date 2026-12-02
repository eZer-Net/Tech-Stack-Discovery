"""Scope service: endpoint selection and per-endpoint scope admission.

Public API:
- ``ServiceRouter().endpoints(asset, ports, bindings) -> list[ServiceEndpoint]``
  — decide which HTTP(S) endpoints belong to an asset (known ports,
  port bindings, 80/443 defaults for domains).
- ``ScopeManager(endpoint)`` — per-endpoint admission decisions for
  discovered references (navigation host, child-host dependencies,
  observation-only links). Lives on ``ServiceEndpoint`` from
  ``techfingerprint.shared.models``.

Inputs are asset records plus port/bind observations; outputs are
endpoints and boolean admission decisions. No network access.
"""
from techfingerprint.services.scope.policy import ScopeManager
from techfingerprint.services.scope.router import ServiceRouter

__all__ = ['ScopeManager', 'ServiceRouter']
