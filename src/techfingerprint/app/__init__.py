"""Application layer: user-facing workflows, CLI and central wiring.

``app`` composes the services into user-visible workflows. It is the only
area that may know both the services and the UI: workflows wire service
callbacks to the presenter, the CLI drives input and readiness. Services
never import from here.
"""
