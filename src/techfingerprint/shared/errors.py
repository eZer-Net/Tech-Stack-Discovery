class PipelineError(Exception):
    """Base exception for predictable user-facing errors."""


class InputValidationError(PipelineError):
    """Raised when an input report contains validation errors."""


class ToolInstallationError(PipelineError):
    """Raised when a local tool installation fails."""
