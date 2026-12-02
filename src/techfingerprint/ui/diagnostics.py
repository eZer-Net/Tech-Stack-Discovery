"""Safe diagnostics for contained UI failures.

Presenters swallow rendering errors so a display problem can never change
pipeline results — but the failure must stay observable. ``note_display_error``
appends one JSONL row per failure to the configured sink (``logs/`` journal
of the run). Without ``configure_sink`` the default is silent; writing the
diagnostic is itself guarded, so a failing sink can neither raise out of the
presenter nor recurse. Rows carry only the render context and the exception
type/message (truncated) — no artifact bodies, no headers, no cookies.
Logging category: Technical Logs (``ui-display-errors.jsonl``); Operational
Events and Domain Records are owned by the event writer and the stores.
"""
import json
from pathlib import Path

_sink_path: Path | None = None

_ROW_LIMIT = 200


def configure_sink(path) -> None:
    """Attach the diagnostics sink to a run's logs directory (or reset)."""
    global _sink_path
    _sink_path = Path(path) if path is not None else None


def note_display_error(context: str, exc: BaseException) -> None:
    """Record one display failure; best-effort, recursion-safe, silent default."""
    path = _sink_path
    if path is None:
        return
    row = {'event': 'ui-display-error', 'context': context,
           'error': f'{type(exc).__name__}: {exc}'[:_ROW_LIMIT]}
    try:
        with path.open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(row, ensure_ascii=False) + '\n')
    except Exception:
        pass  # the diagnostic channel itself must never raise or recurse
