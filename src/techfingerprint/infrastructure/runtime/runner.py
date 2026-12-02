"""Paced subprocess execution with a ``commands.jsonl`` journal.

Logging category: Technical Logs. The runner owns ``commands.jsonl`` — one
row per external command (argv, exit code, timing). Operational Events and
Domain Records belong to the event writer and the stores.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from techfingerprint.infrastructure.filesystem.jsonl import append_jsonl


@dataclass(slots=True)
class CommandResult:
    command: list[str]
    returncode: int
    duration: float
    timed_out: bool
    stdout_path: Path
    stderr_path: Path


class CommandRunner:
    def __init__(self, execution_log: Path | None = None, *, operation_pause: float = 0,
                 operations_per_minute: int = 0, on_wait: Callable[[float, str], None] | None = None,
                 on_command: Callable[[str, str], None] | None = None) -> None:
        self.execution_log = execution_log
        self.operation_pause = operation_pause
        self.operations_per_minute = operations_per_minute
        self.on_wait = on_wait
        self.on_command = on_command
        self._last_finished: float | None = None
        self._starts: deque[float] = deque()
        self.operations_started = 0
        self.wait_seconds = 0.0
        self.command_failures: list[str] = []
        self.stage_context: dict = {}
        self._command_log: Path | None = None

    def wait_before_operation(self) -> None:
        """Shared rolling-window gate for sequential managed operations only."""
        if self._last_finished is None and not self.operations_per_minute:
            self.operations_started += 1
            return
        now = time.monotonic()
        gap = max(0.0, self.operation_pause - (now - self._last_finished)) if self._last_finished is not None else 0.0
        while self._starts and now - self._starts[0] >= 60:
            self._starts.popleft()
        cap = self.operations_per_minute
        window = max(0.0, 60 - (now - self._starts[0])) if cap and len(self._starts) >= cap else 0.0
        delay = max(gap, window)
        if delay > 0:
            reason = "rolling-minute cap" if window >= gap and window else "operation pause"
            if self.on_wait:
                self.on_wait(delay, reason)
            self._log({"event": "operation-wait", "timestamp": datetime.now(timezone.utc).isoformat(), "seconds": delay, "reason": reason})
            time.sleep(delay)
            self.wait_seconds += delay
        # Sequential execution: the next operation cannot begin before this wait ends.
        if cap:
            start = time.monotonic() if delay else now
            while self._starts and start - self._starts[0] >= 60:
                self._starts.popleft()
            self._starts.append(start)
        self.operations_started += 1

    def mark_operation_finished(self) -> None:
        self._last_finished = time.monotonic()

    def run(
        self,
        command: list[str],
        *,
        stdout_path: Path,
        stderr_path: Path,
        timeout: int,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        stdin_text: str | None = None,
        stdout_callback: Callable[[str], bool | None] | None = None,
    ) -> CommandResult:
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
        self.wait_before_operation()
        self._command_log = stdout_path.with_name(stdout_path.name.removesuffix(".stdout.log") + ".command.jsonl")
        for output in (stdout_path, stderr_path):
            if output.exists():
                index = 1
                previous = output.with_name(f"{output.name}.previous-{index:03d}")
                while previous.exists():
                    index += 1
                    previous = output.with_name(f"{output.name}.previous-{index:03d}")
                shutil.copy2(output, previous)
                self._log({"event": "output-preserved", "timestamp": datetime.now(timezone.utc).isoformat(), "original": str(output), "archive": str(previous)})
        if self.on_command:
            self.on_command(Path(command[0]).name, "running")
        started_wall = datetime.now(timezone.utc).isoformat()
        started = time.monotonic()
        self._log({
            "event": "command-start",
            "timestamp": started_wall,
            "command": command,
            "cwd": str(cwd) if cwd else None,
            "stdout": str(stdout_path),
            "stderr": str(stderr_path),
            "timeout": timeout,
            "stdin": stdin_text,
        })
        try:
            process = subprocess.Popen(
                command,
                cwd=str(cwd) if cwd else None,
                env={**os.environ, "NO_COLOR": "1", "TERM": "dumb", **(env or {})},
                stdin=subprocess.PIPE if stdin_text is not None else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            stderr_path.write_text(str(exc) + "\n", encoding="utf-8")
            stdout_path.touch()
            duration = time.monotonic() - started
            self._log({
                "event": "command-finish",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "command": command,
                "returncode": 127,
                "duration": duration,
                "timedOut": False,
                "error": str(exc),
            })
            self._command_log = None
            self.mark_operation_finished()
            self.command_failures.append(f"{Path(command[0]).name}: exit 127; {stderr_path.name}")
            if self.on_command:
                self.on_command(Path(command[0]).name, "failed (exit 127)")
            return CommandResult(command, 127, duration, False, stdout_path, stderr_path)

        if stdin_text is not None and process.stdin is not None:
            process.stdin.write(stdin_text)
            process.stdin.close()

        stop_requested = threading.Event()

        def drain(stream, target: Path, callback=None) -> None:
            with target.open("w", encoding="utf-8") as handle:
                for line in iter(stream.readline, ""):
                    handle.write(line)
                    handle.flush()
                    if callback:
                        try:
                            keep_running = callback(line.rstrip("\n"))
                        except Exception as exc:  # callback must not break pipe draining
                            handle.write(f"\n[callback-error] {exc}\n")
                            keep_running = True
                        if keep_running is False:
                            stop_requested.set()
                stream.close()

        out_thread = threading.Thread(target=drain, args=(process.stdout, stdout_path, stdout_callback), daemon=True)
        err_thread = threading.Thread(target=drain, args=(process.stderr, stderr_path, None), daemon=True)
        out_thread.start()
        err_thread.start()
        timed_out = False
        deadline = time.monotonic() + timeout
        while process.poll() is None:
            if stop_requested.is_set():
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                break
            if time.monotonic() >= deadline:
                timed_out = True
                process.kill()
                break
            time.sleep(0.05)
        try:
            returncode = process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            returncode = process.wait()
        out_thread.join(timeout=5)
        err_thread.join(timeout=5)
        duration = time.monotonic() - started
        result = CommandResult(command, returncode, duration, timed_out, stdout_path, stderr_path)
        self._log({
            "event": "command-finish",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "command": command,
            "returncode": returncode,
            "duration": round(duration, 3),
            "timedOut": timed_out,
            "stdout": str(stdout_path),
            "stderr": str(stderr_path),
        })
        self._command_log = None
        self.mark_operation_finished()
        if timed_out or returncode != 0:
            problem = "timeout" if timed_out else f"exit {returncode}"
            self.command_failures.append(f"{Path(command[0]).name}: {problem}; {stderr_path.name}")
        if self.on_command:
            self.on_command(Path(command[0]).name, "timeout" if timed_out else f"exit {returncode}")
        return result

    def _log(self, payload: dict) -> None:
        payload = {**self.stage_context, **payload}
        if self.execution_log is not None:
            append_jsonl(self.execution_log, payload)
        if self._command_log is not None:
            append_jsonl(self._command_log, payload)
