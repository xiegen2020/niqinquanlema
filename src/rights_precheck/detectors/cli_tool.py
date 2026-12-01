from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
import subprocess
import time
from typing import Any, Sequence


class ToolMissingError(FileNotFoundError):
    """Raised when a required external CLI executable cannot be resolved."""


class ToolExecutionError(RuntimeError):
    """Raised when an external CLI exits with an unexpected failure or timeout."""


@dataclass(frozen=True)
class CommandResult:
    command: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False


KNOWN_EXTERNAL_TOOLS: tuple[dict[str, Any], ...] = (
    {"id": "scancode", "binaries": ("scancode",), "stage": "stage1-code", "license": "Apache-2.0 (data: CC-BY-4.0)"},
    {"id": "reuse", "binaries": ("reuse",), "stage": "stage1-code", "license": "GPL-3.0-or-later"},
    {"id": "ort", "binaries": ("ort",), "stage": "stage1-code", "license": "Apache-2.0"},
    {"id": "exiftool", "binaries": ("exiftool",), "stage": "stage4-image", "license": "Artistic/GPL"},
    {"id": "c2patool", "binaries": ("c2patool",), "stage": "stage4-image", "license": "MIT OR Apache-2.0"},
    {"id": "ffmpeg", "binaries": ("ffmpeg",), "stage": "stage5-video", "license": "LGPL/GPL (check -buildconf)"},
    {"id": "ffprobe", "binaries": ("ffprobe",), "stage": "stage5-video", "license": "LGPL/GPL (check -buildconf)"},
)


def find_executable(candidates: Sequence[str]) -> str | None:
    for name in candidates:
        candidate_path = Path(name)
        if candidate_path.is_file():
            return str(candidate_path.resolve())
        found = shutil.which(name)
        if found:
            return found
    return None


def run_cli(
    command: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout_seconds: float = 300.0,
    env: dict[str, str] | None = None,
) -> CommandResult:
    if not command:
        raise ValueError("command must not be empty")
    argv = [str(part) for part in command]
    resolved = find_executable([argv[0]])
    if resolved is None:
        raise ToolMissingError(f"executable not found: {argv[0]}")
    argv[0] = resolved

    started = time.monotonic()
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            shell=False,
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        return CommandResult(
            command=tuple(argv),
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            duration_ms=duration_ms,
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        duration_ms = int((time.monotonic() - started) * 1000)
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        return CommandResult(
            command=tuple(argv),
            returncode=-1,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            timed_out=True,
        )


def probe_external_tools() -> dict[str, dict[str, Any]]:
    report: dict[str, dict[str, Any]] = {}
    for spec in KNOWN_EXTERNAL_TOOLS:
        resolved = find_executable(spec["binaries"])
        report[spec["id"]] = {
            "available": resolved is not None,
            "path": resolved,
            "stage": spec["stage"],
            "license": spec["license"],
        }
    return report
