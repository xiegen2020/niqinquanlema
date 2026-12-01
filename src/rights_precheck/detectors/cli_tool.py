from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import sys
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
    {
        "id": "scancode",
        "binaries": ("scancode",),
        "env_var": "RIGHTS_PRECHECK_SCANCODE",
        "stage": "stage1-code",
        "license": "Apache-2.0 (data: CC-BY-4.0)",
        "install_hint": 'uv tool install --python 3.11 --with "pluggy==1.5.0" scancode-toolkit',
    },
    {
        "id": "reuse",
        "binaries": ("reuse",),
        "env_var": "RIGHTS_PRECHECK_REUSE",
        "stage": "stage1-code",
        "license": "GPL-3.0-or-later",
        "install_hint": 'uv tool install "reuse[charset-normalizer]"',
    },
    {
        "id": "ort",
        "binaries": ("ort",),
        "env_var": "RIGHTS_PRECHECK_ORT",
        "stage": "stage1-code",
        "license": "Apache-2.0",
        "install_hint": "See https://github.com/oss-review-toolkit/ort",
    },
    {
        "id": "docling",
        "binaries": ("docling",),
        "env_var": "RIGHTS_PRECHECK_DOCLING",
        "stage": "stage2-articles",
        "license": "MIT (model weights reviewed separately)",
        "install_hint": "uv tool install docling",
    },
    {
        "id": "fpcalc",
        "binaries": ("fpcalc",),
        "env_var": "RIGHTS_PRECHECK_FPCALC",
        "stage": "stage3-audio",
        "license": "LGPL-2.1 (or GPL if built with FFTW3)",
        "install_hint": "Install Chromaprint fpcalc (or use FFmpeg with --enable-chromaprint)",
    },
    {
        "id": "exiftool",
        "binaries": ("exiftool",),
        "env_var": "RIGHTS_PRECHECK_EXIFTOOL",
        "stage": "stage4-image",
        "license": "Artistic/GPL",
        "install_hint": "Install exiftool and ensure it is on PATH",
    },
    {
        "id": "c2patool",
        "binaries": ("c2patool",),
        "env_var": "RIGHTS_PRECHECK_C2PATOOL",
        "stage": "stage4-image",
        "license": "MIT OR Apache-2.0",
        "install_hint": "cargo install c2patool",
    },
    {
        "id": "ffmpeg",
        "binaries": ("ffmpeg",),
        "env_var": "RIGHTS_PRECHECK_FFMPEG",
        "stage": "stage5-video",
        "license": "LGPL/GPL (check -buildconf)",
        "install_hint": "Install FFmpeg (without --enable-nonfree for distribution)",
    },
    {
        "id": "ffprobe",
        "binaries": ("ffprobe",),
        "env_var": "RIGHTS_PRECHECK_FFPROBE",
        "stage": "stage5-video",
        "license": "LGPL/GPL (check -buildconf)",
        "install_hint": "Install FFmpeg/ffprobe",
    },
)


def _extra_search_dirs() -> list[Path]:
    dirs: list[Path] = []
    try:
        home_local_bin = Path.home() / ".local" / "bin"
        if home_local_bin.is_dir():
            dirs.append(home_local_bin)
    except RuntimeError:
        pass
    py_dir = Path(sys.executable).resolve().parent
    for candidate in (py_dir, py_dir / "Scripts", py_dir / "bin"):
        if candidate.is_dir() and candidate not in dirs:
            dirs.append(candidate)
    return dirs


def find_executable(candidates: Sequence[str], *, env_var: str | None = None) -> str | None:
    if env_var:
        override = os.environ.get(env_var, "").strip()
        if override:
            override_path = Path(override).expanduser()
            if override_path.is_file():
                return str(override_path.resolve())
            return shutil.which(override)

    extra_dirs = _extra_search_dirs()
    suffixes = ("", ".exe", ".cmd", ".bat") if os.name == "nt" else ("",)

    for name in candidates:
        candidate_path = Path(name).expanduser()
        if candidate_path.is_file():
            return str(candidate_path.resolve())
        found = shutil.which(name)
        if found:
            return found
        for directory in extra_dirs:
            for suffix in suffixes:
                if suffix and name.lower().endswith(suffix):
                    continue
                probe = directory / f"{name}{suffix}"
                if probe.is_file():
                    return str(probe.resolve())
    return None


def run_cli(
    command: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout_seconds: float = 300.0,
    env: dict[str, str] | None = None,
    env_var: str | None = None,
) -> CommandResult:
    if not command:
        raise ValueError("command must not be empty")
    argv = [str(part) for part in command]
    resolved = find_executable([argv[0]], env_var=env_var)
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
        resolved = find_executable(spec["binaries"], env_var=spec.get("env_var"))
        report[spec["id"]] = {
            "available": resolved is not None,
            "path": resolved,
            "stage": spec["stage"],
            "license": spec["license"],
            "install_hint": spec["install_hint"],
        }
    return report


OPTIONAL_PYTHON_PACKAGES: tuple[dict[str, str], ...] = (
    {"id": "trafilatura", "import_name": "trafilatura", "stage": "stage2-articles", "license": "Apache-2.0 (>=1.8.0)"},
    {"id": "extruct", "import_name": "extruct", "stage": "stage2-articles", "license": "BSD-3-Clause"},
    {"id": "datasketch", "import_name": "datasketch", "stage": "stage2-articles", "license": "MIT"},
    {"id": "rapidfuzz", "import_name": "rapidfuzz", "stage": "stage2-articles", "license": "MIT"},
    {"id": "faster-whisper", "import_name": "faster_whisper", "stage": "stage3-audio", "license": "MIT (check checkpoint card)"},
    {"id": "imagehash", "import_name": "imagehash", "stage": "stage4-image", "license": "BSD-2-Clause"},
    {"id": "Pillow", "import_name": "PIL", "stage": "stage4-image", "license": "MIT-CMU"},
    {"id": "opencv-python", "import_name": "cv2", "stage": "stage4-image/stage5-video", "license": "Apache-2.0"},
    {"id": "fonttools", "import_name": "fontTools", "stage": "stage4-font", "license": "MIT"},
    {"id": "pysubs2", "import_name": "pysubs2", "stage": "stage5-video", "license": "MIT"},
    {"id": "scenedetect", "import_name": "scenedetect", "stage": "stage5-video", "license": "BSD-3-Clause"},
    {"id": "rapidocr-onnxruntime", "import_name": "rapidocr_onnxruntime", "stage": "stage5-video", "license": "Apache-2.0 (check OCR weights)"},
    {"id": "scikit-learn", "import_name": "sklearn", "stage": "stage5-video", "license": "BSD-3-Clause"},
)


def probe_optional_python_packages() -> dict[str, dict[str, Any]]:
    from importlib import metadata as importlib_metadata
    from importlib import util as importlib_util

    report: dict[str, dict[str, Any]] = {}
    for spec in OPTIONAL_PYTHON_PACKAGES:
        found = importlib_util.find_spec(spec["import_name"]) is not None
        version: str | None = None
        if found:
            try:
                version = importlib_metadata.version(spec["id"])
            except importlib_metadata.PackageNotFoundError:
                version = "installed"
        report[spec["id"]] = {
            "available": found,
            "version": version,
            "stage": spec["stage"],
            "license": spec["license"],
        }
    return report
