from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Iterable, Sequence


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


_UNTRUSTED_ROOTS: tuple[Path, ...] = ()


def set_untrusted_roots(roots: Iterable[Path]) -> None:
    """Register untrusted scan roots that must never supply external tool executables."""
    global _UNTRUSTED_ROOTS
    resolved: list[Path] = []
    for root in roots:
        try:
            resolved.append(Path(root).resolve())
        except OSError:
            pass
    _UNTRUSTED_ROOTS = tuple(resolved)


KNOWN_EXTERNAL_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "id": "scancode",
        "binaries": ("scancode",),
        "env_var": "RIGHTS_PRECHECK_SCANCODE",
        "version_args": ("--version",),
        "stage": "stage1-code",
        "license": "Apache-2.0 (data: CC-BY-4.0)",
        "install_hint": 'uv tool install --python 3.11 --with "pluggy==1.5.0" scancode-toolkit',
    },
    {
        "id": "reuse",
        "binaries": ("reuse",),
        "env_var": "RIGHTS_PRECHECK_REUSE",
        "version_args": ("--version",),
        "stage": "stage1-code",
        "license": "GPL-3.0-or-later",
        "install_hint": 'uv tool install "reuse[charset-normalizer]"',
    },
    {
        "id": "ort",
        "binaries": ("ort",),
        "env_var": "RIGHTS_PRECHECK_ORT",
        "version_args": ("--version",),
        "stage": "stage1-code",
        "license": "Apache-2.0",
        "install_hint": "See https://github.com/oss-review-toolkit/ort",
    },
    {
        "id": "docling",
        "binaries": ("docling",),
        "env_var": "RIGHTS_PRECHECK_DOCLING",
        "version_args": ("--version",),
        "stage": "stage2-articles",
        "license": "MIT (model weights reviewed separately)",
        "install_hint": "uv tool install docling",
    },
    {
        "id": "fpcalc",
        "binaries": ("fpcalc",),
        "env_var": "RIGHTS_PRECHECK_FPCALC",
        "version_args": ("-version",),
        "stage": "stage3-audio",
        "license": "LGPL-2.1 (or GPL if built with FFTW3)",
        "install_hint": "Install Chromaprint fpcalc (or use FFmpeg with --enable-chromaprint)",
    },
    {
        "id": "exiftool",
        "binaries": ("exiftool",),
        "env_var": "RIGHTS_PRECHECK_EXIFTOOL",
        "version_args": ("-ver",),
        "stage": "stage4-image",
        "license": "Artistic/GPL",
        "install_hint": "Install exiftool and ensure it is on PATH",
    },
    {
        "id": "c2patool",
        "binaries": ("c2patool",),
        "env_var": "RIGHTS_PRECHECK_C2PATOOL",
        "version_args": ("--version",),
        "stage": "stage4-image",
        "license": "MIT OR Apache-2.0",
        "install_hint": "cargo install c2patool",
    },
    {
        "id": "ffmpeg",
        "binaries": ("ffmpeg",),
        "env_var": "RIGHTS_PRECHECK_FFMPEG",
        "version_args": ("-version",),
        "stage": "stage5-video",
        "license": "LGPL/GPL (check -buildconf)",
        "install_hint": "Install FFmpeg (without --enable-nonfree for distribution)",
    },
    {
        "id": "ffprobe",
        "binaries": ("ffprobe",),
        "env_var": "RIGHTS_PRECHECK_FFPROBE",
        "version_args": ("-version",),
        "stage": "stage5-video",
        "license": "LGPL/GPL (check -buildconf)",
        "install_hint": "Install FFmpeg/ffprobe",
    },
)


def _is_within_any(path: Path, roots: Sequence[Path]) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return True
    for root in roots:
        if resolved == root or root in resolved.parents:
            return True
    return False


def _untrusted_list(extra_untrusted: Sequence[Path] | None = None) -> tuple[Path, ...]:
    roots: list[Path] = list(_UNTRUSTED_ROOTS)
    try:
        roots.append(Path.cwd().resolve())
    except OSError:
        pass
    if extra_untrusted:
        for item in extra_untrusted:
            try:
                roots.append(Path(item).resolve())
            except OSError:
                pass
    return tuple(dict.fromkeys(roots))


def _trusted_search_dirs(untrusted: Sequence[Path]) -> list[Path]:
    dirs: list[Path] = []
    seen: set[Path] = set()

    def _add(raw_dir: str | Path) -> None:
        text = str(raw_dir).strip().strip('"')
        if not text or text in {".", "./", ".\\"}:
            return
        candidate = Path(text)
        if not candidate.is_absolute():
            return
        try:
            resolved = candidate.resolve()
        except OSError:
            return
        if not resolved.is_dir() or resolved in seen:
            return
        if _is_within_any(resolved, untrusted):
            return
        seen.add(resolved)
        dirs.append(resolved)

    for entry in os.environ.get("PATH", "").split(os.pathsep):
        _add(entry)
    try:
        _add(Path.home() / ".local" / "bin")
    except RuntimeError:
        pass
    py_dir = Path(sys.executable).resolve().parent
    for candidate in (py_dir, py_dir / "Scripts", py_dir / "bin"):
        _add(candidate)
    return dirs


def _windows_pathext() -> tuple[str, ...]:
    raw = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD")
    exts = [item.strip().lower() for item in raw.split(";") if item.strip().startswith(".")]
    for fallback in (".exe", ".cmd", ".bat"):
        if fallback not in exts:
            exts.append(fallback)
    return tuple(exts)


def _is_executable_file(path: Path) -> bool:
    if not path.is_file():
        return False
    if os.name == "nt":
        return True
    return os.access(path, os.X_OK)


def _has_path_separator(name: str) -> bool:
    if os.sep in name:
        return True
    if os.altsep and os.altsep in name:
        return True
    return False


def find_executable(
    candidates: Sequence[str],
    *,
    env_var: str | None = None,
    untrusted_roots: Sequence[Path] | None = None,
) -> str | None:
    """Resolve an external executable strictly from trusted absolute directories.

    Never resolves bare tool names from the current working directory (even on Windows Python 3.11)
    and never executes binaries located inside untrusted scan roots.
    """
    untrusted = _untrusted_list(untrusted_roots)
    trusted_dirs = _trusted_search_dirs(untrusted)
    suffixes = ("",) + _windows_pathext() if os.name == "nt" else ("",)

    def _resolve_one(name: str, *, allow_explicit_path: bool) -> str | None:
        cleaned = name.strip()
        if not cleaned:
            return None
        if allow_explicit_path and (_has_path_separator(cleaned) or Path(cleaned).is_absolute()):
            candidate_path = Path(cleaned).expanduser()
            if not candidate_path.is_absolute():
                return None
            if _is_executable_file(candidate_path) and not _is_within_any(candidate_path, untrusted):
                return str(candidate_path.resolve())
            return None

        # Bare command name: search strictly in trusted absolute directories (never CWD)
        if _has_path_separator(cleaned):
            return None
        lower_name = cleaned.lower()
        has_ext = os.name == "nt" and any(lower_name.endswith(ext) for ext in suffixes if ext)
        check_suffixes = ("",) if has_ext else suffixes
        for directory in trusted_dirs:
            for suffix in check_suffixes:
                probe = directory / f"{cleaned}{suffix}"
                if _is_executable_file(probe) and not _is_within_any(probe, untrusted):
                    return str(probe.resolve())
        return None

    if env_var:
        override = os.environ.get(env_var, "").strip()
        if override:
            return _resolve_one(override, allow_explicit_path=True)

    for name in candidates:
        found = _resolve_one(name, allow_explicit_path=Path(name).is_absolute())
        if found:
            return found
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
        raise ToolMissingError(f"executable not found in trusted directories: {argv[0]}")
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
        healthy = False
        health_error: str | None = None
        if resolved is not None:
            ver_args = spec.get("version_args") or ("--version",)
            try:
                res = run_cli([resolved, *ver_args], timeout_seconds=12.0)
                if res.timed_out:
                    health_error = "version health check timed out"
                elif res.returncode != 0:
                    lines = (res.stderr or res.stdout).strip().splitlines()
                    detail = lines[-1][:200] if lines else "non-zero exit"
                    health_error = f"health check failed (exit {res.returncode}): {detail}"
                else:
                    healthy = True
            except Exception as exc:
                health_error = f"health check error: {exc}"
        report[spec["id"]] = {
            "available": bool(resolved is not None and healthy),
            "binary_found": resolved is not None,
            "healthy": healthy,
            "health_error": health_error,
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
    {"id": "pypdf", "import_name": "pypdf", "stage": "stage2-articles", "license": "BSD-3-Clause"},
    {"id": "faster-whisper", "import_name": "faster_whisper", "stage": "stage3-audio", "license": "MIT (check checkpoint card)"},
    {"id": "imagehash", "import_name": "imagehash", "stage": "stage4-image", "license": "BSD-2-Clause"},
    {"id": "Pillow", "import_name": "PIL", "stage": "stage4-image", "license": "MIT-CMU"},
    {"id": "psd-tools", "import_name": "psd_tools", "stage": "stage4-image", "license": "MIT"},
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
        try:
            found = importlib_util.find_spec(spec["import_name"]) is not None
        except (ImportError, OSError):
            found = False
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
