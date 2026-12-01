from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from ..models import ComponentRecord
from .cli_tool import ToolExecutionError, ToolMissingError, find_executable, run_cli

FFMPEG_VERSION_RE = re.compile(r"ffmpeg version\s+([^\s]+)", re.IGNORECASE)
NOTABLE_LIBS = (
    "libx264",
    "libx265",
    "libfdk-aac",
    "openssl",
    "chromaprint",
    "libfreetype",
    "libass",
    "libopus",
    "libmp3lame",
    "libvpx",
    "libaom",
)


def inspect_ffmpeg_build() -> dict[str, Any]:
    """Audit the local ffmpeg/ffprobe binaries and capture -buildconf license flags."""
    ffmpeg_bin = find_executable(["ffmpeg"], env_var="RIGHTS_PRECHECK_FFMPEG")
    ffprobe_bin = find_executable(["ffprobe"], env_var="RIGHTS_PRECHECK_FFPROBE")
    info: dict[str, Any] = {
        "ffmpeg_path": ffmpeg_bin,
        "ffprobe_path": ffprobe_bin,
        "version": "unknown",
        "enable_gpl": False,
        "enable_version3": False,
        "enable_nonfree": False,
        "notable_external_libs": [],
        "effective_license": "LGPL-2.1-or-later",
        "redistributable": True,
        "configure_flags": [],
    }
    if not ffmpeg_bin:
        return info

    res = run_cli([ffmpeg_bin, "-buildconf"], timeout_seconds=15.0)
    output = f"{res.stdout}\n{res.stderr}"
    ver_match = FFMPEG_VERSION_RE.search(output)
    if ver_match:
        info["version"] = ver_match.group(1)

    flags = re.findall(r"--[a-z0-9][a-z0-9_-]*", output.lower())
    unique_flags = sorted(set(flags))
    info["configure_flags"] = unique_flags[:120]
    info["enable_gpl"] = "--enable-gpl" in unique_flags
    info["enable_version3"] = "--enable-version3" in unique_flags
    info["enable_nonfree"] = "--enable-nonfree" in unique_flags
    info["notable_external_libs"] = [lib for lib in NOTABLE_LIBS if f"--enable-{lib}" in unique_flags]

    if info["enable_nonfree"]:
        info["effective_license"] = "nonfree-unredistributable"
        info["redistributable"] = False
    elif info["enable_gpl"] and info["enable_version3"]:
        info["effective_license"] = "GPL-3.0-or-later"
    elif info["enable_gpl"]:
        info["effective_license"] = "GPL-2.0-or-later"
    elif info["enable_version3"]:
        info["effective_license"] = "LGPL-3.0-or-later"
    else:
        info["effective_license"] = "LGPL-2.1-or-later"
    return info


def ffmpeg_component_record(build_info: dict[str, Any]) -> ComponentRecord:
    nonfree = bool(build_info.get("enable_nonfree"))
    return ComponentRecord(
        name="ffmpeg",
        version=str(build_info.get("version", "unknown")),
        role="tool",
        code_license=str(build_info.get("effective_license", "LGPL-2.1-or-later")),
        source_url="https://ffmpeg.org/",
        build_info={
            "enable_gpl": build_info.get("enable_gpl"),
            "enable_version3": build_info.get("enable_version3"),
            "enable_nonfree": nonfree,
            "notable_external_libs": build_info.get("notable_external_libs", []),
            "redistributable": build_info.get("redistributable", True),
        },
        commercial_status="non_commercial_only" if nonfree else "review_required",
        notes=(
            "FFmpeg 启用了 --enable-nonfree，结果二进制不可再分发"
            if nonfree
            else "实际二进制许可取决于构建参数与外部编解码库；编解码器专利费需独立评估"
        ),
    )


def ffprobe_media(media_path: Path, *, timeout_seconds: float = 30.0) -> dict[str, Any]:
    ffprobe_bin = find_executable(["ffprobe"], env_var="RIGHTS_PRECHECK_FFPROBE")
    if not ffprobe_bin:
        raise ToolMissingError("ffprobe executable not found on PATH")
    res = run_cli(
        [
            ffprobe_bin,
            "-v",
            "error",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
            str(media_path),
        ],
        timeout_seconds=timeout_seconds,
    )
    if res.timed_out or res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()[:300]
        raise ToolExecutionError(f"ffprobe failed (exit {res.returncode}): {detail}")
    try:
        payload = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise ToolExecutionError(f"ffprobe returned invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ToolExecutionError("ffprobe output is not a JSON object")
    return payload
