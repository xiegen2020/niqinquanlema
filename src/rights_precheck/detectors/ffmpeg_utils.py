from __future__ import annotations

import hashlib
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


def _sha256_binary(path_str: str | None) -> str | None:
    if not path_str:
        return None
    try:
        h = hashlib.sha256()
        with Path(path_str).open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return f"sha256:{h.hexdigest()}"
    except OSError:
        return None


def inspect_ffmpeg_build() -> dict[str, Any]:
    """Audit the local ffmpeg/ffprobe binaries and capture -buildconf license flags."""
    ffmpeg_bin = find_executable(["ffmpeg"], env_var="RIGHTS_PRECHECK_FFMPEG")
    ffprobe_bin = find_executable(["ffprobe"], env_var="RIGHTS_PRECHECK_FFPROBE")
    info: dict[str, Any] = {
        "ffmpeg_path": ffmpeg_bin,
        "ffprobe_path": ffprobe_bin,
        "binary_sha256": _sha256_binary(ffmpeg_bin),
        "probe_ok": False,
        "version": "unknown",
        "enable_gpl": None,
        "enable_version3": None,
        "enable_nonfree": None,
        "notable_external_libs": [],
        "effective_license": "unknown",
        "redistributable": None,
        "configure_flags": [],
    }
    if not ffmpeg_bin:
        return info

    res = run_cli([ffmpeg_bin, "-buildconf"], timeout_seconds=15.0)
    if res.timed_out or res.returncode != 0:
        info["probe_error"] = (res.stderr or res.stdout).strip()[:300] or f"exit {res.returncode}"
        return info

    output = f"{res.stdout}\n{res.stderr}"
    ver_match = FFMPEG_VERSION_RE.search(output)
    if ver_match:
        info["version"] = ver_match.group(1)

    flags = re.findall(r"--[a-z0-9][a-z0-9_-]*(?:=[^\s]+)?", output.lower())
    unique_flags = sorted(set(flags))
    info["probe_ok"] = True
    info["configure_flags"] = unique_flags
    info["enable_gpl"] = "--enable-gpl" in unique_flags
    info["enable_version3"] = "--enable-version3" in unique_flags
    info["enable_nonfree"] = "--enable-nonfree" in unique_flags
    info["notable_external_libs"] = [lib for lib in NOTABLE_LIBS if f"--enable-{lib}" in unique_flags]

    if info["enable_nonfree"]:
        info["effective_license"] = "nonfree-unredistributable"
        info["redistributable"] = False
    elif info["enable_gpl"] and info["enable_version3"]:
        info["effective_license"] = "GPL-3.0-or-later"
        info["redistributable"] = True
    elif info["enable_gpl"]:
        info["effective_license"] = "GPL-2.0-or-later"
        info["redistributable"] = True
    elif info["enable_version3"]:
        info["effective_license"] = "LGPL-3.0-or-later"
        info["redistributable"] = True
    else:
        info["effective_license"] = "LGPL-2.1-or-later"
        info["redistributable"] = True
    return info


def ffmpeg_component_record(build_info: dict[str, Any]) -> ComponentRecord:
    nonfree = bool(build_info.get("enable_nonfree"))
    probe_ok = bool(build_info.get("probe_ok"))
    if not probe_ok:
        notes = "未能完成 ffmpeg -buildconf 构建探测，二进制许可与再分发条件待人工核查"
    elif nonfree:
        notes = "FFmpeg 启用了 --enable-nonfree，结果二进制不可再分发（内部执行仍需核验外部库条款）"
    else:
        notes = "实际二进制许可取决于构建参数与外部编解码库；编解码器专利费需独立评估"

    return ComponentRecord(
        name="ffmpeg",
        version=str(build_info.get("version", "unknown")),
        role="tool",
        code_license=str(build_info.get("effective_license", "unknown")),
        source_url="https://ffmpeg.org/",
        sha256=build_info.get("binary_sha256"),
        build_info={
            "probe_ok": probe_ok,
            "enable_gpl": build_info.get("enable_gpl"),
            "enable_version3": build_info.get("enable_version3"),
            "enable_nonfree": build_info.get("enable_nonfree"),
            "notable_external_libs": build_info.get("notable_external_libs", []),
            "redistributable": build_info.get("redistributable"),
        },
        commercial_status="review_required",
        notes=notes,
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
            "-protocol_whitelist",
            "file,pipe",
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
