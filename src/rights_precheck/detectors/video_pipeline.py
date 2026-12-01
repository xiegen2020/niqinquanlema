from __future__ import annotations

from fractions import Fraction
import hashlib
import importlib
from importlib import metadata as importlib_metadata
import os
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any

from .. import __version__
from ..inventory import sha256_file
from ..models import ComponentRecord, make_asset_id
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .cli_tool import ToolExecutionError, ToolMissingError, run_cli
from .ffmpeg_utils import ffmpeg_component_record, ffprobe_media, inspect_ffmpeg_build

if TYPE_CHECKING:
    from ..inventory import InventoryItem

TEXT_SUBTITLE_CODECS = {
    "ass", "mov_text", "sami", "srt", "ssa", "subrip", "text", "ttml", "webvtt",
}
BITMAP_SUBTITLE_CODECS = {
    "dvb_subtitle", "dvd_subtitle", "hdmv_pgs_subtitle", "pgssub", "vobsub", "xsub",
}
SRT_TIME_RE = re.compile(
    r"(\d{1,2}):(\d{2}):(\d{2})[,.](\d{3})\s*-->\s*(\d{1,2}):(\d{2}):(\d{2})[,.](\d{3})"
)
VTT_TIME_RE = re.compile(
    r"(?:(\d{1,2}):)?(\d{2}):(\d{2})\.(\d{3})\s*-->\s*(?:(\d{1,2}):)?(\d{2}):(\d{2})\.(\d{3})"
)


def _hms_to_ms(h: int, m: int, s: int, ms: int) -> int:
    return ((h * 3600) + (m * 60) + s) * 1000 + ms


def _normalize_text(text: str) -> str:
    no_tags = re.sub(r"<[^>]+>", "", text)
    no_ass = re.sub(r"\{[^}]+\}", "", no_tags)
    return re.sub(r"\s+", " ", no_ass).strip()


def parse_subtitle_file(path: Path) -> tuple[list[dict[str, Any]], str, str]:
    """Parse SRT/ASS/WebVTT via pysubs2 when installed, or built-in stdlib parser."""
    try:
        pysubs2 = importlib.import_module("pysubs2")
        ver = importlib_metadata.version("pysubs2")
        subs = pysubs2.load(str(path), encoding="utf-8")
        events: list[dict[str, Any]] = []
        for idx, ev in enumerate(subs):
            raw = str(ev.text or "").replace("\\N", " ").strip()
            norm = _normalize_text(ev.plaintext if hasattr(ev, "plaintext") else raw)
            if not norm:
                continue
            events.append({
                "index": idx,
                "start_ms": int(ev.start),
                "end_ms": int(ev.end),
                "text_raw": raw,
                "text_norm": norm,
            })
        return events, "pysubs2", ver
    except Exception:
        pass

    raw_text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    events = []
    blocks = re.split(r"\n\s*\n", raw_text)
    for idx, block in enumerate(blocks):
        lines = [line.strip() for line in block.splitlines() if line.strip()]
        if not lines:
            continue
        time_line_idx = None
        start_ms = 0
        end_ms = 0
        for i, line in enumerate(lines):
            m_srt = SRT_TIME_RE.search(line)
            if m_srt:
                h1, m1, s1, ms1, h2, m2, s2, ms2 = (int(x) for x in m_srt.groups())
                start_ms = _hms_to_ms(h1, m1, s1, ms1)
                end_ms = _hms_to_ms(h2, m2, s2, ms2)
                time_line_idx = i
                break
            m_vtt = VTT_TIME_RE.search(line)
            if m_vtt:
                g = m_vtt.groups()
                start_ms = _hms_to_ms(int(g[0] or 0), int(g[1]), int(g[2]), int(g[3]))
                end_ms = _hms_to_ms(int(g[4] or 0), int(g[5]), int(g[6]), int(g[7]))
                time_line_idx = i
                break
        if time_line_idx is None:
            continue
        body = " ".join(lines[time_line_idx + 1 :]).strip()
        norm = _normalize_text(body)
        if norm:
            events.append({
                "index": idx,
                "start_ms": start_ms,
                "end_ms": end_ms,
                "text_raw": body,
                "text_norm": norm,
            })
    return events, "builtin-subtitle-parser", __version__


def _detect_scene_pts_ms(proxy_path: Path) -> tuple[list[int], str | None]:
    """Use PySceneDetect on the low-res proxy when installed."""
    try:
        sd = importlib.import_module("scenedetect")
        ver = importlib_metadata.version("scenedetect")
        scenes = sd.detect(str(proxy_path), sd.ContentDetector())
        pts: list[int] = []
        for start_tc, end_tc in scenes:
            start_ms = int(round(start_tc.get_seconds() * 1000))
            mid_ms = int(round(((start_tc.get_seconds() + end_tc.get_seconds()) / 2.0) * 1000))
            pts.extend([start_ms, mid_ms])
        return sorted(set(pts)), f"PySceneDetect@{ver}"
    except Exception:
        return [], None


_DURATION_TAG_RE = re.compile(r"^(\d+):(\d{2}):(\d{2})(?:\.(\d+))?$")


def _parse_stream_duration_ms(stream: dict[str, Any]) -> int | None:
    """Resolve video stream duration from duration, duration_ts*time_base, or Matroska DURATION tags."""
    if not isinstance(stream, dict):
        return None
    raw_dur = stream.get("duration")
    if raw_dur is not None:
        try:
            ms = int(round(float(raw_dur) * 1000))
            if ms > 0:
                return ms
        except (TypeError, ValueError):
            pass
    dur_ts = stream.get("duration_ts")
    tb = stream.get("time_base")
    if dur_ts is not None and isinstance(tb, str) and "/" in tb:
        try:
            frac = Fraction(tb)
            if frac > 0:
                ms = int(round(float(int(dur_ts) * frac) * 1000))
                if ms > 0:
                    return ms
        except (TypeError, ValueError, ZeroDivisionError):
            pass
    tags = stream.get("tags")
    if isinstance(tags, dict):
        for k, v in tags.items():
            if not isinstance(k, str) or not isinstance(v, str):
                continue
            if k.upper() == "DURATION" or k.upper().startswith("DURATION-"):
                m = _DURATION_TAG_RE.match(v.strip())
                if m:
                    h, mn, s, frac_s = m.groups()
                    sub_ms = int(round(float(f"0.{frac_s}") * 1000)) if frac_s else 0
                    ms = ((int(h) * 3600 + int(mn) * 60 + int(s)) * 1000) + sub_ms
                    if ms > 0:
                        return ms
    return None


def _merge_sample_timestamps(
    duration_ms: int,
    scene_pts_ms: list[int],
    *,
    interval_ms: int = 2000,
    max_samples: int = 20,
    dedup_gap_ms: int = 400,
) -> list[dict[str, Any]]:
    """Union scene boundaries with periodic fixed-interval sampling so static-shot subtitles aren't missed."""
    if duration_ms <= 0:
        return [{"pts_ms": 0, "scene_id": 0, "source": "periodic"}]

    periodic = list(range(0, duration_ms, max(500, interval_ms)))
    if duration_ms > 500 and (not periodic or duration_ms - periodic[-1] > 500):
        periodic.append(max(0, duration_ms - 250))

    raw_points: list[tuple[int, str]] = [(p, "scene") for p in scene_pts_ms if 0 <= p <= duration_ms]
    raw_points.extend((p, "periodic") for p in periodic)
    raw_points.sort(key=lambda pair: pair[0])

    merged: list[dict[str, Any]] = []
    scene_id = 0
    for pts, src in raw_points:
        if src == "scene" and merged:
            scene_id += 1
        if merged and abs(pts - merged[-1]["pts_ms"]) < dedup_gap_ms:
            if src == "scene":
                merged[-1]["source"] = "scene+periodic"
            continue
        merged.append({"pts_ms": pts, "scene_id": scene_id, "source": src})

    if len(merged) > max_samples:
        step = len(merged) / float(max_samples)
        merged = [merged[int(i * step)] for i in range(max_samples)]
    return merged


def _try_rapidocr_on_frame(frame_path: Path) -> tuple[list[dict[str, Any]], str | None]:
    """Run RapidOCR if installed; returns list of OCR boxes with normalized text and confidence."""
    for mod_name in ("rapidocr_onnxruntime", "rapidocr"):
        try:
            mod = importlib.import_module(mod_name)
            engine = mod.RapidOCR()
            res = engine(str(frame_path))
            # rapidocr_onnxruntime returns (result_list, elapse); rapidocr v2+ returns an object with .boxes/.txts/.scores
            boxes_out: list[dict[str, Any]] = []
            if isinstance(res, tuple) and isinstance(res[0], list):
                for item in res[0]:
                    if isinstance(item, (list, tuple)) and len(item) >= 3:
                        poly, text, conf = item[0], str(item[1]), float(item[2])
                        xs = [float(pt[0]) for pt in poly]
                        ys = [float(pt[1]) for pt in poly]
                        boxes_out.append({
                            "text_raw": text,
                            "text_norm": _normalize_text(text),
                            "bbox": [min(xs), min(ys), max(xs), max(ys)],
                            "ocr_conf": round(conf, 4),
                        })
            elif hasattr(res, "txts") and res.txts:
                for poly, text, conf in zip(res.boxes or [], res.txts or [], res.scores or []):
                    xs = [float(pt[0]) for pt in poly]
                    ys = [float(pt[1]) for pt in poly]
                    boxes_out.append({
                        "text_raw": str(text),
                        "text_norm": _normalize_text(str(text)),
                        "bbox": [min(xs), min(ys), max(xs), max(ys)],
                        "ocr_conf": round(float(conf), 4),
                    })
            return boxes_out, mod_name
        except Exception:
            continue
    return [], None


def _cluster_ocr_styles(ocr_events: list[dict[str, Any]]) -> str | None:
    """Assign visual style cluster IDs via scikit-learn if available (never equates to font identification)."""
    if len(ocr_events) < 2:
        for ev in ocr_events:
            ev["style_cluster_id"] = "style_0"
        return None
    try:
        cluster_mod = importlib.import_module("sklearn.cluster")
        ver = importlib_metadata.version("scikit-learn")
        features = []
        for ev in ocr_events:
            bbox = ev.get("bbox") or [0.0, 0.0, 1.0, 1.0]
            w = max(1.0, float(bbox[2]) - float(bbox[0]))
            h = max(1.0, float(bbox[3]) - float(bbox[1]))
            features.append([h, w / h, float(bbox[1])])
        n_clusters = min(3, len(features))
        labels = cluster_mod.AgglomerativeClustering(n_clusters=n_clusters).fit_predict(features)
        for ev, label in zip(ocr_events, labels):
            ev["style_cluster_id"] = f"style_{int(label)}"
        return f"scikit-learn@{ver}"
    except Exception:
        for idx, ev in enumerate(ocr_events):
            ev["style_cluster_id"] = f"style_{idx % 3}"
        return None


class VideoPipelineDetector(Detector):
    """FFmpeg/ffprobe video stream inventory, single-pass audio extraction, subtitle export, union sampling, and full-res representative frame extraction."""

    def __init__(
        self,
        *,
        sample_interval_ms: int = 2000,
        max_representative_frames: int = 4,
    ) -> None:
        self.sample_interval_ms = max(500, int(sample_interval_ms))
        self.max_representative_frames = max(1, int(max_representative_frames))
        self._build_info_cache: dict[str, Any] | None = None
        super().__init__(
            detector_id="video_pipeline",
            version=__version__,
            supported_kinds={"video", "subtitle"},
            scope="workspace",
            requires_network=False,
            context_sensitive=False,
            config={
                "sample_interval_ms": self.sample_interval_ms,
                "max_representative_frames": self.max_representative_frames,
            },
            rules_version="video-pipeline-2026-12-v2",
        )

    def _get_build_info(self) -> dict[str, Any]:
        if self._build_info_cache is None:
            self._build_info_cache = inspect_ffmpeg_build()
            self.config["ffmpeg_version"] = self._build_info_cache.get("version")
        return self._build_info_cache

    def check_available(self) -> AvailabilityResult:
        build_info = self._get_build_info()
        ffmpeg_bin = build_info.get("ffmpeg_path")
        ffprobe_bin = build_info.get("ffprobe_path")
        if ffmpeg_bin and ffprobe_bin:
            return AvailabilityResult(
                available=True,
                reason="FFmpeg/ffprobe available for video stream inventory, audio extraction, and frame sampling",
                resolved_binary=str(ffmpeg_bin),
                detected_version=str(build_info.get("version")),
                build_info={
                    "effective_license": build_info.get("effective_license"),
                    "enable_nonfree": build_info.get("enable_nonfree"),
                },
            )
        return AvailabilityResult(
            available=False,
            reason="ffmpeg and ffprobe are required for video preprocessing",
        )

    def components(self) -> list[ComponentRecord]:
        build_info = self._get_build_info()
        records = [
            ComponentRecord(
                name="rights-precheck-video-orchestrator",
                version=__version__,
                role="detector",
                code_license="project-internal",
                commercial_status="verified",
                notes="视频拆包、字幕导出、一次抽音轨、场景+周期并集采样与原视频重取全分辨率代表帧；不修改原视频，不擦除烧录文字",
            )
        ]
        if build_info.get("ffmpeg_path"):
            records.append(ffmpeg_component_record(build_info))
        for pkg, lic in (("pysubs2", "MIT"), ("scenedetect", "BSD-3-Clause"), ("scikit-learn", "BSD-3-Clause")):
            try:
                ver = importlib_metadata.version(pkg)
                records.append(ComponentRecord(name=pkg, version=ver, role="tool", code_license=lic, commercial_status="verified"))
            except importlib_metadata.PackageNotFoundError:
                pass
        return records

    def _extract_full_res_frame(
        self,
        ffmpeg_bin: str,
        video_path: Path,
        pts_ms: int,
        out_png: Path,
    ) -> bool:
        pts_sec = f"{max(0, pts_ms) / 1000.0:.3f}"
        tmp_png = out_png.with_name(f"{out_png.stem}.{os.getpid()}.tmp.png")
        attempts = (
            [
                ffmpeg_bin, "-y", "-v", "error", "-protocol_whitelist", "file,pipe",
                "-ss", pts_sec, "-i", str(video_path), "-frames:v", "1", str(tmp_png),
            ],
            # Accurate post-input seek fallback prevents near-EOF keyframe overshoot
            [
                ffmpeg_bin, "-y", "-v", "error", "-protocol_whitelist", "file,pipe",
                "-i", str(video_path), "-ss", pts_sec, "-frames:v", "1", str(tmp_png),
            ],
        )
        for cmd in attempts:
            res = run_cli(cmd, timeout_seconds=45.0)
            if (not res.timed_out) and res.returncode == 0 and tmp_png.is_file() and tmp_png.stat().st_size > 0:
                tmp_png.replace(out_png)
                return True
            tmp_png.unlink(missing_ok=True)
        return False

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        build_info = self._get_build_info()
        ffmpeg_bin = build_info.get("ffmpeg_path")
        ffprobe_bin = build_info.get("ffprobe_path")
        derived_base = run_ctx.derived_dir or run_ctx.work_dir

        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        derived_assets: list[dict[str, Any]] = []
        raw_videos: list[dict[str, Any]] = []
        raw_subtitles: list[dict[str, Any]] = []
        video_warnings: list[dict[str, Any]] = []
        failed_asset_ids: list[str] = []
        video_errors: list[dict[str, Any]] = []

        for item in items:
            asset = item.asset

            # Standalone subtitle file path
            if asset.kind == "subtitle":
                events, sub_tool, sub_ver = parse_subtitle_file(item.absolute_path)
                raw_subtitles.append({
                    "asset_id": asset.asset_id,
                    "path": asset.path,
                    "parser": f"{sub_tool}@{sub_ver}",
                    "event_count": len(events),
                    "events": events[:200],
                })
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "subtitle_timeline_parse",
                    "status": "needs_information",
                    "risk": "needs_evidence",
                    "location": (
                        {"start_ms": events[0]["start_ms"], "end_ms": events[-1]["end_ms"]}
                        if events
                        else None
                    ),
                    "evidence": {
                        "raw_score": None,
                        "calibrated_confidence": None,
                        "parser": f"{sub_tool}@{sub_ver}",
                        "subtitle_event_count": len(events),
                        "sample_lines": [ev["text_norm"][:120] for ev in events[:5]],
                    },
                    "missing_evidence": ["字幕文本已解析时间轴，请核验台词/翻译脚本及引用来源授权"],
                    "recommendations": ["结合文章相似度与授权台账核验字幕文本版权与翻译授权"],
                })
                continue

            if not ffmpeg_bin or not ffprobe_bin:
                raise ToolMissingError("ffmpeg/ffprobe executable not found on PATH")

            probe = ffprobe_media(item.absolute_path)
            fmt = probe.get("format") or {}
            streams = probe.get("streams") or []
            duration_ms = int(round(float(fmt.get("duration") or 0) * 1000))

            video_streams = [s for s in streams if isinstance(s, dict) and s.get("codec_type") == "video"]
            audio_streams = [s for s in streams if isinstance(s, dict) and s.get("codec_type") == "audio"]
            subtitle_streams = [s for s in streams if isinstance(s, dict) and s.get("codec_type") == "subtitle"]

            primary_v = video_streams[0] if video_streams else {}
            video_stream_duration_ms = duration_ms
            parsed_v_ms = _parse_stream_duration_ms(primary_v)
            if parsed_v_ms is not None and parsed_v_ms > 0:
                video_stream_duration_ms = min(duration_ms, parsed_v_ms) if duration_ms > 0 else parsed_v_ms
            vfr_suspected = (
                primary_v.get("avg_frame_rate") != primary_v.get("r_frame_rate")
                if primary_v.get("avg_frame_rate") and primary_v.get("r_frame_rate")
                else False
            )

            video_slug = asset.content_id.split(":", 1)[1][:16]
            video_derived_dir = derived_base / video_slug
            video_derived_dir.mkdir(parents=True, exist_ok=True)
            video_work_dir = run_ctx.work_dir / video_slug
            video_work_dir.mkdir(parents=True, exist_ok=True)

            timeline_events: list[dict[str, Any]] = []
            bitmap_subtitle_streams: list[dict[str, Any]] = []
            extracted_audio_refs: list[str] = []
            extracted_subtitle_refs: list[str] = []
            extracted_frame_refs: list[str] = []
            tool_versions: dict[str, str] = {"ffmpeg": str(build_info.get("version"))}

            # 1. Single-pass primary audio track extraction -> flows to audio_inspect
            if audio_streams:
                a_stream = audio_streams[0]
                a_idx = int(a_stream.get("index", 0))
                audio_out = video_derived_dir / f"audio_stream_{a_idx}.wav"
                tmp_audio = audio_out.with_name(f"{audio_out.stem}.{os.getpid()}.tmp.wav")
                a_res = run_cli(
                    [
                        ffmpeg_bin, "-y", "-v", "error", "-protocol_whitelist", "file,pipe",
                        "-i", str(item.absolute_path),
                        "-map", f"0:{a_idx}", "-vn", "-ac", "2", "-ar", "44100", str(tmp_audio),
                    ],
                    timeout_seconds=180.0,
                )
                if a_res.timed_out or a_res.returncode != 0 or not tmp_audio.is_file():
                    tmp_audio.unlink(missing_ok=True)
                    raise ToolExecutionError(f"ffmpeg audio extraction failed: {(a_res.stderr or a_res.stdout)[:300]}")
                tmp_audio.replace(audio_out)
                if audio_out.is_file():
                    a_cid = "sha256:" + sha256_file(audio_out)
                    a_container = f"stream:audio:{a_idx}"
                    a_path = f"{asset.path}#{a_container}"
                    a_asset_id = make_asset_id(a_path, a_container, a_cid)
                    extracted_audio_refs.append(a_asset_id)
                    derived_assets.append({
                        "asset_id": a_asset_id,
                        "content_id": a_cid,
                        "kind": "audio",
                        "path": a_path,
                        "source_path": asset.path,
                        "container_path": a_container,
                        "parent_asset_id": asset.asset_id,
                        "location": {"start_ms": 0, "end_ms": duration_ms},
                        "mime": "audio/wav",
                        "size": audio_out.stat().st_size,
                        "metadata": {
                            "local_extracted_path": str(audio_out),
                            "stream_index": a_idx,
                            "codec_orig": a_stream.get("codec_name"),
                            "time_base": a_stream.get("time_base"),
                        },
                        "extraction": {
                            "tool": "ffmpeg",
                            "version": str(build_info.get("version")),
                            "parameters": {"single_pass": True, "stream_index": a_idx},
                            "warnings": [],
                        },
                        "coverage": "out_of_scope",
                    })

            # 2. Export & parse text subtitle streams; flag bitmap subtitles for OCR path
            for sub in subtitle_streams:
                s_idx = int(sub.get("index", 0))
                codec = str(sub.get("codec_name") or "").lower()
                if codec in BITMAP_SUBTITLE_CODECS:
                    bitmap_subtitle_streams.append({"stream_index": s_idx, "codec": codec})
                    continue
                if codec in TEXT_SUBTITLE_CODECS or not codec:
                    srt_out = video_derived_dir / f"subtitle_stream_{s_idx}.srt"
                    tmp_srt = srt_out.with_name(f"{srt_out.stem}.{os.getpid()}.tmp.srt")
                    s_res = run_cli(
                        [
                            ffmpeg_bin, "-y", "-v", "error", "-protocol_whitelist", "file,pipe",
                            "-i", str(item.absolute_path),
                            "-map", f"0:{s_idx}", "-c:s", "srt", str(tmp_srt),
                        ],
                        timeout_seconds=60.0,
                    )
                    if s_res.timed_out or s_res.returncode != 0 or not tmp_srt.is_file() or tmp_srt.stat().st_size == 0:
                        tmp_srt.unlink(missing_ok=True)
                        err_msg = f"ffmpeg subtitle export failed (exit {s_res.returncode}): {(s_res.stderr or s_res.stdout).strip()[:200]}"
                        failed_asset_ids.append(asset.asset_id)
                        video_errors.append({
                            "code": "subtitle_export_failed",
                            "path": f"{asset.path}#stream:subtitle:{s_idx}",
                            "message": err_msg,
                            "retryable": True,
                        })
                        continue
                    tmp_srt.replace(srt_out)
                    if srt_out.is_file() and srt_out.stat().st_size > 0:
                        events, sub_tool, sub_ver = parse_subtitle_file(srt_out)
                        tool_versions["subtitle_parser"] = f"{sub_tool}@{sub_ver}"
                        plain_txt = video_derived_dir / f"subtitle_stream_{s_idx}.txt"
                        plain_txt.write_text("\n".join(ev["text_norm"] for ev in events), encoding="utf-8")

                        t_cid = "sha256:" + sha256_file(plain_txt)
                        t_container = f"stream:subtitle:{s_idx}"
                        t_path = f"{asset.path}#{t_container}"
                        t_asset_id = make_asset_id(t_path, t_container, t_cid)
                        extracted_subtitle_refs.append(t_asset_id)
                        derived_assets.append({
                            "asset_id": t_asset_id,
                            "content_id": t_cid,
                            "kind": "text",
                            "path": t_path,
                            "source_path": asset.path,
                            "container_path": t_container,
                            "parent_asset_id": asset.asset_id,
                            "location": {"start_ms": 0, "end_ms": duration_ms},
                            "mime": "text/plain",
                            "size": plain_txt.stat().st_size,
                            "metadata": {
                                "local_extracted_path": str(plain_txt),
                                "srt_path": str(srt_out),
                                "stream_index": s_idx,
                                "subtitle_event_count": len(events),
                            },
                            "extraction": {
                                "tool": f"ffmpeg+{sub_tool}",
                                "version": sub_ver,
                                "parameters": {"stream_index": s_idx},
                                "warnings": [],
                            },
                            "coverage": "out_of_scope",
                        })
                        for ev in events:
                            timeline_events.append({
                                "event_id": f"sub_{s_idx}_{ev['index']}",
                                "asset_id": asset.asset_id,
                                "source": "subtitle_stream",
                                "stream_id": s_idx,
                                "scene_id": None,
                                "start_ms": ev["start_ms"],
                                "end_ms": ev["end_ms"],
                                "pts_ms": ev["start_ms"],
                                "text_raw": ev["text_raw"],
                                "text_norm": ev["text_norm"],
                                "bbox_norm": None,
                                "ocr_conf": None,
                                "style_cluster_id": None,
                                "frame_refs": [],
                                "audio_match_refs": extracted_audio_refs,
                                "tool_versions": tool_versions,
                            })

            # 3. Low-res proxy + scene boundaries U fixed periodic sampling
            proxy_path = video_work_dir / "proxy.mp4"
            scene_pts: list[int] = []
            if video_streams:
                proxy_res = run_cli(
                    [
                        ffmpeg_bin, "-y", "-v", "error", "-protocol_whitelist", "file,pipe",
                        "-i", str(item.absolute_path),
                        "-an", "-vf", "scale=480:-2", "-preset", "ultrafast", "-crf", "30",
                        str(proxy_path),
                    ],
                    timeout_seconds=180.0,
                )
                if not proxy_res.timed_out and proxy_res.returncode == 0 and proxy_path.is_file():
                    scene_pts, sd_tool = _detect_scene_pts_ms(proxy_path)
                    if sd_tool:
                        tool_versions["scene_detect"] = sd_tool

            sample_points = _merge_sample_timestamps(
                video_stream_duration_ms,
                scene_pts,
                interval_ms=self.sample_interval_ms,
                max_samples=max(self.max_representative_frames * 2, 8),
            )

            # 4. Optional RapidOCR on sampled proxy frames + visual style clustering
            ocr_events: list[dict[str, Any]] = []
            ocr_engine_used: str | None = None
            for pt in sample_points[: self.max_representative_frames * 2]:
                proxy_frame = video_work_dir / f"proxy_{pt['pts_ms']}ms.png"
                src_for_ocr = proxy_path if proxy_path.is_file() else item.absolute_path
                if self._extract_full_res_frame(ffmpeg_bin, src_for_ocr, pt["pts_ms"], proxy_frame):
                    boxes, engine_name = _try_rapidocr_on_frame(proxy_frame)
                    if engine_name:
                        ocr_engine_used = engine_name
                    for b_idx, box in enumerate(boxes):
                        if not box["text_norm"]:
                            continue
                        ocr_events.append({
                            "event_id": f"ocr_{pt['pts_ms']}_{b_idx}",
                            "asset_id": asset.asset_id,
                            "source": "ocr_frame",
                            "stream_id": int(primary_v.get("index", 0)) if primary_v else 0,
                            "scene_id": pt["scene_id"],
                            "start_ms": pt["pts_ms"],
                            "end_ms": min(duration_ms, pt["pts_ms"] + self.sample_interval_ms),
                            "pts_ms": pt["pts_ms"],
                            "text_raw": box["text_raw"],
                            "text_norm": box["text_norm"],
                            "bbox": box["bbox"],
                            "ocr_conf": box["ocr_conf"],
                            "style_cluster_id": None,
                        })

            if ocr_engine_used:
                tool_versions["ocr"] = ocr_engine_used
            if ocr_events:
                cluster_tool = _cluster_ocr_styles(ocr_events)
                if cluster_tool:
                    tool_versions["style_cluster"] = cluster_tool
                timeline_events.extend(ocr_events)

            # 5. Select representative timestamps & re-extract FULL-RESOLUTION PNG frames from ORIGINAL video
            chosen_pts: list[dict[str, Any]] = []
            seen_styles: set[str] = set()
            for ev in ocr_events:
                style = str(ev.get("style_cluster_id") or "default")
                if style not in seen_styles and len(chosen_pts) < self.max_representative_frames:
                    seen_styles.add(style)
                    chosen_pts.append({"pts_ms": ev["pts_ms"], "scene_id": ev["scene_id"], "reason": f"ocr:{style}"})
            for pt in sample_points:
                if len(chosen_pts) >= self.max_representative_frames:
                    break
                if all(abs(pt["pts_ms"] - c["pts_ms"]) >= 500 for c in chosen_pts):
                    chosen_pts.append({"pts_ms": pt["pts_ms"], "scene_id": pt["scene_id"], "reason": pt["source"]})
            chosen_pts.sort(key=lambda c: c["pts_ms"])

            for f_idx, pick in enumerate(chosen_pts):
                pts_ms = int(pick["pts_ms"])
                frame_out = video_derived_dir / f"frame_{f_idx:02d}_{pts_ms}ms.png"
                # Always regenerate atomically from original video so tampered derived frames can never be re-accepted
                extracted_ok = self._extract_full_res_frame(ffmpeg_bin, item.absolute_path, pts_ms, frame_out)
                if not extracted_ok or not frame_out.is_file():
                    failed_asset_ids.append(asset.asset_id)
                    video_errors.append({
                        "code": "frame_extract_failed",
                        "path": f"{asset.path}#frame:pts_{pts_ms}ms",
                        "message": f"ffmpeg failed to extract representative frame at {pts_ms}ms",
                        "retryable": True,
                    })
                    continue
                if frame_out.is_file():
                    f_cid = "sha256:" + sha256_file(frame_out)
                    f_container = f"frame:pts_{pts_ms}ms"
                    f_path = f"{asset.path}#{f_container}"
                    f_asset_id = make_asset_id(f_path, f_container, f_cid)
                    extracted_frame_refs.append(f_asset_id)
                    derived_assets.append({
                        "asset_id": f_asset_id,
                        "content_id": f_cid,
                        "kind": "image",
                        "path": f_path,
                        "source_path": asset.path,
                        "container_path": f_container,
                        "parent_asset_id": asset.asset_id,
                        "location": {"start_ms": pts_ms, "end_ms": pts_ms},
                        "mime": "image/png",
                        "size": frame_out.stat().st_size,
                        "metadata": {
                            "local_extracted_path": str(frame_out),
                            "pts_ms": pts_ms,
                            "scene_id": pick["scene_id"],
                            "selection_reason": pick["reason"],
                            "full_resolution_reextracted": True,
                        },
                        "extraction": {
                            "tool": "ffmpeg",
                            "version": str(build_info.get("version")),
                            "parameters": {"pts_ms": pts_ms, "source": "original_video"},
                            "warnings": [],
                        },
                        "coverage": "out_of_scope",
                    })
                    timeline_events.append({
                        "event_id": f"frame_{f_idx}_{pts_ms}",
                        "asset_id": asset.asset_id,
                        "source": "representative_frame",
                        "stream_id": int(primary_v.get("index", 0)) if primary_v else 0,
                        "scene_id": pick["scene_id"],
                        "start_ms": pts_ms,
                        "end_ms": pts_ms,
                        "pts_ms": pts_ms,
                        "text_raw": None,
                        "text_norm": None,
                        "bbox_norm": None,
                        "ocr_conf": None,
                        "style_cluster_id": None,
                        "frame_refs": [f_asset_id],
                        "audio_match_refs": extracted_audio_refs,
                        "tool_versions": tool_versions,
                    })

            timeline_events.sort(key=lambda e: (e.get("start_ms") or 0, e.get("event_id") or ""))
            raw_videos.append({
                "asset_id": asset.asset_id,
                "path": asset.path,
                "duration_ms": duration_ms,
                "vfr_suspected": vfr_suspected,
                "video_stream_count": len(video_streams),
                "audio_stream_count": len(audio_streams),
                "subtitle_stream_count": len(subtitle_streams),
                "bitmap_subtitle_streams": bitmap_subtitle_streams,
                "extracted_audio_refs": extracted_audio_refs,
                "extracted_subtitle_refs": extracted_subtitle_refs,
                "extracted_frame_refs": extracted_frame_refs,
                "tool_versions": tool_versions,
                "timeline_events": timeline_events[:500],
            })

            missing_notes = [
                f"视频已拆解为 {len(extracted_audio_refs)} 条音轨、{len(extracted_subtitle_refs)} 条文本字幕、{len(extracted_frame_refs)} 张原分辨率代表帧，请结合下游跨模态发现与授权台账复核"
            ]
            if bitmap_subtitle_streams:
                missing_notes.append(f"检测到 {len(bitmap_subtitle_streams)} 条位图字幕流（PGS/VobSub），需要 OCR 路径复核")
            if not ocr_engine_used:
                missing_notes.append("未安装 RapidOCR，本次未对视频烧录花字/画面文字执行 OCR 检测")

            findings_by_asset.setdefault(asset.asset_id, []).append({
                "method": "video_cross_media_dispatch",
                "status": "needs_information",
                "risk": "needs_evidence",
                "location": {"start_ms": 0, "end_ms": duration_ms} if duration_ms > 0 else None,
                "evidence": {
                    "raw_score": None,
                    "calibrated_confidence": None,
                    "duration_ms": duration_ms,
                    "vfr_suspected": vfr_suspected,
                    "derived_audio_count": len(extracted_audio_refs),
                    "derived_subtitle_count": len(extracted_subtitle_refs),
                    "derived_frame_count": len(extracted_frame_refs),
                    "timeline_event_count": len(timeline_events),
                    "ocr_enabled": bool(ocr_engine_used),
                    "tool_versions": tool_versions,
                },
                "coverage": {
                    "database": "ffmpeg-cross-media-timeline",
                    "limitations": [
                        "视频流水线通过抽音轨、导字幕与按 PTS 重取全分辨率代表帧复用下游检测器，不修改原视频或擦除烧录文字",
                        "视觉样式聚类仅表示画面样式接近，不等同于字体鉴定或版权认定",
                    ],
                },
                "missing_evidence": missing_notes,
                "recommendations": [
                    "结合下方派生音轨（audio_inspect）、字幕文本（article_*）与原分辨率代表帧（image_inspect）逐项核对素材来源与授权凭证"
                ],
            })

        return WorkspaceDetectorResult(
            raw={
                "ffmpeg_build": build_info,
                "videos": raw_videos,
                "subtitles": raw_subtitles,
            },
            findings_by_asset=findings_by_asset,
            derived_assets=derived_assets,
            failed_asset_ids=sorted(set(failed_asset_ids)),
            errors=video_errors,
            warnings=video_warnings,
        )
