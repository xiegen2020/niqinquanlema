from __future__ import annotations

from fractions import Fraction
import hashlib
import importlib
from importlib import metadata as importlib_metadata
import os
from pathlib import Path
import re
import struct
from typing import TYPE_CHECKING, Any
import uuid
import wave

from .. import __version__
from ..inventory import sha256_file
from ..models import ComponentRecord, make_asset_id
from .audio_inspect import transcribe_audio_offline, whisper_capability_fingerprint
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .cli_tool import ToolMissingError, find_executable, run_cli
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
ASS_TIME_RE = re.compile(r"^(\d{1,2}):(\d{2}):(\d{2})\.(\d{2,3})$")


def _hms_to_ms(h: int, m: int, s: int, ms: int) -> int:
    return ((h * 3600) + (m * 60) + s) * 1000 + ms


def _parse_ass_time_ms(token: str) -> int | None:
    m = ASS_TIME_RE.match(token.strip())
    if not m:
        return None
    h, mn, s, frac = m.groups()
    ms = int(frac) * 10 if len(frac) == 2 else int(frac)
    return _hms_to_ms(int(h), int(mn), int(s), ms)


def _normalize_text(text: str) -> str:
    no_breaks = text.replace("\\N", " ").replace("\\n", " ").replace("\\h", " ")
    no_tags = re.sub(r"<[^>]+>", "", no_breaks)
    no_ass = re.sub(r"\{[^}]+\}", "", no_tags)
    return re.sub(r"\s+", " ", no_ass).strip()


def _parse_ass_ssa_builtin(raw_text: str) -> list[dict[str, Any]]:
    """Parse ASS/SSA [Events] Dialogue lines using stdlib only."""
    events: list[dict[str, Any]] = []
    start_col = 1
    end_col = 2
    text_col = 9
    in_events = False
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_events = line.lower() == "[events]"
            continue
        if in_events and line.lower().startswith("format:"):
            cols = [c.strip().lower() for c in line.split(":", 1)[1].split(",")]
            if "start" in cols:
                start_col = cols.index("start")
            if "end" in cols:
                end_col = cols.index("end")
            if "text" in cols:
                text_col = cols.index("text")
            continue
        if line.lower().startswith("dialogue:"):
            payload = line.split(":", 1)[1]
            parts = payload.split(",", text_col)
            if len(parts) <= max(start_col, end_col, text_col):
                continue
            s_ms = _parse_ass_time_ms(parts[start_col])
            e_ms = _parse_ass_time_ms(parts[end_col])
            if s_ms is None or e_ms is None:
                continue
            raw_body = parts[text_col].strip()
            norm = _normalize_text(raw_body)
            if norm:
                events.append({
                    "index": len(events),
                    "start_ms": s_ms,
                    "end_ms": e_ms,
                    "text_raw": raw_body,
                    "text_norm": norm,
                })
    return events


def parse_subtitle_file(path: Path) -> tuple[list[dict[str, Any]], str, str]:
    """Parse SRT/ASS/SSA/WebVTT via pysubs2 when installed, or built-in stdlib parser."""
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

    raw_text = path.read_text(encoding="utf-8-sig", errors="replace").replace("\r\n", "\n")
    if path.suffix.lower() in {".ass", ".ssa"} or "[events]" in raw_text.lower() or re.search(r"(?im)^dialogue:", raw_text):
        ass_events = _parse_ass_ssa_builtin(raw_text)
        if ass_events:
            return ass_events, "builtin-ass-parser", __version__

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

    safe_end_ms = max(0, duration_ms - 500) if duration_ms > 800 else max(0, duration_ms - 100)
    periodic = list(range(0, max(1, safe_end_ms + 1), max(500, interval_ms)))
    if safe_end_ms > 500 and (not periodic or safe_end_ms - periodic[-1] > 500):
        periodic.append(safe_end_ms)

    raw_points: list[tuple[int, str]] = [
        (min(p, safe_end_ms), "scene") for p in scene_pts_ms if 0 <= p <= duration_ms
    ]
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


_RAPIDOCR_ENGINE_CACHE: dict[str, Any] = {}


def _find_local_rapidocr_models() -> tuple[str | None, dict[str, str] | None, str | None]:
    """Locate strictly local RapidOCR ONNX models (det + rec) without allowing any auto-download."""
    custom_dir_raw = os.environ.get("RIGHTS_PRECHECK_RAPIDOCR_MODEL_DIR", "").strip()
    search_dirs: list[Path] = []
    if custom_dir_raw:
        search_dirs.append(Path(custom_dir_raw).expanduser())

    mod_obj = None
    mod_name: str | None = None
    try:
        mod_obj = importlib.import_module("rapidocr_onnxruntime")
        mod_name = "rapidocr_onnxruntime"
        pkg_models = Path(mod_obj.__file__).parent / "models"
        if pkg_models.is_dir():
            search_dirs.append(pkg_models)
    except Exception:
        pass

    for mdir in search_dirs:
        if not mdir.is_dir():
            continue
        onnx_files = sorted(mdir.glob("*.onnx"))
        det = next((f for f in onnx_files if "det" in f.name.lower()), None)
        rec = next((f for f in onnx_files if "rec" in f.name.lower()), None)
        cls_m = next((f for f in onnx_files if "cls" in f.name.lower()), None)
        if det and rec and mod_name:
            paths = {"det": str(det.resolve()), "rec": str(rec.resolve())}
            if cls_m:
                paths["cls"] = str(cls_m.resolve())
            return mod_name, paths, None

    if mod_name is None:
        return None, None, "rapidocr_onnxruntime_not_installed"
    return None, None, "rapidocr_local_onnx_models_missing"


def _rapidocr_capability_fingerprint() -> dict[str, Any]:
    mod_name, paths, reason = _find_local_rapidocr_models()
    pkg_ver: str | None = None
    if mod_name:
        try:
            pkg_ver = importlib_metadata.version(mod_name.replace("_", "-"))
        except importlib_metadata.PackageNotFoundError:
            pkg_ver = "installed"
    digest: str | None = None
    if paths:
        parts = []
        for k in sorted(paths):
            p = Path(paths[k])
            try:
                st = p.stat()
                parts.append(f"{k}:{p.name}:{st.st_size}:{st.st_mtime_ns}")
            except OSError:
                parts.append(f"{k}:{p.name}:err")
        digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]
    return {"ready": bool(mod_name and paths), "engine": mod_name, "version": pkg_ver, "models_digest": digest, "reason": reason}


def _try_rapidocr_on_frame(frame_path: Path) -> tuple[list[dict[str, Any]], str | None]:
    """Run RapidOCR strictly with verified local ONNX model paths (never triggers remote model downloads)."""
    mod_name, paths, _reason = _find_local_rapidocr_models()
    if not mod_name or not paths:
        return [], None
    cache_key = f"{mod_name}|{paths.get('det')}|{paths.get('rec')}|{paths.get('cls', '')}"
    try:
        engine = _RAPIDOCR_ENGINE_CACHE.get(cache_key)
        if engine is None:
            mod = importlib.import_module(mod_name)
            kwargs: dict[str, Any] = {
                "det_model_path": paths["det"],
                "rec_model_path": paths["rec"],
            }
            if "cls" in paths:
                kwargs["cls_model_path"] = paths["cls"]
            else:
                kwargs["use_cls"] = False
            engine = mod.RapidOCR(**kwargs)
            _RAPIDOCR_ENGINE_CACHE[cache_key] = engine
        res = engine(str(frame_path))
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
        return boxes_out, mod_name
    except Exception:
        return [], None


def _png_frame_dimensions(path: Path) -> tuple[int, int]:
    # FFmpeg writes PNG proxy frames. Read their IHDR without decoding the image again.
    with path.open("rb") as frame:
        header = frame.read(24)
    if len(header) != 24 or header[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR":
        raise ValueError(f"Invalid proxy frame PNG header: {path}")
    return struct.unpack(">II", header[16:])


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


_VOLUME_MEAN_RE = re.compile(r"mean_volume:\s*(-?[0-9]+(?:\.[0-9]+)?)\s*dB", re.IGNORECASE)
_VOLUME_MAX_RE = re.compile(r"max_volume:\s*(-?[0-9]+(?:\.[0-9]+)?)\s*dB", re.IGNORECASE)


def _wav_has_zero_samples(audio_path: Path) -> bool:
    """Return True when an extracted WAV file contains 0 audio sample frames (empty container audio track)."""
    try:
        with wave.open(str(audio_path), "rb") as wf:
            return wf.getnframes() <= 0
    except Exception:
        return False


def _probe_audio_volume_db(ffmpeg_bin: str, audio_path: Path) -> tuple[float | None, float | None]:
    """Measure mean/max volume (dB) via FFmpeg volumedetect (strictly file,pipe)."""
    res = run_cli(
        [
            ffmpeg_bin, "-v", "info", "-protocol_whitelist", "file,pipe",
            "-i", str(audio_path), "-af", "volumedetect", "-f", "null", "-",
        ],
        timeout_seconds=60.0,
    )
    combined = (res.stderr or "") + "\n" + (res.stdout or "")
    m_mean = _VOLUME_MEAN_RE.search(combined)
    m_max = _VOLUME_MAX_RE.search(combined)
    mean_db = float(m_mean.group(1)) if m_mean else None
    max_db = float(m_max.group(1)) if m_max else None
    return mean_db, max_db


def _unique_tmp(path: Path, suffix: str) -> Path:
    return path.with_name(f"{path.stem}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp{suffix}")


def _publish_content_addressed(tmp_path: Path, dest_dir: Path, prefix: str, suffix: str) -> tuple[Path, str]:
    """Publish a staged file atomically under its full SHA-256 content hash so concurrent runs never overwrite."""
    digest = sha256_file(tmp_path)
    final_path = dest_dir / f"{prefix}_{digest[:16]}{suffix}"
    tmp_path.replace(final_path)
    return final_path, f"sha256:{digest}"


def _run_ffmpeg_audio_filter(
    ffmpeg_bin: str,
    src_audio: Path,
    dest_dir: Path,
    prefix: str,
    af_expr: str,
    *,
    sample_rate: int = 44100,
    channels: int = 1,
) -> tuple[Path | None, str | None]:
    tmp_out = _unique_tmp(dest_dir / f"{prefix}.wav", ".wav")
    res = run_cli(
        [
            ffmpeg_bin, "-y", "-v", "error", "-protocol_whitelist", "file,pipe",
            "-i", str(src_audio),
            "-vn", "-af", af_expr, "-ac", str(channels), "-ar", str(sample_rate),
            str(tmp_out),
        ],
        timeout_seconds=180.0,
    )
    if (not res.timed_out) and res.returncode == 0 and tmp_out.is_file() and tmp_out.stat().st_size > 44:
        return _publish_content_addressed(tmp_out, dest_dir, prefix, ".wav")
    tmp_out.unlink(missing_ok=True)
    return None, None


def _find_local_demucs_repo() -> tuple[Path | None, str | None, str | None]:
    """Require an explicit local Demucs --repo directory with complete model YAML + weights (zero torch.hub downloads)."""
    repo_raw = os.environ.get("RIGHTS_PRECHECK_DEMUCS_REPO", "").strip()
    if not repo_raw:
        return None, None, "demucs_local_repo_not_configured"
    repo_dir = Path(repo_raw).expanduser()
    if not repo_dir.is_dir():
        return None, None, "demucs_local_repo_missing"
    yamls = sorted(repo_dir.glob("*.yaml"))
    weights = sorted(list(repo_dir.glob("*.th")) + list(repo_dir.glob("*.pt")))
    if not yamls or not weights:
        return None, None, "demucs_local_repo_incomplete"
    requested_model = os.environ.get("RIGHTS_PRECHECK_DEMUCS_MODEL", "").strip()
    if requested_model:
        if not (repo_dir / f"{requested_model}.yaml").is_file():
            return None, None, f"demucs_model_yaml_missing:{requested_model}"
        model_name = requested_model
    else:
        model_name = yamls[0].stem
    return repo_dir.resolve(), model_name, None


MAX_VIDEO_AUDIO_STREAMS = 8
SILENT_AUDIO_MAX_DB = -55.0
STEREO_SIDE_BGM_MIN_MAX_DB = -42.0


def _file_content_fingerprint(file_path: Path) -> str:
    """Stream every byte of YAML/checkpoint files into SHA-256 so any modification invalidates cache."""
    st = file_path.stat()
    h = hashlib.sha256()
    h.update(f"{file_path.name}:{st.st_size}:".encode("utf-8"))
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def _demucs_capability_fingerprint(enabled: bool) -> dict[str, Any]:
    if not enabled:
        return {"enabled": False}
    demucs_bin = find_executable(["demucs"], env_var="RIGHTS_PRECHECK_DEMUCS_BIN")
    try:
        pkg_ver = importlib_metadata.version("demucs")
    except importlib_metadata.PackageNotFoundError:
        pkg_ver = None
    bin_digest: str | None = None
    if demucs_bin:
        try:
            st = Path(demucs_bin).stat()
            bin_digest = f"{Path(demucs_bin).name}:{st.st_size}:{st.st_mtime_ns}"
        except OSError:
            bin_digest = str(demucs_bin)

    repo_dir, model_name, reason = _find_local_demucs_repo()
    digest: str | None = None
    if repo_dir is not None and model_name:
        parts: list[str] = [str(repo_dir), model_name]
        # Fingerprint selected YAML + all YAML/checkpoint file contents in the local repo
        for f in sorted(repo_dir.iterdir()):
            if f.is_file() and f.suffix.lower() in {".yaml", ".yml", ".th", ".pt", ".ckpt"}:
                try:
                    parts.append(f"{f.name}={_file_content_fingerprint(f)}")
                except OSError:
                    parts.append(f"{f.name}=err")
        digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]
    return {
        "enabled": True,
        "ready": bool(demucs_bin and repo_dir and model_name),
        "package_version": pkg_ver,
        "binary_sig": bin_digest,
        "model": model_name,
        "repo_digest": digest,
        "reason": reason if (repo_dir is None) else (None if demucs_bin else "demucs_not_installed"),
    }


def _try_offline_demucs_separation(
    src_audio: Path,
    out_dir: Path,
) -> tuple[Path | None, Path | None, str | None]:
    """Optional offline AI stem separation (Demucs) ONLY with an explicit local --repo; never downloads checkpoints."""
    demucs_bin = find_executable(["demucs"], env_var="RIGHTS_PRECHECK_DEMUCS_BIN")
    if not demucs_bin:
        return None, None, "demucs_not_installed"
    repo_dir, model_name, repo_err = _find_local_demucs_repo()
    if not repo_dir or not model_name:
        return None, None, repo_err or "demucs_local_repo_missing"
    sub_env = dict(os.environ)
    sub_env["HF_HUB_OFFLINE"] = "1"
    demucs_out = out_dir / f"demucs_stems_{uuid.uuid4().hex[:8]}"
    demucs_out.mkdir(parents=True, exist_ok=True)
    res = run_cli(
        [
            demucs_bin,
            "--repo", str(repo_dir),
            "-n", model_name,
            "--two-stems=vocals",
            "-o", str(demucs_out),
            str(src_audio),
        ],
        timeout_seconds=300.0,
        env=sub_env,
    )
    if res.timed_out or res.returncode != 0:
        return None, None, f"demucs_failed:{(res.stderr or res.stdout).strip()[:160]}"
    vocals = next(demucs_out.rglob("vocals.wav"), None)
    no_vocals = next(demucs_out.rglob("no_vocals.wav"), None)
    if vocals and vocals.is_file() and no_vocals and no_vocals.is_file():
        return vocals, no_vocals, None
    return None, None, "demucs_stems_missing"


class VideoPipelineDetector(Detector):
    """FFmpeg/ffprobe video stream inventory, denoised speech-vs-BGM audio isolation, subtitle export, union sampling, and full-res representative frame extraction."""

    def __init__(
        self,
        *,
        sample_interval_ms: int = 2000,
        max_representative_frames: int = 4,
        enable_stem_separation: bool = False,
    ) -> None:
        self.sample_interval_ms = max(500, int(sample_interval_ms))
        self.max_representative_frames = max(1, int(max_representative_frames))
        self.enable_stem_separation = bool(
            enable_stem_separation
            or os.environ.get("RIGHTS_PRECHECK_ENABLE_DEMUCS", "").strip().lower() in {"1", "true", "yes"}
        )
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
                "enable_stem_separation": self.enable_stem_separation,
                "whisper_fingerprint": whisper_capability_fingerprint(),
                "rapidocr_fingerprint": _rapidocr_capability_fingerprint(),
                "demucs_fingerprint": _demucs_capability_fingerprint(self.enable_stem_separation),
                "max_video_audio_streams": MAX_VIDEO_AUDIO_STREAMS,
            },
            rules_version="video-pipeline-2026-12-v14",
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
        if self.enable_stem_separation:
            records.append(ComponentRecord(
                name="demucs-optional-stem-separator",
                version="external-offline",
                role="model",
                code_license="MIT",
                asset_license="Unclear/Research-restricted pretrained weights (verify before commercial distribution)",
                source_url="https://github.com/adefossez/demucs",
                commercial_status="review_required",
                notes="仅在显式开启 --enable-stem-separation 时离线调用；默认使用纯 FFmpeg 免费降噪与声道频段隔离",
            ))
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
        tmp_png = _unique_tmp(out_png, ".png")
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
                if events:
                    sub_hash = asset.content_id.split(":", 1)[1] if ":" in asset.content_id else asset.content_id
                    sub_derived_dir = derived_base / sub_hash
                    sub_derived_dir.mkdir(parents=True, exist_ok=True)
                    tmp_sub_txt = _unique_tmp(sub_derived_dir / "standalone_subtitle.txt", ".txt")
                    tmp_sub_txt.write_text("\n".join(ev["text_norm"] for ev in events), encoding="utf-8")
                    plain_sub_txt, st_cid = _publish_content_addressed(
                        tmp_sub_txt, sub_derived_dir, "standalone_subtitle", ".txt"
                    )
                    st_container = "subtitle:dialogue_text"
                    st_path = f"{asset.path}#{st_container}"
                    st_asset_id = make_asset_id(st_path, st_container, st_cid)
                    derived_assets.append({
                        "asset_id": st_asset_id,
                        "content_id": st_cid,
                        "kind": "text",
                        "path": st_path,
                        "source_path": asset.path,
                        "container_path": st_container,
                        "parent_asset_id": asset.asset_id,
                        "location": {"start_ms": events[0]["start_ms"], "end_ms": events[-1]["end_ms"]},
                        "mime": "text/plain",
                        "size": plain_sub_txt.stat().st_size,
                        "metadata": {
                            "local_extracted_path": str(plain_sub_txt),
                            "subtitle_event_count": len(events),
                        },
                        "extraction": {
                            "tool": sub_tool,
                            "version": sub_ver,
                            "parameters": {},
                            "warnings": [],
                        },
                        "coverage": "out_of_scope",
                    })
                    sub_missing = ["字幕文本已解析时间轴并派生文本送入下游查重，请核验台词/翻译脚本及引用来源授权"]
                    sub_recs = ["结合文章相似度与授权台账核验字幕文本版权与翻译授权"]
                    sub_risk = "needs_evidence"
                else:
                    sub_missing = ["未能从字幕文件中解析出有效时间轴对白（subtitle_event_count=0），可能为空文件、损坏文件或不受支持的字幕格式"]
                    sub_recs = ["人工检查字幕文件格式与编码，或安装 pysubs2 后重新扫描"]
                    sub_risk = "medium"
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "subtitle_timeline_parse",
                    "status": "needs_information",
                    "risk": sub_risk,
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
                    "missing_evidence": sub_missing,
                    "recommendations": sub_recs,
                })
                continue

            if not ffmpeg_bin or not ffprobe_bin:
                raise ToolMissingError("ffmpeg/ffprobe executable not found on PATH")

            try:
                probe = ffprobe_media(item.absolute_path)
            except Exception as exc:
                failed_asset_ids.append(asset.asset_id)
                err_msg = f"ffprobe 探测视频失败（文件可能损坏或格式不支持）：{exc}"
                video_errors.append({
                    "code": "video_probe_failed",
                    "path": asset.path,
                    "message": err_msg[:260],
                    "retryable": True,
                })
                raw_videos.append({"asset_id": asset.asset_id, "path": asset.path, "error": err_msg})
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "video_probe",
                    "status": "not_detectable",
                    "risk": "not_assessable",
                    "missing_evidence": [err_msg],
                    "recommendations": ["确认视频文件未损坏且编码有效后重新扫描"],
                })
                continue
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

            full_video_hash = asset.content_id.split(":", 1)[1] if ":" in asset.content_id else asset.content_id
            video_derived_dir = derived_base / full_video_hash
            video_derived_dir.mkdir(parents=True, exist_ok=True)
            video_work_dir = run_ctx.work_dir / full_video_hash[:16]
            video_work_dir.mkdir(parents=True, exist_ok=True)

            timeline_events: list[dict[str, Any]] = []
            bitmap_subtitle_streams: list[dict[str, Any]] = []
            extracted_audio_refs: list[str] = []
            extracted_subtitle_refs: list[str] = []
            extracted_frame_refs: list[str] = []
            audio_isolations: list[dict[str, Any]] = []
            tool_versions: dict[str, str] = {"ffmpeg": str(build_info.get("version"))}

            # 1. Process ALL audio streams independently (up to safety cap) with denoised narration-speech vs song/BGM isolation
            if len(audio_streams) > MAX_VIDEO_AUDIO_STREAMS:
                video_warnings.append({
                    "code": "audio_streams_truncated",
                    "detector": self.detector_id,
                    "path": asset.path,
                    "message": f"视频包含 {len(audio_streams)} 条音频流，超过单视频安全处理上限 {MAX_VIDEO_AUDIO_STREAMS}，超限音频流未纳入检测",
                })

            for a_stream in audio_streams[:MAX_VIDEO_AUDIO_STREAMS]:
                a_idx = int(a_stream.get("index", 0))
                a_tags = a_stream.get("tags") if isinstance(a_stream.get("tags"), dict) else {}
                fmt_tags = fmt.get("tags") if isinstance(fmt.get("tags"), dict) else {}
                a_lang = str(a_tags.get("language") or a_tags.get("LANGUAGE") or "").strip() or None
                a_title = str(a_tags.get("title") or a_tags.get("TITLE") or "").strip() or None
                a_src_license = (
                    str(a_tags.get("license") or a_tags.get("LICENSE") or fmt_tags.get("license") or fmt_tags.get("LICENSE") or "").strip()
                    or None
                )
                a_src_copyright = (
                    str(a_tags.get("copyright") or a_tags.get("COPYRIGHT") or fmt_tags.get("copyright") or fmt_tags.get("COPYRIGHT") or "").strip()
                    or None
                )
                orig_channels = int(a_stream.get("channels") or 1)
                extract_ac = "2" if orig_channels >= 2 else "1"
                tmp_audio = _unique_tmp(video_derived_dir / f"audio_stream_{a_idx}.wav", ".wav")
                a_res = run_cli(
                    [
                        ffmpeg_bin, "-y", "-v", "error", "-protocol_whitelist", "file,pipe",
                        "-i", str(item.absolute_path),
                        "-map", f"0:{a_idx}", "-vn", "-ac", extract_ac, "-ar", "44100", str(tmp_audio),
                    ],
                    timeout_seconds=180.0,
                )
                if a_res.timed_out or a_res.returncode != 0 or not tmp_audio.is_file():
                    tmp_audio.unlink(missing_ok=True)
                    failed_asset_ids.append(asset.asset_id)
                    video_errors.append({
                        "code": "audio_extract_failed",
                        "path": f"{asset.path}#stream:audio:{a_idx}",
                        "message": f"ffmpeg audio extraction failed for stream {a_idx}: {(a_res.stderr or a_res.stdout)[:240]}",
                        "retryable": True,
                    })
                    continue
                audio_out, orig_audio_cid = _publish_content_addressed(
                    tmp_audio, video_derived_dir, f"audio_stream_{a_idx}", ".wav"
                )

                narration_out: Path | None = None
                narration_cid: str | None = None
                bgm_out: Path | None = None
                bgm_cid: str | None = None
                separation_method = "none"
                isolation_notes: list[str] = []
                side_mean_db: float | None = None
                side_max_db: float | None = None
                mid_mean_db: float | None = None
                side_bgm_skipped_low_energy = False
                pure_speech_like = False
                orig_mean_db, orig_max_db = _probe_audio_volume_db(ffmpeg_bin, audio_out)
                is_empty_audio = _wav_has_zero_samples(audio_out) or (orig_max_db is None and orig_mean_db is None)
                is_silent_audio = (not is_empty_audio) and orig_max_db is not None and orig_max_db <= SILENT_AUDIO_MAX_DB

                if is_empty_audio:
                    separation_method = "empty_audio_track"
                    isolation_notes.append(
                        f"[stream:{a_idx}] 音轨无有效解码采样（0 samples / 空音轨），跳过派生音频与商业音乐清权派发"
                    )
                    audio_isolations.append({
                        "stream_index": a_idx,
                        "stream_language": a_lang,
                        "stream_title": a_title,
                        "original_channels": orig_channels,
                        "separation_method": separation_method,
                        "audio_empty": True,
                        "audio_silent": True,
                        "silent_skipped": True,
                        "side_bgm_skipped_low_energy": False,
                        "orig_mean_db": None,
                        "orig_max_db": None,
                        "mid_mean_db": None,
                        "side_mean_db": None,
                        "side_max_db": None,
                        "narration_asr_status": "empty_audio",
                        "narration_asr_truncated": False,
                        "narration_asr_covered_end_ms": None,
                        "narration_transcript_dispatched": False,
                        "notes": isolation_notes,
                        "original_mixed_path": str(audio_out),
                    })
                    continue

                if is_silent_audio:
                    separation_method = "silent_audio_track"
                    mid_mean_db = orig_mean_db
                    isolation_notes.append(
                        f"[stream:{a_idx}] 音轨接近纯静音（max={orig_max_db:.1f}dB <= {SILENT_AUDIO_MAX_DB:.0f}dB），跳过解说/配乐分离与商业音乐清权派发"
                    )
                    narration_asr_status = "silent_audio"
                    narration_asr_truncated = False
                    narration_asr_covered_end_ms = None
                    narration_transcript_dispatched = False
                    audio_isolations.append({
                        "stream_index": a_idx,
                        "stream_language": a_lang,
                        "stream_title": a_title,
                        "original_channels": orig_channels,
                        "separation_method": separation_method,
                        "audio_empty": False,
                        "audio_silent": True,
                        "silent_skipped": True,
                        "side_bgm_skipped_low_energy": False,
                        "orig_mean_db": orig_mean_db,
                        "orig_max_db": orig_max_db,
                        "mid_mean_db": mid_mean_db,
                        "side_mean_db": None,
                        "side_max_db": None,
                        "narration_asr_status": narration_asr_status,
                        "narration_asr_truncated": False,
                        "narration_asr_covered_end_ms": None,
                        "narration_transcript_dispatched": False,
                        "notes": isolation_notes,
                        "original_mixed_path": str(audio_out),
                    })
                    continue

                # Optional AI stem separation (Demucs) ONLY with explicit local --repo (never downloads checkpoints)
                demucs_used = False
                if self.enable_stem_separation:
                    d_vocals, d_no_vocals, d_err = _try_offline_demucs_separation(audio_out, video_work_dir)
                    if d_vocals and d_no_vocals:
                        narration_out, narration_cid = _run_ffmpeg_audio_filter(
                            ffmpeg_bin, d_vocals, video_derived_dir, f"narration_speech_stream_{a_idx}",
                            "highpass=f=100,lowpass=f=3600,afftdn=nf=-25",
                            sample_rate=16000, channels=1,
                        )
                        bgm_out, bgm_cid = _run_ffmpeg_audio_filter(
                            ffmpeg_bin, d_no_vocals, video_derived_dir, f"music_bgm_stream_{a_idx}",
                            "afftdn=nf=-28",
                            sample_rate=44100, channels=2,
                        )
                        if narration_out and bgm_out:
                            demucs_used = True
                            separation_method = "demucs_offline_two_stems+ffmpeg_afftdn"
                            tool_versions["audio_isolation"] = "demucs+ffmpeg-afftdn"
                            isolation_notes.append(f"[stream:{a_idx}] 使用本地离线 Demucs 深度人声/伴奏分离 + FFmpeg 降噪")
                    elif d_err:
                        isolation_notes.append(f"[stream:{a_idx}] 可选 Demucs 未启用/失败（{d_err}），已自动回退至免费内置 FFmpeg 声道频段隔离")

                # Default free zero-extra-dep FFmpeg denoising & speech/BGM isolation
                if not demucs_used:
                    nar_af = (
                        "pan=mono|c0=0.5*c0+0.5*c1,highpass=f=100,lowpass=f=3600,afftdn=nf=-25"
                        if orig_channels >= 2
                        else "highpass=f=100,lowpass=f=3600,afftdn=nf=-25"
                    )
                    narration_out, narration_cid = _run_ffmpeg_audio_filter(
                        ffmpeg_bin, audio_out, video_derived_dir, f"narration_speech_stream_{a_idx}",
                        nar_af, sample_rate=16000, channels=1,
                    )
                    mid_mean_db, _ = _probe_audio_volume_db(ffmpeg_bin, narration_out) if narration_out else (None, None)

                    if orig_channels >= 2:
                        side_path, side_cid = _run_ffmpeg_audio_filter(
                            ffmpeg_bin, audio_out, video_derived_dir, f"music_bgm_side_stream_{a_idx}",
                            "pan=mono|c0=0.5*c0-0.5*c1,afftdn=nf=-28",
                            sample_rate=44100, channels=1,
                        )
                        if side_path and side_cid:
                            side_mean_db, side_max_db = _probe_audio_volume_db(ffmpeg_bin, side_path)
                            if side_max_db is not None and side_max_db > STEREO_SIDE_BGM_MIN_MAX_DB:
                                bgm_out, bgm_cid = side_path, side_cid
                                separation_method = "ffmpeg_ms_stereo_phase_isolation"
                                tool_versions["audio_isolation"] = "ffmpeg-ms-phase+afftdn"
                                isolation_notes.append(
                                    f"[stream:{a_idx}] 立体声 M/S 声道隔离成功：中置解说人声轨（100-3600Hz + afftdn 降噪）与侧声道歌曲/BGM 伴奏轨已分离（Side max={side_max_db:.1f}dB）"
                                )
                            else:
                                # Pure center speech/interview or pseudo-stereo quantization noise (<= -42.0 dB): do not emit music_bgm
                                bgm_out, bgm_cid = None, None
                                side_bgm_skipped_low_energy = True
                                pure_speech_like = True
                                separation_method = "ffmpeg_ms_center_speech_only"
                                tool_versions["audio_isolation"] = "ffmpeg-ms-center-speech+afftdn"
                                side_desc = f"{side_max_db:.1f}dB" if side_max_db is not None else "unknown"
                                isolation_notes.append(
                                    f"[stream:{a_idx}] 立体声侧声道能量过低（Side max={side_desc} <= {STEREO_SIDE_BGM_MIN_MAX_DB:.1f}dB，疑似纯中置人声/访谈或伪立体声量化底噪），已跳过派生 music_bgm 音轨并标记为 pure_speech_like"
                                )
                    else:
                        bgm_out, bgm_cid = _run_ffmpeg_audio_filter(
                            ffmpeg_bin, audio_out, video_derived_dir, f"music_bgm_band_stream_{a_idx}",
                            "afftdn=nf=-28,equalizer=f=1000:t=q:w=1.2:g=-6",
                            sample_rate=44100, channels=1,
                        )
                        separation_method = "ffmpeg_mono_denoise_band_isolation"
                        tool_versions["audio_isolation"] = "ffmpeg-band-denoise"
                        isolation_notes.append(
                            f"[stream:{a_idx}] 原视频为单声道音轨，已执行 FFmpeg 降噪与频段分流（解说 100-3600Hz / BGM 全频带人声衰减）；单声道纯滤波存在混叠残留，关键商用视频建议人工复核或配置本地 Demucs"
                        )

                    if not narration_out or (not bgm_out and not side_bgm_skipped_low_energy):
                        separation_method = "fallback_unseparated_mixed"
                        isolation_notes.append(f"[stream:{a_idx}] 音频隔离滤镜未能完整产出双轨，已回退使用原始混音音轨")

                # Always dispatch original mixed recording so full-recording Chromaprint & centered singing are never lost!
                orig_container = f"stream:audio:{a_idx}"
                orig_path = f"{asset.path}#{orig_container}"
                orig_asset_id = make_asset_id(orig_path, orig_container, orig_audio_cid)
                extracted_audio_refs.append(orig_asset_id)
                orig_derived_entry: dict[str, Any] = {
                    "asset_id": orig_asset_id,
                    "content_id": orig_audio_cid,
                    "kind": "audio",
                    "path": orig_path,
                    "source_path": asset.path,
                    "container_path": orig_container,
                    "parent_asset_id": asset.asset_id,
                    "location": {"start_ms": 0, "end_ms": duration_ms},
                    "mime": "audio/wav",
                    "size": audio_out.stat().st_size,
                    "metadata": {
                        "local_extracted_path": str(audio_out),
                        "stream_index": a_idx,
                        "stream_language": a_lang,
                        "stream_title": a_title,
                        "source_stream_license": a_src_license,
                        "source_stream_copyright": a_src_copyright,
                        "codec_orig": a_stream.get("codec_name"),
                        "time_base": a_stream.get("time_base"),
                        "audio_role": "mixed_original",
                        "derived_from_video": True,
                        "separation_method": separation_method,
                        "original_channels": orig_channels,
                        "pure_speech_like": pure_speech_like,
                    },
                    "extraction": {
                        "tool": "ffmpeg",
                        "version": str(build_info.get("version")),
                        "parameters": {"single_pass": True, "stream_index": a_idx, "audio_role": "mixed_original"},
                        "warnings": [],
                    },
                    "coverage": "out_of_scope",
                }
                derived_assets.append(orig_derived_entry)

                narration_asr_status = "not_attempted"
                narration_asr_truncated = False
                narration_asr_covered_end_ms: int | None = None
                narration_transcript_dispatched = False

                # Register supplementary isolated tracks (narration_speech, and music_bgm when side energy passes threshold)
                if separation_method != "fallback_unseparated_mixed" and narration_out and narration_cid and (
                    (bgm_out and bgm_cid) or side_bgm_skipped_low_energy
                ):
                    nar_asr = transcribe_audio_offline(narration_out)
                    raw_asr_status = str(nar_asr.get("status") or "unknown")
                    narration_asr_truncated = bool(nar_asr.get("truncated"))
                    narration_asr_covered_end_ms = nar_asr.get("covered_end_ms")
                    nar_segments = nar_asr.get("segments") if raw_asr_status in {"ok", "ok_truncated"} else []
                    if raw_asr_status == "ok" and not nar_segments:
                        narration_asr_status = "empty_speech"
                    else:
                        narration_asr_status = raw_asr_status

                    # Do NOT label centered mono choir/music as pure_speech_like when ASR yields zero coherent speech segments
                    if side_bgm_skipped_low_energy and raw_asr_status not in {"local_model_not_cached", "error", "not_attempted"} and not nar_segments:
                        pure_speech_like = False
                        orig_derived_entry["metadata"]["pure_speech_like"] = False
                        isolation_notes.append(
                            f"[stream:{a_idx}] 侧声道能量虽低于阈值但中置轨未识别到有效口播语句（疑似单声道音乐/合唱或无对白），已取消 pure_speech_like 标记"
                        )

                    if nar_segments:
                        tmp_nar_txt = _unique_tmp(video_derived_dir / f"narration_transcript_stream_{a_idx}.txt", ".txt")
                        tmp_nar_txt.write_text(
                            "\n".join(str(seg.get("text", "")).strip() for seg in nar_segments if seg.get("text")),
                            encoding="utf-8",
                        )
                        nar_txt_out, nt_cid = _publish_content_addressed(
                            tmp_nar_txt, video_derived_dir, f"narration_transcript_stream_{a_idx}", ".txt"
                        )
                        nt_container = f"stream:narration_transcript:{a_idx}"
                        nt_path = f"{asset.path}#{nt_container}"
                        nt_asset_id = make_asset_id(nt_path, nt_container, nt_cid)
                        extracted_subtitle_refs.append(nt_asset_id)
                        narration_transcript_dispatched = True
                        tool_versions["narration_asr"] = f"faster-whisper@{nar_asr.get('model_id')}"
                        transcript_end_ms = (
                            min(duration_ms, int(narration_asr_covered_end_ms))
                            if isinstance(narration_asr_covered_end_ms, int) and narration_asr_covered_end_ms > 0
                            else duration_ms
                        )
                        if narration_asr_truncated:
                            video_warnings.append({
                                "code": "narration_transcript_truncated",
                                "detector": self.detector_id,
                                "path": nt_path,
                                "message": f"音轨 {a_idx} 解说转写达到分段上限，仅覆盖 0ms-{transcript_end_ms}ms，后续解说词未纳入文章查重",
                            })
                        derived_assets.append({
                            "asset_id": nt_asset_id,
                            "content_id": nt_cid,
                            "kind": "text",
                            "path": nt_path,
                            "source_path": asset.path,
                            "container_path": nt_container,
                            "parent_asset_id": asset.asset_id,
                            "location": {"start_ms": 0, "end_ms": transcript_end_ms},
                            "mime": "text/plain",
                            "size": nar_txt_out.stat().st_size,
                            "metadata": {
                                "local_extracted_path": str(nar_txt_out),
                                "stream_index": a_idx,
                                "stream_language": a_lang,
                                "stream_title": a_title,
                                "source_role": "narration_speech_transcript",
                                "segment_count": len(nar_segments),
                                "truncated": narration_asr_truncated,
                                "covered_end_ms": narration_asr_covered_end_ms,
                            },
                            "extraction": {
                                "tool": "ffmpeg+faster-whisper-offline",
                                "version": str(nar_asr.get("model_id") or "local"),
                                "parameters": {"separation_method": separation_method, "stream_index": a_idx},
                                "warnings": (
                                    [f"truncated_at_{transcript_end_ms}ms"] if narration_asr_truncated else []
                                ),
                            },
                            "coverage": "out_of_scope",
                        })
                        for seg in nar_segments:
                            timeline_events.append({
                                "event_id": f"nar_{a_idx}_{seg['index']}",
                                "asset_id": asset.asset_id,
                                "source": "narration_asr",
                                "stream_id": a_idx,
                                "scene_id": None,
                                "start_ms": seg["start_ms"],
                                "end_ms": seg["end_ms"],
                                "pts_ms": seg["start_ms"],
                                "text_raw": seg["text"],
                                "text_norm": _normalize_text(seg["text"]),
                                "bbox_norm": None,
                                "ocr_conf": None,
                                "style_cluster_id": None,
                                "frame_refs": [],
                                "audio_match_refs": [],
                                "tool_versions": tool_versions,
                            })
                    else:
                        video_warnings.append({
                            "code": "narration_transcript_not_dispatched",
                            "detector": self.detector_id,
                            "path": f"{asset.path}#stream:audio:{a_idx}",
                            "message": f"音轨 {a_idx} 解说人声轨未生成可派发的转写文本（ASR 状态：{narration_asr_status}），下游文章查重未覆盖解说词",
                        })

                    supplementary_tracks: list[tuple[str, Path, str, str]] = [
                        ("narration_speech", narration_out, narration_cid, f"stream:audio:{a_idx}:narration_speech"),
                    ]
                    if bgm_out and bgm_cid and not side_bgm_skipped_low_energy:
                        supplementary_tracks.append(
                            ("music_bgm", bgm_out, bgm_cid, f"stream:audio:{a_idx}:music_bgm")
                        )
                    for role_name, track_file, t_cid, track_tag in supplementary_tracks:
                        t_path = f"{asset.path}#{track_tag}"
                        t_asset_id = make_asset_id(t_path, track_tag, t_cid)
                        extracted_audio_refs.append(t_asset_id)
                        track_meta: dict[str, Any] = {
                            "local_extracted_path": str(track_file),
                            "stream_index": a_idx,
                            "stream_language": a_lang,
                            "stream_title": a_title,
                            "source_stream_license": a_src_license,
                            "source_stream_copyright": a_src_copyright,
                            "codec_orig": a_stream.get("codec_name"),
                            "time_base": a_stream.get("time_base"),
                            "audio_role": role_name,
                            "derived_from_video": True,
                            "separation_method": separation_method,
                            "noise_reduced": True,
                            "original_channels": orig_channels,
                        }
                        if role_name == "narration_speech":
                            track_meta["narration_asr_status"] = narration_asr_status
                            track_meta["narration_asr_truncated"] = narration_asr_truncated
                            track_meta["narration_asr_covered_end_ms"] = narration_asr_covered_end_ms
                            track_meta["narration_transcript_dispatched"] = narration_transcript_dispatched
                            if nar_segments:
                                track_meta["pre_extracted_transcript"] = nar_segments
                        derived_assets.append({
                            "asset_id": t_asset_id,
                            "content_id": t_cid,
                            "kind": "audio",
                            "path": t_path,
                            "source_path": asset.path,
                            "container_path": track_tag,
                            "parent_asset_id": asset.asset_id,
                            "location": {"start_ms": 0, "end_ms": duration_ms},
                            "mime": "audio/wav",
                            "size": track_file.stat().st_size,
                            "metadata": track_meta,
                            "extraction": {
                                "tool": "ffmpeg",
                                "version": str(build_info.get("version")),
                                "parameters": {
                                    "stream_index": a_idx,
                                    "audio_role": role_name,
                                    "separation_method": separation_method,
                                },
                                "warnings": isolation_notes if role_name == "music_bgm" else [],
                            },
                            "coverage": "out_of_scope",
                        })
                else:
                    video_warnings.append({
                        "code": "narration_transcript_not_dispatched",
                        "detector": self.detector_id,
                        "path": f"{asset.path}#stream:audio:{a_idx}",
                        "message": f"音轨 {a_idx} 音频隔离失败并回退原始混音，未生成解说转写文本",
                    })

                audio_isolations.append({
                    "stream_index": a_idx,
                    "stream_language": a_lang,
                    "stream_title": a_title,
                    "original_channels": orig_channels,
                    "separation_method": separation_method,
                    "audio_empty": False,
                    "audio_silent": False,
                    "silent_skipped": False,
                    "side_bgm_skipped_low_energy": side_bgm_skipped_low_energy,
                    "orig_mean_db": orig_mean_db,
                    "orig_max_db": orig_max_db,
                    "mid_mean_db": mid_mean_db,
                    "side_mean_db": side_mean_db,
                    "side_max_db": side_max_db,
                    "narration_asr_status": narration_asr_status,
                    "narration_asr_truncated": narration_asr_truncated,
                    "narration_asr_covered_end_ms": narration_asr_covered_end_ms,
                    "narration_transcript_dispatched": narration_transcript_dispatched,
                    "notes": isolation_notes,
                    "original_mixed_path": str(audio_out),
                })

            audio_isolation_info = audio_isolations[0] if audio_isolations else {}

            # 2. Export & parse text subtitle streams; render bitmap subtitles onto canvas for offline OCR
            for sub in subtitle_streams:
                s_idx = int(sub.get("index", 0))
                s_tags = sub.get("tags") if isinstance(sub.get("tags"), dict) else {}
                s_lang = str(s_tags.get("language") or s_tags.get("LANGUAGE") or "").strip() or None
                s_title = str(s_tags.get("title") or s_tags.get("TITLE") or "").strip() or None
                codec = str(sub.get("codec_name") or "").lower()
                if codec in BITMAP_SUBTITLE_CODECS:
                    bmp_dir = video_work_dir / f"bitmap_sub_{s_idx}"
                    bmp_dir.mkdir(parents=True, exist_ok=True)
                    dur_sec = max(1.0, min(600.0, float(duration_ms) / 1000.0 if duration_ms > 0 else 10.0))
                    pattern_png = bmp_dir / "sub_%03d.png"
                    bmp_sample_fps = 0.5
                    bmp_max_frames = 12
                    bmp_res = run_cli(
                        [
                            ffmpeg_bin, "-y", "-v", "error", "-protocol_whitelist", "file,pipe,lavfi",
                            "-f", "lavfi", "-i", f"color=c=black:s=1280x720:d={dur_sec:.2f}",
                            "-i", str(item.absolute_path),
                            "-filter_complex", f"[0:v][1:{s_idx}]overlay=(W-w)/2:H-h:shortest=1,fps={bmp_sample_fps}",
                            "-frames:v", str(bmp_max_frames), str(pattern_png),
                        ],
                        timeout_seconds=90.0,
                    )
                    bmp_lines: list[str] = []
                    bmp_engine: str | None = None
                    bmp_frame_count = 0
                    if not bmp_res.timed_out and bmp_res.returncode == 0:
                        png_frames = sorted(bmp_dir.glob("sub_*.png"))
                        bmp_frame_count = len(png_frames)
                        for f_idx, png_frame in enumerate(png_frames):
                            boxes, eng = _try_rapidocr_on_frame(png_frame)
                            if eng:
                                bmp_engine = eng
                            frame_text = " ".join(b["text_norm"] for b in boxes if b.get("text_norm")).strip()
                            confs = [float(b["ocr_conf"]) for b in boxes if isinstance(b.get("ocr_conf"), (int, float))]
                            mean_conf = round(sum(confs) / len(confs), 4) if confs else None
                            if frame_text and (not bmp_lines or bmp_lines[-1] != frame_text):
                                bmp_lines.append(frame_text)
                                timeline_events.append({
                                    "event_id": f"bmpsub_{s_idx}_{f_idx}",
                                    "asset_id": asset.asset_id,
                                    "source": "bitmap_subtitle_ocr",
                                    "stream_id": s_idx,
                                    "scene_id": None,
                                    "start_ms": f_idx * 2000,
                                    "end_ms": min(duration_ms or (f_idx + 1) * 2000, (f_idx + 1) * 2000),
                                    "pts_ms": f_idx * 2000,
                                    "timing_basis": "sampled_frame_pts",
                                    "text_raw": frame_text,
                                    "text_norm": _normalize_text(frame_text),
                                    "bbox_norm": None,
                                    "ocr_conf": mean_conf,
                                    "style_cluster_id": None,
                                    "frame_refs": [],
                                    "audio_match_refs": extracted_audio_refs,
                                    "tool_versions": tool_versions,
                                })
                    bmp_status = "ocr_extracted" if bmp_lines else ("ocr_empty" if bmp_engine else "ocr_unavailable_or_render_failed")
                    if bmp_lines:
                        tmp_bmp_txt = _unique_tmp(video_derived_dir / f"bitmap_subtitle_stream_{s_idx}.txt", ".txt")
                        tmp_bmp_txt.write_text("\n".join(bmp_lines), encoding="utf-8")
                        plain_bmp, bt_cid = _publish_content_addressed(
                            tmp_bmp_txt, video_derived_dir, f"bitmap_subtitle_stream_{s_idx}", ".txt"
                        )
                        bt_container = f"stream:bitmap_subtitle_ocr:{s_idx}"
                        bt_path = f"{asset.path}#{bt_container}"
                        bt_asset_id = make_asset_id(bt_path, bt_container, bt_cid)
                        extracted_subtitle_refs.append(bt_asset_id)
                        derived_assets.append({
                            "asset_id": bt_asset_id,
                            "content_id": bt_cid,
                            "kind": "text",
                            "path": bt_path,
                            "source_path": asset.path,
                            "container_path": bt_container,
                            "parent_asset_id": asset.asset_id,
                            "location": {"start_ms": 0, "end_ms": duration_ms},
                            "mime": "text/plain",
                            "size": plain_bmp.stat().st_size,
                            "metadata": {
                                "local_extracted_path": str(plain_bmp),
                                "stream_index": s_idx,
                                "stream_language": s_lang,
                                "stream_title": s_title,
                                "subtitle_codec": codec,
                                "subtitle_event_count": len(bmp_lines),
                                "ocr_sample_fps": bmp_sample_fps,
                                "ocr_max_frames": bmp_max_frames,
                                "ocr_frame_count": bmp_frame_count,
                                "ocr_timing_basis": "sampled_frame_pts",
                            },
                            "extraction": {
                                "tool": f"ffmpeg+{bmp_engine or 'rapidocr'}",
                                "version": str(build_info.get("version")),
                                "parameters": {
                                    "stream_index": s_idx,
                                    "bitmap_subtitle": True,
                                    "sample_fps": bmp_sample_fps,
                                    "max_frames": bmp_max_frames,
                                },
                                "warnings": [],
                            },
                            "coverage": "out_of_scope",
                        })
                    bitmap_subtitle_streams.append({
                        "stream_index": s_idx,
                        "stream_language": s_lang,
                        "stream_title": s_title,
                        "codec": codec,
                        "ocr_status": bmp_status,
                        "ocr_line_count": len(bmp_lines),
                        "ocr_engine": bmp_engine,
                        "ocr_sample_fps": bmp_sample_fps,
                        "ocr_max_frames": bmp_max_frames,
                        "ocr_frame_count": bmp_frame_count,
                        "ocr_timing_basis": "sampled_frame_pts",
                    })
                    continue
                if codec in TEXT_SUBTITLE_CODECS or not codec:
                    tmp_srt = _unique_tmp(video_derived_dir / f"subtitle_stream_{s_idx}.srt", ".srt")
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
                    srt_out, _srt_cid = _publish_content_addressed(
                        tmp_srt, video_derived_dir, f"subtitle_stream_{s_idx}", ".srt"
                    )
                    if srt_out.is_file() and srt_out.stat().st_size > 0:
                        events, sub_tool, sub_ver = parse_subtitle_file(srt_out)
                        tool_versions["subtitle_parser"] = f"{sub_tool}@{sub_ver}"
                        tmp_txt = _unique_tmp(video_derived_dir / f"subtitle_stream_{s_idx}.txt", ".txt")
                        tmp_txt.write_text("\n".join(ev["text_norm"] for ev in events), encoding="utf-8")
                        plain_txt, t_cid = _publish_content_addressed(
                            tmp_txt, video_derived_dir, f"subtitle_stream_{s_idx}", ".txt"
                        )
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
                                "stream_language": s_lang,
                                "stream_title": s_title,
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
                    if not boxes:
                        continue
                    try:
                        proxy_w, proxy_h = _png_frame_dimensions(proxy_frame)
                    except (OSError, ValueError):
                        continue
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
                            "frame_width": proxy_w,
                            "frame_height": proxy_h,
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
            chosen_by_pts: dict[int, dict[str, Any]] = {}
            seen_styles: set[str] = set()
            for ev in ocr_events:
                style = str(ev.get("style_cluster_id") or "default")
                if style not in seen_styles:
                    pts_val = int(ev["pts_ms"])
                    existing_pick = chosen_by_pts.get(pts_val)
                    if existing_pick is not None:
                        seen_styles.add(style)
                        if f"ocr:{style}" not in existing_pick["reason"]:
                            existing_pick["reason"] = f"{existing_pick['reason']}+ocr:{style}"
                    elif len(chosen_pts) < self.max_representative_frames:
                        seen_styles.add(style)
                        pick_obj = {"pts_ms": pts_val, "scene_id": ev["scene_id"], "reason": f"ocr:{style}"}
                        chosen_pts.append(pick_obj)
                        chosen_by_pts[pts_val] = pick_obj
            for pt in sample_points:
                if len(chosen_pts) >= self.max_representative_frames:
                    break
                if all(abs(int(pt["pts_ms"]) - c["pts_ms"]) >= 500 for c in chosen_pts):
                    pts_val = int(pt["pts_ms"])
                    pick_obj = {"pts_ms": pts_val, "scene_id": pt["scene_id"], "reason": pt["source"]}
                    chosen_pts.append(pick_obj)
                    chosen_by_pts[pts_val] = pick_obj
            chosen_pts.sort(key=lambda c: c["pts_ms"])

            for f_idx, pick in enumerate(chosen_pts):
                pts_ms = int(pick["pts_ms"])
                staged_frame = _unique_tmp(video_work_dir / f"frame_{f_idx:02d}_{pts_ms}ms.png", ".png")
                # Always regenerate atomically from original video and publish by content SHA-256
                effective_pts = pts_ms
                extracted_ok = self._extract_full_res_frame(ffmpeg_bin, item.absolute_path, pts_ms, staged_frame)
                if (not extracted_ok or not staged_frame.is_file()) and pts_ms > 0:
                    # Near-EOF container vs video-stream duration skew fallback: step back to earlier valid PTS
                    for fallback_pts in (max(0, pts_ms - 1000), max(0, pts_ms // 2), 0):
                        if fallback_pts == effective_pts:
                            continue
                        staged_frame.unlink(missing_ok=True)
                        if self._extract_full_res_frame(ffmpeg_bin, item.absolute_path, fallback_pts, staged_frame):
                            effective_pts = fallback_pts
                            extracted_ok = True
                            break
                if not extracted_ok or not staged_frame.is_file():
                    staged_frame.unlink(missing_ok=True)
                    if extracted_frame_refs:
                        video_warnings.append({
                            "code": "frame_extract_eof_skipped",
                            "detector": self.detector_id,
                            "path": f"{asset.path}#frame:pts_{pts_ms}ms",
                            "message": f"ffmpeg skipped near-EOF frame at {pts_ms}ms (other representative frames extracted)",
                        })
                        continue
                    failed_asset_ids.append(asset.asset_id)
                    video_errors.append({
                        "code": "frame_extract_failed",
                        "path": f"{asset.path}#frame:pts_{pts_ms}ms",
                        "message": f"ffmpeg failed to extract representative frame at {pts_ms}ms",
                        "retryable": True,
                    })
                    continue
                pts_ms = effective_pts
                frame_out, f_cid = _publish_content_addressed(
                    staged_frame, video_derived_dir, f"frame_{f_idx:02d}_{pts_ms}ms", ".png"
                )
                if frame_out.is_file():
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
                "audio_isolation": audio_isolation_info,
                "audio_isolations": audio_isolations,
                "tool_versions": tool_versions,
                "timeline_events": timeline_events[:500],
            })

            missing_notes = [
                f"视频已拆解为 {len(extracted_audio_refs)} 条音频流/隔离轨、{len(extracted_subtitle_refs)} 条字幕/解说文本、{len(extracted_frame_refs)} 张原分辨率代表帧，请结合下游跨模态发现与授权台账复核"
            ]
            for iso in audio_isolations:
                for n in iso.get("notes") or []:
                    missing_notes.append(str(n))
                if iso.get("audio_silent"):
                    continue
                if not iso.get("narration_transcript_dispatched"):
                    missing_notes.append(
                        f"音轨 {iso.get('stream_index')} 解说人声轨未派发转写文本（narration_asr_status={iso.get('narration_asr_status', 'unknown')}），请人工核验解说词版权"
                    )
                elif iso.get("narration_asr_truncated"):
                    missing_notes.append(
                        f"音轨 {iso.get('stream_index')} 解说转写达到分段上限（仅覆盖至 {iso.get('narration_asr_covered_end_ms')}ms），后续解说内容请人工复核"
                    )
            if bitmap_subtitle_streams:
                missing_notes.append(f"检测到 {len(bitmap_subtitle_streams)} 条位图字幕流（PGS/VobSub），需要 OCR 路径复核")
            if not ocr_engine_used:
                _ocr_eng, _ocr_paths, ocr_miss_reason = _find_local_rapidocr_models()
                missing_notes.append(f"未执行本地离线 RapidOCR（原因：{ocr_miss_reason or 'unavailable'}），未对画面烧录文字进行 OCR 识别")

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
                    "container_audio_stream_count": len(audio_streams),
                    "empty_audio_stream_count": sum(1 for iso in audio_isolations if iso.get("audio_empty")),
                    "silent_skipped_audio_stream_count": sum(1 for iso in audio_isolations if iso.get("silent_skipped")),
                    "derived_audio_count": len(extracted_audio_refs),
                    "derived_subtitle_count": len(extracted_subtitle_refs),
                    "derived_frame_count": len(extracted_frame_refs),
                    "audio_isolation_method": audio_isolation_info.get("separation_method"),
                    "audio_isolation": audio_isolation_info,
                    "audio_isolations": audio_isolations,
                    "timeline_event_count": len(timeline_events),
                    "ocr_enabled": bool(ocr_engine_used),
                    "tool_versions": tool_versions,
                },
                "coverage": {
                    "database": "ffmpeg-cross-media-timeline",
                    "limitations": [
                        "视频流水线通过抽音轨与降噪/解说-BGM隔离、导字幕与按 PTS 重取全分辨率代表帧复用下游检测器，不修改原视频或擦除烧录文字",
                        "FFmpeg 声道/频段隔离为免费离线启发式分离，对单声道混音或居中演唱歌曲可能存在残留；需更高分离度可按需启用独立审核后的离线 Demucs",
                        "视觉样式聚类仅表示画面样式接近，不等同于字体鉴定或版权认定",
                    ],
                },
                "missing_evidence": missing_notes,
                "recommendations": [
                    "结合下方派生解说轨/解说文本（article_* 查重）、隔离歌曲/BGM 轨（audio_inspect 歌词查歌与视频同步商业授权）及代表帧（image_inspect）逐项核对授权凭证"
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
