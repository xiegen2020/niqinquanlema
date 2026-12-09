from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from difflib import SequenceMatcher
import hashlib
import importlib
from importlib import metadata as importlib_metadata
import json
import os
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any
from urllib import parse as urllib_parse
import uuid
import wave

from .. import __version__
from ..audio_recognition import (
    AudioRecognitionConfig,
    load_audio_recognition_config,
    recognize_audio_with_providers,
)
from ..inventory import sha256_file
from ..ledger import (
    LyricsCorpus,
    RightsLedger,
    _norm_song_key,
    ledger_covers_usage,
    summarize_ledger_record,
)
from ..models import ComponentRecord, UsageContext, make_asset_id
from ..snapshot import SnapshotError, fetch_json_pinned
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .cli_tool import find_executable, run_cli
from .ffmpeg_utils import ffmpeg_component_record, ffprobe_media, inspect_ffmpeg_build
from .policy import (
    classify_license_expression,
    evaluate_conjunctive_usage_restrictions,
)

if TYPE_CHECKING:
    from ..inventory import InventoryItem

_WHISPER_MODEL_CACHE: dict[str, Any] = {}
_LRC_LINE_TIME_RE = re.compile(r"\[(\d{1,2}):(\d{2})(?:\.(\d{1,3}))?\]")
_CLEAN_LYRIC_RE = re.compile(r"[\s\W_]+", re.UNICODE)
_CJK_CHAR_RE = re.compile(r"[\u3400-\u9fff\uf900-\ufaff\u3040-\u30ff\uac00-\ud7af]")
_STAGE_CUE_RE = re.compile(r"[\[\(（【♪♫][^\]\)）】♪♫]{0,40}[\]\)）】♪♫]|^[♪♫\s]+|[♪♫\s]+$")
_NON_LYRIC_FILLER_COMPACT = frozenset({
    "music",
    "applause",
    "laughter",
    "singing",
    "silence",
    "cheering",
    "coughing",
    "thankyou",
    "thanksforwatching",
    "subtitlesby",
    "audio",
    "sound",
    "instrumental",
    "backgroundmusic",
    "bgm",
})
_WHISPER_PREFERENCE_ORDER = ("base", "small", "tiny", "medium", "large-v3")
_EDITOR_ENCODER_TOOL_HOSTS: frozenset[str] = frozenset({
    "clipchamp.com",
    "capcut.com",
    "ffmpeg.org",
    "audacityteam.org",
    "obsproject.com",
    "handbrake.fr",
    "adobe.com",
    "canva.com",
    "invideo.io",
    "blackmagicdesign.com",
    "kdenlive.org",
    "shotcut.org",
    "openshot.org",
    "lame.sourceforge.io",
    "xiph.org",
})
_EDITOR_PROMO_STRINGS: tuple[str, ...] = (
    "create videos with",
    "made with",
    "edited with",
    "encoded with",
)


def _is_editor_or_encoder_tool_url(url: str, raw_tag_value: str = "") -> bool:
    """Return True when a tag-derived URL points to a video/audio editor/encoder tool or promo banner."""
    if not url or not isinstance(url, str):
        return False
    try:
        host = (urllib_parse.urlsplit(url.strip()).hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""
    if host and any(host == h or host.endswith(f".{h}") for h in _EDITOR_ENCODER_TOOL_HOSTS):
        return True
    raw_lower = (raw_tag_value or "").lower()
    if raw_lower and any(promo in raw_lower for promo in _EDITOR_PROMO_STRINGS):
        return True
    return False


_ZERO_WIDTH_OR_CTRL_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\ufffd]")
_SCRIPT_FAMILY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("latin", re.compile(r"[A-Za-z\u00c0-\u024f]")),
    ("ipa", re.compile(r"[\u0250-\u02af]")),
    ("cjk", re.compile(r"[\u3400-\u9fff\uf900-\ufaff\u3040-\u30ff]")),
    ("hangul", re.compile(r"[\uac00-\ud7af\u1100-\u11ff]")),
    ("cyrillic", re.compile(r"[\u0400-\u04ff]")),
    ("arabic", re.compile(r"[\u0600-\u06ff]")),
    ("hebrew", re.compile(r"[\u0590-\u05ff]")),
    ("ethiopic", re.compile(r"[\u1200-\u137f]")),
    ("devanagari", re.compile(r"[\u0900-\u097f]")),
    ("thai", re.compile(r"[\u0e00-\u0e7f]")),
    ("greek", re.compile(r"[\u0370-\u03ff]")),
)


def _is_garbled_asr_text(text: str) -> bool:
    """Detect mixed-script / zero-width Whisper hallucination gibberish (e.g. Ethiopic+ZWJ+IPA+CJK on choir singing)."""
    if not text:
        return True
    if len(_ZERO_WIDTH_OR_CTRL_RE.findall(text)) >= 2:
        return True
    if len(text) <= 220:
        scripts = {name for name, pat in _SCRIPT_FAMILY_PATTERNS if pat.search(text)}
        if len(scripts) >= 3:
            return True
    return False


def _looks_like_spoken_prose(transcript_segments: list[dict[str, Any]]) -> bool:
    """Heuristically identify continuous spoken prose (speeches/interviews/monologues) vs short sung lyric lines."""
    non_empty_texts: list[str] = []
    logprobs: list[float] = []
    for seg in transcript_segments:
        if not isinstance(seg, dict):
            continue
        raw_text = str(seg.get("text") or "").strip()
        cleaned = _STAGE_CUE_RE.sub("", raw_text).strip()
        if not cleaned or _is_garbled_asr_text(cleaned):
            continue
        compact = _CLEAN_LYRIC_RE.sub("", cleaned.lower())
        if not compact or compact in _NON_LYRIC_FILLER_COMPACT:
            continue
        non_empty_texts.append(cleaned)
        lp = seg.get("avg_logprob")
        if isinstance(lp, (int, float)):
            logprobs.append(float(lp))
    if len(non_empty_texts) < 3:
        return False
    n_segs = len(non_empty_texts)
    total_words = sum(
        len(re.findall(r"[^\W_]+(?:['’-][^\W_]+)*", _CJK_CHAR_RE.sub(" ", txt)))
        for txt in non_empty_texts
    )
    avg_words = total_words / float(n_segs)
    if total_words >= 40 and avg_words >= 12.0:
        return True
    total_cjk = sum(len(_CJK_CHAR_RE.findall(txt)) for txt in non_empty_texts)
    if total_cjk >= 80 and (total_cjk / float(n_segs)) >= 28.0:
        return True

    # Shorter-segmented continuous speeches (e.g. Eisenhower/Truman/Jimmy Odia: 7-11 words/seg,
    # non-repetitive sentences, high Whisper speech confidence avg_logprob >= -0.38 vs singing <= -0.48)
    norm_lines = [_CLEAN_LYRIC_RE.sub("", t.lower()) for t in non_empty_texts]
    unique_ratio = len(set(norm_lines)) / float(n_segs)
    punct_segs = sum(1 for t in non_empty_texts if re.search(r"[.?!。？！,;，；]", t))
    punct_ratio = punct_segs / float(n_segs)
    mean_lp = (sum(logprobs) / float(len(logprobs))) if logprobs else None
    if (
        total_words >= 45
        and avg_words >= 7.0
        and unique_ratio >= 0.80
        and punct_ratio >= 0.45
        and (mean_lp is None or mean_lp >= -0.38)
    ):
        return True
    # Paced poetry / audiobook / narration recitations with line-end pauses
    # (shorter 5-7 word verse lines, >=90% unique lines, strong punctuation, speech-grade logprob vs singing <= -0.48)
    if (
        n_segs >= 6
        and total_words >= 60
        and avg_words >= 5.0
        and unique_ratio >= 0.90
        and punct_ratio >= 0.70
        and (mean_lp is None or mean_lp >= -0.44)
    ):
        return True
    return False


def build_overlapping_segments(
    duration_ms: int,
    *,
    window_ms: int = 25000,
    overlap_ms: int = 5000,
) -> list[dict[str, Any]]:
    """Produce deterministic overlapping segment windows preserving query time ranges."""
    if duration_ms <= 0:
        return []
    step_ms = max(1000, window_ms - overlap_ms)
    if duration_ms <= window_ms:
        return [{"segment_id": "seg_000", "query_start_ms": 0, "query_end_ms": duration_ms}]

    segments: list[dict[str, Any]] = []
    start = 0
    idx = 0
    while start < duration_ms:
        end = min(duration_ms, start + window_ms)
        segments.append({
            "segment_id": f"seg_{idx:03d}",
            "query_start_ms": start,
            "query_end_ms": end,
        })
        if end >= duration_ms:
            break
        start += step_ms
        idx += 1
    return segments


def _fallback_wav_probe(path: Path) -> dict[str, Any] | None:
    if path.suffix.lower() != ".wav":
        return None
    try:
        with wave.open(str(path), "rb") as wf:
            frames = wf.getnframes()
            rate = wf.getframerate()
            channels = wf.getnchannels()
            duration_s = frames / float(rate) if rate > 0 else 0.0
        return {
            "tool": "stdlib-wave",
            "duration_ms": int(round(duration_s * 1000)),
            "sample_rate": rate,
            "channels": channels,
            "codec": "pcm",
            "bit_rate": None,
            "tags": {},
        }
    except Exception:
        return None


def _extract_audio_metadata(path: Path, ffmpeg_build: dict[str, Any]) -> dict[str, Any]:
    if ffmpeg_build.get("ffprobe_path"):
        try:
            payload = ffprobe_media(path)
        except Exception as exc:
            return {
                "tool": "ffprobe",
                "failed": True,
                "failure_reason": f"ffprobe 探测音频失败（文件可能损坏或格式不支持）：{exc}",
            }
        fmt = payload.get("format") or {}
        streams = payload.get("streams") or []
        audio_stream = next((s for s in streams if isinstance(s, dict) and s.get("codec_type") == "audio"), {})
        raw_tags: dict[str, str] = {}
        for bag in (fmt.get("tags") or {}, audio_stream.get("tags") or {}):
            if isinstance(bag, dict):
                for key, val in bag.items():
                    if isinstance(key, str) and val is not None:
                        raw_tags[key.lower()] = str(val).strip()
        duration_raw = fmt.get("duration") or audio_stream.get("duration") or 0
        try:
            duration_ms = int(round(float(duration_raw) * 1000))
        except (TypeError, ValueError):
            duration_ms = 0
        return {
            "tool": "ffprobe",
            "format_name": fmt.get("format_name"),
            "duration_ms": duration_ms,
            "sample_rate": int(audio_stream["sample_rate"]) if str(audio_stream.get("sample_rate", "")).isdigit() else None,
            "channels": audio_stream.get("channels"),
            "codec": audio_stream.get("codec_name"),
            "bit_rate": fmt.get("bit_rate") or audio_stream.get("bit_rate"),
            "tags": raw_tags,
            "ffprobe_raw": payload,
        }
    wav_info = _fallback_wav_probe(path)
    if wav_info is not None:
        return wav_info
    return {"tool": "none", "failed": True, "failure_reason": "ffprobe not available and format is not WAV"}


def _compute_chromaprint(
    path: Path,
    ffmpeg_build: dict[str, Any],
    *,
    network_allowed: bool = False,
) -> dict[str, Any] | None:
    """Compute local offline Chromaprint fingerprint via fpcalc or ffmpeg --enable-chromaprint."""
    fpcalc = find_executable(["fpcalc"], env_var="RIGHTS_PRECHECK_FPCALC")
    if fpcalc:
        sub_env = dict(os.environ)
        if not network_allowed:
            sub_env["NO_PROXY"] = "*"
            for pvar in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
                sub_env.pop(pvar, None)
        res = run_cli([fpcalc, "-json", str(path)], timeout_seconds=45.0, env=sub_env)
        if not res.timed_out and res.returncode == 0:
            try:
                data = json.loads(res.stdout)
                if isinstance(data, dict) and data.get("fingerprint"):
                    return {
                        "engine": "fpcalc",
                        "duration": data.get("duration"),
                        "fingerprint": str(data["fingerprint"]),
                    }
            except json.JSONDecodeError:
                pass

    ffmpeg_bin = ffmpeg_build.get("ffmpeg_path")
    if ffmpeg_bin and "chromaprint" in (ffmpeg_build.get("notable_external_libs") or []):
        res = run_cli(
            [
                ffmpeg_bin,
                "-v",
                "error",
                "-protocol_whitelist",
                "file,pipe",
                "-i",
                str(path),
                "-f",
                "chromaprint",
                "-fp_format",
                "base64",
                "-",
            ],
            timeout_seconds=45.0,
        )
        fp = res.stdout.strip()
        if not res.timed_out and res.returncode == 0 and fp:
            return {
                "engine": "ffmpeg-chromaprint",
                "duration": None,
                "fingerprint": fp,
            }
    return None


def _sanitize_provider_error(exc_msg: str, *secrets: str) -> str:
    """Return a structured secret-free error token for external audio API failures."""
    cleaned = exc_msg
    for sec in secrets:
        if sec:
            cleaned = cleaned.replace(sec, "[REDACTED]")
            cleaned = cleaned.replace(urllib_parse.quote(sec, safe=""), "[REDACTED]")
    m_http = re.search(r"http_error:(\d{3})", cleaned, re.IGNORECASE)
    if m_http:
        return f"http_error:{m_http.group(1)}"
    m_legacy_http = re.search(r"\bHTTP\s+(\d{3})\b", cleaned, re.IGNORECASE)
    if m_legacy_http:
        return f"http_error:{m_legacy_http.group(1)}"
    lowered = cleaned.lower()
    if "invalid_json" in lowered or "invalid json" in lowered:
        return "invalid_json"
    if "timeout" in lowered:
        return "timeout"
    if "max_bytes" in lowered:
        return "response_too_large"
    if "redirect" in lowered:
        return "redirect_error"
    if "blocked non-public" in lowered:
        return "blocked_non_public_destination"
    if "dns resolution" in lowered:
        return "dns_error"
    return "network_error"


def _query_acoustid(
    fingerprint: str,
    duration_s: int,
    api_key: str,
    *,
    on_network_connect: Callable[[], None] | None = None,
) -> dict[str, Any]:
    params = urllib_parse.urlencode({
        "client": api_key,
        "duration": str(max(1, duration_s)),
        "fingerprint": fingerprint,
        "meta": "recordings+releasegroups+compress",
    })
    url = f"https://api.acoustid.org/v2/lookup?{params}"
    try:
        data = fetch_json_pinned(
            url,
            timeout_seconds=15.0,
            max_bytes=1024 * 1024,
            allow_private=False,
            on_network_connect=on_network_connect,
        )
        return {"ok": True, "response": data}
    except SnapshotError as exc:
        return {"ok": False, "error": _sanitize_provider_error(str(exc), api_key)}


def _hf_hub_cache_roots() -> list[Path]:
    roots: list[Path] = []
    for env_key in ("HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            roots.append(Path(raw))
    hf_home = os.environ.get("HF_HOME", "").strip()
    if hf_home:
        roots.append(Path(hf_home) / "hub")
    roots.append(Path.home() / ".cache" / "huggingface" / "hub")
    return roots


def _is_complete_whisper_bundle(bundle_dir: Path) -> bool:
    """Require complete local CTranslate2 + tokenizer bundle so faster-whisper NEVER downloads tokenizer.json."""
    if not bundle_dir.is_dir():
        return False
    required = ("model.bin", "config.json", "tokenizer.json")
    if not all((bundle_dir / fname).is_file() for fname in required):
        return False
    return (bundle_dir / "vocabulary.txt").is_file() or (bundle_dir / "vocabulary.json").is_file()


def _is_valid_whisper_snapshot(repo_dir: Path) -> Path | None:
    snap_root = repo_dir / "snapshots"
    if not snap_root.is_dir():
        return None
    for snap in sorted(snap_root.iterdir()):
        if _is_complete_whisper_bundle(snap):
            return snap
    return None


def find_local_whisper_model() -> tuple[str | None, str | None]:
    """Locate a complete locally cached faster-whisper model strictly offline (never triggers network downloads)."""
    if os.environ.get("RIGHTS_PRECHECK_DISABLE_WHISPER", "").strip().lower() in {"1", "true", "yes"}:
        return None, "disabled_by_env"

    configured = os.environ.get("RIGHTS_PRECHECK_WHISPER_MODEL", "").strip()
    if configured:
        cand_path = Path(configured).expanduser()
        if _is_complete_whisper_bundle(cand_path):
            return str(cand_path.resolve()), cand_path.name
        for root in _hf_hub_cache_roots():
            repo_dir = root / f"models--Systran--faster-whisper-{configured}"
            snap = _is_valid_whisper_snapshot(repo_dir)
            if snap is not None:
                return str(snap.resolve()), configured
        return None, f"configured_model_not_cached_or_incomplete:{configured}"

    for size_name in _WHISPER_PREFERENCE_ORDER:
        for root in _hf_hub_cache_roots():
            repo_dir = root / f"models--Systran--faster-whisper-{size_name}"
            snap = _is_valid_whisper_snapshot(repo_dir)
            if snap is not None:
                return str(snap.resolve()), size_name
    return None, "local_model_not_cached"


def whisper_capability_fingerprint() -> dict[str, Any]:
    """Return a deterministic cache fingerprint of installed faster-whisper package + exact local bundle files."""
    try:
        pkg_ver = importlib_metadata.version("faster-whisper")
    except importlib_metadata.PackageNotFoundError:
        pkg_ver = None
    model_path, label = find_local_whisper_model()
    bundle_digest: str | None = None
    if model_path:
        p = Path(model_path)
        parts: list[str] = [str(p)]
        for fname in ("model.bin", "config.json", "tokenizer.json", "vocabulary.txt", "vocabulary.json"):
            f = p / fname
            if f.is_file():
                try:
                    st = f.stat()
                    parts.append(f"{fname}:{st.st_size}:{st.st_mtime_ns}")
                except OSError:
                    parts.append(f"{fname}:err")
        bundle_digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]
    return {
        "package_version": pkg_ver,
        "ready": bool(pkg_ver and model_path),
        "model_label": label,
        "bundle_digest": bundle_digest,
    }


_WHISPER_SUBTITLE_CREDIT_RE = re.compile(
    r"(?:"
    r"редактор\s+субтитров|корректор\s+[а-яё]\.|субтитры\s+(?:делал|сделал|создавал|подогнал|добавил)|"
    r"подпишитесь\s+на\s+канал|продолжение\s+следует|"
    r"amara\.org|subtitles\s+by|captioned\s+by|thanks\s+for\s+watching|thank\s+you\s+for\s+watching|"
    r"请不吝点赞|订阅转发|打赏支持|字幕由.*提供|感谢观看|谢谢观看|"
    r"ご視聴ありがとうございました|チャンネル登録|"
    r"시청해\s*주셔서\s*감사합니다|구독과\s*좋아요|"
    r"untertitel\s+(?:von|im\s+auftrag)|sous-titres\s+r[ée]alis[ée]s\s+par|subt[íi]tulos\s+realizados\s+por"
    r")",
    re.IGNORECASE,
)


def _is_whisper_hallucination(text: str, seg: Any) -> bool:
    """Filter obvious Whisper silence/music/mixed-script/subtitle-credit hallucination loops while keeping genuine short lyric lines."""
    cleaned = text.strip()
    if not cleaned:
        return True
    if _is_garbled_asr_text(cleaned):
        return True
    if _WHISPER_SUBTITLE_CREDIT_RE.search(cleaned):
        return True
    no_speech = getattr(seg, "no_speech_prob", None)
    if isinstance(no_speech, (int, float)) and float(no_speech) >= 0.88:
        return True
    avg_logprob = getattr(seg, "avg_logprob", None)
    if isinstance(avg_logprob, (int, float)) and float(avg_logprob) < -1.0:
        return True
    comp_ratio = getattr(seg, "compression_ratio", None)
    if isinstance(comp_ratio, (int, float)) and float(comp_ratio) >= 2.6:
        return True
    # Detect 3+ consecutive repetitions of the same short phrase (e.g. "I'm sorry, I'm sorry, I'm sorry.")
    parts = [p.strip().lower() for p in re.split(r"[,，.。!！?？;；\n]+", cleaned) if p.strip()]
    if len(parts) >= 3 and len(set(parts)) == 1 and len(parts[0]) <= 24:
        return True
    return False


def _collect_whisper_segments(segments_iter: Any, max_segments: int) -> tuple[list[dict[str, Any]], bool]:
    out: list[dict[str, Any]] = []
    truncated = False
    for seg in segments_iter:
        text = (getattr(seg, "text", "") or "").strip()
        if not text or _is_whisper_hallucination(text, seg):
            continue
        if len(out) >= max_segments:
            truncated = True
            break
        out.append({
            "index": len(out),
            "start_ms": int(round(float(seg.start) * 1000)),
            "end_ms": int(round(float(seg.end) * 1000)),
            "text": text,
            "avg_logprob": (
                round(float(seg.avg_logprob), 4)
                if getattr(seg, "avg_logprob", None) is not None
                else None
            ),
            "source": "faster_whisper_offline",
        })
    return out, truncated


def transcribe_audio_offline(path: Path, *, max_segments: int = 400) -> dict[str, Any]:
    """Convert audio into a timestamped text list via local cached faster-whisper (100% free & offline)."""
    model_path, label = find_local_whisper_model()
    if not model_path:
        return {
            "engine": "faster-whisper",
            "status": label or "local_model_not_cached",
            "model_id": None,
            "language": None,
            "segments": [],
            "truncated": False,
            "covered_end_ms": None,
        }

    if not _is_complete_whisper_bundle(Path(model_path)):
        return {
            "engine": "faster-whisper",
            "status": "incomplete_local_model_bundle",
            "model_id": label,
            "language": None,
            "segments": [],
            "truncated": False,
            "covered_end_ms": None,
        }

    try:
        fw = importlib.import_module("faster_whisper")
    except Exception:
        return {
            "engine": "faster-whisper",
            "status": "package_missing",
            "model_id": label,
            "language": None,
            "segments": [],
            "truncated": False,
            "covered_end_ms": None,
        }

    # Fail-closed offline environment guards so neither huggingface_hub nor tokenizers can contact the network
    saved_env: dict[str, str | None] = {}
    offline_vars = {"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1"}
    for k, v in offline_vars.items():
        saved_env[k] = os.environ.get(k)
        os.environ[k] = v

    try:
        model = _WHISPER_MODEL_CACHE.get(model_path)
        if model is None:
            model = fw.WhisperModel(
                model_path,
                device="cpu",
                compute_type="int8",
                local_files_only=True,
            )
            _WHISPER_MODEL_CACHE[model_path] = model

        segments_iter, info = model.transcribe(str(path), beam_size=3, vad_filter=True)
        transcript_segments, truncated = _collect_whisper_segments(segments_iter, max_segments)
        vad_fallback_used = False

        # Silero VAD frequently discards singing vocals mixed with instruments; retry without VAD when sparse/empty
        if len(transcript_segments) < 2:
            fallback_iter, fb_info = model.transcribe(
                str(path),
                beam_size=3,
                vad_filter=False,
                condition_on_previous_text=False,
            )
            fb_segments, fb_truncated = _collect_whisper_segments(fallback_iter, max_segments)
            if len(fb_segments) > len(transcript_segments):
                transcript_segments = fb_segments
                truncated = fb_truncated
                info = fb_info
                vad_fallback_used = True

        covered_end_ms = transcript_segments[-1]["end_ms"] if transcript_segments else None
        status = "empty_speech" if not transcript_segments else ("ok_truncated" if truncated else "ok")
        return {
            "engine": "faster-whisper",
            "status": status,
            "model_id": label,
            "language": getattr(info, "language", None),
            "segments": transcript_segments,
            "truncated": truncated,
            "covered_end_ms": covered_end_ms,
            "vad_fallback_used": vad_fallback_used,
            "warning": "离线 ASR 转写列表仅作歌词/台词辅助检索线索，受混响/背景配乐与模型幻觉影响，不得直接作为作品身份或侵权定性凭证",
        }
    except Exception as exc:
        return {
            "engine": "faster-whisper",
            "status": "error",
            "model_id": label,
            "language": None,
            "segments": [],
            "truncated": False,
            "covered_end_ms": None,
            "error": str(exc),
        }
    finally:
        for k, prev in saved_env.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


def _parse_embedded_lyrics_tags(tags: dict[str, str], duration_ms: int) -> list[dict[str, Any]]:
    """Extract embedded ID3/Vorbis/MP4 lyrics tags (USLT / lyrics / lyrics-xxx) as a structured list."""
    raw_blocks: list[str] = []
    for k, v in tags.items():
        lk = k.lower()
        if lk in {"lyrics", "unsyncedlyrics", "uslt", "lyric"} or lk.startswith("lyrics-"):
            if v and v.strip():
                raw_blocks.append(v.strip())
    if not raw_blocks:
        return []

    out: list[dict[str, Any]] = []
    for block in raw_blocks:
        for line in re.split(r"[\r\n]+", block):
            s = line.strip()
            if not s:
                continue
            start_ms: int | None = None
            m = _LRC_LINE_TIME_RE.search(s)
            if m:
                mins, secs, frac = int(m.group(1)), int(m.group(2)), m.group(3)
                sub_ms = int(round(float(f"0.{frac}") * 1000)) if frac else 0
                start_ms = (mins * 60 + secs) * 1000 + sub_ms
                s = _LRC_LINE_TIME_RE.sub("", s).strip()
            if s:
                out.append({
                    "index": len(out),
                    "start_ms": start_ms if start_ms is not None else 0,
                    "end_ms": duration_ms if duration_ms > 0 else 0,
                    "text": s,
                    "source": "embedded_lyrics_tag",
                })
    return out[:120]


def _build_lyric_query_list(transcript_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Clean & deduplicate transcript segments into a list of searchable lyric phrases."""
    queries: list[dict[str, Any]] = []
    seen_norm: set[str] = set()
    for seg in transcript_list:
        text = str(seg.get("text") or "").strip()
        if not text:
            continue
        # Split long segments on punctuation/newlines so each lyric line is searchable individually
        sub_parts = [p.strip() for p in re.split(r"[\r\n。！？!?；;]+", text) if p.strip()]
        for raw_part in sub_parts or [text]:
            part = _STAGE_CUE_RE.sub("", raw_part).strip()
            if not part:
                continue
            compact = _CLEAN_LYRIC_RE.sub("", part.lower())
            if not compact or compact in _NON_LYRIC_FILLER_COMPACT:
                continue
            has_cjk = bool(_CJK_CHAR_RE.search(compact))
            if has_cjk:
                if len(compact) < 4:
                    continue
            else:
                words = [w for w in re.split(r"[\s,;:\"'`]+", part) if any(ch.isalnum() for ch in w)]
                if len(compact) < 8 or (len(words) < 2 and len(compact) < 12):
                    continue
            if compact in seen_norm:
                continue
            seen_norm.add(compact)
            queries.append({
                "index": len(queries),
                "start_ms": int(seg.get("start_ms") or 0),
                "end_ms": int(seg.get("end_ms") or 0),
                "text": part[:160],
                "source": seg.get("source") or "transcript",
            })
            if len(queries) >= 60:
                return queries
    return queries


def _score_lyric_pair(query_text: str, ref_line: str) -> float:
    """Compute a 0..100 raw similarity score between a transcribed lyric query and reference lyric line."""
    q_clean = _CLEAN_LYRIC_RE.sub("", query_text.lower())
    r_clean = _CLEAN_LYRIC_RE.sub("", ref_line.lower())
    if len(q_clean) < 4 or len(r_clean) < 4:
        return 0.0
    if not _CJK_CHAR_RE.search(q_clean) and len(q_clean) < 7:
        return 0.0
    if q_clean in r_clean or r_clean in q_clean:
        shorter = min(len(q_clean), len(r_clean))
        if shorter >= 6:
            return 96.0
        return 85.0
    try:
        rf = importlib.import_module("rapidfuzz.fuzz")
        return round(float(rf.partial_ratio(q_clean, r_clean)), 2)
    except Exception:
        matcher = SequenceMatcher(None, q_clean, r_clean, autojunk=False)
        longest = matcher.find_longest_match(0, len(q_clean), 0, len(r_clean))
        sub_ratio = (longest.size / float(max(1, min(len(q_clean), len(r_clean))))) * 100.0
        full_ratio = matcher.ratio() * 100.0
        return round(max(full_ratio, sub_ratio if longest.size >= 5 else 0.0), 2)


def _match_lyrics_offline(
    lyric_queries: list[dict[str, Any]],
    song_pool: list[dict[str, Any]],
    *,
    min_score: float = 75.0,
) -> list[dict[str, Any]]:
    """Match a list of transcribed lyric lines against offline local lyrics corpora / ledger songs."""
    if not lyric_queries or not song_pool:
        return []

    by_song: dict[tuple[str, str, str, str, int], dict[str, Any]] = {}
    for pool_idx, song in enumerate(song_pool):
        song_id = str(song.get("song_id") or song.get("title") or f"idx_{pool_idx}")
        lines = song.get("lyrics_lines") or []
        if not lines:
            continue
        matched_lines: list[dict[str, Any]] = []
        best_score = 0.0
        for q in lyric_queries:
            best_ref: str | None = None
            best_line_score = 0.0
            for ref in lines:
                sc = _score_lyric_pair(q["text"], str(ref))
                if sc > best_line_score:
                    best_line_score = sc
                    best_ref = str(ref)
            if best_ref is not None and best_line_score >= min_score:
                best_score = max(best_score, best_line_score)
                matched_lines.append({
                    "query_index": q["index"],
                    "start_ms": q["start_ms"],
                    "end_ms": q["end_ms"],
                    "query_text": q["text"],
                    "matched_lyric": best_ref[:160],
                    "raw_score": best_line_score,
                })
        if len(matched_lines) == 1:
            only = matched_lines[0]
            only_compact = _CLEAN_LYRIC_RE.sub("", str(only["query_text"]).lower())
            if not _CJK_CHAR_RE.search(only_compact) and len(only_compact) < 12 and float(only["raw_score"]) < 85.0:
                matched_lines = []
        if matched_lines:
            matched_lines.sort(key=lambda m: (-m["raw_score"], m["start_ms"]))
            src_ns = str(song.get("source") or "local_lyrics_corpus")
            dedup_key = (
                src_ns,
                song_id,
                _norm_song_key(song.get("title")),
                _norm_song_key(song.get("artist")),
                pool_idx,
            )
            by_song[dedup_key] = {
                "song_id": f"{src_ns}:{song_id}",
                "title": song.get("title"),
                "artist": song.get("artist"),
                "album": song.get("album"),
                "source": src_ns,
                "corpus_commercial_status": song.get("commercial_status") or "unknown",
                "corpus_license": song.get("license"),
                "copyright_holder": song.get("copyright_holder"),
                "source_url": song.get("source_url"),
                "matched_lyric_count": len(matched_lines),
                "top_raw_score": round(best_score, 2),
                "matched_lines": matched_lines[:10],
            }

    ranked = sorted(
        by_song.values(),
        key=lambda item: (-item["matched_lyric_count"], -item["top_raw_score"], str(item.get("title") or "")),
    )
    return ranked[:10]


def _query_lrclib_free_lyrics(
    lyric_queries: list[dict[str, Any]],
    *,
    on_network_connect: Callable[[], None] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Optional free no-key LRCLIB public API lookup (EXCLUDED by default; strictly opt-in + dual consent)."""
    # Pick up to 3 longest distinct lyric phrases to minimize outbound queries
    picked = sorted(lyric_queries, key=lambda q: -len(q["text"]))[:3]
    aggregated: dict[tuple[str, str], dict[str, Any]] = {}
    errors: list[str] = []

    for q in picked:
        params = urllib_parse.urlencode({"q": q["text"][:100]})
        url = f"https://lrclib.net/api/search?{params}"
        try:
            payload = fetch_json_pinned(
                url,
                timeout_seconds=12.0,
                max_bytes=1024 * 1024,
                allow_private=False,
                on_network_connect=on_network_connect,
            )
        except SnapshotError as exc:
            errors.append(_sanitize_provider_error(str(exc)))
            continue
        if not isinstance(payload, list):
            continue
        for rec in payload[:5]:
            if not isinstance(rec, dict):
                continue
            track = str(rec.get("trackName") or rec.get("name") or "").strip()
            artist = str(rec.get("artistName") or "").strip()
            plain = str(rec.get("plainLyrics") or "")
            if not track or not plain:
                continue
            # Verify actual lyric overlap against returned plainLyrics to suppress false search hits
            best_ref = ""
            best_sc = 0.0
            for ln in plain.splitlines():
                ln_s = ln.strip()
                if not ln_s:
                    continue
                sc = _score_lyric_pair(q["text"], ln_s)
                if sc > best_sc:
                    best_sc = sc
                    best_ref = ln_s
            if best_sc < 72.0:
                continue
            key = (track.lower(), artist.lower())
            entry = aggregated.setdefault(key, {
                "song_id": f"lrclib:{rec.get('id') or track}",
                "title": track,
                "artist": artist or None,
                "album": str(rec.get("albumName") or "").strip() or None,
                "source": "lrclib_free_public_api",
                "corpus_commercial_status": "unknown",
                "corpus_license": None,
                "copyright_holder": None,
                "source_url": f"https://lrclib.net/api/get/{rec['id']}" if rec.get("id") else None,
                "matched_lyric_count": 0,
                "top_raw_score": 0.0,
                "matched_lines": [],
            })
            entry["matched_lines"].append({
                "query_index": q["index"],
                "start_ms": q["start_ms"],
                "end_ms": q["end_ms"],
                "query_text": q["text"],
                "matched_lyric": best_ref[:160],
                "raw_score": best_sc,
            })
            entry["matched_lyric_count"] = len(entry["matched_lines"])
            entry["top_raw_score"] = max(entry["top_raw_score"], best_sc)

    ranked = sorted(
        aggregated.values(),
        key=lambda item: (-item["matched_lyric_count"], -item["top_raw_score"]),
    )
    return ranked[:8], errors


class AudioInspectionDetector(Detector):
    """List-based audio pipeline: Audio -> Transcript List -> Lyrics-to-Song Search (offline-first) -> Commercial Authorization Check."""

    def __init__(
        self,
        *,
        rights_ledger: RightsLedger | None = None,
        lyrics_corpus: LyricsCorpus | None = None,
        window_ms: int = 25000,
        overlap_ms: int = 5000,
        network_enabled: bool = False,
        allow_lyrics_search: bool = False,
        audio_recognition_config: AudioRecognitionConfig | None = None,
        allow_audio_recognition: bool = False,
    ) -> None:
        self.rights_ledger = rights_ledger or RightsLedger()
        self.lyrics_corpus = lyrics_corpus or LyricsCorpus()
        self.window_ms = max(2000, int(window_ms))
        self.overlap_ms = max(0, min(int(overlap_ms), self.window_ms - 1000))
        self._build_info_cache: dict[str, Any] | None = None
        acoustid_key = os.environ.get("RIGHTS_PRECHECK_ACOUSTID_API_KEY", "").strip()
        self._acoustid_key = acoustid_key or None
        self._acoustid_commercial_approved = (
            os.environ.get("RIGHTS_PRECHECK_ACOUSTID_COMMERCIAL_APPROVED", "").strip().lower() == "true"
        )
        self._network_enabled = bool(network_enabled)
        self._allow_lyrics_search = bool(allow_lyrics_search)
        self._allow_audio_recognition = bool(allow_audio_recognition)
        self._audio_recognition_config = audio_recognition_config or load_audio_recognition_config(
            None,
            allow_env_enable=self._allow_audio_recognition,
        )
        audio_rec_active = bool(
            self._network_enabled
            and self._allow_audio_recognition
            and self._audio_recognition_config.active_provider_names()
        )
        whisper_fp = whisper_capability_fingerprint()

        super().__init__(
            detector_id="audio_inspect",
            version=__version__,
            supported_kinds={"audio"},
            scope="workspace",
            requires_network=False,
            context_sensitive=bool(
                self._network_enabled and (self._acoustid_key or self._allow_lyrics_search or audio_rec_active)
            ),
            config={
                "window_ms": self.window_ms,
                "overlap_ms": self.overlap_ms,
                "ledger_fingerprint": self.rights_ledger.fingerprint(),
                "lyrics_corpus_fingerprint": self.lyrics_corpus.fingerprint(),
                "acoustid_enabled": bool(self._network_enabled and self._acoustid_key),
                "acoustid_commercial_approved": self._acoustid_commercial_approved,
                "network_lyrics_search_enabled": bool(self._network_enabled and self._allow_lyrics_search),
                "audio_recognition_enabled": audio_rec_active,
                "audio_recognition_fingerprint": (
                    self._audio_recognition_config.cache_fingerprint() if audio_rec_active else None
                ),
                "whisper_fingerprint": whisper_fp,
            },
            rules_version="audio-rules-2026-12-v21",
        )

    def _get_build_info(self) -> dict[str, Any]:
        if self._build_info_cache is None:
            self._build_info_cache = inspect_ffmpeg_build()
            self.config["ffmpeg_version"] = self._build_info_cache.get("version")
        return self._build_info_cache

    def check_available(self) -> AvailabilityResult:
        build_info = self._get_build_info()
        ffprobe = build_info.get("ffprobe_path")
        whisper_path, whisper_label = find_local_whisper_model()
        if ffprobe:
            return AvailabilityResult(
                available=True,
                reason="ffprobe/ffmpeg ready for audio inspection, offline lyrics-to-song pipeline, and local Chromaprint",
                resolved_binary=str(ffprobe),
                detected_version=str(build_info.get("version")),
                build_info={
                    "effective_license": build_info.get("effective_license"),
                    "enable_nonfree": build_info.get("enable_nonfree"),
                    "has_chromaprint": "chromaprint" in (build_info.get("notable_external_libs") or []),
                    "local_whisper_ready": bool(whisper_path),
                    "local_whisper_model": whisper_label,
                },
            )
        return AvailabilityResult(
            available=True,
            reason="ffprobe missing; WAV fallback active (non-WAV audio will be marked not_detectable)",
            detected_version=__version__,
        )

    def components(self) -> list[ComponentRecord]:
        build_info = self._get_build_info()
        records = [
            ComponentRecord(
                name="rights-precheck-audio-inspector",
                version=__version__,
                role="detector",
                code_license="project-internal",
                commercial_status="verified",
                notes="免费离线优先：音频转文字列表→离线搜歌词找歌曲→查录音制品权/词曲作品权/视频同步商业授权；联网歌词/指纹检索默认排除",
            )
        ]
        if build_info.get("ffmpeg_path"):
            records.append(ffmpeg_component_record(build_info))
        whisper_path, whisper_label = find_local_whisper_model()
        if whisper_path:
            records.append(ComponentRecord(
                name=f"faster-whisper ({whisper_label})",
                version="local-cached",
                role="model",
                code_license="MIT",
                asset_license="MIT (OpenAI Whisper upstream weights; verify custom checkpoints)",
                source_url="https://github.com/SYSTRAN/faster-whisper",
                commercial_status="review_required",
                notes="仅加载本地已缓存权重（local_files_only=True），不触发联网下载；ASR 转写结果仅作歌词/台词线索",
            ))
        if os.environ.get("RIGHTS_PRECHECK_PANAKO_CMD", "").strip():
            records.append(ComponentRecord(
                name="panako-isolated-poc",
                version="external",
                role="tool",
                code_license="AGPL-3.0-only",
                source_url="https://github.com/JorenSix/Panako",
                commercial_status="review_required",
                notes="AGPLv3 且官方提示 US7627477 B2 / US6990453 专利风险，未通过法务审查不进入默认商业包",
            ))
        return records

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        build_info = self._get_build_info()
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        derived_assets: list[dict[str, Any]] = []
        raw_audio_entries: list[dict[str, Any]] = []
        fp_index: dict[str, list[str]] = {}
        failed_asset_ids: list[str] = []
        audio_errors: list[dict[str, Any]] = []
        audio_warnings: list[dict[str, Any]] = []
        derived_base = run_ctx.derived_dir or run_ctx.work_dir

        # Combined offline song-lyrics pool from --lyrics-corpus + --rights-ledger
        offline_song_pool: list[dict[str, Any]] = [
            *self.lyrics_corpus.songs,
            *self.rights_ledger.song_lyrics_entries(),
        ]

        for item in items:
            asset = item.asset
            audio_role = str(asset.metadata.get("audio_role") or "standalone_audio")
            derived_from_video = bool(
                asset.metadata.get("derived_from_video") is True
                or audio_role in {"video_mixed_audio", "music_bgm", "narration_speech"}
                or (asset.container_path or "").startswith("stream:audio:")
                # Audio placed on an editing-project timeline will be synced with picture in the exported video.
                or asset.metadata.get("used_on_video_timeline") is True
            )

            meta = _extract_audio_metadata(item.absolute_path, build_info)
            if meta.get("failed"):
                failed_asset_ids.append(asset.asset_id)
                audio_errors.append({
                    "code": "audio_probe_failed",
                    "path": asset.path,
                    "message": str(meta.get("failure_reason", "audio probe failed")),
                    "retryable": True,
                })
                raw_audio_entries.append({"asset_id": asset.asset_id, "path": asset.path, "error": meta["failure_reason"]})
                has_ffprobe = bool(build_info.get("ffprobe_path"))
                probe_rec = (
                    "确认音频文件未损坏且编码格式有效后重新扫描"
                    if has_ffprobe
                    else "安装 FFmpeg/ffprobe 后重新扫描音频文件"
                )
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "audio_probe",
                    "status": "not_detectable",
                    "risk": "not_assessable",
                    "_skip_policy": True,
                    "missing_evidence": [meta["failure_reason"]],
                    "recommendations": [probe_rec],
                })
                continue

            duration_ms = int(meta.get("duration_ms") or 0)
            segments = build_overlapping_segments(
                duration_ms,
                window_ms=self.window_ms,
                overlap_ms=self.overlap_ms,
            )
            tags = dict(meta.get("tags") or {})
            src_stream_lic = asset.metadata.get("source_stream_license")
            src_stream_copy = asset.metadata.get("source_stream_copyright")
            if isinstance(src_stream_lic, str) and src_stream_lic.strip() and not tags.get("license"):
                tags["license"] = src_stream_lic.strip()
            if isinstance(src_stream_copy, str) and src_stream_copy.strip() and not tags.get("copyright"):
                tags["copyright"] = src_stream_copy.strip()

            # STAGE 1: Convert audio to structured timestamped text list (offline-first)
            transcript_list: list[dict[str, Any]] = []
            pre_transcript = asset.metadata.get("pre_extracted_transcript")
            if isinstance(pre_transcript, list) and pre_transcript:
                transcript_list.extend(pre_transcript)
            embedded_lyrics = _parse_embedded_lyrics_tags(tags, duration_ms)
            if embedded_lyrics:
                transcript_list.extend(embedded_lyrics)

            asr_result: dict[str, Any]
            if not pre_transcript:
                asr_result = transcribe_audio_offline(item.absolute_path)
                if asr_result.get("status") in {"ok", "ok_truncated"} and asr_result.get("segments"):
                    asr_segs = asr_result["segments"]
                    transcript_list.extend(asr_segs)
                    # Publish direct audio ASR transcript as content-addressed derived text with explicit coverage interval
                    full_audio_hash = asset.content_id.split(":", 1)[1] if ":" in asset.content_id else asset.content_id
                    tr_dir = derived_base / full_audio_hash
                    tr_dir.mkdir(parents=True, exist_ok=True)
                    tmp_tr = tr_dir / f"audio_transcript.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp.txt"
                    tmp_tr.write_text(
                        "\n".join(str(seg.get("text", "")).strip() for seg in asr_segs if seg.get("text")),
                        encoding="utf-8",
                    )
                    tr_sha = sha256_file(tmp_tr)
                    tr_out = tr_dir / f"audio_transcript_{tr_sha[:16]}.txt"
                    tmp_tr.replace(tr_out)
                    tr_cid = f"sha256:{tr_sha}"
                    tr_container = "stream:audio_transcript"
                    tr_path = f"{asset.path}#{tr_container}"
                    tr_end_ms = (
                        int(asr_result["covered_end_ms"])
                        if isinstance(asr_result.get("covered_end_ms"), int)
                        else duration_ms
                    )
                    derived_assets.append({
                        "asset_id": make_asset_id(tr_path, tr_container, tr_cid),
                        "content_id": tr_cid,
                        "kind": "text",
                        "path": tr_path,
                        "source_path": asset.path,
                        "container_path": tr_container,
                        "parent_asset_id": asset.asset_id,
                        "location": {"start_ms": 0, "end_ms": tr_end_ms},
                        "mime": "text/plain",
                        "size": tr_out.stat().st_size,
                        "metadata": {
                            "local_extracted_path": str(tr_out),
                            "source_role": "audio_asr_transcript",
                            "segment_count": len(asr_segs),
                            "truncated": bool(asr_result.get("truncated")),
                            "covered_end_ms": asr_result.get("covered_end_ms"),
                        },
                        "extraction": {
                            "tool": "faster-whisper-offline",
                            "version": str(asr_result.get("model_id") or "local"),
                            "parameters": {"audio_role": audio_role},
                            "warnings": (
                                [f"truncated_at_{tr_end_ms}ms"] if asr_result.get("truncated") else []
                            ),
                        },
                        "coverage": "out_of_scope",
                    })
            else:
                asr_result = {
                    "engine": "pre_extracted_from_video_pipeline",
                    "status": "reused_truncated" if asset.metadata.get("narration_asr_truncated") else "reused",
                    "segments": pre_transcript,
                    "truncated": bool(asset.metadata.get("narration_asr_truncated")),
                    "covered_end_ms": asset.metadata.get("narration_asr_covered_end_ms"),
                }

            if asr_result.get("truncated"):
                audio_warnings.append({
                    "code": "asr_transcript_truncated",
                    "detector": self.detector_id,
                    "path": asset.path,
                    "message": f"离线 ASR 转写达到分段上限（仅覆盖至 {asr_result.get('covered_end_ms')}ms），后续音频内容未纳入歌词匹配",
                })

            lyric_query_list = _build_lyric_query_list(transcript_list)

            # STAGE 2: Search extracted lyric list to identify candidate songs (offline-first; network excluded by default)
            matched_songs: list[dict[str, Any]] = _match_lyrics_offline(lyric_query_list, offline_song_pool)
            network_lyrics_status = "excluded_by_default"
            network_lyrics_errors: list[str] = []
            if self._allow_lyrics_search:
                if run_ctx.network_allowed:
                    if lyric_query_list:
                        online_hits, network_lyrics_errors = _query_lrclib_free_lyrics(
                            lyric_query_list,
                            on_network_connect=lambda: run_ctx.record_network_event("audio_inspect:lrclib"),
                        )
                        network_lyrics_status = "queried_lrclib_free_api"
                        seen_pairs = {
                            (str(s.get("title") or "").lower(), str(s.get("artist") or "").lower())
                            for s in matched_songs
                        }
                        for hit in online_hits:
                            pair = (str(hit.get("title") or "").lower(), str(hit.get("artist") or "").lower())
                            if pair not in seen_pairs:
                                matched_songs.append(hit)
                                seen_pairs.add(pair)
                    else:
                        network_lyrics_status = "skipped_no_lyric_queries"
                else:
                    network_lyrics_status = "blocked_missing_dual_network_consent"

            # Local offline Chromaprint fingerprint (skip for pure narration_speech stems to avoid noisy duplicates)
            chromaprint = (
                None
                if audio_role == "narration_speech"
                else _compute_chromaprint(
                    item.absolute_path,
                    build_info,
                    network_allowed=run_ctx.network_allowed,
                )
            )
            if chromaprint and chromaprint.get("fingerprint"):
                fp_index.setdefault(chromaprint["fingerprint"], []).append(asset.path)

            # Optional AcoustID (excluded by default)
            acoustid_result: dict[str, Any] | None = None
            acoustid_skipped_reason: str | None = None
            if self._acoustid_key and chromaprint and chromaprint.get("fingerprint"):
                comm_approved = self._acoustid_commercial_approved
                if not run_ctx.network_allowed:
                    acoustid_skipped_reason = "AcoustID lookup excluded: dual network consent not enabled"
                elif run_ctx.usage.commercial_use in {"yes", "unknown"} and not comm_approved:
                    acoustid_skipped_reason = (
                        f"AcoustID public free service is non-commercial only; skipped for commercial_use={run_ctx.usage.commercial_use}"
                    )
                else:
                    acoustid_result = _query_acoustid(
                        chromaprint["fingerprint"],
                        int(round(duration_ms / 1000.0)),
                        self._acoustid_key,
                        on_network_connect=lambda: run_ctx.record_network_event("audio_inspect:acoustid"),
                    )

            tag_license_exprs: list[str] = []
            for _rk in ("license", "copyright"):
                _rv = tags.get(_rk)
                if isinstance(_rv, str) and _rv.strip():
                    _clean_rv = _rv.strip()
                    if _clean_rv.lower() not in {x.lower() for x in tag_license_exprs}:
                        tag_license_exprs.append(_clean_rv)
            tag_license = tag_license_exprs[0] if tag_license_exprs else None
            tag_title = tags.get("title")
            tag_artist = tags.get("artist") or tags.get("album_artist") or tags.get("composer")
            tag_source_url: str | None = None
            tag_isrc: str | None = None
            for _tk in ("purl", "url", "website", "comment", "description", "license"):
                _tv = tags.get(_tk) or ""
                if not tag_source_url:
                    for _m_url in re.finditer(r"https?://[^\s<>\"'\)\]]+", _tv):
                        _cand_url = _m_url.group(0).rstrip(".,;:")
                        if not _is_editor_or_encoder_tool_url(_cand_url, _tv):
                            tag_source_url = _cand_url
                            break
                if not tag_isrc:
                    _m_isrc = re.search(r"\bISRC[:\s-]*([A-Z]{2}[A-Z0-9]{3}\d{7})\b", _tv, re.IGNORECASE)
                    if _m_isrc:
                        tag_isrc = _m_isrc.group(1).upper()
            if not tag_isrc and tags.get("isrc"):
                tag_isrc = tags["isrc"].strip().upper()

            # Ledger lookup: ONLY exact SHA-256 match qualifies as sha256_verified!
            # Path-only entries, editable ID3 tags, and lyric matches remain candidates (never auto-verify master recording identity).
            file_ledger_entry, file_match_basis = self.rights_ledger.lookup_with_basis(asset.content_id, asset.path)
            song_ledger_entry = None
            if file_ledger_entry is None:
                if matched_songs:
                    song_ledger_entry = self.rights_ledger.lookup_song(
                        matched_songs[0].get("title"),
                        matched_songs[0].get("artist"),
                    )
                elif tag_title:
                    song_ledger_entry = self.rights_ledger.lookup_song(tag_title, tag_artist)
            effective_ledger = file_ledger_entry or song_ledger_entry
            if file_match_basis == "sha256":
                track_ledger_match_basis = "sha256_verified"
            elif file_match_basis == "path":
                track_ledger_match_basis = "path_candidate_only"
            elif song_ledger_entry is not None:
                track_ledger_match_basis = "song_candidate_only"
            else:
                track_ledger_match_basis = "none"

            # Collect all candidate songs for Stage 3 commercial authorization check
            # File-level ledger ONLY covers a lyric candidate when the ledger explicitly identifies that same work!
            def _file_ledger_identifies_song(rec: dict[str, Any] | None, cand_title: Any, cand_artist: Any) -> bool:
                if not isinstance(rec, dict):
                    return False
                raw_rec_t = rec.get("song_title") if rec.get("song_title") is not None else rec.get("title")
                rec_t = _norm_song_key(raw_rec_t)
                c_t = _norm_song_key(cand_title)
                if not rec_t or not c_t or rec_t != c_t:
                    return False
                # Match performer ONLY against ledger `artist` (never conflate rights-holder `author` with performer!)
                raw_rec_a = rec.get("artist")
                if raw_rec_a is not None and str(raw_rec_a).strip():
                    rec_a = _norm_song_key(raw_rec_a)
                    c_a = _norm_song_key(cand_artist)
                    if not rec_a or not c_a or rec_a != c_a:
                        return False
                return True

            candidate_songs_for_auth: list[dict[str, Any]] = []
            for ms in matched_songs:
                if file_ledger_entry is not None and _file_ledger_identifies_song(
                    file_ledger_entry, ms.get("title"), ms.get("artist")
                ):
                    s_ledger = file_ledger_entry
                    s_basis = "sha256_verified" if file_match_basis == "sha256" else "path_candidate_only"
                else:
                    s_ledger = self.rights_ledger.lookup_song(ms.get("title"), ms.get("artist"))
                    s_basis = "song_candidate_only" if s_ledger is not None else "none"
                # On SHA-256-verified lyric findings, populate performer strictly from ledger artist and expose rights holder separately
                if s_basis == "sha256_verified" and isinstance(s_ledger, dict):
                    resolved_artist = s_ledger.get("artist")
                    resolved_rights_holder = s_ledger.get("author")
                else:
                    resolved_artist = ms.get("artist")
                    resolved_rights_holder = None
                candidate_songs_for_auth.append({
                    **ms,
                    "artist": resolved_artist,
                    "ledger_rights_holder": resolved_rights_holder,
                    "ledger_record": summarize_ledger_record(s_ledger),
                    "ledger_match_basis": s_basis,
                    "asset_exact_ledger_record": (
                        summarize_ledger_record(file_ledger_entry)
                        if file_match_basis == "sha256" and isinstance(file_ledger_entry, dict)
                        else None
                    ),
                })

            acoustid_hit = False
            if acoustid_result and acoustid_result.get("ok"):
                resp_results = (acoustid_result.get("response") or {}).get("results") or []
                if resp_results and isinstance(resp_results[0], dict):
                    top = resp_results[0]
                    recs = top.get("recordings") or []
                    top_rec = recs[0] if recs and isinstance(recs[0], dict) else {}
                    artists = [a.get("name") for a in (top_rec.get("artists") or []) if isinstance(a, dict) and a.get("name")]
                    acoustid_hit = True
                    rec_title = top_rec.get("title") or tag_title
                    rec_artist = ", ".join(artists) or tag_artist
                    findings_by_asset.setdefault(asset.asset_id, []).append({
                        "method": "audio_acoustid_fingerprint",
                        "status": "candidate_match",
                        "risk": "medium",
                        "_skip_policy": True,
                        "location": {"start_ms": 0, "end_ms": duration_ms} if duration_ms > 0 else None,
                        "candidate": {
                            "title": rec_title,
                            "author": rec_artist,
                            "version": top_rec.get("id"),
                            "source_url": f"https://musicbrainz.org/recording/{top_rec['id']}" if top_rec.get("id") else None,
                            "landing_page": None,
                        },
                        "evidence": {
                            "raw_score": top.get("score"),
                            "calibrated_confidence": None,
                            "acoustid_id": top.get("id"),
                            "recording_mbid": top_rec.get("id"),
                            "audio_role": audio_role,
                            "derived_from_video": derived_from_video,
                        },
                        "coverage": {
                            "database": "AcoustID",
                            "limitations": ["AcoustID 仅面向完整原版录音，命中只代表候选录音元数据，不代表商业或同步授权"],
                        },
                        "missing_evidence": ["已发现录音候选，仍需分别核验录音制品权与词曲作品权授权凭证"],
                        "recommendations": ["核对录音权利人与词曲著作权人授权文件，区分原版与改编/视频同步使用权限"],
                    })

            # Optional domestic paid audio recognition APIs (strictly OFF by default; user supplies paid keys + triple gate)
            domestic_rec_status = "disabled_by_default"
            domestic_rec_summary: dict[str, Any] = {
                "status": domestic_rec_status,
                "attempted_providers": [],
                "provider_results": [],
                "errors": [],
            }
            domestic_rec_matches: list[dict[str, Any]] = []
            if self._allow_audio_recognition:
                if audio_role == "narration_speech":
                    domestic_rec_status = "skipped_narration_speech"
                elif not run_ctx.network_allowed:
                    domestic_rec_status = "blocked_missing_dual_network_consent"
                elif not self._audio_recognition_config.active_provider_names():
                    domestic_rec_status = "skipped_no_configured_enabled_provider"
                elif (
                    self._audio_recognition_config.trigger_policy == "unresolved_only"
                    and (file_match_basis == "sha256" or matched_songs or acoustid_hit)
                ):
                    domestic_rec_status = "skipped_already_resolved_locally"
                else:
                    rec_out = recognize_audio_with_providers(
                        item.absolute_path,
                        duration_ms=duration_ms,
                        config=self._audio_recognition_config,
                        ffmpeg_bin=build_info.get("ffmpeg_path"),
                        work_dir=run_ctx.work_dir,
                        source_url=asset.source_url,
                        cos_object_key=asset.metadata.get("cos_object_key"),
                        on_network_event=run_ctx.record_network_event,
                    )
                    domestic_rec_status = str(rec_out.get("status") or "no_match")
                    domestic_rec_matches = list(rec_out.get("matches") or [])
                    domestic_rec_summary = {
                        "status": domestic_rec_status,
                        "attempted_providers": list(rec_out.get("attempted_providers") or []),
                        "provider_results": list(rec_out.get("provider_results") or []),
                        "errors": list(rec_out.get("errors") or []),
                    }
                if domestic_rec_status != domestic_rec_summary.get("status"):
                    domestic_rec_summary["status"] = domestic_rec_status

            if file_ledger_entry is None and song_ledger_entry is None and domestic_rec_matches:
                song_ledger_entry = self.rights_ledger.lookup_song(
                    domestic_rec_matches[0].get("title"),
                    domestic_rec_matches[0].get("artist"),
                )
                if song_ledger_entry is not None:
                    effective_ledger = song_ledger_entry
                    track_ledger_match_basis = "song_candidate_only"

            asr_status_str = str(asr_result.get("status") or "")
            asr_unavailable_or_error = (
                not transcript_list
                and asr_status_str not in {"ok", "ok_truncated", "empty_speech", "pre_extracted_from_video"}
            )
            likely_spoken_prose: bool | None = (
                None
                if (not matched_songs and asr_unavailable_or_error)
                else ((not matched_songs) and _looks_like_spoken_prose(transcript_list))
            )
            pure_speech_like = bool(asset.metadata.get("pure_speech_like"))

            entry_record = {
                "asset_id": asset.asset_id,
                "path": asset.path,
                "audio_role": audio_role,
                "derived_from_video": derived_from_video,
                "separation_method": asset.metadata.get("separation_method"),
                "likely_spoken_prose": likely_spoken_prose,
                "pure_speech_like": pure_speech_like,
                "probe_tool": meta.get("tool"),
                "codec": meta.get("codec"),
                "duration_ms": duration_ms,
                "sample_rate": meta.get("sample_rate"),
                "channels": meta.get("channels"),
                "tags": tags,
                "segments": segments,
                "stage1_transcript_list": transcript_list,
                "stage1_lyric_query_list": lyric_query_list,
                "stage1_asr_meta": {
                    "engine": asr_result.get("engine"),
                    "status": asr_result.get("status"),
                    "model_id": asr_result.get("model_id"),
                    "language": asr_result.get("language"),
                    "error": asr_result.get("error"),
                },
                "stage2_lyric_song_matches": matched_songs,
                "stage2_network_lyrics_status": network_lyrics_status,
                "stage2_network_lyrics_errors": network_lyrics_errors,
                "domestic_audio_recognition": domestic_rec_summary,
                "domestic_audio_recognition_matches": domestic_rec_matches,
                "chromaprint": (
                    {"engine": chromaprint["engine"], "fingerprint_prefix": chromaprint["fingerprint"][:48]}
                    if chromaprint
                    else None
                ),
                "acoustid": acoustid_result,
                "acoustid_skipped_reason": acoustid_skipped_reason,
                "ledger_matched": effective_ledger is not None,
            }
            raw_audio_entries.append(entry_record)

            # Emit dedicated findings for user-configured domestic music recognition hits
            for rec_hit in domestic_rec_matches:
                if file_ledger_entry is not None and _file_ledger_identifies_song(
                    file_ledger_entry, rec_hit.get("title"), rec_hit.get("artist")
                ):
                    r_ledger = file_ledger_entry
                    r_basis = "sha256_verified" if file_match_basis == "sha256" else "path_candidate_only"
                else:
                    r_ledger = self.rights_ledger.lookup_song(rec_hit.get("title"), rec_hit.get("artist"))
                    r_basis = "song_candidate_only" if r_ledger is not None else "none"
                if r_basis == "sha256_verified" and isinstance(r_ledger, dict):
                    rec_resolved_artist = r_ledger.get("artist")
                    rec_rights_holder = r_ledger.get("author")
                else:
                    rec_resolved_artist = rec_hit.get("artist")
                    rec_rights_holder = None
                q_s = int(rec_hit.get("query_start_ms") or 0)
                q_e = int(rec_hit.get("query_end_ms") or duration_ms)
                rec_loc = {"start_ms": q_s, "end_ms": q_e} if (q_e > 0 or duration_ms > 0) else None
                prov_id = str(rec_hit.get("provider") or "domestic_music_api")
                has_commercial_release_meta = bool(rec_hit.get("label") or rec_hit.get("isrc"))
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "audio_music_recognition",
                    "location": rec_loc,
                    "candidate": {
                        "title": rec_hit.get("title"),
                        "author": rec_resolved_artist,
                        "version": rec_hit.get("album") or rec_hit.get("isrc"),
                        "source_url": rec_hit.get("source_url"),
                        "landing_page": None,
                    },
                    "license": {
                        "declared": (r_ledger or {}).get("license") if isinstance(r_ledger, dict) else None,
                        "detected": None,
                        "concluded": None,
                        "license_url": (r_ledger or {}).get("license_url") if isinstance(r_ledger, dict) else None,
                        "conditions": [],
                        "scope_checked": False,
                    },
                    "evidence": {
                        "raw_score": rec_hit.get("raw_score"),
                        "calibrated_confidence": None,
                        "audio_role": audio_role,
                        "derived_from_video": derived_from_video,
                        "recognition_provider": prov_id,
                        "recognition_match_mode": rec_hit.get("match_mode"),
                        "provider_track_id": rec_hit.get("provider_track_id"),
                        "record_label": rec_hit.get("label"),
                        "isrc": rec_hit.get("isrc"),
                        "iswc": rec_hit.get("iswc"),
                        "upc": rec_hit.get("upc"),
                        "release_date": rec_hit.get("release_date"),
                        "db_start_ms": rec_hit.get("db_start_ms"),
                        "db_end_ms": rec_hit.get("db_end_ms"),
                        "corpus_commercial_status": "commercial_restricted" if has_commercial_release_meta else "unknown",
                        "copyright_holder": rec_hit.get("label"),
                        "matched_songs": [
                            {
                                "title": rec_hit.get("title"),
                                "artist": rec_resolved_artist,
                                "top_raw_score": rec_hit.get("raw_score"),
                                "provider": prov_id,
                            }
                        ],
                        "ledger_record": summarize_ledger_record(r_ledger),
                        "ledger_match_basis": r_basis,
                        "ledger_rights_holder": rec_rights_holder,
                        "asset_exact_ledger_record": (
                            summarize_ledger_record(file_ledger_entry)
                            if file_match_basis == "sha256" and isinstance(file_ledger_entry, dict)
                            else None
                        ),
                        "tag_declared_license": tag_license,
                    },
                    "coverage": {
                        "database": f"domestic_audio_recognition:{prov_id}",
                        "limitations": [
                            "外部听歌识曲 API 命中仅代表声纹/旋律候选曲目，不构成司法侵权判定，也不代表已取得商业或视频同步授权",
                            "raw_score 为第三方接口原始匹配分值，不得直接等同于版权侵权概率",
                        ],
                    },
                })

            # Emit dedicated per-song lyric match findings (Stage 2 -> Stage 3 commercial auth)
            for song_cand in candidate_songs_for_auth:
                first_line = (song_cand.get("matched_lines") or [{}])[0]
                loc_ms = (
                    {"start_ms": int(first_line.get("start_ms", 0)), "end_ms": int(first_line.get("end_ms", duration_ms))}
                    if first_line
                    else ({"start_ms": 0, "end_ms": duration_ms} if duration_ms > 0 else None)
                )
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "audio_lyrics_song_match",
                    "location": loc_ms,
                    "candidate": {
                        "title": song_cand.get("title"),
                        "author": song_cand.get("artist"),
                        "version": song_cand.get("album"),
                        "source_url": song_cand.get("source_url"),
                        "landing_page": None,
                    },
                    "license": {
                        "declared": song_cand.get("corpus_license") or (song_cand.get("ledger_record") or {}).get("license"),
                        "detected": None,
                        "concluded": None,
                        "license_url": (song_cand.get("ledger_record") or {}).get("license_url"),
                        "conditions": [],
                        "scope_checked": False,
                    },
                    "evidence": {
                        "raw_score": song_cand.get("top_raw_score"),
                        "calibrated_confidence": None,
                        "audio_role": audio_role,
                        "derived_from_video": derived_from_video,
                        "match_source": song_cand.get("source"),
                        "matched_lyric_count": song_cand.get("matched_lyric_count"),
                        "matched_lines": song_cand.get("matched_lines", [])[:5],
                        "corpus_commercial_status": song_cand.get("corpus_commercial_status"),
                        "copyright_holder": song_cand.get("copyright_holder"),
                        "matched_songs": [
                            {
                                "title": song_cand.get("title"),
                                "artist": song_cand.get("artist"),
                                "top_raw_score": song_cand.get("top_raw_score"),
                            }
                        ],
                        "ledger_record": song_cand.get("ledger_record"),
                        "ledger_match_basis": song_cand.get("ledger_match_basis", "none"),
                        "ledger_rights_holder": song_cand.get("ledger_rights_holder"),
                        "asset_exact_ledger_record": song_cand.get("asset_exact_ledger_record"),
                        "tag_declared_license": tag_license,
                    },
                    "coverage": {
                        "database": str(song_cand.get("source") or "local_lyrics_corpus"),
                        "limitations": [
                            "歌词匹配仅提示高度疑似对应歌曲，仍须人工复核并核查该歌曲的录音制品权与词曲作品权商业授权",
                            "ASR 歌声转写可能受配乐与混响干扰，raw_score 不等同于法律侵权概率",
                        ],
                    },
                })

            # Primary track-level finding: for sha256_verified tracks, use ONLY ledger-declared song_title/artist
            # (never mislabel rights-holder `author` as performer or attach unverified lyric hits!)
            ledger_rights_holder = None
            if track_ledger_match_basis == "sha256_verified" and isinstance(file_ledger_entry, dict):
                primary_title = file_ledger_entry.get("song_title") or file_ledger_entry.get("title")
                primary_artist = file_ledger_entry.get("artist")
                ledger_rights_holder = file_ledger_entry.get("author")
            else:
                primary_title = (
                    (matched_songs[0].get("title") if matched_songs else None)
                    or (domestic_rec_matches[0].get("title") if domestic_rec_matches else None)
                    or tag_title
                )
                primary_artist = (
                    (matched_songs[0].get("artist") if matched_songs else None)
                    or (domestic_rec_matches[0].get("artist") if domestic_rec_matches else None)
                    or tag_artist
                )
            findings_by_asset.setdefault(asset.asset_id, []).append({
                "method": "audio_rights_precheck",
                "location": {"start_ms": 0, "end_ms": duration_ms} if duration_ms > 0 else None,
                "candidate": {
                    "title": primary_title,
                    "author": primary_artist,
                    "version": tags.get("album") or tag_isrc,
                    "source_url": (effective_ledger.get("source_url") if effective_ledger else None) or tag_source_url,
                    "landing_page": (effective_ledger.get("landing_page") if effective_ledger else None) or tag_source_url,
                },
                "license": {
                    "declared": tag_license or (effective_ledger.get("license") if effective_ledger else None),
                    "detected": None,
                    "concluded": None,
                    "license_url": effective_ledger.get("license_url") if effective_ledger else None,
                    "conditions": [],
                    "scope_checked": False,
                },
                "evidence": {
                    "raw_score": (
                        matched_songs[0]["top_raw_score"]
                        if matched_songs
                        else (domestic_rec_matches[0].get("raw_score") if domestic_rec_matches else None)
                    ),
                    "calibrated_confidence": None,
                    "audio_role": audio_role,
                    "derived_from_video": derived_from_video,
                    "separation_method": asset.metadata.get("separation_method"),
                    "narration_transcript_dispatched": asset.metadata.get("narration_transcript_dispatched"),
                    "narration_asr_status": asset.metadata.get("narration_asr_status"),
                    "duration_ms": duration_ms,
                    "segment_count": len(segments),
                    "window_ms": self.window_ms,
                    "overlap_ms": self.overlap_ms,
                    "tags": tags,
                    "chromaprint_computed": chromaprint is not None,
                    "acoustid_hit": acoustid_hit,
                    "acoustid_skipped_reason": acoustid_skipped_reason,
                    "domestic_recognition_status": domestic_rec_status,
                    "domestic_recognition_matches": [
                        {
                            "provider": rm.get("provider"),
                            "title": rm.get("title"),
                            "artist": rm.get("artist"),
                            "label": rm.get("label"),
                            "isrc": rm.get("isrc"),
                            "raw_score": rm.get("raw_score"),
                        }
                        for rm in domestic_rec_matches[:5]
                    ],
                    "stage1_asr_status": asr_result.get("status"),
                    "stage1_asr_model": asr_result.get("model_id"),
                    "stage1_asr_truncated": bool(asr_result.get("truncated")),
                    "stage1_asr_covered_end_ms": asr_result.get("covered_end_ms"),
                    "stage1_transcript_count": len(transcript_list),
                    "stage1_transcript_list": transcript_list[:15],
                    "stage1_lyric_query_count": len(lyric_query_list),
                    "likely_spoken_prose": likely_spoken_prose,
                    "pure_speech_like": pure_speech_like,
                    "stage2_network_lyrics_status": network_lyrics_status,
                    "stage2_offline_song_pool_size": len(offline_song_pool),
                    "matched_songs": [
                        {
                            "title": ms.get("title"),
                            "artist": ms.get("artist"),
                            "top_raw_score": ms.get("top_raw_score"),
                            "matched_lyric_count": ms.get("matched_lyric_count"),
                            "source": ms.get("source"),
                        }
                        for ms in matched_songs[:5]
                    ],
                    "ledger_record": summarize_ledger_record(effective_ledger),
                    "ledger_match_basis": track_ledger_match_basis,
                    "ledger_rights_holder": ledger_rights_holder,
                    "tag_declared_license": tag_license,
                    "tag_declared_licenses": tag_license_exprs,
                    "tag_source_url": tag_source_url,
                    "isrc": tag_isrc or (domestic_rec_matches[0].get("isrc") if domestic_rec_matches else None),
                },
                "coverage": {
                    "database": (
                        "offline-asr-lyrics-corpus-and-rights-ledger"
                        + (" + LRCLIB" if network_lyrics_status == "queried_lrclib_free_api" else "")
                        + (" + AcoustID" if acoustid_hit else "")
                        + (
                            " + " + ",".join(domestic_rec_summary.get("attempted_providers") or [])
                            if domestic_rec_matches
                            else ""
                        )
                    ),
                    "limitations": [
                        "默认已排除联网搜索（优先免费离线）；仅检索本地 --lyrics-corpus 歌词库"
                        if network_lyrics_status == "excluded_by_default"
                        else f"歌词联网检索状态：{network_lyrics_status}",
                        "未识别／曲库未命中，版权状态未知"
                        if (not matched_songs and not acoustid_hit and not domestic_rec_matches)
                        else "已发现歌曲候选，录音与词曲两层的商业授权仍未核验",
                        "音频标签元数据（title/artist/copyright）不等于有效商业或视频同步授权",
                    ],
                },
            })

        # Flag duplicate local Chromaprint fingerprints across multiple audio files
        for fp, paths in fp_index.items():
            if len(paths) > 1:
                findings_by_asset.setdefault("__workspace__", []).append({
                    "method": "audio_local_fingerprint_duplicate",
                    "status": "candidate_match",
                    "risk": "low",
                    "_skip_policy": True,
                    "evidence": {
                        "raw_score": None,
                        "calibrated_confidence": None,
                        "duplicate_paths": paths,
                        "fingerprint_prefix": fp[:48],
                    },
                    "recommendations": ["以下多个音频文件生成了相同的本地 Chromaprint 指纹，可共享同一份两层授权核验记录"],
                })

        return WorkspaceDetectorResult(
            raw={
                "ffmpeg_build": build_info,
                "audio_items": raw_audio_entries,
            },
            findings_by_asset=findings_by_asset,
            derived_assets=derived_assets,
            failed_asset_ids=sorted(set(failed_asset_ids)),
            errors=audio_errors,
            warnings=audio_warnings,
        )

    @staticmethod
    def _collect_ledger_license_exprs(ledger: dict[str, Any] | None) -> list[str]:
        if not isinstance(ledger, dict):
            return []
        exprs: list[str] = []
        top_lic = ledger.get("license")
        if isinstance(top_lic, str) and top_lic.strip():
            exprs.append(top_lic.strip())
        for layer_key in ("recording_rights", "composition_rights"):
            layer = ledger.get(layer_key)
            if isinstance(layer, dict):
                l_lic = layer.get("license")
                if isinstance(l_lic, str) and l_lic.strip() and l_lic.strip() not in exprs:
                    exprs.append(l_lic.strip())
        return exprs

    @staticmethod
    def _ledger_has_non_commercial_license(ledger: dict[str, Any] | None) -> bool:
        return any(
            classify_license_expression(expr) == "non_commercial"
            for expr in AudioInspectionDetector._collect_ledger_license_exprs(ledger)
        )

    @staticmethod
    def _extract_explicit_ledger_denials(
        ledger: dict[str, Any] | None,
        usage: UsageContext,
        *,
        require_video_sync: bool,
    ) -> list[str]:
        """Extract all applicable explicit false denials and invalid boolean types from top-level and both rights layers."""
        if not isinstance(ledger, dict):
            return []
        denials: list[str] = []
        top_rules = (
            ("cleared", True, "整体清权状态"),
            ("sync_ok", require_video_sync, "视频音画同步使用"),
            ("commercial_ok", usage.commercial_use == "yes", "商业使用"),
            ("redistribution_ok", usage.distribution == "distribution", "对外再分发"),
            ("modification_ok", usage.modifications == "yes", "修改或二次创作"),
        )
        for flag_key, is_active, flag_label in top_rules:
            if flag_key not in ledger:
                continue
            val = ledger[flag_key]
            if val is False:
                if is_active:
                    denials.append(f"授权台账顶层明确禁止{flag_label}（{flag_key} == false），嵌套层不得覆盖该限制")
            elif not isinstance(val, bool):
                denials.append(f"授权台账顶层 {flag_key} 字段类型无效（不得为 null 或非布尔值，必须为 true/false）")

        for layer_key, label in (("recording_rights", "录音制品权"), ("composition_rights", "词曲作品权")):
            layer = ledger.get(layer_key)
            if not isinstance(layer, dict):
                continue
            for bf in ("cleared", "commercial_ok", "redistribution_ok", "modification_ok", "sync_ok"):
                if bf in layer and not isinstance(layer[bf], bool):
                    denials.append(f"[{label}] 授权台账 {bf} 字段类型无效（不得为 null 或非布尔值，必须为 true/false）")
            if layer.get("cleared") is False:
                denials.append(f"[{label}] 授权台账明确标注未清权（cleared == false）")
            if usage.commercial_use == "yes" and layer.get("commercial_ok") is False:
                denials.append(f"[{label}] 授权台账明确禁止商业使用（commercial_ok == false）")
            if usage.distribution == "distribution" and layer.get("redistribution_ok") is False:
                denials.append(f"[{label}] 授权台账明确禁止对外再分发（redistribution_ok == false）")
            if usage.modifications == "yes" and layer.get("modification_ok") is False:
                denials.append(f"[{label}] 授权台账明确禁止修改或二次创作（modification_ok == false）")
            if require_video_sync and layer.get("sync_ok") is False:
                denials.append(f"[{label}] 授权台账明确禁止视频音画同步使用（sync_ok == false），平台通配符不得覆盖该限制")
        return list(dict.fromkeys(denials))

    def _extract_explicit_scope_conflicts(
        self,
        ledger: dict[str, Any] | None,
        usage: UsageContext,
        *,
        require_video_sync: bool,
    ) -> tuple[list[str], list[str]]:
        """Collect explicit boolean scope prohibitions (sync_ok/commercial_ok/redistribution_ok/modification_ok == false)."""
        if not isinstance(ledger, dict):
            return [], []
        conditions: list[str] = []
        messages: list[str] = []
        top_checks = (
            ("sync_ok", require_video_sync, "video_sync_prohibited", "授权台账顶层明确禁止视频音画同步使用（sync_ok == false），嵌套层不得覆盖该限制"),
            ("commercial_ok", usage.commercial_use == "yes", "commercial_use_prohibited", "授权台账顶层明确禁止商业使用（commercial_ok == false），嵌套层不得覆盖该限制"),
            ("redistribution_ok", usage.distribution == "distribution", "redistribution_prohibited", "授权台账顶层明确禁止对外再分发（redistribution_ok == false），嵌套层不得覆盖该限制"),
            ("modification_ok", usage.modifications == "yes", "modification_prohibited", "授权台账顶层明确禁止修改或二次创作（modification_ok == false），嵌套层不得覆盖该限制"),
        )
        for key, active, cond, msg in top_checks:
            if active and ledger.get(key) is False:
                conditions.append(cond)
                messages.append(msg)
        for layer_key, label in (("recording_rights", "录音制品权"), ("composition_rights", "词曲作品权")):
            layer = ledger.get(layer_key)
            if not isinstance(layer, dict):
                continue
            if require_video_sync and layer.get("sync_ok") is False:
                conditions.append("video_sync_prohibited")
                messages.append(f"[{label}] 授权台账明确禁止视频音画同步使用（sync_ok == false），平台通配符不得覆盖该限制")
            if usage.commercial_use == "yes" and layer.get("commercial_ok") is False:
                conditions.append("commercial_use_prohibited")
                messages.append(f"[{label}] 授权台账明确禁止商业使用（commercial_ok == false）")
            if usage.distribution == "distribution" and layer.get("redistribution_ok") is False:
                conditions.append("redistribution_prohibited")
                messages.append(f"[{label}] 授权台账明确禁止对外再分发（redistribution_ok == false）")
            if usage.modifications == "yes" and layer.get("modification_ok") is False:
                conditions.append("modification_prohibited")
                messages.append(f"[{label}] 授权台账明确禁止修改或二次创作（modification_ok == false）")
        return list(dict.fromkeys(conditions)), list(dict.fromkeys(messages))

    def _evaluate_two_layer_commercial_auth(
        self,
        ledger: dict[str, Any] | None,
        usage: UsageContext,
        *,
        require_video_sync: bool,
    ) -> tuple[bool, list[str]]:
        if not isinstance(ledger, dict):
            missing = [
                "缺少录音制品权（recording_rights）商业授权凭证",
                "缺少词曲作品权（composition_rights）商业授权凭证",
            ]
            if require_video_sync:
                missing.append("音轨来自视频，缺少音画同步权（Sync License / sync_ok）授权凭证")
            return False, missing

        missing: list[str] = []

        # Record-level explicit denials (applicable false flags, top-level cleared==false, or invalid non-bool types) block clearance and cannot be overridden by nested layers.
        top_denial_rules = (
            ("cleared", True, "整体清权状态"),
            ("sync_ok", require_video_sync, "视频音画同步使用"),
            ("commercial_ok", usage.commercial_use == "yes", "商业使用"),
            ("redistribution_ok", usage.distribution == "distribution", "对外再分发"),
            ("modification_ok", usage.modifications == "yes", "修改或二次创作"),
        )
        for flag_key, is_active, flag_label in top_denial_rules:
            if flag_key not in ledger:
                continue
            flag_val = ledger[flag_key]
            if flag_val is False:
                if is_active:
                    missing.append(f"授权台账顶层明确禁止{flag_label}（{flag_key} == false），嵌套层不得覆盖该限制")
            elif not isinstance(flag_val, bool):
                missing.append(f"授权台账顶层 {flag_key} 字段类型无效（不得为 null 或非布尔值，必须为 true/false）")

        def _validate_layer_bool_types(layer: dict[str, Any], label: str) -> list[str]:
            errs: list[str] = []
            for bf in ("cleared", "commercial_ok", "redistribution_ok", "modification_ok", "sync_ok"):
                if bf in layer and not isinstance(layer[bf], bool):
                    errs.append(f"[{label}] 授权台账 {bf} 字段类型无效（不得为 null 或非布尔值，必须为 true/false）")
            return errs

        rec_layer = ledger.get("recording_rights") if isinstance(ledger.get("recording_rights"), dict) else None
        comp_layer = ledger.get("composition_rights") if isinstance(ledger.get("composition_rights"), dict) else None

        if rec_layer is None:
            missing.append("录音制品权（recording_rights）尚未在授权台账中核验清权")
        else:
            type_errs_r = _validate_layer_bool_types(rec_layer, "录音制品权")
            if rec_layer.get("cleared") is not True:
                missing.append("录音制品权（recording_rights）尚未在授权台账中核验清权")
                missing.extend(type_errs_r)
            else:
                ok_r, gaps_r = ledger_covers_usage(rec_layer, usage, require_video_sync=require_video_sync)
                if not ok_r:
                    missing.extend(f"[录音制品权] {g}" for g in gaps_r)

        if comp_layer is None:
            missing.append("词曲作品权（composition_rights）尚未在授权台账中核验清权")
        else:
            type_errs_c = _validate_layer_bool_types(comp_layer, "词曲作品权")
            if comp_layer.get("cleared") is not True:
                missing.append("词曲作品权（composition_rights）尚未在授权台账中核验清权")
                missing.extend(type_errs_c)
            else:
                ok_c, gaps_c = ledger_covers_usage(comp_layer, usage, require_video_sync=require_video_sync)
                if not ok_c:
                    missing.extend(f"[词曲作品权] {g}" for g in gaps_c)

        # Merge all applicable explicit top-level and nested denials regardless of whether a layer had cleared!=true
        explicit_denials = self._extract_explicit_ledger_denials(
            ledger, usage, require_video_sync=require_video_sync
        )
        missing = list(dict.fromkeys([*missing, *explicit_denials]))

        # Audio two-layer clearance & scope verification strictly require known usage dimensions
        if usage.commercial_use == "unknown" and not any("commercial_use=unknown" in m for m in missing):
            missing.append("未提供商业使用场景（commercial_use=unknown），尚无法完成商业用途范围核对")
        if usage.distribution == "unknown" and not any("distribution=unknown" in m for m in missing):
            missing.append("未提供分发方式（distribution=unknown），尚无法完成音频分发范围核对")
        if usage.modifications == "unknown" and not any("modifications=unknown" in m for m in missing):
            missing.append("未提供是否修改/二次创作场景（modifications=unknown），尚无法完成音频改编范围核对")

        return (len(missing) == 0), missing

    def evaluate_with_context(
        self,
        result: WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> WorkspaceDetectorResult:
        evaluated_map: dict[str, list[dict[str, Any]]] = {}
        all_usage_dims_known = (
            usage.commercial_use != "unknown"
            and usage.distribution != "unknown"
            and usage.modifications != "unknown"
        )
        for asset_key, templates in result.findings_by_asset.items():
            out_list: list[dict[str, Any]] = []
            for raw_template in templates:
                template = deepcopy(raw_template)
                if template.get("_skip_policy"):
                    template.pop("_skip_policy", None)
                    out_list.append(template)
                    continue

                method = template.get("method")
                evidence = template.get("evidence", {})
                ledger = evidence.get("ledger_record")
                derived_from_video = bool(evidence.get("derived_from_video"))
                audio_role = str(evidence.get("audio_role") or "standalone_audio")
                declared = (template.get("license") or {}).get("declared")
                declared_cat = classify_license_expression(declared)

                # Stage 2 -> Stage 3 dedicated lyric-matched or domestic-API-recognized song commercial authorization evaluation
                if method in {"audio_lyrics_song_match", "audio_music_recognition"}:
                    is_music_rec = method == "audio_music_recognition"
                    rec_prov = str(evidence.get("recognition_provider") or "domestic_music_api")
                    rec_label = str(evidence.get("record_label") or "").strip()
                    rec_isrc = str(evidence.get("isrc") or "").strip()
                    source_prefix = f"通过国内听歌识曲接口（{rec_prov}）" if is_music_rec else "通过音频转文字→歌词检索"
                    title = (template.get("candidate") or {}).get("title") or "未知曲目"
                    artist = (template.get("candidate") or {}).get("author")
                    song_label = f"《{title}》" + (f"（{artist}）" if artist else "")
                    release_note = ""
                    if is_music_rec and (rec_label or rec_isrc):
                        meta_bits = []
                        if rec_label:
                            meta_bits.append(f"发行厂牌：{rec_label}")
                        if rec_isrc:
                            meta_bits.append(f"ISRC：{rec_isrc}")
                        release_note = f"（{'，'.join(meta_bits)}）"
                    corpus_status = str(evidence.get("corpus_commercial_status") or "unknown").lower()
                    match_basis = str(evidence.get("ledger_match_basis") or "none")
                    file_identity_verified = match_basis == "sha256_verified"
                    asset_exact_ledger = (
                        evidence.get("asset_exact_ledger_record")
                        if isinstance(evidence.get("asset_exact_ledger_record"), dict)
                        else None
                    )
                    tag_lic = evidence.get("tag_declared_license")
                    cand_exprs: list[str] = []
                    if isinstance(tag_lic, str) and tag_lic.strip():
                        cand_exprs.append(tag_lic.strip())
                    if file_identity_verified:
                        for l_expr in self._collect_ledger_license_exprs(ledger):
                            if l_expr not in cand_exprs:
                                cand_exprs.append(l_expr)
                    for l_expr in self._collect_ledger_license_exprs(asset_exact_ledger):
                        if l_expr not in cand_exprs:
                            cand_exprs.append(l_expr)
                    cand_expr_state, cand_expr_reasons, cand_expr_triggers = evaluate_conjunctive_usage_restrictions(
                        cand_exprs, usage
                    )
                    exact_nc_conflict = cand_expr_state == "conflict" or (
                        usage.commercial_use == "yes"
                        and (
                            classify_license_expression(tag_lic) == "non_commercial"
                            or (file_identity_verified and self._ledger_has_non_commercial_license(ledger))
                            or self._ledger_has_non_commercial_license(asset_exact_ledger)
                        )
                    )
                    if cand_expr_triggers:
                        trig_joined = " AND ".join(dict.fromkeys(cand_expr_triggers))
                        template["license"]["detected"] = trig_joined
                        if not template["license"].get("declared"):
                            template["license"]["declared"] = trig_joined

                    cleared, gaps = self._evaluate_two_layer_commercial_auth(
                        ledger,
                        usage,
                        require_video_sync=derived_from_video,
                    )
                    asset_exact_cleared = False
                    if ledger is None and asset_exact_ledger is not None:
                        asset_exact_cleared, _asset_exact_gaps = self._evaluate_two_layer_commercial_auth(
                            asset_exact_ledger,
                            usage,
                            require_video_sync=derived_from_video,
                        )
                    ledger_denials = self._extract_explicit_ledger_denials(
                        ledger, usage, require_video_sync=derived_from_video
                    )
                    asset_denials = (
                        self._extract_explicit_ledger_denials(
                            asset_exact_ledger, usage, require_video_sync=derived_from_video
                        )
                        if asset_exact_ledger is not None and asset_exact_ledger != ledger
                        else []
                    )
                    explicit_denials = list(dict.fromkeys([*ledger_denials, *asset_denials]))
                    all_gaps = list(dict.fromkeys([*gaps, *explicit_denials]))
                    if asset_denials:
                        cleared = False
                        asset_exact_cleared = False

                    evidence["stage3_commercial_auth"] = {
                        "song_title": title,
                        "artist": artist,
                        "ledger_match_basis": match_basis,
                        "song_level_ledger_cleared": bool(cleared and not exact_nc_conflict and not explicit_denials),
                        "master_recording_identity_verified": file_identity_verified,
                        "asset_exact_sha256_cleared_different_title": bool(
                            asset_exact_cleared and not exact_nc_conflict and not explicit_denials
                        ),
                        "commercial_auth_cleared": bool(
                            cleared
                            and file_identity_verified
                            and all_usage_dims_known
                            and not exact_nc_conflict
                            and not explicit_denials
                        ),
                        "require_video_sync": derived_from_video,
                        "explicit_denials": explicit_denials,
                        "gaps": all_gaps,
                    }

                    rec_layer = (
                        ledger.get("recording_rights")
                        if isinstance(ledger, dict) and isinstance(ledger.get("recording_rights"), dict)
                        else None
                    )
                    rec_rights_verified = bool(
                        file_identity_verified
                        and rec_layer is not None
                        and rec_layer.get("cleared") is True
                        and ledger_covers_usage(rec_layer, usage, require_video_sync=derived_from_video)[0]
                        and not explicit_denials
                    )

                    cand_kind_label = "听歌识曲候选歌曲" if is_music_rec else "歌词候选歌曲"
                    if exact_nc_conflict:
                        conflict_conds = sorted(
                            set(cand_expr_reasons)
                            | ({"non_commercial_restriction"} if not cand_expr_reasons else set())
                        )
                        template["status"] = "confirmed_conflict"
                        template["risk"] = "high"
                        template["license"]["concluded"] = None
                        template["license"]["conditions"] = conflict_conds
                        template["license"]["scope_checked"] = bool(all_usage_dims_known and not explicit_denials)
                        template["missing_evidence"] = [
                            f"{cand_kind_label} {song_label} 的音频元数据或授权记录声明限制非商业或禁止演绎使用，与当前场景冲突",
                            *explicit_denials,
                        ]
                        template["recommendations"] = [
                            "替换已获商业授权音频，或向录音与词曲权利人另行取得商业授权"
                        ]
                    elif cleared and file_identity_verified and all_usage_dims_known:
                        template["status"] = "verified_license"
                        template["risk"] = "low"
                        template["license"]["concluded"] = (ledger or {}).get("license") or declared
                        template["license"]["scope_checked"] = True
                        template["missing_evidence"] = []
                        template["recommendations"] = [
                            f"{cand_kind_label} {song_label} 已按精确 SHA-256 文件台账核验录音权与词曲权商业授权；请留存授权合同与署名归档"
                        ]
                    elif asset_exact_cleared and not explicit_denials and cand_expr_state != "needs_info":
                        reg_title = (
                            (asset_exact_ledger or {}).get("song_title")
                            or (asset_exact_ledger or {}).get("title")
                            or "已登记文件"
                        )
                        template["status"] = "needs_information"
                        template["risk"] = "medium"
                        template["license"]["concluded"] = None
                        template["license"]["scope_checked"] = False
                        template["missing_evidence"] = [
                            f"当前音频文件精确 SHA-256 台账（登记标题：{reg_title}）已核验当前场景两层商业授权，但登记曲名与{cand_kind_label} {song_label} 不一致，需人工确认是否系同一授权作品或误匹配"
                        ]
                        template["recommendations"] = [
                            f"核实当前音频确为台账登记的授权作品（或将 song_title 补充为《{title}》），确认不存在未授权插曲/采样片段"
                        ]
                    elif cleared and match_basis in {"song_candidate_only", "path_candidate_only"}:
                        # Neither song-level nor path-only records verify master recording SHA-256 identity!
                        template["status"] = "candidate_match"
                        template["risk"] = "low"
                        template["license"]["concluded"] = None
                        template["license"]["scope_checked"] = False
                        basis_desc = (
                            "相对路径"
                            if match_basis == "path_candidate_only"
                            else ("听歌识曲/歌曲级" if is_music_rec else "歌词/歌曲级")
                        )
                        template["missing_evidence"] = [
                            f"台账仅按{basis_desc}匹配显示 {song_label} 已登记两层商业授权，未核验文件 SHA-256，无法证明当前音频即为已授权母带录音版本"
                        ]
                        template["recommendations"] = [
                            f"人工核实当前音频确为已获授权的 {song_label} 母带录音版本后，将该文件 SHA-256 写入 --rights-ledger 即可完成精确清权"
                        ]
                    elif (corpus_status == "commercial_restricted" or declared_cat == "non_commercial") and usage.commercial_use == "yes":
                        template["status"] = "candidate_match"
                        template["risk"] = "high"
                        template["license"]["conditions"] = ["commercial_music_license_required"]
                        template["missing_evidence"] = [
                            f"{source_prefix}命中受商业版权保护候选歌曲 {song_label}{release_note}，但没有查到有效的商业授权凭证",
                            *all_gaps,
                        ]
                        template["recommendations"] = [
                            f"请核实音频是否使用了 {song_label}：商业发布前须向词曲著作权人及唱片公司取得商业授权"
                            + ("与视频同步权（Sync License），" if derived_from_video else "，")
                            + "或替换为已清权无版权/商用配乐"
                        ]
                    elif not is_music_rec and corpus_status == "public_domain" and not rec_rights_verified:
                        template["status"] = "candidate_match"
                        template["risk"] = "high" if usage.commercial_use == "yes" else "medium"
                        template["license"]["scope_checked"] = False
                        template["missing_evidence"] = [
                            f"{source_prefix}命中词曲公有领域候选作品 {song_label}{release_note}，但当前具体录音版本、编曲与表演者权（邻接权）尚未清权",
                            *all_gaps,
                        ]
                        template["recommendations"] = [
                            f"候选词曲《{title}》在本地词库标注为公有领域，但当前具体录音版本、编曲与表演者权（邻接权）仍可能受版权保护；请核实该录音制品权授权并留存凭证，或替换为已清权录音"
                        ]
                    else:
                        template["status"] = "candidate_match"
                        template["risk"] = "high" if usage.commercial_use == "yes" else "medium"
                        template["license"]["scope_checked"] = False
                        template["missing_evidence"] = [
                            f"{source_prefix}命中候选歌曲 {song_label}{release_note}，商业授权状态尚未清权",
                            *all_gaps,
                        ]
                        template["recommendations"] = [
                            f"核实歌曲 {song_label} 的词曲著作权与录音制品权授权并留存凭证，或替换已清权配乐"
                        ]
                    out_list.append(template)
                    continue

                # Explicit NC / ND usage conflicts from independent audio tags OR sha256_verified ledger -> confirmed_conflict/high
                # Evaluated BEFORE narration_speech branch so narration stems cannot bypass exact-hash/tag restrictions!
                match_basis = str(evidence.get("ledger_match_basis") or "none")
                tag_lic = evidence.get("tag_declared_license")
                tag_lics = evidence.get("tag_declared_licenses")
                exprs_to_check: list[str] = []
                if isinstance(tag_lics, list):
                    for _tl in tag_lics:
                        if isinstance(_tl, str) and _tl.strip() and _tl.strip() not in exprs_to_check:
                            exprs_to_check.append(_tl.strip())
                elif isinstance(tag_lic, str) and tag_lic.strip():
                    exprs_to_check.append(tag_lic.strip())
                if match_basis == "sha256_verified":
                    for l_expr in self._collect_ledger_license_exprs(ledger):
                        if l_expr not in exprs_to_check:
                            exprs_to_check.append(l_expr)
                expr_state, expr_reasons, _expr_triggers = evaluate_conjunctive_usage_restrictions(exprs_to_check, usage)
                trigger_expr_str = " AND ".join(dict.fromkeys(_expr_triggers)) if _expr_triggers else (
                    tag_lic.strip() if isinstance(tag_lic, str) and tag_lic.strip() else None
                )
                if expr_state == "conflict":
                    extra_invalid = self._extract_explicit_ledger_denials(
                        ledger, usage, require_video_sync=derived_from_video
                    )
                    conflict_desc_parts: list[str] = []
                    if "non_commercial_restriction" in expr_reasons:
                        conflict_desc_parts.append("非商业使用限制（NonCommercial）")
                    if "no_derivatives_restriction" in expr_reasons:
                        conflict_desc_parts.append("禁止演绎限制（NoDerivatives，禁止剪辑/修改后公开传播）")
                    conflict_desc = "、".join(conflict_desc_parts) or "许可限制条款"
                    template["status"] = "confirmed_conflict"
                    template["risk"] = "high"
                    if trigger_expr_str:
                        template["license"]["detected"] = trigger_expr_str
                        if not template["license"].get("declared"):
                            template["license"]["declared"] = trigger_expr_str
                    template["license"]["concluded"] = None
                    template["license"]["conditions"] = sorted(set(expr_reasons))
                    template["license"]["scope_checked"] = bool(all_usage_dims_known and not extra_invalid)
                    template["missing_evidence"] = [
                        f"音频元数据或授权记录声明包含{conflict_desc}，与当前使用场景冲突",
                        *extra_invalid,
                    ]
                    template["recommendations"] = [
                        "替换允许当前商业与修改分发场景的已授权音频，或向录音与词曲权利人另行取得书面授权"
                    ]
                    out_list.append(template)
                    continue

                # Explicit boolean scope prohibitions (sync_ok/commercial_ok/redistribution_ok/modification_ok == false)
                # MUST be evaluated BEFORE the `needs_info` uncertainty branch so a definite ledger denial is never downgraded to medium!
                if match_basis == "sha256_verified" and isinstance(ledger, dict):
                    conflict_conds, conflict_msgs = self._extract_explicit_scope_conflicts(
                        ledger, usage, require_video_sync=derived_from_video
                    )
                    if conflict_conds:
                        all_denials = self._extract_explicit_ledger_denials(
                            ledger, usage, require_video_sync=derived_from_video
                        )
                        has_type_err = any("类型无效" in m for m in all_denials)
                        combined_conds = sorted(set(conflict_conds) | (set(expr_reasons) if expr_state == "needs_info" else set()))
                        template["status"] = "confirmed_conflict"
                        template["risk"] = "high"
                        template["license"]["concluded"] = None
                        template["license"]["conditions"] = combined_conds
                        template["license"]["scope_checked"] = bool(all_usage_dims_known and not has_type_err)
                        template["missing_evidence"] = list(dict.fromkeys([*conflict_msgs, *all_denials]))
                        if "video_sync_prohibited" in conflict_conds:
                            template["recommendations"] = [
                                "精确台账明确禁止该音频用于视频音画同步（sync_ok == false），请替换已获视频同步权（Sync License）的音频或另行向录音与词曲权利人取得书面同步授权"
                            ]
                        else:
                            template["recommendations"] = [
                                "精确台账明确禁止当前商业/分发/修改使用场景，请替换已获对应范围授权的音频或另行取得权利人书面授权"
                            ]
                        out_list.append(template)
                        continue

                if expr_state == "needs_info" and match_basis == "sha256_verified" and isinstance(ledger, dict):
                    extra_invalid = self._extract_explicit_ledger_denials(
                        ledger, usage, require_video_sync=derived_from_video
                    )
                    template["status"] = "needs_information"
                    template["risk"] = "medium" if usage.commercial_use == "yes" else "needs_evidence"
                    if trigger_expr_str:
                        template["license"]["detected"] = trigger_expr_str
                        if not template["license"].get("declared"):
                            template["license"]["declared"] = trigger_expr_str
                    template["license"]["concluded"] = None
                    template["license"]["conditions"] = sorted(set(expr_reasons))
                    template["license"]["scope_checked"] = False
                    template["missing_evidence"] = [
                        "音频元数据或授权记录包含非商业或禁止演绎（NoDerivatives）条款，尚未明确商业/修改/分发场景，无法确认清权",
                        *extra_invalid,
                    ]
                    template["recommendations"] = [
                        "补充商业使用与修改分发场景信息；如涉及受限用途须替换或另行取得书面授权"
                    ]
                    out_list.append(template)
                    continue

                # Narration speech isolated stem from video: focus on speech script & voiceover rights, not BGM song rights
                if audio_role == "narration_speech":
                    t_count = int(evidence.get("stage1_transcript_count") or 0)
                    dispatched = evidence.get("narration_transcript_dispatched") is True
                    nar_asr_status = str(evidence.get("narration_asr_status") or evidence.get("stage1_asr_status") or "unknown")
                    nar_cleared, nar_gaps = self._evaluate_two_layer_commercial_auth(
                        ledger, usage, require_video_sync=derived_from_video
                    )
                    nar_extra_invalid = self._extract_explicit_ledger_denials(
                        ledger, usage, require_video_sync=derived_from_video
                    )
                    template["status"] = "needs_information"
                    if nar_extra_invalid:
                        template["risk"] = "medium" if usage.commercial_use == "yes" else "needs_evidence"
                    elif isinstance(ledger, dict) and match_basis == "sha256_verified" and nar_cleared:
                        template["risk"] = "low"
                    elif isinstance(ledger, dict) and match_basis == "sha256_verified" and nar_gaps and usage.commercial_use == "yes":
                        template["risk"] = "medium"
                    else:
                        template["risk"] = "needs_evidence"
                    if dispatched:
                        trunc_suffix = (
                            f"（注意：转写达到分段上限，仅覆盖至 {evidence.get('stage1_asr_covered_end_ms')}ms）"
                            if evidence.get("stage1_asr_truncated")
                            else ""
                        )
                        dispatch_note = f"已自动派生为解说文本并送入下游文章查重链路{trunc_suffix}，请核验解说词原创性/引用来源及配音演员表演者权"
                        rec_note = "结合下游解说转写文本查重结果确认解说稿无抄袭，并确认配音为自有或已获商业配音授权"
                    else:
                        dispatch_note = f"未能自动派生解说转写文本（ASR 状态：{nar_asr_status}），本次未对解说词执行文本查重，请人工核验解说稿与配音权"
                        rec_note = "请确认本地已缓存完整 faster-whisper 离线模型或手动提交解说词文本进行查重，并核验配音授权"
                    template["missing_evidence"] = [
                        f"已从视频中降噪并隔离出解说人声轨（转写文字分段：{t_count} 条），已与歌曲/BGM 音轨分流处理",
                        dispatch_note,
                        *nar_extra_invalid,
                    ]
                    template["recommendations"] = [rec_note]
                    out_list.append(template)
                    continue

                # Two-layer rights ledger check: recording_rights AND composition_rights (+ video sync if derived)
                cleared, gaps = self._evaluate_two_layer_commercial_auth(
                    ledger,
                    usage,
                    require_video_sync=derived_from_video,
                )
                if isinstance(ledger, dict):
                    if cleared and match_basis == "sha256_verified" and all_usage_dims_known:
                        template["status"] = "verified_license"
                        template["risk"] = "low"
                        template["license"]["concluded"] = ledger.get("license") or declared
                        template["license"]["scope_checked"] = True
                        template["missing_evidence"] = []
                        template["recommendations"] = [
                            "录音制品权与词曲作品权"
                            + ("（含视频音画同步范围）" if derived_from_video else "")
                            + "已在精确 SHA-256 文件台账核验；请按协议保留必要署名与授权归档"
                        ]
                    elif cleared and match_basis in {"song_candidate_only", "path_candidate_only"}:
                        # Neither path-only entries nor editable tags/lyric matches grant track-level verified_license!
                        template["status"] = "candidate_match"
                        template["risk"] = "medium" if usage.commercial_use == "yes" else "needs_evidence"
                        template["license"]["concluded"] = None
                        template["license"]["scope_checked"] = False
                        basis_label = "路径同名（未绑定 SHA-256）" if match_basis == "path_candidate_only" else "可编辑音频标签或歌词线索"
                        template["missing_evidence"] = [
                            f"仅凭{basis_label}匹配到授权记录，无法证明当前音频文件确系已授权母带录音版本",
                            "请核对当前录音文件的真实来源并将其精确 SHA-256 登记至 --rights-ledger 后再确认清权",
                        ]
                        template["recommendations"] = [
                            "核实当前录音母带与授权合同曲目一致后，将本文件 SHA-256 写入 --rights-ledger 完成精确清权"
                        ]
                    else:
                        template["status"] = "candidate_match" if match_basis == "path_candidate_only" else "needs_information"
                        template["risk"] = "medium" if usage.commercial_use == "yes" else "needs_evidence"
                        template["missing_evidence"] = (
                            ["仅按相对路径匹配到未绑定 SHA-256 的授权候选记录，且授权范围存在缺口", *gaps]
                            if match_basis == "path_candidate_only"
                            else gaps
                        )
                        template["recommendations"] = ["在授权台账中补齐录音制品权与词曲作品权两层清权证据、适用场景及精确文件 SHA-256"]
                else:
                    matched_songs = evidence.get("matched_songs") or []
                    rec_hits = evidence.get("domestic_recognition_matches") or []
                    acoustid_hit = bool(evidence.get("acoustid_hit"))
                    asr_status = str(evidence.get("stage1_asr_status") or "")
                    has_song_hit = bool(matched_songs or rec_hits)
                    template["status"] = "candidate_match" if has_song_hit else "needs_information"
                    template["risk"] = (
                        "high"
                        if (has_song_hit and usage.commercial_use == "yes")
                        else ("medium" if usage.commercial_use == "yes" else "needs_evidence")
                    )
                    if matched_songs:
                        top_s = matched_songs[0]
                        lead_gap = (
                            f"通过音频转文字→歌词检索命中候选歌曲《{top_s.get('title')}》"
                            f"{'（' + str(top_s.get('artist')) + '）' if top_s.get('artist') else ''}，但尚未查到商业授权"
                        )
                    elif rec_hits:
                        top_r = rec_hits[0]
                        lead_gap = (
                            f"通过国内听歌识曲接口（{top_r.get('provider') or 'domestic_api'}）命中候选歌曲《{top_r.get('title')}》"
                            f"{'（' + str(top_r.get('artist')) + '）' if top_r.get('artist') else ''}，但尚未查到商业授权"
                        )
                    elif acoustid_hit:
                        lead_gap = "已获得 AcoustID 录音候选，但授权状态仍待核验"
                    elif evidence.get("likely_spoken_prose") or evidence.get("pure_speech_like"):
                        lead_gap = "音频疑似演讲/访谈/口播人声，未命中歌曲曲库，来源与口述/录音授权状态未知"
                    else:
                        lead_gap = "未识别／曲库未命中，版权状态未知"
                    extra_asr_gap: list[str] = []
                    if asr_status == "local_model_not_cached":
                        extra_asr_gap.append("本机未缓存离线 faster-whisper 模型权重，未能执行本地离线音频转文字（已拒绝静默联网下载）")
                    elif int(evidence.get("stage2_offline_song_pool_size") or 0) == 0:
                        extra_asr_gap.append("未提供本地 --lyrics-corpus 歌词库且默认已排除联网搜歌词，无法比对外部歌曲歌词")
                    template["missing_evidence"] = [lead_gap, *extra_asr_gap, *gaps]
                    if (
                        not has_song_hit
                        and not acoustid_hit
                        and (evidence.get("likely_spoken_prose") or evidence.get("pure_speech_like"))
                    ):
                        template["recommendations"] = [
                            "请核查演讲人/受访者口述内容著作权与原始录音授权凭证；若确认含背景配乐请另行核验音乐同步授权"
                        ]
                    else:
                        template["recommendations"] = [
                            "补充来源、录音制品权与词曲作品权（视频配乐另需 sync_ok）两层授权凭证，或替换为已清权配乐",
                            "如需扩大离线歌词匹配范围，可通过 --lyrics-corpus 指定本地免费 .json/.lrc 歌词库",
                        ]
                out_list.append(template)
            evaluated_map[asset_key] = out_list
        return WorkspaceDetectorResult(
            raw=result.raw,
            findings_by_asset=evaluated_map,
            derived_assets=result.derived_assets,
            failed_asset_ids=result.failed_asset_ids,
            errors=result.errors,
            warnings=result.warnings,
        )
