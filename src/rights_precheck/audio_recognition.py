from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import time
from typing import Any
from urllib import parse as urllib_parse
import uuid

from .detectors.cli_tool import run_cli
from .models import SCHEMA_VERSION
from .search_providers import is_valid_http_url, validate_local_path
from .snapshot import SnapshotError, post_json_pinned

AUDIO_RECOGNITION_CATALOG: dict[str, dict[str, Any]] = {
    "xfyun_music": {
        "name": "科大讯飞开放平台·歌曲识别 WebAPI",
        "region": "CN",
        "cost": "free_500_trial_then_paid_pack",
        "supports_humming": True,
        "supports_cover": False,
        "supports_local_file": True,
        "default_endpoint": "https://webqbh.xfyun.cn/v1/service/v1/qbh",
        "required_credentials": ("app_id", "api_key"),
        "env_vars": {
            "app_id": "RIGHTS_PRECHECK_XFYUN_MUSIC_APP_ID",
            "api_key": "RIGHTS_PRECHECK_XFYUN_MUSIC_API_KEY",
            "endpoint": "RIGHTS_PRECHECK_XFYUN_MUSIC_ENDPOINT",
        },
        "pricing_note": "个人实名认证通常赠送 500 次免费体验；正式资源包约 ¥224/1万次/年（原价 ¥320），原声与哼唱同价，由用户自行开通付费并填写 Key",
        "signup_url": "https://www.xfyun.cn/services/song_recognition",
        "description": "国内直连 HTTP WebAPI，支持原声与哼唱识别（底层亿级曲库，支持本地音频片段直传，单段<=2MB）",
    },
    "acrcloud_cn": {
        "name": "ACRCloud 中国大陆节点识别 API v1",
        "region": "CN",
        "cost": "free_14d_trial_then_usage_paid",
        "supports_humming": True,
        "supports_cover": True,
        "supports_local_file": True,
        "default_host": "identify-cn-north-1.acrcloud.com",
        "required_credentials": ("host", "access_key", "access_secret"),
        "env_vars": {
            "host": "RIGHTS_PRECHECK_ACRCLOUD_HOST",
            "access_key": "RIGHTS_PRECHECK_ACRCLOUD_ACCESS_KEY",
            "access_secret": "RIGHTS_PRECHECK_ACRCLOUD_ACCESS_SECRET",
        },
        "pricing_note": "提供 14 天免费试用（免绑卡），商用按识别量付费；支持原声、纯音乐短片段、哼唱/翻唱，并返回唱片公司(label)与 ISRC/ISWC",
        "signup_url": "https://console.acrcloud.cn/",
        "description": "国内华北节点 multipart HTTP API，支持本地片段直传（<=5MB）与纯音乐/旋律/翻唱识别",
    },
    "tencent_mps_music": {
        "name": "腾讯云媒体处理 MPS·音乐识别",
        "region": "CN",
        "cost": "postpaid_by_audio_duration",
        "supports_humming": False,
        "supports_cover": True,
        "supports_local_file": False,
        "default_endpoint": "https://mps.tencentcloudapi.com",
        "default_region": "ap-guangzhou",
        "default_definition": 21,
        "required_credentials": ("secret_id", "secret_key"),
        "env_vars": {
            "secret_id": "RIGHTS_PRECHECK_TENCENT_MPS_SECRET_ID",
            "secret_key": "RIGHTS_PRECHECK_TENCENT_MPS_SECRET_KEY",
            "region": "RIGHTS_PRECHECK_TENCENT_MPS_REGION",
            "endpoint": "RIGHTS_PRECHECK_TENCENT_MPS_ENDPOINT",
            "cos_bucket": "RIGHTS_PRECHECK_TENCENT_MPS_COS_BUCKET",
            "cos_region": "RIGHTS_PRECHECK_TENCENT_MPS_COS_REGION",
        },
        "pricing_note": "个人实名可开通，按输入音频时长后付费；背靠 QQ 音乐/酷狗曲库支持原声与翻唱识别，需公网 URL 或腾讯云 COS 对象输入",
        "signup_url": "https://cloud.tencent.com/document/product/862/115599",
        "description": "腾讯云 MPS ProcessMedia（Definition=21）异步音乐识别，仅对带公网 URL 或已配置 COS 对象的媒体触发",
    },
}

DEFAULT_AUDIO_RECOGNITION_ORDER: tuple[str, ...] = (
    "xfyun_music",
    "acrcloud_cn",
    "tencent_mps_music",
)

ALLOWED_MODES: frozenset[str] = frozenset({
    "disabled",
    "configured_api_enabled",
})

ALLOWED_TRIGGER_POLICIES: frozenset[str] = frozenset({
    "unresolved_only",
    "always",
})

ALLOWED_TOP_KEYS: frozenset[str] = frozenset({
    "schema_version",
    "mode",
    "trigger_policy",
    "clip_duration_seconds",
    "max_clips_per_track",
    "fallback_order",
    "providers",
})

ALLOWED_PROVIDER_KEYS: dict[str, frozenset[str]] = {
    "xfyun_music": frozenset({
        "enabled",
        "app_id",
        "api_key",
        "endpoint",
        "engine_type",
        "sample_rate",
        "cost",
        "notes",
    }),
    "acrcloud_cn": frozenset({
        "enabled",
        "host",
        "access_key",
        "access_secret",
        "data_type",
        "cost",
        "notes",
    }),
    "tencent_mps_music": frozenset({
        "enabled",
        "secret_id",
        "secret_key",
        "region",
        "endpoint",
        "definition",
        "cos_bucket",
        "cos_region",
        "poll_timeout_seconds",
        "cost",
        "notes",
    }),
}

_SECRET_FIELD_NAMES: frozenset[str] = frozenset({
    "app_id",
    "api_key",
    "access_key",
    "access_secret",
    "secret_id",
    "secret_key",
})

_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _strict_json_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("audio recognition config contains duplicate JSON key")
        obj[key] = value
    return obj


def _is_valid_hostname(value: str) -> bool:
    if not isinstance(value, str):
        return False
    host = value.strip()
    if not host or len(host) > 253 or ".." in host or host.startswith("."):
        return False
    if any(ch in "/\\:@?#" for ch in host) or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in host):
        return False
    trimmed = host[:-1] if host.endswith(".") else host
    return bool(trimmed) and all(_DNS_LABEL_RE.fullmatch(lbl) for lbl in trimmed.split("."))


def _sanitize_error(exc_msg: str, *secrets: str) -> str:
    cleaned = exc_msg
    for sec in secrets:
        if sec:
            cleaned = cleaned.replace(sec, "[REDACTED]")
            cleaned = cleaned.replace(urllib_parse.quote(sec, safe=""), "[REDACTED]")
    m_http = re.search(r"http_error:(\d{3})", cleaned, re.IGNORECASE)
    if m_http:
        return f"http_error:{m_http.group(1)}"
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


@dataclass(frozen=True)
class AudioRecognitionConfig:
    """Validated domestic audio recognition provider config (keeps secrets in memory only)."""

    mode: str
    trigger_policy: str
    clip_duration_seconds: int
    max_clips_per_track: int
    fallback_order: tuple[str, ...]
    config_loaded: bool
    _runtime_providers: dict[str, dict[str, Any]]

    def active_provider_names(self) -> list[str]:
        if self.mode != "configured_api_enabled":
            return []
        active: list[str] = []
        for pname in self.fallback_order:
            p = self._runtime_providers.get(pname)
            if p and p.get("enabled") and p.get("configured"):
                active.append(pname)
        return active

    def runtime_provider(self, name: str) -> dict[str, Any] | None:
        return self._runtime_providers.get(name)

    def to_public_dict(self) -> dict[str, Any]:
        """Return a strictly secret-free summary safe for doctor, reports, and manifests."""
        public_providers: dict[str, dict[str, Any]] = {}
        for pname, meta in AUDIO_RECOGNITION_CATALOG.items():
            rt = self._runtime_providers.get(pname, {})
            public_providers[pname] = {
                "name": meta["name"],
                "configured": bool(rt.get("configured")),
                "enabled": bool(rt.get("enabled")),
                "region": meta["region"],
                "cost": meta["cost"],
                "supports_humming": meta["supports_humming"],
                "supports_cover": meta["supports_cover"],
                "supports_local_file": meta["supports_local_file"],
                "env_vars": dict(meta["env_vars"]),
                "pricing_note": meta["pricing_note"],
                "signup_url": meta["signup_url"],
                "description": meta["description"],
            }
        return {
            "schema_version": SCHEMA_VERSION,
            "default_status": "disabled_by_default",
            "mode": self.mode,
            "trigger_policy": self.trigger_policy,
            "clip_duration_seconds": self.clip_duration_seconds,
            "max_clips_per_track": self.max_clips_per_track,
            "fallback_order": list(self.fallback_order),
            "config_loaded": self.config_loaded,
            "active_providers": self.active_provider_names(),
            "providers": public_providers,
        }

    def cache_fingerprint(self) -> str:
        """Deterministic non-secret fingerprint for ScanEngine cache isolation."""
        payload = {
            "mode": self.mode,
            "trigger_policy": self.trigger_policy,
            "clip_duration_seconds": self.clip_duration_seconds,
            "max_clips_per_track": self.max_clips_per_track,
            "active_providers": self.active_provider_names(),
            "params": {
                pname: {
                    k: v
                    for k, v in (self._runtime_providers.get(pname) or {}).items()
                    if k not in _SECRET_FIELD_NAMES and k not in {"notes", "cost"}
                }
                for pname in self.active_provider_names()
            },
        }
        raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def load_audio_recognition_config(
    config_path: Path | str | None = None,
    *,
    allow_env_enable: bool = False,
) -> AudioRecognitionConfig:
    """Strictly validate optional --audio-recognition-config JSON and merge env vars without leaking secrets."""
    file_data: dict[str, Any] = {}
    if config_path is not None:
        safe_path = validate_local_path(config_path, label="audio recognition config")
        if not safe_path.is_file():
            raise ValueError(f"audio recognition config file does not exist: {safe_path}")
        raw = json.loads(
            safe_path.read_text(encoding="utf-8"),
            object_pairs_hook=_strict_json_object_pairs,
        )
        if not isinstance(raw, dict):
            raise ValueError("audio recognition config must be a JSON object")
        unknown_top = set(raw.keys()) - ALLOWED_TOP_KEYS
        if unknown_top:
            raise ValueError("audio recognition config contains unsupported top-level key(s)")
        file_data = raw

    if "schema_version" in file_data:
        sv = file_data["schema_version"]
        if not isinstance(sv, str) or sv != SCHEMA_VERSION:
            raise ValueError(f"audio recognition config 'schema_version' must be string '{SCHEMA_VERSION}'")

    if "mode" in file_data:
        raw_mode = file_data["mode"]
        if not isinstance(raw_mode, str) or raw_mode not in ALLOWED_MODES:
            raise ValueError(
                "audio recognition config 'mode' must be 'disabled' or 'configured_api_enabled'"
            )
        mode = raw_mode
    else:
        mode = "disabled"

    if "trigger_policy" in file_data:
        raw_tp = file_data["trigger_policy"]
        if not isinstance(raw_tp, str) or raw_tp not in ALLOWED_TRIGGER_POLICIES:
            raise ValueError(
                "audio recognition config 'trigger_policy' must be 'unresolved_only' or 'always'"
            )
        trigger_policy = raw_tp
    else:
        trigger_policy = "unresolved_only"

    if "clip_duration_seconds" in file_data:
        raw_dur = file_data["clip_duration_seconds"]
        if isinstance(raw_dur, bool) or not isinstance(raw_dur, int) or not (5 <= raw_dur <= 20):
            raise ValueError("audio recognition config 'clip_duration_seconds' must be an integer between 5 and 20")
        clip_duration_seconds = raw_dur
    else:
        clip_duration_seconds = 12

    if "max_clips_per_track" in file_data:
        raw_max = file_data["max_clips_per_track"]
        if isinstance(raw_max, bool) or not isinstance(raw_max, int) or not (1 <= raw_max <= 3):
            raise ValueError("audio recognition config 'max_clips_per_track' must be an integer between 1 and 3")
        max_clips_per_track = raw_max
    else:
        max_clips_per_track = 1

    if "fallback_order" in file_data:
        raw_order = file_data["fallback_order"]
        if not isinstance(raw_order, list):
            raise ValueError("audio recognition config 'fallback_order' must be an array of provider names")
        seen_order: set[str] = set()
        order_list: list[str] = []
        for idx, item in enumerate(raw_order):
            if not isinstance(item, str) or item not in AUDIO_RECOGNITION_CATALOG:
                raise ValueError(
                    f"audio recognition config 'fallback_order[{idx}]' must be a supported provider string"
                )
            if item in seen_order:
                raise ValueError(f"audio recognition config 'fallback_order[{idx}]' duplicates an earlier provider")
            seen_order.add(item)
            order_list.append(item)
        fallback_order = tuple(order_list)
    else:
        fallback_order = DEFAULT_AUDIO_RECOGNITION_ORDER

    if "providers" in file_data:
        raw_providers = file_data["providers"]
        if not isinstance(raw_providers, dict):
            raise ValueError("audio recognition config 'providers' must be a JSON object")
        for pname, pcfg in raw_providers.items():
            if pname not in AUDIO_RECOGNITION_CATALOG:
                raise ValueError("audio recognition config contains unsupported provider name")
            if not isinstance(pcfg, dict):
                raise ValueError(f"audio recognition config providers.{pname} must be a JSON object")
            unknown_pkeys = set(pcfg.keys()) - ALLOWED_PROVIDER_KEYS[pname]
            if unknown_pkeys:
                raise ValueError(f"audio recognition config providers.{pname} contains unsupported key(s)")
            if "enabled" in pcfg and not isinstance(pcfg["enabled"], bool):
                raise ValueError(f"audio recognition config providers.{pname}.enabled must be a boolean")
            for str_field in (
                "app_id", "api_key", "access_key", "access_secret", "secret_id", "secret_key",
                "region", "cos_bucket", "cos_region", "engine_type", "sample_rate", "data_type",
                "cost", "notes", "endpoint", "host",
            ):
                if str_field in pcfg and not isinstance(pcfg[str_field], str):
                    raise ValueError(f"audio recognition config providers.{pname}.{str_field} must be a string")
            if "endpoint" in pcfg and pcfg["endpoint"] != "" and not is_valid_http_url(pcfg["endpoint"]):
                raise ValueError(f"audio recognition config providers.{pname}.endpoint must be a valid http(s) URL")
            if "host" in pcfg and pcfg["host"] != "" and not _is_valid_hostname(pcfg["host"]):
                raise ValueError(f"audio recognition config providers.{pname}.host must be a valid DNS hostname")
            if "sample_rate" in pcfg and pcfg["sample_rate"] not in {"8000", "16000"}:
                raise ValueError(f"audio recognition config providers.{pname}.sample_rate must be '8000' or '16000'")
            if "data_type" in pcfg and pcfg["data_type"] not in {"audio", "fingerprint"}:
                raise ValueError(f"audio recognition config providers.{pname}.data_type must be 'audio' or 'fingerprint'")
            if "definition" in pcfg:
                defn = pcfg["definition"]
                if isinstance(defn, bool) or not isinstance(defn, int) or defn < 1:
                    raise ValueError(f"audio recognition config providers.{pname}.definition must be a positive integer")
            if "poll_timeout_seconds" in pcfg:
                pt = pcfg["poll_timeout_seconds"]
                if isinstance(pt, bool) or not isinstance(pt, int) or not (5 <= pt <= 120):
                    raise ValueError(
                        f"audio recognition config providers.{pname}.poll_timeout_seconds must be an integer between 5 and 120"
                    )
    else:
        raw_providers = {}

    env_explicit_providers = {
        tok.strip()
        for tok in os.environ.get("RIGHTS_PRECHECK_AUDIO_RECOGNITION_PROVIDERS", "").split(",")
        if tok.strip() in AUDIO_RECOGNITION_CATALOG
    }

    runtime_providers: dict[str, dict[str, Any]] = {}
    any_env_active = False

    for pname, meta in AUDIO_RECOGNITION_CATALOG.items():
        cfg = raw_providers.get(pname, {})
        env_map: dict[str, str] = meta["env_vars"]

        def _val(field_name: str, default: str = "") -> str:
            raw_v = str(cfg.get(field_name) or "").strip()
            if raw_v:
                return raw_v
            env_name = env_map.get(field_name)
            if env_name:
                env_v = os.environ.get(env_name, "").strip()
                if env_v:
                    return env_v
            return default

        if pname == "xfyun_music":
            endpoint = _val("endpoint", meta["default_endpoint"])
            if not is_valid_http_url(endpoint):
                raise ValueError("xfyun_music endpoint must be a valid http(s) URL")
            entry: dict[str, Any] = {
                "app_id": _val("app_id"),
                "api_key": _val("api_key"),
                "endpoint": endpoint,
                "engine_type": str(cfg.get("engine_type") or "afs").strip() or "afs",
                "sample_rate": str(cfg.get("sample_rate") or "16000").strip() or "16000",
            }
        elif pname == "acrcloud_cn":
            host = _val("host", meta["default_host"])
            if not _is_valid_hostname(host):
                raise ValueError("acrcloud_cn host must be a valid DNS hostname")
            entry = {
                "host": host,
                "access_key": _val("access_key"),
                "access_secret": _val("access_secret"),
                "data_type": str(cfg.get("data_type") or "audio").strip() or "audio",
            }
        else:
            endpoint = _val("endpoint", meta["default_endpoint"])
            if not is_valid_http_url(endpoint):
                raise ValueError("tencent_mps_music endpoint must be a valid http(s) URL")
            entry = {
                "secret_id": _val("secret_id"),
                "secret_key": _val("secret_key"),
                "region": _val("region", meta["default_region"]),
                "endpoint": endpoint,
                "definition": int(cfg.get("definition", meta["default_definition"])),
                "cos_bucket": _val("cos_bucket"),
                "cos_region": _val("cos_region") or _val("region", meta["default_region"]),
                "poll_timeout_seconds": int(cfg.get("poll_timeout_seconds", 30)),
            }

        configured = all(bool(entry.get(req_k)) for req_k in meta["required_credentials"])
        if config_path is not None:
            enabled = bool(cfg.get("enabled", False) is True and configured)
        else:
            if env_explicit_providers:
                enabled = bool(pname in env_explicit_providers and configured)
            elif allow_env_enable:
                enabled = configured
            else:
                enabled = False
            if enabled:
                any_env_active = True

        entry["configured"] = configured
        entry["enabled"] = enabled
        runtime_providers[pname] = entry

    if config_path is None and allow_env_enable and any_env_active:
        mode = "configured_api_enabled"

    return AudioRecognitionConfig(
        mode=mode,
        trigger_policy=trigger_policy,
        clip_duration_seconds=clip_duration_seconds,
        max_clips_per_track=max_clips_per_track,
        fallback_order=fallback_order,
        config_loaded=config_path is not None,
        _runtime_providers=runtime_providers,
    )


def compute_clip_offsets_ms(
    duration_ms: int,
    *,
    clip_duration_ms: int,
    max_clips: int,
) -> list[int]:
    """Choose deterministic clip start positions avoiding silent intros while capping paid API calls."""
    if duration_ms <= 0 or duration_ms <= clip_duration_ms:
        return [0]
    max_start = max(0, duration_ms - clip_duration_ms)
    if max_clips <= 1:
        return [min(int(duration_ms * 0.15), max_start)]
    ratios = (0.15, 0.55) if max_clips == 2 else (0.15, 0.50, 0.80)
    offsets: list[int] = []
    for ratio in ratios[:max_clips]:
        pos = min(int(duration_ms * ratio), max_start)
        if not offsets or abs(pos - offsets[-1]) >= 2000:
            offsets.append(pos)
    return offsets or [0]


def extract_audio_clip_bytes(
    audio_path: Path,
    ffmpeg_bin: str | None,
    *,
    start_ms: int,
    duration_seconds: int,
    sample_rate: int = 16000,
    max_bytes: int = 1_900_000,
    work_dir: Path | None = None,
) -> tuple[bytes | None, str | None]:
    """Slice a compact mono 16-bit WAV clip via FFmpeg (strictly file,pipe) for low-cost recognition API calls."""
    if ffmpeg_bin:
        out_root = work_dir or audio_path.parent
        out_root.mkdir(parents=True, exist_ok=True)
        tmp_wav = out_root / f"rec_clip.{os.getpid()}.{uuid.uuid4().hex[:8]}.wav"
        try:
            start_sec = f"{max(0, start_ms) / 1000.0:.3f}"
            res = run_cli(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-protocol_whitelist",
                    "file,pipe",
                    "-ss",
                    start_sec,
                    "-t",
                    str(max(1, duration_seconds)),
                    "-i",
                    str(audio_path),
                    "-vn",
                    "-ac",
                    "1",
                    "-ar",
                    str(sample_rate),
                    "-acodec",
                    "pcm_s16le",
                    str(tmp_wav),
                ],
                timeout_seconds=45.0,
            )
            if (not res.timed_out) and res.returncode == 0 and tmp_wav.is_file() and tmp_wav.stat().st_size > 44:
                data = tmp_wav.read_bytes()
                if len(data) <= max_bytes:
                    return data, None
                return None, f"clip_exceeds_max_bytes:{len(data)}"
            return None, "ffmpeg_clip_extract_failed"
        finally:
            tmp_wav.unlink(missing_ok=True)

    # WAV-only fallback when FFmpeg is unavailable
    if audio_path.suffix.lower() == ".wav" and audio_path.is_file():
        size = audio_path.stat().st_size
        if 44 < size <= max_bytes:
            return audio_path.read_bytes(), None
        return None, f"wav_exceeds_max_bytes_without_ffmpeg:{size}"
    return None, "ffmpeg_unavailable_for_clip_extraction"


def _build_multipart_form(
    fields: dict[str, str],
    *,
    file_field: str,
    filename: str,
    content_type: str,
    file_bytes: bytes,
) -> tuple[bytes, str]:
    boundary = f"----RightsPrecheckBoundary{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for k, v in fields.items():
        chunks.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
                f"{v}\r\n"
            ).encode("utf-8")
        )
    chunks.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'
            f"Content-Type: {content_type}\r\n\r\n"
        ).encode("utf-8")
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def recognize_with_xfyun_music(
    clip_bytes: bytes,
    provider_cfg: dict[str, Any],
    *,
    query_start_ms: int,
    query_end_ms: int,
    on_network_connect: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Query iFLYTEK (讯飞开放平台) Song/Humming Recognition WebAPI (webqbh.xfyun.cn)."""
    app_id = str(provider_cfg.get("app_id") or "").strip()
    api_key = str(provider_cfg.get("api_key") or "").strip()
    endpoint = str(provider_cfg.get("endpoint") or AUDIO_RECOGNITION_CATALOG["xfyun_music"]["default_endpoint"]).strip()
    engine_type = str(provider_cfg.get("engine_type") or "afs").strip()
    sample_rate = str(provider_cfg.get("sample_rate") or "16000").strip()

    if not app_id or not api_key:
        return {"ok": False, "provider": "xfyun_music", "error": "missing_credentials", "matches": []}
    if len(clip_bytes) > 2 * 1024 * 1024:
        return {"ok": False, "provider": "xfyun_music", "error": "audio_clip_exceeds_2mb_limit", "matches": []}

    cur_time = str(int(time.time()))
    param_obj = {
        "engine_type": engine_type,
        "aue": "raw",
        "auf": f"audio/L16;rate={sample_rate}",
        "sample_rate": sample_rate,
    }
    x_param = base64.b64encode(
        json.dumps(param_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    checksum = hashlib.md5((api_key + cur_time + x_param).encode("utf-8")).hexdigest()

    headers = {
        "X-Appid": app_id,
        "X-CurTime": cur_time,
        "X-Param": x_param,
        "X-CheckSum": checksum,
        "Content-Type": "application/octet-stream",
    }

    try:
        payload = post_json_pinned(
            endpoint,
            body=clip_bytes,
            headers=headers,
            timeout_seconds=20.0,
            max_bytes=1024 * 1024,
            allow_private=False,
            on_network_connect=on_network_connect,
        )
    except SnapshotError as exc:
        return {
            "ok": False,
            "provider": "xfyun_music",
            "error": _sanitize_error(str(exc), api_key, app_id),
            "matches": [],
        }

    if not isinstance(payload, dict):
        return {"ok": False, "provider": "xfyun_music", "error": "invalid_response_payload", "matches": []}

    code = str(payload.get("code", ""))
    if code != "0":
        return {
            "ok": False,
            "provider": "xfyun_music",
            "error": f"provider_error:{code}",
            "provider_desc": str(payload.get("desc") or "")[:120],
            "matches": [],
        }

    matches: list[dict[str, Any]] = []
    raw_items = payload.get("data")
    if isinstance(raw_items, list):
        for rec in raw_items[:5]:
            if not isinstance(rec, dict):
                continue
            title = str(rec.get("song") or "").strip()
            if not title:
                continue
            artist = str(rec.get("singer") or "").strip() or None
            score_val = rec.get("score")
            try:
                raw_score = round(float(score_val), 4) if score_val is not None else None
            except (TypeError, ValueError):
                raw_score = None
            matches.append({
                "provider": "xfyun_music",
                "title": title,
                "artist": artist,
                "album": str(rec.get("album") or "").strip() or None,
                "label": None,
                "isrc": None,
                "iswc": None,
                "upc": None,
                "release_date": None,
                "provider_track_id": str(rec.get("song_id") or "").strip() or None,
                "raw_score": raw_score,
                "query_start_ms": query_start_ms,
                "query_end_ms": query_end_ms,
                "db_start_ms": rec.get("start_time"),
                "db_end_ms": rec.get("end_time"),
                "source_url": None,
            })

    return {
        "ok": True,
        "provider": "xfyun_music",
        "sid": str(payload.get("sid") or "")[:80] or None,
        "matches": matches,
    }


def recognize_with_acrcloud_cn(
    clip_bytes: bytes,
    provider_cfg: dict[str, Any],
    *,
    query_start_ms: int,
    query_end_ms: int,
    on_network_connect: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Query ACRCloud China Identification API v1 (HMAC-SHA1 + multipart/form-data)."""
    host = str(provider_cfg.get("host") or AUDIO_RECOGNITION_CATALOG["acrcloud_cn"]["default_host"]).strip()
    access_key = str(provider_cfg.get("access_key") or "").strip()
    access_secret = str(provider_cfg.get("access_secret") or "").strip()
    data_type = str(provider_cfg.get("data_type") or "audio").strip()

    if not host or not access_key or not access_secret:
        return {"ok": False, "provider": "acrcloud_cn", "error": "missing_credentials", "matches": []}
    if len(clip_bytes) > 5 * 1024 * 1024:
        return {"ok": False, "provider": "acrcloud_cn", "error": "audio_clip_exceeds_5mb_limit", "matches": []}

    http_method = "POST"
    http_uri = "/v1/identify"
    signature_version = "1"
    timestamp = str(int(time.time()))
    string_to_sign = f"{http_method}\n{http_uri}\n{access_key}\n{data_type}\n{signature_version}\n{timestamp}"
    sign_digest = hmac.new(
        access_secret.encode("utf-8"),
        string_to_sign.encode("utf-8"),
        digestmod=hashlib.sha1,
    ).digest()
    signature = base64.b64encode(sign_digest).decode("ascii")

    fields = {
        "access_key": access_key,
        "data_type": data_type,
        "signature_version": signature_version,
        "signature": signature,
        "timestamp": timestamp,
        "sample_bytes": str(len(clip_bytes)),
    }
    body, content_type = _build_multipart_form(
        fields,
        file_field="sample",
        filename="clip.wav",
        content_type="audio/wav",
        file_bytes=clip_bytes,
    )
    url = f"https://{host}{http_uri}"

    try:
        payload = post_json_pinned(
            url,
            body=body,
            headers={"Content-Type": content_type},
            timeout_seconds=20.0,
            max_bytes=1024 * 1024,
            allow_private=False,
            on_network_connect=on_network_connect,
        )
    except SnapshotError as exc:
        return {
            "ok": False,
            "provider": "acrcloud_cn",
            "error": _sanitize_error(str(exc), access_key, access_secret),
            "matches": [],
        }

    if not isinstance(payload, dict):
        return {"ok": False, "provider": "acrcloud_cn", "error": "invalid_response_payload", "matches": []}

    status = payload.get("status") if isinstance(payload.get("status"), dict) else {}
    code = status.get("code")
    if code == 1001:
        # 1001 == No result (valid API call, no song matched)
        return {"ok": True, "provider": "acrcloud_cn", "matches": []}
    if code != 0:
        return {
            "ok": False,
            "provider": "acrcloud_cn",
            "error": f"provider_error:{code}",
            "provider_desc": str(status.get("msg") or "")[:120],
            "matches": [],
        }

    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    raw_list: list[tuple[str, dict[str, Any]]] = []
    for bucket_name in ("music", "humming"):
        bucket = metadata.get(bucket_name)
        if isinstance(bucket, list):
            for rec in bucket[:5]:
                if isinstance(rec, dict):
                    raw_list.append((bucket_name, rec))

    matches: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    for bucket_name, rec in raw_list:
        title = str(rec.get("title") or "").strip()
        if not title:
            continue
        artists_raw = rec.get("artists")
        artists: list[str] = []
        if isinstance(artists_raw, list):
            for a in artists_raw:
                if isinstance(a, dict) and a.get("name"):
                    artists.append(str(a["name"]).strip())
                elif isinstance(a, str) and a.strip():
                    artists.append(a.strip())
        artist_str = ", ".join(artists) or None
        dedup = (title.lower(), (artist_str or "").lower())
        if dedup in seen_keys:
            continue
        seen_keys.add(dedup)
        album_obj = rec.get("album") if isinstance(rec.get("album"), dict) else {}
        ext_ids = rec.get("external_ids") if isinstance(rec.get("external_ids"), dict) else {}
        score_val = rec.get("score")
        try:
            raw_score = round(float(score_val), 4) if score_val is not None else None
        except (TypeError, ValueError):
            raw_score = None
        matches.append({
            "provider": "acrcloud_cn",
            "match_mode": bucket_name,
            "title": title,
            "artist": artist_str,
            "album": str(album_obj.get("name") or "").strip() or None,
            "label": str(rec.get("label") or "").strip() or None,
            "isrc": str(ext_ids.get("isrc") or "").strip() or None,
            "iswc": str(ext_ids.get("iswc") or "").strip() or None,
            "upc": str(ext_ids.get("upc") or "").strip() or None,
            "release_date": str(rec.get("release_date") or "").strip() or None,
            "provider_track_id": str(rec.get("acrid") or "").strip() or None,
            "raw_score": raw_score,
            "query_start_ms": query_start_ms,
            "query_end_ms": query_end_ms,
            "db_start_ms": rec.get("db_begin_time_offset_ms"),
            "db_end_ms": rec.get("db_end_time_offset_ms"),
            "source_url": None,
        })

    return {
        "ok": True,
        "provider": "acrcloud_cn",
        "matches": matches,
    }


def _sign_tencent_tc3(
    *,
    secret_id: str,
    secret_key: str,
    service: str,
    host: str,
    action: str,
    version: str,
    region: str,
    payload_bytes: bytes,
    timestamp: int,
) -> dict[str, str]:
    """Pure stdlib Tencent Cloud API v3 TC3-HMAC-SHA256 request signing."""
    date = datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d")
    content_type = "application/json; charset=utf-8"
    canonical_headers = (
        f"content-type:{content_type}\n"
        f"host:{host}\n"
        f"x-tc-action:{action.lower()}\n"
    )
    signed_headers = "content-type;host;x-tc-action"
    hashed_payload = hashlib.sha256(payload_bytes).hexdigest()
    canonical_request = f"POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashed_payload}"
    credential_scope = f"{date}/{service}/tc3_request"
    string_to_sign = (
        f"TC3-HMAC-SHA256\n"
        f"{timestamp}\n"
        f"{credential_scope}\n"
        f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
    )

    def _hmac_sha256(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    secret_date = _hmac_sha256(f"TC3{secret_key}".encode("utf-8"), date)
    secret_service = _hmac_sha256(secret_date, service)
    secret_signing = _hmac_sha256(secret_service, "tc3_request")
    signature = hmac.new(secret_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"TC3-HMAC-SHA256 Credential={secret_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return {
        "Authorization": authorization,
        "Content-Type": content_type,
        "Host": host,
        "X-TC-Action": action,
        "X-TC-Timestamp": str(timestamp),
        "X-TC-Version": version,
        "X-TC-Region": region,
    }


def recognize_with_tencent_mps_music(
    provider_cfg: dict[str, Any],
    *,
    source_url: str | None = None,
    cos_object_key: str | None = None,
    on_network_connect: Callable[[], None] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Query Tencent Cloud MPS ProcessMedia (Definition=21 Music Recognition) + bounded DescribeTaskDetail polling."""
    secret_id = str(provider_cfg.get("secret_id") or "").strip()
    secret_key = str(provider_cfg.get("secret_key") or "").strip()
    region = str(provider_cfg.get("region") or AUDIO_RECOGNITION_CATALOG["tencent_mps_music"]["default_region"]).strip()
    endpoint = str(
        provider_cfg.get("endpoint") or AUDIO_RECOGNITION_CATALOG["tencent_mps_music"]["default_endpoint"]
    ).strip()
    definition = int(provider_cfg.get("definition", 21))
    cos_bucket = str(provider_cfg.get("cos_bucket") or "").strip()
    cos_region = str(provider_cfg.get("cos_region") or region).strip()
    poll_timeout_s = int(provider_cfg.get("poll_timeout_seconds", 30))

    if not secret_id or not secret_key:
        return {"ok": False, "provider": "tencent_mps_music", "error": "missing_credentials", "matches": []}

    input_info: dict[str, Any] | None = None
    if source_url and is_valid_http_url(source_url):
        input_info = {"Type": "URL", "UrlInputInfo": {"Url": source_url}}
    elif cos_bucket and cos_object_key:
        norm_obj = cos_object_key if cos_object_key.startswith("/") else f"/{cos_object_key}"
        input_info = {
            "Type": "COS",
            "CosInputInfo": {
                "Bucket": cos_bucket,
                "Region": cos_region,
                "Object": norm_obj,
            },
        }
    else:
        return {
            "ok": False,
            "skipped": True,
            "provider": "tencent_mps_music",
            "error": "local_file_requires_public_url_or_cos",
            "matches": [],
        }

    host = urllib_parse.urlsplit(endpoint).hostname or "mps.tencentcloudapi.com"

    def _call_mps(action: str, body_dict: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        payload_bytes = json.dumps(body_dict, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = _sign_tencent_tc3(
            secret_id=secret_id,
            secret_key=secret_key,
            service="mps",
            host=host,
            action=action,
            version="2019-06-12",
            region=region,
            payload_bytes=payload_bytes,
            timestamp=int(time.time()),
        )
        try:
            resp = post_json_pinned(
                endpoint,
                body=payload_bytes,
                headers=headers,
                timeout_seconds=20.0,
                max_bytes=2 * 1024 * 1024,
                allow_private=False,
                on_network_connect=on_network_connect,
            )
        except SnapshotError as exc:
            return None, _sanitize_error(str(exc), secret_id, secret_key)
        if not isinstance(resp, dict) or not isinstance(resp.get("Response"), dict):
            return None, "invalid_response_payload"
        inner = resp["Response"]
        err_obj = inner.get("Error")
        if isinstance(err_obj, dict) and err_obj.get("Code"):
            return None, f"provider_error:{err_obj['Code']}"
        return inner, None

    create_body = {
        "InputInfo": input_info,
        "AiAnalysisTask": {
            "Definition": definition,
            "ExtendedParameter": json.dumps({"tag": {"process_type": "1102"}}, separators=(",", ":")),
        },
    }
    created, err = _call_mps("ProcessMedia", create_body)
    if err or not created:
        return {"ok": False, "provider": "tencent_mps_music", "error": err or "create_task_failed", "matches": []}

    task_id = str(created.get("TaskId") or "").strip()
    if not task_id:
        return {"ok": False, "provider": "tencent_mps_music", "error": "missing_task_id", "matches": []}

    deadline = time.monotonic() + max(5, poll_timeout_s)
    detail: dict[str, Any] | None = None
    max_polls = max(2, min(15, poll_timeout_s // 2))
    for attempt in range(max_polls):
        detail, err = _call_mps("DescribeTaskDetail", {"TaskId": task_id})
        if err or not detail:
            return {"ok": False, "provider": "tencent_mps_music", "error": err or "poll_failed", "matches": []}
        st = str(detail.get("Status") or "").upper()
        if st == "FINISH":
            break
        if time.monotonic() >= deadline or attempt + 1 >= max_polls:
            return {
                "ok": False,
                "provider": "tencent_mps_music",
                "error": "poll_timeout",
                "task_id": task_id,
                "matches": [],
            }
        sleep_fn(2.0)

    # Extract MusicRecognitionResultSet from WorkflowTask.TaskOutput.AiAnalysisTaskResult (or list form)
    matches: list[dict[str, Any]] = []
    wf = detail.get("WorkflowTask") if isinstance(detail, dict) and isinstance(detail.get("WorkflowTask"), dict) else {}
    result_containers: list[dict[str, Any]] = []
    if isinstance(wf.get("TaskOutput"), dict):
        ai_res = wf["TaskOutput"].get("AiAnalysisTaskResult")
        if isinstance(ai_res, dict):
            result_containers.append(ai_res)
        elif isinstance(ai_res, list):
            result_containers.extend(x for x in ai_res if isinstance(x, dict))
    ai_set = wf.get("AiAnalysisResultSet")
    if isinstance(ai_set, list):
        result_containers.extend(x for x in ai_set if isinstance(x, dict))

    for container in result_containers:
        out_obj = container.get("Output") if isinstance(container.get("Output"), dict) else container
        rec_set = out_obj.get("MusicRecognitionResultSet")
        if not isinstance(rec_set, list):
            continue
        for rec in rec_set[:10]:
            if not isinstance(rec, dict):
                continue
            title = str(rec.get("Song") or "").strip()
            if not title:
                continue
            artist = str(rec.get("Artist") or "").strip() or None
            album = str(rec.get("Album") or "").strip() or None
            conf = rec.get("Confidence")
            try:
                raw_score = round(float(conf), 4) if conf is not None else None
            except (TypeError, ValueError):
                raw_score = None
            try:
                q_start_ms = int(round(float(rec.get("StartOffsetTime", 0)) * 1000))
            except (TypeError, ValueError):
                q_start_ms = 0
            try:
                q_end_ms = int(round(float(rec.get("EndOffsetTime", 0)) * 1000))
            except (TypeError, ValueError):
                q_end_ms = 0
            matches.append({
                "provider": "tencent_mps_music",
                "title": title,
                "artist": artist,
                "album": album,
                "label": None,
                "isrc": None,
                "iswc": None,
                "upc": None,
                "release_date": None,
                "provider_track_id": None,
                "raw_score": raw_score,
                "query_start_ms": q_start_ms,
                "query_end_ms": q_end_ms,
                "db_start_ms": None,
                "db_end_ms": None,
                "source_url": None,
            })

    return {
        "ok": True,
        "provider": "tencent_mps_music",
        "task_id": task_id,
        "matches": matches,
    }


def recognize_audio_with_providers(
    audio_path: Path,
    *,
    duration_ms: int,
    config: AudioRecognitionConfig,
    ffmpeg_bin: str | None,
    work_dir: Path | None = None,
    source_url: str | None = None,
    cos_object_key: str | None = None,
    on_network_event: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Run enabled & configured domestic audio recognition providers in fallback_order; stop on first hit."""
    active_names = config.active_provider_names()
    if not active_names:
        return {
            "status": "no_active_providers",
            "attempted_providers": [],
            "provider_results": [],
            "matches": [],
            "errors": [],
        }

    clip_duration_ms = config.clip_duration_seconds * 1000
    offsets_ms = compute_clip_offsets_ms(
        duration_ms,
        clip_duration_ms=clip_duration_ms,
        max_clips=config.max_clips_per_track,
    )

    attempted: list[str] = []
    provider_results: list[dict[str, Any]] = []
    all_matches: list[dict[str, Any]] = []
    errors: list[str] = []
    clip_cache: dict[tuple[int, int], bytes] = {}

    for pname in active_names:
        pcfg = config.runtime_provider(pname)
        if not pcfg:
            continue
        attempted.append(pname)

        if pname == "tencent_mps_music":
            res = recognize_with_tencent_mps_music(
                pcfg,
                source_url=source_url,
                cos_object_key=cos_object_key,
                on_network_connect=(
                    (lambda p=pname: on_network_event(f"audio_inspect:{p}"))
                    if on_network_event is not None
                    else None
                ),
            )
            provider_results.append({
                "provider": pname,
                "ok": bool(res.get("ok")),
                "skipped": bool(res.get("skipped")),
                "match_count": len(res.get("matches") or []),
                "error": res.get("error"),
            })
            if res.get("ok") and res.get("matches"):
                all_matches.extend(res["matches"])
                break
            if res.get("error") and not res.get("skipped"):
                errors.append(f"{pname}:{res['error']}")
            continue

        sample_rate = int(pcfg.get("sample_rate") or 16000) if pname == "xfyun_music" else 16000
        max_bytes = 1_900_000 if pname == "xfyun_music" else 4_500_000
        provider_hit = False
        provider_err: str | None = None
        provider_matches: list[dict[str, Any]] = []

        for offset_ms in offsets_ms:
            cache_key = (offset_ms, sample_rate)
            clip_bytes = clip_cache.get(cache_key)
            if clip_bytes is None:
                clip_bytes, clip_err = extract_audio_clip_bytes(
                    audio_path,
                    ffmpeg_bin,
                    start_ms=offset_ms,
                    duration_seconds=config.clip_duration_seconds,
                    sample_rate=sample_rate,
                    max_bytes=max_bytes,
                    work_dir=work_dir,
                )
                if clip_bytes is None:
                    provider_err = clip_err or "clip_extract_failed"
                    break
                clip_cache[cache_key] = clip_bytes

            q_end = min(duration_ms, offset_ms + clip_duration_ms) if duration_ms > 0 else offset_ms + clip_duration_ms
            connect_cb = (
                (lambda p=pname: on_network_event(f"audio_inspect:{p}"))
                if on_network_event is not None
                else None
            )
            if pname == "xfyun_music":
                res = recognize_with_xfyun_music(
                    clip_bytes,
                    pcfg,
                    query_start_ms=offset_ms,
                    query_end_ms=q_end,
                    on_network_connect=connect_cb,
                )
            else:
                res = recognize_with_acrcloud_cn(
                    clip_bytes,
                    pcfg,
                    query_start_ms=offset_ms,
                    query_end_ms=q_end,
                    on_network_connect=connect_cb,
                )

            if not res.get("ok"):
                provider_err = str(res.get("error") or "provider_failed")
                break
            if res.get("matches"):
                provider_matches.extend(res["matches"])
                provider_hit = True
                break

        provider_results.append({
            "provider": pname,
            "ok": provider_err is None,
            "skipped": False,
            "match_count": len(provider_matches),
            "error": provider_err,
        })
        if provider_err:
            errors.append(f"{pname}:{provider_err}")
        if provider_hit:
            all_matches.extend(provider_matches)
            break

    status = "matched" if all_matches else ("error" if (errors and not any(r["ok"] for r in provider_results)) else "no_match")
    return {
        "status": status,
        "attempted_providers": attempted,
        "provider_results": provider_results,
        "matches": all_matches,
        "errors": errors,
    }
