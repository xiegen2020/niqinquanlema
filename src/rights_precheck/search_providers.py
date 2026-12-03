from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
from typing import Any
from urllib import parse as urllib_parse

from .models import SCHEMA_VERSION, Asset, Finding

# Supported mainstream web-search providers (all API keys / endpoints default to empty!)
PROVIDER_CATALOG: dict[str, dict[str, Any]] = {
    "agent_native": {
        "env_key": None,
        "env_url": None,
        "cost": "free_with_host_agent",
        "region": "global",
        "description": "宿主 AI Agent 自带免费联网搜索（默认首选，消费 web-search-queries.json，零 API Key）",
    },
    "lrclib": {
        "env_key": None,
        "env_url": None,
        "cost": "free_no_key",
        "region": "global",
        "description": "LRCLIB 免费无 Key 公开歌词查歌 API（CLI 仅在 --allow-lyrics-search + 双网络授权时调用）",
    },
    "searxng": {
        "env_key": None,
        "env_url": "RIGHTS_PRECHECK_SEARXNG_URL",
        "cost": "free_self_hosted",
        "region": "global",
        "description": "开源免费自托管元搜索 SearXNG（AGPL-3.0）",
    },
    "baidu_qianfan": {
        "env_key": "RIGHTS_PRECHECK_BAIDU_QIANFAN_API_KEY",
        "env_url": "RIGHTS_PRECHECK_BAIDU_QIANFAN_URL",
        "cost": "free_daily_quota_then_paid",
        "region": "CN",
        "description": "百度千帆联网搜索 API（日均约100次免费额度，中文歌词/公众号检索友好）",
    },
    "bocha": {
        "env_key": "RIGHTS_PRECHECK_BOCHA_API_KEY",
        "env_url": "RIGHTS_PRECHECK_BOCHA_URL",
        "cost": "trial_credits_then_paid",
        "region": "CN",
        "description": "博查 AI Search API（新手约1000次试用，中文 RAG 摘要友好）",
    },
    "volcengine_doubao": {
        "env_key": "RIGHTS_PRECHECK_VOLCENGINE_SEARCH_API_KEY",
        "env_url": "RIGHTS_PRECHECK_VOLCENGINE_SEARCH_ENDPOINT",
        "cost": "free_monthly_trial_then_paid",
        "region": "CN",
        "description": "火山引擎 / 豆包搜索服务（基础月度免费试用额度）",
    },
    "aliyun_bailian": {
        "env_key": "RIGHTS_PRECHECK_ALIYUN_BAILIAN_API_KEY",
        "env_url": "RIGHTS_PRECHECK_ALIYUN_BAILIAN_ENDPOINT",
        "cost": "platform_quota_or_paid",
        "region": "CN",
        "description": "阿里云百炼 / 夸克联网搜索",
    },
    "tavily": {
        "env_key": "RIGHTS_PRECHECK_TAVILY_API_KEY",
        "env_url": None,
        "cost": "free_1000_monthly_no_card",
        "region": "global",
        "description": "Tavily AI Search（每月约1000次免费额度，免信用卡）",
    },
    "exa": {
        "env_key": "RIGHTS_PRECHECK_EXA_API_KEY",
        "env_url": None,
        "cost": "free_signup_credits_no_card",
        "region": "global",
        "description": "Exa 神经语义搜索（新用户约 $10-$20 免费额度，免信用卡）",
    },
    "serper": {
        "env_key": "RIGHTS_PRECHECK_SERPER_API_KEY",
        "env_url": None,
        "cost": "free_2500_signup_no_card",
        "region": "global",
        "description": "Serper.dev Google SERP JSON（新用户约2500次免费额度，免信用卡）",
    },
    "brave": {
        "env_key": "RIGHTS_PRECHECK_BRAVE_API_KEY",
        "env_url": None,
        "cost": "free_monthly_credit_card_required",
        "region": "global",
        "description": "Brave Search 独立索引（每月约1000次免费额度，需绑卡验证）",
    },
    "jina": {
        "env_key": "RIGHTS_PRECHECK_JINA_API_KEY",
        "env_url": None,
        "cost": "free_tier_available",
        "region": "global",
        "description": "Jina Search/Reader（LLM 友好 Markdown 搜索）",
    },
}

DEFAULT_FALLBACK_ORDER: tuple[str, ...] = (
    "agent_native",
    "lrclib",
    "searxng",
    "baidu_qianfan",
    "bocha",
    "tavily",
    "exa",
    "serper",
    "brave",
    "jina",
    "volcengine_doubao",
    "aliyun_bailian",
)

ALLOWED_MODES: frozenset[str] = frozenset({
    "offline_only",
    "agent_native_first",
    "configured_api_fallback",
})

ALLOWED_TOP_KEYS: frozenset[str] = frozenset({
    "schema_version",
    "mode",
    "preferred_provider",
    "fallback_order",
    "providers",
})

ALLOWED_PROVIDER_KEYS: frozenset[str] = frozenset({
    "enabled",
    "api_key",
    "base_url",
    "endpoint",
    "cost",
    "scope",
    "notes",
})


def validate_local_path(raw: str | Path, *, label: str = "path") -> Path:
    """Reject UNC network shares, Windows device namespaces, file: URIs, and null bytes before any filesystem probe."""
    raw_str = os.fspath(raw)
    if not isinstance(raw_str, str) or not raw_str.strip():
        raise ValueError(f"{label} must be a non-empty local path")
    if "\x00" in raw_str:
        raise ValueError(f"{label} contains an invalid null byte")
    stripped = raw_str.strip()
    norm_slash = stripped.replace("\\", "/")
    if norm_slash.startswith(("//", "/??/")) or stripped.startswith(("\\?", "\\.")):
        raise ValueError(f"{label} must be a local filesystem path (UNC network and device paths are forbidden)")
    if stripped.lower().startswith("file:"):
        raise ValueError(f"{label} must be a local filesystem path, not a file: URI")
    expanded = Path(stripped).expanduser()
    if os.fspath(expanded).replace("\\", "/").startswith(("//", "/??/")):
        raise ValueError(f"{label} resolves to a network/device path, which is forbidden")
    resolved = expanded.absolute()
    if os.fspath(resolved).replace("\\", "/").startswith(("//", "/??/")):
        raise ValueError(f"{label} resolves to a network/device path, which is forbidden")
    return resolved


_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_BAD_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")


def _strict_json_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("search config contains duplicate JSON key")
        obj[key] = value
    return obj


def is_valid_http_url(value: str) -> bool:
    """Strictly validate ASCII RFC 3986 http(s) URL syntax beyond urllib.parse decomposition."""
    if not isinstance(value, str) or not value:
        return False
    if any(ch in '<>"{}|^`\\' for ch in value):
        return False
    if any(ord(ch) <= 32 or ord(ch) >= 127 for ch in value):
        return False
    if _BAD_PERCENT_RE.search(value):
        return False
    try:
        parsed = urllib_parse.urlsplit(value)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        return False
    if parsed.netloc.count("@") > 1:
        return False
    if port is not None and not (1 <= port <= 65535):
        return False

    hostport = parsed.netloc.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        end_bracket = hostport.find("]")
        if end_bracket == -1:
            return False
        ip_literal = hostport[1:end_bracket]
        after_bracket = hostport[end_bracket + 1 :]
        if after_bracket and not re.fullmatch(r":[0-9]{1,5}", after_bracket):
            return False
        try:
            ipaddress.IPv6Address(ip_literal)
            return True
        except ValueError:
            return False

    if ":" in hostport:
        raw_host, raw_port = hostport.split(":", 1)
        if not raw_port or not re.fullmatch(r"[0-9]{1,5}", raw_port):
            return False
    else:
        raw_host = hostport
    if not raw_host:
        return False
    try:
        ipaddress.IPv4Address(raw_host)
        return True
    except ValueError:
        pass
    host = parsed.hostname
    if len(host) > 253 or host.startswith(".") or ".." in host:
        return False
    trimmed = host[:-1] if host.endswith(".") else host
    if not trimmed:
        return False
    return all(_DNS_LABEL_RE.fullmatch(lbl) for lbl in trimmed.split("."))


def _is_valid_http_endpoint(value: str) -> bool:
    return is_valid_http_url(value)


def load_search_provider_config(config_path: Path | str | None = None) -> dict[str, Any]:
    """Strictly validate optional --search-config JSON and return a secret-free sanitized status summary."""
    file_data: dict[str, Any] = {}
    if config_path is not None:
        safe_path = validate_local_path(config_path, label="search config")
        if not safe_path.is_file():
            raise ValueError(f"search config file does not exist: {safe_path}")
        raw = json.loads(
            safe_path.read_text(encoding="utf-8"),
            object_pairs_hook=_strict_json_object_pairs,
        )
        if not isinstance(raw, dict):
            raise ValueError("search config must be a JSON object")
        unknown_top = set(raw.keys()) - ALLOWED_TOP_KEYS
        if unknown_top:
            raise ValueError("search config contains unsupported top-level key(s)")
        file_data = raw

    if "schema_version" in file_data:
        sv = file_data["schema_version"]
        if not isinstance(sv, str) or sv != SCHEMA_VERSION:
            raise ValueError(f"search config 'schema_version' must be string '{SCHEMA_VERSION}'")

    if "mode" in file_data:
        raw_mode = file_data["mode"]
        if not isinstance(raw_mode, str) or raw_mode not in ALLOWED_MODES:
            raise ValueError(
                "search config 'mode' must be a string: offline_only, agent_native_first, or configured_api_fallback"
            )
        mode = raw_mode
    else:
        mode = "offline_only"

    if "preferred_provider" in file_data:
        raw_pref = file_data["preferred_provider"]
        if not isinstance(raw_pref, str) or raw_pref not in PROVIDER_CATALOG:
            raise ValueError("search config 'preferred_provider' must be a supported provider string")
        preferred = raw_pref
    else:
        preferred = "agent_native"

    if "fallback_order" in file_data:
        raw_order = file_data["fallback_order"]
        if not isinstance(raw_order, list):
            raise ValueError("search config 'fallback_order' must be an array of provider names")
        seen_order: set[str] = set()
        fallback_order: list[str] = []
        for idx, item in enumerate(raw_order):
            if not isinstance(item, str) or item not in PROVIDER_CATALOG:
                raise ValueError(f"search config 'fallback_order[{idx}]' must be a supported provider string")
            if item in seen_order:
                raise ValueError(f"search config 'fallback_order[{idx}]' duplicates an earlier provider")
            seen_order.add(item)
            fallback_order.append(item)
    else:
        fallback_order = list(DEFAULT_FALLBACK_ORDER)

    if "providers" in file_data:
        raw_providers = file_data["providers"]
        if not isinstance(raw_providers, dict):
            raise ValueError("search config 'providers' must be a JSON object")
        for pname, pcfg in raw_providers.items():
            if pname not in PROVIDER_CATALOG:
                raise ValueError("search config contains unsupported provider name")
            if not isinstance(pcfg, dict):
                raise ValueError(f"search config providers.{pname} must be a JSON object")
            unknown_pkeys = set(pcfg.keys()) - ALLOWED_PROVIDER_KEYS
            if unknown_pkeys:
                raise ValueError(f"search config providers.{pname} contains unsupported key(s)")
            if "enabled" in pcfg and not isinstance(pcfg["enabled"], bool):
                raise ValueError(f"search config providers.{pname}.enabled must be a boolean")
            if "api_key" in pcfg and not isinstance(pcfg["api_key"], str):
                raise ValueError(f"search config providers.{pname}.api_key must be a string")
            for url_field in ("base_url", "endpoint"):
                if url_field in pcfg:
                    url_val = pcfg[url_field]
                    if not isinstance(url_val, str):
                        raise ValueError(f"search config providers.{pname}.{url_field} must be a string")
                    if url_val != "" and not _is_valid_http_endpoint(url_val):
                        raise ValueError(
                            f"search config providers.{pname}.{url_field} must be a valid http(s) URL"
                        )
            for str_field in ("cost", "scope", "notes"):
                if str_field in pcfg and not isinstance(pcfg[str_field], str):
                    raise ValueError(f"search config providers.{pname}.{str_field} must be a string")
    else:
        raw_providers = {}

    sanitized_providers: dict[str, dict[str, Any]] = {}
    for name, meta in PROVIDER_CATALOG.items():
        cfg = raw_providers.get(name, {})
        env_key_name = meta.get("env_key")
        env_url_name = meta.get("env_url")

        cfg_key = cfg.get("api_key", "")
        cfg_url = cfg.get("base_url", "") or cfg.get("endpoint", "")
        has_key = bool(cfg_key.strip()) or bool(env_key_name and os.environ.get(env_key_name, "").strip())
        has_url = bool(cfg_url.strip()) or bool(env_url_name and os.environ.get(env_url_name, "").strip())

        if name == "agent_native":
            configured = True
            enabled = cfg.get("enabled", True) is True
        elif name == "lrclib":
            configured = True
            enabled = cfg.get("enabled", False) is True
        elif name == "searxng":
            configured = has_url
            enabled = bool(cfg.get("enabled", False) is True and configured) or bool(
                "enabled" not in cfg and has_url
            )
        else:
            needs_endpoint = name in {"volcengine_doubao", "aliyun_bailian"}
            configured = (has_key and has_url) if needs_endpoint else has_key
            enabled = bool(cfg.get("enabled", False) is True and configured)

        sanitized_providers[name] = {
            "configured": configured,
            "enabled": enabled,
            "cost": meta["cost"],
            "region": meta["region"],
            "env_key": env_key_name,
            "env_url": env_url_name,
            "description": meta["description"],
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "preferred_provider": preferred,
        "fallback_order": fallback_order,
        "config_loaded": config_path is not None,
        "providers": sanitized_providers,
    }


def _clean_query_phrase(text: str, max_len: int = 80) -> str:
    compact = re.sub(r"\s+", " ", text).strip()
    return compact[:max_len].strip()


_QUERY_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\ufffd]")
_QUERY_SCRIPT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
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


_WHISPER_SUBTITLE_HALLUCINATION_RE = re.compile(
    r"(?:"
    r"редактор\s+субтитров|корректор\s+[а-яё]\.|субтитры\s+(?:делал|сделал|создавал|подогнал)|подпишитесь\s+на\s+канал|"
    r"субтитры\s+добавил|продолжение\s+следует|"
    r"amara\.org|subtitles\s+by|captioned\s+by|thanks\s+for\s+watching|thank\s+you\s+for\s+watching|"
    r"请不吝点赞|订阅转发|打赏支持|字幕由.*提供|感谢观看|谢谢观看|"
    r"ご視聴ありがとうございました|チャンネル登録|"
    r"시청해\s*주셔서\s*감사합니다|구독과\s*좋아요|"
    r"untertitel\s+(?:von|im\s+auftrag)|sous-titres\s+r[ée]alis[ée]s\s+par|subt[íi]tulos\s+realizados\s+por"
    r")",
    re.IGNORECASE,
)


def _is_garbled_query_text(text: str) -> bool:
    if not text or not text.strip():
        return True
    if len(_QUERY_ZERO_WIDTH_RE.findall(text)) >= 2:
        return True
    if _WHISPER_SUBTITLE_HALLUCINATION_RE.search(text):
        return True
    scripts = {name for name, pat in _QUERY_SCRIPT_PATTERNS if pat.search(text)}
    if len(scripts) >= 3:
        return True
    return False


def _format_icon_query_subject(ev: dict[str, Any]) -> tuple[str, str]:
    """Return (clean_query_string, purpose) without leaking internal icon_source prefixes like brand-logo:."""
    brand_names = ev.get("brand_names")
    if isinstance(brand_names, list):
        clean_brands = [str(b).strip() for b in brand_names if isinstance(b, str) and str(b).strip()]
        if clean_brands:
            joined = " ".join(clean_brands[:3])
            return (
                f'"{joined}" brand trademark guidelines commercial use',
                "核查该第三方品牌商标官方使用指南与商业展示边界",
            )
    icon_src = str(ev.get("icon_source") or "").strip()
    if not icon_src:
        return "", ""
    for prefix in ("brand-logo:", "iconify:", "iconfont:", "fa-brands:"):
        if icon_src.lower().startswith(prefix):
            icon_src = icon_src[len(prefix):].strip()
            break
    if not icon_src:
        return "", ""
    return (
        f'"{icon_src}" icon commercial license terms',
        "核查该图标库或平台的商业使用许可及商标指南",
    )


def build_web_search_queries(
    assets: list[Asset],
    findings: list[Finding],
    *,
    search_provider_status: dict[str, Any] | None = None,
    cli_network_executed: bool = False,
    cli_network_operations: list[str] | None = None,
) -> dict[str, Any]:
    """Pure-offline export of structured follow-up web queries reflecting validated search mode and actual CLI execution."""
    asset_paths = {asset.asset_id: asset.path for asset in assets}
    lyrics_song_lookup: list[dict[str, Any]] = []
    song_commercial_license: list[dict[str, Any]] = []
    article_plagiarism_check: list[dict[str, Any]] = []
    font_and_icon_license: list[dict[str, Any]] = []
    seen_queries: set[tuple[str, str]] = set()

    def _append_unique(target: list[dict[str, Any]], bucket: str, query: str, entry: dict[str, Any]) -> None:
        key = (bucket, query.lower())
        if not query or key in seen_queries:
            return
        seen_queries.add(key)
        target.append({"query": query, **entry})

    for finding in findings:
        path = asset_paths.get(finding.asset_id, finding.asset_id)
        ev = finding.evidence or {}

        # 1. Audio lyrics -> song lookup queries (for unresolved tracks with transcribed text),
        #    or route long spoken prose / pure-speech interviews to article_plagiarism_check instead of lyrics lookup
        if finding.detector == "audio_inspect" and finding.method == "audio_rights_precheck":
            if finding.status not in {"verified_license", "confirmed_conflict"} and ev.get("audio_role") != "narration_speech":
                transcripts = ev.get("stage1_transcript_list") or []
                has_song_match = bool(
                    ev.get("matched_songs")
                    or ev.get("domestic_recognition_matches")
                    or ev.get("acoustid_hit")
                )
                is_spoken_audio = bool(ev.get("likely_spoken_prose") or ev.get("pure_speech_like"))
                if is_spoken_audio and not has_song_match:
                    # Skip duplicate spoken-prose bleed-through on FFmpeg EQ music_bgm stems (mixed_original/narration handle speech)
                    if ev.get("audio_role") == "music_bgm":
                        continue
                    spoken_candidates: list[tuple[int, int, str, dict[str, Any]]] = []
                    seen_local_spoken: set[str] = set()
                    for seg_idx, seg in enumerate(transcripts):
                        if not isinstance(seg, dict):
                            continue
                        raw_phrase = _clean_query_phrase(str(seg.get("text") or ""), max_len=70)
                        phrase = re.sub(
                            r"[\[\(（【♪♫][^\]\)）】♪♫]{0,40}[\]\)）】♪♫]|^[♪♫\s]+|[♪♫\s]+$",
                            "",
                            raw_phrase,
                        ).strip()
                        if _is_garbled_query_text(phrase):
                            continue
                        compact = re.sub(r"[\s\W_]+", "", phrase.lower())
                        if not compact or compact in {
                            "music", "applause", "laughter", "singing", "silence",
                            "cheering", "thankyou", "thanksforwatching", "audio", "sound", "bgm",
                        }:
                            continue
                        has_cjk = bool(re.search(r"[\u3400-\u9fff\uf900-\ufaff\u3040-\u30ff\uac00-\ud7af]", compact))
                        if (has_cjk and len(compact) < 4) or (not has_cjk and len(compact) < 8):
                            continue
                        if compact in seen_local_spoken:
                            continue
                        seen_local_spoken.add(compact)
                        spoken_candidates.append((len(compact), seg_idx, phrase, seg))
                    spoken_candidates.sort(key=lambda item: (-item[0], item[1]))
                    for _clen, _idx, phrase, seg in spoken_candidates[:3]:
                        _append_unique(
                            article_plagiarism_check,
                            "article",
                            f'"{phrase}"',
                            {
                                "asset_path": path,
                                "start_ms": seg.get("start_ms"),
                                "end_ms": seg.get("end_ms"),
                                "audio_role": ev.get("audio_role"),
                                "purpose": "核查疑似演讲/访谈/口播音频的原始出处与授权许可",
                            },
                        )
                elif not has_song_match:
                    for seg in transcripts[:6]:
                        if not isinstance(seg, dict):
                            continue
                        raw_phrase = _clean_query_phrase(str(seg.get("text") or ""), max_len=60)
                        phrase = re.sub(
                            r"[\[\(（【♪♫][^\]\)）】♪♫]{0,40}[\]\)）】♪♫]|^[♪♫\s]+|[♪♫\s]+$",
                            "",
                            raw_phrase,
                        ).strip()
                        if _is_garbled_query_text(phrase):
                            continue
                        compact = re.sub(r"[\s\W_]+", "", phrase.lower())
                        if not compact or compact in {
                            "music", "applause", "laughter", "singing", "silence",
                            "cheering", "thankyou", "thanksforwatching", "audio", "sound", "bgm",
                        }:
                            continue
                        has_cjk = bool(re.search(r"[\u3400-\u9fff\uf900-\ufaff\u3040-\u30ff\uac00-\ud7af]", compact))
                        if (has_cjk and len(compact) < 4) or (not has_cjk and len(compact) < 8):
                            continue
                        _append_unique(
                            lyrics_song_lookup,
                            "lyrics",
                            f'"{phrase}" 歌词 歌名 歌手',
                            {
                                "asset_path": path,
                                "start_ms": seg.get("start_ms"),
                                "end_ms": seg.get("end_ms"),
                                "audio_role": ev.get("audio_role"),
                                "purpose": "通过提取歌词短句核查对应歌曲名与演唱/词曲作者",
                            },
                        )

        # 2. Matched candidate songs (lyrics, domestic recognition API, AcoustID, or titled audio tags) -> commercial & sync authorization queries
        if finding.detector == "audio_inspect" and finding.method in {
            "audio_lyrics_song_match",
            "audio_music_recognition",
            "audio_acoustid_fingerprint",
            "audio_rights_precheck",
        }:
            if finding.status != "verified_license":
                title = str((finding.candidate or {}).get("title") or "").strip()
                ledger_rec = ev.get("ledger_record") if isinstance(ev.get("ledger_record"), dict) else {}
                artist = str(
                    (finding.candidate or {}).get("artist")
                    or (finding.candidate or {}).get("author")
                    or ledger_rec.get("artist")
                    or ledger_rec.get("author")
                    or ev.get("ledger_rights_holder")
                    or ""
                ).strip()
                if title:
                    artist_part = f' "{artist}"' if artist else ""
                    sync_part = " 视频同步授权 Sync License" if ev.get("derived_from_video") else ""
                    isrc_val = str(ev.get("isrc") or "").strip()
                    isrc_part = f' "{isrc_val}"' if isrc_val else ""
                    extra_meta: dict[str, Any] = {
                        "asset_path": path,
                        "song_title": title,
                        "artist": artist or None,
                        "derived_from_video": bool(ev.get("derived_from_video")),
                        "purpose": "核查该候选歌曲的唱片公司/词曲版权代理机构及商业/同步授权渠道",
                    }
                    if ev.get("recognition_provider"):
                        extra_meta["recognition_provider"] = ev.get("recognition_provider")
                    if ev.get("record_label"):
                        extra_meta["record_label"] = ev.get("record_label")
                    if isrc_val:
                        extra_meta["isrc"] = isrc_val
                    if (finding.candidate or {}).get("source_url"):
                        extra_meta["source_url"] = str((finding.candidate or {}).get("source_url"))
                    _append_unique(
                        song_commercial_license,
                        "song_auth",
                        f'"{title}"{artist_part}{isrc_part} 版权方 商业授权{sync_part}',
                        extra_meta,
                    )

        # 3. Article / narration overlap or missing citation follow-up (handles structured sentence dicts and plain strings)
        if finding.detector in {"article_inspect", "article_similarity"} and finding.status != "verified_license":
            salient = ev.get("salient_sentences")
            if isinstance(salient, list):
                for item in salient[:3]:
                    if isinstance(item, dict):
                        raw_text = item.get("text")
                        text_start = item.get("text_start")
                        text_end = item.get("text_end")
                    elif isinstance(item, str):
                        raw_text = item
                        text_start = None
                        text_end = None
                    else:
                        continue
                    if not isinstance(raw_text, str):
                        continue
                    phrase = _clean_query_phrase(raw_text, max_len=70)
                    if len(phrase) >= 16 and not _is_garbled_query_text(phrase):
                        entry: dict[str, Any] = {
                            "asset_path": path,
                            "purpose": "检索疑似转载或撞车段落的原始首发网页与声明许可",
                        }
                        if isinstance(text_start, int):
                            entry["text_start"] = text_start
                        if isinstance(text_end, int):
                            entry["text_end"] = text_end
                        _append_unique(article_plagiarism_check, "article", f'"{phrase}"', entry)
            unlinked = ev.get("unlinked_quotes")
            if isinstance(unlinked, list):
                for quote in unlinked[:2]:
                    if not isinstance(quote, str):
                        continue
                    phrase = _clean_query_phrase(quote, max_len=70)
                    if len(phrase) >= 16 and not _is_garbled_query_text(phrase):
                        _append_unique(
                            article_plagiarism_check,
                            "article",
                            f'"{phrase}"',
                            {
                                "asset_path": path,
                                "purpose": "核查未附来源链接引文块的原始出处与授权声明",
                            },
                        )

        # 4. Unverified commercial fonts & icons follow-up
        if finding.detector == "font_inspect" and finding.status != "verified_license":
            font_name = str((finding.candidate or {}).get("title") or "").strip()
            if font_name:
                _append_unique(
                    font_and_icon_license,
                    "font",
                    f'"{font_name}" 字体 商业授权 官方许可 LICENSE',
                    {
                        "asset_path": path,
                        "commercial_foundry_hit": bool(ev.get("commercial_foundry_hit")),
                        "purpose": "核查该字体官方发布页、许可协议与商用/嵌入范围",
                    },
                )
        elif finding.detector == "icon_inspect" and finding.risk in {"high", "medium"} and finding.status != "verified_license":
            icon_query, icon_purpose = _format_icon_query_subject(ev)
            if icon_query:
                _append_unique(
                    font_and_icon_license,
                    "icon",
                    icon_query,
                    {
                        "asset_path": path,
                        "icon_tier": ev.get("icon_tier"),
                        "purpose": icon_purpose,
                    },
                )

    status_doc = search_provider_status or load_search_provider_config(None)
    mode = str(status_doc.get("mode") or "offline_only")
    preferred = str(status_doc.get("preferred_provider") or "agent_native")
    raw_fb = status_doc.get("fallback_order")
    fallback_order = list(raw_fb) if isinstance(raw_fb, list) else list(DEFAULT_FALLBACK_ORDER)

    if mode == "offline_only":
        strategy = "offline_only"
        instructions = (
            "本查询清单的生成过程完全在本地离线执行（query_export_performed_network_calls=false）。"
            "当前配置模式为 offline_only：仅导出待补查查询词供离线记录与人工评估；"
            "未经用户明确同意并切换搜索模式，不得自动调用宿主 Agent 联网搜索或外部第三方搜索 API。"
        )
    elif mode == "agent_native_first":
        strategy = "agent_native_first"
        instructions = (
            "本查询清单的生成过程完全在本地离线执行（query_export_performed_network_calls=false）。"
            "当前配置模式为 agent_native_first：若用户同意补充联网核验，请仅使用宿主 AI Agent 自带的免费联网搜索工具逐条检索下方查询词，"
            "不启用第三方搜索 API 回退。"
        )
    else:
        strategy = "agent_native_first_then_configured_api"
        instructions = (
            "本查询清单的生成过程完全在本地离线执行（query_export_performed_network_calls=false）。"
            "当前配置模式为 configured_api_fallback：若用户同意补充联网核验，请优先使用宿主 AI Agent 自带的免费联网搜索工具；"
            "当宿主 Agent 无内置搜索时，再按 fallback_order 顺序选用用户显式配置且启用的外部搜索 API（CLI 端外网调用仍须双网络授权）。"
        )

    raw_total = (
        len(lyrics_song_lookup)
        + len(song_commercial_license)
        + len(article_plagiarism_check)
        + len(font_and_icon_license)
    )
    emitted_queries = {
        "lyrics_song_lookup": lyrics_song_lookup[:30],
        "song_commercial_license": song_commercial_license[:20],
        "article_plagiarism_check": article_plagiarism_check[:20],
        "font_and_icon_license": font_and_icon_license[:20],
    }
    emitted_total = sum(len(bucket) for bucket in emitted_queries.values())
    omitted_total = raw_total - emitted_total

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "strategy": strategy,
        "preferred_provider": preferred,
        "fallback_order": fallback_order,
        "query_export_performed_network_calls": False,
        "cli_network_executed": bool(cli_network_executed),
        "cli_network_operations": sorted(set(cli_network_operations or [])),
        "instructions_for_host_agent": instructions,
        "configured_providers": {
            name: {
                "configured": info["configured"],
                "enabled": info["enabled"],
                "cost": info["cost"],
            }
            for name, info in (status_doc.get("providers") or {}).items()
        },
        "total_queries": emitted_total,
        "omitted_queries": omitted_total,
        "queries": emitted_queries,
    }
