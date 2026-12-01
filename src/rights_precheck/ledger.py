from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any

from .models import UsageContext

SUMMARY_LEDGER_KEYS = (
    "cleared",
    "song_title",
    "title",
    "artist",
    "icon_package",
    "icon_source",
    "license",
    "author",
    "source_url",
    "landing_page",
    "evidence_ref",
    "commercial_ok",
    "redistribution_ok",
    "modification_ok",
    "sync_ok",
    "platforms",
    "regions",
    "checked_at",
    "reviewed_at",
    "recording_rights",
    "composition_rights",
)

_SONG_NORM_RE = re.compile(r"[\s《》<>「」『』\[\]()（）\"'·•\-_,.:;!?/\\]+")
_LRC_TIME_RE = re.compile(r"\[\d{1,2}:\d{2}(?:\.\d{1,3})?\]")
_LRC_META_RE = re.compile(r"^\[(ti|ar|al|by):([^\]]*)\]$", re.IGNORECASE)


def _norm_song_key(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return _SONG_NORM_RE.sub("", value.strip().lower())


def _norm_sha256(value: Any, *, strict: bool = False) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        if strict:
            raise ValueError("sha256/content_id must be a string")
        return None
    cleaned = value.strip().lower()
    if not cleaned:
        return None
    hex_part = cleaned[7:] if cleaned.startswith("sha256:") else cleaned
    if len(hex_part) == 64 and all(ch in "0123456789abcdef" for ch in hex_part):
        return f"sha256:{hex_part}"
    if strict:
        raise ValueError(f"invalid sha256 digest: {value}")
    return None


def _norm_rel_path(raw_path: str) -> str:
    cleaned = raw_path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if cleaned.startswith("/") or ".." in PurePosixPath(cleaned).parts:
        raise ValueError(f"ledger path must be a relative in-root path: {raw_path}")
    return cleaned


_PRESERVE_EXPLICIT_BOOL_KEYS = frozenset({
    "cleared",
    "commercial_ok",
    "redistribution_ok",
    "modification_ok",
    "sync_ok",
})


def summarize_ledger_record(record: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return a minimized, audit-safe projection of a ledger record while preserving explicit null/invalid bool flags."""
    if not isinstance(record, dict):
        return None
    summary: dict[str, Any] = {}
    for key in SUMMARY_LEDGER_KEYS:
        if key not in record:
            continue
        val = record[key]
        if val is None and key not in _PRESERVE_EXPLICIT_BOOL_KEYS:
            continue
        if key in {"recording_rights", "composition_rights"} and isinstance(val, dict):
            summary[key] = {
                sub_k: val[sub_k]
                for sub_k in (
                    "cleared", "commercial_ok", "redistribution_ok", "modification_ok",
                    "sync_ok", "platforms", "regions", "evidence_ref", "license",
                )
                if sub_k in val and (val[sub_k] is not None or sub_k in _PRESERVE_EXPLICIT_BOOL_KEYS)
            }
        else:
            summary[key] = val
    return summary


class RightsLedger:
    """User-supplied local authorization ledger for audio, images, fonts, and general assets."""

    def __init__(
        self,
        records: list[dict[str, Any]] | None = None,
        *,
        source_path: Path | None = None,
    ) -> None:
        self.records = list(records or [])
        self.source_path = source_path
        self._by_sha256: dict[str, dict[str, Any]] = {}
        self._by_path: dict[str, dict[str, Any]] = {}
        self._by_song: dict[tuple[str, str], dict[str, Any]] = {}
        self._by_title_only: dict[str, list[dict[str, Any]]] = {}
        self._by_icon_source: dict[str, dict[str, Any]] = {}
        for idx, entry in enumerate(self.records):
            if not isinstance(entry, dict):
                raise ValueError(f"rights ledger record #{idx} must be a JSON object")
            raw_hash = entry.get("content_id") if entry.get("content_id") is not None else entry.get("sha256")
            cid = _norm_sha256(raw_hash, strict=True) if raw_hash is not None else None
            raw_path = entry.get("path")
            if cid:
                if cid in self._by_sha256:
                    raise ValueError(f"duplicate rights ledger sha256 entry: {cid}")
                # Hash-bound records MUST ONLY match exact SHA-256 (never inherit across replaced content by path/title/icon)
                self._by_sha256[cid] = entry
            elif isinstance(raw_path, str) and raw_path.strip():
                norm = _norm_rel_path(raw_path)
                if norm in self._by_path:
                    raise ValueError(f"duplicate rights ledger path entry: {norm}")
                self._by_path[norm] = entry

            # Song-level authorization entries (only non-hash-bound records that explicitly specify song_title/title)
            raw_song_title = entry.get("song_title") or (entry.get("title") if not cid and not raw_path else None)
            norm_title = _norm_song_key(raw_song_title)
            if norm_title and not cid:
                norm_artist = _norm_song_key(entry.get("artist"))
                self._by_song[(norm_title, norm_artist)] = entry
                self._by_title_only.setdefault(norm_title, []).append(entry)

            # Resource-specific icon library / seat authorization entries (separate from containing code files!)
            if not cid:
                for icon_key in ("icon_package", "icon_source"):
                    raw_icon = entry.get(icon_key)
                    if isinstance(raw_icon, str) and raw_icon.strip():
                        self._by_icon_source[raw_icon.strip().lower()] = entry

    @classmethod
    def from_file(cls, path: Path) -> "RightsLedger":
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, list):
            records = payload
        elif isinstance(payload, dict) and isinstance(payload.get("records"), list):
            records = payload["records"]
        elif isinstance(payload, dict) and isinstance(payload.get("entries"), list):
            records = payload["entries"]
        else:
            raise ValueError("rights ledger must be a JSON array or object with 'records'/'entries'")
        return cls(records=records, source_path=path)

    def fingerprint(self) -> str | None:
        if not self.records:
            return None
        serialized = json.dumps(self.records, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]

    def lookup_with_basis(self, content_id: str, rel_path: str) -> tuple[dict[str, Any] | None, str]:
        """Lookup ledger record and explicitly return match basis: 'sha256' | 'path' | 'none'."""
        cid = _norm_sha256(content_id, strict=False)
        if cid and cid in self._by_sha256:
            return self._by_sha256[cid], "sha256"
        cleaned = rel_path.strip().replace("\\", "/")
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        hit = self._by_path.get(cleaned)
        if hit is not None:
            return hit, "path"
        return None, "none"

    def lookup(self, content_id: str, rel_path: str) -> dict[str, Any] | None:
        record, _basis = self.lookup_with_basis(content_id, rel_path)
        return record

    def lookup_song(self, title: str | None, artist: str | None = None) -> dict[str, Any] | None:
        """Lookup song-level commercial authorization by normalized (song_title, artist)."""
        nt = _norm_song_key(title)
        if not nt:
            return None
        na = _norm_song_key(artist)
        if na and (nt, na) in self._by_song:
            return self._by_song[(nt, na)]
        if (nt, "") in self._by_song:
            return self._by_song[(nt, "")]
        candidates = self._by_title_only.get(nt, [])
        if len(candidates) == 1 and not na:
            return candidates[0]
        return None

    def lookup_icon_source(self, *identifiers: str | None) -> dict[str, Any] | None:
        """Lookup resource-specific icon library/seat authorization (never inherits containing file's license)."""
        for ident in identifiers:
            if isinstance(ident, str) and ident.strip():
                hit = self._by_icon_source.get(ident.strip().lower())
                if hit is not None:
                    return hit
        return None

    def song_lyrics_entries(self) -> list[dict[str, Any]]:
        """Extract song records containing lyrics/keywords from the ledger for offline lyric matching."""
        out: list[dict[str, Any]] = []
        for idx, rec in enumerate(self.records):
            title = rec.get("song_title") or rec.get("title")
            raw_lyrics = rec.get("lyrics")
            kw = rec.get("lyrics_keywords")
            lines: list[str] = []
            if isinstance(raw_lyrics, str) and raw_lyrics.strip():
                lines.extend(ln.strip() for ln in raw_lyrics.splitlines() if ln.strip())
            elif isinstance(raw_lyrics, list):
                lines.extend(str(ln).strip() for ln in raw_lyrics if str(ln).strip())
            if isinstance(kw, list):
                lines.extend(str(ln).strip() for ln in kw if str(ln).strip())
            elif isinstance(kw, str) and kw.strip():
                lines.append(kw.strip())
            if title and lines:
                out.append({
                    "song_id": str(rec.get("song_id") or f"ledger_song_{idx}"),
                    "title": str(title).strip(),
                    "artist": str(rec.get("artist") or "").strip() or None,
                    "album": str(rec.get("album") or "").strip() or None,
                    "lyrics_lines": lines,
                    "license": rec.get("license"),
                    "commercial_status": rec.get("commercial_status") or "from_rights_ledger",
                    "copyright_holder": rec.get("copyright_holder") or rec.get("author"),
                    "source_url": rec.get("source_url"),
                    "source": "rights_ledger",
                })
        return out


def _split_lyric_lines(raw_lyrics: Any) -> list[str]:
    if isinstance(raw_lyrics, list):
        raw_lines = [str(x) for x in raw_lyrics]
    elif isinstance(raw_lyrics, str):
        raw_lines = re.split(r"[\r\n]+", raw_lyrics)
    else:
        return []
    cleaned: list[str] = []
    for line in raw_lines:
        stripped = _LRC_TIME_RE.sub("", line).strip()
        if not stripped or _LRC_META_RE.match(stripped):
            continue
        cleaned.append(stripped)
    return cleaned


def _parse_lrc_file(path: Path) -> dict[str, Any] | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    title: str | None = None
    artist: str | None = None
    album: str | None = None
    lines: list[str] = []
    for raw_line in text.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        m = _LRC_META_RE.match(s)
        if m:
            tag, val = m.group(1).lower(), m.group(2).strip()
            if tag == "ti" and val:
                title = val
            elif tag == "ar" and val:
                artist = val
            elif tag == "al" and val:
                album = val
            continue
        body = _LRC_TIME_RE.sub("", s).strip()
        if body:
            lines.append(body)
    if not lines:
        return None
    return {
        "song_id": f"lrc:{path.stem}",
        "title": title or path.stem,
        "artist": artist,
        "album": album,
        "lyrics_lines": lines,
        "license": None,
        "commercial_status": "unknown",
        "copyright_holder": None,
        "source_url": None,
        "source": f"local_lyrics_corpus:{path.name}",
    }


class LyricsCorpus:
    """Offline zero-cost local song lyrics corpus (.json, .jsonl, .lrc, or directory) for lyric->song matching."""

    def __init__(
        self,
        songs: list[dict[str, Any]] | None = None,
        *,
        source_path: Path | None = None,
    ) -> None:
        self.songs: list[dict[str, Any]] = []
        self.source_path = source_path
        for idx, raw in enumerate(songs or []):
            if not isinstance(raw, dict):
                raise ValueError(f"lyrics corpus entry #{idx} must be a JSON object")
            title = str(raw.get("title") or raw.get("song_title") or "").strip()
            lines = _split_lyric_lines(raw.get("lyrics") or raw.get("lyrics_lines") or raw.get("lyrics_keywords"))
            if not title or not lines:
                continue
            self.songs.append({
                "song_id": str(raw.get("song_id") or f"corpus_song_{idx}"),
                "title": title,
                "artist": str(raw.get("artist") or "").strip() or None,
                "album": str(raw.get("album") or "").strip() or None,
                "lyrics_lines": lines,
                "license": raw.get("license"),
                "commercial_status": str(raw.get("commercial_status") or "unknown").strip(),
                "copyright_holder": raw.get("copyright_holder") or raw.get("author"),
                "source_url": raw.get("source_url"),
                "source": str(raw.get("source") or "local_lyrics_corpus"),
            })

    @classmethod
    def from_path(cls, path: Path) -> "LyricsCorpus":
        songs: list[dict[str, Any]] = []

        def _load_one(file_path: Path) -> None:
            ext = file_path.suffix.lower()
            if ext == ".lrc":
                parsed = _parse_lrc_file(file_path)
                if parsed:
                    songs.append(parsed)
                return
            if ext == ".jsonl":
                for line in file_path.read_text(encoding="utf-8").splitlines():
                    s = line.strip()
                    if s:
                        obj = json.loads(s)
                        if isinstance(obj, dict):
                            songs.append(obj)
                return
            if ext == ".json":
                payload = json.loads(file_path.read_text(encoding="utf-8"))
                if isinstance(payload, list):
                    songs.extend(item for item in payload if isinstance(item, dict))
                elif isinstance(payload, dict):
                    for key in ("songs", "tracks", "records", "entries"):
                        if isinstance(payload.get(key), list):
                            songs.extend(item for item in payload[key] if isinstance(item, dict))
                            return
                    if payload.get("title") or payload.get("song_title"):
                        songs.append(payload)
                else:
                    raise ValueError(f"unsupported lyrics corpus JSON structure in {file_path}")
                return
            raise ValueError(f"unsupported lyrics corpus file extension '{ext}' (use .json, .jsonl, .lrc, or directory)")

        if path.is_file():
            _load_one(path)
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and child.suffix.lower() in {".json", ".jsonl", ".lrc"}:
                    _load_one(child)
        else:
            raise ValueError(f"lyrics corpus path does not exist: {path}")
        return cls(songs=songs, source_path=path)

    def fingerprint(self) -> str | None:
        if not self.songs:
            return None
        serialized = json.dumps(self.songs, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]


class FontWhitelist:
    """Per-font verified open-license whitelist keyed by official file SHA-256."""

    def __init__(
        self,
        entries: list[dict[str, Any]] | None = None,
        *,
        source_path: Path | None = None,
    ) -> None:
        self.entries = list(entries or [])
        self.source_path = source_path
        self._by_sha256: dict[str, dict[str, Any]] = {}
        for idx, entry in enumerate(self.entries):
            if not isinstance(entry, dict):
                raise ValueError(f"font whitelist entry #{idx} must be a JSON object")
            raw_hash = entry.get("sha256") if entry.get("sha256") is not None else entry.get("content_id")
            cid = _norm_sha256(raw_hash, strict=True)
            if not cid:
                raise ValueError(f"font whitelist entry #{idx} missing valid sha256")
            if cid in self._by_sha256:
                raise ValueError(f"duplicate font whitelist sha256 entry: {cid}")
            self._by_sha256[cid] = entry

    @classmethod
    def from_file(cls, path: Path) -> "FontWhitelist":
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, list):
            entries = payload
        elif isinstance(payload, dict) and isinstance(payload.get("fonts"), list):
            entries = payload["fonts"]
        elif isinstance(payload, dict) and isinstance(payload.get("entries"), list):
            entries = payload["entries"]
        else:
            raise ValueError("font whitelist must be a JSON array or object with 'fonts'/'entries'")
        return cls(entries=entries, source_path=path)

    def fingerprint(self) -> str | None:
        if not self.entries:
            return None
        serialized = json.dumps(self.entries, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]

    def lookup(self, content_id: str) -> dict[str, Any] | None:
        cid = _norm_sha256(content_id, strict=False)
        if not cid:
            return None
        return self._by_sha256.get(cid)


def _check_string_list_scope(
    requested: tuple[str, ...],
    allowed_raw: Any,
    label: str,
    wildcards: set[str],
    *,
    require_explicit: bool = True,
) -> str | None:
    meaningful_req = [item for item in requested if item.strip() and item.strip().lower() != "unknown"]

    # Always validate allowed_raw presence/type/values BEFORE short-circuiting on empty/unknown requested scope!
    if allowed_raw is None:
        if not require_explicit:
            return None
        if meaningful_req:
            return f"授权台账未明确声明允许的{label}范围（请求：{', '.join(meaningful_req)}；若全球/全平台适用请显式填写 global/all）"
        return f"未明确使用{label}且授权记录未声明允许的{label}范围（请填写具体{label}或 global/all）"

    if not isinstance(allowed_raw, list) or not all(isinstance(x, str) for x in allowed_raw):
        return f"授权台账 {label} 字段类型无效（必须为字符串数组）"

    valid_allowed = {
        item.strip().lower()
        for item in allowed_raw
        if item.strip() and item.strip().lower() != "unknown"
    }
    if not valid_allowed:
        return f"授权台账 {label} 列表为空或无有效值"

    if valid_allowed & wildcards:
        return None

    if not meaningful_req:
        if require_explicit:
            return (
                f"未明确使用{label}场景，无法确认受限授权{label}范围"
                f"（{', '.join(sorted(valid_allowed))}）是否覆盖当前用途"
            )
        return None

    missing = [item for item in meaningful_req if item.strip().lower() not in valid_allowed]
    if missing:
        return f"授权{label}未覆盖：{', '.join(missing)}"
    return None


def ledger_covers_usage(
    record: dict[str, Any],
    usage: UsageContext,
    *,
    require_video_sync: bool = False,
) -> tuple[bool, list[str]]:
    """Verify whether a ledger entry explicitly covers the requested UsageContext."""
    gaps: list[str] = []

    # Reject any present non-boolean (including explicit null) authorization flag
    for bool_field in ("cleared", "commercial_ok", "redistribution_ok", "modification_ok", "sync_ok"):
        if bool_field in record and not isinstance(record[bool_field], bool):
            gaps.append(f"授权台账 {bool_field} 字段类型无效（不得为 null 或非布尔值，必须为 true/false）")
    if record.get("cleared") is False:
        gaps.append("授权台账明确标注未清权（cleared == false）")

    # Public-domain dedications (CC0-1.0 / Unlicense) are globally/platform-unrestricted unless explicitly denied
    lic_lower = str(record.get("license") or "").strip().lower()
    is_public_domain = lic_lower in {"cc0-1.0", "unlicense"}

    if usage.commercial_use == "yes" and record.get("commercial_ok") is not True:
        gaps.append("授权台账未明确确认允许商业使用（commercial_ok != true）")
    elif usage.commercial_use == "unknown" and record.get("commercial_ok") is not True:
        if not (is_public_domain and record.get("commercial_ok") is not False):
            gaps.append("未明确是否商业使用（commercial_use=unknown）且授权台账未明确允许商用（commercial_ok != true）")

    if usage.distribution == "distribution" and record.get("redistribution_ok") is not True:
        gaps.append("授权台账未明确确认允许对外再分发原文件（redistribution_ok != true）")
    elif usage.distribution == "unknown" and record.get("redistribution_ok") is not True:
        if not (is_public_domain and record.get("redistribution_ok") is not False):
            gaps.append("未明确分发方式（distribution=unknown）且授权台账未明确允许再分发（redistribution_ok != true）")

    if usage.modifications == "yes" and record.get("modification_ok") is not True:
        gaps.append("授权台账未明确确认允许修改或二次创作（modification_ok != true）")
    elif usage.modifications == "unknown" and record.get("modification_ok") is not True:
        if not (is_public_domain and record.get("modification_ok") is not False):
            gaps.append("未明确是否修改（modifications=unknown）且授权台账未明确允许修改（modification_ok != true）")

    if require_video_sync:
        sync_val = record.get("sync_ok")
        if sync_val is False:
            gaps.append("授权台账明确禁止视频音画同步使用（sync_ok == false），平台通配符不得覆盖该限制")
        elif sync_val is not True and not (is_public_domain and "sync_ok" not in record):
            gaps.append("该音轨来自视频，授权台账须显式确认视频音画同步权（sync_ok == true；平台范围不自动替代同步权）")

    region_gap = _check_string_list_scope(
        usage.regions,
        record.get("regions"),
        "地区",
        {"global", "worldwide", "*"},
        require_explicit=not is_public_domain,
    )
    if region_gap:
        gaps.append(region_gap)

    effective_platforms = (
        tuple(dict.fromkeys([*usage.platforms, "video"]))
        if require_video_sync
        else usage.platforms
    )
    platform_gap = _check_string_list_scope(
        effective_platforms,
        record.get("platforms"),
        "平台",
        {"all", "global", "*"},
        require_explicit=not is_public_domain,
    )
    if platform_gap:
        gaps.append(platform_gap)

    return (len(gaps) == 0), gaps
