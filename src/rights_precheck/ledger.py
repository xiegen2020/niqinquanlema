from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any

from .models import UsageContext

SUMMARY_LEDGER_KEYS = (
    "license",
    "author",
    "source_url",
    "landing_page",
    "evidence_ref",
    "commercial_ok",
    "redistribution_ok",
    "modification_ok",
    "platforms",
    "regions",
    "checked_at",
    "reviewed_at",
    "recording_rights",
    "composition_rights",
)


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


def summarize_ledger_record(record: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return a minimized, audit-safe projection of a ledger record for findings/reports."""
    if not isinstance(record, dict):
        return None
    summary: dict[str, Any] = {}
    for key in SUMMARY_LEDGER_KEYS:
        if key in record and record[key] is not None:
            val = record[key]
            if key in {"recording_rights", "composition_rights"} and isinstance(val, dict):
                summary[key] = {
                    sub_k: val[sub_k]
                    for sub_k in (
                        "cleared", "commercial_ok", "redistribution_ok", "modification_ok",
                        "platforms", "regions", "evidence_ref", "license",
                    )
                    if sub_k in val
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
        for idx, entry in enumerate(self.records):
            if not isinstance(entry, dict):
                raise ValueError(f"rights ledger record #{idx} must be a JSON object")
            raw_hash = entry.get("content_id") if entry.get("content_id") is not None else entry.get("sha256")
            cid = _norm_sha256(raw_hash, strict=True) if raw_hash is not None else None
            raw_path = entry.get("path")
            if cid:
                if cid in self._by_sha256:
                    raise ValueError(f"duplicate rights ledger sha256 entry: {cid}")
                # Hash-bound records MUST ONLY match exact SHA-256 (never inherit across replaced content by path)
                self._by_sha256[cid] = entry
            elif isinstance(raw_path, str) and raw_path.strip():
                norm = _norm_rel_path(raw_path)
                if norm in self._by_path:
                    raise ValueError(f"duplicate rights ledger path entry: {norm}")
                self._by_path[norm] = entry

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

    def lookup(self, content_id: str, rel_path: str) -> dict[str, Any] | None:
        cid = _norm_sha256(content_id, strict=False)
        if cid and cid in self._by_sha256:
            return self._by_sha256[cid]
        cleaned = rel_path.strip().replace("\\", "/")
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        return self._by_path.get(cleaned)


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


def ledger_covers_usage(record: dict[str, Any], usage: UsageContext) -> tuple[bool, list[str]]:
    """Verify whether a ledger entry explicitly covers the requested UsageContext."""
    gaps: list[str] = []
    if usage.commercial_use == "yes" and record.get("commercial_ok") is not True:
        gaps.append("授权台账未明确确认允许商业使用（commercial_ok != true）")
    if usage.distribution == "distribution" and record.get("redistribution_ok") is not True:
        gaps.append("授权台账未明确确认允许对外再分发原文件（redistribution_ok != true）")
    if usage.modifications == "yes" and record.get("modification_ok") is not True:
        gaps.append("授权台账未明确确认允许修改或二次创作（modification_ok != true）")

    # Public-domain dedications (CC0-1.0 / Unlicense) are globally/platform-unrestricted by license definition
    lic_lower = str(record.get("license") or "").strip().lower()
    is_public_domain = lic_lower in {"cc0-1.0", "unlicense"}

    region_gap = _check_string_list_scope(
        usage.regions,
        record.get("regions"),
        "地区",
        {"global", "worldwide", "*"},
        require_explicit=not is_public_domain,
    )
    if region_gap:
        gaps.append(region_gap)

    platform_gap = _check_string_list_scope(
        usage.platforms,
        record.get("platforms"),
        "平台",
        {"all", "global", "*"},
        require_explicit=not is_public_domain,
    )
    if platform_gap:
        gaps.append(platform_gap)

    return (len(gaps) == 0), gaps
