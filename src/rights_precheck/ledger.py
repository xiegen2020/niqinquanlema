from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .models import UsageContext


def _norm_sha256(value: str | None) -> str | None:
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("sha256:"):
        return cleaned
    if len(cleaned) == 64 and all(ch in "0123456789abcdef" for ch in cleaned):
        return f"sha256:{cleaned}"
    return cleaned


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
        for entry in self.records:
            if not isinstance(entry, dict):
                continue
            cid = _norm_sha256(entry.get("content_id") or entry.get("sha256"))
            if cid:
                self._by_sha256[cid] = entry
            raw_path = entry.get("path")
            if isinstance(raw_path, str) and raw_path.strip():
                self._by_path[raw_path.replace("\\", "/").lstrip("./")] = entry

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
        cid = _norm_sha256(content_id)
        if cid and cid in self._by_sha256:
            return self._by_sha256[cid]
        norm_rel = rel_path.replace("\\", "/").lstrip("./")
        return self._by_path.get(norm_rel)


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
        for entry in self.entries:
            if not isinstance(entry, dict):
                continue
            cid = _norm_sha256(entry.get("sha256") or entry.get("content_id"))
            if cid:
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
        cid = _norm_sha256(content_id)
        if not cid:
            return None
        return self._by_sha256.get(cid)


def ledger_covers_usage(record: dict[str, Any], usage: UsageContext) -> tuple[bool, list[str]]:
    """Verify whether a ledger entry explicitly covers the requested UsageContext."""
    gaps: list[str] = []
    if usage.commercial_use == "yes" and record.get("commercial_ok") is not True:
        gaps.append("授权台账未明确确认允许商业使用（commercial_ok != true）")
    if usage.distribution == "distribution" and record.get("redistribution_ok") is False:
        gaps.append("授权台账明确限制对外分发文件（redistribution_ok == false）")
    if usage.modifications == "yes" and record.get("modification_ok") is False:
        gaps.append("授权台账限制修改或二次创作（modification_ok == false）")
    if usage.regions:
        allowed_regions = record.get("regions")
        if isinstance(allowed_regions, list) and allowed_regions and "global" not in [r.lower() for r in allowed_regions]:
            allowed_set = {r.lower() for r in allowed_regions}
            missing_regions = [r for r in usage.regions if r.lower() not in allowed_set]
            if missing_regions:
                gaps.append(f"授权地区未覆盖：{', '.join(missing_regions)}")
    return (len(gaps) == 0), gaps
