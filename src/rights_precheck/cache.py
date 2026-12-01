from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Iterable
import uuid

from .detectors.base import Detector, DetectorResult, WorkspaceDetectorResult
from .models import UsageContext


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def bundle_content_id(entries: Iterable[tuple[str, str]]) -> str:
    ordered = sorted((path, content_id) for path, content_id in entries)
    digest = hashlib.sha256(canonical_json(ordered).encode("utf-8")).hexdigest()
    return f"bundle_sha256:{digest}"


class Cache:
    def __init__(self, root: Path) -> None:
        self.root = root

    def path_for(
        self,
        content_id: str,
        detector: Detector,
        *,
        usage_context: UsageContext | None = None,
        extra_identity: dict[str, Any] | None = None,
    ) -> Path:
        identity: dict[str, Any] = {"content_id": content_id, **detector.cache_identity()}
        if extra_identity:
            identity["extra"] = extra_identity
        if detector.context_sensitive:
            if usage_context is None:
                raise ValueError("context_sensitive detector requires usage_context for cache key")
            identity["usage_context"] = usage_context.to_dict()
        key = hashlib.sha256(canonical_json(identity).encode("utf-8")).hexdigest()
        return self.root / f"{key}.json"

    def load(
        self,
        content_id: str,
        detector: Detector,
        *,
        usage_context: UsageContext | None = None,
        extra_identity: dict[str, Any] | None = None,
    ) -> DetectorResult | WorkspaceDetectorResult | None:
        path = self.path_for(
            content_id,
            detector,
            usage_context=usage_context,
            extra_identity=extra_identity,
        )
        if not path.exists():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(payload, dict) and payload.get("kind") == "workspace":
                return WorkspaceDetectorResult.from_dict(payload)
            return DetectorResult.from_dict(payload)
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            # Quarantine corrupt cache entry and fall back to clean recomputation
            try:
                corrupt_target = path.with_suffix(f".corrupt.{uuid.uuid4().hex[:6]}")
                path.replace(corrupt_target)
            except OSError:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            return None

    def save(
        self,
        content_id: str,
        detector: Detector,
        result: DetectorResult | WorkspaceDetectorResult,
        *,
        usage_context: UsageContext | None = None,
        extra_identity: dict[str, Any] | None = None,
    ) -> Path:
        self.root.mkdir(parents=True, exist_ok=True)
        path = self.path_for(
            content_id,
            detector,
            usage_context=usage_context,
            extra_identity=extra_identity,
        )
        temporary = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
        temporary.write_text(canonical_json(result.to_dict()), encoding="utf-8")
        temporary.replace(path)
        return path
