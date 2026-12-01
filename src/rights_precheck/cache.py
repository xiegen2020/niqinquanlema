from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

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
    ) -> Path:
        identity: dict[str, Any] = {"content_id": content_id, **detector.cache_identity()}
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
    ) -> DetectorResult | WorkspaceDetectorResult | None:
        path = self.path_for(content_id, detector, usage_context=usage_context)
        if not path.exists():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(payload, dict) and payload.get("kind") == "workspace":
                return WorkspaceDetectorResult.from_dict(payload)
            return DetectorResult.from_dict(payload)
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            raise ValueError(f"invalid cache record: {path}") from exc

    def save(
        self,
        content_id: str,
        detector: Detector,
        result: DetectorResult | WorkspaceDetectorResult,
        *,
        usage_context: UsageContext | None = None,
    ) -> Path:
        self.root.mkdir(parents=True, exist_ok=True)
        path = self.path_for(content_id, detector, usage_context=usage_context)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(canonical_json(result.to_dict()), encoding="utf-8")
        temporary.replace(path)
        return path
