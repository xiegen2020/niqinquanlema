from __future__ import annotations

from abc import ABC
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..models import ComponentRecord, DETECTOR_SCOPES, UsageContext

if TYPE_CHECKING:
    from ..inventory import InventoryItem


@dataclass(frozen=True)
class RunContext:
    usage: UsageContext
    input_root: Path
    work_dir: Path
    network_allowed: bool
    derived_dir: Path | None = None
    target_path: Path | None = None
    input_is_file: bool = False
    on_network_event: Callable[[str], None] | None = None
    run_dir: Path | None = None
    include_paths: frozenset[str] | None = None

    def record_network_event(self, operation: str) -> None:
        if self.on_network_event is not None:
            self.on_network_event(operation)


@dataclass(frozen=True)
class AvailabilityResult:
    available: bool
    reason: str = ""
    resolved_binary: str | None = None
    detected_version: str | None = None
    build_info: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "reason": self.reason,
            "resolved_binary": self.resolved_binary,
            "detected_version": self.detected_version,
            "build_info": self.build_info,
        }


@dataclass
class DetectorResult:
    raw: dict[str, Any]
    findings: list[dict[str, Any]]

    def __post_init__(self) -> None:
        if not isinstance(self.raw, dict):
            raise ValueError("detector raw result must be a dictionary")
        if not isinstance(self.findings, list) or not all(
            isinstance(item, dict) for item in self.findings
        ):
            raise ValueError("detector findings must be a list of dictionaries")

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "file", "raw": self.raw, "findings": self.findings}

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "DetectorResult":
        if not isinstance(payload, dict):
            raise ValueError("invalid cached detector result")
        if payload.get("kind", "file") != "file" or not {"raw", "findings"}.issubset(payload):
            raise ValueError("invalid cached detector result")
        return cls(raw=payload["raw"], findings=payload["findings"])


@dataclass
class WorkspaceDetectorResult:
    raw: dict[str, Any]
    findings_by_asset: dict[str, list[dict[str, Any]]]
    derived_assets: list[dict[str, Any]] = field(default_factory=list)
    failed_asset_ids: list[str] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not isinstance(self.raw, dict):
            raise ValueError("workspace detector raw result must be a dictionary")
        if not isinstance(self.findings_by_asset, dict):
            raise ValueError("findings_by_asset must be a dictionary")
        for asset_key, items in self.findings_by_asset.items():
            if not isinstance(asset_key, str) or not isinstance(items, list) or not all(
                isinstance(entry, dict) for entry in items
            ):
                raise ValueError("findings_by_asset must map asset_id strings to finding dicts")
        if not isinstance(self.derived_assets, list) or not all(
            isinstance(entry, dict) for entry in self.derived_assets
        ):
            raise ValueError("derived_assets must be a list of dictionaries")
        if not isinstance(self.failed_asset_ids, list) or not all(
            isinstance(aid, str) for aid in self.failed_asset_ids
        ):
            raise ValueError("failed_asset_ids must be a list of strings")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "workspace",
            "raw": self.raw,
            "findings_by_asset": self.findings_by_asset,
            "derived_assets": self.derived_assets,
            "failed_asset_ids": self.failed_asset_ids,
            "errors": self.errors,
            "warnings": self.warnings,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "WorkspaceDetectorResult":
        if not isinstance(payload, dict):
            raise ValueError("invalid cached workspace detector result")
        if payload.get("kind") != "workspace" or not {"raw", "findings_by_asset"}.issubset(payload):
            raise ValueError("invalid cached workspace detector result")
        return cls(
            raw=payload["raw"],
            findings_by_asset=payload["findings_by_asset"],
            derived_assets=payload.get("derived_assets", []),
            failed_asset_ids=payload.get("failed_asset_ids", []),
            errors=payload.get("errors", []),
            warnings=payload.get("warnings", []),
        )


class Detector(ABC):
    def __init__(
        self,
        detector_id: str,
        version: str,
        supported_kinds: set[str] | frozenset[str],
        *,
        scope: str = "file",
        requires_network: bool = False,
        context_sensitive: bool = False,
        config: dict[str, Any] | None = None,
        rules_version: str = "none",
        model_version: str = "none",
        database_version: str = "none",
    ) -> None:
        if scope not in DETECTOR_SCOPES:
            raise ValueError(f"invalid detector scope: {scope}")
        self.detector_id = detector_id
        self.version = version
        self.supported_kinds = frozenset(supported_kinds)
        self.scope = scope
        self.requires_network = requires_network
        self.context_sensitive = context_sensitive
        self.config = config or {}
        self.rules_version = rules_version
        self.model_version = model_version
        self.database_version = database_version

    def check_available(self) -> AvailabilityResult:
        return AvailabilityResult(available=True)

    def components(self) -> list[ComponentRecord]:
        return []

    def cache_identity(self) -> dict[str, Any]:
        return {
            "detector_id": self.detector_id,
            "version": self.version,
            "scope": self.scope,
            "config": self.config,
            "rules_version": self.rules_version,
            "model_version": self.model_version,
            "database_version": self.database_version,
            "context_sensitive": self.context_sensitive,
        }

    def detect_file(
        self,
        content_id: str,
        source_path: Path,
        run_ctx: RunContext,
    ) -> DetectorResult:
        raise NotImplementedError(f"{self.detector_id} does not implement detect_file()")

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        raise NotImplementedError(f"{self.detector_id} does not implement detect_workspace()")

    def workspace_cache_inputs(
        self, items: list["InventoryItem"], run_ctx: RunContext,
    ) -> Any:
        """Describe inputs from earlier detectors that affect this workspace result."""
        return None

    def evaluate_with_context(
        self,
        result: DetectorResult | WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> DetectorResult | WorkspaceDetectorResult:
        """Optional post-cache hook to derive usage-dependent status/risk from factual hits."""
        return result
