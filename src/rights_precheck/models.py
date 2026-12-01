from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
from typing import Any

SCHEMA_VERSION = "1.0"
FINDING_STATUSES = {
    "verified_license",
    "candidate_match",
    "needs_information",
    "confirmed_conflict",
    "not_detectable",
}
RISK_LEVELS = {"high", "medium", "needs_evidence", "low", "not_assessable"}
REVIEW_STATUSES = {"unreviewed", "confirmed", "rejected", "needs_human"}
COVERAGE_STATUSES = {"checked", "out_of_scope", "failed"}
DETECTOR_SCOPES = {"file", "workspace", "batch"}
COMMERCIAL_STATUSES = {"verified", "review_required", "non_commercial_only"}
COMPONENT_ROLES = {"detector", "tool", "model", "font", "database", "ruleset"}


def _with_schema(data: dict[str, Any]) -> dict[str, Any]:
    return {"schema_version": SCHEMA_VERSION, **data}


def make_asset_id(path: str, container_path: str | None, content_id: str) -> str:
    value = f"{path}\0{container_path or ''}\0{content_id}".encode("utf-8")
    return "asset_" + hashlib.sha256(value).hexdigest()


def make_finding_id(detector_id: str, asset_id: str, method: str, index: int) -> str:
    value = f"{detector_id}\0{asset_id}\0{method}\0{index}".encode("utf-8")
    return "finding_" + hashlib.sha256(value).hexdigest()


@dataclass
class UsageContext:
    commercial_use: str = "unknown"
    platforms: tuple[str, ...] = ()
    regions: tuple[str, ...] = ()
    distribution: str = "unknown"
    modifications: str = "unknown"
    evidence_available: str = "unknown"
    allow_external_services: bool = False

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "UsageContext":
        if not isinstance(payload, dict):
            raise ValueError("context must be a JSON object")
        allowed = set(cls.__dataclass_fields__) | {"schema_version"}
        unknown = set(payload) - allowed
        if unknown:
            raise ValueError(f"unknown context fields: {sorted(unknown)}")
        values = dict(payload)
        schema_ver = values.pop("schema_version", None)
        if schema_ver is not None and schema_ver != SCHEMA_VERSION:
            raise ValueError(f"unsupported context schema_version: {schema_ver}")
        for name in ("commercial_use", "modifications", "evidence_available"):
            if values.get(name, "unknown") not in {"yes", "no", "unknown"}:
                raise ValueError(f"{name} must be yes, no, or unknown")
        if values.get("distribution", "unknown") not in {
            "internal",
            "public",
            "distribution",
            "unknown",
        }:
            raise ValueError("distribution must be internal, public, distribution, or unknown")
        for name in ("platforms", "regions"):
            raw = values.get(name, ())
            if not isinstance(raw, (list, tuple)) or not all(isinstance(item, str) for item in raw):
                raise ValueError(f"{name} must be an array of strings")
            values[name] = tuple(raw)
        consent = values.get("allow_external_services", False)
        if not isinstance(consent, bool):
            raise ValueError("allow_external_services must be a boolean")
        return cls(**values)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["platforms"] = list(self.platforms)
        data["regions"] = list(self.regions)
        return _with_schema(data)


@dataclass
class Asset:
    asset_id: str
    content_id: str
    kind: str
    path: str
    mime: str
    size: int
    source_path: str
    source_url: str | None = None
    container_path: str | None = None
    parent_asset_id: str | None = None
    location: dict[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    provenance: list[dict[str, Any]] = field(default_factory=list)
    extraction: dict[str, Any] = field(
        default_factory=lambda: {
            "tool": "inventory",
            "version": "1.0",
            "parameters": {},
            "warnings": [],
        }
    )
    warnings: list[str] = field(default_factory=list)
    coverage: str = "out_of_scope"

    def __post_init__(self) -> None:
        if self.coverage not in COVERAGE_STATUSES:
            raise ValueError(f"invalid coverage: {self.coverage}")
        if self.size < 0:
            raise ValueError("asset size must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        return _with_schema(asdict(self))


@dataclass
class Finding:
    finding_id: str
    asset_id: str
    detector: str
    detector_version: str
    method: str
    status: str
    risk: str
    location: dict[str, Any] | None = None
    candidate: dict[str, Any] = field(default_factory=dict)
    license: dict[str, Any] = field(
        default_factory=lambda: {
            "declared": None,
            "detected": None,
            "concluded": None,
            "license_url": None,
            "conditions": [],
            "scope_checked": False,
        }
    )
    evidence: dict[str, Any] = field(default_factory=dict)
    coverage: dict[str, Any] = field(default_factory=dict)
    rights_implicated: list[dict[str, Any]] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    review_status: str = "unreviewed"

    def __post_init__(self) -> None:
        if self.status not in FINDING_STATUSES:
            raise ValueError(f"invalid finding status: {self.status}")
        if self.risk not in RISK_LEVELS:
            raise ValueError(f"invalid finding risk: {self.risk}")
        if self.review_status not in REVIEW_STATUSES:
            raise ValueError(f"invalid review status: {self.review_status}")
        if self.evidence.get("calibrated_confidence") is not None:
            dataset = self.evidence.get("calibration_dataset")
            if not isinstance(dataset, str) or not dataset.strip():
                raise ValueError(
                    "calibrated_confidence requires a non-empty calibration_dataset from an independent validation set"
                )

    def to_dict(self) -> dict[str, Any]:
        return _with_schema(asdict(self))


@dataclass
class ComponentRecord:
    name: str
    version: str
    role: str
    code_license: str
    asset_license: str | None = None
    source_url: str | None = None
    sha256: str | None = None
    build_info: dict[str, Any] = field(default_factory=dict)
    commercial_status: str = "review_required"
    notes: str = ""

    def __post_init__(self) -> None:
        if self.role not in COMPONENT_ROLES:
            raise ValueError(f"invalid component role: {self.role}")
        if self.commercial_status not in COMMERCIAL_STATUSES:
            raise ValueError(f"invalid commercial status: {self.commercial_status}")

    def to_dict(self) -> dict[str, Any]:
        return _with_schema(asdict(self))


@dataclass
class ErrorRecord:
    code: str
    message: str
    path: str | None = None
    detector: str | None = None
    retryable: bool = False

    def to_dict(self) -> dict[str, Any]:
        return _with_schema(asdict(self))
