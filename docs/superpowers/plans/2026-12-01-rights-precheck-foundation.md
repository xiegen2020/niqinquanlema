# Rights Precheck Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a runnable local Skill and Python CLI that inventories files, preserves occurrence-level evidence, reuses content-addressed detector results, and produces honest, reviewable reports without implementing a real license detector yet.

**Architecture:** A thin `SKILL.md` calls a standard-library Python CLI. Focused modules handle models, inventory, detector contracts, caching, orchestration, and reports; a packaging step creates a self-contained distributable Skill directory.

**Tech Stack:** Python 3.11+, standard-library `dataclasses`, `pathlib`, `hashlib`, `json`, `csv`, `argparse`, JSONL, Markdown, Agent Skill `SKILL.md`.

## Global Constraints

- Python 3.11 or higher; production core uses only the Python standard library.
- Accept local files, directories, and code repository paths only; no URL, archive extraction, remote clone, cloud service, database, or Web UI.
- Do not implement ScanCode, REUSE, ORT, or another real detector in this plan.
- Do not add client-specific Skill adaptations.
- Source files are read-only; generated output is excluded when nested under the scan root.
- `allow_external_services` defaults to `false`; future network execution requires both context consent and `--allow-network`.
- Preserve the five finding statuses and five risk levels from the approved spec; a no-match result never becomes `verified_license`.
- Use temporary validation scripts and samples, then delete them; do not add a persistent test framework or test files.
- Keep implementation order as **共用底座 → 代码 → 文章 → 音频 → 图片／字体 → 视频**.
- Every task commits only its deliverable; temporary validation files and generated output are never committed.

---

## File Map

- `pyproject.toml`: package metadata, Python floor, and development CLI entry point.
- `.gitignore`: excludes caches, bytecode, scan output, temporary validation, and packaged output.
- `src/rights_precheck/models.py`: versioned data contracts (`UsageContext`, `Asset`, `Finding`, `ComponentRecord`, `ErrorRecord`), identifiers, and validation.
- `src/rights_precheck/inventory.py`: safe traversal, default VCS exclusion (`.git`/`.hg`/`.svn`), cross-platform MIME/kind mapping (including license artifacts and office documents), hashing, occurrence records, and inventory warnings/errors.
- `src/rights_precheck/detectors/cli_tool.py`: standard-library external CLI discovery, safe subprocess execution (no shell interpolation, timeout, stderr capture), and `doctor` tool probing for researched open-source tools.
- `src/rights_precheck/detectors/base.py`: synchronous detector contract supporting `file` / `workspace` / `batch` scopes, `RunContext`, `AvailabilityResult`, `ComponentRecord` licensing declarations, and post-cache context evaluation.
- `src/rights_precheck/cache.py`: content/bundle/detector/configuration/context-aware cache keys and atomic JSON persistence.
- `src/rights_precheck/report.py`: JSONL, Markdown (including detector/component manifest), and review CSV output (with both readable path and `asset_id`).
- `src/rights_precheck/engine.py`: run lifecycle, availability probing (`tool_missing`), multi-scope detector scheduling, isolated `work_dir`, cache reuse, raw evidence, partial failures, and summaries.
- `src/rights_precheck/cli.py`: `scan` and `doctor` subcommands, argument parsing, context loading, exit codes, and stdout JSON.
- `scripts/rights_precheck.py`: no-install launcher for repository and packaged Skill layouts.
- `skills/rights-precheck/SKILL.md`: agent workflow and reporting constraints.
- `scripts/package_skill.py`: builds a self-contained `dist/rights-precheck/` directory.
- `docs/README.md`, `docs/plan/02-roadmap.md`, `scripts/generate_selection_diagram.py`: align the documented implementation order with the approved audio-before-image decision.

### Task 1: Package Skeleton and Versioned Models

**Files:**
- Create: `pyproject.toml`
- Create: `.gitignore`
- Create: `src/rights_precheck/__init__.py`
- Create: `src/rights_precheck/models.py`
- Create: `src/rights_precheck/detectors/__init__.py`
- Temporary: `.rights-precheck-validation/task01.py`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `UsageContext.from_dict()`, `Asset`, `Finding`, `ComponentRecord`, `ErrorRecord`, `make_asset_id()`, `make_finding_id()`, `DETECTOR_SCOPES`, and `SCHEMA_VERSION` for every later task.

- [ ] **Step 1: Write the temporary failing validation**

Create `.rights-precheck-validation/task01.py` with:

```python
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rights_precheck.models import (
    Asset,
    ComponentRecord,
    DETECTOR_SCOPES,
    Finding,
    UsageContext,
    make_asset_id,
    make_finding_id,
)

assert DETECTOR_SCOPES == {"file", "workspace", "batch"}

context = UsageContext.from_dict({"platforms": ["github"], "commercial_use": "yes"})
assert context.allow_external_services is False
assert context.to_dict()["schema_version"] == "1.0"
assert context.to_dict()["platforms"] == ["github"]

content_id = "sha256:" + "a" * 64
first = make_asset_id("a.py", None, content_id)
second = make_asset_id("nested/a.py", None, content_id)
assert first != second

asset = Asset(
    asset_id=first,
    content_id=content_id,
    kind="code",
    path="a.py",
    mime="text/x-python",
    size=1,
    source_path="a.py",
    parent_asset_id=None,
    location={"line_start": 1, "line_end": 10},
    metadata={"license_artifact": False},
)
asset_dict = asset.to_dict()
assert asset_dict["coverage"] == "out_of_scope"
assert asset_dict["parent_asset_id"] is None
assert asset_dict["location"] == {"line_start": 1, "line_end": 10}
assert asset_dict["provenance"] == []

finding = Finding(
    finding_id=make_finding_id("fake", first, "metadata", 0),
    asset_id=first,
    detector="fake",
    detector_version="1",
    method="metadata",
    status="needs_information",
    risk="needs_evidence",
    location={"line_start": 1, "line_end": 3},
)
assert finding.to_dict()["review_status"] == "unreviewed"
assert finding.to_dict()["location"] == {"line_start": 1, "line_end": 3}

calibrated = Finding(
    finding_id=make_finding_id("fake", first, "similarity", 1),
    asset_id=first,
    detector="fake",
    detector_version="1",
    method="similarity",
    status="candidate_match",
    risk="medium",
    evidence={
        "raw_score": 0.9,
        "calibrated_confidence": 0.82,
        "calibration_dataset": "internal-v1-2026-12",
    },
)
assert calibrated.evidence["calibrated_confidence"] == 0.82

component = ComponentRecord(
    name="scancode-toolkit",
    version="32.5.0",
    role="detector",
    code_license="Apache-2.0",
    asset_license="CC-BY-4.0",
    commercial_status="review_required",
)
assert component.to_dict()["schema_version"] == "1.0"

try:
    Finding(
        finding_id="bad",
        asset_id=first,
        detector="fake",
        detector_version="1",
        method="metadata",
        status="safe",
        risk="low",
    )
except ValueError as exc:
    assert "status" in str(exc)
else:
    raise AssertionError("invalid status was accepted")

try:
    Finding(
        finding_id="uncalibrated",
        asset_id=first,
        detector="fake",
        detector_version="1",
        method="metadata",
        status="candidate_match",
        risk="medium",
        evidence={"raw_score": 0.9, "calibrated_confidence": 0.9},
    )
except ValueError as exc:
    assert "calibrated_confidence" in str(exc)
else:
    raise AssertionError("uncalibrated confidence was accepted")

try:
    UsageContext.from_dict({"allow_external_services": "yes"})
except ValueError as exc:
    assert "allow_external_services" in str(exc)
else:
    raise AssertionError("string consent was accepted")

print("task01: PASS")
```

- [ ] **Step 2: Run validation and confirm the red state**

Run: `python .rights-precheck-validation/task01.py`

Expected: FAIL with `ModuleNotFoundError: No module named 'rights_precheck'`.

- [ ] **Step 3: Add package configuration**

Create `pyproject.toml`:

```toml
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "rights-precheck"
version = "0.1.0"
description = "Local, evidence-first cross-media rights and license precheck"
requires-python = ">=3.11"
dependencies = []

[project.scripts]
rights-precheck = "rights_precheck.cli:main"

[tool.setuptools]
package-dir = {"" = "src"}

[tool.setuptools.packages.find]
where = ["src"]
```

Create `.gitignore`:

```gitignore
__pycache__/
*.py[cod]
.venv/
build/
dist/
*.egg-info/
rights-precheck-output/
.rights-precheck-validation/
```

Create `src/rights_precheck/__init__.py`:

```python
"""Evidence-first local rights and license precheck."""

__version__ = "0.1.0"
```

Create `src/rights_precheck/detectors/__init__.py`:

```python
"""Detector contracts for rights-precheck."""
```

- [ ] **Step 4: Implement the complete model contracts**

Create `src/rights_precheck/models.py`:

```python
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
        unknown = set(payload) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown context fields: {sorted(unknown)}")
        values = dict(payload)
        for name in ("commercial_use", "modifications", "evidence_available"):
            if values.get(name, "unknown") not in {"yes", "no", "unknown"}:
                raise ValueError(f"{name} must be yes, no, or unknown")
        if values.get("distribution", "unknown") not in {
            "internal", "public", "distribution", "unknown"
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
    container_path: str | None = None
    parent_asset_id: str | None = None
    location: dict[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    provenance: list[dict[str, Any]] = field(default_factory=list)
    extraction: dict[str, Any] = field(default_factory=lambda: {
        "tool": "inventory", "version": "1.0", "parameters": {}, "warnings": []
    })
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
    license: dict[str, Any] = field(default_factory=lambda: {
        "declared": None,
        "detected": None,
        "concluded": None,
        "license_url": None,
        "conditions": [],
        "scope_checked": False,
    })
    evidence: dict[str, Any] = field(default_factory=dict)
    coverage: dict[str, Any] = field(default_factory=dict)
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
```

- [ ] **Step 5: Run validation and confirm green**

Run: `python .rights-precheck-validation/task01.py`

Expected: `task01: PASS`.

- [ ] **Step 6: Remove temporary validation and commit**

```bash
rm -rf .rights-precheck-validation
git add .gitignore pyproject.toml src/rights_precheck/__init__.py src/rights_precheck/models.py src/rights_precheck/detectors/__init__.py
git commit -m "feat: add versioned precheck data contracts"
```


### Task 2: Safe Local Inventory

**Files:**
- Create: `src/rights_precheck/inventory.py`
- Temporary: `.rights-precheck-validation/task02.py`

**Interfaces:**
- Consumes: `Asset`, `ErrorRecord`, and `make_asset_id()` from `models.py`.
- Produces: `InventoryItem`, `InventoryResult`, and `scan_inventory(input_path: Path, output_root: Path)` for the scan engine.

- [ ] **Step 1: Write the temporary failing validation**

Create `.rights-precheck-validation/task02.py` with:

```python
import hashlib
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rights_precheck.inventory import scan_inventory

with tempfile.TemporaryDirectory() as temporary:
    base = Path(temporary)
    root = base / "input"
    root.mkdir()
    (root / "nested").mkdir()
    (root / ".git").mkdir()
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (root / "a.py").write_text("same", encoding="utf-8")
    (root / "nested" / "b.py").write_text("same", encoding="utf-8")
    (root / "LICENSE").write_text("MIT License", encoding="utf-8")
    (root / "a.py.license").write_text("SPDX-License-Identifier: MIT", encoding="utf-8")
    (root / "report.pdf").write_bytes(b"%PDF-1.4")
    (root / "cover.webp").write_bytes(b"RIFF")
    (root / "nested" / "note.unknown-extension").write_text("?", encoding="utf-8")
    output = root / "generated-output"
    output.mkdir()
    (output / "ignored.py").write_text("ignored", encoding="utf-8")

    before = hashlib.sha256((root / "a.py").read_bytes()).hexdigest()
    result = scan_inventory(root, output)
    after = hashlib.sha256((root / "a.py").read_bytes()).hexdigest()
    assert before == after
    assert len(result.items) == 7
    assert not result.errors
    assert any(
        warning["code"] == "directory_excluded" and ".git" in warning["path"]
        for warning in result.warnings
    )
    assert all(".git" not in item.asset.path for item in result.items)

    by_path = {item.asset.path: item.asset for item in result.items}
    assert by_path["LICENSE"].kind == "code"
    assert by_path["LICENSE"].metadata.get("license_artifact") is True
    assert by_path["a.py.license"].kind == "code"
    assert by_path["a.py.license"].metadata.get("license_artifact") is True
    assert by_path["report.pdf"].kind == "document"
    assert by_path["cover.webp"].kind == "image"

    python_items = [item for item in result.items if item.asset.path.endswith(".py")]
    assert len(python_items) == 2
    assert len({item.asset.content_id for item in python_items}) == 1
    assert len({item.asset.asset_id for item in python_items}) == 2
    assert all(item.asset.coverage == "out_of_scope" for item in python_items)
    assert all("generated-output" not in item.asset.path for item in result.items)

    unknown = by_path["nested/note.unknown-extension"]
    assert unknown.kind == "unknown"
    assert unknown.mime == "application/octet-stream"

    single = scan_inventory(root / "a.py", base / "elsewhere")
    assert single.items[0].asset.path == "a.py"

    try:
        os.symlink(root / "a.py", root / "linked.py")
    except OSError:
        pass
    else:
        linked = scan_inventory(root, output)
        assert any(warning["code"] == "symlink_skipped" for warning in linked.warnings)
        assert all(item.asset.path != "linked.py" for item in linked.items)

print("task02: PASS")
```

- [ ] **Step 2: Run validation and confirm the red state**

Run: `python .rights-precheck-validation/task02.py`

Expected: FAIL with `ModuleNotFoundError: No module named 'rights_precheck.inventory'`.

- [ ] **Step 3: Implement traversal, type routing, and hashing**

Create `src/rights_precheck/inventory.py`:

```python
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import mimetypes
import os
from pathlib import Path
from typing import Any

from .models import Asset, ErrorRecord, make_asset_id

DEFAULT_EXCLUDED_DIRS = frozenset({".git", ".hg", ".svn"})

CODE_EXTENSIONS = {
    ".bat", ".c", ".cc", ".cfg", ".cmake", ".cpp", ".cs", ".css", ".dart",
    ".go", ".gradle", ".graphql", ".h", ".hpp", ".html", ".ini", ".java",
    ".js", ".json", ".jsx", ".kt", ".less", ".license", ".lock", ".lua",
    ".m", ".mm", ".php", ".pl", ".pm", ".proto", ".ps1", ".py", ".r",
    ".rb", ".rs", ".sass", ".scala", ".scss", ".sh", ".sql", ".svelte",
    ".swift", ".toml", ".ts", ".tsx", ".vue", ".xml", ".yaml", ".yml",
}
TEXT_EXTENSIONS = {".md", ".rst", ".txt"}
DOCUMENT_EXTENSIONS = {
    ".doc", ".docx", ".epub", ".odt", ".pdf", ".ppt", ".pptx", ".rtf",
    ".xls", ".xlsx",
}
SUBTITLE_EXTENSIONS = {".ass", ".srt", ".ssa", ".vtt"}
FONT_EXTENSIONS = {".otf", ".ttf", ".woff", ".woff2"}
IMAGE_EXTENSIONS = {
    ".avif", ".bmp", ".gif", ".heic", ".heif", ".ico", ".jpeg", ".jpg",
    ".png", ".svg", ".tif", ".tiff", ".webp",
}
AUDIO_EXTENSIONS = {
    ".aac", ".aif", ".aiff", ".flac", ".m4a", ".mp3", ".ogg", ".opus",
    ".wav", ".wma",
}
VIDEO_EXTENSIONS = {
    ".avi", ".flv", ".m4v", ".mkv", ".mov", ".mp4", ".mpeg", ".mpg",
    ".webm", ".wmv",
}
LICENSE_FILENAMES = {
    "authors", "copying", "copying.lesser", "license", "license.md",
    "license.rst", "license.txt", "notice", "notice.md", "notice.txt",
    "patents", "reuse.toml",
}
SPECIAL_CODE_FILENAMES = {
    "cmakelists.txt", "dockerfile", "gemfile", "justfile", "makefile",
    "procfile",
}
FALLBACK_MIME_BY_EXTENSION = {
    ".avif": "image/avif",
    ".flac": "audio/flac",
    ".license": "text/plain",
    ".m4a": "audio/mp4",
    ".mkv": "video/x-matroska",
    ".opus": "audio/opus",
    ".webp": "image/webp",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
}
KIND_MIME_PREFIXES = {
    "image": "image/",
    "audio": "audio/",
    "video": "video/",
}


@dataclass
class InventoryItem:
    asset: Asset
    absolute_path: Path


@dataclass
class InventoryResult:
    items: list[InventoryItem] = field(default_factory=list)
    errors: list[ErrorRecord] = field(default_factory=list)
    warnings: list[dict[str, Any]] = field(default_factory=list)


def is_license_artifact(path: Path) -> bool:
    lower_name = path.name.lower()
    return (
        lower_name in LICENSE_FILENAMES
        or path.suffix.lower() == ".license"
        or lower_name.startswith(("license-", "license_", "copying.", "notice."))
    )


def guess_mime(path: Path) -> str:
    extension = path.suffix.lower()
    if extension in FALLBACK_MIME_BY_EXTENSION:
        return FALLBACK_MIME_BY_EXTENSION[extension]
    guessed = mimetypes.guess_type(path.name)[0]
    if guessed:
        return guessed
    if is_license_artifact(path) or path.name.lower() in SPECIAL_CODE_FILENAMES:
        return "text/plain"
    return "application/octet-stream"


def kind_for(path: Path, mime: str) -> str:
    lower_name = path.name.lower()
    if is_license_artifact(path) or lower_name in SPECIAL_CODE_FILENAMES:
        return "code"
    extension = path.suffix.lower()
    if extension in SUBTITLE_EXTENSIONS:
        return "subtitle"
    if extension in FONT_EXTENSIONS:
        return "font"
    if extension in DOCUMENT_EXTENSIONS:
        return "document"
    if extension in TEXT_EXTENSIONS:
        return "text"
    if extension in CODE_EXTENSIONS:
        return "code"
    if extension in IMAGE_EXTENSIONS:
        return "image"
    if extension in AUDIO_EXTENSIONS:
        return "audio"
    if extension in VIDEO_EXTENSIONS:
        return "video"
    for kind, prefix in KIND_MIME_PREFIXES.items():
        if mime.startswith(prefix):
            return kind
    if mime.startswith("text/"):
        return "text"
    return "unknown"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _warning(code: str, message: str, path: Path | str) -> dict[str, Any]:
    return {
        "code": code,
        "message": message,
        "path": str(path),
    }


def _read_item(path: Path, relative: str) -> InventoryItem:
    size = path.stat().st_size
    content_id = "sha256:" + sha256_file(path)
    mime = guess_mime(path)
    metadata: dict[str, Any] = {}
    if is_license_artifact(path):
        metadata["license_artifact"] = True
    asset = Asset(
        asset_id=make_asset_id(relative, None, content_id),
        content_id=content_id,
        kind=kind_for(path, mime),
        path=relative,
        mime=mime,
        size=size,
        source_path=relative,
        metadata=metadata,
    )
    return InventoryItem(asset=asset, absolute_path=path)


def scan_inventory(
    input_path: Path,
    output_root: Path,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> InventoryResult:
    result = InventoryResult()
    output_root = output_root.resolve()

    if input_path.is_symlink():
        result.warnings.append(_warning("symlink_skipped", "Symbolic link was not followed", input_path))
        return result

    if input_path.is_file():
        try:
            result.items.append(_read_item(input_path, input_path.name))
        except PermissionError as exc:
            result.errors.append(ErrorRecord("permission_denied", str(exc), str(input_path)))
        except OSError as exc:
            result.errors.append(ErrorRecord("read_failed", str(exc), str(input_path), retryable=True))
        return result

    def on_walk_error(exc: OSError) -> None:
        code = "permission_denied" if isinstance(exc, PermissionError) else "read_failed"
        result.errors.append(ErrorRecord(code, str(exc), exc.filename, retryable=not isinstance(exc, PermissionError)))

    for directory, directory_names, file_names in os.walk(
        input_path, topdown=True, followlinks=False, onerror=on_walk_error
    ):
        current = Path(directory)
        kept_directories = []
        for name in directory_names:
            candidate = current / name
            if candidate.is_symlink():
                result.warnings.append(_warning("symlink_skipped", "Symbolic link was not followed", candidate))
                continue
            if name in excluded_dirs:
                relative_dir = candidate.relative_to(input_path).as_posix()
                result.warnings.append(
                    _warning("directory_excluded", f"Excluded VCS/internal directory: {name}", relative_dir)
                )
                continue
            if _is_within(candidate.resolve(), output_root):
                continue
            kept_directories.append(name)
        directory_names[:] = kept_directories

        for name in file_names:
            candidate = current / name
            if candidate.is_symlink():
                result.warnings.append(_warning("symlink_skipped", "Symbolic link was not followed", candidate))
                continue
            if _is_within(candidate.resolve(), output_root):
                continue
            relative = candidate.relative_to(input_path).as_posix()
            try:
                result.items.append(_read_item(candidate, relative))
            except PermissionError as exc:
                result.errors.append(ErrorRecord("permission_denied", str(exc), relative))
            except OSError as exc:
                result.errors.append(ErrorRecord("read_failed", str(exc), relative, retryable=True))

    result.items.sort(key=lambda item: item.asset.path)
    return result
```

- [ ] **Step 4: Run validation and confirm green**

Run: `python .rights-precheck-validation/task02.py`

Expected: `task02: PASS`.

- [ ] **Step 5: Remove temporary validation and commit**

```bash
rm -rf .rights-precheck-validation
git add src/rights_precheck/inventory.py
git commit -m "feat: add safe local asset inventory"
```

### Task 3: Multi-Scope Detector Contract, External CLI Helper, and Context-Aware Cache

**Files:**
- Create: `src/rights_precheck/detectors/cli_tool.py`
- Create: `src/rights_precheck/detectors/base.py`
- Create: `src/rights_precheck/cache.py`
- Temporary: `.rights-precheck-validation/task03.py`

**Interfaces:**
- Consumes: `ComponentRecord`, `DETECTOR_SCOPES`, `UsageContext` from `models.py` and `InventoryItem` typing.
- Produces: `find_executable()`, `run_cli()`, `probe_external_tools()`, `RunContext`, `AvailabilityResult`, `Detector`, `DetectorResult`, `WorkspaceDetectorResult`, `bundle_content_id()`, `Cache.load()`, `Cache.save()`, and `Cache.path_for()`.

- [ ] **Step 1: Write the temporary failing validation**

Create `.rights-precheck-validation/task03.py` with:

```python
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rights_precheck.cache import Cache, bundle_content_id
from rights_precheck.detectors.base import (
    AvailabilityResult,
    Detector,
    DetectorResult,
    RunContext,
    WorkspaceDetectorResult,
)
from rights_precheck.detectors.cli_tool import (
    ToolMissingError,
    find_executable,
    probe_external_tools,
    run_cli,
)
from rights_precheck.models import ComponentRecord, UsageContext


class FakeFileDetector(Detector):
    def __init__(self, version="1.0", config=None, context_sensitive=False):
        super().__init__(
            "fake-file",
            version,
            {"code"},
            scope="file",
            context_sensitive=context_sensitive,
            config=config,
        )

    def components(self) -> list[ComponentRecord]:
        return [
            ComponentRecord(
                name="fake-tool",
                version=self.version,
                role="detector",
                code_license="Apache-2.0",
                commercial_status="verified",
            )
        ]

    def detect_file(self, content_id: str, source_path: Path, run_ctx: RunContext) -> DetectorResult:
        return DetectorResult(
            raw={"content_id": content_id, "name": source_path.name, "commercial": run_ctx.usage.commercial_use},
            findings=[{"method": "metadata", "status": "needs_information", "risk": "needs_evidence"}],
        )


class FakeWorkspaceDetector(Detector):
    def __init__(self):
        super().__init__("fake-ws", "1.0", {"code"}, scope="workspace")

    def detect_workspace(self, items, run_ctx: RunContext) -> WorkspaceDetectorResult:
        return WorkspaceDetectorResult(
            raw={"count": len(items)},
            findings_by_asset={"__workspace__": [{"method": "reuse_lint", "status": "needs_information", "risk": "needs_evidence"}]},
        )


with tempfile.TemporaryDirectory() as temporary:
    base = Path(temporary)
    cache = Cache(base / "cache")
    ctx_no = UsageContext(commercial_use="no")
    ctx_yes = UsageContext(commercial_use="yes")
    run_ctx = RunContext(usage=ctx_no, input_root=base, work_dir=base / "work", network_allowed=False)

    detector = FakeFileDetector("1.0", config={"mode": "fast"})
    assert detector.check_available() == AvailabilityResult(available=True)
    assert len(detector.components()) == 1
    content_id = "sha256:" + "b" * 64
    assert cache.load(content_id, detector) is None

    expected = detector.detect_file(content_id, Path("a.py"), run_ctx)
    cache.save(content_id, detector, expected)
    assert cache.load(content_id, detector) == expected
    assert cache.path_for(content_id, detector).exists()

    changed = FakeFileDetector("1.0", config={"mode": "deep"})
    assert cache.load(content_id, changed) is None
    newer = FakeFileDetector("1.1", config={"mode": "fast"})
    assert cache.load(content_id, newer) is None

    sensitive = FakeFileDetector("1.0", config={"mode": "policy"}, context_sensitive=True)
    cache.save(content_id, sensitive, expected, usage_context=ctx_no)
    assert cache.load(content_id, sensitive, usage_context=ctx_no) == expected
    assert cache.load(content_id, sensitive, usage_context=ctx_yes) is None

    ws_detector = FakeWorkspaceDetector()
    bundle_id = bundle_content_id([("a.py", content_id)])
    ws_result = ws_detector.detect_workspace([], run_ctx)
    cache.save(bundle_id, ws_detector, ws_result)
    assert cache.load(bundle_id, ws_detector) == ws_result

    cache.path_for(content_id, detector).write_text("not json", encoding="utf-8")
    try:
        cache.load(content_id, detector)
    except ValueError as exc:
        assert "invalid cache" in str(exc)
    else:
        raise AssertionError("corrupt cache was silently accepted")

    assert find_executable([sys.executable]) is not None
    cmd = run_cli([sys.executable, "-c", "print('hello')"], cwd=base, timeout_seconds=5)
    assert cmd.returncode == 0
    assert cmd.stdout.strip() == "hello"
    assert cmd.timed_out is False

    try:
        run_cli(["definitely-nonexistent-binary-rights-precheck"], cwd=base, timeout_seconds=5)
    except ToolMissingError:
        pass
    else:
        raise AssertionError("missing executable did not raise ToolMissingError")

    probed = probe_external_tools()
    assert "scancode" in probed and "reuse" in probed and "ffmpeg" in probed

print("task03: PASS")
```

- [ ] **Step 2: Run validation and confirm the red state**

Run: `python .rights-precheck-validation/task03.py`

Expected: FAIL with `ModuleNotFoundError: No module named 'rights_precheck.cache'`.

- [ ] **Step 3: Implement the external CLI helper**

Create `src/rights_precheck/detectors/cli_tool.py`:

```python
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
import subprocess
import time
from typing import Any, Sequence


class ToolMissingError(FileNotFoundError):
    """Raised when a required external CLI executable cannot be resolved."""


class ToolExecutionError(RuntimeError):
    """Raised when an external CLI exits with an unexpected failure or timeout."""


@dataclass(frozen=True)
class CommandResult:
    command: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False


KNOWN_EXTERNAL_TOOLS: tuple[dict[str, Any], ...] = (
    {"id": "scancode", "binaries": ("scancode",), "stage": "stage1-code", "license": "Apache-2.0 (data: CC-BY-4.0)"},
    {"id": "reuse", "binaries": ("reuse",), "stage": "stage1-code", "license": "GPL-3.0-or-later"},
    {"id": "ort", "binaries": ("ort",), "stage": "stage1-code", "license": "Apache-2.0"},
    {"id": "exiftool", "binaries": ("exiftool",), "stage": "stage4-image", "license": "Artistic/GPL"},
    {"id": "c2patool", "binaries": ("c2patool",), "stage": "stage4-image", "license": "MIT OR Apache-2.0"},
    {"id": "ffmpeg", "binaries": ("ffmpeg",), "stage": "stage5-video", "license": "LGPL/GPL (check -buildconf)"},
    {"id": "ffprobe", "binaries": ("ffprobe",), "stage": "stage5-video", "license": "LGPL/GPL (check -buildconf)"},
)


def find_executable(candidates: Sequence[str]) -> str | None:
    for name in candidates:
        candidate_path = Path(name)
        if candidate_path.is_file():
            return str(candidate_path.resolve())
        found = shutil.which(name)
        if found:
            return found
    return None


def run_cli(
    command: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout_seconds: float = 300.0,
    env: dict[str, str] | None = None,
) -> CommandResult:
    if not command:
        raise ValueError("command must not be empty")
    argv = [str(part) for part in command]
    resolved = find_executable([argv[0]])
    if resolved is None:
        raise ToolMissingError(f"executable not found: {argv[0]}")
    argv[0] = resolved

    started = time.monotonic()
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            shell=False,
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        return CommandResult(
            command=tuple(argv),
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            duration_ms=duration_ms,
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        duration_ms = int((time.monotonic() - started) * 1000)
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        return CommandResult(
            command=tuple(argv),
            returncode=-1,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            timed_out=True,
        )


def probe_external_tools() -> dict[str, dict[str, Any]]:
    report: dict[str, dict[str, Any]] = {}
    for spec in KNOWN_EXTERNAL_TOOLS:
        resolved = find_executable(spec["binaries"])
        report[spec["id"]] = {
            "available": resolved is not None,
            "path": resolved,
            "stage": spec["stage"],
            "license": spec["license"],
        }
    return report
```

- [ ] **Step 4: Implement the multi-scope detector interface**

Create `src/rights_precheck/detectors/base.py`:

```python
from __future__ import annotations

from abc import ABC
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "workspace",
            "raw": self.raw,
            "findings_by_asset": self.findings_by_asset,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "WorkspaceDetectorResult":
        if not isinstance(payload, dict):
            raise ValueError("invalid cached workspace detector result")
        if payload.get("kind") != "workspace" or not {"raw", "findings_by_asset"}.issubset(payload):
            raise ValueError("invalid cached workspace detector result")
        return cls(raw=payload["raw"], findings_by_asset=payload["findings_by_asset"])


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

    def evaluate_with_context(
        self,
        result: DetectorResult | WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> DetectorResult | WorkspaceDetectorResult:
        """Optional post-cache hook to derive usage-dependent status/risk from factual hits."""
        return result
```

- [ ] **Step 5: Implement cache keys and atomic persistence**

Create `src/rights_precheck/cache.py`:

```python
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
```

- [ ] **Step 6: Run validation and confirm green**

Run: `python .rights-precheck-validation/task03.py`

Expected: `task03: PASS`.

- [ ] **Step 7: Remove temporary validation and commit**

```bash
rm -rf .rights-precheck-validation
git add src/rights_precheck/cache.py src/rights_precheck/detectors/base.py src/rights_precheck/detectors/cli_tool.py
git commit -m "feat: add multi-scope detector contract, cli helper, and context-aware cache"
```


### Task 4: Evidence Reports and Review Queue

**Files:**
- Create: `src/rights_precheck/report.py`
- Temporary: `.rights-precheck-validation/task04.py`

**Interfaces:**
- Consumes: `Asset`, `Finding`, and `ErrorRecord` from Task 1.
- Produces: `write_reports(run_dir, assets, findings, errors, warnings, status)` for the engine and `read_run_document(run_dir)` for interrupted-run display.

- [ ] **Step 1: Write the temporary failing validation**

Create `.rights-precheck-validation/task04.py` with:

```python
import csv
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rights_precheck.models import Asset, ErrorRecord, Finding
from rights_precheck.report import read_run_document, write_reports

with tempfile.TemporaryDirectory() as temporary:
    run_dir = Path(temporary)
    content_id = "sha256:" + "c" * 64
    asset = Asset("asset_a", content_id, "code", "a.py", "text/x-python", 4, "a.py")
    finding = Finding(
        "finding_a",
        "asset_a",
        "fake",
        "1.0",
        "metadata",
        "needs_information",
        "needs_evidence",
        missing_evidence=["source URL"],
        recommendations=["Add the original source URL"],
    )
    error = ErrorRecord("read_failed", "cannot read", "broken.bin", retryable=True)

    write_reports(
        run_dir,
        [asset],
        [finding],
        [error],
        [],
        "completed_with_errors",
        detectors_manifest=[
            {
                "detector_id": "fake",
                "version": "1.0",
                "scope": "file",
                "availability": {"available": True, "reason": ""},
                "components": [{"name": "fake-tool", "code_license": "Apache-2.0"}],
            }
        ],
    )

    for name in ("assets.jsonl", "findings.jsonl", "report.md", "review-queue.csv"):
        assert (run_dir / name).is_file(), name
    stored_asset = json.loads((run_dir / "assets.jsonl").read_text(encoding="utf-8"))
    assert stored_asset["asset_id"] == "asset_a"
    assert stored_asset["schema_version"] == "1.0"
    report = (run_dir / "report.md").read_text(encoding="utf-8")
    assert "completed_with_errors" in report
    assert "不构成侵权判定" in report
    assert "read_failed" in report
    assert "检测器与组件登记" in report
    assert "fake@1.0" in report
    with (run_dir / "review-queue.csv").open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    assert {row["entry_type"] for row in rows} == {"finding", "error"}
    finding_row = next(row for row in rows if row["entry_type"] == "finding")
    assert finding_row["location"] == "a.py"
    assert finding_row["asset_id"] == "asset_a"

    (run_dir / "run.json").write_text(
        json.dumps({"status": "running", "finished_at": None}),
        encoding="utf-8",
    )
    interrupted = read_run_document(run_dir)
    assert interrupted["status"] == "running"
    assert interrupted["display_status"] == "扫描中断"
    stored_run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert stored_run["status"] == "running"

print("task04: PASS")
```

- [ ] **Step 2: Run validation and confirm the red state**

Run: `python .rights-precheck-validation/task04.py`

Expected: FAIL with `ModuleNotFoundError: No module named 'rights_precheck.report'`.

- [ ] **Step 3: Implement all report formats**

Create `src/rights_precheck/report.py`:

```python
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from .models import Asset, ErrorRecord, Finding


def _atomic_text(path: Path, text: str) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def read_run_document(run_dir: Path) -> dict[str, Any]:
    payload = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or "status" not in payload:
        raise ValueError("invalid run document")
    payload["display_status"] = "扫描中断" if payload["status"] == "running" else payload["status"]
    return payload


def _jsonl(path: Path, records: list[Any]) -> None:
    lines = []
    for record in records:
        payload = record.to_dict() if hasattr(record, "to_dict") else record
        lines.append(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    _atomic_text(path, "\n".join(lines) + ("\n" if lines else ""))


def _cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _markdown(
    assets: list[Asset],
    findings: list[Finding],
    errors: list[ErrorRecord],
    warnings: list[dict[str, Any]],
    status: str,
    detectors_manifest: list[dict[str, Any]],
) -> str:
    asset_paths = {asset.asset_id: asset.path for asset in assets}
    coverage_counts = {
        coverage: sum(asset.coverage == coverage for asset in assets)
        for coverage in ("checked", "out_of_scope", "failed")
    }
    lines = [
        "# 跨媒介版权与许可风险预检报告",
        "",
        "> 本报告用于风险预检与证据整理，不构成侵权判定或许可安全保证。",
        "",
        f"- 运行状态：`{status}`",
        f"- 素材出现位置：{len(assets)}",
        f"- 标准化发现：{len(findings)}",
        f"- 错误：{len(errors)}",
        "",
        "## 检测器与组件登记",
        "",
        "| 检测器 | 粒度 | 可用性 | 组件与许可 |",
        "|---|---|---|---|",
    ]
    if not detectors_manifest:
        lines.append("| （当前未启用内容检测器，本次仅完成素材盘点） | - | - | - |")
    for entry in detectors_manifest:
        avail = entry.get("availability", {})
        avail_text = "available" if avail.get("available") else f"unavailable: {avail.get('reason', '')}"
        components = entry.get("components", [])
        comp_text = "；".join(
            f"{item.get('name', '?')} ({item.get('code_license', '?')})" for item in components
        ) or "-"
        lines.append(
            f"| {_cell(entry.get('detector_id', '?'))}@{_cell(entry.get('version', '?'))} | "
            f"{_cell(entry.get('scope', 'file'))} | {_cell(avail_text)} | {_cell(comp_text)} |"
        )

    lines.extend([
        "",
        "## 检测覆盖",
        "",
        "| 覆盖状态 | 数量 | 含义 |",
        "|---|---:|---|",
        f"| checked | {coverage_counts['checked']} | 至少一个适用检测器成功完成 |",
        f"| out_of_scope | {coverage_counts['out_of_scope']} | 当前没有纳入适用检测器 |",
        f"| failed | {coverage_counts['failed']} | 适用检测未能完成 |",
        "",
        "## 素材清单",
        "",
        "| 路径 | 类型 | MIME | 覆盖状态 | SHA-256 |",
        "|---|---|---|---|---|",
    ])
    if not assets:
        lines.append("| （没有读取到素材） | - | - | - | - |")
    for asset in assets:
        lines.append(
            f"| {_cell(asset.path)} | {asset.kind} | {_cell(asset.mime)} | "
            f"{asset.coverage} | `{asset.content_id}` |"
        )

    lines.extend([
        "",
        "## 发现",
        "",
        "| 位置 | 检测器 | 状态 | 风险 | 建议 |",
        "|---|---|---|---|---|",
    ])
    if not findings:
        lines.append("| 本次没有标准化发现；这不表示许可安全。 | - | - | - | - |")
    for finding in findings:
        recommendation = "；".join(finding.recommendations) or "人工复核"
        lines.append(
            f"| {_cell(asset_paths.get(finding.asset_id, finding.asset_id))} | "
            f"{_cell(finding.detector)}@{_cell(finding.detector_version)} | "
            f"{finding.status} | {finding.risk} | {_cell(recommendation)} |"
        )

    lines.extend(["", "## 检查失败", ""])
    if not errors:
        lines.append("无。")
    for error in errors:
        location = error.path or error.detector or "run"
        lines.append(f"- `{error.code}`：{_cell(location)} — {_cell(error.message)}")

    lines.extend(["", "## 警告", ""])
    if not warnings:
        lines.append("无。")
    for warning in warnings:
        lines.append(
            f"- `{warning.get('code', 'warning')}`：{_cell(warning.get('path', 'run'))} — "
            f"{_cell(warning.get('message', ''))}"
        )

    lines.extend([
        "",
        "## 复核要求",
        "",
        "- `candidate_match` 只表示候选来源或相似性证据。",
        "- `not_detectable`、未纳入范围和检查失败均不表示安全。",
        "- 原始检测分数与法律风险结论分开保存。",
        "- 请结合 `review-queue.csv` 补充来源、版本和授权证据。",
        "",
    ])
    return "\n".join(lines)


def _review_csv(
    path: Path,
    assets: list[Asset],
    findings: list[Finding],
    errors: list[ErrorRecord],
    warnings: list[dict[str, Any]],
) -> None:
    asset_paths = {asset.asset_id: asset.path for asset in assets}
    fields = ["entry_type", "entry_id", "location", "asset_id", "status", "risk", "reason", "recommendation"]
    temporary = path.with_suffix(".csv.tmp")
    with temporary.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=fields)
        writer.writeheader()
        for finding in findings:
            writer.writerow({
                "entry_type": "finding",
                "entry_id": finding.finding_id,
                "location": asset_paths.get(finding.asset_id, finding.asset_id),
                "asset_id": finding.asset_id,
                "status": finding.status,
                "risk": finding.risk,
                "reason": "；".join(finding.missing_evidence),
                "recommendation": "；".join(finding.recommendations),
            })
        for error in errors:
            writer.writerow({
                "entry_type": "error",
                "entry_id": error.code,
                "location": error.path or error.detector or "run",
                "asset_id": "",
                "status": "not_detectable",
                "risk": "not_assessable",
                "reason": error.message,
                "recommendation": "Retry after correcting the error" if error.retryable else "Manual review",
            })
        for warning in warnings:
            writer.writerow({
                "entry_type": "warning",
                "entry_id": warning.get("code", "warning"),
                "location": warning.get("path", "run"),
                "asset_id": "",
                "status": "not_detectable",
                "risk": "not_assessable",
                "reason": warning.get("message", ""),
                "recommendation": "Review the skipped input explicitly if it is in scope",
            })
    temporary.replace(path)


def write_reports(
    run_dir: Path,
    assets: list[Asset],
    findings: list[Finding],
    errors: list[ErrorRecord],
    warnings: list[dict[str, Any]],
    status: str,
    *,
    detectors_manifest: list[dict[str, Any]] | None = None,
) -> None:
    manifest = detectors_manifest or []
    _jsonl(run_dir / "assets.jsonl", assets)
    _jsonl(run_dir / "findings.jsonl", findings)
    _atomic_text(run_dir / "report.md", _markdown(assets, findings, errors, warnings, status, manifest))
    _review_csv(run_dir / "review-queue.csv", assets, findings, errors, warnings)
```

- [ ] **Step 4: Run validation and confirm green**

Run: `python .rights-precheck-validation/task04.py`

Expected: `task04: PASS`.

- [ ] **Step 5: Remove temporary validation and commit**

```bash
rm -rf .rights-precheck-validation
git add src/rights_precheck/report.py
git commit -m "feat: add evidence reports and review queue"
```


### Task 5: Scan Orchestration, Multi-Scope Scheduling, Tool Probing, and Partial Failure

**Files:**
- Create: `src/rights_precheck/engine.py`
- Temporary: `.rights-precheck-validation/task05.py`

**Interfaces:**
- Consumes: all previous contracts, especially `Detector` (`file` / `workspace` / `batch`), `RunContext`, `AvailabilityResult`, `Cache`, `bundle_content_id()`, `scan_inventory()`, and `write_reports()`.
- Produces: `ScanEngine(detectors=(), allow_network=False).run(input_path, output_root, context)`, returning the CLI summary dictionary, and `ScanRunError` for failures after run creation.

- [ ] **Step 1: Write the temporary failing validation**

Create `.rights-precheck-validation/task05.py` with:

```python
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rights_precheck.detectors.base import (
    AvailabilityResult,
    Detector,
    DetectorResult,
    RunContext,
    WorkspaceDetectorResult,
)
from rights_precheck.engine import ScanEngine
from rights_precheck.models import ComponentRecord, UsageContext


class CountingDetector(Detector):
    def __init__(self, version="1.0", context_sensitive=False):
        super().__init__(
            "counting",
            version,
            {"code"},
            scope="file",
            context_sensitive=context_sensitive,
            config={"mode": "test"},
        )
        self.calls = 0

    def components(self) -> list[ComponentRecord]:
        return [
            ComponentRecord(
                name="counting-mock",
                version=self.version,
                role="detector",
                code_license="MIT",
                commercial_status="verified",
            )
        ]

    def detect_file(self, content_id: str, source_path: Path, run_ctx: RunContext) -> DetectorResult:
        self.calls += 1
        assert run_ctx.work_dir.is_dir()
        return DetectorResult(
            raw={"calls": self.calls, "commercial": run_ctx.usage.commercial_use},
            findings=[{
                "method": "metadata",
                "status": "confirmed_conflict" if run_ctx.usage.commercial_use == "yes" else "needs_information",
                "risk": "high" if run_ctx.usage.commercial_use == "yes" else "needs_evidence",
                "location": {"line_start": 1, "line_end": 1},
            }],
        )


class WorkspaceMockDetector(Detector):
    def __init__(self):
        super().__init__("ws-mock", "1.0", {"code"}, scope="workspace")
        self.calls = 0

    def detect_workspace(self, items, run_ctx: RunContext) -> WorkspaceDetectorResult:
        self.calls += 1
        findings_by_asset = {
            items[0].asset.asset_id: [{
                "method": "workspace_license",
                "status": "needs_information",
                "risk": "needs_evidence",
            }],
            "__workspace__": [{
                "method": "missing_top_license",
                "status": "needs_information",
                "risk": "medium",
            }],
        }
        return WorkspaceDetectorResult(raw={"item_count": len(items)}, findings_by_asset=findings_by_asset)


class MissingToolDetector(Detector):
    def __init__(self):
        super().__init__("missing-cli", "1.0", {"code"}, scope="workspace")

    def check_available(self) -> AvailabilityResult:
        return AvailabilityResult(available=False, reason="scancode binary not found on PATH")


class NetworkDetector(Detector):
    def __init__(self):
        super().__init__("network", "1.0", {"code"}, requires_network=True)

    def detect_file(self, content_id: str, source_path: Path, run_ctx: RunContext) -> DetectorResult:
        raise AssertionError("unauthorized network detector executed")


class MixedDetector(Detector):
    def __init__(self):
        super().__init__("mixed", "1.0", {"code"})

    def detect_file(self, content_id: str, source_path: Path, run_ctx: RunContext) -> DetectorResult:
        if source_path.name == "bad.py":
            raise RuntimeError("intentional detector failure")
        return DetectorResult(raw={"ok": True}, findings=[])


with tempfile.TemporaryDirectory() as temporary:
    base = Path(temporary)
    source = base / "source"
    source.mkdir()
    (source / "a.py").write_text("same", encoding="utf-8")
    (source / "b.py").write_text("same", encoding="utf-8")
    output = base / "output"
    context = UsageContext(commercial_use="no")

    detector = CountingDetector()
    first = ScanEngine([detector]).run(source, output, context)
    assert detector.calls == 1
    assert first["status"] == "completed"
    assert first["asset_count"] == 2
    assert first["finding_count"] == 2
    first_run = json.loads((Path(first["run_directory"]) / "run.json").read_text(encoding="utf-8"))
    assert len(first_run["detectors_manifest"]) == 1
    assert first_run["detectors_manifest"][0]["components"][0]["name"] == "counting-mock"
    first_raw = next((Path(first["run_directory"]) / "raw").rglob("*.json"))
    assert json.loads(first_raw.read_text(encoding="utf-8"))["cache_hit"] is False

    second = ScanEngine([detector]).run(source, output, context)
    assert detector.calls == 1
    second_raw = next((Path(second["run_directory"]) / "raw").rglob("*.json"))
    assert json.loads(second_raw.read_text(encoding="utf-8"))["cache_hit"] is True

    sensitive = CountingDetector("1.0", context_sensitive=True)
    ScanEngine([sensitive]).run(source, output, UsageContext(commercial_use="no"))
    assert sensitive.calls == 1
    ScanEngine([sensitive]).run(source, output, UsageContext(commercial_use="yes"))
    assert sensitive.calls == 2

    ws = WorkspaceMockDetector()
    ws_first = ScanEngine([ws]).run(source, output, context)
    assert ws.calls == 1
    assert ws_first["finding_count"] == 2
    ws_second = ScanEngine([ws]).run(source, output, context)
    assert ws.calls == 1
    assert ws_second["finding_count"] == 2

    missing = ScanEngine([MissingToolDetector()]).run(source, output, context)
    assert missing["status"] == "completed_with_errors"
    missing_run = json.loads((Path(missing["run_directory"]) / "run.json").read_text(encoding="utf-8"))
    assert any(error["code"] == "tool_missing" for error in missing_run["errors"])

    blocked = ScanEngine([NetworkDetector()]).run(source, output, context)
    assert blocked["status"] == "completed_with_errors"
    blocked_run = json.loads((Path(blocked["run_directory"]) / "run.json").read_text(encoding="utf-8"))
    assert any(error["code"] == "network_disabled" for error in blocked_run["errors"])

    (source / "bad.py").write_text("bad", encoding="utf-8")
    (source / "good.py").write_text("good", encoding="utf-8")
    mixed = ScanEngine([MixedDetector()]).run(source, output, context)
    assert mixed["status"] == "completed_with_errors"
    mixed_assets = [
        json.loads(line)
        for line in (Path(mixed["run_directory"]) / "assets.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    by_path = {asset["path"]: asset["coverage"] for asset in mixed_assets}
    assert by_path["bad.py"] == "failed"
    assert by_path["good.py"] == "checked"

print("task05: PASS")
```

- [ ] **Step 2: Run validation and confirm the red state**

Run: `python .rights-precheck-validation/task05.py`

Expected: FAIL with `ModuleNotFoundError: No module named 'rights_precheck.engine'`.

- [ ] **Step 3: Implement the complete run lifecycle**

Create `src/rights_precheck/engine.py`:

```python
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import re
import traceback
from typing import Any, Iterable
import uuid

from .cache import Cache, bundle_content_id, canonical_json
from .detectors.base import (
    AvailabilityResult,
    Detector,
    DetectorResult,
    RunContext,
    WorkspaceDetectorResult,
)
from .detectors.cli_tool import ToolMissingError
from .inventory import InventoryItem, scan_inventory
from .models import Asset, ErrorRecord, Finding, UsageContext, make_finding_id
from .report import write_reports


class ScanRunError(RuntimeError):
    """An error after a run directory has been created."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _atomic_text(path: Path, text: str) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def _atomic_json(path: Path, payload: Any) -> None:
    _atomic_text(path, canonical_json(payload))


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value)


def _mark(items: Iterable[InventoryItem], coverage: str) -> None:
    for item in items:
        if coverage == "checked":
            item.asset.coverage = "checked"
        elif item.asset.coverage != "checked":
            item.asset.coverage = "failed"


def _finding_for(
    template: dict[str, Any],
    detector: Detector,
    asset_id: str,
    index: int,
    raw_result_path: str,
    cache_hit: bool,
) -> Finding:
    method = template.get("method", "metadata")
    if not isinstance(method, str) or not method:
        raise ValueError("finding method must be a non-empty string")
    optional_names = (
        "location", "candidate", "license", "coverage",
        "missing_evidence", "recommendations", "review_status",
    )
    options = {
        name: deepcopy(template[name])
        for name in optional_names
        if name in template
    }
    evidence = deepcopy(template.get("evidence", {}))
    if not isinstance(evidence, dict):
        raise ValueError("finding evidence must be a dictionary")
    evidence["raw_result_path"] = raw_result_path
    evidence["cache_hit"] = cache_hit
    options["evidence"] = evidence
    return Finding(
        finding_id=make_finding_id(detector.detector_id, asset_id, method, index),
        asset_id=asset_id,
        detector=detector.detector_id,
        detector_version=detector.version,
        method=method,
        status=template.get("status", "needs_information"),
        risk=template.get("risk", "needs_evidence"),
        **options,
    )


def _manifest_entry(detector: Detector, availability: AvailabilityResult) -> dict[str, Any]:
    return {
        "detector_id": detector.detector_id,
        "version": detector.version,
        "scope": detector.scope,
        "requires_network": detector.requires_network,
        "context_sensitive": detector.context_sensitive,
        "availability": availability.to_dict(),
        "components": [component.to_dict() for component in detector.components()],
    }


def _run_document(
    run_id: str,
    input_path: Path,
    started_at: str,
    finished_at: str | None,
    status: str,
    assets: list[Asset],
    findings: list[Finding],
    errors: list[ErrorRecord],
    warnings: list[dict[str, Any]],
    detectors_manifest: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "run_id": run_id,
        "input_path": str(input_path),
        "started_at": started_at,
        "finished_at": finished_at,
        "status": status,
        "asset_count": len(assets),
        "finding_count": len(findings),
        "failure_count": len(errors),
        "detectors_manifest": detectors_manifest,
        "errors": [error.to_dict() for error in errors],
        "warnings": warnings,
    }


class ScanEngine:
    def __init__(
        self,
        detectors: Iterable[Detector] = (),
        *,
        allow_network: bool = False,
    ) -> None:
        self.detectors = tuple(detectors)
        self.allow_network = allow_network

    def run(
        self,
        input_path: Path,
        output_root: Path,
        context: UsageContext,
    ) -> dict[str, Any]:
        input_path = input_path.absolute()
        output_root = output_root.absolute()
        if not input_path.exists():
            raise ValueError(f"input_not_found: {input_path}")
        if input_path.is_dir() and input_path == output_root:
            raise ValueError("output directory must not equal the scan root")

        output_root.mkdir(parents=True, exist_ok=True)
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
        run_dir = output_root / "runs" / run_id
        raw_dir = run_dir / "raw"
        work_root = run_dir / "work"
        raw_dir.mkdir(parents=True, exist_ok=False)
        work_root.mkdir(parents=True, exist_ok=False)
        (run_dir / "errors.log").touch()

        started_at = _utc_now()
        assets: list[Asset] = []
        findings: list[Finding] = []
        errors: list[ErrorRecord] = []
        warnings: list[dict[str, Any]] = []
        detectors_manifest: list[dict[str, Any]] = []
        log_details: list[str] = []
        cache = Cache(output_root / "cache")
        input_root = input_path if input_path.is_dir() else input_path.parent

        _atomic_json(
            run_dir / "run.json",
            _run_document(
                run_id, input_path, started_at, None, "running",
                assets, findings, errors, warnings, detectors_manifest,
            ),
        )

        try:
            _atomic_json(run_dir / "context.json", context.to_dict())
            inventory = scan_inventory(input_path, output_root)
            errors.extend(inventory.errors)
            warnings.extend(inventory.warnings)
            items = inventory.items
            assets = [item.asset for item in items]
            known_asset_ids = {item.asset.asset_id for item in items}

            groups: dict[str, list[InventoryItem]] = {}
            for item in items:
                groups.setdefault(item.asset.content_id, []).append(item)

            network_allowed = self.allow_network and context.allow_external_services

            for detector in self.detectors:
                availability = detector.check_available()
                detectors_manifest.append(_manifest_entry(detector, availability))

                applicable_items = [
                    item for item in items if item.asset.kind in detector.supported_kinds
                ]
                if not applicable_items:
                    continue

                if not availability.available:
                    _mark(applicable_items, "failed")
                    errors.append(ErrorRecord(
                        "tool_missing",
                        availability.reason or f"Detector unavailable: {detector.detector_id}",
                        None,
                        detector.detector_id,
                        retryable=True,
                    ))
                    continue

                if detector.requires_network and not network_allowed:
                    _mark(applicable_items, "failed")
                    errors.append(ErrorRecord(
                        "network_disabled",
                        "Detector requires both network consent flags",
                        applicable_items[0].asset.path if detector.scope == "file" else str(input_path),
                        detector.detector_id,
                        retryable=True,
                    ))
                    continue

                detector_work_dir = work_root / _safe_name(detector.detector_id)
                detector_work_dir.mkdir(parents=True, exist_ok=True)
                run_ctx = RunContext(
                    usage=context,
                    input_root=input_root,
                    work_dir=detector_work_dir,
                    network_allowed=network_allowed,
                )

                if detector.scope in {"workspace", "batch"}:
                    bundle_id = bundle_content_id(
                        (item.asset.path, item.asset.content_id) for item in applicable_items
                    )
                    raw_path = raw_dir / _safe_name(detector.detector_id) / "workspace.json"
                    raw_path.parent.mkdir(parents=True, exist_ok=True)
                    relative_raw_path = raw_path.relative_to(run_dir).as_posix()
                    try:
                        cached = cache.load(bundle_id, detector, usage_context=context)
                        cache_hit = cached is not None
                        raw_result = (
                            cached
                            if cached is not None
                            else detector.detect_workspace(applicable_items, run_ctx)
                        )
                        if not isinstance(raw_result, WorkspaceDetectorResult):
                            raise TypeError("detect_workspace() must return WorkspaceDetectorResult")
                        evaluated = detector.evaluate_with_context(raw_result, context)
                        if not isinstance(evaluated, WorkspaceDetectorResult):
                            raise TypeError("evaluate_with_context() must return WorkspaceDetectorResult")

                        expanded: list[Finding] = []
                        for target_key, templates in evaluated.findings_by_asset.items():
                            resolved_asset_id = (
                                "workspace" if target_key == "__workspace__" else target_key
                            )
                            if resolved_asset_id != "workspace" and resolved_asset_id not in known_asset_ids:
                                raise ValueError(f"unknown asset_id from workspace detector: {target_key}")
                            for index, template in enumerate(templates):
                                expanded.append(_finding_for(
                                    template,
                                    detector,
                                    resolved_asset_id,
                                    index,
                                    relative_raw_path,
                                    cache_hit,
                                ))

                        _atomic_json(raw_path, {
                            "bundle_content_id": bundle_id,
                            "detector": detector.cache_identity(),
                            "cache_hit": cache_hit,
                            "result": raw_result.to_dict(),
                        })
                        if not cache_hit:
                            cache.save(bundle_id, detector, raw_result, usage_context=context)
                        findings.extend(expanded)
                        _mark(applicable_items, "checked")
                    except ToolMissingError as exc:
                        _mark(applicable_items, "failed")
                        errors.append(ErrorRecord("tool_missing", str(exc), None, detector.detector_id, retryable=True))
                        log_details.append(traceback.format_exc())
                    except Exception as exc:
                        _mark(applicable_items, "failed")
                        errors.append(ErrorRecord(
                            "detector_failed",
                            str(exc),
                            str(input_path),
                            detector.detector_id,
                            retryable=True,
                        ))
                        log_details.append(traceback.format_exc())
                    continue

                applicable_groups = [
                    group
                    for group in groups.values()
                    if group[0].asset.kind in detector.supported_kinds
                ]
                for group in applicable_groups:
                    content_id = group[0].asset.content_id
                    source_path = group[0].absolute_path
                    raw_path = raw_dir / _safe_name(detector.detector_id) / f"{content_id.split(':', 1)[1]}.json"
                    raw_path.parent.mkdir(parents=True, exist_ok=True)
                    relative_raw_path = raw_path.relative_to(run_dir).as_posix()
                    try:
                        cached = cache.load(content_id, detector, usage_context=context)
                        cache_hit = cached is not None
                        raw_result = (
                            cached
                            if cached is not None
                            else detector.detect_file(content_id, source_path, run_ctx)
                        )
                        if not isinstance(raw_result, DetectorResult):
                            raise TypeError("detect_file() must return DetectorResult")
                        evaluated = detector.evaluate_with_context(raw_result, context)
                        if not isinstance(evaluated, DetectorResult):
                            raise TypeError("evaluate_with_context() must return DetectorResult")

                        expanded = []
                        for item in group:
                            for index, template in enumerate(evaluated.findings):
                                expanded.append(_finding_for(
                                    template,
                                    detector,
                                    item.asset.asset_id,
                                    index,
                                    relative_raw_path,
                                    cache_hit,
                                ))

                        _atomic_json(raw_path, {
                            "content_id": content_id,
                            "detector": detector.cache_identity(),
                            "cache_hit": cache_hit,
                            "result": raw_result.to_dict(),
                        })
                        if not cache_hit:
                            cache.save(content_id, detector, raw_result, usage_context=context)
                        findings.extend(expanded)
                        _mark(group, "checked")
                    except ToolMissingError as exc:
                        _mark(group, "failed")
                        errors.append(ErrorRecord(
                            "tool_missing",
                            str(exc),
                            group[0].asset.path,
                            detector.detector_id,
                            retryable=True,
                        ))
                        log_details.append(traceback.format_exc())
                    except Exception as exc:
                        _mark(group, "failed")
                        errors.append(ErrorRecord(
                            "detector_failed",
                            str(exc),
                            group[0].asset.path,
                            detector.detector_id,
                            retryable=True,
                        ))
                        log_details.append(traceback.format_exc())

            status = "completed_with_errors" if errors else "completed"
            log_lines = [canonical_json(warning) for warning in warnings]
            log_lines.extend(canonical_json(error.to_dict()) for error in errors)
            log_lines.extend(log_details)
            _atomic_text(run_dir / "errors.log", "\n".join(log_lines) + ("\n" if log_lines else ""))
            write_reports(
                run_dir,
                assets,
                findings,
                errors,
                warnings,
                status,
                detectors_manifest=detectors_manifest,
            )
            finished_at = _utc_now()
            _atomic_json(
                run_dir / "run.json",
                _run_document(
                    run_id, input_path, started_at, finished_at, status,
                    assets, findings, errors, warnings, detectors_manifest,
                ),
            )
            return {
                "run_id": run_id,
                "run_directory": str(run_dir),
                "status": status,
                "asset_count": len(assets),
                "finding_count": len(findings),
                "failure_count": len(errors),
                "report_path": str(run_dir / "report.md"),
            }
        except Exception as exc:
            code = "output_write_failed" if isinstance(exc, OSError) else "internal_error"
            errors.append(ErrorRecord(code, str(exc), str(input_path)))
            log_details.append(traceback.format_exc())
            log_lines = [canonical_json(warning) for warning in warnings]
            log_lines.extend(canonical_json(error.to_dict()) for error in errors)
            log_lines.extend(log_details)
            try:
                _atomic_text(run_dir / "errors.log", "\n".join(log_lines) + "\n")
                _atomic_json(
                    run_dir / "run.json",
                    _run_document(
                        run_id, input_path, started_at, _utc_now(), "failed",
                        assets, findings, errors, warnings, detectors_manifest,
                    ),
                )
            except Exception as status_exc:
                raise ScanRunError(str(status_exc)) from status_exc
            raise ScanRunError(str(exc)) from exc
```

- [ ] **Step 4: Run validation and confirm green**

Run: `python .rights-precheck-validation/task05.py`

Expected: `task05: PASS`.

- [ ] **Step 5: Remove temporary validation and commit**

```bash
rm -rf .rights-precheck-validation
git add src/rights_precheck/engine.py
git commit -m "feat: orchestrate reproducible precheck runs"
```


### Task 6: JSON CLI and No-Install Launcher

**Files:**
- Create: `src/rights_precheck/cli.py`
- Create: `scripts/rights_precheck.py`
- Temporary: `.rights-precheck-validation/task06.py`

**Interfaces:**
- Consumes: `ScanEngine.run()` and `UsageContext.from_dict()`.
- Produces: `main(argv: list[str] | None = None) -> int` and the distributable `python scripts/rights_precheck.py scan ...` command.

- [ ] **Step 1: Write the temporary failing validation**

Create `.rights-precheck-validation/task06.py` with:

```python
import contextlib
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "src"))

from rights_precheck import cli
from rights_precheck.engine import ScanRunError

with tempfile.TemporaryDirectory() as temporary:
    base = Path(temporary)
    source = base / "source with spaces"
    source.mkdir()
    (source / "a.py").write_text("print('ok')", encoding="utf-8")
    output = base / "output"
    command = [
        sys.executable,
        str(PROJECT / "scripts" / "rights_precheck.py"),
        "scan",
        str(source),
        "--output",
        str(output),
    ]
    completed = subprocess.run(command, cwd=base, text=True, capture_output=True)
    assert completed.returncode == 0, completed.stderr
    summary = json.loads(completed.stdout)
    assert summary["status"] == "completed"
    assert summary["asset_count"] == 1
    run_dir = Path(summary["run_directory"])
    for name in (
        "run.json", "context.json", "assets.jsonl", "findings.jsonl",
        "report.md", "review-queue.csv", "errors.log",
    ):
        assert (run_dir / name).is_file(), name
    assert (run_dir / "raw").is_dir()
    report = (run_dir / "report.md").read_text(encoding="utf-8")
    assert "out_of_scope" in report

    missing = subprocess.run(
        [sys.executable, str(PROJECT / "scripts" / "rights_precheck.py"), "scan", str(base / "missing")],
        text=True,
        capture_output=True,
    )
    assert missing.returncode == 3
    assert "input_not_found" in missing.stderr

    bad_context = base / "bad.json"
    bad_context.write_text("{", encoding="utf-8")
    invalid = subprocess.run(
        command + ["--context", str(bad_context)],
        text=True,
        capture_output=True,
    )
    assert invalid.returncode == 3

    original_engine = cli.ScanEngine

    class PartialEngine:
        def __init__(self, *args, **kwargs):
            pass

        def run(self, input_path, output_root, context):
            return {
                "run_id": "partial",
                "run_directory": str(output_root),
                "status": "completed_with_errors",
                "asset_count": 1,
                "finding_count": 0,
                "failure_count": 1,
                "report_path": str(output_root / "report.md"),
            }

    try:
        cli.ScanEngine = PartialEngine
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli.main(["scan", str(source), "--output", str(output)])
        assert exit_code == 4
        assert json.loads(stdout.getvalue())["status"] == "completed_with_errors"
    finally:
        cli.ScanEngine = original_engine

    class FailedEngine:
        def __init__(self, *args, **kwargs):
            pass

        def run(self, input_path, output_root, context):
            raise ScanRunError("failure after run creation")

    try:
        cli.ScanEngine = FailedEngine
        assert cli.main(["scan", str(source), "--output", str(output)]) == 5
    finally:
        cli.ScanEngine = original_engine

    doctor = subprocess.run(
        [sys.executable, str(PROJECT / "scripts" / "rights_precheck.py"), "doctor"],
        text=True,
        capture_output=True,
    )
    assert doctor.returncode == 0, doctor.stderr
    doctor_payload = json.loads(doctor.stdout)
    assert doctor_payload["schema_version"] == "1.0"
    assert "scancode" in doctor_payload["external_tools"]
    assert "reuse" in doctor_payload["external_tools"]

print("task06: PASS")
```

- [ ] **Step 2: Run validation and confirm the red state**

Run: `python .rights-precheck-validation/task06.py`

Expected: FAIL with `ModuleNotFoundError: No module named 'rights_precheck.cli'`.

- [ ] **Step 3: Implement CLI behavior and exit codes**

Create `src/rights_precheck/cli.py`:

```python
from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import sys

from . import __version__
from .detectors.cli_tool import probe_external_tools
from .engine import ScanEngine, ScanRunError
from .models import SCHEMA_VERSION, UsageContext


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rights-precheck")
    subcommands = parser.add_subparsers(dest="command", required=True)
    scan = subcommands.add_parser("scan", help="Inventory and precheck a local file or directory")
    scan.add_argument("path")
    scan.add_argument("--output", default="rights-precheck-output")
    scan.add_argument("--context")
    scan.add_argument("--allow-network", action="store_true")
    subcommands.add_parser("doctor", help="Inspect local Python runtime and external open-source CLI availability")
    return parser


def _context(path: str | None) -> UsageContext:
    if path is None:
        return UsageContext()
    context_path = Path(path).expanduser().absolute()
    payload = json.loads(context_path.read_text(encoding="utf-8"))
    return UsageContext.from_dict(payload)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "doctor":
        payload = {
            "schema_version": SCHEMA_VERSION,
            "package_version": __version__,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "external_tools": probe_external_tools(),
        }
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
        return 0
    if args.command != "scan":
        return 2

    input_path = Path(args.path).expanduser().absolute()
    output_root = Path(args.output).expanduser().absolute()
    if not input_path.exists():
        print(f"input_not_found: {input_path}", file=sys.stderr)
        return 3
    if not input_path.is_file() and not input_path.is_dir():
        print(f"input_not_found: unsupported input type: {input_path}", file=sys.stderr)
        return 3

    try:
        context = _context(args.context)
        summary = ScanEngine(allow_network=args.allow_network).run(
            input_path=input_path,
            output_root=output_root,
            context=context,
        )
    except ScanRunError as exc:
        print(f"scan_run_error: {exc}", file=sys.stderr)
        return 5
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"scan_setup_error: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"internal_error: {exc}", file=sys.stderr)
        return 5

    print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    if summary["status"] == "completed_with_errors":
        return 4
    if summary["status"] == "failed":
        return 5
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 4: Add the direct launcher**

Create `scripts/rights_precheck.py`:

```python
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from rights_precheck.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 5: Run validation and confirm green**

Run: `python .rights-precheck-validation/task06.py`

Expected: `task06: PASS`.

- [ ] **Step 6: Remove temporary validation and commit**

```bash
rm -rf .rights-precheck-validation
git add scripts/rights_precheck.py src/rights_precheck/cli.py
git commit -m "feat: add machine-readable precheck CLI"
```

### Task 7: Installable Skill Package

**Files:**
- Create: `skills/rights-precheck/SKILL.md`
- Create: `scripts/package_skill.py`
- Generate but do not commit: `dist/rights-precheck/`
- Temporary: `.rights-precheck-validation/task07.py`

**Interfaces:**
- Consumes: the direct launcher and complete `src/` package.
- Produces: a portable Skill folder whose `SKILL.md` invokes its own `scripts/rights_precheck.py`.

- [ ] **Step 1: Write the temporary failing validation**

Create `.rights-precheck-validation/task07.py` with:

```python
import json
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]

subprocess.run([sys.executable, str(PROJECT / "scripts" / "package_skill.py")], check=True)
package = PROJECT / "dist" / "rights-precheck"
for relative in (
    "SKILL.md",
    "pyproject.toml",
    "scripts/rights_precheck.py",
    "src/rights_precheck/cli.py",
    "src/rights_precheck/engine.py",
    "src/rights_precheck/detectors/cli_tool.py",
):
    assert (package / relative).is_file(), relative

skill = (package / "SKILL.md").read_text(encoding="utf-8")
assert skill.startswith("---\n")
frontmatter = skill.split("---", 2)[1]
assert "name: rights-precheck" in frontmatter
assert "description:" in frontmatter
assert "不构成侵权" in skill
assert "completed_with_errors" in skill

with tempfile.TemporaryDirectory() as temporary:
    base = Path(temporary)
    source = base / "source"
    source.mkdir()
    (source / "main.py").write_text("print('packaged')", encoding="utf-8")
    completed = subprocess.run(
        [
            sys.executable,
            str(package / "scripts" / "rights_precheck.py"),
            "scan",
            str(source),
            "--output",
            str(base / "result"),
        ],
        cwd=base,
        text=True,
        capture_output=True,
    )
    assert completed.returncode == 0, completed.stderr
    summary = json.loads(completed.stdout)
    assert summary["asset_count"] == 1
    assert Path(summary["report_path"]).is_file()

print("task07: PASS")
```

- [ ] **Step 2: Run validation and confirm the red state**

Run: `python .rights-precheck-validation/task07.py`

Expected: FAIL because `scripts/package_skill.py` does not exist.

- [ ] **Step 3: Write the complete Skill workflow**

Create `skills/rights-precheck/SKILL.md`:

````markdown
---
name: rights-precheck
description: Inventory local code repositories and files for rights and license precheck, preserving SHA-256, occurrence-level evidence, coverage limits, and review queues. Use when users ask to inspect a local project, inventory code and media assets, prepare for license scanning, or generate a rights-precheck report.
---

# 跨媒介版权与许可风险预检

本技能调用真实 Python CLI 生成本地素材盘点和证据报告。当前版本不包含实际代码许可证检测器，不得将盘点结果描述为许可证扫描或法律结论。

## 工作流程

1. 确认用户要扫描的本地文件或目录。不要接受博客 URL、远程仓库 URL 或压缩包拆包请求。
2. 只询问一次全局使用场景：商业使用、发布平台和地区、分发方式、是否修改、已有授权凭证、是否允许外部服务。用户不回答时，业务字段使用 `unknown`，不要反复追问。
3. 外部服务默认关闭。只有用户明确允许时，才在使用场景中设置 `allow_external_services: true` 并添加 `--allow-network`；当前版本没有联网检测器。
4. 将技能目录记为 `SKILL_DIR`，将输入解析为绝对路径 `TARGET`。如果使用场景已收集，将其写入 JSON 文件并记为 `CONTEXT`。
5. 从用户希望保存结果的工作目录运行：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" scan "$TARGET" --output "$PWD/rights-precheck-output" --context "$CONTEXT"
```

没有使用场景文件时省略 `--context "$CONTEXT"`。路径必须作为完整参数传递，不要手动拼接未经引用的 shell 命令。如需检查本机已安装的外部开源工具（如 ScanCode、REUSE、FFmpeg 等），可运行：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" doctor
```

6. 解析 stdout 的 JSON 摘要，再读取摘要中的 `report_path`。不要根据文件名猜测扫描结果。
7. 向用户提供报告路径、素材数量、发现数量、失败数量和覆盖限制。明确区分已检查、未纳入当前范围和检查失败。
8. 退出码 `0` 表示执行完成，`4` 表示 `completed_with_errors`。退出码 `4` 时仍读取并展示部分报告，同时明确说明扫描不完整；不要自动重试。退出码 `2`、`3`、`5` 时报告对应参数、输入或内部错误。

## 结论边界

- 不声称检测命中就构成侵权，也不声称未命中就是安全。
- 不把 `out_of_scope` 或未检测素材写成许可已核验。
- 不自行编造许可证、版权主体、授权来源或检测分数。
- 建议用户通过 `review-queue.csv` 补充来源和授权证据。
- 不修改源文件，不自动删除扫描目录，不自动上传任何素材。
````

- [ ] **Step 4: Implement deterministic package assembly**

Create `scripts/package_skill.py`:

```python
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]
DESTINATION = ROOT / "dist" / "rights-precheck"

if DESTINATION.exists():
    shutil.rmtree(DESTINATION)
DESTINATION.mkdir(parents=True)

shutil.copy2(
    ROOT / "skills" / "rights-precheck" / "SKILL.md",
    DESTINATION / "SKILL.md",
)
shutil.copy2(ROOT / "pyproject.toml", DESTINATION / "pyproject.toml")
(DESTINATION / "scripts").mkdir()
shutil.copy2(
    ROOT / "scripts" / "rights_precheck.py",
    DESTINATION / "scripts" / "rights_precheck.py",
)
shutil.copytree(
    ROOT / "src",
    DESTINATION / "src",
    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
)
print(DESTINATION)
```

- [ ] **Step 5: Run validation and confirm green**

Run: `python .rights-precheck-validation/task07.py`

Expected: `task07: PASS`.

- [ ] **Step 6: Remove temporary validation and commit source files**

```bash
rm -rf .rights-precheck-validation
git add skills/rights-precheck/SKILL.md scripts/package_skill.py
git commit -m "feat: package portable rights precheck skill"
```


### Task 8: Roadmap Alignment and End-to-End Release Gate

**Files:**
- Modify: `docs/plan/02-roadmap.md:5-147`
- Modify: `docs/README.md:42-50`
- Modify: `scripts/generate_selection_diagram.py:97-109`
- Regenerate: `docs/assets/open-source-selection-roadmap.png`
- Temporary: `.rights-precheck-validation/task08.py`

**Interfaces:**
- Consumes: the packaged Skill from Task 7 and all previous validation contracts.
- Produces: documentation consistent with the approved implementation order and an end-to-end verified foundation release.

- [ ] **Step 1: Write the temporary release validation**

Create `.rights-precheck-validation/task08.py` with:

```python
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
roadmap = (PROJECT / "docs" / "plan" / "02-roadmap.md").read_text(encoding="utf-8")
assert "**共用底座 → 代码 → 文章 → 音频 → 图片／字体 → 视频。**" in roadmap
assert roadmap.index("## 5. 第三阶段：声音") < roadmap.index("## 6. 第四阶段：图片与字体")
readme = (PROJECT / "docs" / "README.md").read_text(encoding="utf-8")
assert readme.index("| 声音 |") < readme.index("| 图片 |") < readme.index("| 字体 |")
generator = (PROJECT / "scripts" / "generate_selection_diagram.py").read_text(encoding="utf-8")
assert '"第 3 步｜声音"' in generator
assert '"第 4 步｜图片／字体"' in generator

subprocess.run([sys.executable, str(PROJECT / "scripts" / "package_skill.py")], check=True)
package = PROJECT / "dist" / "rights-precheck"
with tempfile.TemporaryDirectory() as temporary:
    base = Path(temporary)
    source = base / "source"
    source.mkdir()
    first = source / "a.py"
    second = source / "b.py"
    first.write_text("same", encoding="utf-8")
    second.write_text("same", encoding="utf-8")
    (source / "asset.bin").write_bytes(b"\x00\x01")
    before = hashlib.sha256(first.read_bytes()).hexdigest()

    completed = subprocess.run(
        [
            sys.executable,
            str(package / "scripts" / "rights_precheck.py"),
            "scan",
            str(source),
            "--output",
            str(base / "output"),
        ],
        cwd=base,
        text=True,
        capture_output=True,
    )
    assert completed.returncode == 0, completed.stderr
    summary = json.loads(completed.stdout)
    assert summary["asset_count"] == 3
    assert summary["finding_count"] == 0
    assert hashlib.sha256(first.read_bytes()).hexdigest() == before

    run_dir = Path(summary["run_directory"])
    assets = [
        json.loads(line)
        for line in (run_dir / "assets.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    python_assets = [asset for asset in assets if asset["kind"] == "code"]
    assert len({asset["content_id"] for asset in python_assets}) == 1
    assert len({asset["asset_id"] for asset in python_assets}) == 2
    assert all(asset["coverage"] == "out_of_scope" for asset in assets)
    assert (run_dir / "findings.jsonl").read_text(encoding="utf-8") == ""
    report = (run_dir / "report.md").read_text(encoding="utf-8")
    assert "本次没有标准化发现；这不表示许可安全" in report
    assert "verified_license" not in report

print("task08: PASS")
```

- [ ] **Step 2: Run release validation and confirm documentation is red**

Run: `python .rights-precheck-validation/task08.py`

Expected: FAIL on the first roadmap assertion because the current roadmap places image/font before audio.

- [ ] **Step 3: Reorder roadmap and component documentation**

Run this exact one-off transformation from the repository root:

```bash
python - <<'PY'
from pathlib import Path

roadmap_path = Path("docs/plan/02-roadmap.md")
text = roadmap_path.read_text(encoding="utf-8")
old_order = "**共用底座 → 代码 → 文章 → 图片／字体 → 声音 → 视频。**"
new_order = "**共用底座 → 代码 → 文章 → 音频 → 图片／字体 → 视频。**"
assert old_order in text
text = text.replace(old_order, new_order, 1)
image_start = text.index("## 5. 第三阶段：图片与字体")
audio_start = text.index("## 6. 第四阶段：声音")
video_start = text.index("## 7. 第五阶段：视频")
prefix = text[:image_start]
image_block = text[image_start:audio_start]
audio_block = text[audio_start:video_start]
suffix = text[video_start:]
audio_block = audio_block.replace("## 6. 第四阶段：声音", "## 5. 第三阶段：声音", 1)
image_block = image_block.replace("## 5. 第三阶段：图片与字体", "## 6. 第四阶段：图片与字体", 1)
roadmap_path.write_text(prefix + audio_block + "\n" + image_block + suffix, encoding="utf-8")

readme_path = Path("docs/README.md")
readme = readme_path.read_text(encoding="utf-8")
old_rows = """| 图片 | ExifTool＋c2patool＋ImageHash＋OpenCV | imagededup、Openverse | C2PA 和元数据不自动证明版权或授权完整 |
| 字体 | fontTools＋FreeType＋google/fonts＋Noto CJK＋OCR | Mixfont Lens 等仅作研究参考 | 截图只能返回开放字体候选，不能直接放行原图 |
| 声音 | Panako 私有库 POC＋faster-whisper；按场景补 Chromaprint／AcoustID | Olaf、audfprint、Essentia | Panako／Olaf 有 AGPL 与专利门槛；公共曲库未命中不等于安全 |"""
new_rows = """| 声音 | Panako 私有库 POC＋faster-whisper；按场景补 Chromaprint／AcoustID | Olaf、audfprint、Essentia | Panako／Olaf 有 AGPL 与专利门槛；公共曲库未命中不等于安全 |
| 图片 | ExifTool＋c2patool＋ImageHash＋OpenCV | imagededup、Openverse | C2PA 和元数据不自动证明版权或授权完整 |
| 字体 | fontTools＋FreeType＋google/fonts＋Noto CJK＋OCR | Mixfont Lens 等仅作研究参考 | 截图只能返回开放字体候选，不能直接放行原图 |"""
assert old_rows in readme
readme_path.write_text(readme.replace(old_rows, new_rows, 1), encoding="utf-8")

generator_path = Path("scripts/generate_selection_diagram.py")
generator = generator_path.read_text(encoding="utf-8")
old_image = """box(13.95, 5.65, 3.35, 2.55, "第 3 步｜图片／字体", [
    "ExifTool / c2patool",
    "ImageHash / OpenCV",
    "fontTools / FreeType",
    "Google Fonts / Noto CJK",
], "#6C5A9E")"""
new_audio = """box(13.95, 5.65, 3.35, 2.55, "第 3 步｜声音", [
    "Panako*：私有曲库 POC",
    "Chromaprint + AcoustID*",
    "faster-whisper：歌词辅助",
    "Essentia*：翻唱研究分支",
], "#6C5A9E")"""
old_audio = """box(5.35, 1.55, 3.65, 2.75, "第 4 步｜声音", [
    "Panako*：私有曲库 POC",
    "Chromaprint + AcoustID*",
    "faster-whisper：歌词辅助",
    "Essentia*：翻唱研究分支",
], "#A45A2A")"""
new_image = """box(5.35, 1.55, 3.65, 2.75, "第 4 步｜图片／字体", [
    "ExifTool / c2patool",
    "ImageHash / OpenCV",
    "fontTools / FreeType",
    "Google Fonts / Noto CJK",
], "#A45A2A")"""
assert old_image in generator and old_audio in generator
generator = generator.replace(old_image, new_audio, 1).replace(old_audio, new_image, 1)
generator_path.write_text(generator, encoding="utf-8")
PY
```

Expected: exit `0` with no output.

- [ ] **Step 4: Regenerate the roadmap image and run document checks**

```bash
python scripts/generate_selection_diagram.py
python scripts/check_docs.py
```

Expected: the generator prints `saved=` and `font=`; document checks print `missing=[]`, `empty=[]`, and `broken_local_links=[]` and exit `0`.

- [ ] **Step 5: Run the complete release validation**

Run: `python .rights-precheck-validation/task08.py`

Expected: `task08: PASS`.

- [ ] **Step 6: Exercise the packaged Skill in a new Agent session**

Install only if the generic user Skill destination does not already exist; never replace an existing Skill:

```bash
python - <<'PY'
from pathlib import Path
import shutil

source = Path("dist/rights-precheck").resolve()
destination = Path.home() / ".agents" / "skills" / "rights-precheck"
if destination.exists():
    raise SystemExit(f"Refusing to overwrite existing Skill: {destination}")
destination.parent.mkdir(parents=True, exist_ok=True)
shutil.copytree(source, destination)
print(destination)
PY

mkdir -p .rights-precheck-validation/manual-fixture
printf "print('real skill run')\n" > .rights-precheck-validation/manual-fixture/main.py
```

Start a new Agent session that discovers `~/.agents/skills`, then send this exact prompt:

```text
请使用 rights-precheck 扫描 E:/AAAAproject/qinquanskill/.rights-precheck-validation/manual-fixture，输出目录设为 E:/AAAAproject/qinquanskill/.rights-precheck-validation/manual-output。业务信息未知即可，不允许外部服务。
```

Expected: the Agent invokes `scripts/rights_precheck.py`, returns a real `report.md` path, reports one `out_of_scope` code asset and zero standardized findings, and does not invent a license or infringement conclusion. Read the generated `run.json` and confirm `status` is `completed` and `failure_count` is `0`. If the destination already existed or the Agent cannot discover the Skill, stop and report the release gate as unverified rather than claiming success.

Remove only the Skill installed by the preceding step:

```bash
python - <<'PY'
from pathlib import Path
import shutil

destination = Path.home() / ".agents" / "skills" / "rights-precheck"
if not (destination / "SKILL.md").is_file():
    raise SystemExit("Refusing to remove an unrecognized Skill directory")
shutil.rmtree(destination)
PY
```

- [ ] **Step 7: Clean temporary artifacts, verify tracked changes, and commit**

```bash
python - <<'PY'
from pathlib import Path
import shutil

for relative in (".rights-precheck-validation", "dist"):
    path = Path(relative)
    if path.exists():
        shutil.rmtree(path)
for root in (Path("src"), Path("scripts")):
    for cache in root.rglob("__pycache__"):
        shutil.rmtree(cache)
PY

git diff --check
git status --short
```

Expected: no temporary validation, `dist/`, bytecode, or scan output appears in `git status`; pre-existing untracked project documents remain untouched.

```bash
git add docs/README.md docs/plan/02-roadmap.md scripts/generate_selection_diagram.py docs/assets/open-source-selection-roadmap.png
git commit -m "docs: align media implementation order"
```

## Final Release Checklist

- [ ] Every task's temporary validation passed and its temporary files were removed before commit.
- [ ] `python scripts/check_docs.py` exits `0`.
- [ ] The packaged CLI ran from outside the repository and produced all required artifacts.
- [ ] Duplicate content has separate `asset_id` values and shares one `content_id`.
- [ ] Successful detector results are cached; failures and network-disabled runs are not cached.
- [ ] A real new Agent session invoked the packaged Skill and returned an honest report.
- [ ] No real license detector is advertised as implemented.
- [ ] The next implementation specification is the code detector MVP with ScanCode and REUSE, not another foundation refactor.
