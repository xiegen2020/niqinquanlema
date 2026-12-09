"""Read Photoshop project metadata and pass the saved composite to image checks."""

from __future__ import annotations

from importlib.metadata import version
from itertools import islice
import os
from pathlib import Path
import struct
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING, Any

from .. import __version__
from ..commercial_fonts import commercial_catalog_fingerprint, lookup_commercial_font
from ..inventory import sha256_file
from ..models import ComponentRecord, make_asset_id
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .graphics_text import font_family
from .office_pdf_extract import classify_document_fonts

if TYPE_CHECKING:
    from ..inventory import InventoryItem


_HEADER = struct.Struct(">4sH6sHIIHH")
_FILE_LIMIT = 256 * 1024**2
_PREVIEW_PIXEL_LIMIT = 24_000_000
_LAYER_LIMIT = 2000


def _read_header(path: Path) -> dict[str, Any]:
    with path.open("rb") as stream:
        raw = stream.read(_HEADER.size)
        if len(raw) != _HEADER.size:
            raise ValueError("Photoshop 文件头或数据不完整")
    signature, file_version, reserved, channels, height, width, depth, mode = _HEADER.unpack(raw)
    if signature != b"8BPS" or file_version not in (1, 2) or any(reserved):
        raise ValueError("未识别到有效的 PSD/PSB 文件头")
    if path.stat().st_size < _HEADER.size + (14 if file_version == 1 else 18):
        raise ValueError("Photoshop 文件缺少必要的数据段")
    max_side = 30_000 if file_version == 1 else 300_000
    if not (1 <= width <= max_side and 1 <= height <= max_side and 1 <= channels <= 56 and depth in (1, 8, 16, 32)):
        raise ValueError("Photoshop 文件头记录的尺寸、通道数或位深无效")
    return {
        "format": "PSD" if file_version == 1 else "PSB",
        "width": width,
        "height": height,
        "channels": channels,
        "bit_depth": depth,
        "color_mode": mode,
    }


def _layer_inventory(document: Any, facts: dict[str, Any], issues: list[str]) -> None:
    for index, layer in enumerate(islice(document.descendants(), _LAYER_LIMIT + 1), 1):
        if index > _LAYER_LIMIT:
            issues.append(f"工程超过 {_LAYER_LIMIT} 个图层，只检查了前 {_LAYER_LIMIT} 个")
            break
        facts["layer_count"] = index
        try:
            kind = layer.kind
            if kind not in {"type", "smartobject"}:
                continue
            row = {"name": layer.name[:160], "visible": layer.is_visible()}
            if kind == "type":
                row["text"] = layer.text[:500]
                row["fonts"] = []
                facts["text_layers"].append(row)
                runs = layer.typesetting.runs
                row["fonts"] = list(dict.fromkeys(
                    run.style.font_name[:160]
                    for run in runs[:_LAYER_LIMIT]
                    if run.text.strip() and run.style.font_name
                ))
                if len(runs) > _LAYER_LIMIT or (row["text"].strip() and not row["fonts"]):
                    facts["unread_layers"] += 1
            else:
                obj = layer.smart_object
                # Only read stored metadata. SmartObject.open/data can follow external links.
                row["filename"] = str(obj.filename or "").replace("\\", "/").rsplit("/", 1)[-1][:160]
                row["source"] = obj.kind
                facts["smart_objects"].append(row)
        except Exception:
            # A partially unreadable layer should not hide the rest of the document.
            facts["unread_layers"] += 1


def _preview_asset(item: InventoryItem, preview: Any, run_ctx: RunContext, backend_version: str) -> dict[str, Any]:
    asset = item.asset
    directory = (run_ctx.derived_dir or run_ctx.work_dir) / "photoshop" / asset.asset_id[:32]
    directory.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=directory, suffix=".png", delete=False) as stream:
        staged = Path(stream.name)
    try:
        # Preserve color and transparency for the downstream visual detectors.
        mode = "RGBA" if "A" in preview.getbands() or "transparency" in preview.info else "RGB"
        with preview.convert(mode) as converted:
            converted.save(staged, format="PNG")
        digest = sha256_file(staged)
        destination = directory / f"preview-{digest[:20]}.png"
        os.replace(staged, destination)
    finally:
        staged.unlink(missing_ok=True)

    container = "photoshop/composite.png"
    path = f"{asset.path}#{container}"
    content_id = f"sha256:{digest}"
    return {
        "asset_id": make_asset_id(path, container, content_id),
        "content_id": content_id,
        "kind": "image",
        "path": path,
        "source_path": asset.path,
        "container_path": container,
        "parent_asset_id": asset.asset_id,
        "mime": "image/png",
        "size": destination.stat().st_size,
        "metadata": {"local_extracted_path": str(destination)},
        "extraction": {
            "tool": "psd-tools",
            "version": backend_version,
            "parameters": {"source": "saved_composite"},
            "warnings": [],
        },
    }


def _findings(facts: dict[str, Any], issues: list[str], recovery: str) -> list[dict[str, Any]]:
    findings = []
    if facts.get("format"):
        findings.append({
            "method": "photoshop_inventory",
            "risk": "low",
            "evidence": facts,
        })
    names = list(dict.fromkeys(font for row in facts["text_layers"] if row["visible"] for font in row["fonts"]))
    if names:
        probes = {name: font_family(name) for name in names}
        commercial, _ = classify_document_fonts([*names, *probes.values()])
        hits = {name.casefold() for name in commercial}
        suspect = [name for name in names if name.casefold() in hits or probes[name].casefold() in hits]
        catalog_matches = [match for name in names if (match := lookup_commercial_font(name))]
        findings.append({
            "method": "photoshop_font_reference",
            "risk": "medium" if suspect else "needs_evidence",
            "evidence": {
                "fonts": names, "commercial_risk_fonts": suspect,
                "commercial_catalog_matches": catalog_matches,
            },
            "missing_evidence": ["已从可见文字图层读取字体名称，需要核对字体授权是否覆盖本次用法"],
            "recommendations": ["按图层清单核对字体厂商和授权凭证，或换成已核验的字体"],
        })
    if any(row["visible"] for row in facts["smart_objects"]):
        findings.append({
            "method": "photoshop_smart_object_reference",
            "risk": "needs_evidence",
            "missing_evidence": ["工程含可见智能对象，来源和使用授权待核实"],
            "recommendations": ["按报告中的智能对象名称核对来源与授权"],
        })
    if issues:
        findings.append({
            "method": "photoshop_inspection_incomplete",
            "status": "not_detectable",
            "risk": "not_assessable",
            "evidence": {"preview_status": facts["preview_status"]},
            "missing_evidence": issues,
            "recommendations": [recovery],
        })
    return findings


class PhotoshopInspectionDetector(Detector):
    def __init__(self) -> None:
        self._backend = None
        backend_version = ""
        try:
            from psd_tools import PSDImage

            backend_version = version("psd-tools")
            self._backend = PSDImage
        except ImportError:
            pass
        super().__init__(
            "photoshop_inspect", __version__, {"photoshop"}, scope="workspace",
            config={
                "psd_tools_version": backend_version,
                "commercial_catalog_fingerprint": commercial_catalog_fingerprint(),
            },
            rules_version="2",
        )

    def check_available(self) -> AvailabilityResult:
        return AvailabilityResult(
            available=True,
            reason="PSD/PSB header recognition; psd-tools adds layer metadata and saved composite extraction",
            build_info=self.config,
        )

    def components(self) -> list[ComponentRecord]:
        if not self._backend:
            return []
        return [ComponentRecord(
            name="psd-tools", version=self.config["psd_tools_version"], role="tool",
            code_license="MIT", source_url="https://github.com/psd-tools/psd-tools",
            commercial_status="verified",
        )]

    def detect_workspace(self, items: list[InventoryItem], run_ctx: RunContext) -> WorkspaceDetectorResult:
        raw: dict[str, Any] = {"documents": {}}
        findings: dict[str, list[dict[str, Any]]] = {}
        derived = []
        for item in items:
            facts: dict[str, Any] = {
                "layer_count": None, "text_layers": [], "smart_objects": [],
                "unread_layers": 0, "preview_status": "not_checked",
            }
            child, issues, recovery = self._inspect(item, run_ctx, facts)
            if child is not None:
                derived.append(child)
            raw["documents"][item.asset.asset_id] = {"path": item.asset.path, "issues": issues, **facts}
            findings[item.asset.asset_id] = _findings(facts, issues, recovery)
        return WorkspaceDetectorResult(raw, findings, derived_assets=derived)

    def _inspect(
        self, item: InventoryItem, run_ctx: RunContext, facts: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, list[str], str]:
        recovery = "在 Photoshop 中核对剩余图层，或导出 PNG 后继续检查画面"
        try:
            facts.update(_read_header(item.absolute_path))
        except (ValueError, OSError) as exc:
            return None, [str(exc)], "确认文件完整且可读，或从 Photoshop 重新另存"
        if self._backend is None:
            return None, ["缺少 psd-tools，当前只读取了 Photoshop 文件头"], "安装 psd-tools>=1.27 后重扫"
        if item.asset.size > _FILE_LIMIT:
            return None, ["工程超过 256 MiB，当前只读取了 Photoshop 文件头"], recovery
        try:
            document = self._backend.open(item.absolute_path, max_alloc_bytes=_FILE_LIMIT)
        except Exception:
            return None, ["已识别 Photoshop 工程，图层数据无法解析"], recovery

        issues: list[str] = []
        try:
            _layer_inventory(document, facts, issues)
        except Exception:
            issues.append("图层遍历中断，清单可能不完整")
        if facts["unread_layers"]:
            issues.append(f'{facts["unread_layers"]} 个文字或智能对象图层的详情未能完整读取')
        if facts["width"] * facts["height"] > _PREVIEW_PIXEL_LIMIT:
            facts["preview_status"] = "too_large"
            return None, [*issues, "画布超过 2400 万像素，未提取合成预览"], recovery
        try:
            preview = document.topil() if document.has_preview() else None
            if preview is not None:
                with preview:
                    child = _preview_asset(item, preview, run_ctx, self.config["psd_tools_version"])
                facts["preview_status"] = "extracted"
                return child, issues, recovery
        except Exception:
            facts["preview_status"] = "unreadable"
            return None, [*issues, "合成预览无法读取"], recovery
        facts["preview_status"] = "not_stored"
        return None, [*issues, "工程中没有可用的已保存合成预览"], recovery
