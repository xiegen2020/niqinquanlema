from __future__ import annotations

from copy import deepcopy
from importlib import metadata as importlib_metadata
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any

from .. import __version__
from ..commercial_fonts import commercial_catalog_fingerprint, lookup_commercial_font
from ..font_catalog import (
    TARGET_NAME_IDS as TARGET_NAME_IDS,
    FontCatalog,
    LocalFontIndex,
    parse_sfnt_name_table_stdlib as parse_sfnt_name_table_stdlib,
    read_font_name_summary,
)
from ..ledger import FontWhitelist, _check_string_list_scope
from ..models import ComponentRecord, UsageContext
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .policy import classify_license_expression

if TYPE_CHECKING:
    from ..inventory import InventoryItem

DEMO_OR_PERSONAL_RE = re.compile(
    r"(personal\s+use\s+only|demo\s+only|trial\s+version|non-?commercial|for\s+evaluation\s+only|仅限个人|个人免费商用需授权|禁止商用)",
    re.IGNORECASE,
)
SUBSET_HINT_RE = re.compile(r"(subset|pyftsubset|fonttools\s+subset)", re.IGNORECASE)
_FONT_OFL_11_RE = re.compile(
    r"(?:sil\s+open\s+font\s+license(?:,\s*version\s*1\.1|\s+1\.1)?|\bofl[-\s]*1\.1\b|"
    r"scripts\.sil\.org/ofl|openfontlicense\.org)",
    re.IGNORECASE,
)
_FONT_OFL_10_RE = re.compile(
    r"(?:sil\s+open\s+font\s+license(?:,\s*version\s*1\.0|\s+1\.0)|\bofl[-\s]*1\.0\b)",
    re.IGNORECASE,
)
_FONT_APACHE_20_RE = re.compile(
    r"(?:apache\s+license(?:,\s*version\s*2\.0|\s+2\.0)?|\bapache[-\s]*2\.0\b|apache\.org/licenses/license-2\.0)",
    re.IGNORECASE,
)
_FONT_MIT_RE = re.compile(r"(?:\bmit\s+license\b|permission\s+is\s+hereby\s+granted,\s*free\s+of\s+charge)", re.IGNORECASE)
_FONT_UBUNTU_RE = re.compile(r"(?:ubuntu\s+font\s+licen[cs]e|\bubuntu-font-1\.0\b)", re.IGNORECASE)
_FONT_CC0_RE = re.compile(r"(?:\bcc0[-\s]*1\.0\b|creativecommons\.org/publicdomain/zero/1\.0)", re.IGNORECASE)
_FONT_GPL_FONT_EXC_RE = re.compile(r"gnu\s+general\s+public\s+license.*font\s+exception", re.IGNORECASE | re.DOTALL)


def _extract_spdx_from_font_name_table(
    license_description: str | None,
    license_url: str | None,
    *,
    has_demo_or_personal: bool = False,
) -> str | None:
    """Normalize standard open font license strings in SFNT nameID 13/14 to canonical SPDX identifiers.

    This populates `license.declared` and `evidence.name_table_license_spdx` ONLY — it NEVER sets
    `license.detected` or `license.concluded` (which strictly require official SHA-256 verification).
    """
    if has_demo_or_personal:
        return None
    blob = " ".join(s.strip() for s in (license_description or "", license_url or "") if s and s.strip())
    if not blob:
        return None
    if _FONT_OFL_10_RE.search(blob) and "1.1" not in blob:
        return "OFL-1.0"
    if _FONT_OFL_11_RE.search(blob):
        return "OFL-1.1"
    if _FONT_APACHE_20_RE.search(blob):
        return "Apache-2.0"
    if _FONT_UBUNTU_RE.search(blob):
        return "Ubuntu-Font-1.0"
    if _FONT_GPL_FONT_EXC_RE.search(blob):
        return "GPL-2.0-or-later WITH Font-exception-2.0" if "version 2" in blob.lower() else "GPL-3.0-or-later WITH Font-exception-2.0"
    if _FONT_CC0_RE.search(blob):
        return "CC0-1.0"
    if _FONT_MIT_RE.search(blob):
        return "MIT"
    return None

SAFE_OPEN_FONT_RECOMMENDATIONS = (
    "安全替换建议：使用经逐字体审核的开放字体重新排版，例如 Noto Sans CJK SC（SIL OFL 1.1）或 Google Fonts 中已核验哈希与 LICENSE 的具体版本字体，并重新检测实际字体文件。"
)


def match_builtin_font_catalog(summary: dict[str, str]) -> dict[str, Any] | None:
    """Match font name table against built-in free-commercial catalog & commercial foundry risk dictionary."""
    return FontCatalog.load_builtin().match_metadata(summary)


def parse_font_metadata(path: Path) -> dict[str, Any]:
    """Bounded SFNT metadata parser preferring fontTools (lazy) with pure-stdlib fallback."""
    return read_font_name_summary(Path(path))


def assess_screen_font_candidate(
    *,
    ocr_text: str,
    ocr_confidence: float | None,
    top_candidates: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """B-line rule helper: screen/cropped text font matches NEVER become verified_license."""
    candidates = list(top_candidates or [])
    needs_review_reasons: list[str] = [
        "图片/视频截图字体识别仅能输出开放字体候选，不能证明原图实际使用的字体及授权状态"
    ]
    status = "needs_information"
    risk = "needs_evidence"

    if not candidates:
        needs_review_reasons.append("未配置 FreeType 开放字体样本比对库或未命中候选字体")
    else:
        top1 = candidates[0]
        top1_score = float(top1.get("raw_score", 0.0))
        gap = (
            top1_score - float(candidates[1].get("raw_score", 0.0))
            if len(candidates) >= 2
            else top1_score
        )
        if top1_score < 0.75:
            needs_review_reasons.append(f"最高候选原始分数较低（{top1_score:.3f}）")
        elif len(candidates) >= 2 and gap < 0.05:
            needs_review_reasons.append(f"top-1 与 top-2 分数间隔过小（{gap:.3f}），存在字体混淆风险")
        else:
            status = "candidate_match"
            risk = "medium"

    return {
        "status": status,
        "risk": risk,
        "ocr_text": ocr_text,
        "ocr_confidence": ocr_confidence,
        "top_k_candidates": candidates[:5],
        "missing_evidence": needs_review_reasons,
        "recommendations": [SAFE_OPEN_FONT_RECOMMENDATIONS],
    }


def _normalize_local_index_entry(
    idx_entry: dict[str, Any],
    summary: dict[str, str],
) -> dict[str, Any]:
    return {
        "_entry_source": "local_font_index",
        "sha256": idx_entry.get("sha256"),
        "catalog_font_id": idx_entry.get("catalog_font_id"),
        "display_name": idx_entry.get("display_name"),
        "license": idx_entry.get("license_spdx"),
        "license_category": idx_entry.get("license_category"),
        "commercial_use": idx_entry.get("commercial_use"),
        "redistribution_allowed": idx_entry.get("redistribution_allowed"),
        "embedding_allowed": idx_entry.get("embedding_allowed"),
        "modification_allowed": idx_entry.get("modification_allowed"),
        "attribution_required": idx_entry.get("attribution_required"),
        "reserved_font_name": idx_entry.get("reserved_font_name"),
        "source_url": idx_entry.get("source_url"),
        "version": idx_entry.get("version") or summary.get("version") or "indexed",
        "checked_at": idx_entry.get("checked_at"),
        "regions": ["global"],
        "platforms": ["all"],
    }


def _apply_conditional_free_result(
    template: dict[str, Any],
    *,
    label: str,
    note: str | None = None,
    missing_items: list[str] | None = None,
) -> dict[str, Any]:
    reason = f"命中有条件免费商用字库（{label}）"
    if note:
        reason = f"{reason}：{note}"
    reason = f"{reason}（商业使用前须向字库厂商取得正式书面授权，不可静默放行）"
    items = [reason]
    if missing_items:
        items.extend(missing_items)
    template["status"] = "needs_information"
    template["risk"] = "medium"
    template["license"]["conditions"] = ["written_commercial_authorization_required"]
    template["license"]["scope_checked"] = False
    template["missing_evidence"] = items
    template["recommendations"] = [
        f"请向 {label} 对应字库厂商申请并留存正式书面商业授权后写入 --font-whitelist，或改用已核验开源字体",
        SAFE_OPEN_FONT_RECOMMENDATIONS,
    ]
    return template


_FONT_VERSION_NUM_RE = re.compile(r"\d+(?:\.\d+)+")
_WHITELIST_ALIAS_MAP: tuple[tuple[str, str], ...] = (
    ("commercial_ok", "commercial_use"),
    ("redistribution_ok", "redistribution_allowed"),
    ("embedding_ok", "embedding_allowed"),
    ("modification_ok", "modification_allowed"),
)


def _normalize_font_version(raw: str | None) -> tuple[int, ...] | tuple[int, str] | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    m = _FONT_VERSION_NUM_RE.search(raw)
    if not m:
        return None
    parts = m.group(0).split(".")
    if len(parts) == 2:
        frac = parts[1].rstrip("0") or "0"
        return (int(parts[0]), frac)
    nums = [int(p) for p in parts]
    while len(nums) > 2 and nums[-1] == 0:
        nums.pop()
    if len(nums) == 2:
        return (nums[0], str(nums[1]))
    return tuple(nums)


def _font_versions_compatible(whitelist_ver: str | None, embedded_ver: str | None) -> bool:
    wl_norm = _normalize_font_version(whitelist_ver)
    emb_norm = _normalize_font_version(embedded_ver)
    if wl_norm is None or emb_norm is None:
        return True
    return wl_norm == emb_norm


def _evaluate_matched_entry(
    template: dict[str, Any],
    entry: dict[str, Any],
    usage: UsageContext,
    *,
    has_subset: bool,
) -> dict[str, Any]:
    if entry.get("license_category") == "conditional_free_commercial":
        label = str(entry.get("display_name") or entry.get("catalog_font_id") or "conditional_free_commercial")
        return _apply_conditional_free_result(template, label=label)

    missing: list[str] = []
    conditions: list[str] = ["retain_font_copyright_and_license"]
    is_local_index = entry.get("_entry_source") == "local_font_index"
    source_label = "官方同步字体索引" if is_local_index else "字体白名单"

    if not entry.get("source_url") or not entry.get("license"):
        missing.append(f"{source_label}记录不完整（缺少官方来源 URL 或逐字体 LICENSE 字段）")
    if not entry.get("version"):
        missing.append(f"{source_label}缺少具体官方版本号（version）")
    elif not is_local_index:
        emb_ver = (
            (template.get("evidence") or {}).get("name_table_summary", {}).get("version")
            or (template.get("candidate") or {}).get("version")
        )
        wl_ver = str(entry.get("version"))
        wl_emb_override = entry.get("embedded_version")
        if emb_ver and not (
            _font_versions_compatible(wl_ver, str(emb_ver))
            or (isinstance(wl_emb_override, str) and _font_versions_compatible(wl_emb_override, str(emb_ver)))
        ):
            missing.append(
                f"{source_label}版本号（{wl_ver}）与字体文件内嵌 SFNT 版本号（{emb_ver}）不一致，请核对发行版与内部版本号或显式补充 embedded_version 映射"
            )
    if not (entry.get("checked_at") or entry.get("reviewed_at")):
        missing.append(f"{source_label}缺少审核日期（checked_at/reviewed_at）")

    for alias_key, canonical_key in _WHITELIST_ALIAS_MAP:
        if alias_key in entry and canonical_key not in entry:
            missing.append(
                f"{source_label}使用了非标准字段名 {alias_key}，请改用标准字段 {canonical_key}"
            )

    for bool_field in (
        "commercial_use",
        "redistribution_allowed",
        "embedding_allowed",
        "modification_allowed",
        "attribution_required",
    ):
        if bool_field in entry and entry[bool_field] is not None and not isinstance(entry[bool_field], bool):
            missing.append(f"{source_label}字段 {bool_field} 类型无效（必须为布尔值 true/false）")

    attribution_required = entry.get("attribution_required") is True
    if attribution_required:
        conditions.append("attribution_required")
    rfn = entry.get("reserved_font_name")
    if rfn:
        conditions.append(f"reserved_font_name:{rfn}")

    if usage.commercial_use == "yes":
        if entry.get("commercial_use") is False:
            template["status"] = "confirmed_conflict"
            template["risk"] = "high"
            template["license"]["conditions"] = conditions
            template["license"]["scope_checked"] = True
            template["missing_evidence"] = [f"{source_label}明确标明该字体不允许商业使用"]
            template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
            return template
        if entry.get("commercial_use") is not True:
            missing.append(f"{source_label}未显式确认允许商业使用（commercial_use != true）")

    web_or_app_embed_platforms = {"web", "h5", "app", "ios", "android", "mobile", "miniprogram", "wechat", "desktop", "electron"}
    is_webfont_ext = str(template.get("evidence", {}).get("font_format") or "").lower() in {"woff", "woff2", "eot"} or any(
        str(p).strip().lower() in web_or_app_embed_platforms for p in usage.platforms
    )

    if usage.distribution == "distribution":
        dist_conds = list(conditions)
        if entry.get("redistribution_allowed") is False:
            dist_conds.append("redistribution_prohibited")
        if entry.get("embedding_allowed") is False:
            dist_conds.append("embedding_prohibited")
        if entry.get("modification_allowed") is False and (usage.modifications == "yes" or has_subset):
            dist_conds.append("modification_prohibited")
        if entry.get("redistribution_allowed") is False or entry.get("embedding_allowed") is False:
            template["status"] = "confirmed_conflict"
            template["risk"] = "high"
            template["license"]["conditions"] = sorted(set(dist_conds))
            template["license"]["scope_checked"] = True
            template["missing_evidence"] = [f"{source_label}标明该字体限制嵌入或对外再分发"]
            template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
            return template
        if entry.get("redistribution_allowed") is not True:
            missing.append(f"对外分发字体文件需{source_label}显式确认 redistribution_allowed == true")
    elif usage.distribution == "public" and entry.get("embedding_allowed") is False and is_webfont_ext:
        template["status"] = "confirmed_conflict"
        template["risk"] = "high"
        template["license"]["conditions"] = sorted(set(conditions) | {"embedding_prohibited"})
        template["license"]["scope_checked"] = True
        template["missing_evidence"] = [f"{source_label}明确禁止将该字体嵌入网页/应用（embedding_allowed == false）"]
        template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
        return template
    elif usage.distribution == "unknown" and (
        entry.get("redistribution_allowed") is False or entry.get("embedding_allowed") is False
    ):
        missing.append("该字体限制对外再分发或嵌入，但未明确分发方式（distribution=unknown），无法完成清权")

    if entry.get("modification_allowed") is False and (usage.modifications == "yes" or has_subset):
        template["status"] = "confirmed_conflict"
        template["risk"] = "high"
        template["license"]["conditions"] = sorted(set(conditions) | {"modification_prohibited"})
        template["license"]["scope_checked"] = True
        template["missing_evidence"] = [
            f"{source_label}明确禁止修改或子集化该字体，但当前字体文件已包含子集化/修改痕迹（subset）"
            if has_subset and usage.modifications != "yes"
            else f"{source_label}明确禁止修改或子集化该字体"
        ]
        template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
        return template
    if usage.modifications == "yes":
        if entry.get("modification_allowed") is not True and not entry.get("reserved_font_name"):
            missing.append(f"修改或子集化字体需{source_label}显式确认 modification_allowed == true")
    elif usage.modifications == "unknown" and entry.get("modification_allowed") is False:
        missing.append("该字体禁止修改或子集化，但未明确是否修改字体（modifications=unknown），无法完成清权")

    region_gap = _check_string_list_scope(
        usage.regions,
        entry.get("regions"),
        "地区",
        {"global", "worldwide", "*"},
        require_explicit=True,
    )
    if region_gap:
        missing.append(region_gap.replace("授权台账", "字体白名单"))

    platform_gap = _check_string_list_scope(
        usage.platforms,
        entry.get("platforms"),
        "平台",
        {"all", "global", "*"},
        require_explicit=True,
    )
    if platform_gap:
        missing.append(platform_gap.replace("授权台账", "字体白名单"))

    rfn_msg: str | None = None
    if rfn and has_subset:
        rfn_msg = (
            f"字体存在 Reserved Font Name（{rfn}），修改或子集化版本不得沿用保留字体名"
        )
        missing.append(rfn_msg)

    if usage.commercial_use == "unknown":
        missing.append("未明确是否商业使用（commercial_use=unknown），无法完成授权范围最终核验")

    template["license"]["conditions"] = conditions
    if not missing:
        template["status"] = "verified_license"
        template["risk"] = "low"
        template["license"]["concluded"] = entry.get("license")
        template["license"]["scope_checked"] = True
        template["missing_evidence"] = []
        recommendations = [
            "字体文件 SHA-256 已匹配官方同步构件；对外使用或分发时请随附官方 LICENSE 与版权声明"
            if is_local_index
            else "字体文件哈希已匹配逐字体审核白名单；对外分发字体文件时请随附官方 LICENSE 与版权声明"
        ]
        if attribution_required:
            recommendations.append(
                "该字体许可要求在使用时显著标明字体来源与版权署名（attribution_required）"
            )
        if rfn:
            recommendations.append(
                f"字体存在 Reserved Font Name（{rfn}）：当前文件 SHA-256 为官方原版未修改构件，可直接商用；若后续修改或子集化字体文件本身，须重命名且不得沿用保留字体名"
            )
        template["recommendations"] = recommendations
    else:
        template["status"] = "needs_information"
        template["risk"] = "medium"
        template["missing_evidence"] = missing
        if rfn_msg and missing == [rfn_msg]:
            template["recommendations"] = [
                f"字体文件 SHA-256 已核验为官方免费商用构件，原版可直接商用；若需修改或子集化字体，请按 Reserved Font Name（{entry['reserved_font_name']}）条款重命名修改后的字体，或保持原版未修改文件分发"
            ]
        elif rfn_msg:
            template["recommendations"] = [
                f"若需修改或子集化字体，请按 Reserved Font Name（{entry['reserved_font_name']}）条款重命名字体",
                SAFE_OPEN_FONT_RECOMMENDATIONS,
            ]
        else:
            template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
    return template


def _evaluate_unmatched_entry(
    template: dict[str, Any],
    usage: UsageContext,
    *,
    declared: str | None,
    has_demo: bool,
    has_subset: bool,
    catalog_match: dict[str, Any] | None,
    commercial_foundry_hit: bool,
) -> dict[str, Any]:
    missing_items: list[str] = ["字体文件 SHA-256 未命中本地免费字体索引或已审核开放字体白名单"]
    if not declared:
        missing_items.append("字体 name 表缺少 nameID 13 许可说明字段")
    if has_demo:
        missing_items.append("字体元数据含 personal use / demo 限制提示")
    if has_subset:
        missing_items.append("字体存在子集化或转换痕迹，需重新核验原版许可与 Reserved Font Name")

    if catalog_match and catalog_match.get("catalog_type") == "conditional_free_commercial":
        return _apply_conditional_free_result(
            template,
            label=str(catalog_match.get("label") or catalog_match.get("id")),
            note=catalog_match.get("note"),
            missing_items=missing_items,
        )

    if commercial_foundry_hit and catalog_match:
        missing_items.insert(
            0,
            f"命中内置商业/专有字库风险词典（{catalog_match.get('label')}）：{catalog_match.get('note')}",
        )
        template["status"] = "candidate_match"
        template["risk"] = "high" if usage.commercial_use == "yes" else "medium"
        template["license"]["conditions"] = ["commercial_font_license_required"]
        template["missing_evidence"] = missing_items
        template["recommendations"] = [
            f"请提供向 {catalog_match.get('label')} 取得的书面商业授权合同（覆写对应使用平台/嵌入方式）并写入 --font-whitelist，或立即替换为开放字体",
            SAFE_OPEN_FONT_RECOMMENDATIONS,
        ]
        return template

    if catalog_match and catalog_match.get("catalog_type") in {
        "open_source",
        "free_commercial_proprietary",
    }:
        missing_items.append(
            f"命中内置免费商用参考词典（{catalog_match.get('label')}，参考许可 {catalog_match.get('reference_license')}）：{catalog_match.get('note')}"
        )
        template["status"] = "candidate_match"
        template["risk"] = "medium"
        template["missing_evidence"] = missing_items
        template["recommendations"] = [
            "请运行 `rights-precheck font-db sync` 核验官方构件，或核验官方来源、版本 SHA-256 与许可后写入 --font-whitelist",
            SAFE_OPEN_FONT_RECOMMENDATIONS,
        ]
        return template

    if catalog_match:
        missing_items.append(
            f"命中内置参考字库词典（{catalog_match.get('label')}，参考许可 {catalog_match.get('reference_license')}）：{catalog_match.get('note')}"
        )

    catalog_references = template["evidence"].get("commercial_catalog_matches", [])
    if catalog_references:
        reference = catalog_references[0]
        missing_items.insert(0, f"名称命中商业字体名录（{reference['family']}），具体字体来源与使用授权待核实")
    template["status"] = "candidate_match" if catalog_references else "needs_information"
    template["risk"] = "medium"
    template["missing_evidence"] = missing_items
    template["recommendations"] = [
        "核验官方发布来源 URL、具体版本 SHA-256 与官方 LICENSE 后写入 --font-whitelist",
        SAFE_OPEN_FONT_RECOMMENDATIONS,
    ]
    return template


class FontInspectionDetector(Detector):
    """A-line deterministic font metadata & 3-tier SHA-256 whitelist/index/catalog check."""

    def __init__(
        self,
        *,
        font_whitelist: FontWhitelist | None = None,
        font_db_dir: Path | None = None,
        font_corpus_dirs: list[Path] | None = None,
        catalog: FontCatalog | None = None,
        local_font_index: LocalFontIndex | None = None,
    ) -> None:
        self.font_whitelist = font_whitelist or FontWhitelist()
        self.catalog = catalog or FontCatalog.load_builtin()
        self.local_index = local_font_index or LocalFontIndex.load(
            cache_dir=font_db_dir,
            extra_corpus_dirs=font_corpus_dirs,
            catalog=self.catalog,
        )
        super().__init__(
            detector_id="font_inspect",
            version=__version__,
            supported_kinds={"font"},
            scope="workspace",
            requires_network=False,
            context_sensitive=False,
            config={
                "whitelist_fingerprint": self.font_whitelist.fingerprint(),
                "catalog_version": self.catalog.catalog_version,
                "commercial_catalog_fingerprint": commercial_catalog_fingerprint(),
                "local_index_fingerprint": self.local_index.fingerprint(),
            },
            rules_version="font-rules-2026-12-v14",
        )

    def check_available(self) -> AvailabilityResult:
        return AvailabilityResult(
            available=True,
            reason="Font metadata inspector ready (uses fontTools when installed, stdlib SFNT parser for TTF/OTF)",
            detected_version=__version__,
        )

    def components(self) -> list[ComponentRecord]:
        records = [
            ComponentRecord(
                name="rights-precheck-font-inspector",
                version=__version__,
                role="detector",
                code_license="project-internal",
                commercial_status="verified",
                notes="严格按文件 SHA-256 逐字体核验白名单与本地免费字体索引；不集成 Mixfont Lens/Fontina/FontCLIP 等非商用权重",
            )
        ]
        try:
            ver = importlib_metadata.version("fonttools")
            records.append(
                ComponentRecord(
                    name="fonttools",
                    version=ver,
                    role="tool",
                    code_license="MIT",
                    source_url="https://github.com/fonttools/fonttools",
                    commercial_status="verified",
                    notes="工具代码为 MIT，被解析的字体文件须各自独立审查授权",
                )
            )
        except importlib_metadata.PackageNotFoundError:
            pass
        return records

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        raw_fonts: list[dict[str, Any]] = []
        failed_asset_ids: list[str] = []
        font_errors: list[dict[str, Any]] = []

        for item in items:
            asset = item.asset
            parsed = parse_font_metadata(item.absolute_path)
            wl_entry = self.font_whitelist.lookup(asset.content_id)
            idx_entry = (
                None if wl_entry is not None else self.local_index.lookup_sha256(asset.content_id)
            )

            raw_fonts.append(
                {
                    "asset_id": asset.asset_id,
                    "path": asset.path,
                    "content_id": asset.content_id,
                    "parser": parsed.get("tool"),
                    "parser_version": parsed.get("version"),
                    "failed": parsed.get("failed", False),
                    "failure_reason": parsed.get("failure_reason"),
                    "name_summary": parsed.get("summary", {}),
                    "name_records": parsed.get("raw_records", {}),
                    "whitelist_hit": wl_entry is not None,
                    "local_index_hit": idx_entry is not None,
                }
            )

            if parsed.get("failed"):
                fail_reason = str(parsed.get("failure_reason") or "")
                emb_name = str(asset.metadata.get("font_name") or "").strip()
                if (
                    asset.metadata.get("embedded_in_document")
                    and emb_name
                    and "name table" in fail_reason.lower()
                ):
                    parsed = {
                        "tool": f"{parsed.get('tool') or 'sfnt'}+document-font-descriptor",
                        "version": parsed.get("version") or __version__,
                        "failed": False,
                        "failure_reason": None,
                        "summary": {
                            "postscript_name": emb_name,
                            "full_name": emb_name,
                            "family": emb_name.split("-", 1)[0],
                        },
                        "raw_records": {},
                        "subset_embedded": True,
                        "name_table_stripped_in_subset": True,
                    }
                else:
                    failed_asset_ids.append(asset.asset_id)
                    font_errors.append(
                        {
                            "code": "font_parse_failed",
                            "path": asset.path,
                            "message": fail_reason or "字体元数据解析失败",
                            "retryable": True,
                        }
                    )
                    findings_by_asset.setdefault(asset.asset_id, []).append(
                        {
                            "method": "font_file_parse",
                            "status": "not_detectable",
                            "risk": "not_assessable",
                            "_skip_policy": True,
                            "evidence": {"failure_reason": fail_reason},
                            "missing_evidence": [fail_reason or "字体元数据解析失败"],
                            "recommendations": [
                                "安装 `fonttools`（WOFF2 另需 `brotli`）以解析该字体格式，或改用已审核开放字体重新排版"
                            ],
                        }
                    )
                    continue

            summary = parsed.get("summary", {})
            lic_desc = summary.get("license_description")
            lic_url = summary.get("license_info_url")
            copyright_text = summary.get("copyright")
            text_parts = [
                str(summary.get(k, ""))
                for k in ("license_description", "copyright", "version", "full_name")
            ]
            for face_info in parsed.get("collection_faces") or []:
                f_sum = face_info.get("summary") or {}
                for k in ("license_description", "copyright", "version", "full_name"):
                    fv = str(f_sum.get(k, "")).strip()
                    if fv:
                        text_parts.append(fv)
                f_lic = f_sum.get("license_description")
                if isinstance(f_lic, str) and f_lic.strip():
                    if not lic_desc:
                        lic_desc = f_lic.strip()
                    elif classify_license_expression(f_lic) == "non_commercial" and classify_license_expression(lic_desc) != "non_commercial":
                        lic_desc = f"{lic_desc} AND {f_lic.strip()}"
            combined_text = " ".join(text_parts)
            has_demo_or_personal = bool(DEMO_OR_PERSONAL_RE.search(combined_text))
            has_subset_hint = bool(
                SUBSET_HINT_RE.search(combined_text)
                or parsed.get("subset_embedded")
                or asset.metadata.get("subset_embedded")
            )
            name_table_spdx = _extract_spdx_from_font_name_table(
                lic_desc,
                lic_url,
                has_demo_or_personal=has_demo_or_personal,
            )
            catalog_match = self.catalog.match_metadata(summary)
            # For TTC/OTC collections, check every parsed face so a commercial face inside a collection is never missed
            if (not catalog_match or not catalog_match.get("commercial_foundry_hit")) and parsed.get("collection_faces"):
                for face_info in parsed.get("collection_faces") or []:
                    face_sum = face_info.get("summary") or {}
                    face_match = self.catalog.match_metadata(face_sum)
                    if face_match and face_match.get("commercial_foundry_hit"):
                        catalog_match = face_match
                        break
                    if catalog_match is None and face_match is not None:
                        catalog_match = face_match
            commercial_foundry_hit = bool(
                catalog_match and catalog_match.get("commercial_foundry_hit")
            )
            commercial_reference = None
            for field in ("postscript_name", "full_name", "family"):
                commercial_reference = lookup_commercial_font(summary.get(field) or "")
                if commercial_reference:
                    break

            matched_entry: dict[str, Any] | None = None
            if wl_entry is not None:
                matched_entry = {**deepcopy(wl_entry), "_entry_source": "font_whitelist"}
                coverage_db = "per-font-sha256-whitelist"
            elif (
                idx_entry is not None
                and idx_entry["provenance"] == "official_sync"
                and catalog_match is not None
                and catalog_match.get("font_id") == idx_entry.get("catalog_font_id")
                and not commercial_foundry_hit
                and idx_entry.get("license_category") in {
                    "open_source", "free_commercial_proprietary", "conditional_free_commercial"
                }
            ):
                matched_entry = _normalize_local_index_entry(idx_entry, summary)
                coverage_db = "official-font-sha256-index"
            elif idx_entry is not None:
                coverage_db = "local-font-candidate-index"
            elif catalog_match is not None:
                coverage_db = "builtin-font-catalog+name-table"
            elif commercial_reference is not None:
                coverage_db = "commercial-font-catalog+name-table"
            else:
                coverage_db = "font-name-table-only"

            catalog_entry = catalog_match.get("entry") if isinstance(catalog_match, dict) else None
            catalog_source_url = (
                catalog_entry.get("source_url") if isinstance(catalog_entry, dict) else None
            )
            reference_license = reference_name = None
            if matched_entry is None:
                reference_license = (idx_entry or {}).get("license_spdx") or (
                    catalog_match or {}
                ).get("reference_license")
                reference_name = (idx_entry or {}).get("display_name") or (catalog_match or {}).get("label")

            findings_by_asset.setdefault(asset.asset_id, []).append(
                {
                    "method": "font_file_rights_check",
                    "candidate": {
                        "title": summary.get("full_name") or summary.get("family"),
                        "author": summary.get("designer")
                        or summary.get("manufacturer")
                        or copyright_text,
                        "version": summary.get("version"),
                        "source_url": (matched_entry.get("source_url") if matched_entry else None)
                        or catalog_source_url
                        or summary.get("vendor_url"),
                        "landing_page": matched_entry.get("source_url") if matched_entry else None,
                    },
                    "license": {
                        "declared": name_table_spdx
                        or lic_desc
                        or (matched_entry.get("license") if matched_entry else None),
                        "detected": matched_entry.get("license") if matched_entry else None,
                        "concluded": None,
                        "license_url": lic_url
                        or (matched_entry.get("license_url") if matched_entry else None),
                        "conditions": [],
                        "scope_checked": False,
                    },
                    "evidence": {
                        "raw_score": None,
                        "calibrated_confidence": None,
                        "parser_tool": parsed.get("tool"),
                        **({"font_format": parsed.get("font_format")} if parsed.get("font_format") else {}),
                        **({"name_table_license_spdx": name_table_spdx} if name_table_spdx else {}),
                        **(
                            {
                                "document_font_provenance": {
                                    k: asset.metadata[k]
                                    for k in (
                                        "page_num",
                                        "pdf_object_ref",
                                        "pdf_stream_key",
                                        "pdf_font_subtype",
                                        "base_font",
                                        "font_name",
                                        "eot_unwrapped",
                                        "eot_compressed",
                                        "deobfuscated_odttf",
                                    )
                                    if asset.metadata.get(k) is not None
                                }
                            }
                            if asset.metadata.get("embedded_in_document")
                            else {}
                        ),
                        "name_table_summary": summary,
                        "whitelist_entry": matched_entry,
                        "local_index_entry": idx_entry,
                        "has_demo_or_personal_hint": has_demo_or_personal,
                        "has_subset_hint": has_subset_hint,
                        "builtin_font_catalog_match": catalog_match,
                        "commercial_foundry_hit": commercial_foundry_hit,
                        "commercial_catalog_matches": [commercial_reference] if commercial_reference else [],
                        "candidate_reference_license": reference_license,
                        "candidate_reference_name": reference_name,
                    },
                    "coverage": {
                        "database": coverage_db,
                        "limitations": [
                            "官方同步或审核白名单哈希命中后，仍需核对嵌入/分发/修改与保留字体名（RFN）条款",
                            "仅匹配 nameID 13 中的 OFL/Apache 字符串或内置开放字体参考词典不构成可商用放行依据",
                        ],
                    },
                }
            )

        return WorkspaceDetectorResult(
            raw={"fonts": raw_fonts},
            findings_by_asset=findings_by_asset,
            failed_asset_ids=sorted(set(failed_asset_ids)),
            errors=font_errors,
        )

    def evaluate_with_context(
        self,
        result: WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> WorkspaceDetectorResult:
        evaluated_map: dict[str, list[dict[str, Any]]] = {}
        for asset_key, templates in result.findings_by_asset.items():
            out_list: list[dict[str, Any]] = []
            for raw_template in templates:
                template = deepcopy(raw_template)
                if template.get("_skip_policy"):
                    template.pop("_skip_policy", None)
                    out_list.append(template)
                    continue

                ev = template.get("evidence", {})
                matched_entry = ev.get("whitelist_entry")
                declared = (template.get("license") or {}).get("declared")
                has_demo = bool(ev.get("has_demo_or_personal_hint"))
                has_subset = bool(ev.get("has_subset_hint"))
                cat = classify_license_expression(declared)
                catalog_match = (
                    ev.get("builtin_font_catalog_match")
                    if isinstance(ev.get("builtin_font_catalog_match"), dict)
                    else None
                )
                commercial_foundry_hit = bool(ev.get("commercial_foundry_hit"))

                if (
                    isinstance(matched_entry, dict)
                    and matched_entry.get("license_category") == "conditional_free_commercial"
                ):
                    label = str(
                        matched_entry.get("display_name")
                        or matched_entry.get("catalog_font_id")
                        or "conditional_free_commercial"
                    )
                    out_list.append(_apply_conditional_free_result(template, label=label))
                    continue

                local_indexed = ev.get("local_index_entry")
                if (
                    not isinstance(matched_entry, dict)
                    and (
                        (
                            isinstance(local_indexed, dict)
                            and local_indexed.get("license_category") == "conditional_free_commercial"
                        )
                        or (
                            catalog_match is not None
                            and catalog_match.get("catalog_type") == "conditional_free_commercial"
                        )
                    )
                ):
                    label = str(
                        (catalog_match.get("label") if catalog_match else None)
                        or (local_indexed.get("display_name") if isinstance(local_indexed, dict) else None)
                        or "conditional_free_commercial"
                    )
                    out_list.append(_apply_conditional_free_result(template, label=label))
                    continue

                if (has_demo or cat == "non_commercial") and usage.commercial_use == "yes":
                    template["status"] = "confirmed_conflict"
                    template["risk"] = "high"
                    template["license"]["conditions"] = ["non_commercial_or_personal_use_only"]
                    template["license"]["scope_checked"] = True
                    template["missing_evidence"] = ["字体元数据标明个人/试玩/非商业用途限制，与当前商业使用冲突"]
                    template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
                    out_list.append(template)
                    continue

                if isinstance(matched_entry, dict):
                    out_list.append(
                        _evaluate_matched_entry(
                            template,
                            matched_entry,
                            usage,
                            has_subset=has_subset,
                        )
                    )
                    continue

                if ev.get("local_index_entry") and not commercial_foundry_hit:
                    indexed = ev["local_index_entry"]
                    template["status"] = "candidate_match"
                    template["risk"] = "medium"
                    template["missing_evidence"] = [
                        "该本地哈希缺少经当前目录核验的官方构件来源，需运行 font-db sync 或提供经人工审核的 --font-whitelist"
                    ]
                    template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
                    if indexed.get("license_category") == "conditional_free_commercial":
                        template["license"]["conditions"] = ["written_commercial_authorization_required"]
                    out_list.append(template)
                    continue

                out_list.append(
                    _evaluate_unmatched_entry(
                        template,
                        usage,
                        declared=declared,
                        has_demo=has_demo,
                        has_subset=has_subset,
                        catalog_match=catalog_match,
                        commercial_foundry_hit=commercial_foundry_hit,
                    )
                )
            evaluated_map[asset_key] = out_list
        return WorkspaceDetectorResult(
            raw=result.raw,
            findings_by_asset=evaluated_map,
            derived_assets=result.derived_assets,
            failed_asset_ids=result.failed_asset_ids,
            errors=result.errors,
            warnings=result.warnings,
        )
