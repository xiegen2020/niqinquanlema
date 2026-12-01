from __future__ import annotations

from copy import deepcopy
import importlib
from importlib import metadata as importlib_metadata
from pathlib import Path
import re
import struct
from typing import TYPE_CHECKING, Any

from .. import __version__
from ..ledger import FontWhitelist, _check_string_list_scope
from ..models import ComponentRecord, UsageContext
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .policy import classify_license_expression

if TYPE_CHECKING:
    from ..inventory import InventoryItem

TARGET_NAME_IDS = {
    0: "copyright",
    1: "family",
    2: "subfamily",
    4: "full_name",
    5: "version",
    6: "postscript_name",
    8: "manufacturer",
    9: "designer",
    11: "vendor_url",
    13: "license_description",
    14: "license_info_url",
}

DEMO_OR_PERSONAL_RE = re.compile(
    r"(personal\s+use\s+only|demo\s+only|trial\s+version|non-?commercial|for\s+evaluation\s+only|仅限个人|个人免费商用需授权|禁止商用)",
    re.IGNORECASE,
)
SUBSET_HINT_RE = re.compile(r"(subset|pyftsubset|fonttools\s+subset)", re.IGNORECASE)

SAFE_OPEN_FONT_RECOMMENDATIONS = (
    "安全替换建议：使用经逐字体审核的开放字体重新排版，例如 Noto Sans CJK SC（SIL OFL 1.1）或 Google Fonts 中已核验哈希与 LICENSE 的具体版本字体，并重新检测实际字体文件。"
)

# Built-in reference catalog of known open-source / free-commercial fonts (NEVER replaces SHA-256 whitelist!)
KNOWN_OPEN_FONT_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "id": "noto_cjk_or_google",
        "label": "Google Noto 系列",
        "license": "OFL-1.1",
        "category": "open_source_reference",
        "pattern": re.compile(r"\bnoto\s+(sans|serif|mono|color\s+emoji|kufi|naskh|nastaliq)\b", re.IGNORECASE),
        "note": "Google Noto 官方发布多为 SIL OFL 1.1；仍须核验官方发布哈希并注意 OFL 保留字体名规则",
    },
    {
        "id": "source_han",
        "label": "思源黑体 / 思源宋体（Source Han）",
        "license": "OFL-1.1",
        "category": "open_source_reference",
        "pattern": re.compile(r"(source\s*han\s*(sans|serif|mono)|思源黑体|思源宋体|思源等宽|source\s+(code|sans|serif)\s+pro)", re.IGNORECASE),
        "note": "Adobe & Google 思源系列官方版本为 SIL OFL 1.1；仍须核对官方 SHA-256 防止第三方魔改包混入",
    },
    {
        "id": "lxgw_wenkai",
        "label": "霞鹜文楷（LXGW WenKai）",
        "license": "OFL-1.1",
        "category": "open_source_reference",
        "pattern": re.compile(r"(lxgw\s*wenkai|霞鹜文楷)", re.IGNORECASE),
        "note": "官方发布为 SIL OFL 1.1，仍须按官方 release SHA-256 入白名单",
    },
    {
        "id": "alibaba_puhuiti",
        "label": "阿里巴巴普惠体（Alibaba PuHuiTi）",
        "license": "Proprietary-Free-Commercial",
        "category": "free_commercial_proprietary",
        "pattern": re.compile(r"(alibaba\s*puhuiti|阿里(巴巴)?普惠体)", re.IGNORECASE),
        "note": "属于免费商用专有字体（非 OSI 开源），允许按官方协议免费商用但通常禁止转售或擅自修改字库文件，须留存官方许可快照",
    },
    {
        "id": "harmonyos_sans",
        "label": "HarmonyOS Sans",
        "license": "Proprietary-Free-Commercial",
        "category": "free_commercial_proprietary",
        "pattern": re.compile(r"(harmonyos\s*sans)", re.IGNORECASE),
        "note": "华为免费商用专有字体（非 OSI 开源），商业使用与分发须核对官方最新《HarmonyOS Sans 字体许可协议》",
    },
    {
        "id": "misans",
        "label": "MiSans（小米字体）",
        "license": "Proprietary-Free-Commercial",
        "category": "free_commercial_proprietary",
        "pattern": re.compile(r"\bmisans\b", re.IGNORECASE),
        "note": "小米免费商用专有字体（非 OSI 开源），通常禁止对字库文件本身进行修改或单独二次分发",
    },
    {
        "id": "open_latin_popular",
        "label": "主流开源西文字体（Inter / Roboto / JetBrains Mono / Fira / Ubuntu / Lato / Open Sans）",
        "license": "OFL-1.1 / Apache-2.0",
        "category": "open_source_reference",
        "pattern": re.compile(r"\b(inter|roboto|jetbrains\s*mono|fira\s*(code|sans|mono)|lato|open\s*sans|ibm\s*plex|dejavu\s*(sans|serif|mono))\b", re.IGNORECASE),
        "note": "常见开源字体家族，但具体文件仍须核验官方来源 SHA-256 与 LICENSE 后登记白名单",
    },
)

# Built-in commercial foundry & proprietary OS font risk dictionary (high litigation risk if unlicensed)
COMMERCIAL_FOUNDRY_SIGNATURES: tuple[dict[str, Any], ...] = (
    {
        "id": "microsoft_proprietary_system",
        "foundry": "Microsoft / 北大方正（微软专有系统字库）",
        "pattern": re.compile(r"(microsoft\s*yahei|微软雅黑|msyh|simhei|simsun|nsimsun|kaiti|fangsong|dengxian|等线|segoe\s*ui|calibri|cambria|consolas|arial\s+unicode)", re.IGNORECASE),
        "risk_note": "Windows 预装系统字体须严格区分“已渲染内容输出”与“字库文件嵌入/再分发”：微软 Font FAQ 明确禁止未经另行授权提取、修改、Webfont 转换或打包分发字库文件本身；且微软雅黑等字形由微软委托北大方正设计，在部分商业宣传/独立发布场景存在字库厂商维权风险，请按具体版本许可条款核验或改用已审核开放字体",
    },
    {
        "id": "apple_proprietary_system",
        "foundry": "Apple（苹果专有系统字库）",
        "pattern": re.compile(r"(pingfang|苹方|sf\s*pro|san\s*francisco|new\s*york\s*font|hiragino\s*sans|冬青黑体|heiti\s*sc|songti\s*sc|apple\s*inc\.)", re.IGNORECASE),
        "risk_note": "Apple 系统字体（如苹方/SF Pro/冬青黑体）许可严格限定于 Apple 系统/设备界面开发，禁止提取并跨平台商用、网页嵌入或用于商业广告物料",
    },
    {
        "id": "founder_type",
        "foundry": "方正字库（Founder Type）",
        "pattern": re.compile(r"(founder\s*(type|electronics)|beijing\s*founder|方正|(?:\b|_)fz[a-z]{2,}\b)", re.IGNORECASE),
        "risk_note": "方正商业字库默认需要付费商业授权（即使黑体/书宋/仿宋/楷体 4 款免费字体也要求按官方要求申请书面授权，其余方正字体均需单独购买商业授权）",
    },
    {
        "id": "hanyi_type",
        "foundry": "汉仪字库（Hanyi）",
        "pattern": re.compile(r"(hanyi|汉仪|(?:\b|_)hy[a-z0-9]{2,}\b)", re.IGNORECASE),
        "risk_note": "汉仪商业字库（除极少数明确标注免费的字体外）商业使用、嵌入或视频字幕均需单独购买商业授权",
    },
    {
        "id": "dynacomware_type",
        "foundry": "华康字库（DynaComware）",
        "pattern": re.compile(r"(dynacomware|dynalab|华康|(?:\b|_)df[a-z]{2,}\b)", re.IGNORECASE),
        "risk_note": "华康（威锋数位）商业字库严格要求按用途购买商业授权",
    },
    {
        "id": "monotype_type",
        "foundry": "蒙纳字库（Monotype / Linotype / ITC）",
        "pattern": re.compile(r"(monotype|linotype|international\s+typeface|helvetica\s*neue|frutiger|avenir|din\s*next|times\s*new\s*roman)", re.IGNORECASE),
        "risk_note": "Monotype/Linotype 商业字库须核验商业许可与嵌入/网页流量席位授权",
    },
    {
        "id": "zaozigongfang_or_arphic",
        "foundry": "造字工房 / 文鼎 / 锐字 / 字魂等商业字库",
        "pattern": re.compile(r"(造字工房|rtws|arphic|文鼎|字魂|zihun|锐字|reeji|汉鼎|经典繁|方正兰亭)", re.IGNORECASE),
        "risk_note": "国内商业字库维权高发厂商，无书面商业授权禁止用于商业发布、广告、视频字幕或软件嵌入",
    },
    {
        "id": "adobe_proprietary",
        "foundry": "Adobe 专有字库",
        "pattern": re.compile(r"(adobe\s*(song|heiti|kaiti|fangsong|myriad|minion|garamond)|myriad\s*pro|minion\s*pro)", re.IGNORECASE),
        "risk_note": "Adobe 专有商业字体（区别于 OFL 开源的思源 Source Han 系列），商业嵌入与再分发需核验 Adobe Fonts / 独立商业许可",
    },
)


def match_builtin_font_catalog(summary: dict[str, str]) -> dict[str, Any] | None:
    """Match font name table against built-in open reference & commercial foundry risk dictionaries."""
    probe_text = " | ".join(
        str(summary.get(k, ""))
        for k in ("family", "full_name", "postscript_name", "manufacturer", "designer", "copyright", "vendor_url")
        if summary.get(k)
    )
    if not probe_text.strip():
        return None
    for entry in KNOWN_OPEN_FONT_CATALOG:
        if entry["pattern"].search(probe_text):
            return {
                "catalog_type": entry["category"],
                "id": entry["id"],
                "label": entry["label"],
                "reference_license": entry["license"],
                "commercial_foundry_hit": False,
                "note": entry["note"],
            }
    for entry in COMMERCIAL_FOUNDRY_SIGNATURES:
        if entry["pattern"].search(probe_text):
            return {
                "catalog_type": "commercial_foundry_risk",
                "id": entry["id"],
                "label": entry["foundry"],
                "reference_license": "Proprietary / Commercial-Required",
                "commercial_foundry_hit": True,
                "note": entry["risk_note"],
            }
    return None


def _decode_sfnt_name_bytes(raw: bytes, platform_id: int, encoding_id: int) -> str:
    if platform_id in {0, 3}:
        try:
            return raw.decode("utf-16-be", errors="replace").strip("\x00").strip()
        except Exception:
            return raw.decode("latin-1", errors="replace").strip("\x00").strip()
    if platform_id == 1 and encoding_id == 0:
        return raw.decode("mac_roman", errors="replace").strip("\x00").strip()
    return raw.decode("utf-8", errors="replace").strip("\x00").strip()


MAX_FONT_BYTES = 32 * 1024 * 1024
MAX_FONT_NAME_TABLE_BYTES = 2 * 1024 * 1024
MAX_FONT_NAME_RECORDS = 512
MAX_FONT_SINGLE_RECORD_BYTES = 8192


def parse_sfnt_name_table_stdlib(path: Path) -> dict[str, Any]:
    """Pure standard-library SFNT (TTF/OTF) `name` table parser for zero-dependency inspection."""
    with path.open("rb") as fh:
        data = fh.read(MAX_FONT_BYTES + 1)
    if len(data) > MAX_FONT_BYTES:
        return {"failed": True, "failure_reason": f"font file exceeded {MAX_FONT_BYTES} byte safety bound"}
    if len(data) < 12:
        return {"failed": True, "failure_reason": "file too small to be a valid SFNT font"}
    sfnt_version = data[:4]
    if sfnt_version not in {b"\x00\x01\x00\x00", b"OTTO", b"true"}:
        return {
            "failed": True,
            "failure_reason": (
                f"unsupported font container ({path.suffix.lower()}) without fontTools "
                "(install `fonttools` and `brotli` for WOFF/WOFF2/TTC support)"
            ),
        }

    num_tables = struct.unpack(">H", data[4:6])[0]
    name_offset = None
    name_length = None
    for idx in range(num_tables):
        rec_start = 12 + idx * 16
        if rec_start + 16 > len(data):
            break
        tag, _checksum, offset, length = struct.unpack(">4sIII", data[rec_start : rec_start + 16])
        if tag == b"name":
            name_offset = offset
            name_length = length
            break

    if name_offset is None or name_length is None or name_length < 6 or name_offset + 6 > len(data):
        return {"failed": True, "failure_reason": "SFNT font missing readable `name` table"}
    if name_length > MAX_FONT_NAME_TABLE_BYTES:
        return {
            "failed": True,
            "failure_reason": f"SFNT font name table exceeded {MAX_FONT_NAME_TABLE_BYTES} byte safety bound",
        }
    name_end = name_offset + name_length
    if name_end > len(data):
        return {"failed": True, "failure_reason": "SFNT font `name` table extends past EOF"}

    name_fmt, count, string_offset = struct.unpack(">HHH", data[name_offset : name_offset + 6])
    records_end = name_offset + 6 + count * 12
    if records_end > name_end:
        return {"failed": True, "failure_reason": "SFNT font `name` record array exceeds declared table length"}

    struct_end = records_end
    if name_fmt == 1:
        if records_end + 2 > name_end:
            return {"failed": True, "failure_reason": "SFNT font format-1 `name` table missing langTagCount"}
        lang_tag_count = struct.unpack(">H", data[records_end : records_end + 2])[0]
        struct_end = records_end + 2 + lang_tag_count * 4
        if struct_end > name_end:
            return {"failed": True, "failure_reason": "SFNT font format-1 langTag records exceed declared table length"}

    storage_base = name_offset + string_offset
    if storage_base < struct_end or storage_base > name_end:
        return {"failed": True, "failure_reason": "SFNT font `name` string storage offset overlaps header/records or exceeds table bounds"}
    records_by_id: dict[str, list[dict[str, Any]]] = {}
    summary: dict[str, str] = {}

    capped_count = min(count, MAX_FONT_NAME_RECORDS)
    for i in range(capped_count):
        r_pos = name_offset + 6 + i * 12
        if r_pos + 12 > records_end:
            break
        platform_id, encoding_id, language_id, name_id, length, offset = struct.unpack(
            ">HHHHHH", data[r_pos : r_pos + 12]
        )
        if name_id not in TARGET_NAME_IDS:
            continue
        str_start = storage_base + offset
        bounded_len = min(length, MAX_FONT_SINGLE_RECORD_BYTES)
        str_end = str_start + bounded_len
        if str_start < storage_base or str_start >= name_end or str_start + length > name_end:
            continue
        decoded = _decode_sfnt_name_bytes(data[str_start:str_end], platform_id, encoding_id)
        if not decoded:
            continue
        field_name = TARGET_NAME_IDS[name_id]
        records_by_id.setdefault(str(name_id), []).append({
            "field": field_name,
            "platform_id": platform_id,
            "encoding_id": encoding_id,
            "language_id": language_id,
            "value": decoded[:1000],
        })
        if field_name not in summary or platform_id == 3:
            summary[field_name] = decoded[:1000]

    return {
        "tool": "stdlib-sfnt-parser",
        "version": __version__,
        "failed": False,
        "summary": summary,
        "raw_records": records_by_id,
    }


def parse_font_metadata(path: Path) -> dict[str, Any]:
    """Prefer fontTools (MIT) for TTF/OTF/WOFF/WOFF2; enforce size/table bounds BEFORE parsing."""
    try:
        file_size = path.stat().st_size
    except OSError as exc:
        return {"tool": "none", "version": __version__, "failed": True, "failure_reason": f"font stat failed: {exc}"}
    if file_size > MAX_FONT_BYTES:
        return {
            "tool": "none",
            "version": __version__,
            "failed": True,
            "failure_reason": f"font file exceeded {MAX_FONT_BYTES} byte safety bound ({file_size} bytes)",
        }

    try:
        ttlib = importlib.import_module("fontTools.ttLib")
        ft_ver = importlib_metadata.version("fonttools")
        with ttlib.TTFont(str(path), lazy=True) as font:
            if "name" not in font:
                return {"tool": "fonttools", "version": ft_ver, "failed": True, "failure_reason": "font missing name table"}
            # Enforce bounded decompressed `name` table length BEFORE fontTools decodes records
            raw_name_bytes = font.reader["name"]
            if len(raw_name_bytes) > MAX_FONT_NAME_TABLE_BYTES:
                return {
                    "tool": "fonttools",
                    "version": ft_ver,
                    "failed": True,
                    "failure_reason": f"font name table exceeded {MAX_FONT_NAME_TABLE_BYTES} byte safety bound",
                }
            name_table = font["name"]
            records_by_id: dict[str, list[dict[str, Any]]] = {}
            summary: dict[str, str] = {}
            for rec_idx, rec in enumerate(name_table.names):
                if rec_idx >= MAX_FONT_NAME_RECORDS:
                    break
                if rec.nameID not in TARGET_NAME_IDS:
                    continue
                raw_val = getattr(rec, "string", b"")
                if isinstance(raw_val, (bytes, bytearray)) and len(raw_val) > MAX_FONT_SINGLE_RECORD_BYTES:
                    decoded = _decode_sfnt_name_bytes(
                        bytes(raw_val[:MAX_FONT_SINGLE_RECORD_BYTES]),
                        int(rec.platformID),
                        int(rec.platEncID),
                    )
                else:
                    try:
                        decoded = rec.toUnicode().strip()
                    except Exception:
                        continue
                if not decoded:
                    continue
                field_name = TARGET_NAME_IDS[rec.nameID]
                records_by_id.setdefault(str(rec.nameID), []).append({
                    "field": field_name,
                    "platform_id": int(rec.platformID),
                    "encoding_id": int(rec.platEncID),
                    "language_id": int(rec.langID),
                    "value": decoded[:1000],
                })
                if field_name not in summary or rec.platformID == 3:
                    summary[field_name] = decoded[:1000]
            return {
                "tool": "fonttools",
                "version": ft_ver,
                "failed": False,
                "summary": summary,
                "raw_records": records_by_id,
            }
    except ModuleNotFoundError:
        return parse_sfnt_name_table_stdlib(path)
    except Exception as exc:
        if path.suffix.lower() in {".ttf", ".otf"}:
            fallback = parse_sfnt_name_table_stdlib(path)
            if not fallback.get("failed"):
                return fallback
        return {"tool": "fonttools", "version": "installed", "failed": True, "failure_reason": str(exc)}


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


class FontInspectionDetector(Detector):
    """A-line deterministic font metadata & per-font SHA-256 whitelist check (fontTools or stdlib SFNT)."""

    def __init__(self, *, font_whitelist: FontWhitelist | None = None) -> None:
        self.font_whitelist = font_whitelist or FontWhitelist()
        super().__init__(
            detector_id="font_inspect",
            version=__version__,
            supported_kinds={"font"},
            scope="workspace",
            requires_network=False,
            context_sensitive=False,
            config={
                "whitelist_fingerprint": self.font_whitelist.fingerprint(),
            },
            rules_version="font-rules-2026-12-v5",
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
                notes="严格按文件 SHA-256 逐字体核验开放白名单；不集成 Mixfont Lens/Fontina/FontCLIP 等非商用权重",
            )
        ]
        try:
            ver = importlib_metadata.version("fonttools")
            records.append(ComponentRecord(
                name="fonttools",
                version=ver,
                role="tool",
                code_license="MIT",
                source_url="https://github.com/fonttools/fonttools",
                commercial_status="verified",
                notes="工具代码为 MIT，被解析的字体文件须各自独立审查授权",
            ))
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

            raw_fonts.append({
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
            })

            if parsed.get("failed"):
                failed_asset_ids.append(asset.asset_id)
                font_errors.append({
                    "code": "font_parse_failed",
                    "path": asset.path,
                    "message": parsed.get("failure_reason") or "字体元数据解析失败",
                    "retryable": True,
                })
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "font_file_parse",
                    "status": "not_detectable",
                    "risk": "not_assessable",
                    "_skip_policy": True,
                    "evidence": {"failure_reason": parsed.get("failure_reason")},
                    "missing_evidence": [parsed.get("failure_reason") or "字体元数据解析失败"],
                    "recommendations": [
                        "安装 `fonttools`（WOFF2 另需 `brotli`）以解析该字体格式，或改用已审核开放字体重新排版"
                    ],
                })
                continue

            summary = parsed.get("summary", {})
            lic_desc = summary.get("license_description")
            lic_url = summary.get("license_info_url")
            copyright_text = summary.get("copyright")
            combined_text = " ".join(
                str(summary.get(k, ""))
                for k in ("license_description", "copyright", "version", "full_name")
            )
            has_demo_or_personal = bool(DEMO_OR_PERSONAL_RE.search(combined_text))
            has_subset_hint = bool(SUBSET_HINT_RE.search(combined_text))
            catalog_match = match_builtin_font_catalog(summary)
            commercial_foundry_hit = bool(catalog_match and catalog_match.get("commercial_foundry_hit"))

            findings_by_asset.setdefault(asset.asset_id, []).append({
                "method": "font_file_rights_check",
                "candidate": {
                    "title": summary.get("full_name") or summary.get("family"),
                    "author": summary.get("designer") or summary.get("manufacturer") or copyright_text,
                    "version": summary.get("version"),
                    "source_url": (wl_entry.get("source_url") if wl_entry else None) or summary.get("vendor_url"),
                    "landing_page": wl_entry.get("source_url") if wl_entry else None,
                },
                "license": {
                    "declared": lic_desc or (wl_entry.get("license") if wl_entry else None),
                    "detected": wl_entry.get("license") if wl_entry else (
                        catalog_match.get("reference_license") if catalog_match else None
                    ),
                    "concluded": None,
                    "license_url": lic_url or (wl_entry.get("license_url") if wl_entry else None),
                    "conditions": [],
                    "scope_checked": False,
                },
                "evidence": {
                    "raw_score": None,
                    "calibrated_confidence": None,
                    "parser_tool": parsed.get("tool"),
                    "name_table_summary": summary,
                    "whitelist_entry": wl_entry,
                    "has_demo_or_personal_hint": has_demo_or_personal,
                    "has_subset_hint": has_subset_hint,
                    "builtin_font_catalog_match": catalog_match,
                    "commercial_foundry_hit": commercial_foundry_hit,
                },
                "coverage": {
                    "database": (
                        "per-font-sha256-whitelist"
                        if wl_entry
                        else ("builtin-font-foundry-catalog+name-table" if catalog_match else "font-name-table-only")
                    ),
                    "limitations": [
                        "字体文件哈希命中仅证明与已审核官方构件一致，仍需核对嵌入/分发/修改与保留字体名（RFN）条款",
                        "仅匹配 nameID 13 中的 OFL/Apache 字符串或内置开放字体参考词典不构成可商用放行依据",
                    ],
                },
            })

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
                wl = ev.get("whitelist_entry")
                declared = (template.get("license") or {}).get("declared")
                has_demo = bool(ev.get("has_demo_or_personal_hint"))
                has_subset = bool(ev.get("has_subset_hint"))
                cat = classify_license_expression(declared)

                if (has_demo or cat == "non_commercial") and usage.commercial_use == "yes":
                    template["status"] = "confirmed_conflict"
                    template["risk"] = "high"
                    template["license"]["conditions"] = ["non_commercial_or_personal_use_only"]
                    template["license"]["scope_checked"] = True
                    template["missing_evidence"] = ["字体元数据标明个人/试玩/非商业用途限制，与当前商业使用冲突"]
                    template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
                    out_list.append(template)
                    continue

                if isinstance(wl, dict):
                    missing: list[str] = []
                    conditions: list[str] = ["retain_font_copyright_and_license"]
                    if not wl.get("source_url") or not wl.get("license"):
                        missing.append("字体白名单记录不完整（缺少官方来源 URL 或逐字体 LICENSE 字段）")
                    if not wl.get("version"):
                        missing.append("字体白名单缺少具体官方版本号（version）")
                    if not (wl.get("checked_at") or wl.get("reviewed_at")):
                        missing.append("字体白名单缺少审核日期（checked_at/reviewed_at）")
                    for bool_field in ("commercial_use", "redistribution_allowed", "embedding_allowed", "modification_allowed"):
                        if bool_field in wl and wl[bool_field] is not None and not isinstance(wl[bool_field], bool):
                            missing.append(f"字体白名单字段 {bool_field} 类型无效（必须为布尔值 true/false）")
                    if usage.commercial_use == "yes":
                        if wl.get("commercial_use") is False:
                            template["status"] = "confirmed_conflict"
                            template["risk"] = "high"
                            template["missing_evidence"] = ["白名单明确标明该字体不允许商业使用"]
                            template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
                            out_list.append(template)
                            continue
                        if wl.get("commercial_use") is not True:
                            missing.append("字体白名单未显式确认允许商业使用（commercial_use != true）")
                    if usage.distribution == "distribution":
                        if wl.get("redistribution_allowed") is False or wl.get("embedding_allowed") is False:
                            template["status"] = "confirmed_conflict"
                            template["risk"] = "high"
                            template["missing_evidence"] = ["白名单标明该字体限制嵌入或对外再分发"]
                            template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
                            out_list.append(template)
                            continue
                        if wl.get("redistribution_allowed") is not True:
                            missing.append("对外分发字体文件需白名单显式确认 redistribution_allowed == true")
                    if usage.modifications == "yes":
                        if wl.get("modification_allowed") is False:
                            template["status"] = "confirmed_conflict"
                            template["risk"] = "high"
                            template["missing_evidence"] = ["白名单明确禁止修改或子集化该字体"]
                            template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
                            out_list.append(template)
                            continue
                        if wl.get("modification_allowed") is not True and not wl.get("reserved_font_name"):
                            missing.append("修改或子集化字体需白名单显式确认 modification_allowed == true")
                    region_gap = _check_string_list_scope(
                        usage.regions,
                        wl.get("regions"),
                        "地区",
                        {"global", "worldwide", "*"},
                        require_explicit=True,
                    )
                    if region_gap:
                        missing.append(region_gap.replace("授权台账", "字体白名单"))
                    platform_gap = _check_string_list_scope(
                        usage.platforms,
                        wl.get("platforms"),
                        "平台",
                        {"all", "global", "*"},
                        require_explicit=True,
                    )
                    if platform_gap:
                        missing.append(platform_gap.replace("授权台账", "字体白名单"))
                    if wl.get("reserved_font_name"):
                        conditions.append(f"reserved_font_name:{wl['reserved_font_name']}")
                        if usage.modifications == "yes" or has_subset:
                            missing.append(
                                f"字体存在 Reserved Font Name（{wl['reserved_font_name']}），修改或子集化版本不得沿用保留字体名"
                            )
                    if usage.commercial_use == "unknown":
                        missing.append("未明确是否商业使用（commercial_use=unknown），无法完成授权范围最终核验")

                    template["license"]["conditions"] = conditions
                    if not missing:
                        template["status"] = "verified_license"
                        template["risk"] = "low"
                        template["license"]["concluded"] = wl.get("license")
                        template["license"]["scope_checked"] = True
                        template["missing_evidence"] = []
                        template["recommendations"] = [
                            "字体文件哈希已匹配逐字体审核白名单；对外分发字体文件时请随附官方 LICENSE 与版权声明"
                        ]
                    else:
                        template["status"] = "needs_information"
                        template["risk"] = "medium"
                        template["missing_evidence"] = missing
                        template["recommendations"] = [SAFE_OPEN_FONT_RECOMMENDATIONS]
                    out_list.append(template)
                    continue

                # Not in verified per-font SHA-256 whitelist: NEVER auto-verify even if nameID 13 mentions OFL/Apache
                catalog_match = ev.get("builtin_font_catalog_match") if isinstance(ev.get("builtin_font_catalog_match"), dict) else None
                commercial_foundry_hit = bool(ev.get("commercial_foundry_hit"))

                missing_items: list[str] = ["字体文件 SHA-256 未命中已审核开放字体白名单"]
                if not declared:
                    missing_items.append("字体 name 表缺少 nameID 13 许可说明字段")
                if has_demo:
                    missing_items.append("字体元数据含 personal use / demo 限制提示")
                if has_subset:
                    missing_items.append("字体存在子集化或转换痕迹，需重新核验原版许可与 Reserved Font Name")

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
                        f"请提供向 {catalog_match.get('label')} 取得的书面商业授权合同（覆写对应使用平台/嵌入方式），或立即替换为开放字体",
                        SAFE_OPEN_FONT_RECOMMENDATIONS,
                    ]
                    out_list.append(template)
                    continue

                if catalog_match:
                    missing_items.append(
                        f"命中内置参考字库词典（{catalog_match.get('label')}，参考许可 {catalog_match.get('reference_license')}）：{catalog_match.get('note')}"
                    )

                template["status"] = (
                    "candidate_match"
                    if ((declared and not has_demo and cat == "permissive") or catalog_match is not None)
                    else "needs_information"
                )
                template["risk"] = "medium" if (usage.commercial_use == "yes" or has_demo) else "needs_evidence"
                template["missing_evidence"] = missing_items
                template["recommendations"] = [
                    "核验官方发布来源 URL、具体版本 SHA-256 与官方 LICENSE 后写入 --font-whitelist",
                    SAFE_OPEN_FONT_RECOMMENDATIONS,
                ]
                out_list.append(template)
            evaluated_map[asset_key] = out_list
        return WorkspaceDetectorResult(
            raw=result.raw,
            findings_by_asset=evaluated_map,
            derived_assets=result.derived_assets,
            failed_asset_ids=result.failed_asset_ids,
            errors=result.errors,
            warnings=result.warnings,
        )
