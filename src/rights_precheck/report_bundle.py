"""Human-first, risk-first Markdown review report folder generator.

Produces a concise, scannable, self-contained Markdown directory:
  <bundle_dir>/
  ├── README.md                    # Plain-language release decisions and next steps
  ├── details.md                   # Per-asset decisions, evidence, and inline image previews
  ├── ai-review.md                 # AI triage conclusions AT THE TOP + compact gray-area review queue
  ├── appendix/
  │   └── audit-metadata.md        # Detector execution matrix, coverage, usage context, errors & CLI cmds
  ├── evidence/                    # Bounded copies of visual evidence images (relative links never break)
  ├── review-queue.csv             # Spreadsheet review checklist (feeds back into `waiver apply`)
  └── web-search-queries.json      # Offline-generated follow-up search query queue
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from html import escape
import json
import os
from pathlib import Path
import re
import shutil
from typing import Any
from urllib.parse import quote
import uuid

from . import __version__
from .governance import VALID_WAIVER_STATUSES
from .models import Asset, ErrorRecord, Finding, UsageContext
from .report import _cell, _format_evidence_summary, _format_location

MAX_EVIDENCE_IMAGES = 30
MAX_EVIDENCE_IMAGE_BYTES = 5 * 1024 * 1024
MAX_PROJECT_REFERENCE_ROWS = 200
_SAFE_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".svg"})

_RISK_ORDER = {
    "high": 0,
    "medium": 1,
    "needs_evidence": 2,
    "not_assessable": 3,
    "low": 4,
}

_METHOD_LABELS: dict[str, str] = {
    "lockfile_transitive_dependencies": "第三方依赖许可",
    "lockfile_parse": "锁文件解析异常",
    "package_manifest_declaration": "包清单许可",
    "license_file_declaration": "许可证文件",
    "spdx_header_declaration": "源码许可头",
    "scancode_license_scan": "开源代码许可",
    "scancode_scan_error": "源码扫描异常",
    "reuse_spdx_declaration": "SPDX 声明",
    "reuse_bad_licenses": "无效 SPDX 许可",
    "reuse_deprecated_licenses": "已废弃 SPDX 许可",
    "reuse_read_error": "REUSE 读取异常",
    "workspace_declaration_conflict": "仓库许可冲突",
    "workspace_license_presence": "缺根目录 LICENSE",
    "workspace_mixed_license_inventory": "多协议混用盘点",
    "apache_notice_check": "Apache NOTICE 声明",
    "reuse_missing_file_declaration": "缺版权/SPDX头",
    "reuse_missing_license_texts": "缺 LICENSES 文本",
    "manifest_parse": "清单解析异常",
    "icon_cdn_reference": "图标库 CDN 引用",
    "icon_css_class_reference": "图标样式引用",
    "icon_code_import": "图标库代码引入",
    "icon_iconify_reference": "Iconify 图标引用",
    "icon_package_declaration": "图标包依赖",
    "icon_package_dependency": "图标包依赖",
    "icon_static_asset_reference": "本地图标素材",
    "icon_svg_embedded_license": "SVG 图标许可",
    "icon_svg_header_inspection": "SVG 图标头声明",
    "icon_svg_library_signature": "SVG 图标库特征",
    "icon_brand_trademark_notice": "第三方商标风险",
    "article_license_declaration": "文档/文章许可",
    "article_missing_declaration": "文档缺少声明",
    "article_citation_check": "长引文缺出处",
    "article_extraction": "文档解析异常",
    "article_text_similarity": "文本查重相似",
    "article_embedded_media_inventory": "文档内嵌素材",
    "document_embedded_font_reference": "文档商业字体引用",
    "subtitle_timeline_parse": "字幕时间轴解析",
    "image_stock_watermark": "画面水印 / 图库来源",
    "image_face_presence_notice": "自然人肖像权",
    "image_metadata_and_rights": "图片来源与授权",
    "image_decode": "图片解码失败",
    "image_near_duplicate": "图片近重复",
    "image_exact_duplicate": "图片完全重复",
    "font_file_rights_check": "字库文件授权",
    "font_file_parse": "字库解析失败",
    "screen_font_glyph_match": "画面文字/字形",
    "screen_artistic_text_detected": "画面艺术字",
    "screen_font_inspect_error": "画面字体检测异常",
    "audio_lyrics_song_match": "歌曲/歌词版权",
    "audio_music_recognition": "音乐识别版权",
    "audio_acoustid_fingerprint": "音频指纹识别",
    "audio_probe": "音频解码失败",
    "audio_rights_precheck": "音频/同步权",
    "audio_local_fingerprint_duplicate": "音频指纹重复",
    "video_cross_media_dispatch": "视频拆包流转",
    "video_probe": "视频解码失败",
    "editing_project_inventory": "剪辑工程引用清单",
    "editing_project_missing_media": "工程缺失媒体",
    "editing_project_unread_media": "工程媒体未读取",
    "editing_project_timeline_audio": "工程配乐同步权",
    "editing_project_library_assets": "素材库资源授权",
    "editing_project_font_reference": "工程字体引用",
    "editing_project_unreadable_project": "工程无法解析",
    "photoshop_inventory": "Photoshop 工程盘点",
    "photoshop_font_reference": "Photoshop 文字图层字体",
    "photoshop_smart_object_reference": "Photoshop 智能对象",
    "photoshop_inspection_incomplete": "Photoshop 检查不完整",
}


def _atomic_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def _human_method_label(finding: Finding) -> str:
    if finding.method == "image_stock_watermark":
        cat = str((finding.evidence or {}).get("watermark_category") or "stock_agency")
        if cat == "platform_repost":
            return "平台搬运水印"
        if cat == "generic_proof_or_tiled":
            return "防盗/平铺水印"
        return "商业图库水印" if (finding.evidence or {}).get("watermark_pixel_detected") else "图库元数据署名"
    return _METHOD_LABELS.get(finding.method, finding.method)


def _is_waived(finding: Finding) -> bool:
    return (
        finding.review_status in VALID_WAIVER_STATUSES
        or (isinstance(finding.evidence, dict) and finding.evidence.get("waiver_status") == "applied")
    )


def _is_context_only(finding: Finding) -> bool:
    return isinstance(finding.evidence, dict) and finding.evidence.get("changed_only_context_only") is True


def _short(text: str, limit: int = 86) -> str:
    cleaned = " ".join(str(text or "").split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1] + "…"


def _table_inline(text: str) -> str:
    """Escape pipes and newlines for Markdown table cells while preserving intentional inline code/bold."""
    return str(text or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _resolve_candidate_image_path(
    raw_path: str,
    *,
    run_dir: Path | None,
    input_root: Path | None,
) -> Path | None:
    if not raw_path or not isinstance(raw_path, str):
        return None
    p = Path(raw_path)
    candidates: list[Path] = []
    if p.is_absolute():
        candidates.append(p)
    else:
        if run_dir is not None:
            candidates.append(run_dir / p)
            candidates.append(run_dir.parent.parent / p)
        if input_root is not None:
            candidates.append(input_root / p)
    for cand in candidates:
        try:
            if cand.exists() and cand.is_file() and not cand.is_symlink():
                if cand.suffix.lower() in _SAFE_IMAGE_EXTS and cand.stat().st_size <= MAX_EVIDENCE_IMAGE_BYTES:
                    return cand
        except OSError:
            continue
    return None


def _index_archived_evidence(run_dir: Path | None) -> tuple[dict[str, Path], dict[str, Path]]:
    """Index previously archived evidence images under `<run_dir>/report/evidence/` by SHA-256 and suffix."""
    by_sha: dict[str, Path] = {}
    by_suffix: dict[str, Path] = {}
    if run_dir is None:
        return by_sha, by_suffix
    archived_dir = run_dir / "report" / "evidence"
    if not archived_dir.is_dir():
        return by_sha, by_suffix
    for cand in sorted(archived_dir.iterdir()):
        try:
            if not cand.is_file() or cand.is_symlink():
                continue
            if cand.suffix.lower() not in _SAFE_IMAGE_EXTS or cand.stat().st_size > MAX_EVIDENCE_IMAGE_BYTES:
                continue
            raw = cand.read_bytes()
        except OSError:
            continue
        digest = hashlib.sha256(raw).hexdigest()
        by_sha.setdefault(digest, cand)
        # Stored names look like `01_<sha8>_<stem><ext>`; index the `<stem><ext>` tail too.
        parts = cand.name.split("_", 2)
        if len(parts) == 3 and parts[2]:
            by_suffix.setdefault(parts[2].lower(), cand)
        by_suffix.setdefault(cand.name.lower(), cand)
    return by_sha, by_suffix


def _expected_sha256(asset: Asset | None) -> str | None:
    if asset is None or not isinstance(asset.content_id, str):
        return None
    if asset.content_id.startswith("sha256:") and len(asset.content_id) == 71:
        return asset.content_id.split(":", 1)[1].lower()
    return None


def _copy_evidence_images(
    bundle_dir: Path,
    findings: list[Finding],
    assets_by_id: dict[str, Asset],
    asset_paths_by_id: dict[str, Path],
    *,
    run_dir: Path | None,
    input_root: Path | None,
) -> tuple[dict[str, list[dict[str, str]]], dict[str, list[str]]]:
    """Copy bounded visual evidence images into `<bundle_dir>/evidence/`.

    Returns `(finding_id -> [{rel, label, primary}], finding_id -> [missing_notice])`.
    When re-exporting an older run, archived evidence copies under `<run_dir>/report/evidence/`
    take precedence and any fallback read is verified against `asset.content_id` so replaced
    source images can never be attached to stale findings.
    """
    evidence_dir = bundle_dir / "evidence"
    archived_by_sha, archived_by_suffix = _index_archived_evidence(run_dir)
    copied_by_key: dict[str, str] = {}
    written_names: set[str] = set()
    by_finding: dict[str, list[dict[str, str]]] = {}
    missing_by_finding: dict[str, list[str]] = {}
    copied_count = 0

    def _note_missing(fid: str, message: str) -> None:
        notes = missing_by_finding.setdefault(fid, [])
        if message not in notes:
            notes.append(message)

    def _register_image(
        fid: str,
        src_path: Path,
        label: str,
        *,
        primary: bool = False,
        expected_sha256: str | None = None,
    ) -> str:
        """Returns `'ok'`, `'mismatch'`, `'unreadable'`, or `'capped'`."""
        nonlocal copied_count
        try:
            raw = src_path.read_bytes()
        except OSError:
            return "unreadable"
        if len(raw) > MAX_EVIDENCE_IMAGE_BYTES:
            return "unreadable"
        actual_sha = hashlib.sha256(raw).hexdigest()
        if expected_sha256 and actual_sha != expected_sha256:
            return "mismatch"
        dedup_key = f"{actual_sha}:{src_path.suffix.lower()}"
        rel_name = copied_by_key.get(dedup_key)
        if rel_name is None:
            if copied_count >= MAX_EVIDENCE_IMAGES:
                return "capped"
            sha8 = actual_sha[:8]
            safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", src_path.stem)[:40] or "img"
            ext = src_path.suffix.lower()
            copied_count += 1
            rel_name = f"{copied_count:02d}_{sha8}_{safe_stem}{ext}"
            evidence_dir.mkdir(parents=True, exist_ok=True)
            (evidence_dir / rel_name).write_bytes(raw)
            copied_by_key[dedup_key] = rel_name
            written_names.add(rel_name)
        entries = by_finding.setdefault(fid, [])
        rel_posix = f"evidence/{rel_name}"
        if not any(e["rel"] == rel_posix for e in entries):
            entries.append({"rel": rel_posix, "label": label, "primary": "1" if primary else "0"})
        return "ok"

    # Copy high-value full images first (watermarks & faces), then primary screen-font crops
    ordered = sorted(
        findings,
        key=lambda f: (
            0 if f.method == "image_stock_watermark" else (1 if f.method == "image_face_presence_notice" else 2),
            _RISK_ORDER.get(f.risk, 9),
        ),
    )
    for finding in ordered:
        ev = finding.evidence or {}
        if finding.method in {"image_stock_watermark", "image_face_presence_notice"}:
            asset = assets_by_id.get(finding.asset_id)
            expected_sha = _expected_sha256(asset)
            lbl = "水印证据原图" if finding.method == "image_stock_watermark" else "含人脸原图"

            # 1. Prefer immutable archived copy from the original run's report/evidence/
            candidate_paths: list[Path] = []
            if expected_sha and expected_sha in archived_by_sha:
                candidate_paths.append(archived_by_sha[expected_sha])

            # 2. Fallback to live/derived paths ONLY if hash matches expected_sha
            src = asset_paths_by_id.get(finding.asset_id)
            if src is not None:
                resolved = _resolve_candidate_image_path(str(src), run_dir=run_dir, input_root=input_root)
                if resolved is not None:
                    candidate_paths.append(resolved)
            if asset is not None:
                local_ext = (asset.metadata or {}).get("local_extracted_path")
                if isinstance(local_ext, str) and local_ext:
                    resolved = _resolve_candidate_image_path(local_ext, run_dir=run_dir, input_root=input_root)
                    if resolved is not None:
                        candidate_paths.append(resolved)
                if input_root is not None:
                    resolved = _resolve_candidate_image_path(asset.path, run_dir=run_dir, input_root=input_root)
                    if resolved is not None:
                        candidate_paths.append(resolved)

            attached = False
            saw_mismatch = False
            seen_cand: set[str] = set()
            for cand in candidate_paths:
                key = str(cand.resolve())
                if key in seen_cand:
                    continue
                seen_cand.add(key)
                outcome = _register_image(
                    finding.finding_id,
                    cand,
                    lbl,
                    primary=True,
                    expected_sha256=expected_sha,
                )
                if outcome in {"ok", "capped"}:
                    attached = True
                    break
                if outcome == "mismatch":
                    saw_mismatch = True

            if not attached:
                if saw_mismatch:
                    _note_missing(
                        finding.finding_id,
                        "原扫描归档的视觉证据副本缺失，且当前原路径图片哈希已变化（与原扫描记录不符）；已拒绝附带新图，避免用替换后的图片匹配旧结论。",
                    )
                else:
                    _note_missing(
                        finding.finding_id,
                        "原扫描视觉证据图片已缺失，无法在本次报告中附带预览图。",
                    )
        elif finding.detector == "screen_font_inspect":
            raw_crops = list((ev.get("crop_paths") or [])[:4])
            missing_crops = 0
            for idx, cp in enumerate(raw_crops, start=1):
                resolved = _resolve_candidate_image_path(str(cp), run_dir=run_dir, input_root=input_root)
                if resolved is None:
                    cp_name = Path(str(cp)).name.lower()
                    resolved = archived_by_suffix.get(cp_name)
                if resolved is not None:
                    outcome = _register_image(finding.finding_id, resolved, f"画面文字截图 #{idx}", primary=(idx == 1))
                    if outcome == "unreadable":
                        missing_crops += 1
                else:
                    missing_crops += 1
            if raw_crops and missing_crops == len(raw_crops):
                _note_missing(
                    finding.finding_id,
                    "原扫描保存的画面文字裁剪截图已缺失，无法在本次报告中附带预览图。",
                )

    # Remove stale evidence images left over from previous scans in the same bundle directory
    if evidence_dir.is_dir():
        for existing in list(evidence_dir.iterdir()):
            if existing.is_file() and existing.name not in written_names:
                try:
                    existing.unlink()
                except OSError:
                    pass

    return by_finding, missing_by_finding


def _format_bundle_evidence_summary(
    finding: Finding,
    evidence_map: dict[str, list[dict[str, str]]],
) -> str:
    if finding.detector == "screen_font_inspect":
        ev = finding.evidence or {}
        parts: list[str] = []
        top_candidates = ev.get("top_candidates") or []
        cands = [
            f"{c.get('display_name') or c.get('family')}({c['raw_score']:.2f})"
            for c in top_candidates[:3]
            if isinstance(c, dict) and (c.get("display_name") or c.get("family")) and isinstance(c.get("raw_score"), (int, float))
        ]
        anchor = ev.get("commercial_negative_anchor")
        if isinstance(anchor, dict) and anchor.get("display_name"):
            parts.append(
                f"疑似商业系统字={anchor['display_name']}({float(anchor.get('score') or 0.0):.2f})"
            )
        if cands:
            parts.append("候选=" + ", ".join(cands))
        if ev.get("artistic_text_detected") is True:
            parts.append("含艺术字/特效")
        bundle_imgs = evidence_map.get(finding.finding_id) or []
        if bundle_imgs:
            parts.append(f"截图×{len(bundle_imgs)}")
        return " / ".join(parts) or "画面文字待人工核验"
    return _format_evidence_summary(finding)


def _format_usage_summary(context: UsageContext | dict[str, Any] | None) -> str:
    if context is None:
        return "未提供"
    d = context.to_dict() if hasattr(context, "to_dict") else dict(context)
    comm = {"yes": "商用", "no": "非商用", "unknown": "商用未明"}.get(str(d.get("commercial_use", "unknown")), str(d.get("commercial_use")))
    dist = {"public": "公开发布", "distribution": "对外分发", "internal": "内部使用", "unknown": "分发未明"}.get(str(d.get("distribution", "unknown")), str(d.get("distribution")))
    mods = {"yes": "允许修改", "no": "不修改", "unknown": "修改未明"}.get(str(d.get("modifications", "unknown")), str(d.get("modifications")))
    platforms = "/".join(d.get("platforms") or []) or "未指定平台"
    regions = "/".join(d.get("regions") or []) or "未指定地区"
    net = "允许联网" if d.get("allow_external_services") else "纯离线"
    return f"{comm} · {dist} · {mods} · {regions}/{platforms} · {net}"


def _one_line_issue(finding: Finding) -> str:
    """Return a concise, human-friendly one-line explanation of why this finding matters."""
    ev = finding.evidence or {}
    lic = finding.license or {}
    if finding.detector == "screen_font_inspect":
        anchor = ev.get("commercial_negative_anchor")
        if isinstance(anchor, dict) and anchor.get("verdict_kind") == "commercial_strong_hit":
            return (
                f"画面字形高度疑似本机系统商业字库 **{anchor.get('display_name')}**（{anchor.get('foundry')}，"
                f"相似度 {float(anchor.get('score') or 0.0):.2f}），商用前须核验授权或替换免费商用字体"
            )
        if isinstance(anchor, dict) and anchor.get("verdict_kind") == "commercial_suppresses_free":
            return (
                f"画面字形更接近系统商业字库 **{anchor.get('display_name')}**（{float(anchor.get('score') or 0.0):.2f}），"
                "已抑制免费字体具名候选，请核对设计源文件"
            )
    if finding.method == "image_stock_watermark":
        agencies = " / ".join(str(a) for a in (ev.get("agencies") or [])[:3]) or "未知水印方"
        if ev.get("watermark_pixel_detected"):
            return f"画面检出 **{agencies}** 水印"
        return f"元数据标注 **{agencies}** 商业来源"
    if finding.method == "image_face_presence_notice":
        return "画面检测到人脸（自然人肖像权风险）"
    if finding.method == "font_file_rights_check":
        ref_name = ev.get("candidate_reference_name")
        if ev.get("commercial_foundry_hit") and ref_name:
            return f"发现商业字库线索 **{ref_name}**，需要核对本次用法的授权"
        if finding.status == "verified_license":
            return f"已核验白名单许可 `{lic.get('concluded') or lic.get('detected')}`"
    if finding.method == "lockfile_transitive_dependencies":
        bad = [
            f"{p.get('name')}({p.get('license')})"
            for p in ([*(ev.get("high_risk_packages") or []), *(ev.get("copyleft_packages") or [])])[:3]
            if isinstance(p, dict) and p.get("name") and p.get("license")
        ]
        if bad:
            return f"传递依赖含受限许可：{', '.join(bad)}"
    if finding.method == "article_text_similarity":
        score = ev.get("raw_score")
        target = Path(str((finding.candidate or {}).get("title") or (finding.candidate or {}).get("source_url") or "")).name
        return f"与 `{target or '参考来源'}` 高度相似（匹配度 {score}）"
    if finding.method in {"audio_lyrics_song_match", "audio_music_recognition"}:
        songs = ev.get("matched_songs") or []
        if songs and isinstance(songs[0], dict) and songs[0].get("title"):
            s = songs[0]
            art = f"-{s['artist']}" if s.get("artist") else ""
            return f"命中受限歌曲《{s['title']}》{art}（缺商业授权）"
    if finding.method == "icon_brand_trademark_notice":
        brands = ", ".join(str(b) for b in (ev.get("brand_names") or [])[:3])
        return f"涉及第三方品牌商标（{brands or '知名品牌'}）"
    if finding.method in {"photoshop_inventory", "photoshop_font_reference"}:
        return _format_evidence_summary(finding)
    if finding.method == "editing_project_unreadable_project":
        app_label = str(ev.get("app_label") or "")
        if ev.get("parse_status") == "encrypted":
            return "草稿已加密，读不出时间轴（剪映 6.0+ 每次保存都会加密）"
        if ev.get("parse_status") == "unsupported_format":
            return f"{app_label}的工程为私有格式，当前不解析"
        return {
            "corrupted": "工程文件已损坏，或来自尚未适配的软件版本",
            "too_large": "工程解压后超过解析上限",
            "unsafe_xml": "工程 XML 含内部实体声明，已拒绝解析",
        }.get(str(ev.get("parse_status")), "解析工程时出现未预期的错误")
    if finding.method in {"spdx_header_declaration", "scancode_license_scan", "reuse_spdx_declaration", "article_license_declaration", "license_file_declaration"}:
        expr = lic.get("detected") or lic.get("declared")
        if expr:
            short_expr = _short(str(expr), 68)
            if finding.status == "confirmed_conflict":
                return f"许可 `{short_expr}` 与当前场景冲突"
            if finding.risk == "high":
                return f"检出受限/高风险许可 `{short_expr}`"
            if finding.status == "verified_license" or finding.risk == "low":
                return f"声明许可 `{short_expr}`"
            return f"检出待核验许可 `{short_expr}`"
    if finding.missing_evidence:
        return _short(finding.missing_evidence[0], 78)
    if finding.recommendations:
        return _short(finding.recommendations[0], 78)
    return _human_method_label(finding)


def _publication_decision(finding: Finding) -> str:
    if finding.status == "confirmed_conflict":
        return "当前用法与许可冲突"
    if finding.risk == "high":
        return "先别用，等核实"
    return "先补材料或核对来源"


_PLAIN_GUIDANCE = {
    "font_file_rights_check": ("目前无法确认这款字体能按本次方式使用", "拿出覆盖这次用法的字体授权，或换成已确认可用的字体"),
    "image_metadata_and_rights": ("这张图的原始出处或使用许可还没核实", "找原始发布页和授权记录，找不到就换图"),
    "icon_brand_trademark_notice": ("这个图标带有第三方品牌标识", "核对品牌使用规则，或换成不含品牌的图标"),
    "audio_rights_precheck": ("还没确认这段录音和曲子都能按本次方式使用", "分别核对录音和曲子的授权，或换成已获授权的音频"),
    "article_embedded_media_inventory": ("网页里还有单独引用的图片或音视频", "逐个找原始出处和使用许可"),
    "article_missing_declaration": ("这段内容没找到清楚的来源或使用许可", "确认是自己写的、获得了授权，或补上原始出处和许可"),
    "workspace_license_presence": ("项目根目录没有找到许可全文", "核实项目用的许可，补上完整的许可文件"),
    "workspace_mixed_license_inventory": ("项目里不同文件写了不同的许可", "确认每份许可管哪些文件，以及它们能否一起发布"),
    "package_manifest_declaration": ("项目引用了第三方依赖，部分许可还未核实", "核对实际要发布的依赖及其许可，保留必要的版权说明"),
    "screen_font_glyph_match": ("脚本圈出疑似文字，字样和字体还没确认", "先看截图确认是不是文字，再决定是否需要查字体授权"),
    "screen_artistic_text_detected": ("这块画面像艺术字或特效标题，字体还没确认", "查看截图，确认实际用了哪款字体和有没有授权"),
    "editing_project_missing_media": ("工程里有素材在这台电脑上找不到", "找回或重新挂载这些素材后复扫，或导出成片后扫描成片"),
    "editing_project_unread_media": (
        "工程引用的素材还没读取（在扫描目录之外或不可安全访问）",
        "扫描自己的工程时加 --follow-project-media，或把扫描范围扩大到素材目录；审外部交付的工程时按清单人工核对",
    ),
    "editing_project_library_assets": ("工程用了剪辑软件素材库里的音乐或素材", "在素材库里逐个确认它允许商用、并允许发布到目标平台"),
    "editing_project_unreadable_project": ("这个工程文件读不出时间轴", "按建议改用可读的工程，或导出成片后再扫描"),
    "editing_project_font_reference": ("工程里的字幕或文字用了还没核实授权的字体", "逐个确认字体的商用授权，或换成已确认可用的字体"),
    "editing_project_timeline_audio": ("工程时间轴上的音频会和画面一起使用", "确认录音、词曲和音画同步授权都覆盖这次发布"),
    "editing_project_inventory": (
        "工程引用的素材没有全部进入检测",
        "先按清单让缺失或未读取的素材可读并复扫，再逐个核对已进入检测的素材",
    ),
}


def _plain_guidance(finding: Finding) -> tuple[str, str]:
    if finding.status == "confirmed_conflict":
        conditions = finding.license.get("conditions") or []
        restrictions = {
            "non_commercial_restriction": "商用",
            "no_derivatives_restriction": "修改后发布",
        }
        blocked = [label for key, label in restrictions.items() if key in conditions]
        reason = _one_line_issue(finding)
        if blocked == ["商用"]:
            reason = "许可只允许非商业使用，这次按商用检查"
        elif blocked:
            reason = f"现有许可对{'和'.join(blocked)}有限制，和这次用法冲突"
        return reason, "改成许可允许的用法，拿到额外授权，或换掉这项素材"
    if finding.detector == "screen_font_inspect":
        anchor = (finding.evidence or {}).get("commercial_negative_anchor")
        if isinstance(anchor, dict) and anchor.get("verdict_kind") == "commercial_strong_hit":
            return (
                f"画面文字字形高度疑似系统商业字库 {anchor.get('display_name')}",
                "核对原始排版工程与商业字库授权，无授权时替换为开源/免费商用字体",
            )
        if isinstance(anchor, dict) and anchor.get("verdict_kind") == "commercial_suppresses_free":
            return (
                f"画面文字字形接近系统商业字库 {anchor.get('display_name')}，未按免费字体放行",
                "结合完整截图与原始工程核对实际使用字体并确认商用授权",
            )
    if finding.method == "image_stock_watermark":
        if finding.evidence.get("watermark_pixel_detected"):
            return "图片上有疑似水印", "找到有使用许可的原图，或换一张来源清楚的图"
        return "图片附带的信息写有图库来源", "核对该版本的下载来源和授权凭证，或换一张来源清楚的图"
    if finding.method in {"spdx_header_declaration", "reuse_spdx_declaration", "scancode_license_scan", "license_file_declaration"}:
        expression = finding.license.get("detected") or finding.license.get("declared")
        if expression and finding.risk == "high":
            action = "核对许可是否允许这次用法，确认前先移除或换掉这段代码"
            if finding.method == "license_file_declaration":
                action = "核对这份许可覆盖的文件，确认前先暂停发布这些文件"
            return (
                f"许可里有使用限制（{_short(str(expression), 68)}）",
                action,
            )
        return "找到了许可声明，适用范围还需确认", "查原始项目的许可全文，确认它是否覆盖这个文件和这次用法"
    if finding.method in {"editing_project_unreadable_project", "editing_project_inventory"}:
        # The generic wording hides the cause; readers of the one-page summary need the specific one.
        return _one_line_issue(finding), _PLAIN_GUIDANCE[finding.method][1]
    if guidance := _PLAIN_GUIDANCE.get(finding.method):
        return guidance
    return _one_line_issue(finding), "查看详细证据，核对问题后再决定是否使用"


_PROJECT_ASSET_IDS = frozenset({"workspace", "__workspace__"})


def _describe_group_count(groups: list[dict[str, Any]]) -> str:
    project_count = sum(group["asset_id"] in _PROJECT_ASSET_IDS for group in groups)
    asset_count = len(groups) - project_count
    if not project_count:
        return f"{asset_count} 个素材"
    project_label = f"{project_count} 组项目级发现"
    if not asset_count:
        return project_label
    return f"{asset_count} 个素材、{project_label}"


def _owning_video(asset: Asset | None, assets_by_id: dict[str, Asset]) -> Asset | None:
    visited: set[str] = set()
    while asset is not None and asset.asset_id not in visited:
        if asset.kind == "video":
            return asset
        visited.add(asset.asset_id)
        asset = assets_by_id.get(asset.parent_asset_id or "")
    return None


def _video_element(asset: Asset, finding: Finding) -> str:
    if asset.kind == "image":
        if finding.detector == "screen_font_inspect" or finding.method in {"screen_font_glyph_match", "screen_artistic_text_detected"}:
            return "画面文字或字体"
        return {
            "image_stock_watermark": "画面水印",
            "image_face_presence_notice": "画面中的人物",
            "image_metadata_and_rights": "画面素材",
        }.get(finding.method, "视频画面")
    if asset.kind == "audio":
        label = {"music_bgm": "配乐候选", "narration_speech": "解说音轨", "mixed_original": "原始音轨"}.get(
            asset.metadata.get("audio_role"), "音轨"
        )
    elif (asset.container_path or "").startswith("stream:subtitle:"):
        label = "位图字幕" if asset.metadata.get("ocr_timing_basis") == "sampled_frame_pts" else "字幕"
    elif asset.metadata.get("source_role") == "narration_speech_transcript":
        label = "解说词"
    else:
        label = "视频整体" if asset.kind == "video" else "视频内嵌素材"
    stream = asset.metadata.get("stream_index")
    return f"{label}（流 {stream}）" if type(stream) is int and stream >= 0 else label


def _video_clock(milliseconds: int) -> str:
    seconds, fraction = divmod(milliseconds, 1000)
    minutes, seconds = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    clock = f"{minutes:02d}:{seconds:02d}"
    if hours:
        clock = f"{hours:02d}:{clock}"
    return f"{clock}.{fraction:03d}" if fraction else clock


def _video_range(location: dict[str, Any]) -> tuple[int, int] | None:
    start, end = location.get("start_ms"), location.get("end_ms")
    if type(start) is int and type(end) is int and 0 <= start < end:
        return start, end
    return None


def _video_timing(asset: Asset, finding: Finding) -> tuple[int | None, str]:
    location = finding.location or {}
    asset_location = asset.location or {}
    if asset.kind == "image":
        frame_ms = asset_location.get("start_ms") if asset_location.get("start_ms") == asset_location.get("end_ms") else None
        for pts in (location.get("pts_ms"), asset.metadata.get("pts_ms"), frame_ms):
            if type(pts) is int and pts >= 0:
                return pts, f"{_video_clock(pts)}（单帧）"
        return None, "未定位到具体画面"

    span = _video_range(location)
    coverage = _video_range(asset_location)
    if span and coverage:
        # Extracted audio can have a small codec padding beyond the video duration.
        start, end = max(span[0], coverage[0]), min(span[1], coverage[1])
        span = (start, end) if start < end else None
    if span:
        start, end = span
        qualifier = "（整轨检查，未定位具体片段）" if finding.method == "audio_rights_precheck" else ""
        if finding.method in {"audio_music_recognition", "audio_acoustid_fingerprint"}:
            qualifier = "（识别窗口）"
    elif coverage:
        start, end = coverage
        qualifier = "（检查范围，具体片段未定位）"
    else:
        return None, "未定位到具体片段"
    return start, f"{_video_clock(start)}–{_video_clock(end)}{qualifier}"


_REFERENCE_KIND_LABELS = {
    "video": "视频", "audio": "音频", "image": "图片", "font": "字体", "subtitle": "字幕",
    "photoshop": "Photoshop 工程",
    "unsupported_media": "专业机格式", "nested_project": "嵌套工程", "graphics": "AE 工程 / 模板", "other": "其它文件",
}
_REFERENCE_ROLE_LABELS = {
    "footage": "素材", "photo": "图片", "music": "配乐", "library_music": "素材库音乐", "sfx": "音效",
    "extracted_audio": "分离音频", "voice_recording": "录音", "audio": "音频", "font": "字体",
    "subtitle": "字幕", "media": "引用", "nested_project": "作为素材的工程", "graphics": "图形文字",
}
MAX_PROJECT_FONT_ROWS = 200
_TEXT_SOURCE_LABELS = {
    "text_layer": "文字图层", "caption": "字幕", "legacy_title": "旧版标题", "template_control": "模板文字",
    "after_effects": "AE 文字图层", "mogrt": "模板文字图层", "aegraphic": "模板文字图层",
}


def _reference_timeline(row: dict[str, Any]) -> str:
    if row.get("on_timeline") is False:
        return "未上时间轴"
    start, end = row.get("start_ms"), row.get("end_ms")
    if not (isinstance(start, int) and isinstance(end, int)):
        return "位置未知"
    span = _video_clock(start) if start == end else f"{_video_clock(start)}–{_video_clock(end)}"
    return f"{_cell(str(row.get('track') or '轨道'))} {span}"


def _project_reference_origin(asset: Asset | None) -> str:
    """Where media pulled out of an editing project really lives; the virtual `project#media/x` path cannot say."""
    meta = (asset.metadata if asset is not None else None) or {}
    if not meta.get("editing_project_role"):
        return ""
    app = {
        "premiere": "Premiere Pro", "jianying": "剪映", "capcut": "CapCut", "fcpxml": "FCPXML", "mlt": "MLT",
    }.get(str(meta.get("editing_project_app") or ""), "")
    placements = meta.get("timeline_placements")
    first = placements[0] if isinstance(placements, list) and placements and isinstance(placements[0], dict) else {}
    start, end = first.get("start_ms"), first.get("end_ms")
    if isinstance(start, int) and isinstance(end, int):
        span = _video_clock(start) if start == end else f"{_video_clock(start)}–{_video_clock(end)}"
        usage = f"时间轴 {_cell(str(first.get('track') or '轨道'))} {span}"
    elif meta.get("used_on_video_timeline") is False:
        usage = "未上时间轴"
    else:
        usage = "时间轴位置未知"
    origin = f"剪辑工程{f'（{app}）' if app else ''}引用的素材（{usage}）"
    location = str(meta.get("referenced_path_display") or "")
    return f"{origin}，原文件在 `{_cell(location)}`" if location else origin


def _project_reference_table(group: dict[str, Any]) -> list[str]:
    """Collapsible list of what an editing project pulls in. Only short paths appear here; full ones stay in JSON."""
    asset = group["asset"]
    if asset is None or asset.kind != "editing_project":
        return []
    inventory = next((f for f in group["findings"] if f.method == "editing_project_inventory"), None)
    evidence = (inventory.evidence if inventory else None) or {}
    references = [row for row in (evidence.get("references") or []) if isinstance(row, dict)]
    if not references:
        return []
    shown = references[:MAX_PROJECT_REFERENCE_ROWS]
    total = int(evidence.get("reference_count") or len(references))
    lines = [
        "",
        f"<details><summary>工程引用素材清单（共 {total} 条引用，列出 {len(shown)} 条）</summary>",
        "",
        "| 素材 | 类型 / 用途 | 位置 | 状态 | 时间轴 |",
        "|---|---|---|---|---|",
    ]
    for row in shown:
        kind = _REFERENCE_KIND_LABELS.get(str(row.get("kind")), str(row.get("kind")))
        role = _REFERENCE_ROLE_LABELS.get(str(row.get("role")), str(row.get("role")))
        usage = kind if role == kind else f"{kind} / {role}"
        lines.append(
            f"| `{_cell(str(row.get('name') or ''))}` | {_cell(usage)} | "
            f"{_cell(str(row.get('path') or ''))} | {_cell(str(row.get('status_text') or row.get('status') or ''))} | "
            f"{_reference_timeline(row)} |"
        )
    if total > len(shown):
        lines.extend(["", f"另有 {total - len(shown)} 条未列出，完整清单见 `findings.jsonl` 与 `raw/`。"])
    lines.extend([
        "",
        "状态说明：“已进入检测”的素材见各自的结果卡片；“本机缺失 / 未读取”的时间轴素材无法核验；"
        "“未上时间轴，未检测”的素材不会进入成片，剪入时间轴后需复扫；"
        "“已读取文字图层的字体”的是 AE 工程或图形模板，其字体见下方文字字体清单。",
        "",
        "</details>",
    ])
    return lines


def _font_usage_timeline(usage: dict[str, Any]) -> str:
    if usage.get("on_timeline") is False:
        return "未上时间轴"
    placements = [item for item in (usage.get("placements") or []) if isinstance(item, dict)]
    if not placements:
        return "无时间轴（独立的 AE 工程或模板）"
    first = placements[0]
    where = f"{_cell(str(first.get('sequence') or ''))} {_cell(str(first.get('track') or '轨道'))}".strip()
    start, end = first.get("start_ms"), first.get("end_ms")
    if isinstance(start, int) and isinstance(end, int):
        where += f" {_video_clock(start) if start == end else f'{_video_clock(start)}–{_video_clock(end)}'}"
    where = where or "—"
    if len(placements) <= 1:
        return where
    # Only the first few placements travel with a finding, so a full list is a floor and not a total.
    return f"{where}（{'至少 ' if len(placements) >= 8 else '共 '}{len(placements)} 处）"


def _project_font_table(group: dict[str, Any]) -> list[str]:
    """Collapsible list of the fonts used by on-screen text in an editing project or a graphics template."""
    asset = group["asset"]
    if asset is None or asset.kind != "editing_project":
        return []
    finding = next((f for f in group["findings"] if f.method == "editing_project_font_reference"), None)
    evidence = (finding.evidence if finding else None) or {}
    usages = [usage for usage in (evidence.get("font_usages") or []) if isinstance(usage, dict)]
    if not usages:
        return []
    commercial = {str(name) for name in (evidence.get("commercial_risk_fonts") or [])}
    shown = usages[:MAX_PROJECT_FONT_ROWS]
    total = int(evidence.get("font_usage_count") or len(usages))
    lines = [
        "",
        f"<details><summary>文字字体清单（共 {total} 处，列出 {len(shown)} 处）</summary>",
        "",
        "| 字体 | 样式 / 字号 | 用在 | 文案摘录 | 时间轴 |",
        "|---|---|---|---|---|",
    ]
    for usage in shown:
        display = str(usage.get("display") or usage.get("font") or "")
        if display in commercial:
            display = f"**{display}**"
        size = usage.get("size")
        style = " ".join(part for part in (str(usage.get("style") or ""), f"{size:g}" if isinstance(size, (int, float)) else "") if part)
        source = _TEXT_SOURCE_LABELS.get(str(usage.get("source")), str(usage.get("source")))
        text = _short(str(usage.get("text") or ""), 60)
        lines.append(
            f"| {_cell(display)} | {_cell(style) or '—'} | {_cell(source)} | {_cell(text) or '—'} | "
            f"{_font_usage_timeline(usage)} |"
        )
    if total > len(shown):
        lines.extend(["", f"另有 {total - len(shown)} 处未逐条列出；能否商用以命中项里列出的字体为准，可清点的部分见 `raw/` 目录。"])
    lines.extend([
        "",
        "字体按工程文件里的记录列出，加粗的是疑似商业或系统受限字库；同一段文字混用多种字体时，"
        "全部字体都会列出，但不标明哪一段用哪一种。",
        "",
        "</details>",
    ])
    return lines


def _photoshop_layer_table(group: dict[str, Any]) -> list[str]:
    finding = next((f for f in group["findings"] if f.method == "photoshop_inventory"), None)
    if finding is None:
        return []
    ev = finding.evidence
    text_layers = ev.get("text_layers") or []
    smart_objects = ev.get("smart_objects") or []
    if not (text_layers or smart_objects):
        return []
    lines = [
        "", "<details><summary>Photoshop 文字图层与智能对象</summary>", "",
        "| 图层 | 可见性 | 类型 | 内容或文件名 | 字体 |",
        "| --- | --- | --- | --- | --- |",
    ]
    source_labels = {"data": "嵌入", "external": "链接", "alias": "别名"}
    rows = [
        (row, "文字", row["text"], "、".join(row["fonts"]) or "未取得")
        for row in text_layers[:100]
    ]
    rows.extend(
        (row, "智能对象（" + source_labels.get(row["source"], "类型未知") + "）", row["filename"], "—")
        for row in smart_objects[:100]
    )
    markdown_links = str.maketrans({"[": "&#91;", "]": "&#93;"})
    for row, kind, detail, fonts in rows:
        fields = (row["name"], "可见" if row["visible"] else "隐藏", kind, detail or "—", fonts)
        lines.append("| " + " | ".join(_cell(escape(value).translate(markdown_links)) for value in fields) + " |")
    total = len(text_layers) + len(smart_objects)
    if total > len(rows):
        lines.extend(["", f"另有 {total - len(rows)} 个图层，完整记录见本次扫描的 `findings.jsonl`。"])
    lines.extend(["", "</details>", ""])
    return lines


def _video_findings_table(asset_groups: list[dict[str, Any]], *, brief: bool) -> list[str]:
    rows: dict[tuple[str, float, str, str, str, str], tuple[int, str, str]] = {}
    for group in asset_groups:
        asset, video = group["asset"], group["video"]
        if video is None:
            continue
        for finding in group["unwaived_findings"]:
            if finding.method in {"video_cross_media_dispatch", "video_probe"}:
                continue
            if finding.risk == "low" and finding.status != "confirmed_conflict":
                continue
            start, timing = _video_timing(asset, finding)
            element = _video_element(asset, finding)
            reason, action = _plain_guidance(finding)
            if finding.method == "audio_rights_precheck" and asset.metadata.get("audio_role") == "narration_speech":
                reason, action = "解说录音的来源或使用许可还没核实", "核对原录音和使用许可，另外确认引用讲稿的出处"
            decision = _publication_decision(finding)
            key = (video.path, start if start is not None else float("inf"), timing, element, reason, decision)
            priority = _RISK_ORDER.get(finding.risk, 9) if finding.status != "confirmed_conflict" else -1
            rows.setdefault(key, (priority, action, group["anchor"]))
    if not rows:
        return []

    visible = sorted(rows)
    if brief and len(rows) > 12:
        first_by_element = {}
        for key in sorted(rows, key=lambda key: (rows[key][0], key)):
            first_by_element.setdefault((key[0], key[3]), key)
        examples = set(first_by_element.values())
        visible = sorted(rows, key=lambda key: (rows[key][0] > 0, key not in examples, rows[key][0], key))[:12]
    lines = [
        "## 视频风险时间表",
        "",
        "单帧标注表示这条记录只提供一帧证据。检查范围表示已知轨道范围，问题的准确起止时间还没找到。",
        "",
        "| 视频 | 时间段或时间点 | 元素 | 怎么判断 | 哪些部分可能存在侵权 | 怎么处理 | 证据 |",
        "|---|---|---|---|---|---|---|",
    ]
    for key in sorted(visible):
        video_path, _, timing, element, reason, decision = key
        _, action, anchor = rows[key]
        target = f"./details.md#{anchor}" if brief else f"#{anchor}"
        lines.append(
            f"| `{_cell(video_path)}` | {timing} | {_cell(element)} | {decision} | "
            f"{_table_inline(reason)} | {_cell(action)} | [看依据]({target}) |"
        )
    if brief and len(rows) > len(visible):
        lines.extend(["", f"另有 {len(rows) - len(visible)} 条，见 [详细版时间表](./details.md#视频风险时间表)。"])
    return lines + [""]


def _group_findings_by_asset(
    findings: list[Finding],
    assets_by_id: dict[str, Asset],
) -> list[dict[str, Any]]:
    """Group findings per asset so human reports never repeat the same file 6 times."""
    grouped: dict[str, list[Finding]] = {}
    for f in findings:
        grouped.setdefault(f.asset_id, []).append(f)

    groups: list[dict[str, Any]] = []
    for aid, flist in grouped.items():
        asset = assets_by_id.get(aid)
        path_str = "项目级检查" if aid in _PROJECT_ASSET_IDS else (asset.path if asset else aid)
        unwaived = [f for f in flist if not _is_waived(f)]
        all_waived = len(unwaived) == 0
        eval_pool = unwaived if unwaived else flist
        eval_pool_sorted = sorted(eval_pool, key=lambda f: (_RISK_ORDER.get(f.risk, 9), f.detector, f.method))
        top_risk = eval_pool_sorted[0].risk
        # Deduplicate human labels & issues for concise front-page summary
        labels = list(dict.fromkeys(_human_method_label(f) for f in eval_pool_sorted))
        primary = eval_pool_sorted[0]
        extra_note = ""
        if len(eval_pool_sorted) > 1:
            # Summarize secondary distinct issues briefly
            sf_count = sum(1 for f in eval_pool_sorted if f.detector == "screen_font_inspect")
            other_labels = [lb for lb in labels[1:] if lb not in {"画面文字/字形", "画面艺术字"}]
            extras: list[str] = []
            if other_labels:
                extras.extend(other_labels[:2])
            if sf_count > 0 and primary.detector != "screen_font_inspect":
                extras.append(f"{sf_count} 处画面文字")
            elif len(eval_pool_sorted) > 1 and not extras:
                extras.append(f"共 {len(eval_pool_sorted)} 条同源命中")
            if extras:
                extra_note = "（另含：" + "、".join(extras) + "）"
        groups.append({
            "asset_id": aid,
            "path": path_str,
            "asset": asset,
            "video": _owning_video(asset, assets_by_id),
            "findings": sorted(flist, key=lambda f: (1 if _is_waived(f) else 0, _RISK_ORDER.get(f.risk, 9), f.detector, f.method)),
            "unwaived_findings": eval_pool_sorted if not all_waived else [],
            "all_waived": all_waived,
            "top_risk": top_risk,
            "labels": labels,
            "primary_issue": _one_line_issue(primary) + extra_note,
            "publication_finding": next(
                (finding for finding in eval_pool_sorted if finding.status == "confirmed_conflict"), primary
            ) if not all_waived else None,
        })

    groups.sort(key=lambda g: (1 if g["all_waived"] else 0, _RISK_ORDER.get(g["top_risk"], 9), g["path"]))
    for idx, g in enumerate(groups, start=1):
        g["anchor"] = f"asset-{idx}"
    return groups


def _build_readme(
    *,
    input_label: str,
    status: str,
    context: UsageContext | dict[str, Any] | None,
    assets: list[Asset],
    asset_groups: list[dict[str, Any]],
    context_only_findings: list[Finding],
    errors: list[ErrorRecord],
    evidence_map: dict[str, list[dict[str, str]]],
    web_query_count: int,
    has_notices: bool,
    has_review_queue: bool = True,
    preserved_ai_summary: str | None = None,
    latest_history_key: str | None = None,
) -> str:
    hold_groups = []
    review_groups = []
    for group in asset_groups:
        finding = group["publication_finding"]
        if finding is None:
            continue
        if group["top_risk"] == "high" or finding.status == "confirmed_conflict":
            hold_groups.append(group)
        elif group["top_risk"] in {"medium", "needs_evidence", "not_assessable"}:
            review_groups.append(group)

    incomplete = bool(errors) or status != "completed"
    if hold_groups:
        verdict = f"🔴 **先别发**。先处理下面的 {_describe_group_count(hold_groups)}。"
    elif incomplete:
        verdict = "🟠 **检查没跑完，先别据此发布**。到技术附录看漏了哪些检查。"
    elif review_groups:
        verdict = f"🟠 **先补材料再决定能不能发**。有 {_describe_group_count(review_groups)} 待核对。"
    elif any(asset.coverage == "checked" for asset in assets):
        verdict = "🟢 **本次已完成的检查里，没有发现需要暂停发布的问题**。"
    else:
        verdict = "⚪ **这次没有素材完成检查**。请到技术附录核对检查范围。"

    target_name = Path(input_label).name if input_label else "target"
    lines: list[str] = [
        "# 检测报告 · 简明版",
        "",
        f"> {verdict}",
        f"> 扫描对象 `{target_name}`（共 {len(assets)} 个素材） · {_format_usage_summary(context)}",
        "",
        "[看详细版与原始证据](./details.md)",
        "",
    ]

    if incomplete:
        lines.append("> ⚠️ 有检查没跑完，遗漏范围见 [技术附录](./appendix/audit-metadata.md)。")
        lines.append("")

    lines.extend(_video_findings_table(asset_groups, brief=True))

    for title, groups, limit in (
        ("这些先别用", hold_groups, 8),
        ("这些先核对", review_groups, 6),
    ):
        if not groups:
            continue
        lines.extend([
            f"## {title}（{_describe_group_count(groups)}）",
            "",
            "| 哪个文件 | 怎么判断 | 哪些部分可能存在侵权 | 怎么处理 | 证据 |",
            "|---|---|---|---|---|",
        ])
        for group in groups[:limit]:
            finding = group["publication_finding"]
            reason, action = _plain_guidance(finding)
            has_image = any(f.finding_id in evidence_map for f in group["findings"])
            link_label = "看图" if has_image else "看依据"
            lines.append(
                f"| `{_cell(group['path'])}` | {_publication_decision(finding)} | {_table_inline(reason)} | "
                f"{_cell(action)} | [{link_label}](./details.md#{group['anchor']}) |"
            )
        if len(groups) > limit:
            remaining = _describe_group_count(groups[limit:])
            lines.extend(["", f"还有 {remaining}，见 [详细版](./details.md#{groups[limit]['anchor']})。"])
        lines.append("")

    lines.extend([
        "## 人工或 AI 补充核对",
        "",
        "<!-- AI-SUMMARY-START -->",
        preserved_ai_summary if preserved_ai_summary else "_待补充。_",
        "<!-- AI-SUMMARY-END -->",
        "",
    ])

    if context_only_findings:
        lines.append(
            f"> ℹ️ 增量模式（`--changed-only` / `--git-diff`）已自动隔离 **{len(context_only_findings)}** 条未改动根目录既有上下文发现，不计入本次 PR 阻断（详见 [技术附录](./appendix/audit-metadata.md)）。"
        )
        lines.append("")

    # Compact footer links
    links_bar = [
        "[详细版与截图](./details.md)",
        "[AI 二审与审批 (`ai-review.md`)](./ai-review.md)",
    ]
    if has_review_queue:
        links_bar.append("[人工复核表 (`review-queue.csv`)](./review-queue.csv)")
    links_bar.append("[技术与覆盖附录 (`appendix/audit-metadata.md`)](./appendix/audit-metadata.md)")
    if web_query_count > 0:
        links_bar.append(f"[待联网核验词条 ({web_query_count})](./web-search-queries.json)")
    if has_notices:
        links_bar.append("[第三方开源致谢 (`THIRD-PARTY-NOTICES.md`)](./THIRD-PARTY-NOTICES.md)")
    if latest_history_key:
        links_bar.append(f"[上次报告存档 (`{latest_history_key}`)](./history/{quote(latest_history_key, safe='')}/README.md)")
    lines.extend([
        "---",
        "",
        "📎 **深入查看**：" + " · ".join(links_bar),
        "",
        "<sub>本报告用于版权/商标风险预检与证据留痕，不构成司法侵权判定；未命中亦不代表绝对安全。</sub>",
        "",
    ])
    return "\n".join(lines)


def _build_details_doc(
    asset_groups: list[dict[str, Any]],
    evidence_map: dict[str, list[dict[str, str]]],
    missing_evidence_images: dict[str, list[str]] | None = None,
) -> str:
    """One deduplicated card per asset ordered by highest risk first; zero repetitive boilerplate."""
    risk_badge = {
        "high": "🔴 高风险",
        "medium": "🟠 中风险",
        "needs_evidence": "🟡 待补证",
        "not_assessable": "⚪ 无法评估",
        "low": "🟢 低风险",
    }
    lines: list[str] = [
        "# 检测报告 · 详细版",
        "",
        "[返回简明版](./README.md) · [AI 二审与审批](./ai-review.md) · [技术附录](./appendix/audit-metadata.md)",
        "",
    ]
    lines.extend(_video_findings_table(asset_groups, brief=False))
    if not asset_groups:
        lines.append("本次扫描未产生任何风险条目。\n")
        return "\n".join(lines)

    for g in asset_groups:
        badge = "🛡️ 已豁免" if g["all_waived"] else risk_badge.get(g["top_risk"], g["top_risk"])
        lines.append(f'<a id="{g["anchor"]}"></a>')
        lines.append(f"## {badge} · `{_cell(g['path'])}`")
        lines.append("")
        finding = g["publication_finding"]
        if finding and (finding.risk != "low" or finding.status == "confirmed_conflict"):
            _, action = _plain_guidance(finding)
            lines.append(f"- **处理意见**　{_publication_decision(finding)}。{action}。")
        if origin := _project_reference_origin(g["asset"]):
            lines.append(f"- **素材来源**　{origin}")

        # Merge unique rights categories across all findings for this asset (deduplicated by category name)
        rights_cats: list[str] = []
        for f in g["findings"]:
            for r in (f.rights_implicated or []):
                cat = str(r.get("right_category") or "").strip()
                if cat and cat not in rights_cats:
                    rights_cats.append(cat)
        if rights_cats:
            lines.append(f"- **可能涉及权利**：{'、'.join(rights_cats)}")

        # Merge unique issues and deduplicated recommendations
        issue_lines: list[str] = []
        rec_lines: list[str] = []
        bilateral_frags: list[dict[str, Any]] = []
        primary_imgs: list[dict[str, str]] = []
        extra_imgs: list[dict[str, str]] = []
        seen_img_rels: set[str] = set()

        for f in g["findings"]:
            lbl = _human_method_label(f)
            loc = _format_location(g["path"], f.location)
            loc_suffix = f"（{loc.split(':', 1)[1]}）" if ":" in loc and not loc.startswith(("C:", "D:", "E:")) else ""
            # Avoid 6 identical screen_font lines — summarize them cleanly below
            if f.detector != "screen_font_inspect":
                summary_line = f"**[{lbl}]**{_cell(loc_suffix)}：{_one_line_issue(f)}"
                if summary_line not in issue_lines:
                    issue_lines.append(summary_line)
            for m in f.missing_evidence:
                if f.detector == "screen_font_inspect" or f.method == "image_face_presence_notice":
                    continue
                if m in f.recommendations:
                    continue
                if m not in issue_lines and not any(m in x for x in issue_lines):
                    issue_lines.append(m)
            for rec in f.recommendations:
                if rec not in rec_lines:
                    rec_lines.append(rec)
            if f.method == "article_text_similarity":
                for frag in ((f.evidence or {}).get("matched_fragments") or []):
                    if isinstance(frag, dict) and (frag.get("input_excerpt") or frag.get("candidate_excerpt")):
                        bilateral_frags.append(frag)
            for img in (evidence_map.get(f.finding_id) or []):
                if img["rel"] in seen_img_rels:
                    continue
                seen_img_rels.add(img["rel"])
                is_full_img = img["label"] in {"水印证据原图", "含人脸原图"}
                if is_full_img:
                    primary_imgs.insert(0, img)
                elif img.get("primary") == "1" and len(primary_imgs) < 4:
                    primary_imgs.append(img)
                else:
                    extra_imgs.append(img)
        if len(primary_imgs) > 4:
            extra_imgs = primary_imgs[4:] + extra_imgs
            primary_imgs = primary_imgs[:4]

        sf_findings = [f for f in g["findings"] if f.detector == "screen_font_inspect"]
        if sf_findings:
            issue_lines.append(
                f"**[画面文字/艺术字]** 共检出 **{len(sf_findings)} 处**文字区域（仅作候选预检，已裁剪截图留证，请结合下方截图确认是否为商业美术字/水印/实拍文字）。"
            )

        if issue_lines:
            lines.append("- **发现的问题**：")
            for il in issue_lines[:10]:
                lines.append(f"  - {il}")
        if rec_lines:
            lines.append("- **处置建议**：")
            for rl in rec_lines[:5]:
                lines.append(f"  - {rl}")

        lines.extend(_project_reference_table(g))
        lines.extend(_project_font_table(g))
        lines.extend(_photoshop_layer_table(g))
        catalog_matches = {
            record["source_url"]: record["family"]
            for f in g["findings"]
            for record in f.evidence.get("commercial_catalog_matches", [])
        }
        if catalog_matches:
            links = [f"[{_cell(family)}]({url})" for url, family in list(catalog_matches.items())[:8]]
            lines.extend(["", "- **商业字体名录**　" + "、".join(links)])

        if bilateral_frags:
            lines.append("- **双侧相似片段摘录**：")
            for frag in bilateral_frags[:3]:
                inp = str(frag.get("input_excerpt") or "").replace("\n", " ")[:140]
                cand = str(frag.get("candidate_excerpt") or "").replace("\n", " ")[:140]
                lines.append(f"  - 匹配度 `{frag.get('ratio')}`｜输入：`{inp}` ⇔ 候选：`{cand}`")

        missing_img_notes: list[str] = []
        for f in g["findings"]:
            for note in ((missing_evidence_images or {}).get(f.finding_id) or []):
                if note not in missing_img_notes:
                    missing_img_notes.append(note)
        if missing_img_notes:
            lines.append("- **视觉证据状态提醒**：")
            for note in missing_img_notes:
                lines.append(f"  - ⚠️ {note}")
        if primary_imgs:
            lines.append("- **关键视觉证据（离线直接预览）**：")
            for img in primary_imgs:
                link = "./" + quote(img["rel"], safe="/")
                lines.append(f"  - {img['label']}：[{img['rel']}]({link})")
                lines.append("")
                lines.append(f"  ![{img['label']}]({link})")
        if extra_imgs:
            lines.append("")
            lines.append(f"<details><summary>展开其余 {len(extra_imgs)} 张单字/区域裁剪图</summary>")
            lines.append("")
            for img in extra_imgs:
                link = "./" + quote(img["rel"], safe="/")
                lines.append(f"- {img['label']}：[{img['rel']}]({link})")
                lines.append("")
                lines.append(f"![{img['label']}]({link})")
            lines.append("")
            lines.append("</details>")

        # Put SHA-256 & per-detector machine details in a clean collapsible block!
        lines.append("")
        lines.append(f"<details><summary>技术审计明细（{len(g['findings'])} 条检测命中 · 哈希与规则）</summary>")
        lines.append("")
        if g["asset"] and g["asset"].content_id:
            lines.append(f"- 内容指纹：`{g['asset'].content_id}`")
        lines.append("")
        lines.append("| 检测器 / 规则 | 状态 | 风险 | 原始许可/证据 |")
        lines.append("|---|---|---|---|")
        for f in g["findings"]:
            risk_disp = f"waived ({f.risk})" if _is_waived(f) else f.risk
            lines.append(
                f"| `{_cell(f.detector)}/{_cell(f.method)}` | `{f.status}` | `{risk_disp}` | "
                f"{_cell(_format_bundle_evidence_summary(f, evidence_map))} |"
            )
        lines.append("")
        lines.append("</details>")
        lines.append("")
        lines.append("---")
        lines.append("")
    return "\n".join(lines)


def _build_ai_review_doc(
    asset_groups: list[dict[str, Any]],
    evidence_map: dict[str, list[dict[str, str]]],
    web_queries: list[dict[str, Any]],
    preserved_ai_triage: str | None = None,
) -> str:
    """AI triage conclusions AT THE TOP (screen 1!), followed by a compact per-asset review queue."""
    review_groups = [g for g in asset_groups if not g["all_waived"] and g["top_risk"] in {"medium", "needs_evidence", "not_assessable"}]
    waived_groups = [g for g in asset_groups if g["all_waived"]]

    visual_groups: list[dict[str, Any]] = []
    custom_lic_groups: list[dict[str, Any]] = []
    sim_groups: list[dict[str, Any]] = []
    other_groups: list[dict[str, Any]] = []

    for g in review_groups:
        flist = g["unwaived_findings"]
        has_visual = any(
            f.finding_id in evidence_map
            or f.method in {"image_face_presence_notice", "image_stock_watermark", "screen_font_glyph_match", "screen_artistic_text_detected"}
            for f in flist
        )
        has_sim = any(f.method == "article_text_similarity" for f in flist)
        has_custom_lic = any(
            f.method in {"license_file_declaration", "scancode_license_scan", "article_license_declaration"}
            and f.status in {"needs_information", "not_detectable"}
            for f in flist
        )
        if has_visual:
            visual_groups.append(g)
        elif has_custom_lic:
            custom_lic_groups.append(g)
        elif has_sim:
            sim_groups.append(g)
        else:
            other_groups.append(g)

    lines: list[str] = [
        "# AI 灰区二审与人工审批记录",
        "",
        "[← 返回总览](./README.md) · [逐文件证据与截图](./details.md) · [技术附录](./appendix/audit-metadata.md)",
        "",
        "> **边界红线**：AI 二审仅提供**「AI 辅助初审建议」**，绝不自动覆盖脚本 `verified_license` 硬校验；正式放行须经人工确认后登记 `--font-whitelist` 或 `--waivers`。",
        "",
        "## 🤖 AI 辅助二审研判记录",
        "",
        "<!-- AI-TRIAGE-SECTION: 宿主 Agent 完成灰区原文精读、多模态看图降噪或联网查证后，请直接替换下方占位行写入结构化研判结论；同步将 1~3 条核心摘要更新至 README.md 的 AI-SUMMARY 区块。 -->",
        "",
        (
            preserved_ai_triage
            if preserved_ai_triage
            else "_（待宿主 AI Agent 补充二审结论，或由法务/人工直接审阅下方清单后更新 `review-queue.csv`。）_"
        ),
        "",
        "---",
        "",
        f"## 待二审灰区清单（共 {_describe_group_count(review_groups)}）",
        "",
    ]

    if visual_groups:
        lines.extend([
            f"### 1. 人脸误报、水印和画面字形待看图复核（{_describe_group_count(visual_groups)}）",
            "",
            "| 审查对象 | 触发项 | 关键证据图 | 详情 |",
            "|---|---|---|---|",
        ])
        for g in visual_groups:
            imgs = [img for f in g["findings"] for img in (evidence_map.get(f.finding_id) or []) if img.get("primary") == "1"]
            if not imgs:
                imgs = [img for f in g["findings"] for img in (evidence_map.get(f.finding_id) or [])]
            imgs.sort(key=lambda im: (0 if "原图" in str(im.get("label", "")) else 1))
            img_links = " ".join(f"[{i}](./{quote(im['rel'], safe='/')})" for i, im in enumerate(imgs[:3], start=1)) or "-"
            lines.append(f"| `{_cell(g['path'])}` | {_cell(' / '.join(g['labels'][:3]))} | {img_links} | [看卡片](./details.md#{g['anchor']}) |")
        lines.append("")

    if custom_lic_groups:
        lines.extend([
            f"### 2. 自定义/未知协议待精读原文（{_describe_group_count(custom_lic_groups)}）",
            "",
            "| 审查对象 | 说明 | 详情 |",
            "|---|---|---|",
        ])
        for g in custom_lic_groups:
            lines.append(f"| `{_cell(g['path'])}` | {_table_inline(g['primary_issue'])} | [看卡片](./details.md#{g['anchor']}) |")
        lines.append("")

    if sim_groups:
        lines.extend([
            f"### 3. 文本查重待双侧比对（{_describe_group_count(sim_groups)}）",
            "",
            "| 审查对象 | 相似说明 | 详情 |",
            "|---|---|---|",
        ])
        for g in sim_groups:
            lines.append(f"| `{_cell(g['path'])}` | {_table_inline(g['primary_issue'])} | [看卡片](./details.md#{g['anchor']}) |")
        lines.append("")

    if web_queries:
        lines.extend([
            f"### 4. 待联网核验词条（共 {len(web_queries)} 条，优先由宿主 Agent 免费搜索）",
            "",
            "| 类别 | 目标素材 | 搜索词 | 目的 |",
            "|---|---|---|---|",
        ])
        for q in web_queries[:25]:
            lines.append(
                f"| `{_cell(q.get('category', '-'))}` | `{_cell(q.get('asset_path', '-'))}` | "
                f"`{_cell(q.get('query', '-'))}` | {_cell(q.get('purpose', '-'))} |"
            )
        lines.append("")

    if other_groups:
        lines.append(f"<details><summary>展开常规待补证对象（{_describe_group_count(other_groups[:80])}）</summary>")
        lines.append("")
        lines.append("| 审查对象 | 类型 | 核心问题 | 详情 |")
        lines.append("|---|---|---|---|")
        for g in other_groups[:80]:
            lines.append(
                f"| `{_cell(g['path'])}` | {_cell(' / '.join(g['labels'][:2]))} | "
                f"{_table_inline(g['primary_issue'])} | [看卡片](./details.md#{g['anchor']}) |"
            )
        lines.append("")
        lines.append("</details>")
        lines.append("")

    if waived_groups:
        lines.append(f"<details><summary>🛡️ 已生效人工复核豁免（{_describe_group_count(waived_groups)}）</summary>")
        lines.append("")
        lines.append("| 审查对象 | 豁免 ID | 审核人 | 有效期 | 理由 |")
        lines.append("|---|---|---|---|---|")
        for g in waived_groups:
            w = next(((f.evidence or {}).get("waiver") for f in g["findings"] if isinstance((f.evidence or {}).get("waiver"), dict)), {}) or {}
            lines.append(
                f"| `{_cell(g['path'])}` | `{_cell(w.get('waiver_id', '-'))}` | "
                f"{_cell(w.get('reviewer', '-'))} | {_cell(w.get('expires_at') or '永久')} | {_cell(w.get('reason', '-'))} |"
            )
        lines.append("")
        lines.append("</details>")
        lines.append("")
    return "\n".join(lines)


def _build_audit_appendix(
    *,
    run_id: str,
    input_label: str,
    status: str,
    context: UsageContext | dict[str, Any] | None,
    assets: list[Asset],
    context_only_findings: list[Finding],
    assets_by_id: dict[str, Asset],
    errors: list[ErrorRecord],
    warnings: list[dict[str, Any]],
    detectors_manifest: list[dict[str, Any]],
) -> str:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    derived_count = sum(a.parent_asset_id is not None for a in assets)
    kind_counts: dict[str, int] = {}
    for a in assets:
        kind_counts[a.kind] = kind_counts.get(a.kind, 0) + 1
    kind_summary = "、".join(f"{k}:{v}" for k, v in sorted(kind_counts.items())) or "无"

    lines: list[str] = [
        "# 技术与合规覆盖附录",
        "",
        "[← 返回审查总览](../README.md) · [逐文件证据](../details.md) · [AI 二审](../ai-review.md)",
        "",
        "## 运行信息",
        "",
        f"- **审查目标**：`{input_label}`",
        f"- **运行 ID / 时间**：`{run_id}` · {now_iso} · `rights-precheck v{__version__}`",
        f"- **运行状态**：`{status}`（错误：{len(errors)}，警告：{len(warnings)}）",
        f"- **使用场景**：{_format_usage_summary(context)}",
        f"- **素材统计**：共 {len(assets)} 个素材位置（含跨媒介派生子素材 {derived_count} 个；分布：{kind_summary}）",
        "",
        "## 检测器执行与可用性",
        "",
        "| 检测器 | 可用性 | 本次执行 |",
        "|---|---|---|",
    ]
    if not detectors_manifest:
        lines.append("| （仅完成素材盘点） | - | - |")
    for entry in detectors_manifest:
        avail = entry.get("availability", {})
        avail_text = "available" if avail.get("available") else f"unavailable: {avail.get('reason', '')}"
        lines.append(
            f"| `{_cell(entry.get('detector_id', '?'))}@{_cell(entry.get('version', '?'))}` | "
            f"{_cell(avail_text)} | `{_cell(entry.get('execution_status', 'not_applicable'))}` |"
        )

    if context_only_findings:
        lines.extend([
            "",
            "## 增量模式隔离的既有上下文发现",
            "",
            "以下条目源自仓库未改动根目录既有声明，增量模式（`--changed-only` / `--git-diff`）下不计入本次 PR 阻断：",
            "",
        ])
        for f in context_only_findings:
            a = assets_by_id.get(f.asset_id)
            loc = _format_location(a.path if a else f.asset_id, f.location)
            lines.append(f"- `{_cell(loc)}`（`{f.risk}` · `{f.detector}/{f.method}`）：{_one_line_issue(f)}")

    if errors or warnings:
        lines.extend(["", "## 扫描错误与警告", ""])
        for err in errors:
            lines.append(f"- ❌ `{err.code}`：{_cell(err.path or err.detector or 'run')} — {_cell(err.message)}")
        for w in warnings:
            lines.append(f"- ⚠️ `{w.get('code', 'warning')}`：{_cell(w.get('path', 'run'))} — {_cell(w.get('message', ''))}")

    lines.extend([
        "",
        "## 后续固化字体白名单 / 豁免常用命令",
        "",
        "> 若未全局安装 `rights-precheck`，可将命令前缀替换为 `python <SKILL_DIR>/scripts/rights_precheck.py`。",
        "",
        "```bash",
        "# 1. 登记经核验的字库白名单",
        "rights-precheck whitelist add ./font-whitelist.json <font_file> --license \"OFL-1.1\" --commercial-use --source-url \"<官方URL>\"",
        "",
        "# 2. 将审批后的 review-queue.csv 转为 SHA-256 防篡改豁免文件",
        "rights-precheck waiver apply --review-csv ./review-queue.csv --output ./waivers.json",
        "```",
        "",
    ])
    return "\n".join(lines)


_DEFAULT_AI_SUMMARY_PLACEHOLDERS = frozenset({"_待补充。_", "待补充。"})
_DEFAULT_AI_TRIAGE_PLACEHOLDERS = frozenset({
    "_（待宿主 AI Agent 补充二审结论，或由法务/人工直接审阅下方清单后更新 `review-queue.csv`。）_",
})
_PREV_RUN_ID_RE = re.compile(r"运行 ID / 时间\*\*：`([^`]+)`")
_AI_SUMMARY_RE = re.compile(r"<!--\s*AI-SUMMARY-START\s*-->(.*?)<!--\s*AI-SUMMARY-END\s*-->", re.DOTALL)
_AI_TRIAGE_COMMENT_RE = re.compile(r"<!--\s*AI-TRIAGE-SECTION:.*?-->", re.DOTALL)


def _extract_existing_bundle_state(bundle_dir: Path) -> tuple[str | None, str | None, str | None]:
    """Read prior `(run_id, ai_summary, ai_triage)` from an existing report bundle before updating it."""
    prev_run_id: str | None = None
    appendix_path = bundle_dir / "appendix" / "audit-metadata.md"
    if appendix_path.is_file():
        try:
            m = _PREV_RUN_ID_RE.search(appendix_path.read_text(encoding="utf-8"))
            if m:
                prev_run_id = m.group(1).strip() or None
        except OSError:
            pass

    prev_summary: str | None = None
    readme_path = bundle_dir / "README.md"
    if readme_path.is_file():
        try:
            m = _AI_SUMMARY_RE.search(readme_path.read_text(encoding="utf-8"))
            if m:
                body = m.group(1).strip()
                if body and body not in _DEFAULT_AI_SUMMARY_PLACEHOLDERS:
                    prev_summary = body
        except OSError:
            pass

    prev_triage: str | None = None
    ai_path = bundle_dir / "ai-review.md"
    if ai_path.is_file():
        try:
            text = ai_path.read_text(encoding="utf-8")
            marker = "## 🤖 AI 辅助二审研判记录"
            start_idx = text.find(marker)
            if start_idx >= 0:
                rest = text[start_idx + len(marker) :]
                end_candidates = [
                    idx
                    for sep in ("\n---\n", "\n## 待二审灰区清单")
                    if (idx := rest.find(sep)) >= 0
                ]
                section = rest[: min(end_candidates)] if end_candidates else rest
                cleaned = _AI_TRIAGE_COMMENT_RE.sub("", section).strip()
                if cleaned and cleaned not in _DEFAULT_AI_TRIAGE_PLACEHOLDERS:
                    prev_triage = cleaned
        except OSError:
            pass

    return prev_run_id, prev_summary, prev_triage


def _archive_existing_bundle(bundle_dir: Path, prev_run_id: str | None) -> str | None:
    """Snapshot an existing report bundle under `bundle_dir/history/<prev_run_id>/` before a new run writes over it."""
    if not (bundle_dir / "README.md").is_file() and not (bundle_dir / "ai-review.md").is_file():
        return None
    raw_key = prev_run_id or ("previous-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    base_key = re.sub(r"[^A-Za-z0-9._-]", "_", raw_key).strip("._-")[:80] or "previous"
    history_root = bundle_dir / "history"
    archive_key = base_key
    suffix = 2
    while (history_root / archive_key).exists():
        archive_key = f"{base_key}-{suffix}"
        suffix += 1
    dest = history_root / archive_key
    dest.mkdir(parents=True, exist_ok=False)

    for fname in (
        "README.md",
        "details.md",
        "ai-review.md",
        "review-queue.csv",
        "web-search-queries.json",
        "THIRD-PARTY-NOTICES.md",
    ):
        src = bundle_dir / fname
        if src.is_file():
            shutil.copy2(src, dest / fname)
    for dname in ("appendix", "evidence"):
        src_dir = bundle_dir / dname
        if src_dir.is_dir():
            shutil.copytree(src_dir, dest / dname)
    return archive_key


def _latest_history_key(bundle_dir: Path) -> str | None:
    history_root = bundle_dir / "history"
    if not history_root.is_dir():
        return None
    entries = sorted(
        p.name for p in history_root.iterdir()
        if p.is_dir() and (p / "README.md").is_file()
    )
    return entries[-1] if entries else None


def write_markdown_report_bundle(
    bundle_dir: Path,
    *,
    run_id: str,
    input_label: str,
    status: str,
    context: UsageContext | dict[str, Any] | None,
    assets: list[Asset],
    findings: list[Finding],
    errors: list[ErrorRecord],
    warnings: list[dict[str, Any]],
    detectors_manifest: list[dict[str, Any]],
    asset_paths_by_id: dict[str, Path] | None = None,
    run_dir: Path | None = None,
    input_root: Path | None = None,
    web_queries: list[dict[str, Any]] | None = None,
) -> Path:
    """Write a concise, risk-first, self-contained Markdown review report folder to `bundle_dir`."""
    bundle_dir = Path(bundle_dir)
    bundle_dir.mkdir(parents=True, exist_ok=True)

    prev_run_id, preserved_ai_summary, preserved_ai_triage = _extract_existing_bundle_state(bundle_dir)
    if (bundle_dir / "README.md").is_file() and prev_run_id != run_id:
        _archive_existing_bundle(bundle_dir, prev_run_id)

    appendix_dir = bundle_dir / "appendix"
    appendix_dir.mkdir(parents=True, exist_ok=True)

    assets_by_id = {a.asset_id: a for a in assets}
    active_findings = [f for f in findings if not _is_context_only(f)]
    context_only_findings = [f for f in findings if _is_context_only(f)]

    evidence_map, missing_evidence_images = _copy_evidence_images(
        bundle_dir,
        active_findings,
        assets_by_id,
        asset_paths_by_id or {},
        run_dir=run_dir,
        input_root=input_root,
    )

    if run_dir is not None:
        for fname in ("review-queue.csv", "web-search-queries.json", "THIRD-PARTY-NOTICES.md"):
            src_f = run_dir / fname
            dst_f = bundle_dir / fname
            if src_f.is_file():
                shutil.copy2(src_f, dst_f)
            elif dst_f.exists():
                dst_f.unlink()

    queries_list = list(web_queries or [])
    if not queries_list and (bundle_dir / "web-search-queries.json").is_file():
        try:
            q_payload = json.loads((bundle_dir / "web-search-queries.json").read_text(encoding="utf-8"))
            if isinstance(q_payload, dict) and isinstance(q_payload.get("queries"), list):
                queries_list = q_payload["queries"]
        except (OSError, json.JSONDecodeError):
            queries_list = []

    asset_groups = _group_findings_by_asset(active_findings, assets_by_id)
    has_notices = (bundle_dir / "THIRD-PARTY-NOTICES.md").is_file()
    has_review_queue = (bundle_dir / "review-queue.csv").is_file()
    latest_history = _latest_history_key(bundle_dir)

    _atomic_text(
        bundle_dir / "README.md",
        _build_readme(
            input_label=input_label,
            status=status,
            context=context,
            assets=assets,
            asset_groups=asset_groups,
            context_only_findings=context_only_findings,
            errors=errors,
            evidence_map=evidence_map,
            web_query_count=len(queries_list),
            has_notices=has_notices,
            has_review_queue=has_review_queue,
            preserved_ai_summary=preserved_ai_summary,
            latest_history_key=latest_history,
        ),
    )
    _atomic_text(
        bundle_dir / "details.md",
        _build_details_doc(asset_groups, evidence_map, missing_evidence_images),
    )
    _atomic_text(
        bundle_dir / "ai-review.md",
        _build_ai_review_doc(asset_groups, evidence_map, queries_list, preserved_ai_triage),
    )
    _atomic_text(
        appendix_dir / "audit-metadata.md",
        _build_audit_appendix(
            run_id=run_id,
            input_label=input_label,
            status=status,
            context=context,
            assets=assets,
            context_only_findings=context_only_findings,
            assets_by_id=assets_by_id,
            errors=errors,
            warnings=warnings,
            detectors_manifest=detectors_manifest,
        ),
    )
    return bundle_dir


def _asset_from_dict(d: dict[str, Any]) -> Asset:
    return Asset(
        asset_id=d["asset_id"],
        content_id=d["content_id"],
        kind=d["kind"],
        path=d["path"],
        mime=d.get("mime", "application/octet-stream"),
        size=int(d.get("size", 0)),
        source_path=d.get("source_path", d["path"]),
        source_url=d.get("source_url"),
        container_path=d.get("container_path"),
        parent_asset_id=d.get("parent_asset_id"),
        location=d.get("location"),
        metadata=dict(d.get("metadata") or {}),
        provenance=list(d.get("provenance") or []),
        extraction=dict(d.get("extraction") or {}),
        warnings=list(d.get("warnings") or []),
        coverage=d.get("coverage", "out_of_scope"),
    )


def _finding_from_dict(d: dict[str, Any]) -> Finding:
    return Finding(
        finding_id=d["finding_id"],
        asset_id=d["asset_id"],
        detector=d["detector"],
        detector_version=d.get("detector_version", ""),
        method=d.get("method", "metadata"),
        status=d.get("status", "needs_information"),
        risk=d.get("risk", "needs_evidence"),
        location=d.get("location"),
        candidate=dict(d.get("candidate") or {}),
        license=dict(d.get("license") or {}),
        evidence=dict(d.get("evidence") or {}),
        coverage=dict(d.get("coverage") or {}),
        rights_implicated=list(d.get("rights_implicated") or []),
        missing_evidence=list(d.get("missing_evidence") or []),
        recommendations=list(d.get("recommendations") or []),
        review_status=d.get("review_status", "unreviewed"),
    )


def write_markdown_report_bundle_from_run_dir(run_dir: Path, output_dir: Path) -> Path:
    """Re-generate or export a risk-first Markdown report folder from an existing scan run directory."""
    run_path = Path(run_dir)
    if (run_path / "runs").is_dir() and not (run_path / "findings.jsonl").is_file():
        candidates = sorted(p for p in (run_path / "runs").iterdir() if p.is_dir() and (p / "findings.jsonl").is_file())
        if candidates:
            run_path = candidates[-1]
    if not (run_path / "findings.jsonl").is_file():
        raise FileNotFoundError(f"findings.jsonl not found in run directory: {run_path}")

    run_meta = json.loads((run_path / "run.json").read_text(encoding="utf-8")) if (run_path / "run.json").is_file() else {}
    ctx_data = json.loads((run_path / "context.json").read_text(encoding="utf-8")) if (run_path / "context.json").is_file() else None
    assets = [
        _asset_from_dict(json.loads(ln))
        for ln in (run_path / "assets.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ] if (run_path / "assets.jsonl").is_file() else []
    findings = [
        _finding_from_dict(json.loads(ln))
        for ln in (run_path / "findings.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    errors = [
        ErrorRecord(
            code=str(e.get("code", "error")),
            message=str(e.get("message", "")),
            path=e.get("path"),
            detector=e.get("detector"),
            retryable=bool(e.get("retryable", True)),
        )
        for e in (run_meta.get("errors") or [])
        if isinstance(e, dict)
    ]
    input_path_str = str(run_meta.get("input_path") or "")
    input_p = Path(input_path_str) if input_path_str else None
    input_root = (
        input_p
        if (input_p and input_p.is_dir())
        else (input_p.parent if (input_p and input_p.is_file()) else None)
    )
    return write_markdown_report_bundle(
        output_dir,
        run_id=str(run_meta.get("run_id") or run_path.name),
        input_label=input_path_str or str(run_path),
        status=str(run_meta.get("status") or "completed"),
        context=ctx_data,
        assets=assets,
        findings=findings,
        errors=errors,
        warnings=list(run_meta.get("warnings") or []),
        detectors_manifest=list(run_meta.get("detectors_manifest") or []),
        run_dir=run_path,
        input_root=input_root,
    )
