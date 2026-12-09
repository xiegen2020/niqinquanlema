from __future__ import annotations

import csv
import json
import os
from pathlib import Path
from typing import Any
import uuid
from urllib.parse import quote

from .models import Asset, ErrorRecord, Finding
from .rights_taxonomy import format_rights_summary
from .search_providers import build_web_search_queries

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _atomic_text(path: Path, text: str) -> None:
    temporary = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection (CSV/DDE) while keeping human readability."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" ")
    if stripped and stripped[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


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
    text = "" if value is None else str(value)
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _format_location(path_text: str, location: dict[str, Any] | None) -> str:
    if not isinstance(location, dict):
        return path_text
    line_start = location.get("line_start")
    line_end = location.get("line_end")
    if isinstance(line_start, int):
        if isinstance(line_end, int) and line_end != line_start:
            return f"{path_text}:L{line_start}-L{line_end}"
        return f"{path_text}:L{line_start}"
    text_start = location.get("text_start")
    text_end = location.get("text_end")
    if isinstance(text_start, int) and isinstance(text_end, int):
        return f"{path_text}:chars {text_start}-{text_end}"
    start_ms = location.get("start_ms")
    end_ms = location.get("end_ms")
    if isinstance(start_ms, int) and isinstance(end_ms, int):
        return f"{path_text}:{start_ms}ms-{end_ms}ms"
    return path_text


def _format_evidence_summary(finding: Finding) -> str:
    parts: list[str] = []
    license_info = finding.license
    ev = finding.evidence or {}
    reference_license = ev.get("candidate_reference_license")
    if reference_license:
        reference_name = ev.get("candidate_reference_name") or finding.candidate.get("title")
        parts.append(f"candidate_ref={reference_name or 'unknown'}({reference_license})")
    if finding.detector == "screen_font_inspect":
        top_candidates = ev.get("top_candidates") or []
        top_font = (finding.candidate or {}).get("title")
        candidates = []
        for candidate in top_candidates[:5]:
            if not isinstance(candidate, dict):
                continue
            name = candidate.get("display_name") or candidate.get("family") or candidate.get("font_id")
            score = candidate.get("raw_score")
            if name:
                candidates.append(f"{name}({score:.2f})" if isinstance(score, (float, int)) else str(name))
        anchor = ev.get("commercial_negative_anchor")
        if isinstance(anchor, dict) and anchor.get("display_name"):
            parts.append(
                f"commercial_anchor={anchor['display_name']}({float(anchor.get('score') or 0.0):.2f})"
            )
        if candidates:
            parts.append(f"candidates={', '.join(candidates)}")
        elif top_font:
            parts.append(f"font={top_font}")
        top1_score = ev.get("top1_score")
        if top1_score is None:
            top1_score = ev.get("raw_score")
        if isinstance(top1_score, (int, float)) and not isinstance(top1_score, bool):
            parts.append(f"score={top1_score:.3f}")
        if ev.get("artistic_text_detected") is True:
            parts.append("artistic=true")
        crop_paths = ev.get("crop_paths")
        if isinstance(crop_paths, list) and crop_paths:
            links = [
                f"[{number}]({quote(path, safe='/')})"
                for number, path in enumerate(crop_paths, start=1)
            ]
            parts.append(f"crops={len(crop_paths)} ({', '.join(links)})")
        if license_info.get("detected"):
            parts.append(f"detected={license_info['detected']}")
        return " / ".join(parts) or "-"
    if license_info.get("declared"):
        parts.append(f"declared={license_info['declared']}")
    if license_info.get("detected"):
        parts.append(f"detected={license_info['detected']}")
    if license_info.get("concluded"):
        parts.append(f"concluded={license_info['concluded']}")
    if not parts and finding.method == "article_text_similarity":
        raw_score = finding.evidence.get("raw_score")
        target = finding.candidate.get("source_url") or finding.candidate.get("title")
        if raw_score is not None:
            parts.append(f"raw_score={raw_score}")
        if target:
            parts.append(f"match={target}")
    elif not parts and finding.method == "image_near_duplicate":
        parts.append(f"hamming={finding.evidence.get('raw_score')}")
        if finding.candidate.get("title"):
            parts.append(f"near={finding.candidate['title']}")
    elif not parts and finding.method == "video_cross_media_dispatch":
        ev = finding.evidence
        parts.append(
            f"audio={ev.get('derived_audio_count', 0)}, "
            f"sub={ev.get('derived_subtitle_count', 0)}, "
            f"frames={ev.get('derived_frame_count', 0)}"
        )
        if ev.get("audio_isolation_method"):
            parts.append(f"isolation={ev['audio_isolation_method']}")
    elif finding.method in {"audio_lyrics_song_match", "audio_music_recognition", "audio_rights_precheck"}:
        ev = finding.evidence
        role = ev.get("audio_role")
        if role:
            parts.append(f"role={role}")
        if finding.method == "audio_music_recognition" and ev.get("recognition_provider"):
            parts.append(f"provider={ev['recognition_provider']}")
        # Never label a verified_license track row with an unverified lyric/recognition candidate
        if finding.method in {"audio_lyrics_song_match", "audio_music_recognition"} or finding.status != "verified_license":
            matched_songs = ev.get("matched_songs")
            if isinstance(matched_songs, list) and matched_songs:
                top_song = matched_songs[0]
                if isinstance(top_song, dict) and top_song.get("title"):
                    artist = f"-{top_song['artist']}" if top_song.get("artist") else ""
                    parts.append(f"song=《{top_song['title']}》{artist}")
        elif finding.candidate.get("title"):
            artist = f"-{finding.candidate['author']}" if finding.candidate.get("author") else ""
            parts.append(f"verified_work=《{finding.candidate['title']}》{artist}")
        if finding.method == "audio_music_recognition":
            if ev.get("record_label"):
                parts.append(f"label={ev['record_label']}")
            if ev.get("isrc"):
                parts.append(f"isrc={ev['isrc']}")
            if ev.get("raw_score") is not None:
                parts.append(f"score={ev['raw_score']}")
        elif finding.method == "audio_lyrics_song_match" and ev.get("raw_score") is not None:
            parts.append(f"lyric_score={ev['raw_score']}")
    elif finding.detector == "icon_inspect":
        ev = finding.evidence
        if ev.get("icon_source"):
            parts.append(f"source={ev['icon_source']}")
        if ev.get("brand_names"):
            parts.append(f"brands={','.join(str(b) for b in ev['brand_names'][:4])}")
    elif finding.method == "photoshop_inventory":
        parts.append(f"{ev.get('format')} {ev.get('width')} × {ev.get('height')}")
        if ev.get("layer_count") is not None:
            parts.append(f"图层 {ev['layer_count']}，文字 {len(ev.get('text_layers') or [])}，智能对象 {len(ev.get('smart_objects') or [])}")
        if ev.get("preview_status") == "extracted":
            parts.append("已提取合成预览")
    elif finding.method == "photoshop_font_reference":
        parts.append("字体：" + "、".join((ev.get("fonts") or [])[:10]))
    elif finding.detector == "editing_project_inspect":
        ev = finding.evidence
        if finding.method == "editing_project_inventory":
            counts = ev.get("counts") or {}
            parts.append(f"refs={ev.get('reference_count', 0)}")
            parts.append(f"scanned={(counts.get('scanned_in_root') or 0) + (counts.get('derived') or 0)}")
            if counts.get("missing"):
                parts.append(f"missing={counts['missing']}")
            if counts.get("unread"):
                parts.append(f"unread={counts['unread']}")
            if counts.get("skipped"):
                parts.append(f"skipped={counts['skipped']}")
        elif finding.method == "editing_project_unreadable_project":
            parts.append(f"status={ev.get('parse_status')}")
        else:
            for key in (
                "missing_count", "unread_count", "timeline_audio_count", "library_asset_count",
                "music_count", "font_file_count", "undecoded_text_count",
            ):
                if ev.get(key):
                    parts.append(f"{key.removesuffix('_count')}={ev[key]}")
            for key in ("commercial_risk_fonts", "other_fonts", "unused_fonts", "unmapped_font_ids"):
                if ev.get(key):
                    parts.append(f"{key}={len(ev[key])}")
    return " / ".join(parts) or "-"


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
    derived_count = sum(asset.parent_asset_id is not None for asset in assets)
    kind_counts: dict[str, int] = {}
    for asset in assets:
        kind_counts[asset.kind] = kind_counts.get(asset.kind, 0) + 1
    kind_summary = "、".join(f"{k}:{v}" for k, v in sorted(kind_counts.items())) or "无"
    lines = [
        "# 跨媒介版权与许可风险预检报告",
        "",
        "> 本报告用于风险预检与证据整理，不构成侵权判定或许可安全保证。",
        "",
        f"- 运行状态：`{status}`",
        f"- 素材出现位置：{len(assets)}（其中跨媒介派生子素材：{derived_count}；分布：{kind_summary}）",
        f"- 标准化发现：{len(findings)}",
        f"- 错误：{len(errors)}",
        "",
        "## 检测器与组件登记",
        "",
        "| 检测器 | 粒度 | 可用性 | 本次执行 | 组件与许可 |",
        "|---|---|---|---|---|",
    ]
    if not detectors_manifest:
        lines.append("| （当前未启用内容检测器，本次仅完成素材盘点） | - | - | - | - |")
    for entry in detectors_manifest:
        avail = entry.get("availability", {})
        avail_text = "available" if avail.get("available") else f"unavailable: {avail.get('reason', '')}"
        exec_status = entry.get("execution_status", "not_applicable")
        components = entry.get("components", [])
        comp_text = "；".join(
            f"{item.get('name', '?')} ({item.get('code_license', '?')})" for item in components
        ) or "-"
        lines.append(
            f"| {_cell(entry.get('detector_id', '?'))}@{_cell(entry.get('version', '?'))} | "
            f"{_cell(entry.get('scope', 'file'))} | {_cell(avail_text)} | {_cell(exec_status)} | {_cell(comp_text)} |"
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
        "| 路径 | 类型 | MIME | 覆盖状态 | SHA-256 / 引用标识 |",
        "|---|---|---|---|---|",
    ])
    if not assets:
        lines.append("| （没有读取到素材） | - | - | - | - |")
    for asset in assets:
        cid_display = (
            f"{asset.content_id} (未下载外部引用)"
            if asset.content_id.startswith("urlref:")
            else asset.content_id
        )
        lines.append(
            f"| {_cell(asset.path)} | {asset.kind} | {_cell(asset.mime)} | "
            f"{asset.coverage} | `{_cell(cid_display)}` |"
        )

    lines.extend([
        "",
        "## 发现",
        "",
        "| 位置 | 检测器 | 许可证据 | 可能涉及权利 | 状态 | 风险 | 建议 |",
        "|---|---|---|---|---|---|---|",
    ])
    if not findings:
        lines.append("| 本次没有标准化发现；这不表示许可安全。 | - | - | - | - | - | - |")
    for finding in findings:
        recommendation = "；".join(finding.recommendations) or "人工复核"
        raw_loc = asset_paths.get(finding.asset_id, finding.asset_id)
        loc_display = _format_location(raw_loc, finding.location)
        lic_display = _format_evidence_summary(finding)
        rights_display = format_rights_summary(finding.rights_implicated)
        lines.append(
            f"| {_cell(loc_display)} | "
            f"{_cell(finding.detector)}@{_cell(finding.detector_version)} | "
            f"{_cell(lic_display)} | "
            f"{_cell(rights_display)} | "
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
    fields = [
        "entry_type", "entry_id", "location", "asset_id", "status", "risk",
        "rights_implicated", "reason", "recommendation",
        "review_status", "reviewer", "notes", "expires_at",
    ]
    temporary = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    with temporary.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=fields)
        writer.writeheader()
        for finding in findings:
            raw_loc = asset_paths.get(finding.asset_id, finding.asset_id)
            waiver = finding.evidence.get("waiver") if isinstance(finding.evidence.get("waiver"), dict) else {}
            writer.writerow({
                "entry_type": "finding",
                "entry_id": _csv_safe(finding.finding_id),
                "location": _csv_safe(_format_location(raw_loc, finding.location)),
                "asset_id": _csv_safe(finding.asset_id),
                "status": _csv_safe(finding.status),
                "risk": _csv_safe(finding.risk),
                "rights_implicated": _csv_safe(format_rights_summary(finding.rights_implicated)),
                "reason": _csv_safe("；".join(finding.missing_evidence)),
                "recommendation": _csv_safe("；".join(finding.recommendations)),
                "review_status": _csv_safe(finding.review_status),
                "reviewer": _csv_safe(waiver.get("reviewer") or ""),
                "notes": _csv_safe(waiver.get("reason") or ""),
                "expires_at": _csv_safe(waiver.get("expires_at") or ""),
            })
        for error in errors:
            writer.writerow({
                "entry_type": "error",
                "entry_id": _csv_safe(error.code),
                "location": _csv_safe(error.path or error.detector or "run"),
                "asset_id": "",
                "status": "not_detectable",
                "risk": "not_assessable",
                "rights_implicated": "",
                "reason": _csv_safe(error.message),
                "recommendation": "Retry after correcting the error" if error.retryable else "Manual review",
                "review_status": "unreviewed",
                "reviewer": "",
                "notes": "",
                "expires_at": "",
            })
        for warning in warnings:
            writer.writerow({
                "entry_type": "warning",
                "entry_id": _csv_safe(warning.get("code", "warning")),
                "location": _csv_safe(warning.get("path", "run")),
                "asset_id": "",
                "status": "not_detectable",
                "risk": "not_assessable",
                "rights_implicated": "",
                "reason": _csv_safe(warning.get("message", "")),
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
    search_provider_status: dict[str, Any] | None = None,
    cli_network_executed: bool = False,
    cli_network_operations: list[str] | None = None,
) -> None:
    manifest = detectors_manifest or []
    _jsonl(run_dir / "assets.jsonl", assets)
    _jsonl(run_dir / "findings.jsonl", findings)
    _atomic_text(run_dir / "report.md", _markdown(assets, findings, errors, warnings, status, manifest))
    _review_csv(run_dir / "review-queue.csv", assets, findings, errors, warnings)
    queries_payload = build_web_search_queries(
        assets,
        findings,
        search_provider_status=search_provider_status,
        cli_network_executed=cli_network_executed,
        cli_network_operations=cli_network_operations,
    )
    _atomic_text(
        run_dir / "web-search-queries.json",
        json.dumps(queries_payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
    )
