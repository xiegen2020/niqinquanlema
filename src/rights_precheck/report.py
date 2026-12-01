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
        "| 位置 | 检测器 | 许可证据 | 状态 | 风险 | 建议 |",
        "|---|---|---|---|---|---|",
    ])
    if not findings:
        lines.append("| 本次没有标准化发现；这不表示许可安全。 | - | - | - | - | - |")
    for finding in findings:
        recommendation = "；".join(finding.recommendations) or "人工复核"
        raw_loc = asset_paths.get(finding.asset_id, finding.asset_id)
        loc_display = _format_location(raw_loc, finding.location)
        lic_display = _format_evidence_summary(finding)
        lines.append(
            f"| {_cell(loc_display)} | "
            f"{_cell(finding.detector)}@{_cell(finding.detector_version)} | "
            f"{_cell(lic_display)} | "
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
