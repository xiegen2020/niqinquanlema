from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any
import uuid

from . import __version__
from .governance import VALID_WAIVER_STATUSES
from .models import Asset, Finding
from .spdx_export import _to_spdx_expression


def _atomic_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def _purl_for_pkg(ecosystem: str, name: str, version: str | None) -> str:
    eco_map = {
        "npm": "npm",
        "pnpm": "npm",
        "cargo": "cargo",
        "go": "golang",
        "uv": "pypi",
        "poetry": "pypi",
        "pypi": "pypi",
        "composer": "composer",
        "maven": "maven",
        "gradle": "maven",
        "nuget": "nuget",
        "swift": "swift",
        "cocoapods": "cocoapods",
    }
    p_type = eco_map.get(ecosystem.lower(), "generic")
    if p_type == "npm" and name.startswith("@"):
        encoded_name = name.replace("@", "%40", 1)
    elif p_type == "maven" and ":" in name:
        group_id, artifact_id = name.split(":", 1)
        encoded_name = f"{group_id}/{artifact_id}"
    else:
        encoded_name = name
    ver_part = f"@{version}" if version else ""
    return f"pkg:{p_type}/{encoded_name}{ver_part}"


def build_cyclonedx_document(
    *,
    run_id: str,
    input_target: str,
    assets: list[Asset],
    findings: list[Finding],
) -> dict[str, Any]:
    """Build a CycloneDX 1.5 JSON SBOM covering scanned assets and resolved lockfile dependencies."""
    findings_by_asset: dict[str, list[Finding]] = {}
    for f in findings:
        findings_by_asset.setdefault(f.asset_id, []).append(f)

    extracted_refs: dict[str, dict[str, str]] = {}
    components: list[dict[str, Any]] = []
    seen_purls: set[str] = set()

    for asset in assets:
        af = findings_by_asset.get(asset.asset_id, [])
        concluded = next((f.license.get("concluded") for f in af if f.license.get("concluded")), None)
        detected = next((f.license.get("detected") for f in af if f.license.get("detected")), None)
        declared = next((f.license.get("declared") for f in af if f.license.get("declared")), None)
        raw_expr = concluded or detected or declared
        spdx_expr = _to_spdx_expression(raw_expr, extracted_refs) if raw_expr else None

        sha_hex = asset.content_id.split(":", 1)[1] if ":" in asset.content_id else asset.content_id
        comp_type = "library" if asset.kind == "code" else "data" if asset.kind in {"font", "image", "audio", "video"} else "file"
        top_risk = "low"
        for rank_name in ("high", "not_assessable", "medium", "needs_evidence", "low"):
            if any(f.risk == rank_name for f in af):
                top_risk = rank_name
                break

        comp: dict[str, Any] = {
            "bom-ref": asset.asset_id,
            "type": comp_type,
            "name": asset.path,
            "mime-type": asset.mime,
            "hashes": [{"alg": "SHA-256", "content": sha_hex}],
            "properties": [
                {"name": "rights-precheck:kind", "value": asset.kind},
                {"name": "rights-precheck:coverage", "value": asset.coverage},
                {"name": "rights-precheck:risk", "value": top_risk},
            ],
        }
        if spdx_expr and spdx_expr != "NOASSERTION":
            comp["licenses"] = [{"expression": spdx_expr}]
        components.append(comp)

        # Expand resolved lockfile transitive dependencies into CycloneDX library components
        for f in af:
            if f.method != "lockfile_transitive_dependencies":
                continue
            for pkg in (f.evidence.get("packages") or []):
                if not isinstance(pkg, dict) or not pkg.get("name"):
                    continue
                eco = str(pkg.get("ecosystem") or "generic")
                pname = str(pkg["name"])
                pver = str(pkg.get("version") or "").strip() or None
                purl = _purl_for_pkg(eco, pname, pver)
                if purl in seen_purls:
                    continue
                seen_purls.add(purl)
                p_lic_raw = pkg.get("license")
                p_spdx = _to_spdx_expression(p_lic_raw, extracted_refs) if isinstance(p_lic_raw, str) and p_lic_raw.strip() else None
                is_dev = bool(pkg.get("dev"))
                pkg_comp: dict[str, Any] = {
                    "bom-ref": purl,
                    "type": "library",
                    "name": pname,
                    "purl": purl,
                    "scope": "optional" if is_dev else "required",
                    "properties": [
                        {"name": "rights-precheck:ecosystem", "value": eco},
                        {"name": "rights-precheck:lockfile", "value": asset.path},
                        {"name": "rights-precheck:resolved_from", "value": str(pkg.get("resolved_from") or "unresolved")},
                        {"name": "rights-precheck:dev", "value": "true" if is_dev else "false"},
                    ],
                }
                if pkg.get("entry_kind"):
                    pkg_comp["properties"].append({"name": "rights-precheck:entry_kind", "value": str(pkg["entry_kind"])})
                if pver:
                    pkg_comp["version"] = pver
                if p_spdx and p_spdx != "NOASSERTION":
                    pkg_comp["licenses"] = [{"expression": p_spdx}]
                components.append(pkg_comp)
            if f.evidence.get("packages_truncated"):
                comp["properties"].append({"name": "rights-precheck:lockfile_packages_truncated", "value": "true"})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'rights-precheck:{run_id}')}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "rights-precheck",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": Path(input_target).name or input_target,
                "bom-ref": f"root-{run_id}",
            },
        },
        "components": components,
    }


def write_cyclonedx_document(
    output_path: Path,
    *,
    run_id: str,
    input_target: str,
    assets: list[Asset],
    findings: list[Finding],
) -> Path:
    doc = build_cyclonedx_document(
        run_id=run_id,
        input_target=input_target,
        assets=assets,
        findings=findings,
    )
    _atomic_text(output_path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    return output_path


def build_third_party_notices(
    *,
    input_target: str,
    assets: list[Asset],
    findings: list[Finding],
) -> str:
    """Aggregate attribution, license, font, icon, and media notices into a release-ready THIRD-PARTY-NOTICES.md."""
    assets_by_id = {a.asset_id: a for a in assets}
    code_entries: list[tuple[str, str, str]] = []  # (name/path, license, author/copyright)
    transitive_entries: list[tuple[str, str, str, str]] = []  # (pkg@ver, eco, license, source)
    icon_entries: list[tuple[str, str, str]] = []
    font_entries: list[tuple[str, str, str]] = []
    media_entries: list[tuple[str, str, str, str]] = []  # (kind, path, license, author/source)
    blockers: list[tuple[str, str, str, str]] = []

    seen_code: set[tuple[str, str]] = set()
    seen_trans: set[tuple[str, str]] = set()
    seen_icons: set[tuple[str, str]] = set()
    seen_fonts: set[tuple[str, str]] = set()
    seen_media: set[tuple[str, str]] = set()

    for f in findings:
        asset = assets_by_id.get(f.asset_id)
        path = asset.path if asset else "__workspace__"
        kind = asset.kind if asset else "workspace"
        lic = f.license.get("concluded") or f.license.get("detected") or f.license.get("declared") or ""
        author = str((f.candidate or {}).get("author") or "").strip()
        title = str((f.candidate or {}).get("title") or "").strip()
        src_url = str((f.candidate or {}).get("source_url") or (f.candidate or {}).get("landing_page") or "").strip()

        if f.risk == "high" and f.review_status not in VALID_WAIVER_STATUSES:
            reason = (f.missing_evidence[0] if f.missing_evidence else f.method)
            blockers.append((path, f.detector, lic or "-", reason))

        if f.method == "lockfile_transitive_dependencies":
            for pkg in (f.evidence.get("packages") or []):
                if not isinstance(pkg, dict) or not pkg.get("name"):
                    continue
                pv = f"{pkg['name']}@{pkg['version']}" if pkg.get("version") else str(pkg["name"])
                plic = str(pkg.get("license") or "UNRESOLVED")
                key = (pv, plic)
                if key not in seen_trans:
                    seen_trans.add(key)
                    transitive_entries.append((pv, str(pkg.get("ecosystem") or "-"), plic, str(pkg.get("resolved_from") or "-")))
            continue

        if f.detector in {"scancode", "builtin_code_declarations", "reuse"} and lic:
            key = (path, lic)
            if key not in seen_code:
                seen_code.add(key)
                code_entries.append((path, lic, author or "-"))
        elif f.detector == "icon_inspect" and (title or lic):
            label = title or path
            key = (label, lic or f.method)
            if key not in seen_icons:
                seen_icons.add(key)
                icon_entries.append((label, lic or "Review Required", path))
        elif f.detector == "font_inspect" and (title or path):
            label = title or path
            key = (label, lic or "-")
            if key not in seen_fonts:
                seen_fonts.add(key)
                rfn = [c for c in (f.license.get("conditions") or []) if str(c).startswith("reserved_font_name:")]
                extra = f"{author} ({'; '.join(rfn)})" if rfn else (author or "-")
                font_entries.append((label, lic or "Unknown", extra))
        elif f.detector in {"article_inspect", "image_inspect", "audio_inspect"} and lic:
            key = (path, lic)
            if key not in seen_media:
                seen_media.add(key)
                media_entries.append((kind, path, lic, author or src_url or "-"))

    lines = [
        "# THIRD-PARTY NOTICES",
        "",
        f"- 扫描目标：`{input_target}`",
        f"- 生成时间：`{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')}`",
        f"- 生成工具：`rights-precheck {__version__}`（请由法务/合规复核后随正式版本发布）",
        "",
    ]

    if blockers:
        lines.extend([
            "## 发版前阻断项（高风险 / 未清权，请先清除或补证）",
            "",
            "| 资产路径 | 检测器 | 许可/声明 | 阻断原因 |",
            "|---|---|---|---|",
        ])
        for bp, bdet, blic, breason in blockers:
            lines.append(f"| `{bp}` | `{bdet}` | `{blic}` | {breason.replace('|', '/')} |")
        lines.append("")

    lines.extend(["## 1. 代码文件与直接包许可声明", ""])
    if code_entries:
        lines.extend(["| 路径 | 许可证 | 版权声明/作者 |", "|---|---|---|"])
        for p, lic, a in sorted(code_entries):
            lines.append(f"| `{p}` | `{lic}` | {a.replace('|', '/')} |")
    else:
        lines.append("_无检出代码许可记录。_")
    lines.append("")

    lines.extend(["## 2. 锁文件传递依赖组件清单", ""])
    if transitive_entries:
        lines.extend(["| 组件 | 生态 | 许可证 | 解析来源 |", "|---|---|---|---|"])
        for pv, eco, plic, src in sorted(transitive_entries):
            lines.append(f"| `{pv}` | `{eco}` | `{plic}` | `{src}` |")
    else:
        lines.append("_未检测到锁文件传递依赖记录。_")
    lines.append("")

    lines.extend(["## 3. 图标库与品牌素材声明", ""])
    if icon_entries:
        lines.extend(["| 图标库/品牌 | 许可证/权利提示 | 引用位置 |", "|---|---|---|"])
        for lbl, ilic, ipath in sorted(icon_entries):
            lines.append(f"| {lbl.replace('|', '/')} | `{ilic}` | `{ipath}` |")
    else:
        lines.append("_无检出第三方图标库记录。_")
    lines.append("")

    lines.extend(["## 4. 字体许可与保留字体名声明", ""])
    if font_entries:
        lines.extend(["| 字体名称 | 许可证 | 作者 / RFN 备注 |", "|---|---|---|"])
        for flbl, flic, fex in sorted(font_entries):
            lines.append(f"| {flbl.replace('|', '/')} | `{flic}` | {fex.replace('|', '/')} |")
    else:
        lines.append("_无检出字体文件记录。_")
    lines.append("")

    lines.extend(["## 5. 文章、图片与音视频署名与授权记录", ""])
    if media_entries:
        lines.extend(["| 类型 | 路径 | 许可证 | 署名/来源 |", "|---|---|---|---|"])
        for mk, mp, ml, ma in sorted(media_entries):
            lines.append(f"| `{mk}` | `{mp}` | `{ml}` | {ma.replace('|', '/')} |")
    else:
        lines.append("_无检出带许可声明的文章/图片/音视频记录。_")
    lines.append("")
    return "\n".join(lines)


def write_third_party_notices(
    output_path: Path,
    *,
    input_target: str,
    assets: list[Asset],
    findings: list[Finding],
) -> Path:
    content = build_third_party_notices(
        input_target=input_target,
        assets=assets,
        findings=findings,
    )
    _atomic_text(output_path, content)
    return output_path


def build_sarif_document(
    *,
    run_id: str,
    input_target: str,
    assets: list[Asset],
    findings: list[Finding],
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document for GitHub Code Scanning, GitLab, and IDE viewers."""
    assets_by_id = {a.asset_id: a for a in assets}
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    level_map = {
        "high": "error",
        "medium": "warning",
        "not_assessable": "warning",
        "needs_evidence": "note",
        "low": "note",
    }

    for f in findings:
        rule_id = f"{f.detector}/{f.method}"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f.method,
                "shortDescription": {"text": f"rights-precheck {f.detector}: {f.method}"},
                "properties": {"tags": ["rights", "license", "copyright", f.detector]},
            }

        asset = assets_by_id.get(f.asset_id)
        uri = (asset.path if asset else ".").replace("\\", "/")
        loc_obj: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
        loc = f.location or {}
        if isinstance(loc.get("line_start"), int) and loc["line_start"] >= 1:
            region: dict[str, Any] = {"startLine": loc["line_start"]}
            if isinstance(loc.get("line_end"), int) and loc["line_end"] >= loc["line_start"]:
                region["endLine"] = loc["line_end"]
            loc_obj["physicalLocation"]["region"] = region

        lic_text = f.license.get("concluded") or f.license.get("detected") or f.license.get("declared")
        msg_parts = [f"[{f.risk}/{f.status}]"]
        if lic_text:
            msg_parts.append(f"license={lic_text}")
        if f.missing_evidence:
            msg_parts.append(f.missing_evidence[0])
        elif f.recommendations:
            msg_parts.append(f.recommendations[0])

        res_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level_map.get(f.risk, "note"),
            "message": {"text": " | ".join(msg_parts)},
            "locations": [loc_obj],
            "partialFingerprints": {
                "findingId": f.finding_id,
                "contentId": asset.content_id if asset else "workspace",
            },
            "properties": {
                "risk": f.risk,
                "status": f.status,
                "detector": f.detector,
                "review_status": f.review_status,
            },
        }
        if f.review_status in VALID_WAIVER_STATUSES:
            waiver_info = f.evidence.get("waiver") if isinstance(f.evidence.get("waiver"), dict) else {}
            res_entry["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": (
                        f"{waiver_info.get('waiver_id', 'waived')} "
                        f"(reviewer={waiver_info.get('reviewer', 'manual')}): "
                        f"{waiver_info.get('reason', 'approved')}"
                    ),
                }
            ]
        results.append(res_entry)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "rights-precheck",
                        "version": __version__,
                        "informationUri": "https://spdx.org/licenses/",
                        "rules": list(rules_map.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {"run_id": run_id, "input_target": input_target},
                    }
                ],
                "results": results,
            }
        ],
    }


def write_sarif_document(
    output_path: Path,
    *,
    run_id: str,
    input_target: str,
    assets: list[Asset],
    findings: list[Finding],
) -> Path:
    doc = build_sarif_document(
        run_id=run_id,
        input_target=input_target,
        assets=assets,
        findings=findings,
    )
    _atomic_text(output_path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    return output_path


def _md_cell(text: str, *, max_len: int = 120) -> str:
    cleaned = " ".join(str(text or "").split()).replace("|", "\\|")
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1] + "…"
    return cleaned or "-"


def build_pr_comment_markdown(
    run_dir: Path,
    *,
    max_rows: int = 30,
    include_context_only: bool = False,
) -> str:
    """Build an idempotent GitHub/GitLab PR review comment Markdown summary from a completed scan run directory."""
    run_path = Path(run_dir)
    if (run_path / "runs").is_dir() and not (run_path / "findings.jsonl").is_file():
        candidates = sorted(p for p in (run_path / "runs").iterdir() if p.is_dir() and (p / "findings.jsonl").is_file())
        if candidates:
            run_path = candidates[-1]

    findings_file = run_path / "findings.jsonl"
    assets_file = run_path / "assets.jsonl"
    run_json_file = run_path / "run.json"
    if not findings_file.is_file():
        raise FileNotFoundError(f"findings.jsonl not found in run directory: {run_path}")

    run_meta = json.loads(run_json_file.read_text(encoding="utf-8")) if run_json_file.is_file() else {}
    assets_by_id: dict[str, dict[str, Any]] = {}
    if assets_file.is_file():
        for line in assets_file.read_text(encoding="utf-8").splitlines():
            if line.strip():
                a = json.loads(line)
                assets_by_id[a["asset_id"]] = a

    all_findings = [
        json.loads(line)
        for line in findings_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    context_only_skipped = 0
    active_findings: list[dict[str, Any]] = []
    for f in all_findings:
        ev = f.get("evidence") or {}
        if not include_context_only and ev.get("changed_only_context_only") is True:
            context_only_skipped += 1
            continue
        active_findings.append(f)

    high_items: list[dict[str, Any]] = []
    review_items: list[dict[str, Any]] = []
    waived_items: list[dict[str, Any]] = []
    counts = {"high": 0, "medium": 0, "needs_evidence": 0, "low": 0, "not_assessable": 0, "waived": 0}

    for f in active_findings:
        ev = f.get("evidence") or {}
        is_waived = f.get("review_status") in VALID_WAIVER_STATUSES or ev.get("waiver_status") == "applied"
        risk = str(f.get("risk") or "needs_evidence")
        if is_waived:
            counts["waived"] += 1
            waived_items.append(f)
            continue
        if risk in counts:
            counts[risk] += 1
        if risk == "high":
            high_items.append(f)
        elif risk in {"medium", "needs_evidence", "not_assessable"}:
            review_items.append(f)

    if counts["high"] > 0:
        badge = f"❌ 阻断：发现 **{counts['high']}** 项高风险问题必须清除或替换"
    elif counts["medium"] + counts["needs_evidence"] + counts["not_assessable"] > 0:
        badge = f"⚠️ 需人工复核：无高风险阻断项，发现 **{counts['medium']}** 项中风险、**{counts['needs_evidence']}** 项待补证"
    else:
        badge = "✅ 通过：当前变更范围内未发现版权/许可阻断项"

    run_id = str(run_meta.get("run_id") or run_path.name)
    lines: list[str] = [
        "<!-- rights-precheck-pr-comment -->",
        "## Rights Precheck 跨媒介版权与许可预检",
        "",
        badge,
        "",
        "| 风险级别 | 数量 | 处置建议 |",
        "|---|---:|---|",
        f"| 🔴 High（高风险阻断） | {counts['high']} | 必须清除、替换或取得书面授权 |",
        f"| 🟠 Medium（中风险） | {counts['medium']} | 核对适用许可义务或补充来源/授权证明 |",
        f"| 🟡 Needs Evidence（待补证） | {counts['needs_evidence']} | 补充来源页、授权凭证或人工确认 |",
        f"| ⚪ Not Assessable（无法评估） | {counts['not_assessable']} | 检查损坏/加密文件或补齐检测工具 |",
        f"| 🟢 Low（低风险） | {counts['low']} | 保留常规版权与 NOTICE 声明即可 |",
        f"| 🛡️ Waived（已豁免） | {counts['waived']} | 已命中有效 SHA-256 绑定人工复核豁免 |",
        "",
    ]

    if context_only_skipped > 0:
        lines.append(
            f"> 注：增量模式（`--changed-only` / `--git-diff`）已自动隔离 **{context_only_skipped}** 条未改动根目录既有上下文发现，避免误阻断本次 PR。"
        )
        lines.append("")

    def _fmt_row(f: dict[str, Any]) -> str:
        aid = str(f.get("asset_id") or "")
        path_str = (assets_by_id.get(aid) or {}).get("path") or aid
        lic = f.get("license") or {}
        lic_disp = lic.get("detected") or lic.get("declared") or (f.get("candidate") or {}).get("title") or "-"
        recs = f.get("recommendations") or f.get("missing_evidence") or []
        action = recs[0] if recs else "-"
        return f"| `{_md_cell(path_str, max_len=70)}` | `{_md_cell(f.get('detector', '') + '/' + f.get('method', ''), max_len=48)}` | {_md_cell(str(lic_disp), max_len=48)} | {_md_cell(str(action), max_len=95)} |"

    if high_items:
        lines.append("### 🔴 必须清除 / 替换（High）")
        lines.append("")
        lines.append("| 素材路径 | 检测器/规则 | 识别许可/图库 | 处置建议 |")
        lines.append("|---|---|---|---|")
        for f in high_items[:max_rows]:
            lines.append(_fmt_row(f))
        if len(high_items) > max_rows:
            lines.append(f"\n*另有 {len(high_items) - max_rows} 条高风险项已省略，请查看完整 `report.md` 或 SARIF 报告。*")
        lines.append("")

    if review_items:
        use_details = len(review_items) > 8
        if use_details:
            lines.append(f"<details><summary>🟠 需补证 / 人工复核清单（共 {len(review_items)} 项，点击展开）</summary>")
            lines.append("")
        else:
            lines.append("### 🟠 需补证 / 人工复核清单")
            lines.append("")
        lines.append("| 素材路径 | 检测器/规则 | 声明/候选 | 下一步建议 |")
        lines.append("|---|---|---|---|")
        for f in review_items[:max_rows]:
            lines.append(_fmt_row(f))
        if len(review_items) > max_rows:
            lines.append(f"\n*另有 {len(review_items) - max_rows} 条复核项已省略，请查看 `review-queue.csv`。*")
        if use_details:
            lines.append("")
            lines.append("</details>")
        lines.append("")

    if waived_items:
        lines.append("<details><summary>🛡️ 已命中有效人工复核豁免（" + str(len(waived_items)) + " 项）</summary>")
        lines.append("")
        lines.append("| 素材路径 | 豁免 ID | 审核人 | 有效期 | 说明 |")
        lines.append("|---|---|---|---|---|")
        for f in waived_items[:max_rows]:
            aid = str(f.get("asset_id") or "")
            path_str = (assets_by_id.get(aid) or {}).get("path") or aid
            w = (f.get("evidence") or {}).get("waiver") or {}
            lines.append(
                f"| `{_md_cell(path_str, max_len=64)}` | `{_md_cell(w.get('waiver_id', '-'), max_len=32)}` "
                f"| {_md_cell(w.get('reviewer', '-'), max_len=24)} | {_md_cell(w.get('expires_at') or '永久', max_len=16)} "
                f"| {_md_cell(w.get('reason', '-'), max_len=70)} |"
            )
        lines.append("")
        lines.append("</details>")
        lines.append("")

    lines.append(f"<sub>Run ID: `{run_id}` · rights-precheck v{__version__} · 默认纯离线预检，不构成法律意见</sub>")
    return "\n".join(lines) + "\n"


def write_pr_comment_markdown(
    run_dir: Path,
    output_path: Path,
    *,
    max_rows: int = 30,
    include_context_only: bool = False,
) -> Path:
    md = build_pr_comment_markdown(
        run_dir,
        max_rows=max_rows,
        include_context_only=include_context_only,
    )
    _atomic_text(output_path, md)
    return output_path
