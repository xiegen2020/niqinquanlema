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
    }
    p_type = eco_map.get(ecosystem.lower(), "generic")
    encoded_name = name.replace("@", "%40", 1) if p_type == "npm" and name.startswith("@") else name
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
        for p, l, a in sorted(code_entries):
            lines.append(f"| `{p}` | `{l}` | {a.replace('|', '/')} |")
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
