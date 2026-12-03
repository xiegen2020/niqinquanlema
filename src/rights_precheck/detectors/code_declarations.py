from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import re
import tomllib
from typing import TYPE_CHECKING, Any

from .. import __version__
from ..inventory import SPECIAL_CODE_FILENAMES
from ..models import ComponentRecord, UsageContext
from ..spdx_export import KNOWN_SPDX_BY_LOWER, LICENSE_REF_RE
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .policy import (
    _extract_expr_atoms,
    classify_license_expression,
    expressions_compatible_for_conflict,
    normalize_license_fields,
)

if TYPE_CHECKING:
    from ..inventory import InventoryItem

SPDX_LICENSE_RE = re.compile(r"SPDX-License-Identifier:[^\S\r\n]*([^\r\n*#;>]+)", re.IGNORECASE)
SPDX_COPYRIGHT_RE = re.compile(r"SPDX-FileCopyrightText:\s*([^\r\n]+)", re.IGNORECASE)
COPYRIGHT_RE = re.compile(
    r"(?:Copyright(?:\s*\(c\)|\s*©)?|©)\s+([0-9]{4}(?:[-–, ]+[0-9]{4})?[^\r\n]{1,120})",
    re.IGNORECASE,
)
MAX_HEADER_LINES = 60
MAX_READ_BYTES = 512 * 1024

LICENSE_TEXT_HINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("BUSL-1.1", ("business source license 1.1",)),
    ("FSL-1.1-ALv2", ("functional source license, version 1.1", "apache 2.0 future license")),
    ("FSL-1.1-ALv2", ("fsl-1.1-apache-2.0",)),
    ("FSL-1.1-ALv2", ("fsl-1.1-alv2",)),
    ("FSL-1.1-MIT", ("functional source license, version 1.1", "mit future license")),
    ("FSL-1.1-MIT", ("fsl-1.1-mit",)),
    ("FSL-1.1", ("functional source license, version 1.1",)),
    ("AGPL-3.0-or-later", ("affero general public license v3.0 or later",)),
    ("AGPL-3.0-only", ("affero general public license v3.0 only",)),
    ("AGPL-3.0-only", ("gnu affero general public license v3.0",)),
    ("AGPL-3.0-only", ("gnu affero general public license v3",)),
    ("SSPL-1.0", ("server side public license",)),
    ("Elastic-2.0", ("elastic license 2.0",)),
    ("RSALv2", ("redis source available license", "rsalv2")),
    ("RSALv2", ("redis source available license 2.0",)),
    ("Unlicense", ("this is free and unencumbered software released into the public domain",)),
    ("curl", ("permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted", "the name of a copyright holder shall not be used in advertising")),
    ("MIT", ("permission is hereby granted, free of charge", "the mit license")),
    ("MIT", ("permission is hereby granted, free of charge", "furnished to do so, subject to the following conditions")),
    ("Apache-2.0", ("apache license", "version 2.0, january 2004")),
    ("GPL-3.0-only", ("gnu general public license", "version 3, 29 june 2007")),
    ("AGPL-3.0-only", ("gnu affero general public license", "version 3, 19 november 2007")),
    ("GPL-2.0-only", ("gnu general public license", "version 2, june 1991")),
    ("LGPL-2.1-only", ("gnu lesser general public license", "version 2.1, february 1999")),
    ("BSD-3-Clause", ("redistribution and use in source and binary forms", "neither the name of")),
    ("BSD-2-Clause", ("redistribution and use in source and binary forms", "redistributions in binary form")),
    ("ISC", ("permission to use, copy, modify, and/or distribute this software for any purpose",)),
    ("MPL-2.0", ("mozilla public license version 2.0",)),
    ("CC-BY-NC-SA-4.0", ("attribution-noncommercial-sharealike 4.0",)),
    ("CC-BY-NC-ND-4.0", ("attribution-noncommercial-noderivatives 4.0",)),
    ("CC-BY-SA-4.0", ("attribution-sharealike 4.0",)),
    ("CC-BY-ND-4.0", ("attribution-noderivatives 4.0",)),
    ("CC-BY-NC-4.0", ("attribution-noncommercial 4.0",)),
    ("CC-BY-4.0", ("attribution 4.0",)),
    ("CC-BY-NC-4.0", ("creative commons attribution-noncommercial",)),
)
_REUSE_LICENSE_IDS = {
    **KNOWN_SPDX_BY_LOWER,
    **{identifier.lower(): identifier for identifier, _ in LICENSE_TEXT_HINTS},
    "cc-by-nc-nd-3.0": "CC-BY-NC-ND-3.0",
    "cc-by-nc-sa-3.0": "CC-BY-NC-SA-3.0",
    "cc-by-nd-3.0": "CC-BY-ND-3.0",
    "polyform-noncommercial-1.0.0": "PolyForm-Noncommercial-1.0.0",
    "polyform-strict-1.0.0": "PolyForm-Strict-1.0.0",
}
_PACKAGE_FILENAMES = SPECIAL_CODE_FILENAMES | {
    "build.gradle", "build.gradle.kts", "gemfile.lock", "package.json", "package-lock.json",
    "pnpm-lock.yaml", "pyproject.toml", "requirements.txt", "setup.cfg", "uv.lock", "yarn.lock",
}
_DATA_AND_CONFIG_EXTENSIONS = {".cfg", ".ini", ".json", ".json5", ".lock", ".toml", ".xml", ".yaml", ".yml"}


def _read_text_limited(path: Path) -> str | None:
    try:
        with path.open("rb") as source:
            chunk = source.read(MAX_READ_BYTES)
        if b"\x00" in chunk[:4096]:
            return None
        return chunk.decode("utf-8", errors="replace")
    except OSError:
        return None


_MULTI_LICENSE_CHOICE_RE = re.compile(
    r"\b(?:triple[\s-]+licens\w*|tri[\s-]+licens\w*|dual[\s-]+licens\w*|licensed\s+under\s+either|your\s+choice\s+of)\b|\bor\s*\((?:ii|b|c)\)",
    re.IGNORECASE,
)


def _license_hint_family(spdx_id: str) -> str:
    if spdx_id in {"AGPL-3.0-only", "AGPL-3.0-or-later"}:
        return "agpl-3.0"
    if spdx_id in {"GPL-3.0-only", "GPL-3.0-or-later"}:
        return "gpl-3.0"
    if spdx_id in {"LGPL-2.1-only", "LGPL-2.1-or-later"}:
        return "lgpl-2.1"
    if spdx_id.startswith("FSL-1.1"):
        return "fsl-1.1"
    if spdx_id in {"BSD-3-Clause", "BSD-2-Clause"}:
        return "bsd-clause"
    return spdx_id.lower()


def _guess_license_file_hint(text: str) -> str | None:
    lowered = " ".join(text.lower().split())
    distinct_matches: list[str] = []
    seen_families: set[str] = set()
    for spdx_id, needles in LICENSE_TEXT_HINTS:
        family = _license_hint_family(spdx_id)
        if family in seen_families:
            continue
        if all(needle in lowered for needle in needles):
            distinct_matches.append(spdx_id)
            seen_families.add(family)
    if not distinct_matches:
        return None
    if len(distinct_matches) >= 2 and _MULTI_LICENSE_CHOICE_RE.search(lowered):
        return " OR ".join(distinct_matches)
    return distinct_matches[0]


def _extract_license_hint_fragments(text: str, hint: str) -> list[str]:
    lowered = " ".join(text.lower().split())
    fragments: list[str] = []
    seen: set[str] = set()
    for part in (segment.strip() for segment in hint.split(" OR ") if segment.strip()):
        matched_needle: str | None = None
        fallback_needle: str | None = None
        for identifier, needles in LICENSE_TEXT_HINTS:
            if identifier != part:
                continue
            if fallback_needle is None and needles:
                fallback_needle = needles[0]
            if all(needle in lowered for needle in needles):
                matched_needle = needles[0]
                break
        needle = matched_needle or fallback_needle
        if not needle:
            continue
        needle_pattern = r"\s+".join(re.escape(word) for word in needle.split())
        match = re.search(needle_pattern, text, re.IGNORECASE)
        if match:
            line_start = text.rfind("\n", 0, match.start()) + 1
            line_text = text[line_start:].splitlines()[0].strip()[:160]
            if line_text and line_text not in seen:
                seen.add(line_text)
                fragments.append(line_text)
    return fragments[:3]


def _parse_pyproject(path: Path) -> dict[str, Any]:
    raw_text = _read_text_limited(path)
    if raw_text is None:
        return {}
    try:
        data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        return {"parse_error": str(exc)}
    project = data.get("project")
    if not isinstance(project, dict):
        return {}
    raw_license = project.get("license")
    declared: str | None = None
    license_file: str | None = None
    if isinstance(raw_license, str):
        declared = raw_license.strip() or None
    elif isinstance(raw_license, dict):
        if isinstance(raw_license.get("text"), str):
            declared = raw_license["text"].strip() or None
        if isinstance(raw_license.get("file"), str):
            license_file = raw_license["file"].strip() or None
    classifiers = [
        item for item in project.get("classifiers", [])
        if isinstance(item, str) and item.startswith("License ::")
    ]
    if not declared and classifiers:
        declared = classifiers[0].split("::")[-1].strip()
    deps = [item for item in project.get("dependencies", []) if isinstance(item, str)]
    return {
        "ecosystem": "pypi",
        "name": project.get("name"),
        "version": project.get("version"),
        "declared": declared,
        "license_file": license_file,
        "classifiers": classifiers,
        "dependency_count": len(deps),
        "dependencies": deps[:50],
    }


def _parse_package_json(path: Path) -> dict[str, Any]:
    raw_text = _read_text_limited(path)
    if raw_text is None:
        return {}
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return {"parse_error": str(exc)}
    if not isinstance(data, dict):
        return {}
    raw_license = data.get("license")
    declared: str | None = None
    if isinstance(raw_license, str):
        declared = raw_license.strip() or None
    elif isinstance(raw_license, dict) and isinstance(raw_license.get("type"), str):
        declared = raw_license["type"].strip() or None
    elif isinstance(data.get("licenses"), list):
        parts = [
            entry["type"].strip()
            for entry in data["licenses"]
            if isinstance(entry, dict) and isinstance(entry.get("type"), str)
        ]
        if parts:
            declared = " OR ".join(parts)
    deps = data.get("dependencies") if isinstance(data.get("dependencies"), dict) else {}
    dev_deps = data.get("devDependencies") if isinstance(data.get("devDependencies"), dict) else {}
    return {
        "ecosystem": "npm",
        "name": data.get("name"),
        "version": data.get("version"),
        "private": data.get("private"),
        "declared": declared,
        "dependency_count": len(deps),
        "dev_dependency_count": len(dev_deps),
        "dependencies": sorted(deps.keys())[:50],
    }


def _parse_cargo_toml(path: Path) -> dict[str, Any]:
    raw_text = _read_text_limited(path)
    if raw_text is None:
        return {}
    try:
        data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        return {"parse_error": str(exc)}
    package = data.get("package")
    if not isinstance(package, dict):
        return {}
    raw_license = package.get("license")
    declared = raw_license.strip() if isinstance(raw_license, str) and raw_license.strip() else None
    license_file = package.get("license-file") if isinstance(package.get("license-file"), str) else None
    deps = data.get("dependencies") if isinstance(data.get("dependencies"), dict) else {}
    return {
        "ecosystem": "cargo",
        "name": package.get("name"),
        "version": package.get("version"),
        "declared": declared,
        "license_file": license_file,
        "dependency_count": len(deps),
        "dependencies": sorted(deps.keys())[:50],
    }


def _parse_go_mod(path: Path) -> dict[str, Any]:
    raw_text = _read_text_limited(path)
    if raw_text is None:
        return {}
    module_name: str | None = None
    deps: list[str] = []
    in_require = False
    for raw_line in raw_text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("module "):
            module_name = line.split(None, 1)[1].strip()
        elif line.startswith("require ("):
            in_require = True
        elif in_require and line == ")":
            in_require = False
        elif in_require:
            deps.append(line.split()[0])
        elif line.startswith("require "):
            parts = line.split()
            if len(parts) >= 2:
                deps.append(parts[1])
    return {
        "ecosystem": "golang",
        "name": module_name,
        "version": None,
        "declared": None,
        "dependency_count": len(deps),
        "dependencies": deps[:50],
    }


def _scan_header_declarations(path: Path) -> dict[str, Any]:
    raw_text = _read_text_limited(path)
    if raw_text is None:
        return {"spdx_licenses": [], "copyrights": []}
    spdx_licenses: list[dict[str, Any]] = []
    copyrights: list[dict[str, Any]] = []
    for line_number, line in enumerate(raw_text.splitlines()[:MAX_HEADER_LINES], start=1):
        for match in SPDX_LICENSE_RE.finditer(line):
            expr = match.group(1).strip().rstrip("*/").strip()
            if expr:
                spdx_licenses.append({"expression": expr, "line": line_number, "text": line.strip()[:200]})
        spdx_copy = SPDX_COPYRIGHT_RE.search(line)
        if spdx_copy:
            copyrights.append({"holder": spdx_copy.group(1).strip(), "line": line_number, "source": "spdx"})
            continue
        plain_copy = COPYRIGHT_RE.search(line)
        if plain_copy:
            copyrights.append({"holder": plain_copy.group(1).strip(), "line": line_number, "source": "header"})
    return {"spdx_licenses": spdx_licenses, "copyrights": copyrights}


class BuiltinCodeDeclarationDetector(Detector):
    """Zero-dependency declaration & manifest precheck for local code repositories."""

    def __init__(self) -> None:
        super().__init__(
            detector_id="builtin_code_declarations",
            version=__version__,
            supported_kinds={"code", "text"},
            scope="workspace",
            requires_network=False,
            context_sensitive=False,
            rules_version="builtin-2026-12-v4",
        )

    def check_available(self) -> AvailabilityResult:
        return AvailabilityResult(
            available=True,
            reason="Standard-library built-in code declaration precheck",
            detected_version=__version__,
        )

    def components(self) -> list[ComponentRecord]:
        return [
            ComponentRecord(
                name="rights-precheck-builtin-code-declarations",
                version=__version__,
                role="detector",
                code_license="project-internal",
                commercial_status="verified",
                notes="仅提取包清单与文件头声明，不替代 ScanCode 全文扫描或 ORT 传递依赖解析",
            )
        ]

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        raw_manifests: list[dict[str, Any]] = []
        raw_headers: list[dict[str, Any]] = []
        raw_license_files: list[dict[str, Any]] = []
        declared_expressions: dict[str, list[str]] = {}

        top_level_license_items: list[InventoryItem] = []
        has_substantive_code = False
        has_notice_file = False

        for item in items:
            rel_path = item.asset.path
            path = Path(rel_path)
            lower_name = path.name.lower()
            is_top_level = len(path.parts) == 1
            reuse_id = None
            if item.absolute_path.parent.name.lower() == "licenses" and path.suffix.lower() in {".txt", ".md"}:
                reuse_id = _REUSE_LICENSE_IDS.get(path.stem.lower())
                if not reuse_id and LICENSE_REF_RE.fullmatch(path.stem):
                    reuse_id = path.stem

            if item.asset.parent_asset_id is None and not item.asset.metadata.get("license_artifact"):
                has_substantive_code |= lower_name in _PACKAGE_FILENAMES or (
                    item.asset.kind == "code" and path.suffix.lower() not in _DATA_AND_CONFIG_EXTENSIONS
                )

            if reuse_id or (is_top_level and (
                lower_name in {
                    "license", "license.md", "license.txt", "license.rst",
                    "copying", "copying.md", "copying.txt",
                    "unlicense", "unlicense.md", "unlicense.txt",
                }
                or lower_name.startswith(("license-", "license_", "copying.", "copying-", "unlicense-", "unlicense_"))
            )):
                top_level_license_items.append(item)
            if lower_name in {"notice", "notice.md", "notice.txt"} or rel_path.lower().endswith("/notice"):
                has_notice_file = True

            # 1. Inspect LICENSE / COPYING / *.license files for heuristic text hint
            if item.asset.metadata.get("license_artifact"):
                text = _read_text_limited(item.absolute_path) or ""
                spdx_matches = [expression for m in SPDX_LICENSE_RE.finditer(text) if (expression := m.group(1).strip())]
                hint = spdx_matches[0] if spdx_matches else reuse_id or _guess_license_file_hint(text)
                raw_license_files.append({"path": rel_path, "hint": hint, "spdx_matches": spdx_matches})
                if hint:
                    fragments = spdx_matches[:3]
                    if not fragments and reuse_id:
                        fragments = [rel_path]
                    if not fragments:
                        fragments = _extract_license_hint_fragments(text, hint)
                    declared_expressions.setdefault(hint, []).append(rel_path)
                    findings_by_asset.setdefault(item.asset.asset_id, []).append({
                        "method": "license_file_declaration",
                        "license": {
                            "declared": hint,
                            "detected": None,
                            "concluded": None,
                            "license_url": None,
                            "conditions": [],
                            "scope_checked": False,
                        },
                        "evidence": {
                            "raw_score": None,
                            "calibrated_confidence": None,
                            "matched_fragments": fragments,
                            "source_kind": "license_file",
                        },
                        "coverage": {
                            "database": "builtin-heuristic-headers",
                            "limitations": ["仅做关键词提示，不能替代 ScanCode 全文许可证规则匹配"],
                        },
                    })
                elif lower_name.startswith(("license", "copying", "unlicense")):
                    findings_by_asset.setdefault(item.asset.asset_id, []).append({
                        "method": "license_file_declaration",
                        "status": "needs_information",
                        "risk": "medium",
                        "_skip_policy": True,
                        "license": {
                            "declared": None,
                            "detected": None,
                            "concluded": None,
                            "license_url": None,
                            "conditions": [],
                            "scope_checked": False,
                        },
                        "evidence": {"raw_score": None, "calibrated_confidence": None},
                        "missing_evidence": ["存在许可证文件，但内置启发式未匹配到常见标准许可模板"],
                        "recommendations": ["运行 ScanCode Toolkit 进行全文规则匹配并人工复核 LICENSE 内容"],
                    })

            # 2. Parse package manifests
            manifest_info: dict[str, Any] = {}
            if lower_name == "pyproject.toml":
                manifest_info = _parse_pyproject(item.absolute_path)
            elif lower_name == "package.json":
                manifest_info = _parse_package_json(item.absolute_path)
            elif lower_name == "cargo.toml":
                manifest_info = _parse_cargo_toml(item.absolute_path)
            elif lower_name == "go.mod":
                manifest_info = _parse_go_mod(item.absolute_path)

            if manifest_info:
                manifest_entry = {"path": rel_path, **manifest_info}
                raw_manifests.append(manifest_entry)
                if "parse_error" in manifest_info:
                    findings_by_asset.setdefault(item.asset.asset_id, []).append({
                        "method": "manifest_parse",
                        "status": "not_detectable",
                        "risk": "not_assessable",
                        "_skip_policy": True,
                        "evidence": {"parse_error": manifest_info["parse_error"]},
                        "missing_evidence": [f"包清单解析失败：{manifest_info['parse_error']}"],
                        "recommendations": ["修复清单格式后重新扫描"],
                    })
                else:
                    declared = manifest_info.get("declared")
                    if declared:
                        declared_expressions.setdefault(declared, []).append(rel_path)
                    dep_count = int(manifest_info.get("dependency_count") or 0)
                    missing: list[str] = []
                    recs: list[str] = []
                    if not declared and lower_name != "go.mod":
                        missing.append(f"{lower_name} 中未声明 license 字段")
                        recs.append(f"在 {rel_path} 中补充明确的 SPDX 许可证声明")
                    if dep_count > 0:
                        missing.append(f"发现 {dep_count} 个直接依赖，但当前未执行传递依赖与源码下载解析")
                        recs.append("接入 ORT 或对已落地依赖源码运行 ScanCode 核验第三方依赖许可")
                    findings_by_asset.setdefault(item.asset.asset_id, []).append({
                        "method": "package_manifest_declaration",
                        "candidate": {
                            "title": manifest_info.get("name"),
                            "version": manifest_info.get("version"),
                            "author": None,
                            "source_url": None,
                            "landing_page": None,
                        },
                        "license": {
                            "declared": declared,
                            "detected": None,
                            "concluded": None,
                            "license_url": None,
                            "conditions": [],
                            "scope_checked": False,
                        },
                        "evidence": {
                            "raw_score": None,
                            "calibrated_confidence": None,
                            "ecosystem": manifest_info.get("ecosystem"),
                            "dependency_count": dep_count,
                            "dependencies_sample": manifest_info.get("dependencies", []),
                        },
                        "coverage": {
                            "database": "builtin-manifest-parser",
                            "limitations": ["仅解析项目声明的直接清单字段，不下载或扫描传递依赖源码"],
                        },
                        "missing_evidence": missing,
                        "recommendations": recs,
                    })

            # 3. Scan source/text header SPDX & Copyright lines
            if item.asset.kind == "code" and not item.asset.metadata.get("license_artifact"):
                header = _scan_header_declarations(item.absolute_path)
                if header["spdx_licenses"] or header["copyrights"]:
                    raw_headers.append({"path": rel_path, **header})
                for spdx_hit in header["spdx_licenses"]:
                    expr = spdx_hit["expression"]
                    declared_expressions.setdefault(expr, []).append(rel_path)
                    authors = [entry["holder"] for entry in header["copyrights"]]
                    findings_by_asset.setdefault(item.asset.asset_id, []).append({
                        "method": "spdx_header_declaration",
                        "location": {"line_start": spdx_hit["line"], "line_end": spdx_hit["line"]},
                        "candidate": {
                            "title": None,
                            "author": authors[0] if authors else None,
                            "version": None,
                            "source_url": None,
                            "landing_page": None,
                        },
                        "license": {
                            "declared": expr,
                            "detected": None,
                            "concluded": None,
                            "license_url": None,
                            "conditions": [],
                            "scope_checked": False,
                        },
                        "evidence": {
                            "raw_score": None,
                            "calibrated_confidence": None,
                            "matched_fragments": [spdx_hit["text"]],
                            "copyrights": header["copyrights"],
                        },
                        "coverage": {
                            "database": "builtin-spdx-header",
                            "limitations": [f"仅检查文件前 {MAX_HEADER_LINES} 行声明，不校验全文是否混入其他版权代码"],
                        },
                    })

        # 4. Workspace-level checks: missing LICENSE, missing NOTICE for Apache-2.0, conflicting declarations
        workspace_findings: list[dict[str, Any]] = []
        if has_substantive_code and not top_level_license_items:
            workspace_findings.append({
                "method": "workspace_license_presence",
                "status": "needs_information",
                "risk": "medium",
                "_skip_policy": True,
                "missing_evidence": ["仓库根目录未找到 LICENSE 或 COPYING 许可全文文件"],
                "recommendations": ["确认项目适用许可证并在仓库根目录补充完整 LICENSE 文件"],
                "evidence": {"raw_score": None, "calibrated_confidence": None},
            })

        apache_sources = [
            src for expr, srcs in declared_expressions.items()
            if "apache-2.0" in _extract_expr_atoms(expr)[0]
            for src in srcs
        ]
        if apache_sources and not has_notice_file:
            workspace_findings.append({
                "method": "apache_notice_check",
                "status": "needs_information",
                "risk": "low",
                "_skip_policy": True,
                "license": {
                    "declared": "Apache-2.0",
                    "detected": None,
                    "concluded": None,
                    "license_url": None,
                    "conditions": ["preserve_notice_if_present"],
                    "scope_checked": False,
                },
                "evidence": {"apache_declared_in": sorted(set(apache_sources))},
                "missing_evidence": ["项目声明了 Apache-2.0，但未发现 NOTICE 文件"],
                "recommendations": ["核实上游或本项目是否包含需保留的 Apache-2.0 NOTICE 声明"],
            })

        expr_list = sorted(declared_expressions)
        has_incompatible_pair = False
        for i in range(len(expr_list)):
            for j in range(i + 1, len(expr_list)):
                if not expressions_compatible_for_conflict(expr_list[i], expr_list[j]):
                    has_incompatible_pair = True
                    break
            if has_incompatible_pair:
                break
        if len(declared_expressions) > 1 and has_incompatible_pair:
            workspace_findings.append({
                "method": "workspace_declaration_conflict",
                "license": {
                    "declared": " AND ".join(sorted(declared_expressions)),
                    "detected": None,
                    "concluded": None,
                    "license_url": None,
                    "conditions": [],
                    "scope_checked": False,
                },
                "evidence": {
                    "raw_score": None,
                    "calibrated_confidence": None,
                    "license_conflict": True,
                    "declarations_by_expression": declared_expressions,
                },
                "missing_evidence": [
                    f"仓库内检测到多类可能冲突的许可声明：{', '.join(sorted(declared_expressions))}"
                ],
                "recommendations": [
                    "逐项核对顶层 LICENSE、包清单与各源码文件的 SPDX 声明，确认兼容关系并完成人工复核"
                ],
            })

        if workspace_findings:
            findings_by_asset["__workspace__"] = workspace_findings

        return WorkspaceDetectorResult(
            raw={
                "scanned_code_and_text_items": len(items),
                "top_level_licenses": [item.asset.path for item in top_level_license_items],
                "has_notice_file": has_notice_file,
                "declared_expressions": declared_expressions,
                "license_files": raw_license_files,
                "manifests": raw_manifests,
                "headers": raw_headers,
            },
            findings_by_asset=findings_by_asset,
        )

    def evaluate_with_context(
        self,
        result: WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> WorkspaceDetectorResult:
        evaluated_map: dict[str, list[dict[str, Any]]] = {}
        for asset_key, templates in result.findings_by_asset.items():
            evaluated_map[asset_key] = [
                normalize_license_fields(deepcopy(template), usage, source_kind="declaration_only")
                for template in templates
            ]
        return WorkspaceDetectorResult(raw=result.raw, findings_by_asset=evaluated_map)
