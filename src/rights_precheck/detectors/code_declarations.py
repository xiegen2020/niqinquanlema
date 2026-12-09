from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import re
import tomllib
from typing import TYPE_CHECKING, Any
import xml.etree.ElementTree as ET

from .. import __version__
from ..inventory import SPECIAL_CODE_FILENAMES
from ..models import ComponentRecord, UsageContext
from ..spdx_export import KNOWN_SPDX_BY_LOWER, LICENSE_REF_RE
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .lockfile_deps import LOCKFILE_FILENAMES, evaluate_lockfile_finding, inspect_lockfile
from .policy import (
    _extract_expr_atoms,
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


def _clean_spdx_expression(raw: str) -> str:
    """Strip surrounding Markdown backticks, quotes, comment delimiters, and unbalanced parens from SPDX expressions."""
    expr = raw.strip().rstrip("*/").strip()
    expr = expr.strip("`'\",;.")
    while expr.endswith(")") and expr.count(")") > expr.count("("):
        expr = expr[:-1].strip(" \t`'\",;.")
    while expr.startswith("(") and expr.count("(") > expr.count(")"):
        expr = expr[1:].strip(" \t`'\",;.")
    return expr.strip()


LICENSE_TEXT_HINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("BUSL-1.1", ("business source license 1.1",)),
    ("MSCL-1.0-GPL", ("monospace sustainable core license", "mscl-1.0-gpl")),
    ("MSCL-1.0", ("monospace sustainable core license",)),
    ("SUL-1.0", ("sustainable use license",)),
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
    ("LicenseRef-Timescale", ("timescale license",)),
    ("LicenseRef-CockroachDB", ("cockroachdb software license",)),
    ("LicenseRef-CockroachDB", ("cockroachdb enterprise license",)),
    ("Ruby OR BSD-2-Clause", ("ruby is copyrighted free software", "2-clause bsdl")),
    ("Unlicense", ("this is free and unencumbered software released into the public domain",)),
    ("PSF-2.0", ("psf license agreement for python",)),
    ("PSF-2.0", ("python software foundation license version 2",)),
    ("PSF-2.0", ("python software foundation license", "history of the software")),
    ("BSL-1.0", ("boost software license - version 1.0",)),
    ("BSL-1.0", ("boost software license", "permission is hereby granted, free of charge")),
    ("EPL-2.0", ("eclipse public license - v 2.0",)),
    ("EPL-2.0", ("eclipse public license 2.0",)),
    ("Zlib", ("this software is provided 'as-is', without any express or implied warranty", "altered source versions must be plainly marked as such")),
    ("curl", ("permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted", "the name of a copyright holder shall not be used in advertising")),
    ("MIT", ("permission is hereby granted, free of charge", "the mit license")),
    ("MIT", ("permission is hereby granted, free of charge", "furnished to do so, subject to the following conditions")),
    ("Apache-2.0", ("apache license", "version 2.0, january 2004")),
    ("GPL-3.0-only", ("gnu general public license", "version 3, 29 june 2007")),
    ("AGPL-3.0-only", ("gnu affero general public license", "version 3, 19 november 2007")),
    ("GPL-2.0-or-later", ("gnu general public license", "either version 2 of the license, or (at your option) any later version")),
    ("GPL-2.0-only", ("gnu general public license", "version 2, june 1991")),
    ("LGPL-2.1-only", ("gnu lesser general public license", "version 2.1, february 1999")),
    ("BSD-3-Clause", ("redistribution and use in source and binary forms", "neither the name of")),
    ("BSD-2-Clause", ("redistribution and use in source and binary forms", "redistributions in binary form")),
    ("ISC", ("permission to use, copy, modify, and/or distribute this software for any purpose",)),
    ("MPL-2.0", ("mozilla public license version 2.0",)),
    ("MPL-2.0", ("mozilla public license, version 2.0",)),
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
        if chunk.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            return chunk.decode("utf-32", errors="replace")
        if chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
            return chunk.decode("utf-16", errors="replace")
        if b"\x00" in chunk[:4096]:
            return None
        return chunk.decode("utf-8-sig", errors="replace")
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
    if spdx_id in {"GPL-2.0-only", "GPL-2.0-or-later"}:
        return "gpl-2.0"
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
    if "PSF-2.0" in distinct_matches and "ISC" in distinct_matches:
        # CPython's PSF-2.0 LICENSE quotes historical CWI/BeOpen wording that overlaps ISC boilerplate
        distinct_matches = [m for m in distinct_matches if m != "ISC"]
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


def _resolve_cargo_workspace_package(path: Path, input_root: Path | None) -> dict[str, Any]:
    """Walk ancestor Cargo.toml files up to input_root to resolve [workspace.package] inheritance."""
    root_resolved = input_root.resolve() if input_root else None
    cur = path.resolve().parent
    while True:
        parent = cur.parent
        if parent == cur:
            break
        if root_resolved is not None:
            try:
                parent.relative_to(root_resolved)
            except ValueError:
                if parent != root_resolved:
                    break
        candidate = parent / "Cargo.toml"
        if candidate.is_file():
            ws_text = _read_text_limited(candidate)
            if ws_text:
                try:
                    ws_data = tomllib.loads(ws_text)
                except tomllib.TOMLDecodeError:
                    ws_data = {}
                ws_pkg = (ws_data.get("workspace") or {}).get("package") if isinstance(ws_data.get("workspace"), dict) else None
                if isinstance(ws_pkg, dict):
                    return ws_pkg
        if root_resolved is not None and parent == root_resolved:
            break
        cur = parent
    return {}


def _parse_cargo_toml(path: Path, input_root: Path | None = None) -> dict[str, Any]:
    raw_text = _read_text_limited(path)
    if raw_text is None:
        return {}
    try:
        data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        return {"parse_error": str(exc)}
    package = data.get("package")
    if not isinstance(package, dict):
        ws = data.get("workspace")
        if isinstance(ws, dict) and isinstance(ws.get("package"), dict):
            ws_pkg = ws["package"]
            ws_lic = ws_pkg.get("license")
            ws_declared = ws_lic.strip() if isinstance(ws_lic, str) and ws_lic.strip() else None
            ws_deps = ws.get("dependencies") if isinstance(ws.get("dependencies"), dict) else {}
            if ws_declared or ws_deps:
                return {
                    "ecosystem": "cargo",
                    "name": path.parent.name,
                    "version": ws_pkg.get("version") if isinstance(ws_pkg.get("version"), str) else None,
                    "declared": ws_declared,
                    "license_file": ws_pkg.get("license-file") if isinstance(ws_pkg.get("license-file"), str) else None,
                    "dependency_count": len(ws_deps),
                    "dependencies": sorted(ws_deps.keys())[:50],
                }
        return {}
    raw_license = package.get("license")
    declared = raw_license.strip() if isinstance(raw_license, str) and raw_license.strip() else None
    license_file = package.get("license-file") if isinstance(package.get("license-file"), str) else None
    raw_version = package.get("version")
    version = raw_version if isinstance(raw_version, str) else None
    if (
        (isinstance(raw_license, dict) and raw_license.get("workspace") is True)
        or (isinstance(package.get("license-file"), dict) and package["license-file"].get("workspace") is True)
        or (isinstance(raw_version, dict) and raw_version.get("workspace") is True)
    ):
        ws_pkg = _resolve_cargo_workspace_package(path, input_root)
        if not declared and isinstance(raw_license, dict) and raw_license.get("workspace") is True:
            ws_lic = ws_pkg.get("license")
            if isinstance(ws_lic, str) and ws_lic.strip():
                declared = ws_lic.strip()
        if not license_file and isinstance(package.get("license-file"), dict) and package["license-file"].get("workspace") is True:
            ws_lf = ws_pkg.get("license-file")
            if isinstance(ws_lf, str) and ws_lf.strip():
                license_file = ws_lf.strip()
        if not version and isinstance(raw_version, dict) and raw_version.get("workspace") is True:
            ws_ver = ws_pkg.get("version")
            if isinstance(ws_ver, str) and ws_ver.strip():
                version = ws_ver.strip()
    deps = data.get("dependencies") if isinstance(data.get("dependencies"), dict) else {}
    return {
        "ecosystem": "cargo",
        "name": package.get("name"),
        "version": version,
        "declared": declared,
        "license_file": license_file,
        "dependency_count": len(deps),
        "dependencies": sorted(deps.keys())[:50],
    }


def _parse_composer_json(path: Path) -> dict[str, Any]:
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
    if isinstance(raw_license, str) and raw_license.strip():
        declared = raw_license.strip()
    elif isinstance(raw_license, list):
        parts = [str(item).strip() for item in raw_license if isinstance(item, str) and item.strip()]
        if parts:
            declared = " OR ".join(parts)
    req = data.get("require") if isinstance(data.get("require"), dict) else {}
    req_dev = data.get("require-dev") if isinstance(data.get("require-dev"), dict) else {}
    direct_deps = sorted(k for k in req.keys() if not k.lower().startswith(("php", "ext-", "lib-", "composer-")))
    return {
        "ecosystem": "composer",
        "name": data.get("name"),
        "version": data.get("version"),
        "declared": declared,
        "dependency_count": len(direct_deps),
        "dev_dependency_count": len(req_dev),
        "dependencies": direct_deps[:50],
    }


def _parse_pom_xml(path: Path) -> dict[str, Any]:
    raw_text = _read_text_limited(path)
    if raw_text is None:
        return {}
    try:
        root = ET.fromstring(raw_text)
    except ET.ParseError as exc:
        return {"parse_error": str(exc)}
    if root.tag.rsplit("}", 1)[-1] != "project":
        return {}
    from .lockfile_deps import _normalize_pom_or_nuspec_license

    def _child_text(parent: ET.Element, tag_name: str) -> str | None:
        for ch in parent:
            if ch.tag.rsplit("}", 1)[-1] == tag_name and (ch.text or "").strip():
                return ch.text.strip()
        return None

    group_id = _child_text(root, "groupId")
    artifact_id = _child_text(root, "artifactId")
    version = _child_text(root, "version")
    parent_el = next((ch for ch in root if ch.tag.rsplit("}", 1)[-1] == "parent"), None)
    if not group_id and parent_el is not None:
        group_id = _child_text(parent_el, "groupId")
    if not version and parent_el is not None:
        version = _child_text(parent_el, "version")

    licenses: list[str] = []
    lic_container = next((ch for ch in root if ch.tag.rsplit("}", 1)[-1] == "licenses"), None)
    if lic_container is not None:
        for lic_el in lic_container:
            if lic_el.tag.rsplit("}", 1)[-1] == "license":
                raw_lic = _child_text(lic_el, "name") or _child_text(lic_el, "url")
                norm = _normalize_pom_or_nuspec_license(raw_lic)
                if norm and norm not in licenses:
                    licenses.append(norm)

    deps: list[str] = []
    deps_container = next((ch for ch in root if ch.tag.rsplit("}", 1)[-1] == "dependencies"), None)
    if deps_container is not None:
        for dep_el in deps_container:
            if dep_el.tag.rsplit("}", 1)[-1] != "dependency":
                continue
            dg = _child_text(dep_el, "groupId") or ""
            da = _child_text(dep_el, "artifactId") or ""
            dv = _child_text(dep_el, "version") or ""
            if dg and da:
                deps.append(f"{dg}:{da}" + (f":{dv}" if dv else ""))

    full_name = f"{group_id}:{artifact_id}" if (group_id and artifact_id) else artifact_id
    return {
        "ecosystem": "maven",
        "name": full_name,
        "version": version,
        "declared": " OR ".join(licenses) if licenses else None,
        "dependency_count": len(deps),
        "dependencies": deps[:50],
    }


def _parse_go_mod(path: Path) -> dict[str, Any]:
    raw_text = _read_text_limited(path)
    if raw_text is None:
        return {}
    module_name: str | None = None
    direct_deps: list[str] = []
    indirect_deps: list[str] = []
    in_require = False
    for raw_line in raw_text.splitlines():
        code_part, sep, comment_part = raw_line.partition("//")
        line = code_part.strip()
        is_indirect = bool(sep and re.search(r"\bindirect\b", comment_part, re.IGNORECASE))
        if not line:
            continue
        if line.startswith("module "):
            module_name = line.split(None, 1)[1].strip()
        elif line.startswith("require ("):
            in_require = True
        elif in_require and line == ")":
            in_require = False
        elif in_require:
            dep_mod = line.split()[0]
            (indirect_deps if is_indirect else direct_deps).append(dep_mod)
        elif line.startswith("require "):
            parts = line.split()
            if len(parts) >= 2:
                (indirect_deps if is_indirect else direct_deps).append(parts[1])
    return {
        "ecosystem": "golang",
        "name": module_name,
        "version": None,
        "declared": None,
        "dependency_count": len(direct_deps),
        "indirect_dependency_count": len(indirect_deps),
        "dependencies": direct_deps[:50],
    }


_VALID_SPDX_HEADER_EXPR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+() \t-]{0,160}$")


def _scan_header_declarations(path: Path) -> dict[str, Any]:
    raw_text = _read_text_limited(path)
    if raw_text is None:
        return {"spdx_licenses": [], "copyrights": []}
    spdx_licenses: list[dict[str, Any]] = []
    copyrights: list[dict[str, Any]] = []
    for line_number, line in enumerate(raw_text.splitlines()[:MAX_HEADER_LINES], start=1):
        for match in SPDX_LICENSE_RE.finditer(line):
            expr = _clean_spdx_expression(match.group(1))
            if expr and _VALID_SPDX_HEADER_EXPR_RE.fullmatch(expr):
                spdx_licenses.append({"expression": expr, "line": line_number, "text": line.strip()[:200]})
        spdx_copy = SPDX_COPYRIGHT_RE.search(line)
        if spdx_copy:
            holder = spdx_copy.group(1).strip()
            if holder and not any(tok in holder for tok in ("\\s", "\\r", "\\n", "[^")):
                copyrights.append({"holder": holder, "line": line_number, "source": "spdx"})
            continue
        plain_copy = COPYRIGHT_RE.search(line)
        if plain_copy:
            holder = plain_copy.group(1).strip()
            if holder and not any(tok in holder for tok in ("\\s", "\\r", "\\n", "[^")):
                copyrights.append({"holder": holder, "line": line_number, "source": "header"})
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
            rules_version="builtin-2026-12-v10",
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
        scoped_declarations: list[dict[str, Any]] = []
        verbatim_license_findings: list[tuple[str, str, str, dict[str, Any]]] = []
        manifest_grants_by_dir: dict[str, list[str]] = {}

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
                    "bsdl",
                    "license", "license.md", "license.txt", "license.rst",
                    "copying", "copying.md", "copying.txt",
                    "unlicense", "unlicense.md", "unlicense.txt",
                }
                or lower_name.startswith(("license-", "license_", "license.", "copying.", "copying-", "unlicense-", "unlicense_"))
            )):
                top_level_license_items.append(item)
            if lower_name in {"notice", "notice.md", "notice.txt"} or rel_path.lower().endswith("/notice"):
                has_notice_file = True

            # 1. Inspect LICENSE / COPYING / *.license files for heuristic text hint
            dir_key = path.parent.as_posix()
            if item.asset.metadata.get("license_artifact"):
                text = _read_text_limited(item.absolute_path) or ""
                spdx_matches = [
                    expression
                    for m in SPDX_LICENSE_RE.finditer(text)
                    if (expression := _clean_spdx_expression(m.group(1)))
                ]
                from_verbatim = not spdx_matches and not reuse_id
                hint = spdx_matches[0] if spdx_matches else reuse_id or _guess_license_file_hint(text)
                raw_license_files.append({"path": rel_path, "hint": hint, "spdx_matches": spdx_matches})
                if hint:
                    fragments = spdx_matches[:3]
                    if not fragments and reuse_id:
                        fragments = [rel_path]
                    if not fragments:
                        fragments = _extract_license_hint_fragments(text, hint)
                    lic_finding: dict[str, Any] = {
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
                    }
                    findings_by_asset.setdefault(item.asset.asset_id, []).append(lic_finding)
                    scope_rec = {"dir": dir_key, "kind": "license_file", "path": rel_path, "expr": hint}
                    scoped_declarations.append(scope_rec)
                    if from_verbatim:
                        verbatim_license_findings.append((dir_key, rel_path, hint, lic_finding))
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

            # 2. Parse package manifests (per-file isolated so one malformed manifest never aborts workspace scan)
            manifest_info: dict[str, Any] = {}
            try:
                if lower_name == "pyproject.toml":
                    manifest_info = _parse_pyproject(item.absolute_path)
                elif lower_name == "package.json":
                    manifest_info = _parse_package_json(item.absolute_path)
                elif lower_name == "cargo.toml":
                    manifest_info = _parse_cargo_toml(item.absolute_path, run_ctx.input_root)
                elif lower_name == "composer.json":
                    manifest_info = _parse_composer_json(item.absolute_path)
                elif lower_name == "pom.xml":
                    manifest_info = _parse_pom_xml(item.absolute_path)
                elif lower_name == "go.mod":
                    manifest_info = _parse_go_mod(item.absolute_path)
            except Exception as exc:
                manifest_info = {"parse_error": f"{type(exc).__name__}: {exc}"}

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
                        manifest_grants_by_dir.setdefault(dir_key, []).append(declared)
                        scoped_declarations.append({"dir": dir_key, "kind": "package_manifest", "path": rel_path, "expr": declared})
                    dep_count = int(manifest_info.get("dependency_count") or 0)
                    indirect_count = int(manifest_info.get("indirect_dependency_count") or 0)
                    missing: list[str] = []
                    recs: list[str] = []
                    if not declared and lower_name != "go.mod":
                        missing.append(f"{lower_name} 中未声明 license 字段")
                        recs.append(f"在 {rel_path} 中补充明确的 SPDX 许可证声明")
                    if dep_count > 0 or indirect_count > 0:
                        if indirect_count > 0:
                            missing.append(
                                f"发现 {dep_count} 个直接依赖与 {indirect_count} 个间接依赖（// indirect），但当前未执行传递依赖与源码下载解析"
                            )
                        else:
                            missing.append(f"发现 {dep_count} 个直接依赖，但当前未执行传递依赖与源码下载解析")
                        recs.append("接入 ORT 或对已落地依赖源码运行 ScanCode 核验第三方依赖许可")
                    ev_payload: dict[str, Any] = {
                        "raw_score": None,
                        "calibrated_confidence": None,
                        "ecosystem": manifest_info.get("ecosystem"),
                        "dependency_count": dep_count,
                        "dependencies_sample": manifest_info.get("dependencies", []),
                    }
                    if indirect_count > 0:
                        ev_payload["indirect_dependency_count"] = indirect_count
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
                        "evidence": ev_payload,
                        "coverage": {
                            "database": "builtin-manifest-parser",
                            "limitations": ["仅解析项目声明的直接清单字段，不下载或扫描传递依赖源码"],
                        },
                        "missing_evidence": missing,
                        "recommendations": recs,
                    })

            # 2b. Parse lockfiles offline for transitive dependencies (per-file isolated)
            if lower_name in LOCKFILE_FILENAMES:
                try:
                    lock_info = inspect_lockfile(item.absolute_path, run_ctx.input_root)
                except Exception as exc:
                    lock_info = {"ecosystem": "unknown", "parse_error": f"{type(exc).__name__}: {exc}"}
                if lock_info:
                    raw_manifests.append({"path": rel_path, "kind": "lockfile", **lock_info})
                    if "parse_error" in lock_info:
                        findings_by_asset.setdefault(item.asset.asset_id, []).append({
                            "method": "lockfile_parse",
                            "status": "not_detectable",
                            "risk": "not_assessable",
                            "_skip_policy": True,
                            "evidence": {"parse_error": lock_info["parse_error"], "ecosystem": lock_info.get("ecosystem")},
                            "missing_evidence": [f"锁文件解析失败：{lock_info['parse_error']}"],
                            "recommendations": ["修复锁文件格式后重新扫描"],
                        })
                    elif int(lock_info.get("total_packages") or 0) > 0:
                        dist_exprs = list((lock_info.get("license_distribution") or {}).keys())
                        summary_lic = (
                            " AND ".join(f"({e})" if " " in e else e for e in dist_exprs[:12])
                            if dist_exprs
                            else None
                        )
                        lock_ev: dict[str, Any] = {
                            "raw_score": None,
                            "calibrated_confidence": None,
                            "ecosystem": lock_info.get("ecosystem"),
                            "total_packages": lock_info["total_packages"],
                            "resolved_license_count": lock_info["resolved_license_count"],
                            "unresolved_license_count": lock_info["unresolved_license_count"],
                            "license_distribution": lock_info["license_distribution"],
                            "high_risk_packages": lock_info["high_risk_packages"],
                            "copyleft_packages": lock_info["copyleft_packages"],
                            "unresolved_sample": lock_info["unresolved_sample"],
                            "packages": lock_info["packages"],
                            "packages_truncated": bool(lock_info.get("packages_truncated")),
                            "max_packages_limit": lock_info.get("max_packages_limit"),
                        }
                        for extra_k in ("go_mod_reconciled", "selected_direct_count", "selected_indirect_count", "checksum_only_count"):
                            if extra_k in lock_info:
                                lock_ev[extra_k] = lock_info[extra_k]
                        findings_by_asset.setdefault(item.asset.asset_id, []).append({
                            "method": "lockfile_transitive_dependencies",
                            "_lockfile_eval": True,
                            "candidate": {
                                "title": f"{lock_info.get('ecosystem')} lockfile ({lock_info['total_packages']} deps)",
                                "version": None,
                                "author": None,
                                "source_url": None,
                                "landing_page": None,
                            },
                            "license": {
                                "declared": None,
                                "detected": summary_lic,
                                "concluded": None,
                                "license_url": None,
                                "conditions": [],
                                "scope_checked": False,
                            },
                            "evidence": lock_ev,
                            "coverage": {
                                "database": "builtin-offline-lockfile-parser",
                                "limitations": ["纯离线解析锁文件字段及工作区内已落地的 node_modules/vendor/.venv；未落地的远程包需本地安装或接入 ORT 补齐"],
                            },
                        })

            # 3. Scan source/text header SPDX & Copyright lines
            if item.asset.kind == "code" and not item.asset.metadata.get("license_artifact"):
                header = _scan_header_declarations(item.absolute_path)
                if header["spdx_licenses"] or header["copyrights"]:
                    raw_headers.append({"path": rel_path, **header})
                for spdx_hit in header["spdx_licenses"]:
                    expr = spdx_hit["expression"]
                    scoped_declarations.append({"dir": dir_key, "kind": "source_header", "path": rel_path, "expr": expr})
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

        # 3b. C4: Reconcile verbatim GPL/AGPL/LGPL license-text '-only' guesses against same-directory operative manifest '-or-later' grants
        for v_dir, v_path, v_hint, v_finding in verbatim_license_findings:
            if not v_hint.endswith("-only"):
                continue
            or_later = f"{v_hint[:-5]}-or-later"
            dir_grants = manifest_grants_by_dir.get(v_dir, [])
            if any(or_later.lower() in _extract_expr_atoms(g)[0] for g in dir_grants):
                v_finding["license"]["declared"] = or_later
                v_finding["evidence"]["reconciled_from_manifest_grant"] = True
                v_finding["evidence"]["verbatim_text_guess"] = v_hint
                for srec in scoped_declarations:
                    if srec["path"] == v_path and srec["expr"] == v_hint:
                        srec["expr"] = or_later

        for srec in scoped_declarations:
            declared_expressions.setdefault(srec["expr"], []).append(srec["path"])

        # 4. Workspace-level checks: missing LICENSE, missing NOTICE for Apache-2.0, scoped vs cross-scope declarations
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

        # C2: Distinguish genuine same-package/same-directory declaration conflicts from legitimate cross-file / vendored multi-license coexistence
        same_scope_conflicts: dict[str, dict[str, list[str]]] = {}
        by_dir_pkg: dict[str, dict[str, list[str]]] = {}
        for srec in scoped_declarations:
            if srec["kind"] in {"license_file", "package_manifest"}:
                by_dir_pkg.setdefault(srec["dir"], {}).setdefault(srec["expr"], []).append(srec["path"])
        for d_key, expr_map in by_dir_pkg.items():
            d_exprs = sorted(expr_map)
            if len(d_exprs) > 1 and any(
                not expressions_compatible_for_conflict(d_exprs[i], d_exprs[j])
                for i in range(len(d_exprs))
                for j in range(i + 1, len(d_exprs))
            ):
                same_scope_conflicts[d_key] = expr_map

        expr_list = sorted(declared_expressions)
        has_any_incompatible_pair = any(
            not expressions_compatible_for_conflict(expr_list[i], expr_list[j])
            for i in range(len(expr_list))
            for j in range(i + 1, len(expr_list))
        )

        if same_scope_conflicts:
            conflict_expr_map: dict[str, list[str]] = {}
            for expr_map in same_scope_conflicts.values():
                for e_k, p_list in expr_map.items():
                    conflict_expr_map.setdefault(e_k, []).extend(p_list)
            sorted_exprs = sorted(conflict_expr_map)
            joined_conflict = " AND ".join(
                f"({e})" if " " in e else e for e in sorted_exprs
            )
            workspace_findings.append({
                "method": "workspace_declaration_conflict",
                "license": {
                    "declared": joined_conflict,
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
                    "conflict_scope": "same_package_or_root_scope",
                    "declarations_by_expression": conflict_expr_map,
                    "conflicting_directories": sorted(same_scope_conflicts),
                },
                "missing_evidence": [
                    f"同目录包清单与许可文件存在冲突声明：{', '.join(sorted_exprs)}"
                ],
                "recommendations": [
                    "核对同一包/根目录下的 LICENSE 文件与包清单声明是否一致，消除同作用域许可冲突"
                ],
            })
        elif len(declared_expressions) > 1 and has_any_incompatible_pair:
            sorted_exprs = sorted(declared_expressions)
            workspace_findings.append({
                "method": "workspace_mixed_license_inventory",
                "status": "needs_information",
                "risk": "medium",
                "_skip_policy": True,
                "license": {
                    "declared": None,
                    "detected": " AND ".join(f"({e})" if " " in e else e for e in sorted_exprs),
                    "concluded": None,
                    "license_url": None,
                    "conditions": ["multi_license_compatibility_review"],
                    "scope_checked": False,
                },
                "evidence": {
                    "raw_score": None,
                    "calibrated_confidence": None,
                    "license_conflict": False,
                    "conflict_scope": "cross_file_or_subcomponent_coexistence",
                    "declarations_by_expression": declared_expressions,
                },
                "missing_evidence": [
                    f"仓库不同文件/子组件分别声明了多类许可证（{', '.join(sorted_exprs)}）；各文件独立许可可以共存，但对外合并分发须复核跨组件兼容性"
                ],
                "recommendations": [
                    "按组件/目录边界确认各自适用许可与链接/组合兼容性，并保留对应文件或子目录的原始版权声明"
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
            out_list: list[dict[str, Any]] = []
            for template in templates:
                copied = deepcopy(template)
                if copied.pop("_lockfile_eval", False):
                    out_list.append(evaluate_lockfile_finding(copied, usage))
                else:
                    out_list.append(normalize_license_fields(copied, usage, source_kind="declaration_only"))
            evaluated_map[asset_key] = out_list
        return WorkspaceDetectorResult(raw=result.raw, findings_by_asset=evaluated_map)
