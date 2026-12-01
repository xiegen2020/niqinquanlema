from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any
import uuid

from . import __version__
from .models import Asset, Finding

SPDX_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9.-]+")
KNOWN_SPDX_IDS = frozenset({
    "0BSD", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-2.0", "Artistic-2.0",
    "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0", "CC-BY-3.0", "CC-BY-4.0",
    "CC-BY-NC-3.0", "CC-BY-NC-4.0", "CC-BY-NC-ND-4.0", "CC-BY-NC-SA-4.0",
    "CC-BY-ND-4.0", "CC-BY-SA-3.0", "CC-BY-SA-4.0", "CC0-1.0", "CDDL-1.0",
    "EPL-1.0", "EPL-2.0", "EUPL-1.2", "GPL-1.0-only", "GPL-1.0-or-later",
    "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
    "ISC", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "MIT", "MIT-0", "MPL-1.1", "MPL-2.0", "OFL-1.1", "OFL-1.1-no-RFN", "OFL-1.1-RFN",
    "PSF-2.0", "SSPL-1.0", "Unlicense", "WTFPL", "Zlib",
})
KNOWN_SPDX_BY_LOWER = {item.lower(): item for item in KNOWN_SPDX_IDS}
LICENSE_REF_RE = re.compile(r"^LicenseRef-[A-Za-z0-9.-]+$")


def _spdx_id(prefix: str, value: str) -> str:
    cleaned = SPDX_SAFE_ID_RE.sub("-", value).strip("-")
    return f"SPDXRef-{prefix}-{cleaned[:48]}"


def _sha1_file(path: Path) -> str | None:
    try:
        digest = hashlib.sha1()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _normalize_single_token(token: str, extracted_refs: dict[str, dict[str, str]]) -> str:
    cleaned = token.strip()
    if not cleaned:
        return "NOASSERTION"
    canonical = KNOWN_SPDX_BY_LOWER.get(cleaned.lower())
    if canonical:
        return canonical
    if LICENSE_REF_RE.fullmatch(cleaned):
        extracted_refs.setdefault(cleaned, {
            "licenseId": cleaned,
            "name": cleaned,
            "extractedText": f"Non-standard or custom license reference recorded during precheck: {cleaned}",
        })
        return cleaned
    slug = SPDX_SAFE_ID_RE.sub("-", cleaned).strip("-")[:48]
    if not slug:
        slug = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:12]
    ref_id = f"LicenseRef-rights-precheck-{slug}"
    extracted_refs.setdefault(ref_id, {
        "licenseId": ref_id,
        "name": cleaned[:120],
        "extractedText": f"Original non-SPDX declaration recorded by rights-precheck: {cleaned}",
    })
    return ref_id


_SPDX_TOK_RE = re.compile(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[^\s()]+", re.IGNORECASE)
_SPDX_EXC_RE = re.compile(r"^[A-Za-z0-9.-]+$")


def _format_spdx_ast(node: Any, extracted_refs: dict[str, dict[str, str]]) -> str:
    kind = node[0]
    if kind == "ATOM":
        return _normalize_single_token(node[1], extracted_refs)
    if kind == "WITH":
        base = _normalize_single_token(node[1], extracted_refs)
        exc = node[2]
        if _SPDX_EXC_RE.fullmatch(exc):
            return f"{base} WITH {exc}"
        return _normalize_single_token(f"{node[1]} WITH {exc}", extracted_refs)
    if kind == "AND":
        parts = []
        for child in node[1]:
            text = _format_spdx_ast(child, extracted_refs)
            parts.append(f"({text})" if child[0] == "OR" else text)
        return " AND ".join(parts)
    if kind == "OR":
        return " OR ".join(_format_spdx_ast(child, extracted_refs) for child in node[1])
    return "NOASSERTION"


def _to_spdx_expression(raw: str | None, extracted_refs: dict[str, dict[str, str]]) -> str:
    if not raw or not raw.strip():
        return "NOASSERTION"
    cleaned = raw.strip()
    if any(ch in cleaned for ch in ("\n", "\r", "\t")) or len(cleaned) > 160:
        return "NOASSERTION"
    if cleaned.upper() in {"NOASSERTION", "NONE"}:
        return cleaned.upper()

    # Use strict recursive-descent parser to validate balanced parens and operator grammar
    from .detectors.policy import _SpdxExprParser

    tokens = _SPDX_TOK_RE.findall(cleaned)
    if tokens and any(t.upper() in {"AND", "OR", "WITH"} or t in {"(", ")"} for t in tokens):
        try:
            ast = _SpdxExprParser(tokens).parse()
            return _format_spdx_ast(ast, extracted_refs)
        except ValueError:
            # Unbalanced parens or invalid syntax: wrap raw string safely as a single LicenseRef-*
            return _normalize_single_token(cleaned, extracted_refs)

    return _normalize_single_token(cleaned, extracted_refs)


def write_spdx_document(
    output_path: Path,
    *,
    run_id: str,
    input_label: str,
    assets: list[Asset],
    findings: list[Finding],
    asset_paths_by_id: dict[str, Path] | None = None,
) -> Path:
    """Export an optional SPDX 2.3 JSON SBOM supplement without replacing internal evidence files."""
    by_asset: dict[str, list[Finding]] = {}
    for finding in findings:
        by_asset.setdefault(finding.asset_id, []).append(finding)

    extracted_refs: dict[str, dict[str, str]] = {}
    spdx_files: list[dict[str, Any]] = []
    skipped_refs = 0

    for asset in assets:
        # SPDX 2.3 file entries MUST correspond to real file bytes, never un-downloaded URL references
        if asset.content_id.startswith("urlref:"):
            skipped_refs += 1
            continue
        local_path = (asset_paths_by_id or {}).get(asset.asset_id)
        if local_path is None:
            raw_local = asset.metadata.get("local_extracted_path")
            if isinstance(raw_local, str) and raw_local:
                local_path = Path(raw_local)
        sha1_hex = _sha1_file(local_path) if (local_path is not None and local_path.is_file()) else None
        if sha1_hex is None:
            skipped_refs += 1
            continue

        asset_findings = by_asset.get(asset.asset_id, [])
        info_exprs: list[str] = []
        concluded_exprs: list[str] = []
        authors: list[str] = []
        for f in asset_findings:
            for key in ("declared", "detected"):
                val = f.license.get(key)
                if isinstance(val, str) and val.strip():
                    expr = _to_spdx_expression(val, extracted_refs)
                    if expr != "NOASSERTION" and expr not in info_exprs:
                        info_exprs.append(expr)
            cval = f.license.get("concluded")
            if isinstance(cval, str) and cval.strip():
                cexpr = _to_spdx_expression(cval, extracted_refs)
                if cexpr != "NOASSERTION" and cexpr not in concluded_exprs:
                    concluded_exprs.append(cexpr)
            author = f.candidate.get("author")
            if isinstance(author, str) and author.strip() and author.strip() not in authors:
                authors.append(author.strip())

        sha256_hex = asset.content_id.split(":", 1)[1] if ":" in asset.content_id else asset.content_id
        checksums = [
            {"algorithm": "SHA1", "checksumValue": sha1_hex},
            {"algorithm": "SHA256", "checksumValue": sha256_hex},
        ]
        if len(concluded_exprs) == 1:
            concluded_str = concluded_exprs[0]
        elif len(concluded_exprs) > 1:
            concluded_str = " AND ".join(f"({e})" if " " in e else e for e in concluded_exprs)
        else:
            concluded_str = "NOASSERTION"

        spdx_files.append({
            "SPDXID": _spdx_id("File", asset.asset_id),
            "fileName": f"./{asset.path}",
            "checksums": checksums,
            "licenseConcluded": concluded_str,
            "licenseInfoInFiles": info_exprs or ["NOASSERTION"],
            "copyrightText": "; ".join(authors) if authors else "NOASSERTION",
            "comment": f"kind={asset.kind}; coverage={asset.coverage}; asset_id={asset.asset_id}",
        })

    document: dict[str, Any] = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"rights-precheck-{run_id}",
        "documentNamespace": f"https://rights-precheck.local/spdx/{run_id}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": [f"Tool: rights-precheck-{__version__}"],
            "comment": (
                f"Evidence precheck supplement for {input_label} "
                f"(omitted {skipped_refs} non-file URL reference entries). "
                "Does not replace full evidence records in assets.jsonl/findings.jsonl or legal review."
            ),
        },
        "files": spdx_files,
    }
    if extracted_refs:
        document["hasExtractedLicensingInfos"] = [
            extracted_refs[key] for key in sorted(extracted_refs)
        ]

    temporary = output_path.with_name(f"{output_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    temporary.write_text(json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    temporary.replace(output_path)
    return output_path
