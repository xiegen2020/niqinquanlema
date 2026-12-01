from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

from . import __version__
from .models import Asset, Finding

SPDX_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9.-]+")


def _spdx_id(prefix: str, value: str) -> str:
    cleaned = SPDX_SAFE_ID_RE.sub("-", value).strip("-")
    return f"SPDXRef-{prefix}-{cleaned[:48]}"


def _to_spdx_expression(raw: str | None) -> str:
    if not raw or not raw.strip():
        return "NOASSERTION"
    cleaned = raw.strip()
    if any(ch in cleaned for ch in ("\n", "\r", "\t")) or len(cleaned) > 120:
        return "NOASSERTION"
    # Preserve standard SPDX-like expressions; wrap non-standard strings safely as LicenseRef-*
    if re.fullmatch(r"[A-Za-z0-9.+()\- ]+", cleaned):
        return cleaned
    slug = SPDX_SAFE_ID_RE.sub("-", cleaned).strip("-")[:48] or "custom"
    return f"LicenseRef-rights-precheck-{slug}"


def write_spdx_document(
    output_path: Path,
    *,
    run_id: str,
    input_label: str,
    assets: list[Asset],
    findings: list[Finding],
) -> Path:
    """Export an optional SPDX 2.3 JSON SBOM supplement without replacing internal evidence files."""
    by_asset: dict[str, list[Finding]] = {}
    for finding in findings:
        by_asset.setdefault(finding.asset_id, []).append(finding)

    spdx_files: list[dict[str, Any]] = []
    for asset in assets:
        asset_findings = by_asset.get(asset.asset_id, [])
        declared = next(
            (f.license.get("declared") for f in asset_findings if f.license.get("declared")),
            None,
        )
        detected = next(
            (f.license.get("detected") for f in asset_findings if f.license.get("detected")),
            None,
        )
        concluded = next(
            (f.license.get("concluded") for f in asset_findings if f.license.get("concluded")),
            None,
        )
        authors = [
            f.candidate["author"]
            for f in asset_findings
            if isinstance(f.candidate.get("author"), str) and f.candidate["author"].strip()
        ]
        sha_hex = asset.content_id.split(":", 1)[1] if ":" in asset.content_id else asset.content_id
        info_list = sorted(
            {
                _to_spdx_expression(expr)
                for expr in (declared, detected)
                if expr
            }
        )
        spdx_files.append({
            "SPDXID": _spdx_id("File", asset.asset_id),
            "fileName": f"./{asset.path}",
            "checksums": [{"algorithm": "SHA256", "checksumValue": sha_hex}],
            "licenseConcluded": _to_spdx_expression(concluded),
            "licenseInfoInFiles": info_list or ["NOASSERTION"],
            "copyrightText": authors[0] if authors else "NOASSERTION",
            "comment": f"kind={asset.kind}; coverage={asset.coverage}; asset_id={asset.asset_id}",
        })

    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"rights-precheck-{run_id}",
        "documentNamespace": f"https://rights-precheck.local/spdx/{run_id}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": [f"Tool: rights-precheck-{__version__}"],
            "comment": (
                f"Evidence precheck supplement for {input_label}. "
                "Does not replace full evidence records in assets.jsonl/findings.jsonl or legal review."
            ),
        },
        "files": spdx_files,
    }
    temporary = output_path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    temporary.replace(output_path)
    return output_path
