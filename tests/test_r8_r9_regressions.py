from __future__ import annotations

import io
import json
from pathlib import Path
import struct
from unittest.mock import patch
import wave

import pytest

from rights_precheck.detectors.article_extract import (
    ArticleInspectionDetector,
    _find_inline_license_expressions,
)
from rights_precheck.detectors.audio_inspect import AudioInspectionDetector
from rights_precheck.detectors.base import RunContext
from rights_precheck.detectors.code_declarations import BuiltinCodeDeclarationDetector
from rights_precheck.detectors.font_inspect import FontInspectionDetector
from rights_precheck.detectors.icon_inspect import IconInspectionDetector
from rights_precheck.detectors.image_inspect import (
    ImageInspectionDetector,
    _builtin_image_metadata,
)
from rights_precheck.detectors.policy import (
    classify_license_expression,
    evaluate_license_finding,
    expressions_compatible_for_conflict,
)
from rights_precheck.detectors.scancode import ScanCodeDetector
from rights_precheck.inventory import scan_inventory, sha256_file
from rights_precheck.ledger import FontWhitelist, RightsLedger
from rights_precheck.models import UsageContext


def _write_wav(path: Path, *, duration_s: float = 0.5) -> None:
    rate = 8000
    frames = b"\x00\x00" * int(rate * duration_s)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        wf.writeframes(frames)


def _build_minimal_sfnt_ttf(
    *,
    family: str,
    subfamily: str,
    full_name: str,
    postscript_name: str,
    version: str,
    license_desc: str = "",
    copyright_str: str = "",
) -> bytes:
    records = [
        (0, copyright_str),
        (1, family),
        (2, subfamily),
        (4, full_name),
        (5, version),
        (6, postscript_name),
        (13, license_desc),
    ]
    records = [(nid, val) for nid, val in records if val]
    encoded = [(nid, val.encode("utf-16-be")) for nid, val in records]
    count = len(encoded)
    string_offset = 6 + count * 12
    name_header = struct.pack(">HHH", 0, count, string_offset)
    entries = bytearray()
    storage = bytearray()
    for nid, raw in encoded:
        entries.extend(struct.pack(">HHHHHH", 3, 1, 0x0409, nid, len(raw), len(storage)))
        storage.extend(raw)
    name_table = bytes(name_header) + bytes(entries) + bytes(storage)
    pad = (-len(name_table)) % 4
    padded_name = name_table + (b"\x00" * pad)
    sfnt_header = struct.pack(">IHHHH", 0x00010000, 1, 16, 0, 0)
    table_offset = 12 + 16
    table_record = struct.pack(">4sIII", b"name", 0, table_offset, len(name_table))
    return sfnt_header + table_record + padded_name


def _build_webp_with_xmp(xmp_xml: bytes, icop: bytes | None = None) -> bytes:
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (32, 32), (120, 160, 200)).save(buf, format="WEBP")
    base = bytearray(buf.getvalue())
    assert base[:4] == b"RIFF" and base[8:12] == b"WEBP"

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        padded = payload + (b"\x00" if len(payload) % 2 else b"")
        return tag + struct.pack("<I", len(payload)) + padded

    extra = bytearray(_chunk(b"XMP ", xmp_xml))
    if icop is not None:
        extra.extend(_chunk(b"ICOP", icop))
    body = bytes(base[8:]) + bytes(extra)
    return b"RIFF" + struct.pack("<I", len(body)) + body


# ---------------------------------------------------------------------------
# Defect #1 & #2 & #8: ScanCode manifest ref import, same-file override, prose noise
# ---------------------------------------------------------------------------


def test_scancode_local_manifest_ref_same_file_override_and_text_prose_noise(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (repo / "LICENSE.txt").write_text("BSD 3-Clause License\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nlicense-files = ["LICENSE.txt"]\n',
        encoding="utf-8",
    )
    (repo / "src" / "Object.java").write_text(
        "// GNU General Public License version 2 with Classpath exception\nclass Object {}\n",
        encoding="utf-8",
    )
    (repo / "src" / "dual.py").write_text("# MIT and GPL-2.0-only\n", encoding="utf-8")
    (repo / "src" / "code_mention.py").write_text("# non-commercial\n", encoding="utf-8")
    (repo / "brief.md").write_text(
        "# Engineering Brief\n\nOur pipeline prevents accidental non-commercial release.\n",
        encoding="utf-8",
    )
    (repo / "arr.md").write_text("# Notice\n\nAll Rights Reserved.\n", encoding="utf-8")

    items = scan_inventory(repo, tmp_path / "out").items
    det = ScanCodeDetector()
    assert det.rules_version == "scancode-builtin-rules-v8"

    payload = {
        "headers": [{"tool_version": "32.5.0"}],
        "files": [
            # Defect #1: pyproject.toml with local license-files pointer must NOT crash with NameError
            {
                "path": "repo/pyproject.toml",
                "type": "file",
                "detected_license_expression_spdx": "BSD-3-Clause AND LicenseRef-scancode-unknown-license-reference",
                "license_detections": [
                    {
                        "matches": [
                            {
                                "license_expression_spdx": "BSD-3-Clause",
                                "score": 100.0,
                                "start_line": 1,
                                "end_line": 2,
                                "matched_length": 5,
                                "matched_text": "License :: OSI Approved :: BSD License",
                                "from_file": "repo/pyproject.toml",
                            },
                            {
                                "license_expression_spdx": "LicenseRef-scancode-unknown-license-reference",
                                "score": 100.0,
                                "start_line": 3,
                                "end_line": 3,
                                "matched_length": 4,
                                "matched_text": 'license-files = ["LICENSE.txt"]',
                                "from_file": "repo/pyproject.toml",
                            },
                        ]
                    }
                ],
                "package_data": [
                    {"name": "demo", "version": "1.0", "declared_license_expression_spdx": "BSD-3-Clause"}
                ],
            },
            # Defect #2: Cross-file MIT LICENSE must NOT erase same-file GPL-2.0 WITH Classpath-exception-2.0
            {
                "path": "repo/src/Object.java",
                "type": "file",
                "detected_license_expression_spdx": "MIT",
                "license_detections": [
                    {
                        "matches": [
                            {
                                "license_expression_spdx": "GPL-2.0-only WITH Classpath-exception-2.0",
                                "score": 100.0,
                                "start_line": 1,
                                "end_line": 20,
                                "matched_length": 177,
                                "matched_text": "GNU General Public License version 2 with Classpath exception",
                                "from_file": "repo/src/Object.java",
                            },
                            {
                                "license_expression_spdx": "MIT",
                                "score": 100.0,
                                "start_line": 1,
                                "end_line": 20,
                                "matched_length": 160,
                                "matched_text": "MIT License",
                                "from_file": "repo/LICENSE",
                            },
                        ]
                    }
                ],
            },
            # Control: same-file MIT AND GPL-2.0-only without cross-file match -> no spurious conflict
            {
                "path": "repo/src/dual.py",
                "type": "file",
                "detected_license_expression_spdx": "MIT AND GPL-2.0-only",
                "license_detections": [
                    {
                        "matches": [
                            {
                                "license_expression_spdx": "MIT",
                                "score": 100.0,
                                "start_line": 1,
                                "end_line": 1,
                                "matched_length": 10,
                                "matched_text": "MIT License",
                                "from_file": "repo/src/dual.py",
                            },
                            {
                                "license_expression_spdx": "GPL-2.0-only",
                                "score": 100.0,
                                "start_line": 2,
                                "end_line": 2,
                                "matched_length": 12,
                                "matched_text": "GPL-2.0-only",
                                "from_file": "repo/src/dual.py",
                            },
                        ]
                    }
                ],
            },
            # Defect #8: 2-word prose "non-commercial" on non-license .md must be suppressed
            {
                "path": "repo/brief.md",
                "type": "file",
                "detected_license_expression_spdx": "LicenseRef-scancode-proprietary-license",
                "license_detections": [
                    {
                        "matches": [
                            {
                                "license_expression_spdx": "LicenseRef-scancode-proprietary-license",
                                "score": 100.0,
                                "start_line": 3,
                                "end_line": 3,
                                "matched_length": 2,
                                "matched_text": "non-commercial",
                                "rule_identifier": "proprietary-license_544.RULE",
                                "from_file": "repo/brief.md",
                            }
                        ]
                    }
                ],
            },
            # Control: genuine "All Rights Reserved" on .md must be KEPT
            {
                "path": "repo/arr.md",
                "type": "file",
                "detected_license_expression_spdx": "LicenseRef-scancode-proprietary-license",
                "license_detections": [
                    {
                        "matches": [
                            {
                                "license_expression_spdx": "LicenseRef-scancode-proprietary-license",
                                "score": 100.0,
                                "start_line": 3,
                                "end_line": 3,
                                "matched_length": 3,
                                "matched_text": "All Rights Reserved",
                                "from_file": "repo/arr.md",
                            }
                        ]
                    }
                ],
            },
            # Control: 2-word match on code file (.py) must NOT be suppressed
            {
                "path": "repo/src/code_mention.py",
                "type": "file",
                "detected_license_expression_spdx": "LicenseRef-scancode-proprietary-license",
                "license_detections": [
                    {
                        "matches": [
                            {
                                "license_expression_spdx": "LicenseRef-scancode-proprietary-license",
                                "score": 100.0,
                                "start_line": 1,
                                "end_line": 1,
                                "matched_length": 2,
                                "matched_text": "non-commercial",
                                "from_file": "repo/src/code_mention.py",
                            }
                        ]
                    }
                ],
            },
        ],
    }

    parsed = det.parse_scancode_payload(payload, items, "repo")
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    evaluated = det.evaluate_with_context(parsed, usage)
    by_path = {
        item.asset.path: evaluated.findings_by_asset.get(item.asset.asset_id, [])
        for item in items
    }

    # #1 pyproject.toml
    pyproj_f = by_path["pyproject.toml"][0]
    assert pyproj_f["license"]["detected"] == "BSD-3-Clause"
    assert pyproj_f["status"] == "candidate_match"
    assert pyproj_f["risk"] == "low"

    # #2 Object.java preserves GPL-2.0 WITH Classpath-exception-2.0 & flags conflict
    obj_f = by_path["src/Object.java"][0]
    assert "GPL-2.0-only WITH Classpath-exception-2.0" in (obj_f["license"]["detected"] or "")
    assert obj_f["evidence"]["license_conflict"] is True
    assert obj_f["status"] == "needs_information"
    assert obj_f["risk"] == "medium"
    assert "copyleft_source_disclosure" in obj_f["license"]["conditions"]
    assert "linking_or_special_exception_present" in obj_f["license"]["conditions"]

    # Control: dual.py has no spurious conflict
    dual_f = by_path["src/dual.py"][0]
    assert dual_f["evidence"]["license_conflict"] is False

    # #8 brief.md suppressed; arr.md & code_mention.py preserved
    assert by_path["brief.md"] == []
    assert by_path["arr.md"][0]["risk"] == "high"
    assert by_path["src/code_mention.py"][0]["risk"] == "high"


# ---------------------------------------------------------------------------
# Defect #3 & #4 & #5: WITH exceptions, SUL-1.0, build.gradle.kts, BSDL
# ---------------------------------------------------------------------------


def test_policy_with_exceptions_sul10_and_inventory_gradle_kts_bsdl(tmp_path: Path) -> None:
    usage_comm = UsageContext(commercial_use="yes", distribution="public", modifications="no")

    # Defect #3: Unknown WITH exception must never clear as permissive/low
    assert classify_license_expression("BSD-3-Clause WITH LicenseRef-scancode-unknown-spdx") == "unknown"
    st_u, rk_u, cond_u, miss_u, _ = evaluate_license_finding(
        expression="BSD-3-Clause WITH LicenseRef-scancode-unknown-spdx",
        usage=usage_comm,
        source_kind="scancode",
    )
    assert (st_u, rk_u) == ("needs_information", "medium")
    assert "unknown_license_exception" in cond_u
    assert any("WITH" in m for m in miss_u)

    # Known Commons-Clause variants remain source_available / high
    for expr in ("BSD-3-Clause WITH Commons-Clause", "BSD-3-Clause WITH LicenseRef-scancode-commons-clause"):
        assert classify_license_expression(expr) == "source_available"
        st_c, rk_c, _, _, _ = evaluate_license_finding(expression=expr, usage=usage_comm, source_kind="scancode")
        assert (st_c, rk_c) == ("needs_information", "high")

    # Known linking exceptions retain base category and surface exception condition
    assert classify_license_expression("GPL-2.0-only WITH Classpath-exception-2.0") == "strong_copyleft"
    _, _, cond_cp, _, _ = evaluate_license_finding(
        expression="GPL-2.0-only WITH Classpath-exception-2.0",
        usage=usage_comm,
        source_kind="scancode",
    )
    assert "copyleft_source_disclosure" in cond_cp
    assert "linking_or_special_exception_present" in cond_cp

    assert classify_license_expression("Apache-2.0 WITH LLVM-exception") == "permissive"
    st_l, rk_l, cond_l, _, _ = evaluate_license_finding(
        expression="Apache-2.0 WITH LLVM-exception",
        usage=usage_comm,
        source_kind="scancode",
    )
    assert (st_l, rk_l) == ("candidate_match", "low")
    assert "linking_or_special_exception_present" in cond_l

    # Conflict check distinguishes restrictive WITH from bare base license while keeping linking exceptions compatible
    assert expressions_compatible_for_conflict("BSD-3-Clause", "BSD-3-Clause WITH Commons-Clause") is False
    assert expressions_compatible_for_conflict("MIT OR (Apache-2.0 WITH LLVM-exception)", "Apache-2.0") is True

    # Defect #4: SUL-1.0 / sustainable-use / faircode classified as source_available -> high
    for sul_expr in ("SUL-1.0", "LicenseRef-scancode-sustainable-use-license-1.0", "LicenseRef-scancode-faircode"):
        assert classify_license_expression(sul_expr) == "source_available"
        st_s, rk_s, _, _, _ = evaluate_license_finding(expression=sul_expr, usage=usage_comm, source_kind="scancode")
        assert (st_s, rk_s) == ("needs_information", "high")

    # Defect #4 & #5: BuiltinCodeDeclarationDetector + Inventory + IconInspectionDetector
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "LICENSE.md").write_text("Sustainable Use License Version 1.0\n", encoding="utf-8")
    (repo / "BSDL").write_text(
        "Redistribution and use in source and binary forms, with or without modification.\n"
        "Redistributions in binary form must reproduce the above copyright notice.\n",
        encoding="utf-8",
    )
    (repo / "build.gradle.kts").write_text(
        'dependencies {\n  implementation("com.mikepenz:fontawesome-typeface:5.13.3.0-kotlin")\n}\n',
        encoding="utf-8",
    )
    (repo / "settings.gradle.kts").write_text('rootProject.name = "demo"\n', encoding="utf-8")

    items = scan_inventory(repo, tmp_path / "out").items
    by_rel = {it.asset.path: it for it in items}
    assert by_rel["build.gradle.kts"].asset.kind == "code"
    assert by_rel["settings.gradle.kts"].asset.kind == "code"
    assert by_rel["BSDL"].asset.kind == "code"
    assert by_rel["BSDL"].asset.metadata.get("license_artifact") is True

    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    ctx = RunContext(input_root=repo, work_dir=work, usage=UsageContext(), network_allowed=False)
    code_det = BuiltinCodeDeclarationDetector()
    code_res = code_det.evaluate_with_context(code_det.detect_workspace(items, ctx), usage_comm)
    lic_f = code_res.findings_by_asset[by_rel["LICENSE.md"].asset.asset_id][0]
    assert lic_f["license"]["declared"] == "SUL-1.0"
    assert lic_f["risk"] == "high"

    icon_det = IconInspectionDetector()
    icon_res = icon_det.evaluate_with_context(icon_det.detect_workspace(items, ctx), usage_comm)
    kts_findings = icon_res.findings_by_asset.get(by_rel["build.gradle.kts"].asset.asset_id, [])
    assert kts_findings, "build.gradle.kts must be scanned by IconInspectionDetector"
    assert any("font awesome" in str(f.get("candidate", {}).get("title", "")).lower() for f in kts_findings)


# ---------------------------------------------------------------------------
# Defect #6 & #7: HTML div site-footer/page-footer & inline email/prose guards
# ---------------------------------------------------------------------------


def test_article_div_footer_licenses_and_inline_email_prose_guards(tmp_path: Path) -> None:
    proj = tmp_path / "articles"
    proj.mkdir()
    (proj / "site_footer_nc.html").write_text(
        "<!doctype html><html><body><article><p>Independent engineering guide body text.</p></article>"
        '<div class="site-footer"><p>Copyright 2026 Example Org. Licensed under CC-BY-NC-4.0.</p></div>'
        "</body></html>",
        encoding="utf-8",
    )
    (proj / "page_footer_nd.html").write_text(
        "<!doctype html><html><body><main><p>Technical monograph body content here.</p></main>"
        '<div id="page-footer">All essays licensed under CC-BY-ND-4.0.</div>'
        "</body></html>",
        encoding="utf-8",
    )
    (proj / "rfc_style.txt").write_text(
        "Network Working Group\nAuthor: B. Kaduk <kaduk@mit.edu>\n"
        "Copyright (c) 2018 IETF Trust and the persons identified as the document authors. All rights reserved.\n\n"
        "Protocol specification body.\n",
        encoding="utf-8",
    )
    (proj / "wiki_prose.md").write_text(
        "# 著作權概念\n\n傳統版權制度通常強調「保留所有權利」（All Rights Reserved）的排他保護。\n"
        "麻省理工學院（MIT）的研究報告也討論了相關議題。\n",
        encoding="utf-8",
    )

    items = scan_inventory(proj, tmp_path / "out").items
    by_rel = {it.asset.path: it for it in items}
    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    ctx = RunContext(input_root=proj, work_dir=work, usage=UsageContext(), network_allowed=False)
    det = ArticleInspectionDetector()
    raw_res = det.detect_workspace(items, ctx)

    usage_comm_mod = UsageContext(commercial_use="yes", distribution="public", modifications="yes")
    eval_mod = det.evaluate_with_context(raw_res, usage_comm_mod)

    nc_f = eval_mod.findings_by_asset[by_rel["site_footer_nc.html"].asset.asset_id][0]
    assert nc_f["license"]["declared"] == "CC-BY-NC-4.0"
    assert (nc_f["status"], nc_f["risk"]) == ("confirmed_conflict", "high")

    nd_f = eval_mod.findings_by_asset[by_rel["page_footer_nd.html"].asset.asset_id][0]
    assert nd_f["license"]["declared"] == "CC-BY-ND-4.0"
    assert (nd_f["status"], nd_f["risk"]) == ("confirmed_conflict", "high")

    rfc_f = eval_mod.findings_by_asset[by_rel["rfc_style.txt"].asset.asset_id][0]
    assert rfc_f["license"]["declared"] == "All rights reserved"
    assert rfc_f["evidence"].get("license_conflict") is False

    wiki_f = eval_mod.findings_by_asset[by_rel["wiki_prose.md"].asset.asset_id][0]
    assert (wiki_f.get("license") or {}).get("declared") is None
    assert wiki_f["method"] == "article_missing_declaration"

    # Positive controls for inline license helper
    assert _find_inline_license_expressions("Licensed under the MIT License.") == ["MIT"]
    assert _find_inline_license_expressions("Copyright 2026 Acme Corp. (All Rights Reserved)") == ["All Rights Reserved"]
    assert _find_inline_license_expressions("Contact: user@mit.edu or https://mit.edu/info") == []


# ---------------------------------------------------------------------------
# Defect #9a & #9b: WebP bare <rdf:RDF> XMP chunk & corrupt image isolation
# ---------------------------------------------------------------------------


def test_webp_bare_rdf_xmp_and_corrupt_raster_image_isolation(tmp_path: Path) -> None:
    proj = tmp_path / "imgs"
    proj.mkdir()
    xmp_bare_rdf = (
        b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
        b'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        b'xmlns:cc="http://creativecommons.org/ns#">'
        b'<rdf:Description>'
        b'<cc:license rdf:resource="https://creativecommons.org/licenses/by-nc/4.0/"/>'
        b'<dc:rights>Non-Commercial Use Only</dc:rights>'
        b'</rdf:Description></rdf:RDF>'
    )
    webp_path = proj / "edge_webp_xmp_nc.webp"
    webp_path.write_bytes(_build_webp_with_xmp(xmp_bare_rdf, icop=b"Copyright 2026 Test Photographer"))

    corrupt_png = proj / "corrupt_truncated.png"
    corrupt_png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\x0dIHDR" + b"\x00" * 12)
    corrupt_webp = proj / "corrupt_junk.webp"
    corrupt_webp.write_bytes(b"RIFF\x10\x00\x00\x00WEBPcorrupt_payload")

    # Direct parser check
    parsed_meta = _builtin_image_metadata(webp_path)
    assert parsed_meta["fields"].get("xmp:license:url") == "https://creativecommons.org/licenses/by-nc/4.0/"
    assert parsed_meta["fields"].get("webp:copyright") == "Copyright 2026 Test Photographer"

    # Full detector check: misleading CC-BY-4.0 ledger must NOT hide embedded WebP NC XMP!
    ledger = RightsLedger(
        [
            {
                "sha256": sha256_file(webp_path),
                "license": "CC-BY-4.0",
                "cleared": True,
                "commercial_ok": True,
                "regions": ["global"],
                "platforms": ["all"],
                "checked_at": "2026-12-03",
            }
        ]
    )
    items = scan_inventory(proj, tmp_path / "out").items
    by_rel = {it.asset.path: it for it in items}
    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    ctx = RunContext(input_root=proj, work_dir=work, usage=UsageContext(), network_allowed=False)
    det = ImageInspectionDetector(rights_ledger=ledger)
    res = det.detect_workspace(items, ctx)
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    eval_res = det.evaluate_with_context(res, usage)

    webp_f = eval_res.findings_by_asset[by_rel["edge_webp_xmp_nc.webp"].asset.asset_id][0]
    assert (webp_f["status"], webp_f["risk"]) == ("confirmed_conflict", "high")

    # Corrupt images must emit not_detectable / not_assessable and populate failed_asset_ids + errors
    for cname in ("corrupt_truncated.png", "corrupt_junk.webp"):
        aid = by_rel[cname].asset.asset_id
        assert aid in res.failed_asset_ids
        cf = eval_res.findings_by_asset[aid][0]
        assert cf["method"] == "image_decode"
        assert (cf["status"], cf["risk"]) == ("not_detectable", "not_assessable")
    assert any(err["code"] == "image_decode_failed" for err in res.errors)


# ---------------------------------------------------------------------------
# Defect #10: Already-subsetted font + whitelist modification_allowed=False
# ---------------------------------------------------------------------------


def test_font_whitelist_nomod_rejects_already_subsetted_font(tmp_path: Path) -> None:
    proj = tmp_path / "fonts"
    proj.mkdir()
    font_path = proj / "edge_subset_nomod.ttf"
    font_path.write_bytes(
        _build_minimal_sfnt_ttf(
            family="NoMod Test",
            subfamily="Regular",
            full_name="NoMod Test Regular",
            postscript_name="NoModTest-Regular",
            version="Version 4.505; NoMod-Test pyftsubset",
        )
    )
    items = scan_inventory(proj, tmp_path / "out").items
    item = items[0]
    wl = FontWhitelist(
        [
            {
                "sha256": item.asset.content_id,
                "license": "Commercial-NoMod-1.0",
                "source_url": "https://example.com/nomod-font",
                "version": "4.505",
                "checked_at": "2026-12-03",
                "commercial_use": True,
                "redistribution_allowed": True,
                "embedding_allowed": True,
                "modification_allowed": False,
                "regions": ["global"],
                "platforms": ["all"],
            }
        ]
    )
    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    ctx = RunContext(input_root=proj, work_dir=work, usage=UsageContext(), network_allowed=False)
    det = FontInspectionDetector(font_whitelist=wl, font_db_dir=tmp_path / "empty_db")
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no", regions=["global"], platforms=["web"])
    res = det.evaluate_with_context(det.detect_workspace(items, ctx), usage)
    finding = res.findings_by_asset[item.asset.asset_id][0]
    assert (finding["status"], finding["risk"]) == ("confirmed_conflict", "high")
    assert "modification_prohibited" in finding["license"]["conditions"]
    assert any("subset" in m.lower() or "子集" in m for m in finding["missing_evidence"])


# ---------------------------------------------------------------------------
# Defect #11a & #11b: Standalone audio top-level sync_ok=False & corrupt probe rec
# ---------------------------------------------------------------------------


def test_audio_standalone_sync_false_and_corrupt_probe_recommendation(tmp_path: Path) -> None:
    proj = tmp_path / "audio"
    proj.mkdir()
    wav_path = proj / "standalone_voice.wav"
    _write_wav(wav_path, duration_s=0.4)
    corrupt_mp3 = proj / "corrupt_truncated.mp3"
    corrupt_mp3.write_bytes(b"ID3\x04\x00\x00\x00\x00\x00\x10truncated_garbage")

    ledger = RightsLedger(
        [
            {
                "sha256": sha256_file(wav_path),
                "cleared": True,
                "sync_ok": False,
                "commercial_ok": True,
                "checked_at": "2026-12-03",
                "recording_rights": {
                    "cleared": True,
                    "commercial_ok": True,
                    "redistribution_ok": True,
                    "modification_ok": True,
                    "sync_ok": False,
                    "regions": ["global"],
                    "platforms": ["web"],
                    "checked_at": "2026-12-03",
                },
                "composition_rights": {
                    "cleared": True,
                    "commercial_ok": True,
                    "redistribution_ok": True,
                    "modification_ok": True,
                    "sync_ok": False,
                    "regions": ["global"],
                    "platforms": ["web"],
                    "checked_at": "2026-12-03",
                },
            }
        ]
    )

    items = scan_inventory(proj, tmp_path / "out").items
    by_rel = {it.asset.path: it for it in items}
    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    ctx = RunContext(input_root=proj, work_dir=work, usage=UsageContext(), network_allowed=False)
    det = AudioInspectionDetector(rights_ledger=ledger)

    fake_asr = {"engine": "disabled", "status": "unavailable", "segments": []}
    with patch("rights_precheck.detectors.audio_inspect.transcribe_audio_offline", return_value=fake_asr):
        raw_res = det.detect_workspace(items, ctx)

    # Defect #11a: Standalone web audio (no video sync required) MUST clear even when top-level sync_ok == False
    usage_web = UsageContext(
        commercial_use="yes",
        distribution="public",
        modifications="no",
        regions=["global"],
        platforms=["web"],
    )
    eval_web = det.evaluate_with_context(raw_res, usage_web)
    wav_web_f = eval_web.findings_by_asset[by_rel["standalone_voice.wav"].asset.asset_id][0]
    assert (wav_web_f["status"], wav_web_f["risk"]) == ("verified_license", "low")

    # Control: Same audio derived from video (sync required) MUST be blocked as confirmed_conflict / high
    # even when nested layers claim sync_ok == True (top-level sync_ok == False wins!)
    by_rel["standalone_voice.wav"].asset.metadata["derived_from_video"] = True
    ledger_nested_true = RightsLedger(
        [
            {
                "sha256": sha256_file(wav_path),
                "cleared": True,
                "sync_ok": False,
                "commercial_ok": True,
                "checked_at": "2026-12-03",
                "recording_rights": {
                    "cleared": True,
                    "commercial_ok": True,
                    "redistribution_ok": True,
                    "modification_ok": True,
                    "sync_ok": True,
                    "regions": ["global"],
                    "platforms": ["all"],
                    "checked_at": "2026-12-03",
                },
                "composition_rights": {
                    "cleared": True,
                    "commercial_ok": True,
                    "redistribution_ok": True,
                    "modification_ok": True,
                    "sync_ok": True,
                    "regions": ["global"],
                    "platforms": ["all"],
                    "checked_at": "2026-12-03",
                },
            }
        ]
    )
    det_vid = AudioInspectionDetector(rights_ledger=ledger_nested_true)
    with patch("rights_precheck.detectors.audio_inspect.transcribe_audio_offline", return_value=fake_asr):
        raw_vid = det_vid.detect_workspace(items, ctx)
    eval_vid = det_vid.evaluate_with_context(raw_vid, usage_web)
    wav_vid_f = eval_vid.findings_by_asset[by_rel["standalone_voice.wav"].asset.asset_id][0]
    assert (wav_vid_f["status"], wav_vid_f["risk"]) == ("confirmed_conflict", "high")
    assert "video_sync_prohibited" in wav_vid_f["license"]["conditions"]

    # Defect #11b: When ffprobe IS installed, corrupt audio must NOT advise "安装 FFmpeg/ffprobe"
    corrupt_f = eval_web.findings_by_asset[by_rel["corrupt_truncated.mp3"].asset.asset_id][0]
    assert corrupt_f["method"] == "audio_probe"
    assert (corrupt_f["status"], corrupt_f["risk"]) == ("not_detectable", "not_assessable")
    if det._get_build_info().get("ffprobe_path"):
        assert not any("安装 FFmpeg/ffprobe" in r for r in corrupt_f["recommendations"])
        assert any("损坏" in r for r in corrupt_f["recommendations"])
