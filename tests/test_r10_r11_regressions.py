from __future__ import annotations

import json
from pathlib import Path
import struct
import zipfile

from rights_precheck.detectors.article_extract import (
    ArticleInspectionDetector,
    _find_inline_license_expressions,
)
from rights_precheck.detectors.audio_inspect import AudioInspectionDetector
from rights_precheck.detectors.base import RunContext, WorkspaceDetectorResult
from rights_precheck.detectors.code_declarations import BuiltinCodeDeclarationDetector
from rights_precheck.detectors.font_inspect import FontInspectionDetector
from rights_precheck.detectors.icon_inspect import IconInspectionDetector
from rights_precheck.detectors.image_inspect import ImageInspectionDetector
from rights_precheck.detectors.policy import classify_license_expression
from rights_precheck.detectors.reuse import _extract_values as reuse_extract_values
from rights_precheck.detectors.screen_font_inspect import evaluate_screen_font_cluster
from rights_precheck.exports import build_cyclonedx_document
from rights_precheck.governance import PolicyConfig, WaiverEntry, WaiverRegistry
from rights_precheck.inventory import scan_inventory, sha256_file
from rights_precheck.ledger import FontWhitelist
from rights_precheck.models import Asset, Finding, UsageContext


def _build_minimal_sfnt_ttf(
    *,
    family: str,
    subfamily: str = "Regular",
    full_name: str = "",
    postscript_name: str = "",
    version: str = "Version 1.00",
    license_desc: str = "",
    copyright_str: str = "",
) -> bytes:
    records = [
        (0, copyright_str),
        (1, family),
        (2, subfamily),
        (4, full_name or family),
        (5, version),
        (6, postscript_name or family.replace(" ", "")),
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


def _make_asset(asset_id: str, path: str, content_id: str, kind: str = "code") -> Asset:
    return Asset(
        asset_id=asset_id,
        kind=kind,
        path=path,
        source_path=path,
        content_id=content_id,
        mime="text/plain",
        size=100,
    )


def _make_finding(
    *,
    finding_id: str = "f1",
    asset_id: str = "a1",
    detector: str = "code_declarations",
    method: str = "file_license_header",
    declared: str | None = None,
    detected: str | None = None,
    risk: str = "medium",
    status: str = "candidate_match",
    evidence: dict | None = None,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        asset_id=asset_id,
        detector=detector,
        detector_version="0.2.0",
        method=method,
        status=status,
        risk=risk,
        license={"declared": declared, "detected": detected, "concluded": None, "conditions": []},
        evidence=evidence or {},
    )


def test_g1_policy_or_expression_allows_permissive_branch_and_per_package_exception() -> None:
    """G1: MIT OR GPL-3.0-only must NOT be denied when MIT is allowed & GPL-3.0-only is denied."""
    policy = PolicyConfig(
        allow_licenses=["MIT", "Apache-2.0"],
        deny_licenses=["GPL-3.0-only", "AGPL-3.0-only"],
        review_licenses=["MPL-2.0"],
        exceptions=[{"path": "package-lock.json", "package": "dual-ok", "license": "GPL-3.0-only", "reason": "dual approved"}],
    )
    asset_dual = _make_asset("a_dual", "src/dual.py", "sha256:1111")
    f_dual = _make_finding(finding_id="f_dual", asset_id="a_dual", declared="MIT OR GPL-3.0-only", risk="medium")

    asset_conj = _make_asset("a_conj", "src/conj.py", "sha256:2222")
    f_conj = _make_finding(finding_id="f_conj", asset_id="a_conj", declared="MIT AND GPL-3.0-only", risk="medium")

    asset_lock = _make_asset("a_lock", "package-lock.json", "sha256:3333")
    f_lock = _make_finding(
        finding_id="f_lock",
        asset_id="a_lock",
        detector="code_declarations",
        method="lockfile_transitive_dependencies",
        declared="MIT AND GPL-3.0-only",
        evidence={
            "packages": [
                {"name": "dual-ok", "version": "1.0.0", "license": "MIT OR GPL-3.0-only"},
                {"name": "bad-pkg", "version": "2.0.0", "license": "AGPL-3.0-only"},
            ]
        },
    )
    stats = policy.apply(
        [f_dual, f_conj, f_lock],
        {"a_dual": asset_dual, "a_conj": asset_conj, "a_lock": asset_lock},
    )
    assert f_dual.evidence["policy_decision"] == "allowed_by_policy"
    assert f_dual.evidence["policy_selected_branch"] == "MIT"
    assert f_dual.risk == "low"

    assert f_conj.evidence["policy_decision"] == "denied"
    assert f_conj.risk == "high"

    # Exception scoped to package=dual-ok must NOT waive bad-pkg (AGPL-3.0-only)!
    assert f_lock.evidence["policy_decision"] == "denied"
    assert "agpl-3.0-only" in {x.lower() for x in f_lock.evidence["policy_denied_licenses"]}
    assert "gpl-3.0-only" not in {x.lower() for x in f_lock.evidence["policy_denied_licenses"]}
    assert stats["allowed"] == 1
    assert stats["denied"] == 2


def test_g2_waiver_fails_closed_when_current_asset_hash_missing() -> None:
    """G2: A waiver bound to content_id must fail CLOSED (hash_mismatch) if current asset hash is absent."""
    waivers = WaiverRegistry(
        entries=[
            WaiverEntry(
                waiver_id="w1",
                status="approved",
                reason="ok",
                reviewer="alice",
                asset_path="src/demo.py",
                content_id="sha256:aaaa",
            )
        ]
    )
    asset_no_hash = _make_asset("a1", "src/demo.py", "")
    finding = _make_finding(finding_id="f1", asset_id="a1", risk="high", status="confirmed_conflict")
    stats = waivers.apply([finding], {"a1": asset_no_hash})
    assert stats["applied"] == 0
    assert stats["hash_mismatch"] == 1
    assert finding.evidence.get("waiver_status") == "hash_mismatch"
    assert finding.risk == "high"


def test_c1_c5_c6_g4_lockfile_multi_blocker_noncomm_version_check_and_cyclonedx(tmp_path: Path) -> None:
    """C1/C5/C6/G4: Lockfile noncomm+public NC is NOT high, ND & AGPL accumulate, go.sum labeled checksum_candidate, version mismatch rejected, CycloneDX preserves optional/dev & %40."""
    lock_payload = {
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo", "version": "1.0.0"},
            "node_modules/@scope/ncnd-pkg": {"version": "1.0.0", "license": "CC-BY-NC-ND-4.0"},
            "node_modules/@scope/agpl-pkg": {"version": "2.0.0", "license": "AGPL-3.0-only", "dev": True},
            "node_modules/mismatch-pkg": {"version": "3.0.0"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock_payload), encoding="utf-8")
    mm_dir = tmp_path / "node_modules" / "mismatch-pkg"
    mm_dir.mkdir(parents=True)
    (mm_dir / "package.json").write_text(json.dumps({"name": "mismatch-pkg", "version": "9.9.9", "license": "MIT"}), encoding="utf-8")
    (tmp_path / "go.sum").write_text("github.com/example/mod v1.2.3 h1:abc=\ngithub.com/example/mod v1.2.3/go.mod h1:def=\n", encoding="utf-8")

    items = scan_inventory(tmp_path, tmp_path / ".out").items
    det = BuiltinCodeDeclarationDetector()
    ctx_comm_mod = UsageContext(commercial_use="yes", distribution="distribution", modifications="yes")
    ctx_noncomm = UsageContext(commercial_use="no", distribution="public", modifications="no")
    raw_res = det.detect_workspace(items, RunContext(input_root=tmp_path, work_dir=tmp_path / ".work", usage=ctx_comm_mod, network_allowed=False))

    lock_item = next(it for it in items if it.asset.path == "package-lock.json")
    gosum_item = next(it for it in items if it.asset.path == "go.sum")

    lock_raw_f = next(f for f in raw_res.findings_by_asset[lock_item.asset.asset_id] if f["method"] == "lockfile_transitive_dependencies")
    gosum_raw_f = next(f for f in raw_res.findings_by_asset[gosum_item.asset.asset_id] if f["method"] == "lockfile_transitive_dependencies")

    # C6: mismatch-pkg version 9.9.9 != 3.0.0 must stay unresolved!
    lock_pkgs = lock_raw_f["evidence"]["packages"]
    mm_pkg = next(p for p in lock_pkgs if p["name"] == "mismatch-pkg")
    assert mm_pkg["license"] is None

    # C5: go.sum entries labeled checksum_candidate
    gosum_pkgs = gosum_raw_f["evidence"]["packages"]
    assert gosum_pkgs[0]["entry_kind"] == "checksum_candidate"

    # C1: under comm + distribution + mod, BOTH NC + ND AND AGPL strong copyleft conditions accumulate!
    ev_comm_mod = next(
        f for f in det.evaluate_with_context(raw_res, ctx_comm_mod).findings_by_asset[lock_item.asset.asset_id]
        if f["method"] == "lockfile_transitive_dependencies"
    )
    assert ev_comm_mod["risk"] == "high"
    assert ev_comm_mod["status"] == "confirmed_conflict"
    conds = set(ev_comm_mod["license"]["conditions"])
    assert "non_commercial_restriction" in conds
    assert "no_derivatives_restriction" in conds
    assert "copyleft_source_disclosure" in conds

    # C1: under noncomm + public + nomod, CC-BY-NC-ND-4.0 must NOT be confirmed_conflict/high
    ev_noncomm = next(
        f for f in det.evaluate_with_context(raw_res, ctx_noncomm).findings_by_asset[lock_item.asset.asset_id]
        if f["method"] == "lockfile_transitive_dependencies"
    )
    assert ev_noncomm["status"] != "confirmed_conflict"
    assert "non_commercial_restriction" not in set(ev_noncomm["license"]["conditions"])

    # G4: CycloneDX exports scoped npm %40 PURL + optional scope for dev deps
    bom = build_cyclonedx_document(
        run_id="r_test",
        input_target=str(tmp_path),
        assets=[it.asset for it in items],
        findings=[
            _make_finding(
                finding_id="fl1",
                asset_id=lock_item.asset.asset_id,
                detector="code_declarations",
                method="lockfile_transitive_dependencies",
                evidence=ev_comm_mod["evidence"],
            )
        ],
    )
    comps = {c["name"]: c for c in bom["components"]}
    assert comps["@scope/agpl-pkg"]["purl"] == "pkg:npm/%40scope/agpl-pkg@2.0.0"
    assert comps["@scope/agpl-pkg"]["scope"] == "optional"
    assert comps["@scope/ncnd-pkg"]["scope"] == "required"


def test_r10_01_reuse_filters_regex_string_literal_false_positives() -> None:
    """R10-01: reuse.py must discard regex/string-literal garbage tokens like '\\s*GPL-3.0-only'."""
    vals = reuse_extract_values([r"\s*GPL-3.0-only", 'AGPL-3.0-only"', "MIT", "Apache-2.0"])
    assert vals == ["MIT", "Apache-2.0"]


def test_r11_01_bsl_1_1_is_source_available_while_bsl_1_0_stays_permissive() -> None:
    """R11-01: BSL-1.1 (Business Source License 1.1) -> source_available; BSL-1.0 (Boost) -> permissive."""
    assert classify_license_expression("BSL-1.1") == "source_available"
    assert classify_license_expression("BUSL-1.1") == "source_available"
    assert classify_license_expression("BSL-1.0") == "permissive"


def test_i1_icon_simple_icons_signature_lucide_raw_and_harmonyos(tmp_path: Path) -> None:
    """I1: Unlisted Simple Icons brand SVG -> brand_trademark; Lucide raw SVG -> ISC permissive; HarmonyOS oh-package.json5 -> commercial_paid."""
    (tmp_path / "custom_unlisted.svg").write_text(
        '<svg role="img" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><title>AcmeCorpZ</title><path d="M0 0h24v24H0z"/></svg>',
        encoding="utf-8",
    )
    (tmp_path / "raw_lucide.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/></svg>',
        encoding="utf-8",
    )
    (tmp_path / "oh-package.json5").write_text(
        '{\n  "dependencies": {\n    "@ohos/iconfont-pro": "^1.0.0",\n    "lucide-icons": "^0.400.0"\n  }\n}\n',
        encoding="utf-8",
    )
    items = scan_inventory(tmp_path, tmp_path / ".out").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = IconInspectionDetector()
    res = det.evaluate_with_context(det.detect_workspace(items, RunContext(input_root=tmp_path, work_dir=tmp_path / ".w", usage=usage, network_allowed=False)), usage)

    by_path = {it.asset.path: res.findings_by_asset.get(it.asset.asset_id, []) for it in items}
    assert any(f["method"] == "icon_brand_trademark_notice" and "acmecorpz" in f["evidence"]["brand_names"] for f in by_path["custom_unlisted.svg"])
    assert any(f["method"] == "icon_svg_library_signature" and f["license"]["declared"] == "ISC" and f["risk"] == "low" for f in by_path["raw_lucide.svg"])
    assert any(f["evidence"]["icon_source"] == "@ohos/iconfont-pro" and f["risk"] == "high" for f in by_path["oh-package.json5"])
    assert any(f["evidence"]["icon_source"] == "lucide-icons" and f["risk"] == "low" for f in by_path["oh-package.json5"])


def test_d3_docx_fonts_and_inline_do_not_redistribute(tmp_path: Path) -> None:
    """D3: DOCX extracts word/fontTable.xml + rFonts AND scans inline 'Do Not Redistribute' notice."""
    docx = tmp_path / "deck.docx"
    with zipfile.ZipFile(docx, "w") as zf:
        zf.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:body><w:p><w:r><w:rPr><w:rFonts w:eastAsia="Microsoft YaHei"/></w:rPr>'
            '<w:t>Confidential brief. Do Not Redistribute without license.</w:t></w:r></w:p></w:body></w:document>',
        )
        zf.writestr(
            "word/fontTable.xml",
            '<w:fonts xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:font w:name="FZLTZHJW"/></w:fonts>',
        )
    assert "All Rights Reserved" in _find_inline_license_expressions("Do Not Redistribute")
    assert "NonCommercial" in _find_inline_license_expressions("未经授权禁止商用")

    items = scan_inventory(tmp_path, tmp_path / ".out").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = ArticleInspectionDetector()
    res = det.evaluate_with_context(det.detect_workspace(items, RunContext(input_root=tmp_path, work_dir=tmp_path / ".w", usage=usage, network_allowed=False)), usage)
    findings = res.findings_by_asset[items[0].asset.asset_id]
    methods = {f["method"]: f for f in findings}
    assert "document_embedded_font_reference" in methods
    comm_fonts = methods["document_embedded_font_reference"]["evidence"]["commercial_risk_fonts"]
    assert "Microsoft YaHei" in comm_fonts
    assert "FZLTZHJW" in comm_fonts
    assert "article_license_declaration" in methods
    assert methods["article_license_declaration"]["risk"] == "high"


def test_f1_f2_baskerville_commercial_and_woff2_independent_conditions(tmp_path: Path) -> None:
    """F1/F2: Baskerville Old Face hits commercial_risk_foundry; WOFF2 distribution keeps BOTH embedding_prohibited & redistribution_prohibited."""
    bask = tmp_path / "BASKVILL.TTF"
    bask.write_bytes(_build_minimal_sfnt_ttf(family="Baskerville Old Face", full_name="Baskerville Old Face", postscript_name="BaskOldFace"))
    wf = tmp_path / "web_noembed.ttf"
    wf.write_bytes(_build_minimal_sfnt_ttf(family="CustomWeb", full_name="CustomWeb", license_desc="Commercial"))
    wl = FontWhitelist(entries=[
        {
            "font_name": "CustomWeb",
            "version": "Version 1.00",
            "sha256": sha256_file(wf),
            "source_url": "https://example.org/font",
            "license": "Commercial-NoEmbed",
            "checked_at": "2026-12-03",
            "commercial_use": True,
            "redistribution_allowed": False,
            "embedding_allowed": False,
            "modification_allowed": False,
            "platforms": ["web"],
            "regions": ["CN"],
        }
    ])
    items = scan_inventory(tmp_path, tmp_path / ".out").items
    usage = UsageContext(commercial_use="yes", distribution="distribution", modifications="yes", platforms=("web",), regions=("CN",))
    det = FontInspectionDetector(font_whitelist=wl)
    res = det.evaluate_with_context(det.detect_workspace(items, RunContext(input_root=tmp_path, work_dir=tmp_path / ".w", usage=usage, network_allowed=False)), usage)
    by_path = {it.asset.path: res.findings_by_asset[it.asset.asset_id][0] for it in items}

    assert by_path["BASKVILL.TTF"]["evidence"]["commercial_foundry_hit"] is True
    assert by_path["BASKVILL.TTF"]["risk"] == "high"
    wf_conds = set(by_path["web_noembed.ttf"]["license"]["conditions"])
    assert "embedding_prohibited" in wf_conds
    assert "redistribution_prohibited" in wf_conds
    assert "modification_prohibited" in wf_conds


def test_s1_screen_font_commercial_cjk_08316_not_low() -> None:
    """S1: CJK score 0.8316 (Microsoft YaHei Bold lookalike) stays medium instead of false-passing as low."""
    status, risk, _, _, _ = evaluate_screen_font_cluster(
        {
            "matched_chars": 6,
            "total_chars_attempted": 6,
            "cjk_total": 6,
            "latin_total": 0,
            "distinct_fonts_compared": 10,
            "same_script_fonts_compared": 10,
            "top1_score": 0.8316,
            "top2_score": 0.77,
            "margin": 0.0616,
            "consensus_ratio": 0.83,
            "top_candidates": [
                {"font_id": "douyin-sans", "display_name": "抖音美好体", "license_spdx": "Proprietary-Free-Commercial", "license_category": "free_commercial_proprietary", "score": 0.8316, "char_matches": 6, "cjk_matched": 6},
                {"font_id": "source-han-sans-sc", "display_name": "思源黑体", "license_spdx": "OFL-1.1", "license_category": "open_source", "score": 0.77, "char_matches": 6, "cjk_matched": 6},
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=UsageContext(commercial_use="yes", distribution="public"),
    )
    assert status == "candidate_match"
    assert risk == "medium"


def test_m1_image_conflict_preserves_triggering_license() -> None:
    """M1: Image EXIF/XMP conflict populates license.declared & license.detected with the triggering expression."""
    det = ImageInspectionDetector()
    raw = WorkspaceDetectorResult(
        raw={},
        findings_by_asset={
            "img1": [
                {
                    "method": "image_metadata_and_rights",
                    "candidate": {},
                    "license": {"declared": None, "detected": None, "concluded": None, "conditions": [], "scope_checked": False},
                    "evidence": {
                        "meta_declared_license": None,
                        "embedded_declared_licenses": ["CC-BY-4.0", "CC-BY-NC-4.0"],
                        "ledger_record": None,
                        "ledger_match_basis": "none",
                    },
                }
            ]
        },
    )
    ev = det.evaluate_with_context(raw, UsageContext(commercial_use="yes", distribution="public", modifications="no"))
    f = ev.findings_by_asset["img1"][0]
    assert f["risk"] == "high"
    assert f["license"]["declared"] == "CC-BY-NC-4.0"
    assert f["license"]["detected"] == "CC-BY-NC-4.0"


def test_a2_audio_tag_license_preserved_and_exact_sha256_ledger_reconciles_lyric_mismatch() -> None:
    """A2: Audio tag conflict populates declared/detected; exact SHA-256 cleared file with different title reconciles to medium (not contradictory high)."""
    det = AudioInspectionDetector()
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no", platforms=("web",), regions=("CN",))
    raw = WorkspaceDetectorResult(
        raw={},
        findings_by_asset={
            "aud_tag": [
                {
                    "method": "audio_rights_precheck",
                    "candidate": {},
                    "license": {"declared": None, "detected": None, "concluded": None, "conditions": [], "scope_checked": False},
                    "evidence": {
                        "tag_declared_license": "CC-BY-NC-4.0",
                        "ledger_record": None,
                        "ledger_match_basis": "none",
                        "audio_role": "standalone_audio",
                        "derived_from_video": False,
                    },
                }
            ],
            "aud_reconcile": [
                {
                    "method": "audio_lyrics_song_match",
                    "candidate": {"title": "Other Archive Title", "author": "Speaker"},
                    "license": {"declared": None, "detected": None, "concluded": None, "conditions": [], "scope_checked": False},
                    "evidence": {
                        "corpus_commercial_status": "commercial_restricted",
                        "ledger_record": None,
                        "ledger_match_basis": "none",
                        "asset_exact_ledger_record": {
                            "title": "Cleared Master Track",
                            "license": "Commercial Royalty-Free",
                            "commercial_ok": True,
                            "redistribution_ok": True,
                            "platforms": ["web"],
                            "regions": ["CN"],
                            "recording_rights": {"cleared": True, "commercial_ok": True, "redistribution_ok": True, "platforms": ["web"], "regions": ["CN"]},
                            "composition_rights": {"cleared": True, "commercial_ok": True, "redistribution_ok": True, "platforms": ["web"], "regions": ["CN"]},
                        },
                        "tag_declared_license": None,
                        "audio_role": "standalone_audio",
                        "derived_from_video": False,
                    },
                }
            ],
        },
    )
    ev = det.evaluate_with_context(raw, usage)
    f_tag = ev.findings_by_asset["aud_tag"][0]
    assert f_tag["risk"] == "high"
    assert f_tag["license"]["declared"] == "CC-BY-NC-4.0"
    assert f_tag["license"]["detected"] == "CC-BY-NC-4.0"

    f_rec = ev.findings_by_asset["aud_reconcile"][0]
    assert f_rec["risk"] == "medium"
    assert f_rec["status"] == "needs_information"
    assert f_rec["evidence"]["stage3_commercial_auth"]["asset_exact_sha256_cleared_different_title"] is True


def test_d1_inline_license_handles_pdf_crossline_soft_wraps() -> None:
    """D1: PDF soft-wrap across lines ('All rights\\nreserved.', 'CC-BY-\\nNC-4.0', 'Do Not\\nRedistribute') must be detected."""
    rfc_snippet = (
        "Copyright (c) 2022 IETF Trust and the persons identified as the document authors. All rights\n"
        "reserved.\n"
        "Fielding, et al. Standards Track Page 1\n"
    )
    assert any(x.lower() == "all rights reserved" for x in _find_inline_license_expressions(rfc_snippet))
    assert "CC-BY-NC-4.0" in _find_inline_license_expressions("Licensed under CC-BY-\nNC-4.0 terms.\n")
    assert "All Rights Reserved" in _find_inline_license_expressions("Confidential — Do Not\nRedistribute.\n")
    # Bare MIT far from unrelated 'license' mention in same paragraph must STILL not false-trigger!
    far_prose = "This license guide covers law. " + ("word " * 40) + "Students at MIT Media Lab built a robot."
    assert "MIT" not in _find_inline_license_expressions(far_prose)


def test_c2_c4_scoped_conflict_vs_coexistence_and_gpl_manifest_reconciliation(tmp_path: Path) -> None:
    """C2/C4: Verbatim COPYING GPL-3.0 reconciles to pyproject.toml GPL-3.0-or-later; cross-file coexistence emits workspace_mixed_license_inventory, while same-dir mismatch emits workspace_declaration_conflict."""
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = BuiltinCodeDeclarationDetector()

    # 1. C4: Ansible-style verbatim COPYING (GPLv3) + pyproject.toml (GPL-3.0-or-later) -> reconciled, zero conflict!
    ans = tmp_path / "ansible_like"
    ans.mkdir()
    (ans / "COPYING").write_text("GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n", encoding="utf-8")
    (ans / "pyproject.toml").write_text('[project]\nname = "ans"\nversion = "1.0"\nlicense = "GPL-3.0-or-later"\n', encoding="utf-8")
    ans_items = scan_inventory(ans, tmp_path / "out_ans").items
    ans_res = det.evaluate_with_context(det.detect_workspace(ans_items, RunContext(input_root=ans, work_dir=tmp_path / "w_ans", usage=usage, network_allowed=False)), usage)
    copy_item = next(it for it in ans_items if it.asset.path == "COPYING")
    copy_f = ans_res.findings_by_asset[copy_item.asset.asset_id][0]
    assert copy_f["license"]["declared"] == "GPL-3.0-or-later"
    assert copy_f["evidence"].get("reconciled_from_manifest_grant") is True
    ws_methods_ans = [f["method"] for f in ans_res.findings_by_asset.get("__workspace__", [])]
    assert "workspace_declaration_conflict" not in ws_methods_ans

    # 2. C2a: Root LICENSE=MIT + separate src/third_party.py=GPL-3.0-only -> workspace_mixed_license_inventory (NOT false declaration conflict!)
    coex = tmp_path / "coexist_repo"
    (coex / "src").mkdir(parents=True)
    (coex / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, furnished to do so, subject to the following conditions:\n", encoding="utf-8")
    (coex / "src" / "third_party.py").write_text("# SPDX-License-Identifier: GPL-3.0-only\npass\n", encoding="utf-8")
    coex_items = scan_inventory(coex, tmp_path / "out_coex").items
    coex_res = det.evaluate_with_context(det.detect_workspace(coex_items, RunContext(input_root=coex, work_dir=tmp_path / "w_coex", usage=usage, network_allowed=False)), usage)
    ws_methods_coex = [f["method"] for f in coex_res.findings_by_asset.get("__workspace__", [])]
    assert "workspace_declaration_conflict" not in ws_methods_coex
    assert "workspace_mixed_license_inventory" in ws_methods_coex

    # 3. C2b: Same-root LICENSE=MIT vs package.json=GPL-3.0-only -> genuine workspace_declaration_conflict!
    conf = tmp_path / "conflict_repo"
    conf.mkdir()
    (conf / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, furnished to do so, subject to the following conditions:\n", encoding="utf-8")
    (conf / "package.json").write_text(json.dumps({"name": "bad", "version": "1.0.0", "license": "GPL-3.0-only"}), encoding="utf-8")
    conf_items = scan_inventory(conf, tmp_path / "out_conf").items
    conf_res = det.evaluate_with_context(det.detect_workspace(conf_items, RunContext(input_root=conf, work_dir=tmp_path / "w_conf", usage=usage, network_allowed=False)), usage)
    ws_methods_conf = [f["method"] for f in conf_res.findings_by_asset.get("__workspace__", [])]
    assert "workspace_declaration_conflict" in ws_methods_conf


def test_c3_scancode_provenance_regex_literal_and_gosum_separation(tmp_path: Path) -> None:
    """C3: ScanCode filters regex/string-literal matches on code lines, strips inherited repo LICENSE from go.sum, and records match_provenance_summary."""
    from rights_precheck.detectors.scancode import ScanCodeDetector

    repo = tmp_path / "sc_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "LICENSE").write_text("Business Source License 1.1\n", encoding="utf-8")
    (repo / "go.sum").write_text("github.com/acme/mod v1.0.0 h1:xyz=\n", encoding="utf-8")
    (repo / "src" / "regex_guard.py").write_text(
        "# SPDX-License-Identifier: MIT\n"
        'PAT1 = r"SPDX-License-Identifier:\\s*GPL-3.0-only"\n'
        'PAT2 = "AGPL-3.0-only"\n',
        encoding="utf-8",
    )
    items = scan_inventory(repo, tmp_path / "out_sc").items
    det = ScanCodeDetector()
    payload = {
        "headers": [{"tool_version": "32.5.0"}],
        "files": [
            {
                "path": "sc_repo/src/regex_guard.py",
                "type": "file",
                "detected_license_expression_spdx": "MIT AND GPL-3.0-only AND AGPL-3.0-only",
                "license_detections": [
                    {
                        "matches": [
                            {"license_expression_spdx": "MIT", "score": 100.0, "start_line": 1, "end_line": 1, "matched_text": "SPDX-License-Identifier: MIT", "from_file": "sc_repo/src/regex_guard.py"},
                            {"license_expression_spdx": "GPL-3.0-only", "score": 100.0, "start_line": 2, "end_line": 2, "matched_text": r"SPDX-License-Identifier:\s*GPL-3.0-only", "from_file": "sc_repo/src/regex_guard.py"},
                            {"license_expression_spdx": "AGPL-3.0-only", "score": 100.0, "start_line": 3, "end_line": 3, "matched_text": "AGPL-3.0-only", "from_file": "sc_repo/src/regex_guard.py"},
                        ]
                    }
                ],
            },
            {
                "path": "sc_repo/go.sum",
                "type": "file",
                "detected_license_expression_spdx": None,
                "license_detections": [],
                "package_data": [
                    {"name": "demo", "version": "1.0", "declared_license_expression_spdx": "BUSL-1.1"}
                ],
            },
        ],
    }
    res = det.parse_scancode_payload(payload, items, "sc_repo")
    rg_item = next(it for it in items if it.asset.path == "src/regex_guard.py")
    gs_item = next(it for it in items if it.asset.path == "go.sum")

    rg_f = res.findings_by_asset[rg_item.asset.asset_id][0]
    assert rg_f["license"]["detected"] == "MIT"
    assert rg_f["evidence"]["match_provenance_summary"]["filtered_literal_count"] == 2
    assert rg_f["evidence"]["match_provenance_summary"]["same_file_count"] == 1
    assert len(rg_f["evidence"]["matches"]) == 3  # Raw matches preserved!

    # go.sum must NOT receive inherited BUSL-1.1 declared license or empty package_data finding from repo LICENSE!
    gs_findings = res.findings_by_asset.get(gs_item.asset.asset_id, [])
    assert gs_findings == []


def test_offline_lockfile_gomod_reconciliation_pnpm_store_and_cargo_workspace(tmp_path: Path) -> None:
    """Offline lockfiles: go.sum reconciles against sibling go.mod; pnpm resolves .pnpm virtual store; Cargo.lock resolves workspace crates."""
    # 1. go.mod + go.sum reconciliation
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\ngo 1.22\n\nrequire (\n"
        "\tgithub.com/direct/pkg v1.0.0\n"
        "\tgithub.com/indirect/pkg v2.1.0 // indirect\n"
        ")\n",
        encoding="utf-8",
    )
    (tmp_path / "go.sum").write_text(
        "github.com/direct/pkg v1.0.0 h1:aaa=\n"
        "github.com/indirect/pkg v2.1.0 h1:bbb=\n"
        "github.com/historical/old v0.1.0/go.mod h1:ccc=\n",
        encoding="utf-8",
    )
    # 2. pnpm-lock.yaml + node_modules/.pnpm/<@scope+pkg@ver>/node_modules/<@scope/pkg>/package.json
    (tmp_path / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\npackages:\n  '@acme/ui@1.2.3':\n    resolution: {integrity: sha512-x}\n",
        encoding="utf-8",
    )
    pnpm_pkg = tmp_path / "node_modules" / ".pnpm" / "@acme+ui@1.2.3" / "node_modules" / "@acme" / "ui"
    pnpm_pkg.mkdir(parents=True)
    (pnpm_pkg / "package.json").write_text(json.dumps({"name": "@acme/ui", "version": "1.2.3", "license": "MIT"}), encoding="utf-8")

    # 3. Cargo workspace + Cargo.lock
    (tmp_path / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/*"]\n[workspace.package]\nversion = "0.5.0"\nlicense = "Apache-2.0"\n',
        encoding="utf-8",
    )
    crate_dir = tmp_path / "crates" / "corelib"
    crate_dir.mkdir(parents=True)
    (crate_dir / "Cargo.toml").write_text(
        '[package]\nname = "corelib"\nversion.workspace = true\nlicense.workspace = true\n',
        encoding="utf-8",
    )
    (tmp_path / "Cargo.lock").write_text(
        'version = 3\n[[package]]\nname = "corelib"\nversion = "0.5.0"\n',
        encoding="utf-8",
    )

    items = scan_inventory(tmp_path, tmp_path / ".out").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = BuiltinCodeDeclarationDetector()
    res = det.evaluate_with_context(det.detect_workspace(items, RunContext(input_root=tmp_path, work_dir=tmp_path / ".w", usage=usage, network_allowed=False)), usage)

    by_path = {it.asset.path: res.findings_by_asset.get(it.asset.asset_id, []) for it in items}
    gs_f = next(f for f in by_path["go.sum"] if f["method"] == "lockfile_transitive_dependencies")
    assert gs_f["evidence"]["go_mod_reconciled"] is True
    assert gs_f["evidence"]["selected_direct_count"] == 1
    assert gs_f["evidence"]["selected_indirect_count"] == 1
    assert gs_f["evidence"]["checksum_only_count"] == 1
    kinds = {p["name"]: p["entry_kind"] for p in gs_f["evidence"]["packages"]}
    assert kinds == {
        "github.com/direct/pkg": "selected_direct",
        "github.com/indirect/pkg": "selected_indirect",
        "github.com/historical/old": "checksum_only_historical",
    }

    pnpm_f = next(f for f in by_path["pnpm-lock.yaml"] if f["method"] == "lockfile_transitive_dependencies")
    assert pnpm_f["evidence"]["resolved_license_count"] == 1
    assert pnpm_f["evidence"]["packages"][0]["license"] == "MIT"
    assert pnpm_f["evidence"]["packages"][0]["resolved_from"].startswith("pnpm_store:")

    cargo_f = next(f for f in by_path["Cargo.lock"] if f["method"] == "lockfile_transitive_dependencies")
    assert cargo_f["evidence"]["resolved_license_count"] == 1
    assert cargo_f["evidence"]["packages"][0]["license"] == "Apache-2.0"


def test_g3_changed_only_context_root_license_does_not_trip_fail_on_gate(tmp_path: Path) -> None:
    """G3: Untouched root LICENSE (BSL-1.1 high) kept as context must NOT fail --fail-on high when the only changed file is MIT."""
    from rights_precheck.engine import ScanEngine

    repo = tmp_path / "pr_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "LICENSE").write_text("Business Source License 1.1\nLicensed Work\n", encoding="utf-8")
    (repo / "src" / "clean_pr.py").write_text("# SPDX-License-Identifier: MIT\ndef ok(): return 1\n", encoding="utf-8")

    engine = ScanEngine(
        detectors=[BuiltinCodeDeclarationDetector()],
        include_paths={"src/clean_pr.py"},
        fail_on="high",
    )
    summary = engine.run(
        repo,
        tmp_path / "out_pr",
        UsageContext(commercial_use="yes", distribution="public", modifications="no"),
    )
    assert summary["gate_failed"] is False
    run_dir = Path(summary["run_directory"])
    assets = {json.loads(l)["path"]: json.loads(l) for l in (run_dir / "assets.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()}
    assert assets["LICENSE"]["metadata"].get("changed_only_context_only") is True
    assert assets["src/clean_pr.py"]["metadata"].get("changed_only_context_only") is None
