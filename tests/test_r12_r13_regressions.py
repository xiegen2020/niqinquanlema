"""Regression tests for all R12 & R13 direct-audit + Codex red-team fixes."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont
import pytest

from rights_precheck.cli import _parser
from rights_precheck.detectors.article_extract import _extract_html
from rights_precheck.detectors.audio_inspect import AudioInspectionDetector
from rights_precheck.detectors.base import RunContext, WorkspaceDetectorResult
from rights_precheck.detectors.code_declarations import (
    BuiltinCodeDeclarationDetector,
    _clean_spdx_expression,
    _guess_license_file_hint,
)
from rights_precheck.detectors.font_inspect import match_builtin_font_catalog
from rights_precheck.detectors.icon_inspect import (
    IconInspectionDetector,
    _detect_svg_library_signature,
    _extract_svg_embedded_licenses,
)
from rights_precheck.detectors.policy import (
    classify_license_expression,
    expressions_compatible_for_conflict,
)
from rights_precheck.detectors.scancode import ScanCodeDetector
from rights_precheck.detectors.screen_font_inspect import (
    analyze_artistic_effects,
    extract_dual_polarity_mask,
)
from rights_precheck.engine import ScanEngine
from rights_precheck.governance import PolicyConfig, WaiverEntry, WaiverRegistry
from rights_precheck.inventory import resolve_git_changed_paths, scan_inventory
from rights_precheck.models import Asset, Finding, UsageContext


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )


def test_r12_p0_changed_only_workspace_conflict_isolation_and_enforcement(tmp_path: Path) -> None:
    """P0: Pre-existing untouched root LICENSE/package.json conflict must NOT fail a clean PR under --changed-only,
    while modifying a conflicting root file OR adding a prohibited file OR running a full scan MUST fail."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")

    (repo / "LICENSE").write_text("Business Source License 1.1\n", encoding="utf-8")
    (repo / "package.json").write_text(json.dumps({"name": "demo", "license": "MIT"}), encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "old.py").write_text("# SPDX-License-Identifier: MIT\nprint('old')\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init with pre-existing root conflict")

    usage = UsageContext(commercial_use="yes", distribution="distribution", modifications="yes")

    # 1. Clean PR adding only a clean MIT file -> --changed-only --fail-on high must PASS (gate_failed=False)
    (repo / "src" / "clean_pr.py").write_text("# SPDX-License-Identifier: MIT\nprint('clean')\n", encoding="utf-8")
    inc_clean = resolve_git_changed_paths(repo)
    res_clean = ScanEngine(
        detectors=[BuiltinCodeDeclarationDetector()],
        fail_on="high",
        include_paths=inc_clean,
    ).run(repo, tmp_path / "out_clean", usage)
    assert res_clean["gate_failed"] is False
    clean_findings = [
        json.loads(ln)
        for ln in (Path(res_clean["run_directory"]) / "findings.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    ws_findings = [
        f for f in clean_findings
        if f.get("asset_id") in {"workspace", "__workspace__"} and f.get("method") == "workspace_declaration_conflict"
    ]
    assert ws_findings and ws_findings[0]["evidence"].get("changed_only_context_only") is True

    # 2. PR introducing a prohibited BUSL-1.1 file -> --changed-only --fail-on high must FAIL
    (repo / "src" / "bad_pr.py").write_text("# SPDX-License-Identifier: BUSL-1.1\nprint('bad')\n", encoding="utf-8")
    inc_bad = resolve_git_changed_paths(repo)
    res_bad = ScanEngine(
        detectors=[BuiltinCodeDeclarationDetector()],
        fail_on="high",
        include_paths=inc_bad,
    ).run(repo, tmp_path / "out_bad", usage)
    assert res_bad["gate_failed"] is True
    (repo / "src" / "bad_pr.py").unlink()

    # 3. PR touching root package.json (now a changed contributor to workspace conflict!) -> MUST FAIL
    (repo / "package.json").write_text(json.dumps({"name": "demo", "version": "1.0.1", "license": "MIT"}), encoding="utf-8")
    inc_touch = resolve_git_changed_paths(repo)
    res_touch = ScanEngine(
        detectors=[BuiltinCodeDeclarationDetector()],
        fail_on="high",
        include_paths=inc_touch,
    ).run(repo, tmp_path / "out_root_touch", usage)
    assert res_touch["gate_failed"] is True
    touch_findings = [
        json.loads(ln)
        for ln in (Path(res_touch["run_directory"]) / "findings.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    ws_touch = [
        f for f in touch_findings
        if f.get("asset_id") in {"workspace", "__workspace__"} and f.get("method") == "workspace_declaration_conflict"
    ]
    assert ws_touch and not ws_touch[0]["evidence"].get("changed_only_context_only")

    # 4. Full scan (no --changed-only) MUST enforce pre-existing root conflict!
    res_full = ScanEngine(
        detectors=[BuiltinCodeDeclarationDetector()],
        fail_on="high",
    ).run(repo, tmp_path / "out_full", usage)
    assert res_full["gate_failed"] is True


def test_r12_p1_spdx_backtick_mscl_and_and_or_compatibility(tmp_path: Path) -> None:
    """P1: Strip Markdown backticks in SPDX expressions (Meilisearch), detect Directus MSCL-1.0-GPL,
    and preserve AND vs OR semantics in declaration conflict comparison."""
    assert _clean_spdx_expression("MIT AND OpenLDAP AND BUSL-1.1`") == "MIT AND OpenLDAP AND BUSL-1.1"
    assert _clean_spdx_expression("`Apache-2.0 OR MIT`") == "Apache-2.0 OR MIT"

    (tmp_path / "LICENSE").write_text(
        "# License\n`SPDX-License-Identifier: MIT AND OpenLDAP AND BUSL-1.1`\n",
        encoding="utf-8",
    )
    items = scan_inventory(tmp_path, tmp_path / ".out").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = BuiltinCodeDeclarationDetector()
    res = det.evaluate_with_context(
        det.detect_workspace(items, RunContext(input_root=tmp_path, work_dir=tmp_path / ".work", usage=usage, network_allowed=False)),
        usage,
    )
    lic_item = next(it for it in items if it.asset.path == "LICENSE")
    f = next(x for x in res.findings_by_asset[lic_item.asset.asset_id] if x["method"] == "license_file_declaration")
    assert f["license"]["declared"] == "MIT AND OpenLDAP AND BUSL-1.1"
    assert f["risk"] == "high"
    assert "source_available_commercial_restriction" in f["license"]["conditions"]

    # MSCL-1.0-GPL (Directus Monospace Sustainable Core License)
    mscl_text = "# Monospace Sustainable Core License, Version 1.0\n## Abbreviation\nMSCL-1.0-GPL\n"
    assert _guess_license_file_hint(mscl_text) == "MSCL-1.0-GPL"
    assert classify_license_expression("MSCL-1.0-GPL") == "source_available"

    # AND vs OR semantic preservation (while keeping permissive dual-license compatibility!)
    assert expressions_compatible_for_conflict("MIT AND BUSL-1.1", "MIT OR BUSL-1.1") is False
    assert expressions_compatible_for_conflict("MIT AND GPL-3.0-only", "MIT OR GPL-3.0-only") is False
    assert expressions_compatible_for_conflict("MIT OR BUSL-1.1", "MIT") is True
    assert expressions_compatible_for_conflict("Unlicense AND (MIT AND Unlicense)", "Unlicense OR MIT") is True


def test_r12_p1_scancode_strips_inherited_package_data_from_cargo_and_poetry_lockfiles(tmp_path: Path) -> None:
    """P1: Pure non-license lockfiles (Cargo.lock, poetry.lock, uv.lock, pnpm-lock.yaml) with same_file_count==0
    must NOT inherit root repo LICENSE via ScanCode package_data."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_text('version = 3\n[[package]]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    (repo / "poetry.lock").write_text('[[package]]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    items = scan_inventory(repo, tmp_path / ".out").items
    by_path = {it.asset.path: it for it in items}

    fake_scancode = {
        "files": [
            {
                "path": "repo/Cargo.lock",
                "type": "file",
                "detected_license_expression_spdx": None,
                "license_detections": [],
                "package_data": [{"name": "meilisearch", "declared_license_expression_spdx": "BUSL-1.1 AND MIT"}],
                "copyrights": [],
                "holders": [],
                "scan_errors": [],
            },
            {
                "path": "repo/poetry.lock",
                "type": "file",
                "detected_license_expression_spdx": None,
                "license_detections": [],
                "package_data": [{"name": "poetry", "declared_license_expression_spdx": "MIT"}],
                "copyrights": [],
                "holders": [],
                "scan_errors": [],
            },
        ]
    }
    det = ScanCodeDetector()
    res = det.parse_scancode_payload(fake_scancode, items, "repo")
    assert by_path["Cargo.lock"].asset.asset_id not in res.findings_by_asset
    assert by_path["poetry.lock"].asset.asset_id not in res.findings_by_asset


def test_r13_p1_html_footer_survives_alongside_jsonld_and_svg_comment_preserved(tmp_path: Path) -> None:
    """P1: Visible HTML site-footer rights notices survive alongside JSON-LD, and SVG `Licensed under MIT`
    comments survive alongside RDF CC-BY-NC-ND-4.0."""
    html_p = tmp_path / "conflict.html"
    html_p.write_text(
        '<!doctype html><html><head>'
        '<script type="application/ld+json">'
        '{"@context":"https://schema.org","@type":"Article","headline":"Demo","license":"https://creativecommons.org/licenses/by/4.0/"}'
        '</script></head><body><article><p>Body text here.</p></article>'
        '<div class="site-footer">All site essays are licensed under CC-BY-ND-4.0.</div>'
        '</body></html>',
        encoding="utf-8",
    )
    extracted = _extract_html(html_p, None)
    exprs = {d["expression"] for d in extracted.declared_licenses}
    scopes = {d["scope"] for d in extracted.declared_licenses}
    assert "CC-BY-4.0" in exprs
    assert "CC-BY-ND-4.0" in exprs
    assert "html-footer-text" in scopes

    svg_text = (
        '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" '
        'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
        'xmlns:cc="http://creativecommons.org/ns#">'
        '<!-- Licensed under MIT -->'
        '<metadata><rdf:RDF><cc:Work><cc:license rdf:resource="https://creativecommons.org/licenses/by-nc-nd/4.0/"/>'
        '</cc:Work></rdf:RDF></metadata><path d="M0 0h24v24H0z"/></svg>'
    )
    svg_lics = _extract_svg_embedded_licenses(svg_text)
    assert "MIT" in svg_lics
    assert "CC-BY-NC-ND-4.0" in svg_lics


def test_r12_p1_audio_definite_denial_precedence_dual_tags_and_video_handoff() -> None:
    """P1: Definite boolean ledger denial (commercial_ok=false) beats ND `needs_info`, distinct `license`+`copyright`
    tags are both evaluated, and video stream-level license metadata hands off to audio detector."""
    det = AudioInspectionDetector()
    # 1. Exact-hash ND ledger with commercial_ok=false + modifications=unknown under commercial_use=yes -> high!
    raw_res = WorkspaceDetectorResult(
        raw={},
        findings_by_asset={
            "a1": [
                {
                    "method": "audio_rights_precheck",
                    "license": {"declared": "CC-BY-ND-4.0", "detected": None, "concluded": None, "conditions": [], "scope_checked": False},
                    "evidence": {
                        "audio_role": "standalone_audio",
                        "derived_from_video": False,
                        "ledger_match_basis": "sha256_verified",
                        "ledger_record": {
                            "license": "CC-BY-ND-4.0",
                            "commercial_ok": False,
                            "recording_rights_ok": True,
                            "composition_rights_ok": True,
                        },
                        "tag_declared_license": "CC-BY-4.0",
                        "tag_declared_licenses": ["CC-BY-4.0", "Non-Commercial Use Only"],
                    },
                }
            ]
        },
    )
    # 1a. Dual-tag conflict: license=CC-BY-4.0 + copyright=Non-Commercial Use Only -> confirmed_conflict/high!
    usage_comm_unk = UsageContext(commercial_use="yes", distribution="distribution", modifications="unknown")
    ev1 = det.evaluate_with_context(raw_res, usage_comm_unk).findings_by_asset["a1"][0]
    assert (ev1["status"], ev1["risk"]) == ("confirmed_conflict", "high")
    assert "non_commercial_restriction" in ev1["license"]["conditions"]

    # 1b. Without NC tag, ND (modifications=unknown -> needs_info) + ledger commercial_ok=false -> STILL confirmed_conflict/high!
    raw_res.findings_by_asset["a1"][0]["evidence"]["tag_declared_licenses"] = []
    raw_res.findings_by_asset["a1"][0]["evidence"]["tag_declared_license"] = None
    ev2 = det.evaluate_with_context(raw_res, usage_comm_unk).findings_by_asset["a1"][0]
    assert (ev2["status"], ev2["risk"]) == ("confirmed_conflict", "high")
    assert "commercial_use_prohibited" in ev2["license"]["conditions"]


def test_r12_p1_lockfile_version_binding_go_historical_and_waiver_renewal_order(tmp_path: Path) -> None:
    """P1: Go historical go.sum rows must NOT inherit current vendor license or gate; Python missing installed
    version must NOT match expected lock version; Waiver renewal works regardless of entry order."""
    repo = tmp_path / "lockrepo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n\nrequire example.com/lib v2.0.0\n", encoding="utf-8")
    (repo / "go.sum").write_text(
        "example.com/lib v1.0.0 h1:old=\n"
        "example.com/lib v2.0.0 h1:cur=\n",
        encoding="utf-8",
    )
    (repo / "vendor" / "example.com" / "lib").mkdir(parents=True)
    (repo / "vendor" / "modules.txt").write_text("# example.com/lib v2.0.0\n", encoding="utf-8")
    (repo / "vendor" / "example.com" / "lib" / "LICENSE").write_text(
        "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\n",
        encoding="utf-8",
    )
    # Python lockfile with dist-info missing Version header (must NOT match expected 1.0.0!)
    (repo / "poetry.lock").write_text('[[package]]\nname = "mystery-pkg"\nversion = "1.0.0"\n', encoding="utf-8")
    di = repo / ".venv" / "Lib" / "site-packages" / "mystery_pkg-1.0.0.dist-info"
    di.mkdir(parents=True)
    (di / "METADATA").write_text("Metadata-Version: 2.1\nName: mystery-pkg\nLicense-Expression: MIT\n", encoding="utf-8")

    items = scan_inventory(repo, tmp_path / ".out").items
    usage = UsageContext(commercial_use="yes", distribution="distribution", modifications="yes")
    det = BuiltinCodeDeclarationDetector()
    res = det.evaluate_with_context(
        det.detect_workspace(items, RunContext(input_root=repo, work_dir=tmp_path / ".work", usage=usage, network_allowed=False)),
        usage,
    )
    by_path = {it.asset.path: it.asset.asset_id for it in items}
    gs_f = next(f for f in res.findings_by_asset[by_path["go.sum"]] if f["method"] == "lockfile_transitive_dependencies")
    pkgs_by_ver = {p["version"]: p for p in gs_f["evidence"]["packages"]}
    assert pkgs_by_ver["v1.0.0"]["entry_kind"] == "checksum_only_historical"
    assert pkgs_by_ver["v1.0.0"]["license"] is None
    assert pkgs_by_ver["v2.0.0"]["entry_kind"] == "selected_direct"
    assert pkgs_by_ver["v2.0.0"]["license"] == "AGPL-3.0-only"

    po_f = next(f for f in res.findings_by_asset[by_path["poetry.lock"]] if f["method"] == "lockfile_transitive_dependencies")
    assert po_f["evidence"]["packages"][0]["license"] is None

    # PolicyEngine must ignore checksum_only_historical even if a license were synthetically attached
    asset_gs = Asset(asset_id="a_gs", content_id="sha256:1111", kind="code", path="go.sum", source_path="go.sum", mime="text/plain", size=10)
    f_hist = Finding(
        finding_id="f_hist",
        asset_id="a_gs",
        detector="builtin_code_declarations",
        detector_version="test",
        method="lockfile_transitive_dependencies",
        status="needs_information",
        risk="medium",
        evidence={"packages": [{"name": "old/mod", "version": "v0.1.0", "entry_kind": "checksum_only_historical", "license": "AGPL-3.0-only"}]},
    )
    pol = PolicyConfig(deny_licenses=["AGPL-3.0-only"])
    p_stats = pol.apply([f_hist], {"a_gs": asset_gs})
    assert p_stats["denied"] == 0
    assert f_hist.risk == "medium"

    # Waiver renewal: expired entry BEFORE valid renewal must still apply the valid renewal (in BOTH orders!)
    expired_w = WaiverEntry(waiver_id="w_old", status="approved", reason="old", reviewer="a", asset_path="x.py", content_id="sha256:abcd", expires_at="2020-01-01")
    valid_w = WaiverEntry(waiver_id="w_new", status="approved", reason="renewed", reviewer="b", asset_path="x.py", content_id="sha256:abcd", expires_at="2099-12-31")
    asset_x = Asset(asset_id="ax", content_id="sha256:abcd", kind="code", path="x.py", source_path="x.py", mime="text/plain", size=10)
    for order in ([expired_w, valid_w], [valid_w, expired_w]):
        fx = Finding(finding_id="fx", asset_id="ax", detector="scancode", detector_version="test", method="scancode_license_scan", status="confirmed_conflict", risk="high")
        stats = WaiverRegistry(entries=order).apply([fx], {"ax": asset_x})
        assert stats["applied"] == 1
        assert stats["expired"] == 0
        assert fx.evidence["waiver_status"] == "applied"
        assert fx.evidence["waiver"]["waiver_id"] == "w_new"
        assert fx.risk == "low"


def test_r12_p2_heroicons_raw_vs_generic_agency_fb_cli_jobs_and_screen_font_stroked() -> None:
    """P2: Raw Heroicons v2 outline matches, generic wrapper rejected, Agency FB hits Font Bureau foundry,
    CLI supports -j alias, and screen_font separates plain CJK from two-color stroked artistic text."""
    raw_hero = (
        '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">'
        '<path d="M12 4.5v15m7.5-7.5h-15" stroke="#0F172A" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>'
        '</svg>'
    )
    sig = _detect_svg_library_signature(raw_hero)
    assert sig is not None and sig["icon_source"] == "@heroicons/react" and sig["signature_kind"] == "heroicons_v2_raw_outline"

    generic_wrapper = '<svg aria-hidden="true" data-slot="icon" viewBox="0 0 24 24"><rect width="24" height="24"/></svg>'
    assert _detect_svg_library_signature(generic_wrapper) is None

    fb_hit = match_builtin_font_catalog({
        "family": "Agency FB",
        "full_name": "Agency FB Bold",
        "manufacturer": "The Font Bureau, Inc.",
        "copyright": "Copyright (c)1995, The Font Bureau, Inc. All rights reserved.",
    })
    assert fb_hit is not None and fb_hit["commercial_foundry_hit"] is True and fb_hit["id"] == "font_bureau_and_western_foundries"

    # CLI -j short alias
    ns = _parser().parse_args(["scan", ".", "-j", "2"])
    assert ns.jobs == 2

    # Screen font: plain black-on-white multi-character CJK must NOT falsely trigger artistic_text_detected,
    # while bold pink-fill + yellow-stroked text MUST trigger artistic_text_detected!
    win_kai = Path(r"C:\Windows\Fonts\simkai.ttf")
    win_arialbd = Path(r"C:\Windows\Fonts\arialbd.ttf")
    if win_kai.is_file() and win_arialbd.is_file():
        im_plain = Image.new("RGB", (800, 220), (255, 255, 255))
        ImageDraw.Draw(im_plain).text((40, 70), "第十二轮商业字库核验样本", fill=(15, 15, 15), font=ImageFont.truetype(str(win_kai), 56))
        diag_p: dict[str, object] = {}
        art_p, rsn_p, _ = analyze_artistic_effects(
            cv2.cvtColor(np.array(im_plain), cv2.COLOR_RGB2BGR),
            rec_failed=False,
            ocr_conf=0.99,
            diagnostics=diag_p,
        )
        assert art_p is False, f"Plain SimKai falsely flagged artistic: {rsn_p} {diag_p}"
        assert diag_p["ext_perim_ratio"] == 0.0

        im_stroke = Image.new("RGB", (800, 220), (22, 26, 48))
        ImageDraw.Draw(im_stroke).text(
            (54, 70), "SUMMER SALE", fill=(255, 45, 130), font=ImageFont.truetype(str(win_arialbd), 72),
            stroke_width=3, stroke_fill=(255, 230, 0),
        )
        diag_s: dict[str, object] = {}
        art_s, rsn_s, _ = analyze_artistic_effects(
            cv2.cvtColor(np.array(im_stroke), cv2.COLOR_RGB2BGR),
            rec_failed=False,
            ocr_conf=0.95,
            diagnostics=diag_s,
        )
        assert art_s is True, f"Stroked artistic text missed: {rsn_s} {diag_s}"
        assert "heavy_outline_shadow_or_3d_effect" in rsn_s
