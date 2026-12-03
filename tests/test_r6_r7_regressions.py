from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import wave

import pytest

from rights_precheck.detectors.article_extract import ArticleInspectionDetector
from rights_precheck.detectors.article_similarity import _normalize_url_for_citation
from rights_precheck.detectors.audio_inspect import (
    AudioInspectionDetector,
    _is_whisper_hallucination,
)
from rights_precheck.detectors.base import RunContext
from rights_precheck.detectors.cli_tool import CommandResult
from rights_precheck.detectors.code_declarations import BuiltinCodeDeclarationDetector
from rights_precheck.detectors.font_inspect import FontInspectionDetector
from rights_precheck.detectors.icon_inspect import IconInspectionDetector
from rights_precheck.detectors.image_inspect import (
    ImageInspectionDetector,
    _check_c2pa,
    _compute_perceptual_hashes,
)
from rights_precheck.detectors.policy import (
    classify_license_expression,
    evaluate_license_finding,
)
from rights_precheck.detectors.reuse import ReuseDetector
from rights_precheck.detectors.scancode import ScanCodeDetector
from rights_precheck.detectors.screen_font_inspect import evaluate_screen_font_cluster
from rights_precheck.detectors.video_pipeline import (
    VideoPipelineDetector,
    _merge_sample_timestamps,
    parse_subtitle_file,
)
from rights_precheck.inventory import InventoryItem, is_license_artifact, scan_inventory, sha256_file
from rights_precheck.ledger import FontWhitelist, RightsLedger
from rights_precheck.models import Asset, Finding, UsageContext, make_asset_id
from rights_precheck.search_providers import build_web_search_queries


def _write_wav(path: Path, *, duration_s: float = 0.5) -> None:
    rate = 8000
    frames = b"\x00\x00" * int(rate * duration_s)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        wf.writeframes(frames)


def test_code_inventory_policy_utf16_manifests_reuse_and_scancode_legacy(tmp_path: Path) -> None:
    # 1. LICENSE.LGPL2.1 classified as license artifact while binary LICENSE.png is excluded
    assert is_license_artifact(Path("LICENSE.LGPL2.1")) is True
    assert is_license_artifact(Path("LICENSE.png")) is False

    # 2. Policy: CC-BY-ND-4.0, TSL, CockroachDB, LicenseRef-scancode-public-domain
    assert classify_license_expression("CC-BY-ND-4.0") == "no_derivatives"
    assert classify_license_expression("LicenseRef-scancode-tsl-2020") == "source_available"
    assert classify_license_expression("LicenseRef-scancode-cockroachdb-2024-10-01") == "source_available"
    assert classify_license_expression("LicenseRef-scancode-public-domain") == "permissive"

    u_mod = UsageContext(commercial_use="yes", distribution="public", modifications="yes")
    u_verb = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    st_mod, rk_mod, cond_mod, _, _ = evaluate_license_finding(
        expression="CC-BY-ND-4.0", usage=u_mod, source_kind="declaration_only"
    )
    assert (st_mod, rk_mod) == ("confirmed_conflict", "high")
    assert "no_derivatives_restriction" in cond_mod

    st_v, rk_v, cond_v, _, _ = evaluate_license_finding(
        expression="CC-BY-ND-4.0", usage=u_verb, source_kind="declaration_only"
    )
    assert (st_v, rk_v) == ("candidate_match", "low")
    assert "no_derivatives_restriction" in cond_v

    st_pd, rk_pd, cond_pd, _, _ = evaluate_license_finding(
        expression="LicenseRef-scancode-public-domain", usage=u_verb, source_kind="scancode"
    )
    assert (st_pd, rk_pd) == ("candidate_match", "low")
    assert cond_pd == []

    # 3. Code declarations: UTF-16 BOM LICENSE, PSF-2.0, BSL-1.0, comma MPL-2.0, GPL-2.0-or-later,
    #    composer.json, Cargo workspace license inheritance, go.mod direct vs // indirect
    repo = tmp_path / "code_repo"
    (repo / "crates" / "sub").mkdir(parents=True)
    (repo / "LICENSE.LGPL2.1").write_text("GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999\n", encoding="utf-8")
    (repo / "LICENSE.utf16").write_bytes("Creative Commons Attribution-NonCommercial 4.0\n".encode("utf-16"))
    (repo / "LICENSE-PSF").write_text(
        "PSF LICENSE AGREEMENT FOR PYTHON 3.13\nPermission to use, copy, modify, and/or distribute this software for any purpose.\n",
        encoding="utf-8",
    )
    (repo / "LICENSE-BOOST").write_text("Boost Software License - Version 1.0 - August 17th, 2003\n", encoding="utf-8")
    (repo / "LICENSE-HCL").write_text("Mozilla Public License, version 2.0\n", encoding="utf-8")
    (repo / "LICENSE-WP").write_text(
        "GNU General Public License\nVersion 2, June 1991\n"
        "either version 2 of the License, or (at your option) any later version.\n",
        encoding="utf-8",
    )
    (repo / "Cargo.toml").write_text('[workspace.package]\nlicense = "MIT OR Apache-2.0"\nversion = "1.2.3"\n', encoding="utf-8")
    (repo / "crates" / "sub" / "Cargo.toml").write_text(
        '[package]\nname = "subcrate"\nversion.workspace = true\nlicense.workspace = true\n',
        encoding="utf-8",
    )
    (repo / "composer.json").write_text(
        json.dumps({"name": "acme/web", "license": "MIT", "require": {"php": "^8.2", "laravel/framework": "^11.0"}}),
        encoding="utf-8",
    )
    (repo / "go.mod").write_text(
        "module example.com/app\n\nrequire (\n\tgithub.com/pkg/a v1.0.0\n\tgithub.com/pkg/b v1.2.0 // indirect\n)\n",
        encoding="utf-8",
    )

    items = scan_inventory(repo, tmp_path / "out_code").items
    ctx = RunContext(usage=u_verb, input_root=repo, work_dir=tmp_path / "w_code", network_allowed=False)
    det = BuiltinCodeDeclarationDetector()
    res = det.evaluate_with_context(det.detect_workspace(items, ctx), u_verb)
    by_path = {it.asset.path: res.findings_by_asset.get(it.asset.asset_id, []) for it in items}

    assert by_path["LICENSE.LGPL2.1"][0]["license"]["declared"] == "LGPL-2.1-only"
    assert by_path["LICENSE.utf16"][0]["status"] == "confirmed_conflict"
    assert by_path["LICENSE.utf16"][0]["license"]["declared"] == "CC-BY-NC-4.0"
    assert by_path["LICENSE-PSF"][0]["license"]["declared"] == "PSF-2.0"
    assert by_path["LICENSE-BOOST"][0]["license"]["declared"] == "BSL-1.0"
    assert by_path["LICENSE-HCL"][0]["license"]["declared"] == "MPL-2.0"
    assert by_path["LICENSE-WP"][0]["license"]["declared"] == "GPL-2.0-or-later"
    assert by_path["crates/sub/Cargo.toml"][0]["license"]["declared"] == "MIT OR Apache-2.0"
    assert by_path["composer.json"][0]["license"]["declared"] == "MIT"
    assert by_path["composer.json"][0]["evidence"]["dependency_count"] == 1
    assert by_path["go.mod"][0]["evidence"]["dependency_count"] == 1
    assert by_path["go.mod"][0]["evidence"]["indirect_dependency_count"] == 1

    # 4. REUSE SPDX AND/OR precedence parenthesization
    reuse_dir = tmp_path / "reuse_repo"
    reuse_dir.mkdir()
    (reuse_dir / "app.py").write_text("print('hi')\n", encoding="utf-8")
    r_items = scan_inventory(reuse_dir, tmp_path / "out_r").items
    r_det = ReuseDetector()
    r_parsed = r_det.parse_reuse_payload(
        {
            "files": [
                {
                    "path": "app.py",
                    "spdx_expressions": [
                        {"value": "CC-BY-NC-4.0", "source": "header"},
                        {"value": "MIT OR Apache-2.0", "source": "REUSE.toml"},
                    ],
                    "copyrights": [],
                }
            ],
            "non_compliant": {},
        },
        r_items,
        input_root=reuse_dir,
    )
    r_eval = r_det.evaluate_with_context(r_parsed, u_verb)
    rf = r_eval.findings_by_asset[r_items[0].asset.asset_id][0]
    assert rf["license"]["declared"] == "CC-BY-NC-4.0 AND (MIT OR Apache-2.0)"
    assert rf["status"] == "confirmed_conflict"
    assert rf["risk"] == "high"

    # 5. ScanCode legacy `licenses` payload without modern `detected_license_expression_spdx`
    sc_det = ScanCodeDetector()
    sc_parsed = sc_det.parse_scancode_payload(
        {
            "files": [
                {
                    "path": "app.py",
                    "type": "file",
                    "licenses": [
                        {"spdx_license_key": "CC-BY-NC-4.0", "score": 100.0, "start_line": 1, "end_line": 2}
                    ],
                }
            ]
        },
        r_items,
        reuse_dir.name,
    )
    sc_eval = sc_det.evaluate_with_context(sc_parsed, u_verb)
    sf = sc_eval.findings_by_asset[r_items[0].asset.asset_id][0]
    assert sf["license"]["detected"] == "CC-BY-NC-4.0"
    assert sf["status"] == "confirmed_conflict"


def test_icon_npm_alias_css_boundary_gradle_aar_and_svg_embedded_nc_png(tmp_path: Path) -> None:
    PIL_Image = pytest.importorskip("PIL.Image")
    from PIL import PngImagePlugin

    proj = tmp_path / "icon_proj"
    proj.mkdir()
    (proj / "package.json").write_text(
        json.dumps({
            "name": "alias-test",
            "dependencies": {
                "brand-pack": "npm:@fortawesome/pro-solid-svg-icons@6.7.2",
            },
        }),
        encoding="utf-8",
    )
    (proj / "App.tsx").write_text('import { faCrown } from "brand-pack";\nexport const X = () => <div className="fa-light-background" />;\n', encoding="utf-8")
    (proj / "build.gradle").write_text(
        'dependencies {\n'
        '    implementation "com.mikepenz:fontawesome-typeface:5.9.0.0-kotlin@aar"\n'
        '    implementation "androidx.compose.material:material-icons-extended:1.7.0"\n'
        '}\n',
        encoding="utf-8",
    )
    (proj / "oh-package.json5").write_text('{"dependencies": {"@ohos/icons": "^1.0.0"}}\n', encoding="utf-8")

    # Build a PNG carrying License=CC-BY-NC-4.0 and embed it inside an MIT-header SVG
    buf = io.BytesIO()
    img = PIL_Image.new("RGB", (16, 16), (120, 40, 200))
    meta = PngImagePlugin.PngInfo()
    meta.add_text("License", "CC-BY-NC-4.0")
    img.save(buf, format="PNG", pnginfo=meta)
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    svg_path = proj / "mit_with_nc_png.svg"
    svg_path.write_text(
        f'<!-- SPDX-License-Identifier: MIT -->\n'
        f'<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16">'
        f'<image href="data:image/png;base64,{b64}" width="16" height="16"/></svg>\n',
        encoding="utf-8",
    )

    items = scan_inventory(proj, tmp_path / "out_ico").items
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    ctx = RunContext(usage=usage, input_root=proj, work_dir=tmp_path / "w_ico", network_allowed=False)

    # Even with an exact-SHA256 MIT ledger, embedded NC PNG MUST trigger confirmed_conflict!
    svg_item = next(it for it in items if it.asset.path == "mit_with_nc_png.svg")
    ledger = RightsLedger([{
        "sha256": svg_item.asset.content_id,
        "license": "MIT",
        "cleared": True,
        "commercial_ok": True,
        "regions": ["global"],
        "platforms": ["all"],
    }])
    det = IconInspectionDetector(rights_ledger=ledger)
    ev = det.evaluate_with_context(det.detect_workspace(items, ctx), usage)
    by_path = {it.asset.path: ev.findings_by_asset.get(it.asset.asset_id, []) for it in items}

    pkg_hits = [f for f in by_path["package.json"] if f["evidence"]["icon_tier"] == "commercial_paid"]
    assert pkg_hits and pkg_hits[0]["risk"] == "high"
    assert pkg_hits[0]["evidence"]["package"] == "@fortawesome/pro-solid-svg-icons"

    app_hits = by_path["App.tsx"]
    assert any(f["method"] == "icon_code_import" and f["evidence"]["icon_tier"] == "commercial_paid" for f in app_hits)
    assert not any(f["method"] == "icon_css_class_reference" for f in app_hits)  # .fa-light-background NOT Pro!

    gradle_sources = {f["evidence"]["icon_source"] for f in by_path["build.gradle"]}
    assert "com.mikepenz:fontawesome-typeface" in gradle_sources
    assert "androidx.compose.material:material-icons-extended" in gradle_sources
    assert any(f["evidence"]["icon_source"] == "@ohos/icons" for f in by_path["oh-package.json5"])

    svg_f = by_path["mit_with_nc_png.svg"][0]
    assert svg_f["status"] == "confirmed_conflict"
    assert svg_f["risk"] == "high"
    assert "non_commercial_restriction" in svg_f["license"]["conditions"]


def test_article_footer_fallback_jsonld_media_scoping_mdn_and_url_norm(tmp_path: Path) -> None:
    d = tmp_path / "art"
    d.mkdir()
    (d / "footer_nd.html").write_text(
        "<html><head><title>Footer Test</title></head><body>"
        "<main><p>" + ("Substantive technical prose explaining system architecture cleanly. " * 4) + "</p></main>"
        "<footer>Licensed under CC-BY-NC-ND-4.0.</footer></body></html>",
        encoding="utf-8",
    )
    (d / "jsonld_img_nc.html").write_text(
        '<html><head><title>JSON-LD Test</title>'
        '<script type="application/ld+json">'
        '{"@context":"https://schema.org","@graph":['
        '{"@type":"Article","headline":"Open Guide","license":"https://creativecommons.org/licenses/by/4.0/"},'
        '{"@type":"ImageObject","contentUrl":"https://example.org/hero.jpg","license":"https://creativecommons.org/licenses/by-nc/4.0/"}'
        ']}</script></head><body><main><p>' + ("Open guide body content for verification. " * 4) + '</p></main></body></html>',
        encoding="utf-8",
    )
    (d / "mdn_page.html").write_text(
        '<html><head><title>MDN Fetch</title></head><body><main><p>' + ("Fetch API documentation text. " * 5) + '</p></main>'
        '<footer><a href="https://developer.mozilla.org/en-US/docs/MDN/Writing_guidelines/Attrib_copyright_license">Creative Commons license</a></footer>'
        '</body></html>',
        encoding="utf-8",
    )

    items = scan_inventory(d, tmp_path / "out_art").items
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    ctx = RunContext(usage=usage, input_root=d, work_dir=tmp_path / "w_art", network_allowed=False)
    det = ArticleInspectionDetector()
    ev = det.evaluate_with_context(det.detect_workspace(items, ctx), usage)
    by_path = {it.asset.path: ev.findings_by_asset.get(it.asset.asset_id, []) for it in items}

    # Visible footer license caught
    f_nd = next(f for f in by_path["footer_nd.html"] if f["method"] == "article_license_declaration")
    assert f_nd["license"]["declared"] == "CC-BY-NC-ND-4.0"
    assert f_nd["status"] == "confirmed_conflict"

    # JSON-LD ImageObject NC does NOT taint Article CC-BY-4.0, but IS flagged on embedded media inventory
    art_lic = next(f for f in by_path["jsonld_img_nc.html"] if f["method"] == "article_license_declaration")
    assert art_lic["license"]["declared"] == "CC-BY-4.0"
    assert art_lic["status"] == "candidate_match"
    media_inv = next(f for f in by_path["jsonld_img_nc.html"] if f["method"] == "article_embedded_media_inventory")
    assert media_inv["risk"] == "high"
    assert "embedded_media_license_conflict" in media_inv["license"]["conditions"]

    # MDN license URL normalized to CC-BY-SA-2.5
    mdn_lic = next(f for f in by_path["mdn_page.html"] if f["method"] == "article_license_declaration")
    assert mdn_lic["license"]["declared"] == "CC-BY-SA-2.5"
    assert mdn_lic["status"] == "candidate_match"
    assert mdn_lic["risk"] == "low"

    # Query-addressed URLs do NOT collide while tracking params ARE stripped
    assert _normalize_url_for_citation("https://example.org/w/index.php?title=Work_A&utm_source=x") != _normalize_url_for_citation(
        "https://example.org/w/index.php?title=Work_B"
    )
    assert _normalize_url_for_citation("https://example.org/w/index.php?title=Work_A&utm_source=x&fbclid=123") == _normalize_url_for_citation(
        "https://example.org/w/index.php?title=Work_A"
    )


def test_font_embedding_unknown_ctx_and_screen_font_coverage_gate(tmp_path: Path) -> None:
    import sys
    sys.path.insert(0, str(Path(__file__).parent))
    from test_font_inspect import _build_minimal_sfnt_ttf, _write_font_item

    font_bytes = _build_minimal_sfnt_ttf(
        family="Space Grotesk",
        subfamily="Regular",
        full_name="Space Grotesk Regular",
        postscript_name="SpaceGrotesk-Regular",
        version="Version 2.000",
    )
    item = _write_font_item(tmp_path / "proj", "SpaceGrotesk.woff2", font_bytes)
    wl = FontWhitelist([{
        "sha256": item.asset.content_id,
        "license": "Commercial-NoEmbed",
        "source_url": "https://example.org/font",
        "version": "2.000",
        "checked_at": "2026-12-03",
        "commercial_use": True,
        "redistribution_allowed": False,
        "embedding_allowed": False,
        "modification_allowed": False,
        "regions": ["global"],
        "platforms": ["web"],
    }])
    det = FontInspectionDetector(font_whitelist=wl, font_db_dir=tmp_path / "empty_db")

    # 1. Public webfont with embedding_allowed=False -> confirmed_conflict / high
    u_web = UsageContext(commercial_use="yes", distribution="public", modifications="no", platforms=("web",), regions=("global",))
    res_web = det.evaluate_with_context(det.detect_workspace([item], RunContext(usage=u_web, input_root=tmp_path, work_dir=tmp_path / "w1", network_allowed=False)), u_web)
    f_web = res_web.findings_by_asset[item.asset.asset_id][0]
    assert (f_web["status"], f_web["risk"]) == ("confirmed_conflict", "high")

    # 2. distribution=unknown on restricted font -> needs_information (never verified_license)
    u_unk = UsageContext(commercial_use="yes", distribution="unknown", modifications="unknown", platforms=("web",), regions=("global",))
    res_unk = det.evaluate_with_context(det.detect_workspace([item], RunContext(usage=u_unk, input_root=tmp_path, work_dir=tmp_path / "w2", network_allowed=False)), u_unk)
    f_unk = res_unk.findings_by_asset[item.asset.asset_id][0]
    assert f_unk["status"] == "needs_information"

    # 3. Screen-font coverage_ratio < 0.70 cannot receive candidate_match / low
    st, rk, _, missing, _ = evaluate_screen_font_cluster(
        {
            "matched_chars": 4,
            "total_chars_attempted": 8,
            "coverage_ratio": 0.50,
            "cjk_total": 8,
            "latin_total": 0,
            "same_script_fonts_compared": 5,
            "top1_score": 0.95,
            "margin": 0.12,
            "consensus_ratio": 0.95,
            "top_candidates": [{
                "font_id": "noto-sans-sc",
                "display_name": "Noto Sans SC",
                "license_category": "open_source",
                "license_spdx": "OFL-1.1",
                "cjk_matched": 4,
                "latin_matched": 0,
            }],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=u_web,
    )
    assert (st, rk) == ("candidate_match", "medium")
    assert any("覆盖率" in m for m in missing)


def test_image_multi_tag_conflict_c2pa_remote_fallback_and_alpha_phash(tmp_path: Path) -> None:
    PIL_Image = pytest.importorskip("PIL.Image")
    from PIL import PngImagePlugin

    d = tmp_path / "imgs"
    d.mkdir()
    # 1. Conflicting PNG license (CC-BY-4.0) + XMP UsageTerms/license (CC-BY-NC-4.0)
    conflict_png = d / "png_mit_xmp_nc.png"
    meta = PngImagePlugin.PngInfo()
    meta.add_text("License", "CC-BY-4.0")
    meta.add_text(
        "XML:com.adobe.xmp",
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description xmlns:xmpRights="http://ns.adobe.com/xap/1.0/rights/" xmlns:cc="http://creativecommons.org/ns#">'
        '<xmpRights:UsageTerms>Non-Commercial Use Only</xmpRights:UsageTerms>'
        '<cc:license>https://creativecommons.org/licenses/by-nc/4.0/</cc:license>'
        '</rdf:Description></rdf:RDF></x:xmpmeta>',
    )
    PIL_Image.new("RGB", (64, 64), (30, 120, 210)).save(conflict_png, format="PNG", pnginfo=meta)

    items = scan_inventory(d, tmp_path / "out_i").items
    c_item = items[0]
    ledger = RightsLedger([{
        "sha256": c_item.asset.content_id,
        "license": "CC-BY-4.0",
        "cleared": True,
        "commercial_ok": True,
        "regions": ["global"],
        "platforms": ["all"],
    }])
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    det = ImageInspectionDetector(rights_ledger=ledger)
    ev = det.evaluate_with_context(det.detect_workspace(items, RunContext(usage=usage, input_root=d, work_dir=tmp_path / "w_i", network_allowed=False)), usage)
    f = ev.findings_by_asset[c_item.asset.asset_id][0]
    assert (f["status"], f["risk"]) == ("confirmed_conflict", "high")

    # 2. Alpha channel compositing separates visible vs alpha=0 transparent PNG
    vis = d / "alpha_vis.png"
    inv = d / "alpha_inv.png"
    rgba_vis = PIL_Image.new("RGBA", (64, 64), (0, 0, 0, 255))
    rgba_inv = PIL_Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    for x in range(32):
        for y in range(64):
            rgba_vis.putpixel((x, y), (240, 20, 20, 255))
            rgba_inv.putpixel((x, y), (240, 20, 20, 0))
    rgba_vis.save(vis)
    rgba_inv.save(inv)
    h_vis = _compute_perceptual_hashes(vis)
    h_inv = _compute_perceptual_hashes(inv)
    assert h_vis is not None and h_inv is not None
    assert h_inv["is_uniform"] is True
    assert h_vis["is_uniform"] is False
    assert int(h_vis["_dhash_obj"] - h_inv["_dhash_obj"]) > 10

    # 3. c2patool generic "not found" preserves built-in remote provenance
    fake_jpg = d / "remote_c2pa.jpg"
    fake_jpg.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 32 + b"c2pa" + b"\x00" * 16 + b"\xff\xd9")
    with patch(
        "rights_precheck.detectors.image_inspect.run_cli",
        return_value=CommandResult(
            command=("c2patool",),
            returncode=1,
            stdout="",
            stderr="Error: Manifest not found",
            duration_ms=5,
        ),
    ):
        c2 = _check_c2pa(
            fake_jpg,
            "c2patool",
            work_dir=tmp_path,
            network_allowed=False,
            meta_fields={"xmp:provenance": "https://example.org/manifest.c2pa"},
        )
    assert c2 is not None and c2["present"] is True


def test_audio_nd_conflict_corrupt_batch_isolation_hallucinations_and_search_dedup(tmp_path: Path) -> None:
    # 1. Russian/JA/ZH Whisper subtitle-credit hallucinations filtered
    seg = SimpleNamespace(no_speech_prob=0.1, compression_ratio=1.2, avg_logprob=-0.3)
    assert _is_whisper_hallucination("Редактор субтитров А.Синецкая Корректор А.Егорова", seg) is True
    assert _is_whisper_hallucination("ご視聴ありがとうございました", seg) is True

    # 2. CC-BY-ND-4.0 ledger under modifications="yes" -> confirmed_conflict / high (NOT verified_license)
    aud_dir = tmp_path / "aud"
    aud_dir.mkdir()
    good = aud_dir / "valid_track.wav"
    bad = aud_dir / "corrupt_track.mp3"
    _write_wav(good)
    bad.write_bytes(b"NOT_A_VALID_MP3_HEADER_GARBAGE_BYTES")

    items = scan_inventory(aud_dir, tmp_path / "out_aud").items
    good_item = next(it for it in items if it.asset.path == "valid_track.wav")
    ledger = RightsLedger([{
        "sha256": good_item.asset.content_id,
        "license": "CC-BY-ND-4.0",
        "recording_rights": {"cleared": True, "commercial_ok": True, "regions": ["global"], "platforms": ["all"]},
        "composition_rights": {"cleared": True, "commercial_ok": True, "regions": ["global"], "platforms": ["all"]},
    }])
    usage_mod = UsageContext(commercial_use="yes", distribution="public", modifications="yes", regions=("global",), platforms=("web",))
    det = AudioInspectionDetector(rights_ledger=ledger)
    with (
        patch("rights_precheck.detectors.audio_inspect.transcribe_audio_offline", return_value={"engine": "faster-whisper", "status": "ok", "segments": []}),
        patch("rights_precheck.detectors.audio_inspect._compute_chromaprint", return_value=None),
    ):
        raw_res = det.detect_workspace(items, RunContext(usage=usage_mod, input_root=aud_dir, work_dir=tmp_path / "w_aud", network_allowed=False))
        eval_res = det.evaluate_with_context(raw_res, usage_mod)

    # Corrupt sibling fails gracefully without crashing valid sibling
    bad_item = next(it for it in items if it.asset.path == "corrupt_track.mp3")
    assert bad_item.asset.asset_id in eval_res.failed_asset_ids
    good_f = eval_res.findings_by_asset[good_item.asset.asset_id][0]
    assert (good_f["status"], good_f["risk"]) == ("confirmed_conflict", "high")
    assert "no_derivatives_restriction" in good_f["license"]["conditions"]

    # 3. Matched song does NOT emit duplicate lyrics_song_lookup queries
    a = Asset(asset_id="a1", content_id="sha256:" + "a" * 64, kind="audio", path="song.mp3", mime="audio/mpeg", size=100, source_path="song.mp3")
    f_match = Finding(
        finding_id="f1",
        asset_id="a1",
        detector="audio_inspect",
        detector_version="0.1",
        method="audio_rights_precheck",
        status="candidate_match",
        risk="high",
        candidate={"title": "Matched Song", "author": "Artist"},
        evidence={
            "audio_role": "standalone_audio",
            "matched_songs": [{"title": "Matched Song", "artist": "Artist"}],
            "stage1_transcript_list": [{"start_ms": 0, "end_ms": 4000, "text": "Oh daddy boy this song already matched"}],
        },
    )
    wq = build_web_search_queries([a], [f_match])
    assert wq["queries"]["lyrics_song_lookup"] == []


def test_video_ass_parser_eof_clamp_and_corrupt_batch_isolation(tmp_path: Path) -> None:
    # 1. Built-in ASS/SSA subtitle parser (works even without pysubs2)
    ass_path = tmp_path / "sample.ass"
    ass_path.write_text(
        "[Script Info]\nTitle: Demo\n\n[Events]\n"
        "Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n"
        "Dialogue: 0,0:00:01.20,0:00:05.50,Default,,0,0,0,,{\\i1}First quoted line\\Nsecond line\n",
        encoding="utf-8",
    )
    events, parser_name, _ = parse_subtitle_file(ass_path)
    assert len(events) == 1
    assert events[0]["start_ms"] == 1200
    assert events[0]["end_ms"] == 5500
    assert events[0]["text_norm"] == "First quoted line second line"

    # Standalone ASS emits derived text asset for article_similarity
    v_items = scan_inventory(tmp_path, tmp_path / "out_v").items
    ass_item = next(it for it in v_items if it.asset.path == "sample.ass")
    v_det = VideoPipelineDetector()
    v_res = v_det.detect_workspace([ass_item], RunContext(usage=UsageContext(), input_root=tmp_path, work_dir=tmp_path / "w_v", network_allowed=False))
    assert len(v_res.derived_assets) == 1
    assert v_res.derived_assets[0]["kind"] == "text"

    # 2. EOF-safe timestamp clamping stays well inside video duration
    pts = _merge_sample_timestamps(6099, [], interval_ms=2000, max_samples=8)
    assert all(p["pts_ms"] <= 5600 for p in pts)

    # 3. Corrupt video file fails per-asset without crashing batch
    corrupt_vid = tmp_path / "broken.mp4"
    corrupt_vid.write_bytes(b"NOT_A_REAL_MP4_FILE")
    c_items = [it for it in scan_inventory(tmp_path, tmp_path / "out_v2").items if it.asset.path in {"sample.ass", "broken.mp4"}]
    c_res = v_det.detect_workspace(c_items, RunContext(usage=UsageContext(), input_root=tmp_path, work_dir=tmp_path / "w_v2", network_allowed=False))
    broken_item = next(it for it in c_items if it.asset.path == "broken.mp4")
    assert broken_item.asset.asset_id in c_res.failed_asset_ids
    assert ass_item.asset.asset_id in c_res.findings_by_asset
