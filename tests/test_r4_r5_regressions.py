from __future__ import annotations

import json
from pathlib import Path
import struct
from types import SimpleNamespace
from unittest.mock import patch
import wave

import cv2
import numpy as np
from PIL import Image, ImageDraw

from rights_precheck.detectors.article_extract import ArticleInspectionDetector, extract_article_document
from rights_precheck.detectors.article_similarity import ArticleSimilarityDetector, _align_fragments, _shingles
from rights_precheck.detectors.audio_inspect import (
    AudioInspectionDetector,
    _is_whisper_hallucination,
    _looks_like_spoken_prose,
)
from rights_precheck.detectors.base import RunContext
from rights_precheck.detectors.cli_tool import CommandResult
from rights_precheck.detectors.code_declarations import (
    BuiltinCodeDeclarationDetector,
    _guess_license_file_hint,
)
from rights_precheck.detectors.font_inspect import FontInspectionDetector
from rights_precheck.detectors.icon_inspect import IconInspectionDetector
from rights_precheck.detectors.image_inspect import (
    ImageInspectionDetector,
    _check_c2pa,
    _extract_declared_from_fields,
)
from rights_precheck.detectors.policy import (
    classify_license_expression,
    evaluate_license_finding,
    expressions_compatible_for_conflict,
    normalize_license_fields,
)
from rights_precheck.detectors.screen_font_inspect import (
    _det_only_crop_has_text_structure,
    evaluate_screen_font_cluster,
)
from rights_precheck.detectors.video_pipeline import VideoPipelineDetector
from rights_precheck.font_catalog import FontCatalog
from rights_precheck.inventory import InventoryItem, guess_mime, is_license_artifact, kind_for, scan_inventory, sha256_file
from rights_precheck.ledger import FontWhitelist, RightsLedger
from rights_precheck.models import Asset, Finding, UsageContext, make_asset_id
from rights_precheck.search_providers import build_web_search_queries


def _build_minimal_sfnt_ttf(
    *,
    family: str,
    full_name: str,
    postscript_name: str,
    version: str = "Version 1.000",
    manufacturer: str = "",
    copyright_text: str = "",
) -> bytes:
    records = [
        (0, copyright_text),
        (1, family),
        (2, "Regular"),
        (4, full_name),
        (5, version),
        (6, postscript_name),
        (8, manufacturer),
    ]
    entries = []
    blob = bytearray()
    for name_id, text in records:
        if not text:
            continue
        encoded = text.encode("utf-16-be")
        entries.append((3, 1, 0x0409, name_id, len(encoded), len(blob)))
        blob.extend(encoded)
    header = struct.pack(">HHH", 0, len(entries), 6 + len(entries) * 12)
    table = bytearray(header)
    for rec in entries:
        table.extend(struct.pack(">HHHHHH", *rec))
    table.extend(blob)
    name_bytes = bytes(table)
    sfnt_header = struct.pack(">IHHHH", 0x00010000, 1, 16, 0, 0)
    offset = 12 + 16
    dir_entry = struct.pack(">4sIII", b"name", 0, offset, len(name_bytes))
    return sfnt_header + dir_entry + name_bytes


def _write_wav(path: Path, duration_s: float = 0.2) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(16000)
        wf.writeframes(b"\x00\x00" * int(16000 * duration_s))


def test_inventory_unlicense_and_asciidoc_vs_pgp_asc(tmp_path: Path) -> None:
    unlic = tmp_path / "UNLICENSE"
    unlic.write_text(
        "This is free and unencumbered software released into the public domain.\n",
        encoding="utf-8",
    )
    adoc = tmp_path / "zh_progit_intro.asc"
    adoc.write_text("= 起步\n\nGit 是一个分布式版本控制系统，用于高效追踪软件源码的历史变更。\n", encoding="utf-8")
    pgp = tmp_path / "release.tar.gz.asc"
    pgp.write_text("-----BEGIN PGP SIGNATURE-----\niQIzBAABCAAdFiEE...\n-----END PGP SIGNATURE-----\n", encoding="utf-8")

    assert is_license_artifact(unlic) is True
    assert kind_for(unlic, guess_mime(unlic)) == "code"
    assert kind_for(adoc, guess_mime(adoc)) == "text"
    assert kind_for(pgp, guess_mime(pgp)) == "unknown"


def test_policy_and_code_declarations_fsl_rsal_curl_untitled_mit_and_ripgrep_dual(tmp_path: Path) -> None:
    # 1. Sentry FSL-1.1-ALv2 -> source_available high risk + competing use condition + scope_checked=False
    fsl_text = (
        "# Functional Source License, Version 1.1, Apache 2.0 Future License\n"
        "FSL-1.1-Apache-2.0\nA Permitted Purpose is any purpose other than a Competing Use.\n"
    )
    assert _guess_license_file_hint(fsl_text) == "FSL-1.1-ALv2"
    assert classify_license_expression("FSL-1.1-ALv2") == "source_available"
    usage_comm = UsageContext(commercial_use="yes", distribution="public")
    st, risk, conds, _m, recs = evaluate_license_finding(
        expression="FSL-1.1-ALv2", usage=usage_comm, source_kind="scancode_scan", raw_score=99.5
    )
    assert (st, risk) == ("needs_information", "high")
    assert "fsl_competing_use_restriction" in conds
    assert any("Competing Use" in r for r in recs)

    # 2. Redis tri-license RSALv2 OR SSPL-1.0 OR AGPL-3.0-only -> keeps all 3 options and stays high risk
    redis_text = (
        "Redis Open Source is moving to a tri-licensing model subject to your choice of:\n"
        "(a) the Redis Source Available License 2.0 (RSALv2); or (b) the Server Side Public License v1; "
        "or (c) the GNU Affero General Public License v3.\n"
    )
    redis_hint = _guess_license_file_hint(redis_text)
    assert redis_hint is not None
    assert {"RSALv2", "SSPL-1.0", "AGPL-3.0-only"} == set(redis_hint.split(" OR "))
    st_r, risk_r, conds_r, _, _ = evaluate_license_finding(
        expression=redis_hint, usage=usage_comm, source_kind="declaration_only"
    )
    assert (st_r, risk_r) == ("needs_information", "high")
    assert "all_branches_restrictive" in conds_r

    # 3. curl permissive + untitled MIT
    curl_copying = (
        "Permission to use, copy, modify, and distribute this software for any purpose with or without fee "
        "is hereby granted, provided that the above copyright notice and this permission notice appear in all copies. "
        "Except as contained in this notice, the name of a copyright holder shall not be used in advertising."
    )
    assert _guess_license_file_hint(curl_copying) == "curl"
    assert classify_license_expression("curl") == "permissive"

    untitled_mit = (
        "Permission is hereby granted, free of charge, to any person obtaining a copy of this software, "
        "and to permit persons to whom the Software is furnished to do so, subject to the following conditions:"
    )
    assert _guess_license_file_hint(untitled_mit) == "MIT"

    # 4. scope_checked=False for needs_information / custom unknown license
    norm_unknown = normalize_license_fields(
        {"license": {"declared": "Custom-Vendor-Terms-1.0"}, "evidence": {}},
        usage_comm,
        source_kind="scancode_scan",
    )
    assert norm_unknown["status"] == "needs_information"
    assert norm_unknown["license"]["scope_checked"] is False

    # 5. ripgrep dual-license (Unlicense OR MIT + LICENSE-MIT + UNLICENSE) -> NO false conflict
    assert expressions_compatible_for_conflict("Unlicense OR MIT", "MIT") is True
    assert expressions_compatible_for_conflict("Unlicense AND (MIT AND Unlicense)", "Unlicense OR MIT") is True
    assert expressions_compatible_for_conflict("MIT", "GPL-3.0-only") is False

    rg_dir = tmp_path / "ripgrep"
    rg_dir.mkdir()
    (rg_dir / "Cargo.toml").write_text('[package]\nname = "ripgrep"\nversion = "14.0.0"\nlicense = "Unlicense OR MIT"\n', encoding="utf-8")
    (rg_dir / "UNLICENSE").write_text("This is free and unencumbered software released into the public domain.\n", encoding="utf-8")
    (rg_dir / "LICENSE-MIT").write_text(untitled_mit, encoding="utf-8")
    (rg_dir / "main.rs").write_text("fn main() {}\n", encoding="utf-8")

    items = scan_inventory(rg_dir, tmp_path / "out_rg").items
    det = BuiltinCodeDeclarationDetector()
    ctx = RunContext(usage=usage_comm, input_root=rg_dir, work_dir=tmp_path / "w_rg", network_allowed=False)
    eval_res = det.evaluate_with_context(det.detect_workspace(items, ctx), usage_comm)
    all_methods = [f["method"] for fs in eval_res.findings_by_asset.values() for f in fs]
    assert "workspace_declaration_conflict" not in all_methods
    assert "workspace_license_presence" not in all_methods


def test_icons_scoped_npm_flutter_bare_data_icon_and_webpage_chrome_filtering(tmp_path: Path) -> None:
    proj = tmp_path / "icon_proj"
    proj.mkdir()
    (proj / "package.json").write_text(
        json.dumps({"name": "demo", "dependencies": {"@remixicon/react": "^4.5.0"}}),
        encoding="utf-8",
    )
    (proj / "pubspec.yaml").write_text(
        "name: demo_flutter\ndependencies:\n  flutter:\n    sdk: flutter\n"
        "  font_awesome_flutter: ^10.8.0\n  cupertino_icons: ^1.0.8\n",
        encoding="utf-8",
    )
    (proj / "App.tsx").write_text(
        'export const X = () => (\n'
        '  <div>\n'
        '    <span data-icon="simple-icons:netflix" />\n'
        '    <span data-icon="tabler:shield-lock" />\n'
        '    <img src="https://cdn.example.com/icons/custom_badge.svg" />\n'
        '  </div>\n'
        ');\n',
        encoding="utf-8",
    )
    (proj / "archived_wiki.html").write_text(
        '<html><head>'
        '<link rel="apple-touch-icon" href="/static/apple-touch-icon.png">'
        '<link rel="icon" href="https://www.w3.org/assets/icons/favicon.ico">'
        '</head><body>'
        '<a href="/wiki/File:Creative_Commons_icon.svg">CC Icon</a>'
        '</body></html>\n',
        encoding="utf-8",
    )

    items = scan_inventory(proj, tmp_path / "out_ic").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = IconInspectionDetector()
    ctx = RunContext(usage=usage, input_root=proj, work_dir=tmp_path / "w_ic", network_allowed=False)
    eval_res = det.evaluate_with_context(det.detect_workspace(items, ctx), usage)

    by_path = {it.asset.path: eval_res.findings_by_asset.get(it.asset.asset_id, []) for it in items}
    pkg_sources = {f["evidence"]["icon_source"] for f in by_path["package.json"]}
    assert "@remixicon/react" in pkg_sources

    pub_sources = {f["evidence"]["icon_source"] for f in by_path["pubspec.yaml"]}
    assert {"font_awesome_flutter", "cupertino_icons"} <= pub_sources

    tsx_sources = {f["evidence"]["icon_source"] for f in by_path["App.tsx"]}
    assert "iconify:simple-icons:netflix" in tsx_sources
    assert "iconify:tabler:shield-lock" in tsx_sources
    ext_finding = next(f for f in by_path["App.tsx"] if f["evidence"]["icon_source"].startswith("https://cdn.example.com"))
    assert "外部图标资源" in ext_finding["candidate"]["title"]
    assert ext_finding["evidence"].get("is_external_url") is True

    # Archived webpage site chrome (apple-touch-icon, favicon, /wiki/File:) MUST produce zero false icon/trademark hits
    assert by_path["archived_wiki.html"] == []


def test_article_chrome_stripping_page_license_priority_and_no_boilerplate_similarity_fp(tmp_path: Path) -> None:
    art_dir = tmp_path / "arts"
    art_dir.mkdir()
    # Wikipedia-style page with <link rel="license"> CC-BY-SA-4.0 + body reference links to CC-BY-2.5/3.0 + footer
    wiki_html = art_dir / "wiki_cc.html"
    wiki_html.write_text(
        '<html><head><title>Creative Commons</title>'
        '<link rel="license" href="https://creativecommons.org/licenses/by-sa/4.0/deed.en"></head><body>'
        '<main><p>Creative Commons is an international nonprofit organization dedicated to building a vibrant public commons for cultural and scientific knowledge sharing across institutions worldwide.</p>'
        '<p>Historical references include <a href="https://creativecommons.org/licenses/by/2.5/">CC BY 2.5</a> and '
        '<a href="https://creativecommons.org/licenses/by/3.0/">CC BY 3.0</a> license releases.</p></main>'
        '<footer><p>Text is available under the Creative Commons Attribution-ShareAlike 4.0 License.</p></footer>'
        '</body></html>',
        encoding="utf-8",
    )
    mdn_html = art_dir / "mdn_canvas.html"
    mdn_html.write_text(
        '<html><head><title>Canvas API</title></head><body>'
        '<main><p>The HTML Canvas API provides a programmable bitmap drawing surface for rendering two-dimensional graphics, animations, charts, and interactive visual compositions directly in web browsers using JavaScript.</p></main>'
        '<footer><p>Portions of this content are ©1998-2026 by individual mozilla.org contributors. Content available under a Creative Commons license.</p></footer>'
        '</body></html>',
        encoding="utf-8",
    )
    pep_txt = art_dir / "pep_pd.txt"
    pep_txt.write_text(
        "PEP: 526\nTitle: Syntax for Variable Annotations\nAuthor: Ryan Gonzalez\n\n"
        "This document has been placed in the public domain.\n"
        "Variable annotations allow developers to specify expected types for module, class, and local variables cleanly.\n",
        encoding="utf-8",
    )

    items = scan_inventory(art_dir, tmp_path / "out_art").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    ctx = RunContext(usage=usage, input_root=art_dir, work_dir=tmp_path / "w_art", network_allowed=False)

    ext_det = ArticleInspectionDetector()
    ext_res = ext_det.evaluate_with_context(ext_det.detect_workspace(items, ctx), usage)
    by_path = {it.asset.path: ext_res.findings_by_asset.get(it.asset.asset_id, []) for it in items}

    wiki_lic = next(f for f in by_path["wiki_cc.html"] if f["method"] == "article_license_declaration")
    assert wiki_lic["license"]["declared"] == "CC-BY-SA-4.0"
    assert wiki_lic["evidence"]["license_conflict"] is False

    pep_lic = next(f for f in by_path["pep_pd.txt"] if f["method"] == "article_license_declaration")
    assert pep_lic["license"]["declared"] == "Public-Domain"
    assert pep_lic["license"]["conditions"] == []
    assert not any("ScanCode" in r for r in pep_lic["recommendations"])

    # Unrelated MDN & Wiki HTML sharing only footer "Creative Commons license" must NOT trigger similarity FP
    sim_det = ArticleSimilarityDetector()
    sim_res = sim_det.detect_workspace(items, ctx)
    sim_findings = [f for fs in sim_res.findings_by_asset.values() for f in fs if f["method"] == "article_text_similarity"]
    assert sim_findings == []

    # Pro Git .asc reference corpus MUST be loaded and match a Chinese plagiarized markdown copy
    ref_dir = tmp_path / "ref_progit"
    ref_dir.mkdir()
    progit_text = (
        "= 起步\n\n"
        "版本控制是一种记录一个或若干文件内容变化，以便将来查阅特定版本修订情况的系统。"
        "分布式版本控制系统让客户端并不只提取最新版本的文件快照，而是把代码仓库完整地镜像下来，包括完整的历史记录。"
        "这么一来，任何一处协同工作用的服务器发生故障，事后都可以用任何一个镜像出来的本地仓库恢复。\n"
    )
    (ref_dir / "zh_progit_intro.asc").write_text(progit_text, encoding="utf-8")
    plag_dir = tmp_path / "plag_in"
    plag_dir.mkdir()
    (plag_dir / "copied.md").write_text("# 转载测试标题\n\n" + progit_text + "\n补充结语。\n", encoding="utf-8")
    plag_items = scan_inventory(plag_dir, tmp_path / "out_plag").items
    sim_progit = ArticleSimilarityDetector(reference_corpus=ref_dir).detect_workspace(plag_items, ctx)
    assert sim_progit.raw["reference_corpus_count"] == 1
    assert any(f["method"] == "article_text_similarity" for fs in sim_progit.findings_by_asset.values() for f in fs)


def test_font_catalog_stone_and_sinotype_priority_and_whitelist_version_and_alias_checks(tmp_path: Path) -> None:
    catalog = FontCatalog.load_builtin()

    # 1. SIMLI.TTF (Stone Co. / LiSu / 隶书) -> commercial_foundry_hit=True (stone_type)
    m_simli = catalog.match_metadata({
        "family": "LiSu",
        "full_name": "隶书",
        "manufacturer": "Beijing Stone Co.",
        "copyright": "Copyright (c) 1995 Stone Co.",
    })
    assert m_simli is not None
    assert m_simli["commercial_foundry_hit"] is True
    assert m_simli["id"] == "stone_type"

    # 2. STKAITI.TTF (SinoType) -> MUST map to sinotype_type, NOT Microsoft
    m_stkaiti = catalog.match_metadata({
        "family": "STKaiti",
        "full_name": "华文楷体",
        "postscript_name": "STKaiti",
        "manufacturer": "Changzhou SinoType Technology Co., Ltd.",
    })
    assert m_stkaiti is not None
    assert m_stkaiti["id"] == "sinotype_type"

    # 3. Whitelist version mismatch (3.0 vs embedded Version 2.100) blocks verified_license unless embedded_version maps it
    ttf_bytes = _build_minimal_sfnt_ttf(
        family="Merriweather",
        full_name="Merriweather Regular",
        postscript_name="Merriweather-Regular",
        version="Version 2.100",
    )
    font_file = tmp_path / "Merriweather.ttf"
    font_file.write_bytes(ttf_bytes)
    cid = "sha256:" + sha256_file(font_file)
    item = InventoryItem(
        asset=Asset(
            asset_id=make_asset_id("Merriweather.ttf", None, cid),
            content_id=cid,
            kind="font",
            path="Merriweather.ttf",
            mime="font/ttf",
            size=len(ttf_bytes),
            source_path="Merriweather.ttf",
        ),
        absolute_path=font_file,
    )
    usage = UsageContext(commercial_use="yes", distribution="distribution", modifications="yes")
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "w_f", network_allowed=False)

    wl_mismatch = FontWhitelist([{
        "sha256": cid,
        "license": "OFL-1.1",
        "source_url": "https://github.com/SorkinType/Merriweather",
        "version": "3.0",
        "checked_at": "2026-12-03",
        "commercial_use": True,
        "redistribution_allowed": True,
        "embedding_allowed": True,
        "modification_ok": True,  # wrong alias key!
        "regions": ["global"],
        "platforms": ["all"],
    }])
    det_bad = FontInspectionDetector(font_whitelist=wl_mismatch, font_db_dir=tmp_path / "empty_db")
    f_bad = det_bad.evaluate_with_context(det_bad.detect_workspace([item], ctx), usage).findings_by_asset[item.asset.asset_id][0]
    assert f_bad["status"] == "needs_information"
    assert any("2.100" in m and "3.0" in m for m in f_bad["missing_evidence"])
    assert any("modification_ok" in m and "modification_allowed" in m for m in f_bad["missing_evidence"])

    wl_mapped = FontWhitelist([{
        "sha256": cid,
        "license": "OFL-1.1",
        "source_url": "https://github.com/SorkinType/Merriweather",
        "version": "3.0",
        "embedded_version": "2.100",
        "checked_at": "2026-12-03",
        "commercial_use": True,
        "redistribution_allowed": True,
        "embedding_allowed": True,
        "modification_allowed": True,
        "regions": ["global"],
        "platforms": ["all"],
    }])
    det_ok = FontInspectionDetector(font_whitelist=wl_mapped, font_db_dir=tmp_path / "empty_db")
    f_ok = det_ok.evaluate_with_context(det_ok.detect_workspace([item], ctx), usage).findings_by_asset[item.asset.asset_id][0]
    assert f_ok["status"] == "verified_license"
    assert f_ok["risk"] == "low"


def test_screen_font_weak_single_char_zero_char_and_dark_texture_guards() -> None:
    usage = UsageContext(commercial_use="yes", distribution="public")
    # Weak single char ("P", score=0.7911, margin=0.0355) -> needs_information (not candidate_match)
    st, risk, _c, missing, _r = evaluate_screen_font_cluster(
        {
            "matched_chars": 1,
            "total_chars_attempted": 1,
            "cjk_total": 0,
            "latin_total": 1,
            "distinct_fonts_compared": 10,
            "same_script_fonts_compared": 10,
            "top1_score": 0.7911,
            "top2_score": 0.7556,
            "margin": 0.0355,
            "consensus_ratio": 1.0,
            "top_candidates": [{"font_id": "douyin-sans", "display_name": "抖音美好体", "license_category": "open_source", "license_spdx": "OFL-1.1"}],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=usage,
    )
    assert (st, risk) == ("needs_information", "medium")
    assert any("不输出具名免费字体候选" in m for m in missing)

    # Zero matched chars -> does NOT assert "存在商业字库侵权风险"
    st0, risk0, _c0, missing0, _r0 = evaluate_screen_font_cluster(
        {"matched_chars": 0, "total_chars_attempted": 3, "top_candidates": []},
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=usage,
    )
    assert (st0, risk0) == ("needs_information", "medium")
    assert not any("商业字库侵权风险" in m for m in missing0)

    # Low-contrast sparse dark silhouette texture (Eiffel Tower pattern: p95-p5=55, fg=0.06) -> rejected
    dark_tex = np.full((100, 160, 3), 20, dtype=np.uint8)
    dark_tex[20:40, 20:40] = 78  # delta=58 < 68
    assert _det_only_crop_has_text_structure(dark_tex, [0.0, 0.0, 160.0, 100.0]) is False


def test_image_dct_phash_icc_filter_and_c2pa_remote_and_validation_errors(tmp_path: Path) -> None:
    # 1. ICC copyright must NOT leak into candidate.author
    lic, author, src = _extract_declared_from_fields({
        "png:icc:description": "sRGB IEC61966-2.1",
        "png:icc:copyright": "Copyright (c) 1998 Hewlett-Packard Company",
    })
    assert lic is None and author is None and src is None

    # 2. PNG with XMP dcterms:provenance -> remote_manifest_reference_unfetched
    xmp = (
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:dcterms="http://purl.org/dc/terms/">'
        b'<rdf:Description dcterms:provenance="http://localhost:5000/libpng-test.c2pa"/>'
        b'</rdf:RDF></x:xmpmeta>'
    )
    png_stub = tmp_path / "remote_c2pa.png"
    png_stub.write_bytes(b"\x89PNG\r\n\x1a\n" + xmp)
    c2pa_remote = _check_c2pa(png_stub, None)
    assert c2pa_remote is not None
    assert c2pa_remote["present"] is True
    assert c2pa_remote["status"] == "remote_manifest_reference_unfetched"
    assert "libpng-test.c2pa" in str(c2pa_remote.get("remote_manifest_url"))

    # 3. c2patool JSON with validation_status mismatch -> validation_errors_offline (NOT verified_offline)
    fake_payload = json.dumps({
        "active_manifest": "urn:uuid:1234",
        "validation_status": [{"code": "assertion.hashedURI.mismatch", "explanation": "tampered"}],
    })
    with patch(
        "rights_precheck.detectors.image_inspect.run_cli",
        return_value=CommandResult(command=["c2patool"], returncode=0, stdout=fake_payload, stderr="", timed_out=False, duration_ms=5),
    ):
        c2pa_bad = _check_c2pa(png_stub, "c2patool", work_dir=tmp_path, network_allowed=False)
    assert c2pa_bad is not None
    assert c2pa_bad["status"] == "validation_errors_offline"
    assert "assertion.hashedURI.mismatch" in c2pa_bad["validation_errors"]

    # 4. Different white-background layouts MUST NOT collide in image_near_duplicate
    im1 = Image.new("RGB", (400, 260), (255, 255, 255))
    d1 = ImageDraw.Draw(im1)
    d1.rectangle([20, 20, 380, 70], fill=(20, 20, 20))
    d1.rectangle([20, 120, 200, 140], fill=(40, 40, 40))
    im2 = Image.new("RGB", (400, 260), (255, 255, 255))
    d2 = ImageDraw.Draw(im2)
    d2.ellipse([130, 60, 270, 200], fill=(10, 10, 10))
    p1, p2 = tmp_path / "sheet1.png", tmp_path / "sheet2.png"
    im1.save(p1)
    im2.save(p2)
    items = scan_inventory(tmp_path, tmp_path / "out_im").items
    img_items = [it for it in items if it.asset.path in {"sheet1.png", "sheet2.png"}]
    usage = UsageContext(commercial_use="yes", distribution="public")
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "w_im", network_allowed=False)
    res_img = ImageInspectionDetector().detect_workspace(img_items, ctx)
    dup_hits = [f for fs in res_img.findings_by_asset.values() for f in fs if f["method"] == "image_near_duplicate"]
    assert dup_hits == []


def test_audio_hallucination_prose_sync_ok_conflict_and_search_query_hygiene(tmp_path: Path) -> None:
    # 1. Mixed-script/ZWJ + low avg_logprob Whisper hallucinations filtered
    assert _is_whisper_hallucination("ኙ\u200dእ\u200d ኙ\u200d\u200d Opritive ear of来%", SimpleNamespace(no_speech_prob=0.1, compression_ratio=1.2, avg_logprob=-0.5)) is True
    assert _is_whisper_hallucination("y арאת훈 friend,", SimpleNamespace(no_speech_prob=0.1, compression_ratio=1.2, avg_logprob=-0.5)) is True
    assert _is_whisper_hallucination("Sunt eu nu au dat", SimpleNamespace(no_speech_prob=0.2, compression_ratio=1.3, avg_logprob=-1.56)) is True
    assert _is_whisper_hallucination("Should auld acquaintance be forgot", SimpleNamespace(no_speech_prob=0.1, compression_ratio=1.2, avg_logprob=-0.64)) is False

    # 2. Shorter-segmented English speeches (Eisenhower / Truman / Jimmy Odia: 8-10 w/seg, high logprob) -> spoken prose=True
    eisenhower_segs = [
        {"start_ms": 0, "end_ms": 4000, "text": "Soldiers, sailors, and airmen of the Allied Expeditionary Force.", "avg_logprob": -0.15},
        {"start_ms": 4000, "end_ms": 8000, "text": "You are about to embark upon the great crusade today.", "avg_logprob": -0.18},
        {"start_ms": 8000, "end_ms": 12000, "text": "The eyes of the world are upon you every day.", "avg_logprob": -0.14},
        {"start_ms": 12000, "end_ms": 16000, "text": "The hopes and prayers of liberty-loving people march with you.", "avg_logprob": -0.19},
        {"start_ms": 16000, "end_ms": 20000, "text": "In company with our brave allies and brothers-in-arms on fronts.", "avg_logprob": -0.20},
        {"start_ms": 20000, "end_ms": 24000, "text": "You will bring about the destruction of the German machine.", "avg_logprob": -0.16},
    ]
    assert _looks_like_spoken_prose(eisenhower_segs) is True

    # Sung song with lower logprob (-0.64) -> False
    sung_segs = [
        {"start_ms": i * 3000, "end_ms": (i + 1) * 3000, "text": f"Should auld acquaintance be forgot and line {i}.", "avg_logprob": -0.64}
        for i in range(6)
    ]
    assert _looks_like_spoken_prose(sung_segs) is False

    # 3. Video derived audio with explicit sync_ok=False -> confirmed_conflict / high + NO duplicate messages
    wav = tmp_path / "bgm.wav"
    _write_wav(wav)
    cid = "sha256:" + sha256_file(wav)
    item = InventoryItem(
        asset=Asset(
            asset_id=make_asset_id("vid.mp4#stream:audio:0", "stream:audio:0", cid),
            content_id=cid,
            kind="audio",
            path="vid.mp4#stream:audio:0",
            mime="audio/wav",
            size=wav.stat().st_size,
            source_path="vid.mp4",
            parent_asset_id="parent_vid",
            metadata={"derived_from_video": True, "audio_role": "mixed_original"},
        ),
        absolute_path=wav,
    )
    ledger = RightsLedger([{
        "sha256": cid,
        "license": "Commercial-Audio-Only",
        "recording_rights": {"cleared": True, "commercial_ok": True, "sync_ok": False, "regions": ["global"], "platforms": ["all"]},
        "composition_rights": {"cleared": True, "commercial_ok": True, "sync_ok": False, "regions": ["global"], "platforms": ["all"]},
    }])
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no", regions=("global",), platforms=("web",))
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "w_aud", network_allowed=False)
    det = AudioInspectionDetector(rights_ledger=ledger)
    with (
        patch("rights_precheck.detectors.audio_inspect.transcribe_audio_offline", return_value={"engine": "faster-whisper", "status": "ok", "segments": []}),
        patch("rights_precheck.detectors.audio_inspect._compute_chromaprint", return_value=None),
    ):
        eval_res = det.evaluate_with_context(det.detect_workspace([item], ctx), usage)
    af = eval_res.findings_by_asset[item.asset.asset_id][0]
    assert af["status"] == "confirmed_conflict"
    assert af["risk"] == "high"
    assert "video_sync_prohibited" in af["license"]["conditions"]
    assert len(af["missing_evidence"]) == len(set(af["missing_evidence"]))

    # 4. Search query hygiene: no brand-logo: prefix leak, no lyrics query on confirmed_conflict, no garbled queries
    assets = [
        Asset(asset_id="a_ico", content_id="sha256:" + "1" * 64, kind="image", path="brand_netflix.svg", mime="image/svg+xml", size=100, source_path="brand_netflix.svg"),
        Asset(asset_id="a_nc", content_id="sha256:" + "2" * 64, kind="audio", path="dacal_nc.ogg", mime="audio/ogg", size=100, source_path="dacal_nc.ogg"),
        Asset(asset_id="a_art", content_id="sha256:" + "3" * 64, kind="text", path="choir.txt", mime="text/plain", size=100, source_path="choir.txt"),
    ]
    findings = [
        Finding(
            finding_id="f1", asset_id="a_ico", detector="icon_inspect", detector_version="0.1",
            method="icon_brand_trademark_notice", status="candidate_match", risk="medium",
            evidence={"icon_source": "brand-logo:netflix", "icon_tier": "brand_trademark", "brand_names": ["netflix"]},
        ),
        Finding(
            finding_id="f2", asset_id="a_nc", detector="audio_inspect", detector_version="0.1",
            method="audio_rights_precheck", status="confirmed_conflict", risk="high",
            evidence={"audio_role": "standalone_audio", "stage1_transcript_list": [{"start_ms": 0, "end_ms": 5000, "text": "Some non-commercial song lyric line here"}]},
        ),
        Finding(
            finding_id="f3", asset_id="a_art", detector="article_inspect", detector_version="0.1",
            method="article_missing_declaration", status="needs_information", risk="needs_evidence",
            evidence={"salient_sentences": ["ኙ\u200dእ\u200d ኙ\u200d\u200d Opritive ear of来% garbled text"]},
        ),
    ]
    wq = build_web_search_queries(assets, findings)
    assert wq["queries"]["lyrics_song_lookup"] == []
    assert wq["queries"]["article_plagiarism_check"] == []
    icon_qs = wq["queries"]["font_and_icon_license"]
    assert len(icon_qs) == 1
    assert "brand-logo:" not in icon_qs[0]["query"]
    assert '"netflix"' in icon_qs[0]["query"]
