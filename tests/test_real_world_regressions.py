from __future__ import annotations

import io
import json
from pathlib import Path
import struct
import sys
import zipfile

import cv2
import numpy as np
from PIL import Image

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from rights_precheck.detectors.article_extract import extract_article_document
from rights_precheck.detectors.article_similarity import ArticleSimilarityDetector
from rights_precheck.detectors.audio_inspect import (
    _build_lyric_query_list,
    _is_whisper_hallucination,
    _match_lyrics_offline,
    _score_lyric_pair,
)
from rights_precheck.detectors.base import RunContext
from rights_precheck.detectors.font_inspect import FontInspectionDetector
from rights_precheck.detectors.icon_inspect import IconInspectionDetector
from rights_precheck.detectors.image_inspect import (
    ImageInspectionDetector,
    _check_c2pa,
    _extract_declared_from_fields,
)
from rights_precheck.detectors.policy import evaluate_license_finding
from rights_precheck.detectors.screen_font_inspect import (
    _convert_precomputed_ocr,
    _parse_ocr_rec_results,
    detect_text_regions_multiscale,
)
from rights_precheck.font_catalog import read_font_name_summary, sync_free_fonts
from rights_precheck.inventory import InventoryItem, scan_inventory, sha256_file
from rights_precheck.models import Asset, Finding, UsageContext, make_asset_id
from rights_precheck.search_providers import build_web_search_queries


def _sfnt_checksum(data: bytes) -> int:
    padded = data + b"\x00" * ((4 - len(data) % 4) % 4)
    total = 0
    for i in range(0, len(padded), 4):
        total = (total + struct.unpack(">I", padded[i : i + 4])[0]) & 0xFFFFFFFF
    return total


def _build_sfnt_ttf(
    *,
    family: str,
    subfamily: str = "Regular",
    full_name: str | None = None,
    postscript_name: str | None = None,
    manufacturer: str | None = None,
    copyright_text: str | None = None,
    license_description: str | None = None,
) -> bytes:
    records_spec: list[tuple[int, str]] = [
        (1, family),
        (2, subfamily),
        (4, full_name or f"{family} {subfamily}".strip()),
        (6, postscript_name or f"{family.replace(' ', '')}-{subfamily}"),
    ]
    if copyright_text:
        records_spec.append((0, copyright_text))
    if manufacturer:
        records_spec.append((8, manufacturer))
    if license_description:
        records_spec.append((13, license_description))
    records_spec.sort(key=lambda item: item[0])

    encoded = [(nid, val.encode("utf-16-be")) for nid, val in records_spec]
    string_offset = 6 + len(encoded) * 12
    header = struct.pack(">HHH", 0, len(encoded), string_offset)
    recs = bytearray()
    storage = bytearray()
    for nid, raw in encoded:
        recs.extend(struct.pack(">HHHHHH", 3, 1, 0x0409, nid, len(raw), len(storage)))
        storage.extend(raw)
    name_tbl = header + bytes(recs) + bytes(storage)

    offset_tbl = struct.pack(">4sHHHH", b"\x00\x01\x00\x00", 1, 16, 0, 0)
    padded_len = (len(name_tbl) + 3) & ~3
    directory = struct.pack(">4sIII", b"name", _sfnt_checksum(name_tbl), 12 + 16, len(name_tbl))
    return offset_tbl + directory + name_tbl + (b"\x00" * (padded_len - len(name_tbl)))


def _build_minimal_ttc(sfnt_blobs: list[bytes]) -> bytes:
    """Assemble a valid multi-face TTC binary from standalone single-table SFNT binaries."""
    num_fonts = len(sfnt_blobs)
    ttc_header_len = 12 + 4 * num_fonts
    face_offsets: list[int] = []
    # Lay out offset_table + directory for each face, then shift each table's absolute offset
    rebuilt_faces: list[bytes] = []
    cursor = ttc_header_len
    for blob in sfnt_blobs:
        face_offsets.append(cursor)
        # Re-base single table offset stored at bytes 20..24 of the SFNT directory entry
        tag, csum, rel_off, length = struct.unpack(">4sIII", blob[12:28])
        new_blob = blob[:12] + struct.pack(">4sIII", tag, csum, cursor + rel_off, length) + blob[28:]
        rebuilt_faces.append(new_blob)
        cursor += len(new_blob)
    header = struct.pack(">4sII", b"ttcf", 0x00010000, num_fonts) + b"".join(
        struct.pack(">I", off) for off in face_offsets
    )
    return header + b"".join(rebuilt_faces)


def test_inventory_classifies_ttc_fonts_gomod_and_licenses_dir(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "LICENSES").mkdir()
    (tmp_path / "LICENSES" / "GPL-3.0-or-later.txt").write_text(
        "GNU GENERAL PUBLIC LICENSE Version 3", encoding="utf-8"
    )
    ttc_bytes = _build_minimal_ttc([_build_sfnt_ttf(family="TestTTC")])
    (tmp_path / "sample.ttc").write_bytes(ttc_bytes)

    items = scan_inventory(tmp_path, tmp_path / "out").items
    by_path = {it.asset.path: it.asset for it in items}
    assert by_path["go.mod"].kind == "code"
    assert by_path["go.mod"].mime == "text/plain"
    assert by_path["LICENSES/GPL-3.0-or-later.txt"].kind == "code"
    assert by_path["sample.ttc"].kind == "font"


def test_policy_source_available_partial_score_cc_share_alike_and_agpl() -> None:
    commercial_pub = UsageContext(commercial_use="yes", distribution="public", modifications="yes")

    # HashiCorp Terraform real LICENSE: MPL-2.0 (100.0) AND BUSL-1.1 (63.69) must still escalate to high
    status, risk, conds, _missing, recs = evaluate_license_finding(
        expression="MPL-2.0 AND BUSL-1.1",
        usage=commercial_pub,
        source_kind="scancode_scan",
        raw_score=63.69,
        matches=[
            {"license_expression_spdx": "MPL-2.0", "score": 100.0},
            {"license_expression_spdx": "BUSL-1.1", "score": 63.69},
        ],
    )
    assert status == "needs_information"
    assert risk == "high"
    assert "source_available_commercial_restriction" in conds
    assert any("Additional Use Grant" in r for r in recs)

    # CC-BY-SA-4.0 must emit ShareAlike obligation (not software weak copyleft)
    sa_status, sa_risk, sa_conds, _, sa_recs = evaluate_license_finding(
        expression="CC-BY-SA-4.0",
        usage=commercial_pub,
        source_kind="scancode_scan",
        raw_score=100.0,
    )
    assert sa_status == "candidate_match"
    assert sa_risk == "medium"
    assert "share_alike_required" in sa_conds
    assert "weak_copyleft_modification_disclosure" not in sa_conds
    assert any("ShareAlike" in r for r in sa_recs)

    # AGPL-3.0-or-later must add network source disclosure under public distribution
    _, _, agpl_conds, _, agpl_recs = evaluate_license_finding(
        expression="AGPL-3.0-or-later",
        usage=commercial_pub,
        source_kind="scancode_scan",
        raw_score=100.0,
    )
    assert "agpl_network_source_disclosure" in agpl_conds
    assert any("AGPL" in r for r in agpl_recs)


def test_icon_multi_token_brands_and_iconify_data_icon(tmp_path: Path) -> None:
    svg_tpl = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M0 0h24v24H0z"/></svg>'
    for name in ("mercedes-benz.svg", "hdmi.svg", "wikimedia.svg", "nike.svg", "lucide_camera.svg"):
        (tmp_path / name).write_text(svg_tpl, encoding="utf-8")
    (tmp_path / "index.html").write_text(
        '<html><body>'
        '<span class="iconify" data-icon="simple-icons:apple"></span>'
        '<span class="iconify" data-icon="mdi:home"></span>'
        '</body></html>',
        encoding="utf-8",
    )

    items = scan_inventory(tmp_path, tmp_path / "out").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = IconInspectionDetector()
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "work", network_allowed=False)
    eval_res = det.evaluate_with_context(det.detect_workspace(items, ctx), usage)
    by_path = {it.asset.path: eval_res.findings_by_asset.get(it.asset.asset_id, []) for it in items}

    for brand_svg in ("mercedes-benz.svg", "hdmi.svg", "wikimedia.svg", "nike.svg"):
        assert any(f["method"] == "icon_brand_trademark_notice" for f in by_path[brand_svg]), f"{brand_svg} not flagged"
    assert by_path["lucide_camera.svg"] == []

    html_findings = by_path["index.html"]
    assert any("simple-icons:apple" in json.dumps(f, ensure_ascii=False) for f in html_findings)


def test_article_pep_rfc822_footer_license_and_similarity_dedup(tmp_path: Path) -> None:
    pep_path = tmp_path / "pep-0020.txt"
    pep_path.write_text(
        "PEP: 20\nTitle: The Zen of Python\nAuthor: Tim Peters <tim@example.com>\n"
        "Type: Informational\n\nBeautiful is better than ugly.\nThis document has been placed in the public domain.\n",
        encoding="utf-8",
    )
    pep_doc = extract_article_document(pep_path, "text")
    assert any("Tim Peters" in a for a in pep_doc.authors)
    assert any(d.get("expression") == "Public-Domain" for d in pep_doc.declared_licenses)

    html_path = tmp_path / "wiki.html"
    html_path.write_text(
        "<html><body><main><p>Real article paragraph with enough text for extraction.</p></main>"
        '<footer><a href="https://creativecommons.org/licenses/by-sa/4.0/">CC BY-SA 4.0</a></footer></body></html>',
        encoding="utf-8",
    )
    html_doc = extract_article_document(html_path, "webpage")
    assert any(d.get("expression") == "CC-BY-SA-4.0" for d in html_doc.declared_licenses)

    # Similarity deduplication when identical reference exists in both batch_peer and reference_corpus
    body = "这是一段用于测试跨批次与参考语料去重机制的真实中文技术说明段落，包含足够多的不重复词汇用于切块与指纹命中。" * 6
    src_dir = tmp_path / "articles"
    ref_dir = tmp_path / "ref_corpus"
    src_dir.mkdir()
    ref_dir.mkdir()
    (src_dir / "original.md").write_text("# 原文标题\n\n" + body + "\n\n尾注说明。\n", encoding="utf-8")
    (src_dir / "copied.md").write_text(body, encoding="utf-8")
    (ref_dir / "original.md").write_text("# 原文标题\n\n" + body + "\n\n尾注说明。\n", encoding="utf-8")

    items = scan_inventory(src_dir, tmp_path / "out_art").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = ArticleSimilarityDetector(reference_corpus=ref_dir)
    ctx = RunContext(usage=usage, input_root=src_dir, work_dir=tmp_path / "work_art", network_allowed=False)
    eval_res = det.evaluate_with_context(det.detect_workspace(items, ctx), usage)
    copied_id = next(it.asset.asset_id for it in items if it.asset.path == "copied.md")
    sim_findings = [f for f in eval_res.findings_by_asset.get(copied_id, []) if f["method"] == "article_text_similarity"]
    assert len(sim_findings) == 1
    assert sim_findings[0]["evidence"].get("candidate_aliases")


def test_font_ttc_nfkc_commercial_foundry_and_rfn_recommendation(tmp_path: Path) -> None:
    # Face 0 benign, Face 1 has fullwidth ASCII "ＳｉｎｏＴｙｐｅ" (STSONG.TTF pattern)
    ttc_bytes = _build_minimal_ttc([
        _build_sfnt_ttf(family="PlainFace", manufacturer="Unknown"),
        _build_sfnt_ttf(family="STSong", manufacturer="ＳｉｎｏＴｙｐｅ"),
    ])
    ttc_path = tmp_path / "mixed.ttc"
    ttc_path.write_bytes(ttc_bytes)

    meta = read_font_name_summary(ttc_path)
    assert meta["failed"] is False
    assert meta.get("is_collection") is True
    assert len(meta.get("collection_faces") or []) == 2

    cid = "sha256:" + sha256_file(ttc_path)
    item = InventoryItem(
        asset=Asset(
            asset_id=make_asset_id("mixed.ttc", None, cid),
            content_id=cid,
            kind="font",
            path="mixed.ttc",
            mime="font/collection",
            size=len(ttc_bytes),
            source_path="mixed.ttc",
        ),
        absolute_path=ttc_path,
    )
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="yes")
    det = FontInspectionDetector(font_db_dir=tmp_path / "empty_db")
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "work_f", network_allowed=False)
    res = det.evaluate_with_context(det.detect_workspace([item], ctx), usage)
    f = res.findings_by_asset[item.asset.asset_id][0]
    assert f["risk"] == "high"
    assert "commercial_font_license_required" in f["license"]["conditions"]

    # Official synced OFL font with RFN under modifications="yes" gives RFN renaming guidance, not replace-with-Noto
    cache_dir = tmp_path / "sync_cache"
    ofl_bytes = _build_sfnt_ttf(
        family="Noto Sans",
        subfamily="Regular",
        full_name="Noto Sans Regular",
        postscript_name="NotoSans-Regular",
        license_description="This Font Software is licensed under the SIL Open Font License, Version 1.1.",
    )
    sync_res = sync_free_fonts(
        families=["noto-sans"],
        cache_dir=cache_dir,
        opener=lambda _url, _timeout: io.BytesIO(ofl_bytes),
    )
    assert sync_res["errors"] == []
    ofl_path = tmp_path / "NotoSans-Regular.ttf"
    ofl_path.write_bytes(ofl_bytes)
    ofl_cid = "sha256:" + sha256_file(ofl_path)
    ofl_item = InventoryItem(
        asset=Asset(
            asset_id=make_asset_id("NotoSans-Regular.ttf", None, ofl_cid),
            content_id=ofl_cid,
            kind="font",
            path="NotoSans-Regular.ttf",
            mime="font/ttf",
            size=len(ofl_bytes),
            source_path="NotoSans-Regular.ttf",
        ),
        absolute_path=ofl_path,
    )
    det_synced = FontInspectionDetector(font_db_dir=cache_dir)
    res_ofl = det_synced.evaluate_with_context(det_synced.detect_workspace([ofl_item], ctx), usage)
    f_ofl = res_ofl.findings_by_asset[ofl_item.asset.asset_id][0]
    assert f_ofl["status"] == "verified_license"
    assert f_ofl["risk"] == "low"
    assert any("Reserved Font Name" in r for r in f_ofl["recommendations"])
    assert not any("Noto Sans CJK SC" in r for r in f_ofl["recommendations"])


def test_image_builtin_c2pa_probe_and_same_video_frame_near_dup_skip(tmp_path: Path) -> None:
    # Construct a minimal JPEG carrying an APP11 (0xFFEB) JUMBF/c2pa box
    jumbf_payload = b"JP\x00\x01\x00\x00\x00\x10jumbc2pa\x00\x00"
    app11 = b"\xff\xeb" + struct.pack(">H", len(jumbf_payload) + 2) + jumbf_payload
    jpg_bytes = b"\xff\xd8" + app11 + b"\xff\xd9"
    jpg_path = tmp_path / "signed_c2pa.jpg"
    jpg_path.write_bytes(jpg_bytes)

    c2pa = _check_c2pa(jpg_path, None, work_dir=tmp_path, network_allowed=False)
    assert c2pa is not None
    assert c2pa["present"] is True
    assert c2pa["status"] == "detected_unverified_without_c2patool"

    # Build two visually almost identical images (slightly different byte content/SHA256)
    arr1 = np.zeros((128, 128, 3), dtype=np.uint8)
    arr1[:, :64] = (20, 120, 220)
    arr1[:, 64:] = (230, 210, 40)
    arr2 = arr1.copy()
    arr2[0, 0] = (21, 121, 221)
    p1, p2 = tmp_path / "f1.png", tmp_path / "f2.png"
    Image.fromarray(arr1).save(p1)
    Image.fromarray(arr2).save(p2)

    def _mk_item(p: Path, parent_id: str | None) -> InventoryItem:
        cid = "sha256:" + sha256_file(p)
        return InventoryItem(
            asset=Asset(
                asset_id=make_asset_id(p.name, parent_id, cid),
                content_id=cid,
                kind="image",
                path=p.name,
                mime="image/png",
                size=p.stat().st_size,
                source_path=p.name,
                parent_asset_id=parent_id,
            ),
            absolute_path=p,
        )

    usage = UsageContext(commercial_use="yes", distribution="public")
    det = ImageInspectionDetector()
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "work_img", network_allowed=False)

    # Standalone images -> MUST trigger image_near_duplicate
    res_standalone = det.detect_workspace([_mk_item(p1, None), _mk_item(p2, None)], ctx)
    standalone_methods = [f["method"] for fs in res_standalone.findings_by_asset.values() for f in fs]
    assert "image_near_duplicate" in standalone_methods

    # Derived frames from the SAME video -> MUST skip image_near_duplicate
    res_same_vid = det.detect_workspace([_mk_item(p1, "vid_1"), _mk_item(p2, "vid_1")], ctx)
    same_vid_methods = [f["method"] for fs in res_same_vid.findings_by_asset.values() for f in fs]
    assert "image_near_duplicate" not in same_vid_methods


def test_audio_filler_and_short_latin_lyric_fp_guard() -> None:
    queries = _build_lyric_query_list([
        {"start_ms": 0, "end_ms": 5000, "text": "Music"},
        {"start_ms": 5000, "end_ms": 8000, "text": "[Applause]"},
        {"start_ms": 8000, "end_ms": 10000, "text": "I say,"},
        {"start_ms": 10000, "end_ms": 15000, "text": "You make them blue."},
        {"start_ms": 15000, "end_ms": 20000, "text": "月亮代表我的心"},
    ])
    texts = [q["text"] for q in queries]
    assert "Music" not in texts
    assert "I say," not in texts
    assert "You make them blue." in texts
    assert "月亮代表我的心" in texts

    assert _score_lyric_pair("I say,", "Stay down here where you belong") == 0.0
    song_pool = [{
        "song_id": "s1",
        "title": "Stay Down Here Where You Belong",
        "artist": "Henry Burr",
        "lyrics_lines": ["Stay down here where you belong"],
    }]
    assert _match_lyrics_offline([{"index": 0, "start_ms": 0, "end_ms": 1000, "text": "I say,"}], song_pool) == []

    class _DummySeg:
        def __init__(self, no_speech_prob: float = 0.1, compression_ratio: float = 1.2) -> None:
            self.no_speech_prob = no_speech_prob
            self.compression_ratio = compression_ratio

    assert _is_whisper_hallucination("I'm sorry, I'm sorry, I'm sorry.", _DummySeg()) is True
    assert _is_whisper_hallucination("Some text", _DummySeg(no_speech_prob=0.92)) is True
    assert _is_whisper_hallucination("Some text", _DummySeg(compression_ratio=3.0)) is True
    assert _is_whisper_hallucination("Amazing grace how sweet the sound", _DummySeg()) is False


def test_screen_font_filters_short_low_conf_and_symbol_ocr_noise() -> None:
    box_big = [[10.0, 10.0], [110.0, 10.0], [110.0, 42.0], [10.0, 42.0]]
    box_tiny = [[10.0, 10.0], [22.0, 10.0], [22.0, 17.0], [10.0, 17.0]]
    raw = [
        [box_big, "+", 0.99],
        [box_big, "9", 0.39],
        [box_big, "SY", 0.30],
        [box_tiny, "OM", 0.81],
        [box_big, "KUMOLU", 0.92],
        [box_big, "永", 0.95],
    ]
    regs = _parse_ocr_rec_results(raw, scale_label="normal", inv_sx=1.0, inv_sy=1.0, img_w=400, img_h=300)
    assert [r.text for r in regs] == ["KUMOLU", "永"]

    # Low-confidence single_char_direct hallucination (e.g. 0.23 on a small photo) must be dropped
    small_photo = np.full((77, 100, 3), 180, dtype=np.uint8)
    def _low_conf_sc(img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
        if not use_det and use_rec:
            return [["水", 0.23]], [0.01]
        return None, [0.0]

    assert detect_text_regions_multiscale(small_photo, ocr_engine_factory=lambda: _low_conf_sc) == []

    # Precomputed video OCR pure-symbol boxes (e.g. '+') must be dropped while keeping real text
    pre_regs = _convert_precomputed_ocr(
        [
            {"text": "+", "bbox": [10, 10, 40, 40], "conf": 0.98},
            {"text": "RenderResult", "bbox": [50, 10, 200, 40], "conf": 0.95},
        ],
        img_w=400,
        img_h=300,
    )
    assert [r.text for r in pre_regs] == ["RenderResult"]


def test_image_copyright_bare_author_and_web_query_filler_filter() -> None:
    lic, author, _ = _extract_declared_from_fields({
        "exif:copyright": "Basile Morin",
        "exif:artist": "Basile Morin",
        "xmp:rights": "Basile Morin",
    })
    assert lic is None
    assert author == "Basile Morin"

    lic_xmp, _, _ = _extract_declared_from_fields({"xmp:rights": "Licensed under CC-BY-SA-4.0"})
    assert lic_xmp == "Licensed under CC-BY-SA-4.0"

    lic2, _, _ = _extract_declared_from_fields({"exif:copyright": "Copyright 2025 Foo; All Rights Reserved"})
    assert lic2 == "Copyright 2025 Foo; All Rights Reserved"

    asset = Asset(
        asset_id="aud_1",
        content_id="sha256:" + ("0" * 64),
        kind="audio",
        path="track.mp3",
        mime="audio/mpeg",
        size=1024,
        source_path="track.mp3",
    )
    finding = Finding(
        finding_id="f_1",
        asset_id="aud_1",
        detector="audio_inspect",
        detector_version="0.1.0",
        method="audio_rights_precheck",
        status="needs_information",
        risk="medium",
        evidence={
            "audio_role": "standalone_audio",
            "stage1_transcript_list": [
                {"start_ms": 0, "end_ms": 5000, "text": "Music"},
                {"start_ms": 5000, "end_ms": 8000, "text": "[Applause]"},
                {"start_ms": 8000, "end_ms": 14000, "text": "O say can you see by the dawn's early light"},
            ],
        },
    )
    wq = build_web_search_queries([asset], [finding])
    lyric_qs = [q["query"] for q in wq["queries"]["lyrics_song_lookup"]]
    assert not any("Music" in q or "Applause" in q for q in lyric_qs)
    assert any("dawn's early light" in q for q in lyric_qs)
