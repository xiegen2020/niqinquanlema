"""Regression tests for Round-2 QA findings (P0-1, P0-2, P1-1..P1-4, P2-1..P2-7)."""
from __future__ import annotations

import io
import json
from pathlib import Path
import struct
from unittest.mock import patch
import wave
import zipfile

from PIL import Image

from rights_precheck.detectors.article_extract import ArticleInspectionDetector
from rights_precheck.detectors.audio_inspect import (
    AudioInspectionDetector,
    _looks_like_spoken_prose,
)
from rights_precheck.detectors.base import RunContext
from rights_precheck.detectors.code_declarations import BuiltinCodeDeclarationDetector
from rights_precheck.detectors.font_inspect import FontInspectionDetector
from rights_precheck.detectors.image_inspect import (
    ImageInspectionDetector,
    _check_c2pa,
    _detect_c2pa_jumbf_builtin,
)
from rights_precheck.detectors.office_pdf_extract import (
    _extract_pdf_page1_authors,
    unwrap_eot_font_bytes,
)
from rights_precheck.detectors.policy import (
    is_versionless_cc_expression,
    normalize_license_fields,
)
from rights_precheck.detectors.scancode import ScanCodeDetector
from rights_precheck.detectors.video_pipeline import _wav_has_zero_samples
from rights_precheck.detectors.watermark_inspect import (
    _match_watermarks_in_boxes,
    detect_stock_watermark_offline,
)
from rights_precheck.engine import ScanEngine
from rights_precheck.inventory import Asset, InventoryItem, scan_inventory, sha256_file
from rights_precheck.models import UsageContext, make_asset_id


def _build_minimal_sfnt_ttf(
    *,
    family: str,
    subfamily: str = "Regular",
    license_description: str | None = None,
    license_info_url: str | None = None,
) -> bytes:
    records: list[tuple[int, str]] = [
        (1, family),
        (2, subfamily),
        (4, f"{family} {subfamily}".strip()),
        (5, "Version 1.000"),
        (6, family.replace(" ", "") + f"-{subfamily}"),
    ]
    if license_description:
        records.append((13, license_description))
    if license_info_url:
        records.append((14, license_info_url))
    records.sort(key=lambda pair: pair[0])
    encoded = [(nid, val.encode("utf-16-be")) for nid, val in records]
    str_off = 6 + len(encoded) * 12
    recs = bytearray()
    storage = bytearray()
    for nid, raw in encoded:
        recs.extend(struct.pack(">HHHHHH", 3, 1, 0x0409, nid, len(raw), len(storage)))
        storage.extend(raw)
    name_tbl = struct.pack(">HHH", 0, len(encoded), str_off) + bytes(recs) + bytes(storage)
    pad = (-len(name_tbl)) % 4
    sfnt_hdr = struct.pack(">IHHHH", 0x00010000, 1, 16, 0, 0)
    tbl_dir = struct.pack(">4sIII", b"name", 0, 28, len(name_tbl))
    return sfnt_hdr + tbl_dir + name_tbl + (b"\x00" * pad)


def _build_eot_bytes(
    *,
    family: str,
    subfamily: str,
    version_name: str,
    full_name: str,
    payload: bytes,
    flags: int = 0,
) -> bytes:
    names_blob = bytearray()
    for s in (family, subfamily, version_name, full_name):
        enc = s.encode("utf-16-le")
        names_blob.extend(struct.pack("<H", len(enc)))
        names_blob.extend(enc)
        names_blob.extend(b"\x00\x00")
    fixed_hdr = bytearray(82)
    eot_size = 82 + len(names_blob) + len(payload)
    struct.pack_into("<IIII", fixed_hdr, 0, eot_size, len(payload), 0x00020002, flags)
    fixed_hdr[34:36] = b"LP"
    return bytes(fixed_hdr) + bytes(names_blob) + payload


def _build_minimal_cff(font_name: str = "WBVOOP+FrutigerLTPro-Bold") -> bytes:
    name_b = font_name.encode("latin-1")
    # CFF v1 header (4 bytes): major=1, minor=0, hdrSize=4, offSize=1
    # Name INDEX: count=1, offSize=1, offsets=[1, 1+len(name_b)], data=name_b
    header = bytes([1, 0, 4, 1])
    name_index = struct.pack(">HB", 1, 1) + bytes([1, 1 + len(name_b)]) + name_b
    # Empty Top DICT / String / Global Subr INDEXes so fontTools or stdlib sees valid structure
    empty_idx = struct.pack(">H", 0)
    return header + name_index + empty_idx + empty_idx + empty_idx


def _write_pdf_with_stream_font(
    pdf_path: Path,
    *,
    stream_key: str,
    stream_bytes: bytes,
    base_font: str,
    stream_subtype: str | None = None,
    page_text: str = "Sample PDF body text",
) -> None:
    from pypdf import PdfWriter
    from pypdf.generic import (
        ArrayObject,
        DecodedStreamObject,
        DictionaryObject,
        NameObject,
        NumberObject,
    )

    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)

    f_stream = DecodedStreamObject()
    f_stream.set_data(stream_bytes)
    if stream_subtype:
        f_stream[NameObject("/Subtype")] = NameObject(stream_subtype)
    f_ref = writer._add_object(f_stream)

    desc = DictionaryObject({
        NameObject("/Type"): NameObject("/FontDescriptor"),
        NameObject("/FontName"): NameObject(f"/{base_font}"),
        NameObject("/Flags"): NumberObject(32),
        NameObject("/FontBBox"): ArrayObject([NumberObject(0), NumberObject(-200), NumberObject(1000), NumberObject(800)]),
        NameObject("/ItalicAngle"): NumberObject(0),
        NameObject("/Ascent"): NumberObject(800),
        NameObject("/Descent"): NumberObject(-200),
        NameObject("/CapHeight"): NumberObject(700),
        NameObject("/StemV"): NumberObject(80),
        NameObject(stream_key): f_ref,
    })
    desc_ref = writer._add_object(desc)

    font_dict = DictionaryObject({
        NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/Type1"),
        NameObject("/BaseFont"): NameObject(f"/{base_font}"),
        NameObject("/FontDescriptor"): desc_ref,
    })
    font_ref = writer._add_object(font_dict)

    safe_txt = page_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    content = DecodedStreamObject()
    content.set_data(f"BT /F1 12 Tf 72 720 Td ({safe_txt}) Tj ET".encode("latin-1"))
    c_ref = writer._add_object(content)

    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref}),
    })
    page[NameObject("/Contents")] = c_ref
    with pdf_path.open("wb") as fh:
        writer.write(fh)


# ---------------------------------------------------------------------------
# P0-1: PDF Type 1 / CFF + non-commercial font reference + PPTX EOT .fntdata
# ---------------------------------------------------------------------------


def test_p0_1_pdf_type1_and_cff_embedded_fonts_flow_to_font_inspect(tmp_path: Path) -> None:
    src = tmp_path / "docs"
    src.mkdir()

    type1_bytes = (
        b"%!PS-AdobeFont-1.0: ABCDEF+CMR10 001.000\n"
        b"11 dict begin\n"
        b"/FontInfo 7 dict dup begin\n"
        b"/FullName (Computer Modern Roman 10) readonly def\n"
        b"/FamilyName (Computer Modern) readonly def\n"
        b"/Notice (Copyright (C) 1997 American Mathematical Society.) readonly def\n"
        b"/version (001.000) readonly def\n"
        b"end readonly def\n"
        b"/FontName /ABCDEF+CMR10 def\n"
        b"currentfile eexec\n0000\n"
    )
    _write_pdf_with_stream_font(
        src / "arxiv_paper.pdf",
        stream_key="/FontFile",
        stream_bytes=type1_bytes,
        base_font="ABCDEF+CMR10",
        page_text="Language Models are Few-Shot Learners",
    )

    cff_bytes = _build_minimal_cff("WBVOOP+FrutigerLTPro-Bold")
    _write_pdf_with_stream_font(
        src / "report_cff.pdf",
        stream_key="/FontFile3",
        stream_bytes=cff_bytes,
        base_font="WBVOOP+FrutigerLTPro-Bold",
        stream_subtype="/Type1C",
        page_text="A Report of the Intergovernmental Panel on Climate Change",
    )

    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    summary = ScanEngine(
        detectors=[ArticleInspectionDetector(), FontInspectionDetector(font_db_dir=tmp_path / "empty_fdb")]
    ).run(src, tmp_path / "out", usage)

    assert summary["status"] == "completed"
    assert summary["failure_count"] == 0

    run_dir = Path(summary["run_directory"])
    assets = [json.loads(ln) for ln in (run_dir / "assets.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    findings = [json.loads(ln) for ln in (run_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    assets_by_id = {a["asset_id"]: a for a in assets}

    derived_fonts = [a for a in assets if a["kind"] == "font"]
    assert len(derived_fonts) == 2
    assert any("arxiv_paper.pdf#" in a["path"] and a["metadata"].get("pdf_object_ref") for a in derived_fonts)
    assert any("report_cff.pdf#" in a["path"] and a["metadata"].get("pdf_stream_key") == "/FontFile3" for a in derived_fonts)

    # Non-commercial PDF (arxiv_paper.pdf) must still emit document_embedded_font_reference (low risk)
    arxiv_ref_findings = [
        f for f in findings
        if f["method"] == "document_embedded_font_reference"
        and assets_by_id[f["asset_id"]]["path"] == "arxiv_paper.pdf"
    ]
    assert len(arxiv_ref_findings) == 1
    assert arxiv_ref_findings[0]["risk"] == "low"
    assert arxiv_ref_findings[0]["evidence"]["total_referenced_fonts"] >= 1
    assert arxiv_ref_findings[0]["evidence"]["embedded_font_binary_count"] == 1

    # Downstream font_inspect must succeed without font_parse_failed
    assert not any(f["method"] == "font_file_parse" for f in findings)
    font_findings = [f for f in findings if f["method"] == "font_file_rights_check"]
    assert len(font_findings) == 2
    assert any("Computer Modern" in str(f["candidate"].get("title") or "") for f in font_findings)
    assert any("FrutigerLTPro-Bold" in str(f["candidate"].get("title") or "") for f in font_findings)


def test_p0_1_pdf_subset_ttf_with_stripped_name_table_falls_back_cleanly(tmp_path: Path) -> None:
    """PDF subsetted TrueType streams legally omit the optional SFNT `name` table; font_inspect must not error out."""
    src = tmp_path / "stripped_pdf"
    src.mkdir()
    # Valid SFNT header with 1 dummy `head` table and NO `name` table
    head_tbl = b"\x00" * 54
    sfnt_no_name = (
        struct.pack(">IHHHH", 0x00010000, 1, 16, 0, 0)
        + struct.pack(">4sIII", b"head", 0, 28, len(head_tbl))
        + head_tbl
        + b"\x00\x00"
    )
    _write_pdf_with_stream_font(
        src / "diagram.pdf",
        stream_key="/FontFile2",
        stream_bytes=sfnt_no_name,
        base_font="XYZABC+Arial-BoldMT",
        page_text="Embedded figure text",
    )
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    summary = ScanEngine(
        detectors=[ArticleInspectionDetector(), FontInspectionDetector(font_db_dir=tmp_path / "empty_fdb")]
    ).run(src, tmp_path / "out", usage)
    assert summary["status"] == "completed"
    assert summary["failure_count"] == 0
    run_dir = Path(summary["run_directory"])
    findings = [json.loads(ln) for ln in (run_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert not any(f["method"] == "font_file_parse" for f in findings)
    ff = [f for f in findings if f["method"] == "font_file_rights_check"]
    assert len(ff) == 1
    assert ff[0]["candidate"]["title"] == "Arial-BoldMT"
    assert ff[0]["evidence"]["has_subset_hint"] is True


def test_p0_1_pptx_eot_unwrapped_and_mtx_compressed(tmp_path: Path) -> None:
    src = tmp_path / "decks"
    src.mkdir()
    ttf_raw = _build_minimal_sfnt_ttf(
        family="Lato",
        subfamily="Bold",
        license_description="This Font Software is licensed under the SIL Open Font License, Version 1.1.",
        license_info_url="https://scripts.sil.org/OFL",
    )
    eot_uncompressed = _build_eot_bytes(
        family="Lato",
        subfamily="Bold",
        version_name="Version 2.015",
        full_name="Lato Bold",
        payload=ttf_raw,
        flags=0x0,
    )
    eot_mtx = _build_eot_bytes(
        family="Economica",
        subfamily="Regular",
        version_name="Version 1.101",
        full_name="Economica Regular",
        payload=b"\x03\x00\x68\x30" + b"\x11" * 64,
        flags=0x4,
    )

    unwrapped = unwrap_eot_font_bytes(eot_uncompressed)
    assert unwrapped is not None
    assert unwrapped[1] == ".ttf" and unwrapped[2]["eot_unwrapped"] is True

    pptx_path = src / "deck_with_eot.pptx"
    with zipfile.ZipFile(pptx_path, "w") as zf:
        zf.writestr("ppt/slides/slide1.xml", "<p:sld xmlns:p='http://schemas.openxmlformats.org/presentationml/2006/main' xmlns:a='http://schemas.openxmlformats.org/drawingml/2006/main'><a:p><a:r><a:t>Open Science Deck</a:t></a:r></a:p></p:sld>")
        zf.writestr("ppt/fonts/font1.fntdata", eot_uncompressed)
        zf.writestr("ppt/fonts/font2.fntdata", eot_mtx)

    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    summary = ScanEngine(
        detectors=[ArticleInspectionDetector(), FontInspectionDetector(font_db_dir=tmp_path / "empty_fdb")]
    ).run(src, tmp_path / "out", usage)

    assert summary["status"] == "completed"
    assert summary["failure_count"] == 0
    run_dir = Path(summary["run_directory"])
    assets = [json.loads(ln) for ln in (run_dir / "assets.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    findings = [json.loads(ln) for ln in (run_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]

    derived_fonts = [a for a in assets if a["kind"] == "font"]
    assert len(derived_fonts) == 2
    assert any(a["metadata"].get("eot_unwrapped") is True for a in derived_fonts)
    assert any(a["metadata"].get("eot_compressed") is True for a in derived_fonts)
    assert not any(f["method"] == "font_file_parse" for f in findings)
    titles = {f["candidate"].get("title") for f in findings if f["method"] == "font_file_rights_check"}
    assert "Lato Bold" in titles
    assert "Economica Regular" in titles


# ---------------------------------------------------------------------------
# P0-2: Cargo workspace members = ["."] crash + per-file isolation
# ---------------------------------------------------------------------------


def test_p0_2_cargo_workspace_dot_member_does_not_crash(tmp_path: Path) -> None:
    repo = tmp_path / "ripgrep_like"
    (repo / "fuzz").mkdir(parents=True)
    (repo / "LICENSE-MIT").write_text("The MIT License (MIT)\nPermission is hereby granted, free of charge, furnished to do so, subject to the following conditions.", encoding="utf-8")
    (repo / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\nlicense = "MIT OR Unlicense"\n', encoding="utf-8")
    (repo / "fuzz" / "Cargo.toml").write_text(
        '[package]\nname = "demo-fuzz"\nversion = "0.0.0"\nlicense = "MIT"\n\n[workspace]\nmembers = ["."]\n',
        encoding="utf-8",
    )
    (repo / "fuzz" / "Cargo.lock").write_text(
        'version = 3\n\n[[package]]\nname = "demo-fuzz"\nversion = "0.0.0"\n',
        encoding="utf-8",
    )

    usage = UsageContext(commercial_use="yes", distribution="distribution", modifications="no")
    summary = ScanEngine(detectors=[BuiltinCodeDeclarationDetector()]).run(repo, tmp_path / "out", usage)
    assert summary["status"] == "completed"
    assert summary["failure_count"] == 0


def test_p0_2_lockfile_unexpected_exception_isolated_to_single_file(tmp_path: Path) -> None:
    repo = tmp_path / "isolated_repo"
    repo.mkdir()
    (repo / "LICENSE").write_text("The MIT License\nPermission is hereby granted, free of charge, furnished to do so, subject to the following conditions.", encoding="utf-8")
    (repo / "Cargo.lock").write_text('version = 3\n[[package]]\nname = "a"\nversion = "1.0.0"\n', encoding="utf-8")

    with patch("rights_precheck.detectors.code_declarations.inspect_lockfile", side_effect=RuntimeError("boom")):
        summary = ScanEngine(detectors=[BuiltinCodeDeclarationDetector()]).run(
            repo, tmp_path / "out", UsageContext(commercial_use="yes")
        )
    assert summary["status"] == "completed"
    run_dir = Path(summary["run_directory"])
    findings = [json.loads(ln) for ln in (run_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert any(f["method"] == "lockfile_parse" and "boom" in str(f["evidence"].get("parse_error")) for f in findings)
    assert any(f["method"] == "license_file_declaration" and f["license"]["declared"] == "MIT" for f in findings)


# ---------------------------------------------------------------------------
# P1-1: HTML citation_author + PDF page-1 conservative author heuristic
# ---------------------------------------------------------------------------


def test_p1_1_html_citation_author_and_pdf_page1_heuristic(tmp_path: Path) -> None:
    src = tmp_path / "articles"
    src.mkdir()
    (src / "plos.html").write_text(
        "<html><head>"
        "<title>DMRIntTk Paper</title>"
        '<meta name="citation_author" content="Wenjin Zhang"/>'
        '<meta name="citation_author" content="Wenlong Jie"/>'
        '<meta name="citation_author_institution" content="Central South University"/>'
        '<meta name="citation_reference" content="citation_author=Someone Else;"/>'
        '<link rel="license" href="https://creativecommons.org/licenses/by/4.0/"/>'
        "</head><body><p>Scientific paper text long enough for article analysis and license declaration checks.</p></body></html>",
        encoding="utf-8",
    )

    # Test PDF page-1 heuristic directly on realistic academic & report headers + negative contract
    arxiv_p1 = (
        "Attention Is All You Need\n"
        "Ashish Vaswani∗\n"
        "Google Brain\n"
        "avaswani@google.com\n"
        "Noam Shazeer∗\n"
        "Abstract\n"
        "The dominant sequence transduction models..."
    )
    assert _extract_pdf_page1_authors(arxiv_p1)[:2] == ["Ashish Vaswani", "Noam Shazeer"]

    bert_p1 = (
        "BERT: Pre-training of Deep Bidirectional Transformers for\n"
        "Language Understanding\n"
        "Jacob Devlin Ming-Wei Chang Kenton Lee Kristina Toutanova\n"
        "Google AI Language\n"
        "{jacobdevlin,mingweichang}@google.com\n"
        "Abstract\n"
    )
    assert _extract_pdf_page1_authors(bert_p1) == ["Jacob Devlin", "Ming-Wei Chang", "Kenton Lee", "Kristina Toutanova"]

    ipcc_p1 = "A Report of the Intergovernmental Panel on Climate Change\nCLIMATE CHANGE 2023\nSummary for Policymakers"
    assert _extract_pdf_page1_authors(ipcc_p1) == ["Intergovernmental Panel on Climate Change"]

    # Plain invoice/contract without Abstract/email/byline -> MUST stay empty (0 FP)
    invoice_p1 = "Commercial Invoice\nAcme Corporation\nTotal Amount Due: $5,000\nPayment Terms: Net 30"
    assert _extract_pdf_page1_authors(invoice_p1) == []

    inv = scan_inventory(src, tmp_path / "out")
    ctx = RunContext(usage=UsageContext(), input_root=src, work_dir=tmp_path / "work", network_allowed=False)
    res = ArticleInspectionDetector().detect_workspace(inv.items, ctx)
    plos_f = [f for f in res.findings_by_asset[inv.items[0].asset.asset_id] if f["method"] == "article_license_declaration"][0]
    assert plos_f["candidate"]["author"] == "Wenjin Zhang"
    assert plos_f["evidence"]["authors"] == ["Wenjin Zhang", "Wenlong Jie"]


# ---------------------------------------------------------------------------
# P1-2: CJK font nameID 13/14 normalized into declared, detected stays SHA-256 gated
# ---------------------------------------------------------------------------


def test_p1_2_cjk_font_ofl_declared_normalized_and_sha256_redline_preserved(tmp_path: Path) -> None:
    font_bytes = _build_minimal_sfnt_ttf(
        family="Noto Sans SC",
        subfamily="Regular",
        license_description="This Font Software is licensed under the SIL Open Font License, Version 1.1.",
        license_info_url="http://scripts.sil.org/OFL",
    )
    f_path = tmp_path / "NotoSansSC.ttf"
    f_path.write_bytes(font_bytes)
    cid = "sha256:" + sha256_file(f_path)
    item = InventoryItem(
        asset=Asset(asset_id=make_asset_id("NotoSansSC.ttf", None, cid), content_id=cid, kind="font", path="NotoSansSC.ttf", mime="font/ttf", size=len(font_bytes), source_path="NotoSansSC.ttf"),
        absolute_path=f_path,
    )
    det = FontInspectionDetector(font_db_dir=tmp_path / "empty_cache")
    usage = UsageContext(commercial_use="yes")
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "w", network_allowed=False)
    ev = det.evaluate_with_context(det.detect_workspace([item], ctx), usage)
    finding = ev.findings_by_asset[item.asset.asset_id][0]
    assert finding["license"]["declared"] == "OFL-1.1"
    assert finding["evidence"]["name_table_license_spdx"] == "OFL-1.1"
    assert finding["license"]["detected"] is None
    assert finding["license"]["concluded"] is None
    assert finding["status"] == "candidate_match"
    assert finding["risk"] == "medium"

    # Mixed OFL + personal-use-only tampering must NOT normalize to OFL-1.1
    tampered_bytes = _build_minimal_sfnt_ttf(
        family="FakeFreeFont",
        license_description="SIL Open Font License 1.1 - For personal use only",
    )
    t_path = tmp_path / "FakeFree.ttf"
    t_path.write_bytes(tampered_bytes)
    t_cid = "sha256:" + sha256_file(t_path)
    t_item = InventoryItem(
        asset=Asset(asset_id=make_asset_id("FakeFree.ttf", None, t_cid), content_id=t_cid, kind="font", path="FakeFree.ttf", mime="font/ttf", size=len(tampered_bytes), source_path="FakeFree.ttf"),
        absolute_path=t_path,
    )
    t_ev = det.evaluate_with_context(det.detect_workspace([t_item], ctx), usage)
    t_finding = t_ev.findings_by_asset[t_item.asset.asset_id][0]
    assert t_finding["status"] == "confirmed_conflict"
    assert t_finding["license"]["declared"] != "OFL-1.1"


# ---------------------------------------------------------------------------
# P1-3: StockPhoto contextual watermark & low-res thumbnail boundary
# ---------------------------------------------------------------------------


def test_p1_3_stockphoto_contextual_match_and_low_res_limit(tmp_path: Path) -> None:
    boxes_pos = [
        {"text": "stockphoto", "conf": 0.999, "cx": 0.35, "cy": 0.73, "w_norm": 0.18, "h_norm": 0.05},
        {"text": "Credit: Fabrice Ram", "conf": 0.999, "cx": 0.34, "cy": 0.78, "w_norm": 0.20, "h_norm": 0.03},
        {"text": "2025081301", "conf": 0.999, "cx": 0.94, "cy": 0.96, "w_norm": 0.08, "h_norm": 0.02},
    ]
    hits = _match_watermarks_in_boxes(boxes_pos, angle=0)
    assert any(h["agency_id"] == "stockphoto" for h in hits)

    # Bare "stock photo" without Credit / ID / © / repetition must NOT false-trigger
    boxes_neg = [
        {"text": "Choose a stock photo for your blog", "conf": 0.95, "cx": 0.5, "cy": 0.5, "w_norm": 0.5, "h_norm": 0.05},
    ]
    assert _match_watermarks_in_boxes(boxes_neg, angle=0) == []

    # Low-res thumbnail (120x90) returns low_resolution_ocr_limit without false watermark hit
    thumb = tmp_path / "thumb.png"
    img = Image.new("RGB", (120, 90), (100, 120, 140))
    for x in range(120):
        img.putpixel((x, 45), (255, 255, 255))
    img.save(thumb)
    wm_res = detect_stock_watermark_offline(thumb)
    assert wm_res["detected"] is False
    assert wm_res.get("low_resolution_ocr_limit") is True


# ---------------------------------------------------------------------------
# P1-4: Paced poetry recitation speech classification & ASR failure None
# ---------------------------------------------------------------------------


def test_p1_4_poetry_recitation_spoken_prose_and_asr_error_distinction(tmp_path: Path) -> None:
    poetry_segs = [
        {"start_ms": 0, "end_ms": 4000, "text": "In Flanders Fields, by John McCrae,", "avg_logprob": -0.41},
        {"start_ms": 4000, "end_ms": 8000, "text": "Read for LibriVox.org by Greg Giordano,", "avg_logprob": -0.40},
        {"start_ms": 8000, "end_ms": 12000, "text": "In Flanders Fields, the poppies blow,", "avg_logprob": -0.39},
        {"start_ms": 12000, "end_ms": 16000, "text": "between the crosses, row on row,", "avg_logprob": -0.38},
        {"start_ms": 16000, "end_ms": 20000, "text": "that mark our place, and in the sky.", "avg_logprob": -0.37},
        {"start_ms": 20000, "end_ms": 24000, "text": "The larks, still bravely singing, fly.", "avg_logprob": -0.36},
        {"start_ms": 24000, "end_ms": 28000, "text": "Scarce heard amid the guns below.", "avg_logprob": -0.39},
        {"start_ms": 28000, "end_ms": 32000, "text": "Short days ago we lived, felt dawn,", "avg_logprob": -0.35},
        {"start_ms": 32000, "end_ms": 36000, "text": "Loved and were loved, and now we lie,", "avg_logprob": -0.36},
        {"start_ms": 36000, "end_ms": 40000, "text": "Take up our quarrel with the foe.", "avg_logprob": -0.40},
        {"start_ms": 40000, "end_ms": 44000, "text": "End of poem, public domain recording.", "avg_logprob": -0.42},
    ]
    assert _looks_like_spoken_prose(poetry_segs) is True

    # Singing with low logprob must remain False
    singing = [{**s, "avg_logprob": -0.58} for s in poetry_segs]
    assert _looks_like_spoken_prose(singing) is False

    # When ASR is unavailable/errored, likely_spoken_prose should be None (not False)
    wav_p = tmp_path / "sample.wav"
    with wave.open(str(wav_p), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(16000)
        wf.writeframes(b"\x00\x00" * 16000)
    cid = "sha256:" + sha256_file(wav_p)
    item = InventoryItem(
        asset=Asset(asset_id=make_asset_id("sample.wav", None, cid), content_id=cid, kind="audio", path="sample.wav", mime="audio/wav", size=wav_p.stat().st_size, source_path="sample.wav"),
        absolute_path=wav_p,
    )
    det = AudioInspectionDetector()
    ctx = RunContext(usage=UsageContext(), input_root=tmp_path, work_dir=tmp_path / "w", network_allowed=False)
    with patch("rights_precheck.detectors.audio_inspect.transcribe_audio_offline", return_value={"engine": "faster-whisper", "status": "error", "segments": []}):
        res = det.detect_workspace([item], ctx)
    f = next(x for x in res.findings_by_asset[item.asset.asset_id] if x["method"] == "audio_rights_precheck")
    assert f["evidence"]["likely_spoken_prose"] is None


# ---------------------------------------------------------------------------
# P2-1: Video 0-sample empty audio track must not emit derived audio
# ---------------------------------------------------------------------------


def test_p2_1_wav_zero_samples_helper(tmp_path: Path) -> None:
    empty_wav = tmp_path / "empty.wav"
    with wave.open(str(empty_wav), "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(44100)
        wf.writeframes(b"")
    assert _wav_has_zero_samples(empty_wav) is True

    non_empty = tmp_path / "tone.wav"
    with wave.open(str(non_empty), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(44100)
        wf.writeframes(b"\x01\x00" * 100)
    assert _wav_has_zero_samples(non_empty) is False


# ---------------------------------------------------------------------------
# P2-2: Versionless CC warning without fabricating 4.0
# ---------------------------------------------------------------------------


def test_p2_2_versionless_cc_warning_does_not_fabricate_version() -> None:
    assert is_versionless_cc_expression("CC-BY") is True
    assert is_versionless_cc_expression("CC-BY-SA") is True
    assert is_versionless_cc_expression("CC-BY-4.0") is False
    assert is_versionless_cc_expression("CC-BY-SA-4.0") is False
    assert is_versionless_cc_expression("CC0-1.0") is False

    tpl = {
        "method": "article_license_declaration",
        "license": {"declared": "CC-BY-SA", "detected": None, "concluded": None, "conditions": [], "scope_checked": False},
        "evidence": {},
    }
    out = normalize_license_fields(tpl, UsageContext(commercial_use="yes"), source_kind="article_declaration")
    assert out["license"]["declared"] == "CC-BY-SA"
    assert out["evidence"].get("license_version_unspecified") is True
    assert any("版本号" in m for m in out["missing_evidence"])


# ---------------------------------------------------------------------------
# P2-3 & P2-4: EXIF Make/Model & C2PA multi-format / tampered coverage
# ---------------------------------------------------------------------------


def test_p2_3_and_p2_4_exif_make_model_and_c2pa_variants(tmp_path: Path) -> None:
    jpg = tmp_path / "canon_shot.jpg"
    im = Image.new("RGB", (120, 90), (80, 100, 120))
    exif = im.getexif()
    exif[271] = "Canon"
    exif[272] = "Canon EOS 5DS R"
    exif[315] = "Diego Delso"
    exif[33432] = "CC-BY-SA"
    im.save(jpg, format="JPEG", exif=exif.tobytes())

    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    summary = ScanEngine(detectors=[ImageInspectionDetector()]).run(tmp_path, tmp_path / "out", usage)
    run_dir = Path(summary["run_directory"])
    findings = [json.loads(ln) for ln in (run_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    meta_f = next(f for f in findings if f["method"] == "image_metadata_and_rights")
    fields = meta_f["evidence"]["metadata_fields"]
    assert fields.get("exif:make") == "Canon"
    assert fields.get("exif:model") == "Canon EOS 5DS R"
    assert meta_f["evidence"].get("license_version_unspecified") is True
    assert meta_f["evidence"].get("c2pa_scope") == "offline_manifest_presence_and_structure_only"

    # C2PA multi-format presence/absence/tamper tests
    # 1. PNG with caBX chunk -> present=True
    png_c2pa = tmp_path / "signed.png"
    buf = io.BytesIO()
    Image.new("RGB", (32, 32), (10, 20, 30)).save(buf, format="PNG")
    raw_png = buf.getvalue()
    cabx_chunk = struct.pack(">I4s", 4, b"caBX") + b"jumb" + struct.pack(">I", 0)
    png_c2pa.write_bytes(raw_png[:-12] + cabx_chunk + raw_png[-12:])
    assert _detect_c2pa_jumbf_builtin(png_c2pa)["present"] is True

    # 2. WebP with C2PA chunk -> present=True
    webp_c2pa = tmp_path / "signed.webp"
    c2pa_chunk = b"C2PA" + struct.pack("<I", 4) + b"jumb"
    webp_c2pa.write_bytes(b"RIFF" + struct.pack("<I", 4 + len(c2pa_chunk)) + b"WEBP" + c2pa_chunk)
    assert _detect_c2pa_jumbf_builtin(webp_c2pa)["present"] is True

    # 3. Stripped JPEG (no APP11 JUMBF) -> present=False
    assert _detect_c2pa_jumbf_builtin(jpg)["present"] is False

    # 4. Tampered C2PA via c2patool validation_status mismatch -> validation_errors_offline
    tampered_json = json.dumps({
        "active_manifest": "urn:uuid:1234",
        "manifests": {"urn:uuid:1234": {}},
        "validation_status": [{"code": "assertion.dataHash.mismatch"}],
    })
    fake_cli = type("Res", (), {"timed_out": False, "returncode": 0, "stdout": tampered_json, "stderr": ""})()
    with patch("rights_precheck.detectors.image_inspect.run_cli", return_value=fake_cli):
        c2pa_res = _check_c2pa(jpg, "c2patool", work_dir=tmp_path)
    assert c2pa_res is not None
    assert c2pa_res["present"] is True
    assert c2pa_res["status"] == "validation_errors_offline"
    assert "assertion.dataHash.mismatch" in c2pa_res["validation_errors"]


# ---------------------------------------------------------------------------
# P2-7: htop COPYING ScanCode redundant bare GPL-1.0-or-later pruning
# ---------------------------------------------------------------------------


def test_p2_7_scancode_prunes_bare_gpl1_noise_while_keeping_real_exception(tmp_path: Path) -> None:
    copying = tmp_path / "COPYING"
    copying.write_text("GNU GENERAL PUBLIC LICENSE Version 2\nAppendix 2: Special exception concerning PLPA\n", encoding="utf-8")
    cid = "sha256:" + sha256_file(copying)
    item = InventoryItem(
        asset=Asset(asset_id=make_asset_id("COPYING", None, cid), content_id=cid, kind="text", path="COPYING", mime="text/plain", size=copying.stat().st_size, source_path="COPYING", metadata={"license_artifact": True}),
        absolute_path=copying,
    )
    payload = {
        "headers": [{"tool_version": "32.0.0"}],
        "files": [{
            "type": "file",
            "path": "COPYING",
            "detected_license_expression_spdx": "GPL-2.0-only AND (LicenseRef-scancode-generic-exception AND GPL-1.0-or-later)",
            "license_detections": [{
                "matches": [
                    {"license_expression_spdx": "GPL-2.0-only", "score": 100.0, "start_line": 1, "end_line": 339, "rule_identifier": "gpl-2.0_1021.RULE", "matched_text": "GNU GENERAL PUBLIC LICENSE Version 2", "from_file": "COPYING"},
                    {"license_expression_spdx": "GPL-1.0-or-later", "score": 100.0, "start_line": 349, "end_line": 349, "rule_identifier": "gpl_bare_gnu_gpl.RULE", "matched_text": "GNU GPL", "from_file": "COPYING"},
                    {"license_expression_spdx": "LicenseRef-scancode-generic-exception", "score": 99.0, "start_line": 349, "end_line": 355, "rule_identifier": "license-intro_8.RULE", "matched_text": "As a special exception to the GNU GPL", "from_file": "COPYING"},
                ],
            }],
        }],
    }
    res = ScanCodeDetector().parse_scancode_payload(payload, [item], tmp_path.name)
    f = res.findings_by_asset[item.asset.asset_id][0]
    assert f["license"]["detected"] == "GPL-2.0-only AND LicenseRef-scancode-generic-exception"
    assert f["evidence"]["raw_detected_license_expression"] == "GPL-2.0-only AND (LicenseRef-scancode-generic-exception AND GPL-1.0-or-later)"
