"""End-to-end tests for v0.3.0 upgrades:
1. Offline commercial stock-photo watermark & agency metadata detection
2. Scanned image-only PDF auto-OCR recovery (inline license + reference-corpus similarity)
3. Embedded font binary extraction from DOCX (.odttf GUID XOR), PPTX, and PDF (/FontFile2) -> font_inspect
4. Maven, Gradle, NuGet, SwiftPM, and CocoaPods offline lockfiles + CycloneDX PURLs + ScanCode guard
5. Idempotent PR comment CLI (`pr-comment`) and GitHub Actions PR workflow template
"""
from __future__ import annotations

import io
import json
from pathlib import Path
import re
import struct
import subprocess
import zipfile
import zlib

import numpy as np
from PIL import Image, ImageDraw, ImageFont, PngImagePlugin
import pytest

from rights_precheck import cli
from rights_precheck.detectors.article_extract import ArticleInspectionDetector
from rights_precheck.detectors.article_similarity import ArticleSimilarityDetector
from rights_precheck.detectors.base import AvailabilityResult, RunContext
from rights_precheck.detectors.code_declarations import BuiltinCodeDeclarationDetector
from rights_precheck.detectors.font_inspect import FontInspectionDetector
from rights_precheck.detectors.image_inspect import ImageInspectionDetector
from rights_precheck.detectors.office_pdf_extract import deobfuscate_odttf_bytes
from rights_precheck.detectors.scancode import ScanCodeDetector
from rights_precheck.engine import ScanEngine
from rights_precheck.exports import build_cyclonedx_document, build_pr_comment_markdown
from rights_precheck.governance import WaiverEntry, WaiverRegistry
from rights_precheck.inventory import resolve_git_changed_paths, scan_inventory, sha256_file
from rights_precheck.ledger import RightsLedger
from rights_precheck.models import UsageContext


def _find_test_cjk_font() -> Path | None:
    candidates = [
        Path("C:/Windows/Fonts/msyh.ttc"),
        Path("C:/Windows/Fonts/simhei.ttf"),
        Path("C:/Windows/Fonts/simsun.ttc"),
        Path("C:/Windows/Fonts/NotoSansSC-VF.ttf"),
        Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"),
        Path("/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc"),
        Path("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc"),
        Path("/System/Library/Fonts/PingFang.ttc"),
    ]
    for fp in candidates:
        if fp.is_file():
            return fp
    return None


def _load_test_font(size: int = 36, *, prefer_cjk: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates: list[Path] = []
    if prefer_cjk:
        cjk = _find_test_cjk_font()
        if cjk is not None:
            candidates.append(cjk)
    candidates.extend([
        Path("C:/Windows/Fonts/arialbd.ttf"),
        Path("C:/Windows/Fonts/arial.ttf"),
        Path("C:/Windows/Fonts/DejaVuSans.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        Path("/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
        Path("/System/Library/Fonts/Supplemental/Arial.ttf"),
    ])
    for fp in candidates:
        if fp.is_file():
            try:
                return ImageFont.truetype(str(fp), size)
            except Exception:
                continue
    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        return ImageFont.load_default()


def _make_textured_photo(width: int = 640, height: int = 420) -> Image.Image:
    """Create a deterministic non-uniform photo-like textured RGB image."""
    rng = np.random.default_rng(42)
    y = np.linspace(40, 170, height, dtype=np.float32)[:, None]
    x = np.linspace(30, 150, width, dtype=np.float32)[None, :]
    r = np.clip(y * 0.7 + x * 0.4 + rng.normal(0, 10, (height, width)), 0, 255).astype(np.uint8)
    g = np.clip(y * 0.5 + (200 - x) * 0.4 + rng.normal(0, 10, (height, width)), 0, 255).astype(np.uint8)
    b = np.clip((210 - y) * 0.6 + x * 0.3 + rng.normal(0, 10, (height, width)), 0, 255).astype(np.uint8)
    return Image.fromarray(np.stack([r, g, b], axis=-1))


def _stamp_watermark(
    base: Image.Image,
    text: str,
    *,
    angle: float = 0.0,
    opacity: int = 115,
    font_size: int = 38,
    prefer_cjk: bool = False,
    banner_bottom: bool = False,
) -> Image.Image:
    rgba = base.convert("RGBA")
    font = _load_test_font(font_size, prefer_cjk=prefer_cjk)
    if banner_bottom:
        overlay = Image.new("RGBA", rgba.size, (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)
        bar_h = 68
        draw.rectangle([0, rgba.height - bar_h, rgba.width, rgba.height], fill=(20, 20, 20, 185))
        draw.text((28, rgba.height - bar_h + 14), text, font=font, fill=(255, 255, 255, 235))
        return Image.alpha_composite(rgba, overlay).convert("RGB")

    # Tiled rotated watermark layer
    diag = int((rgba.width**2 + rgba.height**2) ** 0.5) + 120
    layer = Image.new("RGBA", (diag, diag), (0, 0, 0, 0))
    draw = ImageDraw.Draw(layer)
    for yy in range(40, diag, 130):
        for xx in range(20, diag, 340):
            draw.text((xx, yy), text, font=font, fill=(255, 255, 255, opacity))
    rotated = layer.rotate(angle, resample=Image.Resampling.BICUBIC)
    left = (rotated.width - rgba.width) // 2
    top = (rotated.height - rgba.height) // 2
    cropped = rotated.crop((left, top, left + rgba.width, top + rgba.height))
    return Image.alpha_composite(rgba, cropped).convert("RGB")


def _png_with_text_chunks(img: Image.Image, chunks: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    raw = buf.getvalue()
    inserted = bytearray()
    for key, value in chunks.items():
        payload = key.encode("latin-1") + b"\x00" + value.encode("latin-1")
        crc = zlib.crc32(b"tEXt" + payload) & 0xFFFFFFFF
        inserted.extend(struct.pack(">I4s", len(payload), b"tEXt") + payload + struct.pack(">I", crc))
    return raw[:-12] + bytes(inserted) + raw[-12:]


def _build_minimal_sfnt_ttf(
    *,
    family: str,
    subfamily: str = "Regular",
    manufacturer: str | None = None,
    copyright_text: str | None = None,
    version: str = "Version 1.000",
) -> bytes:
    records_spec: list[tuple[int, str]] = [
        (1, family),
        (2, subfamily),
        (4, f"{family} {subfamily}".strip()),
        (5, version),
        (6, re.sub(r"\s+", "", family) + f"-{subfamily}"),
    ]
    if copyright_text:
        records_spec.append((0, copyright_text))
    if manufacturer:
        records_spec.append((8, manufacturer))
    records_spec.sort(key=lambda item: item[0])

    encoded = [(nid, val.encode("utf-16-be")) for nid, val in records_spec]
    string_offset = 6 + len(encoded) * 12
    entries = bytearray()
    storage = bytearray()
    for nid, raw in encoded:
        entries.extend(struct.pack(">HHHHHH", 3, 1, 0x0409, nid, len(raw), len(storage)))
        storage.extend(raw)
    name_table = struct.pack(">HHH", 0, len(encoded), string_offset) + bytes(entries) + bytes(storage)
    pad = (-len(name_table)) % 4
    sfnt_header = struct.pack(">IHHHH", 0x00010000, 1, 16, 0, 0)
    table_dir = struct.pack(">4sIII", b"name", 0, 28, len(name_table))
    return sfnt_header + table_dir + name_table + (b"\x00" * pad)


def _obfuscate_odttf_bytes(sfnt_bytes: bytes, guid_str: str) -> bytes:
    """Apply ISO/IEC 29500-2 §14.2.9.1 GUID XOR obfuscation to first 32 bytes."""
    compact = re.sub(r"[^0-9A-Fa-f]", "", guid_str)
    key_bytes = bytes.fromhex(compact)
    buf = bytearray(sfnt_bytes)
    for i in range(32):
        buf[i] ^= key_bytes[15 - (i % 16)]
    return bytes(buf)


def _write_pdf_with_embedded_font(pdf_path: Path, ttf_bytes: bytes, base_font: str = "ABCDEF+DemoFoundrySans") -> None:
    """Write a standards-compliant PDF with a real /FontDescriptor -> /FontFile2 TTF stream via pypdf."""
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

    font_stream = DecodedStreamObject()
    font_stream.set_data(ttf_bytes)
    font_stream[NameObject("/Length1")] = NumberObject(len(ttf_bytes))
    font_stream_ref = writer._add_object(font_stream)

    descriptor = DictionaryObject({
        NameObject("/Type"): NameObject("/FontDescriptor"),
        NameObject("/FontName"): NameObject(f"/{base_font}"),
        NameObject("/Flags"): NumberObject(32),
        NameObject("/FontBBox"): ArrayObject([NumberObject(0), NumberObject(-200), NumberObject(1000), NumberObject(800)]),
        NameObject("/ItalicAngle"): NumberObject(0),
        NameObject("/Ascent"): NumberObject(800),
        NameObject("/Descent"): NumberObject(-200),
        NameObject("/CapHeight"): NumberObject(700),
        NameObject("/StemV"): NumberObject(80),
        NameObject("/FontFile2"): font_stream_ref,
    })
    descriptor_ref = writer._add_object(descriptor)

    font_dict = DictionaryObject({
        NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/TrueType"),
        NameObject("/BaseFont"): NameObject(f"/{base_font}"),
        NameObject("/FontDescriptor"): descriptor_ref,
    })
    font_ref = writer._add_object(font_dict)

    content_stream = DecodedStreamObject()
    content_stream.set_data(b"BT /F1 14 Tf 72 720 Td (Quarterly Design Review Document) Tj ET")
    content_ref = writer._add_object(content_stream)

    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref}),
    })
    page[NameObject("/Contents")] = content_ref

    with pdf_path.open("wb") as fh:
        writer.write(fh)


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(cwd), check=True, capture_output=True, text=True)


# ---------------------------------------------------------------------------
# 1. Commercial stock-photo watermark detection (pixel + metadata + ledger)
# ---------------------------------------------------------------------------


def test_v030_stock_watermark_detection_and_ledger_semantics(tmp_path: Path) -> None:
    media = tmp_path / "media"
    media.mkdir()
    base = _make_textured_photo(680, 440)

    clean_p = media / "clean_photo.png"
    base.save(clean_p, format="PNG")

    vcg_p = media / "vcg_preview.png"
    _stamp_watermark(base, "视觉中国 VCG.COM", angle=35.0, opacity=125, font_size=36, prefer_cjk=True).save(vcg_p, format="PNG")

    shutter_p = media / "shutterstock_preview.png"
    _stamp_watermark(base, "shutterstock.com", angle=-35.0, opacity=125, font_size=38, prefer_cjk=False).save(shutter_p, format="PNG")

    pic58_p = media / "58pic_banner.png"
    _stamp_watermark(base, "千图网 58pic.com", banner_bottom=True, font_size=34, prefer_cjk=True).save(pic58_p, format="PNG")

    meta_only_p = media / "getty_meta_only.png"
    meta_only_p.write_bytes(_png_with_text_chunks(base, {"Credit": "Getty Images / Staff Photographer"}))

    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    res_no_ledger = ScanEngine(detectors=[ImageInspectionDetector()]).run(media, tmp_path / "out_no_ledger", usage)
    findings = [
        json.loads(ln)
        for ln in (Path(res_no_ledger["run_directory"]) / "findings.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assets = {
        a["asset_id"]: a["path"]
        for a in (
            json.loads(ln)
            for ln in (Path(res_no_ledger["run_directory"]) / "assets.jsonl").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        )
    }
    wm_by_path = {
        assets[f["asset_id"]]: f
        for f in findings
        if f.get("method") == "image_stock_watermark"
    }

    assert "clean_photo.png" not in wm_by_path
    for fn in ("vcg_preview.png", "shutterstock_preview.png", "58pic_banner.png"):
        assert fn in wm_by_path, f"Expected stock watermark hit for {fn}, got keys={list(wm_by_path)}"
        wf = wm_by_path[fn]
        assert wf["status"] == "confirmed_conflict"
        assert wf["risk"] == "high"
        assert wf["evidence"]["watermark_pixel_detected"] is True

    assert "getty_meta_only.png" in wm_by_path
    mf = wm_by_path["getty_meta_only.png"]
    assert mf["evidence"]["watermark_pixel_detected"] is False
    assert mf["status"] == "candidate_match"
    assert mf["risk"] == "medium"

    # With exact SHA-256 paid ledger covering commercial/public usage:
    # - Pixel watermarked preview STILL alerts medium (watermarked_preview_replace_with_master)!
    # - Metadata-only stock image clears to verified_license / low!
    ledger_file = tmp_path / "ledger.json"
    ledger_file.write_text(
        json.dumps([
            {
                "sha256": sha256_file(shutter_p),
                "license": "Shutterstock Standard Commercial",
                "source_url": "https://www.shutterstock.com/image-photo/123456",
                "commercial_ok": True,
                "platforms": ["all"],
                "regions": ["global"],
            },
            {
                "sha256": sha256_file(meta_only_p),
                "license": "Getty Images Royalty-Free Commercial",
                "source_url": "https://www.gettyimages.com/detail/photo/999999",
                "commercial_ok": True,
                "platforms": ["all"],
                "regions": ["global"],
            },
        ]),
        encoding="utf-8",
    )
    ledger = RightsLedger.from_file(ledger_file)
    res_with_ledger = ScanEngine(detectors=[ImageInspectionDetector(rights_ledger=ledger)]).run(
        media, tmp_path / "out_with_ledger", usage
    )
    findings_l = [
        json.loads(ln)
        for ln in (Path(res_with_ledger["run_directory"]) / "findings.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assets_l = {
        a["asset_id"]: a["path"]
        for a in (
            json.loads(ln)
            for ln in (Path(res_with_ledger["run_directory"]) / "assets.jsonl").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        )
    }
    wm_l = {assets_l[f["asset_id"]]: f for f in findings_l if f.get("method") == "image_stock_watermark"}
    assert wm_l["shutterstock_preview.png"]["status"] == "candidate_match"
    assert wm_l["shutterstock_preview.png"]["risk"] == "medium"
    assert "watermarked_preview_replace_with_master" in wm_l["shutterstock_preview.png"]["license"]["conditions"]
    assert wm_l["getty_meta_only.png"]["status"] == "verified_license"
    assert wm_l["getty_meta_only.png"]["risk"] == "low"


# ---------------------------------------------------------------------------
# 2. Scanned image-only PDF auto-OCR -> inline license + reference similarity
# ---------------------------------------------------------------------------


def test_v030_scanned_image_only_pdf_auto_ocr_license_and_similarity(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    ref_dir = tmp_path / "refs"
    ref_dir.mkdir()

    shared_paragraph = (
        "Quantum photonic interconnects enable deterministic latency across distributed "
        "regional computing clusters without thermal throttling during peak telemetry bursts. "
        "Independent benchmark laboratories verified sustained throughput across forty nodes."
    )
    (ref_dir / "source_paper.txt").write_text(
        shared_paragraph + "\nCopyright 2025 Original Research Lab. All Rights Reserved.\n",
        encoding="utf-8",
    )

    # Render an image-only scanned page (NO PDF text layer at all!)
    canvas = Image.new("RGB", (1100, 760), (255, 255, 255))
    draw = ImageDraw.Draw(canvas)
    font = _load_test_font(28, prefer_cjk=False)
    lines = [
        "Quarterly Photonic Systems Report",
        "Copyright 2025 Original Research Lab. All Rights Reserved.",
        "",
        "Quantum photonic interconnects enable deterministic latency across",
        "distributed regional computing clusters without thermal throttling",
        "during peak telemetry bursts. Independent benchmark laboratories",
        "verified sustained throughput across forty nodes.",
    ]
    y = 70
    for ln in lines:
        draw.text((60, y), ln, font=font, fill=(15, 15, 15))
        y += 52
    scanned_pdf = workspace / "scanned_report.pdf"
    canvas.save(scanned_pdf, format="PDF", resolution=150.0)

    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    res = ScanEngine(
        detectors=[ArticleInspectionDetector(), ArticleSimilarityDetector(reference_corpus=ref_dir)],
    ).run(workspace, tmp_path / "out_pdf", usage)

    findings = [
        json.loads(ln)
        for ln in (Path(res["run_directory"]) / "findings.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    inspect_f = [f for f in findings if f.get("method") == "article_license_declaration"]
    assert inspect_f, f"Expected article_license_declaration finding, got {findings}"
    assert inspect_f[0]["risk"] == "high"
    assert inspect_f[0]["status"] in {"confirmed_conflict", "needs_information"}
    assert "All Rights Reserved" in str(inspect_f[0]["license"].get("declared") or "")
    assert "rapidocr" in str(inspect_f[0]["evidence"].get("extractor_tool") or "")

    sim_f = [f for f in findings if f.get("method") == "article_text_similarity"]
    assert sim_f, f"Expected article_text_similarity hit from OCR-recovered scanned PDF text; findings={findings}"
    assert sim_f[0]["status"] == "candidate_match"
    assert sim_f[0]["risk"] == "medium"


# ---------------------------------------------------------------------------
# 3. Embedded font extraction from DOCX (.odttf XOR), PPTX, and PDF -> font_inspect
# ---------------------------------------------------------------------------


def test_v030_embedded_font_extraction_docx_odttf_pptx_pdf_to_font_inspect(tmp_path: Path) -> None:
    ws = tmp_path / "docs"
    ws.mkdir()

    commercial_ttf = _build_minimal_sfnt_ttf(
        family="DemoFoundry Sans",
        manufacturer="The Font Bureau, Inc.",
        copyright_text="Copyright 2026 The Font Bureau, Inc. All Rights Reserved.",
    )
    guid = "{A1B2C3D4-E5F6-4789-ABCD-0123456789EF}"
    odttf_bytes = _obfuscate_odttf_bytes(commercial_ttf, guid)
    assert deobfuscate_odttf_bytes(odttf_bytes, guid) == commercial_ttf

    # 3a. DOCX with ISO/IEC 29500-2 §14.2.9.1 XOR-obfuscated .odttf embedded font
    docx_p = ws / "brochure.docx"
    with zipfile.ZipFile(docx_p, "w") as zf:
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>Marketing Brochure Body Copy</w:t></w:r></w:p></w:body></w:document>",
        )
        zf.writestr(
            "word/fontTable.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:fonts xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<w:font w:name="DemoFoundry Sans">'
            f'<w:embedRegular r:id="rIdFont1" w:fontKey="{guid}"/>'
            "</w:font></w:fonts>",
        )
        zf.writestr(
            "word/_rels/fontTable.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rIdFont1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/font" '
            'Target="fonts/font1.odttf"/>'
            "</Relationships>",
        )
        zf.writestr("word/fonts/font1.odttf", odttf_bytes)

    # 3b. PPTX with plain embedded .ttf font
    pptx_p = ws / "deck.pptx"
    with zipfile.ZipFile(pptx_p, "w") as zf:
        zf.writestr(
            "ppt/slides/slide1.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            "<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Product Launch Slide</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>",
        )
        zf.writestr("ppt/fonts/demo_foundry.ttf", commercial_ttf)

    # 3c. PDF with embedded /FontFile2 TTF stream
    pdf_p = ws / "flyer.pdf"
    _write_pdf_with_embedded_font(pdf_p, commercial_ttf, base_font="ABCDEF+DemoFoundrySans")

    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    res = ScanEngine(detectors=[ArticleInspectionDetector(), FontInspectionDetector()]).run(
        ws, tmp_path / "out_fonts", usage
    )

    assets = [
        json.loads(ln)
        for ln in (Path(res["run_directory"]) / "assets.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assets_by_id = {a["asset_id"]: a for a in assets}
    derived_fonts = [a for a in assets if a["kind"] == "font" and a.get("parent_asset_id")]
    parent_paths = {assets_by_id[a["parent_asset_id"]]["path"] for a in derived_fonts}
    assert parent_paths == {"brochure.docx", "deck.pptx", "flyer.pdf"}

    findings = [
        json.loads(ln)
        for ln in (Path(res["run_directory"]) / "findings.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    font_findings = [f for f in findings if f.get("method") == "font_file_rights_check"]
    assert len(font_findings) == 3
    for ff in font_findings:
        assert ff["risk"] == "high"
        assert ff["evidence"]["commercial_foundry_hit"] is True
        assert "The Font Bureau" in str(ff["evidence"]["name_table_summary"].get("manufacturer") or "")


# ---------------------------------------------------------------------------
# 4. Maven, Gradle, NuGet, SwiftPM, CocoaPods lockfiles + CycloneDX + ScanCode
# ---------------------------------------------------------------------------


def test_v030_maven_gradle_nuget_swift_cocoapods_lockfiles_and_purl_exports(tmp_path: Path) -> None:
    repo = tmp_path / "enterprise_polyglot"
    repo.mkdir()
    (repo / "LICENSE").write_text(
        "Apache License\nVersion 2.0, January 2004\nhttp://www.apache.org/licenses/\n",
        encoding="utf-8",
    )

    # Maven pom.xml
    (repo / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>com.acme</groupId>
  <artifactId>payments-api</artifactId>
  <version>2.1.0</version>
  <licenses>
    <license>
      <name>Apache License, Version 2.0</name>
      <url>https://www.apache.org/licenses/LICENSE-2.0</url>
    </license>
  </licenses>
  <dependencies>
    <dependency>
      <groupId>org.bad</groupId>
      <artifactId>agpl-lib</artifactId>
      <version>2.0.0</version>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )

    # Gradle lockfile + verification-metadata.xml + workspace-local vendor/maven POM (AGPL-3.0-only)
    agpl_pom_dir = repo / "vendor" / "maven" / "org" / "bad" / "agpl-lib" / "2.0.0"
    agpl_pom_dir.mkdir(parents=True)
    (agpl_pom_dir / "agpl-lib-2.0.0.pom").write_text(
        "<project><licenses><license><name>GNU Affero General Public License v3.0</name></license></licenses></project>",
        encoding="utf-8",
    )
    (repo / "gradle.lockfile").write_text(
        "# Gradle lockfile\n"
        "org.bad:agpl-lib:2.0.0=compileClasspath,runtimeClasspath\n"
        "empty=\n",
        encoding="utf-8",
    )
    (repo / "gradle").mkdir()
    (repo / "gradle" / "verification-metadata.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<verification-metadata xmlns="https://schema.gradle.org/dependency-verification">
  <components>
    <component group="org.bad" name="agpl-lib" version="2.0.0"/>
  </components>
</verification-metadata>
""",
        encoding="utf-8",
    )

    # .NET / NuGet packages.lock.json + workspace-local packages/.../*.nuspec (CC-BY-NC-4.0)
    nuget_dir = repo / "packages" / "nc.widget" / "1.5.0"
    nuget_dir.mkdir(parents=True)
    (nuget_dir / "nc.widget.nuspec").write_text(
        '<package><metadata><id>NC.Widget</id><version>1.5.0</version>'
        '<license type="expression">CC-BY-NC-4.0</license></metadata></package>',
        encoding="utf-8",
    )
    (repo / "packages.lock.json").write_text(
        json.dumps({
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "NC.Widget": {"type": "Direct", "requested": "[1.5.0, )", "resolved": "1.5.0"},
                    "InternalProject": {"type": "Project"},
                }
            },
        }),
        encoding="utf-8",
    )

    # SwiftPM Package.resolved + workspace-local .build/checkouts/swift-demo/LICENSE (MIT)
    swift_dir = repo / ".build" / "checkouts" / "swift-demo"
    swift_dir.mkdir(parents=True)
    (swift_dir / "LICENSE").write_text(
        "MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy "
        "of this software and associated documentation files, to deal in the Software without restriction, "
        "including without limitation the rights to use, copy, modify, merge, publish, distribute, "
        "and to permit persons to whom the Software is furnished to do so, subject to the following conditions:\n",
        encoding="utf-8",
    )
    (repo / "Package.resolved").write_text(
        json.dumps({
            "version": 2,
            "pins": [
                {
                    "identity": "swift-demo",
                    "kind": "remoteSourceControl",
                    "location": "https://github.com/example/swift-demo.git",
                    "state": {"version": "1.0.0"},
                }
            ],
        }),
        encoding="utf-8",
    )

    # CocoaPods Podfile.lock + workspace-local Pods/Local Podspecs/DemoKit.podspec.json (BSD-3-Clause)
    podspecs_dir = repo / "Pods" / "Local Podspecs"
    podspecs_dir.mkdir(parents=True)
    (podspecs_dir / "DemoKit.podspec.json").write_text(
        json.dumps({"name": "DemoKit", "version": "3.2.1", "license": {"type": "BSD-3-Clause"}}),
        encoding="utf-8",
    )
    (repo / "Podfile.lock").write_text(
        "PODS:\n  - DemoKit (3.2.1)\n\nDEPENDENCIES:\n  - DemoKit\n",
        encoding="utf-8",
    )

    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no", platforms=["web"])
    res = ScanEngine(
        detectors=[BuiltinCodeDeclarationDetector()],
        export_cyclonedx=True,
    ).run(repo, tmp_path / "out_poly", usage)

    run_dir = Path(res["run_directory"])
    assets_list = [json.loads(ln) for ln in (run_dir / "assets.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    assets_by_id = {a["asset_id"]: a for a in assets_list}
    findings_list = [json.loads(ln) for ln in (run_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]

    by_path_method = {
        (assets_by_id.get(f["asset_id"], {}).get("path"), f["method"]): f
        for f in findings_list
    }

    # Maven pom.xml manifest declaration (Apache-2.0 with 1 direct dependency -> needs_evidence until resolved)
    pom_f = by_path_method[("pom.xml", "package_manifest_declaration")]
    assert pom_f["license"]["declared"] == "Apache-2.0"
    assert pom_f["evidence"]["dependency_count"] == 1
    assert pom_f["risk"] == "needs_evidence"

    # Gradle lockfile & verification-metadata.xml -> AGPL-3.0-only under public/web -> high!
    for gpath in ("gradle.lockfile", "gradle/verification-metadata.xml"):
        gf = by_path_method[(gpath, "lockfile_transitive_dependencies")]
        assert gf["risk"] == "high"
        assert "agpl_network_source_disclosure" in gf["license"]["conditions"]
        assert gf["evidence"]["packages"][0]["license"] == "AGPL-3.0-only"

    # NuGet packages.lock.json -> CC-BY-NC-4.0 under commercial -> confirmed_conflict/high!
    nf = by_path_method[("packages.lock.json", "lockfile_transitive_dependencies")]
    assert nf["status"] == "confirmed_conflict"
    assert nf["risk"] == "high"
    assert nf["evidence"]["total_packages"] == 1  # InternalProject skipped
    assert nf["evidence"]["packages"][0]["license"] == "CC-BY-NC-4.0"

    # SwiftPM Package.resolved -> MIT -> low!
    sf = by_path_method[("Package.resolved", "lockfile_transitive_dependencies")]
    assert sf["risk"] == "low"
    assert sf["evidence"]["packages"][0]["license"] == "MIT"

    # CocoaPods Podfile.lock -> BSD-3-Clause -> low!
    pf = by_path_method[("Podfile.lock", "lockfile_transitive_dependencies")]
    assert pf["risk"] == "low"
    assert pf["evidence"]["packages"][0]["license"] == "BSD-3-Clause"

    # CycloneDX 1.5 PURL verification across all 4 new lockfile ecosystems
    cdx = json.loads((run_dir / "cyclonedx.json").read_text(encoding="utf-8"))
    purls = {c.get("purl") for c in cdx.get("components") or [] if c.get("purl")}
    assert "pkg:maven/org.bad/agpl-lib@2.0.0" in purls
    assert "pkg:nuget/NC.Widget@1.5.0" in purls
    assert "pkg:swift/swift-demo@1.0.0" in purls
    assert "pkg:cocoapods/DemoKit@3.2.1" in purls

    # ScanCode pure-lockfile guard must strip inherited root package_data on all 4 new lockfiles
    items = scan_inventory(repo, tmp_path / "out_inv").items
    item_by_path = {it.asset.path: it for it in items}
    fake_scancode = {
        "files": [
            {
                "path": f"enterprise_polyglot/{lock_rel}",
                "type": "file",
                "detected_license_expression_spdx": None,
                "license_detections": [],
                "package_data": [{"name": "root", "declared_license_expression_spdx": "BUSL-1.1"}],
                "copyrights": [],
                "holders": [],
                "scan_errors": [],
            }
            for lock_rel in ("gradle.lockfile", "packages.lock.json", "Package.resolved", "Podfile.lock")
        ]
    }
    sc_res = ScanCodeDetector().parse_scancode_payload(fake_scancode, items, "enterprise_polyglot")
    for lock_rel in ("gradle.lockfile", "packages.lock.json", "Package.resolved", "Podfile.lock"):
        assert item_by_path[lock_rel].asset.asset_id not in sc_res.findings_by_asset


# ---------------------------------------------------------------------------
# 5. Idempotent PR comment CLI (`pr-comment`) & GitHub Action YAML template
# ---------------------------------------------------------------------------


def test_v030_pr_comment_cli_and_github_action_template(tmp_path: Path) -> None:
    repo = tmp_path / "pr_repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "ci@example.com")
    _git(repo, "config", "user.name", "CI Bot")

    # Pre-existing root declaration conflict (untouched by PR -> changed_only_context_only!)
    (repo / "LICENSE").write_text("Business Source License 1.1\n", encoding="utf-8")
    (repo / "package.json").write_text(json.dumps({"name": "demo", "license": "MIT"}), encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "base.py").write_text("# SPDX-License-Identifier: MIT\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base commit")

    # PR changes: 1 high-risk file, 1 waived high-risk file, 1 GPL medium/copyleft file
    bad_file = repo / "src" / "new_bad.py"
    bad_file.write_text("# SPDX-License-Identifier: BUSL-1.1\nprint(1)\n", encoding="utf-8")
    waived_file = repo / "src" / "waived_bad.py"
    waived_file.write_text("# SPDX-License-Identifier: BUSL-1.1\nprint(2)\n", encoding="utf-8")
    gpl_file = repo / "src" / "gpl_mod.py"
    gpl_file.write_text("# SPDX-License-Identifier: GPL-3.0-only\nprint(3)\n", encoding="utf-8")

    waivers = WaiverRegistry(entries=[
        WaiverEntry(
            waiver_id="W-2026-01",
            status="approved",
            reason="Vendor commercial contract #901",
            reviewer="legal-team",
            asset_path="src/waived_bad.py",
            content_id=f"sha256:{sha256_file(waived_file)}",
            expires_at="2099-12-31",
        )
    ])

    usage = UsageContext(commercial_use="yes", distribution="distribution", modifications="yes")
    inc = resolve_git_changed_paths(repo)
    res = ScanEngine(
        detectors=[BuiltinCodeDeclarationDetector()],
        waivers=waivers,
        fail_on="high",
        include_paths=inc,
    ).run(repo, tmp_path / "pr_out", usage)

    assert res["gate_failed"] is True
    comment_md_path = tmp_path / "pr-comment.md"
    rc = cli.main([
        "pr-comment",
        "--run-dir",
        str(tmp_path / "pr_out"),  # auto-resolves latest under runs/
        "--output",
        str(comment_md_path),
    ])
    assert rc == 0
    md = comment_md_path.read_text(encoding="utf-8")
    assert md.startswith("<!-- rights-precheck-pr-comment -->")
    assert "❌ 阻断：发现 **1** 项高风险问题必须清除或替换" in md
    assert "src/new_bad.py" in md
    assert "W-2026-01" in md
    assert "src/waived_bad.py" in md
    assert "src/gpl_mod.py" in md
    # Untouched pre-existing root conflict isolated as context-only, NOT listed as a PR blocker
    assert "增量模式（`--changed-only` / `--git-diff`）已自动隔离" in md
    assert "workspace_declaration_conflict" not in md

    # Verify template files exist, match byte-for-byte, and contain valid workflow steps
    repo_root = Path(__file__).resolve().parents[1]
    docs_tpl = repo_root / "docs" / "templates" / "github-actions-rights-precheck-pr.yml"
    skill_tpl = repo_root / "skills" / "rights-precheck" / "references" / "github-actions-pr-workflow.yml"
    assert docs_tpl.is_file()
    assert skill_tpl.is_file()
    tpl_text = docs_tpl.read_text(encoding="utf-8")
    assert tpl_text == skill_tpl.read_text(encoding="utf-8")
    assert "pr-comment" in tpl_text
    assert "--git-diff" in tpl_text
    assert "--fail-on high" in tpl_text
    assert "rights-precheck-pr-comment" in tpl_text
    try:
        import yaml

        parsed_wf = yaml.safe_load(tpl_text)
        assert isinstance(parsed_wf, dict)
        assert "jobs" in parsed_wf and "rights-precheck" in parsed_wf["jobs"]
    except ImportError:
        pass


# ---------------------------------------------------------------------------
# 6. Markdown review report folder (`--report-dir` + `report-bundle` CLI)
# ---------------------------------------------------------------------------


def test_v030_markdown_report_bundle_and_cli(tmp_path: Path) -> None:
    proj = tmp_path / "mixed_project"
    proj.mkdir()
    # An unrecognized license should appear in the AI review queue.
    (proj / "LICENSE.txt").write_text(
        "Acme Bespoke Evaluation Agreement 2026.\n"
        "Usage beyond 10 seats or competing SaaS hosting requires written sales approval.\n",
        encoding="utf-8",
    )
    # A high-risk source file should appear on the overview and have its own evidence card.
    (proj / "engine.py").write_text("# SPDX-License-Identifier: BUSL-1.1\nprint('hi')\n", encoding="utf-8")
    # The overview should link to the watermarked photo's evidence.
    base = _make_textured_photo(640, 420)
    _stamp_watermark(base, "视觉中国 VCG.COM", angle=35.0, opacity=125, font_size=36, prefer_cjk=True).save(
        proj / "vcg_sample.png", format="PNG"
    )
    # A clean photo without authorization evidence still needs review.
    base.save(proj / "unverified_photo.png", format="PNG")
    metadata = PngImagePlugin.PngInfo()
    metadata.add_text("License", "CC-BY-NC-4.0")
    Image.new("RGB", (32, 32), "navy").save(proj / "noncommercial.png", pnginfo=metadata)

    ctx_file = tmp_path / "context.json"
    ctx_file.write_text(
        json.dumps({
            "commercial_use": "yes",
            "distribution": "public",
            "modifications": "no",
            "platforms": ["web"],
            "regions": ["CN"],
            "allow_external_services": False,
        }),
        encoding="utf-8",
    )
    out_root = tmp_path / "scan_out"
    report_dir = tmp_path / "review_md_report"

    rc = cli.main([
        "scan",
        str(proj),
        "--output",
        str(out_root),
        "--report-dir",
        str(report_dir),
        "--context",
        str(ctx_file),
        "--detectors",
        "builtin_code_declarations,images",
        "--export-notices",
    ])
    assert rc == 0

    expected_files = [
        report_dir / "README.md",
        report_dir / "details.md",
        report_dir / "ai-review.md",
        report_dir / "appendix" / "audit-metadata.md",
        report_dir / "review-queue.csv",
        report_dir / "web-search-queries.json",
        report_dir / "THIRD-PARTY-NOTICES.md",
    ]
    for fp in expected_files:
        assert fp.is_file(), f"Missing expected bundle file: {fp}"

    # Verify visual evidence image was copied into evidence/
    evidence_imgs = list((report_dir / "evidence").glob("*.png"))
    assert evidence_imgs, "Expected watermarked sample copied into report_dir/evidence/"

    readme_md = (report_dir / "README.md").read_text(encoding="utf-8")
    details_md = (report_dir / "details.md").read_text(encoding="utf-8")
    ai_md = (report_dir / "ai-review.md").read_text(encoding="utf-8")
    appendix_md = (report_dir / "appendix" / "audit-metadata.md").read_text(encoding="utf-8")

    # The brief gives a release decision and concrete steps without detector jargon.
    assert "# 检测报告 · 简明版" in readme_md
    assert "🔴 **先别发**" in readme_md
    assert readme_md.count("| 哪个文件 | 怎么判断 | 哪些部分可能存在侵权 | 怎么处理 | 证据 |") == 2
    assert "许可里有使用限制（BUSL-1.1）" in readme_md
    assert "核对许可是否允许这次用法，确认前先移除或换掉这段代码" in readme_md
    assert "`noncommercial.png` | 当前用法与许可冲突 | 许可只允许非商业使用" in readme_md
    assert "engine.py" in readme_md
    assert "vcg_sample.png" in readme_md
    assert "LICENSE.txt" in readme_md
    assert "<!-- AI-SUMMARY-START -->" in readme_md
    assert "检测器执行与可用性" not in readme_md
    assert "检测器执行与可用性" in appendix_md

    # Deduplicated asset cards in details.md & top-pinned AI section in ai-review.md
    assert "# 检测报告 · 详细版" in details_md
    assert "**处理意见**" in details_md
    assert "spdx_header_declaration" in details_md
    assert "evidence/" in details_md
    assert "- **双侧相似片段摘录**：" not in details_md
    assert "LICENSE.txt" in ai_md
    assert "## 🤖 AI 辅助二审研判记录" in ai_md
    assert ai_md.index("## 🤖 AI 辅助二审研判记录") < ai_md.index("## 待二审灰区清单")

    # Verify EVERY relative markdown link/image across all generated .md files resolves to an existing path (stripping #anchor)!
    link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
    for md_file in report_dir.rglob("*.md"):
        if md_file.name == "THIRD-PARTY-NOTICES.md":
            continue
        content = md_file.read_text(encoding="utf-8")
        for target in link_re.findall(content):
            if target.startswith(("http://", "https://", "#")):
                continue
            path_part = target.split("#", 1)[0]
            resolved = (md_file.parent / path_part).resolve()
            assert resolved.exists(), f"Broken relative link '{target}' in {md_file}"

    # Verify standalone `report-bundle` CLI export from existing run output root
    reexport_dir = tmp_path / "reexported_report"
    rc_rb = cli.main(["report-bundle", "--run-dir", str(out_root), "--output", str(reexport_dir)])
    assert rc_rb == 0
    assert (reexport_dir / "README.md").is_file()
    assert (reexport_dir / "details.md").is_file()
    assert (reexport_dir / "ai-review.md").is_file()
    assert (reexport_dir / "appendix" / "audit-metadata.md").is_file()
    assert list((reexport_dir / "evidence").glob("*.png"))


def test_v030_plain_report_flags_incomplete_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "main.py"
    source.write_text("print('hi')\n", encoding="utf-8")
    monkeypatch.setattr(ScanCodeDetector, "check_available", lambda self: AvailabilityResult(False, "test tool missing"))
    report_dir = tmp_path / "report"
    assert cli.main([
        "scan", str(source), "--output", str(tmp_path / "run"), "--report-dir", str(report_dir),
        "--detectors", "scancode",
    ]) == 4
    overview = (report_dir / "README.md").read_text(encoding="utf-8")
    assert "检查没跑完" in overview
    assert "预检通过" not in overview
    assert "./appendix/audit-metadata.md" in overview


def test_v030_video_report_distinguishes_ranges_from_sampled_frames(tmp_path: Path) -> None:
    run = tmp_path / "run"
    run.mkdir()
    assets = [{"asset_id": "video", "kind": "video", "path": "clip.mp4"}]
    for asset_id, kind, container, location, metadata in (
        ("audio", "audio", "stream:audio:1:music_bgm", {"start_ms": 0, "end_ms": 40000}, {"audio_role": "music_bgm", "stream_index": 1}),
        ("frame", "image", "frame:pts_19500ms", {"start_ms": 19500, "end_ms": 19500}, {"pts_ms": 19500}),
        ("subtitle", "text", "stream:subtitle:2", {"start_ms": 0, "end_ms": 40000}, {"stream_index": 2}),
    ):
        assets.append({
            "asset_id": asset_id, "kind": kind, "path": f"clip.mp4#{container}",
            "parent_asset_id": "video", "container_path": container, "location": location,
            "metadata": metadata,
        })
    findings = [
        {"asset_id": "audio", "method": "audio_music_recognition", "location": {"start_ms": 12000, "end_ms": 18000}},
        {"asset_id": "audio", "method": "audio_music_recognition", "location": {"start_ms": 29000, "end_ms": 32000}},
        {"asset_id": "frame", "method": "screen_font_glyph_match", "location": {"pts_ms": 19500, "start_ms": 19500, "end_ms": 24500}},
        {"asset_id": "subtitle", "method": "article_text_similarity", "location": {"text_start": 8, "text_end": 20}},
    ]
    (run / "assets.jsonl").write_text("\n".join(json.dumps({"content_id": "sha256:test", **a}) for a in assets), encoding="utf-8")
    (run / "findings.jsonl").write_text("\n".join(
        json.dumps({"finding_id": str(index), "detector": "test", "risk": "medium", **finding})
        for index, finding in enumerate(findings)
    ), encoding="utf-8")
    out = tmp_path / "report"
    assert cli.main(["report-bundle", "--run-dir", str(run), "--output", str(out)]) == 0

    for name in ("README.md", "details.md"):
        report = (out / name).read_text(encoding="utf-8")
        assert "视频风险时间表" in report
        assert "00:12–00:18（识别窗口） | 配乐候选（流 1）" in report
        assert "00:29–00:32（识别窗口） | 配乐候选（流 1）" in report
        assert "00:19.500（单帧） | 画面文字或字体" in report
        assert "00:00–00:40（检查范围，具体片段未定位） | 字幕（流 2）" in report
        assert "00:19.500–00:24.500" not in report
        assert "00:12–00:32" not in report


def test_v030_report_distinguishes_project_findings_from_assets(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text(
        "# SPDX-License-Identifier: LicenseRef-Example\nprint('hi')\n", encoding="utf-8"
    )
    report_dir = tmp_path / "review"
    assert cli.main([
        "scan", str(project), "--output", str(tmp_path / "run"), "--report-dir", str(report_dir),
        "--detectors", "builtin_code_declarations",
    ]) == 0

    overview = (report_dir / "README.md").read_text(encoding="utf-8")
    ai_review = (report_dir / "ai-review.md").read_text(encoding="utf-8")
    details = (report_dir / "details.md").read_text(encoding="utf-8")
    assert "（共 1 个素材）" in overview
    assert "1 个素材、1 组项目级发现" in overview
    assert "1 个素材、1 组项目级发现" in ai_review
    assert "`项目级检查`" in details
    assert "`main.py`" in details


# ---------------------------------------------------------------------------
# 7. Pure Python stdlib zero-dependency degradation smoke test
# ---------------------------------------------------------------------------


def test_v030_zero_dependency_stdlib_fallback_smoke(tmp_path: Path) -> None:
    """Check the optional dependency fallback and valid JSON on redirected GBK stdout."""
    import os
    import sys

    sample = tmp_path / "zero_dep_sample"
    sample.mkdir()
    (sample / "LICENSE").write_text(
        "MIT License\nPermission is hereby granted, free of charge, furnished to do so, subject to the following conditions:\n",
        encoding="utf-8",
    )
    (sample / "pom.xml").write_text(
        "<project><groupId>com.demo</groupId><artifactId>app</artifactId><version>1.0.0</version>"
        "<licenses><license><name>MIT License</name></license></licenses></project>",
        encoding="utf-8",
    )
    (sample / "gradle.lockfile").write_text("com.example:lib:1.0.0=compileClasspath\n", encoding="utf-8")
    (sample / "post.html").write_text(
        "<html><body><article><p>Pure standard library article check body text.</p></article></body></html>",
        encoding="utf-8",
    )
    # Minimal valid PNG (1x1) and minimal valid SFNT TTF
    (sample / "tiny.png").write_bytes(
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
        b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    (sample / "demo.ttf").write_bytes(_build_minimal_sfnt_ttf(family="Demo Stdlib Sans"))

    out_dir = tmp_path / "zero_out"
    rep_dir = tmp_path / "zero_report"
    script = f"""
import sys

BLOCKED = {{
    "cv2", "numpy", "PIL", "pypdf", "rapidocr_onnxruntime", "rapidocr",
    "fontTools", "imagehash", "datasketch", "rapidfuzz", "faster_whisper",
    "trafilatura", "extruct", "pysubs2", "scenedetect", "sklearn", "yaml",
}}

class _Blocker:
    def find_spec(self, fullname, path, target=None):
        top = fullname.split(".", 1)[0]
        if top in BLOCKED:
            raise ImportError(f"blocked optional dependency: {{fullname}}")
        return None

sys.meta_path.insert(0, _Blocker())

from rights_precheck import cli

assert cli.main(["doctor"]) == 0
rc = cli.main([
    "scan",
    {str(sample)!r},
    "--output", {str(out_dir)!r},
    "--report-dir", {str(rep_dir)!r},
    "--detectors", "builtin_code_declarations,icons,articles,images,fonts",
])
assert rc == 0, f"unexpected rc={{rc}}"
"""
    env = dict(os.environ)
    src_path = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = src_path + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONIOENCODING"] = "gbk"
    proc = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, encoding="gbk", check=False)
    assert proc.returncode == 0, f"Zero-dep fallback failed!\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    doctor, scan = (json.loads(line) for line in proc.stdout.splitlines())
    assert doctor["package_version"]
    assert scan["status"] == "completed"
    assert (rep_dir / "README.md").is_file()
    assert (rep_dir / "details.md").is_file()
    assert (rep_dir / "ai-review.md").is_file()
    assert (rep_dir / "appendix" / "audit-metadata.md").is_file()


# ---------------------------------------------------------------------------
# 8. Extended watermark detection: platform corner/ID, proof phrases, custom tiled, and negative controls
# ---------------------------------------------------------------------------


def test_v030_extended_platform_proof_and_custom_tiled_watermarks(tmp_path: Path) -> None:
    from rights_precheck.detectors.watermark_inspect import _match_watermarks_in_boxes

    media = tmp_path / "wm_extended"
    media.mkdir()
    base = _make_textured_photo(700, 460)
    has_cjk = _find_test_cjk_font() is not None

    # 8a. Xiaohongshu explicit ID watermark (CJK or Latin RED ID on CJK-less CI hosts)
    xhs_img = base.copy()
    d_xhs = ImageDraw.Draw(xhs_img)
    xhs_text = "小红书号：95278811" if has_cjk else "RED ID: 95278811"
    d_xhs.text((400, 405), xhs_text, font=_load_test_font(26, prefer_cjk=has_cjk), fill=(255, 255, 255))
    xhs_img.save(media / "xhs_repost.png", format="PNG")

    # 8b. Douyin / TikTok corner badge in bottom-right corner
    dy_img = base.copy()
    d_dy = ImageDraw.Draw(dy_img)
    dy_text = "抖音" if has_cjk else "TikTok"
    dy_x = 575 if has_cjk else 545
    d_dy.text((dy_x, 402), dy_text, font=_load_test_font(32, prefer_cjk=has_cjk), fill=(255, 255, 255))
    dy_img.save(media / "douyin_corner.png", format="PNG")

    # 8c. Explicit anti-theft / proof phrase
    proof_img = base.copy()
    d_pr = ImageDraw.Draw(proof_img)
    proof_text = "盗图必究 仅供预览" if has_cjk else "DO NOT COPY - PROOF ONLY"
    proof_x = 150 if has_cjk else 85
    proof_size = 42 if has_cjk else 34
    d_pr.text((proof_x, 195), proof_text, font=_load_test_font(proof_size, prefer_cjk=has_cjk), fill=(255, 240, 240))
    proof_img.save(media / "proof_notice.png", format="PNG")

    # 8d. Custom photographer diagonal tiled watermark (NOT in stock agency dict!)
    diag_text = "@张三摄影" if has_cjk else "@AcmePhoto"
    _stamp_watermark(base, diag_text, angle=35.0, opacity=135, font_size=34, prefer_cjk=has_cjk).save(
        media / "custom_diag_photographer.png", format="PNG"
    )

    # 8e. Custom horizontal studio grid watermark with attribution marker (©)
    hgrid = base.copy()
    d_hg = ImageDraw.Draw(hgrid)
    f_hg = _load_test_font(28, prefer_cjk=False)
    for yy in (80, 220, 360):
        for xx in (70, 380):
            d_hg.text((xx, yy), "© AcmeStudio", font=f_hg, fill=(245, 245, 245))
    hgrid.save(media / "custom_horiz_studio.png", format="PNG")

    # 8f. Negative control 1: Article/UI screenshot mentioning platform names in CENTER prose + single "Preview" button
    prose_ui = Image.new("RGB", (720, 480), (248, 250, 252))
    d_ui = ImageDraw.Draw(prose_ui)
    prose_text = "抖音与小红书营销数据复盘报告" if has_cjk else "TikTok and social marketing review report"
    d_ui.text((120, 210), prose_text, font=_load_test_font(26, prefer_cjk=has_cjk), fill=(20, 25, 35))
    d_ui.text((310, 280), "Preview", font=_load_test_font(24, prefer_cjk=False), fill=(40, 90, 200))
    prose_ui.save(media / "clean_prose_ui.png", format="PNG")

    # Always assert deterministic CJK watermark rules regardless of runner system fonts
    cjk_xhs = _match_watermarks_in_boxes(
        [{"text": "小红书号：95278811", "conf": 0.96, "cx": 0.72, "cy": 0.90}], angle=0
    )
    assert any(h["watermark_category"] == "platform_repost" and h["agency_id"] == "platform_xiaohongshu" for h in cjk_xhs)
    cjk_dy = _match_watermarks_in_boxes(
        [{"text": "抖音", "conf": 0.95, "cx": 0.88, "cy": 0.92}], angle=0
    )
    assert any(h["watermark_category"] == "platform_repost" and h["agency_id"] == "platform_douyin" for h in cjk_dy)
    cjk_proof = _match_watermarks_in_boxes(
        [{"text": "盗图必究 仅供预览", "conf": 0.95, "cx": 0.50, "cy": 0.45}], angle=0
    )
    assert any(h["watermark_category"] == "generic_proof_or_tiled" for h in cjk_proof)
    cjk_prose_neg = _match_watermarks_in_boxes(
        [{"text": "抖音与小红书营销数据复盘报告", "conf": 0.96, "cx": 0.50, "cy": 0.48}], angle=0
    )
    assert cjk_prose_neg == []

    # 8g. Negative control 2: Plain repeated horizontal table label without attribution/copyright markers
    tbl = Image.new("RGB", (720, 480), (255, 255, 255))
    d_tb = ImageDraw.Draw(tbl)
    f_tb = _load_test_font(24, prefer_cjk=False)
    for idx, yy in enumerate((90, 170, 250, 330)):
        d_tb.text((120, yy), "Quarterly Metric", font=f_tb, fill=(30, 30, 30))
    tbl.save(media / "clean_table.png", format="PNG")

    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    res = ScanEngine(detectors=[ImageInspectionDetector()]).run(media, tmp_path / "out_wm_ext", usage)
    run_dir = Path(res["run_directory"])
    assets = {
        a["asset_id"]: a["path"]
        for a in (json.loads(ln) for ln in (run_dir / "assets.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip())
    }
    wm_by_path = {
        assets[f["asset_id"]]: f
        for f in (json.loads(ln) for ln in (run_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip())
        if f.get("method") == "image_stock_watermark"
    }

    # Positive assertions
    assert "xhs_repost.png" in wm_by_path
    assert wm_by_path["xhs_repost.png"]["evidence"]["watermark_category"] == "platform_repost"
    assert wm_by_path["xhs_repost.png"]["risk"] == "medium"

    assert "douyin_corner.png" in wm_by_path
    assert wm_by_path["douyin_corner.png"]["evidence"]["watermark_category"] == "platform_repost"
    assert wm_by_path["douyin_corner.png"]["risk"] == "medium"

    assert "proof_notice.png" in wm_by_path
    assert wm_by_path["proof_notice.png"]["evidence"]["watermark_category"] == "generic_proof_or_tiled"
    assert wm_by_path["proof_notice.png"]["status"] == "confirmed_conflict"
    assert wm_by_path["proof_notice.png"]["risk"] == "high"

    assert "custom_diag_photographer.png" in wm_by_path
    assert wm_by_path["custom_diag_photographer.png"]["evidence"]["watermark_category"] == "generic_proof_or_tiled"
    assert wm_by_path["custom_diag_photographer.png"]["risk"] == "high"

    assert "custom_horiz_studio.png" in wm_by_path
    assert wm_by_path["custom_horiz_studio.png"]["evidence"]["watermark_category"] == "generic_proof_or_tiled"
    assert wm_by_path["custom_horiz_studio.png"]["risk"] == "high"

    # Negative controls: ZERO false positives!
    assert "clean_prose_ui.png" not in wm_by_path, f"False positive on clean_prose_ui: {wm_by_path.get('clean_prose_ui.png')}"
    assert "clean_table.png" not in wm_by_path, f"False positive on clean_table: {wm_by_path.get('clean_table.png')}"


