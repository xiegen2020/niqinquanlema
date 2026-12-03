from __future__ import annotations

import csv
from datetime import date
import io
import json
from pathlib import Path
import struct
import subprocess
from unittest.mock import patch
import wave
import zipfile
import zlib

import pytest

from rights_precheck import cli
from rights_precheck.detectors.article_extract import ArticleInspectionDetector
from rights_precheck.detectors.base import RunContext
from rights_precheck.detectors.cli_tool import CommandResult
from rights_precheck.detectors.code_declarations import BuiltinCodeDeclarationDetector
from rights_precheck.detectors.video_pipeline import VideoPipelineDetector
from rights_precheck.governance import PolicyConfig, WaiverRegistry, convert_review_csv_to_waivers
from rights_precheck.inventory import scan_inventory, sha256_file
from rights_precheck.models import Asset, Finding, UsageContext


def _png_with_text_chunk(keyword: str, value: str) -> bytes:
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (24, 24), (80, 120, 160)).save(buf, format="PNG")
    raw = buf.getvalue()
    # Insert tEXt chunk right before IEND (last 12 bytes)
    payload = keyword.encode("latin-1") + b"\x00" + value.encode("latin-1")
    crc = zlib.crc32(b"tEXt" + payload) & 0xFFFFFFFF
    chunk = struct.pack(">I4s", len(payload), b"tEXt") + payload + struct.pack(">I", crc)
    return raw[:-12] + chunk + raw[-12:]


def _write_minimal_pdf(path: Path, *, text: str, xmp: str, base_font: str) -> None:
    stream = zlib.compress(f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1"))
    pdf = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n"
        + f"4 0 obj << /Type /Font /Subtype /TrueType /BaseFont /{base_font} >> endobj\n".encode("latin-1")
        + f"5 0 obj << /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode("latin-1")
        + stream
        + b"\nendstream\nendobj\n"
        + b"6 0 obj << /Title (Compliance Spec) /Author (Test Author) >> endobj\n"
        + b"7 0 obj << /Type /Metadata /Subtype /XML >>\nstream\n"
        + xmp.encode("utf-8")
        + b"\nendstream\nendobj\n%%EOF\n"
    )
    path.write_bytes(pdf)


def _write_minimal_ttf(path: Path) -> None:
    records = [(1, "Test Open Sans"), (2, "Regular"), (4, "Test Open Sans Regular"), (5, "Version 2.100")]
    encoded = [(nid, val.encode("utf-16-be")) for nid, val in records]
    string_offset = 6 + len(encoded) * 12
    entries = bytearray()
    storage = bytearray()
    for nid, raw in encoded:
        entries.extend(struct.pack(">HHHHHH", 3, 1, 0x0409, nid, len(raw), len(storage)))
        storage.extend(raw)
    name_table = struct.pack(">HHH", 0, len(encoded), string_offset) + bytes(entries) + bytes(storage)
    pad = (-len(name_table)) % 4
    sfnt = struct.pack(">IHHHH", 0x00010000, 1, 16, 0, 0) + struct.pack(">4sIII", b"name", 0, 28, len(name_table))
    path.write_bytes(sfnt + name_table + (b"\x00" * pad))


# ---------------------------------------------------------------------------
# 1. Offline lockfile transitive dependency resolution across 5 ecosystems
# ---------------------------------------------------------------------------


def test_offline_lockfile_transitive_dependencies_all_ecosystems(tmp_path: Path) -> None:
    repo = tmp_path / "polyglot_repo"
    (repo / "node_modules" / "local-mit").mkdir(parents=True)
    (repo / "vendor" / "restricted-crate-1.0.0").mkdir(parents=True)
    (repo / "vendor" / "example.com" / "golib").mkdir(parents=True)
    (repo / ".venv" / "Lib" / "site-packages" / "demo_pkg-1.2.0.dist-info").mkdir(parents=True)

    (repo / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, furnished to do so, subject to the following conditions:\n", encoding="utf-8")
    (repo / "node_modules" / "local-mit" / "package.json").write_text('{"name":"local-mit","version":"1.0.0","license":"MIT"}', encoding="utf-8")
    (repo / "package-lock.json").write_text(
        json.dumps({
            "name": "web-app",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "web-app", "version": "1.0.0"},
                "node_modules/safe-lib": {"version": "2.0.0", "license": "MIT"},
                "node_modules/local-mit": {"version": "1.0.0"},
                "node_modules/nc-widget": {"version": "0.9.0", "license": "CC-BY-NC-4.0"},
            },
        }),
        encoding="utf-8",
    )
    (repo / "Cargo.lock").write_text(
        '[[package]]\nname = "restricted-crate"\nversion = "1.0.0"\n',
        encoding="utf-8",
    )
    (repo / "vendor" / "restricted-crate-1.0.0" / "Cargo.toml").write_text(
        '[package]\nname = "restricted-crate"\nversion = "1.0.0"\nlicense = "SUL-1.0"\n',
        encoding="utf-8",
    )
    (repo / "composer.lock").write_text(
        json.dumps({"packages": [{"name": "acme/http", "version": "1.4.0", "license": ["BSD-3-Clause"]}]}),
        encoding="utf-8",
    )
    (repo / "go.sum").write_text("example.com/golib v1.0.0 h1:abc=\nexample.com/golib v1.0.0/go.mod h1:def=\n", encoding="utf-8")
    (repo / "vendor" / "example.com" / "golib" / "LICENSE").write_text("Apache License\nVersion 2.0, January 2004\n", encoding="utf-8")
    (repo / "uv.lock").write_text('[[package]]\nname = "demo-pkg"\nversion = "1.2.0"\n', encoding="utf-8")
    (repo / ".venv" / "Lib" / "site-packages" / "demo_pkg-1.2.0.dist-info" / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.2.0\nLicense-Expression: MIT\n",
        encoding="utf-8",
    )

    items = scan_inventory(repo, tmp_path / "out").items
    by_path = {it.asset.path: it for it in items}
    work = tmp_path / "work"
    work.mkdir()
    ctx = RunContext(input_root=repo, work_dir=work, usage=UsageContext(), network_allowed=False)
    det = BuiltinCodeDeclarationDetector()
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    res = det.evaluate_with_context(det.detect_workspace(items, ctx), usage)

    # npm lockfile -> resolves local-mit from node_modules AND flags CC-BY-NC-4.0 as confirmed_conflict / high
    npm_f = next(f for f in res.findings_by_asset[by_path["package-lock.json"].asset.asset_id] if f["method"] == "lockfile_transitive_dependencies")
    assert (npm_f["status"], npm_f["risk"]) == ("confirmed_conflict", "high")
    assert npm_f["evidence"]["resolved_license_count"] == 3
    assert npm_f["evidence"]["unresolved_license_count"] == 0

    # Cargo.lock -> resolves vendor Cargo.toml SUL-1.0 as source_available -> high
    cargo_f = next(f for f in res.findings_by_asset[by_path["Cargo.lock"].asset.asset_id] if f["method"] == "lockfile_transitive_dependencies")
    assert (cargo_f["status"], cargo_f["risk"]) == ("needs_information", "high")

    # composer.lock, go.sum, uv.lock -> 100% resolved permissive -> low
    for lock_name in ("composer.lock", "go.sum", "uv.lock"):
        lf = next(f for f in res.findings_by_asset[by_path[lock_name].asset.asset_id] if f["method"] == "lockfile_transitive_dependencies")
        assert lf["risk"] == "low", f"{lock_name} expected low, got {lf}"
        assert lf["evidence"]["unresolved_license_count"] == 0


# ---------------------------------------------------------------------------
# 2. Policy-as-Code + Waivers (valid, expired, SHA-256 tamper, CSV closure)
# ---------------------------------------------------------------------------


def test_policy_as_code_and_waiver_closure_expiry_and_tamper(tmp_path: Path) -> None:
    policy_yaml = tmp_path / "policy.yaml"
    policy_yaml.write_text(
        "policy_version: 2026.1\n"
        "deny_licenses:\n"
        "  - GPL-3.0-only\n"
        "review_licenses:\n"
        "  - MPL-2.0\n"
        "allow_licenses:\n"
        "  - LGPL-2.1-only\n"
        "exceptions:\n"
        "  - path_glob: tools/*\n"
        "    license: GPL-3.0-only\n"
        "    reason: Internal build helper never distributed\n",
        encoding="utf-8",
    )
    policy = PolicyConfig.from_file(policy_yaml)

    a_gpl = Asset("a_gpl", "sha256:" + "1" * 64, "code", "src/core.py", "text/x-python", 100, "src/core.py")
    a_tool = Asset("a_tool", "sha256:" + "2" * 64, "code", "tools/gen.py", "text/x-python", 100, "tools/gen.py")
    a_mpl = Asset("a_mpl", "sha256:" + "3" * 64, "code", "src/mod.py", "text/x-python", 100, "src/mod.py")
    a_lgpl = Asset("a_lgpl", "sha256:" + "4" * 64, "code", "src/dyn.py", "text/x-python", 100, "src/dyn.py")
    assets_by_id = {a.asset_id: a for a in (a_gpl, a_tool, a_mpl, a_lgpl)}

    findings = [
        Finding("f_gpl", "a_gpl", "scancode", "32", "scancode_license_scan", "candidate_match", "medium", license={"detected": "GPL-3.0-only"}),
        Finding("f_tool", "a_tool", "scancode", "32", "scancode_license_scan", "candidate_match", "medium", license={"detected": "GPL-3.0-only"}),
        Finding("f_mpl", "a_mpl", "scancode", "32", "scancode_license_scan", "candidate_match", "low", license={"detected": "MPL-2.0"}),
        Finding("f_lgpl", "a_lgpl", "scancode", "32", "scancode_license_scan", "needs_information", "medium", license={"detected": "LGPL-2.1-only"}),
    ]
    p_stats = policy.apply(findings, assets_by_id)
    assert p_stats == {"denied": 1, "review_escalated": 1, "allowed": 1, "exception_matched": 1}
    assert (findings[0].status, findings[0].risk) == ("confirmed_conflict", "high")
    assert "policy_denied_license" in findings[0].license["conditions"]
    assert findings[1].risk == "low"
    assert findings[1].evidence["policy_decision"] == "exception_allowed"
    assert findings[2].risk == "medium"
    assert findings[3].risk == "low"
    assert findings[3].evidence["policy_decision"] == "allowed_by_policy"

    # Waivers: valid, expired, and tampered SHA-256
    waivers_path = tmp_path / "waivers.json"
    waivers_path.write_text(
        json.dumps({
            "waivers": [
                {
                    "waiver_id": "w_valid",
                    "finding_id": "f_gpl",
                    "content_id": a_gpl.content_id,
                    "status": "approved",
                    "reviewer": "legal@acme.test",
                    "reason": "Commercial exception purchased",
                    "expires_at": "2099-12-31",
                },
                {
                    "waiver_id": "w_expired",
                    "finding_id": "f_mpl",
                    "content_id": a_mpl.content_id,
                    "status": "approved",
                    "reviewer": "legal@acme.test",
                    "reason": "Old approval",
                    "expires_at": "2020-01-01",
                },
            ]
        }),
        encoding="utf-8",
    )
    reg = WaiverRegistry.from_file(waivers_path)
    w_stats = reg.apply(findings, assets_by_id, today=date(2026, 12, 3))
    assert w_stats == {"applied": 1, "expired": 1, "hash_mismatch": 0}
    assert findings[0].risk == "low"
    assert findings[0].review_status == "approved"
    assert findings[0].evidence["original_risk"] == "high"
    assert findings[2].risk == "medium"
    assert findings[2].evidence["waiver_status"] == "expired"

    # Anti-tamper test: file changed SHA-256 -> waiver MUST NOT apply!
    f_tampered = Finding("f_gpl", "a_gpl", "scancode", "32", "scancode_license_scan", "confirmed_conflict", "high", license={"detected": "GPL-3.0-only"})
    a_gpl_modified = Asset("a_gpl", "sha256:" + "9" * 64, "code", "src/core.py", "text/x-python", 105, "src/core.py")
    t_stats = reg.apply([f_tampered], {"a_gpl": a_gpl_modified}, today=date(2026, 12, 3))
    assert t_stats["hash_mismatch"] == 1
    assert f_tampered.risk == "high"
    assert f_tampered.evidence["waiver_status"] == "hash_mismatch"


# ---------------------------------------------------------------------------
# 3. Full CLI E2E: CycloneDX + Notices + SARIF + --fail-on gate + waiver apply
# ---------------------------------------------------------------------------


def test_cli_export_all_fail_on_gate_and_waiver_csv_closure(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, furnished to do so, subject to the following conditions:\n", encoding="utf-8")
    (proj / "blocked.py").write_text("# SPDX-License-Identifier: CC-BY-NC-4.0\nx = 1\n", encoding="utf-8")
    (proj / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/tiny": {"version": "1.0.0", "license": "MIT"}}}),
        encoding="utf-8",
    )
    ctx_file = tmp_path / "ctx.json"
    ctx_file.write_text(json.dumps({"commercial_use": "yes", "distribution": "public", "modifications": "no"}), encoding="utf-8")

    out_dir = tmp_path / "out"
    rc = cli.main([
        "scan", str(proj),
        "--output", str(out_dir),
        "--context", str(ctx_file),
        "--detectors", "builtin",
        "--export-all",
        "--fail-on", "high",
    ])
    assert rc == 2  # CI gate blocked on high!
    summary = json.loads(capsys.readouterr().out)
    assert summary["gate_failed"] is True
    assert summary["gate_triggered_count"] >= 1

    # Verify all 4 compliance supplement files exist & parse cleanly
    run_dir = Path(summary["run_directory"])
    spdx = json.loads(Path(summary["spdx_path"]).read_text(encoding="utf-8"))
    cdx = json.loads(Path(summary["cyclonedx_path"]).read_text(encoding="utf-8"))
    notices = Path(summary["notices_path"]).read_text(encoding="utf-8")
    sarif = json.loads(Path(summary["sarif_path"]).read_text(encoding="utf-8"))

    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert cdx["bomFormat"] == "CycloneDX" and cdx["specVersion"] == "1.5"
    assert any(c.get("purl") == "pkg:npm/tiny@1.0.0" for c in cdx["components"])
    assert "发版前阻断项" in notices and "tiny@1.0.0" in notices
    assert sarif["version"] == "2.1.0"
    assert any(r["level"] == "error" for r in sarif["runs"][0]["results"])

    # Edit review-queue.csv to approve blocked.py -> convert via `waiver apply` -> re-scan passes gate (rc == 0)!
    review_csv = run_dir / "review-queue.csv"
    rows = list(csv.DictReader(review_csv.open("r", encoding="utf-8-sig")))
    fieldnames = list(rows[0].keys())
    for row in rows:
        row["review_status"] = "approved"
        row["notes"] = "Approved in test"
    edited_csv = tmp_path / "review-edited.csv"
    with edited_csv.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    waivers_json = tmp_path / "waivers.json"
    rc_w = cli.main([
        "waiver", "apply",
        "--review-csv", str(edited_csv),
        "--assets-jsonl", str(run_dir / "assets.jsonl"),
        "--output", str(waivers_json),
        "--reviewer", "qa-lead",
        "--expires-at", "2099-01-01",
    ])
    assert rc_w == 0
    capsys.readouterr()

    rc2 = cli.main([
        "scan", str(proj),
        "--output", str(out_dir),
        "--context", str(ctx_file),
        "--detectors", "builtin",
        "--waivers", str(waivers_json),
        "--export-sarif",
        "--fail-on", "high",
    ])
    assert rc2 == 0
    summary2 = json.loads(capsys.readouterr().out)
    assert summary2["gate_failed"] is False
    assert summary2["waiver_stats"]["applied"] >= 1
    sarif2 = json.loads(Path(summary2["sarif_path"]).read_text(encoding="utf-8"))
    assert any(r.get("suppressions") for r in sarif2["runs"][0]["results"])


# ---------------------------------------------------------------------------
# 4. Offline PPTX, XLSX, and PDF extraction (media + commercial fonts + XMP)
# ---------------------------------------------------------------------------


def test_offline_pptx_xlsx_pdf_extraction_media_and_commercial_fonts(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()

    # Build a real PPTX archive with slide text, Microsoft YaHei font, and embedded PNG with NC tag
    pptx_path = docs / "deck.pptx"
    with zipfile.ZipFile(pptx_path, "w") as zf:
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Q4 Launch Deck</dc:title><dc:creator>Design Team</dc:creator></cp:coreProperties>',
        )
        zf.writestr(
            "ppt/slides/slide1.xml",
            '<?xml version="1.0"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            '<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:rPr><a:ea typeface="Microsoft YaHei"/></a:rPr>'
            '<a:t>Product Architecture Overview</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
        )
        zf.writestr("ppt/media/banner.png", _png_with_text_chunk("License", "CC-BY-NC-4.0"))

    # Build a real XLSX archive with sharedStrings, SimHei font, and embedded image
    xlsx_path = docs / "sheet.xlsx"
    with zipfile.ZipFile(xlsx_path, "w") as zf:
        zf.writestr(
            "xl/sharedStrings.xml",
            '<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<si><t>Quarterly License Inventory</t></si></sst>",
        )
        zf.writestr(
            "xl/styles.xml",
            '<?xml version="1.0"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<fonts><font><name val="SimHei"/></font></fonts></styleSheet>',
        )
        zf.writestr("xl/media/logo.png", _png_with_text_chunk("Copyright", "All Rights Reserved"))

    # Build a real minimal PDF with XMP CC-BY-NC-4.0 and subset commercial font ABCDEF+FZLTZHJW
    pdf_path = docs / "whitepaper.pdf"
    _write_minimal_pdf(
        pdf_path,
        text="Offline Compliance Whitepaper",
        xmp=(
            '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
            'xmlns:cc="http://creativecommons.org/ns#"><rdf:Description>'
            '<cc:license rdf:resource="https://creativecommons.org/licenses/by-nc/4.0/"/>'
            "</rdf:Description></rdf:RDF></x:xmpmeta>"
        ),
        base_font="ABCDEF+FZLTZHJW",
    )

    items = scan_inventory(docs, tmp_path / "out").items
    by_rel = {it.asset.path: it for it in items}
    work = tmp_path / "work"
    work.mkdir()
    ctx = RunContext(input_root=docs, work_dir=work, usage=UsageContext(), network_allowed=False)
    det = ArticleInspectionDetector()
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    with patch("rights_precheck.detectors.article_extract.find_executable", return_value=None):
        res = det.evaluate_with_context(det.detect_workspace(items, ctx), usage)

    assert res.failed_asset_ids == []

    # PPTX: derived embedded PNG + commercial font Microsoft YaHei flagged
    pptx_fs = res.findings_by_asset[by_rel["deck.pptx"].asset.asset_id]
    assert any(f["method"] == "document_embedded_font_reference" and "Microsoft YaHei" in f["evidence"]["commercial_risk_fonts"] for f in pptx_fs)
    assert any(d["container_path"] == "ppt/media/banner.png" for d in res.derived_assets)

    # XLSX: derived embedded PNG + commercial font SimHei flagged
    xlsx_fs = res.findings_by_asset[by_rel["sheet.xlsx"].asset.asset_id]
    assert any(f["method"] == "document_embedded_font_reference" and "SimHei" in f["evidence"]["commercial_risk_fonts"] for f in xlsx_fs)
    assert any(d["container_path"] == "xl/media/logo.png" for d in res.derived_assets)

    # PDF: XMP CC-BY-NC-4.0 -> confirmed_conflict/high + commercial font FZLTZHJW flagged!
    pdf_fs = res.findings_by_asset[by_rel["whitepaper.pdf"].asset.asset_id]
    assert any(f["method"] == "article_license_declaration" and (f["status"], f["risk"]) == ("confirmed_conflict", "high") for f in pdf_fs)
    assert any(f["method"] == "document_embedded_font_reference" and "FZLTZHJW" in f["evidence"]["commercial_risk_fonts"] for f in pdf_fs)


# ---------------------------------------------------------------------------
# 5. Video bitmap subtitle rendering + OCR & multi-audio stream tags
# ---------------------------------------------------------------------------


def test_video_bitmap_subtitle_ocr_and_multi_audio_metadata(tmp_path: Path) -> None:
    vid_dir = tmp_path / "vid"
    vid_dir.mkdir()
    vid_file = vid_dir / "movie.mkv"
    vid_file.write_bytes(b"\x1a\x45\xdf\xa3fake_mkv_bytes")
    items = scan_inventory(vid_dir, tmp_path / "out").items

    work = tmp_path / "work"
    derived = tmp_path / "derived"
    work.mkdir()
    derived.mkdir()
    ctx = RunContext(input_root=vid_dir, work_dir=work, derived_dir=derived, usage=UsageContext(), network_allowed=False)

    fake_probe = {
        "format": {"duration": "6.0"},
        "streams": [
            {"index": 0, "codec_type": "video", "codec_name": "h264", "duration": "6.0", "avg_frame_rate": "24/1", "r_frame_rate": "24/1"},
            {"index": 1, "codec_type": "audio", "codec_name": "aac", "channels": 2, "tags": {"language": "eng", "title": "Main Audio"}},
            {"index": 2, "codec_type": "audio", "codec_name": "aac", "channels": 1, "tags": {"language": "zho", "title": "Director Commentary"}},
            {"index": 3, "codec_type": "subtitle", "codec_name": "hdmv_pgs_subtitle"},
        ],
    }

    def _fake_run_cli(cmd: list[str], **_kwargs: object) -> CommandResult:
        out_arg = Path(cmd[-1])
        if out_arg.suffix == ".wav":
            with wave.open(str(out_arg), "wb") as wf:
                wf.setnchannels(1)
                wf.setsampwidth(2)
                wf.setframerate(16000)
                wf.writeframes(b"\x01\x00" * 1600)
            return CommandResult(cmd, 0, "", "", False)
        if "sub_%03d.png" in str(out_arg):
            (out_arg.parent / "sub_001.png").write_bytes(_png_with_text_chunk("Note", "frame"))
            return CommandResult(cmd, 0, "", "", False)
        return CommandResult(cmd, 0, "", "", False)

    det = VideoPipelineDetector()
    with (
        patch.object(det, "_get_build_info", return_value={"ffmpeg_path": "ffmpeg", "ffprobe_path": "ffprobe", "version": "7.1"}),
        patch("rights_precheck.detectors.video_pipeline.ffprobe_media", return_value=fake_probe),
        patch("rights_precheck.detectors.video_pipeline.run_cli", side_effect=_fake_run_cli),
        patch("rights_precheck.detectors.video_pipeline._probe_audio_volume_db", return_value=(-20.0, -5.0)),
        patch("rights_precheck.detectors.video_pipeline.transcribe_audio_offline", return_value={"status": "empty_speech", "segments": []}),
        patch(
            "rights_precheck.detectors.video_pipeline._try_rapidocr_on_frame",
            return_value=([{"text_raw": "Bitmap Subtitle Dialogue Line", "text_norm": "Bitmap Subtitle Dialogue Line", "bbox": [0, 0, 100, 20], "conf": 0.95}], "rapidocr"),
        ),
    ):
        res = det.detect_workspace(items, ctx)

    # Multi-audio tags preserved
    audio_derived = [d for d in res.derived_assets if d["kind"] == "audio" and d["metadata"].get("audio_role") == "mixed_original"]
    assert len(audio_derived) == 2
    langs = {d["metadata"]["stream_language"]: d["metadata"]["stream_title"] for d in audio_derived}
    assert langs == {"eng": "Main Audio", "zho": "Director Commentary"}

    # Bitmap subtitle OCR derived text asset emitted
    bmp_derived = [d for d in res.derived_assets if d["container_path"] == "stream:bitmap_subtitle_ocr:3"]
    assert len(bmp_derived) == 1
    assert "Bitmap Subtitle Dialogue Line" in Path(bmp_derived[0]["metadata"]["local_extracted_path"]).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 6. Git incremental scan + CLI ledger/whitelist scaffolds
# ---------------------------------------------------------------------------


def test_git_changed_only_scan_and_cli_ledger_whitelist_scaffolds(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "git_repo"
    repo.mkdir()
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test User"], check=True, capture_output=True)

    (repo / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, furnished to do so, subject to the following conditions:\n", encoding="utf-8")
    (repo / "untouched.py").write_text("# SPDX-License-Identifier: MIT\npass\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    # Add a new uncommitted file (also verify regex literal SPDX-License-Identifier doesn't false-trigger!)
    (repo / "changed.py").write_text(
        '# SPDX-License-Identifier: Apache-2.0\n'
        'PAT = r"SPDX-License-Identifier:[^\\S\\r\\n]*([^\\r\\n]+)"\n',
        encoding="utf-8",
    )
    rc = cli.main(["scan", str(repo), "--output", str(tmp_path / "out"), "--detectors", "builtin", "--changed-only"])
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    assets_lines = (Path(summary["run_directory"]) / "assets.jsonl").read_text(encoding="utf-8").splitlines()
    scanned_paths = {json.loads(line)["path"] for line in assets_lines if line.strip()}
    assert "changed.py" in scanned_paths
    assert "LICENSE" in scanned_paths
    assert "untouched.py" not in scanned_paths

    # CLI ledger init + ledger add (audio 2-layer) + whitelist add (font)
    ledger_json = tmp_path / "my_ledger.json"
    assert cli.main(["ledger", "init", str(ledger_json)]) == 0
    capsys.readouterr()

    wav_file = tmp_path / "bgm.wav"
    with wave.open(str(wav_file), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        wf.writeframes(b"\x00\x00" * 800)

    assert cli.main([
        "ledger", "add", str(ledger_json), str(wav_file),
        "--license", "Commercial Royalty-Free",
        "--author", "Studio A",
        "--commercial-ok", "--sync-ok",
        "--regions", "CN,US",
        "--platforms", "web,video",
    ]) == 0
    capsys.readouterr()
    ledger_data = json.loads(ledger_json.read_text(encoding="utf-8"))
    rec = ledger_data["records"][0]
    assert rec["sha256"] == sha256_file(wav_file)
    assert rec["recording_rights"]["cleared"] is True and rec["recording_rights"]["sync_ok"] is True
    assert rec["composition_rights"]["cleared"] is True and rec["composition_rights"]["regions"] == ["CN", "US"]

    ttf_file = tmp_path / "open.ttf"
    _write_minimal_ttf(ttf_file)
    wl_json = tmp_path / "my_whitelist.json"
    assert cli.main([
        "whitelist", "add", str(wl_json), str(ttf_file),
        "--license", "OFL-1.1",
        "--commercial-use", "--embedding-allowed", "--modification-allowed",
    ]) == 0
    capsys.readouterr()
    wl_data = json.loads(wl_json.read_text(encoding="utf-8"))
    frec = wl_data["fonts"][0]
    assert frec["sha256"] == sha256_file(ttf_file)
    assert frec["font_name"] == "Test Open Sans Regular"
    assert frec["version"] == "Version 2.100"
    assert frec["commercial_use"] is True
