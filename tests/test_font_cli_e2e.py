from __future__ import annotations

import json
from pathlib import Path
import re
import struct
import sys

from PIL import Image, ImageDraw, ImageFont
import pytest

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import rights_precheck.cli as cli
from rights_precheck.detectors.registry import (
    CANONICAL_NAMES,
    GROUP_ALIASES,
    OPTIONAL_IN_AUTO,
    TOPOLOGICAL_ORDER,
    resolve_detectors,
)
from rights_precheck.models import Finding
from rights_precheck.report import _format_evidence_summary
from rights_precheck.rights_taxonomy import (
    NETWORK_CAPABILITY_MATRIX,
    infer_rights_implicated,
)


def _sfnt_checksum(data: bytes) -> int:
    padded = data + b"\x00" * ((4 - len(data) % 4) % 4)
    total = 0
    for i in range(0, len(padded), 4):
        total = (total + struct.unpack(">I", padded[i : i + 4])[0]) & 0xFFFFFFFF
    return total


def _build_minimal_sfnt_ttf(
    *,
    family: str,
    subfamily: str = "Regular",
    full_name: str | None = None,
    postscript_name: str | None = None,
    version: str | None = "Version 2.004",
    manufacturer: str | None = None,
    copyright_text: str | None = None,
    license_description: str | None = None,
) -> bytes:
    """Build a valid minimal SFNT TTF binary containing a `name` table."""
    records_spec: list[tuple[int, str]] = [
        (1, family),
        (2, subfamily),
        (4, full_name or f"{family} {subfamily}".strip()),
        (6, postscript_name or re.sub(r"\s+", "", family) + f"-{subfamily}"),
    ]
    if copyright_text:
        records_spec.append((0, copyright_text))
    if version:
        records_spec.append((5, version))
    if manufacturer:
        records_spec.append((8, manufacturer))
    if license_description:
        records_spec.append((13, license_description))
    records_spec.sort(key=lambda item: item[0])

    encoded_records: list[tuple[int, bytes]] = [
        (name_id, value.encode("utf-16-be")) for name_id, value in records_spec
    ]
    count = len(encoded_records)
    string_offset = 6 + count * 12
    name_header = struct.pack(">HHH", 0, count, string_offset)
    name_rec_bytes = bytearray()
    str_storage = bytearray()
    for name_id, raw in encoded_records:
        name_rec_bytes.extend(
            struct.pack(">HHHHHH", 3, 1, 0x0409, name_id, len(raw), len(str_storage))
        )
        str_storage.extend(raw)
    name_table = name_header + bytes(name_rec_bytes) + bytes(str_storage)

    tables: dict[bytes, bytes] = {b"name": name_table}
    ordered_tags = sorted(tables.keys())
    num_tables = len(ordered_tags)
    entry_selector = num_tables.bit_length() - 1
    search_range = (1 << entry_selector) * 16
    range_shift = num_tables * 16 - search_range

    offset_table = struct.pack(
        ">4sHHHH", b"\x00\x01\x00\x00", num_tables, search_range, entry_selector, range_shift
    )
    current_offset = 12 + num_tables * 16
    directory = bytearray()
    body = bytearray()
    for tag in ordered_tags:
        raw_tbl = tables[tag]
        padded_len = (len(raw_tbl) + 3) & ~3
        directory.extend(
            struct.pack(">4sIII", tag, _sfnt_checksum(raw_tbl), current_offset, len(raw_tbl))
        )
        body.extend(raw_tbl)
        body.extend(b"\x00" * (padded_len - len(raw_tbl)))
        current_offset += padded_len

    return offset_table + bytes(directory) + bytes(body)


def _find_local_render_font() -> tuple[Path | None, str]:
    """Locate a local font for synthetic poster rendering (CJK preferred, Latin fallback)."""
    cjk_candidates = [
        Path(r"C:\Windows\Fonts\simhei.ttf"),
        Path(r"C:\Windows\Fonts\msyh.ttc"),
        Path(r"C:\Windows\Fonts\simsun.ttc"),
        Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"),
        Path("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc"),
    ]
    for p in cjk_candidates:
        if p.is_file():
            return p, "版权预检测试海报"
    latin_candidates = [
        Path(r"C:\Windows\Fonts\arial.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    ]
    for p in latin_candidates:
        if p.is_file():
            return p, "Rights Precheck Poster"
    return None, "Rights Precheck Poster"


def _read_jsonl(path: Path) -> list[dict]:
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


def test_cli_font_db_status_list_and_index(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "font_db"
    corpus_dir = tmp_path / "corpus"

    rc = cli.main(["font-db", "status", "--dir", str(cache_dir)])
    assert rc == 0
    status_payload = json.loads(capsys.readouterr().out)
    assert status_payload["catalog_total"] >= 100
    assert status_payload["synced_files_count"] == 0
    assert Path(status_payload["cache_dir"]) == cache_dir.resolve()

    rc = cli.main(["font-db", "list", "--script", "zh", "--dir", str(cache_dir)])
    assert rc == 0
    list_payload = json.loads(capsys.readouterr().out)
    assert list_payload["catalog_version"]
    assert list_payload["count"] == len(list_payload["fonts"])
    zh_ids = {f["font_id"] for f in list_payload["fonts"]}
    assert "source-han-sans-sc" in zh_ids
    assert "douyin-sans" in zh_ids
    assert all(f["synced"] is False for f in list_payload["fonts"])

    corpus_dir.mkdir(parents=True, exist_ok=True)
    ttf_bytes = _build_minimal_sfnt_ttf(
        family="Source Han Sans SC",
        subfamily="Regular",
        full_name="Source Han Sans SC Regular",
        postscript_name="SourceHanSansSC-Regular",
        version="Version 2.004",
    )
    (corpus_dir / "SourceHanSansSC-Regular.ttf").write_bytes(ttf_bytes)

    rc = cli.main(["font-db", "index", "--dir", str(corpus_dir), "--cache-dir", str(cache_dir)])
    assert rc == 0
    idx_payload = json.loads(capsys.readouterr().out)
    assert idx_payload["indexed_count"] == 1

    rc = cli.main(["font-db", "list", "--synced-only", "--dir", str(cache_dir)])
    assert rc == 0
    synced_payload = json.loads(capsys.readouterr().out)
    assert synced_payload["count"] == 1
    assert synced_payload["fonts"][0]["font_id"] == "source-han-sans-sc"
    assert synced_payload["fonts"][0]["synced"] is True


def test_cli_scan_font_file_with_corpus_dir_and_cache_invalidation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    empty_db = tmp_path / "empty_db"
    monkeypatch.setenv("RIGHTS_PRECHECK_FONT_DB_DIR", str(empty_db))

    input_dir = tmp_path / "project"
    corpus_dir = tmp_path / "corpus"
    out_dir = tmp_path / "out"
    input_dir.mkdir(parents=True, exist_ok=True)
    corpus_dir.mkdir(parents=True, exist_ok=True)

    ttf_bytes = _build_minimal_sfnt_ttf(
        family="Source Han Sans SC",
        subfamily="Regular",
        full_name="Source Han Sans SC Regular",
        postscript_name="SourceHanSansSC-Regular",
        version="Version 2.004",
    )
    (input_dir / "SourceHanSansSC-Regular.ttf").write_bytes(ttf_bytes)
    (corpus_dir / "SourceHanSansSC-Regular.ttf").write_bytes(ttf_bytes)

    ctx_file = tmp_path / "context.json"
    ctx_file.write_text(
        json.dumps(
            {
                "commercial_use": "yes",
                "platforms": ["web"],
                "regions": ["CN"],
                "distribution": "public",
                "modifications": "no",
            }
        ),
        encoding="utf-8",
    )

    # Scan 1: empty font DB -> unverified hash -> candidate_match / medium
    rc1 = cli.main(
        [
            "scan",
            str(input_dir),
            "--output",
            str(out_dir),
            "--context",
            str(ctx_file),
            "--detectors",
            "font_inspect",
        ]
    )
    assert rc1 == 0
    summary1 = json.loads(capsys.readouterr().out)
    findings1 = _read_jsonl(Path(summary1["run_directory"]) / "findings.jsonl")
    assert len(findings1) == 1
    assert findings1[0]["detector"] == "font_inspect"
    assert findings1[0]["status"] == "candidate_match"
    assert findings1[0]["risk"] == "medium"
    assert findings1[0]["evidence"]["cache_hit"] is False

    # Scan 2: SAME input & SAME output, WITH --font-corpus-dir -> cache invalidated & upgraded!
    rc2 = cli.main(
        [
            "scan",
            str(input_dir),
            "--output",
            str(out_dir),
            "--context",
            str(ctx_file),
            "--detectors",
            "font_inspect",
            "--font-corpus-dir",
            str(corpus_dir),
        ]
    )
    assert rc2 == 0
    summary2 = json.loads(capsys.readouterr().out)
    findings2 = _read_jsonl(Path(summary2["run_directory"]) / "findings.jsonl")
    assert len(findings2) == 1
    assert findings2[0]["detector"] == "font_inspect"
    assert findings2[0]["evidence"]["cache_hit"] is False
    assert findings2[0]["status"] == "verified_license"
    assert findings2[0]["risk"] == "low"
    assert findings2[0]["license"]["concluded"] == "OFL-1.1"

    # Scan 3: index from a distinct local directory into RIGHTS_PRECHECK_FONT_DB_DIR and scan
    # WITHOUT --font-corpus-dir -> local_index_fingerprint changes (invalidating both Scan 1 and
    # Scan 2 cache keys) and upgrades to verified_license / low without stale cache hits!
    indexed_source_dir = tmp_path / "indexed_source"
    indexed_source_dir.mkdir(parents=True, exist_ok=True)
    (indexed_source_dir / "SourceHanSansSC-Regular.ttf").write_bytes(ttf_bytes)

    rc_idx = cli.main(
        ["font-db", "index", "--dir", str(indexed_source_dir), "--cache-dir", str(empty_db)]
    )
    assert rc_idx == 0
    _ = capsys.readouterr()

    rc3 = cli.main(
        [
            "scan",
            str(input_dir),
            "--output",
            str(out_dir),
            "--context",
            str(ctx_file),
            "--detectors",
            "font_inspect",
        ]
    )
    assert rc3 == 0
    summary3 = json.loads(capsys.readouterr().out)
    findings3 = _read_jsonl(Path(summary3["run_directory"]) / "findings.jsonl")
    assert len(findings3) == 1
    assert findings3[0]["evidence"]["cache_hit"] is False
    assert findings3[0]["status"] == "verified_license"
    assert findings3[0]["risk"] == "low"


def test_cli_scan_image_with_screen_font_inspect_and_report_rendering(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    empty_db = tmp_path / "empty_db"
    monkeypatch.setenv("RIGHTS_PRECHECK_FONT_DB_DIR", str(empty_db))

    font_path, poster_text = _find_local_render_font()
    if font_path is None:
        pytest.skip("No local TrueType font available to render synthetic poster PNG")

    input_dir = tmp_path / "posters"
    out_dir = tmp_path / "out"
    input_dir.mkdir(parents=True, exist_ok=True)

    img = Image.new("RGB", (760, 260), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    font = ImageFont.truetype(str(font_path), 56)
    draw.text((48, 92), poster_text, font=font, fill=(18, 18, 22))
    img.save(input_dir / "poster.png")

    rc = cli.main(
        [
            "scan",
            str(input_dir),
            "--output",
            str(out_dir),
            "--detectors",
            "screen_font",
        ]
    )
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    run_dir = Path(summary["run_directory"])
    findings = _read_jsonl(run_dir / "findings.jsonl")
    screen_findings = [f for f in findings if f["detector"] == "screen_font_inspect"]
    assert len(screen_findings) >= 1

    sf = screen_findings[0]
    assert sf["status"] == "needs_information"
    assert sf["risk"] == "medium"
    assert sf["rights_implicated"]
    right_entry = sf["rights_implicated"][0]
    assert right_entry["right_category"] == "美术作品著作权与字体许可合同义务"
    assert "商业宣传/海报/视频字幕/品牌标识美术字形使用权" in right_entry["specific_rights"]
    assert "画面字形比对仅作候选预检，不替代原始字库文件核验" in right_entry["legal_or_license_basis"]

    crop_paths = sf["evidence"].get("crop_paths") or []
    assert len(crop_paths) >= 1
    for rel_crop in crop_paths:
        assert (run_dir / "work" / "screen_font_inspect" / rel_crop).is_file()

    report_md = (run_dir / "report.md").read_text(encoding="utf-8")
    assert "screen_font_inspect" in report_md
    assert f"crops={len(crop_paths)}" in report_md
    assert crop_paths[0] in report_md
    assert "美术作品著作权与字体许可合同义务" in report_md


def test_cli_doctor_includes_font_db_and_screen_font_inspect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("RIGHTS_PRECHECK_FONT_DB_DIR", str(tmp_path / "doctor_db"))
    rc = cli.main(["doctor"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert "font_db" in payload
    assert payload["font_db"]["catalog_total"] >= 100
    assert "screen_font_inspect" in payload["topological_detectors"]
    font_idx = payload["topological_detectors"].index("font_inspect")
    assert payload["topological_detectors"][font_idx + 1] == "screen_font_inspect"

    font_cap = next(
        c
        for c in NETWORK_CAPABILITY_MATRIX["free_offline_builtin"]
        if c["capability"] == "font_metadata_foundry_dict_whitelist"
    )
    assert "font-db" in font_cap["summary"]
    assert "screen_font_inspect" in font_cap["summary"]


def test_cli_font_db_sync_and_path_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "sync_db"
    captured_calls: list[dict] = []

    def _fake_sync_ok(*, profile: str = "zh-core", families=None, cache_dir=None, **kwargs):
        captured_calls.append({"profile": profile, "families": families, "cache_dir": cache_dir})
        return {
            "cache_dir": str(cache_dir),
            "profile": profile,
            "requested_fonts": families or [],
            "synced_fonts": families or [],
            "indexed_files": 2,
            "skipped_no_sync_source": [],
            "errors": [],
        }

    monkeypatch.setattr(cli, "sync_free_fonts", _fake_sync_ok)
    rc_ok = cli.main(
        [
            "font-db",
            "sync",
            "--families",
            "source-han-sans-sc, douyin-sans",
            "--dir",
            str(cache_dir),
        ]
    )
    assert rc_ok == 0
    sync_out = json.loads(capsys.readouterr().out)
    assert sync_out["indexed_files"] == 2
    assert captured_calls[-1]["families"] == ["source-han-sans-sc", "douyin-sans"]

    def _fake_sync_fail(*, profile: str = "zh-core", families=None, cache_dir=None, **kwargs):
        return {
            "cache_dir": str(cache_dir),
            "profile": profile,
            "requested_fonts": ["source-han-sans-sc"],
            "synced_fonts": [],
            "indexed_files": 0,
            "skipped_no_sync_source": [],
            "errors": [{"font_id": "source-han-sans-sc", "error": "download_failed"}],
        }

    monkeypatch.setattr(cli, "sync_free_fonts", _fake_sync_fail)
    rc_fail = cli.main(["font-db", "sync", "--profile", "zh-core", "--dir", str(cache_dir)])
    assert rc_fail == 4
    fail_out = json.loads(capsys.readouterr().out)
    assert len(fail_out["errors"]) == 1

    # Invalid / missing directories exit 3
    assert cli.main(["font-db", "index", "--dir", str(tmp_path / "missing_dir")]) == 3
    _ = capsys.readouterr()

    dummy_in = tmp_path / "in_dir"
    dummy_in.mkdir()
    assert (
        cli.main(
            [
                "scan",
                str(dummy_in),
                "--output",
                str(tmp_path / "out_err"),
                "--font-corpus-dir",
                str(tmp_path / "missing_corpus"),
            ]
        )
        == 3
    )
    _ = capsys.readouterr()

    assert cli.main(["font-db", "status", "--dir", "//server/share/fonts"]) == 3
    _ = capsys.readouterr()


def test_registry_aliases_rights_taxonomy_and_report_evidence_summary() -> None:
    assert TOPOLOGICAL_ORDER[TOPOLOGICAL_ORDER.index("font_inspect") + 1] == "screen_font_inspect"
    assert GROUP_ALIASES["fonts"] == ("font_inspect", "screen_font_inspect")
    assert GROUP_ALIASES["screen_font"] == ("screen_font_inspect",)
    assert GROUP_ALIASES["images"] == ("image_inspect", "screen_font_inspect")
    assert "screen_font_inspect" in GROUP_ALIASES["video"]
    assert CANONICAL_NAMES["screen_font"] == "screen_font_inspect"
    assert CANONICAL_NAMES["screen_font_inspect"] == "screen_font_inspect"
    assert "screen_font_inspect" in OPTIONAL_IN_AUTO

    dets, opt = resolve_detectors("auto")
    assert "screen_font_inspect" in opt
    assert [d.detector_id for d in dets][-2:] == ["font_inspect", "screen_font_inspect"]

    with pytest.raises(ValueError, match="screen_font_inspect"):
        resolve_detectors("totally_unknown_detector")

    rights = infer_rights_implicated(
        detector="screen_font_inspect",
        method="screen_font_glyph_match",
        status="candidate_match",
        risk="low",
        license_info={"conditions": ["attribution_required"]},
        evidence={"artistic_text_detected": True},
    )
    assert len(rights) == 1
    assert rights[0]["right_category"] == "美术作品著作权与字体许可合同义务"
    assert "商业宣传/海报/视频字幕/品牌标识美术字形使用权" in rights[0]["specific_rights"]
    assert "艺术字/特效标题人工授权核验" in rights[0]["specific_rights"]
    assert "字体署名声明义务" in rights[0]["specific_rights"]
    assert "画面字形比对仅作候选预检，不替代原始字库文件核验" in rights[0]["legal_or_license_basis"]

    # Case 1: candidate_match with detected license, score, artistic, crops
    f_match = Finding(
        finding_id="f1",
        asset_id="a1",
        detector="screen_font_inspect",
        detector_version="0.1.0",
        method="screen_font_glyph_match",
        status="candidate_match",
        risk="low",
        candidate={"title": "思源黑体 SC"},
        license={"declared": None, "detected": "OFL-1.1", "concluded": None},
        evidence={
            "top1_score": 0.912,
            "artistic_text_detected": True,
            "crop_paths": ["crops/poster_r0.png", "crops/poster_c0_ch0.png"],
        },
    )
    summary_match = _format_evidence_summary(f_match)
    assert "思源黑体 SC" in summary_match
    assert "score=0.912" in summary_match
    assert "artistic=true" in summary_match
    assert "crops=2" in summary_match
    assert "crops/poster_r0.png" in summary_match

    # Case 2: needs_information where candidate.title is None, falls back to top_candidates[0]["display_name"]
    f_low = Finding(
        finding_id="f2",
        asset_id="a1",
        detector="screen_font_inspect",
        detector_version="0.1.0",
        method="screen_font_glyph_match",
        status="needs_information",
        risk="medium",
        candidate={"title": None},
        license={"declared": None, "detected": None, "concluded": None},
        evidence={
            "top1_score": 0.631,
            "top_candidates": [{"display_name": "阿里巴巴普惠体 2.0"}],
            "artistic_text_detected": False,
            "crop_paths": ["crops/poster_r1.png"],
        },
    )
    summary_low = _format_evidence_summary(f_low)
    assert "阿里巴巴普惠体 2.0" in summary_low
    assert "score=0.631" in summary_low
    assert "artistic=true" not in summary_low
    assert "crops=1" in summary_low
    assert "crops/poster_r1.png" in summary_low
