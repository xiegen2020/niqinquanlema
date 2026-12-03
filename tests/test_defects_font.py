from __future__ import annotations

import http.client
import io
from pathlib import Path
import re
import struct
import sys
import time
import urllib.error
import zipfile

import pytest

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from rights_precheck import font_catalog as fc
from rights_precheck.detectors.base import RunContext
from rights_precheck.detectors.font_inspect import FontInspectionDetector
from rights_precheck.font_catalog import _download_bounded_stream, sync_free_fonts
from rights_precheck.inventory import Asset, InventoryItem, sha256_file
from rights_precheck.ledger import FontWhitelist
from rights_precheck.models import UsageContext, make_asset_id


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
    version: str | None = None,
    manufacturer: str | None = None,
    copyright_text: str | None = None,
    license_description: str | None = None,
) -> bytes:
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

    encoded_records = [(name_id, value.encode("utf-16-be")) for name_id, value in records_spec]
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

    offset_table = struct.pack(">4sHHHH", b"\x00\x01\x00\x00", 1, 16, 0, 0)
    padded_len = (len(name_table) + 3) & ~3
    directory = struct.pack(">4sIII", b"name", _sfnt_checksum(name_table), 12 + 16, len(name_table))
    return offset_table + directory + name_table + (b"\x00" * (padded_len - len(name_table)))


def _write_font_item(root: Path, filename: str, font_bytes: bytes) -> InventoryItem:
    root.mkdir(parents=True, exist_ok=True)
    path = root / filename
    path.write_bytes(font_bytes)
    content_id = "sha256:" + sha256_file(path)
    asset = Asset(
        asset_id=make_asset_id(filename, None, content_id),
        content_id=content_id,
        kind="font",
        path=filename,
        mime="font/ttf",
        size=len(font_bytes),
        source_path=filename,
    )
    return InventoryItem(asset=asset, absolute_path=path)


def _scan_one(
    detector: FontInspectionDetector,
    item: InventoryItem,
    usage: UsageContext,
    tmp_path: Path,
) -> dict:
    run_ctx = RunContext(
        usage=usage,
        input_root=item.absolute_path.parent,
        work_dir=tmp_path / "work",
        network_allowed=False,
    )
    raw_res = detector.detect_workspace([item], run_ctx)
    evaluated = detector.evaluate_with_context(raw_res, usage)
    findings = evaluated.findings_by_asset[item.asset.asset_id]
    assert len(findings) == 1
    return findings[0]


class _StreamWithHeaders(io.BytesIO):
    def __init__(self, data: bytes, headers: object) -> None:
        super().__init__(data)
        self.headers = headers


def _make_zip_bytes(member_name: str, payload: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(member_name, payload)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Defect 1: Official unmodified RFN fonts under project modifications="yes"
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("font_id", "family", "ps_name", "expected_spdx", "expected_rfn"),
    [
        ("lato", "Lato", "Lato-Regular", "OFL-1.1", "Lato"),
        ("fira-sans", "Fira Sans", "FiraSans-Regular", "OFL-1.1", "Fira"),
        ("ubuntu", "Ubuntu", "Ubuntu-Regular", "Ubuntu-Font-1.0", "Ubuntu"),
        ("noto-sans", "Noto Sans", "NotoSans-Regular", "OFL-1.1", "Noto"),
        ("zcool-xiaowei", "ZCOOL XiaoWei", "ZCOOLXiaoWei-Regular", "OFL-1.1", "ZCOOL XiaoWei"),
    ],
)
def test_official_unmodified_rfn_fonts_verify_under_project_modifications_yes(
    tmp_path: Path,
    font_id: str,
    family: str,
    ps_name: str,
    expected_spdx: str,
    expected_rfn: str,
) -> None:
    cache_dir = tmp_path / f"cache_{font_id}"
    font_bytes = _build_minimal_sfnt_ttf(
        family=family,
        subfamily="Regular",
        full_name=f"{family} Regular",
        postscript_name=ps_name,
        version="Version 2.000",
        license_description="This Font Software is licensed under the SIL Open Font License, Version 1.1.",
    )
    sync_res = sync_free_fonts(
        families=[font_id],
        cache_dir=cache_dir,
        opener=lambda _url, _timeout: io.BytesIO(font_bytes),
    )
    assert sync_res["errors"] == []
    assert sync_res["indexed_files"] == 1

    item = _write_font_item(tmp_path / "project", f"{ps_name}.ttf", font_bytes)
    detector = FontInspectionDetector(font_db_dir=cache_dir)

    usage = UsageContext(commercial_use="yes", distribution="public", modifications="yes")
    finding = _scan_one(detector, item, usage, tmp_path)

    assert finding["status"] == "verified_license"
    assert finding["risk"] == "low"
    assert finding["license"]["concluded"] == expected_spdx
    assert finding["license"]["scope_checked"] is True
    assert f"reserved_font_name:{expected_rfn}" in finding["license"]["conditions"]
    assert finding["missing_evidence"] == []
    expected_advisory = (
        f"字体存在 Reserved Font Name（{expected_rfn}）：当前文件 SHA-256 为官方原版未修改构件，"
        "可直接商用；若后续修改或子集化字体文件本身，须重命名且不得沿用保留字体名"
    )
    assert expected_advisory in finding["recommendations"]
    assert not any("Noto Sans CJK SC" in rec for rec in finding["recommendations"])
    assert detector.rules_version == "font-rules-2026-12-v10"


def test_whitelisted_unmodified_rfn_font_verifies_under_modifications_yes(tmp_path: Path) -> None:
    cache_dir = tmp_path / "empty_cache"
    font_bytes = _build_minimal_sfnt_ttf(
        family="Acme Sans",
        subfamily="Regular",
        full_name="Acme Sans Regular",
        postscript_name="AcmeSans-Regular",
        version="Version 1.000",
    )
    item = _write_font_item(tmp_path / "project", "AcmeSans-Regular.ttf", font_bytes)
    whitelist = FontWhitelist(
        [
            {
                "sha256": item.asset.content_id,
                "license": "OFL-1.1",
                "source_url": "https://example.com/acme-sans",
                "version": "1.0",
                "checked_at": "2026-12-02",
                "commercial_use": True,
                "redistribution_allowed": True,
                "embedding_allowed": True,
                "modification_allowed": True,
                "reserved_font_name": "Acme",
                "regions": ["global"],
                "platforms": ["all"],
            }
        ]
    )
    detector = FontInspectionDetector(font_whitelist=whitelist, font_db_dir=cache_dir)
    usage = UsageContext(commercial_use="yes", distribution="distribution", modifications="yes")
    finding = _scan_one(detector, item, usage, tmp_path)

    assert finding["status"] == "verified_license"
    assert finding["risk"] == "low"
    assert finding["license"]["concluded"] == "OFL-1.1"
    assert finding["license"]["scope_checked"] is True
    assert "reserved_font_name:Acme" in finding["license"]["conditions"]
    assert finding["missing_evidence"] == []
    assert any(
        "Reserved Font Name（Acme）" in rec and "官方原版未修改构件" in rec
        for rec in finding["recommendations"]
    )


@pytest.mark.parametrize("modifications", ["no", "yes"])
def test_subsetted_rfn_font_blocks_as_needs_information_medium(
    tmp_path: Path, modifications: str
) -> None:
    cache_dir = tmp_path / "cache"
    subset_bytes = _build_minimal_sfnt_ttf(
        family="Lato",
        subfamily="Regular",
        full_name="Lato Regular",
        postscript_name="Lato-Regular",
        version="Version 2.015; pyftsubset",
        license_description="This Font Software is licensed under the SIL Open Font License, Version 1.1.",
    )
    sync_res = sync_free_fonts(
        families=["lato"],
        cache_dir=cache_dir,
        opener=lambda _url, _timeout: io.BytesIO(subset_bytes),
    )
    assert sync_res["errors"] == []

    item = _write_font_item(tmp_path / "project", "Lato-Regular.ttf", subset_bytes)
    detector = FontInspectionDetector(font_db_dir=cache_dir)
    usage = UsageContext(commercial_use="yes", distribution="public", modifications=modifications)
    finding = _scan_one(detector, item, usage, tmp_path)

    assert finding["status"] == "needs_information"
    assert finding["risk"] == "medium"
    assert finding["license"]["concluded"] is None
    assert "reserved_font_name:Lato" in finding["license"]["conditions"]
    assert any("Reserved Font Name（Lato）" in msg for msg in finding["missing_evidence"])
    assert any("Reserved Font Name" in rec for rec in finding["recommendations"])


def test_unmodified_rfn_font_still_respects_other_scope_gaps(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    font_bytes = _build_minimal_sfnt_ttf(
        family="Lato",
        subfamily="Regular",
        full_name="Lato Regular",
        postscript_name="Lato-Regular",
        version="Version 2.015",
    )
    sync_res = sync_free_fonts(
        families=["lato"],
        cache_dir=cache_dir,
        opener=lambda _url, _timeout: io.BytesIO(font_bytes),
    )
    assert sync_res["errors"] == []

    item = _write_font_item(tmp_path / "project", "Lato-Regular.ttf", font_bytes)
    detector = FontInspectionDetector(font_db_dir=cache_dir)

    # commercial_use="unknown" must still block as needs_information (for unknown commercial_use, NOT RFN)
    unknown_finding = _scan_one(
        detector,
        item,
        UsageContext(commercial_use="unknown", distribution="public", modifications="yes"),
        tmp_path,
    )
    assert unknown_finding["status"] == "needs_information"
    assert unknown_finding["risk"] == "medium"
    assert any("commercial_use=unknown" in m for m in unknown_finding["missing_evidence"])
    assert not any("Reserved Font Name" in m for m in unknown_finding["missing_evidence"])

    # modifications="no" + commercial_use="yes" -> verified_license with RFN condition & advisory
    clean_finding = _scan_one(
        detector,
        item,
        UsageContext(commercial_use="yes", distribution="public", modifications="no"),
        tmp_path,
    )
    assert clean_finding["status"] == "verified_license"
    assert clean_finding["risk"] == "low"
    assert "reserved_font_name:Lato" in clean_finding["license"]["conditions"]
    assert any("Reserved Font Name（Lato）" in rec for rec in clean_finding["recommendations"])


# ---------------------------------------------------------------------------
# Defect 2: Content-Length truncation detection & retry in font_catalog.py
# ---------------------------------------------------------------------------


def test_download_bounded_stream_detects_truncation_and_preserves_compatibility(
    tmp_path: Path,
) -> None:
    # 1. Dict headers with Content-Length > actual bytes -> OSError("truncated download: ...")
    dest1 = tmp_path / "dict_trunc.bin"
    with pytest.raises(OSError, match=r"truncated download: got 250 bytes, expected 1000"):
        _download_bounded_stream(
            lambda _u, _t: _StreamWithHeaders(b"x" * 250, {"Content-Length": "1000"}),
            "https://example.com/a.zip",
            10.0,
            dest1,
            max_bytes=2048,
        )

    # 2. Lowercase dict headers with explicit Content-Encoding: identity -> still detects truncation
    dest2 = tmp_path / "identity_trunc.bin"
    with pytest.raises(OSError, match=r"truncated download: got 100 bytes, expected 500"):
        _download_bounded_stream(
            lambda _u, _t: _StreamWithHeaders(
                b"y" * 100, {"content-length": "500", "content-encoding": "Identity"}
            ),
            "https://example.com/b.zip",
            10.0,
            dest2,
            max_bytes=2048,
        )

    # 3. http.client.HTTPMessage headers -> detects truncation
    http_headers = http.client.HTTPMessage()
    http_headers["Content-Length"] = "800"
    dest3 = tmp_path / "httpmessage_trunc.bin"
    with pytest.raises(OSError, match=r"truncated download: got 200 bytes, expected 800"):
        _download_bounded_stream(
            lambda _u, _t: _StreamWithHeaders(b"z" * 200, http_headers),
            "https://example.com/c.zip",
            10.0,
            dest3,
            max_bytes=2048,
        )

    # 4. Non-identity Content-Encoding (e.g. gzip) -> skips Content-Length mismatch check
    dest4 = tmp_path / "gzip_ok.bin"
    got4 = _download_bounded_stream(
        lambda _u, _t: _StreamWithHeaders(
            b"g" * 250, {"Content-Length": "1000", "Content-Encoding": "gzip"}
        ),
        "https://example.com/d.zip",
        10.0,
        dest4,
        max_bytes=2048,
    )
    assert got4 == 250
    assert dest4.read_bytes() == b"g" * 250

    # 5. Exact Content-Length match -> succeeds
    dest5 = tmp_path / "exact_ok.bin"
    got5 = _download_bounded_stream(
        lambda _u, _t: _StreamWithHeaders(b"e" * 300, {"Content-Length": "300"}),
        "https://example.com/e.zip",
        10.0,
        dest5,
        max_bytes=2048,
    )
    assert got5 == 300

    # 6. Plain io.BytesIO without .headers -> 100% compatible
    dest6 = tmp_path / "no_headers.bin"
    got6 = _download_bounded_stream(
        lambda _u, _t: io.BytesIO(b"hello world"),
        "https://example.com/f.zip",
        10.0,
        dest6,
        max_bytes=2048,
    )
    assert got6 == 11
    assert dest6.read_bytes() == b"hello world"

    # 7. Non-positive or malformed Content-Length -> ignored safely
    for idx, raw_cl in enumerate(("0", "-10", "not-a-number")):
        dest_misc = tmp_path / f"misc_{idx}.bin"
        got_misc = _download_bounded_stream(
            lambda _u, _t, cl=raw_cl: _StreamWithHeaders(b"abc", {"Content-Length": cl}),
            "https://example.com/m.zip",
            10.0,
            dest_misc,
            max_bytes=2048,
        )
        assert got_misc == 3


def test_sync_free_fonts_retries_truncated_zip_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    smiley_ttf = _build_minimal_sfnt_ttf(
        family="Smiley Sans",
        subfamily="Oblique",
        full_name="Smiley Sans Oblique",
        postscript_name="SmileySans-Oblique",
        version="Version 2.0.1",
    )
    full_zip = _make_zip_bytes("SmileySans-Oblique.ttf", smiley_ttf)
    truncated_zip = full_zip[: len(full_zip) // 2]
    assert len(truncated_zip) < len(full_zip)

    sleeps: list[float] = []
    monkeypatch.setattr(time, "sleep", sleeps.append)

    attempts = 0

    def flaky_opener(_url: str, _timeout: float) -> _StreamWithHeaders:
        nonlocal attempts
        attempts += 1
        headers = http.client.HTTPMessage()
        headers["Content-Length"] = str(len(full_zip))
        if attempts == 1:
            return _StreamWithHeaders(truncated_zip, headers)
        return _StreamWithHeaders(full_zip, headers)

    cache_dir = tmp_path / "cache_smiley"
    res = sync_free_fonts(families=["smiley-sans"], cache_dir=cache_dir, opener=flaky_opener)

    assert attempts == 2
    assert sleeps == [0.25]
    assert res["errors"] == []
    assert res["synced_fonts"] == ["smiley-sans"]
    assert res["indexed_files"] == 1
    assert (cache_dir / "fonts" / "smiley-sans" / "SmileySans-Oblique.ttf").is_file()


def test_sync_free_fonts_retries_transient_oserror_and_exhausts_at_three_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inter_ttf = _build_minimal_sfnt_ttf(
        family="Inter",
        subfamily="Regular",
        full_name="Inter Regular",
        postscript_name="Inter-Regular",
        version="Version 4.1",
    )
    truncated_ttf = inter_ttf[: max(16, len(inter_ttf) // 3)]

    sleeps: list[float] = []
    monkeypatch.setattr(time, "sleep", sleeps.append)

    # Case A: attempt 1 OSError, attempt 2 truncated, attempt 3 full -> recovers on attempt 3
    calls_a = 0

    def recover_on_third(_url: str, _timeout: float) -> _StreamWithHeaders:
        nonlocal calls_a
        calls_a += 1
        if calls_a == 1:
            raise OSError("connection reset by proxy")
        headers = {"Content-Length": str(len(inter_ttf))}
        if calls_a == 2:
            return _StreamWithHeaders(truncated_ttf, headers)
        return _StreamWithHeaders(inter_ttf, headers)

    res_a = sync_free_fonts(
        families=["inter"],
        cache_dir=tmp_path / "cache_third",
        opener=recover_on_third,
    )
    assert calls_a == 3
    assert sleeps == [0.25, 0.5]
    assert res_a["errors"] == []
    assert res_a["synced_fonts"] == ["inter"]
    assert res_a["indexed_files"] == 1
    assert (tmp_path / "cache_third" / "fonts" / "inter" / "Inter[opsz,wght].ttf").is_file()

    # Case B: all 3 attempts truncate -> fails cleanly after 3 attempts with download_failed
    sleeps.clear()
    calls_b = 0

    def always_truncated(_url: str, _timeout: float) -> _StreamWithHeaders:
        nonlocal calls_b
        calls_b += 1
        return _StreamWithHeaders(truncated_ttf, {"Content-Length": str(len(inter_ttf))})

    cache_fail = tmp_path / "cache_fail"
    res_b = sync_free_fonts(
        families=["inter"],
        cache_dir=cache_fail,
        opener=always_truncated,
    )
    assert calls_b == 3
    assert sleeps == [0.25, 0.5]
    assert res_b["indexed_files"] == 0
    assert res_b["synced_fonts"] == []
    assert len(res_b["errors"]) == 1
    assert res_b["errors"][0]["error"] == "download_failed"
    assert "truncated download" in res_b["errors"][0]["message"]
    assert list((cache_fail / ".staging").iterdir()) == []

    # Case C: non-retryable HTTP 404 or max_bytes overflow -> does NOT retry
    sleeps.clear()
    calls_404 = 0

    def not_found_opener(url: str, _timeout: float) -> _StreamWithHeaders:
        nonlocal calls_404
        calls_404 += 1
        raise urllib.error.HTTPError(url, 404, "Not Found", http.client.HTTPMessage(), None)

    res_404 = sync_free_fonts(
        families=["inter"],
        cache_dir=tmp_path / "cache_404",
        opener=not_found_opener,
    )
    assert calls_404 == 1
    assert sleeps == []
    assert res_404["errors"][0]["error"] == "download_failed"

    monkeypatch.setattr(fc, "MAX_ARCHIVE_BYTES", 32)
    calls_cap = 0

    def oversized_opener(_url: str, _timeout: float) -> io.BytesIO:
        nonlocal calls_cap
        calls_cap += 1
        return io.BytesIO(b"A" * 128)

    res_cap = sync_free_fonts(
        families=["inter"],
        cache_dir=tmp_path / "cache_cap",
        opener=oversized_opener,
    )
    assert calls_cap == 1
    assert sleeps == []
    assert res_cap["errors"][0]["error"] == "download_failed"
