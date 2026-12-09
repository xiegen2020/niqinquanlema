from __future__ import annotations

import io
import json
from pathlib import Path
import re
import struct
import sys
import zipfile

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import rights_precheck.detectors.font_inspect as font_inspect
from rights_precheck.detectors.base import RunContext
from rights_precheck.detectors.font_inspect import (
    SAFE_OPEN_FONT_RECOMMENDATIONS,
    FontInspectionDetector,
    assess_screen_font_candidate,
    match_builtin_font_catalog,
    parse_font_metadata,
    parse_sfnt_name_table_stdlib,
)
from rights_precheck.font_catalog import LOCAL_INDEX_FILENAME, index_local_font_dir, sync_free_fonts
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


def test_synced_open_source_font_auto_verifies_via_local_index(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    font_bytes = _build_minimal_sfnt_ttf(
        family="Source Han Sans SC",
        subfamily="Regular",
        full_name="Source Han Sans SC Regular",
        postscript_name="SourceHanSansSC-Regular",
        version="Version 2.004",
    )
    result = sync_free_fonts(
        families=["source-han-sans-sc"], cache_dir=cache_dir,
        opener=lambda _url, _timeout: io.BytesIO(font_bytes),
    )
    assert result["errors"] == []
    assert result["indexed_files"] == 1

    item = _write_font_item(tmp_path / "project", "SourceHanSansSC-Regular.ttf", font_bytes)
    detector = FontInspectionDetector(font_db_dir=cache_dir)
    finding = _scan_one(detector, item, UsageContext(commercial_use="yes"), tmp_path)

    assert finding["status"] == "verified_license"
    assert finding["risk"] == "low"
    assert finding["license"]["concluded"] == "OFL-1.1"
    assert finding["license"]["scope_checked"] is True
    assert finding["coverage"]["database"] == "official-font-sha256-index"

    # Stored terms can lag the current catalog. Revalidate the official hash against it.
    index_file = cache_dir / LOCAL_INDEX_FILENAME
    payload = json.loads(index_file.read_text(encoding="utf-8"))
    payload["entries"][0].update(commercial_use=False, attribution_required=True, license_spdx="stale")
    index_file.write_text(json.dumps(payload), encoding="utf-8")
    current = _scan_one(FontInspectionDetector(font_db_dir=cache_dir), item, UsageContext(commercial_use="yes"), tmp_path)
    assert current["license"]["concluded"] == "OFL-1.1"
    assert "attribution_required" not in current["license"]["conditions"]


def test_free_commercial_proprietary_allows_commercial_but_blocks_modification(tmp_path: Path) -> None:
    corpus_dir = tmp_path / "corpus"
    cache_dir = tmp_path / "cache"
    font_bytes = _build_minimal_sfnt_ttf(
        family="Alibaba PuHuiTi 2.0",
        subfamily="Regular",
        full_name="Alibaba PuHuiTi 2.0 Regular",
        postscript_name="AlibabaPuHuiTi-2-55-Regular",
        version="Version 2.0",
    )
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / "AlibabaPuHuiTi-2.0-Regular.ttf").write_bytes(font_bytes)
    idx_res = index_local_font_dir(corpus_dir, cache_dir=cache_dir)
    assert idx_res["indexed_count"] == 1

    item = _write_font_item(tmp_path / "project", "AlibabaPuHuiTi.ttf", font_bytes)
    usage = UsageContext(commercial_use="yes", modifications="no", distribution="public")
    indexed = _scan_one(FontInspectionDetector(font_db_dir=cache_dir), item, usage, tmp_path)
    assert (indexed["status"], indexed["risk"]) == ("candidate_match", "medium")
    assert indexed["license"]["detected"] is None
    assert indexed["license"]["concluded"] is None
    assert indexed["evidence"]["candidate_reference_license"] == "Proprietary-Free-Commercial"
    index_file = cache_dir / LOCAL_INDEX_FILENAME
    payload = json.loads(index_file.read_text(encoding="utf-8"))
    del payload["entries"][0]["provenance"]
    index_file.write_text(json.dumps(payload), encoding="utf-8")
    legacy = _scan_one(FontInspectionDetector(font_db_dir=cache_dir), item, usage, tmp_path)
    assert legacy["evidence"]["local_index_entry"]["provenance"] == "legacy_unverified"
    assert (legacy["status"], legacy["risk"]) == ("candidate_match", "medium")
    assert legacy["license"]["concluded"] is None

    whitelist = FontWhitelist([{
        "sha256": item.asset.content_id,
        "license": "Proprietary-Free-Commercial",
        "source_url": "https://www.alibabafonts.com/",
        "version": "2.0",
        "checked_at": "2026-12-02",
        "commercial_use": True,
        "modification_allowed": False,
        "redistribution_allowed": False,
        "regions": ["global"],
        "platforms": ["all"],
    }])
    detector = FontInspectionDetector(font_whitelist=whitelist, font_db_dir=cache_dir)

    ok_finding = _scan_one(
        detector,
        item,
        UsageContext(commercial_use="yes", modifications="no", distribution="public"),
        tmp_path,
    )
    assert ok_finding["status"] == "verified_license"
    assert ok_finding["risk"] == "low"
    assert ok_finding["license"]["concluded"] == "Proprietary-Free-Commercial"

    mod_finding = _scan_one(
        detector,
        item,
        UsageContext(commercial_use="yes", modifications="yes", distribution="public"),
        tmp_path,
    )
    assert mod_finding["status"] == "confirmed_conflict"
    assert mod_finding["risk"] == "high"

    dist_finding = _scan_one(
        detector,
        item,
        UsageContext(commercial_use="yes", modifications="no", distribution="distribution"),
        tmp_path,
    )
    assert dist_finding["status"] == "confirmed_conflict"
    assert dist_finding["risk"] == "high"


def test_misans_carries_attribution_required_condition(tmp_path: Path) -> None:
    corpus_dir = tmp_path / "corpus"
    cache_dir = tmp_path / "cache"
    font_bytes = _build_minimal_sfnt_ttf(
        family="MiSans",
        subfamily="Regular",
        full_name="MiSans Regular",
        postscript_name="MiSans-Regular",
        version="Version 4.0",
    )
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / "MiSans-Regular.ttf").write_bytes(font_bytes)
    idx_res = index_local_font_dir(corpus_dir, cache_dir=cache_dir)
    assert idx_res["indexed_count"] == 1

    item = _write_font_item(tmp_path / "project", "MiSans-Regular.ttf", font_bytes)
    whitelist = FontWhitelist([{
        "sha256": item.asset.content_id,
        "license": "Proprietary-Free-Commercial",
        "source_url": "https://hyperos.mi.com/font/",
        "version": "4.0",
        "checked_at": "2026-12-02",
        "commercial_use": True,
        "attribution_required": True,
        "regions": ["global"],
        "platforms": ["all"],
    }])
    detector = FontInspectionDetector(font_whitelist=whitelist, font_db_dir=cache_dir)
    finding = _scan_one(detector, item, UsageContext(commercial_use="yes"), tmp_path)

    assert finding["status"] == "verified_license"
    assert finding["risk"] == "low"
    assert "attribution_required" in finding["license"]["conditions"]
    assert any("attribution" in rec.lower() or "署名" in rec for rec in finding["recommendations"])


def test_conditional_free_founder_never_auto_verifies(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    font_bytes = _build_minimal_sfnt_ttf(
        family="方正黑体简体",
        subfamily="Regular",
        full_name="方正黑体简体",
        postscript_name="FZHTJW--GB1-0",
        manufacturer="Founder Electronics",
    )
    item = _write_font_item(tmp_path / "project", "FZHTJW.ttf", font_bytes)
    detector = FontInspectionDetector(font_db_dir=cache_dir)

    for usage in (
        UsageContext(commercial_use="yes"),
        UsageContext(commercial_use="no"),
        UsageContext(commercial_use="unknown"),
    ):
        finding = _scan_one(detector, item, usage, tmp_path)
        assert finding["status"] == "needs_information"
        assert finding["risk"] == "medium"
        combined = " ".join(finding["missing_evidence"] + finding["recommendations"])
        assert "书面" in combined or "written" in combined.lower()


def test_commercial_foundry_tencent_and_microsoft_flag_high_risk(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    detector = FontInspectionDetector(font_db_dir=cache_dir)

    for fname, family, ps in (
        ("TencentSans.ttf", "TencentSans", "TencentSans-W7"),
        ("msyh.ttf", "Microsoft YaHei", "MicrosoftYaHei"),
    ):
        font_bytes = _build_minimal_sfnt_ttf(
            family=family,
            subfamily="Regular",
            full_name=family,
            postscript_name=ps,
        )
        item = _write_font_item(tmp_path / "project", fname, font_bytes)
        finding = _scan_one(detector, item, UsageContext(commercial_use="yes"), tmp_path)
        assert finding["status"] == "candidate_match"
        assert finding["risk"] == "high"
        assert "commercial_font_license_required" in finding["license"]["conditions"]


def test_explicit_user_whitelist_overrides_commercial_for_purchased_font(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    font_bytes = _build_minimal_sfnt_ttf(
        family="方正兰亭黑",
        subfamily="Regular",
        full_name="方正兰亭黑简体",
        postscript_name="FZLTHJW--GB1-0",
        manufacturer="Beijing Founder Electronics",
        copyright_text="Copyright Founder",
    )
    item = _write_font_item(tmp_path / "project", "FZLTH.ttf", font_bytes)

    wl = FontWhitelist(
        entries=[
            {
                "sha256": item.asset.content_id,
                "license": "Founder-Commercial-Authorized",
                "source_url": "https://www.foundertype.com/",
                "version": "1.0",
                "checked_at": "2026-12-02",
                "commercial_use": True,
                "redistribution_allowed": False,
                "embedding_allowed": True,
                "modification_allowed": False,
                "regions": ["global"],
                "platforms": ["all"],
            }
        ]
    )
    detector = FontInspectionDetector(font_whitelist=wl, font_db_dir=cache_dir)
    finding = _scan_one(
        detector,
        item,
        UsageContext(commercial_use="yes", distribution="public", modifications="no"),
        tmp_path,
    )

    assert finding["status"] == "verified_license"
    assert finding["risk"] == "low"
    assert finding["license"]["concluded"] == "Founder-Commercial-Authorized"
    assert finding["coverage"]["database"] == "per-font-sha256-whitelist"


def test_unindexed_open_source_metadata_stays_candidate_medium(tmp_path: Path) -> None:
    cache_dir = tmp_path / "empty_cache"
    font_bytes = _build_minimal_sfnt_ttf(
        family="Source Han Sans SC",
        subfamily="Regular",
        full_name="Source Han Sans SC Regular",
        postscript_name="SourceHanSansSC-Regular",
        license_description="SIL Open Font License 1.1",
    )
    item = _write_font_item(tmp_path / "project", "SourceHanSansSC-Regular.ttf", font_bytes)
    detector = FontInspectionDetector(font_db_dir=cache_dir)
    finding = _scan_one(detector, item, UsageContext(commercial_use="yes"), tmp_path)

    assert finding["status"] == "candidate_match"
    assert finding["risk"] == "medium"
    assert finding["license"]["concluded"] is None
    assert finding["license"]["detected"] is None
    assert finding["license"]["declared"] == "OFL-1.1"
    assert finding["evidence"]["name_table_license_spdx"] == "OFL-1.1"
    assert finding["evidence"]["name_table_summary"]["license_description"] == "SIL Open Font License 1.1"
    assert finding["evidence"]["candidate_reference_license"] == "OFL-1.1"
    assert finding["coverage"]["database"] == "builtin-font-catalog+name-table"
    assert any("font-db sync" in rec for rec in finding["recommendations"])


def test_cache_config_changes_when_local_index_changes(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    corpus_dir = tmp_path / "corpus"
    detector_before = FontInspectionDetector(font_db_dir=cache_dir)
    assert detector_before.config["local_index_fingerprint"] is None
    assert "whitelist_fingerprint" in detector_before.config
    assert detector_before.config["catalog_version"]

    font_bytes = _build_minimal_sfnt_ttf(
        family="Source Han Sans SC",
        subfamily="Regular",
        full_name="Source Han Sans SC Regular",
        postscript_name="SourceHanSansSC-Regular",
    )
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / "SourceHanSansSC-Regular.ttf").write_bytes(font_bytes)
    index_local_font_dir(corpus_dir, cache_dir=cache_dir)

    detector_after = FontInspectionDetector(font_db_dir=cache_dir)
    assert detector_after.config["local_index_fingerprint"] is not None
    assert (
        detector_after.config["local_index_fingerprint"]
        != detector_before.config["local_index_fingerprint"]
    )
    assert detector_after.cache_identity() != detector_before.cache_identity()


def test_backward_compatible_exports_and_conditional_index_guard(tmp_path: Path) -> None:
    assert not hasattr(font_inspect, "KNOWN_OPEN_FONT_CATALOG")
    assert not hasattr(font_inspect, "COMMERCIAL_FOUNDRY_SIGNATURES")
    assert callable(parse_font_metadata)
    assert callable(parse_sfnt_name_table_stdlib)
    assert callable(match_builtin_font_catalog)
    assert callable(assess_screen_font_candidate)
    assert isinstance(SAFE_OPEN_FONT_RECOMMENDATIONS, str)

    m = match_builtin_font_catalog({"family": "Source Han Sans SC", "full_name": "Source Han Sans SC Regular"})
    assert m is not None
    for key in ("catalog_type", "id", "font_id", "label", "reference_license", "commercial_foundry_hit", "note", "entry"):
        assert key in m

    # Even if a persisted local_font_index.json contains a conditional_free_commercial entry,
    # evaluate_with_context MUST fail closed to needs_information / medium.
    cache_dir = tmp_path / "tampered_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    font_bytes = _build_minimal_sfnt_ttf(
        family="方正黑体简体",
        subfamily="Regular",
        full_name="方正黑体简体",
        postscript_name="FZHTJW",
    )
    item = _write_font_item(tmp_path / "project", "FZHTJW.ttf", font_bytes)
    sha_hex = item.asset.content_id.split(":", 1)[1]
    (cache_dir / LOCAL_INDEX_FILENAME).write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "catalog_version": "2026-12-02",
                "entries": [
                    {
                        "sha256": sha_hex,
                        "path": str(item.absolute_path),
                        "catalog_font_id": "founder-free-four",
                        "provenance": "official_sync",
                        "display_name": "方正免费商用四款",
                        "license_category": "open_source",
                        "license_spdx": "OFL-1.1",
                        "commercial_use": True,
                        "redistribution_allowed": False,
                        "embedding_allowed": False,
                        "modification_allowed": False,
                        "attribution_required": False,
                        "reserved_font_name": "方正",
                        "source_url": "https://www.foundertype.com/",
                        "checked_at": "2026-12-02T00:00:00Z",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    detector = FontInspectionDetector(font_db_dir=cache_dir)
    finding = _scan_one(detector, item, UsageContext(commercial_use="yes"), tmp_path)
    assert finding["status"] == "needs_information"
    assert finding["risk"] == "medium"

    # Unknown font not in catalog and not in SHA-256 index stays needs_information / medium
    unknown_bytes = _build_minimal_sfnt_ttf(
        family="Completely Unknown Custom Font",
        subfamily="Regular",
        license_description="SIL Open Font License 1.1",
    )
    unknown_item = _write_font_item(tmp_path / "project", "UnknownCustom.ttf", unknown_bytes)
    unknown_finding = _scan_one(detector, unknown_item, UsageContext(commercial_use="yes"), tmp_path)
    assert unknown_finding["status"] == "needs_information"
    assert unknown_finding["risk"] == "medium"
    assert unknown_finding["coverage"]["database"] == "font-name-table-only"
