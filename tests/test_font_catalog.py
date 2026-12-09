from __future__ import annotations

import importlib.resources
import json
from pathlib import Path
import re
import sys
import tomllib

CATALOG_PATH = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "rights_precheck"
    / "data"
    / "free_commercial_fonts.json"
)

ALLOWED_CATEGORIES = {
    "open_source",
    "free_commercial_proprietary",
    "conditional_free_commercial",
}
ALLOWED_STYLES = {
    "sans",
    "serif",
    "kai",
    "round",
    "mono",
    "handwriting",
    "display",
}
ALLOWED_ARCHIVES = {"none", "zip"}
REQUIRED_FONT_FIELDS = {
    "font_id",
    "display_name",
    "family_names",
    "postscript_prefixes",
    "exact_only",
    "scripts",
    "style",
    "license_category",
    "license_spdx",
    "commercial_use",
    "redistribution_allowed",
    "embedding_allowed",
    "modification_allowed",
    "attribution_required",
    "reserved_font_name",
    "source_url",
    "sync_sources",
    "notes",
}

EXPECTED_OPEN_ZH_IDS = {
    "source-han-sans-sc",
    "source-han-serif-sc",
    "source-han-mono",
    "noto-sans-cjk-sc",
    "noto-serif-cjk-sc",
    "lxgw-wenkai",
    "lxgw-wenkai-mono",
    "lxgw-neo-xihei",
    "lxgw-marker-gothic",
    "douyin-sans",
    "smiley-sans",
    "zcool-kuaile",
    "zcool-qingke-huangyou",
    "zcool-xiaowei",
    "ma-shan-zheng",
    "liu-jian-mao-cao",
    "long-cang",
    "zhi-mang-xing",
    "sarasa-gothic",
    "maple-mono-cn",
    "wqy-microhei",
    "wqy-zenhei",
    "jf-openhuninn",
    "glow-sans",
    "gen-seki-gothic",
    "resource-han-rounded",
    "gen-sen-rounded",
    "gen-wan-min",
    "gen-yo-gothic",
    "chill-round",
    "huiwen-mincho",
    "zhuque-fangsong",
    "yozai-font",
    "jiangxi-zhuokai",
    "qingsong-handwriting",
    "maoken-zhuyuan",
    "maoken-wangxingyuan",
    "maoken-shijinhei",
}

EXPECTED_PROPRIETARY_ZH_IDS = {
    "alibaba-puhuiti",
    "alimama-shuheiti",
    "alimama-dongfangdakai",
    "alimama-fangyuanti",
    "alimama-daoliti",
    "alimama-agile",
    "harmonyos-sans",
    "misans",
    "oppo-sans",
    "honor-sans",
    "dingtalk-jinbuti",
    "kingsoft-cloud-font",
    "zcool-gaoduanhei",
    "zcool-kuhei",
    "zcool-wenyiti",
    "tsanger-yuyangt",
    "tsanger-jinkai",
    "pangmenzhengdao-title",
    "pangmenzhengdao-cushu",
    "youshe-biaotihei",
    "yangrendong-zhushiti",
    "huxiaobo-nanshen",
    "huxiaobo-saobao",
    "huxiaobo-zhenshuai",
    "baotu-xiaobaiti",
    "honglei-banshu",
    "honglei-xingshu",
    "yanshi-xiaxingkai",
    "yanshi-youranxiaokai",
    "yanshi-qiuhongkai",
    "yanshi-foxiti",
    "biaoxiaozhi-wujiehei",
    "zihun-biantaoti",
}

EXPECTED_OPEN_LATIN_IDS = {
    "inter",
    "roboto",
    "roboto-mono",
    "open-sans",
    "lato",
    "montserrat",
    "poppins",
    "source-sans-3",
    "source-serif-4",
    "source-code-pro",
    "jetbrains-mono",
    "fira-code",
    "fira-sans",
    "ibm-plex-sans",
    "ibm-plex-serif",
    "ibm-plex-mono",
    "ubuntu",
    "dejavu-sans",
    "dejavu-serif",
    "dejavu-mono",
    "liberation-sans",
    "liberation-serif",
    "liberation-mono",
    "cascadia-code",
    "dm-sans",
    "plus-jakarta-sans",
    "work-sans",
    "merriweather",
    "playfair-display",
    "oswald",
    "nunito",
    "noto-sans",
    "noto-serif",
    "noto-mono",
}

EXPECTED_FOUNDRY_IDS = {
    "microsoft_proprietary_system",
    "apple_proprietary_system",
    "founder_type",
    "hanyi_type",
    "dynacomware_type",
    "monotype_type",
    "zaozigongfang_or_arphic",
    "adobe_proprietary",
    "tencent_proprietary",
    "jd_proprietary",
    "vivo_proprietary",
}


def test_builtin_catalog_schema_and_safety_boundaries() -> None:
    assert CATALOG_PATH.is_file(), "built-in catalog JSON must exist"
    data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    assert data["schema_version"] == "1.0"
    assert data["catalog_version"] == "2026-12-08"

    fonts = data["fonts"]
    foundries = data["commercial_risk_foundries"]
    assert isinstance(fonts, list) and len(fonts) >= 70, "catalog must have >= 70 fonts"
    assert isinstance(foundries, list) and len(foundries) >= 11, "must have >= 11 foundries"

    seen_ids: set[str] = set()
    forbidden_in_free = (
        "microsoft yahei",
        "微软雅黑",
        "pingfang",
        "苹方",
        "tencentsans",
        "腾讯体",
        "jd zhenghei",
        "京东朗正",
        "vivo type",
        "vivo sans",
    )
    kebab_re = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

    for entry in fonts:
        missing = REQUIRED_FONT_FIELDS - set(entry.keys())
        assert not missing, f"{entry.get('font_id')} missing fields: {missing}"
        fid = entry["font_id"]
        assert isinstance(fid, str) and kebab_re.match(fid), f"invalid font_id: {fid}"
        assert fid not in seen_ids, f"duplicate font_id: {fid}"
        seen_ids.add(fid)

        assert isinstance(entry["display_name"], str) and entry["display_name"].strip()
        assert isinstance(entry["family_names"], list) and entry["family_names"]
        assert all(isinstance(x, str) and x.strip() for x in entry["family_names"])
        assert isinstance(entry["postscript_prefixes"], list)
        assert all(isinstance(x, str) and x.strip() for x in entry["postscript_prefixes"])
        assert isinstance(entry["exact_only"], bool)
        assert isinstance(entry["scripts"], list) and entry["scripts"]
        assert all(isinstance(script, str) and script.strip() for script in entry["scripts"])
        assert entry["style"] in ALLOWED_STYLES, f"invalid style for {fid}: {entry['style']}"
        assert entry["license_category"] in ALLOWED_CATEGORIES
        assert isinstance(entry["license_spdx"], str) and entry["license_spdx"].strip()

        for bool_key in (
            "commercial_use",
            "redistribution_allowed",
            "embedding_allowed",
            "modification_allowed",
            "attribution_required",
        ):
            assert isinstance(entry[bool_key], bool), f"{fid}.{bool_key} must be bool"

        rfn = entry["reserved_font_name"]
        assert rfn is None or (isinstance(rfn, str) and rfn.strip())
        assert isinstance(entry["source_url"], str) and entry["source_url"].startswith("https://")
        assert isinstance(entry["notes"], str) and entry["notes"].strip()

        assert isinstance(entry["sync_sources"], list)
        for src in entry["sync_sources"]:
            assert isinstance(src, dict)
            assert src["url"].startswith("https://"), f"{fid} sync_sources url must be https"
            assert not re.search(
                r"/releases/latest/download/.*(?:v\d|-\d+\.\d+)",
                src["url"],
                re.IGNORECASE,
            ), f"{fid} mixes /releases/latest/download/ with versioned asset: {src['url']}"
            assert src["archive"] in ALLOWED_ARCHIVES, f"{fid} invalid archive: {src['archive']}"
            assert isinstance(src["include_globs"], list)
            assert all(isinstance(g, str) and g for g in src["include_globs"])

        if entry["license_category"] in {"open_source", "free_commercial_proprietary"}:
            blob = " ".join(
                [entry["font_id"], entry["display_name"], *entry["family_names"], *entry["postscript_prefixes"]]
            ).lower()
            for banned in forbidden_in_free:
                assert banned not in blob, f"proprietary font leaked into free list: {fid}"
                assert banned.replace(" ", "") not in fid.replace("-", "")

        if entry["license_category"] == "conditional_free_commercial":
            assert entry["commercial_use"] is False

    by_id = {f["font_id"]: f for f in fonts}
    missing_ids = (
        EXPECTED_OPEN_ZH_IDS
        | EXPECTED_PROPRIETARY_ZH_IDS
        | EXPECTED_OPEN_LATIN_IDS
        | {"founder-free-four"}
    ) - set(by_id.keys())
    assert not missing_ids, f"missing required catalog font_ids: {sorted(missing_ids)}"

    assert by_id["douyin-sans"]["license_category"] == "open_source"
    assert by_id["douyin-sans"]["license_spdx"] == "OFL-1.1"
    assert by_id["smiley-sans"]["license_category"] == "open_source"
    assert by_id["misans"]["attribution_required"] is True
    assert by_id["kingsoft-cloud-font"]["embedding_allowed"] is False
    assert by_id["zihun-biantaoti"]["exact_only"] is True
    assert by_id["founder-free-four"]["license_category"] == "conditional_free_commercial"
    assert by_id["founder-free-four"]["commercial_use"] is False

    # Key zh-core and latin-core open-source fonts must expose verified HTTPS sync_sources
    for key_sync_id in (
        "source-han-sans-sc",
        "source-han-serif-sc",
        "lxgw-wenkai",
        "smiley-sans",
        "douyin-sans",
        "inter",
        "roboto",
        "jetbrains-mono",
        "fira-code",
        "noto-sans",
    ):
        assert by_id[key_sync_id]["sync_sources"], f"{key_sync_id} must declare sync_sources"

    seen_foundry_ids: set[str] = set()
    compiled_patterns: dict[str, list[re.Pattern[str]]] = {}
    for foundry in foundries:
        fid = foundry["id"]
        assert isinstance(fid, str) and fid.strip()
        assert fid not in seen_foundry_ids, f"duplicate foundry id: {fid}"
        seen_foundry_ids.add(fid)
        assert isinstance(foundry["foundry"], str) and foundry["foundry"].strip()
        assert isinstance(foundry["risk_note"], str) and foundry["risk_note"].strip()
        patterns = foundry["patterns"]
        assert isinstance(patterns, list) and patterns, f"{fid} patterns must be non-empty"
        assert all(isinstance(pattern, str) and pattern.strip() for pattern in patterns)
        compiled_patterns[fid] = [re.compile(p, re.IGNORECASE) for p in patterns]

    assert not (EXPECTED_FOUNDRY_IDS - seen_foundry_ids), (
        f"missing commercial_risk_foundries: {sorted(EXPECTED_FOUNDRY_IDS - seen_foundry_ids)}"
    )

    sample_probes = {
        "microsoft_proprietary_system": ["Microsoft YaHei", "微软雅黑", "Segoe UI", "SimHei"],
        "apple_proprietary_system": ["PingFang SC", "苹方", "SF Pro Display"],
        "founder_type": ["方正兰亭黑", "FZLTTHK"],
        "hanyi_type": ["汉仪旗黑", "HYQiHei"],
        "dynacomware_type": ["华康少女文字", "DFGirl"],
        "monotype_type": ["Helvetica Neue", "Times New Roman"],
        "zaozigongfang_or_arphic": ["造字工房悦黑", "字魂剑豪体", "Arphic"],
        "adobe_proprietary": ["Adobe Song Std", "Myriad Pro"],
        "tencent_proprietary": ["TencentSans W7", "腾讯体"],
        "jd_proprietary": ["JD ZhengHei", "京东朗正体"],
        "vivo_proprietary": ["vivo Type", "vivo Sans"],
    }
    for fid, probes in sample_probes.items():
        pats = compiled_patterns[fid]
        for probe in probes:
            assert any(p.search(probe) for p in pats), f"{fid} failed to match sample {probe!r}"


def test_package_data_and_importlib_resources() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    package_data = pyproject["tool"]["setuptools"]["package-data"]
    assert "data/*.json" in package_data["rights_precheck"]

    src_dir = str(repo_root / "src")
    added = False
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
        added = True
    try:
        resource = importlib.resources.files("rights_precheck").joinpath(
            "data/free_commercial_fonts.json"
        )
        assert resource.is_file()
        loaded_from_pkg = json.loads(resource.read_text(encoding="utf-8"))
    finally:
        if added and src_dir in sys.path:
            sys.path.remove(src_dir)

    loaded_from_path = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    assert loaded_from_pkg == loaded_from_path


# ---------------------------------------------------------------------------
# Task 2: FontCatalog, LocalFontIndex, index_local_font_dir, sync_free_fonts
# ---------------------------------------------------------------------------

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import hashlib
import io
import struct
import zipfile

import pytest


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
    manufacturer: str | None = None,
    copyright_text: str | None = None,
    codepoints: list[int] | None = None,
) -> bytes:
    """Build a valid minimal SFNT TTF binary with `name` (and optional `cmap` + `maxp`) tables."""
    records_spec: list[tuple[int, str]] = [
        (1, family),
        (2, subfamily),
        (4, full_name or f"{family} {subfamily}".strip()),
        (6, postscript_name or re.sub(r"\s+", "", family) + f"-{subfamily}"),
    ]
    if copyright_text:
        records_spec.append((0, copyright_text))
    if manufacturer:
        records_spec.append((8, manufacturer))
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

    if codepoints:
        cps = sorted({int(cp) for cp in codepoints if 0 <= int(cp) < 0xFFFF})
        seg_count = len(cps) + 1
        seg_count_x2 = seg_count * 2
        search_range = 2 * (1 << (seg_count.bit_length() - 1))
        entry_selector = seg_count.bit_length() - 1
        range_shift = seg_count_x2 - search_range

        end_codes = cps + [0xFFFF]
        start_codes = cps + [0xFFFF]
        id_deltas = [((idx + 1) - cp) & 0xFFFF for idx, cp in enumerate(cps)] + [1]
        id_range_offsets = [0] * seg_count

        subtable = bytearray()
        subtable.extend(
            struct.pack(
                ">HHHHHHH",
                4,  # format
                14 + seg_count * 8 + 2,  # length
                0,  # language
                seg_count_x2,
                search_range,
                entry_selector,
                range_shift,
            )
        )
        for val in end_codes:
            subtable.extend(struct.pack(">H", val))
        subtable.extend(struct.pack(">H", 0))  # reservedPad
        for val in start_codes:
            subtable.extend(struct.pack(">H", val))
        for val in id_deltas:
            subtable.extend(struct.pack(">H", val))
        for val in id_range_offsets:
            subtable.extend(struct.pack(">H", val))

        cmap_header = struct.pack(">HH", 0, 1)  # version 0, 1 subtable
        cmap_enc = struct.pack(">HHI", 3, 1, 12)  # Platform 3, Unicode BMP, offset 12
        tables[b"cmap"] = cmap_header + cmap_enc + bytes(subtable)
        tables[b"maxp"] = struct.pack(">IH", 0x00005000, len(cps) + 1)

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


def test_exact_only_and_open_source_precedence_over_commercial_foundries() -> None:
    from rights_precheck.font_catalog import FontCatalog

    catalog = FontCatalog.load_builtin()
    assert catalog.schema_version == "1.0"
    assert catalog.catalog_version == "2026-12-08"
    assert len(catalog.fonts) >= 100
    assert catalog.get_font("source-han-sans-sc") is not None
    assert catalog.get_font("non-existent-font-id") is None

    # exact_only free-commercial proprietary font beats commercial foundry regex ("字魂")
    m_zihun_free = catalog.match_metadata({"full_name": "字魂扁桃体", "family": "字魂扁桃体"})
    assert m_zihun_free is not None
    assert m_zihun_free["font_id"] == "zihun-biantaoti"
    assert m_zihun_free["id"] == "zihun-biantaoti"
    assert m_zihun_free["catalog_type"] == "free_commercial_proprietary"
    assert m_zihun_free["commercial_foundry_hit"] is False
    assert m_zihun_free["entry"]["font_id"] == "zihun-biantaoti"

    # Style suffix stripped on exact_only full_name still matches
    m_zihun_reg = catalog.match_metadata({"full_name": "字魂扁桃体 Regular", "family": "字魂扁桃体"})
    assert m_zihun_reg is not None
    assert m_zihun_reg["font_id"] == "zihun-biantaoti"
    assert m_zihun_reg["commercial_foundry_hit"] is False

    # Other ZiHun commercial fonts MUST hit commercial risk
    m_zihun_comm = catalog.match_metadata({"full_name": "字魂剑豪体", "family": "字魂剑豪体"})
    assert m_zihun_comm is not None
    assert m_zihun_comm["catalog_type"] == "commercial_foundry_risk"
    assert m_zihun_comm["commercial_foundry_hit"] is True

    # Open-source Zhuque Fangsong MUST match open_source BEFORE Microsoft `fangsong`
    m_zhuque = catalog.match_metadata(
        {"full_name": "Zhuque Fangsong Regular", "family": "Zhuque Fangsong"}
    )
    assert m_zhuque is not None
    assert m_zhuque["font_id"] == "zhuque-fangsong"
    assert m_zhuque["catalog_type"] == "open_source"
    assert m_zhuque["commercial_foundry_hit"] is False

    # Microsoft FangSong MUST still hit commercial_foundry_hit=True
    m_ms_fangsong = catalog.match_metadata({"full_name": "FangSong", "family": "FangSong"})
    assert m_ms_fangsong is not None
    assert m_ms_fangsong["commercial_foundry_hit"] is True
    assert m_ms_fangsong["id"] == "microsoft_proprietary_system"

    # Brand proprietary fonts MUST hit commercial risk
    for summary, expected_foundry in (
        ({"full_name": "TencentSans W7", "family": "TencentSans"}, "tencent_proprietary"),
        ({"full_name": "JD ZhengHei Regular", "family": "JD ZhengHei"}, "jd_proprietary"),
        ({"full_name": "vivo Type Regular", "family": "vivo Type"}, "vivo_proprietary"),
        ({"full_name": "Microsoft YaHei", "family": "Microsoft YaHei"}, "microsoft_proprietary_system"),
        ({"full_name": "SimSun", "family": "SimSun"}, "microsoft_proprietary_system"),
    ):
        hit = catalog.match_metadata(summary)
        assert hit is not None, f"expected commercial risk hit for {summary}"
        assert hit["commercial_foundry_hit"] is True
        assert hit["catalog_type"] == "commercial_foundry_risk"
        assert hit["id"] == expected_foundry
        assert hit["reference_license"] == "Proprietary / Commercial-Required"

    # exact_only conditional_free_commercial Founder Free Four vs commercial Founder font
    m_founder_free = catalog.match_metadata({"full_name": "方正黑体简体", "family": "方正黑体简体"})
    assert m_founder_free is not None
    assert m_founder_free["font_id"] == "founder-free-four"
    assert m_founder_free["catalog_type"] == "conditional_free_commercial"
    assert m_founder_free["commercial_foundry_hit"] is False

    m_founder_comm = catalog.match_metadata({"full_name": "方正兰亭黑", "family": "方正兰亭黑"})
    assert m_founder_comm is not None
    assert m_founder_comm["commercial_foundry_hit"] is True
    assert m_founder_comm["catalog_type"] == "commercial_foundry_risk"

    # Specificity checks: more specific family beats shorter prefix; unrelated word does not match
    m_roboto_mono = catalog.match_metadata(
        {"full_name": "Roboto Mono Regular", "family": "Roboto Mono", "postscript_name": "RobotoMono-Regular"}
    )
    assert m_roboto_mono is not None and m_roboto_mono["font_id"] == "roboto-mono"

    m_lxgw_mono = catalog.match_metadata(
        {"full_name": "LXGW WenKai Mono Regular", "family": "LXGW WenKai Mono"}
    )
    assert m_lxgw_mono is not None and m_lxgw_mono["font_id"] == "lxgw-wenkai-mono"

    assert catalog.match_metadata(
        {"full_name": "Interstate Regular", "family": "Interstate", "postscript_name": "Interstate-Regular"}
    ) is None


def test_index_local_font_dir_accepts_free_and_rejects_commercial_and_conditional(
    tmp_path: Path,
) -> None:
    from rights_precheck.font_catalog import (
        LocalFontIndex,
        index_local_font_dir,
        read_font_name_summary,
    )

    source_dir = tmp_path / "fonts_src"
    source_dir.mkdir()
    cache_dir = tmp_path / "font_db_cache"

    free_bytes = _build_minimal_sfnt_ttf(
        family="Source Han Sans SC",
        subfamily="Regular",
        full_name="Source Han Sans SC Regular",
        postscript_name="SourceHanSansSC-Regular",
        codepoints=[0x0041, 0x0042, 0x6C38, 0x56FD],
    )
    ms_bytes = _build_minimal_sfnt_ttf(
        family="Microsoft YaHei",
        subfamily="Regular",
        full_name="Microsoft YaHei",
        postscript_name="MicrosoftYaHei",
        manufacturer="Microsoft Corporation",
    )
    founder_bytes = _build_minimal_sfnt_ttf(
        family="方正黑体简体",
        subfamily="Regular",
        full_name="方正黑体简体",
        postscript_name="FZHTJW--GB1-0",
    )

    free_path = source_dir / "SourceHanSansSC-Regular.ttf"
    ms_path = source_dir / "msyh.ttf"
    founder_path = source_dir / "FZHTJW.ttf"
    free_path.write_bytes(free_bytes)
    ms_path.write_bytes(ms_bytes)
    founder_path.write_bytes(founder_bytes)

    parsed = read_font_name_summary(free_path)
    assert parsed["failed"] is False
    assert parsed["failure_reason"] is None
    assert parsed["summary"]["family"] == "Source Han Sans SC"
    assert isinstance(parsed["raw_records"], dict)

    summary = index_local_font_dir(source_dir, cache_dir=cache_dir, persist=True)
    assert summary["scanned_files"] == 3
    assert summary["indexed_count"] == 1
    assert summary["rejected_commercial_count"] == 1
    assert summary["rejected_conditional_count"] == 1
    assert summary["unmatched_count"] == 0
    assert summary["parse_failed_count"] == 0
    assert summary["total_index_entries"] == 1
    assert (cache_dir / "local_font_index.json").is_file()

    free_sha = hashlib.sha256(free_bytes).hexdigest()
    ms_sha = hashlib.sha256(ms_bytes).hexdigest()
    founder_sha = hashlib.sha256(founder_bytes).hexdigest()

    idx = LocalFontIndex.load(cache_dir=cache_dir)
    hit_raw = idx.lookup_sha256(free_sha)
    hit_prefixed = idx.lookup_sha256(f"sha256:{free_sha}")
    assert hit_raw is not None and hit_raw["catalog_font_id"] == "source-han-sans-sc"
    assert hit_prefixed is not None and hit_prefixed["sha256"] == free_sha
    assert idx.lookup_sha256(ms_sha) is None
    assert idx.lookup_sha256(founder_sha) is None

    fp1 = idx.fingerprint()
    fp2 = LocalFontIndex.load(cache_dir=cache_dir).fingerprint()
    assert fp1 is not None and len(fp1) == 16 and re.fullmatch(r"[0-9a-f]{16}", fp1)
    assert fp1 == fp2

    renderable_zh = idx.renderable_fonts(script="zh")
    assert len(renderable_zh) == 1
    assert renderable_zh[0]["catalog_font_id"] == "source-han-sans-sc"
    cps = idx.codepoints_for(renderable_zh[0]["path"])
    assert {0x0041, 0x6C38, 0x56FD}.issubset(cps)


def test_sync_free_fonts_safe_zip_and_rejects_zip_slip_and_untrusted_url(
    tmp_path: Path,
) -> None:
    from rights_precheck.font_catalog import FontCatalog, LocalFontIndex, sync_free_fonts

    smiley_ttf = _build_minimal_sfnt_ttf(
        family="Smiley Sans",
        subfamily="Oblique",
        full_name="Smiley Sans Oblique",
        postscript_name="SmileySans-Oblique",
        codepoints=[0x0041, 0x6C38],
    )
    good_zip_buf = io.BytesIO()
    with zipfile.ZipFile(good_zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("smiley-sans/SmileySans-Oblique.ttf", smiley_ttf)
    good_zip_bytes = good_zip_buf.getvalue()

    cache_ok = tmp_path / "cache_ok"
    called_urls: list[str] = []

    def ok_opener(url: str, timeout: float) -> io.BytesIO:
        called_urls.append(url)
        return io.BytesIO(good_zip_bytes)

    res_ok = sync_free_fonts(
        families=["smiley-sans"],
        cache_dir=cache_ok,
        opener=ok_opener,
    )
    assert len(called_urls) == 1
    assert called_urls[0].startswith("https://")
    assert res_ok["errors"] == []
    assert res_ok["synced_fonts"] == ["smiley-sans"]
    assert res_ok["indexed_files"] == 1
    assert (cache_ok / "local_font_index.json").is_file()
    idx_ok = LocalFontIndex.load(cache_dir=cache_ok)
    assert idx_ok.lookup_sha256(hashlib.sha256(smiley_ttf).hexdigest()) is not None

    # Malicious Zip-Slip archive MUST NOT write outside cache_dir and MUST record error
    evil_zip_buf = io.BytesIO()
    with zipfile.ZipFile(evil_zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../evil.ttf", smiley_ttf)
    evil_zip_bytes = evil_zip_buf.getvalue()

    cache_evil = tmp_path / "cache_evil"
    res_evil = sync_free_fonts(
        families=["smiley-sans"],
        cache_dir=cache_evil,
        opener=lambda url, timeout: io.BytesIO(evil_zip_bytes),
    )
    assert res_evil["indexed_files"] == 0
    assert res_evil["synced_fonts"] == []
    assert len(res_evil["errors"]) >= 1
    assert not (tmp_path / "evil.ttf").exists()
    assert not (cache_evil / "evil.ttf").exists()

    # Zip symlink member MUST also be rejected
    symlink_zip_buf = io.BytesIO()
    with zipfile.ZipFile(symlink_zip_buf, "w") as zf:
        zi = zipfile.ZipInfo("SmileySans-Link.ttf")
        zi.external_attr = (0o120777 << 16)
        zf.writestr(zi, "/etc/passwd")
    symlink_zip_bytes = symlink_zip_buf.getvalue()

    cache_sym = tmp_path / "cache_sym"
    res_sym = sync_free_fonts(
        families=["smiley-sans"],
        cache_dir=cache_sym,
        opener=lambda url, timeout: io.BytesIO(symlink_zip_bytes),
    )
    assert res_sym["indexed_files"] == 0
    assert res_sym["errors"][0]["error"] == "unsafe_zip_archive"

    # Tampered commercial font inside official zip MUST be rejected before indexing
    ms_ttf = _build_minimal_sfnt_ttf(
        family="Microsoft YaHei",
        full_name="Microsoft YaHei",
        postscript_name="MicrosoftYaHei",
    )
    tampered_zip_buf = io.BytesIO()
    with zipfile.ZipFile(tampered_zip_buf, "w") as zf:
        zf.writestr("SmileySans-Oblique.ttf", ms_ttf)
    tampered_zip_bytes = tampered_zip_buf.getvalue()

    cache_tampered = tmp_path / "cache_tampered"
    res_tampered = sync_free_fonts(
        families=["smiley-sans"],
        cache_dir=cache_tampered,
        opener=lambda url, timeout: io.BytesIO(tampered_zip_bytes),
    )
    assert res_tampered["indexed_files"] == 0
    assert len(res_tampered["errors"]) >= 1
    assert LocalFontIndex.load(cache_dir=cache_tampered).entries == []

    # Custom catalog containing non-HTTPS http:// URL -> rejected, opener NEVER called
    bad_http_data = {
        "schema_version": "1.0",
        "catalog_version": "test",
        "fonts": [
            {
                "font_id": "unsafe-http-font",
                "display_name": "Unsafe HTTP Font",
                "family_names": ["Unsafe HTTP Font"],
                "postscript_prefixes": ["UnsafeHTTPFont"],
                "exact_only": False,
                "scripts": ["latin"],
                "style": "sans",
                "license_category": "open_source",
                "license_spdx": "OFL-1.1",
                "commercial_use": True,
                "redistribution_allowed": True,
                "embedding_allowed": True,
                "modification_allowed": True,
                "attribution_required": False,
                "reserved_font_name": None,
                "source_url": "https://example.com",
                "sync_sources": [
                    {
                        "url": "http://example.com/a.zip",
                        "archive": "zip",
                        "include_globs": ["*.ttf"],
                    }
                ],
                "notes": "test",
            }
        ],
        "commercial_risk_foundries": [],
    }
    bad_catalog = FontCatalog(bad_http_data)
    opener_called = False

    def should_not_be_called(url: str, timeout: float) -> io.BytesIO:
        nonlocal opener_called
        opener_called = True
        return io.BytesIO(good_zip_bytes)

    res_http = sync_free_fonts(
        families=["unsafe-http-font"],
        cache_dir=tmp_path / "cache_http",
        catalog=bad_catalog,
        opener=should_not_be_called,
    )
    assert opener_called is False
    assert res_http["indexed_files"] == 0
    assert len(res_http["errors"]) >= 1

    # Custom catalog with unwhitelisted HTTPS URL (not in built-in catalog) -> rejected, opener NEVER called
    bad_https_data = json.loads(json.dumps(bad_http_data))
    bad_https_data["fonts"][0]["sync_sources"][0]["url"] = "https://untrusted.example.com/a.zip"
    res_https = sync_free_fonts(
        families=["unsafe-http-font"],
        cache_dir=tmp_path / "cache_https_untrusted",
        catalog=FontCatalog(bad_https_data),
        opener=should_not_be_called,
    )
    assert opener_called is False
    assert res_https["indexed_files"] == 0
    assert len(res_https["errors"]) >= 1

    # Direct `archive == "none"` official font sync succeeds
    lato_ttf = _build_minimal_sfnt_ttf(
        family="Lato",
        subfamily="Regular",
        full_name="Lato Regular",
        postscript_name="Lato-Regular",
        codepoints=[0x0041, 0x0042],
    )
    cache_direct = tmp_path / "cache_direct"
    res_direct = sync_free_fonts(
        families=["lato"],
        cache_dir=cache_direct,
        opener=lambda url, timeout: io.BytesIO(lato_ttf),
    )
    assert res_direct["errors"] == []
    assert res_direct["synced_fonts"] == ["lato"]
    assert res_direct["indexed_files"] == 1
    assert (cache_direct / "fonts" / "lato" / "Lato-Regular.ttf").is_file()


def test_get_font_db_status_reports_counts_and_manual_hints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rights_precheck.font_catalog import (
        FontCatalog,
        LocalFontIndex,
        default_font_db_dir,
        get_font_db_status,
    )

    empty_dir = tmp_path / "empty_font_db"
    status = get_font_db_status(cache_dir=empty_dir)
    assert status["cache_dir"] == str(empty_dir)
    assert status["catalog_version"] == "2026-12-08"
    assert status["catalog_total"] >= 100
    assert status["by_category"]["open_source"] >= 60
    assert status["by_category"]["free_commercial_proprietary"] >= 20
    assert status["by_category"]["conditional_free_commercial"] >= 1
    assert status["synced_font_ids_count"] == 0
    assert status["synced_files_count"] == 0
    assert status["renderable_zh_count"] == 0
    assert status["renderable_latin_count"] == 0
    assert status["local_index_fingerprint"] is None
    hints = status["manual_download_hints"]
    assert isinstance(hints, list) and len(hints) >= 3
    hint_ids = {h["font_id"] for h in hints}
    assert {"harmonyos-sans", "oppo-sans", "alibaba-puhuiti"}.issubset(hint_ids)
    for hint in hints:
        assert hint["font_id"] and hint["display_name"]
        assert hint["source_url"].startswith("https://")

    # Verify default_font_db_dir respects RIGHTS_PRECHECK_FONT_DB_DIR env var
    custom_env_dir = tmp_path / "custom_env_db"
    monkeypatch.setenv("RIGHTS_PRECHECK_FONT_DB_DIR", str(custom_env_dir))
    assert default_font_db_dir() == custom_env_dir

    # Verify list_fonts filtering and non-persistent extra_corpus_dirs merge
    catalog = FontCatalog.load_builtin()
    zh_open = catalog.list_fonts(script="zh", category="open_source")
    assert len(zh_open) >= 30
    assert all(
        f["license_category"] == "open_source"
        and any(s.startswith("zh") for s in f["scripts"])
        for f in zh_open
    )
    latin_all = catalog.list_fonts(script="latin")
    assert any(f["font_id"] == "inter" for f in latin_all)

    extra_dir = tmp_path / "extra_corpus"
    extra_dir.mkdir()
    inter_ttf = _build_minimal_sfnt_ttf(
        family="Inter",
        subfamily="Regular",
        full_name="Inter Regular",
        postscript_name="Inter-Regular",
        codepoints=[0x0041],
    )
    (extra_dir / "Inter-Regular.ttf").write_bytes(inter_ttf)
    idx_extra = LocalFontIndex.load(cache_dir=empty_dir, extra_corpus_dirs=[extra_dir])
    assert not (empty_dir / "local_font_index.json").exists()
    assert idx_extra.lookup_sha256(hashlib.sha256(inter_ttf).hexdigest()) is not None
    assert len(idx_extra.renderable_fonts(script="latin")) == 1


def test_sync_security_bounds_stdlib_fallback_and_stale_index_handling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import urllib.error
    import urllib.request

    from rights_precheck import font_catalog as fc
    from rights_precheck.font_sync_http import _HTTPSOnlyRedirectHandler

    # 1. Pure stdlib SFNT fallback works identically when fontTools is absent
    ttf_path = tmp_path / "SmileySans-Oblique.ttf"
    smiley_bytes = _build_minimal_sfnt_ttf(
        family="Smiley Sans",
        subfamily="Oblique",
        full_name="Smiley Sans Oblique",
        postscript_name="SmileySans-Oblique",
    )
    ttf_path.write_bytes(smiley_bytes)

    real_import = fc.importlib.import_module

    def no_fonttools(name: str, *args, **kwargs):
        if name.startswith("fontTools"):
            raise ModuleNotFoundError("fontTools simulated missing")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(fc.importlib, "import_module", no_fonttools)
    stdlib_meta = fc.read_font_name_summary(ttf_path)
    assert stdlib_meta["failed"] is False
    assert stdlib_meta["failure_reason"] is None
    assert stdlib_meta["tool"] == "stdlib-sfnt-parser"
    assert stdlib_meta["summary"]["family"] == "Smiley Sans"
    monkeypatch.setattr(fc.importlib, "import_module", real_import)

    # 2. HTTPS-only redirect handler blocks http:// and file:// downgrades
    handler = _HTTPSOnlyRedirectHandler()
    req = urllib.request.Request("https://github.com/example/archive.zip")
    ok_req = handler.redirect_request(
        req, None, 302, "Found", {}, "https://objects.githubusercontent.com/file.zip"
    )
    assert ok_req.full_url.startswith("https://")
    for unsafe_target in (
        "http://example.com/downgrade.zip", "file:///etc/passwd",
        "https://evil.example.com/file.zip", "https://release-assets.githubusercontent.com.evil.example/file.zip",
    ):
        with pytest.raises(urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, unsafe_target)

    # 3. Backslash traversal, Windows drive paths, and download/extract size limits rejected
    for bad_member in ("sub\\..\\..\\evil.ttf", "C:\\Windows\\evil.ttf", "/abs/evil.ttf"):
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr(bad_member, smiley_bytes)
        payload = zbuf.getvalue()
        res = fc.sync_free_fonts(
            families=["smiley-sans"],
            cache_dir=tmp_path / "cache_bad_member",
            opener=lambda url, timeout, data=payload: io.BytesIO(data),
        )
        assert res["indexed_files"] == 0
        assert res["errors"] and res["errors"][0]["error"] == "unsafe_zip_archive"

    # Download cap enforcement
    monkeypatch.setattr(fc, "MAX_ARCHIVE_BYTES", 64)
    res_big = fc.sync_free_fonts(
        families=["smiley-sans"],
        cache_dir=tmp_path / "cache_big",
        opener=lambda url, timeout: io.BytesIO(b"A" * 256),
    )
    assert res_big["indexed_files"] == 0
    assert res_big["errors"] and res_big["errors"][0]["error"] == "download_failed"
    monkeypatch.undo()

    # 4. Manual-only font recorded in skipped_no_sync_source without invoking opener
    opener_hit = False

    def fail_if_called(url: str, timeout: float):
        nonlocal opener_hit
        opener_hit = True
        return io.BytesIO(b"")

    res_manual = fc.sync_free_fonts(
        families=["harmonyos-sans"],
        cache_dir=tmp_path / "cache_manual",
        opener=fail_if_called,
    )
    assert opener_hit is False
    assert res_manual["skipped_no_sync_source"] == ["harmonyos-sans"]
    assert res_manual["errors"] == []

    # 5. Stale missing font file dropped from renderable_fonts() while SHA-256 lookup stays intact
    src_dir = tmp_path / "stale_src"
    src_dir.mkdir()
    font_file = src_dir / "SmileySans-Oblique.ttf"
    font_file.write_bytes(smiley_bytes)
    stale_cache = tmp_path / "stale_cache"
    fc.index_local_font_dir(src_dir, cache_dir=stale_cache, persist=True)
    font_file.unlink()
    idx_stale = fc.LocalFontIndex.load(cache_dir=stale_cache)
    assert idx_stale.lookup_sha256(hashlib.sha256(smiley_bytes).hexdigest()) is not None
    assert idx_stale.renderable_fonts() == []

    # 6. Corrupt local_font_index.json degrades cleanly to empty index
    corrupt_cache = tmp_path / "corrupt_cache"
    corrupt_cache.mkdir()
    (corrupt_cache / "local_font_index.json").write_text("{not valid json", encoding="utf-8")
    idx_corrupt = fc.LocalFontIndex.load(cache_dir=corrupt_cache)
    assert idx_corrupt.entries == []
    assert idx_corrupt.fingerprint() is None


def _smiley_archive(*members: tuple[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members:
            archive.writestr(name, data)
    return buffer.getvalue()


def test_sync_rolls_back_entire_archive_after_late_stream_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rights_precheck import font_catalog as fc

    cache = tmp_path / "cache"
    smiley = _build_minimal_sfnt_ttf(family="Smiley Sans")
    original = _smiley_archive(("Existing.ttf", smiley))
    assert not fc.sync_free_fonts(
        families=["smiley-sans"], cache_dir=cache,
        opener=lambda _url, _timeout: io.BytesIO(original),
    )["errors"]
    index = cache / fc.LOCAL_INDEX_FILENAME
    before = index.read_bytes()
    fonts = cache / "fonts" / "smiley-sans"
    old_open = zipfile.ZipFile.open

    def broken_stream(self, member, *args, **kwargs):
        if getattr(member, "filename", member) == "Second.ttf":
            raise zipfile.BadZipFile("late member CRC failure")
        return old_open(self, member, *args, **kwargs)

    update = _smiley_archive(("First.ttf", smiley + b"1"), ("Second.ttf", smiley + b"2"))
    monkeypatch.setattr(zipfile.ZipFile, "open", broken_stream)
    result = fc.sync_free_fonts(
        families=["smiley-sans"], cache_dir=cache,
        opener=lambda _url, _timeout: io.BytesIO(update),
    )
    assert result["indexed_files"] == 0
    assert result["errors"][0]["error"] == "extract_failed"
    assert index.read_bytes() == before
    assert {path.name: path.read_bytes() for path in fonts.iterdir()} == {"Existing.ttf": smiley}
    assert list((cache / ".staging").iterdir()) == []


@pytest.mark.parametrize("wrong_family", ["Lato", "Unknown Fixture Font"])
def test_sync_rejects_wrong_or_unmatched_family_in_archive(tmp_path: Path, wrong_family: str) -> None:
    from rights_precheck import font_catalog as fc

    bundle = _smiley_archive(
        ("First.ttf", _build_minimal_sfnt_ttf(family="Smiley Sans")),
        ("Second.ttf", _build_minimal_sfnt_ttf(family=wrong_family)),
    )
    result = fc.sync_free_fonts(
        families=["smiley-sans"], cache_dir=tmp_path,
        opener=lambda _url, _timeout: io.BytesIO(bundle),
    )
    assert result["indexed_files"] == 0
    assert result["errors"][0]["error"] == "verification_failed"
    assert not (tmp_path / fc.LOCAL_INDEX_FILENAME).exists()
    assert not (tmp_path / "fonts" / "smiley-sans").exists()


@pytest.mark.parametrize("limit", ["MAX_EXTRACTED_FILE_BYTES", "MAX_TOTAL_EXTRACTED_BYTES"])
@pytest.mark.parametrize("runtime", [False, True])
def test_sync_extraction_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str, runtime: bool,
) -> None:
    from rights_precheck import font_catalog as fc

    data = _build_minimal_sfnt_ttf(family="Smiley Sans")
    bound = len(data) + (len(data) // 2 if limit == "MAX_TOTAL_EXTRACTED_BYTES" else 0)
    second = data[:4] if runtime else data + b"overflow"
    payload = _smiley_archive(("First.ttf", data), ("Second.ttf", second))
    monkeypatch.setattr(fc, limit, bound)
    if runtime:
        open_member = zipfile.ZipFile.open

        def oversized_member(self, member, *args, **kwargs):
            if getattr(member, "filename", member) == "Second.ttf":
                return io.BytesIO(data + b"overflow")
            return open_member(self, member, *args, **kwargs)

        monkeypatch.setattr(zipfile.ZipFile, "open", oversized_member)
    result = fc.sync_free_fonts(
        families=["smiley-sans"], cache_dir=tmp_path,
        opener=lambda _url, _timeout: io.BytesIO(payload),
    )
    assert result["indexed_files"] == 0
    assert result["errors"][0]["error"] == ("extract_failed" if runtime else "unsafe_zip_archive")
    assert not (tmp_path / fc.LOCAL_INDEX_FILENAME).exists()
    assert not (tmp_path / "fonts").exists()


def test_sync_pins_archive_and_binds_source_to_font_id(tmp_path: Path) -> None:
    from rights_precheck import font_catalog as fc

    builtin = fc.FontCatalog.load_builtin()
    smiley = builtin.get_font("smiley-sans")
    lato = builtin.get_font("lato")
    assert smiley is not None and lato is not None
    data = _build_minimal_sfnt_ttf(family="Smiley Sans")
    bundle = _smiley_archive(("One.ttf", data), ("Two.ttf", data))

    source = smiley["sync_sources"][0]
    source["sha256"] = "0" * 64
    calls = []

    def opener(url, _timeout):
        calls.append(url)
        return io.BytesIO(bundle)

    def sync():
        return fc.sync_free_fonts(
            families=[" SMILEY-SANS ", "smiley-sans"], cache_dir=tmp_path,
            catalog=fc.FontCatalog({"fonts": [smiley]}), opener=opener,
        )

    assert sync()["errors"][0]["error"] == "digest_mismatch"
    source["sha256"] = hashlib.sha256(bundle).hexdigest()
    good = sync()
    assert good["errors"] == []
    assert good["indexed_files"] == 1
    assert good["requested_fonts"] == ["smiley-sans"]
    assert calls == [source["url"], source["url"]]
    smiley["sync_sources"] = lato["sync_sources"]
    assert sync()["errors"][0]["error"] == "untrusted_url"
    assert len(calls) == 2


def test_font_catalog_defensive_copies() -> None:
    from rights_precheck.font_catalog import FontCatalog

    catalog = FontCatalog.load_builtin()
    catalog.catalog_version = "modified"
    catalog.fonts.clear()
    catalog.get_font("lato")["family_names"].clear()
    catalog.match_metadata({"family": "Lato"})["entry"]["scripts"].clear()
    assert catalog.get_font("lato")["family_names"]
    assert catalog.get_font("lato")["scripts"]
    assert FontCatalog.load_builtin().catalog_version != "modified"


def test_reserved_names_and_network_font_db_override(monkeypatch: pytest.MonkeyPatch) -> None:
    from rights_precheck import font_catalog as fc

    for name, expected in (
        ("CON.foo.ttf", "safe.ttf"), ("NUL.bar.otf", "safe.otf"), ("CONIN$.font.ttf", "safe.ttf"),
        ("CONOUT$.font.ttf", "safe.ttf"), ("CLOCK$.font.otf", "safe.otf"),
    ):
        assert fc._sanitize_font_filename(name, fallback_stem="safe") == expected
    monkeypatch.setenv(fc.FONT_DB_ENV_VAR, "//server/share/fonts")
    with pytest.raises(ValueError, match="local filesystem path"):
        fc.default_font_db_dir()


def test_index_skips_linked_font_files_and_directories(tmp_path: Path) -> None:
    from rights_precheck import font_catalog as fc

    outside = tmp_path / "outside"
    outside.mkdir()
    font = outside / "Lato.ttf"
    font.write_bytes(_build_minimal_sfnt_ttf(family="Lato"))
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    try:
        (corpus / "link.ttf").symlink_to(font)
        (corpus / "linked-dir").symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"This host cannot create symlinks: {exc}")

    assert fc.index_local_font_dir(corpus, cache_dir=tmp_path / "db")["scanned_files"] == 0
    with pytest.raises(ValueError, match="symlink or reparse point"):
        fc.LocalFontIndex.load(cache_dir=corpus / "linked-dir" / "cache")


def test_index_live_state_and_concurrent_source_reconciliation(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from rights_precheck import font_catalog as fc

    cache = tmp_path / "cache"
    sources = [tmp_path / "one", tmp_path / "two"]
    for source, name in zip(sources, ["Lato", "Inter"]):
        source.mkdir()
        (source / "font.ttf").write_bytes(_build_minimal_sfnt_ttf(family=name))

    with ThreadPoolExecutor(max_workers=2) as pool:
        counts = list(pool.map(lambda path: fc.index_local_font_dir(path, cache_dir=cache)["indexed_count"], sources))
    assert counts == [1, 1]
    before = fc.LocalFontIndex.load(cache_dir=cache)
    assert len(before.renderable_fonts()) == 2
    before.entries[0]["live_verified"] = False
    assert all(entry["live_verified"] for entry in before.entries)

    inter = sources[1] / "font.ttf"
    inter.write_bytes(inter.read_bytes() + b"changed")
    changed = fc.LocalFontIndex.load(cache_dir=cache)
    assert changed.fingerprint() != before.fingerprint()
    assert len(changed.renderable_fonts()) == 1
    status = fc.get_font_db_status(cache_dir=cache)
    assert status["indexed_records_count"] == 2
    assert status["live_renderable_files_count"] == 1

    inter.unlink()
    fc.index_local_font_dir(sources[1], cache_dir=cache)
    assert fc.LocalFontIndex.load(cache_dir=cache).indexed_records_count == 1


def test_tier2_strict_boundaries_prevent_commercial_and_lookalike_bypass() -> None:
    from rights_precheck.font_catalog import FontCatalog

    catalog = FontCatalog.load_builtin()

    # Commercial foundry prefix + free font alias MUST hit Tier 3 commercial risk
    hit_founder = catalog.match_metadata({"family": "方正 粉圆体", "full_name": "方正 粉圆体"})
    assert hit_founder is not None
    assert hit_founder["commercial_foundry_hit"] is True
    assert hit_founder["id"] == "founder_type"

    hit_monotype = catalog.match_metadata(
        {"family": "Monotype Inter", "full_name": "Monotype Inter Bold"}
    )
    assert hit_monotype is not None
    assert hit_monotype["commercial_foundry_hit"] is True
    assert hit_monotype["id"] == "monotype_type"

    # Unrelated CJK/CamelCase lookalikes MUST return None (never bypass into open_source)
    assert catalog.match_metadata({"family": "粉圆黑体", "full_name": "粉圆黑体"}) is None
    assert (
        catalog.match_metadata(
            {
                "family": "InterFace",
                "full_name": "InterFace Regular",
                "postscript_name": "InterFace-Regular",
            }
        )
        is None
    )
    assert (
        catalog.match_metadata(
            {
                "family": "InterState",
                "full_name": "InterState Bold",
                "postscript_name": "InterState-Bold",
            }
        )
        is None
    )

    # Legitimate CamelCase/script variants still match properly
    m_zhuque = catalog.match_metadata(
        {"family": "Zhuque Fangsong", "full_name": "Zhuque Fangsong Regular"}
    )
    assert m_zhuque is not None and m_zhuque["font_id"] == "zhuque-fangsong"
    assert m_zhuque["commercial_foundry_hit"] is False

    m_sarasa = catalog.match_metadata({"postscript_name": "SarasaMonoSC-Regular"})
    assert m_sarasa is not None and m_sarasa["font_id"] == "sarasa-gothic"

    m_inter_var = catalog.match_metadata({"postscript_name": "InterDisplay-Bold"})
    assert m_inter_var is not None and m_inter_var["font_id"] == "inter"

    # Every single built-in catalog font's family_names and postscript_prefixes MUST self-match
    assert len(catalog.fonts) >= 106
    for entry in catalog.fonts:
        fid = entry["font_id"]
        for fname in entry["family_names"]:
            m = catalog.match_metadata({"family": fname, "full_name": f"{fname} Regular"})
            assert m is not None, f"{fid} family_name {fname!r} returned None"
            assert m.get("font_id") == fid, f"{fid} family_name {fname!r} matched {m.get('id')!r}"
            assert m.get("commercial_foundry_hit") is False
        for ps_prefix in entry["postscript_prefixes"]:
            m = catalog.match_metadata({"postscript_name": f"{ps_prefix}-Regular"})
            assert m is not None, f"{fid} postscript_prefix {ps_prefix!r} returned None"
            assert m.get("font_id") == fid, (
                f"{fid} postscript_prefix {ps_prefix!r} matched {m.get('id')!r}"
            )
            assert m.get("commercial_foundry_hit") is False





def test_persisted_official_sync_outside_cache_downgraded_and_same_size_mtime_swap_detected(
    tmp_path: Path,
) -> None:
    import hashlib
    import os

    from rights_precheck.font_catalog import LOCAL_INDEX_FILENAME, LocalFontIndex

    cache_dir = tmp_path / "cache"
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir(parents=True, exist_ok=True)
    inside_dir = cache_dir / "fonts" / "smiley-sans"
    inside_dir.mkdir(parents=True, exist_ok=True)

    outside_font = outside_dir / "SmileySans-Oblique.ttf"
    outside_bytes = _build_minimal_sfnt_ttf(
        family="Smiley Sans",
        subfamily="Oblique",
        full_name="Smiley Sans Oblique",
        postscript_name="SmileySans-Oblique",
    )
    outside_font.write_bytes(outside_bytes)
    outside_sha = hashlib.sha256(outside_bytes).hexdigest()

    inside_font = inside_dir / "SmileySans-Oblique.ttf"
    inside_bytes = _build_minimal_sfnt_ttf(
        family="Smiley Sans",
        subfamily="Oblique",
        full_name="Smiley Sans Oblique",
        postscript_name="SmileySans-Oblique",
        copyright_text="Copyright 2024 Smiley Sans Authors",
    )
    inside_font.write_bytes(inside_bytes)
    inside_sha = hashlib.sha256(inside_bytes).hexdigest()
    orig_stat = inside_font.stat()

    index_payload = {
        "schema_version": "1.0",
        "entries": [
            {
                "sha256": outside_sha,
                "path": str(outside_font),
                "catalog_font_id": "smiley-sans",
                "provenance": "official_sync",
                "size": len(outside_bytes),
                "mtime_ns": outside_font.stat().st_mtime_ns,
            },
            {
                "sha256": inside_sha,
                "path": str(inside_font),
                "catalog_font_id": "smiley-sans",
                "provenance": "official_sync",
                "size": orig_stat.st_size,
                "mtime_ns": orig_stat.st_mtime_ns,
            },
        ],
    }
    (cache_dir / LOCAL_INDEX_FILENAME).write_text(
        json.dumps(index_payload), encoding="utf-8"
    )

    loaded_before = LocalFontIndex.load(cache_dir=cache_dir)
    out_entry = loaded_before.lookup_sha256(outside_sha)
    in_entry = loaded_before.lookup_sha256(inside_sha)
    assert out_entry is not None
    # Self-asserted official_sync outside <cache_dir>/fonts/<font_id>/ MUST be downgraded
    assert out_entry["provenance"] == "legacy_unverified"
    assert in_entry is not None
    assert in_entry["provenance"] == "official_sync"
    assert in_entry["live_verified"] is True
    fp_before = loaded_before.fingerprint()

    # Overwrite inside_font with SAME size and SAME mtime_ns (tamper bytes in place)
    tampered = bytearray(inside_bytes)
    tampered[-1] ^= 0xFF
    assert len(tampered) == len(inside_bytes)
    inside_font.write_bytes(bytes(tampered))
    os.utime(inside_font, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))

    loaded_after = LocalFontIndex.load(cache_dir=cache_dir)
    in_after = loaded_after.lookup_sha256(inside_sha)
    assert in_after is not None
    assert in_after["live_verified"] is False
    assert all(e["sha256"] != inside_sha for e in loaded_after.renderable_fonts())
    assert loaded_after.fingerprint() != fp_before


def test_sync_rejects_contradictory_commercial_foundry_metadata(tmp_path: Path) -> None:
    import io
    import zipfile

    from rights_precheck.font_catalog import FontCatalog, LocalFontIndex, sync_free_fonts

    catalog = FontCatalog.load_builtin()
    smiley = catalog.get_font("smiley-sans")
    assert smiley is not None and smiley["sync_sources"]
    sync_url = smiley["sync_sources"][0]["url"]

    contradictory_ttf = _build_minimal_sfnt_ttf(
        family="Smiley Sans",
        subfamily="Oblique",
        full_name="Smiley Sans Oblique",
        postscript_name="SmileySans-Oblique",
        copyright_text="Copyright Beijing Founder Electronics Co., Ltd.",
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("SmileySans-Oblique.ttf", contradictory_ttf)
    archive_bytes = buf.getvalue()
    cache_dir = tmp_path / "cache"

    def _opener(url: str, _timeout: float) -> io.BytesIO:
        assert url == sync_url
        return io.BytesIO(archive_bytes)

    res = sync_free_fonts(
        families=["smiley-sans"],
        cache_dir=cache_dir,
        catalog=catalog,
        opener=_opener,
    )
    assert res["indexed_files"] == 0
    assert res["synced_fonts"] == []
    assert any(
        err.get("error") == "verification_failed" and "contradictory commercial foundry" in str(err.get("message", ""))
        for err in res["errors"]
    )
    assert LocalFontIndex.load(cache_dir=cache_dir).entries == []
