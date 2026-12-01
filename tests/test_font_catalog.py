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
    assert data["catalog_version"] == "2026-12-02"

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
                [entry["display_name"], *entry["family_names"], *entry["postscript_prefixes"]]
            ).lower()
            for banned in forbidden_in_free:
                assert banned not in blob, f"proprietary font leaked into free list: {fid}"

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
