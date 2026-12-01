# Free-Commercial Font Database & CPU Screen/Artistic Font Recognition Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a built-in mainstream free-for-commercial font catalog with safe local sync/indexing, upgrade file-level font inspection (`font_inspect`) to use it, and add a pure-CPU image/video screen & artistic text font detector (`screen_font_inspect`) using multi-scale RapidOCR, glyph-preserving character cropping, and two-stage dynamic rendering comparison.

**Architecture:** Split responsibilities cleanly into four focused units: (1) static built-in catalog JSON (`src/rights_precheck/data/free_commercial_fonts.json`) bundled as package data, (2) `src/rights_precheck/font_catalog.py` managing catalog lookup, safe official sync, local directory indexing, SHA-256 whitelist projection, and `cmap` caching, (3) upgraded `src/rights_precheck/detectors/font_inspect.py` applying 3-tier verification for font binaries, and (4) new `src/rights_precheck/detectors/screen_font_inspect.py` performing multi-scale CPU RapidOCR, full-region artistic text cropping, DP character splitting, and coarse-to-fine FreeType/Pillow glyph matching with multi-char voting.

**Tech Stack:** Python 3.11+, `setuptools` package-data, `fontTools` (MIT), `Pillow` (MIT/HPND, built-in FreeType), `rapidocr_onnxruntime` (Apache-2.0, CPU ONNX PP-OCRv4), `opencv-python` (Apache-2.0), `numpy`, `scikit-image`, `pytest`.

**Spec:** [2026-12-02-free-font-db-and-screen-font-design.md](../specs/2026-12-02-free-font-db-and-screen-font-design.md)

## Global Constraints

- Pure CPU only: zero GPU requirements, zero PyTorch model dependencies, zero CRAFT/Hi-SAM/Mixfont/Fontina/FontCLIP weights.
- `rights-precheck scan` MUST remain 100% offline; only explicit `rights-precheck font-db sync` may access whitelisted official HTTPS URLs declared in `free_commercial_fonts.json`.
- Commercial font binaries MUST NEVER be bundled or added to free-commercial whitelist indexes; `commercial_risk_foundries` entries are rejected during local indexing.
- Fail-closed tiered verdict: font files require exact SHA-256 match for `verified_license / low`; screen text requires `matched_chars >= 3`, `top1_score >= 0.82`, `margin >= 0.04`, `consensus_ratio >= 0.60` for `candidate_match / low`; rendered screen text using `free_commercial_proprietary` fonts is NOT blocked by `.ttf` redistribution/modification bans; unrecognized or heavy artistic text MUST save full crops and output `needs_information / medium`.
- Cache keys MUST include `catalog_version`, `local_font_index_fingerprint`, and (for B-line) `rapidocr_models_digest` and `rules_version`.
- Do NOT disturb pre-existing unrelated modified files in the working tree when committing.

---

## File Map

- **Create:** `src/rights_precheck/data/free_commercial_fonts.json` — Built-in structured catalog of mainstream free-commercial fonts (`open_source`, `free_commercial_proprietary`, `conditional_free_commercial`) and `commercial_risk_foundries`.
- **Create:** `src/rights_precheck/font_catalog.py` — Catalog loader, name/PostScript matcher, safe HTTPS/zip syncer, local font directory indexer, SHA-256 & `cmap` index manager.
- **Create:** `src/rights_precheck/detectors/screen_font_inspect.py` — Multi-scale CPU RapidOCR detector, edge-aware full artistic text cropper, perspective rectification, dual-polarity binarization, DP non-radical-splitting char segmentation, coarse-to-fine Pillow glyph matcher, multi-char voter, and `ScreenFontInspectionDetector`.
- **Modify:** `pyproject.toml` — Add `[tool.setuptools.package-data]` for `data/*.json`.
- **Modify:** `src/rights_precheck/detectors/font_inspect.py` — Replace 15 hardcoded regexes with `FontCatalog` + `LocalFontIndex` 3-tier verification; preserve `assess_screen_font_candidate`.
- **Modify:** `src/rights_precheck/detectors/registry.py` — Register `screen_font_inspect`, pass `font_corpus_dir` / `font_db_dir`, update `TOPOLOGICAL_ORDER`, `GROUP_ALIASES`, `OPTIONAL_IN_AUTO`.
- **Modify:** `src/rights_precheck/cli.py` — Add `font-db {status, list, sync, index}` subcommands, `scan --font-corpus-dir`, and `doctor` font DB status.
- **Modify:** `src/rights_precheck/rights_taxonomy.py` — Add `screen_font_inspect` rights mapping.
- **Modify:** `src/rights_precheck/report.py` — Display `screen_font_inspect` matched font, score, artistic text flag, and saved crop paths in evidence summary.
- **Create:** `tests/test_font_catalog.py`, `tests/test_font_inspect.py`, `tests/test_screen_font_inspect.py`, `tests/test_font_cli_e2e.py`.

---

### Task 1: Built-In Free-Commercial Font Catalog JSON & Package Data Setup

**Files:**
- Create: `src/rights_precheck/data/free_commercial_fonts.json`
- Modify: `pyproject.toml:15-19`
- Test: `tests/test_font_catalog.py`

**Interfaces:**
- Produces: `src/rights_precheck/data/free_commercial_fonts.json` conforming to top-level keys `schema_version`, `catalog_version`, `fonts` (list of dicts with `font_id`, `display_name`, `family_names`, `postscript_prefixes`, `exact_only`, `scripts`, `style`, `license_category`, `license_spdx`, `commercial_use`, `redistribution_allowed`, `embedding_allowed`, `modification_allowed`, `attribution_required`, `reserved_font_name`, `source_url`, `sync_sources`, `notes`) and `commercial_risk_foundries` (list of dicts with `id`, `foundry`, `patterns`, `risk_note`).

- [ ] **Step 1: Write failing catalog schema & integrity tests**

Create `tests/test_font_catalog.py`:

```python
from __future__ import annotations

import json
from pathlib import Path
import pytest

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


def test_builtin_catalog_schema_and_safety_boundaries() -> None:
    assert CATALOG_PATH.is_file(), "built-in catalog JSON must exist"
    data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    assert data["schema_version"] == "1.0"
    assert isinstance(data["catalog_version"], str) and data["catalog_version"]
    fonts = data["fonts"]
    foundries = data["commercial_risk_foundries"]
    assert len(fonts) >= 60, "catalog must cover mainstream ZH + Latin free-commercial fonts"
    assert len(foundries) >= 10

    seen_ids: set[str] = set()
    forbidden_in_free = ("microsoft yahei", "微软雅黑", "pingfang", "苹方", "tencentsans", "腾讯体", "jd zhenghei", "京东朗正", "vivo type", "vivo sans")
    for entry in fonts:
        missing = REQUIRED_FONT_FIELDS - set(entry.keys())
        assert not missing, f"{entry.get('font_id')} missing fields: {missing}"
        fid = entry["font_id"]
        assert fid not in seen_ids, f"duplicate font_id: {fid}"
        seen_ids.add(fid)
        assert entry["license_category"] in ALLOWED_CATEGORIES
        assert isinstance(entry["family_names"], list) and entry["family_names"]
        assert isinstance(entry["exact_only"], bool)
        assert isinstance(entry["commercial_use"], bool)
        if entry["license_category"] in {"open_source", "free_commercial_proprietary"}:
            blob = " ".join([entry["display_name"], *entry["family_names"], *entry["postscript_prefixes"]]).lower()
            for banned in forbidden_in_free:
                assert banned not in blob, f"proprietary font leaked into free list: {fid}"
        if entry["license_category"] == "conditional_free_commercial":
            assert entry["commercial_use"] is False
        for src in entry["sync_sources"]:
            assert src["url"].startswith("https://")

    by_id = {f["font_id"]: f for f in fonts}
    assert by_id["douyin-sans"]["license_category"] == "open_source"
    assert by_id["misans"]["attribution_required"] is True
    assert by_id["zihun-biantaoti"]["exact_only"] is True
    assert by_id["founder-free-four"]["license_category"] == "conditional_free_commercial"
    assert by_id["founder-free-four"]["commercial_use"] is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_font_catalog.py::test_builtin_catalog_schema_and_safety_boundaries -v`
Expected: FAIL (`AssertionError: built-in catalog JSON must exist`).

- [ ] **Step 3: Create `src/rights_precheck/data/free_commercial_fonts.json` and update `pyproject.toml`**

Add `[tool.setuptools.package-data]` to `pyproject.toml`:

```toml
[tool.setuptools.package-data]
rights_precheck = ["data/*.json"]
```

Populate `src/rights_precheck/data/free_commercial_fonts.json` with 70+ verified mainstream free-commercial fonts covering:
- **Open-source Chinese (30+)**: Source Han Sans/Serif/Mono, Noto Sans/Serif CJK SC, LXGW WenKai / Mono / Neo XiHei / Marker Gothic, Douyin Sans, Smiley Sans, ZCOOL KuaiLe / QingKe HuangYou / XiaoWei, Ma Shan Zheng, Liu Jian Mao Cao, Long Cang, Zhi Mang Xing, Sarasa Gothic, Maple Mono CN, WenQuanYi Micro Hei / Zen Hei, jf-openhuninn, Glow Sans, GenSekiGothic, Resource Han Rounded, GenSenRounded, GenWanMin, GenYoGothic, ChillRound, Huiwen-mincho, Zhuque Fangsong, Yozai Font, Jiangxi Zhuokai, Qingsong Handwriting, Maoken Zhuyuan / Wangxingyuan / Shijinhei.
- **Free-commercial proprietary Chinese (22+)**: Alibaba PuHuiTi 2/3, Alimama ShuHeiTi / DongFangDaKai / FangYuanTi / DaoLiTi / Agile, HarmonyOS Sans, MiSans (`attribution_required: true`), OPPO Sans, Honor Sans, DingTalk JinBuTi, Kingsoft Cloud Font (`embedding_allowed: false`), ZCOOL GaoDuanHei / KuHei / WenYiTi / TsangerYuYangT, Tsanger JinKai, PangMenZhengDao Title / CuShu, Youshe BiaoTiHei, YangRenDong ZhuShiTi, HuXiaoBo NanShen / SaoBao / ZhenShuai, BaoTu XiaoBaiTi, HongLei BanShu / XingShu, YanShi XiaXingKai / YouRanXiaoKai / QiuHongKai / FoXiTi, BiaoXiaoZhi WuJieHei, ZiHun BianTaoTi (`exact_only: true`).
- **Conditional free-commercial (1)**: `founder-free-four` (`commercial_use: false`, requires written application to Founder Type).
- **Open-source Latin/UI/Code (25+)**: Inter, Roboto, Roboto Mono, Open Sans, Lato, Montserrat, Poppins, Source Sans 3, Source Serif 4, Source Code Pro, JetBrains Mono, Fira Code, Fira Sans, IBM Plex Sans / Serif / Mono, Ubuntu, DejaVu Sans / Serif / Mono, Liberation Sans / Serif / Mono, Cascadia Code, DM Sans, Plus Jakarta Sans, Work Sans, Merriweather, Playfair Display, Oswald, Nunito, Noto Sans / Serif / Mono.
- **Commercial risk foundries (11+)**: Microsoft OS, Apple OS, Founder Type, Hanyi, DynaComware, Monotype/Linotype/ITC, ZaoZiGongFang/Arphic/ZiHun/Reeji, Adobe Proprietary, Tencent Proprietary (`TencentSans`), JD Proprietary (`JD ZhengHei`), vivo Proprietary (`vivo Type` / `vivo Sans`).
- Include verified official GitHub Release / Google Fonts raw HTTPS `sync_sources` URLs for open-source fonts that publish direct downloadable archives or `.ttf`/`.otf` files.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_font_catalog.py::test_builtin_catalog_schema_and_safety_boundaries -v`
Expected: PASS.

- [ ] **Step 5: Commit Task 1**

```bash
git add pyproject.toml src/rights_precheck/data/free_commercial_fonts.json tests/test_font_catalog.py
git commit -m "feat(fonts): add built-in free-commercial font catalog JSON and package-data config"
```

---

### Task 2: Font Catalog Engine, Safe Sync & Local Font Index (`src/rights_precheck/font_catalog.py`)

**Files:**
- Create: `src/rights_precheck/font_catalog.py`
- Modify: `tests/test_font_catalog.py`

**Interfaces:**
- Consumes: `src/rights_precheck/data/free_commercial_fonts.json`, `rights_precheck.inventory.sha256_file`, `rights_precheck.detectors.font_inspect.parse_font_metadata` (or shared SFNT parser moved/imported cleanly without circular imports — keep SFNT metadata helper in `font_catalog.py` or a tiny shared call).
- Produces:
  - `default_font_db_dir() -> Path`
  - `class FontCatalog`:
    - `@classmethod def load_builtin(cls) -> FontCatalog`
    - `catalog_version: str`, `fonts: list[dict[str, Any]]`, `commercial_risk_foundries: list[dict[str, Any]]`
    - `get_font(font_id: str) -> dict[str, Any] | None`
    - `match_metadata(summary: dict[str, str]) -> dict[str, Any] | None` (checks `exact_only` free entries first → `commercial_risk_foundries` → general free entries, preventing commercial lookalikes from bypassing warnings while allowing `字魂扁桃体`)
    - `list_fonts(script: str | None = None, category: str | None = None) -> list[dict[str, Any]]`
  - `class LocalFontIndex`:
    - `@classmethod def load(cls, cache_dir: Path | None = None, extra_corpus_dirs: list[Path] | None = None, catalog: FontCatalog | None = None) -> LocalFontIndex`
    - `entries: list[dict[str, Any]]`
    - `fingerprint() -> str | None`
    - `lookup_sha256(content_id: str) -> dict[str, Any] | None`
    - `renderable_fonts(script: str | None = None) -> list[dict[str, Any]]` (only existing `.ttf`/`.otf` files from `open_source` or `free_commercial_proprietary` or `conditional_free_commercial`)
    - `codepoints_for(path: str) -> frozenset[int]` (cached `cmap` codepoints via `fontTools`)
  - `index_local_font_dir(source_dir: Path, *, cache_dir: Path | None = None, catalog: FontCatalog | None = None, persist: bool = True) -> dict[str, Any]`
  - `sync_free_fonts(*, profile: str = "zh-core", families: list[str] | None = None, cache_dir: Path | None = None, catalog: FontCatalog | None = None, opener: Any | None = None) -> dict[str, Any]`
  - `get_font_db_status(*, cache_dir: Path | None = None, catalog: FontCatalog | None = None) -> dict[str, Any]`

- [ ] **Step 1: Write failing unit tests in `tests/test_font_catalog.py`**

Append tests covering:
1. `test_exact_only_vs_commercial_foundry_precedence`:
   - `{"full_name": "字魂扁桃体", "family": "字魂扁桃体"}` matches `zihun-biantaoti` (`commercial_foundry_hit=False`).
   - `{"full_name": "字魂剑豪体", "family": "字魂剑豪体"}` hits `commercial_risk_foundries` (`commercial_foundry_hit=True`).
   - `{"full_name": "TencentSans W7", "family": "TencentSans"}` hits `commercial_risk_foundries` (`commercial_foundry_hit=True`).
2. `test_index_local_font_dir_accepts_free_and_rejects_commercial`:
   - Create two valid minimal SFNT TTF files in `tmp_path` using a pure-Python SFNT builder helper: one named `Source Han Sans SC Regular` (matches catalog) and one named `Microsoft YaHei` (commercial risk).
   - Call `index_local_font_dir(tmp_path, cache_dir=cache_dir, persist=True)`.
   - Verify `indexed_count == 1`, `rejected_commercial_count == 1`, `LocalFontIndex.load(cache_dir).lookup_sha256(...)` finds only the free font and rejects Microsoft YaHei.
3. `test_sync_free_fonts_safe_zip_and_rejects_zip_slip_and_untrusted_url`:
   - Build an in-memory mock zip containing a valid minimal `Smiley Sans` TTF and a second test zip containing `../escape.ttf`.
   - Pass a mock `opener` to `sync_free_fonts(...)`.
   - Verify valid zip extracts, verifies SFNT name, writes `local_font_index.json`, and zip-slip raises/records safe security error without writing outside `cache_dir`.
   - Verify `sync_free_fonts` rejects any injected non-HTTPS or non-catalog URL.

- [ ] **Step 2: Run tests to verify failure**

Run: `pytest tests/test_font_catalog.py -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'rights_precheck.font_catalog'`).

- [ ] **Step 3: Implement `src/rights_precheck/font_catalog.py`**

Key implementation details:
- Load `free_commercial_fonts.json` via `importlib.resources.files("rights_precheck").joinpath("data/free_commercial_fonts.json")`.
- Move or import the bounded SFNT metadata parser (best: keep a pure helper `read_font_name_summary(path: Path) -> dict[str, Any]` inside `font_catalog.py` using `fontTools` + stdlib fallback so both `font_catalog.py` and `font_inspect.py` share it cleanly with zero circular import).
- Match order in `FontCatalog.match_metadata(summary)`:
  1. `exact_only=True` free catalog entries (case-insensitive exact match on `family`/`full_name`/`postscript_name`).
  2. `commercial_risk_foundries` regex list (ensures `方正兰亭黑`, `微软雅黑`, `字魂剑豪体`, `TencentSans`, `京东朗正体` are caught immediately).
  3. Non-`exact_only` catalog entries (`open_source`, `free_commercial_proprietary`, `conditional_free_commercial`) via normalized substring / prefix match against `family_names` and `postscript_prefixes`.
- Safe `sync_free_fonts`:
  - Profile selection: `"zh-core"` (core Chinese `open_source` entries with `sync_sources`), `"latin-core"` (core Latin), `"all"` (all entries with `sync_sources`), or explicit `families` ID list.
  - Validate URL starts with `https://` and matches exact URL registered in `catalog` (or host allowlist of catalog sync URLs).
  - Stream download with `MAX_ARCHIVE_BYTES = 120 * 1024 * 1024`, `MAX_EXTRACTED_FILE_BYTES = 40 * 1024 * 1024`, `MAX_TOTAL_EXTRACTED_BYTES = 500 * 1024 * 1024`.
  - For `.zip` archives: validate every member path with `PurePosixPath` (reject leading `/`, `..`, Windows drive letters, symlinks via `external_attr`), filter by `include_globs` and suffix `{".ttf", ".otf"}`, extract into `<cache_dir>/fonts/<font_id>/`.
  - For direct `.ttf`/`.otf` URLs: stream directly to temp file, verify SFNT header, atomically move to `<cache_dir>/fonts/<font_id>/`.
  - Verify extracted font SFNT metadata does NOT hit `commercial_risk_foundries` (unless `exact_only` matches target `font_id`), compute SHA-256 and `cmap` count, atomically write `local_font_index.json`.
- `LocalFontIndex`:
  - Merges persistent `cache_dir / "local_font_index.json"` + on-the-fly non-persistent scan of `extra_corpus_dirs` (from `--font-corpus-dir`).
  - Drops stale entries whose file no longer exists on disk when queried for rendering (`renderable_fonts`), while still preserving SHA-256 verification metadata.
  - Lazily caches `cmap` Unicode codepoint sets via `fontTools.ttLib.TTFont(path, lazy=True).getBestCmap()`.

- [ ] **Step 4: Run tests to verify pass**

Run: `pytest tests/test_font_catalog.py -v`
Expected: PASS (all tests green).

- [ ] **Step 5: Commit Task 2**

```bash
git add src/rights_precheck/font_catalog.py tests/test_font_catalog.py
git commit -m "feat(fonts): add FontCatalog, LocalFontIndex, and safe official sync engine"
```

---

### Task 3: Upgrade A-Line Font File Detector (`src/rights_precheck/detectors/font_inspect.py`)

**Files:**
- Modify: `src/rights_precheck/detectors/font_inspect.py`
- Create: `tests/test_font_inspect.py`

**Interfaces:**
- Consumes: `FontCatalog`, `LocalFontIndex`, `read_font_name_summary` from `rights_precheck.font_catalog`, `FontWhitelist` from `rights_precheck.ledger`.
- Produces:
  - `FontInspectionDetector(font_whitelist=..., font_db_dir=..., font_corpus_dirs=...)` with `config` containing `whitelist_fingerprint`, `catalog_version`, `local_index_fingerprint`.
  - Preserved exports: `parse_font_metadata`, `parse_sfnt_name_table_stdlib`, `match_builtin_font_catalog`, `assess_screen_font_candidate`.

- [ ] **Step 1: Write failing tests in `tests/test_font_inspect.py`**

Tests covering:
1. `test_synced_open_source_font_auto_verifies_via_local_index`:
   - Index a synthetic `Source Han Sans SC` TTF into `cache_dir`, scan it with `FontInspectionDetector(font_db_dir=cache_dir)` under `commercial_use="yes"`.
   - Expect `status == "verified_license"`, `risk == "low"`, `license["concluded"] == "OFL-1.1"`.
2. `test_free_commercial_proprietary_allows_commercial_but_blocks_modification`:
   - Index a synthetic `Alibaba PuHuiTi` TTF (`modification_allowed=False`).
   - Under `commercial_use="yes", modifications="no", distribution="public"` → `verified_license / low`.
   - Under `commercial_use="yes", modifications="yes"` → `confirmed_conflict / high`.
3. `test_misans_carries_attribution_required_condition`:
   - Index a synthetic `MiSans` TTF → `verified_license / low` with `"attribution_required"` in `license["conditions"]`.
4. `test_conditional_free_founder_never_auto_verifies`:
   - Scan a synthetic `方正黑体简体` TTF → `needs_information / medium` explaining written authorization from Founder Type is required.
5. `test_commercial_foundry_tencent_and_microsoft_flag_high_risk`:
   - Scan synthetic `TencentSans` and `Microsoft YaHei` TTFs under `commercial_use="yes"` → `candidate_match / high`.
6. `test_explicit_user_whitelist_overrides_commercial_for_purchased_font`:
   - Supply explicit `FontWhitelist` containing exact SHA-256 of synthetic `方正兰亭黑` with `commercial_use=True` → `verified_license / low`.

- [ ] **Step 2: Run tests to verify failure**

Run: `pytest tests/test_font_inspect.py -v`
Expected: FAIL (`TypeError` for new constructor args / mismatched behavior).

- [ ] **Step 3: Refactor and upgrade `src/rights_precheck/detectors/font_inspect.py`**

- Replace `KNOWN_OPEN_FONT_CATALOG` and `COMMERCIAL_FOUNDRY_SIGNATURES` hardcoded tuples with `FontCatalog.load_builtin()` lookups inside `match_builtin_font_catalog(summary)`.
- Add optional `font_db_dir: Path | None = None` and `font_corpus_dirs: list[Path] | None = None` to `FontInspectionDetector.__init__`.
- Load `self.catalog = FontCatalog.load_builtin()` and `self.local_index = LocalFontIndex.load(cache_dir=font_db_dir, extra_corpus_dirs=font_corpus_dirs, catalog=self.catalog)`.
- Include `catalog_version` and `local_index_fingerprint` in `super().__init__(..., config=..., rules_version="font-rules-2026-12-v6")`.
- In `detect_workspace`: look up `wl_entry = self.font_whitelist.lookup(asset.content_id)` first; if None, look up `idx_entry = self.local_index.lookup_sha256(asset.content_id)` (convert to normalized whitelist-compatible record marked `source="local_font_index"`).
- In `evaluate_with_context`:
  - Handle `conditional_free_commercial` entries explicitly → `needs_information / medium`.
  - Append `"attribution_required"` to `conditions` and add attribution guidance when `entry.get("attribution_required")` is True.
  - Keep strict validation for explicit `--font-whitelist` records (regions/platforms/checked_at/bool checks), and apply built-in catalog scope (`regions=["global"]`, `platforms=["all"]`) for verified `local_font_index` entries while still enforcing `commercial_use`, `redistribution_allowed`, `embedding_allowed`, `modification_allowed`, and `reserved_font_name`.

- [ ] **Step 4: Run tests to verify pass**

Run: `pytest tests/test_font_inspect.py tests/test_font_catalog.py -v`
Expected: PASS.

- [ ] **Step 5: Commit Task 3**

```bash
git add src/rights_precheck/detectors/font_inspect.py tests/test_font_inspect.py
git commit -m "feat(fonts): integrate built-in catalog and LocalFontIndex into font_inspect"
```

---

### Task 4: B-Line Visual Text/Artistic Detection, Full Cropping & DP Char Segmentation

**Files:**
- Create: `src/rights_precheck/detectors/screen_font_inspect.py` (Part 1: OCR, artistic text detection, edge-aware full cropping, rectification, dual-polarity binarization, DP single-char splitting, quality gate, style clustering)
- Create: `tests/test_screen_font_inspect.py`

**Interfaces:**
- Consumes: `rapidocr_onnxruntime` (local ONNX models via `_find_local_rapidocr_models` from `video_pipeline.py`), `cv2`, `numpy`, `PIL.Image`.
- Produces (module-level testable functions in `screen_font_inspect.py`):
  - `@dataclass class DetectedTextRegion` (`poly`, `bbox`, `text`, `ocr_conf`, `scale`, `word_boxes`, `crop_path`, `artistic_text_detected`, `artistic_reasons`, `rec_failed`, `fg_color_rgb`, `char_height_px`)
  - `@dataclass class ExtractedCharCrop` (`char`, `glyph_mask`, `aspect_ratio`, `height_px`, `complexity`, `region_index`, `crop_path`)
  - `detect_text_regions_multiscale(image_bgr: np.ndarray, *, ocr_engine_factory=..., precomputed_ocr: list[dict[str, Any]] | None = None) -> list[DetectedTextRegion]`
  - `expand_and_crop_region(image_bgr: np.ndarray, poly: list[list[float]], *, pad_ratio: float = 0.12, max_pad_ratio: float = 0.20) -> tuple[np.ndarray, list[int]]`
  - `analyze_artistic_effects(crop_bgr: np.ndarray, *, rec_failed: bool, ocr_conf: float) -> tuple[bool, list[str], np.ndarray]`
  - `segment_line_into_chars(line_bgr: np.ndarray, text: str, *, word_boxes: list[dict[str, Any]] | None = None) -> list[ExtractedCharCrop]`
  - `cluster_regions_by_style(regions: list[DetectedTextRegion]) -> dict[str, list[DetectedTextRegion]]`
  - `select_discriminative_chars(crops: list[ExtractedCharCrop], *, max_chars: int = 10) -> list[ExtractedCharCrop]`

- [ ] **Step 1: Write failing tests for artistic detection, full cropping, and DP char segmentation in `tests/test_screen_font_inspect.py`**

Create `tests/test_screen_font_inspect.py` with synthetic images rendered via `Pillow` using a real local system/test TTF (auto-locate any available Chinese-capable TTF or fallback Latin TTF on host for unit geometry tests, plus deterministic pixel masks):
1. `test_dual_polarity_and_dp_char_segmentation_preserves_left_right_radicals`:
   - Render `"明休林好谢"` cleanly onto both white-bg/black-text and dark-bg/white-text images (`font_size=48`).
   - Run `segment_line_into_chars(line_bgr, "明休林好谢")`.
   - Assert exactly 5 `ExtractedCharCrop` objects with chars `["明", "休", "林", "好", "谢"]`, each mask non-empty and aspect ratio in `[0.65, 1.35]` (proving left-right radicals were NOT split apart).
2. `test_select_discriminative_chars_filters_trivial_and_deduplicates`:
   - Pass crops for `["一", "二", "口", "永", "国", "永", "爱", "学", "风"]`.
   - Verify trivial chars (`一`, `二`, `口`) are ranked behind complex chars or filtered out, and duplicate `"永"` appears only once.
3. `test_multiscale_detects_oversized_headline_and_saves_full_crop`:
   - Render a 1200×800 poster containing an oversized 260px headline + 32px body line.
   - Run `detect_text_regions_multiscale` (requires local `rapidocr_onnxruntime`; skips gracefully only if unavailable).
   - Assert oversized headline is detected and `expand_and_crop_region` captures full non-clipped text bounds.
4. `test_heavy_gradient_artistic_text_flagged_as_artistic`:
   - Synthesize a multi-color rainbow gradient + thick double-outline + shadow text crop.
   - Call `analyze_artistic_effects(crop_bgr, rec_failed=False, ocr_conf=0.45)`.
   - Assert `artistic_text_detected is True` and reasons non-empty.

- [ ] **Step 2: Run tests to verify failure**

Run: `pytest tests/test_screen_font_inspect.py -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'rights_precheck.detectors.screen_font_inspect'`).

- [ ] **Step 3: Implement Part 1 of `src/rights_precheck/detectors/screen_font_inspect.py`**

Implement clean, modular vision helpers:
- Bounded image loading (`MAX_SCAN_DIM = 2400`, compute scale factor to map coordinates back to full-res crop).
- Multi-scale RapidOCR wrapper:
  - Reuse `_find_local_rapidocr_models()` so it NEVER triggers remote downloads.
  - Scale 1 (normal): `unclip_ratio=1.7`, `box_thresh=0.45`, `return_word_box=True`.
  - Scale 2 (downscaled max-side=640px for oversized headlines): `unclip_ratio=2.0`, `box_thresh=0.35`, map boxes back to full-res.
  - Det-only safety pass (`use_rec=False`, `box_thresh=0.40`, `unclip_ratio=2.0`) merged via IoU deduplication so heavy artistic text regions that fail recognition are still captured with `rec_failed=True`.
- `expand_and_crop_region`: compute bounding rect + 12% baseline padding, probe Sobel edge energy on outer border ring to expand up to 20% if strokes touch the crop edge, clip to image bounds.
- `analyze_artistic_effects`: compute LAB foreground color variance (gradient/multicolor), dual-edge halo density, and `rec_failed` / low `ocr_conf`. Extract clean binary glyph mask via dual-polarity Otsu + adaptive threshold (or K=2 LAB foreground clustering when mild color/outline is present).
- `segment_line_into_chars`: perspective-rectify 4-pt poly (rotate 90° if vertical text `h > 1.8 * w` and `len(chars) >= 2`); strip whitespace from `text`; run connected-component + vertical projection DP slot splitter constrained by expected per-character width weights (`1.0` for CJK, `0.55` for ASCII letters/digits, using RapidOCR `word_boxes` priors when present); trim tight bounding boxes and apply quality gate (`height >= 16`, ink ratio in `[0.05, 0.75]`).
- `cluster_regions_by_style`: group by quantized `log2(char_height)` and LAB foreground color distance so headlines and body text vote separately.
- `select_discriminative_chars`: exclude trivial glyph set `{"一","二","三","十","口","日","丨","丶","0","1","I","l","|","-","_","."}`, deduplicate by char, score by Sobel perimeter/area complexity, return Top-`max_chars`.

- [ ] **Step 4: Run tests to verify pass**

Run: `pytest tests/test_screen_font_inspect.py -v`
Expected: PASS.

- [ ] **Step 5: Commit Task 4**

```bash
git add src/rights_precheck/detectors/screen_font_inspect.py tests/test_screen_font_inspect.py
git commit -m "feat(fonts): add multi-scale CPU OCR, artistic text cropping, and DP char segmentation"
```

---

### Task 5: B-Line Coarse-to-Fine Glyph Matcher, Multi-Char Voter & `ScreenFontInspectionDetector`

**Files:**
- Modify: `src/rights_precheck/detectors/screen_font_inspect.py` (Part 2: `ScreenFontMatcher` protocol, `LocalFreeFontGlyphMatcher`, tiered decision rules, `ScreenFontInspectionDetector`)
- Modify: `tests/test_screen_font_inspect.py`

**Interfaces:**
- Consumes: `FontCatalog`, `LocalFontIndex` from `rights_precheck.font_catalog`; `Detector`, `RunContext`, `WorkspaceDetectorResult`, `AvailabilityResult` from `rights_precheck.detectors.base`; `UsageContext`, `ComponentRecord` from `rights_precheck.models`.
- Produces:
  - `class ScreenFontMatcher(Protocol)`
  - `class LocalFreeFontGlyphMatcher`: `match_crops(crops: list[ExtractedCharCrop], *, top_k: int = 5) -> dict[str, Any]`
  - `evaluate_screen_font_cluster(match_result: dict[str, Any], *, artistic_text_detected: bool, rec_failed: bool, has_local_corpus: bool, usage: UsageContext) -> tuple[str, str, list[str], list[str], list[str]]`
  - `class ScreenFontInspectionDetector(Detector)` (`detector_id = "screen_font_inspect"`, `supported_kinds = {"image"}`, `scope = "workspace"`, `requires_network = False`)

- [ ] **Step 1: Write failing tests in `tests/test_screen_font_inspect.py`**

Add tests covering:
1. `test_coarse_to_fine_matcher_distinguishes_distinct_fonts`:
   - Build a temporary corpus directory with 3 visually distinct local TTF fonts (e.g. sans, serif/song, mono/kai from host or test fixture) indexed via a mock/custom `LocalFontIndex`.
   - Render 6 Chinese/Latin chars using Font A onto a synthetic image (including mild Gaussian blur simulating video compression).
   - Run `LocalFreeFontGlyphMatcher.match_crops(...)`.
   - Assert Top-1 is Font A with `top1_score >= 0.82`, `margin >= 0.04`, `consensus_ratio >= 0.60`.
2. `test_tiered_verdict_rules_high_medium_and_suspicious`:
   - High confidence (`matched_chars=5, top1_score=0.88, margin=0.07, consensus=0.8`, `open_source`) → `("candidate_match", "low", ...)`.
   - High confidence on `free_commercial_proprietary` (`Alibaba PuHuiTi` / `MiSans`) under `commercial_use="yes", distribution="distribution"` → still `("candidate_match", "low", ...)` (rendered output allowed!) with attribution note for MiSans.
   - Single-char input (`matched_chars=1, top1_score=0.92, margin=0.10`) → `("candidate_match", "medium", ...)` (never `low` for single char).
   - Low score (`top1_score=0.61`) → `("needs_information", "medium", ...)`.
   - Heavy artistic text (`artistic_text_detected=True, rec_failed=True`) → `("needs_information", "medium", ...)`.
   - Empty local corpus (`has_local_corpus=False`) → `("needs_information", "medium", ...)` recommending `rights-precheck font-db sync`.
3. `test_screen_font_detector_end_to_end_saves_crops_and_reuses_video_timeline`:
   - Run `ScreenFontInspectionDetector.detect_workspace` + `evaluate_with_context` on:
     - a synthetic image (verifies crop PNG files written under `work_dir / "crops"` and linked in finding `evidence["crop_paths"]`);
     - a mock video representative frame asset with `parent_asset_id` and pre-populated `video_timeline.json` (verifies precomputed OCR events are loaded and reused).

- [ ] **Step 2: Run tests to verify failure**

Run: `pytest tests/test_screen_font_inspect.py -v`
Expected: FAIL (`ImportError: cannot import name 'LocalFreeFontGlyphMatcher'`).

- [ ] **Step 3: Implement Part 2 of `src/rights_precheck/detectors/screen_font_inspect.py`**

Key implementation details:
- `render_char_glyph_mask(font_path: str, char: str, size: int = 96) -> tuple[np.ndarray, float] | None`:
  - Cache `ImageFont.truetype(font_path, size)` in an LRU dict (bounded to 64 font handles to avoid FD leaks on Windows).
  - Render `char` on padded canvas, crop tight bounding box, compute `aspect_ratio = w / max(1, h)`.
  - Return `(tight_binary_mask, aspect_ratio)` (return `None` if blank/tofu).
- `normalize_to_square(mask: np.ndarray, dim: int) -> np.ndarray`:
  - Resize preserving aspect ratio so `max(h, w) == dim - 4`, center-pad onto `dim x dim` uint8 binary canvas.
- **Stage 1 Coarse Ranking (`32×32`)**:
  - For each candidate font supporting `ord(char)` (via `local_index.codepoints_for(path)`), compute `0.5 * iou_32 + 0.5 * proj_cosine_32`.
  - Keep Top-15 candidate fonts per character (union across chars capped cleanly).
- **Stage 2 Fine Ranking (`64×64`)**:
  - Bidirectional ±1px tolerant Chamfer distance on Canny/morphological boundary pixels (`cv2.distanceTransform`): `d_tol = max(0.0, mean_dist - 1.0)`, `chamfer_sim = exp(-d_tol / 3.0)` (weight `0.45`).
  - `skimage.metrics.structural_similarity` on Gaussian-smoothed (`sigma=0.8`) float `64×64` glyphs mapped to `[0, 1]` (weight `0.35`).
  - `iou_64 * aspect_consistency` where `aspect_consistency = min(ar_a, ar_b) / max(ar_a, ar_b)` (weight `0.20`).
- **Multi-Char Voter**:
  - Aggregate per candidate across all matched chars: `score = 0.5 * median + 0.5 * trimmed_mean` (drop min/max when `len >= 4`), compute `top1_score`, `margin = top1 - top2`, `consensus_ratio`.
- **`ScreenFontInspectionDetector`**:
  - `check_available()` verifies `PIL`, `cv2`, `numpy`, `skimage`, and local `rapidocr_onnxruntime` models (without triggering download).
  - `config` includes `catalog_version`, `local_index_fingerprint`, `rapidocr_models_digest`, `rules_version = "screen-font-2026-12-v1"`.
  - Saves full-region crops and up to 3 representative single-char crops per cluster under `run_ctx.work_dir / "crops"`.
  - Reuses `video_timeline.json` OCR events for video derived frames while still running the downscaled oversized-headline pass.
  - Applies exact tiered verdict table in `evaluate_with_context`.

- [ ] **Step 4: Run tests to verify pass**

Run: `pytest tests/test_screen_font_inspect.py -v`
Expected: PASS.

- [ ] **Step 5: Commit Task 5**

```bash
git add src/rights_precheck/detectors/screen_font_inspect.py tests/test_screen_font_inspect.py
git commit -m "feat(fonts): add coarse-to-fine offline glyph matcher and ScreenFontInspectionDetector"
```

---

### Task 6: Wire Registry, CLI (`font-db` + `--font-corpus-dir`), Report, Rights Taxonomy & End-to-End Tests

**Files:**
- Modify: `src/rights_precheck/detectors/registry.py`
- Modify: `src/rights_precheck/cli.py`
- Modify: `src/rights_precheck/rights_taxonomy.py`
- Modify: `src/rights_precheck/report.py`
- Modify: `skills/rights-precheck/SKILL.md`
- Create: `tests/test_font_cli_e2e.py`

**Interfaces:**
- Consumes: `FontCatalog`, `LocalFontIndex`, `get_font_db_status`, `index_local_font_dir`, `sync_free_fonts`, `default_font_db_dir` from `rights_precheck.font_catalog`; `ScreenFontInspectionDetector` from `rights_precheck.detectors.screen_font_inspect`.
- Produces:
  - CLI `rights-precheck font-db {status, list, sync, index}`
  - CLI `rights-precheck scan ... --font-corpus-dir <dir>`
  - `registry.resolve_detectors(..., font_corpus_dir: Path | None = None)` supporting `"screen_font"` / `"screen_font_inspect"` and auto-including it in `"auto"`, `"all"`, `"fonts"`, `"images"`, `"video"`.

- [ ] **Step 1: Write failing end-to-end CLI, report, and cache-invalidation tests in `tests/test_font_cli_e2e.py`**

Tests covering:
1. `test_cli_font_db_status_list_and_index`:
   - Invoke `cli.main(["font-db", "status", "--dir", str(cache_dir)])` → exit 0, valid JSON with `catalog_total >= 60`.
   - Invoke `cli.main(["font-db", "list", "--script", "zh", "--dir", str(cache_dir)])` → exit 0, JSON list includes `source-han-sans-sc` and `douyin-sans`.
   - Create a synthetic free TTF in `corpus_dir`, invoke `cli.main(["font-db", "index", "--dir", str(corpus_dir), "--cache-dir", str(cache_dir)])` → exit 0, `indexed_count == 1`.
2. `test_cli_scan_with_font_corpus_dir_and_cache_invalidation`:
   - Scan a workspace containing an image with synthetic text (or font file) first with empty cache, verify finding is `needs_information / medium` (suspicious).
   - Index the matching font into `cache_dir` (or pass `--font-corpus-dir`), scan again into same output directory, verify cache key changed (not stale cache hit) and status upgraded appropriately.
   - Verify `report.md` renders the matched font / crop path / rights summary cleanly.
3. `test_doctor_reports_font_db_and_screen_font_detector`:
   - Invoke `cli.main(["doctor"])` → exit 0, JSON contains `font_db` status summary and `"screen_font_inspect"` in `topological_detectors`.

- [ ] **Step 2: Run tests to verify failure**

Run: `pytest tests/test_font_cli_e2e.py -v`
Expected: FAIL (unrecognized `font-db` subcommand / `--font-corpus-dir` argument).

- [ ] **Step 3: Wire `registry.py`, `cli.py`, `rights_taxonomy.py`, `report.py`, and `SKILL.md`**

- **`registry.py`**:
  - Import `ScreenFontInspectionDetector`.
  - Append `"screen_font_inspect"` to `TOPOLOGICAL_ORDER` after `"font_inspect"`.
  - Update `GROUP_ALIASES`:
    - `"fonts": ("font_inspect", "screen_font_inspect")`
    - `"screen_font": ("screen_font_inspect",)`
    - `"images": ("image_inspect", "screen_font_inspect")`
    - `"video": ("video_pipeline", "audio_inspect", "article_inspect", "article_similarity", "image_inspect", "screen_font_inspect")`
  - Add `"screen_font": "screen_font_inspect"` and `"screen_font_inspect": "screen_font_inspect"` to `CANONICAL_NAMES`.
  - Add `"screen_font_inspect"` to `OPTIONAL_IN_AUTO`.
  - Thread optional `font_corpus_dir: Path | None = None` into `FontInspectionDetector` and `ScreenFontInspectionDetector`.
- **`cli.py`**:
  - Add `--font-corpus-dir` to `scan` subparser (validated via `validate_local_path`, must be directory).
  - Add `font-db` subparser with subcommands:
    - `status [--dir <cache_dir>]`
    - `list [--script zh|latin] [--category ...] [--synced-only] [--dir <cache_dir>]`
    - `sync [--profile zh-core|latin-core|all] [--families id1,id2] [--dir <cache_dir>]`
    - `index --dir <source_dir> [--cache-dir <cache_dir>]`
  - Include `"font_db": get_font_db_status()` in `doctor` output.
- **`rights_taxonomy.py`**:
  - Add `if detector == "screen_font_inspect":` returning “美术作品著作权与字体许可合同义务” with explicit precheck notice that screen glyph comparison is candidate precheck only.
  - Update `NETWORK_CAPABILITY_MATRIX["free_offline_builtin"]` font entry summary to reflect built-in free-commercial catalog and pure-CPU screen/artistic text detection.
- **`report.py`**:
  - In `_format_evidence_summary`, handle `finding.detector == "screen_font_inspect"` to render `top_font`, `score`, `artistic=true` (when set), and crop count/first crop path.
- **`skills/rights-precheck/SKILL.md`**:
  - Document `rights-precheck font-db {status, list, sync, index}` and `--font-corpus-dir`, plus the pure-CPU screen/artistic text recognition capability.

- [ ] **Step 4: Run full test suite and verify everything passes**

Run: `pytest -v`
Expected: ALL tests in `tests/test_font_catalog.py`, `tests/test_font_inspect.py`, `tests/test_screen_font_inspect.py`, `tests/test_font_cli_e2e.py` PASS with 0 failures.
Also run: `python -m rights_precheck.cli doctor` and `python -m rights_precheck.cli font-db status` to verify live CLI output.

- [ ] **Step 5: Commit Task 6**

```bash
git add src/rights_precheck/detectors/registry.py src/rights_precheck/cli.py src/rights_precheck/rights_taxonomy.py src/rights_precheck/report.py skills/rights-precheck/SKILL.md tests/test_font_cli_e2e.py
git commit -m "feat(fonts): wire screen_font_inspect, font-db CLI, rights taxonomy, and reporting"
```
