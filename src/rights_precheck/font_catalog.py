from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import fnmatch
import functools
import hashlib
import importlib
from importlib import metadata as importlib_metadata
import importlib.resources
import json
import ntpath
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import ssl
import stat
import struct
import tempfile
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

from . import __version__
from .inventory import is_symlink_or_reparse, sha256_file

FONT_DB_ENV_VAR = "RIGHTS_PRECHECK_FONT_DB_DIR"
LOCAL_INDEX_FILENAME = "local_font_index.json"
INDEX_SCHEMA_VERSION = "1.0"

MAX_FONT_BYTES = 32 * 1024 * 1024
MAX_FONT_NAME_TABLE_BYTES = 2 * 1024 * 1024
MAX_FONT_NAME_RECORDS = 512
MAX_FONT_SINGLE_RECORD_BYTES = 8192

MAX_ARCHIVE_BYTES = 120 * 1024 * 1024
MAX_EXTRACTED_FILE_BYTES = 40 * 1024 * 1024
MAX_TOTAL_EXTRACTED_BYTES = 500 * 1024 * 1024
MAX_SYNC_REDIRECTS = 5
_DOWNLOAD_CHUNK_BYTES = 64 * 1024

TARGET_NAME_IDS: dict[int, str] = {
    0: "copyright",
    1: "family",
    2: "subfamily",
    4: "full_name",
    5: "version",
    6: "postscript_name",
    8: "manufacturer",
    9: "designer",
    11: "vendor_url",
    13: "license_description",
    14: "license_info_url",
}

INDEXABLE_LICENSE_CATEGORIES = frozenset({"open_source", "free_commercial_proprietary"})
RENDERABLE_LICENSE_CATEGORIES = frozenset(
    {"open_source", "free_commercial_proprietary", "conditional_free_commercial"}
)
RENDERABLE_FONT_SUFFIXES = frozenset({".ttf", ".otf"})

PRIORITY_MANUAL_HINT_IDS: tuple[str, ...] = (
    "alibaba-puhuiti",
    "harmonyos-sans",
    "misans",
    "oppo-sans",
    "honor-sans",
    "dingtalk-jinbuti",
    "alimama-shuheiti",
    "kingsoft-cloud-font",
)

_SAFE_FONT_ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_WIN_RESERVED_STEMS = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

_STYLE_TOKENS = frozenset(
    {
        "hairline",
        "thin",
        "extralight",
        "ultralight",
        "demilight",
        "light",
        "regular",
        "normal",
        "book",
        "roman",
        "medium",
        "semibold",
        "demibold",
        "bold",
        "extrabold",
        "ultrabold",
        "heavy",
        "black",
        "extrablack",
        "italic",
        "oblique",
        "thinitalic",
        "extralightitalic",
        "ultralightitalic",
        "lightitalic",
        "regularitalic",
        "mediumitalic",
        "semibolditalic",
        "demibolditalic",
        "bolditalic",
        "extrabolditalic",
        "ultrabolditalic",
        "heavyitalic",
        "blackitalic",
        "thinoblique",
        "lightoblique",
        "regularoblique",
        "mediumoblique",
        "boldoblique",
        "常规",
        "常规体",
        "标准",
        "细体",
        "特细",
        "中黑",
        "粗体",
        "特粗",
        "重黑",
    }
)

_STYLE_SUFFIX_RE = re.compile(
    r"(?:[\s\-_]+)(?:"
    r"(?:extra|ultra|demi|semi)?(?:light|bold|black)|"
    r"hairline|thin|regular|normal|book|roman|medium|heavy|"
    r"italic|oblique|"
    r"(?:thin|extralight|ultralight|light|regular|medium|semibold|demibold|bold|extrabold|ultrabold|heavy|black)"
    r"(?:italic|oblique)|"
    r"常规体?|标准|细体|特细|中黑|粗体|特粗|重黑"
    r")$",
    re.IGNORECASE,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _normalize_spaces(text: str) -> str:
    return " ".join(text.strip().split())


def _strip_style_suffixes(text: str) -> str:
    current = _normalize_spaces(text)
    while current:
        stripped = _STYLE_SUFFIX_RE.sub("", current).strip()
        if not stripped or stripped == current:
            break
        current = stripped
    return current


def _scripts_match(scripts: list[str], target_script: str | None) -> bool:
    if not target_script:
        return True
    needle = target_script.strip().lower()
    if not needle:
        return True
    if needle == "zh":
        return any(str(s).lower().startswith("zh") for s in scripts)
    return any(str(s).lower() == needle for s in scripts)


def default_font_db_dir() -> Path:
    """Return the local font database cache directory."""
    override = os.environ.get(FONT_DB_ENV_VAR, "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".cache" / "rights-precheck" / "font-db"


# ---------------------------------------------------------------------------
# Bounded SFNT `name` Table & `cmap` Helpers
# ---------------------------------------------------------------------------


def _decode_sfnt_name_bytes(raw: bytes, platform_id: int, encoding_id: int) -> str:
    if platform_id in {0, 3}:
        try:
            return raw.decode("utf-16-be", errors="replace").strip("\x00").strip()
        except Exception:
            return raw.decode("latin-1", errors="replace").strip("\x00").strip()
    if platform_id == 1 and encoding_id == 0:
        return raw.decode("mac_roman", errors="replace").strip("\x00").strip()
    return raw.decode("utf-8", errors="replace").strip("\x00").strip()


def _failed_meta(tool: str, version: str, reason: str) -> dict[str, Any]:
    return {
        "tool": tool,
        "version": version,
        "failed": True,
        "failure_reason": reason,
        "summary": {},
        "raw_records": {},
    }


def parse_sfnt_name_table_stdlib(path: Path) -> dict[str, Any]:
    """Pure standard-library SFNT (TTF/OTF) `name` table parser for zero-dependency inspection."""
    font_path = Path(path)
    try:
        with font_path.open("rb") as fh:
            data = fh.read(MAX_FONT_BYTES + 1)
    except OSError as exc:
        return _failed_meta("stdlib-sfnt-parser", __version__, f"font read failed: {exc}")

    if len(data) > MAX_FONT_BYTES:
        return _failed_meta(
            "stdlib-sfnt-parser",
            __version__,
            f"font file exceeded {MAX_FONT_BYTES} byte safety bound",
        )
    if len(data) < 12:
        return _failed_meta(
            "stdlib-sfnt-parser", __version__, "file too small to be a valid SFNT font"
        )

    sfnt_version = data[:4]
    if sfnt_version not in {b"\x00\x01\x00\x00", b"OTTO", b"true"}:
        return _failed_meta(
            "stdlib-sfnt-parser",
            __version__,
            (
                f"unsupported font container ({font_path.suffix.lower()}) without fontTools "
                "(install `fonttools` and `brotli` for WOFF/WOFF2/TTC support)"
            ),
        )

    num_tables = struct.unpack(">H", data[4:6])[0]
    name_offset: int | None = None
    name_length: int | None = None
    for idx in range(num_tables):
        rec_start = 12 + idx * 16
        if rec_start + 16 > len(data):
            break
        tag, _checksum, offset, length = struct.unpack(">4sIII", data[rec_start : rec_start + 16])
        if tag == b"name":
            name_offset = offset
            name_length = length
            break

    if name_offset is None or name_length is None or name_length < 6 or name_offset + 6 > len(data):
        return _failed_meta(
            "stdlib-sfnt-parser", __version__, "SFNT font missing readable `name` table"
        )
    if name_length > MAX_FONT_NAME_TABLE_BYTES:
        return _failed_meta(
            "stdlib-sfnt-parser",
            __version__,
            f"SFNT font name table exceeded {MAX_FONT_NAME_TABLE_BYTES} byte safety bound",
        )
    name_end = name_offset + name_length
    if name_end > len(data):
        return _failed_meta(
            "stdlib-sfnt-parser", __version__, "SFNT font `name` table extends past EOF"
        )

    name_fmt, count, string_offset = struct.unpack(">HHH", data[name_offset : name_offset + 6])
    records_end = name_offset + 6 + count * 12
    if records_end > name_end:
        return _failed_meta(
            "stdlib-sfnt-parser",
            __version__,
            "SFNT font `name` record array exceeds declared table length",
        )

    struct_end = records_end
    if name_fmt == 1:
        if records_end + 2 > name_end:
            return _failed_meta(
                "stdlib-sfnt-parser",
                __version__,
                "SFNT font format-1 `name` table missing langTagCount",
            )
        lang_tag_count = struct.unpack(">H", data[records_end : records_end + 2])[0]
        struct_end = records_end + 2 + lang_tag_count * 4
        if struct_end > name_end:
            return _failed_meta(
                "stdlib-sfnt-parser",
                __version__,
                "SFNT font format-1 langTag records exceed declared table length",
            )

    storage_base = name_offset + string_offset
    if storage_base < struct_end or storage_base > name_end:
        return _failed_meta(
            "stdlib-sfnt-parser",
            __version__,
            "SFNT font `name` string storage offset overlaps header/records or exceeds table bounds",
        )

    records_by_id: dict[str, list[dict[str, Any]]] = {}
    summary: dict[str, str] = {}

    capped_count = min(count, MAX_FONT_NAME_RECORDS)
    for i in range(capped_count):
        r_pos = name_offset + 6 + i * 12
        if r_pos + 12 > records_end:
            break
        platform_id, encoding_id, language_id, name_id, length, offset = struct.unpack(
            ">HHHHHH", data[r_pos : r_pos + 12]
        )
        if name_id not in TARGET_NAME_IDS:
            continue
        str_start = storage_base + offset
        bounded_len = min(length, MAX_FONT_SINGLE_RECORD_BYTES)
        str_end = str_start + bounded_len
        if str_start < storage_base or str_start >= name_end or str_start + length > name_end:
            continue
        decoded = _decode_sfnt_name_bytes(data[str_start:str_end], platform_id, encoding_id)
        if not decoded:
            continue
        field_name = TARGET_NAME_IDS[name_id]
        records_by_id.setdefault(str(name_id), []).append(
            {
                "field": field_name,
                "platform_id": platform_id,
                "encoding_id": encoding_id,
                "language_id": language_id,
                "value": decoded[:1000],
            }
        )
        if field_name not in summary or platform_id == 3:
            summary[field_name] = decoded[:1000]

    return {
        "tool": "stdlib-sfnt-parser",
        "version": __version__,
        "failed": False,
        "failure_reason": None,
        "summary": summary,
        "raw_records": records_by_id,
    }


def read_font_name_summary(path: Path) -> dict[str, Any]:
    """Bounded SFNT metadata parser preferring fontTools (lazy) with pure-stdlib fallback."""
    font_path = Path(path)
    try:
        file_size = font_path.stat().st_size
    except OSError as exc:
        return _failed_meta("none", __version__, f"font stat failed: {exc}")

    if file_size > MAX_FONT_BYTES:
        return _failed_meta(
            "none",
            __version__,
            f"font file exceeded {MAX_FONT_BYTES} byte safety bound ({file_size} bytes)",
        )

    try:
        ttlib = importlib.import_module("fontTools.ttLib")
        ft_ver = importlib_metadata.version("fonttools")
        with ttlib.TTFont(str(font_path), lazy=True) as font:
            if "name" not in font:
                return _failed_meta("fonttools", ft_ver, "font missing name table")
            raw_name_bytes = font.reader["name"]
            if len(raw_name_bytes) > MAX_FONT_NAME_TABLE_BYTES:
                return _failed_meta(
                    "fonttools",
                    ft_ver,
                    f"font name table exceeded {MAX_FONT_NAME_TABLE_BYTES} byte safety bound",
                )
            name_table = font["name"]
            records_by_id: dict[str, list[dict[str, Any]]] = {}
            summary: dict[str, str] = {}
            for rec_idx, rec in enumerate(name_table.names):
                if rec_idx >= MAX_FONT_NAME_RECORDS:
                    break
                if rec.nameID not in TARGET_NAME_IDS:
                    continue
                raw_val = getattr(rec, "string", b"")
                if isinstance(raw_val, (bytes, bytearray)) and len(raw_val) > MAX_FONT_SINGLE_RECORD_BYTES:
                    decoded = _decode_sfnt_name_bytes(
                        bytes(raw_val[:MAX_FONT_SINGLE_RECORD_BYTES]),
                        int(rec.platformID),
                        int(rec.platEncID),
                    )
                else:
                    try:
                        decoded = rec.toUnicode().strip()
                    except Exception:
                        continue
                if not decoded:
                    continue
                field_name = TARGET_NAME_IDS[rec.nameID]
                records_by_id.setdefault(str(rec.nameID), []).append(
                    {
                        "field": field_name,
                        "platform_id": int(rec.platformID),
                        "encoding_id": int(rec.platEncID),
                        "language_id": int(rec.langID),
                        "value": decoded[:1000],
                    }
                )
                if field_name not in summary or rec.platformID == 3:
                    summary[field_name] = decoded[:1000]
            return {
                "tool": "fonttools",
                "version": ft_ver,
                "failed": False,
                "failure_reason": None,
                "summary": summary,
                "raw_records": records_by_id,
            }
    except ModuleNotFoundError:
        return parse_sfnt_name_table_stdlib(font_path)
    except Exception as exc:
        if font_path.suffix.lower() in RENDERABLE_FONT_SUFFIXES:
            fallback = parse_sfnt_name_table_stdlib(font_path)
            if not fallback.get("failed"):
                return fallback
        return _failed_meta("fonttools", "installed", str(exc))


def _read_cmap_codepoints(path: Path) -> frozenset[int]:
    font_path = Path(path)
    try:
        if is_symlink_or_reparse(font_path) or not font_path.is_file():
            return frozenset()
        if font_path.stat().st_size > MAX_FONT_BYTES:
            return frozenset()
        ttlib = importlib.import_module("fontTools.ttLib")
        with ttlib.TTFont(str(font_path), lazy=True) as font:
            cmap = font.getBestCmap()
            if not cmap:
                return frozenset()
            return frozenset(int(cp) for cp in cmap.keys())
    except Exception:
        return frozenset()


# ---------------------------------------------------------------------------
# FontCatalog
# ---------------------------------------------------------------------------


_CJK_TRAILING_BOUNDARY = (
    r"(?:$|[^\u4e00-\u9fff]|"
    r"(?:常规体?|标准体?|细体|特细|极细|纤细|中黑|粗体|特粗|重黑|极粗|斜体|简体|繁体)"
    r"(?:$|[^\u4e00-\u9fff]))"
)

_POSTSCRIPT_VARIANT_TOKENS = _STYLE_TOKENS | frozenset(
    {
        "variable",
        "vf",
        "tight",
        "display",
        "text",
        "condensed",
        "narrow",
        "extended",
        "expanded",
        "mono",
        "sans",
        "serif",
        "slab",
        "flex",
        "ui",
        "nl",
        "nf",
        "pl",
        "gothic",
        "mincho",
        "rounded",
        "font",
        "ti",
        "jianti",
        "fanti",
        "sc",
        "tc",
        "cn",
        "tw",
        "hk",
        "jp",
        "kr",
        "cjk",
        "gb",
        "gbk",
        "pro",
        *(f"w{i}" for i in range(0, 11)),
    }
)

_CAMEL_TOKEN_RE = re.compile(r"^[A-Z][0-9]+|^[A-Z][a-z]+|^[A-Z]+(?=[A-Z][a-z]|[^A-Za-z]|$)")


def _compile_family_boundary_pattern(family_name: str) -> re.Pattern[str]:
    norm = _normalize_spaces(family_name)
    parts = [re.escape(tok) for tok in norm.split(" ") if tok]
    body = r"\s+".join(parts)
    suffix = ""
    if norm:
        last = norm[-1]
        if last.isascii() and last.isalnum():
            suffix = r"(?![A-Za-z0-9])"
        elif "\u4e00" <= last <= "\u9fff":
            suffix = _CJK_TRAILING_BOUNDARY
    return re.compile(f"^{body}{suffix}", re.IGNORECASE)


def _match_postscript_prefix(candidate: str, prefix: str, *, strict_exact_only: bool) -> bool:
    cand = candidate.strip()
    pref = prefix.strip()
    if not cand or not pref:
        return False
    cand_low = cand.lower()
    pref_low = pref.lower()
    if cand_low == pref_low:
        return True
    if not cand_low.startswith(pref_low):
        return False
    rest_low = cand_low[len(pref_low) :]
    if not rest_low:
        return True
    rest_orig = (
        cand[len(pref) :]
        if len(cand_low) == len(cand) and len(pref_low) == len(pref)
        else rest_low
    )
    first = rest_orig[0]
    if strict_exact_only:
        if first in "-_ ":
            return True
        return rest_low in _STYLE_TOKENS
    if first in "-_ " or first.isdigit():
        return True
    if first.isupper():
        token_match = _CAMEL_TOKEN_RE.match(rest_orig)
        if token_match and token_match.group(0).lower() in _POSTSCRIPT_VARIANT_TOKENS:
            return True
        return False
    return rest_low in _STYLE_TOKENS


class FontCatalog:
    """Built-in free-commercial font catalog and commercial foundry risk dictionary."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.schema_version: str = str(data.get("schema_version", "1.0"))
        self.catalog_version: str = str(data.get("catalog_version", "unknown"))
        self.fonts: list[dict[str, Any]] = [deepcopy(entry) for entry in data.get("fonts", [])]
        self.commercial_risk_foundries: list[dict[str, Any]] = [
            deepcopy(entry) for entry in data.get("commercial_risk_foundries", [])
        ]

        self._fonts_by_id: dict[str, dict[str, Any]] = {}
        self._exact_only_entries: list[dict[str, Any]] = []
        self._general_entries: list[tuple[dict[str, Any], list[tuple[str, re.Pattern[str]]], list[str]]] = []
        self._other_non_exact_entries: list[
            tuple[dict[str, Any], list[tuple[str, re.Pattern[str]]], list[str]]
        ] = []
        sync_urls: set[str] = set()

        for entry in self.fonts:
            fid = str(entry.get("font_id", "")).strip()
            if fid:
                self._fonts_by_id[fid.lower()] = entry
            for src in entry.get("sync_sources") or []:
                url = str(src.get("url", "")).strip()
                if url:
                    sync_urls.add(url)

            if entry.get("exact_only"):
                self._exact_only_entries.append(entry)
            else:
                compiled_names = [
                    (_normalize_spaces(str(fn)), _compile_family_boundary_pattern(str(fn)))
                    for fn in (entry.get("family_names") or [])
                    if str(fn).strip()
                ]
                ps_prefixes = [
                    str(p).strip() for p in (entry.get("postscript_prefixes") or []) if str(p).strip()
                ]
                if entry.get("license_category") in INDEXABLE_LICENSE_CATEGORIES:
                    self._general_entries.append((entry, compiled_names, ps_prefixes))
                else:
                    self._other_non_exact_entries.append((entry, compiled_names, ps_prefixes))

        self.allowed_sync_urls: frozenset[str] = frozenset(sync_urls)
        self._compiled_foundries: list[tuple[dict[str, Any], list[re.Pattern[str]]]] = [
            (
                foundry,
                [re.compile(str(pat), re.IGNORECASE) for pat in (foundry.get("patterns") or [])],
            )
            for foundry in self.commercial_risk_foundries
        ]

    @classmethod
    def load_builtin(cls) -> FontCatalog:
        return _load_builtin_catalog_cached()

    def get_font(self, font_id: str) -> dict[str, Any] | None:
        key = str(font_id or "").strip().lower()
        entry = self._fonts_by_id.get(key)
        return deepcopy(entry) if entry is not None else None

    def list_fonts(
        self,
        script: str | None = None,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for entry in self.fonts:
            if category and entry.get("license_category") != category:
                continue
            if not _scripts_match(entry.get("scripts") or [], script):
                continue
            results.append(deepcopy(entry))
        return results

    @staticmethod
    def _format_catalog_match(entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "catalog_type": entry["license_category"],
            "id": entry["font_id"],
            "font_id": entry["font_id"],
            "label": entry["display_name"],
            "reference_license": entry["license_spdx"],
            "commercial_foundry_hit": False,
            "note": entry["notes"],
            "entry": deepcopy(entry),
        }

    @staticmethod
    def _format_foundry_match(foundry: dict[str, Any]) -> dict[str, Any]:
        return {
            "catalog_type": "commercial_foundry_risk",
            "id": foundry["id"],
            "label": foundry["foundry"],
            "reference_license": "Proprietary / Commercial-Required",
            "commercial_foundry_hit": True,
            "note": foundry["risk_note"],
        }

    def _match_exact_only(self, name_candidates: list[str], ps_candidates: list[str]) -> dict[str, Any] | None:
        expanded_names: list[str] = []
        for cand in name_candidates:
            norm = _normalize_spaces(cand)
            if norm:
                expanded_names.append(norm.casefold())
                stripped = _strip_style_suffixes(norm)
                if stripped and stripped.casefold() != norm.casefold():
                    expanded_names.append(stripped.casefold())
        expanded_set = set(expanded_names)

        for entry in self._exact_only_entries:
            for fname in entry.get("family_names") or []:
                fname_cf = _normalize_spaces(str(fname)).casefold()
                if fname_cf and fname_cf in expanded_set:
                    return self._format_catalog_match(entry)
            for prefix in entry.get("postscript_prefixes") or []:
                pref_str = str(prefix).strip()
                if not pref_str:
                    continue
                for cand in ps_candidates:
                    if _match_postscript_prefix(cand, pref_str, strict_exact_only=True):
                        return self._format_catalog_match(entry)
        return None

    def _match_general_entries(
        self,
        pool: list[tuple[dict[str, Any], list[tuple[str, re.Pattern[str]]], list[str]]],
        name_candidates: list[str],
        ps_candidates: list[str],
    ) -> dict[str, Any] | None:
        normalized_cands: list[tuple[str, str]] = []
        for cand in name_candidates:
            norm = _normalize_spaces(cand)
            if not norm:
                continue
            stripped = _strip_style_suffixes(norm)
            normalized_cands.append((norm, stripped))

        best_score: tuple[int, int] = (0, 0)
        best_entry: dict[str, Any] | None = None

        for entry, compiled_names, ps_prefixes in pool:
            entry_score = (0, 0)
            for norm_fname, pattern in compiled_names:
                fname_cf = norm_fname.casefold()
                fname_len = len(norm_fname)
                for norm_cand, stripped_cand in normalized_cands:
                    if norm_cand.casefold() == fname_cf or stripped_cand.casefold() == fname_cf:
                        candidate_score = (3, fname_len)
                    elif pattern.search(norm_cand) or (
                        stripped_cand != norm_cand and pattern.search(stripped_cand)
                    ):
                        candidate_score = (2, fname_len)
                    else:
                        continue
                    if candidate_score > entry_score:
                        entry_score = candidate_score

            for prefix in ps_prefixes:
                pref_len = len(prefix)
                for cand in ps_candidates:
                    if cand.strip().casefold() == prefix.casefold():
                        candidate_score = (3, pref_len)
                    elif _match_postscript_prefix(cand, prefix, strict_exact_only=False):
                        candidate_score = (1, pref_len)
                    else:
                        continue
                    if candidate_score > entry_score:
                        entry_score = candidate_score

            if entry_score > best_score:
                best_score = entry_score
                best_entry = entry

        if best_entry is not None:
            return self._format_catalog_match(best_entry)
        return None

    def match_metadata(self, summary: dict[str, str]) -> dict[str, Any] | None:
        """Match SFNT metadata with strict precedence:
        1. `exact_only=True` entries (e.g. `字魂扁桃体`, `方正黑体简体`).
        2. Non-`exact_only` `open_source` and `free_commercial_proprietary` entries
           (e.g. `Zhuque Fangsong` before Microsoft `fangsong`).
        3. `commercial_risk_foundries` regex patterns across full probe text.
        """
        if not summary:
            return None

        name_candidates = [
            str(summary.get(k, "")).strip()
            for k in ("family", "full_name", "postscript_name")
            if str(summary.get(k, "")).strip()
        ]
        ps_candidates = [
            str(summary.get(k, "")).strip()
            for k in ("postscript_name", "full_name", "family")
            if str(summary.get(k, "")).strip()
        ]
        full_probe = " | ".join(
            str(summary.get(k, "")).strip()
            for k in (
                "family",
                "full_name",
                "postscript_name",
                "manufacturer",
                "designer",
                "copyright",
                "vendor_url",
            )
            if str(summary.get(k, "")).strip()
        )
        if not full_probe:
            return None

        # Tier 1: exact_only=True entries
        if name_candidates:
            exact_hit = self._match_exact_only(name_candidates, ps_candidates)
            if exact_hit is not None:
                return exact_hit

            # Tier 2: non-exact_only open_source & free_commercial_proprietary entries
            general_hit = self._match_general_entries(
                self._general_entries, name_candidates, ps_candidates
            )
            if general_hit is not None:
                return general_hit

        # Tier 3: commercial_risk_foundries across full probe text
        for foundry, patterns in self._compiled_foundries:
            if any(pat.search(full_probe) for pat in patterns):
                return self._format_foundry_match(foundry)

        # Optional fallback for any custom non-exact conditional entries
        if name_candidates and self._other_non_exact_entries:
            other_hit = self._match_general_entries(
                self._other_non_exact_entries, name_candidates, ps_candidates
            )
            if other_hit is not None:
                return other_hit

        return None


@functools.lru_cache(maxsize=1)
def _load_builtin_catalog_cached() -> FontCatalog:
    resource = importlib.resources.files("rights_precheck").joinpath(
        "data/free_commercial_fonts.json"
    )
    raw = json.loads(resource.read_text(encoding="utf-8"))
    return FontCatalog(raw)


# ---------------------------------------------------------------------------
# Local Font Index Storage & Query Engine
# ---------------------------------------------------------------------------


def _build_index_entry(
    *,
    font_path: Path,
    sha256_hex: str,
    catalog_entry: dict[str, Any],
    summary: dict[str, str],
    cmap_count: int,
) -> dict[str, Any]:
    return {
        "sha256": sha256_hex.lower(),
        "path": str(font_path.resolve()),
        "catalog_font_id": catalog_entry["font_id"],
        "display_name": catalog_entry["display_name"],
        "family": summary.get("family") or catalog_entry["family_names"][0],
        "subfamily": summary.get("subfamily", ""),
        "postscript_name": summary.get("postscript_name", ""),
        "scripts": list(catalog_entry.get("scripts") or []),
        "style": catalog_entry.get("style", ""),
        "license_category": catalog_entry["license_category"],
        "license_spdx": catalog_entry["license_spdx"],
        "commercial_use": bool(catalog_entry["commercial_use"]),
        "redistribution_allowed": bool(catalog_entry["redistribution_allowed"]),
        "embedding_allowed": bool(catalog_entry["embedding_allowed"]),
        "modification_allowed": bool(catalog_entry["modification_allowed"]),
        "attribution_required": bool(catalog_entry["attribution_required"]),
        "reserved_font_name": catalog_entry.get("reserved_font_name"),
        "source_url": catalog_entry.get("source_url", ""),
        "notes": catalog_entry.get("notes", ""),
        "checked_at": _utc_now_iso(),
        "cmap_codepoints_count": int(cmap_count),
    }


def _read_persisted_index_entries(index_path: Path) -> list[dict[str, Any]]:
    if not index_path.exists() or is_symlink_or_reparse(index_path) or not index_path.is_file():
        return []
    try:
        payload = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return []
    raw_entries = payload.get("entries") if isinstance(payload, dict) else None
    if not isinstance(raw_entries, list):
        return []
    valid: list[dict[str, Any]] = []
    for item in raw_entries:
        if not isinstance(item, dict):
            continue
        sha = str(item.get("sha256", "")).strip().lower()
        if len(sha) != 64 or not all(ch in "0123456789abcdef" for ch in sha):
            continue
        if item.get("license_category") not in RENDERABLE_LICENSE_CATEGORIES:
            continue
        normalized = deepcopy(item)
        normalized["sha256"] = sha
        valid.append(normalized)
    return valid


def _write_persisted_index(
    cache_dir: Path,
    entries: list[dict[str, Any]],
    *,
    catalog_version: str,
) -> list[dict[str, Any]]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    index_path = cache_dir / LOCAL_INDEX_FILENAME
    by_sha: dict[str, dict[str, Any]] = {
        e["sha256"]: e for e in _read_persisted_index_entries(index_path)
    }
    for entry in entries:
        sha = str(entry["sha256"]).lower()
        by_sha[sha] = deepcopy(entry)

    merged = sorted(
        by_sha.values(),
        key=lambda e: (str(e.get("catalog_font_id", "")), str(e.get("sha256", ""))),
    )
    payload = {
        "schema_version": INDEX_SCHEMA_VERSION,
        "catalog_version": catalog_version,
        "updated_at": _utc_now_iso(),
        "entries": merged,
    }
    tmp_path = index_path.with_name(
        f"{index_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    )
    try:
        tmp_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        tmp_path.replace(index_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return merged


class LocalFontIndex:
    """In-memory view of persisted `local_font_index.json` + optional extra corpus dirs."""

    def __init__(self, entries: list[dict[str, Any]] | None = None) -> None:
        by_sha: dict[str, dict[str, Any]] = {}
        for item in entries or []:
            sha = str(item.get("sha256", "")).strip().lower()
            if not sha:
                continue
            by_sha[sha] = deepcopy(item)
        self.entries: list[dict[str, Any]] = sorted(
            by_sha.values(),
            key=lambda e: (str(e.get("catalog_font_id", "")), str(e.get("sha256", ""))),
        )
        self._by_sha256: dict[str, dict[str, Any]] = {e["sha256"]: e for e in self.entries}
        self._cmap_cache: dict[str, frozenset[int]] = {}

    @classmethod
    def load(
        cls,
        cache_dir: Path | None = None,
        extra_corpus_dirs: list[Path] | None = None,
        catalog: FontCatalog | None = None,
    ) -> LocalFontIndex:
        resolved_cache_dir = Path(cache_dir) if cache_dir is not None else default_font_db_dir()
        active_catalog = catalog or FontCatalog.load_builtin()

        merged_by_sha: dict[str, dict[str, Any]] = {}
        for entry in _read_persisted_index_entries(resolved_cache_dir / LOCAL_INDEX_FILENAME):
            merged_by_sha[entry["sha256"]] = entry

        for corpus_dir in extra_corpus_dirs or []:
            corpus_path = Path(corpus_dir)
            if not corpus_path.exists() or is_symlink_or_reparse(corpus_path) or not corpus_path.is_dir():
                continue
            scan_res = index_local_font_dir(
                corpus_path,
                cache_dir=resolved_cache_dir,
                catalog=active_catalog,
                persist=False,
            )
            for entry in scan_res.get("entries") or []:
                sha = str(entry["sha256"]).lower()
                existing = merged_by_sha.get(sha)
                if existing is None:
                    merged_by_sha[sha] = entry
                else:
                    existing_path = Path(str(existing.get("path", "")))
                    if not existing_path.is_file():
                        merged_by_sha[sha] = entry

        return cls(list(merged_by_sha.values()))

    def fingerprint(self) -> str | None:
        if not self.entries:
            return None
        canonical = [
            (
                str(e.get("sha256", "")),
                str(e.get("catalog_font_id", "")),
                str(e.get("license_category", "")),
                str(e.get("license_spdx", "")),
                str(e.get("path", "")),
            )
            for e in sorted(self.entries, key=lambda item: str(item.get("sha256", "")))
        ]
        blob = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]

    def lookup_sha256(self, content_id: str) -> dict[str, Any] | None:
        raw = str(content_id or "").strip().lower()
        if raw.startswith("sha256:"):
            raw = raw[7:].strip()
        if not raw:
            return None
        hit = self._by_sha256.get(raw)
        return deepcopy(hit) if hit is not None else None

    def renderable_fonts(self, script: str | None = None) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for entry in self.entries:
            if entry.get("license_category") not in RENDERABLE_LICENSE_CATEGORIES:
                continue
            if not _scripts_match(entry.get("scripts") or [], script):
                continue
            raw_path = str(entry.get("path", "")).strip()
            if not raw_path:
                continue
            font_path = Path(raw_path)
            if font_path.suffix.lower() not in RENDERABLE_FONT_SUFFIXES:
                continue
            if is_symlink_or_reparse(font_path) or not font_path.is_file():
                continue
            results.append(deepcopy(entry))
        return results

    def codepoints_for(self, path: str) -> frozenset[int]:
        key = str(path)
        if key in self._cmap_cache:
            return self._cmap_cache[key]
        cps = _read_cmap_codepoints(Path(key))
        self._cmap_cache[key] = cps
        return cps


# ---------------------------------------------------------------------------
# Local Directory Indexing
# ---------------------------------------------------------------------------


def _iter_safe_font_files(source_dir: Path) -> list[Path]:
    if not source_dir.exists() or is_symlink_or_reparse(source_dir) or not source_dir.is_dir():
        return []
    try:
        resolved_root = source_dir.resolve()
    except OSError:
        return []

    found: list[Path] = []
    for current_dir, dir_names, file_names in os.walk(source_dir, topdown=True, followlinks=False):
        current = Path(current_dir)
        kept_dirs: list[str] = []
        for name in sorted(dir_names):
            cand = current / name
            if is_symlink_or_reparse(cand):
                continue
            try:
                resolved_cand = cand.resolve()
            except OSError:
                continue
            if _is_within(resolved_cand, resolved_root):
                kept_dirs.append(name)
        dir_names[:] = kept_dirs

        for name in sorted(file_names):
            cand = current / name
            if cand.suffix.lower() not in RENDERABLE_FONT_SUFFIXES:
                continue
            if is_symlink_or_reparse(cand):
                continue
            try:
                resolved_cand = cand.resolve()
            except OSError:
                continue
            if not _is_within(resolved_cand, resolved_root):
                continue
            if cand.is_file():
                found.append(cand)
    return found


def index_local_font_dir(
    source_dir: Path,
    *,
    cache_dir: Path | None = None,
    catalog: FontCatalog | None = None,
    persist: bool = True,
) -> dict[str, Any]:
    """Scan `source_dir` for `.ttf/.otf` files and index verified free-commercial fonts."""
    src_path = Path(source_dir)
    resolved_cache_dir = Path(cache_dir) if cache_dir is not None else default_font_db_dir()
    active_catalog = catalog or FontCatalog.load_builtin()

    scanned_files = 0
    rejected_commercial_count = 0
    rejected_conditional_count = 0
    unmatched_count = 0
    parse_failed_count = 0
    entries_by_sha: dict[str, dict[str, Any]] = {}

    for font_path in _iter_safe_font_files(src_path):
        scanned_files += 1
        meta = read_font_name_summary(font_path)
        if meta.get("failed") or not meta.get("summary"):
            parse_failed_count += 1
            continue

        match = active_catalog.match_metadata(meta["summary"])
        if match is None:
            unmatched_count += 1
            continue
        if match.get("commercial_foundry_hit") or match.get("catalog_type") == "commercial_foundry_risk":
            rejected_commercial_count += 1
            continue
        if match.get("catalog_type") == "conditional_free_commercial":
            rejected_conditional_count += 1
            continue
        if match.get("catalog_type") not in INDEXABLE_LICENSE_CATEGORIES:
            unmatched_count += 1
            continue

        try:
            digest = sha256_file(font_path)
        except OSError:
            parse_failed_count += 1
            continue

        cmap_count = len(_read_cmap_codepoints(font_path))
        entry = _build_index_entry(
            font_path=font_path,
            sha256_hex=digest,
            catalog_entry=match["entry"],
            summary=meta["summary"],
            cmap_count=cmap_count,
        )
        entries_by_sha[digest] = entry

    indexed_entries = sorted(
        entries_by_sha.values(),
        key=lambda e: (str(e.get("catalog_font_id", "")), str(e.get("sha256", ""))),
    )

    if persist:
        merged = _write_persisted_index(
            resolved_cache_dir,
            indexed_entries,
            catalog_version=active_catalog.catalog_version,
        )
        total_index_entries = len(merged)
    else:
        total_index_entries = len(indexed_entries)

    return {
        "source_dir": str(src_path),
        "cache_dir": str(resolved_cache_dir),
        "scanned_files": scanned_files,
        "indexed_count": len(indexed_entries),
        "rejected_commercial_count": rejected_commercial_count,
        "rejected_conditional_count": rejected_conditional_count,
        "unmatched_count": unmatched_count,
        "parse_failed_count": parse_failed_count,
        "entries": indexed_entries,
        "total_index_entries": total_index_entries,
    }


# ---------------------------------------------------------------------------
# Safe Official Sync Engine (Explicit `font-db sync` Only)
# ---------------------------------------------------------------------------


class _HTTPSOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_SYNC_REDIRECTS

    def redirect_request(self, req: Any, fp: Any, code: int, msg: Any, headers: Any, newurl: str) -> Any:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlparse(resolved)
        if (
            parsed.scheme.lower() != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise urllib.error.URLError(
                f"Blocked redirect to non-HTTPS or unsafe URL: {resolved}"
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _default_https_opener(url: str, timeout: float) -> Any:
    parsed = urllib.parse.urlparse(url)
    if (
        not url.startswith("https://")
        or parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError(f"Refusing non-HTTPS or unsafe sync URL: {url}")

    director = urllib.request.OpenerDirector()
    director.add_handler(urllib.request.ProxyHandler())
    director.add_handler(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    director.add_handler(_HTTPSOnlyRedirectHandler())
    director.add_handler(urllib.request.HTTPErrorProcessor())
    director.add_handler(urllib.request.HTTPDefaultErrorHandler())
    director.add_handler(urllib.request.UnknownHandler())
    request = urllib.request.Request(
        url,
        headers={"User-Agent": f"rights-precheck/{__version__}"},
    )
    return director.open(request, timeout=timeout)


def _is_trusted_sync_url(
    url: str,
    *,
    catalog: FontCatalog,
    builtin_urls: frozenset[str],
) -> tuple[bool, str | None]:
    if not isinstance(url, str) or not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return False, "empty or malformed URL"
    if not url.startswith("https://"):
        return False, f"sync URL must use https:// scheme: {url}"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return False, f"invalid HTTPS URL host: {url}"
    if parsed.username is not None or parsed.password is not None:
        return False, f"sync URL must not embed credentials: {url}"
    if url not in builtin_urls or url not in catalog.allowed_sync_urls:
        return False, f"sync URL is not present in built-in catalog sync_sources: {url}"
    return True, None


def _sanitize_font_filename(raw_name: str, *, fallback_stem: str) -> str | None:
    unquoted = urllib.parse.unquote(raw_name)
    base = unquoted.replace("\\", "/").rsplit("/", 1)[-1]
    base = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base).strip(" .")
    if not base:
        return None
    suffix = Path(base).suffix.lower()
    if suffix not in RENDERABLE_FONT_SUFFIXES:
        return None
    stem = Path(base).stem.strip(" .")
    if not stem or stem.lower() in _WIN_RESERVED_STEMS:
        stem = fallback_stem
    return f"{stem}{suffix}"


def _validate_zip_member_safety(info: zipfile.ZipInfo) -> str | None:
    raw_name = info.filename
    if not raw_name or "\x00" in raw_name:
        return f"zip member has empty or NUL-containing path: {raw_name!r}"
    if raw_name.startswith(("/", "\\")):
        return f"zip member has absolute path: {raw_name!r}"
    if _WIN_DRIVE_RE.match(raw_name) or ntpath.isabs(raw_name) or posixpath.isabs(raw_name):
        return f"zip member has absolute or drive-prefixed path: {raw_name!r}"
    parts = re.split(r"[/\\]", raw_name)
    if any(part == ".." for part in parts):
        return f"zip member escapes root via '..': {raw_name!r}"
    if any(":" in part for part in parts):
        return f"zip member contains unsafe drive/colon path component: {raw_name!r}"
    posix_path = PurePosixPath(raw_name.replace("\\", "/"))
    if posix_path.is_absolute():
        return f"zip member resolves to absolute posix path: {raw_name!r}"
    unix_mode = (info.external_attr >> 16) & 0o170000
    if unix_mode == stat.S_IFLNK:
        return f"zip member is a symbolic link: {raw_name!r}"
    return None


def _matches_include_globs(posix_name: str, include_globs: list[str]) -> bool:
    basename = posix_name.rsplit("/", 1)[-1]
    if not include_globs:
        return True
    base_low = basename.lower()
    path_low = posix_name.lower()
    for glob in include_globs:
        glob_low = str(glob).lower()
        if fnmatch.fnmatchcase(base_low, glob_low) or fnmatch.fnmatchcase(path_low, glob_low):
            return True
    return False


def _download_bounded_stream(
    opener: Any,
    url: str,
    timeout_seconds: float,
    dest_file: Path,
    *,
    max_bytes: int,
) -> int:
    stream = opener(url, timeout_seconds)
    total = 0
    try:
        with dest_file.open("wb") as out:
            while True:
                chunk = stream.read(_DOWNLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(
                        f"download exceeded maximum allowed size ({max_bytes} bytes)"
                    )
                out.write(chunk)
    finally:
        close_fn = getattr(stream, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass
    return total


def _verify_and_install_synced_font(
    *,
    staging_file: Path,
    dest_dir: Path,
    safe_filename: str,
    target_entry: dict[str, Any],
    catalog: FontCatalog,
) -> tuple[dict[str, Any] | None, str | None]:
    meta = read_font_name_summary(staging_file)
    if meta.get("failed") or not meta.get("summary"):
        return None, f"SFNT metadata verification failed: {meta.get('failure_reason') or 'empty name table'}"

    match = catalog.match_metadata(meta["summary"])
    if match is not None:
        is_exact_target = bool(target_entry.get("exact_only")) and (
            match.get("font_id") == target_entry["font_id"]
        )
        if match.get("commercial_foundry_hit") and not is_exact_target:
            return (
                None,
                f"extracted font matched commercial risk foundry ({match.get('id')}); rejected",
            )
        if match.get("catalog_type") == "conditional_free_commercial":
            return (
                None,
                f"extracted font matched conditional_free_commercial ({match.get('font_id')}); rejected",
            )

    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest_dir = dest_dir.resolve()
    dest_path = (dest_dir / safe_filename).resolve()
    if not _is_within(dest_path, resolved_dest_dir) or dest_path.parent != resolved_dest_dir:
        return None, f"destination path escaped font directory: {safe_filename!r}"

    tmp_dest = dest_path.with_name(
        f"{dest_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    )
    try:
        shutil.copy2(staging_file, tmp_dest)
        tmp_dest.replace(dest_path)
    except Exception as exc:
        try:
            tmp_dest.unlink(missing_ok=True)
        except OSError:
            pass
        return None, f"failed to install synced font: {exc}"

    digest = sha256_file(dest_path)
    cmap_count = len(_read_cmap_codepoints(dest_path))
    index_entry = _build_index_entry(
        font_path=dest_path,
        sha256_hex=digest,
        catalog_entry=target_entry,
        summary=meta["summary"],
        cmap_count=cmap_count,
    )
    return index_entry, None


def _select_sync_targets(
    catalog: FontCatalog,
    *,
    profile: str,
    families: list[str] | None,
) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    targets: list[dict[str, Any]] = []
    requested: list[str] = []
    errors: list[dict[str, Any]] = []

    if families is not None:
        for raw_fid in families:
            fid = str(raw_fid).strip()
            if not fid:
                continue
            requested.append(fid)
            entry = catalog.get_font(fid)
            if entry is None:
                errors.append(
                    {
                        "font_id": fid,
                        "error": "unknown_font_id",
                        "message": f"Unknown font_id in catalog: {fid}",
                    }
                )
            else:
                targets.append(entry)
        return targets, requested, errors

    if profile == "zh-core":
        for entry in catalog.fonts:
            if (
                entry.get("license_category") == "open_source"
                and entry.get("sync_sources")
                and any(str(s).lower().startswith("zh") for s in (entry.get("scripts") or []))
            ):
                targets.append(deepcopy(entry))
                requested.append(entry["font_id"])
    elif profile == "latin-core":
        for entry in catalog.fonts:
            scripts = [str(s).lower() for s in (entry.get("scripts") or [])]
            if (
                entry.get("license_category") == "open_source"
                and entry.get("sync_sources")
                and scripts
                and all(s == "latin" for s in scripts)
            ):
                targets.append(deepcopy(entry))
                requested.append(entry["font_id"])
    elif profile == "all":
        for entry in catalog.fonts:
            if (
                entry.get("license_category") in INDEXABLE_LICENSE_CATEGORIES
                and entry.get("sync_sources")
            ):
                targets.append(deepcopy(entry))
                requested.append(entry["font_id"])
    else:
        raise ValueError(f"Unsupported sync profile: {profile!r} (expected 'zh-core', 'latin-core', or 'all')")

    return targets, requested, errors


def sync_free_fonts(
    *,
    profile: str = "zh-core",
    families: list[str] | None = None,
    cache_dir: Path | None = None,
    catalog: FontCatalog | None = None,
    opener: Any | None = None,
    timeout_seconds: float = 60.0,
) -> dict[str, Any]:
    """Download, safely extract, verify, and index whitelisted official free-commercial fonts."""
    active_catalog = catalog or FontCatalog.load_builtin()
    builtin_urls = FontCatalog.load_builtin().allowed_sync_urls
    resolved_cache_dir = Path(cache_dir) if cache_dir is not None else default_font_db_dir()
    active_opener = opener if opener is not None else _default_https_opener

    targets, requested_fonts, errors = _select_sync_targets(
        active_catalog, profile=profile, families=families
    )
    synced_fonts: list[str] = []
    skipped_no_sync_source: list[str] = []
    newly_indexed_entries: list[dict[str, Any]] = []

    for entry in targets:
        fid = str(entry["font_id"])
        if not _SAFE_FONT_ID_RE.match(fid):
            errors.append(
                {
                    "font_id": fid,
                    "error": "invalid_font_id",
                    "message": f"Unsafe font_id rejected: {fid!r}",
                }
            )
            continue
        if entry.get("license_category") not in INDEXABLE_LICENSE_CATEGORIES:
            errors.append(
                {
                    "font_id": fid,
                    "error": "disallowed_license_category",
                    "message": (
                        f"Font {fid} has category {entry.get('license_category')!r} "
                        "and cannot be auto-synced"
                    ),
                }
            )
            continue

        sync_sources = entry.get("sync_sources") or []
        if not sync_sources:
            skipped_no_sync_source.append(fid)
            continue

        font_indexed_count = 0
        font_dir = resolved_cache_dir / "fonts" / fid

        for src in sync_sources:
            url = str(src.get("url", "")).strip()
            archive = str(src.get("archive", "none")).strip().lower()
            include_globs = [str(g) for g in (src.get("include_globs") or [])]

            ok_url, url_reason = _is_trusted_sync_url(
                url, catalog=active_catalog, builtin_urls=builtin_urls
            )
            if not ok_url:
                errors.append(
                    {
                        "font_id": fid,
                        "url": url,
                        "error": "untrusted_url",
                        "message": url_reason or "untrusted URL",
                    }
                )
                continue

            if archive not in {"zip", "none"}:
                errors.append(
                    {
                        "font_id": fid,
                        "url": url,
                        "error": "unsupported_archive",
                        "message": f"Unsupported archive format: {archive!r}",
                    }
                )
                continue

            resolved_cache_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="rights_precheck_sync_") as tmp_dir_str:
                tmp_dir = Path(tmp_dir_str)
                download_path = tmp_dir / "payload.bin"
                max_dl = MAX_ARCHIVE_BYTES if archive == "zip" else min(MAX_ARCHIVE_BYTES, MAX_EXTRACTED_FILE_BYTES)
                try:
                    _download_bounded_stream(
                        active_opener,
                        url,
                        timeout_seconds,
                        download_path,
                        max_bytes=max_dl,
                    )
                except Exception as exc:
                    errors.append(
                        {
                            "font_id": fid,
                            "url": url,
                            "error": "download_failed",
                            "message": str(exc),
                        }
                    )
                    continue

                if archive == "none":
                    raw_name = PurePosixPath(urllib.parse.urlparse(url).path).name
                    safe_name = _sanitize_font_filename(raw_name, fallback_stem=fid)
                    if not safe_name:
                        errors.append(
                            {
                                "font_id": fid,
                                "url": url,
                                "error": "invalid_filename",
                                "message": f"Direct sync URL does not end with .ttf/.otf: {url}",
                            }
                        )
                        continue
                    staged = tmp_dir / safe_name
                    download_path.replace(staged)
                    idx_entry, verify_err = _verify_and_install_synced_font(
                        staging_file=staged,
                        dest_dir=font_dir,
                        safe_filename=safe_name,
                        target_entry=entry,
                        catalog=active_catalog,
                    )
                    if verify_err or idx_entry is None:
                        errors.append(
                            {
                                "font_id": fid,
                                "url": url,
                                "error": "verification_failed",
                                "message": verify_err or "verification failed",
                            }
                        )
                    else:
                        newly_indexed_entries.append(idx_entry)
                        font_indexed_count += 1
                    continue

                # archive == "zip"
                try:
                    zf_ctx = zipfile.ZipFile(download_path, "r")
                except (zipfile.BadZipFile, OSError) as exc:
                    errors.append(
                        {
                            "font_id": fid,
                            "url": url,
                            "error": "invalid_zip",
                            "message": str(exc),
                        }
                    )
                    continue

                with zf_ctx as zf:
                    members = zf.infolist()
                    # Gate 1: validate EVERY ZipInfo member BEFORE extracting anything
                    security_violation: str | None = None
                    declared_total = 0
                    for info in members:
                        violation = _validate_zip_member_safety(info)
                        if violation is not None:
                            security_violation = violation
                            break
                        if not info.is_dir():
                            if info.file_size > MAX_EXTRACTED_FILE_BYTES:
                                security_violation = (
                                    f"zip member {info.filename!r} exceeds single-file limit "
                                    f"({info.file_size} > {MAX_EXTRACTED_FILE_BYTES})"
                                )
                                break
                            declared_total += info.file_size
                            if declared_total > MAX_TOTAL_EXTRACTED_BYTES:
                                security_violation = (
                                    f"zip archive exceeds total extracted limit "
                                    f"({MAX_TOTAL_EXTRACTED_BYTES} bytes)"
                                )
                                break

                    if security_violation is not None:
                        errors.append(
                            {
                                "font_id": fid,
                                "url": url,
                                "error": "unsafe_zip_archive",
                                "message": security_violation,
                            }
                        )
                        continue

                    # Gate 2: stream-extract only matching .ttf/.otf members with runtime byte bounds
                    total_extracted = 0
                    used_filenames: set[str] = set()
                    matched_members = 0
                    had_extract_error = False
                    for member_idx, info in enumerate(members):
                        if info.is_dir():
                            continue
                        norm_posix = info.filename.replace("\\", "/")
                        parts = PurePosixPath(norm_posix).parts
                        if "__MACOSX" in parts or (parts and parts[-1].startswith("._")):
                            continue
                        if Path(norm_posix).suffix.lower() not in RENDERABLE_FONT_SUFFIXES:
                            continue
                        if not _matches_include_globs(norm_posix, include_globs):
                            continue
                        matched_members += 1

                        safe_name = _sanitize_font_filename(
                            norm_posix, fallback_stem=f"{fid}_{member_idx}"
                        )
                        if not safe_name:
                            continue
                        if safe_name.lower() in used_filenames:
                            stem = Path(safe_name).stem
                            ext = Path(safe_name).suffix
                            safe_name = f"{stem}_{member_idx}{ext}"
                        used_filenames.add(safe_name.lower())

                        staged = tmp_dir / f"staged_{member_idx}_{safe_name}"
                        member_read = 0
                        size_error: str | None = None
                        try:
                            with zf.open(info, "r") as zsrc, staged.open("wb") as zout:
                                while True:
                                    buf = zsrc.read(_DOWNLOAD_CHUNK_BYTES)
                                    if not buf:
                                        break
                                    member_read += len(buf)
                                    total_extracted += len(buf)
                                    if member_read > MAX_EXTRACTED_FILE_BYTES:
                                        size_error = (
                                            f"extracted member {info.filename!r} exceeded "
                                            f"{MAX_EXTRACTED_FILE_BYTES} bytes"
                                        )
                                        break
                                    if total_extracted > MAX_TOTAL_EXTRACTED_BYTES:
                                        size_error = (
                                            f"total extracted size exceeded "
                                            f"{MAX_TOTAL_EXTRACTED_BYTES} bytes"
                                        )
                                        break
                                    zout.write(buf)
                        except Exception as exc:
                            size_error = f"failed extracting {info.filename!r}: {exc}"

                        if size_error is not None:
                            had_extract_error = True
                            errors.append(
                                {
                                    "font_id": fid,
                                    "url": url,
                                    "error": "extract_failed",
                                    "message": size_error,
                                }
                            )
                            break

                        idx_entry, verify_err = _verify_and_install_synced_font(
                            staging_file=staged,
                            dest_dir=font_dir,
                            safe_filename=safe_name,
                            target_entry=entry,
                            catalog=active_catalog,
                        )
                        if verify_err or idx_entry is None:
                            errors.append(
                                {
                                    "font_id": fid,
                                    "url": url,
                                    "member": info.filename,
                                    "error": "verification_failed",
                                    "message": verify_err or "verification failed",
                                }
                            )
                        else:
                            newly_indexed_entries.append(idx_entry)
                            font_indexed_count += 1

                    if matched_members == 0 and not had_extract_error:
                        errors.append(
                            {
                                "font_id": fid,
                                "url": url,
                                "error": "no_matching_fonts",
                                "message": (
                                    f"No .ttf/.otf members matched include_globs {include_globs}"
                                ),
                            }
                        )

        if font_indexed_count > 0:
            synced_fonts.append(fid)

    if newly_indexed_entries:
        _write_persisted_index(
            resolved_cache_dir,
            newly_indexed_entries,
            catalog_version=active_catalog.catalog_version,
        )

    return {
        "cache_dir": str(resolved_cache_dir),
        "profile": profile,
        "requested_fonts": requested_fonts,
        "synced_fonts": synced_fonts,
        "indexed_files": len(newly_indexed_entries),
        "skipped_no_sync_source": skipped_no_sync_source,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Status Summary
# ---------------------------------------------------------------------------


def get_font_db_status(
    *,
    cache_dir: Path | None = None,
    catalog: FontCatalog | None = None,
) -> dict[str, Any]:
    """Return structured status summary of built-in catalog and local font DB cache."""
    active_catalog = catalog or FontCatalog.load_builtin()
    resolved_cache_dir = Path(cache_dir) if cache_dir is not None else default_font_db_dir()
    index = LocalFontIndex.load(cache_dir=resolved_cache_dir, catalog=active_catalog)

    by_category: dict[str, int] = {
        "open_source": 0,
        "free_commercial_proprietary": 0,
        "conditional_free_commercial": 0,
    }
    for font in active_catalog.fonts:
        cat = str(font.get("license_category", "unknown"))
        by_category[cat] = by_category.get(cat, 0) + 1

    synced_font_ids = {
        str(e.get("catalog_font_id", ""))
        for e in index.entries
        if str(e.get("catalog_font_id", "")).strip()
    }

    manual_download_hints: list[dict[str, str]] = []
    seen_hint_ids: set[str] = set()

    for fid in PRIORITY_MANUAL_HINT_IDS:
        font = active_catalog.get_font(fid)
        if (
            font is not None
            and fid not in synced_font_ids
            and font.get("license_category") == "free_commercial_proprietary"
            and not font.get("sync_sources")
        ):
            manual_download_hints.append(
                {
                    "font_id": font["font_id"],
                    "display_name": font["display_name"],
                    "source_url": font["source_url"],
                }
            )
            seen_hint_ids.add(fid)

    for font in active_catalog.fonts:
        if len(manual_download_hints) >= 10:
            break
        fid = font["font_id"]
        if (
            fid not in seen_hint_ids
            and fid not in synced_font_ids
            and font.get("license_category") == "free_commercial_proprietary"
            and not font.get("sync_sources")
        ):
            manual_download_hints.append(
                {
                    "font_id": fid,
                    "display_name": font["display_name"],
                    "source_url": font["source_url"],
                }
            )
            seen_hint_ids.add(fid)

    return {
        "cache_dir": str(resolved_cache_dir),
        "catalog_version": active_catalog.catalog_version,
        "catalog_total": len(active_catalog.fonts),
        "by_category": by_category,
        "synced_font_ids_count": len(synced_font_ids),
        "synced_files_count": len(index.entries),
        "renderable_zh_count": len(index.renderable_fonts(script="zh")),
        "renderable_latin_count": len(index.renderable_fonts(script="latin")),
        "local_index_fingerprint": index.fingerprint(),
        "manual_download_hints": manual_download_hints,
    }
