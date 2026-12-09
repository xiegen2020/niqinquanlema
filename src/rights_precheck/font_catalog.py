from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
import fnmatch
import functools
import hashlib
import http.client
import importlib
from importlib import metadata as importlib_metadata
import importlib.resources
import io
import json
import ntpath
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat
import struct
import tempfile
import threading
import time
from typing import Any
import unicodedata
import urllib.error
import urllib.parse
import uuid
import zipfile

from . import __version__
from .inventory import is_symlink_or_reparse, sha256_file
from .search_providers import validate_local_path

FONT_DB_ENV_VAR = "RIGHTS_PRECHECK_FONT_DB_DIR"
LOCAL_INDEX_FILENAME = "local_font_index.json"
INDEX_SCHEMA_VERSION = "1.0"

MAX_FONT_BYTES = 48 * 1024 * 1024
MAX_FONT_NAME_TABLE_BYTES = 2 * 1024 * 1024
MAX_FONT_NAME_RECORDS = 512
MAX_FONT_SINGLE_RECORD_BYTES = 8192
MAX_TTC_FACES = 16

MAX_ARCHIVE_BYTES = 180 * 1024 * 1024
MAX_EXTRACTED_FILE_BYTES = 60 * 1024 * 1024
MAX_TOTAL_EXTRACTED_BYTES = 500 * 1024 * 1024
_DOWNLOAD_CHUNK_BYTES = 64 * 1024
_DOWNLOAD_MAX_ATTEMPTS = 3
_DOWNLOAD_RETRY_BACKOFF_SECONDS = 0.25
_RETRYABLE_DOWNLOAD_HTTP_CODES = frozenset({429, 500, 502, 503, 504})

_OPEN_LICENSE_NAME_RE = re.compile(
    r"(sil\s+open\s+font\s+license|\bofl(?:\s+1\.1|-1\.1)?\b|scripts\.sil\.org/ofl|openfontlicense\.org|"
    r"apache\s+license(?:,\s*version\s*2\.0)?|apache\.org/licenses/license-2\.0|\bmit\s+license\b)",
    re.IGNORECASE,
)
_PROPRIETARY_LICENSE_PROHIBITION_RE = re.compile(
    r"(microsoft\s+supplied\s+font|any\s+other\s+use\s+is\s+prohibited|for\s+personal\s+use\s+only|demo\s+only)",
    re.IGNORECASE,
)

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
        "conin$",
        "conout$",
        "clock$",
        *(f"com{i}" for i in "123456789¹²³"),
        *(f"lpt{i}" for i in "123456789¹²³"),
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
    return " ".join(unicodedata.normalize("NFKC", str(text)).strip().split())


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


def _validate_font_local_path(raw_path: str | Path, *, label: str) -> Path:
    path = validate_local_path(str(raw_path), label=label)
    if os.name == "nt" and _WIN_DRIVE_RE.match(path.drive):
        import ctypes

        if ctypes.windll.kernel32.GetDriveTypeW(str(path.anchor)) == 4:  # DRIVE_REMOTE
            raise ValueError(f"{label} must not be on a mapped network drive: {path}")
    normalized = Path(os.path.abspath(path))
    for candidate in dict.fromkeys((path, normalized)):
        for part in (*reversed(candidate.parents), candidate):
            try:
                part.lstat()
            except FileNotFoundError:
                break
            if is_symlink_or_reparse(part):
                raise ValueError(f"{label} contains a symlink or reparse point: {part}")
    return normalized


def _font_cache_child(cache_dir: Path, path: Path) -> Path:
    path = _validate_font_local_path(path, label="font cache path")
    if path == cache_dir or cache_dir not in path.parents:
        raise ValueError(f"font cache path escapes cache directory: {path}")
    return path


def default_font_db_dir() -> Path:
    """Return the local font database cache directory."""
    override = os.environ.get(FONT_DB_ENV_VAR, "").strip()
    path = override or Path.home() / ".cache" / "rights-precheck" / "font-db"
    return _validate_font_local_path(path, label="font db dir")


def _resolve_font_db_dir(cache_dir: Path | None) -> Path:
    if cache_dir is None:
        return default_font_db_dir()
    path = _validate_font_local_path(cache_dir, label="font db dir")
    if path.exists() and not path.is_dir():
        raise ValueError(f"font db dir is not a directory: {path}")
    return path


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


def _parse_single_sfnt_offset(data: bytes, sfnt_base: int) -> tuple[dict[str, str], dict[str, list[dict[str, Any]]]] | str:
    if sfnt_base < 0 or sfnt_base + 12 > len(data):
        return "file too small to be a valid SFNT font"
    sfnt_version = data[sfnt_base : sfnt_base + 4]
    if sfnt_version not in {b"\x00\x01\x00\x00", b"OTTO", b"true"}:
        return "unsupported SFNT table header"

    num_tables = struct.unpack(">H", data[sfnt_base + 4 : sfnt_base + 6])[0]
    name_offset: int | None = None
    name_length: int | None = None
    for idx in range(num_tables):
        rec_start = sfnt_base + 12 + idx * 16
        if rec_start + 16 > len(data):
            break
        tag, _checksum, offset, length = struct.unpack(">4sIII", data[rec_start : rec_start + 16])
        if tag == b"name":
            name_offset = offset
            name_length = length
            break

    if name_offset is None or name_length is None or name_length < 6 or name_offset + 6 > len(data):
        return "SFNT font missing readable `name` table"
    if name_length > MAX_FONT_NAME_TABLE_BYTES:
        return f"SFNT font name table exceeded {MAX_FONT_NAME_TABLE_BYTES} byte safety bound"
    name_end = name_offset + name_length
    if name_end > len(data):
        return "SFNT font `name` table extends past EOF"

    name_fmt, count, string_offset = struct.unpack(">HHH", data[name_offset : name_offset + 6])
    records_end = name_offset + 6 + count * 12
    if records_end > name_end:
        return "SFNT font `name` record array exceeds declared table length"

    struct_end = records_end
    if name_fmt == 1:
        if records_end + 2 > name_end:
            return "SFNT font format-1 `name` table missing langTagCount"
        lang_tag_count = struct.unpack(">H", data[records_end : records_end + 2])[0]
        struct_end = records_end + 2 + lang_tag_count * 4
        if struct_end > name_end:
            return "SFNT font format-1 langTag records exceed declared table length"

    storage_base = name_offset + string_offset
    if storage_base < struct_end or storage_base > name_end:
        return "SFNT font `name` string storage offset overlaps header/records or exceeds table bounds"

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
    return summary, records_by_id


def parse_sfnt_name_table_stdlib(path: Path) -> dict[str, Any]:
    """Pure standard-library SFNT (TTF/OTF/TTC/OTC) `name` table parser for zero-dependency inspection."""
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
    if sfnt_version == b"ttcf":
        num_fonts = struct.unpack(">I", data[8:12])[0]
        if num_fonts == 0 or 12 + min(num_fonts, MAX_TTC_FACES) * 4 > len(data):
            return _failed_meta("stdlib-sfnt-parser", __version__, "invalid TTC/OTC collection header")
        face_count = min(num_fonts, MAX_TTC_FACES)
        collection_faces: list[dict[str, Any]] = []
        primary_summary: dict[str, str] = {}
        primary_records: dict[str, list[dict[str, Any]]] = {}
        for f_idx in range(face_count):
            off = struct.unpack(">I", data[12 + f_idx * 4 : 16 + f_idx * 4])[0]
            parsed = _parse_single_sfnt_offset(data, off)
            if isinstance(parsed, str):
                continue
            f_summary, f_records = parsed
            collection_faces.append({"face_index": f_idx, "summary": f_summary})
            if not primary_summary and f_summary:
                primary_summary = f_summary
                primary_records = f_records
        if not collection_faces:
            return _failed_meta("stdlib-sfnt-parser", __version__, "TTC/OTC collection contained no readable SFNT face")
        return {
            "tool": "stdlib-sfnt-parser",
            "version": __version__,
            "failed": False,
            "failure_reason": None,
            "summary": primary_summary,
            "raw_records": primary_records,
            "is_collection": True,
            "face_count": int(num_fonts),
            "collection_faces": collection_faces,
        }

    if sfnt_version not in {b"\x00\x01\x00\x00", b"OTTO", b"true"}:
        return _failed_meta(
            "stdlib-sfnt-parser",
            __version__,
            (
                f"unsupported font container ({font_path.suffix.lower()}) without fontTools "
                "(install `fonttools` and `brotli` for WOFF/WOFF2 support)"
            ),
        )

    parsed = _parse_single_sfnt_offset(data, 0)
    if isinstance(parsed, str):
        return _failed_meta("stdlib-sfnt-parser", __version__, parsed)
    summary, records_by_id = parsed
    return {
        "tool": "stdlib-sfnt-parser",
        "version": __version__,
        "failed": False,
        "failure_reason": None,
        "summary": summary,
        "raw_records": records_by_id,
    }


def _extract_fonttools_name_records(font: Any) -> tuple[dict[str, str], dict[str, list[dict[str, Any]]]] | str:
    if "name" not in font:
        return "font missing name table"
    raw_name_bytes = font.reader["name"]
    if len(raw_name_bytes) > MAX_FONT_NAME_TABLE_BYTES:
        return f"font name table exceeded {MAX_FONT_NAME_TABLE_BYTES} byte safety bound"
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
    return summary, records_by_id


_PDF_SUBSET_PREFIX_RE = re.compile(r"^[A-Z]{6}\+")
_TYPE1_FONTNAME_RE = re.compile(rb"/FontName\s+/([^\s/\[\]()<>]+)")
_TYPE1_LITERAL_FIELD_RE = re.compile(
    rb"/(FullName|FamilyName|Notice|Copyright|Weight|version)\s*\(([^()\\]*(?:\\.[^()\\]*)*)\)",
)


def _unescape_ps_literal(raw: bytes) -> str:
    cleaned = re.sub(rb"\\([()\\])", rb"\1", raw)
    return cleaned.decode("latin-1", errors="replace").strip()


def _parse_eot_metadata(data: bytes) -> dict[str, Any] | None:
    """Parse Microsoft EOT (.eot/.fntdata) UTF-16LE header fields and optional embedded SFNT payload."""
    if len(data) < 82 or data[34:36] != b"LP":
        return None
    _eot_size, font_data_size, _version, flags = struct.unpack("<IIII", data[:16])
    if font_data_size == 0 or font_data_size > len(data) - 82:
        return None
    pos = 82
    names: list[str] = []
    for _ in range(4):
        if pos + 2 > len(data):
            break
        byte_len = struct.unpack("<H", data[pos : pos + 2])[0]
        pos += 2
        if pos + byte_len > len(data):
            break
        names.append(data[pos : pos + byte_len].decode("utf-16-le", errors="replace").rstrip("\x00").strip())
        pos += byte_len + 2
    summary: dict[str, str] = {}
    if len(names) > 0 and names[0]:
        summary["family"] = names[0][:1000]
    if len(names) > 1 and names[1]:
        summary["subfamily"] = names[1][:1000]
    if len(names) > 2 and names[2]:
        summary["version"] = names[2][:1000]
    if len(names) > 3 and names[3]:
        summary["full_name"] = names[3][:1000]

    # If the embedded EOT payload is uncompressed SFNT, enrich summary from its SFNT name table
    payload = data[-font_data_size:]
    if flags & 0x10000000:
        payload = bytes(b ^ 0x50 for b in payload)
    if len(payload) >= 12 and payload[:4] in {b"\x00\x01\x00\x00", b"OTTO", b"true"}:
        parsed_sfnt = _parse_single_sfnt_offset(payload, 0)
        if not isinstance(parsed_sfnt, str):
            sfnt_summary, sfnt_records = parsed_sfnt
            merged = {**summary, **sfnt_summary}
            return {
                "tool": "stdlib-eot-sfnt-parser",
                "version": __version__,
                "failed": False,
                "failure_reason": None,
                "summary": merged,
                "raw_records": sfnt_records,
                "font_format": "eot",
                "subset_embedded": bool(flags & 0x01),
            }

    if not summary:
        return None
    return {
        "tool": "stdlib-eot-parser",
        "version": __version__,
        "failed": False,
        "failure_reason": None,
        "summary": summary,
        "raw_records": {},
        "font_format": "eot",
        "subset_embedded": bool(flags & 0x05),
    }


def _parse_type1_metadata(data: bytes) -> dict[str, Any] | None:
    """Parse PostScript Type 1 (PFA/PFB) ASCII FontInfo & FontName headers."""
    head = data[:32768]
    if not (
        head.startswith((b"%!PS-AdobeFont", b"%!FontType1", b"\x80\x01"))
        or b"%!PS-AdobeFont" in head[:512]
        or b"%!FontType1" in head[:512]
    ):
        return None
    eexec_pos = head.find(b"eexec")
    ascii_part = head[:eexec_pos] if eexec_pos > 0 else head
    summary: dict[str, str] = {}
    subset_embedded = False

    m_fn = _TYPE1_FONTNAME_RE.search(ascii_part)
    if m_fn:
        raw_ps = m_fn.group(1).decode("latin-1", errors="replace").strip()
        if raw_ps:
            if _PDF_SUBSET_PREFIX_RE.match(raw_ps):
                subset_embedded = True
                raw_ps = _PDF_SUBSET_PREFIX_RE.sub("", raw_ps)
            summary["postscript_name"] = raw_ps[:1000]

    field_map = {
        "FullName": "full_name",
        "FamilyName": "family",
        "Notice": "copyright",
        "Copyright": "copyright",
        "Weight": "subfamily",
        "version": "version",
    }
    for m in _TYPE1_LITERAL_FIELD_RE.finditer(ascii_part):
        key = m.group(1).decode("ascii", errors="ignore")
        val = _unescape_ps_literal(m.group(2))
        if not val:
            continue
        dst_key = field_map.get(key)
        if dst_key and (dst_key not in summary or key == "Copyright"):
            summary[dst_key] = val[:1000]

    if "full_name" not in summary and "postscript_name" in summary:
        summary["full_name"] = summary["postscript_name"]
    if "family" not in summary and "postscript_name" in summary:
        summary["family"] = summary["postscript_name"].split("-", 1)[0]
    if not summary:
        return None
    return {
        "tool": "stdlib-type1-parser",
        "version": __version__,
        "failed": False,
        "failure_reason": None,
        "summary": summary,
        "raw_records": {},
        "font_format": "type1",
        "subset_embedded": subset_embedded,
    }


def _parse_cff_name_index_stdlib(data: bytes) -> str | None:
    """Extract first font name from a CFF v1 Name INDEX without external dependencies."""
    if len(data) < 8 or data[0] != 1 or data[1] != 0:
        return None
    hdr_size = data[2]
    if hdr_size < 4 or hdr_size + 3 > len(data):
        return None
    count = struct.unpack(">H", data[hdr_size : hdr_size + 2])[0]
    if count == 0:
        return None
    off_size = data[hdr_size + 2]
    if off_size not in (1, 2, 3, 4):
        return None
    offsets_start = hdr_size + 3
    offsets_end = offsets_start + (count + 1) * off_size
    if offsets_end > len(data):
        return None
    off0 = int.from_bytes(data[offsets_start : offsets_start + off_size], "big")
    off1 = int.from_bytes(data[offsets_start + off_size : offsets_start + 2 * off_size], "big")
    data_base = offsets_end - 1
    if off0 < 1 or off1 <= off0 or data_base + off1 > len(data):
        return None
    return data[data_base + off0 : data_base + off1].decode("latin-1", errors="replace").strip() or None


def _parse_cff_metadata(data: bytes) -> dict[str, Any] | None:
    """Parse raw CFF (PDF /FontFile3 Type1C / CIDFontType0C) font metadata via fontTools.cffLib or stdlib."""
    if len(data) < 8 or data[0] not in (1, 2) or data[1] != 0 or data[2] < 4 or not (1 <= data[3] <= 4):
        return None
    summary: dict[str, str] = {}
    subset_embedded = False
    tool = "stdlib-cff-parser"
    version = __version__

    try:
        cff_lib = importlib.import_module("fontTools.cffLib")
        ft_ver = importlib_metadata.version("fonttools")
        cff = cff_lib.CFFFontSet()
        cff.decompile(io.BytesIO(data), otFont=None)
        if cff.fontNames:
            raw_ps = str(cff.fontNames[0]).strip()
            if _PDF_SUBSET_PREFIX_RE.match(raw_ps):
                subset_embedded = True
                raw_ps = _PDF_SUBSET_PREFIX_RE.sub("", raw_ps)
            if raw_ps:
                summary["postscript_name"] = raw_ps[:1000]
            top_dict = cff[cff.fontNames[0]]
            raw_dict = getattr(top_dict, "rawDict", {}) or {}
            for src_k, dst_k in (
                ("FullName", "full_name"),
                ("FamilyName", "family"),
                ("Copyright", "copyright"),
                ("Notice", "copyright"),
                ("version", "version"),
                ("Weight", "subfamily"),
            ):
                val = raw_dict.get(src_k)
                if isinstance(val, str) and val.strip() and (dst_k not in summary or src_k == "Copyright"):
                    summary[dst_k] = val.strip()[:1000]
            tool = "fonttools-cff"
            version = ft_ver
    except Exception:
        raw_ps = _parse_cff_name_index_stdlib(data)
        if raw_ps:
            if _PDF_SUBSET_PREFIX_RE.match(raw_ps):
                subset_embedded = True
                raw_ps = _PDF_SUBSET_PREFIX_RE.sub("", raw_ps)
            if raw_ps:
                summary["postscript_name"] = raw_ps[:1000]

    if "full_name" not in summary and "postscript_name" in summary:
        summary["full_name"] = summary["postscript_name"]
    if "family" not in summary and "postscript_name" in summary:
        summary["family"] = summary["postscript_name"].split("-", 1)[0]
    if not summary:
        return None
    return {
        "tool": tool,
        "version": version,
        "failed": False,
        "failure_reason": None,
        "summary": summary,
        "raw_records": {},
        "font_format": "cff",
        "subset_embedded": subset_embedded,
    }


def read_font_name_summary(path: Path) -> dict[str, Any]:
    """Bounded SFNT/EOT/Type1/CFF metadata parser preferring fontTools (lazy) with pure-stdlib fallback."""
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

    head_bytes = b""
    try:
        with font_path.open("rb") as fh:
            head_bytes = fh.read(64)
    except OSError as exc:
        return _failed_meta("none", __version__, f"font read failed: {exc}")

    suffix = font_path.suffix.lower()
    is_sfnt_or_woff = head_bytes[:4] in {b"\x00\x01\x00\x00", b"OTTO", b"true", b"ttcf", b"wOFF", b"wOF2"}
    if not is_sfnt_or_woff:
        try:
            full_bytes = font_path.read_bytes()
        except OSError as exc:
            return _failed_meta("none", __version__, f"font read failed: {exc}")
        if (len(full_bytes) >= 82 and full_bytes[34:36] == b"LP") or suffix in {".eot", ".fntdata"}:
            eot_parsed = _parse_eot_metadata(full_bytes)
            if eot_parsed is not None:
                return eot_parsed
        if suffix in {".pfa", ".pfb"} or head_bytes.startswith((b"%!PS-AdobeFont", b"%!FontType1", b"\x80\x01")):
            t1_parsed = _parse_type1_metadata(full_bytes)
            if t1_parsed is not None:
                return t1_parsed
        if suffix == ".cff" or (len(head_bytes) >= 8 and head_bytes[0] in (1, 2) and head_bytes[1] == 0 and head_bytes[2] >= 4 and 1 <= head_bytes[3] <= 4):
            cff_parsed = _parse_cff_metadata(full_bytes)
            if cff_parsed is not None:
                return cff_parsed

    is_ttc = suffix in {".ttc", ".otc"} or head_bytes[:4] == b"ttcf"

    try:
        ttlib = importlib.import_module("fontTools.ttLib")
        ft_ver = importlib_metadata.version("fonttools")
        if is_ttc:
            ttc = ttlib.TTCollection(str(font_path), lazy=True)
            try:
                faces_out: list[dict[str, Any]] = []
                primary_summary: dict[str, str] = {}
                primary_records: dict[str, list[dict[str, Any]]] = {}
                for f_idx, face in enumerate(ttc.fonts[:MAX_TTC_FACES]):
                    extracted = _extract_fonttools_name_records(face)
                    if isinstance(extracted, str):
                        continue
                    f_summary, f_records = extracted
                    faces_out.append({"face_index": f_idx, "summary": f_summary})
                    if not primary_summary and f_summary:
                        primary_summary = f_summary
                        primary_records = f_records
                if not faces_out:
                    return _failed_meta("fonttools", ft_ver, "TTC/OTC collection missing readable name table")
                return {
                    "tool": "fonttools",
                    "version": ft_ver,
                    "failed": False,
                    "failure_reason": None,
                    "summary": primary_summary,
                    "raw_records": primary_records,
                    "is_collection": True,
                    "face_count": len(ttc.fonts),
                    "collection_faces": faces_out,
                }
            finally:
                for face in getattr(ttc, "fonts", []):
                    try:
                        face.close()
                    except Exception:
                        pass

        with ttlib.TTFont(str(font_path), lazy=True) as font:
            extracted = _extract_fonttools_name_records(font)
            if isinstance(extracted, str):
                return _failed_meta("fonttools", ft_ver, extracted)
            summary, records_by_id = extracted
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
        if is_ttc or font_path.suffix.lower() in RENDERABLE_FONT_SUFFIXES:
            fallback = parse_sfnt_name_table_stdlib(font_path)
            if not fallback.get("failed"):
                return fallback
        return _failed_meta("fonttools", "installed", str(exc))


def _read_cmap_codepoints(path: Path, *, max_bytes: int = MAX_FONT_BYTES) -> frozenset[int]:
    font_path = Path(path)
    try:
        if is_symlink_or_reparse(font_path) or not font_path.is_file():
            return frozenset()
        if font_path.stat().st_size > max_bytes:
            return frozenset()
        ttlib = importlib.import_module("fontTools.ttLib")
        tt_kwargs: dict[str, Any] = {"lazy": True}
        if font_path.suffix.lower() in {".ttc", ".otc"}:
            tt_kwargs["fontNumber"] = 0
        with ttlib.TTFont(str(font_path), **tt_kwargs) as font:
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
        self._fonts: list[dict[str, Any]] = [deepcopy(entry) for entry in data.get("fonts", [])]
        self._commercial_risk_foundries: list[dict[str, Any]] = [
            deepcopy(entry) for entry in data.get("commercial_risk_foundries", [])
        ]

        self._fonts_by_id: dict[str, dict[str, Any]] = {}
        self._exact_only_entries: list[dict[str, Any]] = []
        self._general_entries: list[tuple[dict[str, Any], list[tuple[str, re.Pattern[str]]], list[str]]] = []
        self._other_non_exact_entries: list[
            tuple[dict[str, Any], list[tuple[str, re.Pattern[str]]], list[str]]
        ] = []
        sync_urls: set[str] = set()

        for entry in self._fonts:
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
            for foundry in self._commercial_risk_foundries
        ]

    @classmethod
    def load_builtin(cls) -> FontCatalog:
        return deepcopy(_load_builtin_catalog_cached())

    @property
    def fonts(self) -> list[dict[str, Any]]:
        return deepcopy(self._fonts)

    @property
    def commercial_risk_foundries(self) -> list[dict[str, Any]]:
        return deepcopy(self._commercial_risk_foundries)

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
        for entry in self._fonts:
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
            _normalize_spaces(str(summary.get(k, "")))
            for k in ("family", "full_name", "postscript_name")
            if str(summary.get(k, "")).strip()
        ]
        ps_candidates = [
            _normalize_spaces(str(summary.get(k, "")))
            for k in ("postscript_name", "full_name", "family")
            if str(summary.get(k, "")).strip()
        ]
        full_probe = " | ".join(
            _normalize_spaces(str(summary.get(k, "")))
            for k in (
                "family",
                "full_name",
                "postscript_name",
                "manufacturer",
                "designer",
                "copyright",
                "vendor_url",
                "license_description",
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
        foundry_hit = self.match_commercial_foundry(summary)
        if foundry_hit is not None:
            return foundry_hit

        # Optional fallback for any custom non-exact conditional entries
        if name_candidates and self._other_non_exact_entries:
            other_hit = self._match_general_entries(
                self._other_non_exact_entries, name_candidates, ps_candidates
            )
            if other_hit is not None:
                return other_hit

        return None

    def match_commercial_foundry(
        self,
        summary: dict[str, str],
        *,
        fields: tuple[str, ...] = (
            "family",
            "full_name",
            "postscript_name",
            "manufacturer",
            "designer",
            "copyright",
            "vendor_url",
            "license_description",
        ),
    ) -> dict[str, Any] | None:
        """Check whether selected SFNT metadata fields match any commercial_risk_foundries pattern.

        Prioritizes explicit rights-holder metadata fields (manufacturer/designer/copyright/vendor_url)
        before falling back to generic font family names so specific foundry declarations (e.g. SinoType
        on STKaiti or Stone Co. on LiSu) are never shadowed by broad generic family keywords.
        """
        if not isinstance(summary, dict) or not summary:
            return None
        authority_fields = ("manufacturer", "designer", "copyright", "vendor_url", "license_description")
        selected_authority = [k for k in authority_fields if k in fields]
        if selected_authority:
            auth_probe = " | ".join(
                _normalize_spaces(str(summary.get(k, "")))
                for k in selected_authority
                if str(summary.get(k, "")).strip()
            )
            if auth_probe:
                for foundry, patterns in self._compiled_foundries:
                    if any(pat.search(auth_probe) for pat in patterns):
                        return self._format_foundry_match(foundry)
        probe = " | ".join(
            _normalize_spaces(str(summary.get(k, "")))
            for k in fields
            if str(summary.get(k, "")).strip()
        )
        if not probe:
            return None
        for foundry, patterns in self._compiled_foundries:
            if any(pat.search(probe) for pat in patterns):
                return self._format_foundry_match(foundry)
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
    file_stat: os.stat_result,
    provenance: str,
) -> dict[str, Any]:
    return {
        "sha256": sha256_hex.lower(),
        "path": str(font_path),
        "size": file_stat.st_size,
        "mtime_ns": file_stat.st_mtime_ns,
        "provenance": provenance,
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
    if not index_path.is_file():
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
        if not isinstance(item.get("path"), str):
            continue
        try:
            path = _validate_font_local_path(item.get("path", ""), label="indexed font path")
            source = item.get("source_dir")
            if source is not None:
                if not isinstance(source, str):
                    continue
                source = str(_validate_font_local_path(source, label="indexed font source dir"))
        except (OSError, ValueError):
            continue
        normalized = deepcopy(item)
        normalized.update(sha256=sha, path=str(path))
        if source is not None:
            normalized["source_dir"] = source
        if normalized.get("provenance") not in ("official_sync", "local_name_indexed"):
            normalized["provenance"] = "legacy_unverified"
        if normalized.get("provenance") == "official_sync":
            # Official sync provenance is only trusted for files actually installed inside
            # <cache_dir>/fonts/<catalog_font_id>/ (never an arbitrary external local path).
            raw_fid = str(normalized.get("catalog_font_id", "")).strip()
            fid_safe = bool(raw_fid) and "/" not in raw_fid and "\\" not in raw_fid and raw_fid not in {".", ".."}
            expected_dir = (index_path.parent / "fonts" / raw_fid).resolve() if fid_safe else None
            if expected_dir is None or not _is_within(path.resolve(), expected_dir):
                normalized["provenance"] = "legacy_unverified"
        normalized.pop("live_verified", None)
        valid.append(normalized)
    return valid


_INDEX_THREAD_LOCK = threading.Lock()


@contextmanager
def _font_index_lock(cache_dir: Path):
    """Serialize index read–merge–replace across threads and processes."""
    with _INDEX_THREAD_LOCK:
        lock_path = _font_cache_child(cache_dir, cache_dir / ".index.lock")
        cache_dir.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(lock_path, flags, 0o600), "r+b") as lock:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl

                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            # Closing the descriptor releases the lock, including on exception.
            yield


def _font_file_matches(entry: dict[str, Any]) -> bool:
    path = Path(entry["path"])
    try:
        before = path.stat()
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FONT_BYTES:
            return False
        digest = sha256_file(path)
        after = path.stat()
        return digest == entry["sha256"] and (
            before.st_size, before.st_mtime_ns, before.st_ctime_ns
        ) == (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    except OSError:
        return False


def _write_persisted_index(
    cache_dir: Path,
    entries: list[dict[str, Any]],
    *,
    catalog_version: str,
    source_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Replace the persisted index while the caller holds the index lock."""
    index_path = _font_cache_child(cache_dir, cache_dir / LOCAL_INDEX_FILENAME)
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    new_digests = {entry["sha256"] for entry in entries}
    for old in _read_persisted_index_entries(index_path):
        owner = old.get("source_dir", "")
        if source_dir is not None and old["provenance"] != "official_sync":
            legacy_in_source = not owner and _is_within(Path(old["path"]), source_dir)
            if legacy_in_source and old["sha256"] in new_digests:
                continue
            if (Path(owner) == source_dir or legacy_in_source) and not _font_file_matches(old):
                continue
        by_key[old["sha256"], owner] = old
    for entry in entries:
        by_key[entry["sha256"], entry.get("source_dir", "")] = entry

    merged = sorted(
        by_key.values(),
        key=lambda e: (str(e.get("catalog_font_id", "")), e["sha256"], e["path"]),
    )
    payload = {
        "schema_version": INDEX_SCHEMA_VERSION,
        "catalog_version": catalog_version,
        "updated_at": _utc_now_iso(),
        "entries": merged,
    }
    tmp_path = _font_cache_child(cache_dir, index_path.with_name(
        f"{index_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    ))
    try:
        with tmp_path.open("x", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2, sort_keys=True)
        tmp_path.replace(index_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return merged


class LocalFontIndex:
    """Verified snapshot of the local index and optional extra corpus directories."""

    def __init__(
        self, entries: list[dict[str, Any]] | None = None, *, catalog: FontCatalog | None = None
    ) -> None:
        by_sha: dict[str, dict[str, Any]] = {}
        self._catalog_version = catalog.catalog_version if catalog else None
        self._records: list[dict[str, Any]] = []
        for item in entries or []:
            entry = deepcopy(item)
            entry.setdefault("provenance", "legacy_unverified")
            try:
                entry["path"] = str(_validate_font_local_path(entry.get("path", ""), label="indexed font path"))
            except (OSError, ValueError):
                continue
            entry["live_verified"] = _font_file_matches(entry)
            if catalog is not None:
                current = catalog.get_font(entry.get("catalog_font_id", ""))
                for field in (
                    "display_name", "scripts", "style", "license_category", "license_spdx",
                    "commercial_use", "redistribution_allowed", "embedding_allowed",
                    "modification_allowed", "attribution_required", "reserved_font_name",
                    "source_url", "notes",
                ):
                    entry[field] = current.get(field) if current is not None else None
            self._records.append(entry)
            sha = entry["sha256"]
            existing = by_sha.get(sha)
            if existing is None or (
                entry["provenance"] == "official_sync", entry["live_verified"]
            ) > (existing["provenance"] == "official_sync", existing["live_verified"]):
                by_sha[sha] = entry
        self._entries = sorted(
            by_sha.values(),
            key=lambda e: (str(e.get("catalog_font_id", "")), e["sha256"]),
        )
        self._by_sha256 = by_sha
        self._cmap_cache: dict[str, frozenset[int]] = {}

    @property
    def entries(self) -> list[dict[str, Any]]:
        return deepcopy(self._entries)

    @property
    def indexed_records_count(self) -> int:
        return len(self._records)

    @classmethod
    def load(
        cls,
        cache_dir: Path | None = None,
        extra_corpus_dirs: list[Path] | None = None,
        catalog: FontCatalog | None = None,
    ) -> LocalFontIndex:
        resolved_cache_dir = _resolve_font_db_dir(cache_dir)
        active_catalog = catalog or FontCatalog.load_builtin()

        index_path = _font_cache_child(resolved_cache_dir, resolved_cache_dir / LOCAL_INDEX_FILENAME)
        entries = _read_persisted_index_entries(index_path)

        for corpus_dir in extra_corpus_dirs or []:
            scan_res = index_local_font_dir(
                corpus_dir,
                cache_dir=resolved_cache_dir,
                catalog=active_catalog,
                persist=False,
            )
            entries.extend(scan_res["entries"])

        return cls(entries, catalog=active_catalog)

    def fingerprint(self) -> str | None:
        if not self._records:
            return None
        canonical = [
            (
                e["sha256"],
                e["provenance"],
                str(e.get("catalog_font_id", "")),
                e["live_verified"],
                e["path"],
            )
            for e in self._records
        ]
        blob = json.dumps([self._catalog_version, sorted(canonical)], ensure_ascii=False)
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
        results: dict[str, dict[str, Any]] = {}
        for entry in (*self._entries, *self._records):
            if entry.get("license_category") not in RENDERABLE_LICENSE_CATEGORIES:
                continue
            if not _scripts_match(entry.get("scripts") or [], script):
                continue
            if entry["live_verified"] and Path(entry["path"]).suffix.lower() in RENDERABLE_FONT_SUFFIXES:
                results.setdefault(entry["sha256"], entry)
        return deepcopy(list(results.values()))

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
    """Index local TTF/OTF files by catalog name for candidate comparison."""
    src_path = _validate_font_local_path(source_dir, label="font source dir")
    resolved_cache_dir = _resolve_font_db_dir(cache_dir)
    active_catalog = catalog or FontCatalog.load_builtin()

    scanned_files = 0
    rejected_commercial_count = 0
    rejected_conditional_count = 0
    unmatched_count = 0
    parse_failed_count = 0
    entries_by_sha: dict[str, dict[str, Any]] = {}

    for font_path in _iter_safe_font_files(src_path):
        scanned_files += 1
        try:
            font_path = _validate_font_local_path(font_path, label="local font")
            before = font_path.stat()
        except (OSError, ValueError):
            parse_failed_count += 1
            continue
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
            cmap_count = len(_read_cmap_codepoints(font_path))
            after = font_path.stat()
        except OSError:
            parse_failed_count += 1
            continue
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            parse_failed_count += 1
            continue

        entry = _build_index_entry(
            font_path=font_path,
            sha256_hex=digest,
            catalog_entry=match["entry"],
            summary=meta["summary"],
            cmap_count=cmap_count,
            file_stat=after,
            provenance="local_name_indexed",
        )
        entry["source_dir"] = str(src_path)
        entries_by_sha[digest] = entry

    indexed_entries = sorted(
        entries_by_sha.values(),
        key=lambda e: (str(e.get("catalog_font_id", "")), str(e.get("sha256", ""))),
    )

    if persist:
        with _font_index_lock(resolved_cache_dir):
            indexed_entries = [entry for entry in indexed_entries if _font_file_matches(entry)]
            merged = _write_persisted_index(
                resolved_cache_dir,
                indexed_entries,
                catalog_version=active_catalog.catalog_version,
                source_dir=src_path,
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


def _is_trusted_sync_url(
    url: str,
    *,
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
    if url not in builtin_urls:
        return False, f"sync URL is not present in the requested font's built-in sync_sources: {url}"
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
    if not stem or stem.split(".", 1)[0].rstrip().lower() in _WIN_RESERVED_STEMS:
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


def _get_header_ci(headers: Any, name: str) -> str | None:
    if headers is None:
        return None
    get_fn = getattr(headers, "get", None)
    if callable(get_fn):
        val = get_fn(name)
        if val is not None:
            return str(val).strip()
        val_low = get_fn(name.lower())
        if val_low is not None:
            return str(val_low).strip()
    items_fn = getattr(headers, "items", None)
    if callable(items_fn):
        target = name.lower()
        for k, v in items_fn():
            if str(k).lower() == target and v is not None:
                return str(v).strip()
    return None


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
    expected_len: int | None = None
    try:
        headers = getattr(stream, "headers", None)
        if headers is not None:
            content_encoding = (_get_header_ci(headers, "Content-Encoding") or "").lower()
            if content_encoding in {"", "identity"}:
                raw_len = _get_header_ci(headers, "Content-Length")
                if raw_len:
                    try:
                        parsed_len = int(raw_len)
                    except ValueError:
                        parsed_len = 0
                    if parsed_len > 0:
                        expected_len = parsed_len

        with dest_file.open("xb") as out:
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
        if expected_len is not None and total < expected_len:
            raise OSError(f"truncated download: got {total} bytes, expected {expected_len}")
    finally:
        close_fn = getattr(stream, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass
    return total


def _download_with_retry(
    opener: Any,
    url: str,
    timeout_seconds: float,
    dest_file: Path,
    *,
    max_bytes: int,
    max_attempts: int = _DOWNLOAD_MAX_ATTEMPTS,
) -> int:
    attempts = max(1, int(max_attempts))
    last_exc: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return _download_bounded_stream(
                opener, url, timeout_seconds, dest_file, max_bytes=max_bytes,
            )
        except (OSError, http.client.HTTPException) as exc:
            try:
                dest_file.unlink(missing_ok=True)
            except OSError:
                pass
            last_exc = exc
            if isinstance(exc, urllib.error.HTTPError) and exc.code not in _RETRYABLE_DOWNLOAD_HTTP_CODES:
                raise
            if isinstance(exc, urllib.error.URLError) and "Blocked redirect" in str(exc):
                raise
            if attempt >= attempts:
                raise
            time.sleep(_DOWNLOAD_RETRY_BACKOFF_SECONDS * attempt)
    assert last_exc is not None
    raise last_exc


class _FontSyncError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _verify_staged_font(
    path: Path, target_entry: dict[str, Any], catalog: FontCatalog,
) -> dict[str, Any]:
    meta = read_font_name_summary(path)
    if meta.get("failed") or not meta.get("summary"):
        reason = meta.get("failure_reason") or "empty name table"
        raise _FontSyncError("verification_failed", f"{path.name}: {reason}")

    match = catalog.match_metadata(meta["summary"])
    font_id = target_entry["font_id"]
    if match is None or match.get("font_id") != font_id or match.get("commercial_foundry_hit"):
        matched = match.get("id") if match else None
        raise _FontSyncError(
            "verification_failed", f"{path.name}: expected font_id {font_id!r}, matched {matched!r}",
        )
    if not target_entry.get("exact_only"):
        foundry_conflict = catalog.match_commercial_foundry(
            meta["summary"],
            fields=("manufacturer", "designer", "copyright", "vendor_url"),
        )
        if foundry_conflict is not None:
            allowed_vendors = set(target_entry.get("allowed_vendor_foundries") or [])
            lic_text = _normalize_spaces(
                " ".join(
                    str(meta["summary"].get(k, ""))
                    for k in ("license_description", "license_info_url")
                )
            )
            explicitly_open = bool(_OPEN_LICENSE_NAME_RE.search(lic_text)) and not bool(
                _PROPRIETARY_LICENSE_PROHIBITION_RE.search(lic_text)
            )
            if not (foundry_conflict.get("id") in allowed_vendors and explicitly_open):
                raise _FontSyncError(
                    "verification_failed",
                    f"{path.name}: contradictory commercial foundry metadata ({foundry_conflict.get('id')})",
                )

    return _build_index_entry(
        font_path=path,
        sha256_hex=sha256_file(path),
        catalog_entry=target_entry,
        summary=meta["summary"],
        cmap_count=len(_read_cmap_codepoints(path)),
        file_stat=path.stat(),
        provenance="official_sync",
    )


def _stage_zip_fonts(
    payload: Path, stage_dir: Path, include_globs: list[str], font_id: str,
) -> list[Path]:
    try:
        archive = zipfile.ZipFile(payload)
    except (zipfile.BadZipFile, OSError) as exc:
        raise _FontSyncError("invalid_zip", str(exc)) from exc

    with archive:
        members = archive.infolist()
        declared_total = 0
        for member in members:
            violation = _validate_zip_member_safety(member)
            if violation:
                raise _FontSyncError("unsafe_zip_archive", violation)
            if member.is_dir():
                continue
            if member.file_size > MAX_EXTRACTED_FILE_BYTES:
                raise _FontSyncError(
                    "unsafe_zip_archive", f"zip member {member.filename!r} exceeds single-file limit",
                )
            declared_total += member.file_size
            if declared_total > MAX_TOTAL_EXTRACTED_BYTES:
                raise _FontSyncError("unsafe_zip_archive", "zip archive exceeds total extracted limit")

        staged: list[Path] = []
        used_names: set[str] = set()
        total_read = 0
        for member_idx, member in enumerate(members):
            posix_name = member.filename.replace("\\", "/")
            path = PurePosixPath(posix_name)
            if (
                member.is_dir()
                or "__MACOSX" in path.parts
                or path.name.startswith("._")
                or path.suffix.lower() not in RENDERABLE_FONT_SUFFIXES
                or not _matches_include_globs(posix_name, include_globs)
            ):
                continue
            name = _sanitize_font_filename(posix_name, fallback_stem=f"{font_id}_{member_idx}")
            if not name:
                raise _FontSyncError("invalid_filename", f"Invalid font filename: {posix_name!r}")
            while name.lower() in used_names:
                parsed_name = Path(name)
                name = f"{parsed_name.stem}_{member_idx}{parsed_name.suffix}"
            used_names.add(name.lower())
            destination = stage_dir / name
            member_read = 0
            try:
                with archive.open(member) as source, destination.open("xb") as out:
                    while chunk := source.read(_DOWNLOAD_CHUNK_BYTES):
                        member_read += len(chunk)
                        total_read += len(chunk)
                        if member_read > MAX_EXTRACTED_FILE_BYTES:
                            raise ValueError("exceeded single-file extraction limit")
                        if total_read > MAX_TOTAL_EXTRACTED_BYTES:
                            raise ValueError("exceeded total extraction limit")
                        out.write(chunk)
            except Exception as exc:
                raise _FontSyncError("extract_failed", f"{member.filename!r}: {exc}") from exc
            staged.append(destination)
    if not staged:
        raise _FontSyncError("no_matching_fonts", f"No fonts matched include_globs {include_globs}")
    return staged


def _publish_synced_fonts(
    cache_dir: Path, font_dir: Path, entries: list[dict[str, Any]], catalog_version: str
) -> set[str]:
    """Publish validated files and commit the index last."""
    with _font_index_lock(cache_dir):
        font_dir = _font_cache_child(cache_dir, font_dir)
        created_dirs: list[Path] = []
        created_files: list[Path] = []
        published: dict[str, dict[str, Any]] = {}
        try:
            for directory in (font_dir.parent, font_dir):
                if not directory.is_dir():
                    directory.mkdir()
                    created_dirs.append(directory)
            for entry in entries:
                digest = entry["sha256"]
                if digest in published:
                    continue
                staged = Path(entry["path"])
                name = staged.name
                destination = _font_cache_child(cache_dir, font_dir / name)
                if destination.exists() and sha256_file(destination) != digest:
                    destination = _font_cache_child(
                        cache_dir, font_dir / f"{staged.stem}_{digest}{staged.suffix}"
                    )
                if destination.exists():
                    if sha256_file(destination) != digest:
                        raise ValueError(f"Conflicting font cache file: {destination}")
                else:
                    staged.replace(destination)
                    created_files.append(destination)
                file_stat = destination.stat()
                published[digest] = {
                    **entry,
                    "path": str(destination),
                    "size": file_stat.st_size,
                    "mtime_ns": file_stat.st_mtime_ns,
                }
            _write_persisted_index(cache_dir, list(published.values()), catalog_version=catalog_version)
        except Exception:
            for path in reversed(created_files):
                path.unlink()
            for path in reversed(created_dirs):
                path.rmdir()
            raise
        return set(published)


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
        seen: set[str] = set()
        for raw_fid in families:
            fid = str(raw_fid).strip().lower()
            if not fid or fid in seen:
                continue
            seen.add(fid)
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
    builtin_catalog = FontCatalog.load_builtin()
    active_catalog = catalog or builtin_catalog
    resolved_cache_dir = _resolve_font_db_dir(cache_dir)
    if opener is None:
        from .font_sync_http import open_https_font_source

        opener = open_https_font_source

    targets, requested_fonts, errors = _select_sync_targets(
        active_catalog, profile=profile, families=families
    )
    synced_fonts: list[str] = []
    skipped_no_sync_source: list[str] = []
    committed_digests: set[str] = set()

    for entry in targets:
        fid = str(entry["font_id"])
        if not _SAFE_FONT_ID_RE.fullmatch(fid) or fid in _WIN_RESERVED_STEMS:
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

        font_committed = False
        font_dir = resolved_cache_dir / "fonts" / fid
        official = builtin_catalog.get_font(fid) or {}
        official_sources = {
            str(source.get("url", "")).strip(): source
            for source in official.get("sync_sources") or []
        }

        for source in sync_sources:
            url = str(source.get("url", "")).strip()
            archive = str(source.get("archive", "none")).strip().lower()
            include_globs = [str(g) for g in source.get("include_globs") or []]
            try:
                ok_url, reason = _is_trusted_sync_url(url, builtin_urls=frozenset(official_sources))
                if not ok_url:
                    raise _FontSyncError("untrusted_url", reason or "untrusted URL")
                if archive not in {"zip", "none"}:
                    raise _FontSyncError("unsupported_archive", f"Unsupported archive format: {archive!r}")

                staging_root = _font_cache_child(resolved_cache_dir, resolved_cache_dir / ".staging")
                staging_root.mkdir(parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(dir=staging_root) as staging:
                    stage_dir = Path(staging)
                    payload = stage_dir / "payload.bin"
                    max_download = MAX_ARCHIVE_BYTES
                    if archive == "none":
                        max_download = min(max_download, MAX_EXTRACTED_FILE_BYTES)
                    try:
                        _download_with_retry(
                            opener, url, timeout_seconds, payload, max_bytes=max_download,
                        )
                    except Exception as exc:
                        raise _FontSyncError("download_failed", str(exc)) from exc

                    pins = [
                        item["sha256"] for item in (official_sources[url], source) if "sha256" in item
                    ]
                    if pins:
                        actual_digest = sha256_file(payload)
                        if any(actual_digest != str(pin).lower() for pin in pins):
                            raise _FontSyncError("digest_mismatch", "Downloaded SHA-256 did not match its pin")

                    if archive == "zip":
                        staged = _stage_zip_fonts(payload, stage_dir, include_globs, fid)
                    else:
                        raw_name = PurePosixPath(urllib.parse.urlparse(url).path).name
                        name = _sanitize_font_filename(raw_name, fallback_stem=fid)
                        if not name:
                            raise _FontSyncError("invalid_filename", "Direct font URL must end in .ttf/.otf")
                        staged = [payload.rename(stage_dir / name)]

                    verified = [_verify_staged_font(path, entry, active_catalog) for path in staged]
                    committed_digests.update(_publish_synced_fonts(
                        resolved_cache_dir, font_dir, verified, active_catalog.catalog_version,
                    ))
                    font_committed = True
            except (OSError, ValueError) as exc:
                errors.append({
                    "font_id": fid, "url": url,
                    "error": exc.code if isinstance(exc, _FontSyncError) else "sync_failed",
                    "message": str(exc),
                })

        if font_committed:
            synced_fonts.append(fid)

    return {
        "cache_dir": str(resolved_cache_dir),
        "profile": profile,
        "requested_fonts": requested_fonts,
        "synced_fonts": synced_fonts,
        "indexed_files": len(committed_digests),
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
    resolved_cache_dir = _resolve_font_db_dir(cache_dir)
    index = LocalFontIndex.load(cache_dir=resolved_cache_dir, catalog=active_catalog)

    by_category: dict[str, int] = {
        "open_source": 0,
        "free_commercial_proprietary": 0,
        "conditional_free_commercial": 0,
    }
    for font in active_catalog.fonts:
        cat = str(font.get("license_category", "unknown"))
        by_category[cat] = by_category.get(cat, 0) + 1

    renderable = index.renderable_fonts()
    synced_font_ids = {
        str(e.get("catalog_font_id", ""))
        for e in renderable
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
        "synced_files_count": len(renderable),
        "live_renderable_files_count": len(renderable),
        "indexed_records_count": index.indexed_records_count,
        "renderable_zh_count": len(index.renderable_fonts(script="zh")),
        "renderable_latin_count": len(index.renderable_fonts(script="latin")),
        "local_index_fingerprint": index.fingerprint(),
        "manual_download_hints": manual_download_hints,
    }
