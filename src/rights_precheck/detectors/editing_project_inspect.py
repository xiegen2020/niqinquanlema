"""Editing-project unpacker.

Parses non-linear editing project files and feeds the media they reference to the downstream detectors.
The formats were reverse engineered from public community documentation rather than vendor specifications,
so every parser is tolerant: an unrecognised shape degrades to "listed but unplaced", never to a crash.
"""
from __future__ import annotations

from collections import Counter, OrderedDict, deque
from collections.abc import Callable
from copy import deepcopy
import base64
from dataclasses import dataclass, field, replace
import gzip
import hashlib
import html
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit
import uuid
import xml.etree.ElementTree as ET
import zipfile

try:
    from xml.parsers.expat import ParserCreate
except ImportError:  # pragma: no cover - a stripped-down interpreter without the pyexpat module
    ParserCreate = None

from .. import __version__
from ..commercial_fonts import commercial_catalog_fingerprint, lookup_commercial_font
from ..inventory import (
    AUDIO_EXTENSIONS,
    EDITING_PROJECT_FILENAMES,
    FONT_EXTENSIONS,
    IMAGE_EXTENSIONS,
    PHOTOSHOP_EXTENSIONS,
    SUBTITLE_EXTENSIONS,
    VIDEO_EXTENSIONS,
    guess_mime,
    is_safe_child_path,
    is_symlink_or_reparse,
    sha256_file,
)
from ..models import ComponentRecord, UsageContext, make_asset_id
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .graphics_text import (
    GraphicsFile,
    TextDocument,
    decode_legacy_title,
    decode_mogrt_control,
    decode_premiere_text,
    font_family,
    is_legacy_title,
    is_text_payload,
    read_graphics_file,
    split_style,
)
from .office_pdf_extract import classify_document_fonts

if TYPE_CHECKING:
    from ..inventory import InventoryItem

MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024
MAX_XML_BYTES = 256 * 1024 * 1024
MAX_DRAFT_BYTES = 256 * 1024 * 1024
MAX_TRACKED_OBJECTS = 200_000
MAX_TRACKED_LOOKUPS = 400_000
MAX_INLINE_PAYLOAD_CHARS = 64 * 1024
# A legacy title keeps a compressed XML document in its importer preferences; a title with vector artwork
# in it is larger than one paragraph of text.
MAX_IMPORTER_PREFS_CHARS = 2 * 1024 * 1024
MAX_REFERENCES = 5000
MAX_EVIDENCE_REFERENCES = 300
MAX_LIBRARY_SAMPLES = 60
MAX_TEXTS = 200
MAX_TEXT_PREVIEW_CHARS = 2000
MAX_FONT_USAGES = 300
MAX_DERIVED_TEXT_CHARS = 200_000
PARSE_MEMO_ENTRIES = 32
XML_CHUNK_BYTES = 1 << 20
PREMIERE_TICKS_PER_SECOND = 254_016_000_000

# Formats ffprobe decodes natively although the global inventory sets omit them.
EXTRA_VIDEO_EXTENSIONS = frozenset({".3gp", ".dv", ".f4v", ".m1v", ".m2ts", ".m2v", ".mts", ".mxf", ".ogv", ".vob"})
EXTRA_AUDIO_EXTENSIONS = frozenset({".ac3", ".amr", ".au", ".caf", ".dts", ".mka", ".mp2", ".oga", ".snd"})
# After Effects projects and the motion graphics templates built from them are not footage. Their text
# layers are read for fonts and wording here; nothing about them goes through the media pipelines.
GRAPHICS_FILE_EXTENSIONS = frozenset({".aep", ".aepx", ".aegraphic", ".mogrt"})
PROBEABLE_EXTENSIONS = (
    VIDEO_EXTENSIONS | EXTRA_VIDEO_EXTENSIONS
    | AUDIO_EXTENSIONS | EXTRA_AUDIO_EXTENSIONS
    | IMAGE_EXTENSIONS | FONT_EXTENSIONS | SUBTITLE_EXTENSIONS | GRAPHICS_FILE_EXTENSIONS
)
# Recognised as footage but not decodable by the built-in pipeline: listed, never dispatched.
OPAQUE_MEDIA_EXTENSIONS = frozenset({".ari", ".braw", ".r3d"})
# MLT's xml service plays another MLT project as a clip; it is listed as a reference, never opened from here.
NESTED_PROJECT_EXTENSIONS = frozenset({".mlt", ".kdenlive"})
DISPATCHABLE_KINDS = frozenset({"video", "audio", "image", "photoshop", "font", "subtitle"})

_RESOLVE_HINT = (
    "在 DaVinci Resolve 媒体池中右键时间线，选择「时间线 → 导出 → FCPXML 7」(Timelines > Export) "
    "后扫描导出的 .fcpxml，或导出成片后扫描成片"
)
_AE_FOOTAGE_HINT = (
    "AE 工程与图形模板只读取文字图层的字体与文案，不列出其引用的素材；要核验这些素材，"
    "在 After Effects 中用「文件 → 依赖关系 → 收集文件」(File > Dependencies > Collect Files) "
    "把用到的素材集中到一个目录后扫描该目录，或导出成片后扫描成片"
)
OPAQUE_PROJECT_FORMATS: dict[str, dict[str, str]] = {
    ".veg": {
        "app": "VEGAS Pro",
        "hint": "把工程引用的素材所在目录作为扫描目标，或导出成片后扫描成片",
    },
    ".drp": {"app": "DaVinci Resolve", "hint": _RESOLVE_HINT},
    ".drt": {"app": "DaVinci Resolve", "hint": _RESOLVE_HINT},
}
LIBRARY_CATEGORIES: dict[str, str] = {
    "video_effects": "特效/滤镜",
    "effects": "特效",
    "filters": "滤镜",
    "transitions": "转场",
    "stickers": "贴纸",
    "material_animations": "动画",
    "digital_humans": "数字人",
    "text_templates": "文字模板",
}
LIBRARY_ID_FIELDS = ("music_id", "effect_id", "resource_id", "formula_id", "request_id")
PREMIERE_PATH_FIELDS = ("ActualMediaFilePath", "FilePath", "OriginalMediaFilePath")
PREMIERE_ALTERNATE_PATH_FIELDS = ("RelativePath",)

_MEDIA_HISTORY_RE = re.compile(r"MediaFileHistory(\d+)")
_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
_DRIVE_REL_RE = re.compile(r"^[A-Za-z]:(?![\\/])")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")
_NUMERIC_RE = re.compile(r"\d+")
_EXTENSION_RE = re.compile(r"\.[A-Za-z0-9]{1,5}$")
_FCP_TIME_RE = re.compile(r"^\s*(-?\d+(?:\.\d+)?)(?:/(\d+(?:\.\d+)?))?\s*s?\s*$", re.IGNORECASE)
_MLT_CLOCK_RE = re.compile(r"^(\d+):(\d{2}):(\d{2})(?:[.:](\d{1,3}))?$")
_MLT_TIMEWARP_RE = re.compile(r"^timewarp:-?\d+(?:\.\d+)?:(.+)$", re.IGNORECASE)
_MLT_TITLE_CONTENT_RE = re.compile(r"<content\b[^>]*>(.*?)</content>", re.DOTALL | re.IGNORECASE)
# Services that synthesise a picture or a sound; nothing on disk is behind them.
_MLT_GENERATOR_SERVICES = frozenset({"blipflash", "color", "colour", "colourbar", "count", "noise", "xml"})
# Text is generated too, but it is reported separately for its wording and font.
_MLT_TEXT_SERVICES = frozenset({"kdenlivetitle", "qtext", "dynamictext", "pango"})
# A colour given as 0xRRGGBBAA, #RRGGBBAA or a named black/white is a generated still, never a file.
_MLT_COLOR_RE = re.compile(r"^(?:0x|#)[0-9a-fA-F]{3,8}$|^black$|^white$|^0+$", re.IGNORECASE)
_READABLE_FONT_NAME_RE = re.compile(r"[\u4e00-\u9fff]|\s|^[A-Z][a-z]+(?:[A-Z][a-z]+)*$")
# Component chains, their components and parameters are reached through the clip that owns them and are
# looked up by reference; they are indexed but never iterated.
_LOOKUP_ONLY_TYPES = frozenset({"component_param", "filter_component", "component_chain"})
# Premiere's match names are locale independent, unlike the parameter names shown in its panels.
PREMIERE_TEXT_MATCH_NAME = "AE.ADBE Text"
MOGRT_CAPSULE_MATCH_NAME = "AE.ADBE Capsule"
# Control type of a text control on a motion graphics template instance.
MOGRT_TEXT_CONTROL_TYPE = "23"


class _ProjectParseError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class ProjectReference:
    """One media file a project points at."""

    raw_path: str
    name: str
    candidates: list[str] = field(default_factory=list)
    kind: str = "other"
    role: str = "media"
    origin: str = "local"
    used_on_timeline: bool | None = None
    placements: list[dict[str, Any]] = field(default_factory=list)
    base_dir: str | None = None
    library_ids: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


@dataclass
class ParsedProject:
    app: str
    status: str = "ok"
    reason: str | None = None
    app_version: str | None = None
    project_name: str | None = None
    sequences: list[dict[str, Any]] = field(default_factory=list)
    references: list[ProjectReference] = field(default_factory=list)
    library_assets: list[dict[str, Any]] = field(default_factory=list)
    font_names: list[str] = field(default_factory=list)
    font_ids: list[str] = field(default_factory=list)
    # One entry per font actually used by on-screen text, with where and for what. Formats that only
    # name fonts (FCPXML, MLT, CapCut) leave it empty and rely on font_names / font_ids.
    font_usages: list[dict[str, Any]] = field(default_factory=list)
    # Fonts of text that sits in the bin but on no timeline: a draft text no segment uses any more, a
    # legacy title never placed. They are listed, like bin-only media, and do not raise the font finding.
    unused_font_names: list[str] = field(default_factory=list)
    # Text layers, captions or titles whose data was found but could not be decoded; their fonts are unknown.
    undecoded_texts: int = 0
    # Styled texts past the per-project limit of font_usages entries; the finding says so.
    font_usage_overflow: int = 0
    text_layer_count: int = 0  # text layers an After Effects project or template holds, decoded or not
    texts: list[dict[str, Any]] = field(default_factory=list)
    generated_count: int = 0
    builtin_effects: dict[str, int] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RefTarget:
    """Lexical classification of a path string. `path` is only a candidate; nothing has touched the disk yet."""

    scope: str
    path: Path | None = None
    reason: str | None = None
    display: str = ""

    @property
    def probeable(self) -> bool:
        return self.scope in {"in_root", "external"}


@dataclass
class _Resolution:
    ref: ProjectReference
    target: RefTarget
    status: str
    kind: str = "other"
    size: int = 0
    mtime_ns: int = 0
    candidates_tried: int = 1
    bucket: str = "unread"
    reason: str | None = None


def _local_tag(tag: Any) -> str:
    return str(tag).rsplit("}", 1)[-1]


def _is_unc_or_device(text: str) -> bool:
    return text.replace("/", "\\").startswith("\\\\")


def _path_like(value: str) -> bool:
    """Premiere stores a bare integer ID in FilePath for generated media (Color Matte, Black Video, titles)."""
    if not value or _NUMERIC_RE.fullmatch(value):
        return False
    return "/" in value or "\\" in value or bool(_DRIVE_ABS_RE.match(value)) or bool(_EXTENSION_RE.search(value))


def _short_path(text: str, keep_tail: int = 2) -> str:
    """Abbreviate an absolute path for Markdown, keeping the anchor and the last components."""
    if not text.startswith(("/", "\\")) and not _DRIVE_ABS_RE.match(text):
        return text
    normalized = text.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part]
    if len(parts) <= keep_tail + 1:
        return text
    lead = "//" if normalized.startswith("//") else ("/" if normalized.startswith("/") else "")
    return f"{lead}{parts[0]}/…{'/'.join(parts[-keep_tail:])}"


def _basename(raw: str) -> str:
    cleaned = str(raw or "").replace("\\", "/").rstrip("/")
    return cleaned.rsplit("/", 1)[-1] if cleaned else ""


def _add_unique(target: list[str], value: Any) -> None:
    if isinstance(value, str) and value.strip() and value.strip() not in target:
        target.append(value.strip())


def classify_reference(
    raw: Any,
    *,
    base_dir: Path,
    input_root: Path,
    follow_external: bool,
) -> RefTarget:
    """Classify a path string from a project file without touching the filesystem."""
    original = str(raw or "").strip().strip('"').strip("'")
    if not original:
        return RefTarget("blocked", reason="empty_path", display=original)
    if "\x00" in original:
        return RefTarget("blocked", reason="invalid_path", display=original)
    # Both the raw and the percent-decoded form are screened BEFORE any stat(): an encoded separator must
    # never smuggle a UNC/device path through to the filesystem (and from there to SMB credential leaks).
    for variant in (original, unquote(original)):
        if "\x00" in variant or _is_unc_or_device(variant.strip()):
            return RefTarget("blocked", reason="network_or_device_path", display=original)

    text = original
    scheme = _SCHEME_RE.match(text)
    if scheme and len(scheme.group(1)) > 1:
        if scheme.group(1).lower() != "file":
            return RefTarget("remote", reason="remote_url", display=original)
        url = urlsplit(text)
        if (url.netloc or "").lower() not in {"", "localhost"}:
            return RefTarget("remote", reason="remote_url", display=original)
        text = unquote(url.path)
        if os.name == "nt" and re.match(r"^/[A-Za-z]:[\\/]", text):
            text = text[1:]
        if not text:
            return RefTarget("blocked", reason="invalid_path", display=original)

    if _DRIVE_ABS_RE.match(text):
        if os.name != "nt":
            return RefTarget("blocked", reason="foreign_platform_path", display=original)
        candidate = Path(text)
    elif _DRIVE_REL_RE.match(text):
        return RefTarget("blocked", reason="drive_relative_path", display=original)
    elif text.startswith(("/", "\\")):
        if os.name == "nt":
            # "/Users/..." and "/Volumes/..." are macOS paths; a bare "\dir\file" is drive-root-relative.
            return RefTarget("blocked", reason="foreign_platform_path", display=original)
        candidate = Path(text)
    else:
        parts = [part for part in re.split(r"[\\/]+", text) if part not in {"", "."}]
        if not parts:
            return RefTarget("blocked", reason="invalid_path", display=original)
        candidate = Path(os.path.join(str(base_dir), *parts))

    candidate = Path(os.path.abspath(candidate))
    # Defence in depth: a file:// URL body such as "/////host/share/x" resurfaces here as a UNC-shaped path.
    if _is_unc_or_device(str(candidate)):
        return RefTarget("blocked", reason="network_or_device_path", display=original)
    root_key = os.path.normcase(os.path.abspath(str(input_root)))
    cand_key = os.path.normcase(str(candidate))
    root_prefix = root_key if root_key.endswith(os.sep) else root_key + os.sep
    if cand_key == root_key or cand_key.startswith(root_prefix):
        return RefTarget("in_root", path=candidate, display=original)
    if follow_external:
        return RefTarget("external", path=candidate, display=original)
    return RefTarget("blocked", reason="outside_root", display=original)


def _has_reparse_component(path: Path, stop_at: Path | None) -> bool:
    """Walk components top-down so a junction to a network share is rejected before anything traverses it."""
    try:
        if stop_at is not None:
            current = stop_at
            parts = path.relative_to(stop_at).parts
        else:
            current = Path(path.anchor)
            parts = path.parts[1:]
    except (ValueError, OSError):
        return True
    for part in parts:
        current = current / part
        try:
            os.lstat(current)
        except (FileNotFoundError, NotADirectoryError):
            # A missing component cannot redirect anywhere; the caller reports the reference as missing.
            return False
        except OSError:
            return True
        if is_symlink_or_reparse(current):
            return True
    return False


def probe_target(target: RefTarget, input_root: Path) -> tuple[str, os.stat_result | None]:
    """First filesystem access for a reference. Returns (status, stat) and never follows a reparse point."""
    if not target.probeable or target.path is None:
        return "blocked", None
    if target.scope == "in_root":
        # The walk covers the leaf too, so nothing below the root can redirect the stat() that follows.
        if _has_reparse_component(target.path, input_root):
            return "unsafe_path", None
        # is_safe_child_path() fails closed on a path that does not exist, and offline media is the most
        # common case a project shows: only a file that is present needs the containment check.
        if target.path.exists() and not is_safe_child_path(target.path, input_root):
            return "unsafe_path", None
    else:
        # Out-of-root reads are opt-in and restricted to media/font/subtitle files on reparse-free local paths.
        if target.path.suffix.lower() not in PROBEABLE_EXTENSIONS:
            return "unsupported_type", None
        if _has_reparse_component(target.path, None):
            return "unsafe_path", None
        try:
            if _is_unc_or_device(str(target.path.resolve())):
                return "unsafe_path", None
        except OSError:
            return "unsafe_path", None
    try:
        st = target.path.stat()
    except OSError:
        return "missing", None
    if not stat.S_ISREG(st.st_mode):
        return "not_a_file", None
    return "file", st


def reference_kind(name: str) -> str:
    extension = PurePosixPath(str(name).replace("\\", "/")).suffix.lower()
    if extension in VIDEO_EXTENSIONS or extension in EXTRA_VIDEO_EXTENSIONS:
        return "video"
    if extension in AUDIO_EXTENSIONS or extension in EXTRA_AUDIO_EXTENSIONS:
        return "audio"
    if extension in IMAGE_EXTENSIONS:
        return "image"
    if extension in PHOTOSHOP_EXTENSIONS:
        return "photoshop"
    if extension in FONT_EXTENSIONS:
        return "font"
    if extension in SUBTITLE_EXTENSIONS:
        return "subtitle"
    if extension in OPAQUE_MEDIA_EXTENSIONS:
        return "unsupported_media"
    if extension in NESTED_PROJECT_EXTENSIONS:
        return "nested_project"
    if extension in GRAPHICS_FILE_EXTENSIONS:
        return "graphics"
    return "other"


def _ticks_to_ms(value: Any) -> int | None:
    try:
        ticks = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return max(0, int(round(ticks * 1000.0 / PREMIERE_TICKS_PER_SECOND)))


def _us_to_ms(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return max(0, int(round(float(value) / 1000.0)))


def _fcp_time_ms(value: Any) -> int | None:
    match = _FCP_TIME_RE.match(str(value or ""))
    if not match:
        return None
    denominator = float(match.group(2)) if match.group(2) else 1.0
    if denominator == 0:
        return None
    return max(0, int(round(float(match.group(1)) / denominator * 1000)))


def _mlt_time_ms(value: Any, frame_ms: float) -> int | None:
    """MLT accepts clock time (HH:MM:SS.mmm), SMPTE (HH:MM:SS:FF) or bare frame counts."""
    text = str(value or "").strip()
    if not text:
        return None
    if _NUMERIC_RE.fullmatch(text):
        return int(text) * int(round(frame_ms)) if frame_ms > 0 else None
    match = _MLT_CLOCK_RE.match(text)
    if not match:
        return None
    hours, minutes, seconds, fraction = match.groups()
    base_ms = (int(hours) * 3600 + int(minutes) * 60 + int(seconds)) * 1000
    if fraction is None:
        return base_ms
    if text.count(":") == 3:
        return base_ms + (int(fraction) * int(round(frame_ms)) if frame_ms > 0 else 0)
    return base_ms + int(round(float(f"0.{fraction}") * 1000))


# ---------------------------------------------------------------------------
# Streaming XML core
# ---------------------------------------------------------------------------


class _EntitySniffer:
    """Bare expat parser that flags DTD entity declarations. XML puts the DTD before the root element, so
    sniffing stops at the first start tag and the document body is never parsed twice. Going through expat
    rather than scanning bytes keeps the check independent of chunk boundaries and of the XML encoding."""

    def __init__(self) -> None:
        self.root_seen = False
        self.declared_entity = False
        self.parser = ParserCreate()
        self.parser.EntityDeclHandler = self._on_entity_decl
        self.parser.StartElementHandler = self._on_start

    def _on_entity_decl(self, *args: Any) -> None:
        self.declared_entity = True

    def _on_start(self, *args: Any) -> None:
        self.root_seen = True

    def feed(self, chunk: bytes) -> None:
        if self.root_seen:
            return
        try:
            self.parser.Parse(chunk, False)
        except Exception:
            # Advisory only: malformed bytes or an encoding expat rejects are the real parser's to report
            # (and it rejects them too), so nothing here may change the verdict of the document.
            self.root_seen = True


def _stream_xml(read: Callable[[], bytes], handler: Callable[[str, Any, int], bool], *, max_bytes: int) -> None:
    """Feed chunks to a pull parser while bounding bytes and cleared elements (projects reach hundreds of MB)."""
    parser = ET.XMLPullParser(events=("start", "end"))
    # No project format declares entities; refusing them keeps entity-expansion attacks out. Without pyexpat
    # the pull parser still applies expat's own amplification limits and never fetches external entities.
    sniffer = _EntitySniffer() if ParserCreate is not None else None
    depth = 0
    total = 0
    while True:
        chunk = read()
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise _ProjectParseError("byte_limit")
        if sniffer is not None:
            sniffer.feed(chunk)
            if sniffer.declared_entity:
                raise _ProjectParseError("internal_entity_declaration")
        parser.feed(chunk)
        for event, elem in parser.read_events():
            if event == "start":
                depth += 1
            if handler(event, elem, depth):
                elem.clear()
            if event == "end":
                depth -= 1
    parser.close()


def _ref_key_of(elem: Any) -> str | None:
    object_ref = elem.get("ObjectRef")
    if object_ref:
        return f"id:{object_ref.strip()}"
    object_uref = elem.get("ObjectURef")
    if object_uref:
        return f"uid:{object_uref.strip().lower()}"
    return None


def _ref_keys(elem: Any) -> list[str]:
    keys: list[str] = []
    object_id = elem.get("ObjectID")
    if object_id:
        keys.append(f"id:{object_id.strip()}")
    object_uid = elem.get("ObjectUID")
    if object_uid:
        keys.append(f"uid:{object_uid.strip().lower()}")
    return keys


def _refs_under(elem: Any, tag_name: str | None = None) -> list[str]:
    lowered = tag_name.lower() if tag_name else None
    keys: list[str] = []
    for node in elem.iter():
        if node is elem:
            continue
        if lowered is not None and _local_tag(node.tag).lower() != lowered:
            continue
        key = _ref_key_of(node)
        if key:
            keys.append(key)
    return keys


def _indexed_refs_under(elem: Any, tag_name: str) -> list[tuple[str, int | None]]:
    """Refs below `elem` paired with the declaring element's Index attribute (Premiere numbers its tracks there)."""
    lowered = tag_name.lower()
    pairs: list[tuple[str, int | None]] = []
    for node in elem.iter():
        if node is elem or _local_tag(node.tag).lower() != lowered:
            continue
        key = _ref_key_of(node)
        if key:
            raw_index = str(node.get("Index") or "").strip()
            pairs.append((key, int(raw_index) if raw_index.isdigit() else None))
    return pairs


def _text_under(elem: Any, tag_name: str) -> str | None:
    lowered = tag_name.lower()
    for node in elem.iter():
        if _local_tag(node.tag).lower() == lowered:
            value = (node.text or "").strip()
            if value:
                return value
    return None


def _hash_under(elem: Any) -> str | None:
    """BinaryHash of the payload below `elem`: the key Premiere files an identical payload under."""
    for node in elem.iter():
        blob_hash = node.get("BinaryHash")
        if blob_hash:
            return blob_hash.strip()
    return None


def _tags_under(elem: Any) -> set[str]:
    return {_local_tag(node.tag).lower() for node in elem.iter()}


def _mlt_props(elem: Any) -> dict[str, str]:
    props: dict[str, str] = {}
    for child in elem:
        if _local_tag(child.tag).lower() == "property" and child.get("name"):
            props[str(child.get("name"))] = (child.text or "").strip()
    return props


# ---------------------------------------------------------------------------
# Adobe Premiere Pro (.prproj): a gzip-wrapped flat XML object graph
# ---------------------------------------------------------------------------


class _PremiereGraph:
    def __init__(self) -> None:
        self.root_version: str | None = None
        self.records: dict[str, dict[str, Any]] = {}
        self.objects: list[dict[str, Any]] = []
        # Premiere stores an identical text payload once; the copies that share it keep only its BinaryHash.
        self.text_payloads: dict[str, str] = {}
        self.lookups = 0

    def handler(self, event: str, elem: Any, depth: int) -> bool:
        tag = _local_tag(elem.tag).lower()
        if event == "start":
            if depth == 1:
                if tag != "premieredata":
                    raise _ProjectParseError("not_a_premiere_project")
                self.root_version = elem.get("Version")
            return False
        if depth != 2:
            # Nested objects reuse ObjectID values (saved panel layout), so only root children are indexed.
            return False
        if tag.endswith("componentparam") or tag in {"block", "caption"}:
            self._index_text_payloads(elem)
        record = self._record(tag, elem)
        if record is None:
            return True
        if record["type"] in _LOOKUP_ONLY_TYPES:
            # Reached through the clip that owns them and never iterated. Effects carry hundreds of
            # parameters each, so these get their own budget: a project heavy on effects is still
            # parsed for media while its text stays findable.
            self.lookups += 1
            if self.lookups > MAX_TRACKED_LOOKUPS:
                return True
        elif len(self.objects) >= MAX_TRACKED_OBJECTS:
            raise _ProjectParseError("object_limit")
        record["keys"] = _ref_keys(elem)
        for key in record["keys"]:
            self.records[key] = record
        if record["type"] not in _LOOKUP_ONLY_TYPES:
            self.objects.append(record)
        return True

    def _index_text_payloads(self, elem: Any) -> None:
        for node in elem.iter():
            blob_hash = node.get("BinaryHash")
            if blob_hash and is_text_payload(node.text):
                self.text_payloads[blob_hash] = node.text.strip()

    @staticmethod
    def _paths_under(elem: Any) -> dict[str, Any]:
        wanted = PREMIERE_PATH_FIELDS + PREMIERE_ALTERNATE_PATH_FIELDS + ("ProxyMediaFilePath",)
        found: dict[str, Any] = {}
        for node in elem.iter():
            name = _local_tag(node.tag)
            value = (node.text or "").strip()
            if not value:
                continue
            history = _MEDIA_HISTORY_RE.fullmatch(name)
            if history:
                # Premiere keeps the earlier locations of a relinked or moved clip; they are tried last.
                found.setdefault("__history", []).append((int(history.group(1)), value))
            elif name in wanted and name not in found:
                found[name] = value
        return found

    def _record(self, tag: str, elem: Any) -> dict[str, Any] | None:
        if tag == "media":
            tags = _tags_under(elem)
            record: dict[str, Any] = {
                "type": "media",
                "paths": self._paths_under(elem),
                "name": _text_under(elem, "Name") or _text_under(elem, "Title"),
                "adjustment": (
                    "adjustmentlayer" in tags
                    and (_text_under(elem, "AdjustmentLayer") or "").lower() == "true"
                ),
                "has_video": "videostream" in tags,
                "has_audio": "audiostream" in tags,
                "infinite": (_text_under(elem, "Infinite") or "").lower() == "true",
                "placements": [],
            }
            if _NUMERIC_RE.fullmatch(str(record["paths"].get("FilePath") or "")):
                # Generated media (Black Video, Color Matte, titles) carry a numeric ID instead of a path;
                # a legacy title keeps its text and fonts in the importer preferences.
                prefs = _text_under(elem, "ImporterPrefs")
                if prefs and len(prefs) <= MAX_IMPORTER_PREFS_CHARS:
                    record["importer_prefs"] = prefs
            return record
        if tag.endswith("mediasource"):
            media_refs = _refs_under(elem, "Media")
            return {
                "type": "media_source",
                "media_ref": media_refs[0] if media_refs else None,
                "paths": self._paths_under(elem),
            }
        if tag in {"videoclip", "audioclip", "clip"}:
            source_refs = _refs_under(elem, "Source")
            if not source_refs:
                return None
            return {
                "type": "clip",
                "source_ref": source_refs[0],
                "in_ms": _ticks_to_ms(_text_under(elem, "InPoint")),
                "components_refs": _refs_under(elem, "Components"),
            }
        if tag == "subclip":
            clip_refs = _refs_under(elem, "Clip")
            return {
                "type": "subclip",
                "clip_ref": clip_refs[0] if clip_refs else None,
                "name": _text_under(elem, "Name"),
            }
        if tag in {"videocliptrackitem", "audiocliptrackitem"}:
            subclip_refs = _refs_under(elem, "SubClip")
            return {
                "type": "track_item",
                "start_ms": _ticks_to_ms(_text_under(elem, "Start")),
                "end_ms": _ticks_to_ms(_text_under(elem, "End")),
                "subclip_ref": subclip_refs[0] if subclip_refs else None,
                "components_refs": _refs_under(elem, "Components"),
            }
        if tag in {"videocliptrack", "audiocliptrack"}:
            return {"type": "track", "items": _refs_under(elem, "TrackItem"), "is_video": tag.startswith("video")}
        if tag in {"videotrackgroup", "audiotrackgroup"}:
            return {
                "type": "track_group", "tracks": _indexed_refs_under(elem, "Track"), "is_video": tag.startswith("video"),
            }
        if tag == "datatrackgroup":
            # Captions ride on the sequence's data track; they reference no media, only their own text.
            return {"type": "track_group", "tracks": _indexed_refs_under(elem, "Track"), "is_video": False, "is_data": True}
        if tag == "captiondatacliptrack":
            return {"type": "track", "items": _refs_under(elem, "TrackItem"), "is_video": False, "is_data": True}
        if tag == "captiondatacliptrackitem":
            return {
                "type": "caption_item",
                "start_ms": _ticks_to_ms(_text_under(elem, "Start")),
                "end_ms": _ticks_to_ms(_text_under(elem, "End")),
                "blocks": _refs_under(elem, "BlockVectorItem"),
            }
        if tag == "block":
            return {"type": "caption_block", "blob_hash": _hash_under(elem)}
        if tag == "videocomponentchain":
            return {"type": "component_chain", "components": _refs_under(elem, "Component")}
        if tag == "videofiltercomponent":
            # Text lives in two kinds of component: a type-tool text layer, and the controls of a template.
            return {
                "type": "filter_component",
                "match_name": (_text_under(elem, "MatchName") or "").strip(),
                "params": _refs_under(elem, "Param"),
            }
        if tag.endswith("componentparam"):
            control = (_text_under(elem, "ParameterControlType") or "").strip()
            value = _text_under(elem, "StartKeyframeValue") or ""
            return {
                "type": "component_param",
                "blob_hash": _hash_under(elem),
                "control_type": control,
                # A template text control without styling options holds a plain UTF-16LE string, which the
                # payload index does not keep because it is not a text document.
                "payload": value if control == MOGRT_TEXT_CONTROL_TYPE and len(value) <= MAX_INLINE_PAYLOAD_CHARS else None,
            }
        if tag == "trackgroup":
            return {"type": "track_group_list", "refs": _refs_under(elem)}
        if tag == "sequence":
            group_refs = _refs_under(elem, "TrackGroup")
            for wrapper_tag in ("First", "Second", "Third", "Fourth", "Fifth", "Sixth", "Seventh", "Eighth"):
                for key in _refs_under(elem, wrapper_tag):
                    if key not in group_refs:
                        group_refs.append(key)
            return {"type": "sequence", "name": _text_under(elem, "Name"), "group_refs": group_refs}
        return None


def _premiere_item_chain(
    graph: _PremiereGraph, media_index: dict[str, int], item_ref: str,
) -> tuple[int | None, dict[str, Any] | None, dict[str, Any] | None]:
    """Resolve TrackItem -> SubClip -> Clip -> MediaSource -> Media; every hop may be missing on unseen versions."""
    item = graph.records.get(item_ref)
    if item is None or item["type"] != "track_item":
        return None, None, None
    subclip = graph.records.get(item.get("subclip_ref") or "")
    clip = graph.records.get(subclip["clip_ref"]) if subclip and subclip.get("clip_ref") else None
    source = graph.records.get(clip["source_ref"]) if clip and clip.get("source_ref") else None
    media_ref = source["media_ref"] if source and source.get("media_ref") else None
    return (media_index.get(media_ref) if media_ref else None), item, clip


class _TextCollector:
    """Fonts and wording of on-screen text. A text placed several times is reported once with every
    placement, so one caption style running over a hundred captions does not flood the report."""

    def __init__(self) -> None:
        self.font_usages: list[dict[str, Any]] = []
        self.texts: list[dict[str, Any]] = []
        self.undecoded = 0
        self._overflown: set[tuple[str, ...]] = set()  # styled texts past the per-project limit
        self._usages: dict[tuple[str, ...], dict[str, Any]] = {}
        self._texts: dict[tuple[str, ...], dict[str, Any]] = {}

    def add(
        self, document: TextDocument, *, source: str, title: str, placements: list[dict[str, Any]],
        on_timeline: bool | None,
    ) -> None:
        wording = " ".join(document.text.split())[:MAX_TEXT_PREVIEW_CHARS]
        first = placements[0] if placements else {}
        text_key = (source, title, wording)
        # Text on no timeline never reaches the exported video, so it is not passed on for text checks.
        if wording and on_timeline is not False and text_key not in self._texts and len(self.texts) < MAX_TEXTS:
            entry = {
                "text": wording,
                "start_ms": first.get("start_ms"),
                "end_ms": first.get("end_ms"),
                "track": first.get("track"),
                "font": document.fonts[0] if document.fonts else None,
                "source": source,
            }
            self._texts[text_key] = entry
            self.texts.append(entry)
        for style in document.styles:
            if not style.font:
                continue
            key = (source, title, wording, style.font, style.style or "")
            usage = self._usages.get(key)
            if usage is None:
                if key in self._overflown or len(self.font_usages) >= MAX_FONT_USAGES:
                    self._overflown.add(key)
                    continue
                head, style_word = split_style(style.font)
                usage = {
                    "font": style.font,
                    "display": font_family(head),
                    "style": style.style or style_word,
                    "size": style.size,
                    "faux_bold": style.faux_bold,
                    "faux_italic": style.faux_italic,
                    "source": source,
                    "title": title[:120],
                    "text": wording[:200],
                    "on_timeline": on_timeline,
                    "placements": [],
                }
                self._usages[key] = usage
                self.font_usages.append(usage)
            for placement in placements:
                if placement not in usage["placements"] and len(usage["placements"]) < 8:
                    usage["placements"].append(placement)
            if on_timeline and not usage["on_timeline"]:
                usage["on_timeline"] = True

    def summary(self) -> dict[str, Any]:
        """Everything the collector gathered, for building the ParsedProject. Fonts of text on no timeline
        are kept apart, the way bin-only media is."""
        return {
            "font_usages": self.font_usages,
            "font_names": list(dict.fromkeys(
                usage["display"] for usage in self.font_usages if usage["on_timeline"] is not False
            )),
            "unused_font_names": list(dict.fromkeys(
                usage["display"] for usage in self.font_usages if usage["on_timeline"] is False
            )),
            "texts": self.texts,
            "undecoded_texts": self.undecoded,
            "font_usage_overflow": len(self._overflown),
        }


def _decode_payload(encoded: str | None) -> bytes | None:
    if not encoded:
        return None
    try:
        return base64.b64decode(encoded, validate=False)
    except (ValueError, TypeError):
        return None


def _merge_text_facts(target: ParsedProject, facts: dict[str, Any]) -> None:
    """Add fonts and wording read on demand (a referenced After Effects project or template) to a project."""
    known = {(usage["source"], usage["title"], usage["text"], usage["font"]) for usage in target.font_usages}
    added: dict[tuple[str, ...], dict[str, Any]] = {}
    for usage in facts["font_usages"]:
        key = (usage["source"], usage["title"], usage["text"], usage["font"])
        twin = added.get(key)
        if twin is not None:
            # The same template twice on the timeline (or named by two bin entries): one entry, every place.
            for placement in usage["placements"]:
                if placement not in twin["placements"] and len(twin["placements"]) < 8:
                    twin["placements"].append(placement)
            continue
        if key not in known:
            target.font_usages.append(usage)
            known.add(key)
            added[key] = usage
    names = set(target.font_names)
    target.font_names.extend(name for name in facts["font_names"] if name not in names)
    unused = set(target.unused_font_names)
    target.unused_font_names.extend(name for name in facts["unused_font_names"] if name not in unused)
    target.texts.extend(facts["texts"][: max(0, MAX_TEXTS - len(target.texts))])
    target.undecoded_texts += facts["undecoded_texts"]
    target.font_usage_overflow += facts["font_usage_overflow"]


def _clip_documents(graph: _PremiereGraph, item: dict[str, Any]) -> tuple[list[tuple[TextDocument, str]], int]:
    """Text documents on a timeline clip: type-tool text layers, and the text controls of a template
    instance. Their components hang on the track item, or on the clip in files from other versions.
    Returns the documents and the number of payloads that could not be decoded."""
    subclip = graph.records.get(item.get("subclip_ref") or "")
    clip = graph.records.get(subclip["clip_ref"]) if subclip and subclip.get("clip_ref") else None
    documents: list[tuple[TextDocument, str]] = []
    undecoded = 0
    seen: set[str] = set()
    for owner in (item, subclip, clip):
        for chain_ref in (owner or {}).get("components_refs") or []:
            chain = graph.records.get(chain_ref)
            if not chain or chain["type"] != "component_chain":
                continue
            for component_ref in chain["components"]:
                component = graph.records.get(component_ref)
                if not component or component["type"] != "filter_component":
                    continue
                if component["match_name"] == PREMIERE_TEXT_MATCH_NAME:
                    source = "text_layer"
                elif component["match_name"] == MOGRT_CAPSULE_MATCH_NAME:
                    source = "template_control"
                else:
                    continue
                for param_ref in component["params"]:
                    param = graph.records.get(param_ref)
                    if not param or param["type"] != "component_param":
                        continue
                    encoded = param.get("payload") or graph.text_payloads.get(param.get("blob_hash") or "")
                    if not encoded or encoded in seen:
                        continue
                    seen.add(encoded)
                    payload = _decode_payload(encoded)
                    document = None
                    if payload:
                        # A template control is a text document or a UTF-16LE control value; either reader
                        # says so when it is neither.
                        document = (
                            decode_premiere_text(payload) if source == "text_layer"
                            else decode_mogrt_control(payload)
                        )
                    if document is None:
                        undecoded += 1
                    else:
                        documents.append((document, source))
    return documents, undecoded


def _collect_captions(
    graph: _PremiereGraph, track_group: dict[str, Any], sequence_name: str, collector: _TextCollector,
) -> int:
    """Captions on the sequence's data track: each item holds blocks whose text names their font."""
    tracks = 0
    for track_ref, track_index in track_group["tracks"]:
        track = graph.records.get(track_ref)
        if not track or not track.get("is_data") or track["type"] != "track":
            continue
        tracks += 1
        label = f"字幕轨{track_index + 1 if track_index is not None else tracks}"
        for item_ref in track["items"]:
            item = graph.records.get(item_ref)
            if not item or item["type"] != "caption_item":
                continue
            placement = {
                "sequence": sequence_name, "track": label, "start_ms": item["start_ms"], "end_ms": item["end_ms"],
            }
            for block_ref in item["blocks"]:
                block = graph.records.get(block_ref) or {}
                payload = _decode_payload(graph.text_payloads.get(block.get("blob_hash") or ""))
                document = decode_premiere_text(payload, kind="caption") if payload else None
                if document is None:
                    collector.undecoded += 1
                    continue
                collector.add(document, source="caption", title=label, placements=[placement], on_timeline=True)
    return tracks


def _premiere_to_project(graph: _PremiereGraph, path: Path) -> ParsedProject:
    media_objects = [obj for obj in graph.objects if obj["type"] == "media"]
    media_index: dict[str, int] = {}
    for index, media in enumerate(media_objects):
        for key in media["keys"]:
            media_index[key] = index
    for source in graph.objects:
        target_index = media_index.get(source["media_ref"]) if source["type"] == "media_source" else None
        if target_index is None:
            continue
        for field_name, value in source["paths"].items():
            media_objects[target_index]["paths"].setdefault(field_name, value)

    collector = _TextCollector()
    placed_clips = recognized_items = 0
    sequences: list[dict[str, Any]] = []
    for sequence in (obj for obj in graph.objects if obj["type"] == "sequence"):
        sequence_name = sequence["name"] or path.stem
        track_counts = {"video": 0, "audio": 0}
        caption_tracks = sequence_clips = 0
        for group_ref in sequence["group_refs"]:
            group = graph.records.get(group_ref)
            if group is None:
                continue
            groups = [group]
            if group["type"] == "track_group_list":
                groups = [g for g in (graph.records.get(ref) for ref in group["refs"]) if g is not None]
            for track_group in groups:
                if track_group["type"] != "track_group":
                    continue
                if track_group.get("is_data"):
                    caption_tracks += _collect_captions(graph, track_group, sequence_name, collector)
                    continue
                kind = "video" if track_group["is_video"] else "audio"
                for track_ref, track_index in track_group["tracks"]:
                    track = graph.records.get(track_ref)
                    if track is None or track["type"] != "track":
                        continue
                    track_counts[kind] += 1
                    # The number Premiere shows comes from the track's own Index (0 = V1 / A1), not from its
                    # position in the file; the running count is only a fallback for a file that omits it.
                    number = track_index + 1 if track_index is not None else track_counts[kind]
                    label = ("V" if track["is_video"] else "A") + str(number)
                    for item_ref in track["items"]:
                        media_index_value, item, clip = _premiere_item_chain(graph, media_index, item_ref)
                        if item is not None:
                            documents, undecoded = _clip_documents(graph, item)
                            collector.undecoded += undecoded
                            if documents:
                                # A text layer is a clip of its own: it has no media behind it, yet it is on
                                # the timeline and counts as a recognised item.
                                recognized_items += 1
                                subclip = graph.records.get(item.get("subclip_ref") or "") or {}
                                placement = {
                                    "sequence": sequence_name, "track": label,
                                    "start_ms": item["start_ms"], "end_ms": item["end_ms"],
                                }
                                for document, source in documents:
                                    collector.add(
                                        document, source=source, title=subclip.get("name") or "文字图层",
                                        placements=[placement], on_timeline=True,
                                    )
                        if media_index_value is None:
                            continue
                        media_objects[media_index_value]["placements"].append({
                            "sequence": sequence_name,
                            "track": label,
                            "start_ms": item["start_ms"] if item else None,
                            "end_ms": item["end_ms"] if item else None,
                            "source_start_ms": clip.get("in_ms") if clip else None,
                        })
                        placed_clips += 1
                        recognized_items += 1
                        sequence_clips += 1
        entry: dict[str, Any] = {
            "name": sequence_name,
            "video_tracks": track_counts["video"],
            "audio_tracks": track_counts["audio"],
            "placed_clips": sequence_clips,
        }
        if caption_tracks:
            entry["caption_tracks"] = caption_tracks
        sequences.append(entry)

    # An unplaced clip may only be called unused when the track layout was understood: a sequence without a
    # single recognised item, or one where no clip could be linked, means the version's layout is unknown.
    # A project that holds no timeline at all is understood as well: nothing in it can be on a timeline.
    has_timeline = any(
        obj["type"] in {"sequence", "track", "track_item", "caption_item"} for obj in graph.objects
    )
    timeline_understood = not has_timeline or (
        recognized_items > 0
        and all(sequence["video_tracks"] or sequence["audio_tracks"] for sequence in sequences)
    )

    # A legacy title is generated media like Black Video; unlike it, the title keeps its text in the importer
    # preferences, as zlib-compressed XML naming the font of every styled run.
    for media in media_objects:
        payload = _decode_payload(media.get("importer_prefs"))
        if payload is not None and is_legacy_title(payload):
            document = decode_legacy_title(payload)
            if document is None:
                collector.undecoded += 1
            else:
                collector.add(
                    document, source="legacy_title", title=media["name"] or "旧版标题",
                    placements=media["placements"][:8], on_timeline=bool(media["placements"]),
                )

    limitations = [
        "Premiere 工程格式依据社区逆向文档解析（非 Adobe 官方规范），字段随版本变化时引用可能列不全",
        "文字图层与字幕在 Premiere 2026 工程上核对，旧版标题在 CC 2017 工程上核对；2020–2025 年工程的文字数据、"
        "2017–2019 年的旧式文字数据、动态图形模板的控件取值均未用真实工程验证",
        "同一段文字混用多种字体时列出全部字体，但不区分哪一段用哪种字体；中文字体与中文文案暂无真实样本核对",
        "Premiere 内置效果、转场与音乐库素材未单独盘点",
    ]
    if collector.undecoded:
        limitations.append(f"{collector.undecoded} 处标题、字幕或文字图层的数据无法按已知格式解读，其字体未读取")
    parsed = ParsedProject(
        app="premiere",
        app_version=graph.root_version,
        project_name=path.stem,
        sequences=sequences,
        limitations=limitations,
        **collector.summary(),
    )
    for media in media_objects:
        paths = media["paths"]
        if media["adjustment"]:
            parsed.generated_count += 1
            continue
        primary = next((paths[name] for name in PREMIERE_PATH_FIELDS if _path_like(paths.get(name, ""))), None)
        alternates = [
            paths[name] for name in PREMIERE_ALTERNATE_PATH_FIELDS if paths.get(name) and paths[name] != primary
        ]
        # Earlier locations of a moved clip are the last resort, oldest definition order, each tried once.
        for _, value in sorted(paths.get("__history") or [], key=lambda entry: entry[0]):
            if value not in alternates and value != primary:
                alternates.append(value)
        used_on_timeline = True if media["placements"] else (False if timeline_understood else None)
        if primary is None:
            # Generated media (Black Video, Color Matte, Bars and Tone, titles) carry a numeric ID instead of a path.
            parsed.generated_count += 1
            continue
        kind = reference_kind(primary)
        if kind == "graphics":
            # An After Effects project or a template on the timeline is read for its text, not probed as footage.
            parsed.references.append(ProjectReference(
                raw_path=primary,
                name=media["name"] or _basename(primary),
                candidates=[primary, *alternates],
                kind="graphics",
                role="graphics",
                used_on_timeline=used_on_timeline,
                placements=media["placements"][:8],
            ))
            continue
        if media["has_video"] or media["infinite"]:
            kind = "image" if media["infinite"] or kind == "image" else "video"
        elif media["has_audio"] and kind == "other":
            kind = "audio"
        parsed.references.append(ProjectReference(
            raw_path=primary,
            name=media["name"] or _basename(primary),
            candidates=[primary, *alternates],
            kind=kind,
            role={"video": "footage", "audio": "audio", "image": "photo"}.get(kind, "media"),
            used_on_timeline=used_on_timeline,
            placements=media["placements"][:8],
            notes=["proxy_available"] if _path_like(paths.get("ProxyMediaFilePath", "")) else [],
        ))
        if len(parsed.references) >= MAX_REFERENCES:
            parsed.limitations.append(f"引用数量超过 {MAX_REFERENCES}，其余未列出")
            break
    return parsed


def _parse_premiere(path: Path, *, max_decompressed_bytes: int) -> ParsedProject:
    graph = _PremiereGraph()
    with path.open("rb") as raw:
        magic = raw.read(4)
        raw.seek(0)
        if magic[:2] == b"\x1f\x8b":
            with gzip.GzipFile(fileobj=raw) as decompressed:
                _stream_xml(
                    lambda: decompressed.read(XML_CHUNK_BYTES), graph.handler, max_bytes=max_decompressed_bytes,
                )
        elif magic[:2] == b"PK":
            with zipfile.ZipFile(raw) as archive:
                member = next(
                    (info for info in archive.infolist() if not info.is_dir() and info.filename.lower().endswith(".xml")),
                    None,
                )
                if member is None:
                    raise _ProjectParseError("no_xml_member")
                with archive.open(member) as handle:
                    _stream_xml(lambda: handle.read(XML_CHUNK_BYTES), graph.handler, max_bytes=max_decompressed_bytes)
        else:
            _stream_xml(lambda: raw.read(XML_CHUNK_BYTES), graph.handler, max_bytes=max_decompressed_bytes)
    return _premiere_to_project(graph, path)


# ---------------------------------------------------------------------------
# CapCut / JianYing drafts (draft_content.json / draft_info.json)
# ---------------------------------------------------------------------------


def _json_object(text: Any) -> dict[str, Any]:
    if not isinstance(text, str) or not text.strip():
        return {}
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


# The tagged form of a caption: <font id="" path="..."><size=15><color=(1,1,1,1)>[the wording]</color></size></font>
_CAPTION_BRACKET_RE = re.compile(r"\[((?:[^\[\]]|\[[^\[\]]*\*)*)\]", re.DOTALL)
_CAPTION_FONT_TAG_RE = re.compile(r"<font\b([^>]*)>", re.IGNORECASE)
_CAPTION_ATTR_RE = re.compile(r"""\b(id|path)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)


def _tagged_caption(raw: str) -> tuple[str, list[str]]:
    """Wording and font values of a caption written as markup instead of the JSON styles structure."""
    fonts: list[str] = []
    for tag in _CAPTION_FONT_TAG_RE.finditer(raw):
        for match in _CAPTION_ATTR_RE.finditer(tag.group(1)):
            value = next((part for part in match.groups()[1:] if part), "")
            _add_unique(fonts, value.strip())
    brackets = [inner.strip() for inner in _CAPTION_BRACKET_RE.findall(raw) if inner.strip()]
    wording = " ".join(brackets) if brackets else " ".join(html.unescape(re.sub(r"<[^>]+>", " ", raw)).split())
    return wording, fonts


def _is_font_file_reference(value: str) -> bool:
    return "/" in value or "\\" in value or value.lower().endswith(tuple(FONT_EXTENSIONS))


def _collect_library_asset(
    parsed: ParsedProject,
    category: str,
    label: str,
    material: dict[str, Any],
    placements: list[dict[str, Any]],
    has_timeline: bool,
) -> None:
    ids = {
        field: str(material[field]).strip()
        for field in LIBRARY_ID_FIELDS
        if isinstance(material.get(field), str) and material.get(field).strip()
    }
    name = str(material.get("name") or material.get("material_name") or "").strip()
    if not name and not ids:
        return
    parsed.library_assets.append({
        "category": category,
        "label": label,
        "name": name[:120],
        "ids": ids,
        "used_on_timeline": bool(placements) if has_timeline else None,
        "start_ms": placements[0].get("start_ms") if placements else None,
    })


def _jianying_file_reference(
    parsed: ParsedProject,
    category: str,
    material: dict[str, Any],
    material_path: str,
    placements: list[dict[str, Any]],
    used_on_timeline: bool | None,
    has_timeline: bool,
) -> None:
    by_extension = reference_kind(material_path)
    declared = str(material.get("type") or "").lower()
    library_audio = category == "audios" and bool(str(material.get("music_id") or "").strip())
    if declared == "photo" or (category == "images" and by_extension not in {"video", "audio"}):
        kind = "image"
    elif category == "audios":
        kind = "audio"
    elif by_extension != "other":
        kind = by_extension
    else:
        kind = "video" if category in {"videos", "music"} else "other"
    if library_audio:
        _collect_library_asset(parsed, "audios", "素材库音乐", material, placements, has_timeline)
        role = "library_music"
    else:
        role = {
            "extract_music": "extracted_audio",
            "record": "voice_recording",
            "sound_effect": "sfx",
        }.get(declared, "music" if declared == "music" else {"video": "footage", "image": "photo"}.get(kind, "audio"))
    ids = {
        field: str(material[field]).strip()
        for field in LIBRARY_ID_FIELDS
        if isinstance(material.get(field), str) and material.get(field).strip()
    }
    parsed.references.append(ProjectReference(
        raw_path=material_path,
        name=str(material.get("material_name") or material.get("name") or _basename(material_path)),
        kind=kind,
        role=role,
        origin="library" if library_audio or bool(ids.get("resource_id") or ids.get("effect_id")) else "local",
        used_on_timeline=used_on_timeline,
        placements=placements,
        library_ids=ids,
    ))


def _jianying_text(
    parsed: ParsedProject,
    material: dict[str, Any],
    placements: list[dict[str, Any]],
    used_on_timeline: bool | None,
) -> None:
    content = _json_object(material.get("content"))
    font_values: list[str] = []
    wording: str | None = None
    styles = content.get("styles")
    if isinstance(styles, list):
        for style in styles:
            font = style.get("font") if isinstance(style, dict) and isinstance(style.get("font"), dict) else {}
            _add_unique(font_values, font.get("id"))
            _add_unique(font_values, font.get("path"))
        wording = str(content.get("text") or "").strip() or None
    elif isinstance(material.get("content"), str) and "<" in material["content"]:
        # A caption kept as markup rather than as the styles structure.
        wording, font_values = _tagged_caption(material["content"])
    for key, value in material.items():
        if str(key).lower().startswith("font") and isinstance(value, str):
            _add_unique(font_values, value)
    for font_value in font_values:
        # "none" is how a draft says the text uses the default font; it names no font of its own.
        if font_value.lower() in {"none", "null"}:
            continue
        if _is_font_file_reference(font_value):
            parsed.references.append(ProjectReference(
                raw_path=font_value, name=_basename(font_value), kind="font", role="font",
                used_on_timeline=used_on_timeline, placements=placements,
            ))
        elif _READABLE_FONT_NAME_RE.search(font_value):
            # Text that no segment uses any more is listed like bin-only media, not warned about.
            _add_unique(parsed.unused_font_names if used_on_timeline is False else parsed.font_names, font_value)
        elif used_on_timeline is not False:
            _add_unique(parsed.font_ids, font_value)
    text = wording or ""
    if text and used_on_timeline is not False and len(parsed.texts) < MAX_TEXTS:
        parsed.texts.append({
            "text": text[:MAX_TEXT_PREVIEW_CHARS],
            "start_ms": placements[0].get("start_ms") if placements else None,
            "end_ms": placements[0].get("end_ms") if placements else None,
            "track": placements[0].get("track") if placements else None,
        })


def _parse_jianying(path: Path) -> ParsedProject:
    if path.stat().st_size > MAX_DRAFT_BYTES:
        raise _ProjectParseError("draft_byte_limit")
    with path.open("rb") as handle:
        head = handle.read(64)
    if not head.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"{"):
        # JianYing 6.0+ encrypts the draft on every save; a non-JSON payload is reported, never decrypted.
        raise _ProjectParseError("encrypted_draft")
    try:
        data = json.loads(path.read_bytes().decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise _ProjectParseError("corrupted_draft") from exc
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("materials"), dict)
        or not isinstance(data.get("tracks"), list)
    ):
        raise _ProjectParseError("not_a_draft")

    platform = data.get("platform") if isinstance(data.get("platform"), dict) else {}
    app_source = str(platform.get("app_source") or "").lower()
    parsed = ParsedProject(
        app="capcut" if app_source == "cc" else "jianying",
        app_version=str(platform.get("app_version") or "") or None,
        project_name=str(data.get("name") or "") or path.parent.name,
        limitations=[
            "草稿只记录素材库资源 ID，不含授权标记；个人非商用/商用、可发布平台等范围须在剪辑软件素材库中逐个核对",
        ],
    )
    tracks = [track for track in data["tracks"] if isinstance(track, dict)]
    placements_by_material: dict[str, list[dict[str, Any]]] = {}
    for track in tracks:
        track_label = str(track.get("name") or track.get("type") or "track")
        for segment in (track.get("segments") or []):
            if not isinstance(segment, dict):
                continue
            target = segment.get("target_timerange") if isinstance(segment.get("target_timerange"), dict) else {}
            source = segment.get("source_timerange") if isinstance(segment.get("source_timerange"), dict) else {}
            start_ms = _us_to_ms(target.get("start"))
            duration_ms = _us_to_ms(target.get("duration"))
            placement = {
                "sequence": parsed.project_name,
                "track": track_label,
                "start_ms": start_ms,
                "end_ms": (start_ms + duration_ms) if start_ms is not None and duration_ms is not None else None,
                "source_start_ms": _us_to_ms(source.get("start")),
            }
            for material_id in (segment.get("material_id"), *(segment.get("extra_material_refs") or [])):
                if isinstance(material_id, str):
                    placements_by_material.setdefault(material_id, []).append(placement)
    has_timeline = bool(placements_by_material)
    if tracks:
        parsed.sequences.append({
            "name": parsed.project_name,
            "video_tracks": sum(1 for track in tracks if track.get("type") not in {"audio", "subtitle"}),
            "audio_tracks": sum(1 for track in tracks if track.get("type") in {"audio", "subtitle"}),
            "placed_clips": sum(len(track.get("segments") or []) for track in tracks),
        })

    for category, items in data["materials"].items():
        if not isinstance(items, list):
            continue
        label = LIBRARY_CATEGORIES.get(str(category))
        for material in items:
            if not isinstance(material, dict):
                continue
            material_id = material.get("id")
            placements = (
                placements_by_material.get(str(material_id), [])[:8] if material_id is not None else []
            )
            used_on_timeline = bool(placements) if has_timeline else None
            if label is not None:
                _collect_library_asset(parsed, str(category), label, material, placements, has_timeline)
                animations = material.get("animations")
                if isinstance(animations, list):
                    for animation in animations:
                        if isinstance(animation, dict):
                            _collect_library_asset(parsed, str(category), label, animation, placements, has_timeline)
            material_path = material.get("path")
            if isinstance(material_path, str) and material_path.strip():
                _jianying_file_reference(
                    parsed, str(category), material, material_path, placements, used_on_timeline, has_timeline,
                )
            elif category == "texts":
                _jianying_text(parsed, material, placements, used_on_timeline)
    return parsed


# ---------------------------------------------------------------------------
# Final Cut Pro FCPXML
# ---------------------------------------------------------------------------


def _fcp_effect_category(uid: str) -> str:
    lowered = uid.lower()
    if "/titles/" in lowered or lowered.endswith(".motn"):
        return "titles"
    if "/transitions/" in lowered or lowered.endswith(".motr"):
        return "transitions"
    if "/generators/" in lowered or lowered.endswith(".motg"):
        return "generators"
    return "effects"


class _FcpxmlGraph:
    """Streaming read of an FCPXML file. Clip elements are only recorded here and resolved once the file has been
    read: compound-clip and multicam definitions precede the media they use, and whether that media reaches the
    exported timeline depends on the definition itself being used in the project, which is known only at the end."""

    ASSET_REF_TAGS = frozenset({"asset-clip", "audio", "audition", "mc-clip", "ref-clip", "sync-clip", "video"})
    CLEAR_TAGS = ASSET_REF_TAGS | {"asset", "effect", "font", "gap", "library", "param", "text", "title"}
    NAMED_CONTAINERS = frozenset({"event", "project", "sequence", "storyline"})
    # Resources that hold clip elements; the timeline points at them instead of at the media inside them.
    CONTAINER_LABELS = {"media": "复合片段", "multicam": "多机位", "audition": "试演片段", "sync-clip": "同步片段"}

    def __init__(self) -> None:
        self.version: str | None = None
        self.project_name: str | None = None
        self.assets: dict[str, dict[str, Any]] = {}
        self.asset_order: list[str] = []
        self.context: list[tuple[int, str]] = []
        self.open_names: list[tuple[int, str]] = []
        # Offsets of the open containers that carry one; a nested clip's absolute position is their sum.
        self.offsets: list[tuple[int, int]] = []
        self.font_names: list[str] = []
        self.font_paths: list[str] = []
        self.texts: list[dict[str, Any]] = []
        self.builtin_effects: dict[str, int] = {}
        self.library_locations: list[str] = []
        self.clip_refs: list[dict[str, Any]] = []
        self.containers: dict[str, tuple[str, str]] = {}  # resource id -> (kind label, name) of its definition
        self.resources_depth: int | None = None
        self.timeline_depth: int | None = None
        self.open_containers: list[tuple[int, str | None]] = []
        self.open_text: list[int] = []

    def handler(self, event: str, elem: Any, depth: int) -> bool:
        tag = _local_tag(elem.tag).lower()
        if event == "start":
            if depth == 1:
                if tag != "fcpxml":
                    raise _ProjectParseError("not_fcpxml")
                self.version = elem.get("version")
                return False
            self._open(tag, elem, depth)
            return False
        # The element's own offset is still on the stack, so the sum is its absolute timeline position.
        start_ms = sum(value for _, value in self.offsets)
        self._on_end(tag, elem, start_ms)
        self._close(depth)
        # A text-style nested in <text> carries the wording and must survive until the <text> element ends.
        return depth == 2 or (tag in self.CLEAR_TAGS and not (tag == "text-style" and self.open_text))

    def _open(self, tag: str, elem: Any, depth: int) -> None:
        name = elem.get("name")
        if tag in self.NAMED_CONTAINERS:
            self.open_names.append((depth, tag))
            if name:
                self.context.append((depth, str(name)))
                if self.project_name is None and tag in {"project", "sequence"}:
                    self.project_name = str(name)
        offset = _fcp_time_ms(elem.get("offset"))
        if offset is not None:
            self.offsets.append((depth, offset))
        if tag == "resources":
            self.resources_depth = depth
        elif (
            tag == "sequence" and self.resources_depth is None and self.timeline_depth is None
            and (depth == 2 or any(open_tag == "project" for _, open_tag in self.open_names[:-1]))
        ):
            # The project's own sequence is the timeline; a sequence inside a resource defines a compound clip.
            # A sequence directly under <fcpxml> is imported as a project of its own.
            self.timeline_depth = depth
        elif tag == "text":
            self.open_text.append(depth)
        elif self.resources_depth is not None and tag in self.CONTAINER_LABELS and (
            elem.get("id") or self.open_containers
        ):
            identifier = str(elem.get("id") or "") or None
            if identifier:
                self.containers[identifier] = (self.CONTAINER_LABELS[tag], str(name or ""))
            elif tag == "multicam":
                # A multicam is written as a <media> element wrapping a <multicam>: name the definition after
                # what holds, now that the wrapper is known to contain one.
                for owner in (open_id for _, open_id in reversed(self.open_containers) if open_id):
                    self.containers[owner] = (self.CONTAINER_LABELS[tag], self.containers[owner][1])
                    break
            self.open_containers.append((depth, identifier))

    def _close(self, depth: int) -> None:
        while self.offsets and self.offsets[-1][0] >= depth:
            self.offsets.pop()
        while self.context and self.context[-1][0] >= depth:
            self.context.pop()
        while self.open_names and self.open_names[-1][0] >= depth:
            self.open_names.pop()
        while self.open_containers and self.open_containers[-1][0] >= depth:
            self.open_containers.pop()
        while self.open_text and self.open_text[-1] >= depth:
            self.open_text.pop()
        if self.resources_depth == depth:
            self.resources_depth = None
        if self.timeline_depth == depth:
            self.timeline_depth = None

    def _add_text(self, elem: Any, start_ms: int) -> None:
        text = " ".join("".join(elem.itertext()).split())
        if text and len(self.texts) < MAX_TEXTS:
            self.texts.append({"text": text[:MAX_TEXT_PREVIEW_CHARS], "start_ms": start_ms})

    def _on_end(self, tag: str, elem: Any, start_ms: int) -> None:
        if tag == "asset":
            reps = [child for child in elem if _local_tag(child.tag).lower() == "media-rep"]
            source = next(
                (
                    child.get("src")
                    for child in reps
                    if (child.get("kind") or "") == "original-media" and child.get("src")
                ),
                # FCPXML 1.0-1.3 kept the location in a src attribute on the asset itself.
                reps[0].get("src") if reps else elem.get("src"),
            )
            asset_id = str(elem.get("id") or "")
            if asset_id:
                self.assets[asset_id] = {
                    "src": source,
                    "name": str(elem.get("name") or ""),
                    "has_video": elem.get("hasVideo") == "1",
                    "has_audio": (elem.get("audioSources") or "0") != "0",
                }
                self.asset_order.append(asset_id)
        elif tag == "font":
            _add_unique(self.font_names, elem.get("name"))
            _add_unique(self.font_paths, elem.get("path"))
        elif tag == "effect" and elem.get("uid") and elem.get("id"):
            # Resource declaration; timeline elements such as <transition><effect ref=.../></transition> only point at one.
            category = _fcp_effect_category(str(elem.get("uid") or ""))
            self.builtin_effects[category] = self.builtin_effects.get(category, 0) + 1
        elif tag == "text-style":
            _add_unique(self.font_names, elem.get("font"))
            if not self.open_text:
                self._add_text(elem, start_ms)
        elif tag == "text":
            self._add_text(elem, start_ms)
        elif tag == "library":
            if elem.get("location"):
                self.library_locations.append(str(elem.get("location")))
        elif tag in self.ASSET_REF_TAGS:
            self._record_clip(elem, start_ms)

    def _record_clip(self, elem: Any, start_ms: int) -> None:
        ref = str(elem.get("ref") or "")
        if not ref:
            return
        duration = _fcp_time_ms(elem.get("duration"))
        lane = elem.get("lane")
        in_project = self.resources_depth is None and any(tag == "project" for _, tag in self.open_names)
        self.clip_refs.append({
            "ref": ref,
            # On the project's timeline (its sequence, or the project itself in FCPXML 1.0-1.3, which has no
            # sequence element) as opposed to in the browser or inside a compound-clip definition.
            "on_timeline": self.timeline_depth is not None or in_project,
            "container": next((identifier for _, identifier in reversed(self.open_containers) if identifier), None),
            "placement": {
                "sequence": self.context[-1][1] if self.context else None,
                "track": f"lane {lane}" if lane else "primary",
                "start_ms": start_ms,
                "end_ms": (start_ms + duration) if duration is not None else None,
                "source_start_ms": _fcp_time_ms(elem.get("srcStart") or elem.get("start")),
            },
        })


def _sum_ms(*values: Any) -> int | None:
    return sum(values) if all(isinstance(value, int) for value in values) else None


def _fcpxml_timeline_placements(graph: _FcpxmlGraph) -> dict[str, list[dict[str, Any]]]:
    """Placements on the project timeline per asset, following the compound and multicam definitions they sit in."""
    inner: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for clip in graph.clip_refs:
        if clip["container"] is not None:
            inner.setdefault(clip["container"], []).append((clip["ref"], clip["placement"]))
    placements: dict[str, list[dict[str, Any]]] = {}
    expanded: set[tuple[str, int]] = set()
    # (what the clip points at, where it sits on the timeline, which definition it is reached through)
    pending: deque[tuple[str, dict[str, Any], str | None]] = deque(
        (clip["ref"], clip["placement"], None) for clip in graph.clip_refs if clip["on_timeline"]
    )
    while pending:
        ref, where, via = pending.popleft()
        if ref in graph.assets:
            entry = dict(where)
            if via:
                entry["track"] = f"{where.get('track') or ''}（{via} 内）"
            placements.setdefault(ref, []).append(entry)
        elif ref in inner:
            # Media inside a compound clip or a multicam angle counts as used once the definition itself is;
            # its position is the definition's place on the timeline plus the clip's own offset inside it.
            for child_ref, child_where in inner[ref]:
                if (ref, id(child_where)) in expanded:
                    continue
                expanded.add((ref, id(child_where)))
                pending.append((
                    child_ref,
                    {
                        **child_where,
                        "sequence": where.get("sequence"),
                        "track": where.get("track"),
                        "start_ms": _sum_ms(where.get("start_ms"), child_where.get("start_ms")),
                        "end_ms": _sum_ms(where.get("start_ms"), child_where.get("end_ms")),
                    },
                    _fcpxml_container_label(graph.containers.get(ref)) or via,
                ))
    return placements


def _fcpxml_container_label(definition: tuple[str, str] | None) -> str | None:
    if definition is None:
        return None
    kind, name = definition
    return f"{kind}「{name}」" if name else kind


def _fcpxml_to_project(graph: _FcpxmlGraph, path: Path) -> ParsedProject:
    name = graph.project_name or path.stem
    placements = _fcpxml_timeline_placements(graph)
    placed = sum(len(entries) for entries in placements.values())
    parsed = ParsedProject(
        app="fcpxml",
        app_version=graph.version,
        project_name=name,
        sequences=[{"name": name, "placed_clips": placed}],
        font_names=list(graph.font_names),
        texts=graph.texts,
        builtin_effects=dict(graph.builtin_effects),
        limitations=[
            "FCPXML 声明的效果/标题/转场按随附组件计数，未逐项核验授权",
            "嵌套片段的时间轴位置按 offset 属性累加折算；复合片段与多机位内部的素材按其定义在时间线上的位置折算，多机位各机位的素材均按已使用计",
        ],
    )
    for font_path in graph.font_paths:
        parsed.references.append(ProjectReference(raw_path=font_path, name=_basename(font_path), kind="font", role="font"))
    for asset_id in graph.asset_order:
        asset = graph.assets[asset_id]
        source = asset["src"]
        if not source:
            continue
        kind = reference_kind(source)
        if asset["has_video"] and kind not in {"image", "photoshop", "video"}:
            kind = "video"
        elif asset["has_audio"] and not asset["has_video"] and kind in {"other", "video"}:
            kind = "audio"
        parsed.references.append(ProjectReference(
            raw_path=source,
            name=asset["name"] or _basename(source),
            kind=kind,
            role={"video": "footage", "audio": "music", "image": "photo"}.get(kind, "media"),
            # With no clip linked at all the timeline may simply be unrecognised, so usage stays unknown.
            used_on_timeline=bool(placements.get(asset_id)) if placed else None,
            placements=placements.get(asset_id, [])[:8],
        ))
    return parsed


# ---------------------------------------------------------------------------
# MLT XML (Kdenlive .kdenlive, Shotcut .mlt)
# ---------------------------------------------------------------------------


class _MltGraph:
    def __init__(self) -> None:
        self.root: str | None = None
        # The root's producer attribute names the bin playlist ("main_bin"), which is not the timeline.
        self.root_producer: str | None = None
        self.frame_ms: float = 0.0
        self.producers: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.playlists: dict[str, dict[str, Any]] = OrderedDict()
        self.tractors: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def handler(self, event: str, elem: Any, depth: int) -> bool:
        tag = _local_tag(elem.tag).lower()
        if event == "start":
            if depth == 1:
                if tag != "mlt":
                    raise _ProjectParseError("not_mlt")
                self.root = elem.get("root")
                self.root_producer = elem.get("producer")
            elif tag == "profile":
                try:
                    rate_num, rate_den = int(elem.get("frame_rate_num") or 0), int(elem.get("frame_rate_den") or 1)
                except ValueError:
                    rate_num, rate_den = 0, 1
                self.frame_ms = (1000.0 * rate_den / rate_num) if rate_num > 0 and rate_den > 0 else 0.0
            return False
        if tag in {"producer", "chain"}:
            self.producers[str(elem.get("id"))] = {
                "props": _mlt_props(elem),
                "placements": [],
            }
            return True
        if tag == "playlist":
            entries: list[dict[str, str | None]] = []
            for child in elem:
                child_tag = _local_tag(child.tag).lower()
                if child_tag == "entry":
                    entries.append({"producer": child.get("producer"), "in": child.get("in"), "out": child.get("out")})
                elif child_tag == "blank":
                    entries.append({"blank": child.get("length")})
            self.playlists[str(elem.get("id"))] = {"props": _mlt_props(elem), "entries": entries}
            return True
        if tag == "tractor":
            self.tractors[str(elem.get("id"))] = {
                "props": _mlt_props(elem),
                "tracks": [
                    {"producer": child.get("producer"), "hide": child.get("hide")}
                    for child in elem
                    if _local_tag(child.tag).lower() == "track" and child.get("producer")
                ],
            }
            return True
        return False


def _mlt_resource(service: str, resource: Any) -> tuple[str | None, bool]:
    """Return (file resource, is_generator). Generated and retimed sources carry a colour, a producer name or a
    speed prefix instead of a path. Every other service reads the file its resource names, whichever filter or
    transform it applies on top (qtblend, affine, volume, timer and the like wrap real footage)."""
    value = str(resource or "").strip()
    match = _MLT_TIMEWARP_RE.match(value)
    if match:
        value = match.group(1).strip()
    lowered = value.lower()
    if (
        service in _MLT_GENERATOR_SERVICES and not (service == "xml" and reference_kind(value) == "nested_project")
    ) or _MLT_COLOR_RE.match(value) or lowered.startswith((
        "colour:", "color:", "colourbar:", "luma:", "noise:", "count:", "hold:", "xml:", "blipflash:",
        "glaxnimate:", "frei0r:", "qtext", "%luma",
    )):
        return None, True
    if not value:
        return None, False
    return value, False


def _mlt_text_of(service: str, props: dict[str, str]) -> str:
    if service == "kdenlivetitle":
        match = _MLT_TITLE_CONTENT_RE.search(html.unescape(props.get("xml") or ""))
        if match:
            return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", match.group(1))).split())
    for key in ("text", "argument", "html"):
        value = props.get(key) or ""
        if value:
            return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", value)).split())
    return ""


def _mlt_font_value(
    parsed: ParsedProject, value: Any, used_on_timeline: bool | None, placements: list[dict[str, Any]],
) -> None:
    if not isinstance(value, str) or not value.strip():
        return
    font_value = value.strip()
    if _is_font_file_reference(font_value):
        parsed.references.append(ProjectReference(
            raw_path=font_value, name=_basename(font_value), kind="font", role="font",
            used_on_timeline=used_on_timeline, placements=placements,
        ))
        return
    # MLT font values may carry style/size suffixes, e.g. "Sans Serif:style=Bold:size=48".
    name = re.sub(r":(?:style|size|weight|slant)=.*$", "", font_value).strip()
    # Text kept in the bin but not on the timeline is listed like bin-only media, not warned about.
    _add_unique(parsed.unused_font_names if used_on_timeline is False else parsed.font_names, name)


def _mlt_timeline_tractors(graph: _MltGraph) -> list[str]:
    """The tractor that is the timeline. Kdenlive flags it (kdenlive:projectTractor) and nests its tracks in it.
    Shotcut has a single tractor with the tracks on it: either the root's producer attribute points at it
    directly, or it points at the bin playlist and the tractor is the only one left."""
    flagged = [tid for tid, tractor in graph.tractors.items() if tractor["props"].get("kdenlive:projectTractor") == "1"]
    if flagged:
        return flagged
    root_producer = str(graph.root_producer or "").strip()
    if root_producer in graph.tractors:
        return [root_producer]
    candidates = [tid for tid in graph.tractors if tid != root_producer]
    return candidates[-1:] if candidates else []


def _mlt_is_bin(graph: _MltGraph, target: str) -> bool:
    """The bin lists the project's media for the browser; its entries are not on the timeline. The root's
    producer attribute is the bin only when it is a playlist; when it is a tractor it names the timeline."""
    if target == str(graph.root_producer or "").strip() and target in graph.playlists:
        return True
    playlist = graph.playlists.get(target)
    return playlist is not None and playlist["props"].get("xml_retain") == "1"


def _mlt_entry_ms(entry: dict[str, str | None], frame_ms: float) -> tuple[int | None, int]:
    """(source in-point, duration) of one playlist entry in milliseconds."""
    in_ms = _mlt_time_ms(entry.get("in"), frame_ms)
    out_ms = _mlt_time_ms(entry.get("out"), frame_ms)
    if in_ms is not None and out_ms is not None and frame_ms > 0:
        return in_ms, max(0, out_ms - in_ms + int(round(frame_ms)))
    return in_ms, max(0, (out_ms or 0) - (in_ms or 0))


def _mlt_layout(graph: _MltGraph, sequence: str) -> tuple[int, bool]:
    """Record where every producer is used on the timeline. Returns (clips placed, timeline understood).

    The timeline is a tree: a tractor lists tracks, and each track plays either a playlist (Shotcut, and the
    innermost Kdenlive level) or another tractor that groups tracks of its own (Kdenlive's nesting). A playlist
    is laid out in time; a track's own producer (a black background, the bin) is not a clip on the timeline.
    """
    timelines = _mlt_timeline_tractors(graph)
    counters = {"video": 0, "audio": 0, "placed": 0}
    frame_ms = graph.frame_ms

    def track_kind(track: dict[str, str | None], playlist: dict[str, Any] | None, tractor: dict[str, Any] | None) -> str:
        hide = str(track.get("hide") or "").lower()
        props = playlist["props"] if playlist is not None else {}
        audio = (
            "video" in hide or props.get("shotcut:audio") == "1" or props.get("kdenlive:audio_track") == "1"
            # Kdenlive marks an audio track on the tractor that holds it as well as on the playlist.
            or (tractor is not None and tractor["props"].get("kdenlive:audio_track") == "1")
        )
        if audio:
            return "audio"
        if "audio" in hide or props.get("shotcut:video") == "1":
            return "video"
        if playlist is not None:
            for entry in playlist["entries"]:
                producer = graph.producers.get(str(entry.get("producer") or ""))
                if producer is not None:
                    resource, _ = _mlt_resource(
                        str(producer["props"].get("mlt_service") or ""), producer["props"].get("resource"),
                    )
                    return "audio" if reference_kind(str(resource or "")) == "audio" else "video"
        return "video"

    def walk_tractor(tractor_id: str, label: str | None, base_ms: int, depth: int) -> None:
        """Lay out the tracks of a tractor. `label` is set when the tractor is a sequence used as one clip,
        so that everything in it is reported on the clip's track; otherwise each track is named on its own."""
        tractor = graph.tractors.get(tractor_id)
        if tractor is None or depth > 16:
            return
        for track in tractor["tracks"]:
            target = str(track.get("producer") or "")
            if target in graph.producers or _mlt_is_bin(graph, target):
                continue
            playlist = graph.playlists.get(target)
            if playlist is not None:
                if label is None:
                    # Only now is it a real track: Kdenlive groups tracks under tractors, so a track of the
                    # timeline may be several levels down and its audio flag sits on any of the enclosing ones.
                    kind = track_kind(track, playlist, tractor)
                    counters[kind] += 1
                    named = playlist["props"].get("shotcut:name") or playlist["props"].get("kdenlive:track_name")
                    track_label = named or ("V" if kind == "video" else "A") + str(counters[kind])
                else:
                    track_label = label
                walk_playlist(target, track_label, base_ms, depth + 1)
            else:
                # A track that plays another tractor holds the tracks grouped inside it.
                walk_tractor(target, label, base_ms, depth + 1)

    def walk_playlist(playlist_id: str, label: str, base_ms: int, depth: int) -> None:
        if depth > 16:
            return
        playlist = graph.playlists[playlist_id]
        cursor_ms = base_ms
        for entry in playlist["entries"]:
            if "blank" in entry:
                cursor_ms += _mlt_time_ms(entry["blank"], frame_ms) or 0
                continue
            in_ms, duration_ms = _mlt_entry_ms(entry, frame_ms)
            target = str(entry.get("producer") or "")
            producer = graph.producers.get(target)
            if producer is not None:
                producer["placements"].append({
                    "sequence": sequence,
                    "track": label,
                    "start_ms": cursor_ms,
                    "end_ms": cursor_ms + duration_ms,
                    "source_start_ms": in_ms,
                })
                counters["placed"] += 1
            elif target in graph.tractors and not _mlt_is_bin(graph, target):
                # A sequence used as one clip: what it contains is laid out from this entry's place.
                walk_tractor(target, label, cursor_ms, depth + 1)
            cursor_ms += duration_ms

    for timeline_id in timelines:
        walk_tractor(timeline_id, None, 0, 0)
    return counters["placed"], bool(timelines)


def _mlt_to_project(graph: _MltGraph, path: Path) -> ParsedProject:
    placed, has_timeline = _mlt_layout(graph, path.stem)
    parsed = ParsedProject(
        app="mlt",
        project_name=path.stem,
        sequences=[{"name": path.stem, "placed_clips": placed}],
        limitations=[
            "MLT 工程按 XML 属性解析；文字 clip 的字体与文案提取为尽力而为",
            "Kdenlive 的嵌套时间线按轨道展开；同一素材在多个机位或嵌套序列中的位置为折算值",
        ],
    )
    root_dir = graph.root if graph.root and Path(graph.root).is_absolute() else None
    for producer in graph.producers.values():
        props = producer["props"]
        service = str(props.get("mlt_service") or "").lower()
        resource, generated = _mlt_resource(service, props.get("resource"))
        placements = producer["placements"][:8]
        used_on_timeline = bool(producer["placements"]) if has_timeline else None
        if service in _MLT_TEXT_SERVICES or (not resource and _mlt_text_of(service, props)):
            for key in ("family", "font", "font_family", "font-family"):
                _mlt_font_value(parsed, props.get(key), used_on_timeline, placements)
            text = _mlt_text_of(service, props)
            if text and len(parsed.texts) < MAX_TEXTS:
                first = placements[0] if placements else {}
                parsed.texts.append({
                    "text": text[:MAX_TEXT_PREVIEW_CHARS],
                    "start_ms": first.get("start_ms"),
                    "end_ms": first.get("end_ms"),
                    "track": first.get("track"),
                })
        if resource is None:
            if generated:
                parsed.generated_count += 1
            continue
        kind = reference_kind(resource)
        parsed.references.append(ProjectReference(
            raw_path=resource,
            name=_basename(resource),
            kind=kind,
            role={
                "video": "footage", "audio": "audio", "image": "photo", "subtitle": "subtitle",
                "nested_project": "nested_project",
            }.get(kind, "media"),
            used_on_timeline=used_on_timeline,
            placements=placements,
            base_dir=str(root_dir) if root_dir is not None else None,
        ))
    return parsed


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

_APP_BY_SUFFIX = {".fcpxml": "fcpxml", ".kdenlive": "mlt", ".mlt": "mlt", ".prproj": "premiere"}
_STATUS_BY_REASON = {
    "byte_limit": "too_large",
    "draft_byte_limit": "too_large",
    "object_limit": "too_large",
    "internal_entity_declaration": "unsafe_xml",
    "encrypted_draft": "encrypted",
    "not_a_draft": "unsupported_format",
    "not_a_premiere_project": "unsupported_format",
    "not_fcpxml": "unsupported_format",
    "not_mlt": "unsupported_format",
}


def _dedupe_references(parsed: ParsedProject) -> ParsedProject:
    seen: dict[str, ProjectReference] = {}
    for ref in parsed.references:
        existing = seen.get(ref.raw_path)
        if existing is None:
            seen[ref.raw_path] = ref
            continue
        for placement in ref.placements:
            if placement not in existing.placements and len(existing.placements) < 8:
                existing.placements.append(placement)
        if ref.used_on_timeline and not existing.used_on_timeline:
            existing.used_on_timeline = True
        if existing.kind == "other" and ref.kind != "other":
            existing.kind, existing.role = ref.kind, ref.role
    parsed.references = list(seen.values())
    return parsed


def _parse_open_xml(path: Path) -> ParsedProject:
    with path.open("rb") as handle:
        head = handle.read(512).lower()
    graph: Any = _FcpxmlGraph() if b"<fcpxml" in head else _MltGraph()
    with path.open("rb") as handle:
        _stream_xml(lambda: handle.read(XML_CHUNK_BYTES), graph.handler, max_bytes=MAX_XML_BYTES)
    return _fcpxml_to_project(graph, path) if isinstance(graph, _FcpxmlGraph) else _mlt_to_project(graph, path)


def _parse_graphics(path: Path, *, max_bytes: int) -> ParsedProject:
    """An After Effects project or a motion graphics template scanned on its own. It has no timeline here,
    so what it contributes is the font and wording of each of its text layers."""
    graphics = read_graphics_file(path, max_bytes=max_bytes)
    if graphics.status != "ok":
        return ParsedProject(app=graphics.app, status=graphics.status, reason=graphics.reason, project_name=path.stem)
    collector = _TextCollector()
    for document in graphics.documents:
        collector.add(document, source=graphics.app, title=graphics.name or path.stem, placements=[], on_timeline=None)
    limitations = [
        "只读取文字图层的字体与文案；" + _AE_FOOTAGE_HINT,
        "按 After Effects 2021 与 2026 年制作的模板和工程核对，其它版本未用真实文件验证；"
        ".aepx（XML 形式的工程）按公开文档实现，未用真实文件验证",
    ]
    if graphics.unreferenced_fonts:
        limitations.append(
            "字体表中另有未被任何文字段引用的字体（" + "、".join(graphics.unreferenced_fonts[:8]) + "），未计入"
        )
    return ParsedProject(
        app=graphics.app,
        project_name=graphics.name or path.stem,
        limitations=[*limitations, *graphics.limitations],
        text_layer_count=graphics.document_count,
        **collector.summary(),
    )


def parse_project_file(path: Path, *, max_decompressed_bytes: int = MAX_DECOMPRESSED_BYTES) -> ParsedProject:
    """Parse a project file into neutral facts. Never raises: every failure becomes an explicit status."""
    suffix = path.suffix.lower()
    app = (
        OPAQUE_PROJECT_FORMATS.get(suffix, {}).get("app") or _GRAPHICS_APP_BY_SUFFIX.get(suffix)
        or _APP_BY_SUFFIX.get(suffix) or "jianying"
    )
    try:
        if suffix == ".prproj":
            return _dedupe_references(_parse_premiere(path, max_decompressed_bytes=max_decompressed_bytes))
        if suffix in GRAPHICS_FILE_EXTENSIONS:
            return _parse_graphics(path, max_bytes=max_decompressed_bytes)
        if suffix in {".fcpxml", ".kdenlive", ".mlt"}:
            return _dedupe_references(_parse_open_xml(path))
        if path.name.lower() in EDITING_PROJECT_FILENAMES:
            return _dedupe_references(_parse_jianying(path))
    except _ProjectParseError as exc:
        return ParsedProject(app=app, status=_STATUS_BY_REASON.get(exc.reason, "corrupted"), reason=exc.reason)
    # LookupError: the XML parser rejecting an encoding it cannot decode is a property of the document.
    except (OSError, EOFError, ET.ParseError, zipfile.BadZipFile, ValueError, LookupError, RecursionError) as exc:
        return ParsedProject(app=app, status="corrupted", reason=f"{type(exc).__name__}: {exc}"[:200])
    except Exception as exc:  # unexpected: reported per file instead of failing the whole workspace
        return ParsedProject(app=app, status="parse_error", reason=f"{type(exc).__name__}: {exc}"[:200])
    if suffix in OPAQUE_PROJECT_FORMATS:
        return ParsedProject(app=f"opaque:{suffix}", status="unsupported_format", reason=suffix)
    return ParsedProject(app=suffix.lstrip(".") or "unknown", status="unsupported_format", reason="unknown_project_format")


# ---------------------------------------------------------------------------
# Resolution, derived assets and findings
# ---------------------------------------------------------------------------

_APP_LABELS = {
    "premiere": "Premiere Pro",
    "jianying": "剪映",
    "capcut": "CapCut",
    "fcpxml": "Final Cut Pro (FCPXML)",
    "mlt": "MLT (Kdenlive / Shotcut)",
    "after_effects": "After Effects",
    "mogrt": "动态图形模板",
    "aegraphic": "动态图形模板",
}
_GRAPHICS_APP_BY_SUFFIX = {".mogrt": "mogrt", ".aegraphic": "aegraphic", ".aep": "after_effects", ".aepx": "after_effects"}
_GRAPHICS_APPS = frozenset(_GRAPHICS_APP_BY_SUFFIX.values())
_GRAPHICS_UNREADABLE = {
    "unsupported_format": ("该文件不是可识别的 After Effects 工程或图形模板，未读取其文字图层。", None),
    "too_large": ("AE 工程或图形模板超过解析上限，未读取其文字图层的字体。", None),
    "read_error": (
        "AE 工程或图形模板无法读取：文件正被占用、没有读取权限，或读取时已被移走。",
        ["关闭正在使用该文件的 After Effects / Premiere，确认有读取权限后复扫"],
    ),
    "corrupted": (
        "AE 工程或图形模板无法按已知结构解析，可能已损坏、被截断，或来自尚未适配的版本。",
        ["在 After Effects 中打开并另存后复扫；仍失败时导出成片后扫描成片"],
    ),
}
_REASON_TEXT = {
    "outside_root": "在扫描根目录之外",
    "network_or_device_path": "网络或设备路径，不访问",
    "remote_url": "网络或云端地址",
    "drive_relative_path": "盘符相对路径，无法定位",
    "foreign_platform_path": "来自其它操作系统的路径",
    "unsafe_path": "路径经过符号链接或 junction，未读取",
    "unsupported_type": "根目录外的非媒体类型文件（AE 工程与图形模板需加 --follow-project-media）",
    "not_found": "本机找不到",
    "not_a_file": "不是普通文件（可能是目录或图像序列）",
    "non_media_file": "非媒体文件，未纳入检测",
    "opaque_media_format": "专业机原始格式，当前流水线无法解码",
    "nested_project": "嵌套的剪辑工程，其素材按该工程自身的引用清单列出",
    "unreadable_graphics": "AE 工程或图形模板无法解读",
}
_STATUS_TEXT = {
    "scanned_in_root": "已检测（根目录内素材）",
    "derived": "已检测（根目录外引用）",
    "skipped": "未上时间轴，未检测",
    "missing": "本机找不到",
    "unsupported": "未纳入检测",
    "unread": "未读取",
}
_UNREADABLE = {
    "encrypted": (
        "该草稿不是明文 JSON：剪映 6.0 及以上版本每次保存都会加密 draft_content.json（5.9 及以下版本与国际版 CapCut "
        "为明文，部分在线模板草稿同样加密）。本工具不做解密。",
        [
            "导出成片后扫描成片（画面、字幕、音频仍可核验）",
            "直接把工程所用素材所在目录作为扫描目标",
            "改用明文草稿（剪映 5.9 及以下或国际版 CapCut）后复扫",
            "草稿目录内的封面图等普通文件仍会按常规素材检测",
        ],
    ),
    "corrupted": (
        "工程文件无法按已知结构解析，可能已损坏、被截断，或来自尚未适配的软件版本。",
        ["确认文件完整后重试；仍失败时导出成片或 FCPXML / MLT 等开放格式后再扫描"],
    ),
    "too_large": (
        "工程解压后超过解析上限，未继续解析。",
        ["整理工程（清理未使用素材后另存）或调大检测器的 max_decompressed_bytes 后复扫"],
    ),
    "unsafe_xml": (
        "工程 XML 声明了内部实体，已拒绝解析以防实体膨胀攻击。",
        ["确认文件来源可信；来源不明的工程不要继续处理"],
    ),
    "parse_error": (
        "解析工程时出现未预期的错误。",
        ["确认文件完整后重试；仍失败时导出成片或 FCPXML / MLT 等开放格式后再扫描"],
    ),
}


def _resolve_references(
    parsed: ParsedProject, project_dir: Path, input_root: Path, follow_external: bool,
) -> list[_Resolution]:
    """Probe every reference. Candidates are tried in project order: the relinked path first, relative alternates after."""
    resolutions: list[_Resolution] = []
    for ref in parsed.references:
        chosen: _Resolution | None = None
        fallback: _Resolution | None = None
        base_dir = Path(ref.base_dir) if ref.base_dir else project_dir
        for index, raw in enumerate(ref.candidates or [ref.raw_path]):
            target = classify_reference(
                raw, base_dir=base_dir, input_root=input_root, follow_external=follow_external,
            )
            status, st = probe_target(target, input_root)
            by_extension = reference_kind(str(target.path) if target.path is not None else str(raw))
            resolution = _Resolution(
                ref=ref,
                target=target,
                status=status,
                kind=by_extension if by_extension != "other" else ref.kind,
                size=st.st_size if st else 0,
                mtime_ns=st.st_mtime_ns if st else 0,
                candidates_tried=index + 1,
            )
            if status == "file":
                chosen = resolution
                break
            if fallback is None:
                fallback = resolution
        resolutions.append(chosen or fallback or _Resolution(
            ref=ref, target=RefTarget("blocked", reason="invalid_path"), status="blocked",
        ))
    return resolutions


def _categorize(res: _Resolution, dispatch_bucket: str | None = None) -> tuple[str, str | None]:
    unused = res.ref.used_on_timeline is False
    if res.status == "file":
        if res.kind == "graphics":
            # An After Effects project or a template is read for its text while the project is walked, never
            # dispatched; a reference reaching this point is one that was not read.
            return ("skipped", "not_on_timeline") if unused else ("unread", "unreadable_graphics")
        if res.kind in DISPATCHABLE_KINDS:
            if dispatch_bucket is None:
                return "unsupported", "unassigned"
            if dispatch_bucket == "skipped":
                return "skipped", "not_on_timeline"
            return dispatch_bucket, "derived_reference" if dispatch_bucket == "derived" else "in_root_inventory"
        return "unsupported", (
            "opaque_media_format" if res.kind == "unsupported_media"
            else "nested_project" if res.kind == "nested_project"
            else "non_media_file"
        )
    # Media that never reaches the timeline cannot affect the export, whatever keeps it from being read:
    # it stays in the reference list (with its reason) but raises no missing/unread finding.
    if res.status in {"missing", "not_a_file"}:
        return ("skipped" if unused else "missing"), "not_found" if res.status == "missing" else "not_a_file"
    if res.target.reason == "foreign_platform_path":
        return ("skipped" if unused else "missing"), "foreign_platform_path"
    return ("skipped" if unused else "unread"), res.target.reason or res.status


def _stronger_use(current: _Resolution | None, candidate: _Resolution) -> _Resolution:
    """Of two references to one file, keep the one that describes the heavier use (timeline beats bin-only)."""
    if current is None:
        return candidate
    current_used = current.ref.used_on_timeline is not False
    candidate_used = candidate.ref.used_on_timeline is not False
    if candidate_used != current_used:
        return candidate if candidate_used else current
    if not current.ref.placements and candidate.ref.placements:
        return candidate
    return current


def _status_text(res: _Resolution) -> str:
    """Human-readable resolution outcome carried on each row so the report layer needs no detector codes."""
    if res.bucket == "unsupported":
        if res.kind == "unsupported_media":
            return "专业机原始格式，未纳入检测"
        if res.kind == "nested_project":
            return "嵌套工程，见其自身的引用清单"
    if res.reason == "fonts_read":
        return "已读取文字图层的字体"
    text = _STATUS_TEXT.get(res.bucket, res.bucket)
    if res.bucket == "skipped":
        detail = _REASON_TEXT.get(str(res.reason))
        return f"{text}（{detail}）" if detail else text
    if res.bucket in {"missing", "unread"} and res.reason in _REASON_TEXT and _REASON_TEXT[res.reason] != text:
        return f"{text}：{_REASON_TEXT[res.reason]}"
    return text


def _display_path(res: _Resolution, input_root: Path) -> str:
    """Path as shown in Markdown: relative to the scan root when inside it, abbreviated otherwise."""
    path = res.target.path
    if path is not None and res.target.scope == "in_root":
        try:
            return path.relative_to(input_root).as_posix()
        except ValueError:
            return _short_path(str(path))
    return _short_path(str(path if path is not None else res.ref.raw_path))


def _reference_row(res: _Resolution, input_root: Path) -> dict[str, Any]:
    ref = res.ref
    first = ref.placements[0] if ref.placements else {}
    return {
        "name": ref.name[:120],
        "kind": res.kind,
        "role": ref.role,
        "origin": ref.origin,
        "on_timeline": ref.used_on_timeline,
        "path": _display_path(res, input_root)[:200],
        "raw_path": ref.raw_path[:1024],
        "status": res.bucket,
        "reason": res.reason,
        "status_text": _status_text(res),
        "start_ms": first.get("start_ms"),
        "end_ms": first.get("end_ms"),
        "track": first.get("track"),
    }


def _finding(
    method: str,
    *,
    status: str,
    risk: str,
    evidence: dict[str, Any],
    missing: list[str],
    recommendations: list[str],
    coverage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    finding: dict[str, Any] = {
        "method": method,
        "status": status,
        "risk": risk,
        "_skip_policy": True,
        "evidence": {"raw_score": None, "calibrated_confidence": None, **evidence},
        "missing_evidence": missing,
        "recommendations": recommendations,
    }
    if coverage is not None:
        finding["coverage"] = coverage
    return finding


def _row_sample(row: dict[str, Any]) -> dict[str, Any]:
    return {key: row[key] for key in ("name", "kind", "role", "on_timeline", "path", "start_ms", "end_ms")}


_FONT_USAGE_KEYS = (
    "font", "display", "style", "size", "faux_bold", "faux_italic", "source", "title", "text", "on_timeline",
)


def _font_summary(parsed: ParsedProject) -> dict[str, list[Any]]:
    """Fonts used by on-screen text, split by the commercial-font dictionary and by whether the text that
    uses it sits on a timeline.

    A PostScript name ("FranklinGothicURW-Dem") is tested next to its family name ("Franklin Gothic URW"),
    because the dictionary lists families; the family name is what gets reported."""
    labels: list[str] = []
    probes: dict[str, list[str]] = {}
    for usage in parsed.font_usages:
        for candidate in (usage["display"], usage["font"]):
            if candidate and candidate not in probes.setdefault(usage["display"], []):
                probes[usage["display"]].append(candidate)
        if usage["on_timeline"] is not False and usage["display"] not in labels:
            labels.append(usage["display"])
    for name in parsed.font_names:
        if name not in labels:
            probes.setdefault(name, [name])
            labels.append(name)
    matched, _ = classify_document_fonts([candidate for label in labels for candidate in probes[label]])
    hits = {name.lower() for name in matched}
    commercial = [label for label in labels if any(candidate.lower() in hits for candidate in probes[label])]
    return {
        "commercial": commercial,
        "other": [label for label in labels if label not in commercial],
        # One font can be named by text on a timeline and by text off it; the former is what counts.
        "unused": [name for name in parsed.unused_font_names if name not in labels],
        "on_timeline": list(dict.fromkeys(
            usage["display"] for usage in parsed.font_usages if usage["on_timeline"] is not False
        )),
    }


def _build_findings(
    parsed: ParsedProject,
    resolutions: list[_Resolution],
    rows: list[dict[str, Any]],
    *,
    follow_external: bool,
) -> list[dict[str, Any]]:
    if parsed.status != "ok":
        app_label = _APP_LABELS.get(parsed.app, parsed.app)
        if parsed.app in _GRAPHICS_APPS and parsed.status in _GRAPHICS_UNREADABLE:
            text, recommendations = _GRAPHICS_UNREADABLE[parsed.status]
            recommendations = recommendations or ["导出成片后扫描成片，或人工核对 AE 工程与模板中用到的字体"]
        elif parsed.status == "unsupported_format":
            info = OPAQUE_PROJECT_FORMATS.get(parsed.reason or "", {})
            app_label = info.get("app") or app_label
            text = f"{app_label}的工程为私有格式，当前版本不解析其时间轴"
            recommendations = [info["hint"]] if info.get("hint") else [
                "导出成片后扫描成片，或导出为 FCPXML / MLT 等开放格式后再扫描",
            ]
        else:
            text, recommendations = _UNREADABLE.get(
                parsed.status, (_UNREADABLE["parse_error"][0], _UNREADABLE["parse_error"][1]),
            )
        return [_finding(
            "editing_project_unreadable_project",
            status="not_detectable",
            risk="not_assessable",
            evidence={
                "parse_status": parsed.status,
                "parse_reason": parsed.reason,
                "app": parsed.app,
                "app_label": app_label,
            },
            missing=[text],
            recommendations=recommendations,
        )]

    findings: list[dict[str, Any]] = []
    # One file named by several references (another spelling of the path, a duplicated bin entry) is a single
    # media file for the counts and samples; the reference list still shows every spelling.
    counted: set[str] = set()
    paired: list[tuple[dict[str, Any], _Resolution]] = []
    for row, res in zip(rows, resolutions):
        file_key = os.path.normcase(str(res.target.path)) if res.status == "file" else None
        if file_key is not None:
            if file_key in counted:
                continue
            counted.add(file_key)
        paired.append((row, res))
    counts = Counter(res.bucket for _, res in paired)
    missing_rows = [row for row, res in paired if res.bucket == "missing"]
    unread_rows = [row for row, res in paired if res.bucket == "unread"]
    scanned = counts["scanned_in_root"] + counts["derived"]
    incomplete = counts["missing"] + counts["unread"]
    graphics_read = sum(1 for _, res in paired if res.reason == "fonts_read")

    if parsed.app in _GRAPHICS_APPS:
        # An After Effects project or a template scanned on its own brings text layers, not references.
        app_label = _APP_LABELS.get(parsed.app, parsed.app)
        # "动态图形模板的" but "After Effects 的": a Latin name keeps a space before the Chinese particle.
        gap = " " if app_label[-1:].isascii() else ""
        if parsed.text_layer_count:
            summary = f"{app_label}{gap}的 {parsed.text_layer_count} 个文字图层使用了 {len(set(parsed.font_names))} 种字体"
            if parsed.undecoded_texts:
                summary += f"；另有 {parsed.undecoded_texts} 个文字图层未能解读"
        else:
            summary = f"{app_label}{gap}内未发现文字图层"
        detail_lines: list[str] = []
        recommendations = (
            ["逐个核对 details.md 中列出的文字字体是否可商用"] if parsed.font_names else [_AE_FOOTAGE_HINT]
        )
        incomplete = 0
    else:
        summary = f"工程引用 {len(paired)} 个文件：{scanned} 个已进入检测"
        if graphics_read:
            summary += f"（其中 {graphics_read} 个 AE 工程或图形模板读取了文字字体）"
        for bucket, text in (
            ("missing", "本机缺失"), ("unread", "未读取"), ("skipped", "未上时间轴未检测"),
        ):
            if counts[bucket]:
                summary += f"，{counts[bucket]} 个{text}"
        if counts["unsupported"]:
            summary += f"，{counts['unsupported']} 个为非媒体文件或不支持的专业格式"
        detail_lines = [f"本机找不到：{row['name']}（{row['path']}）" for row in missing_rows[:6]]
        detail_lines += [
            f"未读取：{row['name']}（{row['path']}，{_REASON_TEXT.get(str(res.reason), '原因未知')}）"
            for row, res in paired if res.bucket == "unread"
        ][:6]
        recommendations = ["引用的媒体均已进入检测，逐个核对其结果"]
        if incomplete:
            recommendations = [
                "逐个核对已进入检测的素材在 details.md 中的结果",
                "本机缺失或未读取的媒体无法核验，处理后再复扫",
            ]
        if counts["skipped"]:
            recommendations.append("未上时间轴的素材未检测；之后若剪入时间轴，保存工程后复扫")
    findings.append(_finding(
        "editing_project_inventory",
        status="needs_information",
        risk="needs_evidence" if incomplete else "low",
        evidence={
            "app": parsed.app,
            "app_version": parsed.app_version,
            "project_name": parsed.project_name,
            "sequences": parsed.sequences[:20],
            "reference_count": len(resolutions),
            "counts": {
                bucket: counts.get(bucket, 0)
                for bucket in ("scanned_in_root", "derived", "skipped", "missing", "unread", "unsupported")
            },
            "generated_media_count": parsed.generated_count,
            "builtin_effects": dict(parsed.builtin_effects),
            "follow_project_media": follow_external,
            "references": rows[:MAX_EVIDENCE_REFERENCES],
        },
        missing=[summary, *detail_lines],
        recommendations=recommendations,
        coverage={"database": "builtin-project-parsers", "limitations": parsed.limitations},
    ))

    if counts["missing"]:
        findings.append(_finding(
            "editing_project_missing_media",
            status="not_detectable",
            risk="not_assessable",
            evidence={"missing_count": counts["missing"], "samples": [_row_sample(row) for row in missing_rows[:60]]},
            missing=[
                f"工程引用的 {counts['missing']} 个媒体在本机找不到或无法定位，无法核验其版权",
                *[f"{row['name']}：{_REASON_TEXT.get(str(res.reason), '本机找不到')}"
                  for row, res in paired if res.bucket == "missing"][:6],
            ],
            recommendations=[
                "在剪辑软件中重新链接或挂载对应磁盘后复扫",
                "确认这些片段不会出现在最终成片中，或导出成片后扫描成片",
            ],
        ))

    if counts["unread"]:
        recommendations = ["把扫描范围扩大到素材所在目录后复扫", "网络或云端素材需下载到本地后再扫描"]
        if any(res.reason == "outside_root" for res in resolutions):
            recommendations.insert(0, (
                "扫描本人本机工程时加 --follow-project-media 读取根目录外的素材；"
                "审阅外部交付的工程时保持关闭，按清单人工核对"
            ))
        if any(res.reason == "unreadable_graphics" for res in resolutions):
            recommendations.append("无法解读的 AE 工程或图形模板：在 After Effects 中打开并另存后复扫，或人工核对其字体")
        only_graphics = sum(
            1 for _, res in paired if res.bucket == "unread" and res.reason == "unreadable_graphics"
        ) == counts["unread"]
        headline = (
            f"工程时间轴上的 {counts['unread']} 个 AE 工程或图形模板未能读取，其文字字体无法核验"
            if only_graphics else
            f"工程引用的 {counts['unread']} 个媒体未读取（在扫描根目录之外或不可安全访问），无法核验其版权"
        )
        findings.append(_finding(
            "editing_project_unread_media",
            status="not_detectable",
            risk="not_assessable",
            evidence={"unread_count": counts["unread"], "samples": [_row_sample(row) for row in unread_rows[:60]]},
            missing=[
                headline,
                *[f"{row['name']}：{_REASON_TEXT.get(str(res.reason), '原因未知')}"
                  for row, res in paired if res.bucket == "unread"][:6],
            ],
            recommendations=recommendations,
        ))

    timeline_audio = [
        row for row, res in paired
        if res.kind == "audio" and res.ref.used_on_timeline and res.bucket in {"scanned_in_root", "derived"}
    ]
    if timeline_audio:
        findings.append(_finding(
            "editing_project_timeline_audio",
            status="needs_information",
            risk="needs_evidence",
            evidence={
                "timeline_audio_count": len(timeline_audio),
                "checked_with_sync_requirement": sum(
                    1 for row, res in paired
                    if res.kind == "audio" and res.ref.used_on_timeline and res.bucket == "derived"
                ),
                "samples": [_row_sample(row) for row in timeline_audio[:30]],
            },
            missing=[
                f"时间轴上使用了 {len(timeline_audio)} 段音频，成片中将与画面同步，"
                "须确认录音权、词曲权与音画同步权都覆盖本次发布",
            ],
            recommendations=[
                "逐段核对音频授权是否包含音画同步与目标发布平台",
                "无法确认授权的配乐替换为自有或已获授权的曲目",
            ],
        ))

    library = [asset for asset in parsed.library_assets if asset["used_on_timeline"] is not False]
    if library:
        by_label = Counter(asset["label"] for asset in library)
        music_count = by_label.get("素材库音乐", 0)
        findings.append(_finding(
            "editing_project_library_assets",
            status="needs_information",
            risk="needs_evidence",
            evidence={
                "app": parsed.app,
                "library_asset_count": len(library),
                "music_count": music_count,
                "by_category": dict(by_label),
                "samples": [
                    {
                        "label": asset["label"],
                        "name": asset["name"],
                        "ids": asset["ids"],
                        "on_timeline": asset["used_on_timeline"],
                        "start_ms": asset["start_ms"],
                    }
                    for asset in library[:MAX_LIBRARY_SAMPLES]
                ],
            },
            missing=[
                f"工程使用了{_APP_LABELS.get(parsed.app, '')}素材库资源 {len(library)} 项（"
                + "、".join(f"{label} {count}" for label, count in by_label.items())
                + "）",
                "工程文件不含这些素材的授权标记，无法判断属于个人非商用、商用还是限平台范围",
            ],
            recommendations=[
                "在剪辑软件素材库中逐个确认所引素材标注为可商用，且发布平台范围覆盖本次发布",
                "会员身份不等于商用授权，以素材本身的授权标识与当前用户协议为准",
                "无法确认的素材替换为自有或已获授权的资源",
            ],
        ))

    fonts = _font_summary(parsed)
    commercial_fonts, other_names, unused_fonts = fonts["commercial"], fonts["other"], fonts["unused"]
    font_files = [
        row for row, res in paired if res.kind == "font" and res.bucket in {"scanned_in_root", "derived"}
    ]
    undecoded = parsed.undecoded_texts
    # Text on no timeline never reaches the exported video. Its fonts are listed the way bin-only media is,
    # and only become a finding of their own when nothing on a timeline names a font.
    unused_line = (
        f"工程里有未上时间轴的标题或文字使用了 {len(unused_fonts)} 种字体（{'、'.join(unused_fonts[:8])}），"
        "暂不进入成片，剪入时间轴后须核对授权"
        if unused_fonts else ""
    )
    overflow = parsed.font_usage_overflow
    catalog_matches = {
        match["family_id"]: match
        for usage in parsed.font_usages
        if usage["on_timeline"] is not False
        if (match := lookup_commercial_font(usage["font"]))
    }
    font_evidence = {
        "commercial_risk_fonts": commercial_fonts[:30],
        "commercial_catalog_matches": list(catalog_matches.values())[:30],
        "other_fonts": other_names[:30],
        "unused_fonts": unused_fonts[:30],
        "on_timeline_fonts": fonts["on_timeline"][:30],
        "unmapped_font_ids": parsed.font_ids[:30],
        "font_file_count": len(font_files),
        "undecoded_text_count": undecoded,
        "font_usage_overflow": overflow,
        "font_usage_count": len(parsed.font_usages) + overflow,
        "font_usages": [
            {**{key: usage[key] for key in _FONT_USAGE_KEYS}, "placements": usage["placements"][:8]}
            for usage in parsed.font_usages[:200]
        ],
    }
    if commercial_fonts or other_names or parsed.font_ids or font_files or undecoded:
        missing = []
        if commercial_fonts:
            missing.append(
                f"工程内文字引用了疑似商业或系统受限字库（{', '.join(commercial_fonts[:8])}），"
                "对外商用发布须确认对应字库的商业授权"
            )
        if parsed.font_ids:
            missing.append(f"工程内有 {len(parsed.font_ids)} 个字体只记录了内部 ID，无法离线映射到字体名称与授权")
        if undecoded:
            missing.append(f"工程内有 {undecoded} 处标题、字幕或文字图层的数据无法按已知格式解读，其字体未读取")
        if overflow:
            missing.append(
                f"工程内的文字超过单工程 {MAX_FONT_USAGES} 处的清点上限，另有 {overflow} 处未逐条清点，字体清单可能不全"
            )
        if not missing:
            if other_names:
                missing.append(f"工程内文字使用了 {len(other_names)} 种字体，授权情况尚未核验")
            else:
                missing.append(f"工程引用了 {len(font_files)} 个字体文件，其授权情况尚未核验")
        if unused_line:
            missing.append(unused_line)
        recommendations = [
            "在剪辑软件的字体面板逐个确认字体是否可商用，或是否为会员/付费字体",
            "将无法确认授权的字体替换为已审核的开放字体（如思源黑体 / Noto Sans CJK）",
        ]
        if undecoded:
            recommendations.append(
                "未能解读的文字：导出成片后用画面字体检测（screen_font_inspect）核对，或在剪辑软件中人工确认"
            )
        risk = "medium" if commercial_fonts else "needs_evidence"
    elif unused_line:
        missing, recommendations, risk = [unused_line], ["未上时间轴的文字剪入时间轴后，保存工程并复扫以核对字体授权"], "low"
    else:
        return findings
    findings.append(_finding(
        "editing_project_font_reference",
        status="needs_information",
        risk=risk,
        evidence=font_evidence,
        missing=missing,
        recommendations=recommendations,
    ))
    return findings


def _already_inventoried(path: Path, run_ctx: RunContext) -> bool:
    """True when scan_inventory already listed this in-root file, so a derived copy would double-process it."""
    if run_ctx.input_is_file:
        return False
    if run_ctx.include_paths is None:
        return True
    try:
        relative = path.relative_to(run_ctx.input_root).as_posix()
    except ValueError:
        return False
    return relative.strip().replace("\\", "/").lstrip("./") in run_ctx.include_paths


def _derived_payload(
    asset: Any, res: _Resolution, parsed: ParsedProject, used_containers: set[str], input_root: Path,
) -> dict[str, Any]:
    target_path = res.target.path
    assert target_path is not None
    content_id = "sha256:" + sha256_file(target_path)
    container = f"media/{target_path.name}"
    if container in used_containers:
        container = f"media/{target_path.stem}~{content_id.split(':', 1)[1][:6]}{target_path.suffix}"
    used_containers.add(container)
    child_path = f"{asset.path}#{container}"
    ref = res.ref
    first = ref.placements[0] if ref.placements else {}
    location = (
        {"start_ms": first["start_ms"], "end_ms": first["end_ms"]}
        if isinstance(first.get("start_ms"), int) and isinstance(first.get("end_ms"), int)
        else None
    )
    return {
        "asset_id": make_asset_id(child_path, container, content_id),
        "content_id": content_id,
        "kind": res.kind,
        "path": child_path,
        "source_path": asset.path,
        "source_url": None,
        "container_path": container,
        "parent_asset_id": asset.asset_id,
        "location": location,
        "mime": guess_mime(target_path),
        "size": res.size,
        "metadata": {
            "local_extracted_path": str(target_path),
            "referenced_path": ref.raw_path[:1024],
            # Markdown-safe location (relative inside the scan root, abbreviated outside it) for the report.
            "referenced_path_display": _display_path(res, input_root)[:200],
            "editing_project_app": parsed.app,
            "editing_project_role": ref.role,
            "used_on_video_timeline": ref.used_on_timeline is True,
            "timeline_placements": ref.placements[:8],
            "library_ids": dict(ref.library_ids),
        },
        "extraction": {
            "tool": "editing-project-reference",
            "version": __version__,
            "parameters": {"app": parsed.app},
            "warnings": [],
        },
        "coverage": "out_of_scope",
    }


def _derived_text_payload(asset: Any, parsed: ParsedProject, derived_base: Path, project_key: str) -> dict[str, Any] | None:
    lines: list[str] = []
    total = 0
    for entry in parsed.texts:
        line = " ".join(str(entry.get("text") or "").split())
        if not line:
            continue
        if total + len(line) > MAX_DERIVED_TEXT_CHARS:
            break
        lines.append(line)
        total += len(line) + 1
    text = "\n".join(lines)
    if len(text) < 12:
        return None
    dest_dir = derived_base / project_key
    dest_dir.mkdir(parents=True, exist_ok=True)
    staged = dest_dir / f"on_screen_text.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp.txt"
    staged.write_text(text + "\n", encoding="utf-8")
    digest = sha256_file(staged)
    final_path = dest_dir / f"on_screen_text_{digest[:16]}.txt"
    staged.replace(final_path)
    container = "text/on_screen_text"
    child_path = f"{asset.path}#{container}"
    content_id = f"sha256:{digest}"
    return {
        "asset_id": make_asset_id(child_path, container, content_id),
        "content_id": content_id,
        "kind": "text",
        "path": child_path,
        "source_path": asset.path,
        "source_url": None,
        "container_path": container,
        "parent_asset_id": asset.asset_id,
        "mime": "text/plain",
        "size": final_path.stat().st_size,
        "metadata": {
            "local_extracted_path": str(final_path),
            "text_segment_count": len(lines),
            "editing_project_app": parsed.app,
        },
        "extraction": {
            "tool": "editing-project-reference",
            "version": __version__,
            "parameters": {"app": parsed.app, "on_screen_text": True},
            "warnings": [],
        },
        "coverage": "out_of_scope",
    }


def _raw_project(parsed: ParsedProject, rows: list[dict[str, Any]], asset: Any) -> dict[str, Any]:
    return {
        "asset_id": asset.asset_id,
        "path": asset.path,
        "app": parsed.app,
        "app_version": parsed.app_version,
        "project_name": parsed.project_name,
        "parse_status": parsed.status,
        "parse_reason": parsed.reason,
        "sequences": parsed.sequences[:50],
        "reference_count": len(parsed.references),
        "generated_media_count": parsed.generated_count,
        "references": rows,
        "library_assets": parsed.library_assets[:300],
        "font_names": parsed.font_names[:100],
        "unused_font_names": parsed.unused_font_names[:100],
        "font_ids": parsed.font_ids[:100],
        "font_usages": [
            {**{key: usage[key] for key in _FONT_USAGE_KEYS}, "placements": usage["placements"][:8]}
            for usage in parsed.font_usages[:200]
        ],
        "undecoded_text_count": parsed.undecoded_texts,
        "font_usage_overflow": parsed.font_usage_overflow,
        "text_layer_count": parsed.text_layer_count,
        "texts": [
            {key: entry.get(key) for key in ("text", "start_ms", "end_ms", "track", "font", "source")}
            for entry in parsed.texts[:50]
        ],
        "builtin_effects": dict(parsed.builtin_effects),
        "limitations": parsed.limitations,
    }


class EditingProjectInspectionDetector(Detector):
    """Unpacks NLE project files and feeds the media they reference to the downstream detectors."""

    def __init__(
        self, *, follow_project_media: bool = False, max_decompressed_bytes: int = MAX_DECOMPRESSED_BYTES,
    ) -> None:
        # No environment fallback on purpose: reading media outside the scan root must be a per-run decision.
        self.follow_project_media = bool(follow_project_media)
        self.max_decompressed_bytes = max(1, int(max_decompressed_bytes))
        self._parse_memo: OrderedDict[str, ParsedProject] = OrderedDict()
        self._graphics_memo: OrderedDict[tuple[str, int, int], GraphicsFile] = OrderedDict()
        super().__init__(
            detector_id="editing_project_inspect",
            version=__version__,
            supported_kinds={"editing_project"},
            scope="workspace",
            requires_network=False,
            context_sensitive=False,
            config={
                "follow_project_media": self.follow_project_media,
                "max_decompressed_bytes": self.max_decompressed_bytes,
                "commercial_catalog_fingerprint": commercial_catalog_fingerprint(),
            },
            rules_version="editing-project-rules-2026-12-v2",
        )

    def check_available(self) -> AvailabilityResult:
        return AvailabilityResult(
            available=True,
            reason=(
                "Built-in stdlib parsers for Premiere .prproj, CapCut/JianYing plaintext drafts, FCPXML and MLT "
                "projects, plus the text layers of After Effects projects and motion graphics templates"
            ),
            detected_version=__version__,
        )

    def components(self) -> list[ComponentRecord]:
        return [
            ComponentRecord(
                name="rights-precheck-editing-project-inspector",
                version=__version__,
                role="detector",
                code_license="project-internal",
                commercial_status="verified",
                notes=(
                    "剪辑工程只读拆包：引用素材回流下游检测器；读取标题、字幕、文字图层与 AE 工程/图形模板内的字体；"
                    "不解密加密草稿，不修改工程文件"
                ),
            )
        ]

    def _parsed_for(self, item: "InventoryItem") -> ParsedProject:
        # The file name decides which parser runs, so equal content under different names is not one entry.
        memo_key = (item.asset.content_id, item.absolute_path.name.lower())
        memoized = self._parse_memo.get(memo_key)
        if memoized is not None:
            self._parse_memo.move_to_end(memo_key)
            return memoized
        parsed = parse_project_file(item.absolute_path, max_decompressed_bytes=self.max_decompressed_bytes)
        self._parse_memo[memo_key] = parsed
        while len(self._parse_memo) > PARSE_MEMO_ENTRIES:
            self._parse_memo.popitem(last=False)
        return parsed

    def _graphics_for(self, path: Path) -> GraphicsFile:
        """Read an After Effects project or a template referenced by a project; one read per file version."""
        try:
            info = path.stat()
            key = (os.path.normcase(str(path)), info.st_size, info.st_mtime_ns)
        except OSError:
            key = (os.path.normcase(str(path)), -1, -1)
        memoized = self._graphics_memo.get(key)
        if memoized is not None:
            self._graphics_memo.move_to_end(key)
            return memoized
        graphics = read_graphics_file(path, max_bytes=self.max_decompressed_bytes)
        self._graphics_memo[key] = graphics
        while len(self._graphics_memo) > PARSE_MEMO_ENTRIES:
            self._graphics_memo.popitem(last=False)
        return graphics

    def _read_graphics_references(
        self, resolutions: list[_Resolution],
    ) -> tuple[dict[str, Any], list[str], bool]:
        """Open every After Effects project or template a project places on its timeline and gather the
        fonts of their text layers. Each reference is bucketed here: read, unreadable, or bin-only."""
        collector = _TextCollector()
        notes: list[str] = []
        for res in resolutions:
            if res.status != "file" or res.kind != "graphics":
                continue
            if res.ref.used_on_timeline is False:
                # A template that sits in the bin never reaches the exported video.
                res.bucket, res.reason = "skipped", "not_on_timeline"
                continue
            graphics = self._graphics_for(res.target.path)
            if graphics.status != "ok":
                res.bucket, res.reason = "unread", "unreadable_graphics"
                continue
            res.bucket, res.reason = "scanned_in_root", "fonts_read"
            collector.undecoded += graphics.document_count - len(graphics.documents)
            for document in graphics.documents:
                collector.add(
                    document, source=graphics.app, title=res.ref.name[:120],
                    placements=res.ref.placements[:8], on_timeline=res.ref.used_on_timeline,
                )
            for note in graphics.limitations:
                if note not in notes:
                    notes.append(f"{res.ref.name[:60]}：{note}")
            if graphics.unreferenced_fonts:
                note = (
                    f"{res.ref.name[:60]} 的字体表中另有未被文字引用的字体"
                    f"（{'、'.join(graphics.unreferenced_fonts[:6])}），未计入"
                )
                if note not in notes:
                    notes.append(note)
        return collector.summary(), notes, any(res.reason == "fonts_read" for res in resolutions)

    def workspace_cache_inputs(
        self, items: list["InventoryItem"], run_ctx: RunContext,
    ) -> str | None:
        """Fingerprint what the project files cannot tell: scan root, include filter, and whether each referenced
        media file currently exists, so a relinked drive never leaves a cached "missing media" result behind."""
        projects = []
        for item in items:
            parsed = self._parsed_for(item)
            resolutions = _resolve_references(
                parsed, item.absolute_path.parent, run_ctx.input_root, self.follow_project_media,
            )
            projects.append((
                item.asset.path,
                parsed.status,
                [
                    [res.target.scope, str(res.target.path or ""), res.target.reason, res.status, res.size, res.mtime_ns]
                    for res in resolutions
                ],
            ))
        payload = {
            "input_root": str(run_ctx.input_root),
            "input_is_file": bool(run_ctx.input_is_file),
            "include_paths": sorted(run_ctx.include_paths) if run_ctx.include_paths is not None else None,
            "projects": projects,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
        ).hexdigest()

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        derived_assets: list[dict[str, Any]] = []
        raw_projects: list[dict[str, Any]] = []
        failed_asset_ids: list[str] = []
        errors: list[dict[str, Any]] = []
        derived_base = run_ctx.derived_dir or run_ctx.work_dir

        for item in items:
            asset = item.asset
            parsed = self._parsed_for(item)
            if parsed.status != "ok":
                rows: list[dict[str, Any]] = []
                findings_by_asset[asset.asset_id] = _build_findings(
                    parsed, [], rows, follow_external=self.follow_project_media,
                )
                raw_projects.append(_raw_project(parsed, rows, asset))
                if parsed.status == "parse_error":
                    failed_asset_ids.append(asset.asset_id)
                    errors.append({
                        "code": "editing_project_parse_failed",
                        "path": asset.path,
                        "message": parsed.reason or "editing project parse failed",
                        "retryable": True,
                    })
                continue

            resolutions = _resolve_references(
                parsed, item.absolute_path.parent, run_ctx.input_root, self.follow_project_media,
            )
            graphics_facts, graphics_notes, _ = self._read_graphics_references(resolutions)
            if graphics_facts["font_usages"] or graphics_facts["undecoded_texts"] or graphics_notes:
                # The parsed project is memoised and shared between runs; what was read on demand goes into
                # a copy of it.
                parsed = replace(
                    parsed,
                    font_usages=[*parsed.font_usages],
                    font_names=[*parsed.font_names],
                    texts=[*parsed.texts],
                    limitations=[*parsed.limitations, *graphics_notes],
                )
                _merge_text_facts(parsed, graphics_facts)
            used_containers: set[str] = set()
            # Several references can name one file (an absolute and a relative path, a duplicated bin entry).
            # The file counts as used when any of them sits on the timeline, and the derived payload
            # describes that use rather than the first reference seen.
            strongest: dict[str, _Resolution] = {}
            for res in resolutions:
                if res.status == "file" and res.kind in DISPATCHABLE_KINDS:
                    file_key = os.path.normcase(str(res.target.path))
                    strongest[file_key] = _stronger_use(strongest.get(file_key), res)
            bucket_by_file: dict[str, str] = {}
            for res in resolutions:
                if res.status == "file" and res.kind == "graphics":
                    continue  # bucketed while its text was read
                if res.status != "file" or res.kind not in DISPATCHABLE_KINDS:
                    res.bucket, res.reason = _categorize(res)
                    continue
                file_key = os.path.normcase(str(res.target.path))
                if file_key not in bucket_by_file:
                    lead = strongest[file_key]
                    if res.target.scope == "in_root" and _already_inventoried(res.target.path, run_ctx):
                        bucket_by_file[file_key] = "scanned_in_root"
                    elif lead.ref.used_on_timeline is False:
                        # Bin-only media never reaches the exported video: it is listed, but not read from
                        # outside the scan root and not sent through the heavy downstream pipelines.
                        bucket_by_file[file_key] = "skipped"
                    else:
                        bucket_by_file[file_key] = "derived"
                        derived_assets.append(_derived_payload(asset, lead, parsed, used_containers, run_ctx.input_root))
                res.bucket, res.reason = _categorize(res, bucket_by_file[file_key])

            project_key = str(asset.content_id).split(":", 1)[-1][:16]
            text_payload = _derived_text_payload(asset, parsed, derived_base, project_key)
            if text_payload is not None:
                derived_assets.append(text_payload)

            rows = [_reference_row(res, run_ctx.input_root) for res in resolutions]
            findings_by_asset[asset.asset_id] = _build_findings(
                parsed, resolutions, rows, follow_external=self.follow_project_media,
            )
            raw_projects.append(_raw_project(parsed, rows, asset))

        return WorkspaceDetectorResult(
            raw={"projects": raw_projects},
            findings_by_asset=findings_by_asset,
            derived_assets=derived_assets,
            failed_asset_ids=sorted(set(failed_asset_ids)),
            errors=errors,
        )

    def evaluate_with_context(
        self,
        result: WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> WorkspaceDetectorResult:
        evaluated: dict[str, list[dict[str, Any]]] = {}
        for asset_key, templates in result.findings_by_asset.items():
            output: list[dict[str, Any]] = []
            for template in templates:
                finding = deepcopy(template)
                if (
                    finding.get("method") == "editing_project_library_assets"
                    and usage.commercial_use == "yes"
                    and (finding.get("evidence") or {}).get("music_count")
                ):
                    finding["risk"] = "medium"
                    finding["missing_evidence"] = [
                        "商用场景下工程使用了素材库音乐，须确认所引曲目属于商用素材且发布平台范围覆盖本次发布",
                        *list(finding.get("missing_evidence") or []),
                    ]
                output.append(finding)
            evaluated[asset_key] = output
        return WorkspaceDetectorResult(
            raw=result.raw,
            findings_by_asset=evaluated,
            derived_assets=result.derived_assets,
            failed_asset_ids=result.failed_asset_ids,
            errors=result.errors,
            warnings=result.warnings,
        )
