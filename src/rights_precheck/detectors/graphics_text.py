"""Wording and fonts of on-screen text inside editing-project files.

Premiere keeps the text of legacy titles, type-tool text layers and captions in small binary payloads;
After Effects projects, and the motion graphics templates built from them, keep one text document per
text layer. Every reader here is read-only and was derived from public format notes checked against
real files. The payloads are storage encodings (gzip, zlib, base64, a FlatBuffers table, a PostScript-like
dictionary); none is encrypted, and nothing is extracted to disk.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import base64
import io
import json
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from typing import Any

# Bounds. Each limit counts what this module produces or walks rather than what it is handed, so a small
# archive cannot make it allocate or scan without end.
MAX_ARCHIVE_DEPTH = 3
MAX_ARCHIVE_MEMBERS = 256
MAX_CHUNKS = 1_000_000
MAX_CHUNK_DEPTH = 64
MAX_DICTIONARY_DEPTH = 64
MAX_DICTIONARY_TOKENS = 2_000_000
MAX_TEXT_DOCUMENTS = 4000
MAX_TEXT_DOCUMENT_BYTES = 8 * 1024 * 1024
MAX_TEXT_DOCUMENTS_BYTES = 64 * 1024 * 1024  # all text documents of one file together
MAX_XML_PROJECT_BYTES = 64 * 1024 * 1024  # the XML form (.aepx) is parsed as one tree
MAX_TITLE_XML_BYTES = 16 * 1024 * 1024
MAX_TEXT_CHARS = 4000

# Premiere writes this u32 at offset 8 of every text document (text layers and captions alike).
TEXT_MAGIC = b"\x44\x33\x22\x11"
_LEGACY_TITLE_MARKER = b"CompressedTitle"
_ZLIB_HEADER_RE = re.compile(rb"\x78[\x01\x5e\x9c\xda]")
_JSON_UTF16LE = b'{\x00"\x00'
_AE_FORM = b"Egg!"
# Font table entries that After Effects writes into every text document whether or not a run uses them.
AE_UNUSED_DEFAULT_FONTS = frozenset({"Myriad-Roman", "MyriadPro-Regular", "AdobeInvisFont"})
_STYLE_WORDS = frozenset({
    "regular", "bold", "italic", "bolditalic", "light", "medium", "black", "heavy", "semibold", "demibold", "demi",
    "condensed", "narrow", "roman", "oblique", "mt", "bd", "it", "blk", "lt", "md", "rg", "reg", "dem",
    "boldmt", "italicmt", "bolditalicmt",
})
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NAME_TOKEN_RE = re.compile(rb"[^\s\[\]()<>/%]+")
_TOKEN_RE = _NAME_TOKEN_RE
_OCTAL_ESCAPE_RE = re.compile(rb"[0-7]{1,3}")
_BACKSLASH_ESCAPES = {0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12}
_WHITESPACE = b" \t\r\n\x0c"


class _TooLarge(Exception):
    pass


class _Unreadable(Exception):
    pass


class _UnknownLayout(_Unreadable):
    """The file is none of the containers this reader knows; that is a gap in coverage, not damage."""


@dataclass(frozen=True)
class TextStyle:
    font: str | None = None  # exactly as stored: a PostScript name, a family name, or a template control value
    style: str | None = None  # the style word when the format keeps it apart from the family
    size: float | None = None
    faux_bold: bool = False
    faux_italic: bool = False


@dataclass(frozen=True)
class TextRun:
    text: str
    style: TextStyle = field(default_factory=TextStyle)


@dataclass(frozen=True)
class TextDocument:
    """One title, text layer or caption. A mixed-style paragraph becomes several runs; all but the first
    carry their style with an empty text, because the formats do not store the character ranges in a way
    this reader interprets."""

    runs: tuple[TextRun, ...]
    encoding: str  # flatbuffers | json | legacy_title_xml | mogrt_control | ae_dictionary
    font_table: tuple[str, ...] = ()  # every font the document's table names, used by a run or not

    @property
    def text(self) -> str:
        return "\n".join(run.text for run in self.runs if run.text)[:MAX_TEXT_CHARS]

    @property
    def styles(self) -> tuple[TextStyle, ...]:
        unique: list[TextStyle] = []
        for run in self.runs:
            if run.style not in unique:
                unique.append(run.style)
        return tuple(unique)

    @property
    def fonts(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(s.font for s in self.styles if s.font))


@dataclass
class GraphicsFile:
    app: str  # after_effects | aegraphic | mogrt
    name: str | None = None
    documents: list[TextDocument] = field(default_factory=list)
    document_count: int = 0  # text layers found, including the ones that could not be decoded
    # Fonts named by a text document's table that no run points at. They do not render as things stand,
    # but an editor can switch a run to them in one click, so they are reported rather than dropped.
    unreferenced_fonts: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    status: str = "ok"
    reason: str | None = None


def split_style(name: str) -> tuple[str, str | None]:
    """``FranklinGothicURW-Dem`` -> ``("FranklinGothicURW", "Dem")``; the style is None when it is not known."""
    base, _, tail = name.rpartition("-")
    if base and tail.lower() in _STYLE_WORDS:
        return base, tail
    return name, None


def font_family(name: str) -> str:
    """Readable family name from a PostScript name: ``FranklinGothicURW-Dem`` -> ``Franklin Gothic URW``.

    Family names that already contain spaces or no Latin capital boundary come back unchanged, so the
    result is safe to pass to the commercial-font dictionary next to the original name.
    """
    return _CAMEL_BOUNDARY_RE.sub(" ", split_style(name)[0])


# ---------------------------------------------------------------------------
# Premiere payloads
# ---------------------------------------------------------------------------


def is_text_payload(encoded: str | None) -> bool:
    """Cheap test on the base64 text itself, used while indexing payloads shared between parameters.
    Never raises: a value that is not base64, or too short, is simply not a text document."""
    if not encoded:
        return False
    head = "".join(encoded.split())[:64]
    if len(head) < 16:
        return False
    try:
        decoded = base64.b64decode(head, validate=False)
    except ValueError:  # binascii.Error for text that is not base64
        return False
    return len(decoded) >= 12 and (decoded[8:12] == TEXT_MAGIC or _JSON_UTF16LE in decoded)


def decode_premiere_text(payload: bytes, *, kind: str = "text_layer") -> TextDocument | None:
    """Decode a Premiere text document: ``kind`` is ``caption`` or ``text_layer``.
    None when the layout is not known."""
    if len(payload) >= 12 and payload[8:12] == TEXT_MAGIC:
        try:
            return _decode_flatbuffers(payload, with_size=kind == "caption")
        except (ValueError, struct.error, IndexError, UnicodeDecodeError):
            return None
    return _decode_json_text(payload)


def decode_mogrt_control(payload: bytes) -> TextDocument | None:
    """Value of a text control on a motion graphics template instance: what the editor typed in Premiere."""
    document = decode_premiere_text(payload)
    if document is not None:
        return document
    text = payload.decode("utf-16-le", errors="replace").rstrip("\x00").strip()
    if not text:
        return None
    start = text.find("{")
    if start < 0:
        return TextDocument(runs=(TextRun(text),), encoding="mogrt_control")
    try:
        value, _ = json.JSONDecoder().raw_decode(text[start:])
    except ValueError:
        return None
    if not isinstance(value, dict) or not isinstance(value.get("textEditValue"), str):
        return None
    wording = value["textEditValue"].replace("\r", "\n")

    def column(key: str) -> list[Any]:
        raw = value.get(key)
        return list(raw) if isinstance(raw, list) else [raw]

    # Per-run values arrive as parallel lists; a single run arrives as scalars.
    fonts, styles, sizes = column("fontPostScriptName"), column("fontStyle"), column("fontSize")
    run_count = value.get("capPropTextRunCount")
    count = run_count if isinstance(run_count, int) and not isinstance(run_count, bool) and 1 <= run_count <= 64 else 1

    def at(values: list[Any], index: int) -> Any:
        return values[index] if values else None

    runs = tuple(
        TextRun(
            wording if index == 0 else "",
            TextStyle(
                font=at(fonts, index) if isinstance(at(fonts, index), str) else None,
                style=at(styles, index) if isinstance(at(styles, index), str) else None,
                size=(
                    float(at(sizes, index))
                    if isinstance(at(sizes, index), (int, float)) and not isinstance(at(sizes, index), bool)
                    else None
                ),
                faux_bold=value.get("isBold") is True,
                faux_italic=value.get("isItalic") is True,
            ),
        )
        for index in range(count)
    )
    return TextDocument(runs=runs, encoding="mogrt_control")


def _number_as_size(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


def _u16(buf: bytes, pos: int) -> int:
    if pos < 0 or pos + 2 > len(buf):
        raise ValueError("flatbuffers: read past end")
    return struct.unpack_from("<H", buf, pos)[0]


def _u32(buf: bytes, pos: int) -> int:
    if pos < 0 or pos + 4 > len(buf):
        raise ValueError("flatbuffers: read past end")
    return struct.unpack_from("<I", buf, pos)[0]


def _i32(buf: bytes, pos: int) -> int:
    if pos < 0 or pos + 4 > len(buf):
        raise ValueError("flatbuffers: read past end")
    return struct.unpack_from("<i", buf, pos)[0]


def _fb_indirect(buf: bytes, pos: int) -> int:
    """A stored uoffset is relative to the field that holds it."""
    return pos + _u32(buf, pos)


def _fb_fields(buf: bytes, table: int) -> dict[int, int]:
    """Slot -> position of the field inside the table, read from the vtable the table points at."""
    if table < 0 or table + 4 > len(buf):
        raise ValueError("flatbuffers: table outside buffer")
    vtable = table - _i32(buf, table)
    vtable_size = _u16(buf, vtable)
    if vtable_size < 4 or vtable_size % 2 or vtable + vtable_size > len(buf):
        raise ValueError("flatbuffers: malformed vtable")
    fields: dict[int, int] = {}
    for slot in range((vtable_size - 4) // 2):
        offset = _u16(buf, vtable + 4 + 2 * slot)
        if offset:
            fields[slot] = table + offset
    return fields


def _fb_string(buf: bytes, pos: int) -> str:
    end = pos + 4 + _u32(buf, pos)
    if end > len(buf):
        raise ValueError("flatbuffers: string outside buffer")
    return buf[pos + 4:end].decode("utf-8")


def _fb_vector(buf: bytes, pos: int) -> list[int]:
    """Positions of a vector's elements: offsets for tables and strings, scalars otherwise."""
    count = _u32(buf, pos)
    if count > len(buf) // 4:
        raise ValueError("flatbuffers: vector outside buffer")
    return [pos + 4 + 4 * index for index in range(count)]


def _decode_flatbuffers(payload: bytes, *, with_size: bool) -> TextDocument:
    """``[u64 length][magic][FlatBuffers]``: root -> document (slot 0 runs, slot 1 font names);
    run (slot 0 text, slot 1 style). Style slot 1 is the font size of a caption (checked against a
    caption styled to 75); in a text layer the same slot holds something else, so it is not read there.
    No field says which run uses which font, so a document naming several fonts lists them all
    without pairing them to runs."""
    buffer = payload[12:]
    root = _fb_fields(buffer, _fb_indirect(buffer, 0))
    if 0 not in root:
        raise ValueError("flatbuffers: no document table")
    document = _fb_fields(buffer, _fb_indirect(buffer, root[0]))
    fonts: list[str] = []
    if 1 in document:
        for position in _fb_vector(buffer, _fb_indirect(buffer, document[1])):
            fonts.append(_fb_string(buffer, _fb_indirect(buffer, position)))
    # No field says which run uses which font. With one font every run has it; with several, the first
    # font goes to the first run and the others are listed for their own sake.
    first_font = fonts[0] if fonts else None
    runs: list[TextRun] = []
    if 0 in document:
        for position in _fb_vector(buffer, _fb_indirect(buffer, document[0])):
            run = _fb_fields(buffer, _fb_indirect(buffer, position))
            text = _fb_string(buffer, _fb_indirect(buffer, run[0])) if 0 in run else ""
            style_fields = _fb_fields(buffer, _fb_indirect(buffer, run[1])) if 1 in run else {}
            size = _number_as_size(struct.unpack_from("<f", buffer, style_fields[1])[0]) if with_size and 1 in style_fields else None
            shared = first_font if len(fonts) == 1 or not runs else None
            runs.append(TextRun(text, TextStyle(font=shared, size=size)))
    runs.extend(TextRun("", TextStyle(font=font)) for font in fonts[1:])
    return TextDocument(runs=tuple(runs), encoding="flatbuffers")


def _json_parameter(value: Any) -> Any:
    if isinstance(value, dict):
        values = value.get("mParamValues")
        if isinstance(values, list) and values and isinstance(values[0], list) and len(values[0]) > 1:
            return values[0][1]
    return value


def _json_style(param: dict[str, Any]) -> TextStyle:
    font, size = _json_parameter(param.get("mFontName")), _json_parameter(param.get("mFontSize"))
    family, style = (font if isinstance(font, str) and font else None), None
    if family and "-" in family and family.rsplit("-", 1)[0]:
        base, tail = family.rsplit("-", 1)
        if tail.lower() in _STYLE_WORDS:
            family, style = base, tail
    return TextStyle(
        font=family,
        style=style,
        size=_number_as_size(size),
        faux_bold=_json_parameter(param.get("mFauxBold")) is True,
        faux_italic=_json_parameter(param.get("mFauxItalic")) is True,
    )


def _decode_json_text(payload: bytes) -> TextDocument | None:
    """Projects saved around 2017-2019 keep the source text as UTF-16LE JSON behind a short header."""
    start = payload.find(_JSON_UTF16LE)
    if start < 0 or start % 2:
        return None
    try:
        value, _ = json.JSONDecoder().raw_decode(payload[start:].decode("utf-16-le", errors="replace"))
    except ValueError:
        return None
    if not isinstance(value, dict) or not isinstance(value.get("mTextParam"), dict):
        return None
    param = value["mTextParam"]
    wording = param.get("mText")
    styles = [_json_style(param)]
    # Mixed styling lives in run tables that each carry their own font.
    for key in ("mStyleSheet", "mDefaultRun"):
        table = param.get(key)
        if not isinstance(table, list):
            continue
        for entry in table:
            if isinstance(entry, dict) and isinstance(entry.get("mFontName"), (str, dict)):
                extra = _json_style(entry)
                if extra.font:
                    styles.append(extra)
    wording = wording if isinstance(wording, str) else ""
    if not wording and not any(style.font for style in styles):
        return None
    runs = tuple(TextRun(wording if index == 0 else "", style) for index, style in enumerate(styles))
    return TextDocument(runs=runs, encoding="json")


def is_legacy_title(payload: bytes) -> bool:
    """True for the importer preferences of a legacy title, whether or not its data can be decoded."""
    return _LEGACY_TITLE_MARKER in payload


def decode_legacy_title(payload: bytes) -> TextDocument | None:
    """A legacy title (Title Designer, end of life in 2022): zlib-compressed UTF-16 XML inside ImporterPrefs."""
    marker = payload.find(_LEGACY_TITLE_MARKER)
    if marker < 0:
        return None
    header = _ZLIB_HEADER_RE.search(payload, marker + len(_LEGACY_TITLE_MARKER))
    if header is None or header.start() - marker > 64:
        return None
    engine = zlib.decompressobj()
    try:
        xml_bytes = engine.decompress(payload[header.start():], MAX_TITLE_XML_BYTES)
    except zlib.error:
        return None
    if not engine.eof or engine.unconsumed_tail:
        return None  # truncated, or still more than the limit after inflating
    return parse_legacy_title_xml(xml_bytes)


def _local(tag: Any) -> str:
    return str(tag).rsplit("}", 1)[-1]


def _child_text(elem: Any, name: str) -> str | None:
    for node in elem.iter():
        if _local(node.tag) == name:
            value = (node.text or "").strip()
            if value:
                return value
    return None


def parse_legacy_title_xml(xml_bytes: bytes) -> TextDocument | None:
    """``TextDescription[@Reference]/TypeSpec`` holds the font; each ``TextLine`` points at it by ``StyleRef``."""
    # The title is UTF-16, so the keyword is looked for in the encodings it can take, not as plain bytes.
    if any(word in xml_bytes for word in (b"<!ENTITY", "<!ENTITY".encode("utf-16-le"), "<!ENTITY".encode("utf-16-be"))):
        return None
    try:
        root = ET.fromstring(xml_bytes)
    except (ET.ParseError, ValueError):
        return None
    styles: dict[str, TextStyle] = {}
    for elem in root.iter():
        if _local(elem.tag) != "TextDescription":
            continue
        family = _child_text(elem, "fifontFamilyName")
        if family:
            style, size = _child_text(elem, "fifontStyle"), _child_text(elem, "fifontSize")
            styles[elem.get("Reference") or ""] = TextStyle(
                font=family.strip("'\""),
                style=style.strip("'\"") if style else None,
                size=float(size) if size and re.fullmatch(r"[-+]?\d+(?:\.\d+)?", size) else None,
            )
    default = next((elem for elem in root.iter() if _local(elem.tag) == "DefaultTextDescription"), None)
    default_ref = (default.get("Reference") or "") if default is not None else ""
    runs: list[TextRun] = []
    for elem in root.iter():
        if _local(elem.tag) != "TextLine":
            continue
        wording = _child_text(elem, "TRString") or ""
        attributes = [node for node in elem.iter() if _local(node.tag) == "CharacterAttributes"]
        if not attributes:
            runs.append(TextRun(wording, styles.get(default_ref, TextStyle())))
            continue
        # RunCount counts laid-out characters rather than code points read here, so the wording goes to
        # the first run and any further run is kept for its font alone.
        for index, node in enumerate(attributes):
            runs.append(TextRun(wording if index == 0 else "", styles.get(node.get("StyleRef") or default_ref) or TextStyle()))
    return TextDocument(runs=tuple(runs), encoding="legacy_title_xml")


# ---------------------------------------------------------------------------
# After Effects projects and motion graphics templates
# ---------------------------------------------------------------------------


class _Budget:
    """Bytes this read may still produce; every inflated member and every text document is charged to it."""

    def __init__(self, limit: int) -> None:
        self.left = limit

    def take(self, amount: int) -> None:
        if amount > self.left:
            raise _TooLarge
        self.left -= amount


def _collect_sources(
    data: bytes, depth: int, budget: _Budget, sources: list[bytes], names: list[str], *, xml_is_project: bool = False,
) -> None:
    """Unwrap .mogrt (zip) -> project.aegraphic (zip) -> .aep, in memory and within the budget.
    ``xml_is_project`` is set for the XML form of a project (.aepx); an XML member inside an archive is
    never a project."""
    if data[:4] == b"RIFX":
        if len(data) < 12 or data[8:12] != _AE_FORM:
            # The same container with another form type is a Photoshop or video file, not a broken project.
            raise _UnknownLayout("not an After Effects project")
        sources.append(data)
        return
    if data[:4] == b"PK\x03\x04":
        if depth >= MAX_ARCHIVE_DEPTH:
            raise _Unreadable("archive nested too deeply")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                raise _Unreadable("too many archive members")
            for info in infos:
                if info.is_dir() or info.flag_bits & 0x1:  # directories and password-protected members
                    continue
                definition = depth == 0 and info.filename.lower().endswith("definition.json")
                with archive.open(info) as handle:
                    head = handle.read(64)
                    # Thumbnails and collected footage are never inflated: only a nested project, a
                    # nested archive or the template's definition is read on.
                    if not definition and head[:4] not in (b"PK\x03\x04", b"RIFX"):
                        continue
                    if info.file_size > budget.left:
                        raise _TooLarge
                    member = head + handle.read(info.file_size)
                if len(member) != info.file_size:
                    raise _Unreadable("truncated archive member")
                budget.take(len(member))
                if definition:
                    try:
                        capsule = json.loads(member.decode("utf-8-sig")).get("capsuleName")
                    except (ValueError, UnicodeDecodeError, AttributeError):
                        capsule = None
                    if isinstance(capsule, str) and capsule.strip():
                        names.append(capsule.strip()[:120])
                else:
                    _collect_sources(member, depth + 1, budget, sources, names)
        return
    if xml_is_project and depth == 0 and data.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] == b"<":
        if len(data) > MAX_XML_PROJECT_BYTES:
            raise _TooLarge
        sources.append(data)
        return
    raise _UnknownLayout("unrecognised container")


def _ae_text_documents(project: bytes, budget: _Budget) -> tuple[list[bytes], int]:
    """Every ``LIST btdk`` body, and how many text documents were left out for exceeding a limit.
    The RIFX tree is big-endian and a LIST body starts with its list type."""
    declared = int.from_bytes(project[4:8], "big")  # 4 + chunks; an optional XMP packet may follow
    end = min(len(project), 8 + declared) if declared else len(project)
    found: list[bytes] = []
    left_out = 0
    document_bytes = 0
    stack: list[tuple[int, int, int]] = [(12, end, 0)]
    walked = 0
    while stack:
        begin, stop, depth = stack.pop()
        pos = begin
        while pos + 8 <= stop:
            chunk_id = project[pos:pos + 4]
            length = int.from_bytes(project[pos + 4:pos + 8], "big")
            body, chunk_end = pos + 8, pos + 8 + length
            if chunk_end > stop:
                break  # truncated container: keep what was read before it
            walked += 1
            if walked > MAX_CHUNKS:
                raise _TooLarge
            if chunk_id == b"LIST":
                if project[body:body + 4] == b"btdk":
                    size = length - 4
                    if (
                        size > MAX_TEXT_DOCUMENT_BYTES
                        or document_bytes + size > MAX_TEXT_DOCUMENTS_BYTES
                        or len(found) >= MAX_TEXT_DOCUMENTS
                    ):
                        left_out += 1
                    else:
                        budget.take(size)
                        document_bytes += size
                        found.append(project[body + 4:chunk_end])
                elif depth < MAX_CHUNK_DEPTH:
                    stack.append((body + 4, chunk_end, depth + 1))
            pos = chunk_end + (length & 1)
    return found, left_out


def _xml_text_documents(data: bytes) -> tuple[list[bytes], int]:
    if b"<!ENTITY" in data:
        raise _Unreadable("entity declaration")
    found: list[bytes] = []
    left_out = 0
    for elem in ET.fromstring(data).iter():
        if _local(elem.tag) != "btdk":
            continue
        encoded = elem.get("bdata") or ""
        if len(encoded) > MAX_TEXT_DOCUMENT_BYTES * 2 or len(found) >= MAX_TEXT_DOCUMENTS:
            left_out += 1
            continue
        try:
            found.append(bytes.fromhex(encoded))
        except ValueError:
            continue
    return found, left_out


class _DictionaryReader:
    """PostScript-like dictionary: ``/key value`` pairs, ``<< >>``, ``[ ]``, ``(bytes)`` with escapes."""

    def __init__(self, blob: bytes) -> None:
        self.blob = blob
        self.pos = 0
        self.tokens = 0

    def _skip_space(self) -> None:
        blob = self.blob
        while self.pos < len(blob) and blob[self.pos] in _WHITESPACE:
            self.pos += 1

    def _name(self) -> str:
        match = _NAME_TOKEN_RE.match(self.blob, self.pos + 1)
        if match is None:
            raise _Unreadable("empty name")
        self.pos = match.end()
        return match.group().decode("latin-1")

    def _string(self) -> bytes:
        blob = self.blob
        self.pos += 1
        buffer = bytearray()
        inner = 0
        while self.pos < len(blob):
            byte = blob[self.pos]
            if byte == 0x5C:  # backslash: octal escape or a single escaped character
                match = _OCTAL_ESCAPE_RE.match(blob, self.pos + 1)
                if match is not None:
                    buffer.append(int(match.group(), 8) & 0xFF)
                    self.pos += 1 + len(match.group())
                else:
                    escaped = blob[self.pos + 1] if self.pos + 1 < len(blob) else 0x5C
                    buffer.append(_BACKSLASH_ESCAPES.get(escaped, escaped))
                    self.pos += 2
                continue
            if byte == 0x28:
                inner += 1
            elif byte == 0x29:
                if inner == 0:
                    self.pos += 1
                    return bytes(buffer)
                inner -= 1
            buffer.append(byte)
            self.pos += 1
        raise _Unreadable("string does not end")

    def _value(self, depth: int) -> Any:
        self.tokens += 1
        if self.tokens > MAX_DICTIONARY_TOKENS or depth > MAX_DICTIONARY_DEPTH:
            raise _Unreadable("dictionary limit")
        self._skip_space()
        blob = self.blob
        if self.pos >= len(blob):
            raise _Unreadable("dictionary ends early")
        if blob[self.pos] == 0x2F:  # "/" a name used as a value, e.g. /CoolTypeFont
            return "/" + self._name()
        if blob[self.pos : self.pos + 2] == b"<<":
            self.pos += 2
            out: dict[str, Any] = {}
            while True:
                self._skip_space()
                if blob[self.pos : self.pos + 2] == b">>":
                    self.pos += 2
                    return out
                if self.pos >= len(blob) or blob[self.pos] != 0x2F:
                    raise _Unreadable("dictionary key expected")
                key = self._name()
                out[key] = self._value(depth + 1)
        if blob[self.pos] == 0x5B:  # "["
            self.pos += 1
            items: list[Any] = []
            while True:
                self._skip_space()
                if self.pos < len(blob) and blob[self.pos] == 0x5D:
                    self.pos += 1
                    return items
                items.append(self._value(depth + 1))
        if blob[self.pos] == 0x28:  # "("
            return self._string()
        match = _TOKEN_RE.match(blob, self.pos)
        if match is None:
            raise _Unreadable("unexpected token")
        token = match.group()
        self.pos = match.end()
        if token == b"true":
            return True
        if token == b"false":
            return False
        if token == b"nil":
            return None
        for cast in (int, float):
            try:
                return cast(token)
            except ValueError:
                continue
        return token.decode("latin-1")

    def read(self) -> dict[str, Any]:
        """The list body is a dictionary without its outer ``<< >>``."""
        root: dict[str, Any] = {}
        while True:
            self._skip_space()
            if self.pos >= len(self.blob):
                return root
            if self.blob[self.pos] != 0x2F:
                raise _Unreadable("dictionary key expected")
            key = self._name()
            root[key] = self._value(0)


def _parse_dictionary(blob: bytes) -> dict[str, Any]:
    return _DictionaryReader(blob).read()


def _ps_text(raw: Any) -> str:
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return ""
    if raw[:2] == b"\xfe\xff":
        return bytes(raw[2:]).decode("utf-16-be", errors="replace")
    if raw[:2] == b"\xff\xfe":
        return bytes(raw[2:]).decode("utf-16-le", errors="replace")
    try:
        return bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        return bytes(raw).decode("latin-1")


def _at(node: Any, *path: Any) -> Any:
    for key in path:
        if not isinstance(node, dict) or str(key) not in node:
            return None
        node = node[str(key)]
    return node


def _collect_styles(node: Any, out: list[TextStyle], fonts: list[str], depth: int = 0) -> None:
    """Every style below a run list: slot /6 holds the font index (/6/0), size (/6/1) and faux bold / italic."""
    if depth > MAX_DICTIONARY_DEPTH:
        return
    if isinstance(node, dict):
        slot = node.get("6")
        index = slot.get("0") if isinstance(slot, dict) else None
        if isinstance(index, int) and not isinstance(index, bool):
            style = TextStyle(
                font=fonts[index] if 0 <= index < len(fonts) else None,
                size=_number_as_size(slot.get("1")),
                faux_bold=slot.get("2") is True,
                faux_italic=slot.get("3") is True,
            )
            if style not in out:
                out.append(style)
            return
        for child in node.values():
            _collect_styles(child, out, fonts, depth + 1)
    elif isinstance(node, list):
        for child in node:
            _collect_styles(child, out, fonts, depth + 1)


def _ae_document(blob: bytes) -> TextDocument:
    """One text layer: ``root/0/1/0`` is the font table, ``root/1/1[n]/0`` a paragraph (``/0`` its wording,
    ``/6`` the character runs) and each run's ``/6`` holds font index, size and faux bold / italic."""
    root = _parse_dictionary(blob)
    table = _at(root, 0, 1, 0)
    fonts = [name for name in (_ps_text(_at(entry, 0, 0, 0)) for entry in table) if name] if isinstance(table, list) else []
    paragraphs = _at(root, 1, 1)
    runs: list[TextRun] = []
    for paragraph in paragraphs if isinstance(paragraphs, list) else []:
        body = paragraph.get("0") if isinstance(paragraph, dict) else None
        if not isinstance(body, dict):
            continue
        # A paragraph ends with a carriage return; it separates the lines and is not wording of its own.
        wording = _ps_text(body.get("0")).removesuffix("\r").replace("\r", "\n")
        styles: list[TextStyle] = []
        _collect_styles(body.get("6"), styles, fonts)
        if styles:
            runs.extend(TextRun(wording if index == 0 else "", style) for index, style in enumerate(styles))
        elif wording:
            runs.append(TextRun(wording))
    if not any(style.font for style in (run.style for run in runs)) and fonts:
        # A layout this reader has not seen: the table still names the fonts, so list the ones After
        # Effects does not write into every document.
        used = [name for name in fonts if name not in AE_UNUSED_DEFAULT_FONTS] or fonts[:1]
        runs.extend(TextRun("", TextStyle(font=name)) for name in dict.fromkeys(used))
    return TextDocument(runs=tuple(runs), encoding="ae_dictionary", font_table=tuple(fonts))


def read_graphics_file(path: Path, *, max_bytes: int) -> GraphicsFile:
    """Fonts and wording of an After Effects project, a motion graphics template or its unpacked ``.aegraphic``.
    Never raises: every failure becomes an explicit status."""
    app = {".mogrt": "mogrt", ".aegraphic": "aegraphic"}.get(path.suffix.lower(), "after_effects")
    xml_is_project = path.suffix.lower() == ".aepx"
    try:
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise _TooLarge
        budget = _Budget(max_bytes)
        budget.take(len(data))
        sources: list[bytes] = []
        names: list[str] = []
        _collect_sources(data, 0, budget, sources, names, xml_is_project=xml_is_project)
        documents: list[TextDocument] = []
        count = undecodable = left_out = 0
        for source in sources:
            blobs, skipped = (
                _ae_text_documents(source, budget) if source[:4] == b"RIFX" else _xml_text_documents(source)
            )
            left_out += skipped
            count += len(blobs)
            for blob in blobs:
                try:
                    documents.append(_ae_document(blob))
                except (_Unreadable, ValueError, RecursionError):
                    undecodable += 1
        result = GraphicsFile(
            app=app, name=names[0] if names else None, documents=documents,
            document_count=count + left_out,
        )
        rendered = {font for document in documents for font in document.fonts}
        result.unreferenced_fonts = [
            name for name in dict.fromkeys(
                name for document in documents for name in document.font_table
            )
            if name not in rendered and name not in AE_UNUSED_DEFAULT_FONTS
        ]
        if not sources:
            result.status, result.reason = "unsupported_format", "unknown_graphics_layout"
        if left_out:
            result.limitations.append(f"{left_out} 个文字图层超出单文件的读取上限（数量或体积），未读取")
        if undecodable:
            result.limitations.append(f"{undecodable} 个文字图层的数据无法按已知结构解读，其字体未读取")
        if any(style.font is None for document in documents for style in document.styles):
            result.limitations.append("部分文字样式未能对应到字体表，其字体未读取")
        return result
    except _UnknownLayout:
        return GraphicsFile(app=app, status="unsupported_format", reason="unknown_graphics_layout")
    except _TooLarge:
        return GraphicsFile(app=app, status="too_large", reason="graphics_byte_limit")
    except OSError as exc:
        # In use, not readable by this account, or removed between listing and reading.
        return GraphicsFile(app=app, status="read_error", reason=f"OSError: {exc}"[:160])
    except (_Unreadable, zipfile.BadZipFile, EOFError, struct.error, ET.ParseError, NotImplementedError, RuntimeError) as exc:
        return GraphicsFile(app=app, status="corrupted", reason=str(exc)[:120])
    except Exception as exc:  # the per-file isolation boundary: reported for this file only
        return GraphicsFile(app=app, status="parse_error", reason=f"{type(exc).__name__}: {exc}"[:160])
