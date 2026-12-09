"""On-screen text inside editing projects: fonts and wording of Premiere titles, text layers and captions,
and of the text layers in After Effects projects and motion graphics templates.

Every fixture below is built in the layout of real files (public samples saved by Premiere Pro 2026,
After Effects and three motion graphics templates); nothing needs the editing software.
"""
from __future__ import annotations

import base64
import gzip
import io
import json
from pathlib import Path
import struct
import sys
from typing import Any
import zipfile
import zlib

import pytest

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from rights_precheck.detectors import editing_project_inspect as ep
from rights_precheck.detectors import graphics_text as gt
from rights_precheck.detectors.editing_project_inspect import (
    EditingProjectInspectionDetector,
    parse_project_file,
    reference_kind,
)
from rights_precheck.engine import ScanEngine
from rights_precheck.models import UsageContext
from rights_precheck.report_bundle import _font_usage_timeline
from test_editing_project_inspect import (
    _TICKS_PER_SECOND, _ctx, _item, _jianying_draft, _premiere_xml, _write_draft,
)

_SECOND = _TICKS_PER_SECOND


# ---------------------------------------------------------------------------
# Builders for the binary layouts
# ---------------------------------------------------------------------------


def _b64(payload: bytes) -> str:
    return base64.b64encode(payload).decode("ascii")


def _fb_text(fonts: list[str], runs: list[tuple[str, float | None]]) -> bytes:
    """A Premiere text document: ``[u64 length][magic][FlatBuffers]``, root -> document (runs, font names),
    run (text, style), style slot 1 = font size of a caption."""
    buf = bytearray(4)
    links: list[tuple[int, int]] = []  # (position of a uoffset, target minus that position)

    def u16(value: int) -> None:
        buf.extend(struct.pack("<H", value))

    def u32(value: int) -> None:
        buf.extend(struct.pack("<I", value))

    def string(raw: bytes) -> int:
        position = len(buf)
        u32(len(raw))
        buf.extend(raw + b"\x00")
        buf.extend(b"\x00" * (-len(buf) % 4))
        return position

    def table(slots: list[int]) -> list[int]:
        """vtable + table for the given per-slot field offsets (0 = absent); returns the field positions."""
        vtable = len(buf)
        u16(4 + 2 * len(slots))
        u16(4 + 4 * sum(1 for offset in slots if offset))
        for offset in slots:
            u16(offset)
        start = len(buf)
        buf.extend(struct.pack("<i", start - vtable))
        fields = []
        for offset in slots:
            fields.append(len(buf))
            u32(0)
        return fields

    root = table([4])
    links.append((0, root[0] - 4))
    document = table([4, 8])
    links.append((root[0], document[0] - 4 - root[0]))
    runs_vector = len(buf)
    u32(len(runs))
    run_fields = []
    for _ in runs:
        run_fields.append(len(buf))
        u32(0)
    links.append((document[0], runs_vector - document[0]))
    fonts_vector = len(buf)
    u32(len(fonts))
    font_fields = []
    for _ in fonts:
        font_fields.append(len(buf))
        u32(0)
    links.append((document[1], fonts_vector - document[1]))
    for name, field in zip(fonts, font_fields):
        links.append((field, string(name.encode("utf-8")) - field))
    for (text, size), field in zip(runs, run_fields):
        run = table([4, 8])
        links.append((field, run[0] - 4 - field))
        style = table([0, 4])
        links.append((run[1], style[0] - 4 - run[1]))
        struct.pack_into("<I", buf, style[0], struct.unpack("<I", struct.pack("<f", size or 0.0))[0])
        links.append((run[0], string(text.encode("utf-8")) - run[0]))
    for position, relative in links:
        struct.pack_into("<I", buf, position, relative)
    return struct.pack("<Q", 12 + len(buf)) + gt.TEXT_MAGIC + bytes(buf)


_TITLE_XML = (
    '<?xml version="1.0" encoding="UTF-16" ?><Adobe_Root><Adobe_Title><Version>20080702</Version></Adobe_Title>'
    '<InscriberLayouts Version="1.0"><Layout>'
    "<DefaultStyle><Reference>4096</Reference></DefaultStyle>"
    "<DefaultTextDescription><Reference>4096</Reference></DefaultTextDescription>"
    '<TextDescriptions Version="4">'
    "<TextDescription Reference=\"4096\"><TypeSpec><fifontFamilyName>'Adobe Garamond Pro'</fifontFamilyName>"
    "<fifontStyle>'Bold Italic'</fifontStyle></TypeSpec></TextDescription>"
    "<TextDescription Reference=\"4097\"><TypeSpec><fifontFamilyName>'Arial'</fifontFamilyName>"
    "<fifontStyle>'Regular'</fifontStyle></TypeSpec></TextDescription>"
    "</TextDescriptions>"
    "<Layers><Layer><TextPage><TextChain>"
    '<TextLine Version="2"><TRString>SEATTLE</TRString><RunLengthEncodedCharacterAttributes>'
    '<CharacterAttributes RunCount="7" StyleRef="4096" TextRef="4096"/>'
    '<CharacterAttributes RunCount="1" StyleRef="4097" TextRef="4097"/>'
    "</RunLengthEncodedCharacterAttributes></TextLine>"
    "</TextChain></TextPage></Layer></Layers></Layout></InscriberLayouts></Adobe_Root>"
)


def _legacy_title(xml: str) -> bytes:
    """Importer preferences of a legacy title: two u64, the marker, then a zlib stream of UTF-16 XML."""
    encoded = xml.encode("utf-16")
    return struct.pack("<QQ", 1, len(encoded)) + b"CompressedTitle\x00" + zlib.compress(encoded)


def _ps_string(text: str) -> bytes:
    return b"(" + b"\xfe\xff" + text.encode("utf-16-be") + b")"


def _ae_dictionary(fonts: list[str], paragraphs: list[tuple[str, int, float, bool, bool]]) -> bytes:
    """A text document of an After Effects project: the font table, then paragraphs whose runs carry
    (font index, size, faux bold, faux italic)."""
    table = b" ".join(
        b"<< /0 << /99 /CoolTypeFont /0 << /0 " + _ps_string(name) + b" /2 0 >> >> >>" for name in fonts
    )
    bodies = []
    for text, index, size, bold, italic in paragraphs:
        # paragraph -> /0 its body (the wording and /6 the character runs) -> run -> three nested /0 holders
        # -> the style, whose /6 holds the values checked below
        run = b"<< /0 << /0 << /0 << /6 << /0 %d /1 %r /2 %s /3 %s >> >> >> >> >>" % (
            index, size, b"true" if bold else b"false", b"true" if italic else b"false",
        )
        bodies.append(b"<< /0 << /0 " + _ps_string(text) + b" /6 << /0 [ " + run + b" ] >> >> >>")
    return (
        b" /98 << /0 9 >> /0 << /1 << /0 [ " + table + b" ] >> /4 << /0 [ ] /1 [ << /0 0 >> ] >> >>"
        b" /1 << /1 [ " + b" ".join(bodies) + b" ] >>"
    )


def _chunk(chunk_id: bytes, body: bytes) -> bytes:
    return chunk_id + struct.pack(">I", len(body)) + body + (b"\x00" if len(body) % 2 else b"")


def _list(kind: bytes, children: bytes) -> bytes:
    return _chunk(b"LIST", kind + children)


def _aep(*documents: bytes) -> bytes:
    text_layer = b"".join(_list(b"btdk", document) for document in documents)
    chunks = _chunk(b"svap", b"\x0b\x00\x06\xeb") + _list(
        b"Fold", _list(b"Item", _list(b"Layr", _list(b"tdgp", text_layer))),
    )
    return b"RIFX" + struct.pack(">I", 4 + len(chunks)) + b"Egg!" + chunks


def _aegraphic(*documents: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("Template.aep", _aep(*documents))
        archive.writestr("TemplateReport.txt", "Report created: test")
    return out.getvalue()


def _mogrt(*documents: bytes, name: str = "Lower Third") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("definition.json", json.dumps({"capsuleName": name, "clientControls": []}))
        archive.writestr("project.aegraphic", _aegraphic(*documents))
        archive.writestr("thumb.png", b"\x89PNG\r\n\x1a\n")
    return out.getvalue()


# ---------------------------------------------------------------------------
# The readers
# ---------------------------------------------------------------------------


def test_premiere_text_document_decodes_fonts_wording_and_caption_size() -> None:
    caption = gt.decode_premiere_text(_fb_text(["LucidaConsole"], [("Hello from test", 48.0)]), kind="caption")
    assert caption is not None and caption.encoding == "flatbuffers"
    assert caption.fonts == ("LucidaConsole",) and caption.text == "Hello from test"
    assert [(run.text, run.style.size) for run in caption.runs] == [("Hello from test", 48.0)]
    layer = gt.decode_premiere_text(_fb_text(["FranklinGothicURW-Dem"], [("Title", 1.8)]))
    assert layer is not None and layer.styles[0].size is None  # that slot is not a font size in a text layer
    assert gt.decode_premiere_text(b"\x00" * 40) is None
    # The magic alone is not enough: a buffer that cannot be walked is not a text document.
    assert gt.decode_premiere_text(b"\x01" * 8 + gt.TEXT_MAGIC + b"\xff" * 64) is None
    assert gt.decode_premiere_text(b"\x01" * 8 + gt.TEXT_MAGIC + struct.pack("<I", 0xFFFFFFF0) + b"\x00" * 8) is None


def test_text_document_with_several_fonts_lists_every_font() -> None:
    document = gt.decode_premiere_text(
        _fb_text(["Arial-Bold", "SimHei"], [("Plain", 48.0), ("粗体标题", 48.0)]), kind="caption",
    )
    assert document is not None
    assert document.fonts == ("Arial-Bold", "SimHei") and "粗体标题" in document.text


def test_old_json_text_document_is_recognised_behind_its_header() -> None:
    value = {
        "mTextParam": {
            "mFontName": {"mParamValues": [[0, "TimesNewRomanPS-BoldMT"]]},
            "mText": "Adobe Forum",
            "mFontSize": {"mParamValues": [[0, 58.826084136962891]]},
            "mFauxBold": {"mParamValues": [[0, True]]},
            "mFauxItalic": {"mParamValues": [[0, False]]},
            "mStyleSheet": [{"mFontName": {"mParamValues": [[0, "ArialMT"]]}}],
        },
        "mVersion": 1,
    }
    body = json.dumps(value, separators=(",", ":")).encode("utf-16-le")
    document = gt.decode_premiere_text(struct.pack("<I", 12) + b"\x00" * 8 + body + b"\x00\x00\x01")
    assert document is not None and document.encoding == "json"
    assert document.text == "Adobe Forum" and document.fonts == ("TimesNewRomanPS", "ArialMT")
    assert (document.styles[0].style, document.styles[0].size, document.styles[0].faux_bold) == (
        "BoldMT", 58.826084136962891, True,
    )
    assert gt.decode_premiere_text('{"other": 1}'.encode("utf-16-le")) is None


def test_template_control_values_read_json_and_plain_text() -> None:
    styled = {
        "capPropTextRunCount": 1, "fontTextRunLength": [5], "textEditValue": "Hello\rWorld",
        "fontPostScriptName": "SourceHanSansCN-Bold", "fontStyle": "Bold", "fontSize": 36, "isBold": False,
    }
    document = gt.decode_mogrt_control(json.dumps(styled, separators=(",", ":")).encode("utf-16-le") + b"\x00\x00")
    assert document is not None and document.encoding == "mogrt_control"
    assert document.text == "Hello\nWorld" and document.fonts == ("SourceHanSansCN-Bold",)
    assert (document.styles[0].style, document.styles[0].size) == ("Bold", 36.0)
    plain = gt.decode_mogrt_control("片尾字幕".encode("utf-16-le"))
    assert plain is not None and plain.text == "片尾字幕" and plain.fonts == ()
    assert gt.decode_mogrt_control(b"\x00" * 8) is None


def test_legacy_title_names_each_font_and_keeps_the_wording() -> None:
    payload = _legacy_title(_TITLE_XML)
    assert gt.is_legacy_title(payload)
    document = gt.decode_legacy_title(payload)
    assert document is not None and document.encoding == "legacy_title_xml" and document.text == "SEATTLE"
    assert [(style.font, style.style) for style in document.styles] == [
        ("Adobe Garamond Pro", "Bold Italic"), ("Arial", "Regular"),
    ]
    assert not gt.is_legacy_title(b"\x01" * 64)
    assert gt.decode_legacy_title(b"CompressedTitle\x00" + b"\x00" * 32) is None  # a marker without data
    assert gt.decode_legacy_title(_legacy_title('<!DOCTYPE a [<!ENTITY x "y">]><a/>')) is None


def test_legacy_title_refuses_more_xml_than_the_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gt, "MAX_TITLE_XML_BYTES", 64)
    assert gt.decode_legacy_title(_legacy_title(_TITLE_XML)) is None


def test_ae_text_document_reports_the_fonts_its_runs_use() -> None:
    fonts = ["FranklinGothicURW-Dem", "HelveticaNeueLTPro-Bd", "Myriad-Roman", "AdobeInvisFont"]
    document = gt._ae_document(
        _ae_dictionary(fonts, [("Subhead\r", 0, 36.0, False, True), ("第二行", 1, 12.0, True, False)]),
    )
    # The two defaults After Effects writes everywhere are left out; only what a run points at is reported.
    assert document.fonts == ("FranklinGothicURW-Dem", "HelveticaNeueLTPro-Bd")
    assert document.text == "Subhead\n第二行" and document.font_table == tuple(fonts)
    assert [(s.font, s.size, s.faux_bold, s.faux_italic) for s in document.styles] == [
        ("FranklinGothicURW-Dem", 36.0, False, True), ("HelveticaNeueLTPro-Bd", 12.0, True, False),
    ]
    # A document without a single readable run still names the fonts that are not written by default.
    assert gt._ae_document(_ae_dictionary(fonts, [])).fonts == ("FranklinGothicURW-Dem", "HelveticaNeueLTPro-Bd")
    with pytest.raises(gt._Unreadable):
        gt._ae_document(_ae_dictionary(["ArialMT"], [])[:-2])  # a document cut short


def test_mogrt_and_aegraphic_are_unwrapped_to_their_text_layers(tmp_path: Path) -> None:
    template = tmp_path / "timer.mogrt"
    template.write_bytes(_mogrt(
        _ae_dictionary(["InterstateMono-Regular", "Myriad-Roman"], [("00:00:00\r", 0, 300.0, False, False)]),
        name="Universal Timer",
    ))
    result = gt.read_graphics_file(template, max_bytes=1 << 20)
    assert (result.status, result.app, result.name, result.document_count) == ("ok", "mogrt", "Universal Timer", 1)
    assert [document.fonts for document in result.documents] == [("InterstateMono-Regular",)]
    assert result.unreferenced_fonts == [] and result.limitations == []

    unpacked = tmp_path / "Motion Graphics Template Media" / "capsule" / "lower.aegraphic"
    unpacked.parent.mkdir(parents=True)
    # One run on the first font: the second entry sits in the table but nothing points at it.
    unpacked.write_bytes(_aegraphic(_ae_dictionary(
        ["Cairo-Regular", "HelveticaNeueLTPro-Bd", "Myriad-Roman"], [("Tag\r", 0, 25.0, False, False)],
    )))
    result = gt.read_graphics_file(unpacked, max_bytes=1 << 20)
    assert (result.status, result.app, result.name) == ("ok", "aegraphic", None)
    assert [document.fonts for document in result.documents] == [("Cairo-Regular",)]
    assert result.unreferenced_fonts == ["HelveticaNeueLTPro-Bd"]

    project = tmp_path / "comp.aep"
    project.write_bytes(_aep(_ae_dictionary(["BritannicBold", "Myriad-Roman"], [("Text Layer\r", 0, 185.0, False, False)])))
    assert [document.text for document in gt.read_graphics_file(project, max_bytes=1 << 20).documents] == ["Text Layer"]


def test_postscript_names_become_readable_families() -> None:
    assert gt.font_family("FranklinGothicURW-Dem") == "Franklin Gothic URW"
    assert gt.font_family("TimesNewRomanPSMT") == "Times New Roman PSMT"
    assert gt.font_family("Adobe Garamond Pro") == "Adobe Garamond Pro"
    assert gt.font_family("SimHei") == "Sim Hei"
    assert gt.split_style("ArialMT-Bold") == ("ArialMT", "Bold")
    assert gt.split_style("GUERRILLAFONT") == ("GUERRILLAFONT", None)


def test_graphics_reader_bounds_never_raise(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    document = _ae_dictionary(["ArialMT", "Myriad-Roman"], [("x\r", 0, 10.0, False, False)])
    project = tmp_path / "comp.aep"
    project.write_bytes(_aep(document))
    size = project.stat().st_size
    assert gt.read_graphics_file(project, max_bytes=size - 1).status == "too_large"
    assert gt.read_graphics_file(project, max_bytes=1 << 20).status == "ok"

    monkeypatch.setattr(gt, "MAX_CHUNKS", 3)
    limited = gt.read_graphics_file(project, max_bytes=1 << 20)
    assert (limited.status, limited.reason) == ("too_large", "graphics_byte_limit")
    monkeypatch.undo()

    # Past the per-file limit for text documents the rest is counted and named, not dropped in silence.
    monkeypatch.setattr(gt, "MAX_TEXT_DOCUMENTS", 1)
    crowded = tmp_path / "crowded.aep"
    crowded.write_bytes(_aep(document, _ae_dictionary(["Cairo-Regular"], [("y\r", 0, 10.0, False, False)])))
    result = gt.read_graphics_file(crowded, max_bytes=1 << 20)
    assert (result.status, len(result.documents), result.document_count) == ("ok", 1, 2)
    assert result.limitations == ["1 个文字图层超出单文件的读取上限（数量或体积），未读取"]
    monkeypatch.undo()

    deep = _mogrt(document)
    for _ in range(4):  # a zip inside a zip inside a zip ... past the nesting limit
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr("again.zip", deep)
        deep = out.getvalue()
    nested = tmp_path / "deep.mogrt"
    nested.write_bytes(deep)
    assert gt.read_graphics_file(nested, max_bytes=1 << 20).status == "corrupted"

    for name, data, status in (
        ("broken.mogrt", b"PK\x03\x04garbage", "corrupted"),
        ("notes.aep", b"hello there", "unsupported_format"),
        # The RIFX container with another form type is some other Adobe or video file, not a broken project.
        ("rifx.aep", b"RIFX" + struct.pack(">I", 8) + b"WAVE", "unsupported_format"),
        ("rifx8.aep", b"RIFX", "unsupported_format"),
    ):
        path = tmp_path / name
        path.write_bytes(data)
        assert gt.read_graphics_file(path, max_bytes=1 << 20).status == status, name

    # A document whose dictionary is cut short is counted and left out; the rest is still read.
    truncated = tmp_path / "cut.aep"
    truncated.write_bytes(_aep(document, b" /98 << /0 9 >> /0 << /1 << /0 [ (unterminated"))
    result = gt.read_graphics_file(truncated, max_bytes=1 << 20)
    assert result.status == "ok" and len(result.documents) == 1 and result.document_count == 2
    assert result.limitations and "无法按已知结构解读" in result.limitations[0]


def test_aepx_and_archive_members_are_told_apart(tmp_path: Path) -> None:
    document = _ae_dictionary(["BritannicBold", "Myriad-Roman"], [("Text Layer\r", 0, 185.0, False, False)])
    # The XML form of a project keeps each text document as a chunk element with its body in hex.
    xml = tmp_path / "project.aepx"
    xml.write_text(
        '<?xml version="1.0" encoding="UTF-8"?><AfterEffectsProject><Fold><Layr><tdgp>'
        f'<btdk bdata="{document.hex()}"/></tdgp></Layr></Fold></AfterEffectsProject>',
        encoding="utf-8",
    )
    result = gt.read_graphics_file(xml, max_bytes=1 << 20)
    assert (result.status, result.app) == ("ok", "after_effects")
    assert [document.fonts for document in result.documents] == [("BritannicBold",)]
    hostile = tmp_path / "hostile.aepx"
    hostile.write_text('<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a><btdk bdata="00"/></a>', encoding="utf-8")
    assert gt.read_graphics_file(hostile, max_bytes=1 << 20).status == "corrupted"

    # An XML member inside a template is a thumbnail or a report, never a project: it is not parsed.
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("definition.json", json.dumps({"capsuleName": "Lower Third"}))
        archive.writestr("thumb.svg", '<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY e "x">]><svg/>')
        archive.writestr("project.aegraphic", _aegraphic(document))
    template = tmp_path / "lower.mogrt"
    template.write_bytes(out.getvalue())
    result = gt.read_graphics_file(template, max_bytes=1 << 20)
    assert (result.status, result.name, result.document_count) == ("ok", "Lower Third", 1)


def test_payload_test_never_raises_on_text_that_is_not_base64() -> None:
    assert gt.is_text_payload(None) is False and gt.is_text_payload("") is False
    assert gt.is_text_payload("ABCDEFG") is False  # one character short of a base64 group
    assert gt.is_text_payload("\n\t\tQUJD") is False  # whitespace before the value
    encoded = _b64(_fb_text(["Arial-Bold"], [("标题", 30.0)]))
    assert gt.is_text_payload(encoded) and gt.is_text_payload("\r\n" + encoded[:60] + "\n\t" + encoded[60:])


# ---------------------------------------------------------------------------
# Inside a Premiere project
# ---------------------------------------------------------------------------


def _text_chain(chain_id: int, payload_b64: str | None, blob_hash: str, match_name: str = "AE.ADBE Text") -> str:
    """A component chain holding one text component with one parameter. ``payload_b64`` None leaves the
    parameter empty with the hash only, the way Premiere writes a second copy of a shared payload."""
    if payload_b64 is None:
        value = f'<StartKeyframeValue Encoding="base64" BinaryHash="{blob_hash}"/>'
    else:
        value = f'<StartKeyframeValue Encoding="base64" BinaryHash="{blob_hash}">{payload_b64}</StartKeyframeValue>'
    return (
        f'<VideoComponentChain ObjectID="{chain_id}" Version="3"><ComponentChain Version="3"><Components Version="1">'
        f'<Component Index="3" ObjectRef="{chain_id + 1}"/></Components></ComponentChain></VideoComponentChain>'
        f'<VideoFilterComponent ObjectID="{chain_id + 1}" ClassID="d10da199" Version="9"><Component Version="7">'
        f'<Params Version="1"><Param Index="0" ObjectRef="{chain_id + 2}"/></Params><ID>4</ID><DisplayName>Text</DisplayName>'
        f"</Component><MatchName>{match_name}</MatchName></VideoFilterComponent>"
        f'<ArbVideoComponentParam ObjectID="{chain_id + 2}" ClassID="313e54d4" Version="3"><Name>Source Text</Name>'
        f"<ParameterControlType>23</ParameterControlType>{value}</ArbVideoComponentParam>"
    )


def _caption_track(entries: list[tuple[int, str, str]]) -> tuple[str, str]:
    """``entries``: (end ticks, base64 or "" for a shared payload, hash). Returns the root-level objects of a
    caption track (track, items, blocks) and the inside of its data track group."""
    items, blocks = [], []
    for index, (end, payload, blob_hash) in enumerate(entries):
        items.append(
            f'<CaptionDataClipTrackItem ObjectID="{8200 + index}" Version="3"><DataClipTrackItem Version="1">'
            '<ClipTrackItem Version="8"><TrackItem Version="4">'
            f"<Start>{index * _SECOND}</Start><End>{end}</End></TrackItem></ClipTrackItem></DataClipTrackItem>"
            f'<BlockVector Version="1"><BlockVectorItem Index="0" ObjectRef="{8300 + index}"/></BlockVector>'
            "</CaptionDataClipTrackItem>"
        )
        if payload:
            data = f'<FormattedTextData Encoding="base64" BinaryHash="{blob_hash}">{payload}</FormattedTextData>'
        else:
            data = f'<FormattedTextData Encoding="base64" BinaryHash="{blob_hash}"/>'
        blocks.append(f'<Block ObjectID="{8300 + index}" Version="2">{data}</Block>')
    refs = "".join(f'<TrackItem Index="{index}" ObjectRef="{8200 + index}"/>' for index in range(len(entries)))
    track = (
        '<CaptionDataClipTrack ObjectID="8100" Version="2"><ClipTrack Version="2"><Track Version="3"><Index>0</Index>'
        f'</Track><ClipItems Version="3"><TrackItems Version="1">{refs}</TrackItems></ClipItems></ClipTrack>'
        "</CaptionDataClipTrack>"
    )
    return track + "".join(items) + "".join(blocks), '<Tracks Version="1"><Track Index="0" ObjectRef="8100"/></Tracks>'


def _text_project(root: Path) -> str:
    layer = _b64(_fb_text(["FranklinGothicURW-Dem"], [("片头标题 ABC", None)]))
    control = _b64(json.dumps(
        {
            "capPropTextRunCount": 1, "fontTextRunLength": [7], "textEditValue": "第一行\r第二行",
            "fontPostScriptName": "SourceHanSansCN-Bold", "fontStyle": "Bold", "fontSize": 40,
        },
        separators=(",", ":"),
    ).encode("utf-16-le"))
    broken = _b64(b"\x01" * 8 + gt.TEXT_MAGIC + b"\xff" * 64)
    components = (
        _text_chain(700, layer, "hash-layer")
        + _text_chain(703, None, "hash-layer")
        + _text_chain(710, control, "hash-control", match_name="AE.ADBE Capsule")
        + _text_chain(720, broken, "hash-broken")
        + '<ArbVideoComponentParam ObjectID="902" Version="3"><Name>Mask Path</Name><ParameterControlType>9</ParameterControlType>'
        f'<StartKeyframeValue Encoding="base64" BinaryHash="unrelated">{_b64(b"an effect mask, not text")}</StartKeyframeValue>'
        "</ArbVideoComponentParam>"
    )
    caption_objects, caption_group = _caption_track([
        (2 * _SECOND, _b64(_fb_text(["Arial-Bold"], [("Hello caption", 48.0)])), "hash-caption"),
        (4 * _SECOND, "", "hash-caption"),
    ])
    template = root / "Motion Graphics Template Media" / "capsule" / "lower.aegraphic"
    template.parent.mkdir(parents=True, exist_ok=True)
    template.write_bytes(_aegraphic(
        _ae_dictionary(["InterstateMono-Regular", "Myriad-Roman"], [("00:00:00\r", 0, 300.0, False, False)]),
    ))
    (root / "footage").mkdir(exist_ok=True)
    (root / "footage" / "a.mp4").write_bytes(b"\x00" * 8)
    return _premiere_xml(
        [
            {"name": "a.mp4", "file_path": str(root / "footage" / "a.mp4"), "video": True, "track": "V1", "end_ticks": 9 * _SECOND},
            {"name": "片头标题", "file_path": "1414091852", "video": True, "track": "V1", "component_chain": 700, "start_ticks": _SECOND, "end_ticks": 4 * _SECOND},
            {"name": "片头标题", "file_path": "1414091853", "video": True, "track": "V3", "component_chain": 703, "start_ticks": 5 * _SECOND, "end_ticks": 8 * _SECOND},
            {"name": "lower.aegraphic", "file_path": "Motion Graphics Template Media/capsule/lower.aegraphic", "video": True, "track": "V1", "component_chain": 710, "end_ticks": 3 * _SECOND},
            {"name": "损坏的文字", "file_path": "1414091854", "video": True, "track": "V1", "component_chain": 720, "end_ticks": _SECOND},
            {"name": "SEATTLE", "file_path": "1414091855", "video": True, "importer_prefs": _b64(_legacy_title(_TITLE_XML)), "track": "V3", "end_ticks": 2 * _SECOND},
        ],
        text_components=components,
        extra=caption_objects,
        data_track=caption_group,
    )


def test_premiere_text_layers_captions_and_legacy_titles_list_their_fonts(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    project = root / "demo.prproj"
    project.write_bytes(gzip.compress(_text_project(root).encode("utf-8")))

    parsed = parse_project_file(project)
    assert (parsed.status, parsed.undecoded_texts) == ("ok", 1)
    by_source: dict[str, list[dict]] = {}
    for usage in parsed.font_usages:
        by_source.setdefault(usage["source"], []).append(usage)
    (layer,) = by_source["text_layer"]
    assert (layer["font"], layer["display"], layer["text"], layer["on_timeline"]) == (
        "FranklinGothicURW-Dem", "Franklin Gothic URW", "片头标题 ABC", True,
    )
    # The same text placed twice through one shared payload is one entry carrying both placements.
    assert [(p["track"], p["start_ms"], p["end_ms"]) for p in layer["placements"]] == [("V1", 1000, 4000), ("V3", 5000, 8000)]
    (caption,) = by_source["caption"]
    assert (caption["display"], caption["size"]) == ("Arial", 48.0)
    assert [(p["track"], p["start_ms"], p["end_ms"]) for p in caption["placements"]] == [
        ("字幕轨1", 0, 2000), ("字幕轨1", 1000, 4000),
    ]
    assert [(u["font"], u["style"], u["text"]) for u in by_source["legacy_title"]] == [
        ("Adobe Garamond Pro", "Bold Italic", "SEATTLE"), ("Arial", "Regular", "SEATTLE"),
    ]
    assert by_source["legacy_title"][0]["on_timeline"] is True
    (control,) = by_source["template_control"]
    assert (control["font"], control["display"], control["style"], control["text"]) == (
        "SourceHanSansCN-Bold", "Source Han Sans CN", "Bold", "第一行 第二行",
    )
    assert parsed.font_names == ["Franklin Gothic URW", "Source Han Sans CN", "Arial", "Adobe Garamond Pro"]
    assert parsed.sequences[0]["caption_tracks"] == 1
    assert {entry["text"] for entry in parsed.texts} >= {"片头标题 ABC", "Hello caption", "SEATTLE", "第一行 第二行"}
    # The template on the timeline is a reference of its own kind, not footage.
    (template_ref,) = [ref for ref in parsed.references if ref.kind == "graphics"]
    assert template_ref.name == "lower.aegraphic" and template_ref.used_on_timeline is True
    assert reference_kind("x.aegraphic") == reference_kind("x.MOGRT") == reference_kind("y.AEP") == "graphics"

    item = _item(project, root)
    res = EditingProjectInspectionDetector().detect_workspace([item], _ctx(root, tmp_path))
    (row,) = [row for row in res.raw["projects"][0]["references"] if row["kind"] == "graphics"]
    assert (row["status"], row["status_text"]) == ("scanned_in_root", "已读取文字图层的字体")
    # The template produced no derived media: the only derived asset is the collected on-screen text.
    assert [asset["container_path"] for asset in res.derived_assets] == ["text/on_screen_text"]
    text_asset = res.derived_assets[0]
    assert "片头标题 ABC" in Path(text_asset["metadata"]["local_extracted_path"]).read_text(encoding="utf-8")
    fonts = next(f for f in res.findings_by_asset[item.asset.asset_id] if f["method"] == "editing_project_font_reference")
    evidence = fonts["evidence"]
    assert evidence["commercial_risk_fonts"] == ["Arial", "Adobe Garamond Pro"]
    assert evidence["other_fonts"] == ["Franklin Gothic URW", "Source Han Sans CN", "Interstate Mono"]
    assert evidence["commercial_catalog_matches"][0]["source_url"] == "https://fonts.adobe.com/fonts/adobe-garamond-pro"
    assert (evidence["undecoded_text_count"], evidence["font_usage_count"]) == (1, 6)
    merged = next(u for u in evidence["font_usages"] if u["source"] == "aegraphic")
    assert (merged["font"], merged["text"], merged["on_timeline"]) == ("InterstateMono-Regular", "00:00:00", True)
    assert fonts["risk"] == "medium"
    assert any("1 处标题、字幕或文字图层的数据无法按已知格式解读" in line for line in fonts["missing_evidence"])
    assert any("画面字体检测" in line for line in fonts["recommendations"])
    inventory = res.findings_by_asset[item.asset.asset_id][0]
    assert "其中 1 个 AE 工程或图形模板读取了文字字体" in inventory["missing_evidence"][0]
    # The parse result that is memoised between runs did not absorb what was read from the template.
    assert parse_project_file(project).font_names == ["Franklin Gothic URW", "Source Han Sans CN", "Arial", "Adobe Garamond Pro"]


def test_report_lists_the_fonts_of_on_screen_text(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "demo.prproj").write_bytes(gzip.compress(_text_project(root).encode("utf-8")))
    (root / "standalone.mogrt").write_bytes(_mogrt(
        _ae_dictionary(["InterstateMono-Regular", "Myriad-Roman"], [("00:00:00\r", 0, 300.0, False, False)]),
        name="Universal Timer",
    ))

    summary = ScanEngine(
        detectors=[EditingProjectInspectionDetector()],
    ).run(root, tmp_path / "out", UsageContext(commercial_use="yes", distribution="public"))
    bundle = Path(summary["report_bundle_dir"])
    details = (bundle / "details.md").read_text(encoding="utf-8")
    readme = (bundle / "README.md").read_text(encoding="utf-8")

    assert "文字字体清单" in details
    assert "| **Arial** |" in details  # the font the dictionary flags as restricted is marked
    assert "| **Adobe Garamond Pro** |" in details
    assert "https://fonts.adobe.com/fonts/adobe-garamond-pro" in details
    for name in ("Franklin Gothic URW", "Source Han Sans CN", "Interstate Mono"):
        assert f"| {name} |" in details, name
    assert "文字图层" in details and "字幕" in details and "旧版标题" in details and "模板文字" in details
    assert "片头标题 ABC" in details and "Hello caption" in details and "SEATTLE" in details
    assert "已读取文字图层的字体" in details
    assert "动态图形模板的 1 个文字图层使用了 1 种字体" in details
    # A template scanned on its own has no timeline to point at, and a track name is never invented.
    assert "| 无时间轴（独立的 AE 工程或模板） |" in details and "| 轨道 |" not in details
    assert "字幕轨1 " in details and "（共 2 处）" in details
    assert "工程里的字幕或文字用了还没核实授权的字体" in readme
    # A finding carries only the first few placements of a text, so a long list is reported as a floor.
    place = {"sequence": "Seq A", "track": "V1", "start_ms": 0, "end_ms": 1000}
    assert _font_usage_timeline({"placements": [place] * 8}).endswith("（至少 8 处）")
    assert _font_usage_timeline({"placements": [place] * 2}).endswith("（共 2 处）")
    assert _font_usage_timeline({"placements": [place]}) == "Seq A V1 00:00–00:01"
    # Absolute paths stay out of the Markdown deliverables.
    assert str(root / "footage") not in details and str(root / "footage") not in readme


def test_more_styled_texts_than_the_limit_are_counted_not_dropped_in_silence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "demo.prproj").write_bytes(gzip.compress(_text_project(root).encode("utf-8")))
    full = parse_project_file(root / "demo.prproj")
    assert full.font_usage_overflow == 0 and len(full.font_usages) == 5
    # Two entries for the project's own text; the template read on demand keeps its own one.
    monkeypatch.setattr(ep, "MAX_FONT_USAGES", 2)
    item = _item(root / "demo.prproj", root)
    res = ep.EditingProjectInspectionDetector().detect_workspace([item], _ctx(root, tmp_path))
    fonts = next(f for f in res.findings_by_asset[item.asset.asset_id] if f["method"] == "editing_project_font_reference")
    evidence = fonts["evidence"]
    assert (evidence["font_usage_overflow"], evidence["font_usage_count"], len(evidence["font_usages"])) == (3, 6, 3)
    assert any("另有 3 处未逐条清点，字体清单可能不全" in line for line in fonts["missing_evidence"])
    assert res.raw["projects"][0]["font_usage_overflow"] == 3


def test_undecodable_text_alone_is_reported_without_inventing_a_font(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    broken = _b64(b"\x01" * 8 + gt.TEXT_MAGIC + b"\xff" * 64)
    xml = _premiere_xml(
        [{"name": "损坏的文字", "file_path": "1414091854", "video": True, "track": "V1", "component_chain": 720, "end_ticks": _SECOND}],
        text_components=_text_chain(720, broken, "hash-broken"),
    )
    project = root / "demo.prproj"
    project.write_bytes(gzip.compress(xml.encode("utf-8")))
    parsed = parse_project_file(project)
    assert parsed.font_usages == [] and parsed.undecoded_texts == 1
    item = _item(project, root)
    res = EditingProjectInspectionDetector().detect_workspace([item], _ctx(root, tmp_path))
    fonts = next(f for f in res.findings_by_asset[item.asset.asset_id] if f["method"] == "editing_project_font_reference")
    assert fonts["risk"] == "needs_evidence" and fonts["evidence"]["commercial_risk_fonts"] == []
    assert "其字体未读取" in fonts["missing_evidence"][0]
    raw = res.raw["projects"][0]
    assert raw["undecoded_text_count"] == 1 and any("无法按已知格式解读" in line for line in raw["limitations"])


def test_ae_project_on_the_timeline_is_read_for_fonts_never_dispatched_as_video(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    outside = tmp_path / "elsewhere"
    (root / "libs").mkdir(parents=True)
    outside.mkdir()
    used = root / "libs" / "titles.aep"
    used.write_bytes(_aep(_ae_dictionary(["BritannicBold", "Myriad-Roman"], [("Text Layer\r", 0, 185.0, False, False)])))
    spare = root / "libs" / "spare.aep"
    spare.write_bytes(_aep(_ae_dictionary(["Cairo-Regular", "Myriad-Roman"], [("Tag\r", 0, 25.0, False, False)])))
    far = outside / "remote.mogrt"
    far.write_bytes(_mogrt(_ae_dictionary(["InterstateMono-Regular", "Myriad-Roman"], [("00:00:00\r", 0, 300.0, False, False)])))
    xml = _premiere_xml([
        {"name": "titles.aep", "file_path": "libs/titles.aep", "video": True, "track": "V1", "end_ticks": _SECOND},
        {"name": "spare.aep", "file_path": str(spare), "video": True},  # in the bin only
        {"name": "remote.mogrt", "file_path": str(far), "video": True, "track": "V3", "end_ticks": _SECOND},
    ])
    project = root / "demo.prproj"
    project.write_bytes(gzip.compress(xml.encode("utf-8")))
    assert reference_kind(str(used)) == "graphics"
    assert [ref.kind for ref in parse_project_file(project).references] == ["graphics"] * 3

    item = _item(project, root)
    closed = EditingProjectInspectionDetector().detect_workspace([item], _ctx(root, tmp_path))
    rows = {row["name"]: row for row in closed.raw["projects"][0]["references"]}
    assert (rows["titles.aep"]["status"], rows["titles.aep"]["status_text"]) == ("scanned_in_root", "已读取文字图层的字体")
    assert (rows["spare.aep"]["status"], rows["spare.aep"]["reason"]) == ("skipped", "not_on_timeline")
    assert (rows["remote.mogrt"]["status"], rows["remote.mogrt"]["reason"]) == ("unread", "outside_root")
    assert closed.derived_assets == []
    assert [(u["font"], u["source"]) for u in closed.raw["projects"][0]["font_usages"]] == [("BritannicBold", "after_effects")]
    unread = next(
        f for f in closed.findings_by_asset[item.asset.asset_id] if f["method"] == "editing_project_unread_media"
    )
    assert unread["evidence"]["unread_count"] == 1 and "--follow-project-media" in unread["recommendations"][0]

    opened = EditingProjectInspectionDetector(follow_project_media=True).detect_workspace([item], _ctx(root, tmp_path))
    rows = {row["name"]: row for row in opened.raw["projects"][0]["references"]}
    assert rows["remote.mogrt"]["status_text"] == "已读取文字图层的字体"
    assert [(u["font"], u["source"]) for u in opened.raw["projects"][0]["font_usages"]] == [
        ("BritannicBold", "after_effects"), ("InterstateMono-Regular", "mogrt"),
    ]

    # Changing the template's text changes the cached fingerprint and the fonts read on a rescan.
    detector = EditingProjectInspectionDetector(follow_project_media=True)
    before = detector.workspace_cache_inputs([item], _ctx(root, tmp_path))
    far.write_bytes(_mogrt(_ae_dictionary(["Arial-Bold", "Myriad-Roman"], [("Changed\r", 0, 300.0, False, False)])))
    assert detector.workspace_cache_inputs([item], _ctx(root, tmp_path)) != before
    rescan = detector.detect_workspace([item], _ctx(root, tmp_path))
    assert sorted({u["font"] for u in rescan.raw["projects"][0]["font_usages"]}) == ["Arial-Bold", "BritannicBold"]


def test_standalone_ae_projects_and_templates_report_their_fonts(tmp_path: Path) -> None:
    root = tmp_path / "library"
    root.mkdir()
    timer = root / "timer.mogrt"
    timer.write_bytes(_mogrt(
        _ae_dictionary(["InterstateMono-Regular", "Myriad-Roman"], [("00:00:00\r", 0, 300.0, False, False)]),
        name="Universal Timer",
    ))
    clean = root / "clean.aep"
    clean.write_bytes(_aep())
    titled = root / "titled.aep"
    titled.write_bytes(_aep(_ae_dictionary(["BritannicBold", "Myriad-Roman"], [("Text Layer\r", 0, 185.0, False, False)])))
    (root / "broken.mogrt").write_bytes(b"PK\x03\x04garbage")
    (root / "notes.aep").write_bytes(b"hello there")
    items = [_item(path, root) for path in (timer, clean, titled, root / "broken.mogrt", root / "notes.aep")]
    assert {item.asset.kind for item in items} == {"editing_project"}

    res = EditingProjectInspectionDetector().detect_workspace(items, _ctx(root, tmp_path))
    statuses = {project["path"]: project["parse_status"] for project in res.raw["projects"]}
    assert statuses == {
        "timer.mogrt": "ok", "clean.aep": "ok", "titled.aep": "ok", "broken.mogrt": "corrupted",
        "notes.aep": "unsupported_format",
    }
    timer_findings = res.findings_by_asset[items[0].asset.asset_id]
    fonts = next(f for f in timer_findings if f["method"] == "editing_project_font_reference")
    assert fonts["evidence"]["commercial_risk_fonts"] == [] and fonts["evidence"]["other_fonts"] == ["Interstate Mono"]
    usage = fonts["evidence"]["font_usages"][0]
    assert (usage["font"], usage["text"], usage["title"], usage["on_timeline"]) == (
        "InterstateMono-Regular", "00:00:00", "Universal Timer", None,
    )
    assert "动态图形模板的 1 个文字图层使用了 1 种字体" in timer_findings[0]["missing_evidence"][0]
    titled_findings = res.findings_by_asset[items[2].asset.asset_id]
    assert "After Effects 的 1 个文字图层使用了 1 种字体" in titled_findings[0]["missing_evidence"][0]
    (only,) = res.findings_by_asset[items[1].asset.asset_id]
    assert "After Effects 内未发现文字图层" in only["missing_evidence"][0] and "收集文件" in only["recommendations"][0]
    broken = res.findings_by_asset[items[3].asset.asset_id]
    assert broken[0]["status"] == "not_detectable" and "无法按已知结构解析" in broken[0]["missing_evidence"][0]
    unknown = res.findings_by_asset[items[4].asset.asset_id]
    assert "不是可识别的 After Effects 工程或图形模板" in unknown[0]["missing_evidence"][0]
    assert res.errors == [] and res.failed_asset_ids == []


def test_locked_graphics_file_is_a_fact_to_report_not_a_failed_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "library"
    root.mkdir()
    locked = root / "open.aep"
    locked.write_bytes(_aep(_ae_dictionary(["BritannicBold", "Myriad-Roman"], [("Text Layer\r", 0, 185.0, False, False)])))
    items = [_item(locked, root)]
    real_open = Path.open

    def refusing_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == "open.aep":  # saved and kept open in After Effects
            raise PermissionError(13, "The file is in use by another process")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", refusing_open)
    res = EditingProjectInspectionDetector().detect_workspace(items, _ctx(root, tmp_path))
    (finding,) = res.findings_by_asset[items[0].asset.asset_id]
    assert (finding["method"], finding["status"], finding["risk"]) == (
        "editing_project_unreadable_project", "not_detectable", "not_assessable",
    )
    assert "无法读取" in finding["missing_evidence"][0] and "占用" in finding["missing_evidence"][0]
    assert "关闭正在使用该文件的 After Effects" in finding["recommendations"][0]
    assert res.raw["projects"][0]["parse_status"] == "read_error"
    assert res.errors == [] and res.failed_asset_ids == []


def test_text_on_no_timeline_lists_its_fonts_without_raising_the_font_finding(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    (root / "proj").mkdir(parents=True)
    # A title that sits in the bin and on no sequence never reaches the exported video, exactly like
    # bin-only footage: its fonts are listed, and nothing is asked of the user until it is placed.
    title = {"name": "SEATTLE", "file_path": "1414091855", "video": True, "importer_prefs": _b64(_legacy_title(_TITLE_XML))}
    project = root / "proj" / "bin_only.prproj"
    project.write_bytes(gzip.compress(_premiere_xml([title], timeline=False).encode("utf-8")))
    assert parse_project_file(project).texts == []  # not passed on for text checks either
    item = _item(project, root)
    res = EditingProjectInspectionDetector().detect_workspace([item], _ctx(root, tmp_path))
    (finding,) = [f for f in res.findings_by_asset[item.asset.asset_id] if f["method"] == "editing_project_font_reference"]
    assert finding["risk"] == "low"  # although the title uses Arial, a font the dictionary flags
    evidence = finding["evidence"]
    assert (evidence["commercial_risk_fonts"], evidence["other_fonts"]) == ([], [])
    assert evidence["unused_fonts"] == ["Adobe Garamond Pro", "Arial"]
    assert "未上时间轴的标题或文字使用了 2 种字体（Adobe Garamond Pro、Arial）" in finding["missing_evidence"][0]
    assert all(usage["on_timeline"] is False for usage in evidence["font_usages"])
    assert res.derived_assets == []

    # A draft keeps the text that no segment uses any more; it is treated the same way.
    orphan = {
        "id": "txt-orphan", "type": "text", "font_name": "KaiTi",
        "content": json.dumps(
            {"text": "已经删掉但草稿里还留着的一段文字。", "styles": [{"font": {"id": "", "path": ""}}]},
            ensure_ascii=False,
        ),
    }
    draft_root = tmp_path / "draft"

    def scan_draft(payload: dict) -> dict:
        path = _write_draft(draft_root, payload)
        draft_item = _item(path, draft_root)
        result = EditingProjectInspectionDetector().detect_workspace([draft_item], _ctx(draft_root, tmp_path))
        assert result.errors == []
        (font_finding,) = [
            f for f in result.findings_by_asset[draft_item.asset.asset_id]
            if f["method"] == "editing_project_font_reference"
        ]
        return font_finding

    leftover_only = _jianying_draft(draft_root)
    leftover_only["materials"]["texts"] = [orphan]
    leftover_only["tracks"] = [track for track in leftover_only["tracks"] if track["id"] != "t-text"]
    finding = scan_draft(leftover_only)
    assert (finding["risk"], finding["evidence"]["unused_fonts"], finding["evidence"]["commercial_risk_fonts"]) == (
        "low", ["KaiTi"], [],
    )
    assert "剪入时间轴后须核对授权" in finding["missing_evidence"][0]

    # Next to text that is on the timeline, the leftover is an extra line on the usual finding.
    both = _jianying_draft(draft_root)
    both["materials"]["texts"].append(orphan)
    finding = scan_draft(both)
    assert finding["risk"] == "medium" and finding["evidence"]["commercial_risk_fonts"] == ["Microsoft YaHei"]
    assert finding["evidence"]["unused_fonts"] == ["KaiTi"]
    assert any("未上时间轴的标题或文字使用了 1 种字体（KaiTi）" in line for line in finding["missing_evidence"])


def test_project_without_any_timeline_marks_its_media_as_unused(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    outside = tmp_path / "elsewhere"
    (root / "proj").mkdir(parents=True)
    outside.mkdir()
    (outside / "a.mp4").write_bytes(b"\x00" * 8)
    media = str(outside / "a.mp4")
    project = root / "proj" / "demo.prproj"

    # No sequence at all: nothing in the project can be on a timeline, so the clip is known to be unused.
    project.write_bytes(gzip.compress(_premiere_xml([{"name": "a.mp4", "file_path": media, "video": True}], timeline=False).encode("utf-8")))
    assert parse_project_file(project).references[0].used_on_timeline is False
    item = _item(project, root)
    res = EditingProjectInspectionDetector().detect_workspace([item], _ctx(root, tmp_path))
    (row,) = res.raw["projects"][0]["references"]
    assert (row["status"], row["status_text"]) == ("skipped", "未上时间轴，未检测（在扫描根目录之外）")
    assert not [f for f in res.findings_by_asset[item.asset.asset_id] if f["method"] == "editing_project_unread_media"]

    # A sequence that exists but holds no recognisable clip says nothing: the layout may simply be unknown.
    empty = root / "proj" / "empty.prproj"
    empty.write_bytes(gzip.compress(_premiere_xml([{"name": "a.mp4", "file_path": media, "video": True}]).encode("utf-8")))
    assert parse_project_file(empty).references[0].used_on_timeline is None
