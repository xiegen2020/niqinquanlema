from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from unittest.mock import patch
import wave
import zipfile

import pytest

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from rights_precheck import cli, report_bundle
from rights_precheck.detectors.article_extract import ArticleInspectionDetector
from rights_precheck.detectors.audio_inspect import AudioInspectionDetector
from rights_precheck.detectors.base import RunContext
from rights_precheck.detectors.editing_project_inspect import (
    XML_CHUNK_BYTES,
    EditingProjectInspectionDetector,
    classify_reference,
    parse_project_file,
    reference_kind,
)
from rights_precheck.detectors.font_inspect import FontInspectionDetector
from rights_precheck.detectors.registry import TOPOLOGICAL_ORDER, resolve_detectors
from rights_precheck.engine import ScanEngine
from rights_precheck.inventory import Asset, InventoryItem, guess_mime, kind_for, sha256_file
from rights_precheck.models import UsageContext, make_asset_id
from rights_precheck.report_bundle import _METHOD_LABELS
from rights_precheck.rights_taxonomy import infer_rights_implicated

_TICKS_PER_SECOND = 254_016_000_000


def _locked_draft_bytes(size: int) -> bytes:
    """What an encrypted draft looks like from outside: no header and no readable structure. Deterministic,
    because random bytes start with ``{`` once in 256 runs and would then be read as broken JSON."""
    return bytes((seed * 7919 + 13) % 256 for seed in range(size))


_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d4944415478da63f8ffff"
    "3f0300050001ff5ac2ae0000000049454e44ae426082"
)
_ALL_METHODS = (
    "editing_project_inventory",
    "editing_project_missing_media",
    "editing_project_unread_media",
    "editing_project_timeline_audio",
    "editing_project_library_assets",
    "editing_project_font_reference",
    "editing_project_unreadable_project",
)


# ---------------------------------------------------------------------------
# Fixtures: minimal synthetic projects built in tmp_path (no editing software, no ffmpeg)
# ---------------------------------------------------------------------------


def _xml_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


_PREMIERE_TRACKS = (("V1", 0), ("V3", 2), ("A1", 0))  # label -> Track Index exactly as Premiere writes it; V2 is missing on purpose
_PREMIERE_MEDIA_TYPE = {"audio": "80b8e3d5-6dca-4195-aefb-cb5f407ab009", "video": "228cda18-3625-4d2d-951e-348879e4ed93"}


def _premiere_xml(
    medias: list[dict], *, legacy: bool = False, extra: str = "", data_track: str = "", text_components: str = "",
    timeline: bool = True,
) -> str:
    """Root-level object graph in the layout Premiere writes (checked against real .prproj files):
    Sequence -> inline TrackGroups -> *TrackGroup -> *ClipTrack -> TrackItem -> SubClip -> Clip -> MediaSource -> Media.
    ``legacy`` points at the tracks by ObjectID, as files saved by older versions do. ``extra`` adds
    root-level objects, ``text_components`` a component chain for clips that carry ``component_chain``,
    and ``data_track`` the inside of a caption (data) track group. ``timeline`` False writes a project
    whose media sit in the bin only, without any sequence, as a project that was never edited does."""
    parts: list[str] = []
    track_items: dict[str, list[str]] = {label: [] for label, _ in _PREMIERE_TRACKS}
    next_id = 1000
    for index, spec in enumerate(medias):
        if not timeline:
            spec = {**spec, "track": None}
        uid = f"11111111-2222-3333-4444-{index:012d}"
        title = _xml_escape(spec.get("name", "clip"))
        parts.append('<Media ObjectUID="%s" ClassID="7a5c103e" Version="25">' % uid)
        parts.append('<VideoStream ObjectRef="901"/>' if spec.get("video") else '<AudioStream ObjectRef="902"/>')
        for tag, key in (
            ("RelativePath", "relative"), ("FilePath", "file_path"), ("ActualMediaFilePath", "actual"),
            ("OriginalMediaFilePath", "original"), ("ProxyMediaFilePath", "proxy"),
        ):
            if spec.get(key) is not None:
                parts.append(f"<{tag}>{_xml_escape(str(spec[key]))}</{tag}>")
        for number, location in enumerate(spec.get("history") or []):
            parts.append(f"<MediaFileHistory{number}>{_xml_escape(str(location))}</MediaFileHistory{number}>")
        parts.append(f"<Title>{title}</Title>")
        if spec.get("adjustment"):
            parts.append("<AdjustmentLayer>true</AdjustmentLayer>")
        if spec.get("infinite"):
            parts.append("<Infinite>true</Infinite>")
        if spec.get("importer_prefs") is not None:
            parts.append(f'<ImporterPrefs Version="2">{spec["importer_prefs"]}</ImporterPrefs>')
        parts.append("</Media>")
        track = spec.get("track")
        if not track:
            continue
        item_id, sub_id, clip_id, source_id = (next_id + offset for offset in (1, 2, 3, 4))
        next_id += 4
        source_tag, clip_tag, item_tag = (
            ("VideoMediaSource", "VideoClip", "VideoClipTrackItem") if track.startswith("V")
            else ("AudioMediaSource", "AudioClip", "AudioClipTrackItem")
        )
        parts.append(
            f'<{source_tag} ObjectID="{source_id}" Version="2"><OriginalDuration>254016000000000</OriginalDuration>'
            f'<MediaSource Version="3"><Content Version="10"/><Media ObjectURef="{uid}"/></MediaSource></{source_tag}>'
        )
        parts.append(
            f'<{clip_tag} ObjectID="{clip_id}" Version="11"><Clip Version="18">'
            f'<Source ObjectRef="{source_id}"/><InPoint>{spec.get("in_ticks", 0)}</InPoint>'
            f"<OutPoint>254016000000000</OutPoint></Clip></{clip_tag}>"
        )
        parts.append(
            f'<SubClip ObjectID="{sub_id}" Version="5"><Clip ObjectRef="{clip_id}"/>'
            f'<MasterClip ObjectURef="dddddddd-0000-0000-0000-{index:012d}"/><Name>{title}</Name></SubClip>'
        )
        parts.append(
            f'<{item_tag} ObjectID="{item_id}" Version="5"><ClipTrackItem Version="6">'
            f'<ComponentOwner Version="1"><Components ObjectRef="{spec.get("component_chain", 900)}"/></ComponentOwner>'
            f'<TrackItem Version="3"><Start>{spec.get("start_ticks", 0)}</Start>'
            f'<End>{spec.get("end_ticks", 0)}</End></TrackItem>'
            f'<SubClip ObjectRef="{sub_id}"/></ClipTrackItem></{item_tag}>'
        )
        track_items[track].append(f'<TrackItem Index="{len(track_items[track])}" ObjectRef="{item_id}"/>')

    if timeline:
        _append_timeline(parts, track_items, legacy=legacy, data_track=data_track)
    parts.append(text_components)
    parts.append(extra)
    # A nested decoy reusing the video track group's ObjectID: only root children may be indexed.
    parts.append(
        '<Project ObjectUID="proj" Version="31"><Properties><Property Name="Layout">'
        '<TimecodeColumn ObjectID="444"><Start>9</Start></TimecodeColumn>'
        "</Property></Properties></Project>"
    )
    return '<?xml version="1.0" encoding="UTF-8" ?>\n<PremiereData Version="3">' + "".join(parts) + "</PremiereData>"


def _append_timeline(parts: list[str], track_items: dict[str, list[str]], *, legacy: bool, data_track: str) -> None:
    """Track groups and the sequence that owns them."""
    link = "ObjectRef" if legacy else "ObjectURef"
    members: dict[str, str] = {}
    for number, (label, index) in enumerate(_PREMIERE_TRACKS):
        tag = "VideoClipTrack" if label.startswith("V") else "AudioClipTrack"
        track_uid = f"bbbbbbbb-0000-0000-0000-{number:012d}"
        identity, reference = (
            (f'ObjectID="{800 + number}"', str(800 + number)) if legacy else (f'ObjectUID="{track_uid}"', track_uid)
        )
        members[label] = f'<Track Index="{index}" {link}="{reference}"/>'
        parts.append(
            f'<{tag} {identity} Version="1"><ClipTrack Version="2"><Track Version="3">'
            f'<Index>{index}</Index></Track>'
            '<ClipItems Version="3"><TrackItems Version="1">' + "".join(track_items[label]) +
            f"</TrackItems></ClipItems></ClipTrack></{tag}>"
        )
    parts.append(
        '<AudioTrackGroup ObjectID="443" ClassID="9b9238b9" Version="6"><TrackGroup Version="1">'
        f'<Tracks Version="1">{members["A1"]}</Tracks><FrameRate>5292000</FrameRate></TrackGroup>'
        '<MasterTrack ObjectRef="488"/></AudioTrackGroup>'
    )
    parts.append(
        '<VideoTrackGroup ObjectID="444" ClassID="9e9abf7a" Version="9"><TrackGroup Version="1">'
        f'<Tracks Version="1">{members["V1"]}{members["V3"]}</Tracks><FrameRate>10160640000</FrameRate></TrackGroup>'
        "<FrameRect>0,0,1280,720</FrameRect></VideoTrackGroup>"
    )
    sequence = 'ObjectID="5000"' if legacy else 'ObjectUID="cccccccc-0000-0000-0000-000000000005"'
    data_group = (
        '<TrackGroup Version="1" Index="2"><First>caption-track-type</First><Second ObjectRef="445"/></TrackGroup>'
        if data_track else ""
    )
    if data_track:
        parts.append(
            '<DataTrackGroup ObjectID="445" ClassID="b714b71d" Version="4">'
            f'<TrackGroup Version="1">{data_track}</TrackGroup></DataTrackGroup>'
        )
    parts.append(
        f'<Sequence {sequence} ClassID="6a15d903" Version="11"><TrackGroups Version="1">'
        f'<TrackGroup Version="1" Index="0"><First>{_PREMIERE_MEDIA_TYPE["audio"]}</First><Second ObjectRef="443"/></TrackGroup>'
        f'<TrackGroup Version="1" Index="1"><First>{_PREMIERE_MEDIA_TYPE["video"]}</First><Second ObjectRef="444"/></TrackGroup>'
        f"{data_group}</TrackGroups><ID>7</ID><Name>主序列</Name></Sequence>"
    )


def _segment(
    material_id: str, start_us: int, duration_us: int, source_start_us: int = 0, companions: tuple[str, ...] = (),
) -> dict:
    return {
        "material_id": material_id,
        "target_timerange": {"start": start_us, "duration": duration_us},
        "source_timerange": {"start": source_start_us, "duration": duration_us},
        "extra_material_refs": list(companions),
    }


def _jianying_draft(root: Path, *, extra_materials: dict | None = None) -> dict:
    video = root / "footage" / "a.mp4"
    photo = root / "footage" / "poster.png"
    bgm = root / "audio" / "bgm.mp3"
    return {
        "id": "draft-1",
        "name": "产品宣传片",
        "duration": 12_000_000,
        "fps": 30.0,
        "platform": {"app_source": "lv", "app_version": "5.9.0", "os": "windows"},
        "materials": {
            "videos": [
                {"id": "vid-1", "type": "video", "material_name": "a.mp4", "path": str(video), "duration": 8_000_000},
                {"id": "img-1", "type": "photo", "material_name": "poster.png", "path": str(photo), "duration": 10_800_000_000},
            ],
            "audios": [
                {"id": "aud-1", "type": "music", "name": "bgm.mp3", "path": str(bgm), "music_id": "", "category_name": "local"},
                {
                    "id": "aud-2", "type": "music", "name": "库内曲目", "path": str(root.parent / "cache" / "lib_track.mp3"),
                    "music_id": "7239400000000000000", "resource_id": "", "category_name": "music",
                },
            ],
            "texts": [
                {
                    "id": "txt-1", "type": "text", "font_name": "Microsoft YaHei",
                    "content": json.dumps({
                        "text": "这是一段需要核对出处的字幕文案，共二十余字。",
                        "styles": [{"range": [0, 21], "font": {"id": "SM4AAA0", "path": ""}, "size": 18.0}],
                    }, ensure_ascii=False),
                }
            ],
            "video_effects": [{"id": "eff-1", "type": "video_effect", "name": "VHS", "effect_id": "10001", "resource_id": ""}],
            "transitions": [{"id": "tr-1", "type": "transition", "name": "Dissolve", "effect_id": "10000", "resource_id": "r-dissolve"}],
            "stickers": [
                {"id": "stk-1", "type": "sticker", "name": "used sticker", "resource_id": "r-sticker-1"},
                {"id": "stk-2", "type": "sticker", "name": "unused sticker", "resource_id": "r-sticker-2"},
            ],
            **(extra_materials or {}),
        },
        "tracks": [
            {"id": "t-video", "type": "video", "segments": [_segment("vid-1", 0, 8_000_000, 1_000_000, companions=("tr-1",))]},
            {"id": "t-audio", "type": "audio", "segments": [_segment("aud-1", 0, 12_000_000), _segment("aud-2", 8_000_000, 4_000_000)]},
            {"id": "t-text", "type": "text", "segments": [_segment("txt-1", 0, 3_000_000)]},
            {"id": "t-effect", "type": "effect", "segments": [_segment("eff-1", 0, 8_000_000)]},
            {"id": "t-sticker", "type": "sticker", "segments": [_segment("stk-1", 0, 2_000_000)]},
        ],
    }


def _write_draft(root: Path, payload: dict) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for relative in ("footage/a.mp4", "footage/poster.png", "audio/bgm.mp3"):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(_PNG if target.suffix == ".png" else b"\x00" * 16)
    path = root / "draft_content.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


def _fcpxml(root: Path) -> str:
    """An export in the shape Final Cut writes (checked against 66 real files): compound-clip and multicam
    definitions precede the media they use, titles and captions carry their wording in a nested text-style,
    and the browser holds clips that never reach the timeline."""
    def uri(relative: str) -> str:
        return (root / relative).as_uri()

    def asset(asset_id: str, name: str, audio: bool = True) -> str:
        sources = ' audioSources="1" audioChannels="2"' if audio else ""
        return (
            f'<asset id="{asset_id}" name="{name}" start="0s" duration="10s" hasVideo="1" format="r1"'
            f'{sources} videoSources="1">\n      <media-rep kind="original-media" src="{uri(name)}"/>\n    </asset>'
        )

    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE fcpxml>
<fcpxml version="1.11">
  <resources>
    <format id="r1" name="FFVideoFormat1080p30" frameDuration="1/30s" width="1920" height="1080"/>
    <media id="r10" name="开场复合片段" start="0s" duration="6s" format="r1">
      <sequence format="r1"><spine>
        <asset-clip name="a.mp4" ref="r2" lane="1" offset="2s" duration="4s" start="0s"/>
      </spine></sequence>
    </media>
    <media id="r11" name="双机位" start="0s" duration="8s" format="r1">
      <multicam>
        <mc-angle name="A"><asset-clip name="cam_a.mp4" ref="r20" offset="0s" duration="8s"/></mc-angle>
        <mc-angle name="B"><asset-clip name="cam_b.mp4" ref="r21" offset="0s" duration="8s"/></mc-angle>
      </multicam>
    </media>
    <media id="r12" name="未使用的复合片段" start="0s" duration="3s" format="r1">
      <sequence format="r1"><spine>
        <asset-clip name="spare.mp4" ref="r22" offset="0s" duration="3s"/>
      </spine></sequence>
    </media>
    {asset("r2", "a.mp4")}
    <asset id="r3" name="song.mp3" start="0s" duration="180s" hasVideo="0" format="r1" audioSources="1" audioChannels="2">
      <media-rep sig="abc" kind="original-media" src="{uri('song.mp3')}"/>
    </asset>
    {asset("r4", "poster.png", audio=False)}
    <asset id="r8" name="remote.mp4" hasVideo="1">
      <media-rep kind="original-media" src="https://media.example.com/remote.mp4"/>
    </asset>
    <asset id="r9" name="unc.mp4" hasVideo="1">
      <media-rep kind="original-media" src="file://fileserver/share/unc.mp4"/>
    </asset>
    {asset("r20", "cam_a.mp4")}{asset("r21", "cam_b.mp4")}{asset("r22", "spare.mp4")}{asset("r30", "interview.mp4")}
    <effect id="r5" name="Cross Dissolve" uid=".../Transitions/Cross Dissolve.motr"/>
    <effect id="r6" name="Basic Title" uid=".../Titles/Basic Title.motn"/>
    <font id="r7" name="Helvetica Neue" path="/Library/Fonts/HelveticaNeue.ttc"/>
  </resources>
  <library location="file:///Users/example/Movies/Untitled.fcpbundle/">
    <event name="宣传素材">
      <clip name="poster.png" ref="r4" start="0s" duration="4s"/>
      <project name="宣传片" modificationDate="2026-12-01">
        <sequence format="r1" duration="32s" tcStart="0s">
          <spine lane="-1">
            <asset-clip name="a.mp4" ref="r2" offset="0s" duration="4s" start="1s"/>
            <gap name="Gap" offset="4s" duration="1s" start="0s"/>
            <asset-clip name="a.mp4" ref="r2" offset="5s" duration="5s" start="3600/30s"/>
            <asset-clip name="开场复合片段" ref="r10" offset="10s" duration="6s" start="0s"/>
            <mc-clip name="双机位" ref="r11" offset="16s" duration="8s" start="0s"/>
            <audio lane="1" offset="0s" ref="r3" srcStart="30s" duration="10s"/>
            <title ref="r6" name="Basic Title" lane="2" offset="0s" duration="4s" start="0s">
              <text><text-style ref="ts1">标题文字 Title</text-style></text>
              <text-style-def token="ts1"><text-style font="PingFang SC" fontSize="62"/></text-style-def>
            </title>
            <asset-clip name="interview.mp4" ref="r30" offset="26s" duration="6s" start="0s">
              <caption lane="1" offset="0s" duration="2s" start="0s">
                <text><text-style ref="ts2">字幕第一句</text-style></text>
              </caption>
              <caption lane="1" offset="2s" duration="2s" start="0s">
                <text><text-style ref="ts3">字幕第二句</text-style></text>
              </caption>
            </asset-clip>
            <transition position="4s" start="0s" duration="1s"><effect ref="r5"/></transition>
          </spine>
        </sequence>
      </project>
    </event>
  </library>
</fcpxml>
"""


_FCPX_MEDIA = ("a.mp4", "song.mp3", "cam_a.mp4", "cam_b.mp4", "spare.mp4", "interview.mp4")


def _mlt(root: Path, media_dir: Path) -> str:
    """A Shotcut project as Shotcut writes it (checked against real files): the bin holds one copy of every
    clip, each timeline clip is its own producer behind a transform service, and the black background is a
    colour literal rather than a file."""
    def service(tag: str, ident: str, name: str, resource: str, caption: str | None = None) -> str:
        extra = f'<property name="shotcut:caption">{_xml_escape(caption)}</property>' if caption else ""
        return (
            f'  <{tag} id="{ident}" out="00:00:09.973">'
            f'<property name="resource">{_xml_escape(resource)}</property>'
            f'<property name="mlt_service">{name}</property>{extra}</{tag}>\n'
        )

    clip = service("chain", "chain0", "avformat-novalidate", "clip.mp4", "clip.mp4")
    song = service("chain", "chain1", "avformat-novalidate", str(root / "song.mp3"), "song.mp3")
    logo = service("producer", "producer9", "qimage", str(media_dir / "logo.png"), "logo.png")
    return f"""<?xml version="1.0" standalone="no"?>
<mlt LC_NUMERIC="C" version="7.24.0" title="Shotcut version 24.11.17" producer="main_bin" root="{_xml_escape(str(media_dir))}">
  <profile width="1920" height="1080" frame_rate_num="30" frame_rate_den="1"/>
{clip}{song}{logo}  <producer id="black" in="00:00:00.000" out="00:00:09.967">
    <property name="mlt_service">color</property><property name="resource">0</property>
  </producer>
  <playlist id="main_bin"><property name="xml_retain">1</property>
    <entry producer="chain0" in="00:00:00.000" out="00:00:09.973"/><entry producer="chain1" in="00:00:00.000" out="00:03:00.000"/>
    <entry producer="producer9" in="00:00:00.000" out="00:00:09.967"/>
  </playlist>
  <playlist id="background"><entry producer="black" in="00:00:00.000" out="00:00:09.967"/></playlist>
  <chain id="chain2" out="00:00:09.973"><property name="resource">clip.mp4</property><property name="mlt_service">qtblend</property></chain>
  <chain id="chain3" out="00:00:09.973"><property name="resource">clip.mp4</property><property name="mlt_service">affine</property></chain>
  <producer id="producer4" out="00:00:09.967"><property name="resource">{_xml_escape(str(media_dir / 'logo.png'))}</property><property name="mlt_service">timer</property></producer>
  <producer id="producer5" out="00:00:09.967"><property name="resource">#ff5500ff</property><property name="mlt_service">brightness</property></producer>
  <producer id="producer2" in="00:00:00.000" out="00:00:03.000">
    <property name="mlt_service">dynamictext</property><property name="argument">字幕文字内容 test</property>
    <property name="family">Source Han Sans</property><property name="size">48</property>
  </producer>
  <playlist id="playlist0"><property name="shotcut:video">1</property><property name="shotcut:name">V1</property>
    <entry producer="chain2" in="00:00:00.000" out="00:00:03.967"/>
    <blank length="00:00:01.000"/>
    <entry producer="chain3" in="00:00:01.000" out="00:00:02.967"/>
  </playlist>
  <playlist id="playlist1"><property name="shotcut:audio">1</property><property name="shotcut:name">A1</property><entry producer="chain1" in="00:00:00.000" out="00:00:02.967"/></playlist>
  <playlist id="playlist2"><property name="shotcut:name">V2</property><entry producer="producer2" in="00:00:00.000" out="00:00:02.967"/></playlist>
  <playlist id="playlist3"><property name="shotcut:name">V3</property><entry producer="producer4" in="00:00:00.000" out="00:00:02.967"/><entry producer="producer5" in="00:00:00.000" out="00:00:01.967"/></playlist>
  <tractor id="tractor0" in="00:00:00.000" out="00:00:06.967">
    <property name="shotcut">1</property>
    <track producer="background"/><track producer="playlist0"/><track producer="playlist1" hide="video"/><track producer="playlist2"/><track producer="playlist3"/>
  </tractor>
</mlt>
"""


def _kdenlive(root: Path) -> str:
    """A Kdenlive project in the shape of the KDE test-suite files: the flagged project tractor nests a
    sequence tractor, whose tracks are tractors of their own around one playlist each."""
    def chain(ident: str, resource: str) -> str:
        return f'  <chain id="{ident}" out="00:00:10.000"><property name="resource">{_xml_escape(resource)}</property><property name="mlt_service">qtblend</property></chain>\n'

    return f"""<?xml version='1.0' encoding='utf-8'?>
<mlt LC_NUMERIC="C" producer="main_bin" version="7.43.0" root="">
  <profile frame_rate_num="25" frame_rate_den="1" width="1920" height="1080"/>
{chain("chain0", "footage/a.mp4")}{chain("chain1", "footage/b.mp4")}{chain("chain2", "voice/narration.ogg")}  <producer id="producer0" in="00:00:00.000" out="00:00:05.000">
    <property name="mlt_service">color</property><property name="resource">black</property>
  </producer>
  <producer id="producer3" in="00:00:00.000" out="00:00:04.960">
    <property name="resource">footage/stock_flags.mp4</property><property name="mlt_service">qtblend</property>
    <property name="kdenlive:id">4</property>
  </producer>
  <playlist id="playlist0">
    <entry producer="chain0" in="00:00:00.000" out="00:00:00.960"/>
    <blank length="00:00:01.000"/>
    <entry producer="chain1" in="00:00:01.000" out="00:00:02.960"/>
  </playlist>
  <playlist id="playlist1"/>
  <tractor id="tractor0" in="00:00:00.000" out="00:00:04.000">
    <property name="kdenlive:sequenceproperties.hasVideo">1</property>
    <track producer="playlist0" hide="audio"/><track producer="playlist1" hide="audio"/>
    <transition id="transition0"><property name="mlt_service">mix</property></transition>
  </tractor>
  <playlist id="playlist2"><property name="kdenlive:audio_track">1</property>
    <entry producer="chain2" in="00:00:00.000" out="00:00:03.960"/>
  </playlist>
  <tractor id="tractor3" in="00:00:00.000" out="00:00:04.000"><property name="kdenlive:audio_track">1</property><track producer="playlist2" hide="video"/></tractor>
  <playlist id="main_bin"><property name="xml_retain">1</property>
    <entry producer="chain0" in="00:00:00.000" out="00:00:10.000"/>
    <entry producer="producer3" in="00:00:00.000" out="00:00:10.000"/>
  </playlist>
  <tractor id="tractor1" in="00:00:00.000" out="00:00:04.000">
    <property name="kdenlive:sequenceproperties.hasVideo">1</property>
    <track producer="producer0"/><track producer="tractor0"/><track producer="tractor3"/>
    <transition id="transition1"><property name="mlt_service">frei0r.cairoblend</property></transition>
  </tractor>
  <tractor id="tractor2" in="00:00:00.000" out="00:00:04.000">
    <property name="kdenlive:projectTractor">1</property>
    <track producer="tractor1"/>
  </tractor>
</mlt>
"""


def _minimal_ttf(family: str, manufacturer: str, copyright_text: str) -> bytes:
    """Minimal SFNT with a `name` table, enough for the stdlib font parser to read foundry metadata."""
    records = [
        (0, copyright_text.encode("utf-16-be")),
        (1, family.encode("utf-16-be")),
        (4, family.encode("utf-16-be")),
        (8, manufacturer.encode("utf-16-be")),
    ]

    def checksum(data: bytes) -> int:
        padded = data + b"\x00" * ((4 - len(data) % 4) % 4)
        return sum(struct.unpack(">I", padded[i:i + 4])[0] for i in range(0, len(padded), 4)) & 0xFFFFFFFF

    storage = b"".join(raw for _, raw in records)
    offsets, cursor = [], 0
    for _, raw in records:
        offsets.append(cursor)
        cursor += len(raw)
    name_table = struct.pack(">HHH", 0, len(records), 6 + 12 * len(records))
    name_table += b"".join(
        struct.pack(">HHHHHH", 3, 1, 0x0409, name_id, len(raw), offset)
        for (name_id, raw), offset in zip(records, offsets)
    )
    name_table += storage
    entry_selector = 0
    offset_table = struct.pack(">4sHHHH", b"\x00\x01\x00\x00", 1, 16, entry_selector, 0)
    directory = struct.pack(">4sIII", b"name", checksum(name_table), 12 + 16, len(name_table))
    return offset_table + directory + name_table


def _item(path: Path, root: Path) -> InventoryItem:
    content_id = "sha256:" + sha256_file(path)
    relative = path.relative_to(root).as_posix()
    mime = guess_mime(path)
    asset = Asset(
        asset_id=make_asset_id(relative, None, content_id),
        content_id=content_id,
        kind=kind_for(path, mime),
        path=relative,
        mime=mime,
        size=path.stat().st_size,
        source_path=relative,
    )
    return InventoryItem(asset=asset, absolute_path=path)


def _ctx(root: Path, tmp_path: Path, **overrides) -> RunContext:
    values = {
        "usage": UsageContext(),
        "input_root": root,
        "work_dir": tmp_path / "work",
        "derived_dir": tmp_path / "derived",
        "network_allowed": False,
    }
    values.update(overrides)
    return RunContext(**values)


def _by_path(res, path: Path) -> dict:
    (raw,) = res.raw["projects"]
    return next(row for row in raw["references"] if row["path"].replace("\\", "/").endswith(path.name))


# ---------------------------------------------------------------------------
# Inventory, registry and parsers
# ---------------------------------------------------------------------------


def test_inventory_classifies_editing_projects_without_touching_other_json(tmp_path: Path) -> None:
    for name in (
        "demo.prproj", "demo.fcpxml", "demo.kdenlive", "demo.mlt", "demo.aep", "demo.mogrt", "demo.aegraphic",
        "demo.veg", "demo.drp", "draft_content.json", "draft_info.json",
    ):
        path = tmp_path / name
        path.write_bytes(b"x")
        assert kind_for(path, guess_mime(path)) == "editing_project", name
    for name in ("draft_meta_info.json", "package.json", "notes.xml", "report.mlt.bak"):
        path = tmp_path / name
        path.write_bytes(b"x")
        assert kind_for(path, guess_mime(path)) != "editing_project", name
    assert guess_mime(tmp_path / "demo.fcpxml") == "application/xml"
    assert reference_kind("a.MXF") == "video"
    assert reference_kind("b.caf") == "audio"
    assert reference_kind("c.r3d") == "unsupported_media"
    assert reference_kind("d.psd") == "photoshop"
    assert reference_kind("d.psb") == "photoshop"


def test_registry_runs_project_unpacker_first_and_keeps_alias_contracts() -> None:
    assert TOPOLOGICAL_ORDER[:2] == ("editing_project_inspect", "video_pipeline")
    for spec in ("auto", "all", "video"):
        ids = [detector.detector_id for detector in resolve_detectors(spec)[0]]
        assert ids[0] == "editing_project_inspect", spec
        assert ids[-2:] == ["font_inspect", "screen_font_inspect"], spec
    assert [detector.detector_id for detector in resolve_detectors("editing_project")[0]] == [
        "editing_project_inspect"
    ]
    assert resolve_detectors("editing_project")[0][0].follow_project_media is False
    assert resolve_detectors("video", follow_project_media=True)[0][0].follow_project_media is True


def test_premiere_graph_resolves_timeline_media_and_skips_generated(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    for relative in ("footage/a.mp4", "footage/bgm.mp3", "footage/unused.wav", "footage/cutaway.mp4"):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"\x00" * 8)
    (root / "frame.png").write_bytes(_PNG)
    project = root / "demo.prproj"
    project.write_bytes(gzip.compress(_premiere_xml([
        {
            "name": "a.mp4", "file_path": str(root / "footage" / "a.mp4"), "relative": ".\\footage\\a.mp4",
            "video": True, "track": "V1", "end_ticks": _TICKS_PER_SECOND * 4, "in_ticks": _TICKS_PER_SECOND * 2,
        },
        {"name": "bgm.mp3", "file_path": str(root / "footage" / "bgm.mp3"), "audio": True, "track": "A1", "end_ticks": _TICKS_PER_SECOND * 12},
        {"name": "frame.png", "file_path": str(root / "frame.png"), "video": True, "infinite": True, "track": "V1", "start_ticks": _TICKS_PER_SECOND * 4, "end_ticks": _TICKS_PER_SECOND * 6},
        {"name": "cutaway.mp4", "file_path": str(root / "footage" / "cutaway.mp4"), "video": True, "track": "V3", "start_ticks": _TICKS_PER_SECOND * 6, "end_ticks": _TICKS_PER_SECOND * 8},
        {"name": "unused.wav", "file_path": str(root / "footage" / "unused.wav"), "audio": True},
        {"name": "Black Video", "file_path": "1112293707"},
        {"name": "调整图层", "file_path": str(root / "footage" / "adj.mp4"), "adjustment": True, "video": True},
    ]).encode("utf-8")))

    parsed = parse_project_file(project)
    assert (parsed.status, parsed.app, parsed.app_version) == ("ok", "premiere", "3")
    assert parsed.generated_count == 2
    refs = {ref.name: ref for ref in parsed.references}
    assert set(refs) == {"a.mp4", "bgm.mp3", "frame.png", "unused.wav", "cutaway.mp4"}
    assert (refs["a.mp4"].kind, refs["a.mp4"].role, refs["a.mp4"].used_on_timeline) == ("video", "footage", True)
    assert refs["a.mp4"].placements[0] == {
        "sequence": "主序列", "track": "V1", "start_ms": 0, "end_ms": 4000, "source_start_ms": 2000,
    }
    assert refs["bgm.mp3"].placements[0]["track"] == "A1"
    # The project has V1 and V3 but no V2: a clip is reported on the track's own index, not on its position in the file.
    assert refs["cutaway.mp4"].placements[0]["track"] == "V3"
    assert parsed.sequences == [{"name": "主序列", "video_tracks": 2, "audio_tracks": 1, "placed_clips": 4}]
    assert (refs["frame.png"].kind, refs["frame.png"].used_on_timeline) == ("image", True)
    assert refs["unused.wav"].used_on_timeline is False
    assert refs["a.mp4"].candidates == [str(root / "footage" / "a.mp4"), ".\\footage\\a.mp4"]

    item = _item(project, root)
    res = EditingProjectInspectionDetector().detect_workspace([item], _ctx(root, tmp_path))
    assert res.derived_assets == []  # in-root media is already in the inventory: no duplicate derived copies
    findings = res.findings_by_asset[item.asset.asset_id]
    assert [finding["method"] for finding in findings] == [
        "editing_project_inventory", "editing_project_timeline_audio",
    ]
    assert findings[0]["risk"] == "low"
    assert findings[0]["evidence"]["counts"] == {
        "scanned_in_root": 5, "derived": 0, "skipped": 0, "missing": 0, "unread": 0, "unsupported": 0,
    }
    assert findings[1]["evidence"]["timeline_audio_count"] == 1
    rows = {row["name"]: row for row in res.raw["projects"][0]["references"]}
    assert (rows["a.mp4"]["status"], rows["a.mp4"]["path"]) == ("scanned_in_root", "footage/a.mp4")


def test_premiere_prefers_relinked_path_and_falls_back_to_relative_alternate(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    (root / "footage").mkdir(parents=True)
    for name in ("a.mp4", "b.mp4", "c.mp4"):
        (root / "footage" / name).write_bytes(b"\x00" * 8)
    project = root / "moved.prproj"
    project.write_bytes(gzip.compress(_premiere_xml([
        {"name": "a.mp4", "file_path": "Z:\\old\\project\\footage\\a.mp4", "relative": ".\\footage\\a.mp4", "video": True, "track": "V1", "end_ticks": _TICKS_PER_SECOND},
        {"name": "b.mp4", "file_path": str(root / "footage" / "a.mp4"), "actual": str(root / "footage" / "b.mp4"), "video": True, "track": "V1"},
        # Neither the current location nor the first earlier one exists; the second earlier one still does.
        {
            "name": "c.mp4", "file_path": str(root / "gone" / "c.mp4"), "video": True, "track": "V3",
            "history": [str(root / "archive" / "2024" / "c.mp4"), str(root / "footage" / "c.mp4")],
        },
    ]).encode("utf-8")))

    refs = {ref.name: ref for ref in parse_project_file(project).references}
    assert refs["c.mp4"].candidates == [
        str(root / "gone" / "c.mp4"), str(root / "archive" / "2024" / "c.mp4"), str(root / "footage" / "c.mp4"),
    ]
    res = EditingProjectInspectionDetector().detect_workspace([_item(project, root)], _ctx(root, tmp_path))
    rows = {row["name"]: row for row in res.raw["projects"][0]["references"]}
    # The stale absolute path of a moved project yields to the relative one that still resolves.
    assert (rows["a.mp4"]["status"], rows["a.mp4"]["path"]) == ("scanned_in_root", "footage/a.mp4")
    # ActualMediaFilePath (the relinked file) wins over FilePath.
    assert (rows["b.mp4"]["status"], rows["b.mp4"]["path"]) == ("scanned_in_root", "footage/b.mp4")
    assert (rows["c.mp4"]["status"], rows["c.mp4"]["path"]) == ("scanned_in_root", "footage/c.mp4")
    assert res.findings_by_asset[_item(project, root).asset.asset_id][0]["risk"] == "low"


def test_premiere_projects_from_older_versions_link_tracks_by_object_id(tmp_path: Path) -> None:
    root = tmp_path / "legacy"
    root.mkdir()
    specs = [
        {"name": "a.mp4", "file_path": str(root / "a.mp4"), "video": True, "track": "V1", "end_ticks": _TICKS_PER_SECOND},
        {"name": "tone.wav", "file_path": str(root / "tone.wav"), "audio": True, "track": "A1"},
    ]
    for spec in specs:
        Path(spec["file_path"]).write_bytes(b"\x00" * 8)
    for filename, legacy in (("current.prproj", False), ("saved-2015.prproj", True)):
        path = root / filename
        path.write_bytes(gzip.compress(_premiere_xml(specs, legacy=legacy).encode("utf-8")))
        refs = {ref.name: ref for ref in parse_project_file(path).references}
        assert (refs["a.mp4"].placements[0]["track"], refs["tone.wav"].placements[0]["track"]) == ("V1", "A1"), filename


def test_jianying_draft_classifies_materials_library_text_and_fonts(tmp_path: Path) -> None:
    root = tmp_path / "drafts" / "产品宣传片"
    draft = _write_draft(root, _jianying_draft(root))

    parsed = parse_project_file(draft)
    assert (parsed.status, parsed.app, parsed.app_version, parsed.project_name) == (
        "ok", "jianying", "5.9.0", "产品宣传片",
    )
    refs = {ref.name: ref for ref in parsed.references}
    assert refs["a.mp4"].placements[0] == {
        "sequence": "产品宣传片", "track": "video", "start_ms": 0, "end_ms": 8000, "source_start_ms": 1000,
    }
    assert (refs["poster.png"].kind, refs["poster.png"].role) == ("image", "photo")
    assert (refs["bgm.mp3"].role, refs["bgm.mp3"].origin) == ("music", "local")
    library_track = refs["库内曲目"]
    assert (library_track.role, library_track.origin, library_track.library_ids["music_id"]) == (
        "library_music", "library", "7239400000000000000",
    )
    assert library_track.placements[0]["start_ms"] == 8000
    assert parsed.font_names == ["Microsoft YaHei"]
    assert parsed.font_ids == ["SM4AAA0"]
    assert parsed.texts[0]["text"].startswith("这是一段需要核对出处的字幕文案")
    assert sorted(asset["label"] for asset in parsed.library_assets if asset["used_on_timeline"]) == sorted([
        "素材库音乐", "特效/滤镜", "转场", "贴纸",
    ])
    assert [asset["name"] for asset in parsed.library_assets if asset["used_on_timeline"] is False] == [
        "unused sticker",
    ]

    item = _item(draft, root)
    res = EditingProjectInspectionDetector().detect_workspace([item], _ctx(root, tmp_path))
    findings = res.findings_by_asset[item.asset.asset_id]
    assert [finding["method"] for finding in findings] == [
        "editing_project_inventory", "editing_project_unread_media", "editing_project_timeline_audio",
        "editing_project_library_assets", "editing_project_font_reference",
    ]
    rows = {row["name"]: row for row in res.raw["projects"][0]["references"]}
    # The cached library track lives outside the draft folder and is only listed without --follow-project-media.
    assert (rows["库内曲目"]["status"], rows["库内曲目"]["reason"]) == ("unread", "outside_root")
    assert findings[2]["evidence"]["timeline_audio_count"] == 1
    assert (findings[3]["evidence"]["music_count"], findings[3]["risk"]) == (1, "needs_evidence")
    assert findings[4]["risk"] == "medium"
    assert findings[4]["evidence"]["commercial_risk_fonts"] == ["Microsoft YaHei"]
    assert findings[4]["evidence"]["unmapped_font_ids"] == ["SM4AAA0"]
    (text_asset,) = [asset for asset in res.derived_assets if asset["kind"] == "text"]
    assert Path(text_asset["metadata"]["local_extracted_path"]).read_text(encoding="utf-8").startswith("这是一段")

    commercial = UsageContext(commercial_use="yes", distribution="public")
    evaluated = EditingProjectInspectionDetector().evaluate_with_context(res, commercial)
    library = next(f for f in evaluated.findings_by_asset[item.asset.asset_id] if f["method"] == "editing_project_library_assets")
    assert library["risk"] == "medium"
    assert "商用" in library["missing_evidence"][0]


def test_encrypted_corrupted_and_foreign_drafts_are_reported_never_raised(tmp_path: Path) -> None:
    root = tmp_path / "drafts"
    encrypted = root / "locked" / "draft_content.json"
    corrupted = root / "broken" / "draft_content.json"
    foreign = root / "other" / "draft_content.json"
    encrypted.parent.mkdir(parents=True)
    corrupted.parent.mkdir()
    foreign.parent.mkdir()
    encrypted.write_bytes(_locked_draft_bytes(4096))
    corrupted.write_bytes(b'{"name": "trunc')
    foreign.write_bytes(b'{"not": "a draft"}')
    items = [_item(path, root) for path in (encrypted, corrupted, foreign)]

    res = EditingProjectInspectionDetector().detect_workspace(items, _ctx(root, tmp_path))
    statuses = [(p["app"], p["parse_status"], p["parse_reason"]) for p in res.raw["projects"]]
    assert ("jianying", "encrypted", "encrypted_draft") in statuses
    assert ("jianying", "corrupted", "corrupted_draft") in statuses
    assert ("jianying", "unsupported_format", "not_a_draft") in statuses
    assert res.errors == [] and res.failed_asset_ids == [] and res.derived_assets == []
    for item in items:
        (finding,) = res.findings_by_asset[item.asset.asset_id]
        assert finding["method"] == "editing_project_unreadable_project"
        assert (finding["status"], finding["risk"]) == ("not_detectable", "not_assessable")
    locked = res.findings_by_asset[items[0].asset.asset_id][0]
    assert "剪映 6.0" in locked["missing_evidence"][0]
    assert "不做解密" in locked["missing_evidence"][0]
    assert any("导出成片" in rec for rec in locked["recommendations"])


def test_draft_text_kept_as_markup_and_font_path_on_the_material_are_read(tmp_path: Path) -> None:
    root = tmp_path / "drafts" / "markup"
    payload = _jianying_draft(root)
    # Older and tool-written drafts keep the wording as markup instead of the styles structure.
    payload["materials"]["texts"].extend([
        {
            "id": "txt-tag", "type": "text",
            "content": '<font id="" path="/fonts/arial.ttf"><size=15><color=(1,1,1,1)>[Thanks for watching]</color></size></font>',
        },
        {
            # JianYing 9 keeps the font file on the text material itself and says "none" for a default font.
            "id": "txt-9", "type": "text", "font_path": str(root / "fonts" / "brand.ttf"), "font_id": "none",
            "content": json.dumps({
                "text": "第九版默认字体字幕",
                "styles": [{"range": [0, 9], "size": 18, "font": {"id": "none", "path": ""}}],
            }, ensure_ascii=False),
        },
    ])
    payload["tracks"][2]["segments"].extend([_segment("txt-tag", 3_000_000, 2_000_000), _segment("txt-9", 5_000_000, 2_000_000)])
    draft = _write_draft(root, payload)

    parsed = parse_project_file(draft)
    (tagged, ninth) = parsed.texts[1:3]
    assert (tagged["text"], tagged["start_ms"], tagged["end_ms"]) == ("Thanks for watching", 3000, 5000)
    assert ninth["text"] == "第九版默认字体字幕"
    fonts = {ref.name: ref for ref in parsed.references if ref.kind == "font"}
    assert (fonts["arial.ttf"].raw_path, fonts["arial.ttf"].used_on_timeline) == ("/fonts/arial.ttf", True)
    assert fonts["brand.ttf"].raw_path == str(root / "fonts" / "brand.ttf")
    # "none" says the text uses the default font; it is not a font id of its own.
    assert parsed.font_ids == ["SM4AAA0"] and "none" not in parsed.font_names


def test_fcpxml_assets_placements_fonts_and_unsafe_urls(tmp_path: Path) -> None:
    root = tmp_path / "fcpx"
    root.mkdir()
    for name in _FCPX_MEDIA:
        (root / name).write_bytes(b"\x00" * 8)
    (root / "poster.png").write_bytes(_PNG)
    project = root / "export.fcpxml"
    project.write_text(_fcpxml(root), encoding="utf-8")

    parsed = parse_project_file(project)
    assert (parsed.status, parsed.app, parsed.app_version, parsed.project_name) == ("ok", "fcpxml", "1.11", "宣传片")
    refs = {ref.name: ref for ref in parsed.references}
    # a.mp4 is used twice on its own and once more inside the compound clip, at that clip's place plus its own offset.
    assert [
        (p["track"], p["start_ms"], p["end_ms"], p["source_start_ms"]) for p in refs["a.mp4"].placements
    ] == [
        ("primary", 0, 4000, 1000), ("primary", 5000, 10000, 120000),
        ("primary（复合片段「开场复合片段」 内）", 12000, 16000, 0),
    ]
    assert (refs["song.mp3"].kind, refs["song.mp3"].placements[0]["track"]) == ("audio", "lane 1")
    # Media inside a multicam is declared after the definition that uses it, and counts as used once the
    # multicam is; the compound clip that nothing on the timeline points at leaves its media unused.
    for name in ("cam_a.mp4", "cam_b.mp4"):
        assert refs[name].used_on_timeline is True, name
        assert (refs[name].placements[0]["track"], refs[name].placements[0]["start_ms"]) == (
            "primary（多机位「双机位」 内）", 16000,
        ), name
    assert (refs["spare.mp4"].used_on_timeline, refs["spare.mp4"].placements) == (False, [])
    # poster.png only sits in the event's browser, and the two network assets are not placed at all.
    assert (refs["poster.png"].kind, refs["poster.png"].used_on_timeline) == ("image", False)
    assert (refs["remote.mp4"].used_on_timeline, refs["unc.mp4"].used_on_timeline) == (False, False)
    assert sorted(parsed.font_names) == ["Helvetica Neue", "PingFang SC"]
    # Title wording lives in a nested text-style; captions hang off their clip and keep their own offsets.
    assert [(entry["text"], entry["start_ms"]) for entry in parsed.texts] == [
        ("标题文字 Title", 0), ("字幕第一句", 26000), ("字幕第二句", 28000),
    ]
    assert parsed.builtin_effects == {"transitions": 1, "titles": 1}

    res = EditingProjectInspectionDetector().detect_workspace([_item(project, root)], _ctx(root, tmp_path))
    rows = {row["name"]: row for row in res.raw["projects"][0]["references"]}
    # Neither network asset is placed on the timeline in this export: they are listed with the reason
    # (a file:// URL with a remote host is a network path in disguise), never probed and never reported unread.
    for name in ("unc.mp4", "remote.mp4"):
        assert (rows[name]["status"], rows[name]["reason"]) == ("skipped", "remote_url")
        assert rows[name]["status_text"] == "未上时间轴，未检测（网络或云端地址）"
    assert (rows["poster.png"]["status"], rows["poster.png"]["on_timeline"]) == ("scanned_in_root", False)
    assert (rows["cam_a.mp4"]["status"], rows["cam_a.mp4"]["track"]) == ("scanned_in_root", "primary（多机位「双机位」 内）")
    assert not any(f["method"] == "editing_project_unread_media" for f in res.findings_by_asset[_item(project, root).asset.asset_id])
    if os.name == "nt":
        assert (rows["HelveticaNeue.ttc"]["status"], rows["HelveticaNeue.ttc"]["reason"]) == (
            "missing", "foreign_platform_path",
        )


def test_fcpxml_1_0_files_keep_the_source_on_the_asset_and_clips_under_the_project(tmp_path: Path) -> None:
    root = tmp_path / "fcpx-1.0"
    root.mkdir()
    (root / "intro.m4v").write_bytes(b"\x00" * 8)
    project = root / "intro.fcpxml"
    # FCPXML 1.0-1.3: no media-rep, no sequence, the clip sits directly below <project>.
    project.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE fcpxml>\n<fcpxml version="1.0">\n<project>\n<resources>\n'
        '    <format id="f1" frameDuration="1/30s" width="640" height="480"/>\n'
        f'    <asset id="r1" name="intro.m4v" uid="O2wWMxasJdyRavHND5dJ" src="{(root / "intro.m4v").as_uri()}"'
        ' start="0s" duration="10s" hasVideo="1" hasAudio="1" audioSources="1"/>\n</resources>\n'
        '    <clip name="intro.m4v" start="0s" duration="10s" format="f1">\n'
        '      <video ref="r1" start="0s" duration="10s" offset="1s">\n'
        '        <audio lane="-1" ref="r1" start="0s" duration="10s" offset="0s" role="dialogue"/>\n'
        "      </video>\n    </clip>\n</project>\n</fcpxml>\n",
        encoding="utf-8",
    )

    (reference,) = parse_project_file(project).references
    assert (reference.name, reference.kind, reference.used_on_timeline) == ("intro.m4v", "video", True)
    # A nested offset counts from the clip it sits in, so the audio and the picture of the sync clip line up.
    assert [(p["track"], p["start_ms"], p["end_ms"]) for p in reference.placements] == [
        ("lane -1", 1000, 11000), ("primary", 1000, 11000),
    ]


def test_timeline_clips_with_network_sources_are_unread_but_never_probed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "fcpx-remote"
    root.mkdir()
    for name in _FCPX_MEDIA:
        (root / name).write_bytes(b"\x00" * 8)
    (root / "poster.png").write_bytes(_PNG)
    # Put both network assets on the timeline so the refusal is tested under the strongest condition.
    project = root / "remote.fcpxml"
    project.write_text(
        _fcpxml(root).replace(
            "<gap name=\"Gap\" offset=\"4s\" duration=\"1s\" start=\"0s\"/>",
            "<gap name=\"Gap\" offset=\"4s\" duration=\"1s\" start=\"0s\"/>"
            '<asset-clip name="remote.mp4" ref="r8" offset="4s" duration="1s"/>'
            '<asset-clip name="unc.mp4" ref="r9" offset="5s" duration="1s"/>',
        ),
        encoding="utf-8",
    )
    seen: list[str] = []
    real_stat, real_lstat, real_open = Path.stat, os.lstat, Path.open
    monkeypatch.setattr(Path, "stat", lambda self, *a, **k: (seen.append(str(self)), real_stat(self, *a, **k))[1])
    monkeypatch.setattr(os, "lstat", lambda path, *a, **k: (seen.append(str(path)), real_lstat(path, *a, **k))[1])
    monkeypatch.setattr(Path, "open", lambda self, *a, **k: (seen.append(str(self)), real_open(self, *a, **k))[1])

    res = EditingProjectInspectionDetector(follow_project_media=True).detect_workspace(
        [_item(project, root)], _ctx(root, tmp_path),
    )
    assert seen
    assert not any("fileserver" in entry or "media.example.com" in entry for entry in seen)
    rows = {row["name"]: row for row in res.raw["projects"][0]["references"]}
    assert (rows["remote.mp4"]["status"], rows["remote.mp4"]["reason"], rows["remote.mp4"]["on_timeline"]) == (
        "unread", "remote_url", True,
    )
    assert (rows["unc.mp4"]["status"], rows["unc.mp4"]["reason"]) == ("unread", "remote_url")
    unread = next(
        f for f in res.findings_by_asset[_item(project, root).asset.asset_id]
        if f["method"] == "editing_project_unread_media"
    )
    assert unread["evidence"]["unread_count"] == 2


def test_mlt_resources_resolve_against_root_and_timeline_offsets(tmp_path: Path) -> None:
    root = tmp_path
    media_dir = root / "media"
    media_dir.mkdir()
    (media_dir / "clip.mp4").write_bytes(b"\x00" * 8)
    (media_dir / "logo.png").write_bytes(_PNG)
    (root / "song.mp3").write_bytes(b"\x00" * 8)
    project = root / "cut.mlt"
    project.write_text(_mlt(root, media_dir), encoding="utf-8")

    parsed = parse_project_file(project)
    # The bin copy, the two timeline copies and the black background collapse into what the project points at.
    assert (parsed.status, parsed.app, parsed.generated_count) == ("ok", "mlt", 2)
    refs = {ref.name: ref for ref in parsed.references}
    assert set(refs) == {"clip.mp4", "song.mp3", "logo.png"}
    assert refs["clip.mp4"].base_dir == str(media_dir)
    # The two clips play through qtblend and affine: the resource behind them is still the footage file.
    assert [
        (p["track"], p["start_ms"], p["end_ms"], p["source_start_ms"]) for p in refs["clip.mp4"].placements
    ] == [("V1", 0, 4000, 0), ("V1", 5000, 7000, 1000)]
    assert refs["song.mp3"].placements[0]["track"] == "A1"
    assert (refs["logo.png"].kind, refs["logo.png"].placements[0]["track"]) == ("image", "V3")
    assert parsed.texts == [{"text": "字幕文字内容 test", "start_ms": 0, "end_ms": 3000, "track": "V2"}]
    assert parsed.font_names == ["Source Han Sans"]

    res = EditingProjectInspectionDetector().detect_workspace([_item(project, root)], _ctx(root, root))
    rows = {row["name"]: row for row in res.raw["projects"][0]["references"]}
    assert (rows["clip.mp4"]["status"], rows["clip.mp4"]["path"]) == ("scanned_in_root", "media/clip.mp4")
    # A colour literal is a generated still: it never becomes a reference that could not be found.
    assert not any("ff5500" in row["name"] for row in res.raw["projects"][0]["references"])


def test_kdenlive_nested_timeline_and_wrapped_clips_are_laid_out(tmp_path: Path) -> None:
    root = tmp_path / "kden"
    for relative in ("footage/a.mp4", "footage/b.mp4", "voice/narration.ogg", "footage/stock_flags.mp4"):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"\x00" * 8)
    project = root / "edit.kdenlive"
    project.write_text(_kdenlive(root), encoding="utf-8")

    parsed = parse_project_file(project)
    assert (parsed.status, parsed.generated_count) == ("ok", 1)
    refs = {ref.name: ref for ref in parsed.references}
    assert set(refs) == {"a.mp4", "b.mp4", "narration.ogg", "stock_flags.mp4"}
    # The tracks sit two tractors below the flagged project one; each is laid out from zero on its own.
    # Kdenlive stores no track names, so tracks are numbered: picture first, then the audio track.
    assert [(p["track"], p["start_ms"], p["end_ms"]) for p in refs["a.mp4"].placements] == [("V1", 0, 1000)]
    assert [(p["track"], p["start_ms"], p["end_ms"]) for p in refs["b.mp4"].placements] == [("V1", 2000, 4000)]
    assert [(p["track"], p["start_ms"], p["end_ms"]) for p in refs["narration.ogg"].placements] == [("A1", 0, 4000)]
    assert parsed.sequences == [{"name": "edit", "placed_clips": 3}]
    # stock_flags.mp4 only sits in the bin, so nothing of it reaches the timeline.
    assert (refs["stock_flags.mp4"].used_on_timeline, refs["stock_flags.mp4"].placements) == (False, [])

    res = EditingProjectInspectionDetector().detect_workspace([_item(project, root)], _ctx(root, tmp_path))
    rows = {row["name"]: row for row in res.raw["projects"][0]["references"]}
    assert (rows["a.mp4"]["status"], rows["a.mp4"]["path"]) == ("scanned_in_root", "footage/a.mp4")
    assert (rows["stock_flags.mp4"]["status"], rows["stock_flags.mp4"]["status_text"]) == (
        "scanned_in_root", "已检测（根目录内素材）",
    )
    audio = next(
        f for f in res.findings_by_asset[_item(project, root).asset.asset_id]
        if f["method"] == "editing_project_timeline_audio"
    )
    assert audio["evidence"]["timeline_audio_count"] == 1


def test_mlt_root_pointing_at_the_timeline_tractor_is_not_mistaken_for_a_bin(tmp_path: Path) -> None:
    root = tmp_path / "shotcut26"
    root.mkdir()
    # Recent Shotcut builds point the root at the timeline tractor itself and write times as frame counts.
    root.joinpath("cut.mlt").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<mlt LC_NUMERIC="C" version="7.40.0" producer="tractor0" root=".">\n'
        '  <profile width="320" height="240" frame_rate_num="30" frame_rate_den="1"/>\n'
        '  <producer id="black" in="0" out="59"><property name="resource">0</property><property name="mlt_service">color</property></producer>\n'
        '  <producer id="media_v1" in="0" out="59"><property name="resource">missing.mp4</property>'
        '<property name="mlt_service">avformat-novalidate</property></producer>\n'
        '  <producer id="media_a1" in="0" out="59"><property name="resource">voice.wav</property>'
        '<property name="mlt_service">avformat-novalidate</property></producer>\n'
        '  <playlist id="background"><entry producer="black" in="0" out="59"/></playlist>\n'
        '  <playlist id="playlist_v1"><property name="shotcut:video">1</property><property name="shotcut:name">V1</property>'
        '<entry producer="media_v1" in="10" out="39"/></playlist>\n'
        '  <playlist id="playlist_a1"><property name="shotcut:audio">1</property><property name="shotcut:name">A1</property>'
        '<entry producer="media_a1" in="0" out="59"/></playlist>\n'
        '  <tractor id="tractor0" in="0" out="59"><property name="shotcut">1</property>'
        '<track producer="background"/><track producer="playlist_v1"/><track producer="playlist_a1"/></tractor>\n</mlt>\n',
        encoding="utf-8",
    )
    (root / "voice.wav").write_bytes(b"\x00" * 8)

    parsed = parse_project_file(root / "cut.mlt")
    refs = {ref.name: ref for ref in parsed.references}
    assert (refs["missing.mp4"].used_on_timeline, refs["voice.wav"].used_on_timeline) == (True, True)
    # Frame counts at 30 fps (33 ms a frame once rounded): in=10 out=39 runs from 330 ms for 30 frames.
    assert [(p["track"], p["start_ms"], p["end_ms"], p["source_start_ms"]) for p in refs["missing.mp4"].placements] == [
        ("V1", 0, 990, 330),
    ]
    assert refs["voice.wav"].placements[0]["track"] == "A1"
    assert parsed.generated_count == 1

    res = EditingProjectInspectionDetector().detect_workspace(
        [_item(root / "cut.mlt", root)], _ctx(root, root),
    )
    # The timeline clip is missing on this machine: reported as such, not as skipped or unused.
    row = next(r for r in res.raw["projects"][0]["references"] if r["name"] == "missing.mp4")
    assert (row["status"], row["status_text"]) == ("missing", "本机找不到")


def test_mlt_project_used_as_a_clip_is_listed_not_opened(tmp_path: Path) -> None:
    root = tmp_path / "nested"
    (root / "media").mkdir(parents=True)
    outer = root / "outer.mlt"
    # MLT's xml service plays another project as a clip; the nested project is listed, never opened from here.
    outer.write_text(
        _mlt(root, root / "media").replace(
            '  <tractor id="tractor0"',
            '  <producer id="producer8" out="00:00:09.973"><property name="resource">inner.mlt</property>'
            '<property name="mlt_service">xml</property></producer>\n'
            '  <playlist id="playlist4"><property name="shotcut:video">1</property><property name="shotcut:name">V4</property>'
            '<entry producer="producer8" in="00:00:00.000" out="00:00:02.967"/></playlist>\n'
            '  <tractor id="tractor0"',
        ).replace('<track producer="playlist3"/>', '<track producer="playlist3"/><track producer="playlist4"/>'),
        encoding="utf-8",
    )

    parsed = parse_project_file(outer)
    refs = {ref.name: ref for ref in parsed.references}
    assert refs["inner.mlt"].kind == "nested_project"
    assert (refs["inner.mlt"].used_on_timeline, refs["inner.mlt"].placements[0]["track"]) == (True, "V4")
    # An xml producer with no nested project behind it (a stream or a URL) is still a generated source.
    assert parsed.generated_count == 2

    res = EditingProjectInspectionDetector().detect_workspace([_item(outer, root)], _ctx(root, root))
    row = next(r for r in res.raw["projects"][0]["references"] if r["name"] == "inner.mlt")
    # The file does not exist here; it is reported like any other media the timeline needs and cannot find.
    assert (row["status"], row["status_text"]) == ("missing", "本机找不到")


def test_opaque_project_formats_report_actionable_guidance(tmp_path: Path) -> None:
    root = tmp_path / "opaque"
    root.mkdir()
    items = []
    for name in ("grade.drp", "edit.veg", "layout.drt"):
        path = root / name
        path.write_bytes(b"\x00" * 16)
        items.append(_item(path, root))

    res = EditingProjectInspectionDetector().detect_workspace(items, _ctx(root, tmp_path))
    by_path = {project["path"]: project["parse_status"] for project in res.raw["projects"]}
    assert set(by_path.values()) == {"unsupported_format"}
    recs = {
        item.asset.path: res.findings_by_asset[item.asset.asset_id][0]["recommendations"][0]
        for item in items
    }
    assert "FCPXML 7" in recs["grade.drp"] and "FCPXML 7" in recs["layout.drt"]
    assert "导出成片" in recs["edit.veg"]


# ---------------------------------------------------------------------------
# Path safety and resolution policy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        r"\\evil-server\share\a.mp4",
        "//evil-server/share/a.mp4",
        r"\\?\C:\media\a.mp4",
        r"\\.\GLOBALROOT\Device\HarddiskVolume1\a.mp4",
        "//./pipe/evil",
        "%5C%5Cevil-server%5Cshare%5Ca.mp4",
        "file://evil-server/share/a.mp4",
        "file://///evil-server/share/a.mp4",
        "https://cdn.example.com/a.mp4",
        "s3://bucket/a.mp4",
        "C:relative\\a.mp4",
        "",
        "bad\x00name.mp4",
    ],
)
def test_network_device_and_ambiguous_paths_never_become_probeable(
    tmp_path: Path, raw: str,
) -> None:
    target = classify_reference(raw, base_dir=tmp_path, input_root=tmp_path, follow_external=True)
    assert target.probeable is False, raw
    assert target.scope in {"blocked", "remote"}, raw


@pytest.mark.skipif(os.name != "nt", reason="macOS paths are only foreign on a Windows host")
def test_foreign_platform_paths_are_not_probed_on_windows(tmp_path: Path) -> None:
    target = classify_reference("/Volumes/Media/a.mov", base_dir=tmp_path, input_root=tmp_path, follow_external=True)
    assert (target.scope, target.reason) == ("blocked", "foreign_platform_path")


def test_parent_traversal_leaving_the_scan_root_needs_the_opt_in(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    (tmp_path / "outside.mp4").write_bytes(b"\x00" * 8)
    blocked = classify_reference("../outside.mp4", base_dir=root, input_root=root, follow_external=False)
    assert (blocked.scope, blocked.reason) == ("blocked", "outside_root")
    followed = classify_reference("../outside.mp4", base_dir=root, input_root=root, follow_external=True)
    assert (followed.scope, followed.path) == ("external", tmp_path / "outside.mp4")


def test_malicious_draft_paths_never_reach_the_filesystem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "drafts" / "evil"
    payload = _jianying_draft(root)
    payload["materials"]["videos"].extend([
        {"id": "vid-unc", "type": "video", "material_name": "secret.mp4", "path": r"\\evil-server\share\secret.mp4"},
        {"id": "vid-dev", "type": "video", "material_name": "device.mp4", "path": r"\\.\GLOBALROOT\Device\a.mp4"},
        {"id": "vid-bin", "type": "video", "material_name": "bin_only.mp4", "path": r"\\evil-server\share\bin_only.mp4"},
    ])
    # The malicious paths sit on the timeline, so the refusal cannot hide behind the bin-only rule.
    payload["tracks"][0]["segments"].extend([_segment("vid-unc", 8_000_000, 2_000_000), _segment("vid-dev", 10_000_000, 2_000_000)])
    draft = _write_draft(root, payload)
    item = _item(draft, root)
    seen: list[str] = []
    real_stat, real_lstat, real_open = Path.stat, os.lstat, Path.open

    def spy_stat(self, *args, **kwargs):
        seen.append(str(self))
        return real_stat(self, *args, **kwargs)

    def spy_lstat(path, *args, **kwargs):
        seen.append(str(path))
        return real_lstat(path, *args, **kwargs)

    def spy_open(self, *args, **kwargs):
        seen.append(str(self))
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", spy_stat)
    monkeypatch.setattr(os, "lstat", spy_lstat)
    monkeypatch.setattr(Path, "open", spy_open)

    res = EditingProjectInspectionDetector(follow_project_media=True).detect_workspace(
        [item], _ctx(root, tmp_path),
    )
    assert seen, "the detectors were expected to touch legitimate files"
    assert not any("evil-server" in entry or "GLOBALROOT" in entry for entry in seen)
    rows = {row["name"]: row for row in res.raw["projects"][0]["references"]}
    assert (rows["secret.mp4"]["status"], rows["secret.mp4"]["reason"]) == ("unread", "network_or_device_path")
    assert (rows["device.mp4"]["status"], rows["device.mp4"]["reason"]) == ("unread", "network_or_device_path")
    assert (rows["bin_only.mp4"]["status"], rows["bin_only.mp4"]["reason"]) == ("skipped", "network_or_device_path")


def _draft_with_external_photo(tmp_path: Path, name: str = "stock.png") -> tuple[Path, InventoryItem, Path]:
    root = tmp_path / "drafts" / "mine"
    external = tmp_path / "library" / name
    payload = _jianying_draft(root)
    payload["materials"]["videos"].append(
        {"id": "vid-ext", "type": "photo", "material_name": name, "path": str(external)},
    )
    payload["tracks"][0]["segments"].append(_segment("vid-ext", 8_000_000, 4_000_000))
    draft = _write_draft(root, payload)
    return draft, _item(draft, root), external


def test_external_media_is_only_read_with_the_explicit_opt_in(tmp_path: Path) -> None:
    draft, item, external = _draft_with_external_photo(tmp_path)
    external.parent.mkdir()
    external.write_bytes(_PNG)

    without = EditingProjectInspectionDetector().detect_workspace([item], _ctx(draft.parent, tmp_path))
    assert not any(asset["path"].endswith("stock.png") for asset in without.derived_assets)
    rows = {row["name"]: row for row in without.raw["projects"][0]["references"]}
    assert (rows["stock.png"]["status"], rows["stock.png"]["reason"]) == ("unread", "outside_root")
    unread = next(
        f for f in without.findings_by_asset[item.asset.asset_id] if f["method"] == "editing_project_unread_media"
    )
    assert any("--follow-project-media" in rec for rec in unread["recommendations"])
    assert (unread["status"], unread["risk"]) == ("not_detectable", "not_assessable")

    with_follow = EditingProjectInspectionDetector(follow_project_media=True).detect_workspace(
        [item], _ctx(draft.parent, tmp_path),
    )
    (stock,) = [asset for asset in with_follow.derived_assets if asset["path"].endswith("stock.png")]
    assert (stock["kind"], stock["parent_asset_id"], stock["source_path"]) == ("image", item.asset.asset_id, "draft_content.json")
    assert stock["metadata"]["local_extracted_path"] == str(external)
    assert stock["content_id"] == "sha256:" + hashlib.sha256(_PNG).hexdigest()
    assert stock["location"] == {"start_ms": 8000, "end_ms": 12000}
    assert stock["metadata"]["used_on_video_timeline"] is True
    rows = {row["name"]: row for row in with_follow.raw["projects"][0]["references"]}
    assert (rows["stock.png"]["status"], rows["stock.png"]["reason"]) == ("derived", "derived_reference")


def test_opt_in_reads_only_media_types_outside_the_root(tmp_path: Path) -> None:
    root = tmp_path / "drafts" / "x"
    secret = tmp_path / "elsewhere" / "notes.txt"
    secret.parent.mkdir()
    secret.write_text("private", encoding="utf-8")
    payload = _jianying_draft(root)
    payload["materials"]["videos"].append(
        {"id": "vid-9", "type": "video", "material_name": "notes.txt", "path": str(secret)},
    )
    payload["tracks"][0]["segments"].append(_segment("vid-9", 8_000_000, 4_000_000))
    draft = _write_draft(root, payload)

    res = EditingProjectInspectionDetector(follow_project_media=True).detect_workspace(
        [_item(draft, root)], _ctx(root, tmp_path),
    )
    (row,) = [r for r in res.raw["projects"][0]["references"] if r["name"] == "notes.txt"]
    assert (row["status"], row["reason"]) == ("unread", "unsupported_type")
    assert not any("notes.txt" in asset["path"] for asset in res.derived_assets)


def test_single_file_and_changed_only_scans_derive_in_root_media(tmp_path: Path) -> None:
    root = tmp_path / "drafts" / "solo"
    payload = _jianying_draft(root)
    # The same footage imported twice must still produce one derived asset.
    payload["materials"]["videos"].append(
        {"id": "vid-dup", "type": "video", "material_name": "a (2).mp4", "path": str(root / "footage" / "a.mp4")},
    )
    draft = _write_draft(root, payload)
    item = _item(draft, root)
    detector = EditingProjectInspectionDetector()

    def result(**overrides):
        return detector.detect_workspace([item], _ctx(root, tmp_path, **overrides))

    def kinds(**overrides) -> list[str]:
        return sorted(asset["kind"] for asset in result(**overrides).derived_assets)

    assert kinds() == ["text"]  # directory scan: the in-root media is already in the inventory
    # poster.png sits in the bin only, so nothing else would scan it here: it is listed, not dispatched.
    assert kinds(input_is_file=True) == ["audio", "text", "video"]
    assert kinds(include_paths=frozenset({"draft_content.json"})) == ["audio", "text", "video"]
    assert kinds(include_paths=frozenset({"draft_content.json", "footage/a.mp4", "footage/poster.png", "audio/bgm.mp3"})) == ["text"]
    rows = {row["name"]: row for row in result(input_is_file=True).raw["projects"][0]["references"]}
    assert (rows["poster.png"]["status"], rows["poster.png"]["path"]) == ("skipped", "footage/poster.png")
    assert rows["poster.png"]["status_text"] == "未上时间轴，未检测"
    assert rows["a.mp4"]["status"] == "derived"


def test_bin_only_media_is_listed_but_neither_read_nor_reported_missing(tmp_path: Path) -> None:
    root = tmp_path / "drafts" / "bin"
    kept = tmp_path / "library" / "bin_only.png"
    kept.parent.mkdir()
    kept.write_bytes(_PNG)
    payload = _jianying_draft(root)
    payload["materials"]["videos"].extend([
        {"id": "vid-bin", "type": "photo", "material_name": "bin_only.png", "path": str(kept)},
        {"id": "vid-off", "type": "photo", "material_name": "offline_photo.png", "path": str(tmp_path / "x" / "offline_photo.png")},
        {"id": "vid-unc", "type": "video", "material_name": "bin_unc.mp4", "path": r"\\evil-server\share\bin_unc.mp4"},
    ])
    draft = _write_draft(root, payload)
    item = _item(draft, root)
    real_open = Path.open
    opened: list[str] = []

    def spy_open(self: Path, *args, **kwargs):
        opened.append(str(self))
        return real_open(self, *args, **kwargs)

    with patch.object(Path, "open", spy_open):
        res = EditingProjectInspectionDetector(follow_project_media=True).detect_workspace(
            [item], _ctx(root, tmp_path),
        )
    assert str(draft) in opened
    assert not any("bin_only.png" in path for path in opened)
    assert not any("bin_only" in asset["path"] for asset in res.derived_assets)

    rows = {row["name"]: row for row in res.raw["projects"][0]["references"]}
    assert (rows["bin_only.png"]["status"], rows["bin_only.png"]["status_text"]) == ("skipped", "未上时间轴，未检测")
    assert rows["offline_photo.png"]["status_text"] == "未上时间轴，未检测（本机找不到）"
    assert rows["bin_unc.mp4"]["status_text"] == "未上时间轴，未检测（网络或设备路径，不访问）"
    findings = res.findings_by_asset[item.asset.asset_id]
    inventory = findings[0]
    assert inventory["method"] == "editing_project_inventory" and inventory["risk"] == "needs_evidence"
    # The three bin-only references are counted apart from the one on-timeline track that is genuinely missing.
    assert inventory["evidence"]["counts"] == {
        "scanned_in_root": 3, "derived": 0, "skipped": 3, "missing": 1, "unread": 0, "unsupported": 0,
    }
    assert "3 个未上时间轴未检测" in inventory["missing_evidence"][0]
    assert any("未上时间轴" in rec for rec in inventory["recommendations"])
    methods = [finding["method"] for finding in findings]
    # The only media that is still missing is the cached library track, which does sit on the timeline.
    assert "editing_project_unread_media" not in methods
    missing = next(finding for finding in findings if finding["method"] == "editing_project_missing_media")
    assert [sample["name"] for sample in missing["evidence"]["samples"]] == ["库内曲目"]


def test_media_missing_inside_the_scan_root_is_reported_as_missing_not_unsafe(tmp_path: Path) -> None:
    root = tmp_path / "drafts" / "offline"
    payload = _jianying_draft(root)
    payload["materials"]["videos"].append(
        {"id": "vid-off", "type": "video", "material_name": "offline.mp4", "path": str(root / "footage" / "offline.mp4")},
    )
    payload["tracks"][0]["segments"].append(_segment("vid-off", 8_000_000, 4_000_000))
    draft = _write_draft(root, payload)  # footage/offline.mp4 is referenced but never written
    item = _item(draft, root)

    res = EditingProjectInspectionDetector().detect_workspace([item], _ctx(root, tmp_path))
    row = _by_path(res, root / "footage" / "offline.mp4")
    assert (row["status"], row["reason"], row["path"], row["status_text"]) == (
        "missing", "not_found", "footage/offline.mp4", "本机找不到",
    )
    findings = res.findings_by_asset[item.asset.asset_id]
    missing = next(finding for finding in findings if finding["method"] == "editing_project_missing_media")
    assert "offline.mp4" in {sample["name"] for sample in missing["evidence"]["samples"]}
    # The cached library track is a separate, genuinely unread reference: it must be the only one reported there.
    unread = next(finding for finding in findings if finding["method"] == "editing_project_unread_media")
    assert [sample["name"] for sample in unread["evidence"]["samples"]] == ["库内曲目"]


def test_one_file_named_twice_counts_as_used_when_any_reference_is_on_the_timeline(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    clip = tmp_path / "media" / "clip.mp4"
    clip.parent.mkdir()
    clip.write_bytes(b"\x00" * 8)
    # A bin-only duplicate imported through another spelling of the path is listed first; the same file
    # reaches the timeline through the second entry.
    project = root / "twice.prproj"
    project.write_bytes(gzip.compress(_premiere_xml([
        {"name": "clip (2).mp4", "file_path": str(clip.parent / ".." / "media" / "clip.mp4"), "video": True},
        {"name": "clip.mp4", "file_path": str(clip), "video": True, "track": "V1", "end_ticks": _TICKS_PER_SECOND * 4},
    ]).encode("utf-8")))
    item = _item(project, root)

    res = EditingProjectInspectionDetector(follow_project_media=True).detect_workspace([item], _ctx(root, tmp_path))
    (derived,) = [asset for asset in res.derived_assets if asset["kind"] == "video"]
    assert (derived["metadata"]["used_on_video_timeline"], derived["location"]) == (True, {"start_ms": 0, "end_ms": 4000})
    rows = res.raw["projects"][0]["references"]
    assert [row["status"] for row in rows] == ["derived", "derived"]
    assert [row["on_timeline"] for row in rows] == [False, True]
    assert res.findings_by_asset[item.asset.asset_id][0]["evidence"]["counts"]["derived"] == 1


def test_unrecognised_timeline_layout_keeps_usage_unknown_and_still_reads_media(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    clip = tmp_path / "media" / "clip.mp4"
    clip.parent.mkdir()
    clip.write_bytes(b"\x00" * 8)
    xml = _premiere_xml([{"name": "clip.mp4", "file_path": str(clip), "video": True, "track": "V1"}])
    # The tracks survive but no sequence object does, as if a newer version had changed the layout.
    head, _, _tail = xml.partition("<Sequence ")
    project = root / "layout.prproj"
    project.write_bytes(gzip.compress((head + "</PremiereData>").encode("utf-8")))

    (reference,) = parse_project_file(project).references
    assert reference.used_on_timeline is None
    res = EditingProjectInspectionDetector(follow_project_media=True).detect_workspace(
        [_item(project, root)], _ctx(root, tmp_path),
    )
    assert [asset["kind"] for asset in res.derived_assets] == ["video"]
    assert res.raw["projects"][0]["references"][0]["status"] == "derived"


# ---------------------------------------------------------------------------
# Cache fingerprint, limits and downstream flow
# ---------------------------------------------------------------------------


def test_workspace_cache_inputs_track_relinked_media_root_and_filter(tmp_path: Path) -> None:
    draft, item, external = _draft_with_external_photo(tmp_path)
    detector = EditingProjectInspectionDetector(follow_project_media=True)
    before = detector.workspace_cache_inputs([item], _ctx(draft.parent, tmp_path))
    external.parent.mkdir()
    external.write_bytes(_PNG)
    after = detector.workspace_cache_inputs([item], _ctx(draft.parent, tmp_path))
    assert before != after
    assert after == detector.workspace_cache_inputs([item], _ctx(draft.parent, tmp_path))
    assert detector.workspace_cache_inputs([item], _ctx(tmp_path, tmp_path)) != after
    assert detector.workspace_cache_inputs([item], _ctx(draft.parent, tmp_path, include_paths=frozenset({"x"}))) != after


def _jsonl(run_dir: Path, name: str) -> list[dict]:
    return [
        json.loads(line)
        for line in (run_dir / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_rescan_after_relinking_media_does_not_reuse_a_stale_cached_result(tmp_path: Path) -> None:
    draft, _item_, external = _draft_with_external_photo(tmp_path)
    root = draft.parent
    output = tmp_path / "out"
    raw_name = Path("raw") / "editing_project_inspect" / "workspace.json"

    def run() -> tuple[Path, list[dict], list[dict]]:
        summary = ScanEngine(detectors=[EditingProjectInspectionDetector(follow_project_media=True)]).run(
            root, output, UsageContext(),
        )
        run_dir = Path(summary["run_directory"])
        return run_dir, _jsonl(run_dir, "assets.jsonl"), _jsonl(run_dir, "findings.jsonl")

    def missing_names(findings: list[dict]) -> set[str]:
        return {
            sample["name"]
            for finding in findings
            if finding["method"] == "editing_project_missing_media"
            for sample in finding["evidence"]["samples"]
        }

    first_dir, first_assets, first_findings = run()
    assert not any(asset["path"].endswith("stock.png") for asset in first_assets)
    assert "stock.png" in missing_names(first_findings)

    external.parent.mkdir()
    external.write_bytes(_PNG)
    second_dir, second_assets, second_findings = run()
    assert json.loads((second_dir / raw_name).read_text(encoding="utf-8"))["cache_hit"] is False
    assert "stock.png" not in missing_names(second_findings)
    assert any(asset["path"].endswith("stock.png") for asset in second_assets)

    third_dir, third_assets, _ = run()
    assert json.loads((third_dir / raw_name).read_text(encoding="utf-8"))["cache_hit"] is True
    assert [asset["path"] for asset in third_assets] == [asset["path"] for asset in second_assets]


def test_oversized_and_entity_declaring_projects_are_refused(tmp_path: Path) -> None:
    root = tmp_path / "limits"
    root.mkdir()
    bomb = root / "bomb.prproj"
    bomb.write_bytes(gzip.compress(
        b'<PremiereData Version="3"><Padding>' + b"x" * 200_000 + b"</Padding></PremiereData>"
    ))
    parsed = parse_project_file(bomb, max_decompressed_bytes=64 * 1024)
    assert (parsed.status, parsed.reason) == ("too_large", "byte_limit")
    assert parse_project_file(bomb).status == "ok"

    entity = root / "entity.fcpxml"
    entity.write_text(
        '<?xml version="1.0"?><!DOCTYPE fcpxml [<!ENTITY x "expand">]><fcpxml version="1.10"/>',
        encoding="utf-8",
    )
    parsed = parse_project_file(entity)
    assert (parsed.status, parsed.reason) == ("unsafe_xml", "internal_entity_declaration")
    assert EditingProjectInspectionDetector(max_decompressed_bytes=1024).config["max_decompressed_bytes"] == 1024


def test_entity_declaration_is_caught_wherever_the_prologue_hides_it(tmp_path: Path) -> None:
    root = tmp_path / "entities"
    root.mkdir()
    # The root element only starts after more than one chunk: every chunk before it is still the prologue.
    late = root / "late.fcpxml"
    late.write_bytes(
        b'<?xml version="1.0"?><!--' + b"x" * (XML_CHUNK_BYTES + 16) + b'-->'
        b'<!DOCTYPE fcpxml [<!ENTITY x "expand">]><fcpxml version="1.10"/>'
    )
    prefix, closing, opening = b'<?xml version="1.0"?><!--', b'-->', b'<!DOCTYPE fcpxml [<!'
    # "<!E" closes the first chunk and "NTITY" opens the second.
    padding = XML_CHUNK_BYTES - 3 - len(closing) - (len(opening) - 2) - len(prefix)
    split = root / "split.fcpxml"
    split.write_bytes(prefix + b"x" * padding + closing + opening + b'ENTITY x "expand">]><fcpxml version="1.10"/>')
    assert split.read_bytes()[:XML_CHUNK_BYTES].endswith(b"<!E")  # the declaration straddles the boundary
    for path in (late, split):
        parsed = parse_project_file(path)
        assert (parsed.status, parsed.reason) == ("unsafe_xml", "internal_entity_declaration"), path.name

    # The check goes through expat, so the document encoding makes no difference either.
    for name, encoding in (("wide.fcpxml", "utf-16"), ("single_byte.fcpxml", "cp1251")):
        path = root / name
        path.write_bytes((
            '<?xml version="1.0" encoding="%s"?><!DOCTYPE fcpxml [<!ENTITY x "expand">]>'
            '<fcpxml version="1.10"/>' % encoding
        ).encode(encoding))
        parsed = parse_project_file(path)
        assert (parsed.status, parsed.reason) == ("unsafe_xml", "internal_entity_declaration"), name

    # An encoding the XML parser cannot decode is a property of the document, not a tool failure.
    odd = root / "odd_encoding.fcpxml"
    odd.write_text('<?xml version="1.0" encoding="x-mac-roman"?><fcpxml version="1.11"/>', encoding="utf-8")
    assert parse_project_file(odd).status == "corrupted"

    # Only a declaration is refused: the same text inside the document does not trip the guard.
    inside = root / "inside.fcpxml"
    inside.write_text(
        '<?xml version="1.0"?><fcpxml version="1.11"><project name="p"><!-- <!ENTITY is only mentioned here -->'
        "<sequence><spine><asset-clip/></spine></sequence></project></fcpxml>",
        encoding="utf-8",
    )
    assert parse_project_file(inside).status == "ok"


def test_timeline_audio_from_a_project_is_checked_for_sync_rights(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RIGHTS_PRECHECK_DISABLE_WHISPER", "1")
    wav_path = tmp_path / "bgm.wav"
    n_frames = 1600
    with wave.open(str(wav_path), "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(16000)
        handle.writeframes(struct.pack("<" + "h" * n_frames, *[0] * n_frames))
    probe = {"tool": "ffprobe", "duration_ms": 100, "sample_rate": 16000, "channels": 1, "codec": "pcm_s16le", "tags": {}}

    def derived_from_video(metadata: dict) -> bool:
        content_id = "sha256:" + sha256_file(wav_path)
        item = InventoryItem(
            asset=Asset(
                asset_id=make_asset_id("ad.prproj#media/bgm.wav", None, content_id),
                content_id=content_id,
                kind="audio",
                path="ad.prproj#media/bgm.wav",
                mime="audio/wav",
                size=wav_path.stat().st_size,
                source_path="ad.prproj",
                parent_asset_id="project",
                metadata=metadata,
            ),
            absolute_path=wav_path,
        )
        with (
            patch("rights_precheck.detectors.audio_inspect._extract_audio_metadata", return_value=probe),
            patch("rights_precheck.detectors.audio_inspect._compute_chromaprint", return_value=None),
        ):
            result = AudioInspectionDetector().detect_workspace([item], _ctx(tmp_path, tmp_path))
        finding = next(
            f for f in result.findings_by_asset[item.asset.asset_id] if f["method"] == "audio_rights_precheck"
        )
        return bool(finding["evidence"].get("derived_from_video"))

    assert derived_from_video({}) is False
    assert derived_from_video({"used_on_video_timeline": True}) is True


def test_font_file_from_a_draft_reaches_font_inspect_end_to_end(tmp_path: Path) -> None:
    root = tmp_path / "drafts" / "brand"
    font = tmp_path / "fonts" / "brand.ttf"
    font.parent.mkdir()
    font.write_bytes(_minimal_ttf(
        "DemoFoundry Sans", "The Font Bureau, Inc.", "Copyright 2026 The Font Bureau, Inc. All Rights Reserved.",
    ))
    payload = _jianying_draft(root)
    payload["materials"]["texts"][0]["content"] = json.dumps({
        "text": "品牌字幕文字内容，共十余字。",
        "styles": [{"range": [0, 13], "font": {"id": "", "path": str(font)}, "size": 18.0}],
    }, ensure_ascii=False)
    draft = _write_draft(root, payload)

    summary = ScanEngine(
        detectors=[EditingProjectInspectionDetector(follow_project_media=True), FontInspectionDetector()],
    ).run(root, tmp_path / "out", UsageContext(commercial_use="yes", distribution="public"))
    run_dir = Path(summary["run_directory"])
    assets = _jsonl(run_dir, "assets.jsonl")
    findings = _jsonl(run_dir, "findings.jsonl")
    assets_by_id = {asset["asset_id"]: asset for asset in assets}
    derived_fonts = [asset for asset in assets if asset["kind"] == "font" and asset.get("parent_asset_id")]
    assert len(derived_fonts) == 1
    assert assets_by_id[derived_fonts[0]["parent_asset_id"]]["path"] == "draft_content.json"
    rights = [f for f in findings if f["method"] == "font_file_rights_check"]
    assert len(rights) == 1
    assert rights[0]["risk"] == "high"
    assert rights[0]["evidence"]["commercial_foundry_hit"] is True
    # The card of a derived asset says where the real file lives, without printing the full out-of-root path.
    details = (Path(summary["report_bundle_dir"]) / "details.md").read_text(encoding="utf-8")
    (origin,) = [line for line in details.splitlines() if "**素材来源**" in line]
    assert "剪辑工程（剪映）引用的素材（时间轴 text 00:00–00:03）" in origin and "brand.ttf" in origin
    assert str(font) not in details


def test_on_screen_text_flows_to_article_detectors_in_the_same_run(tmp_path: Path) -> None:
    root = tmp_path / "drafts" / "copy"
    _write_draft(root, _jianying_draft(root))

    summary = ScanEngine(
        detectors=[EditingProjectInspectionDetector(), ArticleInspectionDetector()],
    ).run(root, tmp_path / "out", UsageContext())
    run_dir = Path(summary["run_directory"])
    (text_asset,) = [asset for asset in _jsonl(run_dir, "assets.jsonl") if asset["kind"] == "text"]
    assert text_asset["path"] == "draft_content.json#text/on_screen_text"
    assert any(
        f["asset_id"] == text_asset["asset_id"] and f["method"] == "article_missing_declaration"
        for f in _jsonl(run_dir, "findings.jsonl")
    )
    bundle = Path(summary["report_bundle_dir"])
    assert (bundle / "README.md").is_file() and (bundle / "details.md").is_file()

def test_premiere_container_variants_gzip_zip_and_plain(tmp_path: Path) -> None:
    root = tmp_path / "containers"
    root.mkdir()
    (root / "a.mp4").write_bytes(b"\x00" * 8)
    xml = _premiere_xml([{"name": "a.mp4", "file_path": str(root / "a.mp4"), "video": True, "track": "V1"}]).encode()
    (root / "gz.prproj").write_bytes(gzip.compress(xml))
    (root / "plain.prproj").write_bytes(xml)
    with zipfile.ZipFile(root / "zipped.prproj", "w") as archive:
        archive.writestr("project.xml", xml)
    for name in ("gz.prproj", "plain.prproj", "zipped.prproj"):
        parsed = parse_project_file(root / name)
        assert (parsed.status, [ref.name for ref in parsed.references]) == ("ok", ["a.mp4"]), name
    (root / "garbage.prproj").write_bytes(b"\x00\x01\x02not a project")
    assert parse_project_file(root / "garbage.prproj").status == "corrupted"


# ---------------------------------------------------------------------------
# Report rendering, rights mapping and CLI
# ---------------------------------------------------------------------------


def test_every_finding_method_has_a_label_plain_guidance_and_specific_rights() -> None:
    for method in _ALL_METHODS:
        assert method in _METHOD_LABELS, method
        rights = infer_rights_implicated(
            detector="editing_project_inspect", method=method, status="needs_information", risk="needs_evidence",
        )
        assert rights, method
        assert all("待细分" not in entry["right_category"] for entry in rights), method
    # The inventory itself is informational; everything a reader must act on gets plain guidance.
    assert all(
        method in report_bundle._PLAIN_GUIDANCE for method in _ALL_METHODS if method != "editing_project_inventory"
    )


def test_report_bundle_lists_project_references_with_short_paths_only(tmp_path: Path) -> None:
    draft, _item_, external = _draft_with_external_photo(tmp_path)
    external.parent.mkdir()
    external.write_bytes(_PNG)

    summary = ScanEngine(
        detectors=[EditingProjectInspectionDetector(follow_project_media=True)],
    ).run(draft.parent, tmp_path / "out", UsageContext(commercial_use="yes", distribution="public"))
    bundle = Path(summary["report_bundle_dir"])
    details = (bundle / "details.md").read_text(encoding="utf-8")
    readme = (bundle / "README.md").read_text(encoding="utf-8")

    assert "工程引用素材清单" in details
    assert "`stock.png`" in details and "已检测（根目录外引用）" in details
    assert "`a.mp4`" in details and "footage/a.mp4" in details and "已检测（根目录内素材）" in details
    assert "本机找不到" in details  # the cached library track that does not exist on this machine
    assert "素材库资源授权" in details and "工程配乐同步权" in details
    assert "本机找不到：本机找不到" not in details
    # The one-page row speaks plainly about the top-risk issue instead of quoting a method label.
    assert "工程里的字幕或文字用了还没核实授权的字体" in readme
    audit = details[details.find("技术审计明细"):]
    assert "refs=5 / scanned=4 / missing=1" in audit
    assert "library_asset=4 / music=1" in audit
    # Absolute out-of-root paths stay in the machine-readable evidence, never in the Markdown deliverables.
    assert str(external) not in details and str(external) not in readme
    findings = _jsonl(Path(summary["run_directory"]), "findings.jsonl")
    library = next(f for f in findings if f["method"] == "editing_project_library_assets")
    assert library["risk"] == "medium" and library["status"] == "needs_information"
    assert any(
        f["method"] == "editing_project_inventory"
        and any(row["raw_path"] == str(external) for row in f["evidence"]["references"])
        for f in findings
    )


def test_report_names_an_encrypted_draft_without_guessing(tmp_path: Path) -> None:
    root = tmp_path / "drafts" / "locked"
    root.mkdir(parents=True)
    (root / "draft_content.json").write_bytes(_locked_draft_bytes(2048))

    summary = ScanEngine(detectors=[EditingProjectInspectionDetector()]).run(
        root, tmp_path / "out", UsageContext(commercial_use="yes", distribution="public"),
    )
    bundle = Path(summary["report_bundle_dir"])
    readme = (bundle / "README.md").read_text(encoding="utf-8")
    details = (bundle / "details.md").read_text(encoding="utf-8")
    # The one-page summary names the cause instead of a generic "cannot read".
    assert "草稿已加密，读不出时间轴" in readme
    assert "不做解密" in details and "工程无法解析" in details


def test_cli_flag_and_doctor_expose_the_project_unpacker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("RIGHTS_PRECHECK_FONT_DB_DIR", str(tmp_path / "doctor_db"))
    root = tmp_path / "drafts" / "cli"
    _write_draft(root, _jianying_draft(root))

    rc = cli.main([
        "scan", str(root), "--detectors", "editing_project", "--follow-project-media", "--export-all",
        "--output", str(tmp_path / "out"), "--report-dir", str(tmp_path / "report"),
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["detectors_run"] == ["editing_project_inspect"]
    assert (Path(payload["report_bundle_dir"]) / "details.md").is_file()
    # The compliance exports accept the new asset kind instead of dropping or failing on it.
    run_dir = Path(payload["run_directory"])
    for name in ("spdx.json", "cyclonedx.json", "THIRD-PARTY-NOTICES.md", "results.sarif"):
        assert (run_dir / name).is_file(), name
    spdx = json.loads((run_dir / "spdx.json").read_text(encoding="utf-8"))
    (project_entry,) = [entry for entry in spdx["files"] if entry["fileName"] == "./draft_content.json"]
    assert "kind=editing_project" in project_entry["comment"]

    assert cli.main(["doctor"]) == 0
    doctor = json.loads(capsys.readouterr().out)
    assert doctor["topological_detectors"][0] == "editing_project_inspect"
    assert "editing_project_inspect" in doctor["builtin_detectors"]
    assert any(
        capability["capability"] == "editing_project_reference_unpack"
        for capability in doctor["free_offline_policy"]["free_offline_builtin"]
    )
