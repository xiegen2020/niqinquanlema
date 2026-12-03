from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
from unittest.mock import patch
import wave

import pytest

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from rights_precheck.detectors.audio_inspect import AudioInspectionDetector
from rights_precheck.detectors.base import RunContext
from rights_precheck.detectors.cli_tool import CommandResult
from rights_precheck.detectors.video_pipeline import VideoPipelineDetector
from rights_precheck.inventory import InventoryItem, sha256_file
from rights_precheck.ledger import LyricsCorpus, RightsLedger
from rights_precheck.models import Asset, Finding, UsageContext, make_asset_id
from rights_precheck.search_providers import build_web_search_queries


def _write_test_wav(path: Path, *, duration_s: float = 0.5, sample_rate: int = 16000) -> Path:
    n_frames = int(sample_rate * duration_s)
    samples = struct.pack("<" + "h" * n_frames, *[int(3000 * ((i % 32) / 32.0 - 0.5)) for i in range(n_frames)])
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(samples)
    return path


def _make_audio_item(path: Path, *, metadata: dict | None = None, parent_asset_id: str | None = None) -> InventoryItem:
    cid = "sha256:" + sha256_file(path)
    return InventoryItem(
        asset=Asset(
            asset_id=make_asset_id(path.name, None, cid),
            content_id=cid,
            kind="audio",
            path=path.name,
            mime="audio/wav",
            size=path.stat().st_size,
            source_path=path.name,
            parent_asset_id=parent_asset_id,
            metadata=metadata or {},
        ),
        absolute_path=path,
    )


def _make_video_item(path: Path) -> InventoryItem:
    path.write_bytes(b"FAKE_WEBM_HEADER_FOR_UNIT_TEST")
    cid = "sha256:" + sha256_file(path)
    return InventoryItem(
        asset=Asset(
            asset_id=make_asset_id(path.name, None, cid),
            content_id=cid,
            kind="video",
            path=path.name,
            mime="video/webm",
            size=path.stat().st_size,
            source_path=path.name,
        ),
        absolute_path=path,
    )


# ---------------------------------------------------------------------------
# Defect 1: Filter media editor/encoder promo URLs out of tag-derived URLs
# ---------------------------------------------------------------------------


def test_is_editor_or_encoder_tool_url_filters_editors_and_keeps_sources() -> None:
    from rights_precheck.detectors.audio_inspect import _is_editor_or_encoder_tool_url

    editor_urls = [
        "https://clipchamp.com/en/video-editor",
        "https://www.clipchamp.com/en/video-editor",
        "https://www.capcut.com/editor",
        "https://ffmpeg.org/",
        "https://www.audacityteam.org/",
        "https://obsproject.com/",
        "https://handbrake.fr/",
        "https://www.adobe.com/products/premiere.html",
        "https://www.canva.com/video-editor/",
        "https://invideo.io/make/video-editor/",
        "https://www.blackmagicdesign.com/products/davinciresolve",
        "https://kdenlive.org/",
        "https://shotcut.org/",
        "https://www.openshot.org/",
        "https://lame.sourceforge.io/",
        "https://xiph.org/vorbis/",
    ]
    for url in editor_urls:
        assert _is_editor_or_encoder_tool_url(url) is True, f"Expected editor/encoder URL rejected: {url}"

    # Promo strings reject even unknown hosts
    promo_cases = [
        ("https://some-random-editor.example/app", "Create videos with https://some-random-editor.example/app - free"),
        ("https://mytool.example/v1", "Made with https://mytool.example/v1"),
        ("https://mytool.example/v2", "Edited with MyTool https://mytool.example/v2"),
        ("https://mytool.example/v3", "Encoded with CustomEnc https://mytool.example/v3"),
    ]
    for url, raw_tag in promo_cases:
        assert _is_editor_or_encoder_tool_url(url, raw_tag) is True, f"Expected promo rejected: {raw_tag}"

    # Genuine media source URLs must be kept intact
    genuine_urls = [
        ("https://archive.org/details/jfk_1961_inaugural", "https://archive.org/details/jfk_1961_inaugural"),
        ("https://commons.wikimedia.org/wiki/File:Interview.webm", "Source: https://commons.wikimedia.org/wiki/File:Interview.webm"),
        ("https://incompetech.com/music/royalty-free/index.html?isrc=USUAN1100001", "Music from https://incompetech.com/music/royalty-free/index.html?isrc=USUAN1100001"),
        ("https://freemusicarchive.org/music/Artist/Album/Track", "Licensed via https://freemusicarchive.org/music/Artist/Album/Track"),
    ]
    for url, raw_tag in genuine_urls:
        assert _is_editor_or_encoder_tool_url(url, raw_tag) is False, f"Genuine URL must not be rejected: {url}"


def test_audio_inspect_strips_clipchamp_comment_url_and_keeps_real_source_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RIGHTS_PRECHECK_DISABLE_WHISPER", "1")
    wav_path = _write_test_wav(tmp_path / "interview.wav")
    item = _make_audio_item(wav_path)
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "work", network_allowed=False)
    det = AudioInspectionDetector()

    # Case A: Clipchamp comment only -> candidate source_url & landing_page must be None
    meta_promo = {
        "tool": "ffprobe",
        "duration_ms": 500,
        "sample_rate": 16000,
        "channels": 2,
        "codec": "pcm_s16le",
        "tags": {
            "comment": "Create videos with https://clipchamp.com/en/video-editor - free online video editor",
        },
    }
    with (
        patch("rights_precheck.detectors.audio_inspect._extract_audio_metadata", return_value=meta_promo),
        patch("rights_precheck.detectors.audio_inspect._compute_chromaprint", return_value=None),
    ):
        res_a = det.detect_workspace([item], ctx)
    f_a = next(f for f in res_a.findings_by_asset[item.asset.asset_id] if f["method"] == "audio_rights_precheck")
    assert f_a["candidate"]["source_url"] is None
    assert f_a["candidate"]["landing_page"] is None
    assert f_a["evidence"]["tag_source_url"] is None

    # Case B: Clipchamp comment + genuine Wikimedia description -> keeps Wikimedia URL
    meta_mixed = {
        **meta_promo,
        "tags": {
            "comment": "Create videos with https://clipchamp.com/en/video-editor - free online video editor",
            "description": "Original interview at https://commons.wikimedia.org/wiki/File:Wikimania_interview.webm",
        },
    }
    with (
        patch("rights_precheck.detectors.audio_inspect._extract_audio_metadata", return_value=meta_mixed),
        patch("rights_precheck.detectors.audio_inspect._compute_chromaprint", return_value=None),
    ):
        res_b = det.detect_workspace([item], ctx)
    f_b = next(f for f in res_b.findings_by_asset[item.asset.asset_id] if f["method"] == "audio_rights_precheck")
    assert f_b["candidate"]["source_url"] == "https://commons.wikimedia.org/wiki/File:Wikimania_interview.webm"
    assert f_b["candidate"]["landing_page"] == "https://commons.wikimedia.org/wiki/File:Wikimania_interview.webm"


# ---------------------------------------------------------------------------
# Defect 2: Stereo M/S Side-channel BGM dispatch threshold tightened to -42.0 dB
# ---------------------------------------------------------------------------


def _run_mocked_video_pipeline(
    tmp_path: Path,
    *,
    video_name: str,
    orig_max_db: float,
    side_max_db: float | None,
    orig_mean_db: float = -24.0,
    side_mean_db: float | None = -62.0,
) -> tuple[object, list[dict], dict]:
    vid_path = tmp_path / video_name
    item = _make_video_item(vid_path)
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    ctx = RunContext(
        usage=usage,
        input_root=tmp_path,
        work_dir=tmp_path / f"work_{video_name}",
        derived_dir=tmp_path / f"derived_{video_name}",
        network_allowed=False,
    )
    det = VideoPipelineDetector()

    fake_probe = {
        "format": {"duration": "10.0"},
        "streams": [
            {"index": 0, "codec_type": "video", "codec_name": "vp9", "avg_frame_rate": "30/1", "r_frame_rate": "30/1"},
            {"index": 1, "codec_type": "audio", "codec_name": "opus", "channels": 2, "time_base": "1/48000"},
        ],
    }

    def _fake_run_cli(cmd: list[str], **_kwargs):
        out_path = Path(cmd[-1])
        if out_path.suffix == ".wav":
            _write_test_wav(out_path, duration_s=0.1)
        elif out_path.suffix == ".mp4":
            out_path.write_bytes(b"FAKE_PROXY_MP4")
        return CommandResult(command=cmd, returncode=0, stdout="", stderr="", timed_out=False, duration_ms=10)

    def _fake_audio_filter(ffmpeg_bin, src_audio, dest_dir, prefix, af_expr, **_kwargs):
        p = Path(dest_dir) / f"{prefix}.wav"
        _write_test_wav(p, duration_s=0.1)
        return p, "sha256:" + sha256_file(p)

    def _fake_probe_vol(_ffmpeg_bin: str, audio_path: Path):
        name = audio_path.name
        if "music_bgm_side" in name:
            return side_mean_db, side_max_db
        if "narration_speech" in name:
            return -22.0, -10.0
        return orig_mean_db, orig_max_db

    fake_asr = {
        "engine": "faster-whisper",
        "status": "ok",
        "model_id": "base",
        "language": "en",
        "segments": [
            {"index": 0, "start_ms": 0, "end_ms": 4000, "text": "Welcome to Wikimania interview session with our guests today."},
        ],
        "truncated": False,
        "covered_end_ms": 4000,
    }

    with (
        patch.object(
            det,
            "_get_build_info",
            return_value={"ffmpeg_path": "ffmpeg", "ffprobe_path": "ffprobe", "version": "7.0"},
        ),
        patch("rights_precheck.detectors.video_pipeline.ffprobe_media", return_value=fake_probe),
        patch("rights_precheck.detectors.video_pipeline.run_cli", side_effect=_fake_run_cli),
        patch("rights_precheck.detectors.video_pipeline._run_ffmpeg_audio_filter", side_effect=_fake_audio_filter),
        patch("rights_precheck.detectors.video_pipeline._probe_audio_volume_db", side_effect=_fake_probe_vol),
        patch("rights_precheck.detectors.video_pipeline.transcribe_audio_offline", return_value=fake_asr),
        patch("rights_precheck.detectors.video_pipeline._detect_scene_pts_ms", return_value=([], None)),
        patch.object(det, "_extract_full_res_frame", return_value=False),
    ):
        res = det.detect_workspace([item], ctx)

    derived_audio = [d for d in res.derived_assets if d["kind"] == "audio"]
    vid_finding = next(f for f in res.findings_by_asset[item.asset.asset_id] if f["method"] == "video_cross_media_dispatch")
    audio_iso = vid_finding["evidence"]["audio_isolation"]
    return res, derived_audio, audio_iso


def test_video_pipeline_tightens_side_bgm_threshold_to_minus_42db(tmp_path: Path) -> None:
    assert VideoPipelineDetector().rules_version == "video-pipeline-2026-12-v13"

    # 1. Wikimania interview case: stereo Opus quantization noise Side max=-50.4 dB -> MUST NOT emit music_bgm
    _, derived_interview, iso_interview = _run_mocked_video_pipeline(
        tmp_path,
        video_name="video_wikimania_interview.webm",
        orig_max_db=-12.0,
        side_max_db=-50.4,
    )
    roles_interview = {d["metadata"]["audio_role"] for d in derived_interview}
    assert "music_bgm" not in roles_interview
    assert "mixed_original" in roles_interview
    assert "narration_speech" in roles_interview
    mixed_interview = next(d for d in derived_interview if d["metadata"]["audio_role"] == "mixed_original")
    assert mixed_interview["metadata"].get("pure_speech_like") is True
    assert iso_interview.get("side_bgm_skipped_low_energy") is True
    assert any("42" in n or "music_bgm" in n for n in (iso_interview.get("notes") or []))

    # 2. Boundary cases: Side max == -42.0 dB and Side max is None -> MUST also skip music_bgm
    for tag, side_val in (("exact42.webm", -42.0), ("none_side.webm", None)):
        _, derived_b, iso_b = _run_mocked_video_pipeline(
            tmp_path,
            video_name=tag,
            orig_max_db=-10.0,
            side_max_db=side_val,
        )
        roles_b = {d["metadata"]["audio_role"] for d in derived_b}
        assert "music_bgm" not in roles_b, f"music_bgm should be skipped for side_max_db={side_val}"
        assert iso_b.get("side_bgm_skipped_low_energy") is True
        mixed_b = next(d for d in derived_b if d["metadata"]["audio_role"] == "mixed_original")
        assert mixed_b["metadata"].get("pure_speech_like") is True

    # 3. Concert music video case: Side max=-18.8 dB > -42.0 -> MUST still emit music_bgm
    _, derived_concert, iso_concert = _run_mocked_video_pipeline(
        tmp_path,
        video_name="video_concert_maria_jaume.webm",
        orig_max_db=-6.0,
        side_max_db=-18.8,
        side_mean_db=-26.0,
    )
    roles_concert = {d["metadata"]["audio_role"] for d in derived_concert}
    assert {"mixed_original", "narration_speech", "music_bgm"} <= roles_concert
    assert iso_concert.get("side_bgm_skipped_low_energy") is False
    mixed_concert = next(d for d in derived_concert if d["metadata"]["audio_role"] == "mixed_original")
    assert not mixed_concert["metadata"].get("pure_speech_like")

    # 4. Silent video case (Blender pattern): orig_max_db=-60.0 <= -55.0 -> overall silent gate still skips ALL audio
    _, derived_silent, iso_silent = _run_mocked_video_pipeline(
        tmp_path,
        video_name="video_blender_silent.webm",
        orig_max_db=-60.0,
        side_max_db=-70.0,
    )
    assert derived_silent == []
    assert iso_silent.get("audio_silent") is True


# ---------------------------------------------------------------------------
# Defect 3: Spoken prose detection & routing to article_plagiarism_check
# ---------------------------------------------------------------------------


def test_looks_like_spoken_prose_en_cjk_and_sung_lyrics() -> None:
    from rights_precheck.detectors.audio_inspect import _looks_like_spoken_prose

    jfk_speech = [
        {"start_ms": 0, "end_ms": 6000, "text": "We observe today not a victory of party, but a celebration of freedom, symbolizing an end as well as a beginning."},
        {"start_ms": 6000, "end_ms": 12000, "text": "For I have sworn before you and Almighty God the same solemn oath our forebears prescribed nearly a century and three quarters ago."},
        {"start_ms": 12000, "end_ms": 18000, "text": "Let the word go forth from this time and place, to friend and foe alike, that the torch has been passed to a new generation."},
    ]
    assert _looks_like_spoken_prose(jfk_speech) is True

    # Spoken prose mixed with filler segments still detected
    jfk_with_filler = [{"start_ms": 0, "end_ms": 1000, "text": "[Applause]"}, *jfk_speech]
    assert _looks_like_spoken_prose(jfk_with_filler) is True

    # Chinese speech (>=3 segments, >=80 CJK chars, avg >=28 CJK chars/segment)
    zh_speech = [
        {"start_ms": 0, "end_ms": 5000, "text": "各位观众大家好，今天我们非常荣幸邀请到开源社区的多位核心维护者一起探讨软件合规与治理实践。"},
        {"start_ms": 5000, "end_ms": 10000, "text": "在实际的跨媒介内容生产流程中，视频解说与访谈音频往往包含大量连续口播段落，需要核查原始讲稿授权。"},
        {"start_ms": 10000, "end_ms": 15000, "text": "因此我们建议团队在发布商业宣传片之前，先通过离线工具建立完整的素材来源与书面许可台账以降低风险。"},
    ]
    assert _looks_like_spoken_prose(zh_speech) is True

    # Short English song lyrics -> False
    song_en = [
        {"start_ms": 0, "end_ms": 4000, "text": "O say can you see, by the dawn's early light"},
        {"start_ms": 4000, "end_ms": 8000, "text": "What so proudly we hailed at the twilight's last gleaming"},
        {"start_ms": 8000, "end_ms": 12000, "text": "Whose broad stripes and bright stars"},
        {"start_ms": 12000, "end_ms": 16000, "text": "Through the perilous fight"},
    ]
    assert _looks_like_spoken_prose(song_en) is False

    # Short Chinese song lyrics -> False
    song_zh = [
        {"start_ms": 0, "end_ms": 3000, "text": "你问我爱你有多深"},
        {"start_ms": 3000, "end_ms": 6000, "text": "我爱你有几分"},
        {"start_ms": 6000, "end_ms": 9000, "text": "我的情也真我的爱也真"},
        {"start_ms": 9000, "end_ms": 12000, "text": "月亮代表我的心"},
    ]
    assert _looks_like_spoken_prose(song_zh) is False

    # Too few segments (<3) -> False
    assert _looks_like_spoken_prose(jfk_speech[:2]) is False


def test_audio_inspect_surfaces_spoken_prose_and_pure_speech_like_in_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wav_path = _write_test_wav(tmp_path / "speech_en_jfk_1961.wav")
    jfk_segments = [
        {"index": 0, "start_ms": 0, "end_ms": 6000, "text": "We observe today not a victory of party, but a celebration of freedom, symbolizing an end as well as a beginning.", "source": "faster_whisper_offline"},
        {"index": 1, "start_ms": 6000, "end_ms": 12000, "text": "For I have sworn before you and Almighty God the same solemn oath our forebears prescribed nearly a century and three quarters ago.", "source": "faster_whisper_offline"},
        {"index": 2, "start_ms": 12000, "end_ms": 18000, "text": "Let the word go forth from this time and place, to friend and foe alike, that the torch has been passed to a new generation.", "source": "faster_whisper_offline"},
    ]
    fake_asr = {
        "engine": "faster-whisper",
        "status": "ok",
        "model_id": "base",
        "language": "en",
        "segments": jfk_segments,
        "truncated": False,
        "covered_end_ms": 18000,
    }
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "work", network_allowed=False)

    # 1. Standalone speech with NO song match -> likely_spoken_prose=True, pure_speech_like=False
    item_speech = _make_audio_item(wav_path)
    det_no_corpus = AudioInspectionDetector()
    with (
        patch("rights_precheck.detectors.audio_inspect.transcribe_audio_offline", return_value=fake_asr),
        patch("rights_precheck.detectors.audio_inspect._compute_chromaprint", return_value=None),
    ):
        res1 = det_no_corpus.detect_workspace([item_speech], ctx)
    f1 = next(f for f in res1.findings_by_asset[item_speech.asset.asset_id] if f["method"] == "audio_rights_precheck")
    assert f1["evidence"]["likely_spoken_prose"] is True
    assert f1["evidence"]["pure_speech_like"] is False

    # 2. If a song matched in lyrics corpus -> likely_spoken_prose MUST be False
    corpus_file = tmp_path / "corpus_prose_match.json"
    corpus_file.write_text(
        json.dumps([
            {
                "song_id": "song_prose_1",
                "title": "Hypothetical Spoken Word Track",
                "artist": "Artist",
                "commercial_status": "commercial_restricted",
                "lyrics_lines": [
                    "We observe today not a victory of party, but a celebration of freedom",
                    "Let the word go forth from this time and place",
                ],
            }
        ]),
        encoding="utf-8",
    )
    det_with_corpus = AudioInspectionDetector(lyrics_corpus=LyricsCorpus.from_path(corpus_file))
    with (
        patch("rights_precheck.detectors.audio_inspect.transcribe_audio_offline", return_value=fake_asr),
        patch("rights_precheck.detectors.audio_inspect._compute_chromaprint", return_value=None),
    ):
        res2 = det_with_corpus.detect_workspace([item_speech], ctx)
    f2 = next(f for f in res2.findings_by_asset[item_speech.asset.asset_id] if f["method"] == "audio_rights_precheck")
    assert f2["evidence"]["likely_spoken_prose"] is False

    # 3. Derived video audio with pure_speech_like=True metadata -> surfaced in evidence
    item_vid_audio = _make_audio_item(
        wav_path,
        metadata={"audio_role": "mixed_original", "derived_from_video": True, "pure_speech_like": True},
        parent_asset_id="asset_parent_vid",
    )
    with (
        patch("rights_precheck.detectors.audio_inspect.transcribe_audio_offline", return_value={**fake_asr, "segments": [{"index": 0, "start_ms": 0, "end_ms": 4000, "text": "Hello everyone, welcome to our interview today.", "source": "faster_whisper_offline"}]}),
        patch("rights_precheck.detectors.audio_inspect._compute_chromaprint", return_value=None),
    ):
        res3 = det_no_corpus.detect_workspace([item_vid_audio], ctx)
    f3 = next(f for f in res3.findings_by_asset[item_vid_audio.asset.asset_id] if f["method"] == "audio_rights_precheck")
    assert f3["evidence"]["pure_speech_like"] is True


def test_search_providers_routes_spoken_prose_and_pure_speech_to_article_plagiarism() -> None:
    asset = Asset(
        asset_id="aud_jfk",
        content_id="sha256:" + ("1" * 64),
        kind="audio",
        path="speech_en_jfk_1961.ogg",
        mime="audio/ogg",
        size=2048,
        source_path="speech_en_jfk_1961.ogg",
    )
    segments = [
        {"start_ms": 0, "end_ms": 5000, "text": "We observe today not a victory of party, but a celebration of freedom."},
        {"start_ms": 5000, "end_ms": 10000, "text": "Ask not what your country can do for you, ask what you can do for your country."},
        {"start_ms": 10000, "end_ms": 15000, "text": "Let the word go forth from this time and place, to friend and foe alike."},
        {"start_ms": 15000, "end_ms": 20000, "text": "The world is very different now for man holds in his mortal hands great power."},
        {"start_ms": 20000, "end_ms": 25000, "text": "Good evening."},
    ]
    finding_prose = Finding(
        finding_id="f_jfk",
        asset_id="aud_jfk",
        detector="audio_inspect",
        detector_version="0.1.0",
        method="audio_rights_precheck",
        status="needs_information",
        risk="medium",
        evidence={
            "audio_role": "standalone_audio",
            "likely_spoken_prose": True,
            "pure_speech_like": False,
            "matched_songs": [],
            "stage1_transcript_list": segments,
        },
    )
    wq = build_web_search_queries([asset], [finding_prose])
    assert wq["queries"]["lyrics_song_lookup"] == []
    art_qs = wq["queries"]["article_plagiarism_check"]
    assert 1 <= len(art_qs) <= 3
    for q in art_qs:
        assert q["purpose"] == "核查疑似演讲/访谈/口播音频的原始出处与授权许可"
        assert "歌词 歌名 歌手" not in q["query"]
        assert q["asset_path"] == "speech_en_jfk_1961.ogg"

    # pure_speech_like=True (from video_pipeline) also routes to article_plagiarism_check
    finding_interview = Finding(
        finding_id="f_int",
        asset_id="aud_jfk",
        detector="audio_inspect",
        detector_version="0.1.0",
        method="audio_rights_precheck",
        status="needs_information",
        risk="medium",
        evidence={
            "audio_role": "mixed_original",
            "likely_spoken_prose": False,
            "pure_speech_like": True,
            "matched_songs": [],
            "stage1_transcript_list": [
                {"start_ms": 0, "end_ms": 4000, "text": "Hello and welcome to our Wikimania interview session."},
                {"start_ms": 4000, "end_ms": 8000, "text": "Today we are talking about open knowledge communities."},
            ],
        },
    )
    wq_int = build_web_search_queries([asset], [finding_interview])
    assert wq_int["queries"]["lyrics_song_lookup"] == []
    assert len(wq_int["queries"]["article_plagiarism_check"]) == 2
    assert all(
        q["purpose"] == "核查疑似演讲/访谈/口播音频的原始出处与授权许可"
        for q in wq_int["queries"]["article_plagiarism_check"]
    )

    # If a song WAS matched, do NOT divert to article_plagiarism_check
    finding_matched = Finding(
        finding_id="f_matched",
        asset_id="aud_jfk",
        detector="audio_inspect",
        detector_version="0.1.0",
        method="audio_rights_precheck",
        status="candidate_match",
        risk="high",
        evidence={
            "audio_role": "mixed_original",
            "likely_spoken_prose": False,
            "pure_speech_like": True,
            "matched_songs": [{"title": "Some Song", "artist": "Singer", "top_raw_score": 95.0}],
            "stage1_transcript_list": [
                {"start_ms": 0, "end_ms": 4000, "text": "O say can you see by the dawn's early light"},
            ],
        },
    )
    wq_matched = build_web_search_queries([asset], [finding_matched])
    assert wq_matched["queries"]["article_plagiarism_check"] == []


# ---------------------------------------------------------------------------
# Defect 4: Public-domain composition vs modern recording two-layer guidance
# ---------------------------------------------------------------------------


def test_audio_inspect_public_domain_two_layer_recommendation_and_rules_version(tmp_path: Path) -> None:
    assert AudioInspectionDetector().rules_version == "audio-rules-2026-12-v20"

    wav_path = _write_test_wav(tmp_path / "vocal_en_star_spangled_banner.wav")
    item = _make_audio_item(wav_path)
    corpus_file = tmp_path / "pd_corpus.json"
    corpus_file.write_text(
        json.dumps([
            {
                "song_id": "pd_ssb",
                "title": "The Star-Spangled Banner",
                "artist": "Francis Scott Key",
                "commercial_status": "public_domain",
                "license": "Public-Domain",
                "lyrics_lines": [
                    "O say can you see, by the dawn's early light",
                    "What so proudly we hailed at the twilight's last gleaming",
                ],
            }
        ]),
        encoding="utf-8",
    )
    fake_asr = {
        "engine": "faster-whisper",
        "status": "ok",
        "model_id": "base",
        "language": "en",
        "segments": [
            {"index": 0, "start_ms": 0, "end_ms": 5000, "text": "O say can you see, by the dawn's early light", "source": "faster_whisper_offline"},
            {"index": 1, "start_ms": 5000, "end_ms": 10000, "text": "What so proudly we hailed at the twilight's last gleaming", "source": "faster_whisper_offline"},
        ],
        "truncated": False,
        "covered_end_ms": 10000,
    }
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "work", network_allowed=False)

    # Without ledger verifying recording rights -> conservative high risk + explicit two-layer recommendation
    det = AudioInspectionDetector(lyrics_corpus=LyricsCorpus.from_path(corpus_file))
    with (
        patch("rights_precheck.detectors.audio_inspect.transcribe_audio_offline", return_value=fake_asr),
        patch("rights_precheck.detectors.audio_inspect._compute_chromaprint", return_value=None),
    ):
        eval_res = det.evaluate_with_context(det.detect_workspace([item], ctx), usage)

    match_f = next(f for f in eval_res.findings_by_asset[item.asset.asset_id] if f["method"] == "audio_lyrics_song_match")
    assert match_f["status"] == "candidate_match"
    assert match_f["risk"] == "high"
    assert match_f["recommendations"][0] == (
        "候选词曲《The Star-Spangled Banner》在本地词库标注为公有领域，但当前具体录音版本、编曲与表演者权（邻接权）仍可能受版权保护；"
        "请核实该录音制品权授权并写入 --rights-ledger，或替换为已清权录音"
    )

    # With SHA-256 verified ledger clearing both recording & composition rights -> verified_license / low
    ledger_file = tmp_path / "ledger.json"
    ledger_file.write_text(
        json.dumps([
            {
                "sha256": sha256_file(wav_path),
                "song_title": "The Star-Spangled Banner",
                "artist": "Francis Scott Key",
                "license": "CC0-1.0",
                "recording_rights": {"cleared": True, "license": "CC0-1.0", "commercial_ok": True, "regions": ["global"], "platforms": ["all"]},
                "composition_rights": {"cleared": True, "license": "Public-Domain", "commercial_ok": True, "regions": ["global"], "platforms": ["all"]},
            }
        ]),
        encoding="utf-8",
    )
    det_cleared = AudioInspectionDetector(
        rights_ledger=RightsLedger.from_file(ledger_file),
        lyrics_corpus=LyricsCorpus.from_path(corpus_file),
    )
    with (
        patch("rights_precheck.detectors.audio_inspect.transcribe_audio_offline", return_value=fake_asr),
        patch("rights_precheck.detectors.audio_inspect._compute_chromaprint", return_value=None),
    ):
        eval_cleared = det_cleared.evaluate_with_context(det_cleared.detect_workspace([item], ctx), usage)
    cleared_f = next(
        f for f in eval_cleared.findings_by_asset[item.asset.asset_id] if f["method"] == "audio_lyrics_song_match"
    )
    assert cleared_f["status"] == "verified_license"
    assert cleared_f["risk"] == "low"


def test_spoken_prose_audio_uses_speech_rights_taxonomy_and_recommendation(tmp_path: Path) -> None:
    from rights_precheck.rights_taxonomy import infer_rights_implicated

    wav_path = _write_test_wav(tmp_path / "speech_jfk.wav")
    item = _make_audio_item(wav_path)
    jfk_segments = [
        {"index": 0, "start_ms": 0, "end_ms": 6000, "text": "We observe today not a victory of party, but a celebration of freedom, symbolizing an end as well as a beginning.", "source": "faster_whisper_offline"},
        {"index": 1, "start_ms": 6000, "end_ms": 12000, "text": "For I have sworn before you and Almighty God the same solemn oath our forebears prescribed nearly a century and three quarters ago.", "source": "faster_whisper_offline"},
        {"index": 2, "start_ms": 12000, "end_ms": 18000, "text": "Let the word go forth from this time and place, to friend and foe alike, that the torch has been passed to a new generation.", "source": "faster_whisper_offline"},
    ]
    fake_asr = {
        "engine": "faster-whisper",
        "status": "ok",
        "model_id": "base",
        "language": "en",
        "segments": jfk_segments,
        "truncated": False,
        "covered_end_ms": 18000,
    }
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "work_sp", network_allowed=False)

    det = AudioInspectionDetector()
    with (
        patch("rights_precheck.detectors.audio_inspect.transcribe_audio_offline", return_value=fake_asr),
        patch("rights_precheck.detectors.audio_inspect._compute_chromaprint", return_value=None),
    ):
        eval_res = det.evaluate_with_context(det.detect_workspace([item], ctx), usage)

    f = next(x for x in eval_res.findings_by_asset[item.asset.asset_id] if x["method"] == "audio_rights_precheck")
    assert f["evidence"]["likely_spoken_prose"] is True
    assert "演讲" in f["recommendations"][0] or "口播" in f["recommendations"][0]
    assert "替换为已清权配乐" not in f["recommendations"][0]

    rights = infer_rights_implicated(
        detector="audio_inspect",
        method=f["method"],
        status=f["status"],
        risk=f["risk"],
        evidence=f["evidence"],
    )
    cats = [r["right_category"] for r in rights]
    assert any("演讲" in c or "口播" in c for c in cats)
    assert not any("音乐作品著作权（词曲）" in c for c in cats)


def test_search_providers_backfills_artist_from_ledger_record_author() -> None:
    asset = Asset(
        asset_id="aud_strat",
        content_id="sha256:" + ("b" * 64),
        kind="audio",
        path="music_cc_by_macleod_stratosphere.oga",
        mime="audio/ogg",
        size=4096,
        source_path="music_cc_by_macleod_stratosphere.oga",
    )
    finding = Finding(
        finding_id="f_strat",
        asset_id="aud_strat",
        detector="audio_inspect",
        detector_version="0.1.0",
        method="audio_rights_precheck",
        status="needs_information",
        risk="medium",
        candidate={"title": "Stratosphere", "author": None},
        evidence={
            "audio_role": "standalone_audio",
            "ledger_match_basis": "sha256_verified",
            "ledger_record": {
                "title": "Stratosphere",
                "author": "Kevin MacLeod",
                "license": "CC-BY-3.0",
            },
        },
    )
    wq = build_web_search_queries([asset], [finding])
    auth_qs = wq["queries"]["song_commercial_license"]
    assert len(auth_qs) == 1
    assert auth_qs[0]["artist"] == "Kevin MacLeod"
    assert '"Kevin MacLeod"' in auth_qs[0]["query"]
