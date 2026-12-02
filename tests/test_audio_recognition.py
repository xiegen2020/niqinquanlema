from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import io
import json
from pathlib import Path
import struct
from unittest.mock import patch
import wave

import pytest

from rights_precheck.audio_recognition import (
    _sign_tencent_tc3,
    compute_clip_offsets_ms,
    load_audio_recognition_config,
    recognize_audio_with_providers,
    recognize_with_acrcloud_cn,
    recognize_with_tencent_mps_music,
    recognize_with_xfyun_music,
)
from rights_precheck.cli import main
from rights_precheck.inventory import sha256_file
from rights_precheck.snapshot import SnapshotError

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_PATH = ROOT / "skills" / "rights-precheck" / "references" / "audio-recognition-providers.template.json"


def _write_test_wav(path: Path, *, duration_s: float = 1.0, sample_rate: int = 16000) -> Path:
    """Create a minimal deterministic mono 16-bit PCM WAV file for offline tests."""
    n_frames = int(sample_rate * duration_s)
    samples = struct.pack("<" + "h" * n_frames, *[int(4000 * ((i % 32) / 32.0 - 0.5)) for i in range(n_frames)])
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(samples)
    return path


def _run_cli(args: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = main(args)
    return rc, buf.getvalue()


def test_blank_template_loads_disabled_and_secret_free() -> None:
    cfg = load_audio_recognition_config(TEMPLATE_PATH)
    assert cfg.mode == "disabled"
    assert cfg.trigger_policy == "unresolved_only"
    assert cfg.clip_duration_seconds == 12
    assert cfg.max_clips_per_track == 1
    assert cfg.active_provider_names() == []
    pub = cfg.to_public_dict()
    assert pub["default_status"] == "disabled_by_default"
    assert set(pub["providers"].keys()) == {"xfyun_music", "acrcloud_cn", "tencent_mps_music"}
    for info in pub["providers"].values():
        assert info["configured"] is False
        assert info["enabled"] is False
        assert info["region"] == "CN"


def test_config_strict_validation_and_secret_isolation(tmp_path: Path) -> None:
    secret_cfg = tmp_path / "rec.json"
    secret_cfg.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "mode": "configured_api_enabled",
                "trigger_policy": "unresolved_only",
                "clip_duration_seconds": 10,
                "max_clips_per_track": 2,
                "fallback_order": ["xfyun_music", "acrcloud_cn"],
                "providers": {
                    "xfyun_music": {
                        "enabled": True,
                        "app_id": "XF_SUPER_APPID_999",
                        "api_key": "XF_SUPER_SECRET_KEY_888",
                    },
                    "acrcloud_cn": {
                        "enabled": True,
                        "host": "identify-cn-north-1.acrcloud.com",
                        "access_key": "ACR_SUPER_KEY_777",
                        "access_secret": "ACR_SUPER_SECRET_666",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    cfg = load_audio_recognition_config(secret_cfg)
    assert cfg.active_provider_names() == ["xfyun_music", "acrcloud_cn"]
    pub_text = json.dumps(cfg.to_public_dict(), ensure_ascii=False)
    for secret in ("XF_SUPER_APPID_999", "XF_SUPER_SECRET_KEY_888", "ACR_SUPER_KEY_777", "ACR_SUPER_SECRET_666"):
        assert secret not in pub_text
        assert secret not in cfg.cache_fingerprint()

    # Invalid mode / host / unknown key / duplicate key are rejected
    bad_mode = tmp_path / "bad_mode.json"
    bad_mode.write_text(json.dumps({"mode": "invalid_mode"}), encoding="utf-8")
    with pytest.raises(ValueError, match="mode"):
        load_audio_recognition_config(bad_mode)

    bad_host = tmp_path / "bad_host.json"
    bad_host.write_text(
        json.dumps({"providers": {"acrcloud_cn": {"host": "https://bad/path"}}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="hostname"):
        load_audio_recognition_config(bad_host)

    dup_json = tmp_path / "dup.json"
    dup_json.write_text('{"mode": "disabled", "mode": "configured_api_enabled"}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_audio_recognition_config(dup_json)

    bad_dur = tmp_path / "bad_dur.json"
    bad_dur.write_text(json.dumps({"clip_duration_seconds": 99}), encoding="utf-8")
    with pytest.raises(ValueError, match="clip_duration_seconds"):
        load_audio_recognition_config(bad_dur)


def test_clip_offsets_deterministic() -> None:
    assert compute_clip_offsets_ms(8000, clip_duration_ms=12000, max_clips=3) == [0]
    assert compute_clip_offsets_ms(100000, clip_duration_ms=12000, max_clips=1) == [15000]
    assert compute_clip_offsets_ms(100000, clip_duration_ms=12000, max_clips=3) == [15000, 50000, 80000]


def test_xfyun_music_signing_parsing_and_error_redaction() -> None:
    captured: dict[str, object] = {}

    def _fake_post(url, *, body, headers, **kwargs):
        captured["url"] = url
        captured["body"] = body
        captured["headers"] = headers
        if kwargs.get("on_network_connect"):
            kwargs["on_network_connect"]()
        return {
            "code": "0",
            "desc": "success",
            "sid": "wbh001",
            "data": [
                {
                    "song": "晴天",
                    "song_id": "10086",
                    "singer": "周杰伦",
                    "start_time": 1200,
                    "end_time": 13200,
                    "score": 0.92,
                }
            ],
        }

    net_events: list[str] = []
    with patch("rights_precheck.audio_recognition.post_json_pinned", side_effect=_fake_post):
        res = recognize_with_xfyun_music(
            b"RIFFtestaudio",
            {
                "app_id": "my_appid_123",
                "api_key": "my_secret_apikey_456",
                "endpoint": "https://webqbh.xfyun.cn/v1/service/v1/qbh",
                "engine_type": "afs",
                "sample_rate": "16000",
            },
            query_start_ms=15000,
            query_end_ms=27000,
            on_network_connect=lambda: net_events.append("xfyun"),
        )

    assert res["ok"] is True
    assert net_events == ["xfyun"]
    assert len(res["matches"]) == 1
    m = res["matches"][0]
    assert m["provider"] == "xfyun_music"
    assert m["title"] == "晴天"
    assert m["artist"] == "周杰伦"
    assert m["db_start_ms"] == 1200
    assert m["query_start_ms"] == 15000

    hdrs = captured["headers"]
    assert isinstance(hdrs, dict)
    assert hdrs["X-Appid"] == "my_appid_123"
    decoded_param = json.loads(base64.b64decode(hdrs["X-Param"]).decode("utf-8"))
    assert decoded_param["engine_type"] == "afs"
    assert decoded_param["aue"] == "raw"
    assert decoded_param["sample_rate"] == "16000"
    expected_sum = hashlib.md5(
        ("my_secret_apikey_456" + hdrs["X-CurTime"] + hdrs["X-Param"]).encode("utf-8")
    ).hexdigest()
    assert hdrs["X-CheckSum"] == expected_sum

    # Secret redaction on network exception
    with patch(
        "rights_precheck.audio_recognition.post_json_pinned",
        side_effect=SnapshotError("http_error:401 leaked my_secret_apikey_456"),
    ):
        err_res = recognize_with_xfyun_music(
            b"RIFFtestaudio",
            {"app_id": "my_appid_123", "api_key": "my_secret_apikey_456"},
            query_start_ms=0,
            query_end_ms=12000,
        )
    assert err_res["ok"] is False
    assert err_res["error"] == "http_error:401"
    assert "my_secret_apikey_456" not in json.dumps(err_res)


def test_acrcloud_cn_hmac_multipart_and_label_isrc_parsing() -> None:
    captured: dict[str, object] = {}

    def _fake_post(url, *, body, headers, **kwargs):
        captured["url"] = url
        captured["body"] = body
        captured["headers"] = headers
        return {
            "status": {"code": 0, "msg": "Success", "version": "1.0"},
            "metadata": {
                "music": [
                    {
                        "acrid": "acr_001",
                        "title": "River Flows in You",
                        "artists": [{"name": "Yiruma"}],
                        "album": {"name": "First Love"},
                        "label": "Sony Music Entertainment",
                        "release_date": "2001-12-01",
                        "score": 98,
                        "db_begin_time_offset_ms": 5000,
                        "db_end_time_offset_ms": 17000,
                        "external_ids": {"isrc": "KRSM10100001", "iswc": "T0000000001"},
                    }
                ]
            },
        }

    with patch("rights_precheck.audio_recognition.post_json_pinned", side_effect=_fake_post):
        res = recognize_with_acrcloud_cn(
            b"WAVBYTES",
            {
                "host": "identify-cn-north-1.acrcloud.com",
                "access_key": "acr_ak_1",
                "access_secret": "acr_sk_2",
                "data_type": "audio",
            },
            query_start_ms=0,
            query_end_ms=12000,
        )

    assert res["ok"] is True
    assert captured["url"] == "https://identify-cn-north-1.acrcloud.com/v1/identify"
    raw_body = captured["body"]
    assert isinstance(raw_body, bytes)
    assert b'name="access_key"\r\n\r\nacr_ak_1' in raw_body
    assert b'name="sample_bytes"\r\n\r\n8' in raw_body
    assert b'filename="clip.wav"' in raw_body

    # Verify HMAC-SHA1 signature embedded in multipart body matches timestamp
    body_text = raw_body.decode("latin-1")
    ts_part = body_text.split('name="timestamp"\r\n\r\n', 1)[1].split("\r\n", 1)[0]
    sig_part = body_text.split('name="signature"\r\n\r\n', 1)[1].split("\r\n", 1)[0]
    sts = f"POST\n/v1/identify\nacr_ak_1\naudio\n1\n{ts_part}"
    expected_sig = base64.b64encode(hmac.new(b"acr_sk_2", sts.encode("utf-8"), hashlib.sha1).digest()).decode("ascii")
    assert sig_part == expected_sig

    m = res["matches"][0]
    assert m["title"] == "River Flows in You"
    assert m["artist"] == "Yiruma"
    assert m["label"] == "Sony Music Entertainment"
    assert m["isrc"] == "KRSM10100001"
    assert m["raw_score"] == 98.0

    # ACRCloud status code 1001 == clean no-match
    with patch(
        "rights_precheck.audio_recognition.post_json_pinned",
        return_value={"status": {"code": 1001, "msg": "No result"}},
    ):
        no_hit = recognize_with_acrcloud_cn(
            b"WAVBYTES",
            {"host": "identify-cn-north-1.acrcloud.com", "access_key": "a", "access_secret": "b"},
            query_start_ms=0,
            query_end_ms=12000,
        )
    assert no_hit["ok"] is True
    assert no_hit["matches"] == []


def test_tencent_mps_local_skip_and_url_tc3_flow() -> None:
    # Pure local file without source_url or COS must skip cleanly with zero network calls
    with patch("rights_precheck.audio_recognition.post_json_pinned") as mock_post:
        skipped = recognize_with_tencent_mps_music(
            {"secret_id": "sid_1", "secret_key": "skey_2", "region": "ap-guangzhou"},
            source_url=None,
            cos_object_key=None,
        )
    assert skipped["skipped"] is True
    assert skipped["error"] == "local_file_requires_public_url_or_cos"
    mock_post.assert_not_called()

    # Verify TC3 signature structure
    tc3_headers = _sign_tencent_tc3(
        secret_id="sid_1",
        secret_key="skey_2",
        service="mps",
        host="mps.tencentcloudapi.com",
        action="ProcessMedia",
        version="2019-06-12",
        region="ap-guangzhou",
        payload_bytes=b'{"test":1}',
        timestamp=1700000000,
    )
    assert tc3_headers["Authorization"].startswith("TC3-HMAC-SHA256 Credential=sid_1/2023-11-14/mps/tc3_request")
    assert tc3_headers["X-TC-Action"] == "ProcessMedia"

    # Full URL submit + poll -> MusicRecognitionResultSet
    calls: list[str] = []

    def _fake_mps(url, *, body, headers, **kwargs):
        action = headers["X-TC-Action"]
        calls.append(action)
        if action == "ProcessMedia":
            req_json = json.loads(body.decode("utf-8"))
            assert req_json["AiAnalysisTask"]["Definition"] == 21
            return {"Response": {"TaskId": "task-999", "RequestId": "req-1"}}
        assert action == "DescribeTaskDetail"
        return {
            "Response": {
                "TaskId": "task-999",
                "Status": "FINISH",
                "WorkflowTask": {
                    "TaskOutput": {
                        "AiAnalysisTaskResult": {
                            "Output": {
                                "MusicRecognitionResultSet": [
                                    {
                                        "Song": "夜曲",
                                        "Artist": "周杰伦",
                                        "Album": "十一月的萧邦",
                                        "StartOffsetTime": 5.0,
                                        "EndOffsetTime": 20.0,
                                        "Confidence": 96.5,
                                    }
                                ]
                            }
                        }
                    }
                },
            }
        }

    with patch("rights_precheck.audio_recognition.post_json_pinned", side_effect=_fake_mps):
        res = recognize_with_tencent_mps_music(
            {"secret_id": "sid_1", "secret_key": "skey_2", "region": "ap-guangzhou"},
            source_url="https://example.com/demo.mp3",
            sleep_fn=lambda _s: None,
        )
    assert calls == ["ProcessMedia", "DescribeTaskDetail"]
    assert res["ok"] is True
    assert res["matches"][0]["title"] == "夜曲"
    assert res["matches"][0]["artist"] == "周杰伦"
    assert res["matches"][0]["query_start_ms"] == 5000
    assert res["matches"][0]["raw_score"] == 96.5


def test_cli_doctor_and_triple_gate_control(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RIGHTS_PRECHECK_DISABLE_WHISPER", "1")
    rc, doc_out = _run_cli(["doctor"])
    assert rc == 0
    doc = json.loads(doc_out)
    assert "audio_recognition_providers" in doc
    assert doc["audio_recognition_providers"]["default_status"] == "disabled_by_default"
    assert set(doc["audio_recognition_providers"]["providers"].keys()) == {
        "xfyun_music",
        "acrcloud_cn",
        "tencent_mps_music",
    }

    wav_path = _write_test_wav(tmp_path / "instrumental.wav", duration_s=1.0)
    ctx_path = tmp_path / "ctx_net.json"
    ctx_path.write_text(
        json.dumps(
            {
                "commercial_use": "yes",
                "platforms": ["web", "video"],
                "regions": ["CN"],
                "distribution": "public",
                "modifications": "no",
                "evidence_available": "no",
                "allow_external_services": True,
            }
        ),
        encoding="utf-8",
    )
    rec_cfg = tmp_path / "rec_enabled.json"
    rec_cfg.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "mode": "configured_api_enabled",
                "trigger_policy": "unresolved_only",
                "fallback_order": ["acrcloud_cn"],
                "providers": {
                    "acrcloud_cn": {
                        "enabled": True,
                        "host": "identify-cn-north-1.acrcloud.com",
                        "access_key": "user_ak_test",
                        "access_secret": "user_sk_test",
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    # 1. Default control: WITHOUT --allow-audio-recognition, ZERO calls even with keys + --allow-network!
    with patch("rights_precheck.audio_recognition.post_json_pinned") as mock_post:
        rc1, out1 = _run_cli([
            "scan", str(wav_path),
            "--detectors", "audio",
            "--output", str(tmp_path / "out_default"),
            "--context", str(ctx_path),
            "--allow-network",
            "--audio-recognition-config", str(rec_cfg),
        ])
    assert rc1 == 0
    mock_post.assert_not_called()
    summary1 = json.loads(out1)
    findings1 = [
        json.loads(line)
        for line in (Path(summary1["run_directory"]) / "findings.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert all(f["method"] != "audio_music_recognition" for f in findings1)

    # 2. Unresolved pure instrumental WITH triple gate -> invokes domestic API, surfaces label/ISRC & search query!
    fake_acr_resp = {
        "status": {"code": 0, "msg": "Success", "version": "1.0"},
        "metadata": {
            "music": [
                {
                    "acrid": "acr_xyz",
                    "title": "Kiss the Rain",
                    "artists": [{"name": "Yiruma"}],
                    "album": {"name": "From the Yellow Room"},
                    "label": "Sony Music",
                    "score": 99,
                    "external_ids": {"isrc": "KRSM10300002"},
                }
            ]
        },
    }

    def _fake_post_with_cb(url, *, body, headers, **kwargs):
        if kwargs.get("on_network_connect"):
            kwargs["on_network_connect"]()
        return fake_acr_resp

    with patch("rights_precheck.audio_recognition.post_json_pinned", side_effect=_fake_post_with_cb) as mock_post:
        rc2, out2 = _run_cli([
            "scan", str(wav_path),
            "--detectors", "audio",
            "--output", str(tmp_path / "out_enabled"),
            "--context", str(ctx_path),
            "--allow-network",
            "--allow-audio-recognition",
            "--audio-recognition-config", str(rec_cfg),
        ])
    assert rc2 == 0
    assert mock_post.call_count == 1
    summary2 = json.loads(out2)
    run_dir2 = Path(summary2["run_directory"])
    findings2 = [
        json.loads(line)
        for line in (run_dir2 / "findings.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    rec_findings = [f for f in findings2 if f["method"] == "audio_music_recognition"]
    assert len(rec_findings) == 1
    rf = rec_findings[0]
    assert rf["status"] == "candidate_match"
    assert rf["risk"] == "high"
    assert rf["candidate"]["title"] == "Kiss the Rain"
    assert rf["evidence"]["record_label"] == "Sony Music"
    assert rf["evidence"]["isrc"] == "KRSM10300002"

    # Secrets never leak into report, findings, or raw output
    for fname in ("report.md", "findings.jsonl", "web-search-queries.json", "raw/audio_inspect/workspace.json"):
        txt = (run_dir2 / fname).read_text(encoding="utf-8")
        assert "user_ak_test" not in txt
        assert "user_sk_test" not in txt

    queries = json.loads((run_dir2 / "web-search-queries.json").read_text(encoding="utf-8"))
    assert queries["cli_network_executed"] is True
    assert "audio_inspect:acrcloud_cn" in queries["cli_network_operations"]
    song_q = queries["queries"]["song_commercial_license"]
    assert any("Kiss the Rain" in q["query"] and q.get("isrc") == "KRSM10300002" for q in song_q)

    # 3. With trigger_policy=unresolved_only and exact SHA-256 ledger clearance -> ZERO paid API calls!
    ledger_path = tmp_path / "ledger.json"
    ledger_path.write_text(
        json.dumps([
            {
                "sha256": sha256_file(wav_path),
                "song_title": "自有免版税纯音乐",
                "artist": "Studio",
                "license": "CC0-1.0",
                "recording_rights": {"cleared": True, "license": "CC0-1.0", "commercial_ok": True},
                "composition_rights": {"cleared": True, "license": "CC0-1.0", "commercial_ok": True},
            }
        ]),
        encoding="utf-8",
    )
    with patch("rights_precheck.audio_recognition.post_json_pinned") as mock_post:
        rc3, out3 = _run_cli([
            "scan", str(wav_path),
            "--detectors", "audio",
            "--output", str(tmp_path / "out_cleared"),
            "--context", str(ctx_path),
            "--rights-ledger", str(ledger_path),
            "--allow-network",
            "--allow-audio-recognition",
            "--audio-recognition-config", str(rec_cfg),
        ])
    assert rc3 == 0
    mock_post.assert_not_called()
    summary3 = json.loads(out3)
    raw3 = json.loads((Path(summary3["run_directory"]) / "raw/audio_inspect/workspace.json").read_text(encoding="utf-8"))
    item3 = raw3["result"]["raw"]["audio_items"][0]
    assert item3["domestic_audio_recognition"]["status"] == "skipped_already_resolved_locally"


def test_package_skill_rejects_non_blank_audio_recognition_template(tmp_path: Path) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("package_skill", ROOT / "scripts" / "package_skill.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Canonical shipped template passes verification
    mod._verify_blank_audio_recognition_template(TEMPLATE_PATH)

    # Populating any api_key must fail packaging
    dirty = json.loads(TEMPLATE_PATH.read_text(encoding="utf-8"))
    dirty["providers"]["xfyun_music"]["api_key"] = "leaked-key"
    dirty_path = tmp_path / "dirty.json"
    dirty_path.write_text(json.dumps(dirty), encoding="utf-8")
    with pytest.raises(ValueError, match="deviates from canonical blank value"):
        mod._verify_blank_audio_recognition_template(dirty_path)
