from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request
import wave

from .. import __version__
from ..ledger import RightsLedger, ledger_covers_usage, summarize_ledger_record
from ..models import ComponentRecord, UsageContext
from ..snapshot import DEFAULT_USER_AGENT
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .cli_tool import find_executable, run_cli
from .ffmpeg_utils import ffmpeg_component_record, ffprobe_media, inspect_ffmpeg_build
from .policy import classify_license_expression

if TYPE_CHECKING:
    from ..inventory import InventoryItem


def build_overlapping_segments(
    duration_ms: int,
    *,
    window_ms: int = 25000,
    overlap_ms: int = 5000,
) -> list[dict[str, Any]]:
    """Produce deterministic overlapping segment windows preserving query time ranges."""
    if duration_ms <= 0:
        return []
    step_ms = max(1000, window_ms - overlap_ms)
    if duration_ms <= window_ms:
        return [{"segment_id": "seg_000", "query_start_ms": 0, "query_end_ms": duration_ms}]

    segments: list[dict[str, Any]] = []
    start = 0
    idx = 0
    while start < duration_ms:
        end = min(duration_ms, start + window_ms)
        segments.append({
            "segment_id": f"seg_{idx:03d}",
            "query_start_ms": start,
            "query_end_ms": end,
        })
        if end >= duration_ms:
            break
        start += step_ms
        idx += 1
    return segments


def _fallback_wav_probe(path: Path) -> dict[str, Any] | None:
    if path.suffix.lower() != ".wav":
        return None
    try:
        with wave.open(str(path), "rb") as wf:
            frames = wf.getnframes()
            rate = wf.getframerate()
            channels = wf.getnchannels()
            duration_s = frames / float(rate) if rate > 0 else 0.0
        return {
            "tool": "stdlib-wave",
            "duration_ms": int(round(duration_s * 1000)),
            "sample_rate": rate,
            "channels": channels,
            "codec": "pcm",
            "bit_rate": None,
            "tags": {},
        }
    except Exception:
        return None


def _extract_audio_metadata(path: Path, ffmpeg_build: dict[str, Any]) -> dict[str, Any]:
    if ffmpeg_build.get("ffprobe_path"):
        payload = ffprobe_media(path)
        fmt = payload.get("format") or {}
        streams = payload.get("streams") or []
        audio_stream = next((s for s in streams if isinstance(s, dict) and s.get("codec_type") == "audio"), {})
        raw_tags: dict[str, str] = {}
        for bag in (fmt.get("tags") or {}, audio_stream.get("tags") or {}):
            if isinstance(bag, dict):
                for key, val in bag.items():
                    if isinstance(key, str) and val is not None:
                        raw_tags[key.lower()] = str(val).strip()
        duration_raw = fmt.get("duration") or audio_stream.get("duration") or 0
        try:
            duration_ms = int(round(float(duration_raw) * 1000))
        except (TypeError, ValueError):
            duration_ms = 0
        return {
            "tool": "ffprobe",
            "format_name": fmt.get("format_name"),
            "duration_ms": duration_ms,
            "sample_rate": int(audio_stream["sample_rate"]) if str(audio_stream.get("sample_rate", "")).isdigit() else None,
            "channels": audio_stream.get("channels"),
            "codec": audio_stream.get("codec_name"),
            "bit_rate": fmt.get("bit_rate") or audio_stream.get("bit_rate"),
            "tags": raw_tags,
            "ffprobe_raw": payload,
        }
    wav_info = _fallback_wav_probe(path)
    if wav_info is not None:
        return wav_info
    return {"tool": "none", "failed": True, "failure_reason": "ffprobe not available and format is not WAV"}


def _compute_chromaprint(
    path: Path,
    ffmpeg_build: dict[str, Any],
    *,
    network_allowed: bool = False,
) -> dict[str, Any] | None:
    """Compute local offline Chromaprint fingerprint via fpcalc or ffmpeg --enable-chromaprint."""
    fpcalc = find_executable(["fpcalc"], env_var="RIGHTS_PRECHECK_FPCALC")
    if fpcalc:
        sub_env = dict(os.environ)
        if not network_allowed:
            sub_env["NO_PROXY"] = "*"
            for pvar in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
                sub_env.pop(pvar, None)
        res = run_cli([fpcalc, "-json", str(path)], timeout_seconds=45.0, env=sub_env)
        if not res.timed_out and res.returncode == 0:
            try:
                data = json.loads(res.stdout)
                if isinstance(data, dict) and data.get("fingerprint"):
                    return {
                        "engine": "fpcalc",
                        "duration": data.get("duration"),
                        "fingerprint": str(data["fingerprint"]),
                    }
            except json.JSONDecodeError:
                pass

    ffmpeg_bin = ffmpeg_build.get("ffmpeg_path")
    if ffmpeg_bin and "chromaprint" in (ffmpeg_build.get("notable_external_libs") or []):
        res = run_cli(
            [
                ffmpeg_bin,
                "-v",
                "error",
                "-protocol_whitelist",
                "file,pipe",
                "-i",
                str(path),
                "-f",
                "chromaprint",
                "-fp_format",
                "base64",
                "-",
            ],
            timeout_seconds=45.0,
        )
        fp = res.stdout.strip()
        if not res.timed_out and res.returncode == 0 and fp:
            return {
                "engine": "ffmpeg-chromaprint",
                "duration": None,
                "fingerprint": fp,
            }
    return None


def _query_acoustid(fingerprint: str, duration_s: int, api_key: str) -> dict[str, Any]:
    params = urllib_parse.urlencode({
        "client": api_key,
        "duration": str(max(1, duration_s)),
        "fingerprint": fingerprint,
        "meta": "recordings+releasegroups+compress",
    })
    url = f"https://api.acoustid.org/v2/lookup?{params}"
    req = urllib_request.Request(url, headers={"User-Agent": DEFAULT_USER_AGENT}, method="GET")
    try:
        with urllib_request.urlopen(req, timeout=15.0) as resp:
            data = json.loads(resp.read(1024 * 1024).decode("utf-8", errors="replace"))
        return {"ok": True, "response": data}
    except (urllib_error.HTTPError, urllib_error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": str(exc)}


def _try_faster_whisper(path: Path, *, network_allowed: bool = False) -> dict[str, Any] | None:
    """Only runs when explicitly enabled via env; forces local_files_only=True whenever offline."""
    if os.environ.get("RIGHTS_PRECHECK_ENABLE_WHISPER", "").strip().lower() not in {"1", "true", "yes"}:
        return None
    try:
        import importlib
        fw = importlib.import_module("faster_whisper")
    except Exception:
        return None
    model_id = os.environ.get("RIGHTS_PRECHECK_WHISPER_MODEL", "base").strip() or "base"
    env_local_only = os.environ.get("RIGHTS_PRECHECK_WHISPER_LOCAL_ONLY", "true").strip().lower() != "false"
    local_only = True if not network_allowed else env_local_only
    try:
        model = fw.WhisperModel(model_id, device="cpu", compute_type="int8", local_files_only=local_only)
        segments, info = model.transcribe(str(path), beam_size=3, vad_filter=True)
        transcript_segments = [
            {
                "start_ms": int(round(seg.start * 1000)),
                "end_ms": int(round(seg.end * 1000)),
                "text": seg.text.strip(),
                "avg_logprob": getattr(seg, "avg_logprob", None),
            }
            for seg in segments
            if seg.text and seg.text.strip()
        ]
        return {
            "engine": "faster-whisper",
            "model_id": model_id,
            "language": getattr(info, "language", None),
            "segments": transcript_segments[:80],
            "warning": "歌声 ASR 结果仅作辅助线索，受混响/配乐与模型幻觉影响，不得作为作品身份凭证",
        }
    except Exception as exc:
        return {"engine": "faster-whisper", "model_id": model_id, "error": str(exc)}


class AudioInspectionDetector(Detector):
    """Audio stream inspection, overlapping segmentation, local Chromaprint, and two-layer rights ledger checks."""

    def __init__(
        self,
        *,
        rights_ledger: RightsLedger | None = None,
        window_ms: int = 25000,
        overlap_ms: int = 5000,
        network_enabled: bool = False,
    ) -> None:
        self.rights_ledger = rights_ledger or RightsLedger()
        self.window_ms = max(2000, int(window_ms))
        self.overlap_ms = max(0, min(int(overlap_ms), self.window_ms - 1000))
        self._build_info_cache: dict[str, Any] | None = None
        acoustid_key = os.environ.get("RIGHTS_PRECHECK_ACOUSTID_API_KEY", "").strip()
        self._acoustid_key = acoustid_key or None
        self._acoustid_commercial_approved = (
            os.environ.get("RIGHTS_PRECHECK_ACOUSTID_COMMERCIAL_APPROVED", "").strip().lower() == "true"
        )
        self._network_enabled = bool(network_enabled)

        super().__init__(
            detector_id="audio_inspect",
            version=__version__,
            supported_kinds={"audio"},
            scope="workspace",
            requires_network=False,
            context_sensitive=bool(self._network_enabled and self._acoustid_key),
            config={
                "window_ms": self.window_ms,
                "overlap_ms": self.overlap_ms,
                "ledger_fingerprint": self.rights_ledger.fingerprint(),
                "acoustid_enabled": bool(self._network_enabled and self._acoustid_key),
                "acoustid_commercial_approved": self._acoustid_commercial_approved,
                "whisper_enabled": os.environ.get("RIGHTS_PRECHECK_ENABLE_WHISPER", "").strip().lower() in {"1", "true", "yes"},
            },
            rules_version="audio-rules-2026-12",
        )

    def _get_build_info(self) -> dict[str, Any]:
        if self._build_info_cache is None:
            self._build_info_cache = inspect_ffmpeg_build()
            self.config["ffmpeg_version"] = self._build_info_cache.get("version")
        return self._build_info_cache

    def check_available(self) -> AvailabilityResult:
        build_info = self._get_build_info()
        ffprobe = build_info.get("ffprobe_path")
        if ffprobe:
            return AvailabilityResult(
                available=True,
                reason="ffprobe/ffmpeg available for audio stream inspection and local Chromaprint",
                resolved_binary=str(ffprobe),
                detected_version=str(build_info.get("version")),
                build_info={
                    "effective_license": build_info.get("effective_license"),
                    "enable_nonfree": build_info.get("enable_nonfree"),
                    "has_chromaprint": "chromaprint" in (build_info.get("notable_external_libs") or []),
                },
            )
        return AvailabilityResult(
            available=True,
            reason="ffprobe missing; WAV fallback active (non-WAV audio will be marked not_detectable)",
            detected_version=__version__,
        )

    def components(self) -> list[ComponentRecord]:
        build_info = self._get_build_info()
        records = [
            ComponentRecord(
                name="rights-precheck-audio-inspector",
                version=__version__,
                role="detector",
                code_license="project-internal",
                commercial_status="verified",
                notes="区分录音制品权与词曲作品权两层授权台账；Demucs 默认不启用；Panako/Olaf 默认不打包",
            )
        ]
        if build_info.get("ffmpeg_path"):
            records.append(ffmpeg_component_record(build_info))
        if os.environ.get("RIGHTS_PRECHECK_PANAKO_CMD", "").strip():
            records.append(ComponentRecord(
                name="panako-isolated-poc",
                version="external",
                role="tool",
                code_license="AGPL-3.0-only",
                source_url="https://github.com/JorenSix/Panako",
                commercial_status="review_required",
                notes="AGPLv3 且官方提示 US7627477 B2 / US6990453 专利风险，未通过法务审查不进入默认商业包",
            ))
        return records

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        build_info = self._get_build_info()
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        raw_audio_entries: list[dict[str, Any]] = []
        fp_index: dict[str, list[str]] = {}
        failed_asset_ids: list[str] = []
        audio_errors: list[dict[str, Any]] = []

        for item in items:
            asset = item.asset
            meta = _extract_audio_metadata(item.absolute_path, build_info)
            if meta.get("failed"):
                failed_asset_ids.append(asset.asset_id)
                audio_errors.append({
                    "code": "audio_probe_failed",
                    "path": asset.path,
                    "message": str(meta.get("failure_reason", "audio probe failed")),
                    "retryable": True,
                })
                raw_audio_entries.append({"asset_id": asset.asset_id, "path": asset.path, "error": meta["failure_reason"]})
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "audio_probe",
                    "status": "not_detectable",
                    "risk": "not_assessable",
                    "_skip_policy": True,
                    "missing_evidence": [meta["failure_reason"]],
                    "recommendations": ["安装 FFmpeg/ffprobe 后重新扫描音频文件"],
                })
                continue

            duration_ms = int(meta.get("duration_ms") or 0)
            segments = build_overlapping_segments(
                duration_ms,
                window_ms=self.window_ms,
                overlap_ms=self.overlap_ms,
            )
            tags = meta.get("tags") or {}
            chromaprint = _compute_chromaprint(
                item.absolute_path,
                build_info,
                network_allowed=run_ctx.network_allowed,
            )
            if chromaprint and chromaprint.get("fingerprint"):
                fp_index.setdefault(chromaprint["fingerprint"], []).append(asset.path)

            acoustid_result: dict[str, Any] | None = None
            acoustid_skipped_reason: str | None = None
            if self._acoustid_key and chromaprint and chromaprint.get("fingerprint"):
                comm_approved = self._acoustid_commercial_approved
                if not run_ctx.network_allowed:
                    acoustid_skipped_reason = "AcoustID lookup skipped: dual network consent not enabled"
                elif run_ctx.usage.commercial_use in {"yes", "unknown"} and not comm_approved:
                    acoustid_skipped_reason = (
                        f"AcoustID public free service is non-commercial only; skipped for commercial_use={run_ctx.usage.commercial_use}"
                    )
                else:
                    acoustid_result = _query_acoustid(
                        chromaprint["fingerprint"],
                        int(round(duration_ms / 1000.0)),
                        self._acoustid_key,
                    )

            asr_result = _try_faster_whisper(item.absolute_path, network_allowed=run_ctx.network_allowed)
            ledger_entry = self.rights_ledger.lookup(asset.content_id, asset.path)

            entry_record = {
                "asset_id": asset.asset_id,
                "path": asset.path,
                "probe_tool": meta.get("tool"),
                "codec": meta.get("codec"),
                "duration_ms": duration_ms,
                "sample_rate": meta.get("sample_rate"),
                "channels": meta.get("channels"),
                "tags": tags,
                "segments": segments,
                "chromaprint": (
                    {"engine": chromaprint["engine"], "fingerprint_prefix": chromaprint["fingerprint"][:48]}
                    if chromaprint
                    else None
                ),
                "acoustid": acoustid_result,
                "acoustid_skipped_reason": acoustid_skipped_reason,
                "asr_lyrics": asr_result,
                "ledger_matched": ledger_entry is not None,
            }
            raw_audio_entries.append(entry_record)

            # Build normalized findings
            tag_license = tags.get("license") or tags.get("copyright")
            tag_title = tags.get("title")
            tag_artist = tags.get("artist") or tags.get("album_artist") or tags.get("composer")

            # Candidate finding from AcoustID if matched
            acoustid_hit = False
            if acoustid_result and acoustid_result.get("ok"):
                resp_results = (acoustid_result.get("response") or {}).get("results") or []
                if resp_results and isinstance(resp_results[0], dict):
                    top = resp_results[0]
                    recs = top.get("recordings") or []
                    top_rec = recs[0] if recs and isinstance(recs[0], dict) else {}
                    artists = [a.get("name") for a in (top_rec.get("artists") or []) if isinstance(a, dict) and a.get("name")]
                    acoustid_hit = True
                    findings_by_asset.setdefault(asset.asset_id, []).append({
                        "method": "audio_acoustid_fingerprint",
                        "status": "candidate_match",
                        "risk": "medium",
                        "_skip_policy": True,
                        "location": {"start_ms": 0, "end_ms": duration_ms} if duration_ms > 0 else None,
                        "candidate": {
                            "title": top_rec.get("title") or tag_title,
                            "author": ", ".join(artists) or tag_artist,
                            "version": top_rec.get("id"),
                            "source_url": f"https://musicbrainz.org/recording/{top_rec['id']}" if top_rec.get("id") else None,
                            "landing_page": None,
                        },
                        "evidence": {
                            "raw_score": top.get("score"),
                            "calibrated_confidence": None,
                            "acoustid_id": top.get("id"),
                            "recording_mbid": top_rec.get("id"),
                        },
                        "coverage": {
                            "database": "AcoustID",
                            "limitations": ["AcoustID 仅面向完整原版录音，命中只代表候选录音元数据，不代表授权信息"],
                        },
                        "missing_evidence": ["已发现录音候选，仍需分别核验录音制品权与词曲作品权授权凭证"],
                        "recommendations": ["核对录音权利人与词曲著作权人授权文件，区分原版与改编/同步使用权限"],
                    })

            # Primary two-layer rights ledger + embedded tag evaluation
            findings_by_asset.setdefault(asset.asset_id, []).append({
                "method": "audio_rights_precheck",
                "location": {"start_ms": 0, "end_ms": duration_ms} if duration_ms > 0 else None,
                "candidate": {
                    "title": tag_title,
                    "author": tag_artist,
                    "version": tags.get("album") or tags.get("isrc"),
                    "source_url": ledger_entry.get("source_url") if ledger_entry else None,
                    "landing_page": ledger_entry.get("landing_page") if ledger_entry else None,
                },
                "license": {
                    "declared": tag_license or (ledger_entry.get("license") if ledger_entry else None),
                    "detected": None,
                    "concluded": None,
                    "license_url": ledger_entry.get("license_url") if ledger_entry else None,
                    "conditions": [],
                    "scope_checked": False,
                },
                "evidence": {
                    "raw_score": None,
                    "calibrated_confidence": None,
                    "duration_ms": duration_ms,
                    "segment_count": len(segments),
                    "window_ms": self.window_ms,
                    "overlap_ms": self.overlap_ms,
                    "tags": tags,
                    "chromaprint_computed": chromaprint is not None,
                    "acoustid_hit": acoustid_hit,
                    "acoustid_skipped_reason": acoustid_skipped_reason,
                    "asr_lyrics_segments": (asr_result or {}).get("segments", [])[:10],
                    "ledger_record": summarize_ledger_record(ledger_entry),
                },
                "coverage": {
                    "database": "local-metadata-and-rights-ledger" + (" + AcoustID" if acoustid_hit else ""),
                    "limitations": [
                        "未识别／曲库未命中，版权状态未知" if not acoustid_hit else "已获取录音候选，授权仍须台账核验",
                        "音频标签元数据（title/artist/copyright）不等于有效商业或同步授权",
                        "未启用全网商业曲库或翻唱旋律检索（Panako/Essentia 需单独合规审查后启用）",
                    ],
                },
            })

        # Flag duplicate local Chromaprint fingerprints across multiple audio files
        for fp, paths in fp_index.items():
            if len(paths) > 1:
                findings_by_asset.setdefault("__workspace__", []).append({
                    "method": "audio_local_fingerprint_duplicate",
                    "status": "candidate_match",
                    "risk": "low",
                    "_skip_policy": True,
                    "evidence": {
                        "raw_score": None,
                        "calibrated_confidence": None,
                        "duplicate_paths": paths,
                        "fingerprint_prefix": fp[:48],
                    },
                    "recommendations": ["以下多个音频文件生成了相同的本地 Chromaprint 指纹，可共享同一份两层授权核验记录"],
                })

        return WorkspaceDetectorResult(
            raw={
                "ffmpeg_build": build_info,
                "audio_items": raw_audio_entries,
            },
            findings_by_asset=findings_by_asset,
            failed_asset_ids=sorted(set(failed_asset_ids)),
            errors=audio_errors,
        )

    def evaluate_with_context(
        self,
        result: WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> WorkspaceDetectorResult:
        evaluated_map: dict[str, list[dict[str, Any]]] = {}
        for asset_key, templates in result.findings_by_asset.items():
            out_list: list[dict[str, Any]] = []
            for raw_template in templates:
                template = deepcopy(raw_template)
                if template.get("_skip_policy"):
                    template.pop("_skip_policy", None)
                    out_list.append(template)
                    continue

                evidence = template.get("evidence", {})
                ledger = evidence.get("ledger_record")
                declared = (template.get("license") or {}).get("declared")
                declared_cat = classify_license_expression(declared)

                # Explicit non-commercial tag under commercial usage -> confirmed_conflict/high
                if declared_cat == "non_commercial" and usage.commercial_use == "yes":
                    template["status"] = "confirmed_conflict"
                    template["risk"] = "high"
                    template["license"]["conditions"] = ["non_commercial_restriction"]
                    template["license"]["scope_checked"] = True
                    template["missing_evidence"] = ["音频元数据/声明限制非商业使用，与当前商业场景冲突"]
                    template["recommendations"] = ["替换已获商业授权音频，或向录音与词曲权利人另行取得商业授权"]
                    out_list.append(template)
                    continue

                # Two-layer rights ledger check: recording_rights AND composition_rights
                if isinstance(ledger, dict):
                    rec_layer = ledger.get("recording_rights") if isinstance(ledger.get("recording_rights"), dict) else None
                    comp_layer = ledger.get("composition_rights") if isinstance(ledger.get("composition_rights"), dict) else None
                    missing: list[str] = []
                    if not rec_layer or rec_layer.get("cleared") is not True:
                        missing.append("录音制品权（recording_rights）尚未在授权台账中核验清权")
                    else:
                        ok_r, gaps_r = ledger_covers_usage(rec_layer, usage)
                        if not ok_r:
                            missing.extend(f"[录音制品权] {g}" for g in gaps_r)

                    if not comp_layer or comp_layer.get("cleared") is not True:
                        missing.append("词曲作品权（composition_rights）尚未在授权台账中核验清权")
                    else:
                        ok_c, gaps_c = ledger_covers_usage(comp_layer, usage)
                        if not ok_c:
                            missing.extend(f"[词曲作品权] {g}" for g in gaps_c)

                    if not missing and usage.commercial_use != "unknown":
                        template["status"] = "verified_license"
                        template["risk"] = "low"
                        template["license"]["concluded"] = ledger.get("license") or declared
                        template["license"]["scope_checked"] = True
                        template["missing_evidence"] = []
                        template["recommendations"] = ["录音制品权与词曲作品权已在台账核验；请按协议保留必要署名与授权归档"]
                    else:
                        if not missing and usage.commercial_use == "unknown":
                            missing.append("未提供商业使用场景（commercial_use=unknown），尚无法完成用途范围核对")
                        template["status"] = "needs_information"
                        template["risk"] = "medium" if usage.commercial_use == "yes" else "needs_evidence"
                        template["missing_evidence"] = missing
                        template["recommendations"] = ["在授权台账中补齐录音制品权与词曲作品权两层清权证据及适用场景"]
                else:
                    acoustid_hit = bool(evidence.get("acoustid_hit"))
                    template["status"] = "needs_information"
                    template["risk"] = "medium" if usage.commercial_use == "yes" else "needs_evidence"
                    lead_gap = (
                        "已获得 AcoustID 录音候选，但授权状态仍待核验"
                        if acoustid_hit
                        else "未识别／曲库未命中，版权状态未知"
                    )
                    template["missing_evidence"] = [
                        lead_gap,
                        "缺少录音制品权（recording_rights）授权凭证",
                        "缺少词曲作品权（composition_rights）授权凭证",
                    ]
                    template["recommendations"] = [
                        "在 --rights-ledger 授权台账中补充来源、录音制品权与词曲作品权两层授权凭证，或替换为已清权配乐"
                    ]
                out_list.append(template)
            evaluated_map[asset_key] = out_list
        return WorkspaceDetectorResult(
            raw=result.raw,
            findings_by_asset=evaluated_map,
            derived_assets=result.derived_assets,
            failed_asset_ids=result.failed_asset_ids,
            errors=result.errors,
            warnings=result.warnings,
        )
