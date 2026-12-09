"""Offline unit tests for screen_font_enhancers, variable-font wght support, and CLI wiring."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
from typing import Any

import numpy as np
import pytest

from rights_precheck.cli import _parser, main as cli_main
from rights_precheck.detectors.base import WorkspaceDetectorResult
from rights_precheck.detectors.registry import resolve_detectors
from rights_precheck.detectors.screen_font_enhancers import (
    FontDNAReranker,
    SystemCommercialAnchor,
    SystemCommercialNegativeAnchorChecker,
    discover_system_commercial_anchors,
    find_local_fontdna_model,
)
from rights_precheck.detectors.screen_font_inspect import (
    ExtractedCharCrop,
    ScreenFontInspectionDetector,
    _aggregate_char_scores,
    _apply_variable_font_weight,
    _build_coarse_features,
    _build_fine_features,
    _coarse_similarity,
    _fine_similarity,
    _get_cached_freetype_font,
    _get_font_variation_weights,
    _get_ssim_func,
    evaluate_screen_font_cluster,
    render_char_glyph_mask,
)
from rights_precheck.inventory import sha256_file
from rights_precheck.models import Finding, UsageContext
from rights_precheck.report import _format_evidence_summary
from rights_precheck.report_bundle import _format_bundle_evidence_summary, _one_line_issue


def _find_local_latin_font() -> Path | None:
    candidates = [
        Path(r"C:\Windows\Fonts\arial.ttf"),
        Path(r"C:\Windows\Fonts\times.ttf"),
        Path(r"C:\Windows\Fonts\calibri.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        Path("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
        Path("/System/Library/Fonts/Supplemental/Arial.ttf"),
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def _build_crops_from_font(font_path: Path, text: str) -> list[ExtractedCharCrop]:
    crops: list[ExtractedCharCrop] = []
    for ch in text:
        rendered = render_char_glyph_mask(str(font_path), ch, size=96)
        assert rendered is not None
        mask, aspect = rendered
        crops.append(
            ExtractedCharCrop(
                char=ch,
                glyph_mask=mask,
                aspect_ratio=aspect,
                height_px=int(mask.shape[0]),
                complexity=10.0,
                region_index=0,
            )
        )
    return crops


def test_discover_system_commercial_anchors_and_sha256_exclusion(tmp_path: Path) -> None:
    src_font = _find_local_latin_font()
    if src_font is None:
        pytest.skip("No local Latin TTF font available")

    fake_sys_dir = tmp_path / "sys_fonts"
    fake_sys_dir.mkdir()
    arial_copy = fake_sys_dir / "arial.ttf"
    shutil.copy2(src_font, arial_copy)
    digest = sha256_file(arial_copy)

    anchors = discover_system_commercial_anchors(font_dirs=[fake_sys_dir])
    assert len(anchors) == 1
    assert anchors[0].anchor_id == "sys-arial"
    assert anchors[0].sha256 == digest

    # Fonts whose SHA-256 is already in the free/whitelisted index must never be flagged as commercial anchors
    excluded = discover_system_commercial_anchors(
        font_dirs=[fake_sys_dir],
        excluded_sha256s=frozenset({digest}),
    )
    assert excluded == []

    excluded_prefixed = discover_system_commercial_anchors(
        font_dirs=[fake_sys_dir],
        excluded_sha256s=frozenset({f"sha256:{digest}"}),
    )
    assert excluded_prefixed == []


def test_system_commercial_anchor_checker_tiers_and_no_false_override(tmp_path: Path) -> None:
    src_font = _find_local_latin_font()
    if src_font is None:
        pytest.skip("No local Latin TTF font available")

    anchor = SystemCommercialAnchor(
        anchor_id="sys-arial",
        display_name="Arial",
        foundry="Monotype",
        scripts=("latin",),
        path=src_font,
        sha256=sha256_file(src_font),
    )
    checker = SystemCommercialNegativeAnchorChecker(anchors=[anchor])
    crops = _build_crops_from_font(src_font, "RIGHTS")

    common_kwargs: dict[str, Any] = {
        "is_cjk": False,
        "render_char_fn": render_char_glyph_mask,
        "build_coarse_fn": _build_coarse_features,
        "build_fine_fn": _build_fine_features,
        "coarse_sim_fn": _coarse_similarity,
        "fine_sim_fn": _fine_similarity,
        "aggregate_fn": _aggregate_char_scores,
        "ssim_fn": _get_ssim_func(),
    }

    # Tier 1: strong hit beating free top1 by >= 0.03
    hit = checker.check_crops(crops, free_top1_score=0.80, **common_kwargs)
    assert hit is not None
    assert hit["verdict_kind"] == "commercial_strong_hit"
    assert hit["anchor_id"] == "sys-arial"
    assert hit["score"] >= 0.95
    assert hit["source"] == "local_os_readonly_reference"

    # Tier 2: commercial anchor slightly higher than free (< 0.03 gap) -> suppress free candidate
    suppressed = checker.check_crops(crops, free_top1_score=hit["score"] - 0.01, **common_kwargs)
    assert suppressed is not None
    assert suppressed["verdict_kind"] == "commercial_suppresses_free"

    # Free font wins clearly -> no commercial override
    no_hit = checker.check_crops(crops, free_top1_score=1.01, **common_kwargs)
    assert no_hit is None


def test_evaluate_screen_font_cluster_and_context_with_commercial_anchor(tmp_path: Path) -> None:
    base_match = {
        "matched_chars": 5,
        "total_chars_attempted": 5,
        "distinct_fonts_compared": 10,
        "same_script_fonts_compared": 10,
        "top1_score": 0.89,
        "top2_score": 0.82,
        "margin": 0.07,
        "consensus_ratio": 0.8,
        "top_candidates": [
            {
                "font_id": "source-han-sans-sc",
                "display_name": "思源黑体 (Source Han Sans SC)",
                "license_spdx": "OFL-1.1",
                "license_category": "open_source",
                "raw_score": 0.89,
            }
        ],
    }
    strong_anchor = {
        "verdict_kind": "commercial_strong_hit",
        "anchor_id": "sys-msyhbd",
        "display_name": "微软雅黑粗体 (Microsoft YaHei Bold)",
        "foundry": "Microsoft / 北大方正",
        "score": 0.96,
        "free_top1_score": 0.89,
        "margin_over_free": 0.07,
        "matched_chars": 5,
        "source": "local_os_readonly_reference",
    }

    st_yes, risk_yes, conds_yes, missing_yes, recs_yes = evaluate_screen_font_cluster(
        base_match,
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=UsageContext(commercial_use="yes"),
        commercial_negative_anchor=strong_anchor,
    )
    assert (st_yes, risk_yes) == ("candidate_match", "high")
    assert "commercial_system_font_visual_match" in conds_yes
    assert any("微软雅黑粗体" in m for m in missing_yes)
    assert any("微软雅黑粗体" in r for r in recs_yes)

    st_no, risk_no, _, _, _ = evaluate_screen_font_cluster(
        base_match,
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=UsageContext(commercial_use="no"),
        commercial_negative_anchor=strong_anchor,
    )
    assert (st_no, risk_no) == ("candidate_match", "medium")

    suppress_anchor = dict(strong_anchor, verdict_kind="commercial_suppresses_free", score=0.90)
    st_sup, risk_sup, conds_sup, _, _ = evaluate_screen_font_cluster(
        base_match,
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=UsageContext(commercial_use="yes"),
        commercial_negative_anchor=suppress_anchor,
    )
    assert (st_sup, risk_sup) == ("needs_information", "medium")
    assert "commercial_system_font_candidate_suppressed" in conds_sup

    # Verify evaluate_with_context rewrites candidate & clears free license fields
    detector = ScreenFontInspectionDetector(font_db_dir=tmp_path / "empty_db")
    raw_res = WorkspaceDetectorResult(
        raw={},
        findings_by_asset={
            "asset_1": [
                {
                    "method": "screen_font_glyph_match",
                    "status": "needs_information",
                    "risk": "medium",
                    "candidate": {"title": "思源黑体", "font_id": "source-han-sans-sc"},
                    "license": {"detected": "OFL-1.1", "license_url": "https://example.com/ofl"},
                    "evidence": {
                        **base_match,
                        "has_local_corpus": True,
                        "candidate_reference_name": "思源黑体",
                        "candidate_reference_license": "OFL-1.1",
                        "commercial_negative_anchor": strong_anchor,
                    },
                }
            ]
        },
    )
    evaluated = detector.evaluate_with_context(raw_res, UsageContext(commercial_use="yes"))
    f0 = evaluated.findings_by_asset["asset_1"][0]
    assert f0["status"] == "candidate_match"
    assert f0["risk"] == "high"
    assert f0["candidate"]["title"] == "微软雅黑粗体 (Microsoft YaHei Bold)"
    assert f0["candidate"]["license_category"] == "commercial_system_reference"
    assert f0["license"]["detected"] is None
    assert f0["license"]["license_url"] is None
    assert f0["evidence"]["candidate_reference_name"] == "微软雅黑粗体 (Microsoft YaHei Bold)"
    assert f0["evidence"]["candidate_reference_license"] is None

    # Verify report.py & report_bundle.py formatters surface commercial_negative_anchor
    finding_obj = Finding(
        finding_id="f_comm_1",
        asset_id="asset_1",
        detector="screen_font_inspect",
        detector_version="0.3.0",
        method="screen_font_glyph_match",
        status="candidate_match",
        risk="high",
        candidate=f0["candidate"],
        license=f0["license"],
        evidence=f0["evidence"],
    )
    assert "微软雅黑粗体" in _format_evidence_summary(finding_obj)
    assert "微软雅黑粗体" in _format_bundle_evidence_summary(finding_obj, {})
    assert "微软雅黑粗体" in _one_line_issue(finding_obj)


def test_fontdna_reranker_offline_discovery_and_conservative_tie_break(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src_font = _find_local_latin_font()
    if src_font is None:
        pytest.skip("No local Latin TTF font available")

    # Missing model -> returns None strictly offline (never downloads)
    missing = tmp_path / "does_not_exist.onnx"
    assert find_local_fontdna_model(missing) is None

    # Dummy local model file (> 1024 bytes)
    fake_model = tmp_path / "glyphdna.onnx"
    fake_model.write_bytes(b"ONNX" * 512)
    assert find_local_fontdna_model(fake_model) == fake_model.resolve()

    reranker = FontDNAReranker(fake_model)

    # Deterministic mock embeddings: query aligns with candidate B ([0, 1]), not A ([1, 0])
    call_counter = {"n": 0}

    def fake_embed_grays(grays: list[Any]) -> np.ndarray:
        call_counter["n"] += 1
        idx = call_counter["n"]
        if idx == 1:  # query embedding
            return np.tile(np.array([[0.0, 1.0]], dtype=np.float32), (len(grays), 1))
        if idx == 2:  # contender A (orig top1)
            return np.tile(np.array([[0.8, 0.6]], dtype=np.float32), (len(grays), 1))
        # contender B (orig top2)
        return np.tile(np.array([[0.05, 0.998]], dtype=np.float32), (len(grays), 1))

    monkeypatch.setattr(reranker, "_embed_grays", fake_embed_grays)

    q_gray = np.full((48, 160), 255, dtype=np.uint8)
    q_gray[10:38, 20:140] = 20

    match_result = {
        "top1_score": 0.80,
        "top2_score": 0.78,
        "margin": 0.02,
        "top_candidates": [
            {"font_id": "font-a", "display_name": "Font A", "raw_score": 0.80},
            {"font_id": "font-b", "display_name": "Font B", "raw_score": 0.78},
        ],
    }
    renderable_by_fid = {
        "font-a": [{"path": str(src_font)}],
        "font-b": [{"path": str(src_font)}],
    }
    info = reranker.tie_break_rerank(
        match_result,
        query_line_grays=[(q_gray, "SAMPLE")],
        renderable_by_fid=renderable_by_fid,
        get_font_fn=_get_cached_freetype_font,
        get_weights_fn=lambda _fp: (None,),
    )
    assert info is not None
    assert info["reordered"] is True
    assert info["original_top1"] == "font-a"
    assert info["selected_top1"] == "font-b"
    assert match_result["top_candidates"][0]["font_id"] == "font-b"
    # Critical safety invariant: never inflate geometric raw_score or margin!
    assert match_result["top1_score"] == 0.78
    assert match_result["margin"] == 0.0

    # Wide geometric gap (> 0.045) must NOT trigger rerank
    wide_match = {
        "top1_score": 0.90,
        "top2_score": 0.82,
        "margin": 0.08,
        "top_candidates": [
            {"font_id": "font-a", "raw_score": 0.90},
            {"font_id": "font-b", "raw_score": 0.82},
        ],
    }
    assert (
        reranker.tie_break_rerank(
            wide_match,
            query_line_grays=[(q_gray, "SAMPLE")],
            renderable_by_fid=renderable_by_fid,
            get_font_fn=_get_cached_freetype_font,
            get_weights_fn=lambda _fp: (None,),
        )
        is None
    )

    # Low geometric score (< 0.72) must NOT trigger rerank
    low_match = {
        "top1_score": 0.68,
        "top2_score": 0.67,
        "margin": 0.01,
        "top_candidates": [
            {"font_id": "font-a", "raw_score": 0.68},
            {"font_id": "font-b", "raw_score": 0.67},
        ],
    }
    assert (
        reranker.tie_break_rerank(
            low_match,
            query_line_grays=[(q_gray, "SAMPLE")],
            renderable_by_fid=renderable_by_fid,
            get_font_fn=_get_cached_freetype_font,
            get_weights_fn=lambda _fp: (None,),
        )
        is None
    )

    # Detector components() registers FontDNA-V2 as needs_review when enabled, omits when disabled
    det_off = ScreenFontInspectionDetector(font_db_dir=tmp_path / "empty_db", enable_fontdna=False)
    assert not any(c.name == "ClosedBrain/FontDNA-V2" for c in det_off.components())

    det_on = ScreenFontInspectionDetector(
        font_db_dir=tmp_path / "empty_db",
        enable_fontdna=True,
        fontdna_model_path=fake_model,
    )
    dna_comps = [c for c in det_on.components() if c.name == "ClosedBrain/FontDNA-V2"]
    assert len(dna_comps) == 1
    assert dna_comps[0].commercial_status == "review_required"
    assert dna_comps[0].code_license == "MIT"


def test_variable_font_weight_helper_preserves_default_and_handles_static() -> None:
    class FakeStaticFont:
        def get_variation_axes(self) -> list[dict[str, Any]]:
            raise OSError("not a variable font")

    assert _apply_variable_font_weight(FakeStaticFont(), 400) == (None,)

    class FakeVariableFont:
        def __init__(self) -> None:
            self.applied: list[float] | None = None

        def get_variation_axes(self) -> list[dict[str, Any]]:
            return [{"name": b"Weight", "minimum": 100, "default": 200, "maximum": 900}]

        def set_variation_by_axes(self, values: list[float]) -> None:
            self.applied = list(values)

    vf = FakeVariableFont()
    fine_weights = _apply_variable_font_weight(vf, 700)
    assert fine_weights == (None, 400, 700)
    assert vf.applied == [700.0]

    # Static system font should only return (None,)
    src_font = _find_local_latin_font()
    if src_font is not None:
        weights = _get_font_variation_weights(str(src_font))
        assert weights[0] is None


def test_cli_enhancer_flags_and_doctor_json(capsys: pytest.CaptureFixture[str]) -> None:
    args = _parser().parse_args(
        ["scan", ".", "--check-system-commercial-fonts", "--enable-fontdna"]
    )
    assert args.check_system_commercial_fonts is True
    assert args.enable_fontdna is True

    detectors, _ = resolve_detectors(
        "screen_font",
        check_system_commercial_fonts=True,
        enable_fontdna=False,
    )
    sf_det = next(d for d in detectors if d.detector_id == "screen_font_inspect")
    if sys.platform in ("win32", "darwin"):
        assert "system_commercial_anchors_fingerprint" in sf_det.config
    assert "fontdna_model_digest" not in sf_det.config

    rc = cli_main(["doctor"])
    assert rc == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    enh = payload["screen_font_enhancers"]
    assert isinstance(enh["system_commercial_anchors_count"], int)
    assert enh["system_commercial_anchors_opt_in_flag"] == "--check-system-commercial-fonts"
    assert enh["fontdna_opt_in_flag"] == "--enable-fontdna"
    assert enh["network_download_allowed"] is False
    if sys.platform == "win32":
        assert enh["system_commercial_anchors_count"] > 0


def test_ttc_collection_cmap_and_system_anchor() -> None:
    from rights_precheck.font_catalog import _read_cmap_codepoints

    ttc_candidates = [
        Path(r"C:\Windows\Fonts\msyhbd.ttc"),
        Path(r"C:\Windows\Fonts\msyh.ttc"),
        Path(r"C:\Windows\Fonts\cambria.ttc"),
        Path("/System/Library/Fonts/PingFang.ttc"),
    ]
    ttc_path = next((p for p in ttc_candidates if p.is_file()), None)
    if ttc_path is None:
        pytest.skip("No local .ttc system font available")

    cps = _read_cmap_codepoints(ttc_path, max_bytes=128 * 1024 * 1024)
    assert len(cps) > 100
    assert ord("A") in cps

