from __future__ import annotations

from typing import Any

import cv2
import numpy as np
import pytest

from rights_precheck.detectors import screen_font_inspect as sfi
from rights_precheck.detectors.screen_font_inspect import (
    _parse_ocr_rec_results,
    detect_text_regions_multiscale,
    evaluate_screen_font_cluster,
)
from rights_precheck.models import UsageContext


def _make_candidate(
    font_id: str,
    display_name: str,
    raw_score: float,
    *,
    license_category: str = "open_source",
    license_spdx: str = "OFL-1.1",
    char_matches: int = 6,
    cjk_matched: int = 0,
    latin_matched: int = 0,
) -> dict[str, Any]:
    return {
        "font_id": font_id,
        "display_name": display_name,
        "family": display_name,
        "subfamily": "Regular",
        "license_category": license_category,
        "license_spdx": license_spdx,
        "attribution_required": False,
        "reserved_font_name": None,
        "source_url": f"https://example.org/{font_id}",
        "notes": "",
        "raw_score": raw_score,
        "char_matches": char_matches,
        "cjk_matched": cjk_matched,
        "latin_matched": latin_matched,
    }


# ---------------------------------------------------------------------------
# Defect 1: Pure-Latin sans-serif collision guard in evaluate_screen_font_cluster
# ---------------------------------------------------------------------------


def test_pure_latin_sans_serif_collision_scores_0_82_to_0_909_stay_medium() -> None:
    """Real-media regression: pure-Latin Source Han Sans scoring 0.8561 vs douyin-sans must NOT be low."""
    usage = UsageContext(commercial_use="yes", distribution="distribution", modifications="yes")
    match_result = {
        "matched_chars": 10,
        "total_chars_attempted": 10,
        "cjk_total": 0,
        "latin_total": 10,
        "distinct_fonts_compared": 12,
        "same_script_fonts_compared": 12,
        "top1_score": 0.8561,
        "top2_score": 0.6797,
        "margin": 0.1764,
        "consensus_ratio": 0.90,
        "top_candidates": [
            _make_candidate(
                "douyin-sans",
                "抖音美好体",
                0.8561,
                char_matches=10,
                cjk_matched=0,
                latin_matched=10,
            ),
            _make_candidate(
                "source-han-sans-sc",
                "思源黑体",
                0.6797,
                char_matches=10,
                cjk_matched=0,
                latin_matched=10,
            ),
        ],
    }

    status, risk, _conds, missing, _recs = evaluate_screen_font_cluster(
        match_result,
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=usage,
    )

    assert (status, risk) == ("candidate_match", "medium")
    joined_missing = "\n".join(missing)
    assert "拉丁" in joined_missing
    assert any(token in joined_missing for token in ("撞脸", "混淆", "collision"))
    assert "源文件" in joined_missing


def test_pure_latin_requires_0_91_and_4_chars_for_low() -> None:
    """Pure-Latin clusters need top1_score >= 0.91 AND matched_chars >= 4 for risk='low'."""
    usage = UsageContext(commercial_use="yes", distribution="public")

    # 0.909 with 6 chars -> still medium
    status_909, risk_909, _, missing_909, _ = evaluate_screen_font_cluster(
        {
            "matched_chars": 6,
            "total_chars_attempted": 6,
            "cjk_total": 0,
            "latin_total": 6,
            "distinct_fonts_compared": 8,
            "same_script_fonts_compared": 8,
            "top1_score": 0.909,
            "top2_score": 0.80,
            "margin": 0.109,
            "consensus_ratio": 0.85,
            "top_candidates": [
                _make_candidate("douyin-sans", "抖音美好体", 0.909, char_matches=6, latin_matched=6),
                _make_candidate("inter", "Inter", 0.80, char_matches=6, latin_matched=6),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=usage,
    )
    assert (status_909, risk_909) == ("candidate_match", "medium")
    assert any("拉丁" in m for m in missing_909)

    # 0.95 with only 3 chars -> still medium (requires >= 4 matched_chars for pure-Latin)
    status_3ch, risk_3ch, _, missing_3ch, _ = evaluate_screen_font_cluster(
        {
            "matched_chars": 3,
            "total_chars_attempted": 3,
            "cjk_total": 0,
            "latin_total": 3,
            "distinct_fonts_compared": 8,
            "same_script_fonts_compared": 8,
            "top1_score": 0.95,
            "top2_score": 0.80,
            "margin": 0.15,
            "consensus_ratio": 1.0,
            "top_candidates": [
                _make_candidate("inter", "Inter", 0.95, char_matches=3, latin_matched=3),
                _make_candidate("roboto", "Roboto", 0.80, char_matches=3, latin_matched=3),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=usage,
    )
    assert (status_3ch, risk_3ch) == ("candidate_match", "medium")
    assert any("4" in m for m in missing_3ch)

    # 0.91 with 4 chars -> allowed to emit low
    status_ok, risk_ok, _, _, _ = evaluate_screen_font_cluster(
        {
            "matched_chars": 4,
            "total_chars_attempted": 4,
            "cjk_total": 0,
            "latin_total": 4,
            "distinct_fonts_compared": 8,
            "same_script_fonts_compared": 8,
            "top1_score": 0.91,
            "top2_score": 0.82,
            "margin": 0.09,
            "consensus_ratio": 0.75,
            "top_candidates": [
                _make_candidate("inter", "Inter", 0.91, char_matches=4, latin_matched=4),
                _make_candidate("roboto", "Roboto", 0.82, char_matches=4, latin_matched=4),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=usage,
    )
    assert (status_ok, risk_ok) == ("candidate_match", "low")


def test_cjk_mixed_and_legacy_clusters_keep_0_87_and_3_char_thresholds() -> None:
    """CJK, mixed CJK+Latin, and legacy dicts use 0.87 score & 3-char thresholds (0.83 commercial lookalikes stay medium)."""
    usage = UsageContext(commercial_use="yes", distribution="public")

    # CJK-only: 3 chars, 0.83 (commercial Microsoft YaHei Bold lookalike band) -> stays medium!
    status_cjk_low, risk_cjk_low, _, _, _ = evaluate_screen_font_cluster(
        {
            "matched_chars": 3,
            "total_chars_attempted": 3,
            "cjk_total": 3,
            "latin_total": 0,
            "distinct_fonts_compared": 6,
            "same_script_fonts_compared": 6,
            "top1_score": 0.83,
            "top2_score": 0.76,
            "margin": 0.07,
            "consensus_ratio": 0.67,
            "top_candidates": [
                _make_candidate("source-han-sans-sc", "思源黑体", 0.83, char_matches=3, cjk_matched=3),
                _make_candidate("lxgw-wenkai", "霞鹜文楷", 0.76, char_matches=3, cjk_matched=3),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=usage,
    )
    assert (status_cjk_low, risk_cjk_low) == ("candidate_match", "medium")

    # CJK-only: 3 chars, 0.88 >= 0.87 -> low
    status_cjk, risk_cjk, _, _, _ = evaluate_screen_font_cluster(
        {
            "matched_chars": 3,
            "total_chars_attempted": 3,
            "cjk_total": 3,
            "latin_total": 0,
            "distinct_fonts_compared": 6,
            "same_script_fonts_compared": 6,
            "top1_score": 0.88,
            "top2_score": 0.76,
            "margin": 0.12,
            "consensus_ratio": 0.67,
            "top_candidates": [
                _make_candidate("source-han-sans-sc", "思源黑体", 0.88, char_matches=3, cjk_matched=3),
                _make_candidate("lxgw-wenkai", "霞鹜文楷", 0.76, char_matches=3, cjk_matched=3),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=usage,
    )
    assert (status_cjk, risk_cjk) == ("candidate_match", "low")

    # Mixed CJK + Latin: 0.88 >= 0.87 -> low
    status_mix, risk_mix, _, _, _ = evaluate_screen_font_cluster(
        {
            "matched_chars": 6,
            "total_chars_attempted": 6,
            "cjk_total": 3,
            "latin_total": 3,
            "distinct_fonts_compared": 6,
            "same_script_fonts_compared": 6,
            "top1_score": 0.88,
            "top2_score": 0.76,
            "margin": 0.12,
            "consensus_ratio": 0.80,
            "top_candidates": [
                _make_candidate(
                    "source-han-sans-sc",
                    "思源黑体",
                    0.88,
                    char_matches=6,
                    cjk_matched=3,
                    latin_matched=3,
                ),
                _make_candidate("lxgw-wenkai", "霞鹜文楷", 0.76, char_matches=6, cjk_matched=3, latin_matched=3),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=usage,
    )
    assert (status_mix, risk_mix) == ("candidate_match", "low")

    # Legacy dict (no cjk_total / latin_total): 3 chars, 0.88 >= 0.87 -> low
    status_leg, risk_leg, _, _, _ = evaluate_screen_font_cluster(
        {
            "matched_chars": 3,
            "total_chars_attempted": 3,
            "distinct_fonts_compared": 6,
            "top1_score": 0.88,
            "top2_score": 0.76,
            "margin": 0.12,
            "consensus_ratio": 0.67,
            "top_candidates": [
                _make_candidate("source-han-sans-sc", "思源黑体", 0.88, char_matches=3),
                _make_candidate("lxgw-wenkai", "霞鹜文楷", 0.76, char_matches=3),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=usage,
    )
    assert (status_leg, risk_leg) == ("candidate_match", "low")


# ---------------------------------------------------------------------------
# Defect 2a: Extreme vertical strip low-confidence reflection filter
# ---------------------------------------------------------------------------


def _rect_poly(x1: float, y1: float, x2: float, y2: float) -> list[list[float]]:
    return [[x1, y1], [x2, y1], [x2, y2], [x1, y2]]


def test_parse_ocr_rec_results_drops_low_conf_vertical_reflections_keeps_real_text() -> None:
    raw_res = [
        # Extreme vertical reflection strips (bh > bw * 3.5 and conf < 0.78) -> DROP
        [_rect_poly(100, 100, 149, 530), "嫌力礼6勇氛", 0.54],   # 49x430 (aspect 8.78)
        [_rect_poly(300, 80, 358, 632), "幸世勇辰", 0.70],      # 58x552 (aspect 9.52)
        [_rect_poly(500, 100, 550, 300), "噪点垂直", 0.779],    # 50x200 (aspect 4.00)
        # Clean vertical headlines (conf >= 0.78) -> KEEP
        [_rect_poly(700, 100, 752, 420), "春季新品发布", 0.88],  # 52x320 (aspect 6.15)
        [_rect_poly(850, 100, 900, 320), "新品上市", 0.78],     # 50x220 (aspect 4.40)
        # Real horizontal signage -> KEEP
        [_rect_poly(1000, 200, 1240, 252), "DIAMON", 0.979],
        [_rect_poly(1000, 300, 1210, 348), "wework", 0.963],
        # Low-conf horizontal stylized text (bh <= bw * 3.5) -> KEEP
        [_rect_poly(1000, 420, 1300, 480), "艺术标题", 0.55],
        # Moderate-aspect vertical box (bh <= bw * 3.5) -> KEEP
        [_rect_poly(1400, 100, 1480, 360), "特惠活动", 0.65],   # 80x260 (aspect 3.25)
    ]

    regions = _parse_ocr_rec_results(
        raw_res,
        scale_label="normal",
        inv_sx=1.0,
        inv_sy=1.0,
        img_w=2400,
        img_h=1400,
    )
    texts = [r.text for r in regions]

    assert "嫌力礼6勇氛" not in texts
    assert "幸世勇辰" not in texts
    assert "噪点垂直" not in texts

    assert "春季新品发布" in texts
    assert "新品上市" in texts
    assert "DIAMON" in texts
    assert "wework" in texts
    assert "艺术标题" in texts
    assert "特惠活动" in texts


# ---------------------------------------------------------------------------
# Defect 2b: det_only blurry stage-bokeh filter
# ---------------------------------------------------------------------------


def _make_blurry_stage_bokeh_patch(h: int = 160, w: int = 240) -> np.ndarray:
    """Dark concert frame patch with a smooth high-range Gaussian spotlight bokeh (no crisp edges)."""
    img = np.full((h, w, 3), (12, 10, 18), dtype=np.uint8)
    cv2.circle(img, (w // 2, h // 2), 36, (210, 220, 245), -1)
    return cv2.GaussianBlur(img, (0, 0), sigmaX=18.0, sigmaY=18.0)


def test_det_only_crop_has_text_structure_rejects_bokeh_and_accepts_crisp_text() -> None:
    helper = getattr(sfi, "_det_only_crop_has_text_structure", None)
    assert helper is not None, "_det_only_crop_has_text_structure helper must exist"

    # 1. Low dynamic range dark stage fog (p95 - p5 < 35) -> False
    low_range = np.full((120, 240, 3), 20, dtype=np.uint8)
    low_range[30:90, 60:180] = 42  # delta=22 < 35
    assert helper(low_range, [10.0, 10.0, 230.0, 110.0]) is False

    # 2. High dynamic range smooth blurry spotlight bokeh (edge ratio < 0.015) -> False
    bokeh = _make_blurry_stage_bokeh_patch(160, 240)
    gray_bokeh = cv2.cvtColor(bokeh, cv2.COLOR_BGR2GRAY)
    p5, p95 = np.percentile(gray_bokeh, (5, 95))
    assert float(p95 - p5) >= 35.0, "Fixture must exercise the Canny edge-ratio branch, not only p95-p5"
    assert helper(bokeh, [0.0, 0.0, 240.0, 160.0]) is False

    # 2b. Medium-blur stage spotlight whose Canny ratio >= 0.015 but Laplacian sharpness < 120 -> False
    med_bokeh = np.full((80, 90, 3), (35, 30, 65), dtype=np.uint8)
    cv2.circle(med_bokeh, (34, 40), 16, (250, 250, 255), -1)
    cv2.circle(med_bokeh, (58, 40), 12, (235, 240, 255), -1)
    med_bokeh = cv2.GaussianBlur(med_bokeh, (0, 0), sigmaX=4.0, sigmaY=4.0)
    g_med = cv2.cvtColor(med_bokeh, cv2.COLOR_BGR2GRAY)
    assert float(np.count_nonzero(cv2.Canny(g_med, 70, 150))) / float(g_med.size) >= 0.015
    assert float(cv2.Laplacian(g_med, cv2.CV_64F).var()) < 120.0
    assert helper(med_bokeh, [0.0, 0.0, 90.0, 80.0]) is False

    # 3. Crisp white text on dark stage background -> True
    dark_with_text = np.full((140, 340, 3), (15, 12, 20), dtype=np.uint8)
    cv2.putText(
        dark_with_text,
        "CONCERT",
        (20, 98),
        cv2.FONT_HERSHEY_SIMPLEX,
        2.0,
        (240, 240, 245),
        5,
        cv2.LINE_AA,
    )
    assert helper(dark_with_text, [10.0, 20.0, 330.0, 120.0]) is True

    # 4. Crisp dark text on light background -> True
    light_with_text = np.full((140, 340, 3), 248, dtype=np.uint8)
    cv2.putText(
        light_with_text,
        "TITLE",
        (35, 98),
        cv2.FONT_HERSHEY_SIMPLEX,
        2.2,
        (20, 20, 20),
        6,
        cv2.LINE_AA,
    )
    assert helper(light_with_text, [10.0, 20.0, 330.0, 120.0]) is True


def test_detect_text_regions_multiscale_filters_bokeh_only_for_real_engine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    canvas = np.full((400, 760, 3), (12, 10, 18), dtype=np.uint8)
    # Left box: smooth blurry stage spotlight bokeh
    bokeh_patch = _make_blurry_stage_bokeh_patch(160, 240)
    canvas[100:260, 40:280] = bokeh_patch
    # Right box: crisp stylized title text
    cv2.putText(
        canvas,
        "LIVE",
        (420, 210),
        cv2.FONT_HERSHEY_SIMPLEX,
        3.0,
        (240, 245, 250),
        8,
        cv2.LINE_AA,
    )

    bokeh_box = [[40.0, 100.0], [280.0, 100.0], [280.0, 260.0], [40.0, 260.0]]
    title_box = [[400.0, 100.0], [700.0, 100.0], [700.0, 240.0], [400.0, 240.0]]

    class _DetOnlyStageEngine:
        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            h, w = img.shape[:2]
            sx = w / 760.0
            sy = h / 400.0
            scale_box = lambda b: [[pt[0] * sx, pt[1] * sy] for pt in b]
            if use_det and not use_rec:
                return [scale_box(bokeh_box), scale_box(title_box)], [0.01]
            return None, [0.0]

    # When using real engine path (ocr_engine_factory=None), blurry bokeh det_only is dropped
    monkeypatch.setattr(sfi, "_get_local_rapidocr_engine", lambda: _DetOnlyStageEngine())
    real_regions = detect_text_regions_multiscale(canvas, ocr_engine_factory=None)
    assert len(real_regions) == 1
    assert real_regions[0].scale == "det_only"
    assert real_regions[0].bbox[0] >= 390.0

    # When ocr_engine_factory is supplied (mock OCR on blank white canvas), bokeh filter is skipped
    blank_white = np.full((400, 760, 3), 255, dtype=np.uint8)
    mock_regions = detect_text_regions_multiscale(
        blank_white,
        ocr_engine_factory=_DetOnlyStageEngine,
    )
    assert len(mock_regions) == 2
