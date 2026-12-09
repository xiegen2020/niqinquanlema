from __future__ import annotations

from pathlib import Path
from typing import Any

import cv2
import numpy as np
import pytest
from PIL import Image, ImageDraw, ImageFont

from rights_precheck.detectors.screen_font_inspect import (
    TRIVIAL_CHARS,
    DetectedTextRegion,
    ExtractedCharCrop,
    _get_local_rapidocr_engine,
    _parse_ocr_det_only_boxes,
    _parse_word_boxes,
    analyze_artistic_effects,
    cluster_regions_by_style,
    detect_text_regions_multiscale,
    expand_and_crop_region,
    extract_dual_polarity_mask,
    load_image_bounded,
    rectify_text_line,
    segment_line_into_chars,
    select_discriminative_chars,
)


def _find_local_cjk_font() -> Path | None:
    """Locate a CJK-capable local TTF/TTC on the Windows host strictly for synthetic test rendering."""
    candidates = [
        Path(r"C:\Windows\Fonts\simhei.ttf"),
        Path(r"C:\Windows\Fonts\msyh.ttc"),
        Path(r"C:\Windows\Fonts\simsun.ttc"),
        Path(r"C:\Windows\Fonts\NotoSansSC-VF.ttf"),
        Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"),
        Path("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc"),
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def _render_text_bgr(
    text: str,
    *,
    font_path: Path,
    font_size: int,
    bg_rgb: tuple[int, int, int],
    fg_rgb: tuple[int, int, int],
    padding: int = 24,
) -> np.ndarray:
    font = ImageFont.truetype(str(font_path), font_size)
    dummy = Image.new("RGB", (10, 10), bg_rgb)
    bbox = ImageDraw.Draw(dummy).textbbox((0, 0), text, font=font)
    tw = max(1, bbox[2] - bbox[0])
    th = max(1, bbox[3] - bbox[1])
    img = Image.new("RGB", (tw + 2 * padding, th + 2 * padding), bg_rgb)
    draw = ImageDraw.Draw(img)
    draw.text((padding - bbox[0], padding - bbox[1]), text, font=font, fill=fg_rgb)
    return cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)


def test_dual_polarity_and_dp_char_segmentation_preserves_left_right_radicals() -> None:
    font_path = _find_local_cjk_font()
    if font_path is None:
        pytest.skip("No local CJK font available on host for synthetic CJK rendering")

    text = "明休林好谢"
    cases = [
        ("light_bg_dark_fg", (255, 255, 255), (15, 15, 15)),
        ("dark_bg_light_fg", (18, 20, 24), (245, 245, 245)),
    ]
    for label, bg_rgb, fg_rgb in cases:
        line_bgr = _render_text_bgr(
            text,
            font_path=font_path,
            font_size=54,
            bg_rgb=bg_rgb,
            fg_rgb=fg_rgb,
            padding=24,
        )
        crops = segment_line_into_chars(line_bgr, text, region_index=0)
        assert len(crops) == 5, f"{label}: expected 5 chars, got {len(crops)}"
        assert [c.char for c in crops] == ["明", "休", "林", "好", "谢"], label
        for c in crops:
            assert isinstance(c, ExtractedCharCrop)
            assert c.glyph_mask.ndim == 2
            assert c.glyph_mask.dtype == np.uint8
            assert np.count_nonzero(c.glyph_mask) > 0
            assert set(np.unique(c.glyph_mask)).issubset({0, 255})
            assert c.height_px >= 16
            assert 0.65 <= c.aspect_ratio <= 1.35, (
                f"{label} char={c.char} aspect_ratio={c.aspect_ratio:.3f} (radical may have been split)"
            )
            assert c.complexity > 0.0


def test_select_discriminative_chars_filters_trivial_and_deduplicates() -> None:
    def _make_crop(ch: str, *, height_px: int, complexity: float) -> ExtractedCharCrop:
        mask = np.zeros((height_px, height_px), dtype=np.uint8)
        mask[2:-2, 2:-2] = 255
        return ExtractedCharCrop(
            char=ch,
            glyph_mask=mask,
            aspect_ratio=1.0,
            height_px=height_px,
            complexity=complexity,
            region_index=0,
        )

    assert "一" in TRIVIAL_CHARS
    assert "二" in TRIVIAL_CHARS
    assert "口" in TRIVIAL_CHARS

    crops = [
        _make_crop("一", height_px=40, complexity=95.0),
        _make_crop("二", height_px=40, complexity=90.0),
        _make_crop("口", height_px=40, complexity=85.0),
        _make_crop("永", height_px=30, complexity=62.0),
        _make_crop("国", height_px=44, complexity=55.0),
        _make_crop("永", height_px=58, complexity=78.0),
        _make_crop("爱", height_px=48, complexity=92.0),
        _make_crop("学", height_px=46, complexity=70.0),
        _make_crop("风", height_px=42, complexity=48.0),
    ]

    selected = select_discriminative_chars(crops, max_chars=10)
    selected_chars = [c.char for c in selected]
    for trivial in ("一", "二", "口"):
        assert trivial not in selected_chars
    assert selected_chars.count("永") == 1
    yong = next(c for c in selected if c.char == "永")
    assert yong.height_px == 58

    complexities = [c.complexity for c in selected]
    assert complexities == sorted(complexities, reverse=True)
    assert selected_chars == ["爱", "永", "学", "国", "风"]

    # When ONLY trivial chars exist, fallback preserves them instead of returning empty
    only_trivial = [
        _make_crop("一", height_px=32, complexity=10.0),
        _make_crop("口", height_px=32, complexity=25.0),
    ]
    fallback = select_discriminative_chars(only_trivial, max_chars=5)
    assert [c.char for c in fallback] == ["口", "一"]


def test_multiscale_detects_oversized_headline_and_saves_full_crop() -> None:
    font_path = _find_local_cjk_font()
    if font_path is None:
        pytest.skip("No local CJK font available on host for synthetic poster rendering")

    img = Image.new("RGB", (1200, 800), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    font_big = ImageFont.truetype(str(font_path), 220)
    font_body = ImageFont.truetype(str(font_path), 34)
    draw.text((120, 120), "开源免费", font=font_big, fill=(20, 20, 20))
    draw.text((150, 560), "字体合规测试样本", font=font_body, fill=(35, 35, 35))
    img_bgr = cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)

    regions = detect_text_regions_multiscale(img_bgr)
    assert len(regions) >= 2, f"Expected headline + body regions, got {regions}"

    headline_regions = [
        r for r in regions if (r.bbox[3] - r.bbox[1]) >= 120.0
    ]
    body_regions = [
        r for r in regions if 18.0 <= (r.bbox[3] - r.bbox[1]) <= 90.0
    ]
    assert headline_regions, f"Oversized headline (>=120px) not detected: {regions}"
    assert body_regions, f"Body line not detected: {regions}"

    headline = max(headline_regions, key=lambda r: r.bbox[3] - r.bbox[1])
    crop_bgr, crop_box = expand_and_crop_region(img_bgr, headline.poly)
    x1, y1, x2, y2 = crop_box
    assert 0 <= x1 < x2 <= 1200
    assert 0 <= y1 < y2 <= 800
    assert crop_bgr.shape[0] == (y2 - y1) and crop_bgr.shape[1] == (x2 - x1)
    assert (y2 - y1) >= 160 and (x2 - x1) >= 600

    # Verify outer 1px border of expanded headline crop is clean background (unclipped)
    gray_crop = cv2.cvtColor(crop_bgr, cv2.COLOR_BGR2GRAY)
    border_pixels = np.concatenate([
        gray_crop[0, :],
        gray_crop[-1, :],
        gray_crop[:, 0],
        gray_crop[:, -1],
    ])
    assert float(np.mean(border_pixels > 200)) > 0.95


def test_heavy_gradient_artistic_text_flagged_as_artistic() -> None:
    font_path = _find_local_cjk_font()
    h, w = 160, 420
    canvas = np.full((h, w, 3), 240, dtype=np.uint8)

    # Render thick mask either with CJK font or OpenCV bold glyphs
    glyph_mask = np.zeros((h, w), dtype=np.uint8)
    if font_path is not None:
        pil_mask = Image.new("L", (w, h), 0)
        font = ImageFont.truetype(str(font_path), 92)
        ImageDraw.Draw(pil_mask).text((28, 30), "艺术字", font=font, fill=255)
        glyph_mask = np.array(pil_mask)
    else:
        cv2.putText(
            glyph_mask,
            "ART",
            (25, 120),
            cv2.FONT_HERSHEY_SIMPLEX,
            3.5,
            255,
            16,
            cv2.LINE_AA,
        )

    _, glyph_bin = cv2.threshold(glyph_mask, 127, 255, cv2.THRESH_BINARY)

    # Offset dark drop shadow
    shadow = np.zeros_like(glyph_bin)
    shadow[10:, 10:] = glyph_bin[:-10, :-10]
    shadow_dil = cv2.dilate(shadow, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (9, 9)))
    canvas[shadow_dil > 0] = (45, 45, 55)

    # Thick double outline: outer bright yellow, inner black
    k_outer = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (17, 17))
    k_inner = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (9, 9))
    outer_ring = cv2.subtract(cv2.dilate(glyph_bin, k_outer), glyph_bin)
    inner_ring = cv2.subtract(cv2.dilate(glyph_bin, k_inner), glyph_bin)
    canvas[outer_ring > 0] = (0, 235, 255)  # BGR bright yellow
    canvas[inner_ring > 0] = (10, 10, 10)   # BGR black

    # Rainbow multi-color horizontal gradient fill inside glyph
    hue_ramp = np.linspace(0, 175, w, dtype=np.uint8)[None, :]
    hsv = np.zeros((h, w, 3), dtype=np.uint8)
    hsv[:, :, 0] = np.repeat(hue_ramp, h, axis=0)
    hsv[:, :, 1] = 255
    hsv[:, :, 2] = 245
    rainbow_bgr = cv2.cvtColor(hsv, cv2.COLOR_HSV2BGR)
    canvas[glyph_bin > 0] = rainbow_bgr[glyph_bin > 0]

    artistic, reasons, cleaned_mask = analyze_artistic_effects(
        canvas, rec_failed=False, ocr_conf=0.45
    )
    assert artistic is True
    assert "low_ocr_confidence_or_unreadable_stylized_text" in reasons
    assert "multicolor_gradient_or_textured_fill" in reasons
    assert "heavy_outline_shadow_or_3d_effect" in reasons
    assert cleaned_mask.shape == (h, w)
    assert cleaned_mask.dtype == np.uint8
    assert np.count_nonzero(cleaned_mask) > 0

    # Outline + drop shadow alone (even with high OCR conf) should still flag artistic
    outline_only = canvas.copy()
    outline_only[glyph_bin > 0] = (240, 240, 245)
    out_artistic, out_reasons, _ = analyze_artistic_effects(
        outline_only, rec_failed=False, ocr_conf=0.92
    )
    assert out_artistic is True
    assert "heavy_outline_shadow_or_3d_effect" in out_reasons

    # Plain clean text with high confidence should NOT be flagged as artistic
    plain = np.full((h, w, 3), 255, dtype=np.uint8)
    plain[glyph_bin > 0] = (20, 20, 20)
    plain_artistic, plain_reasons, _ = analyze_artistic_effects(
        plain, rec_failed=False, ocr_conf=0.98
    )
    assert plain_artistic is False
    assert plain_reasons == []


def test_style_clustering_separates_headline_and_body_regions() -> None:
    headline = DetectedTextRegion(
        poly=[[100.0, 40.0], [700.0, 40.0], [700.0, 160.0], [100.0, 160.0]],
        bbox=[100.0, 40.0, 700.0, 160.0],
        text="主标题",
        ocr_conf=0.97,
        scale="normal",
        word_boxes=[],
        fg_color_rgb=(220.0, 25.0, 25.0),
        char_height_px=120.0,
    )
    body_1 = DetectedTextRegion(
        poly=[[80.0, 300.0], [420.0, 300.0], [420.0, 324.0], [80.0, 324.0]],
        bbox=[80.0, 300.0, 420.0, 324.0],
        text="正文第一行",
        ocr_conf=0.96,
        scale="normal",
        word_boxes=[],
        fg_color_rgb=(248.0, 248.0, 248.0),
        char_height_px=24.0,
    )
    body_2 = DetectedTextRegion(
        poly=[[80.0, 340.0], [420.0, 340.0], [420.0, 365.0], [80.0, 365.0]],
        bbox=[80.0, 340.0, 420.0, 365.0],
        text="正文第二行",
        ocr_conf=0.95,
        scale="normal",
        word_boxes=[],
        fg_color_rgb=(240.0, 242.0, 245.0),
        char_height_px=25.0,
    )

    clusters = cluster_regions_by_style([headline, body_1, body_2])
    assert len(clusters) == 2

    cluster_for_headline = next(k for k, v in clusters.items() if headline in v)
    cluster_for_body_1 = next(k for k, v in clusters.items() if body_1 in v)
    cluster_for_body_2 = next(k for k, v in clusters.items() if body_2 in v)

    assert cluster_for_headline != cluster_for_body_1
    assert cluster_for_body_1 == cluster_for_body_2


def test_load_image_bounded_unicode_path_and_downscale(tmp_path: Path) -> None:
    img = np.full((1600, 3200, 3), 230, dtype=np.uint8)
    cv2.rectangle(img, (200, 200), (800, 600), (20, 40, 200), -1)
    unicode_path = tmp_path / "测试海报_开源字体.png"
    ok, buf = cv2.imencode(".png", img)
    assert ok
    buf.tofile(str(unicode_path))

    loaded, scale_to_orig = load_image_bounded(unicode_path, max_dim=1600)
    assert loaded.shape == (800, 1600, 3)
    assert pytest.approx(scale_to_orig, rel=1e-3) == 2.0


def test_rectify_text_line_tilted_and_vertical() -> None:
    canvas = np.full((300, 300, 3), 255, dtype=np.uint8)
    # Tilted horizontal quad
    tilted_poly = [[40.0, 100.0], [240.0, 130.0], [232.0, 175.0], [32.0, 145.0]]
    rect = rectify_text_line(canvas, tilted_poly)
    assert rect.ndim == 3 and rect.shape[2] == 3
    assert rect.shape[1] > rect.shape[0] * 3

    # Vertical text box (h > 1.8 * w) should rotate 90 deg CCW -> horizontal (w > h)
    vertical_poly = [[120.0, 20.0], [160.0, 20.0], [160.0, 240.0], [120.0, 240.0]]
    rect_v = rectify_text_line(canvas, vertical_poly)
    assert rect_v.shape[1] > rect_v.shape[0] * 4


def test_det_only_safety_net_single_char_direct_and_precomputed() -> None:
    # 1. Det-only safety net preserves unrecognized artistic text region
    poster = np.full((800, 1000, 3), 255, dtype=np.uint8)
    cv2.rectangle(poster, (50, 50), (350, 130), (20, 20, 20), -1)
    cv2.rectangle(poster, (50, 400), (500, 560), (200, 40, 40), -1)

    class _FakeOCR:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def __call__(
            self,
            img: np.ndarray,
            use_det: bool | None = None,
            use_cls: bool | None = None,
            use_rec: bool | None = None,
            **kwargs: Any,
        ) -> tuple[Any, list[float]]:
            self.calls.append({"shape": img.shape[:2], "use_det": use_det, "use_rec": use_rec, **kwargs})
            h, w = img.shape[:2]
            sx = w / 1000.0
            sy = h / 800.0
            normal_box = [[50 * sx, 50 * sy], [350 * sx, 50 * sy], [350 * sx, 130 * sy], [50 * sx, 130 * sy]]
            art_box = [[50 * sx, 400 * sy], [500 * sx, 400 * sy], [500 * sx, 560 * sy], [50 * sx, 560 * sy]]
            if use_det and use_rec:
                return [[normal_box, "正常文字", 0.96]], [0.01]
            if use_det and not use_rec:
                return [normal_box, art_box], [0.01]
            return None, [0.0]

    fake = _FakeOCR()
    regions = detect_text_regions_multiscale(poster, ocr_engine_factory=lambda: fake)
    assert len(regions) == 2
    rec_r = next(r for r in regions if not r.rec_failed)
    art_r = next(r for r in regions if r.rec_failed)
    assert rec_r.text == "正常文字"
    assert art_r.text == ""
    assert art_r.scale == "det_only"
    assert art_r.artistic_text_detected is True
    assert "ocr_recognition_failed_on_detected_text_region" in art_r.artistic_reasons

    # 2. Single-char direct fallback when max(h, w) <= 256 and normal det finds nothing
    single_img = np.full((96, 96, 3), 255, dtype=np.uint8)
    cv2.rectangle(single_img, (24, 24), (72, 72), (10, 10, 10), -1)

    class _SingleCharFakeOCR:
        def __call__(
            self,
            img: np.ndarray,
            use_det: bool | None = None,
            use_cls: bool | None = None,
            use_rec: bool | None = None,
            **kwargs: Any,
        ) -> tuple[Any, list[float]]:
            if not use_det and use_rec:
                return [["永", 0.94]], [0.01]
            return None, [0.0]

    sc_regions = detect_text_regions_multiscale(single_img, ocr_engine_factory=_SingleCharFakeOCR)
    assert len(sc_regions) == 1
    assert sc_regions[0].scale == "single_char_direct"
    assert sc_regions[0].text == "永"
    assert sc_regions[0].ocr_conf == pytest.approx(0.94)

    # 3. Precomputed OCR skips Scale 1 and preserves source_meta
    pre_regions = detect_text_regions_multiscale(
        poster,
        ocr_engine_factory=lambda: None,
        precomputed_ocr=[
            {
                "text_raw": "片头字幕",
                "bbox": [100.0, 600.0, 400.0, 650.0],
                "ocr_conf": 0.91,
                "pts_ms": 1500,
                "scene_id": 2,
            }
        ],
    )
    assert len(pre_regions) == 1
    assert pre_regions[0].scale == "precomputed"
    assert pre_regions[0].text == "片头字幕"
    assert pre_regions[0].source_meta["pts_ms"] == 1500


def test_extract_dual_polarity_colored_text_on_midgray_lab_fallback() -> None:
    # Isoluminant vivid red/green strokes on mid-gray background (low L contrast, high chroma contrast)
    crop = np.full((80, 200, 3), 128, dtype=np.uint8)
    cv2.putText(crop, "LAB", (20, 62), cv2.FONT_HERSHEY_SIMPLEX, 2.0, (40, 40, 235), 6, cv2.LINE_AA)
    mask, fg_rgb = extract_dual_polarity_mask(crop)
    assert mask.shape == (80, 200)
    assert mask.dtype == np.uint8
    ink_ratio = float(np.count_nonzero(mask)) / float(mask.size)
    assert 0.05 <= ink_ratio <= 0.60
    # Foreground should be predominantly red in RGB
    assert fg_rgb[0] > fg_rgb[1] + 50.0 and fg_rgb[0] > fg_rgb[2] + 50.0


def test_expand_and_crop_region_expands_when_strokes_touch_border() -> None:
    canvas = np.full((300, 400, 3), 255, dtype=np.uint8)
    # Text poly is [100..300, 100..200] (ref=200 -> pad_ratio 0.12 = 24px, max_pad_ratio 0.20 = 40px)
    # Draw high-contrast striped drop-shadow strokes extending down to y=234 (crossing y=224 border!)
    for x in range(110, 290, 8):
        cv2.line(canvas, (x, 200), (x, 234), (15, 15, 15), 2)
    poly = [[100.0, 100.0], [300.0, 100.0], [300.0, 200.0], [100.0, 200.0]]
    crop_bgr, box = expand_and_crop_region(canvas, poly, pad_ratio=0.12, max_pad_ratio=0.20)
    x1, y1, x2, y2 = box
    # Top had no strokes -> stays at initial pad (100 - 24 = 76)
    assert y1 == 76
    # Bottom had strokes crossing y=224 -> expanded past 224 up to >= 235 (capped at 240)
    assert y2 >= 236 and y2 <= 240
    assert crop_bgr.shape[:2] == (y2 - y1, x2 - x1)


def test_parse_ocr_det_only_boxes_ndarray_and_real_rapidocr() -> None:
    arr_boxes = np.array(
        [
            [[10.0, 20.0], [110.0, 20.0], [110.0, 60.0], [10.0, 60.0]],
            [[20.0, 100.0], [220.0, 100.0], [220.0, 150.0], [20.0, 150.0]],
        ],
        dtype=np.float32,
    )
    parsed_nd = _parse_ocr_det_only_boxes(arr_boxes, inv_sx=1.0, inv_sy=1.0, img_w=400, img_h=300)
    assert len(parsed_nd) == 2
    assert parsed_nd[0][1] == [10.0, 20.0, 110.0, 60.0]

    # List of np.ndarray((4, 2)) and nested [np.ndarray((4, 2)), score]
    list_of_nd = [arr_boxes[0], [arr_boxes[1], 0.88]]
    parsed_mixed = _parse_ocr_det_only_boxes(list_of_nd, inv_sx=2.0, inv_sy=2.0, img_w=800, img_h=600)
    assert len(parsed_mixed) == 2
    assert parsed_mixed[0][1] == [20.0, 40.0, 220.0, 120.0]
    assert parsed_mixed[1][1] == [40.0, 200.0, 440.0, 300.0]

    # Via detect_text_regions_multiscale when det-only returns np.ndarray((1, 4, 2))
    canvas = np.full((300, 400, 3), 255, dtype=np.uint8)
    cv2.rectangle(canvas, (30, 80), (260, 160), (20, 20, 20), -1)

    class _NdarrayDetOnlyOCR:
        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            if use_det and not use_rec:
                return np.array([[[30.0, 80.0], [260.0, 80.0], [260.0, 160.0], [30.0, 160.0]]], dtype=np.float32), [0.01]
            return None, [0.0]

    regs = detect_text_regions_multiscale(canvas, ocr_engine_factory=_NdarrayDetOnlyOCR)
    assert len(regs) == 1
    assert regs[0].scale == "det_only"
    assert regs[0].rec_failed is True
    assert regs[0].artistic_text_detected is True

    # Real rapidocr_onnxruntime det-only output parsing
    engine = _get_local_rapidocr_engine()
    if engine is not None:
        font_path = _find_local_cjk_font()
        if font_path is not None:
            real_bgr = _render_text_bgr(
                "艺术字体",
                font_path=font_path,
                font_size=54,
                bg_rgb=(255, 255, 255),
                fg_rgb=(15, 15, 15),
                padding=24,
            )
            raw_det, _ = engine(
                real_bgr,
                use_det=True,
                use_cls=False,
                use_rec=False,
                box_thresh=0.40,
                unclip_ratio=2.0,
                return_word_box=False,
            )
            real_boxes = _parse_ocr_det_only_boxes(
                raw_det, inv_sx=1.0, inv_sy=1.0, img_w=real_bgr.shape[1], img_h=real_bgr.shape[0]
            )
            assert len(real_boxes) >= 1


def test_parse_word_boxes_all_formats_and_real_rapidocr() -> None:
    p1 = [[10.0, 10.0], [50.0, 10.0], [50.0, 60.0], [10.0, 60.0]]
    p2 = np.array([[55.0, 10.0], [95.0, 10.0], [95.0, 60.0], [55.0, 60.0]], dtype=np.float32)
    outer = [[10.0, 10.0], [95.0, 10.0], [95.0, 60.0], [10.0, 60.0]]

    # Format 1: (word_str, conf_float, poly_4pts)
    item_wcp = [outer, "明休", 0.98, [("明", 0.99, p1), ("休", 0.97, p2)]]
    wb1 = _parse_word_boxes(item_wcp, inv_sx=1.0, inv_sy=1.0, img_w=200, img_h=100)
    assert [(w["char"], w["bbox"]) for w in wb1] == [
        ("明", [10.0, 10.0, 50.0, 60.0]),
        ("休", [55.0, 10.0, 95.0, 60.0]),
    ]
    assert wb1[0]["conf"] == pytest.approx(0.99)

    # Format 2: (poly_4pts, word_str, conf_float)
    item_pwc = [outer, "明休", 0.98, [(p1, "明", 0.95), (p2, "休", 0.93)]]
    wb2 = _parse_word_boxes(item_pwc, inv_sx=2.0, inv_sy=2.0, img_w=400, img_h=200)
    assert [(w["char"], w["bbox"]) for w in wb2] == [
        ("明", [20.0, 20.0, 100.0, 120.0]),
        ("休", [110.0, 20.0, 190.0, 120.0]),
    ]

    # Format 3: dict with poly or bbox
    item_dict = [
        outer,
        "明休",
        0.98,
        [{"char": "明", "bbox": [10.0, 10.0, 50.0, 60.0], "conf": 0.9}, {"text": "休", "poly": p2, "score": 0.85}],
    ]
    wb3 = _parse_word_boxes(item_dict, inv_sx=1.0, inv_sy=1.0, img_w=200, img_h=100)
    assert [w["char"] for w in wb3] == ["明", "休"]
    assert wb3[1]["bbox"] == [55.0, 10.0, 95.0, 60.0]

    # Format 4: parallel lists with np.ndarray((N, 4, 2))
    item_par = [outer, "明休", 0.98, np.stack([np.array(p1), p2], axis=0), ["明", "休"], [0.99, 0.96]]
    wb4 = _parse_word_boxes(item_par, inv_sx=1.0, inv_sy=1.0, img_w=200, img_h=100)
    assert [(w["char"], w["bbox"]) for w in wb4] == [
        ("明", [10.0, 10.0, 50.0, 60.0]),
        ("休", [55.0, 10.0, 95.0, 60.0]),
    ]

    # Real rapidocr_onnxruntime return_word_box=True integration check
    font_path = _find_local_cjk_font()
    if font_path is not None and _get_local_rapidocr_engine() is not None:
        line_bgr = _render_text_bgr(
            "明休林好谢",
            font_path=font_path,
            font_size=54,
            bg_rgb=(255, 255, 255),
            fg_rgb=(15, 15, 15),
            padding=24,
        )
        regions = detect_text_regions_multiscale(line_bgr)
        assert regions
        best = max(regions, key=lambda r: len(r.text))
        assert len(best.word_boxes) >= 4
        assert all("bbox" in wb and "char" in wb for wb in best.word_boxes)


def test_load_image_bounded_16bit_png_and_transparent_rgba(tmp_path: Path) -> None:
    # 1. 16-bit grayscale PNG
    gray16 = np.full((120, 240), 62000, dtype=np.uint16)
    cv2.rectangle(gray16, (40, 30), (180, 90), 2000, -1)
    p16_gray = tmp_path / "sample_16bit_gray.png"
    ok, buf = cv2.imencode(".png", gray16)
    assert ok
    buf.tofile(str(p16_gray))

    loaded_g, _ = load_image_bounded(p16_gray)
    assert loaded_g.dtype == np.uint8
    assert loaded_g.shape == (120, 240, 3)
    assert int(loaded_g[60, 100, 0]) < 30 and int(loaded_g[5, 5, 0]) > 220

    # 2. 16-bit BGRA PNG (dark strokes on transparent background)
    bgra16 = np.zeros((120, 240, 4), dtype=np.uint16)
    bgra16[30:90, 40:180, :3] = 3000
    bgra16[30:90, 40:180, 3] = 65535
    p16_rgba = tmp_path / "sample_16bit_rgba.png"
    ok, buf = cv2.imencode(".png", bgra16)
    assert ok
    buf.tofile(str(p16_rgba))

    loaded_a, _ = load_image_bounded(p16_rgba)
    assert loaded_a.dtype == np.uint8
    assert loaded_a.shape == (120, 240, 3)
    assert int(loaded_a[60, 100, 0]) < 30 and int(loaded_a[5, 5, 0]) > 220
    mask16, _ = extract_dual_polarity_mask(loaded_a)
    assert np.count_nonzero(mask16) > 500

    # 3. 8-bit RGBA white text on transparent background composites onto dark backdrop
    rgba8_white = np.zeros((100, 200, 4), dtype=np.uint8)
    rgba8_white[25:75, 40:160, :3] = 248
    rgba8_white[25:75, 40:160, 3] = 255
    p8_rgba = tmp_path / "sample_8bit_white_rgba.png"
    ok, buf = cv2.imencode(".png", rgba8_white)
    assert ok
    buf.tofile(str(p8_rgba))

    loaded_w, _ = load_image_bounded(p8_rgba)
    assert loaded_w.dtype == np.uint8
    assert int(loaded_w[50, 100, 0]) > 220 and int(loaded_w[5, 5, 0]) < 40


def test_ocr_engine_word_box_exception_retry_and_explicit_flag() -> None:
    poster = np.full((400, 600, 3), 255, dtype=np.uint8)
    cv2.rectangle(poster, (40, 40), (300, 110), (20, 20, 20), -1)

    class _FlakyWordBoxOCR:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            self.calls.append({"use_det": use_det, "use_rec": use_rec, **kwargs})
            if kwargs.get("return_word_box"):
                raise ZeroDivisionError("simulated cal_rec_boxes failure")
            if use_det and use_rec:
                box = [[40.0, 40.0], [300.0, 40.0], [300.0, 110.0], [40.0, 110.0]]
                return [[box, "容错恢复", 0.95]], [0.01]
            return None, [0.0]

    flaky = _FlakyWordBoxOCR()
    regions = detect_text_regions_multiscale(poster, ocr_engine_factory=lambda: flaky)
    assert len(regions) == 1
    assert regions[0].text == "容错恢复"
    det_only_calls = [c for c in flaky.calls if c["use_det"] and not c["use_rec"]]
    assert det_only_calls and all(c.get("return_word_box") is False for c in det_only_calls)

    # Single-char rec-only explicitly passes return_word_box=False
    sc_img = np.full((96, 96, 3), 255, dtype=np.uint8)
    rec_only_calls: list[dict[str, Any]] = []

    def _sc_engine(img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
        if not use_det and use_rec:
            rec_only_calls.append(dict(kwargs))
            return [["永", 0.96]], [0.01]
        return None, [0.0]

    sc_regs = detect_text_regions_multiscale(sc_img, ocr_engine_factory=lambda: _sc_engine)
    assert len(sc_regs) == 1 and sc_regs[0].scale == "single_char_direct"
    assert rec_only_calls and rec_only_calls[0].get("return_word_box") is False


def test_precomputed_ocr_no_geometry_runs_scale1_and_conf_none_fallback() -> None:
    img = np.full((300, 500, 3), 255, dtype=np.uint8)
    cv2.rectangle(img, (20, 20), (200, 80), (15, 15, 15), -1)

    scale1_called = False

    def _fake_engine(frame: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
        nonlocal scale1_called
        if use_det and use_rec and kwargs.get("box_thresh") == 0.45:
            scale1_called = True
            return [[[[20.0, 20.0], [200.0, 20.0], [200.0, 80.0], [20.0, 80.0]], "补扫文字", 0.94]], [0.01]
        return None, [0.0]

    # Precomputed entries with NO geometry must NOT skip Scale 1
    regs = detect_text_regions_multiscale(
        img,
        ocr_engine_factory=lambda: _fake_engine,
        precomputed_ocr=[{"text_raw": "字幕流无坐标", "bbox_norm": None, "ocr_conf": None}],
    )
    assert scale1_called is True
    assert any(r.text == "补扫文字" for r in regs)

    # ocr_conf=None must fall back to conf=0.9 instead of masking it as 0.0
    regs_conf = detect_text_regions_multiscale(
        img,
        ocr_engine_factory=lambda: None,
        precomputed_ocr=[
            {"text_raw": "保留置信度", "bbox": [10.0, 10.0, 180.0, 60.0], "ocr_conf": None, "conf": 0.9}
        ],
    )
    assert len(regs_conf) == 1
    assert regs_conf[0].ocr_conf == pytest.approx(0.9)


def test_cie_lab_scaling_preserves_thin_songti_and_chroma_clustering() -> None:
    # Verify CIE-scaled LAB does not over-strip thin Songti strokes
    songti_path = Path(r"C:\Windows\Fonts\simsun.ttc")
    if songti_path.is_file():
        bgr = _render_text_bgr(
            "开源字体测试",
            font_path=songti_path,
            font_size=28,
            bg_rgb=(255, 255, 255),
            fg_rgb=(15, 15, 15),
            padding=18,
        )
        base_mask, _ = extract_dual_polarity_mask(bgr)
        artistic, reasons, cleaned_mask = analyze_artistic_effects(
            bgr, rec_failed=False, ocr_conf=0.96
        )
        assert artistic is False and reasons == []
        # Cleaned mask must preserve >= 80% of base mask ink on plain thin Songti strokes
        assert cv2.countNonZero(cleaned_mask) >= int(0.80 * cv2.countNonZero(base_mask))

    # Direct anti-aliased rim test: core L*≈6 (RGB 20) + 1px AA rim L*≈38 (RGB 90)
    # CIE ΔE ≈ 32 (< 42, must NOT strip), whereas unscaled OpenCV ΔL ≈ 81 (> 45, falsely strips!)
    aa_crop = np.full((80, 200, 3), 255, dtype=np.uint8)
    aa_mask = np.zeros((80, 200), dtype=np.uint8)
    cv2.putText(aa_mask, "AA", (25, 62), cv2.FONT_HERSHEY_SIMPLEX, 2.0, 255, 8, cv2.LINE_8)
    k3 = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
    aa_core = cv2.erode(aa_mask, k3)
    aa_rim = cv2.subtract(aa_mask, aa_core)
    aa_crop[aa_rim > 0] = (90, 90, 90)
    aa_crop[aa_core > 0] = (20, 20, 20)
    aa_base, _ = extract_dual_polarity_mask(aa_crop)
    _, _, aa_cleaned = analyze_artistic_effects(aa_crop, rec_failed=False, ocr_conf=0.97)
    assert cv2.countNonZero(aa_cleaned) == cv2.countNonZero(aa_base)

    # Colored text with moderate L contrast + strong chroma contrast on mid-gray bg
    crop = np.full((80, 220, 3), 140, dtype=np.uint8)
    # Vivid green-cyan text (BGR=(170, 190, 30)): moderate L diff, high chroma diff
    cv2.putText(crop, "CIE", (25, 62), cv2.FONT_HERSHEY_SIMPLEX, 2.0, (170, 190, 30), 6, cv2.LINE_AA)
    mask, fg_rgb = extract_dual_polarity_mask(crop)
    ink_ratio = float(np.count_nonzero(mask)) / float(mask.size)
    assert 0.05 <= ink_ratio <= 0.55
    assert fg_rgb[1] > fg_rgb[0] + 60.0


# ---------------------------------------------------------------------------
# Task 5 TDD Tests: Coarse-to-Fine Matcher, Voter, Tiered Verdict & Detector
# ---------------------------------------------------------------------------


def _find_three_distinct_ttf_fonts() -> tuple[list[Path], str]:
    """Locate 3 visually distinct real .ttf files on host strictly for offline synthetic tests."""
    cjk_groups = [
        [Path(r"C:\Windows\Fonts\simhei.ttf")],
        [Path(r"C:\Windows\Fonts\simkai.ttf"), Path(r"C:\Windows\Fonts\STKAITI.TTF")],
        [Path(r"C:\Windows\Fonts\simfang.ttf"), Path(r"C:\Windows\Fonts\STFANGSO.TTF")],
        [Path(r"C:\Windows\Fonts\SIMLI.TTF")],
        [Path(r"C:\Windows\Fonts\SIMYOU.TTF")],
    ]
    found_cjk: list[Path] = []
    for group in cjk_groups:
        hit = next((p for p in group if p.is_file()), None)
        if hit is not None:
            found_cjk.append(hit)
        if len(found_cjk) == 3:
            return found_cjk, "永国爱学风明"

    latin_candidates = [
        Path(r"C:\Windows\Fonts\arial.ttf"),
        Path(r"C:\Windows\Fonts\times.ttf"),
        Path(r"C:\Windows\Fonts\cour.ttf"),
        Path(r"C:\Windows\Fonts\georgia.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
    ]
    found_latin = [p for p in latin_candidates if p.is_file()][:3]
    if len(found_latin) == 3:
        return found_latin, "GRQBMK"
    return [], ""


def _make_mock_index_entry(
    *,
    font_path: Path,
    font_id: str,
    display_name: str,
    subfamily: str = "Regular",
    scripts: list[str] | None = None,
    license_category: str = "open_source",
    license_spdx: str = "OFL-1.1",
    attribution_required: bool = False,
) -> dict[str, Any]:
    from rights_precheck.inventory import sha256_file

    return {
        "sha256": sha256_file(font_path),
        "path": str(font_path.resolve()),
        "catalog_font_id": font_id,
        "display_name": display_name,
        "family": display_name,
        "subfamily": subfamily,
        "postscript_name": f"{font_id}-{subfamily}",
        "scripts": scripts if scripts is not None else ["zh-Hans", "latin"],
        "style": "sans",
        "license_category": license_category,
        "license_spdx": license_spdx,
        "commercial_use": license_category != "conditional_free_commercial",
        "redistribution_allowed": license_category == "open_source",
        "embedding_allowed": True,
        "modification_allowed": license_category == "open_source",
        "attribution_required": attribution_required,
        "reserved_font_name": None,
        "source_url": f"https://example.org/fonts/{font_id}",
        "notes": f"Mock free test font {display_name}",
        "checked_at": "2026-12-02T00:00:00Z",
        "cmap_codepoints_count": 20000,
    }


def test_det_only_subfragment_contained_in_recognized_headline_skipped() -> None:
    poster = np.full((800, 1200, 3), 255, dtype=np.uint8)
    headline_box = [[100.0, 100.0], [900.0, 100.0], [900.0, 320.0], [100.0, 320.0]]
    # Sub-fragment lying 95%+ inside the headline box (IoU is low ~0.22, but containment >= 0.75!)
    sub_frag_box = [[120.0, 120.0], [320.0, 120.0], [320.0, 300.0], [120.0, 300.0]]
    # Separate unrecognized artistic region outside the headline
    art_box = [[100.0, 500.0], [520.0, 500.0], [520.0, 680.0], [100.0, 680.0]]

    class _HeadlineSubfragOCR:
        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            h, w = img.shape[:2]
            sx = w / 1200.0
            sy = h / 800.0
            sc = lambda box: [[pt[0] * sx, pt[1] * sy] for pt in box]
            if use_det and use_rec:
                return [[sc(headline_box), "开源免费", 0.95]], [0.01]
            if use_det and not use_rec:
                return [sc(sub_frag_box), sc(art_box)], [0.01]
            return None, [0.0]

    regions = detect_text_regions_multiscale(poster, ocr_engine_factory=_HeadlineSubfragOCR)
    rec_regions = [r for r in regions if not r.rec_failed]
    failed_regions = [r for r in regions if r.rec_failed]
    assert len(rec_regions) == 1
    assert rec_regions[0].text == "开源免费"
    # Sub-fragment inside headline must be suppressed; only standalone artistic box remains
    assert len(failed_regions) == 1
    assert failed_regions[0].bbox[1] >= 480.0


def test_coarse_to_fine_matcher_distinguishes_distinct_fonts(tmp_path: Path) -> None:
    from rights_precheck.detectors.screen_font_inspect import (
        LocalFreeFontGlyphMatcher,
        normalize_to_square,
        render_char_glyph_mask,
    )
    from rights_precheck.font_catalog import LocalFontIndex

    fonts, sample_text = _find_three_distinct_ttf_fonts()
    if len(fonts) < 3:
        pytest.skip("Need 3 distinct local .ttf fonts on host for glyph discrimination test")

    font_a, font_b, font_c = fonts
    scripts = ["zh-Hans", "latin"] if any("\u4e00" <= ch <= "\u9fff" for ch in sample_text) else ["latin"]

    # Sanity check render_char_glyph_mask & normalize_to_square directly
    rendered = render_char_glyph_mask(str(font_a), sample_text[0], size=96)
    assert rendered is not None
    tight_mask, ar = rendered
    assert tight_mask.dtype == np.uint8 and np.count_nonzero(tight_mask) > 0
    assert ar > 0.1
    assert render_char_glyph_mask(str(font_a), " ", size=96) is None
    sq64 = normalize_to_square(tight_mask, 64)
    assert sq64.shape == (64, 64) and sq64.dtype == np.uint8
    assert set(np.unique(sq64)).issubset({0, 255})
    ys, xs = np.where(sq64 > 0)
    assert max(int(ys.max() - ys.min() + 1), int(xs.max() - xs.min() + 1)) == 60

    # Register 3 distinct catalog_font_ids (plus a duplicate weight entry for font_a to verify margin dedup!)
    font_a_duplicate = tmp_path / "duplicate-weight.ttf"
    font_a_duplicate.write_bytes(font_a.read_bytes() + b"duplicate fixture")
    entries = [
        _make_mock_index_entry(
            font_path=font_a, font_id="font_a", display_name="Mock Font A", subfamily="Regular", scripts=scripts
        ),
        _make_mock_index_entry(
            font_path=font_a_duplicate, font_id="font_a", display_name="Mock Font A", subfamily="Bold", scripts=scripts
        ),
        _make_mock_index_entry(
            font_path=font_b, font_id="font_b", display_name="Mock Font B", subfamily="Regular", scripts=scripts
        ),
        _make_mock_index_entry(
            font_path=font_c, font_id="font_c", display_name="Mock Font C", subfamily="Regular", scripts=scripts
        ),
    ]
    local_index = LocalFontIndex(entries)

    line_bgr = _render_text_bgr(
        sample_text,
        font_path=font_a,
        font_size=64,
        bg_rgb=(250, 250, 250),
        fg_rgb=(18, 18, 18),
        padding=28,
    )
    # Mild Gaussian blur simulating video compression
    blurred_bgr = cv2.GaussianBlur(line_bgr, (0, 0), sigmaX=0.7)
    crops = segment_line_into_chars(blurred_bgr, sample_text, region_index=0)
    assert len(crops) == len(sample_text)

    matcher = LocalFreeFontGlyphMatcher(local_index, coarse_top_n=15)
    result = matcher.match_crops(crops, top_k=5)

    assert result["matched_chars"] == len(sample_text)
    assert result["total_chars_attempted"] == len(sample_text)
    assert result["distinct_fonts_compared"] == 3
    top_candidates = result["top_candidates"]
    # Deduplicated by catalog_font_id: only 3 unique font_ids, NOT 4!
    assert [c["font_id"] for c in top_candidates].count("font_a") == 1
    assert len(top_candidates) == 3
    assert top_candidates[0]["font_id"] == "font_a"
    assert result["top1_score"] is not None and result["top1_score"] >= 0.82
    assert result["margin"] is not None and result["margin"] >= 0.04
    assert result["consensus_ratio"] >= 0.60

    required_cand_keys = {
        "font_id", "display_name", "family", "subfamily", "license_category",
        "license_spdx", "attribution_required", "reserved_font_name",
        "source_url", "notes", "raw_score", "char_matches",
    }
    assert required_cand_keys.issubset(top_candidates[0].keys())


def test_tiered_verdict_rules_all_branches() -> None:
    from rights_precheck.detectors.screen_font_inspect import evaluate_screen_font_cluster
    from rights_precheck.models import UsageContext

    commercial_dist = UsageContext(
        commercial_use="yes",
        distribution="distribution",
        modifications="yes",
    )

    def _cand(
        font_id: str,
        display_name: str,
        license_category: str,
        license_spdx: str,
        raw_score: float,
        *,
        attribution_required: bool = False,
        reserved_font_name: str | None = None,
        notes: str = "",
        char_matches: int = 5,
    ) -> dict[str, Any]:
        return {
            "font_id": font_id,
            "display_name": display_name,
            "family": display_name,
            "subfamily": "Regular",
            "license_category": license_category,
            "license_spdx": license_spdx,
            "attribution_required": attribution_required,
            "reserved_font_name": reserved_font_name,
            "source_url": f"https://example.org/{font_id}",
            "notes": notes,
            "raw_score": raw_score,
            "char_matches": char_matches,
        }

    # 1. High confidence open_source -> candidate_match / low
    status, risk, conds, missing, recs = evaluate_screen_font_cluster(
        {
            "matched_chars": 5,
            "total_chars_attempted": 5,
            "distinct_fonts_compared": 10,
            "top1_score": 0.88,
            "top2_score": 0.81,
            "margin": 0.07,
            "consensus_ratio": 0.80,
            "top_candidates": [
                _cand("source-han-sans-sc", "思源黑体", "open_source", "OFL-1.1", 0.88, reserved_font_name="Source Han"),
                _cand("lxgw-wenkai", "霞鹜文楷", "open_source", "OFL-1.1", 0.81),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=commercial_dist,
    )
    assert (status, risk) == ("candidate_match", "low")
    assert any("Source Han" in c for c in conds)

    # 2a. High confidence free_commercial_proprietary (Alibaba PuHuiTi) under commercial_use=yes, distribution=distribution
    # MUST still be candidate_match / low (rendered graphics output, NOT .ttf redistribution!)
    status, risk, conds, missing, recs = evaluate_screen_font_cluster(
        {
            "matched_chars": 5,
            "total_chars_attempted": 5,
            "distinct_fonts_compared": 8,
            "top1_score": 0.89,
            "top2_score": 0.80,
            "margin": 0.09,
            "consensus_ratio": 0.80,
            "top_candidates": [
                _cand(
                    "alibaba-puhuiti",
                    "阿里巴巴普惠体 (Alibaba PuHuiTi)",
                    "free_commercial_proprietary",
                    "LicenseRef-Alibaba-PuHuiTi",
                    0.89,
                    notes="禁止修改字库或单独再分发字库文件",
                ),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=commercial_dist,
    )
    assert (status, risk) == ("candidate_match", "low")
    assert conds and recs

    # 2b. High confidence MiSans (attribution_required=True) under commercial+distribution -> still low + attribution_required!
    status, risk, conds, missing, recs = evaluate_screen_font_cluster(
        {
            "matched_chars": 4,
            "total_chars_attempted": 4,
            "distinct_fonts_compared": 8,
            "top1_score": 0.87,
            "top2_score": 0.80,
            "margin": 0.07,
            "consensus_ratio": 0.75,
            "top_candidates": [
                _cand(
                    "misans",
                    "MiSans",
                    "free_commercial_proprietary",
                    "LicenseRef-Xiaomi-MiSans",
                    0.87,
                    attribution_required=True,
                    notes="全社会免费商用，须注明字体来源",
                ),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=commercial_dist,
    )
    assert (status, risk) == ("candidate_match", "low")
    assert "attribution_required" in conds

    # 3. Single-char input -> NEVER low, must be candidate_match / medium
    status, risk, conds, missing, recs = evaluate_screen_font_cluster(
        {
            "matched_chars": 1,
            "total_chars_attempted": 1,
            "distinct_fonts_compared": 5,
            "top1_score": 0.93,
            "top2_score": 0.81,
            "margin": 0.12,
            "consensus_ratio": 1.0,
            "top_candidates": [
                _cand("source-han-sans-sc", "思源黑体", "open_source", "OFL-1.1", 0.93, char_matches=1),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=commercial_dist,
    )
    assert (status, risk) == ("candidate_match", "medium")

    # 4. Low score (< 0.72) -> needs_information / medium
    status, risk, conds, missing, recs = evaluate_screen_font_cluster(
        {
            "matched_chars": 4,
            "total_chars_attempted": 4,
            "distinct_fonts_compared": 5,
            "top1_score": 0.61,
            "top2_score": 0.55,
            "margin": 0.06,
            "consensus_ratio": 0.75,
            "top_candidates": [
                _cand("source-han-sans-sc", "思源黑体", "open_source", "OFL-1.1", 0.61, char_matches=4),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=commercial_dist,
    )
    assert (status, risk) == ("needs_information", "medium")

    # 5. Conditional free (founder-free-four) -> candidate_match / medium
    status, risk, conds, missing, recs = evaluate_screen_font_cluster(
        {
            "matched_chars": 5,
            "total_chars_attempted": 5,
            "distinct_fonts_compared": 5,
            "top1_score": 0.90,
            "top2_score": 0.82,
            "margin": 0.08,
            "consensus_ratio": 0.80,
            "top_candidates": [
                _cand(
                    "founder-free-four",
                    "方正免费四款",
                    "conditional_free_commercial",
                    "LicenseRef-Founder-Free-Commercial",
                    0.90,
                ),
            ],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=commercial_dist,
    )
    assert (status, risk) == ("candidate_match", "medium")
    assert "written_commercial_authorization_required" in conds

    # 6. Heavy artistic text (rec_failed=True) -> needs_information / medium
    status, risk, conds, missing, recs = evaluate_screen_font_cluster(
        {
            "matched_chars": 0,
            "total_chars_attempted": 0,
            "distinct_fonts_compared": 0,
            "top1_score": None,
            "top2_score": None,
            "margin": None,
            "consensus_ratio": 0.0,
            "top_candidates": [],
        },
        artistic_text_detected=True,
        rec_failed=True,
        has_local_corpus=True,
        usage=commercial_dist,
    )
    assert (status, risk) == ("needs_information", "medium")

    # 7. Empty local corpus (has_local_corpus=False) -> needs_information / medium recommending font-db sync
    status, risk, conds, missing, recs = evaluate_screen_font_cluster(
        {
            "matched_chars": 0,
            "total_chars_attempted": 4,
            "distinct_fonts_compared": 0,
            "top1_score": None,
            "top2_score": None,
            "margin": None,
            "consensus_ratio": 0.0,
            "top_candidates": [],
        },
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=False,
        usage=commercial_dist,
    )
    assert (status, risk) == ("needs_information", "medium")
    assert any("font-db sync" in r for r in recs)


def test_screen_font_detector_saves_crops_and_reuses_video_timeline(tmp_path: Path) -> None:
    import json

    from rights_precheck.detectors.base import RunContext
    from rights_precheck.detectors.screen_font_inspect import ScreenFontInspectionDetector
    from rights_precheck.inventory import InventoryItem
    from rights_precheck.models import Asset, UsageContext

    font_path = _find_local_cjk_font()
    if font_path is None:
        pytest.skip("No local CJK font available on host for synthetic poster rendering")

    usage = UsageContext(commercial_use="yes", distribution="public")
    empty_db = tmp_path / "empty_font_db"
    empty_db.mkdir(parents=True, exist_ok=True)

    # (a) Standalone synthetic poster PNG with empty corpus -> saves crops & emits needs_information / medium
    poster_bgr = _render_text_bgr(
        "开源免费测试",
        font_path=font_path,
        font_size=56,
        bg_rgb=(255, 255, 255),
        fg_rgb=(20, 20, 20),
        padding=40,
    )
    poster_path = tmp_path / "海报样本.png"
    ok, buf = cv2.imencode(".png", poster_bgr)
    assert ok
    poster_path.write_bytes(buf.tobytes())

    work_a = tmp_path / "run_a" / "work" / "screen_font_inspect"
    work_a.mkdir(parents=True, exist_ok=True)
    ctx_a = RunContext(usage=usage, input_root=tmp_path, work_dir=work_a, network_allowed=False)

    poster_asset = Asset(
        asset_id="asset_poster_1",
        content_id="sha256:" + ("a" * 64),
        kind="image",
        path="海报样本.png",
        mime="image/png",
        size=poster_path.stat().st_size,
        source_path="海报样本.png",
    )
    detector = ScreenFontInspectionDetector(font_db_dir=empty_db)
    assert detector.detector_id == "screen_font_inspect"
    assert detector.rules_version == "screen-font-2026-12-v8"
    for required_cfg in ("catalog_version", "local_index_fingerprint", "rapidocr_models_digest", "rules_version"):
        assert required_cfg in detector.config
    comp_names = {c.name for c in detector.components()}
    assert {
        "rights-precheck-screen-font-inspector",
        "rapidocr_onnxruntime",
        "Pillow",
        "opencv-python",
    }.issubset(comp_names)

    raw_a = detector.detect_workspace([InventoryItem(asset=poster_asset, absolute_path=poster_path)], ctx_a)
    eval_a = detector.evaluate_with_context(raw_a, usage)
    findings_a = eval_a.findings_by_asset.get(poster_asset.asset_id, [])
    assert findings_a, "Expected at least one finding for standalone poster"
    f0 = findings_a[0]
    assert f0["status"] == "needs_information"
    assert f0["risk"] == "medium"
    assert any("font-db sync" in r for r in f0["recommendations"])
    crop_paths_a = f0["evidence"]["crop_paths"]
    assert crop_paths_a, "Expected saved crop paths in evidence"
    for rel_crop in crop_paths_a:
        assert not Path(rel_crop).is_absolute()
        assert (work_a / rel_crop).is_file(), f"Missing saved crop PNG: {work_a / rel_crop}"

    # (b) Derived video frame asset reusing video_timeline.json without re-running normal scale
    frame_bgr = _render_text_bgr(
        "片头解说字幕",
        font_path=font_path,
        font_size=48,
        bg_rgb=(18, 18, 22),
        fg_rgb=(245, 245, 245),
        padding=40,
    )
    frame_h, frame_w = frame_bgr.shape[:2]
    frame_path = tmp_path / "frame_00_2500ms.png"
    ok, buf = cv2.imencode(".png", frame_bgr)
    assert ok
    frame_path.write_bytes(buf.tobytes())

    work_b = tmp_path / "run_b" / "work" / "screen_font_inspect"
    work_b.mkdir(parents=True, exist_ok=True)
    vp_dir = work_b.parent / "video_pipeline"
    vp_dir.mkdir(parents=True, exist_ok=True)
    timeline_payload = {
        "frames": {
            frame_path.name: {
                "pts_ms": 2500,
                "ocr_events": [
                    {
                        "text_raw": "片头解说字幕",
                        "bbox": [30.0, 30.0, float(frame_w - 30), float(frame_h - 30)],
                        "ocr_conf": 0.94,
                        "pts_ms": 2500,
                    }
                ],
            }
        }
    }
    (vp_dir / "video_timeline.json").write_text(
        json.dumps(timeline_payload, ensure_ascii=False), encoding="utf-8"
    )

    ocr_calls: list[dict[str, Any]] = []

    class _TrackingOCR:
        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            ocr_calls.append({"use_det": use_det, "use_rec": use_rec, **kwargs})
            return None, [0.0]

    detector_b = ScreenFontInspectionDetector(
        font_db_dir=empty_db,
        ocr_engine_factory=_TrackingOCR,
    )
    frame_asset = Asset(
        asset_id="asset_frame_2500",
        content_id="sha256:" + ("b" * 64),
        kind="image",
        path="demo.mp4#frame:pts_2500ms",
        mime="image/png",
        size=frame_path.stat().st_size,
        source_path="demo.mp4",
        container_path="frame:pts_2500ms",
        parent_asset_id="asset_video_1",
        location={"start_ms": 2500, "end_ms": 2500},
        metadata={"local_extracted_path": str(frame_path), "pts_ms": 2500},
    )
    ctx_b = RunContext(usage=usage, input_root=tmp_path, work_dir=work_b, network_allowed=False)
    raw_b = detector_b.detect_workspace([InventoryItem(asset=frame_asset, absolute_path=frame_path)], ctx_b)
    eval_b = detector_b.evaluate_with_context(raw_b, usage)

    # Normal scale (box_thresh=0.45) must NOT have been called when precomputed OCR had valid geometry!
    assert not any(c.get("use_det") and c.get("use_rec") and c.get("box_thresh") == 0.45 for c in ocr_calls)

    findings_b = eval_b.findings_by_asset.get(frame_asset.asset_id, [])
    assert len(findings_b) == 1
    fb = findings_b[0]
    assert fb["evidence"]["video_pts_ms"] == 2500
    assert "片头解说字幕" in fb["evidence"]["ocr_text_sample"]
    assert fb["evidence"]["crop_paths"]
    for rel_crop in fb["evidence"]["crop_paths"]:
        assert (work_b / rel_crop).is_file()

    # (c) Verify real video_pipeline.py raw/video_pipeline/workspace.json 480px proxy scaling,
    # cross-video proxy isolation, cache-hit fallback, and mismatched parent_asset_id isolation
    full_w, full_h = 960, 540
    proxy_w, proxy_h = 480, 270
    full_frame = np.full((full_h, full_w, 3), 20, dtype=np.uint8)
    sub_strip = _render_text_bgr(
        "片头解说字幕",
        font_path=font_path,
        font_size=54,
        bg_rgb=(20, 20, 20),
        fg_rgb=(245, 245, 245),
        padding=12,
    )
    sh, sw = sub_strip.shape[:2]
    y_off, x_off = 380, max(20, (full_w - sw) // 2)
    full_frame[y_off : min(full_h, y_off + sh), x_off : min(full_w, x_off + sw)] = sub_strip[
        : min(sh, full_h - y_off), : min(sw, full_w - x_off)
    ]

    video1_hash = "1" * 64
    video2_hash = "2" * 64
    derived_v1 = tmp_path / "derived" / "video_pipeline" / video1_hash
    derived_v1.mkdir(parents=True, exist_ok=True)
    full_frame_path = derived_v1 / "frame_00_2500ms_deadbeef.png"
    ok, buf = cv2.imencode(".png", full_frame)
    assert ok
    full_frame_path.write_bytes(buf.tobytes())

    full_frame_asset = Asset(
        asset_id="asset_frame_2500",
        content_id="sha256:" + ("e" * 64),
        kind="image",
        path="demo.mp4#frame:pts_2500ms",
        mime="image/png",
        size=full_frame_path.stat().st_size,
        source_path="demo.mp4",
        container_path="frame:pts_2500ms",
        parent_asset_id="asset_video_1",
        location={"start_ms": 2500, "end_ms": 2500},
        metadata={"local_extracted_path": str(full_frame_path), "pts_ms": 2500},
    )

    # Proxy-space bbox (480x270) corresponding to 2x full-res [120, 360, 840, 480]
    proxy_bbox = [60.0, 180.0, 420.0, 240.0]
    ws_payload = {
        "result": {
            "raw": {
                "videos": [
                    {
                        "asset_id": "asset_video_1",
                        "timeline_events": [
                            {
                                "event_id": "frame_0_2500",
                                "asset_id": "asset_video_1",
                                "source": "representative_frame",
                                "pts_ms": 2500,
                                "frame_refs": ["asset_frame_2500"],
                            },
                            {
                                "event_id": "ocr_2500_0",
                                "asset_id": "asset_video_1",
                                "source": "ocr_frame",
                                "pts_ms": 2500,
                                "text_raw": "片头解说字幕",
                                "text_norm": "片头解说字幕",
                                "bbox": proxy_bbox,
                                "ocr_conf": 0.92,
                            },
                        ],
                    }
                ]
            }
        }
    }

    # (c-i) Matching video's proxy PNG exists alongside ANOTHER video's vertical proxy (480x640)
    work_c1 = tmp_path / "run_c1" / "work" / "screen_font_inspect"
    work_c1.mkdir(parents=True, exist_ok=True)
    raw_vp_c1 = tmp_path / "run_c1" / "raw" / "video_pipeline"
    raw_vp_c1.mkdir(parents=True, exist_ok=True)
    (raw_vp_c1 / "workspace.json").write_text(json.dumps(ws_payload, ensure_ascii=False), encoding="utf-8")

    # Conflicting decoy proxy from another video (480x640 vertical!) placed in video2_hash[:16]
    vp_work_v2 = tmp_path / "run_c1" / "work" / "video_pipeline" / video2_hash[:16]
    vp_work_v2.mkdir(parents=True, exist_ok=True)
    ok, buf = cv2.imencode(".png", np.zeros((640, 480, 3), dtype=np.uint8))
    assert ok
    (vp_work_v2 / "proxy_2500ms.png").write_bytes(buf.tobytes())

    # True owning video's proxy (480x270) placed in video1_hash[:16]
    vp_work_v1 = tmp_path / "run_c1" / "work" / "video_pipeline" / video1_hash[:16]
    vp_work_v1.mkdir(parents=True, exist_ok=True)
    ok, buf = cv2.imencode(".png", np.zeros((proxy_h, proxy_w, 3), dtype=np.uint8))
    assert ok
    (vp_work_v1 / "proxy_2500ms.png").write_bytes(buf.tobytes())

    ocr_calls_c1: list[dict[str, Any]] = []

    class _TrackingOCRC1:
        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            ocr_calls_c1.append({"use_det": use_det, "use_rec": use_rec, **kwargs})
            return None, [0.0]

    det_c1 = ScreenFontInspectionDetector(font_db_dir=empty_db, ocr_engine_factory=_TrackingOCRC1)
    ctx_c1 = RunContext(usage=usage, input_root=tmp_path, work_dir=work_c1, network_allowed=False)
    raw_c1 = det_c1.detect_workspace([InventoryItem(asset=full_frame_asset, absolute_path=full_frame_path)], ctx_c1)
    eval_c1 = det_c1.evaluate_with_context(raw_c1, usage)
    assert not any(c.get("use_det") and c.get("use_rec") and c.get("box_thresh") == 0.45 for c in ocr_calls_c1)
    findings_c1 = eval_c1.findings_by_asset.get(full_frame_asset.asset_id, [])
    assert len(findings_c1) == 1
    assert findings_c1[0]["evidence"]["video_pts_ms"] == 2500
    assert "片头解说字幕" in findings_c1[0]["evidence"]["ocr_text_sample"]
    # Must scale 2x from 480x270 -> 960x540 (NOT 1:1 and NOT corrupted by decoy 480x640!)
    scaled_bbox = findings_c1[0]["location"]["bbox"]
    assert scaled_bbox == pytest.approx([120.0, 360.0, 840.0, 480.0], abs=1.0)

    # (c-ii) Cache-hit video_pipeline scenario: proxy PNG absent on disk -> do NOT misapply 480px bbox 1:1;
    # preserve video_pts_ms and run full-res Scale 1 OCR instead!
    work_c2 = tmp_path / "run_c2" / "work" / "screen_font_inspect"
    work_c2.mkdir(parents=True, exist_ok=True)
    raw_vp_c2 = tmp_path / "run_c2" / "raw" / "video_pipeline"
    raw_vp_c2.mkdir(parents=True, exist_ok=True)
    (raw_vp_c2 / "workspace.json").write_text(json.dumps(ws_payload, ensure_ascii=False), encoding="utf-8")

    ocr_calls_c2: list[dict[str, Any]] = []

    class _FullResScale1OCR:
        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            ocr_calls_c2.append({"shape": img.shape[:2], "use_det": use_det, "use_rec": use_rec, **kwargs})
            if use_det and use_rec and kwargs.get("box_thresh") == 0.45:
                box = [[120.0, 360.0], [840.0, 360.0], [840.0, 480.0], [120.0, 480.0]]
                return [[box, "全分辨率补扫字幕", 0.95]], [0.01]
            return None, [0.0]

    det_c2 = ScreenFontInspectionDetector(font_db_dir=empty_db, ocr_engine_factory=_FullResScale1OCR)
    ctx_c2 = RunContext(usage=usage, input_root=tmp_path, work_dir=work_c2, network_allowed=False)
    raw_c2 = det_c2.detect_workspace([InventoryItem(asset=full_frame_asset, absolute_path=full_frame_path)], ctx_c2)
    eval_c2 = det_c2.evaluate_with_context(raw_c2, usage)
    assert any(c.get("use_det") and c.get("use_rec") and c.get("box_thresh") == 0.45 for c in ocr_calls_c2)
    findings_c2 = eval_c2.findings_by_asset.get(full_frame_asset.asset_id, [])
    assert len(findings_c2) == 1
    assert findings_c2[0]["evidence"]["video_pts_ms"] == 2500
    assert "全分辨率补扫字幕" in findings_c2[0]["evidence"]["ocr_text_sample"]
    assert findings_c2[0]["location"]["bbox"] == pytest.approx([120.0, 360.0, 840.0, 480.0], abs=1.0)

    # (c-iii) Mismatched parent_asset_id MUST NOT borrow another video's OCR events from videos_list[0]
    other_video_frame_asset = Asset(
        asset_id="asset_frame_other",
        content_id="sha256:" + ("f" * 64),
        kind="image",
        path="other.mp4#frame:pts_2500ms",
        mime="image/png",
        size=full_frame_path.stat().st_size,
        source_path="other.mp4",
        container_path="frame:pts_2500ms",
        parent_asset_id="asset_video_999_mismatch",
        location={"start_ms": 2500, "end_ms": 2500},
        metadata={"local_extracted_path": str(full_frame_path), "pts_ms": 2500},
    )
    ocr_calls_c3: list[dict[str, Any]] = []

    class _MismatchCheckOCR:
        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            ocr_calls_c3.append({"use_det": use_det, "use_rec": use_rec, **kwargs})
            return None, [0.0]

    det_c3 = ScreenFontInspectionDetector(font_db_dir=empty_db, ocr_engine_factory=_MismatchCheckOCR)
    raw_c3 = det_c3.detect_workspace([InventoryItem(asset=other_video_frame_asset, absolute_path=full_frame_path)], ctx_c1)
    # Must NOT have borrowed asset_video_1's OCR events -> Scale 1 ran and findings stayed empty
    assert any(c.get("use_det") and c.get("use_rec") and c.get("box_thresh") == 0.45 for c in ocr_calls_c3)
    assert other_video_frame_asset.asset_id not in raw_c3.findings_by_asset


def test_screen_font_detector_end_to_end_match_artistic_svg_and_cache_roundtrip(tmp_path: Path) -> None:
    import json

    from rights_precheck.detectors.base import RunContext, WorkspaceDetectorResult
    from rights_precheck.detectors.screen_font_inspect import (
        LocalFreeFontGlyphMatcher,
        ScreenFontInspectionDetector,
    )
    from rights_precheck.font_catalog import LocalFontIndex
    from rights_precheck.inventory import InventoryItem
    from rights_precheck.models import Asset, Finding, UsageContext

    fonts, sample_text = _find_three_distinct_ttf_fonts()
    if len(fonts) < 3:
        pytest.skip("Need 3 distinct local .ttf fonts on host for end-to-end detector test")

    font_a, font_b, font_c = fonts
    scripts = ["zh-Hans", "latin"] if any("\u4e00" <= ch <= "\u9fff" for ch in sample_text) else ["latin"]
    entries = [
        _make_mock_index_entry(
            font_path=font_a,
            font_id="misans",
            display_name="MiSans",
            scripts=scripts,
            license_category="free_commercial_proprietary",
            license_spdx="LicenseRef-Xiaomi-MiSans",
            attribution_required=True,
        ),
        _make_mock_index_entry(
            font_path=font_b,
            font_id="source-han-serif-sc",
            display_name="思源宋体",
            scripts=scripts,
            license_category="open_source",
            license_spdx="OFL-1.1",
        ),
        _make_mock_index_entry(
            font_path=font_c,
            font_id="lxgw-wenkai",
            display_name="霞鹜文楷",
            scripts=scripts,
            license_category="open_source",
            license_spdx="OFL-1.1",
        ),
    ]
    local_index = LocalFontIndex(entries)
    matcher = LocalFreeFontGlyphMatcher(local_index)

    # Render poster with font_a
    poster_bgr = _render_text_bgr(
        sample_text,
        font_path=font_a,
        font_size=64,
        bg_rgb=(255, 255, 255),
        fg_rgb=(18, 18, 18),
        padding=40,
    )
    poster_path = tmp_path / "matched_poster.png"
    ok, buf = cv2.imencode(".png", poster_bgr)
    assert ok
    poster_path.write_bytes(buf.tobytes())

    # SVG file in workspace should be skipped gracefully without error
    svg_path = tmp_path / "logo.svg"
    svg_path.write_text('<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"></svg>', encoding="utf-8")

    # Deterministic OCR returning both the clean matched region and a rec_failed artistic region
    ph, pw = poster_bgr.shape[:2]

    class _MixedOCR:
        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            h, w = img.shape[:2]
            sx, sy = w / float(pw), h / float(ph)
            main_box = [[20 * sx, 20 * sy], [(pw - 20) * sx, 20 * sy], [(pw - 20) * sx, (ph - 20) * sy], [20 * sx, (ph - 20) * sy]]
            if use_det and use_rec:
                return [[main_box, sample_text, 0.96]], [0.01]
            if use_det and not use_rec:
                return [main_box], [0.01]
            return None, [0.0]

    empty_db = tmp_path / "db"
    empty_db.mkdir(parents=True, exist_ok=True)
    detector = ScreenFontInspectionDetector(
        font_db_dir=empty_db,
        matcher=matcher,
        ocr_engine_factory=_MixedOCR,
    )
    work_dir = tmp_path / "work" / "screen_font_inspect"
    work_dir.mkdir(parents=True, exist_ok=True)
    usage = UsageContext(commercial_use="yes", distribution="distribution", modifications="yes")
    run_ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=work_dir, network_allowed=False)

    poster_asset = Asset(
        asset_id="asset_matched_1",
        content_id="sha256:" + ("c" * 64),
        kind="image",
        path="matched_poster.png",
        mime="image/png",
        size=poster_path.stat().st_size,
        source_path="matched_poster.png",
    )
    svg_asset = Asset(
        asset_id="asset_svg_1",
        content_id="sha256:" + ("d" * 64),
        kind="image",
        path="logo.svg",
        mime="image/svg+xml",
        size=svg_path.stat().st_size,
        source_path="logo.svg",
    )

    raw_res = detector.detect_workspace(
        [
            InventoryItem(asset=poster_asset, absolute_path=poster_path),
            InventoryItem(asset=svg_asset, absolute_path=svg_path),
        ],
        run_ctx,
    )
    assert not raw_res.failed_asset_ids
    assert not raw_res.errors
    assert svg_asset.asset_id not in raw_res.findings_by_asset

    # Verify JSON cache serialization roundtrip before evaluate_with_context
    roundtripped = WorkspaceDetectorResult.from_dict(json.loads(json.dumps(raw_res.to_dict())))
    evaluated = detector.evaluate_with_context(roundtripped, usage)

    findings = evaluated.findings_by_asset[poster_asset.asset_id]
    assert len(findings) == 1
    f = findings[0]
    assert f["method"] == "screen_font_glyph_match"
    assert f["license"]["concluded"] is None
    assert f["license"]["detected"] is None
    assert f["evidence"]["candidate_reference_license"] == "LicenseRef-Xiaomi-MiSans"
    # Rendered graphic using MiSans (free_commercial_proprietary) MUST still yield candidate_match / low
    # even under commercial_use="yes", distribution="distribution", modifications="yes"
    assert f["status"] == "candidate_match"
    assert f["risk"] == "low"
    assert f["candidate"]["font_id"] == "misans"
    assert "attribution_required" in f["license"]["conditions"]
    assert f["evidence"]["top1_score"] >= 0.82
    assert f["evidence"]["margin"] >= 0.04
    assert f["evidence"]["consensus_ratio"] >= 0.60

    # Verify Finding dataclass schema validation passes cleanly
    finding_obj = Finding(
        finding_id="finding_test_1",
        asset_id=poster_asset.asset_id,
        detector=detector.detector_id,
        detector_version=detector.version,
        method=f["method"],
        status=f["status"],
        risk=f["risk"],
        location=f["location"],
        candidate=f["candidate"],
        license=f["license"],
        evidence=f["evidence"],
        coverage=f["coverage"],
        missing_evidence=f["missing_evidence"],
        recommendations=f["recommendations"],
    )
    assert finding_obj.status == "candidate_match"
    assert finding_obj.risk == "low"

    # Also verify rec_failed heavy artistic region produces method="screen_artistic_text_detected"
    class _ArtisticOnlyOCR:
        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            h, w = img.shape[:2]
            if use_det and not use_rec:
                return [[[10.0, 10.0], [float(w - 10), 10.0], [float(w - 10), float(h - 10)], [10.0, float(h - 10)]]], [0.01]
            return None, [0.0]

    art_detector = ScreenFontInspectionDetector(
        font_db_dir=empty_db,
        matcher=matcher,
        ocr_engine_factory=_ArtisticOnlyOCR,
    )
    work_art = tmp_path / "work_art" / "screen_font_inspect"
    work_art.mkdir(parents=True, exist_ok=True)
    art_raw = art_detector.detect_workspace(
        [InventoryItem(asset=poster_asset, absolute_path=poster_path)],
        RunContext(usage=usage, input_root=tmp_path, work_dir=work_art, network_allowed=False),
    )
    art_eval = art_detector.evaluate_with_context(art_raw, usage)
    art_f = art_eval.findings_by_asset[poster_asset.asset_id][0]
    assert art_f["method"] == "screen_artistic_text_detected"
    assert art_f["status"] == "needs_information"
    assert art_f["risk"] == "medium"
    assert art_f["evidence"]["artistic_text_detected"] is True
    assert art_f["evidence"]["crop_paths"]
    assert (work_art / art_f["evidence"]["crop_paths"][0]).is_file()


def test_outlined_artistic_text_strips_outline_without_crash_and_isolates_corrupt_asset(
    tmp_path: Path,
) -> None:
    from rights_precheck.detectors.base import RunContext
    from rights_precheck.detectors.screen_font_inspect import (
        ScreenFontInspectionDetector,
        _composite_alpha_to_bgr,
        _maybe_strip_mild_outline_lab,
    )
    from rights_precheck.inventory import InventoryItem
    from rights_precheck.models import Asset, UsageContext

    # 1. Verify _composite_alpha_to_bgr safely promotes (H, W, 1) -> (H, W, 3)
    single_ch = np.full((24, 32, 1), 180, dtype=np.uint8)
    promoted = _composite_alpha_to_bgr(single_ch)
    assert promoted.shape == (24, 32, 3) and promoted.dtype == np.uint8

    # 2. Synthesize mildly outlined text that DEFINITELY triggers _maybe_strip_mild_outline_lab
    h, w = 160, 480
    canvas = np.full((h, w, 3), 250, dtype=np.uint8)
    glyph_mask = np.zeros((h, w), dtype=np.uint8)
    font_path = _find_local_cjk_font()
    if font_path is not None:
        pil_mask = Image.new("L", (w, h), 0)
        font = ImageFont.truetype(str(font_path), 88)
        ImageDraw.Draw(pil_mask).text((36, 32), "描边测试", font=font, fill=255)
        glyph_mask = np.array(pil_mask)
        sample_txt = "描边测试"
    else:
        cv2.putText(glyph_mask, "TEST", (30, 120), cv2.FONT_HERSHEY_SIMPLEX, 3.2, 255, 16, cv2.LINE_8)
        sample_txt = "TEST"
    _, glyph_bin = cv2.threshold(glyph_mask, 127, 255, cv2.THRESH_BINARY)
    # 1px contrasting red outline around black core on white background -> triggers rim stripping cleanly
    k_rim = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
    rim_ring = cv2.subtract(cv2.dilate(glyph_bin, k_rim), glyph_bin)
    canvas[rim_ring > 0] = (20, 20, 180)   # 1px dark red rim
    canvas[glyph_bin > 0] = (10, 10, 10)   # black glyph core

    base_m, _ = extract_dual_polarity_mask(canvas)
    stripped_m = _maybe_strip_mild_outline_lab(canvas, base_m)
    assert not np.array_equal(stripped_m, base_m), "Fixture must trigger mild-outline core stripping"

    outlined_path = tmp_path / "outlined.png"
    ok, buf = cv2.imencode(".png", canvas)
    assert ok
    outlined_path.write_bytes(buf.tobytes())

    # Corrupt image in the same workspace batch to verify per-asset error isolation
    corrupt_path = tmp_path / "corrupt.png"
    corrupt_path.write_bytes(b"not a valid png file")

    class _OutlinedOCR:
        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            ih, iw = img.shape[:2]
            sx, sy = iw / float(w), ih / float(h)
            box = [[20 * sx, 20 * sy], [(w - 20) * sx, 20 * sy], [(w - 20) * sx, (h - 20) * sy], [20 * sx, (h - 20) * sy]]
            if use_det and use_rec:
                # ocr_conf=0.50 guarantees art_flag=True so mild-outline stripping runs inside detect_workspace
                return [[box, sample_txt, 0.50]], [0.01]
            return None, [0.0]

    empty_db = tmp_path / "empty_db"
    empty_db.mkdir(parents=True, exist_ok=True)
    detector = ScreenFontInspectionDetector(font_db_dir=empty_db, ocr_engine_factory=_OutlinedOCR)
    work_dir = tmp_path / "work" / "screen_font_inspect"
    work_dir.mkdir(parents=True, exist_ok=True)
    usage = UsageContext(commercial_use="yes", distribution="public")
    run_ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=work_dir, network_allowed=False)

    corrupt_asset = Asset(
        asset_id="asset_corrupt",
        content_id="sha256:" + ("0" * 64),
        kind="image",
        path="corrupt.png",
        mime="image/png",
        size=corrupt_path.stat().st_size,
        source_path="corrupt.png",
    )
    outlined_asset = Asset(
        asset_id="asset_outlined",
        content_id="sha256:" + ("1" * 64),
        kind="image",
        path="outlined.png",
        mime="image/png",
        size=outlined_path.stat().st_size,
        source_path="outlined.png",
    )

    raw_res = detector.detect_workspace(
        [
            InventoryItem(asset=corrupt_asset, absolute_path=corrupt_path),
            InventoryItem(asset=outlined_asset, absolute_path=outlined_path),
        ],
        run_ctx,
    )
    eval_res = detector.evaluate_with_context(raw_res, usage)

    # Corrupt image is isolated with not_detectable finding & error record, NOT crashing the batch
    assert corrupt_asset.asset_id in eval_res.failed_asset_ids
    assert eval_res.errors
    corrupt_findings = eval_res.findings_by_asset.get(corrupt_asset.asset_id, [])
    assert corrupt_findings and corrupt_findings[0]["status"] == "not_detectable"
    assert corrupt_findings[0]["risk"] == "not_assessable"

    # Outlined artistic text completes cleanly without cv2 channel crash and extracts chars!
    outlined_findings = eval_res.findings_by_asset.get(outlined_asset.asset_id, [])
    assert len(outlined_findings) == 1
    assert outlined_findings[0]["evidence"]["artistic_text_detected"] is True
    assert outlined_findings[0]["evidence"]["total_chars_attempted"] >= 1


def test_screen_font_zero_dependency_import_and_check_available_missing_deps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib
    import os
    import subprocess
    import sys

    from rights_precheck.detectors.screen_font_inspect import ScreenFontInspectionDetector

    # 1. Verify fresh import succeeds when cv2, numpy, PIL are blocked (zero-dependency safety)
    probe_code = (
        "import sys\n"
        "for m in ('cv2', 'numpy', 'PIL', 'PIL.Image', 'PIL.ImageDraw', 'PIL.ImageFont', 'skimage', 'fontTools'):\n"
        "    sys.modules[m] = None\n"
        "from rights_precheck.detectors.screen_font_inspect import ScreenFontInspectionDetector\n"
        "d = ScreenFontInspectionDetector()\n"
        "avail = d.check_available()\n"
        "assert avail.available is False, f'expected unavailable, got {avail}'\n"
        "assert d.components()\n"
        "print('ZERO_DEP_IMPORT_OK')\n"
    )
    env = dict(os.environ)
    src_path = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = src_path + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, f"Zero-dep import failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
    assert "ZERO_DEP_IMPORT_OK" in proc.stdout

    # 2. Verify check_available() reports available=False when fontTools.ttLib is missing
    empty_db = tmp_path / "db"
    empty_db.mkdir(parents=True, exist_ok=True)
    detector = ScreenFontInspectionDetector(font_db_dir=empty_db)
    real_import = importlib.import_module

    def _block_fonttools(name: str, package: str | None = None):
        if name == "fontTools.ttLib":
            raise ModuleNotFoundError("simulated missing fontTools.ttLib")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", _block_fonttools)
    avail = detector.check_available()
    assert avail.available is False
    assert "fontTools.ttLib" in avail.reason


def test_unmatched_low_score_cluster_clears_candidate_and_detected_license(tmp_path: Path) -> None:
    from rights_precheck.detectors.base import RunContext
    from rights_precheck.detectors.screen_font_inspect import ScreenFontInspectionDetector
    from rights_precheck.inventory import InventoryItem
    from rights_precheck.models import Asset, UsageContext

    font_path = _find_local_cjk_font()
    if font_path is None:
        pytest.skip("No local CJK font available on host")

    poster_bgr = _render_text_bgr(
        "商业字库测试",
        font_path=font_path,
        font_size=56,
        bg_rgb=(255, 255, 255),
        fg_rgb=(20, 20, 20),
        padding=36,
    )
    poster_path = tmp_path / "commercial_sample.png"
    ok, buf = cv2.imencode(".png", poster_bgr)
    assert ok
    poster_path.write_bytes(buf.tobytes())

    ph, pw = poster_bgr.shape[:2]

    class _FixedOCR:
        def __call__(self, img: np.ndarray, use_det=None, use_cls=None, use_rec=None, **kwargs):
            h, w = img.shape[:2]
            sx, sy = w / float(pw), h / float(ph)
            box = [[16 * sx, 16 * sy], [(pw - 16) * sx, 16 * sy], [(pw - 16) * sx, (ph - 16) * sy], [16 * sx, (ph - 16) * sy]]
            if use_det and use_rec:
                return [[box, "商业字库测试", 0.96]], [0.01]
            return None, [0.0]

    class _LowScoreMatcher:
        def match_crops(self, crops: list[ExtractedCharCrop], *, top_k: int = 5) -> dict[str, Any]:
            return {
                "matched_chars": len(crops),
                "total_chars_attempted": len(crops),
                "distinct_fonts_compared": 5,
                "top1_score": 0.45,
                "top2_score": 0.41,
                "margin": 0.04,
                "consensus_ratio": 0.60,
                "top_candidates": [
                    {
                        "font_id": "source-han-sans-sc",
                        "display_name": "思源黑体 (Source Han Sans SC)",
                        "family": "Source Han Sans SC",
                        "subfamily": "Regular",
                        "license_category": "open_source",
                        "license_spdx": "OFL-1.1",
                        "attribution_required": False,
                        "reserved_font_name": "Source Han",
                        "source_url": "https://github.com/adobe-fonts/source-han-sans",
                        "notes": "SIL OFL 1.1",
                        "raw_score": 0.45,
                        "char_matches": len(crops),
                    }
                ],
            }

    empty_db = tmp_path / "db"
    empty_db.mkdir(parents=True, exist_ok=True)
    detector = ScreenFontInspectionDetector(
        font_db_dir=empty_db,
        matcher=_LowScoreMatcher(),
        ocr_engine_factory=_FixedOCR,
    )
    work_dir = tmp_path / "work" / "screen_font_inspect"
    work_dir.mkdir(parents=True, exist_ok=True)
    usage = UsageContext(commercial_use="yes", distribution="public")
    run_ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=work_dir, network_allowed=False)
    asset = Asset(
        asset_id="asset_unmatched_1",
        content_id="sha256:" + ("7" * 64),
        kind="image",
        path="commercial_sample.png",
        mime="image/png",
        size=poster_path.stat().st_size,
        source_path="commercial_sample.png",
    )

    raw_res = detector.detect_workspace([InventoryItem(asset=asset, absolute_path=poster_path)], run_ctx)
    eval_res = detector.evaluate_with_context(raw_res, usage)
    finding = eval_res.findings_by_asset[asset.asset_id][0]

    assert finding["status"] == "needs_information"
    assert finding["risk"] == "medium"
    # Must NOT leak 0.45-score OFL-1.1 into candidate or license.detected!
    assert finding["candidate"] == {
        "title": None,
        "author": None,
        "version": None,
        "source_url": None,
        "landing_page": None,
    }
    assert finding["license"]["detected"] is None
    assert finding["license"]["license_url"] is None
    # Evidence still retains low-scoring top_candidates for human review
    assert finding["evidence"]["top_candidates"][0]["font_id"] == "source-han-sans-sc"
    assert finding["evidence"]["top_candidates"][0]["raw_score"] == 0.45


@pytest.mark.parametrize("mixed_script", [False, True], ids=["single-font", "missing-cjk"])
def test_glyph_matcher_caps_single_font_and_incomplete_mixed_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mixed_script: bool,
) -> None:
    from rights_precheck.detectors import screen_font_inspect as sfi
    from rights_precheck.font_catalog import LocalFontIndex
    from rights_precheck.models import UsageContext

    entries = []
    for index in range(2 if mixed_script else 1):
        path = tmp_path / f"font-{index}.ttf"
        path.write_bytes(f"fixture {index}".encode())
        entries.append(_make_mock_index_entry(
            font_path=path, font_id=f"font-{index}", display_name=f"Font {index}", scripts=["latin"],
        ))
    local_index = LocalFontIndex(entries)
    matcher = sfi.LocalFreeFontGlyphMatcher(local_index)
    mask = np.zeros((16, 16), dtype=np.uint8)
    mask[2:13, 5:9] = 255
    text = "GPT模型开放" if mixed_script else "GPT"
    crops = [ExtractedCharCrop(ch, mask, 0.5, 16, 1.0, 0) for ch in text]
    coarse = sfi._build_coarse_features(mask, 0.5)
    monkeypatch.setattr(local_index, "codepoints_for", lambda _path: frozenset(map(ord, "GPT")))
    monkeypatch.setattr(matcher, "_get_ref_coarse", lambda _path, _char: coarse)
    monkeypatch.setattr(matcher, "_get_ref_fine", lambda path, _char: 1.0 if Path(path).stem == "font-0" else 0.75)
    monkeypatch.setattr(sfi, "_fine_similarity", lambda _crop, ref, _ssim: ref)
    result = matcher.match_crops(crops)
    assert result["top1_score"] >= 0.82
    assert result["matched_chars"] == 3
    assert result["coverage_ratio"] == pytest.approx(3 / len(text), abs=0.0001)
    if mixed_script:
        assert result["margin"] >= 0.04
        assert result["cjk_total"] == 4
        assert result["top_candidates"][0]["cjk_matched"] == 0
    else:
        assert result["distinct_fonts_compared"] == 1
        assert result["margin"] is None
    status, risk, _conditions, missing, _recommendations = sfi.evaluate_screen_font_cluster(
        result, artistic_text_detected=False, rec_failed=False,
        has_local_corpus=True, usage=UsageContext(commercial_use="yes"),
    )
    assert (status, risk) == ("candidate_match", "medium")
    reason = "中日韩文字字形证据不足" if mixed_script else "第二个候选字体"
    assert any(reason in item for item in missing)


@pytest.mark.parametrize("schema", [2, 4])
def test_large_video_frame_crops_original_pixels_with_enclosing_dimensions(
    tmp_path: Path, schema: int,
) -> None:
    import json

    from rights_precheck.detectors.base import RunContext
    from rights_precheck.detectors.screen_font_inspect import ScreenFontInspectionDetector
    from rights_precheck.inventory import Asset, InventoryItem
    from rights_precheck.models import UsageContext

    height, width = 401, 3001
    image = np.full((height, width, 3), 240, dtype=np.uint8)
    image[40:120, 640:1000:2] = (20, 30, 40)
    path = tmp_path / "frame_00_2500ms.png"
    Image.fromarray(cv2.cvtColor(image, cv2.COLOR_BGR2RGB)).save(path)
    frame = {
        "frame_path": path.name, "pts_ms": 2500, "frame_width": 480, "frame_height": 64,
        "ocr_events": [{"text": "GPT", "bbox": [100, 8, 180, 25], "ocr_conf": 0.98}],
    }
    timeline = {"frames": [frame]} if schema == 2 else {path.name: frame}
    work = tmp_path / "work" / "screen_font_inspect"
    video_work = work.parent / "video_pipeline"
    video_work.mkdir(parents=True)
    (video_work / "video_timeline.json").write_text(json.dumps(timeline), encoding="utf-8")
    asset = Asset(
        asset_id="asset_frame", content_id="sha256:" + "b" * 64, kind="image",
        path="demo.mp4#frame:pts_2500ms", mime="image/png", size=path.stat().st_size,
        source_path="demo.mp4",
        parent_asset_id="asset_video", location={"start_ms": 2500, "end_ms": 2500},
    )

    class EmptyOCR:
        def __call__(self, _image, **_kwargs):
            return None, [0.0]

    detector = ScreenFontInspectionDetector(font_db_dir=tmp_path / "cache", ocr_engine_factory=EmptyOCR)
    ctx = RunContext(usage=UsageContext(), input_root=tmp_path, work_dir=work, network_allowed=False)
    result = detector.detect_workspace([InventoryItem(asset=asset, absolute_path=path)], ctx)
    assert not result.errors
    raw = result.raw["images"][0]
    assert raw["reused_video_timeline"] is True
    assert raw["detection_image_size"][0] == 2400
    region = raw["regions"][0]
    assert region["bbox"] == pytest.approx([100 * width / 480, 8 * height / 64, 180 * width / 480, 25 * height / 64], abs=0.1)
    x1, y1, x2, y2 = region["crop_box"]
    with Image.open(work / region["crop_path"]) as crop:
        crop_bgr = cv2.cvtColor(np.array(crop), cv2.COLOR_RGB2BGR)
    np.testing.assert_array_equal(crop_bgr, image[y1:y2, x1:x2])








def test_malformed_timeline_pts_ms_never_aborts_workspace_cache_inputs(tmp_path: Path) -> None:
    import json

    from rights_precheck.detectors.base import RunContext
    from rights_precheck.detectors.screen_font_inspect import ScreenFontInspectionDetector
    from rights_precheck.inventory import Asset, InventoryItem
    from rights_precheck.models import UsageContext

    image = np.full((120, 320, 3), 245, dtype=np.uint8)
    path = tmp_path / "frame_bad.png"
    Image.fromarray(cv2.cvtColor(image, cv2.COLOR_BGR2RGB)).save(path)

    work = tmp_path / "work" / "screen_font_inspect"
    video_work = work.parent / "video_pipeline"
    video_work.mkdir(parents=True)
    bad_timeline = {
        "frames": [
            {
                "frame_path": path.name,
                "pts_ms": "not_a_number",
                "ocr_events": [{"text": "测试", "bbox": [10, 10, 100, 40], "ocr_conf": 0.9}],
            }
        ]
    }
    (video_work / "video_timeline.json").write_text(json.dumps(bad_timeline), encoding="utf-8")

    asset = Asset(
        asset_id="asset_bad_frame",
        content_id="sha256:" + "c" * 64,
        kind="image",
        path="demo.mp4#frame:bad",
        mime="image/png",
        size=path.stat().st_size,
        source_path="demo.mp4",
        parent_asset_id="asset_video",
        location={"start_ms": 1000, "end_ms": 1000},
    )

    class EmptyOCR:
        def __call__(self, _image, **_kwargs):
            return None, [0.0]

    detector = ScreenFontInspectionDetector(font_db_dir=tmp_path / "cache", ocr_engine_factory=EmptyOCR)
    ctx = RunContext(usage=UsageContext(), input_root=tmp_path, work_dir=work, network_allowed=False)
    items = [InventoryItem(asset=asset, absolute_path=path)]

    cache_digest = detector.workspace_cache_inputs(items, ctx)
    assert isinstance(cache_digest, str) and len(cache_digest) == 64
    result = detector.detect_workspace(items, ctx)
    assert not result.errors


def test_equivalent_cjk_siblings_do_not_collapse_margin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sister CJK fonts with identical outlines (e.g. LXGW WenKai & Mono, Source Han & Noto CJK) must not self-cancel margin."""
    from rights_precheck.detectors import screen_font_inspect as sfi
    from rights_precheck.font_catalog import LocalFontIndex
    from rights_precheck.models import UsageContext

    font_specs = [
        ("lxgw-wenkai", "霞鹜文楷", 0.92),
        ("lxgw-wenkai-mono", "霞鹜文楷等宽", 0.92),
        ("zhuque-fangsong", "朱雀仿宋", 0.68),
        ("douyin-sans", "抖音美好体", 0.64),
    ]
    entries = []
    score_by_stem: dict[str, float] = {}
    for fid, label, score in font_specs:
        fp = tmp_path / f"{fid}.ttf"
        fp.write_bytes(fid.encode("utf-8"))
        score_by_stem[fid] = score
        entries.append(
            _make_mock_index_entry(
                font_path=fp,
                font_id=fid,
                display_name=label,
                scripts=["zh-Hans", "latin"],
            )
        )
    local_index = LocalFontIndex(entries)
    matcher = sfi.LocalFreeFontGlyphMatcher(local_index)
    mask = np.zeros((32, 32), dtype=np.uint8)
    mask[4:28, 4:28] = 255
    chars = list("霞文楷开源字体")
    crops = [ExtractedCharCrop(ch, mask, 1.0, 32, 10.0, 0) for ch in chars]
    coarse = sfi._build_coarse_features(mask, 1.0)

    monkeypatch.setattr(local_index, "codepoints_for", lambda _p: frozenset(ord(c) for c in chars))
    monkeypatch.setattr(matcher, "_get_ref_coarse", lambda _p, _c: coarse)
    monkeypatch.setattr(matcher, "_get_ref_fine", lambda p, _c: score_by_stem[Path(p).stem])
    monkeypatch.setattr(sfi, "_fine_similarity", lambda _crop, ref, _ssim: ref)

    result = matcher.match_crops(crops, top_k=5)
    # Regular proportional variant wins tie-breaker over -mono sibling.
    assert result["top_candidates"][0]["font_id"] == "lxgw-wenkai"
    assert result["equivalent_siblings"] == ["lxgw-wenkai-mono"]
    # Margin is measured against the strongest independent outside family (0.92 - 0.68 = 0.24), not 0.0.
    assert result["margin"] == pytest.approx(0.24, abs=0.001)
    assert result["consensus_ratio"] == pytest.approx(1.0)
    # Independent equivalence group count is 3 (lxgw group + zhuque + douyin), not inflated to 4.
    assert result["same_script_fonts_compared"] == 3

    status, risk, _conds, _missing, recs = sfi.evaluate_screen_font_cluster(
        result,
        artistic_text_detected=False,
        rec_failed=False,
        has_local_corpus=True,
        usage=UsageContext(commercial_use="yes"),
    )
    assert (status, risk) == ("candidate_match", "low")
    assert any("lxgw-wenkai-mono" in r for r in recs)


def test_segment_line_into_chars_handles_spaces_and_edge_intrusion() -> None:
    """Multi-word Latin line with a clipped neighbor stroke on the right border must segment cleanly without shifting."""
    from rights_precheck.detectors.screen_font_inspect import segment_line_into_chars

    font_path = next(
        (
            p
            for p in (
                Path(r"C:\Windows\Fonts\arial.ttf"),
                Path(r"C:\Windows\Fonts\calibri.ttf"),
                Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
                _find_local_cjk_font(),
            )
            if p is not None and p.is_file()
        ),
        None,
    )
    if font_path is None:
        pytest.skip("No local TrueType font available")

    pil_font = ImageFont.truetype(str(font_path), 48)
    canvas = Image.new("RGB", (460, 96), (255, 255, 255))
    draw = ImageDraw.Draw(canvas)
    draw.text((16, 18), "Modern Type", font=pil_font, fill=(15, 15, 15))
    # Simulate an adjacent word's clipped vertical stroke intruding on the extreme right border.
    draw.rectangle([454, 22, 459, 68], fill=(15, 15, 15))

    bgr = cv2.cvtColor(np.array(canvas), cv2.COLOR_RGB2BGR)
    crops = segment_line_into_chars(bgr, "Modern Type")
    assert [c.char for c in crops] == list("ModernType")
    by_idx = {i: c for i, c in enumerate(crops)}
    assert by_idx[4].aspect_ratio < 1.1  # 'r' must not merge with 'n'
    assert by_idx[9].aspect_ratio > 0.45  # final 'e' must not be replaced by the 6px border bar


def test_dedup_and_cluster_merge_same_line_fragments() -> None:
    """Contained multi-scale sub-fragments are dropped, and same-line words with ascender/descender height delta cluster together."""
    from rights_precheck.detectors.screen_font_inspect import (
        _deduplicate_regions,
        cluster_regions_by_style,
    )

    full_line = DetectedTextRegion(
        poly=[[170.0, 64.0], [950.0, 64.0], [950.0, 164.0], [170.0, 164.0]],
        bbox=[170.0, 64.0, 950.0, 164.0],
        text="Modern Type Design 2026",
        ocr_conf=0.995,
        scale="downscaled",
        fg_color_rgb=(20.0, 20.0, 20.0),
        char_height_px=98.0,
    )
    sub_word = DetectedTextRegion(
        poly=[[185.0, 80.0], [415.0, 80.0], [415.0, 143.0], [185.0, 143.0]],
        bbox=[185.0, 80.0, 415.0, 143.0],
        text="Modern",
        ocr_conf=1.0,
        scale="normal",
        fg_color_rgb=(20.0, 20.0, 20.0),
        char_height_px=59.5,
    )
    deduped = _deduplicate_regions([full_line, sub_word])
    assert len(deduped) == 1
    assert deduped[0].text == "Modern Type Design 2026"

    left_word = DetectedTextRegion(
        poly=[[167.0, 83.0], [416.0, 83.0], [416.0, 144.0], [167.0, 144.0]],
        bbox=[167.0, 83.0, 416.0, 144.0],
        text="Modern",
        ocr_conf=0.999,
        scale="normal",
        fg_color_rgb=(20.0, 20.0, 20.0),
        char_height_px=59.0,
    )
    right_word = DetectedTextRegion(
        poly=[[425.0, 78.0], [585.0, 78.0], [585.0, 164.0], [425.0, 164.0]],
        bbox=[425.0, 78.0, 585.0, 164.0],
        text="Type",
        ocr_conf=0.999,
        scale="normal",
        fg_color_rgb=(20.0, 20.0, 20.0),
        char_height_px=75.2,
    )
    clusters = cluster_regions_by_style([left_word, right_word])
    assert len(clusters) == 1
