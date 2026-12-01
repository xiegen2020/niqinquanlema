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


