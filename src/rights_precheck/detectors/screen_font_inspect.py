from __future__ import annotations

from dataclasses import dataclass, field
import importlib
import math
from pathlib import Path
import threading
from typing import Any, Callable
import unicodedata

import cv2
import numpy as np
from PIL import Image

from rights_precheck.detectors.video_pipeline import (
    _find_local_rapidocr_models,
    _rapidocr_capability_fingerprint,
)

TRIVIAL_CHARS = frozenset("一二三大小十口日丨丶01Il|-_.,'\":;!！，。、·")

_NARROW_ASCII_CHARS = frozenset("ilI1|!.,:;'\"`")
_WIDE_LATIN_CHARS = frozenset("WMmw@%#&")

_SCREEN_RAPIDOCR_CACHE: dict[str, Any] = {}
_SCREEN_RAPIDOCR_LOCK = threading.RLock()


@dataclass
class DetectedTextRegion:
    poly: list[list[float]]
    bbox: list[float]
    text: str
    ocr_conf: float
    scale: str
    word_boxes: list[dict[str, Any]] = field(default_factory=list)
    crop_path: str | None = None
    artistic_text_detected: bool = False
    artistic_reasons: list[str] = field(default_factory=list)
    rec_failed: bool = False
    fg_color_rgb: tuple[float, float, float] | None = None
    char_height_px: float = 0.0
    source_meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class ExtractedCharCrop:
    char: str
    glyph_mask: np.ndarray
    aspect_ratio: float
    height_px: int
    complexity: float
    region_index: int
    crop_path: str | None = None


def _get_local_rapidocr_engine() -> Any | None:
    """Create or reuse a strictly local RapidOCR ONNX engine (never triggers remote downloads)."""
    fp = _rapidocr_capability_fingerprint()
    if not fp.get("ready"):
        return None
    mod_name, paths, _reason = _find_local_rapidocr_models()
    if not mod_name or not paths:
        return None
    cache_key = f"{mod_name}|{paths.get('det')}|{paths.get('rec')}|{paths.get('cls', '')}"
    with _SCREEN_RAPIDOCR_LOCK:
        engine = _SCREEN_RAPIDOCR_CACHE.get(cache_key)
        if engine is not None:
            return engine
        try:
            mod = importlib.import_module(mod_name)
            kwargs: dict[str, Any] = {
                "det_model_path": paths["det"],
                "rec_model_path": paths["rec"],
            }
            if "cls" in paths:
                kwargs["cls_model_path"] = paths["cls"]
            else:
                kwargs["use_cls"] = False
            engine = mod.RapidOCR(**kwargs)
            _SCREEN_RAPIDOCR_CACHE[cache_key] = engine
            return engine
        except Exception:
            return None


def _invoke_ocr_once(engine: Any, image_bgr: np.ndarray, kwargs: dict[str, Any]) -> Any:
    try:
        return engine(image_bgr, **kwargs)
    except TypeError:
        stripped = {k: v for k, v in kwargs.items() if k != "text_score"}
        try:
            return engine(image_bgr, **stripped)
        except TypeError:
            minimal = {k: v for k, v in stripped.items() if k != "return_word_box"}
            return engine(image_bgr, **minimal)


def _call_ocr_engine(engine: Any, image_bgr: np.ndarray, **kwargs: Any) -> Any:
    """Invoke a RapidOCR-compatible engine thread-safely with word-box exception fallback."""
    with _SCREEN_RAPIDOCR_LOCK:
        try:
            res = _invoke_ocr_once(engine, image_bgr, kwargs)
        except Exception:
            if kwargs.get("return_word_box"):
                retry_kwargs = {**kwargs, "return_word_box": False}
                res = _invoke_ocr_once(engine, image_bgr, retry_kwargs)
            else:
                raise
    if isinstance(res, tuple):
        return res[0]
    return res


def _normalize_to_uint8(img: np.ndarray) -> np.ndarray:
    """Convert 16-bit/float/signed image buffers safely to 8-bit uint8."""
    if img.dtype == np.uint8:
        return img
    if img.dtype == np.uint16:
        return (img >> 8).astype(np.uint8)
    if np.issubdtype(img.dtype, np.floating):
        clean = np.nan_to_num(img, nan=0.0, posinf=1.0, neginf=0.0)
        if clean.size > 0 and float(np.max(clean)) <= 1.0 and float(np.min(clean)) >= 0.0:
            return np.clip(np.round(clean * 255.0), 0.0, 255.0).astype(np.uint8)
        return np.clip(np.round(clean), 0.0, 255.0).astype(np.uint8)
    if img.size > 0 and int(np.max(img)) > 255:
        return (np.clip(img, 0, 65535).astype(np.uint16) >> 8).astype(np.uint8)
    return np.clip(img, 0, 255).astype(np.uint8)


def _composite_alpha_to_bgr(img: np.ndarray) -> np.ndarray:
    """Normalize depth to uint8 and flatten BGRA/GA onto a contrasting solid backdrop."""
    img = _normalize_to_uint8(img)
    if img.ndim == 2:
        return cv2.cvtColor(img, cv2.COLOR_GRAY2BGR)
    channels = img.shape[2]
    if channels == 3:
        return img
    if channels == 4:
        bgr = img[:, :, :3].astype(np.float32)
        alpha = img[:, :, 3:4].astype(np.float32) / 255.0
        opaque = img[:, :, 3] > 128
        if np.any(opaque):
            opaque_gray = cv2.cvtColor(img[:, :, :3], cv2.COLOR_BGR2GRAY)[opaque]
            bg_val = 20.0 if float(np.mean(opaque_gray)) > 180.0 else 255.0
        else:
            bg_val = 255.0
        comp = bgr * alpha + bg_val * (1.0 - alpha)
        return np.clip(np.round(comp), 0, 255).astype(np.uint8)
    if channels == 2:
        gray = img[:, :, 0].astype(np.float32)
        alpha = img[:, :, 1].astype(np.float32) / 255.0
        opaque = img[:, :, 1] > 128
        bg_val = 20.0 if (np.any(opaque) and float(np.mean(gray[opaque])) > 180.0) else 255.0
        comp = np.clip(np.round(gray * alpha + bg_val * (1.0 - alpha)), 0, 255).astype(np.uint8)
        return cv2.cvtColor(comp, cv2.COLOR_GRAY2BGR)
    return img[:, :, :3]


def load_image_bounded(path: Path, *, max_dim: int = 2400) -> tuple[np.ndarray, float]:
    """Load an image safely across Unicode Windows paths and bound its max side length."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Image file not found: {file_path}")

    img: np.ndarray | None = None
    try:
        raw = np.fromfile(str(file_path), dtype=np.uint8)
        if raw.size > 0:
            img = cv2.imdecode(raw, cv2.IMREAD_UNCHANGED)
    except Exception:
        img = None

    if img is None or img.size == 0:
        try:
            with Image.open(file_path) as pil_img:
                if pil_img.mode in ("RGBA", "LA") or (
                    pil_img.mode == "P" and "transparency" in pil_img.info
                ):
                    rgba = np.array(pil_img.convert("RGBA"))
                    img = cv2.cvtColor(rgba, cv2.COLOR_RGBA2BGRA)
                else:
                    rgb = np.array(pil_img.convert("RGB"))
                    img = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
        except Exception as exc:
            raise ValueError(f"Failed to decode image: {file_path}") from exc

    bgr = _composite_alpha_to_bgr(img)
    if bgr is None or bgr.size == 0:
        raise ValueError(f"Decoded empty image: {file_path}")

    h, w = bgr.shape[:2]
    max_side = max(h, w)
    if max_dim > 0 and max_side > max_dim:
        scale_down = float(max_dim) / float(max_side)
        new_w = max(1, int(round(w * scale_down)))
        new_h = max(1, int(round(h * scale_down)))
        resized = cv2.resize(bgr, (new_w, new_h), interpolation=cv2.INTER_AREA)
        scale_to_orig = float(max_side) / float(max(new_h, new_w))
        return resized, scale_to_orig
    return bgr, 1.0


def _order_quad_points(poly: list[list[float]] | np.ndarray) -> np.ndarray:
    """Order 4 polygon vertices deterministically as [tl, tr, br, bl]."""
    pts = np.asarray(poly, dtype=np.float32).reshape(-1, 2)
    if len(pts) != 4:
        if len(pts) < 3:
            x1 = float(np.min(pts[:, 0])) if len(pts) else 0.0
            y1 = float(np.min(pts[:, 1])) if len(pts) else 0.0
            x2 = float(np.max(pts[:, 0])) if len(pts) else 1.0
            y2 = float(np.max(pts[:, 1])) if len(pts) else 1.0
            return np.array([[x1, y1], [x2, y1], [x2, y2], [x1, y2]], dtype=np.float32)
        rect = cv2.minAreaRect(pts)
        pts = cv2.boxPoints(rect).astype(np.float32)

    centroid = np.mean(pts, axis=0)
    angles = np.arctan2(pts[:, 1] - centroid[1], pts[:, 0] - centroid[0])
    order = np.argsort(angles)
    cyclic = pts[order]

    # Rotate cyclic clockwise list so vertex with smallest (x + y, y) is top-left
    tl_idx = int(min(range(4), key=lambda i: (float(cyclic[i, 0] + cyclic[i, 1]), float(cyclic[i, 1]))))
    ordered = np.roll(cyclic, -tl_idx, axis=0)
    return ordered.astype(np.float32)


def _poly_to_bbox(poly: list[list[float]], img_w: int, img_h: int) -> list[float]:
    xs = [float(pt[0]) for pt in poly]
    ys = [float(pt[1]) for pt in poly]
    x1 = max(0.0, min(float(img_w), min(xs)))
    y1 = max(0.0, min(float(img_h), min(ys)))
    x2 = max(0.0, min(float(img_w), max(xs)))
    y2 = max(0.0, min(float(img_h), max(ys)))
    return [x1, y1, x2, y2]


def _estimate_poly_char_height(poly: list[list[float]]) -> float:
    ordered = _order_quad_points(poly)
    tl, tr, br, bl = ordered
    w_est = 0.5 * (float(np.linalg.norm(tr - tl)) + float(np.linalg.norm(br - bl)))
    h_est = 0.5 * (float(np.linalg.norm(bl - tl)) + float(np.linalg.norm(br - tr)))
    if h_est > 1.8 * max(1.0, w_est):
        return max(1.0, w_est)
    return max(1.0, h_est)


def _bbox_iou(a: list[float], b: list[float]) -> float:
    ix1 = max(a[0], b[0])
    iy1 = max(a[1], b[1])
    ix2 = min(a[2], b[2])
    iy2 = min(a[3], b[3])
    iw = max(0.0, ix2 - ix1)
    ih = max(0.0, iy2 - iy1)
    inter = iw * ih
    if inter <= 0.0:
        return 0.0
    area_a = max(0.0, a[2] - a[0]) * max(0.0, a[3] - a[1])
    area_b = max(0.0, b[2] - b[0]) * max(0.0, b[3] - b[1])
    denom = area_a + area_b - inter
    if denom <= 1e-6:
        return 0.0
    return float(inter / denom)


def _try_coerce_poly(candidate: Any) -> np.ndarray | None:
    """Coerce a candidate 4+ point polygon (list, tuple, or np.ndarray) into shape (M, 2) float64."""
    if candidate is None or isinstance(candidate, (str, bytes, dict, int, float, bool)):
        return None
    if not isinstance(candidate, (list, tuple, np.ndarray)):
        return None
    try:
        arr = np.asarray(candidate, dtype=np.float64)
    except (TypeError, ValueError):
        return None
    if arr.ndim == 2 and arr.shape[0] >= 4 and arr.shape[1] == 2 and bool(np.all(np.isfinite(arr))):
        return arr
    return None


def _scale_poly(poly: Any, inv_sx: float, inv_sy: float, img_w: int, img_h: int) -> list[list[float]]:
    out: list[list[float]] = []
    for pt in poly:
        x = max(0.0, min(float(img_w), float(pt[0]) * inv_sx))
        y = max(0.0, min(float(img_h), float(pt[1]) * inv_sy))
        out.append([x, y])
    return out


def _parse_word_boxes(
    item: Any,
    *,
    inv_sx: float,
    inv_sy: float,
    img_w: int,
    img_h: int,
) -> list[dict[str, Any]]:
    """Normalize RapidOCR `return_word_box=True` outputs across dict, tuple, parallel-list, and ndarray formats."""
    if not isinstance(item, (list, tuple)) or len(item) < 4:
        return []
    raw_boxes = item[3]
    if raw_boxes is None:
        return []
    if isinstance(raw_boxes, np.ndarray):
        if raw_boxes.size == 0:
            return []
        if raw_boxes.ndim == 2 and raw_boxes.shape[0] >= 4 and raw_boxes.shape[1] == 2:
            raw_seq: list[Any] = [raw_boxes]
        elif raw_boxes.ndim == 3:
            raw_seq = [raw_boxes[i] for i in range(raw_boxes.shape[0])]
        else:
            return []
    elif isinstance(raw_boxes, (list, tuple)):
        if not raw_boxes:
            return []
        raw_seq = list(raw_boxes)
    else:
        return []

    raw_words = item[4] if len(item) >= 5 and isinstance(item[4], (list, tuple, np.ndarray)) else []
    raw_confs = item[5] if len(item) >= 6 and isinstance(item[5], (list, tuple, np.ndarray)) else []
    parsed: list[dict[str, Any]] = []

    for idx, wb in enumerate(raw_seq):
        if isinstance(wb, dict):
            word_txt = str(wb.get("char") or wb.get("text") or wb.get("word") or "")
            raw_c = wb.get("conf")
            if raw_c is None:
                raw_c = wb.get("score")
            word_conf = float(raw_c) if raw_c is not None else 0.0
            poly_arr = _try_coerce_poly(wb.get("poly"))
            if poly_arr is not None:
                poly = _scale_poly(poly_arr, inv_sx, inv_sy, img_w, img_h)
                bbox = _poly_to_bbox(poly, img_w, img_h)
                parsed.append({"char": word_txt, "poly": poly, "bbox": bbox, "conf": word_conf})
                continue
            bx = wb.get("bbox")
            if isinstance(bx, (list, tuple, np.ndarray)) and len(bx) == 4:
                bbox = [
                    max(0.0, min(float(img_w), float(bx[0]) * inv_sx)),
                    max(0.0, min(float(img_h), float(bx[1]) * inv_sy)),
                    max(0.0, min(float(img_w), float(bx[2]) * inv_sx)),
                    max(0.0, min(float(img_h), float(bx[3]) * inv_sy)),
                ]
                parsed.append({"char": word_txt, "bbox": bbox, "conf": word_conf})
            continue

        poly_arr: np.ndarray | None = None
        word_txt = ""
        word_conf = 0.0

        # Format: parallel lists where each entry is directly a 4-point polygon (list/tuple/ndarray)
        direct_poly = _try_coerce_poly(wb)
        if direct_poly is not None:
            poly_arr = direct_poly
            word_txt = str(raw_words[idx]) if idx < len(raw_words) else ""
            try:
                word_conf = float(raw_confs[idx]) if idx < len(raw_confs) else 0.0
            except (TypeError, ValueError):
                word_conf = 0.0
        elif isinstance(wb, (list, tuple)) and len(wb) >= 2:
            if isinstance(wb[0], str):
                word_txt = wb[0]
                if len(wb) >= 3 and _try_coerce_poly(wb[2]) is not None:
                    # Format: (word_str, conf_float, poly_4pts)
                    poly_arr = _try_coerce_poly(wb[2])
                    try:
                        word_conf = float(wb[1])
                    except (TypeError, ValueError):
                        word_conf = 0.0
                elif _try_coerce_poly(wb[1]) is not None:
                    # Format: (word_str, poly_4pts[, conf_float])
                    poly_arr = _try_coerce_poly(wb[1])
                    if len(wb) >= 3:
                        try:
                            word_conf = float(wb[2])
                        except (TypeError, ValueError):
                            word_conf = 0.0
            elif _try_coerce_poly(wb[0]) is not None:
                # Format: (poly_4pts, word_str[, conf_float])
                poly_arr = _try_coerce_poly(wb[0])
                word_txt = str(wb[1])
                if len(wb) >= 3:
                    try:
                        word_conf = float(wb[2])
                    except (TypeError, ValueError):
                        word_conf = 0.0

        if poly_arr is None:
            continue
        poly = _scale_poly(poly_arr, inv_sx, inv_sy, img_w, img_h)
        bbox = _poly_to_bbox(poly, img_w, img_h)
        parsed.append({
            "char": word_txt,
            "poly": poly,
            "bbox": bbox,
            "conf": word_conf,
        })
    return parsed


def _parse_ocr_rec_results(
    raw_res: Any,
    *,
    scale_label: str,
    inv_sx: float,
    inv_sy: float,
    img_w: int,
    img_h: int,
) -> list[DetectedTextRegion]:
    if not isinstance(raw_res, (list, tuple)):
        return []
    regions: list[DetectedTextRegion] = []
    for item in raw_res:
        if not isinstance(item, (list, tuple)) or len(item) < 3:
            continue
        raw_poly, raw_text, raw_conf = item[0], item[1], item[2]
        text = str(raw_text).strip()
        if not text:
            continue
        poly_arr = _try_coerce_poly(raw_poly)
        if poly_arr is None:
            continue
        try:
            conf = float(raw_conf)
            poly = _scale_poly(poly_arr, inv_sx, inv_sy, img_w, img_h)
        except Exception:
            continue
        bbox = _poly_to_bbox(poly, img_w, img_h)
        if (bbox[2] - bbox[0]) < 2.0 or (bbox[3] - bbox[1]) < 2.0:
            continue
        word_boxes = _parse_word_boxes(item, inv_sx=inv_sx, inv_sy=inv_sy, img_w=img_w, img_h=img_h)
        regions.append(
            DetectedTextRegion(
                poly=poly,
                bbox=bbox,
                text=text,
                ocr_conf=conf,
                scale=scale_label,
                word_boxes=word_boxes,
                char_height_px=_estimate_poly_char_height(poly),
            )
        )
    return regions


def _parse_ocr_det_only_boxes(
    raw_res: Any,
    *,
    inv_sx: float,
    inv_sy: float,
    img_w: int,
    img_h: int,
) -> list[tuple[list[list[float]], list[float]]]:
    if raw_res is None:
        return []
    if isinstance(raw_res, np.ndarray):
        if raw_res.size == 0:
            return []
        if raw_res.ndim == 2 and raw_res.shape[0] >= 4 and raw_res.shape[1] == 2:
            candidates: list[Any] = [raw_res]
        elif raw_res.ndim == 3 and raw_res.shape[1] >= 4 and raw_res.shape[2] == 2:
            candidates = [raw_res[i] for i in range(raw_res.shape[0])]
        else:
            return []
    elif isinstance(raw_res, (list, tuple)):
        candidates = list(raw_res)
    else:
        return []

    boxes: list[tuple[list[list[float]], list[float]]] = []
    for item in candidates:
        poly_arr = _try_coerce_poly(item)
        if poly_arr is None and isinstance(item, (list, tuple)) and len(item) >= 1:
            poly_arr = _try_coerce_poly(item[0])
        if poly_arr is None:
            continue
        poly = _scale_poly(poly_arr, inv_sx, inv_sy, img_w, img_h)
        bbox = _poly_to_bbox(poly, img_w, img_h)
        if (bbox[2] - bbox[0]) < 4.0 or (bbox[3] - bbox[1]) < 4.0:
            continue
        boxes.append((poly, bbox))
    return boxes


def _convert_precomputed_ocr(
    precomputed_ocr: list[dict[str, Any]],
    *,
    img_w: int,
    img_h: int,
) -> list[DetectedTextRegion]:
    regions: list[DetectedTextRegion] = []
    known_keys = {
        "poly", "bbox", "bbox_norm", "text", "text_raw", "text_norm",
        "ocr_conf", "conf", "word_boxes", "fg_color_rgb", "char_height_px",
    }
    for entry in precomputed_ocr:
        if not isinstance(entry, dict):
            continue
        text = str(entry.get("text") or entry.get("text_raw") or entry.get("text_norm") or "").strip()
        raw_conf = entry.get("ocr_conf")
        if raw_conf is None:
            raw_conf = entry.get("conf")
        conf = float(raw_conf) if raw_conf is not None else 0.0

        fw = entry.get("frame_width")
        fh = entry.get("frame_height")
        sx = (float(img_w) / float(fw)) if (isinstance(fw, (int, float)) and fw > 0) else 1.0
        sy = (float(img_h) / float(fh)) if (isinstance(fh, (int, float)) and fh > 0) else 1.0

        poly: list[list[float]] | None = None
        poly_arr = _try_coerce_poly(entry.get("poly"))
        if poly_arr is not None:
            poly = _scale_poly(poly_arr, sx, sy, img_w, img_h)
        elif isinstance(entry.get("bbox"), (list, tuple, np.ndarray)) and len(entry["bbox"]) == 4:
            x1, y1, x2, y2 = [float(v) for v in entry["bbox"]]
            poly = _scale_poly(
                [[x1, y1], [x2, y1], [x2, y2], [x1, y2]], sx, sy, img_w, img_h
            )
        elif isinstance(entry.get("bbox_norm"), (list, tuple, np.ndarray)) and len(entry["bbox_norm"]) == 4:
            nx1, ny1, nx2, ny2 = [float(v) for v in entry["bbox_norm"]]
            poly = _scale_poly(
                [[nx1, ny1], [nx2, ny1], [nx2, ny2], [nx1, ny2]],
                float(img_w),
                float(img_h),
                img_w,
                img_h,
            )
        if poly is None:
            continue
        bbox = _poly_to_bbox(poly, img_w, img_h)
        if (bbox[2] - bbox[0]) < 2.0 or (bbox[3] - bbox[1]) < 2.0:
            continue

        source_meta = {k: v for k, v in entry.items() if k not in known_keys}
        word_boxes = list(entry.get("word_boxes") or [])
        fg_raw = entry.get("fg_color_rgb")
        fg_rgb = (
            (float(fg_raw[0]), float(fg_raw[1]), float(fg_raw[2]))
            if isinstance(fg_raw, (list, tuple)) and len(fg_raw) == 3
            else None
        )
        ch_h = float(entry.get("char_height_px") or 0.0) or _estimate_poly_char_height(poly)
        rec_failed = not bool(text)
        regions.append(
            DetectedTextRegion(
                poly=poly,
                bbox=bbox,
                text=text,
                ocr_conf=conf,
                scale="precomputed",
                word_boxes=word_boxes,
                artistic_text_detected=rec_failed,
                artistic_reasons=(
                    ["ocr_recognition_failed_on_detected_text_region"] if rec_failed else []
                ),
                rec_failed=rec_failed,
                fg_color_rgb=fg_rgb,
                char_height_px=ch_h,
                source_meta=source_meta,
            )
        )
    return regions


def _region_dedup_priority(region: DetectedTextRegion) -> tuple[Any, ...]:
    area = max(0.0, region.bbox[2] - region.bbox[0]) * max(0.0, region.bbox[3] - region.bbox[1])
    clean_len = len("".join(ch for ch in region.text if not ch.isspace()))
    recognized = (not region.rec_failed) and (clean_len > 0)
    if not recognized:
        return (0, 0.0, area, 0)
    completeness = min(clean_len, 8) / 8.0
    quality = region.ocr_conf * (0.70 + 0.30 * completeness)
    scale_tie = 2 if region.scale == "normal" else (1 if region.scale == "precomputed" else 0)
    return (1, quality, area, scale_tie)


def _deduplicate_regions(
    regions: list[DetectedTextRegion],
    *,
    iou_thresh: float = 0.55,
) -> list[DetectedTextRegion]:
    if len(regions) <= 1:
        return list(regions)
    ranked = sorted(regions, key=_region_dedup_priority, reverse=True)
    kept: list[DetectedTextRegion] = []
    for cand in ranked:
        if any(_bbox_iou(cand.bbox, existing.bbox) >= iou_thresh for existing in kept):
            continue
        kept.append(cand)
    kept.sort(key=lambda r: (round(r.bbox[1], 1), round(r.bbox[0], 1)))
    return kept


def detect_text_regions_multiscale(
    image_bgr: np.ndarray,
    *,
    ocr_engine_factory: Callable[..., Any] | None = None,
    precomputed_ocr: list[dict[str, Any]] | None = None,
) -> list[DetectedTextRegion]:
    """Run multi-scale local RapidOCR + det-only artistic safety net + single-char fallback."""
    if image_bgr is None or image_bgr.size == 0:
        return []
    img_h, img_w = image_bgr.shape[:2]

    recognized_regions: list[DetectedTextRegion] = []
    precomputed_regions = (
        _convert_precomputed_ocr(precomputed_ocr, img_w=img_w, img_h=img_h)
        if precomputed_ocr
        else []
    )
    recognized_regions.extend(precomputed_regions)
    has_precomputed = bool(precomputed_regions)

    engine = ocr_engine_factory() if ocr_engine_factory is not None else _get_local_rapidocr_engine()
    if engine is None:
        deduped = _deduplicate_regions(recognized_regions, iou_thresh=0.55)
        _populate_region_colors(image_bgr, deduped)
        return deduped

    # Scale 1 (normal) unless precomputed_ocr was provided
    if not has_precomputed:
        raw_s1 = _call_ocr_engine(
            engine,
            image_bgr,
            use_det=True,
            use_cls=False,
            use_rec=True,
            box_thresh=0.45,
            unclip_ratio=1.7,
            text_score=0.30,
            return_word_box=True,
        )
        recognized_regions.extend(
            _parse_ocr_rec_results(
                raw_s1,
                scale_label="normal",
                inv_sx=1.0,
                inv_sy=1.0,
                img_w=img_w,
                img_h=img_h,
            )
        )

    # Prepare downscaled image (max-side=640px) for Scale 2 & Det-only
    max_side = max(img_h, img_w)
    small_bgr: np.ndarray | None = None
    inv_sx = 1.0
    inv_sy = 1.0
    if max_side > 640:
        down_scale = 640.0 / float(max_side)
        small_w = max(1, int(round(img_w * down_scale)))
        small_h = max(1, int(round(img_h * down_scale)))
        small_bgr = cv2.resize(image_bgr, (small_w, small_h), interpolation=cv2.INTER_AREA)
        inv_sx = float(img_w) / float(small_w)
        inv_sy = float(img_h) / float(small_h)

    # Scale 2 (downscaled max-side=640px, catches oversized poster headlines)
    scale2_img = small_bgr if small_bgr is not None else (image_bgr if max_side > 256 else None)
    if scale2_img is not None:
        s2_inv_sx = inv_sx if small_bgr is not None else 1.0
        s2_inv_sy = inv_sy if small_bgr is not None else 1.0
        raw_s2 = _call_ocr_engine(
            engine,
            scale2_img,
            use_det=True,
            use_cls=False,
            use_rec=True,
            box_thresh=0.35,
            unclip_ratio=2.0,
            text_score=0.30,
            return_word_box=True,
        )
        recognized_regions.extend(
            _parse_ocr_rec_results(
                raw_s2,
                scale_label="downscaled",
                inv_sx=s2_inv_sx,
                inv_sy=s2_inv_sy,
                img_w=img_w,
                img_h=img_h,
            )
        )

    # Single-char cropped input fallback
    aspect = float(img_w) / float(max(1, img_h))
    has_recognized_text = any((not r.rec_failed) and bool(r.text.strip()) for r in recognized_regions)
    if (not has_recognized_text) and max_side <= 256 and (0.35 <= aspect <= 2.8):
        raw_sc = _call_ocr_engine(
            engine,
            image_bgr,
            use_det=False,
            use_cls=False,
            use_rec=True,
            return_word_box=False,
        )
        if isinstance(raw_sc, list) and raw_sc:
            first = raw_sc[0]
            if isinstance(first, (list, tuple)) and len(first) >= 2:
                sc_text = "".join(ch for ch in str(first[0]) if not ch.isspace())
                try:
                    sc_conf = float(first[1])
                except Exception:
                    sc_conf = 0.0
                if len(sc_text) == 1 and sc_conf > 0.0:
                    full_poly = [
                        [0.0, 0.0],
                        [float(img_w), 0.0],
                        [float(img_w), float(img_h)],
                        [0.0, float(img_h)],
                    ]
                    recognized_regions.append(
                        DetectedTextRegion(
                            poly=full_poly,
                            bbox=[0.0, 0.0, float(img_w), float(img_h)],
                            text=sc_text,
                            ocr_conf=sc_conf,
                            scale="single_char_direct",
                            word_boxes=[],
                            char_height_px=float(img_h),
                        )
                    )

    # Det-only safety pass on both normal and downscaled images
    det_candidates: list[tuple[list[list[float]], list[float]]] = []
    raw_det_norm = _call_ocr_engine(
        engine,
        image_bgr,
        use_det=True,
        use_cls=False,
        use_rec=False,
        box_thresh=0.40,
        unclip_ratio=2.0,
        return_word_box=False,
    )
    det_candidates.extend(
        _parse_ocr_det_only_boxes(
            raw_det_norm, inv_sx=1.0, inv_sy=1.0, img_w=img_w, img_h=img_h
        )
    )
    if small_bgr is not None:
        raw_det_small = _call_ocr_engine(
            engine,
            small_bgr,
            use_det=True,
            use_cls=False,
            use_rec=False,
            box_thresh=0.40,
            unclip_ratio=2.0,
            return_word_box=False,
        )
        det_candidates.extend(
            _parse_ocr_det_only_boxes(
                raw_det_small, inv_sx=inv_sx, inv_sy=inv_sy, img_w=img_w, img_h=img_h
            )
        )

    rec_only = [r for r in recognized_regions if (not r.rec_failed) and bool(r.text.strip())]
    all_regions: list[DetectedTextRegion] = list(recognized_regions)
    for det_poly, det_bbox in det_candidates:
        if any(_bbox_iou(det_bbox, rec_r.bbox) >= 0.35 for rec_r in rec_only):
            continue
        all_regions.append(
            DetectedTextRegion(
                poly=det_poly,
                bbox=det_bbox,
                text="",
                ocr_conf=0.0,
                scale="det_only",
                word_boxes=[],
                artistic_text_detected=True,
                artistic_reasons=["ocr_recognition_failed_on_detected_text_region"],
                rec_failed=True,
                char_height_px=_estimate_poly_char_height(det_poly),
            )
        )

    deduped = _deduplicate_regions(all_regions, iou_thresh=0.55)
    _populate_region_colors(image_bgr, deduped)
    return deduped


def _populate_region_colors(image_bgr: np.ndarray, regions: list[DetectedTextRegion]) -> None:
    img_h, img_w = image_bgr.shape[:2]
    for region in regions:
        if region.fg_color_rgb is not None:
            continue
        x1 = max(0, min(img_w - 1, int(math.floor(region.bbox[0]))))
        y1 = max(0, min(img_h - 1, int(math.floor(region.bbox[1]))))
        x2 = max(x1 + 1, min(img_w, int(math.ceil(region.bbox[2]))))
        y2 = max(y1 + 1, min(img_h, int(math.ceil(region.bbox[3]))))
        patch = image_bgr[y1:y2, x1:x2]
        if patch.size == 0:
            continue
        try:
            _mask, fg_rgb = extract_dual_polarity_mask(patch)
            region.fg_color_rgb = fg_rgb
        except Exception:
            continue


def _border_sobel_densities(crop_bgr: np.ndarray, *, ring: int = 2) -> tuple[float, float, float, float]:
    """Compute Sobel strong-edge density along top, bottom, left, right outer border strips."""
    gray = cv2.cvtColor(crop_bgr, cv2.COLOR_BGR2GRAY)
    h, w = gray.shape[:2]
    if h < 4 or w < 4:
        return (0.0, 0.0, 0.0, 0.0)
    gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
    mag = cv2.magnitude(gx, gy)
    r = max(1, min(ring, h // 4, w // 4))
    thresh = 35.0
    top = float(np.mean(mag[:r, :] > thresh))
    bottom = float(np.mean(mag[h - r :, :] > thresh))
    left = float(np.mean(mag[:, :r] > thresh))
    right = float(np.mean(mag[:, w - r :] > thresh))
    return (top, bottom, left, right)


def expand_and_crop_region(
    image_bgr: np.ndarray,
    poly: list[list[float]],
    *,
    pad_ratio: float = 0.12,
    max_pad_ratio: float = 0.20,
) -> tuple[np.ndarray, list[int]]:
    """Compute edge-aware expanded full-region crop so artistic strokes/shadows are never clipped."""
    img_h, img_w = image_bgr.shape[:2]
    xs = [float(pt[0]) for pt in poly]
    ys = [float(pt[1]) for pt in poly]
    bx1 = min(xs)
    by1 = min(ys)
    bx2 = max(xs)
    by2 = max(ys)

    bw = max(1.0, bx2 - bx1)
    bh = max(1.0, by2 - by1)
    ref = max(bw, bh)

    init_pad = max(4.0, ref * pad_ratio)
    max_pad = max(init_pad, ref * max_pad_ratio)
    step = max(2.0, ref * 0.02)

    pad_l = init_pad
    pad_r = init_pad
    pad_t = init_pad
    pad_b = init_pad

    def _clipped_box(pl: float, pt_: float, pr: float, pb: float) -> list[int]:
        x1 = max(0, min(img_w - 1, int(math.floor(bx1 - pl))))
        y1 = max(0, min(img_h - 1, int(math.floor(by1 - pt_))))
        x2 = max(x1 + 1, min(img_w, int(math.ceil(bx2 + pr))))
        y2 = max(y1 + 1, min(img_h, int(math.ceil(by2 + pb))))
        return [x1, y1, x2, y2]

    edge_density_thresh = 0.08
    max_iters = max(8, int(math.ceil(max(0.0, max_pad - init_pad) / max(1.0, step))) + 1)
    for _ in range(max_iters):
        x1, y1, x2, y2 = _clipped_box(pad_l, pad_t, pad_r, pad_b)
        crop = image_bgr[y1:y2, x1:x2]
        top_d, bot_d, left_d, right_d = _border_sobel_densities(crop, ring=2)
        expanded = False
        if top_d > edge_density_thresh and pad_t < max_pad and y1 > 0:
            pad_t = min(max_pad, pad_t + step)
            expanded = True
        if bot_d > edge_density_thresh and pad_b < max_pad and y2 < img_h:
            pad_b = min(max_pad, pad_b + step)
            expanded = True
        if left_d > edge_density_thresh and pad_l < max_pad and x1 > 0:
            pad_l = min(max_pad, pad_l + step)
            expanded = True
        if right_d > edge_density_thresh and pad_r < max_pad and x2 < img_w:
            pad_r = min(max_pad, pad_r + step)
            expanded = True
        if not expanded:
            break

    final_box = _clipped_box(pad_l, pad_t, pad_r, pad_b)
    fx1, fy1, fx2, fy2 = final_box
    return image_bgr[fy1:fy2, fx1:fx2].copy(), final_box


def rectify_text_line(image_bgr: np.ndarray, poly: list[list[float]]) -> np.ndarray:
    """Perspective-flatten a 4-point text polygon; rotate vertical lines 90 deg CCW."""
    ordered = _order_quad_points(poly)
    tl, tr, br, bl = ordered

    width_top = float(np.linalg.norm(tr - tl))
    width_bottom = float(np.linalg.norm(br - bl))
    out_w = max(1, int(round(max(width_top, width_bottom))))

    height_left = float(np.linalg.norm(bl - tl))
    height_right = float(np.linalg.norm(br - tr))
    out_h = max(1, int(round(max(height_left, height_right))))

    dst = np.array(
        [
            [0.0, 0.0],
            [float(out_w - 1), 0.0],
            [float(out_w - 1), float(out_h - 1)],
            [0.0, float(out_h - 1)],
        ],
        dtype=np.float32,
    )
    matrix = cv2.getPerspectiveTransform(ordered, dst)
    warped = cv2.warpPerspective(
        image_bgr,
        matrix,
        (out_w, out_h),
        flags=cv2.INTER_CUBIC,
        borderMode=cv2.BORDER_REPLICATE,
    )
    if float(out_h) > 1.8 * float(max(1, out_w)):
        warped = cv2.rotate(warped, cv2.ROTATE_90_COUNTERCLOCKWISE)
    return warped


def _border_ring_mask(h: int, w: int, ring: int = 2) -> np.ndarray:
    bmask = np.zeros((h, w), dtype=bool)
    r = max(1, min(ring, h // 2, w // 2))
    bmask[:r, :] = True
    bmask[h - r :, :] = True
    bmask[:, :r] = True
    bmask[:, w - r :] = True
    return bmask


def _deterministic_lab_kmeans2(
    pixels_lab: np.ndarray,
    init_c0: np.ndarray,
    init_c1: np.ndarray,
    *,
    iters: int = 6,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Fast deterministic 2-means clustering in LAB space (pure vectorized numpy)."""
    c0 = init_c0.astype(np.float32).copy()
    c1 = init_c1.astype(np.float32).copy()
    labels = np.zeros(len(pixels_lab), dtype=np.uint8)
    for _ in range(iters):
        d0 = np.sum((pixels_lab - c0) ** 2, axis=1)
        d1 = np.sum((pixels_lab - c1) ** 2, axis=1)
        new_labels = (d1 < d0).astype(np.uint8)
        if np.array_equal(new_labels, labels) and _ > 0:
            break
        labels = new_labels
        m0 = labels == 0
        m1 = labels == 1
        if np.any(m0):
            c0 = np.mean(pixels_lab[m0], axis=0)
        if np.any(m1):
            c1 = np.mean(pixels_lab[m1], axis=0)
    return labels, c0, c1


def _remove_tiny_specks(mask: np.ndarray) -> np.ndarray:
    """Remove isolated noise specks (< 0.2% area, cell-bounded to protect CJK dots on wide lines)."""
    h, w = mask.shape[:2]
    if h == 0 or w == 0:
        return mask
    cell_area = min(h * w, max(1, min(h, w)) * max(1, min(h, w)))
    min_area = max(2, int(math.floor(cell_area * 0.002)))
    n_cc, labels, stats, _ = cv2.connectedComponentsWithStats(mask, connectivity=8)
    if n_cc <= 1:
        return mask
    cleaned = np.zeros_like(mask)
    for cid in range(1, n_cc):
        if int(stats[cid, cv2.CC_STAT_AREA]) >= min_area:
            cleaned[labels == cid] = 255
    if cv2.countNonZero(cleaned) == 0:
        return mask
    return cleaned


def _bgr_to_cie_lab_image(bgr: np.ndarray) -> np.ndarray:
    """Convert uint8 BGR image to perceptually scaled CIE LAB float32 (L* in [0, 100], a*/b* centered at 0)."""
    lab = cv2.cvtColor(bgr, cv2.COLOR_BGR2LAB).astype(np.float32)
    lab[:, :, 0] *= 100.0 / 255.0
    lab[:, :, 1] -= 128.0
    lab[:, :, 2] -= 128.0
    return lab


def extract_dual_polarity_mask(crop_bgr: np.ndarray) -> tuple[np.ndarray, tuple[float, float, float]]:
    """Extract clean foreground binary mask (255=fg, 0=bg) and foreground mean RGB."""
    if crop_bgr is None or crop_bgr.size == 0:
        return np.zeros((1, 1), dtype=np.uint8), (0.0, 0.0, 0.0)
    crop_bgr = _composite_alpha_to_bgr(crop_bgr)

    h, w = crop_bgr.shape[:2]
    gray = cv2.cvtColor(crop_bgr, cv2.COLOR_BGR2GRAY)
    lab = _bgr_to_cie_lab_image(crop_bgr)

    bmask = _border_ring_mask(h, w, ring=2)
    interior_mask = ~bmask if np.any(~bmask) else np.ones((h, w), dtype=bool)

    border_gray = gray[bmask]
    interior_gray = gray[interior_mask]
    border_med = float(np.median(border_gray))
    border_std = float(np.std(border_gray))

    # Compare CIE luminance contrast (L* in [0, 100]) vs chromatic contrast (a*, b*)
    bg_lab = np.median(lab[bmask], axis=0).astype(np.float32)
    lum_diff = np.abs(lab[:, :, 0] - bg_lab[0])
    chroma_diff = np.hypot(lab[:, :, 1] - bg_lab[1], lab[:, :, 2] - bg_lab[2])
    lum_p95 = float(np.percentile(lum_diff[interior_mask], 95))
    chroma_p95 = float(np.percentile(chroma_diff[interior_mask], 95))

    if chroma_p95 > max(18.0, lum_p95 * 1.15):
        # Color contrast dominates luminance contrast (e.g. colored text on mid-gray background)
        flat_lab = lab.reshape(-1, 3)
        dist_bg = np.linalg.norm(flat_lab - bg_lab[None, :], axis=1)
        p98_idx = int(np.argsort(dist_bg)[min(len(dist_bg) - 1, int(0.98 * len(dist_bg)))])
        fg_seed = flat_lab[p98_idx]
        labels, c0, c1 = _deterministic_lab_kmeans2(flat_lab, bg_lab, fg_seed, iters=6)
        label_img = labels.reshape(h, w)
        # Cluster with higher border membership (or closer to bg_lab) is background
        b0 = float(np.mean(label_img[bmask] == 0))
        b1 = float(np.mean(label_img[bmask] == 1))
        if abs(b0 - b1) > 0.05:
            fg_cluster = 1 if b0 >= b1 else 0
        else:
            d_c0 = float(np.linalg.norm(c0 - bg_lab))
            d_c1 = float(np.linalg.norm(c1 - bg_lab))
            fg_cluster = 1 if d_c0 <= d_c1 else 0
        mask = np.where(label_img == fg_cluster, 255, 0).astype(np.uint8)
    else:
        # Luminance-driven dual polarity: dark-on-light vs light-on-dark
        dark_excursion = max(0.0, border_med - float(np.percentile(interior_gray, 5)))
        bright_excursion = max(0.0, float(np.percentile(interior_gray, 95)) - border_med)
        mean_diff = float(np.mean(interior_gray)) - border_med

        if dark_excursion > bright_excursion + 5.0:
            fg_is_dark = True
        elif bright_excursion > dark_excursion + 5.0:
            fg_is_dark = False
        elif abs(mean_diff) > 1.0:
            fg_is_dark = mean_diff < 0.0
        else:
            fg_is_dark = border_med >= 127.5

        thresh_type = cv2.THRESH_BINARY_INV if fg_is_dark else cv2.THRESH_BINARY
        _, otsu_mask = cv2.threshold(gray, 0, 255, thresh_type | cv2.THRESH_OTSU)

        block_size = min(51, max(11, (min(h, w) // 2) | 1))
        if block_size > min(h, w):
            block_size = max(3, (min(h, w) - 1) | 1)
        adapt_mask = cv2.adaptiveThreshold(
            gray,
            255,
            cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
            thresh_type,
            block_size,
            7,
        )

        otsu_border_fg = float(np.mean(otsu_mask[bmask] > 0))
        otsu_fg_ratio = float(np.mean(otsu_mask > 0))
        adapt_fg_ratio = float(np.mean(adapt_mask > 0))

        if otsu_border_fg >= 0.22 or border_std >= 28.0:
            # Uneven/gradient background flooded global Otsu; rely on adaptive + closed interior fill
            k_close = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5))
            adapt_closed = cv2.morphologyEx(adapt_mask, cv2.MORPH_CLOSE, k_close)
            mask = cv2.bitwise_or(adapt_mask, cv2.bitwise_and(otsu_mask, adapt_closed))
        elif otsu_fg_ratio < 0.02 and adapt_fg_ratio >= 0.02:
            mask = adapt_mask
        else:
            mask = otsu_mask

    # Guard against inverted polarity where foreground dominates the outer border ring
    if float(np.mean(mask[bmask] > 0)) > 0.65:
        mask = cv2.bitwise_not(mask)

    mask = _remove_tiny_specks(mask)

    fg_pixels = crop_bgr[mask > 0]
    if fg_pixels.size == 0:
        mean_bgr = np.mean(crop_bgr.reshape(-1, 3), axis=0)
    else:
        mean_bgr = np.mean(fg_pixels, axis=0)
    fg_mean_rgb = (float(mean_bgr[2]), float(mean_bgr[1]), float(mean_bgr[0]))
    return mask, fg_mean_rgb


def _maybe_strip_mild_outline_lab(crop_bgr: np.ndarray, mask: np.ndarray) -> np.ndarray:
    """If mask consists of a solid core surrounded by a contrasting outer rim, return the core mask."""
    total_fg = int(cv2.countNonZero(mask))
    if total_fg < 60:
        return mask
    k3 = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
    eroded = cv2.erode(mask, k3)
    rim = cv2.subtract(mask, eroded)
    if cv2.countNonZero(eroded) < 25 or cv2.countNonZero(rim) < 15:
        return mask

    lab = _bgr_to_cie_lab_image(crop_bgr)
    fg_coords = mask > 0
    fg_lab = lab[fg_coords]
    init_core = np.median(lab[eroded > 0], axis=0)
    init_rim = np.median(lab[rim > 0], axis=0)
    if float(np.linalg.norm(init_core - init_rim)) < 42.0:
        return mask

    labels, c0, c1 = _deterministic_lab_kmeans2(fg_lab, init_core, init_rim, iters=6)
    if float(np.linalg.norm(c0 - c1)) < 45.0:
        return mask

    lbl_img = np.full(mask.shape, -1, dtype=np.int16)
    lbl_img[fg_coords] = labels.astype(np.int16)

    c0_in_core = float(np.mean(lbl_img[eroded > 0] == 0))
    c1_in_rim = float(np.mean(lbl_img[rim > 0] == 1))
    c0_count = int(np.count_nonzero(lbl_img == 0))

    if c0_in_core > 0.72 and c1_in_rim > 0.75 and c0_count >= int(0.25 * total_fg):
        core_mask = np.where(lbl_img == 0, 255, 0).astype(np.uint8)
        return _remove_tiny_specks(core_mask)
    return mask


def analyze_artistic_effects(
    crop_bgr: np.ndarray,
    *,
    rec_failed: bool,
    ocr_conf: float,
) -> tuple[bool, list[str], np.ndarray]:
    """Detect stylized/artistic text signals and produce a cleaned binary glyph mask."""
    base_mask, _fg_rgb = extract_dual_polarity_mask(crop_bgr)
    cleaned_mask = _maybe_strip_mild_outline_lab(crop_bgr, base_mask)
    reasons: list[str] = []

    # 1. Low OCR confidence or complete recognition failure
    if rec_failed or (ocr_conf > 0.0 and ocr_conf < 0.55):
        reasons.append("low_ocr_confidence_or_unreadable_stylized_text")

    h, w = crop_bgr.shape[:2]
    fg_count = int(cv2.countNonZero(cleaned_mask))
    if fg_count >= 30:
        lab = cv2.cvtColor(crop_bgr, cv2.COLOR_BGR2LAB).astype(np.float32)

        # 2. Multi-color gradient / metallic texture fill variance in LAB space
        k3 = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
        core_mask = cv2.erode(cleaned_mask, k3)
        sample_mask = core_mask if cv2.countNonZero(core_mask) >= 30 else cleaned_mask
        fg_lab = lab[sample_mask > 0]
        fg_l_std = float(np.std(fg_lab[:, 0]))
        fg_ab_std = float(math.hypot(float(np.std(fg_lab[:, 1])), float(np.std(fg_lab[:, 2]))))
        if fg_ab_std > 22.0 or fg_l_std > 38.0:
            reasons.append("multicolor_gradient_or_textured_fill")

        # 3. Dual-ring outline / shadow / 3D edge energy around & inside mask
        gray = cv2.cvtColor(crop_bgr, cv2.COLOR_BGR2GRAY)
        edges = cv2.Canny(gray, 60, 150)
        lab_u8 = cv2.cvtColor(crop_bgr, cv2.COLOR_BGR2LAB)
        edges_a = cv2.Canny(lab_u8[:, :, 1], 45, 120)
        edges_b = cv2.Canny(lab_u8[:, :, 2], 45, 120)
        combined_edges = cv2.bitwise_or(edges, cv2.bitwise_or(edges_a, edges_b))

        outer_r = max(6, min(14, min(h, w) // 8))
        k_in = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5))  # 2px guard around own stroke edge
        k_out = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (2 * outer_r + 1, 2 * outer_r + 1))

        ext_ring = cv2.subtract(
            cv2.dilate(cleaned_mask, k_out),
            cv2.dilate(cleaned_mask, k_in),
        )
        perim = max(1, int(cv2.countNonZero(cv2.subtract(cleaned_mask, cv2.erode(cleaned_mask, k3)))))
        ext_edge_px = float(cv2.countNonZero(cv2.bitwise_and(combined_edges, ext_ring)))
        ext_perim_ratio = ext_edge_px / float(perim)
        ext_area_ratio = ext_edge_px / float(fg_count)

        k_deep = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5))
        deep_interior = cv2.erode(base_mask, k_deep)
        int_perim_ratio = float(
            cv2.countNonZero(cv2.bitwise_and(combined_edges, deep_interior))
        ) / float(perim)

        if (ext_perim_ratio > 0.14 and ext_area_ratio > 0.045) or int_perim_ratio > 0.22:
            reasons.append("heavy_outline_shadow_or_3d_effect")

    return (len(reasons) > 0), reasons, cleaned_mask


def _char_width_weight(ch: str) -> float:
    eaw = unicodedata.east_asian_width(ch)
    if eaw in ("W", "F"):
        return 1.0
    if ch in _NARROW_ASCII_CHARS:
        return 0.35
    if ch in _WIDE_LATIN_CHARS:
        return 0.70
    return 0.55


def _compute_sobel_complexity(glyph_mask: np.ndarray) -> float:
    """Compute scale-invariant Sobel edge richness score on a canonical 64x64 glyph canvas."""
    h, w = glyph_mask.shape[:2]
    if h == 0 or w == 0:
        return 0.0
    canvas = np.zeros((64, 64), dtype=np.uint8)
    scale = 56.0 / float(max(h, w))
    nw = max(1, min(56, int(round(w * scale))))
    nh = max(1, min(56, int(round(h * scale))))
    resized = cv2.resize(glyph_mask, (nw, nh), interpolation=cv2.INTER_AREA)
    oy = (64 - nh) // 2
    ox = (64 - nw) // 2
    canvas[oy : oy + nh, ox : ox + nw] = resized

    gx = cv2.Sobel(canvas, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(canvas, cv2.CV_32F, 0, 1, ksize=3)
    mag = cv2.magnitude(gx, gy)
    return float(np.mean(mag))


def _is_severely_clipped(
    orig_mask: np.ndarray,
    *,
    y0: int,
    y1: int,
    x_abs_start: int,
    x_abs_end: int,
    line_ink_h: int,
    ch_h: int,
    ch_w: int,
    is_first: bool,
    is_last: bool,
) -> bool:
    orig_h, orig_w = orig_mask.shape[:2]
    if ch_h <= 0 or ch_w <= 0:
        return True
    slice_w = max(1, x_abs_end - x_abs_start)
    # Top or bottom flush clipping with vertical truncation
    if y0 == 0 and float(np.mean(orig_mask[0, x_abs_start:x_abs_end] > 0)) >= 0.85:
        if ch_h < int(0.60 * line_ink_h) or (float(ch_w) / float(ch_h)) > 3.2:
            return True
    if y1 == orig_h and float(np.mean(orig_mask[orig_h - 1, x_abs_start:x_abs_end] > 0)) >= 0.85:
        if ch_h < int(0.60 * line_ink_h) or (float(ch_w) / float(ch_h)) > 3.2:
            return True
    # Left or right outer-edge flush clipping with horizontal truncation
    if is_first and x_abs_start == 0 and float(np.mean(orig_mask[y0:y1, 0] > 0)) >= 0.85:
        if (float(ch_w) / float(ch_h)) < 0.25:
            return True
    if is_last and x_abs_end == orig_w and float(np.mean(orig_mask[y0:y1, orig_w - 1] > 0)) >= 0.85:
        if (float(ch_w) / float(ch_h)) < 0.25:
            return True
    if slice_w < 2:
        return True
    return False


def _passes_char_quality_gate(
    tight_mask: np.ndarray,
    *,
    orig_mask: np.ndarray,
    y0: int,
    y1: int,
    x_abs_start: int,
    x_abs_end: int,
    line_ink_h: int,
    is_first: bool,
    is_last: bool,
) -> bool:
    ch_h, ch_w = tight_mask.shape[:2]
    if ch_h < 16:
        return False
    ink_ratio = float(np.count_nonzero(tight_mask)) / float(max(1, ch_h * ch_w))
    if not (0.05 <= ink_ratio <= 0.75):
        return False
    if _is_severely_clipped(
        orig_mask,
        y0=y0,
        y1=y1,
        x_abs_start=x_abs_start,
        x_abs_end=x_abs_end,
        line_ink_h=line_ink_h,
        ch_h=ch_h,
        ch_w=ch_w,
        is_first=is_first,
        is_last=is_last,
    ):
        return False
    return True


def _extract_word_box_boundary_priors(
    word_boxes: list[dict[str, Any]] | None,
    *,
    num_chars: int,
    ink_width: int,
) -> dict[int, float]:
    """Map optional RapidOCR word_boxes into expected split x-coordinates in [0, ink_width]."""
    if not word_boxes or num_chars < 2:
        return {}
    valid_boxes: list[tuple[float, float]] = []
    for wb in word_boxes:
        if not isinstance(wb, dict):
            continue
        wb_char = wb.get("char")
        if isinstance(wb_char, str) and wb_char != "" and not wb_char.strip():
            continue
        bx = wb.get("bbox")
        if isinstance(bx, (list, tuple, np.ndarray)) and len(bx) == 4:
            x1, x2 = float(bx[0]), float(bx[2])
            if x2 > x1:
                valid_boxes.append((x1, x2))
    if len(valid_boxes) != num_chars:
        return {}
    valid_boxes.sort(key=lambda pair: pair[0])
    wb_min = valid_boxes[0][0]
    wb_max = max(pair[1] for pair in valid_boxes)
    wb_span = wb_max - wb_min
    if wb_span <= 1.0:
        return {}
    priors: dict[int, float] = {}
    for k in range(1, num_chars):
        mid = 0.5 * (valid_boxes[k - 1][1] + valid_boxes[k][0])
        priors[k] = max(0.0, min(float(ink_width), ((mid - wb_min) / wb_span) * float(ink_width)))
    return priors


def _dp_segment_columns(
    sub_mask: np.ndarray,
    chars: list[str],
    *,
    word_boxes: list[dict[str, Any]] | None = None,
) -> list[int]:
    """Find N+1 optimal column boundaries [0, x1, ..., W] via radical-preserving Dynamic Programming."""
    h, w = sub_mask.shape[:2]
    n = len(chars)
    weights = np.array([_char_width_weight(ch) for ch in chars], dtype=np.float64)
    expected_w = (weights / float(np.sum(weights))) * float(w)
    cum_expected = np.concatenate([[0.0], np.cumsum(expected_w)])

    # Vertical foreground projection density per split column x in [0..w]
    proj = (sub_mask > 0).sum(axis=0).astype(np.float64) / float(max(1, h))
    proj_at_cut = np.zeros(w + 1, dtype=np.float64)
    if w >= 2:
        proj_at_cut[1:w] = 0.5 * (proj[:-1] + proj[1:])

    # Connected component cut penalty (strongly discourages slicing through strokes)
    cc_penalty = np.zeros(w + 1, dtype=np.float64)
    n_cc, _labels, stats, _ = cv2.connectedComponentsWithStats(sub_mask, connectivity=8)
    for cid in range(1, n_cc):
        cc_x1 = int(stats[cid, cv2.CC_STAT_LEFT])
        cc_w = int(stats[cid, cv2.CC_STAT_WIDTH])
        cc_x2 = cc_x1 + cc_w
        if cc_w <= 1:
            continue
        half_w = max(1.0, 0.5 * float(cc_w))
        xs_in = np.arange(cc_x1 + 1, min(w, cc_x2), dtype=np.int32)
        if xs_in.size == 0:
            continue
        dist_edge = np.minimum(xs_in - cc_x1, cc_x2 - xs_in).astype(np.float64)
        cc_penalty[xs_in] += 4.0 + 6.0 * (dist_edge / half_w)

    priors = _extract_word_box_boundary_priors(word_boxes, num_chars=n, ink_width=w)
    base_cut_cost = cc_penalty + 5.0 * proj_at_cut

    inf = 1e18
    dp = np.full((n + 1, w + 1), inf, dtype=np.float64)
    parent = np.full((n + 1, w + 1), -1, dtype=np.int32)
    dp[0, 0] = 0.0

    xs_all = np.arange(w + 1, dtype=np.float64)

    for i in range(n):
        exp_w = max(2.0, float(expected_w[i]))
        min_w = max(2, int(math.floor(exp_w * 0.30)))
        max_w = min(w, max(min_w + 1, int(math.ceil(exp_w * 2.15))))

        is_last = i == n - 1
        if is_last:
            x_lo, x_hi = w, w
        else:
            # Feasible range around cumulative expected position while leaving room for remaining chars
            rem_min = max(1, int(math.floor(float(np.sum(expected_w[i + 1 :])) * 0.25)))
            slack = max(int(math.ceil(exp_w * 1.4)), int(math.ceil(float(w) * 0.22)))
            x_lo = max(i + 1, int(math.floor(cum_expected[i + 1])) - slack)
            x_hi = min(w - rem_min, int(math.ceil(cum_expected[i + 1])) + slack)
            if x_lo > x_hi:
                x_lo = max(1, i + 1)
                x_hi = max(x_lo, w - (n - 1 - i))

        split_cost_row = np.zeros(w + 1, dtype=np.float64) if is_last else base_cut_cost.copy()
        if (not is_last) and (i + 1) in priors:
            prior_x = priors[i + 1]
            sigma = max(3.0, 0.18 * exp_w)
            split_cost_row -= 1.2 * np.exp(-0.5 * ((xs_all - prior_x) / sigma) ** 2)

        prev_dp = dp[i]
        for x in range(x_lo, x_hi + 1):
            p_lo = max(0, x - max_w)
            p_hi = min(x - min_w, w)
            if p_lo > p_hi:
                continue
            prev_slice = prev_dp[p_lo : p_hi + 1]
            if not np.any(prev_slice < inf * 0.5):
                continue
            slot_ws = float(x) - xs_all[p_lo : p_hi + 1]
            rel_err = (slot_ws - exp_w) / max(4.0, exp_w)
            width_cost = 6.0 * (rel_err ** 2)
            # Steep hinge penalty against splitting radicals into tiny fragments or merging two chars
            too_narrow = np.maximum(0.0, 0.42 - (slot_ws / exp_w))
            too_wide = np.maximum(0.0, (slot_ws / exp_w) - 1.65)
            width_cost += 18.0 * (too_narrow ** 2 + too_wide ** 2)

            total_costs = prev_slice + width_cost
            best_rel = int(np.argmin(total_costs))
            best_cost = float(total_costs[best_rel]) + float(split_cost_row[x])
            if best_cost < dp[i + 1, x]:
                dp[i + 1, x] = best_cost
                parent[i + 1, x] = p_lo + best_rel

    if dp[n, w] >= inf * 0.5 or parent[n, w] < 0:
        # Safe proportional fallback if input width was too tiny for min_w constraints
        boundaries = [0]
        for k in range(1, n):
            boundaries.append(int(round(cum_expected[k])))
        boundaries.append(w)
        return boundaries

    boundaries = [w]
    cur = w
    for step in range(n, 0, -1):
        cur = int(parent[step, cur])
        boundaries.append(cur)
    boundaries.reverse()
    return boundaries


def segment_line_into_chars(
    line_bgr: np.ndarray,
    text: str,
    *,
    word_boxes: list[dict[str, Any]] | None = None,
    region_index: int = 0,
) -> list[ExtractedCharCrop]:
    """Segment a rectified text line into quality-gated single-char binary masks via DP."""
    chars = [ch for ch in text if not ch.isspace()]
    if not chars or line_bgr is None or line_bgr.size == 0:
        return []

    orig_mask, _fg_rgb = extract_dual_polarity_mask(line_bgr)
    ys, xs = np.where(orig_mask > 0)
    if ys.size == 0:
        return []

    y0 = int(ys.min())
    y1 = int(ys.max()) + 1
    x0 = int(xs.min())
    x1 = int(xs.max()) + 1
    sub = orig_mask[y0:y1, x0:x1]
    line_ink_h, line_ink_w = sub.shape[:2]

    if len(chars) == 1:
        if not _passes_char_quality_gate(
            sub,
            orig_mask=orig_mask,
            y0=y0,
            y1=y1,
            x_abs_start=x0,
            x_abs_end=x1,
            line_ink_h=line_ink_h,
            is_first=True,
            is_last=True,
        ):
            return []
        ch_h, ch_w = sub.shape[:2]
        return [
            ExtractedCharCrop(
                char=chars[0],
                glyph_mask=sub.copy(),
                aspect_ratio=float(ch_w) / float(max(1, ch_h)),
                height_px=int(ch_h),
                complexity=_compute_sobel_complexity(sub),
                region_index=region_index,
                crop_path=None,
            )
        ]

    if line_ink_w < len(chars) * 2 or line_ink_h < 8:
        return []

    boundaries = _dp_segment_columns(sub, chars, word_boxes=word_boxes)
    results: list[ExtractedCharCrop] = []

    for idx, ch in enumerate(chars):
        sx1 = max(0, min(line_ink_w, int(boundaries[idx])))
        sx2 = max(sx1, min(line_ink_w, int(boundaries[idx + 1])))
        if sx2 <= sx1:
            continue
        raw_slice = sub[:, sx1:sx2]
        ry, rx = np.where(raw_slice > 0)
        if ry.size == 0:
            continue
        cy0 = int(ry.min())
        cy1 = int(ry.max()) + 1
        cx0 = int(rx.min())
        cx1 = int(rx.max()) + 1
        tight = raw_slice[cy0:cy1, cx0:cx1]
        if not _passes_char_quality_gate(
            tight,
            orig_mask=orig_mask,
            y0=y0 + cy0,
            y1=y0 + cy1,
            x_abs_start=x0 + sx1 + cx0,
            x_abs_end=x0 + sx1 + cx1,
            line_ink_h=line_ink_h,
            is_first=(idx == 0),
            is_last=(idx == len(chars) - 1),
        ):
            continue
        ch_h, ch_w = tight.shape[:2]
        results.append(
            ExtractedCharCrop(
                char=ch,
                glyph_mask=tight.copy(),
                aspect_ratio=float(ch_w) / float(max(1, ch_h)),
                height_px=int(ch_h),
                complexity=_compute_sobel_complexity(tight),
                region_index=region_index,
                crop_path=None,
            )
        )
    return results


def _rgb_to_cie_lab(rgb: tuple[float, float, float]) -> np.ndarray:
    r = max(0, min(255, int(round(rgb[0]))))
    g = max(0, min(255, int(round(rgb[1]))))
    b = max(0, min(255, int(round(rgb[2]))))
    bgr_pixel = np.array([[[b, g, r]]], dtype=np.uint8)
    lab_cv = cv2.cvtColor(bgr_pixel, cv2.COLOR_BGR2LAB)[0, 0].astype(np.float64)
    return np.array(
        [lab_cv[0] * (100.0 / 255.0), lab_cv[1] - 128.0, lab_cv[2] - 128.0],
        dtype=np.float64,
    )


def cluster_regions_by_style(
    regions: list[DetectedTextRegion],
) -> dict[str, list[DetectedTextRegion]]:
    """Group detected text regions by quantized log2(char_height) and CIE LAB foreground color."""
    if not regions:
        return {}

    size_bin_width = 0.45
    lab_dist_thresh = 35.0

    # Each cluster holds: [size_bin, lab_sum, lab_count, members]
    clusters: list[list[Any]] = []
    for region in regions:
        h_px = region.char_height_px
        if h_px <= 0.0:
            h_px = max(1.0, float(region.bbox[3] - region.bbox[1]))
        size_bin = int(round(math.log2(max(8.0, h_px)) / size_bin_width))
        r_lab = _rgb_to_cie_lab(region.fg_color_rgb) if region.fg_color_rgb is not None else None

        best_idx = -1
        best_dist = float("inf")
        for idx, cl in enumerate(clusters):
            if cl[0] != size_bin:
                continue
            cl_lab_sum, cl_lab_cnt = cl[1], cl[2]
            if r_lab is not None and cl_lab_cnt > 0:
                mean_lab = cl_lab_sum / float(cl_lab_cnt)
                dist = float(np.linalg.norm(r_lab - mean_lab))
                if dist <= lab_dist_thresh and dist < best_dist:
                    best_dist = dist
                    best_idx = idx
            elif r_lab is None and cl_lab_cnt == 0:
                best_idx = idx
                best_dist = 0.0
                break
            elif r_lab is None or cl_lab_cnt == 0:
                if best_idx < 0:
                    best_idx = idx
                    best_dist = lab_dist_thresh

        if best_idx >= 0:
            cl = clusters[best_idx]
            if r_lab is not None:
                cl[1] = cl[1] + r_lab
                cl[2] = cl[2] + 1
            cl[3].append(region)
        else:
            lab_sum = r_lab.copy() if r_lab is not None else np.zeros(3, dtype=np.float64)
            lab_cnt = 1 if r_lab is not None else 0
            clusters.append([size_bin, lab_sum, lab_cnt, [region]])

    return {f"style_{idx}": cl[3] for idx, cl in enumerate(clusters)}


def select_discriminative_chars(
    crops: list[ExtractedCharCrop],
    *,
    max_chars: int = 10,
) -> list[ExtractedCharCrop]:
    """Filter trivial lookalike glyphs, deduplicate by char, and return Top-N by edge complexity."""
    if not crops or max_chars <= 0:
        return []
    non_trivial = [c for c in crops if c.char not in TRIVIAL_CHARS]
    pool = non_trivial if non_trivial else list(crops)

    best_by_char: dict[str, ExtractedCharCrop] = {}
    for crop in pool:
        existing = best_by_char.get(crop.char)
        if existing is None or (crop.height_px, crop.complexity) > (
            existing.height_px,
            existing.complexity,
        ):
            best_by_char[crop.char] = crop

    ordered = sorted(
        best_by_char.values(),
        key=lambda c: (c.complexity, c.height_px, c.char),
        reverse=True,
    )
    return ordered[:max_chars]
