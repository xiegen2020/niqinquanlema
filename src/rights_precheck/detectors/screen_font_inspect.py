from __future__ import annotations

from collections import OrderedDict
from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import importlib
from importlib import metadata as importlib_metadata
import io
import json
import math
import os
from pathlib import Path
import re
import tempfile
import threading
from typing import TYPE_CHECKING, Any, Callable, Protocol
import unicodedata

try:
    import cv2
except (ImportError, OSError):
    cv2 = None  # type: ignore[assignment]

try:
    import numpy as np
except (ImportError, OSError):
    np = None  # type: ignore[assignment]

try:
    from PIL import Image, ImageDraw, ImageFont
except (ImportError, OSError):
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]
    ImageFont = None  # type: ignore[assignment]

from rights_precheck import __version__
from rights_precheck.detectors.base import (
    AvailabilityResult,
    Detector,
    RunContext,
    WorkspaceDetectorResult,
)
from rights_precheck.detectors.font_inspect import SAFE_OPEN_FONT_RECOMMENDATIONS
from rights_precheck.detectors.screen_font_enhancers import (
    FontDNAReranker,
    SystemCommercialNegativeAnchorChecker,
    find_local_fontdna_model,
)
from rights_precheck.detectors.video_pipeline import (
    _find_local_rapidocr_models,
    _rapidocr_capability_fingerprint,
)
from rights_precheck.font_catalog import MAX_FONT_BYTES, FontCatalog, LocalFontIndex
from rights_precheck.models import ComponentRecord, UsageContext

if TYPE_CHECKING:
    from rights_precheck.inventory import InventoryItem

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
    if channels == 1:
        return cv2.cvtColor(img[:, :, 0], cv2.COLOR_GRAY2BGR)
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


def _decode_image_bgr(path: Path) -> np.ndarray:
    """Decode a raster image within the source pixel budget."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Image file not found: {file_path}")

    try:
        with Image.open(file_path) as source:
            source_pixels = source.width * source.height
    except (OSError, ValueError):
        source_pixels = None
    if source_pixels is not None and source_pixels > 40_000_000:
        raise ValueError(f"Image exceeds the 40 million pixel budget: {file_path}")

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

    if img.shape[0] * img.shape[1] > 40_000_000:
        raise ValueError(f"Image exceeds the 40 million pixel budget: {file_path}")
    bgr = _composite_alpha_to_bgr(img)
    if bgr is None or bgr.size == 0:
        raise ValueError(f"Decoded empty image: {file_path}")

    return bgr


def _resize_detection_canvas(bgr: np.ndarray, max_dim: int) -> tuple[np.ndarray, float]:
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


def load_image_bounded(path: Path, *, max_dim: int = 2400) -> tuple[np.ndarray, float]:
    """Load an image safely across Unicode Windows paths and bound its max side length."""
    return _resize_detection_canvas(_decode_image_bgr(path), max_dim)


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


def _bbox_contained_in(inner: list[float], outer: list[float]) -> float:
    """Return fraction of `inner` area contained inside `outer` when `inner` is the smaller box."""
    area_inner = max(0.0, inner[2] - inner[0]) * max(0.0, inner[3] - inner[1])
    area_outer = max(0.0, outer[2] - outer[0]) * max(0.0, outer[3] - outer[1])
    if area_inner <= 1e-6 or area_outer <= 1e-6 or area_inner > area_outer:
        return 0.0
    ix1 = max(inner[0], outer[0])
    iy1 = max(inner[1], outer[1])
    ix2 = min(inner[2], outer[2])
    iy2 = min(inner[3], outer[3])
    inter = max(0.0, ix2 - ix1) * max(0.0, iy2 - iy1)
    return float(inter / area_inner)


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
        bw = bbox[2] - bbox[0]
        bh = bbox[3] - bbox[1]
        if bw < 2.0 or bh < 2.0:
            continue
        if bh > bw * 3.5 and conf < 0.78:
            continue
        alnum_cjk = "".join(ch for ch in text if ch.isalnum() or "\u3400" <= ch <= "\u9fff")
        if not alnum_cjk:
            continue
        char_h = _estimate_poly_char_height(poly)
        if len(alnum_cjk) <= 2 and char_h < 10.0:
            continue
        if len(alnum_cjk) == 1 and conf < 0.85:
            continue
        if len(alnum_cjk) == 2 and conf < 0.72:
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
                char_height_px=char_h,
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


def _det_only_crop_has_text_structure(image_bgr: np.ndarray, bbox: list[float]) -> bool:
    """Reject blurry stage bokeh or low-contrast gradients lacking crisp glyph stroke edges."""
    if image_bgr is None or image_bgr.size == 0 or len(bbox) < 4:
        return False
    img_h, img_w = image_bgr.shape[:2]
    x1 = max(0, min(img_w - 1, int(math.floor(bbox[0]))))
    y1 = max(0, min(img_h - 1, int(math.floor(bbox[1]))))
    x2 = max(x1 + 1, min(img_w, int(math.ceil(bbox[2]))))
    y2 = max(y1 + 1, min(img_h, int(math.ceil(bbox[3]))))
    crop = image_bgr[y1:y2, x1:x2]
    if crop.size == 0 or crop.shape[0] < 4 or crop.shape[1] < 4:
        return False
    gray = crop if crop.ndim == 2 else cv2.cvtColor(_composite_alpha_to_bgr(crop), cv2.COLOR_BGR2GRAY)
    p5, p95 = np.percentile(gray, (5, 95))
    if float(p95 - p5) < 68.0:
        return False
    if float(cv2.Laplacian(gray, cv2.CV_64F).var()) < 120.0:
        return False
    edges = cv2.Canny(gray, 70, 150)
    edge_ratio = float(np.count_nonzero(edges)) / float(edges.size)
    if edge_ratio < 0.015 or edge_ratio > 0.36:
        return False
    _, bw = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    fg_frac = float(np.count_nonzero(bw)) / float(bw.size)
    if min(fg_frac, 1.0 - fg_frac) < 0.085:
        return False
    return True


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
        elif isinstance(entry.get("bbox_norm"), (list, tuple, np.ndarray)) and len(entry["bbox_norm"]) == 4:
            nx1, ny1, nx2, ny2 = [float(v) for v in entry["bbox_norm"]]
            poly = _scale_poly(
                [[nx1, ny1], [nx2, ny1], [nx2, ny2], [nx1, ny2]],
                float(img_w),
                float(img_h),
                img_w,
                img_h,
            )
        elif isinstance(entry.get("bbox"), (list, tuple, np.ndarray)) and len(entry["bbox"]) == 4:
            x1, y1, x2, y2 = [float(v) for v in entry["bbox"]]
            poly = _scale_poly(
                [[x1, y1], [x2, y1], [x2, y2], [x1, y2]], sx, sy, img_w, img_h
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
        if not rec_failed:
            alnum_cjk = "".join(ch for ch in text if ch.isalnum() or "\u3400" <= ch <= "\u9fff")
            if not alnum_cjk:
                continue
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
    completeness = min(clean_len, 16) / 16.0
    quality = region.ocr_conf * (0.65 + 0.35 * completeness)
    scale_tie = 2 if region.scale == "normal" else (1 if region.scale == "precomputed" else 0)
    return (1, quality, area, scale_tie)


def _deduplicate_regions(
    regions: list[DetectedTextRegion],
    *,
    iou_thresh: float = 0.55,
    contain_thresh: float = 0.72,
) -> list[DetectedTextRegion]:
    if len(regions) <= 1:
        return list(regions)
    ranked = sorted(regions, key=_region_dedup_priority, reverse=True)
    kept: list[DetectedTextRegion] = []
    for cand in ranked:
        duplicate = False
        for existing in kept:
            if _bbox_iou(cand.bbox, existing.bbox) >= iou_thresh:
                duplicate = True
                break
            # Drop sub-word/sub-line fragments already covered by a higher-priority enclosing line box.
            if (not existing.rec_failed) and _bbox_contained_in(cand.bbox, existing.bbox) >= contain_thresh:
                duplicate = True
                break
        if duplicate:
            continue
        # If a full recognized line arrives after smaller contained fragments, replace those fragments.
        if (not cand.rec_failed) and cand.ocr_conf >= 0.85:
            cand_len = len("".join(ch for ch in cand.text if not ch.isspace()))
            if cand_len >= 6:
                kept = [
                    existing
                    for existing in kept
                    if not (
                        _bbox_contained_in(existing.bbox, cand.bbox) >= contain_thresh
                        and len("".join(ch for ch in existing.text if not ch.isspace())) < cand_len
                    )
                ]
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
                if len(sc_text) == 1 and sc_conf >= 0.65 and (sc_text.isalnum() or "\u3400" <= sc_text <= "\u9fff"):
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

    # Det-only safety pass on both normal and downscaled images (strict threshold to prevent natural-photo texture FPs)
    det_candidates: list[tuple[list[list[float]], list[float]]] = []
    raw_det_norm = _call_ocr_engine(
        engine,
        image_bgr,
        use_det=True,
        use_cls=False,
        use_rec=False,
        box_thresh=0.78,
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
            box_thresh=0.78,
            unclip_ratio=2.0,
            return_word_box=False,
        )
        det_candidates.extend(
            _parse_ocr_det_only_boxes(
                raw_det_small, inv_sx=inv_sx, inv_sy=inv_sy, img_w=img_w, img_h=img_h
            )
        )

    use_real_engine = ocr_engine_factory is None
    rec_only = [r for r in recognized_regions if (not r.rec_failed) and bool(r.text.strip())]
    all_regions: list[DetectedTextRegion] = list(recognized_regions)
    for det_poly, det_bbox in det_candidates:
        bw = float(det_bbox[2] - det_bbox[0])
        bh = float(det_bbox[3] - det_bbox[1])
        if bw < 18.0 or bh < 16.0 or (bw * bh) < 400.0:
            continue
        if any(
            _bbox_iou(det_bbox, rec_r.bbox) >= 0.35
            or _bbox_contained_in(det_bbox, rec_r.bbox) >= 0.75
            for rec_r in rec_only
        ):
            continue
        if use_real_engine and not _det_only_crop_has_text_structure(image_bgr, det_bbox):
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
    """Remove isolated 1-2px noise specks (bounded <= 8px to protect CJK dots/hooks on padded lines)."""
    h, w = mask.shape[:2]
    if h == 0 or w == 0:
        return mask
    cell_area = min(h * w, max(1, min(h, w)) * max(1, min(h, w)))
    min_area = min(8, max(2, int(math.floor(cell_area * 0.0004))))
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
    diagnostics: dict[str, Any] | None = None,
) -> tuple[bool, list[str], np.ndarray]:
    """Detect stylized/artistic text signals and produce a cleaned binary glyph mask."""
    base_mask, _fg_rgb = extract_dual_polarity_mask(crop_bgr)
    cleaned_mask = _maybe_strip_mild_outline_lab(crop_bgr, base_mask)
    outline_stripped = not np.array_equal(cleaned_mask, base_mask)
    reasons: list[str] = []

    # 1. Low OCR confidence or complete recognition failure
    if rec_failed or (ocr_conf > 0.0 and ocr_conf < 0.55):
        reasons.append("low_ocr_confidence_or_unreadable_stylized_text")

    h, w = crop_bgr.shape[:2]
    fg_count = int(cv2.countNonZero(cleaned_mask))
    diag: dict[str, Any] = {
        "outline_stripped": outline_stripped,
        "ext_perim_ratio": 0.0,
        "ext_area_ratio": 0.0,
        "int_perim_ratio": 0.0,
        "fg_ab_std": 0.0,
        "non_bg_ab_std": 0.0,
        "chroma_edge_perim_ratio": 0.0,
    }
    if fg_count >= 30:
        lab = cv2.cvtColor(crop_bgr, cv2.COLOR_BGR2LAB).astype(np.float32)

        # 2. Multi-color gradient / metallic texture fill variance in LAB space
        k3 = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
        core_mask = cv2.erode(cleaned_mask, k3)
        sample_mask = core_mask if cv2.countNonZero(core_mask) >= 30 else cleaned_mask
        fg_lab = lab[sample_mask > 0]
        fg_l_std = float(np.std(fg_lab[:, 0]))
        fg_ab_std = float(math.hypot(float(np.std(fg_lab[:, 1])), float(np.std(fg_lab[:, 2]))))
        diag["fg_ab_std"] = round(fg_ab_std, 3)
        if fg_ab_std > 22.0 or fg_l_std > 38.0:
            reasons.append("multicolor_gradient_or_textured_fill")

        # 3. Dual-ring outline / shadow / 3D edge energy around & inside mask
        gray = cv2.cvtColor(crop_bgr, cv2.COLOR_BGR2GRAY)
        edges = cv2.Canny(gray, 60, 150)
        lab_u8 = cv2.cvtColor(crop_bgr, cv2.COLOR_BGR2LAB)
        edges_a = cv2.Canny(lab_u8[:, :, 1], 45, 120)
        edges_b = cv2.Canny(lab_u8[:, :, 2], 45, 120)
        chroma_edges = cv2.bitwise_or(edges_a, edges_b)
        combined_edges = cv2.bitwise_or(edges, chroma_edges)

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

        # Contrasting two-color stroke detection (e.g. bright yellow stroke + saturated pink fill on dark backdrop,
        # where grayscale Otsu captured the brighter outer stroke while the contrasting colored fill sits adjacent):
        bmask = _border_ring_mask(h, w, ring=2)
        cie_lab = _bgr_to_cie_lab_image(crop_bgr)
        bg_cie = np.median(cie_lab[bmask], axis=0).astype(np.float32)
        near_text = cv2.dilate(base_mask, k_in) > 0
        dist_from_bg = np.linalg.norm(cie_lab - bg_cie[None, None, :], axis=2)
        non_bg_near = near_text & (dist_from_bg > 26.0)
        non_bg_ab_std = 0.0
        if int(np.count_nonzero(non_bg_near)) >= 40:
            nb_lab = lab[non_bg_near]
            non_bg_ab_std = float(math.hypot(float(np.std(nb_lab[:, 1])), float(np.std(nb_lab[:, 2]))))
        chroma_edge_pr = float(
            cv2.countNonZero(cv2.bitwise_and(chroma_edges, cv2.dilate(base_mask, k3)))
        ) / float(perim)

        diag["ext_perim_ratio"] = round(ext_perim_ratio, 4)
        diag["ext_area_ratio"] = round(ext_area_ratio, 4)
        diag["int_perim_ratio"] = round(int_perim_ratio, 4)
        diag["non_bg_ab_std"] = round(non_bg_ab_std, 3)
        diag["chroma_edge_perim_ratio"] = round(chroma_edge_pr, 4)

        if (
            outline_stripped
            or (ext_perim_ratio > 0.14 and ext_area_ratio > 0.045)
            or int_perim_ratio > 0.22
            or (non_bg_ab_std > 28.0 and chroma_edge_pr > 0.25)
        ):
            reasons.append("heavy_outline_shadow_or_3d_effect")

    if diagnostics is not None:
        diagnostics.update(diag)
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
    char: str = "",
) -> bool:
    ch_h, ch_w = tight_mask.shape[:2]
    if ch_h < 16:
        return False
    ink_ratio = float(np.count_nonzero(tight_mask)) / float(max(1, ch_h * ch_w))
    if not (0.05 <= ink_ratio <= 0.75):
        return False
    if char and _is_cjk_char(char) and (float(ch_w) / float(max(1, ch_h))) > 1.60:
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


def _strip_edge_intrusion_fragments(orig_mask: np.ndarray, num_chars: int) -> np.ndarray:
    """Remove clipped fragments of neighboring words intruding on the extreme left/right crop border."""
    orig_h, orig_w = orig_mask.shape[:2]
    if num_chars < 2 or orig_w < 16 or orig_h < 8:
        return orig_mask
    n_cc, labels, stats, _ = cv2.connectedComponentsWithStats(orig_mask, connectivity=8)
    if n_cc <= 3:
        return orig_mask

    interior_x1: list[int] = []
    interior_x2: list[int] = []
    edge_cids: list[int] = []
    for cid in range(1, n_cc):
        x1 = int(stats[cid, cv2.CC_STAT_LEFT])
        w = int(stats[cid, cv2.CC_STAT_WIDTH])
        x2 = x1 + w
        if x1 == 0 or x2 == orig_w:
            edge_cids.append(cid)
        else:
            interior_x1.append(x1)
            interior_x2.append(x2)
    if not edge_cids or len(interior_x1) < 2:
        return orig_mask

    body_x1 = min(interior_x1)
    body_x2 = max(interior_x2)
    body_w = max(1, body_x2 - body_x1)
    est_ch_w = float(body_w) / float(max(1, num_chars))
    cleaned = orig_mask.copy()
    removed = False

    for cid in edge_cids:
        x1 = int(stats[cid, cv2.CC_STAT_LEFT])
        y1 = int(stats[cid, cv2.CC_STAT_TOP])
        w = int(stats[cid, cv2.CC_STAT_WIDTH])
        h = int(stats[cid, cv2.CC_STAT_HEIGHT])
        x2 = x1 + w
        if w >= max(12, int(0.95 * est_ch_w)):
            continue
        if x1 == 0 and x2 <= body_x1:
            gap = body_x1 - x2
            touch_ratio = float(np.mean(orig_mask[y1 : y1 + h, 0] > 0)) if h > 0 else 0.0
            if gap >= max(3, int(0.18 * orig_h)) or (w <= max(10, int(0.38 * est_ch_w)) and touch_ratio >= 0.30 and gap >= 2):
                cleaned[labels == cid] = 0
                removed = True
        elif x2 == orig_w and x1 >= body_x2:
            gap = x1 - body_x2
            touch_ratio = float(np.mean(orig_mask[y1 : y1 + h, orig_w - 1] > 0)) if h > 0 else 0.0
            if gap >= max(3, int(0.18 * orig_h)) or (w <= max(10, int(0.38 * est_ch_w)) and touch_ratio >= 0.30 and gap >= 2):
                cleaned[labels == cid] = 0
                removed = True

    if removed and cv2.countNonZero(cleaned) > 0:
        return cleaned
    return orig_mask


def _split_mask_into_words(
    sub_mask: np.ndarray,
    tokens: list[str],
) -> list[tuple[int, int, list[str]]] | None:
    """Split a multi-word line mask at its K widest/best-proportioned zero-ink word gaps."""
    k_gaps = len(tokens) - 1
    h, w = sub_mask.shape[:2]
    if k_gaps < 1 or len(tokens) > 12 or w < sum(len(t) for t in tokens) * 2:
        return None

    col_ink = (sub_mask > 0).sum(axis=0)
    gaps: list[tuple[int, int, int]] = []  # (start, end, width)
    in_gap = False
    g_start = 0
    for x in range(w):
        if col_ink[x] == 0:
            if not in_gap:
                in_gap = True
                g_start = x
        elif in_gap:
            in_gap = False
            if g_start > 0:
                gaps.append((g_start, x, x - g_start))
    if len(gaps) < k_gaps:
        return None

    tok_weights = np.array(
        [sum(_char_width_weight(ch) for ch in tok) for tok in tokens],
        dtype=np.float64,
    )
    total_tok_w = float(np.sum(tok_weights))
    if total_tok_w <= 1e-6:
        return None

    sorted_gw = sorted((g[2] for g in gaps), reverse=True)
    max_gw = float(max(1, sorted_gw[0]))
    est_gap_sum = float(sum(sorted_gw[:k_gaps]))
    net_ink_w = max(float(len(tokens) * 4), float(w) - est_gap_sum)
    exp_tok_ws = (tok_weights / total_tok_w) * net_ink_w

    # DP over choosing k_gaps gaps out of `gaps`
    g_cnt = len(gaps)
    inf = 1e18
    dp = np.full((k_gaps, g_cnt), inf, dtype=np.float64)
    parent = np.full((k_gaps, g_cnt), -1, dtype=np.int32)

    for gi in range(g_cnt):
        seg_w = float(gaps[gi][0])
        min_seg = max(2.0, float(len(tokens[0])) * 2.0)
        if seg_w < min_seg:
            continue
        rel = (seg_w - float(exp_tok_ws[0])) / max(8.0, float(exp_tok_ws[0]))
        dp[0, gi] = 4.0 * (rel ** 2) - 2.5 * (float(gaps[gi][2]) / max_gw)

    for ki in range(1, k_gaps):
        exp_w = float(exp_tok_ws[ki])
        min_seg = max(2.0, float(len(tokens[ki])) * 2.0)
        for gi in range(ki, g_cnt):
            g_start_cur = gaps[gi][0]
            gap_bonus = -2.5 * (float(gaps[gi][2]) / max_gw)
            best_val = inf
            best_prev = -1
            for prev_i in range(ki - 1, gi):
                prev_cost = float(dp[ki - 1, prev_i])
                if prev_cost >= inf * 0.5:
                    continue
                seg_w = float(g_start_cur - gaps[prev_i][1])
                if seg_w < min_seg:
                    continue
                rel = (seg_w - exp_w) / max(8.0, exp_w)
                cost = prev_cost + 4.0 * (rel ** 2) + gap_bonus
                if cost < best_val:
                    best_val = cost
                    best_prev = prev_i
            dp[ki, gi] = best_val
            parent[ki, gi] = best_prev

    last_exp = float(exp_tok_ws[-1])
    last_min = max(2.0, float(len(tokens[-1])) * 2.0)
    best_total = inf
    best_last_gi = -1
    for gi in range(k_gaps - 1, g_cnt):
        prev_cost = float(dp[k_gaps - 1, gi])
        if prev_cost >= inf * 0.5:
            continue
        seg_w = float(w - gaps[gi][1])
        if seg_w < last_min:
            continue
        rel = (seg_w - last_exp) / max(8.0, last_exp)
        total = prev_cost + 4.0 * (rel ** 2)
        if total < best_total:
            best_total = total
            best_last_gi = gi

    if best_last_gi < 0 or best_total >= inf * 0.5:
        return None

    chosen_idx: list[int] = [best_last_gi]
    cur = best_last_gi
    for ki in range(k_gaps - 1, 0, -1):
        cur = int(parent[ki, cur])
        if cur < 0:
            return None
        chosen_idx.append(cur)
    chosen_idx.reverse()

    chosen_set = set(chosen_idx)
    other_gws = [gaps[i][2] for i in range(g_cnt) if i not in chosen_set]
    med_other = float(np.median(other_gws)) if other_gws else 0.0
    for gi in chosen_idx:
        gw = gaps[gi][2]
        if gw < max(2, int(0.12 * h)) and (med_other <= 0.0 or float(gw) < 1.35 * med_other):
            return None

    segments: list[tuple[int, int, list[str]]] = []
    seg_x0 = 0
    for ti, tok in enumerate(tokens):
        seg_x1 = gaps[chosen_idx[ti]][0] if ti < k_gaps else w
        if seg_x1 - seg_x0 < len(tok) * 2:
            return None
        segments.append((seg_x0, seg_x1, list(tok)))
        if ti < k_gaps:
            seg_x0 = gaps[chosen_idx[ti]][1]
    return segments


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
    if len(chars) >= 2:
        orig_mask = _strip_edge_intrusion_fragments(orig_mask, len(chars))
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
            char=chars[0],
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

    tokens = [tok for tok in text.split() if tok]
    word_segments = _split_mask_into_words(sub, tokens) if len(tokens) >= 2 else None

    char_slices: list[tuple[str, int, int, int]] = []  # (ch, abs_sx1, abs_sx2, global_idx)
    if word_segments is not None:
        g_idx = 0
        for wx0, wx1, tok_chars in word_segments:
            w_sub = sub[:, wx0:wx1]
            if len(tok_chars) == 1:
                char_slices.append((tok_chars[0], wx0, wx1, g_idx))
                g_idx += 1
            else:
                w_bounds = _dp_segment_columns(w_sub, tok_chars, word_boxes=None)
                for local_i, ch in enumerate(tok_chars):
                    sx1 = wx0 + max(0, min(wx1 - wx0, int(w_bounds[local_i])))
                    sx2 = wx0 + max(0, min(wx1 - wx0, int(w_bounds[local_i + 1])))
                    char_slices.append((ch, sx1, sx2, g_idx))
                    g_idx += 1
    else:
        boundaries = _dp_segment_columns(sub, chars, word_boxes=word_boxes)
        for idx, ch in enumerate(chars):
            sx1 = max(0, min(line_ink_w, int(boundaries[idx])))
            sx2 = max(sx1, min(line_ink_w, int(boundaries[idx + 1])))
            char_slices.append((ch, sx1, sx2, idx))

    total_chars = len(char_slices)
    results: list[ExtractedCharCrop] = []

    for ch, sx1, sx2, idx in char_slices:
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
            is_last=(idx == total_chars - 1),
            char=ch,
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


def _regions_same_horizontal_line(a: DetectedTextRegion, b: DetectedTextRegion) -> bool:
    """True when two boxes share the same horizontal text line with compatible height."""
    ay1, ay2 = float(a.bbox[1]), float(a.bbox[3])
    by1, by2 = float(b.bbox[1]), float(b.bbox[3])
    ah = max(1.0, ay2 - ay1)
    bh = max(1.0, by2 - by1)
    ratio = min(ah, bh) / max(ah, bh)
    if ratio < 0.55:
        return False
    y_overlap = max(0.0, min(ay2, by2) - max(ay1, by1))
    return (y_overlap / min(ah, bh)) >= 0.55


def cluster_regions_by_style(
    regions: list[DetectedTextRegion],
) -> dict[str, list[DetectedTextRegion]]:
    """Group detected text regions by continuous log2(char_height), same-line continuity, and CIE LAB color."""
    if not regions:
        return {}

    log2_h_thresh = 0.48
    lab_dist_thresh = 35.0

    # Each cluster holds: [log2_h_sum, log2_h_cnt, lab_sum, lab_count, members]
    clusters: list[list[Any]] = []
    for region in regions:
        h_px = region.char_height_px
        if h_px <= 0.0:
            h_px = max(1.0, float(region.bbox[3] - region.bbox[1]))
        r_log2_h = math.log2(max(8.0, h_px))
        r_lab = _rgb_to_cie_lab(region.fg_color_rgb) if region.fg_color_rgb is not None else None

        best_idx = -1
        best_cost = float("inf")
        for idx, cl in enumerate(clusters):
            mean_log2_h = cl[0] / float(cl[1])
            size_delta = abs(r_log2_h - mean_log2_h)
            same_line = any(_regions_same_horizontal_line(region, m) for m in cl[4])
            if size_delta > log2_h_thresh and not same_line:
                continue
            cl_lab_sum, cl_lab_cnt = cl[2], cl[3]
            if r_lab is not None and cl_lab_cnt > 0:
                mean_lab = cl_lab_sum / float(cl_lab_cnt)
                dist = float(np.linalg.norm(r_lab - mean_lab))
                if dist <= lab_dist_thresh:
                    cost = dist + size_delta * 20.0
                    if cost < best_cost:
                        best_cost = cost
                        best_idx = idx
            elif r_lab is None and cl_lab_cnt == 0:
                cost = size_delta * 20.0
                if cost < best_cost:
                    best_cost = cost
                    best_idx = idx
            elif r_lab is None or cl_lab_cnt == 0:
                cost = lab_dist_thresh + size_delta * 20.0
                if cost < best_cost:
                    best_cost = cost
                    best_idx = idx

        if best_idx >= 0:
            cl = clusters[best_idx]
            cl[0] = cl[0] + r_log2_h
            cl[1] = cl[1] + 1
            if r_lab is not None:
                cl[2] = cl[2] + r_lab
                cl[3] = cl[3] + 1
            cl[4].append(region)
        else:
            lab_sum = r_lab.copy() if r_lab is not None else np.zeros(3, dtype=np.float64)
            lab_cnt = 1 if r_lab is not None else 0
            clusters.append([r_log2_h, 1, lab_sum, lab_cnt, [region]])

    return {f"style_{idx}": cl[4] for idx, cl in enumerate(clusters)}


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


# ---------------------------------------------------------------------------
# Part 2: Coarse-to-Fine Glyph Matcher, Multi-Char Voter & Detector
# ---------------------------------------------------------------------------

SCREEN_FONT_RULES_VERSION = "screen-font-2026-12-v8"
_FREE_COMPATIBLE_CATEGORIES = frozenset({"open_source", "free_commercial_proprietary"})
# Sister open-source fonts sharing identical CJK glyph outlines (prevents zero-margin self-cancellation).
_CJK_EQUIVALENCE_GROUPS: dict[str, str] = {
    "source-han-sans-sc": "equiv:cjk:source-han-sans",
    "noto-sans-cjk-sc": "equiv:cjk:source-han-sans",
    "source-han-mono": "equiv:cjk:source-han-sans",
    "source-han-serif-sc": "equiv:cjk:source-han-serif",
    "noto-serif-cjk-sc": "equiv:cjk:source-han-serif",
    "lxgw-wenkai": "equiv:cjk:lxgw-wenkai",
    "lxgw-wenkai-mono": "equiv:cjk:lxgw-wenkai",
}


def _glyph_equiv_group(
    font_id: str,
    *,
    license_category: str,
    has_cjk: bool,
    explicit_group: str | None = None,
) -> str:
    if license_category in _FREE_COMPATIBLE_CATEGORIES:
        if explicit_group:
            return str(explicit_group)
        if has_cjk and font_id in _CJK_EQUIVALENCE_GROUPS:
            return _CJK_EQUIVALENCE_GROUPS[font_id]
    return font_id
_FONT_HANDLE_CACHE_MAX = 128
_GLYPH_FEATURE_CACHE_MAX = 4096
_NOTDEF_PROBE_CHAR = "\U0010fffe"
_PTS_MS_RE = re.compile(r"pts_(\d+)ms", re.IGNORECASE)

_FONT_HANDLE_CACHE: OrderedDict[
    tuple[str, int, int, int, int], tuple[ImageFont.FreeTypeFont, np.ndarray | None]
] = OrderedDict()
_FONT_VF_WEIGHTS_CACHE: dict[tuple[str, int, int], tuple[int | None, ...]] = {}
_FONT_HANDLE_LOCK = threading.RLock()


class ScreenFontMatcher(Protocol):
    def match_crops(
        self,
        crops: list[ExtractedCharCrop],
        *,
        top_k: int = 5,
    ) -> dict[str, Any]: ...


def _is_cjk_char(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch[0])
    return (
        0x3400 <= cp <= 0x4DBF
        or 0x4E00 <= cp <= 0x9FFF
        or 0xF900 <= cp <= 0xFAFF
        or 0x20000 <= cp <= 0x2FA1F
        or unicodedata.name(ch[0], "").startswith((
            "HIRAGANA LETTER ", "KATAKANA LETTER ", "HALFWIDTH KATAKANA LETTER ",
            "HANGUL LETTER ", "HANGUL SYLLABLE ", "HANGUL CHOSEONG ",
            "HANGUL JUNGSEONG ", "HANGUL JONGSEONG ",
        ))
    )


def _render_single_char_tight(
    font_obj: ImageFont.FreeTypeFont,
    char: str,
    size: int,
) -> np.ndarray | None:
    try:
        bbox = font_obj.getbbox(char)
    except Exception:
        return None
    if bbox is None or bbox[2] <= bbox[0] or bbox[3] <= bbox[1]:
        return None
    pad = max(12, size // 6)
    w = int(bbox[2] - bbox[0]) + 2 * pad
    h = int(bbox[3] - bbox[1]) + 2 * pad
    if w <= 0 or h <= 0 or w > size * 8 or h > size * 8:
        return None
    canvas = Image.new("L", (w, h), 0)
    ImageDraw.Draw(canvas).text((pad - bbox[0], pad - bbox[1]), char, font=font_obj, fill=255)
    arr = np.asarray(canvas, dtype=np.uint8)
    _, bin_mask = cv2.threshold(arr, 127, 255, cv2.THRESH_BINARY)
    if cv2.countNonZero(bin_mask) == 0:
        _, bin_mask = cv2.threshold(arr, 64, 255, cv2.THRESH_BINARY)
    ys, xs = np.where(bin_mask > 0)
    if ys.size == 0:
        return None
    y0, y1 = int(ys.min()), int(ys.max()) + 1
    x0, x1 = int(xs.min()), int(xs.max()) + 1
    return bin_mask[y0:y1, x0:x1].copy()


def _apply_variable_font_weight(
    font_obj: ImageFont.FreeTypeFont,
    weight: int | None,
) -> tuple[int | None, ...]:
    """Normalize variable-font wght axes so Thin(100)/ExtraLight(200) defaults render as Regular(400),
    and return candidate fine-stage weights for this font."""
    try:
        axes = font_obj.get_variation_axes()
    except Exception:
        return (None,)
    if not axes:
        return (None,)

    weight_idx = -1
    w_min = 400.0
    w_max = 400.0
    w_def = 400.0
    for idx, axis in enumerate(axes):
        name = axis.get("name")
        if name in (b"Weight", "Weight"):
            weight_idx = idx
            w_min = float(axis.get("minimum", 400.0))
            w_max = float(axis.get("maximum", 400.0))
            w_def = float(axis.get("default", 400.0))
            break
    if weight_idx < 0:
        return (None,)

    if weight is not None:
        target_w = max(w_min, min(w_max, float(weight)))
        try:
            coords = [
                target_w if i == weight_idx else float(a.get("default", 0.0))
                for i, a in enumerate(axes)
            ]
            font_obj.set_variation_by_axes(coords)
        except Exception:
            return (None,)

    # Always preserve the font's native default axis (None) alongside standard Regular(400) and Bold(700)
    # so both Light/default renders and Regular/Bold designs match cleanly without losing default weight.
    fine_weights: list[int | None] = [None]
    default_int = int(round(w_def))
    if w_min <= 400.0 <= w_max and abs(default_int - 400) >= 50:
        fine_weights.append(400)
    if w_max >= 650.0:
        bold_w = 700 if w_max >= 700.0 else int(round(w_max))
        if abs(default_int - bold_w) >= 50 and bold_w not in fine_weights:
            fine_weights.append(bold_w)
    return tuple(fine_weights)


def _get_font_variation_weights(font_path: str) -> tuple[int | None, ...]:
    path = Path(font_path)
    try:
        st = path.stat()
    except OSError:
        return (None,)
    meta_key = (str(path.resolve()), int(st.st_size), int(st.st_mtime_ns))
    with _FONT_HANDLE_LOCK:
        cached = _FONT_VF_WEIGHTS_CACHE.get(meta_key)
        if cached is not None:
            return cached
    _get_cached_freetype_font(font_path, 96, weight=None)
    with _FONT_HANDLE_LOCK:
        return _FONT_VF_WEIGHTS_CACHE.get(meta_key, (None,))


def _get_cached_freetype_font(
    font_path: str,
    size: int,
    *,
    weight: int | None = None,
) -> tuple[ImageFont.FreeTypeFont, np.ndarray | None] | None:
    """Load FreeTypeFont from memory bytes inside a bounded LRU (zero Windows FD leaks)."""
    path = Path(font_path)
    try:
        st = path.stat()
    except OSError:
        return None
    if st.st_size <= 0 or st.st_size > MAX_FONT_BYTES:
        return None

    resolved = str(path.resolve())
    meta_key = (resolved, int(st.st_size), int(st.st_mtime_ns))
    key = (resolved, int(st.st_size), int(st.st_mtime_ns), int(size), int(weight or 0))
    with _FONT_HANDLE_LOCK:
        cached = _FONT_HANDLE_CACHE.get(key)
        if cached is not None:
            _FONT_HANDLE_CACHE.move_to_end(key)
            return cached

    try:
        raw_bytes = path.read_bytes()
        font_obj = ImageFont.truetype(io.BytesIO(raw_bytes), int(size))
        vf_weights = _apply_variable_font_weight(font_obj, weight)
        notdef_mask = _render_single_char_tight(font_obj, _NOTDEF_PROBE_CHAR, int(size))
    except Exception:
        return None

    with _FONT_HANDLE_LOCK:
        _FONT_VF_WEIGHTS_CACHE[meta_key] = vf_weights
        _FONT_HANDLE_CACHE[key] = (font_obj, notdef_mask)
        _FONT_HANDLE_CACHE.move_to_end(key)
        while len(_FONT_HANDLE_CACHE) > _FONT_HANDLE_CACHE_MAX:
            _FONT_HANDLE_CACHE.popitem(last=False)
    return font_obj, notdef_mask


def render_char_glyph_mask(
    font_path: str,
    char: str,
    *,
    size: int = 96,
    weight: int | None = None,
) -> tuple[np.ndarray, float] | None:
    """Render a single character with FreeType/Pillow into a tight uint8 binary mask and aspect ratio."""
    if not char or len(char) != 1 or char.isspace():
        return None
    loaded = _get_cached_freetype_font(font_path, int(size), weight=weight)
    if loaded is None:
        return None
    font_obj, notdef_mask = loaded
    with _FONT_HANDLE_LOCK:
        tight = _render_single_char_tight(font_obj, char, int(size))
    if tight is None or tight.size == 0:
        return None
    if (
        notdef_mask is not None
        and tight.shape == notdef_mask.shape
        and np.array_equal(tight, notdef_mask)
    ):
        return None
    th, tw = tight.shape[:2]
    aspect_ratio = float(tw) / float(max(1, th))
    return tight, aspect_ratio


def normalize_to_square(mask: np.ndarray, dim: int) -> np.ndarray:
    """Preserve aspect ratio so max(h, w) == dim - 4 and center onto a dim x dim uint8 {0, 255} canvas."""
    if dim <= 0:
        raise ValueError("dim must be positive")
    if mask is None or mask.size == 0:
        return np.zeros((dim, dim), dtype=np.uint8)
    ys, xs = np.where(mask > 0)
    if ys.size == 0:
        return np.zeros((dim, dim), dtype=np.uint8)

    tight = mask[int(ys.min()) : int(ys.max()) + 1, int(xs.min()) : int(xs.max()) + 1]
    th, tw = tight.shape[:2]
    inner = max(1, dim - 4) if dim > 4 else dim
    scale = float(inner) / float(max(th, tw))
    if th >= tw:
        nh = inner
        nw = max(1, min(inner, int(round(tw * scale))))
    else:
        nw = inner
        nh = max(1, min(inner, int(round(th * scale))))

    src_u8 = np.where(tight > 0, 255, 0).astype(np.uint8)
    interp = cv2.INTER_AREA if scale < 1.0 else cv2.INTER_LINEAR
    resized = cv2.resize(src_u8, (nw, nh), interpolation=interp)
    bin_resized = np.where(resized >= 128, 255, 0).astype(np.uint8)
    if cv2.countNonZero(bin_resized) == 0:
        bin_resized = np.where(resized > 0, 255, 0).astype(np.uint8)

    canvas = np.zeros((dim, dim), dtype=np.uint8)
    oy = (dim - nh) // 2
    ox = (dim - nw) // 2
    canvas[oy : oy + nh, ox : ox + nw] = bin_resized
    return canvas


def _build_coarse_features(mask: np.ndarray, aspect_ratio: float) -> tuple[np.ndarray, np.ndarray, float]:
    sq32 = normalize_to_square(mask, 32)
    mask_bool = sq32 > 0
    proj = np.concatenate([mask_bool.sum(axis=0), mask_bool.sum(axis=1)]).astype(np.float32)
    norm = float(np.linalg.norm(proj))
    if norm > 1e-6:
        proj = proj / norm
    return mask_bool, proj, max(1e-4, float(aspect_ratio))


def _build_fine_features(
    mask: np.ndarray,
    aspect_ratio: float,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, float]:
    sq64 = normalize_to_square(mask, 64)
    mask_bool = sq64 > 0
    k3 = cv2.getStructuringElement(cv2.MORPH_RECT, (3, 3))
    eroded = cv2.erode(sq64, k3)
    edge = cv2.subtract(sq64, eroded)
    if cv2.countNonZero(edge) == 0:
        edge = sq64
    edge_bool = edge > 0
    inv_edge = np.where(edge_bool, 0, 255).astype(np.uint8)
    dt = cv2.distanceTransform(inv_edge, cv2.DIST_L2, 3)
    smooth = cv2.GaussianBlur(sq64.astype(np.float32) / 255.0, (0, 0), sigmaX=0.8)
    smooth = np.clip(smooth, 0.0, 1.0)
    return mask_bool, edge_bool, dt, smooth, max(1e-4, float(aspect_ratio))


def _coarse_similarity(
    feat_a: tuple[np.ndarray, np.ndarray, float],
    feat_b: tuple[np.ndarray, np.ndarray, float],
) -> float:
    a_bool, pa, _ = feat_a
    b_bool, pb, _ = feat_b
    union = int(np.count_nonzero(a_bool | b_bool))
    iou_32 = float(np.count_nonzero(a_bool & b_bool)) / float(union) if union > 0 else 0.0
    proj_cos = float(np.dot(pa, pb))
    proj_cos = max(0.0, min(1.0, proj_cos))
    return 0.5 * iou_32 + 0.5 * proj_cos


def _get_ssim_func() -> Callable[..., Any]:
    metrics_mod = importlib.import_module("skimage.metrics")
    return metrics_mod.structural_similarity


def _fine_similarity(
    feat_a: tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, float],
    feat_b: tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, float],
    ssim_fn: Callable[..., Any],
) -> float:
    a_bool, edge_a, dt_a, smooth_a, ar_a = feat_a
    b_bool, edge_b, dt_b, smooth_b, ar_b = feat_b

    # 1. Bidirectional ±1px tolerant Chamfer similarity (weight 0.45)
    if np.any(edge_a) and np.any(edge_b):
        mean_d_ab = float(np.mean(dt_b[edge_a]))
        mean_d_ba = float(np.mean(dt_a[edge_b]))
        d_tol = max(0.0, 0.5 * (mean_d_ab + mean_d_ba) - 1.0)
        chamfer_sim = math.exp(-d_tol / 3.0)
    else:
        chamfer_sim = 0.0

    # 2. SSIM on Gaussian-smoothed (sigma=0.8) float 64x64 glyphs clamped to [0, 1] (weight 0.35)
    try:
        ssim_raw = float(ssim_fn(smooth_a, smooth_b, data_range=1.0))
    except Exception:
        ssim_raw = 0.0
    ssim_sim = max(0.0, min(1.0, ssim_raw))

    # 3. IoU * aspect_consistency (weight 0.20)
    union = int(np.count_nonzero(a_bool | b_bool))
    iou_64 = float(np.count_nonzero(a_bool & b_bool)) / float(union) if union > 0 else 0.0
    aspect_consistency = min(ar_a, ar_b) / max(ar_a, ar_b)
    iou_ar_sim = iou_64 * aspect_consistency

    score = 0.45 * chamfer_sim + 0.35 * ssim_sim + 0.20 * iou_ar_sim
    return max(0.0, min(1.0, float(score)))


def _aggregate_char_scores(scores: list[float]) -> float:
    """Robust per-font score = 0.5 * median + 0.5 * trimmed_mean (drop min & max when len >= 4)."""
    if not scores:
        return 0.0
    ordered = sorted(float(s) for s in scores)
    med = float(np.median(ordered))
    trimmed = ordered[1:-1] if len(ordered) >= 4 else ordered
    t_mean = float(np.mean(trimmed))
    return 0.5 * med + 0.5 * t_mean


def _entry_font_id(entry: dict[str, Any]) -> str:
    return str(
        entry.get("catalog_font_id")
        or entry.get("font_id")
        or entry.get("family")
        or entry.get("path")
        or "unknown"
    ).strip()


def _entry_supports_cjk_fast_filter(entry: dict[str, Any]) -> bool:
    """Fast-reject known pure-Latin small-cmap fonts on CJK chars while allowing unlabeled fonts through."""
    scripts = [str(s).lower() for s in (entry.get("scripts") or []) if str(s).strip()]
    if not scripts:
        return True
    if any(s.startswith(("zh", "cjk", "ja", "ko")) for s in scripts):
        return True
    cmap_count = int(entry.get("cmap_codepoints_count") or 0)
    if 0 < cmap_count < 1500:
        return False
    return True


class LocalFreeFontGlyphMatcher:
    """Two-stage pure-CPU Pillow/FreeType glyph matcher (32x32 coarse -> 64x64 fine) with multi-char voting."""

    def __init__(
        self,
        local_index: LocalFontIndex,
        *,
        coarse_top_n: int = 15,
        renderable_fonts: list[dict[str, Any]] | None = None,
    ) -> None:
        self.local_index = local_index
        self._renderable_fonts = (
            local_index.renderable_fonts() if renderable_fonts is None else renderable_fonts
        )
        self.coarse_top_n = max(1, int(coarse_top_n))
        self._coarse_cache: OrderedDict[tuple[str, str, int], tuple[np.ndarray, np.ndarray, float] | None] = OrderedDict()
        self._fine_cache: OrderedDict[
            tuple[str, str, int], tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, float] | None
        ] = OrderedDict()
        self._cache_lock = threading.RLock()

    def _get_ref_coarse(
        self,
        font_path: str,
        char: str,
        *,
        weight: int | None = None,
    ) -> tuple[np.ndarray, np.ndarray, float] | None:
        key = (font_path, char, int(weight or 0))
        with self._cache_lock:
            if key in self._coarse_cache:
                self._coarse_cache.move_to_end(key)
                return self._coarse_cache[key]
        rendered = render_char_glyph_mask(font_path, char, size=96, weight=weight)
        feat = _build_coarse_features(rendered[0], rendered[1]) if rendered is not None else None
        with self._cache_lock:
            self._coarse_cache[key] = feat
            self._coarse_cache.move_to_end(key)
            while len(self._coarse_cache) > _GLYPH_FEATURE_CACHE_MAX:
                self._coarse_cache.popitem(last=False)
        return feat

    def _get_ref_fine(
        self,
        font_path: str,
        char: str,
        *,
        weight: int | None = None,
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, float] | None:
        key = (font_path, char, int(weight or 0))
        with self._cache_lock:
            if key in self._fine_cache:
                self._fine_cache.move_to_end(key)
                return self._fine_cache[key]
        rendered = render_char_glyph_mask(font_path, char, size=96, weight=weight)
        feat = _build_fine_features(rendered[0], rendered[1]) if rendered is not None else None
        with self._cache_lock:
            self._fine_cache[key] = feat
            self._fine_cache.move_to_end(key)
            while len(self._fine_cache) > _GLYPH_FEATURE_CACHE_MAX:
                self._fine_cache.popitem(last=False)
        return feat

    def match_crops(
        self,
        crops: list[ExtractedCharCrop],
        *,
        top_k: int = 5,
    ) -> dict[str, Any]:
        valid_crops = [
            c
            for c in crops
            if c.char
            and len(c.char) == 1
            and not c.char.isspace()
            and c.glyph_mask is not None
            and np.count_nonzero(c.glyph_mask) > 0
        ]
        total_attempted = len(valid_crops)
        cjk_indices = {i for i, crop in enumerate(valid_crops) if _is_cjk_char(crop.char)}
        latin_indices = {
            i for i, crop in enumerate(valid_crops)
            if crop.char.isdecimal() or unicodedata.name(crop.char, "").startswith("LATIN ")
        }
        empty_res: dict[str, Any] = {
            "matched_chars": 0,
            "total_chars_attempted": total_attempted,
            "distinct_fonts_compared": 0,
            "top1_score": None,
            "top2_score": None,
            "margin": None,
            "consensus_ratio": 0.0,
            "top_candidates": [],
        }
        if not valid_crops:
            return empty_res

        renderable = self._renderable_fonts
        if not renderable:
            return empty_res

        ssim_fn = _get_ssim_func()
        crop_coarse = [_build_coarse_features(c.glyph_mask, c.aspect_ratio) for c in valid_crops]

        # Stage 1: 32x32 coarse ranking across all eligible fonts
        compared_font_ids: set[str] = set()
        entry_coarse_scores: dict[int, list[float]] = {}
        per_char_top_entries: set[int] = set()
        eligible_entries_per_char: dict[int, set[int]] = {}

        for crop_idx, crop in enumerate(valid_crops):
            cp = ord(crop.char)
            is_cjk = crop_idx in cjk_indices
            char_scores: list[tuple[float, int, str]] = []
            eligible_set: set[int] = set()

            for entry_idx, entry in enumerate(renderable):
                if is_cjk and not _entry_supports_cjk_fast_filter(entry):
                    continue
                font_path = str(entry.get("path", ""))
                if not font_path:
                    continue
                if cp not in self.local_index.codepoints_for(font_path):
                    continue
                ref_c = self._get_ref_coarse(font_path, crop.char)
                if ref_c is None:
                    continue
                fid = _entry_font_id(entry)
                compared_font_ids.add(fid)
                eligible_set.add(entry_idx)
                c_score = _coarse_similarity(crop_coarse[crop_idx], ref_c)
                if 400 in _get_font_variation_weights(font_path):
                    ref_c400 = self._get_ref_coarse(font_path, crop.char, weight=400)
                    if ref_c400 is not None:
                        c_score = max(c_score, _coarse_similarity(crop_coarse[crop_idx], ref_c400))
                char_scores.append((c_score, entry_idx, fid))

            eligible_entries_per_char[crop_idx] = eligible_set
            if not char_scores:
                continue

            char_scores.sort(key=lambda t: t[0], reverse=True)
            # Group by catalog_font_id so multi-weight families never crowd out distinct fonts
            by_fid: dict[str, list[tuple[float, int]]] = {}
            for sc, e_idx, fid in char_scores:
                by_fid.setdefault(fid, []).append((sc, e_idx))
            ranked_fids = sorted(
                by_fid.items(),
                key=lambda kv: kv[1][0][0],
                reverse=True,
            )[: self.coarse_top_n]
            for rank_i, (_fid, items_for_fid) in enumerate(ranked_fids):
                for sc, e_idx in items_for_fid[:2]:
                    entry_coarse_scores.setdefault(e_idx, []).append(sc)
                    if rank_i < 3:
                        per_char_top_entries.add(e_idx)

        if not entry_coarse_scores:
            empty_res["distinct_fonts_compared"] = len(compared_font_ids)
            return empty_res

        # Union Stage-1 finalists across all chars (capped cleanly to avoid survivor bias & bound CPU time)
        fine_cap = max(self.coarse_top_n * 2, 30)
        ranked_finalists = sorted(
            entry_coarse_scores.keys(),
            key=lambda e_idx: (len(entry_coarse_scores[e_idx]), float(np.mean(entry_coarse_scores[e_idx]))),
            reverse=True,
        )
        finalist_indices: list[int] = list(ranked_finalists[:fine_cap])
        finalist_set = set(finalist_indices)
        for e_idx in sorted(per_char_top_entries):
            if e_idx not in finalist_set:
                finalist_indices.append(e_idx)
                finalist_set.add(e_idx)

        # Stage 2: 64x64 fine scoring on all Stage-1 finalists across every char they support
        # Expand variable fonts across their common wght axes (e.g. 400 Regular / 700 Bold) so bold/regular posters match accurately.
        crop_fine = [_build_fine_features(c.glyph_mask, c.aspect_ratio) for c in valid_crops]
        per_variant_char_scores: dict[tuple[int, int | None], dict[int, float]] = {}
        per_char_fontid_best: dict[int, dict[str, float]] = {}

        finalist_variants: list[tuple[int, int | None]] = []
        for e_idx in finalist_indices:
            font_path = str(renderable[e_idx].get("path", ""))
            weights = _get_font_variation_weights(font_path) if font_path else (None,)
            for w_val in weights:
                finalist_variants.append((e_idx, w_val))

        for crop_idx, crop in enumerate(valid_crops):
            eligible_set = eligible_entries_per_char.get(crop_idx, set())
            if not eligible_set:
                continue
            fid_scores: dict[str, float] = {}
            for e_idx, w_val in finalist_variants:
                if e_idx not in eligible_set:
                    continue
                entry = renderable[e_idx]
                font_path = str(entry.get("path", ""))
                ref_f = (
                    self._get_ref_fine(font_path, crop.char)
                    if w_val is None
                    else self._get_ref_fine(font_path, crop.char, weight=w_val)
                )
                if ref_f is None:
                    continue
                f_score = _fine_similarity(crop_fine[crop_idx], ref_f, ssim_fn)
                per_variant_char_scores.setdefault((e_idx, w_val), {})[crop_idx] = f_score
                fid = _entry_font_id(entry)
                prev = fid_scores.get(fid)
                if prev is None or f_score > prev:
                    fid_scores[fid] = f_score
            if fid_scores:
                per_char_fontid_best[crop_idx] = fid_scores

        if not per_variant_char_scores:
            empty_res["distinct_fonts_compared"] = len(compared_font_ids)
            return empty_res

        # Multi-char voter: aggregate per (file, weight), then deduplicate by catalog_font_id (best weight wins)
        best_by_font_id: dict[str, tuple[float, int, int, dict[int, float]]] = {}
        for (e_idx, _w_val), char_score_map in per_variant_char_scores.items():
            scores = list(char_score_map.values())
            if not scores:
                continue
            agg = _aggregate_char_scores(scores)
            coverage = len(scores) / total_attempted
            if coverage < 0.70:
                agg *= 0.85 + 0.15 * (coverage / 0.70)
            entry = renderable[e_idx]
            fid = _entry_font_id(entry)
            existing = best_by_font_id.get(fid)
            if existing is None or (agg, len(scores)) > (existing[0], existing[1]):
                best_by_font_id[fid] = (agg, len(scores), e_idx, char_score_map)

        ordered_fids = sorted(
            best_by_font_id.items(),
            key=lambda kv: (
                round(kv[1][0], 4),
                kv[1][1],
                0 if kv[0].endswith("-mono") else 1,
                kv[0],
            ),
            reverse=True,
        )

        candidates_out: list[dict[str, Any]] = []
        for fid, (agg_score, char_cnt, e_idx, char_scores) in ordered_fids:
            entry = renderable[e_idx]
            candidates_out.append(
                {
                    "font_id": fid,
                    "display_name": str(entry.get("display_name") or entry.get("family") or fid),
                    "family": str(entry.get("family") or entry.get("display_name") or fid),
                    "subfamily": str(entry.get("subfamily") or ""),
                    "license_category": str(entry.get("license_category") or ""),
                    "license_spdx": str(entry.get("license_spdx") or ""),
                    "attribution_required": bool(entry.get("attribution_required", False)),
                    "reserved_font_name": entry.get("reserved_font_name"),
                    "source_url": str(entry.get("source_url") or ""),
                    "notes": str(entry.get("notes") or ""),
                    "raw_score": round(float(agg_score), 4),
                    "char_matches": int(char_cnt),
                    "coverage_ratio": round(char_cnt / total_attempted, 4),
                    "cjk_matched": len(cjk_indices.intersection(char_scores)),
                    "latin_matched": len(latin_indices.intersection(char_scores)),
                }
            )

        has_cjk_cluster = len(cjk_indices) > 0
        fid_equiv_group: dict[str, str] = {}
        for fid, (_agg, _cnt, e_idx, _scores) in ordered_fids:
            entry = renderable[e_idx]
            fid_equiv_group[fid] = _glyph_equiv_group(
                fid,
                license_category=str(entry.get("license_category") or ""),
                has_cjk=has_cjk_cluster,
                explicit_group=entry.get("glyph_equivalence_group"),
            )

        top1_fid, (top1_raw, top1_matches, _top1_eidx, top1_char_map) = ordered_fids[0]
        top1_group = fid_equiv_group[top1_fid]
        equivalent_siblings: list[str] = []
        effective_top2_raw: float | None = None
        for other_fid, (other_raw, _o_cnt, _o_eidx, _o_map) in ordered_fids[1:]:
            if fid_equiv_group[other_fid] == top1_group:
                equivalent_siblings.append(other_fid)
                continue
            if effective_top2_raw is None:
                effective_top2_raw = other_raw
                break

        distinct_groups_compared = {
            fid_equiv_group.get(fid, fid) for fid in compared_font_ids
        }
        if len(distinct_groups_compared) >= 2 and effective_top2_raw is not None:
            top2_score = round(float(effective_top2_raw), 4)
            margin = round(max(0.0, float(top1_raw - effective_top2_raw)), 4)
        else:
            top2_score = None
            margin = None

        # Consensus ratio: fraction of matched_chars where top-1's glyph equivalence group ranked in Top-2
        top2_hits = 0
        for crop_idx in top1_char_map:
            fid_scores = per_char_fontid_best.get(crop_idx, {})
            group_best: dict[str, float] = {}
            for fid, sc in fid_scores.items():
                grp = fid_equiv_group.get(fid, fid)
                prev_g = group_best.get(grp)
                if prev_g is None or sc > prev_g:
                    group_best[grp] = sc
            top1_grp_score = group_best.get(top1_group, -1.0)
            strictly_higher = sum(
                1 for other_grp, other_sc in group_best.items()
                if other_grp != top1_group and other_sc > top1_grp_score
            )
            if strictly_higher < 2:
                top2_hits += 1
        consensus_ratio = round(float(top2_hits) / float(max(1, top1_matches)), 4)

        same_script_groups: set[str] = set()
        for c in candidates_out:
            cfid = str(c["font_id"])
            cgrp = fid_equiv_group.get(cfid, cfid)
            if len(cjk_indices) > 0:
                if int(c.get("cjk_matched") or 0) > 0:
                    same_script_groups.add(cgrp)
            elif len(latin_indices) > 0:
                if int(c.get("latin_matched") or 0) > 0:
                    same_script_groups.add(cgrp)
            else:
                same_script_groups.add(cgrp)

        return {
            "matched_chars": int(top1_matches),
            "coverage_ratio": round(top1_matches / total_attempted, 4),
            "cjk_total": len(cjk_indices),
            "latin_total": len(latin_indices),
            "total_chars_attempted": int(total_attempted),
            "distinct_fonts_compared": int(len(compared_font_ids)),
            "same_script_fonts_compared": int(len(same_script_groups)),
            "equivalent_siblings": equivalent_siblings,
            "top1_score": round(float(top1_raw), 4),
            "top2_score": top2_score,
            "margin": margin,
            "consensus_ratio": consensus_ratio,
            "top_candidates": candidates_out[: max(1, int(top_k))],
        }


def evaluate_screen_font_cluster(
    match_result: dict[str, Any],
    *,
    artistic_text_detected: bool,
    rec_failed: bool,
    has_local_corpus: bool,
    usage: UsageContext,
    commercial_negative_anchor: dict[str, Any] | None = None,
) -> tuple[str, str, list[str], list[str], list[str]]:
    """Fail-closed tiered verdict evaluator for a visual style cluster (B-line rendered graphics)."""
    candidates = list(match_result.get("top_candidates") or [])
    top1 = candidates[0] if candidates else None
    matched_chars = int(match_result.get("matched_chars") or 0)
    total_attempted = int(match_result.get("total_chars_attempted") or 0)

    raw_top1 = match_result.get("top1_score")
    if raw_top1 is None and isinstance(top1, dict) and top1.get("raw_score") is not None:
        raw_top1 = top1.get("raw_score")
    top1_score = float(raw_top1) if raw_top1 is not None else None

    raw_margin = match_result.get("margin")
    margin = float(raw_margin) if raw_margin is not None else None

    raw_cons = match_result.get("consensus_ratio")
    if raw_cons is None:
        raw_cons = match_result.get("consensus", 0.0)
    consensus_ratio = float(raw_cons or 0.0)

    raw_cov = match_result.get("coverage_ratio")
    if raw_cov is not None:
        coverage_ratio = float(raw_cov)
    elif total_attempted > 0:
        coverage_ratio = float(matched_chars) / float(total_attempted)
    else:
        coverage_ratio = 1.0 if matched_chars > 0 else 0.0

    # 1. Heavy artistic text / OCR recognition failure / no valid crops to compare
    if rec_failed or (artistic_text_detected and matched_chars == 0 and total_attempted == 0):
        conds = ["artistic_text_manual_review_required"] if artistic_text_detected else []
        missing = [
            "检测到疑似重度艺术字/特效标题或文字区域 OCR 无法可靠识别，已完整保存原分辨率区域截图，请人工核实实际使用字库及商业授权"
        ]
        recs = [
            "请结合完整文字区域截图与原始设计工程文件（PSD/AI/AE/剪映工程）核对实际字库授权",
            SAFE_OPEN_FONT_RECOMMENDATIONS,
        ]
        if not has_local_corpus:
            missing.append("本地尚未同步免费商用字体比对样本库")
            recs.insert(
                0,
                "建议执行 `rights-precheck font-db sync` 或传入 `--font-corpus-dir <目录>` 建立本地免费商用字体比对样本库",
            )
        return "needs_information", "medium", conds, missing, recs

    # 2. Empty local font corpus
    if not has_local_corpus:
        conds = ["artistic_effect_hint"] if artistic_text_detected else []
        missing = [
            "本地尚未同步或挂载任何免费商用字体样本（.ttf/.otf），无法执行画面字形比对；已保存文字与单字完整截图供人工复核"
        ]
        recs = [
            "请先运行 `rights-precheck font-db sync` 下载主流免费商用字体样本，或使用 `--font-corpus-dir <目录>` 挂载本地免费商用字库后重新扫描",
            SAFE_OPEN_FONT_RECOMMENDATIONS,
        ]
        return "needs_information", "medium", conds, missing, recs

    # 2b. Optional read-only local OS commercial system-font negative anchor override
    if isinstance(commercial_negative_anchor, dict):
        anchor_kind = str(commercial_negative_anchor.get("verdict_kind") or "")
        anchor_name = str(commercial_negative_anchor.get("display_name") or "系统商业字库")
        anchor_foundry = str(commercial_negative_anchor.get("foundry") or "商业字库厂商")
        anchor_score = float(commercial_negative_anchor.get("score") or 0.0)
        free_ref = commercial_negative_anchor.get("free_top1_score")
        free_desc = f"，高于免费候选 {float(free_ref):.3f}" if isinstance(free_ref, (int, float)) else ""
        if anchor_kind == "commercial_strong_hit":
            conds = ["commercial_system_font_visual_match"]
            if artistic_text_detected:
                conds.append("artistic_effect_hint")
            risk_lvl = "high" if usage.commercial_use == "yes" else "medium"
            missing = [
                f"画面字形与本机系统商业字库 {anchor_name}（{anchor_foundry}）高度接近（字形相似度 {anchor_score:.3f}{free_desc}），存在商业字库侵权风险；请核对原始排版工程并确认商业授权"
            ]
            recs = [
                f"请立即核实该画面文字是否使用了受限系统/商业字库 {anchor_name}（{anchor_foundry}）；若无对应商业授权，请使用已核验免费商用字体重新排版",
                SAFE_OPEN_FONT_RECOMMENDATIONS,
            ]
            return "candidate_match", risk_lvl, conds, missing, recs
        if anchor_kind == "commercial_suppresses_free":
            conds = ["commercial_system_font_candidate_suppressed"]
            if artistic_text_detected:
                conds.append("artistic_effect_hint")
            missing = [
                f"画面字形与本机系统商业字库 {anchor_name}（{anchor_foundry}）更接近（{anchor_score:.3f}{free_desc}），已抑制免费字体具名候选以避免商业字库误判；请结合截图与源文件核验"
            ]
            recs = [
                f"请核查原始设计文件是否使用了 {anchor_name}（{anchor_foundry}）或其他商业字库，并在商用前替换为已核验免费商用字体",
                SAFE_OPEN_FONT_RECOMMENDATIONS,
            ]
            return "needs_information", "medium", conds, missing, recs

    # 3. Unmatched, zero comparable chars, or low score (< 0.72)
    if matched_chars == 0 or top1 is None or top1_score is None:
        conds = ["artistic_effect_hint"] if artistic_text_detected else []
        missing = [
            "检测到画面文字区域，但受分辨率、清晰度或视角限制未能提取到有效可比对单字（matched_chars=0），无法自动比对字形；已保留区域截图供人工确认"
        ]
        if artistic_text_detected:
            missing.append("文字区域包含描边/渐变/阴影等特效，可能影响字形提取")
        recs = [
            "如属关键设计标题或海报文字，请核对原始排版工程与实际字体授权；如属自然场景中偶然入镜的远景文字可结合截图复核",
            SAFE_OPEN_FONT_RECOMMENDATIONS,
        ]
        return "needs_information", "medium", conds, missing, recs

    if top1_score < 0.72:
        conds = ["artistic_effect_hint"] if artistic_text_detected else []
        score_desc = f"（最高候选分 {top1_score:.3f} < 0.72）"
        missing = [
            f"画面文字在本地免费商用字体库中最高候选分较低{score_desc}，可能为商业字库、定制字形或受背景/特效干扰；已完整保留区域与单字截图"
        ]
        if artistic_text_detected:
            missing.append("文字区域包含描边/渐变/阴影等特效，可能影响字形比对结果")
        recs = [
            "请向设计/制作方索取原始排版工程与实际字体授权凭证，或使用已核验的免费商用字体重新排版",
            SAFE_OPEN_FONT_RECOMMENDATIONS,
        ]
        return "needs_information", "medium", conds, missing, recs

    # Extract candidate metadata
    font_id = str(top1.get("font_id") or top1.get("catalog_font_id") or "")
    display_name = str(top1.get("display_name") or top1.get("family") or font_id or "unknown")
    license_category = str(top1.get("license_category") or "")
    license_spdx = str(top1.get("license_spdx") or "")
    attribution_required = bool(top1.get("attribution_required", False))
    reserved_font_name = top1.get("reserved_font_name")
    notes = str(top1.get("notes") or "")
    missing_scripts = []
    for script, label in (("cjk", "中日韩文字"), ("latin", "拉丁字母或数字")):
        total = int(match_result.get(f"{script}_total") or 0)
        matched = int(top1.get(f"{script}_matched") or 0)
        if total >= 2 and matched < max(2, math.ceil(0.5 * total)):
            missing_scripts.append(f"{label}字形证据不足（已比对 {matched}/{total}）")

    conditions: list[str] = []
    if attribution_required:
        conditions.append("attribution_required")
    if reserved_font_name:
        conditions.append(f"reserved_font_name:{reserved_font_name}")
    if license_category == "free_commercial_proprietary":
        conditions.append("rendered_output_only_no_font_redistribution")
        if "商标" in notes or font_id == "kingsoft-cloud-font":
            conditions.append("trademark_or_embedding_restriction_note")
    if artistic_text_detected:
        conditions.append("artistic_effect_hint")

    # 4. Conditional free-commercial font (e.g. Founder free 4) -> NEVER low, always medium
    if license_category == "conditional_free_commercial":
        conditions.append("written_commercial_authorization_required")
        missing = [
            f"画面字形疑似命中有条件免费商用字库 {display_name}（{license_spdx}，得分 {top1_score:.3f}），商业使用前须向字库厂商取得正式书面授权，不可静默放行",
            "画面字形比对仅输出候选结果，请结合完整截图与排版源文件人工核实",
        ]
        recs = [
            f"如确系使用 {display_name}，请先向对应字库厂商申请并留存正式书面商业授权，或替换为完全免审批的开源免费商用字体",
            SAFE_OPEN_FONT_RECOMMENDATIONS,
        ]
        return "candidate_match", "medium", conditions, missing, recs

    # 5. High-confidence free-commercial match -> candidate_match / low
    # CRITICAL: B-line inspects rendered graphics/video frames, NOT .ttf binary redistribution/modification.
    # High-confidence matches on `free_commercial_proprietary` (Alibaba PuHuiTi, MiSans, OPPO Sans,
    # Honor Sans, DingTalk JinBuTi, Kingsoft Cloud Font) therefore STILL yield `candidate_match / low`
    # while surfacing attribution, trademark, and non-embedding/non-redistribution notes.
    raw_same_script = match_result.get("same_script_fonts_compared")
    raw_distinct = match_result.get("distinct_fonts_compared")
    comparable_fonts = (
        int(raw_same_script)
        if raw_same_script is not None
        else (int(raw_distinct) if raw_distinct is not None else 0)
    )
    cjk_total = int(match_result.get("cjk_total") or 0)
    latin_total = int(match_result.get("latin_total") or 0)
    is_pure_latin = cjk_total == 0 and latin_total > 0
    min_matched_chars = 4 if is_pure_latin else 3
    min_top1_score = 0.91 if is_pure_latin else 0.87
    is_high_confidence = (
        matched_chars >= min_matched_chars
        and coverage_ratio >= 0.70
        and comparable_fonts >= 3
        and top1_score >= min_top1_score
        and margin is not None
        and margin >= 0.04
        and consensus_ratio >= 0.60
        and not missing_scripts
        and license_category in {"open_source", "free_commercial_proprietary"}
    )
    if is_high_confidence:
        missing = [
            "画面字形比对仅输出高概率免费商用候选，不能替代原始排版工程或字库文件的法律核验；建议留存源文件以备审计"
        ]
        if artistic_text_detected:
            missing.append("检测到轻度特效/描边修饰（artistic_effect_hint），建议抽检确认无混合商业字库")
        equivalent_siblings = [
            str(s) for s in (match_result.get("equivalent_siblings") or []) if str(s).strip()
        ]
        sibling_note = (
            f"（同源等形字库：{', '.join(equivalent_siblings)}）"
            if equivalent_siblings
            else ""
        )
        recs = [
            f"高概率免费商用候选：高度疑似 {display_name}{sibling_note}（{license_spdx}，综合分 {top1_score:.3f}，分差 {margin:.3f}，投票一致性 {consensus_ratio:.0%}）；用于图文/视频成品发布大概率可免费商用，建议留存排版源文件与官方许可说明"
        ]
        if attribution_required:
            recs.append(
                f"{display_name} 许可要求注明字体来源与版权署名（attribution_required），发布时请按官方条款标注"
            )
        if license_category == "free_commercial_proprietary":
            prop_note = (
                f"{display_name} 属官方免费商用专有字体：允许商业图文/视频渲染成品发布，但不得擅自修改、转售或单独再分发字库文件，并注意商标注册/软件嵌入限制"
            )
            if notes:
                prop_note = f"{prop_note}（官方备注：{notes}）"
            recs.append(prop_note)
        if reserved_font_name:
            recs.append(
                f"该字体含保留字体名（RFN：{reserved_font_name}），如涉及字库修改或子集化不得沿用保留名"
            )
        return "candidate_match", "low", conditions, missing, recs

    # 5b. Unreliable / ambiguous weak-match guard: do NOT emit a named free-font candidate_match
    # for noisy single chars, near-tie margins, or split-vote clusters (avoids misattributing commercial fonts).
    weak_single_char = matched_chars < 2 and (
        top1_score < 0.88 or (margin is not None and margin < 0.08)
    )
    indistinguishable_tie = margin is not None and margin < 0.015
    low_consensus_split = matched_chars >= 2 and consensus_ratio < 0.45
    if weak_single_char or indistinguishable_tie or low_consensus_split:
        weak_conds = ["artistic_effect_hint"] if artistic_text_detected else []
        missing = list(missing_scripts)
        if weak_single_char:
            missing.append(
                f"仅提取到 {matched_chars} 个可比对单字且区分度不足（得分 {top1_score:.3f}"
                + (f"，分差 {margin:.3f}" if margin is not None else "")
                + "），单字极易与商业字库撞脸，不输出具名免费字体候选"
            )
        if indistinguishable_tie and margin is not None:
            missing.append(
                f"Top-1 与 Top-2 候选分差过小（{margin:.3f} < 0.015），本地免费库无法可靠区分，可能为未收录商业/定制字体"
            )
        if low_consensus_split:
            missing.append(
                f"多字投票一致性过低（{consensus_ratio:.2f} < 0.45），不输出具名免费字体候选，请按未确认字库核验"
            )
        recs = [
            "请结合完整文字区域截图与原始设计工程文件（PSD/AI/AE）核对实际使用字体及商业授权",
            SAFE_OPEN_FONT_RECOMMENDATIONS,
        ]
        return "needs_information", "medium", weak_conds, missing, recs

    # 6. Medium-confidence / insufficient chars / pure-Latin collision guard / small margin / low consensus
    missing = list(missing_scripts)
    if matched_chars < min_matched_chars:
        if is_pure_latin:
            missing.append(
                f"纯拉丁字形跨字库撞脸风险较高，有效可比对单字数不足（{matched_chars} < {min_matched_chars}），请核验原始设计源文件实际字体"
            )
        else:
            missing.append(
                f"有效可比对单字数不足（{matched_chars} < 3，单字或极少字符易与商业字体撞脸，按存疑处理）"
            )
    if coverage_ratio < 0.70:
        missing.append(
            f"有效可比对单字覆盖率不足（{coverage_ratio:.0%} < 70%，部分字符缺失或字形提取失败），不直接放行"
        )
    if comparable_fonts < 3:
        missing.append(
            f"本地同文字体系对比字库样本不足（仅对比 {comparable_fonts} 套 < 3，避免闭集撞脸误放行；建议执行 `rights-precheck font-db sync` 补充更多开源样本）"
        )
    if top1_score < min_top1_score:
        if is_pure_latin and top1_score >= 0.82:
            missing.append(
                f"纯拉丁字形跨字库撞脸风险较高，最高候选得分（{top1_score:.3f} < {min_top1_score:.2f}）未达到纯拉丁直接放行阈值，请核验设计源文件实际字体"
            )
        else:
            missing.append(f"最高候选得分处于中等区间（{top1_score:.3f} < {min_top1_score:.2f}）")
    if margin is None:
        missing.append("缺少可比较的第二个候选字体，无法计算候选分差")
    elif margin < 0.04:
        missing.append(
            f"Top-1 与 Top-2 分差过小（{margin:.3f} < 0.04），存在字体混淆风险"
        )
    if consensus_ratio < 0.60:
        missing.append(f"多字投票一致性不足（{consensus_ratio:.2f} < 0.60）")
    if license_category not in {"open_source", "free_commercial_proprietary"}:
        missing.append(f"候选字体许可分类未确认可免审批商用（{license_category or 'unknown'}）")
    missing.append(
        f"存在候选免费商用字体 {display_name}（{license_spdx}），但当前样本数或区分度不足以直接放行，请结合完整截图与 Top-5 候选人工复核"
    )
    recs = [
        f"请结合保存的完整文字截图与 Top-5 候选（首推 {display_name}，得分 {top1_score:.3f}）核对设计源文件实际字体",
        SAFE_OPEN_FONT_RECOMMENDATIONS,
    ]
    if attribution_required:
        recs.insert(
            1,
            f"若核实使用 {display_name}，请注意按许可要求标注字体来源与署名（attribution_required）",
        )
    if license_category == "free_commercial_proprietary" and notes:
        recs.insert(1, f"{display_name} 附加条款提示：{notes}")
    return "candidate_match", "medium", conditions, missing, recs


def _save_crop_png(
    crops_dir: Path, asset_short: str, image: np.ndarray, report_dir: Path,
) -> str | None:
    """Publish a content-addressed PNG and return its report-relative path."""
    try:
        ok, buf = cv2.imencode(".png", image)
        if not ok:
            return None
        data = buf.tobytes()
        digest = hashlib.sha256(data).hexdigest()[:12]
        path = crops_dir / f"{asset_short}_{digest}.png"
        if not path.is_file():
            crops_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=crops_dir, delete=False) as stream:
                temporary = Path(stream.name)
                try:
                    stream.write(data)
                    stream.close()
                    temporary.replace(path)
                finally:
                    stream.close()
                    temporary.unlink(missing_ok=True)
        return os.path.relpath(path, report_dir).replace("\\", "/")
    except OSError:
        return None


def _pad_quad_for_rectification(
    poly: list[list[float]],
    img_w: int,
    img_h: int,
) -> list[list[float]]:
    """Expand a 4-point text polygon slightly along its local axes so binarization sees a clean border ring."""
    ordered = _order_quad_points(poly)
    tl, tr, br, bl = ordered
    top_vec = tr - tl
    left_vec = bl - tl
    w_len = float(np.linalg.norm(top_vec))
    h_len = float(np.linalg.norm(left_vec))
    if w_len < 2.0 or h_len < 2.0:
        return poly
    ux = top_vec / w_len
    uy = left_vec / h_len
    is_vertical = h_len > 1.8 * w_len
    char_h = min(w_len, h_len) if is_vertical else h_len
    pad_cross = max(4.0, min(14.0, char_h * 0.12))
    # Keep horizontal/along-line padding tight so adjacent words on the same line are not sliced into the crop.
    pad_along = max(2.0, min(5.0, char_h * 0.04))
    pad_x = pad_cross if is_vertical else pad_along
    pad_y = pad_along if is_vertical else pad_cross

    expanded = np.array(
        [
            tl - ux * pad_x - uy * pad_y,
            tr + ux * pad_x - uy * pad_y,
            br + ux * pad_x + uy * pad_y,
            bl - ux * pad_x + uy * pad_y,
        ],
        dtype=np.float32,
    )
    expanded[:, 0] = np.clip(expanded[:, 0], 0.0, float(max(0, img_w - 1)))
    expanded[:, 1] = np.clip(expanded[:, 1], 0.0, float(max(0, img_h - 1)))
    return [[float(p[0]), float(p[1])] for p in expanded]


def _extract_frame_pts_ms(item: "InventoryItem") -> int | None:
    meta = item.asset.metadata if isinstance(item.asset.metadata, dict) else {}
    raw_pts = meta.get("pts_ms")
    if isinstance(raw_pts, (int, float)):
        return int(round(raw_pts))
    loc = item.asset.location if isinstance(item.asset.location, dict) else {}
    raw_start = loc.get("start_ms")
    if isinstance(raw_start, (int, float)):
        return int(round(raw_start))
    for text in (item.asset.container_path or "", item.asset.path or "", item.absolute_path.name):
        m = _PTS_MS_RE.search(text)
        if m:
            return int(m.group(1))
    return None


def _find_proxy_frame_dimensions(
    work_root: Path,
    pts_ms: int,
    *,
    video_subdir_key: str | None = None,
) -> tuple[int, int] | None:
    """Locate the owning video's proxy_<pts_ms>ms.png under work/video_pipeline/<hash16>/."""
    if not video_subdir_key:
        return None
    vp_work = work_root / "video_pipeline" / video_subdir_key
    cand = vp_work / f"proxy_{int(pts_ms)}ms.png"
    if not cand.is_file():
        return None
    try:
        with Image.open(cand) as im:
            return int(im.width), int(im.height)
    except Exception:
        return None


def _safe_pts_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        val = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(val):
        return None
    return int(round(val))


def _extract_ocr_events_from_payload(
    payload: Any,
    *,
    frame_keys: set[str],
    basename: str,
    asset_id: str,
    parent_asset_id: str | None,
    frame_pts_ms: int | None,
    work_root: Path,
    video_subdir_key: str | None = None,
) -> tuple[list[dict[str, Any]], int | None]:
    """Parse precomputed OCR events from either `video_timeline.json` or `video_pipeline/workspace.json`."""
    if not isinstance(payload, dict):
        return [], frame_pts_ms

    resolved_pts = frame_pts_ms
    matched_events: list[dict[str, Any]] = []

    def _with_dimensions(ev: dict[str, Any], frame: dict[str, Any]) -> dict[str, Any]:
        result = deepcopy(ev)
        for dim_key in ("frame_width", "frame_height"):
            if dim_key not in result:
                dimension = frame.get(dim_key) or payload.get(dim_key)
                if dimension:
                    result[dim_key] = dimension
        return result

    def _entry_matches_frame(ev: dict[str, Any]) -> bool:
        for k in ("frame_path", "path", "frame_basename", "basename", "frame_asset_id", "frame_id"):
            val = ev.get(k)
            if isinstance(val, str) and (val in frame_keys or Path(val).name == basename):
                return True
        refs = ev.get("frame_refs")
        if isinstance(refs, list) and asset_id in refs:
            return True
        return False

    # Unwrap engine.py raw/video_pipeline/workspace.json envelope if present
    videos_list: list[Any] | None = None
    if isinstance(payload.get("result"), dict) and isinstance(payload["result"].get("raw"), dict):
        raw_v = payload["result"]["raw"].get("videos")
        if isinstance(raw_v, list):
            videos_list = raw_v
    elif isinstance(payload.get("raw"), dict) and isinstance(payload["raw"].get("videos"), list):
        videos_list = payload["raw"]["videos"]
    elif isinstance(payload.get("videos"), list):
        videos_list = payload["videos"]

    # Schema 1: video_pipeline.py `videos` -> `timeline_events`
    if videos_list is not None:
        if parent_asset_id:
            target_videos = [
                v for v in videos_list
                if isinstance(v, dict) and v.get("asset_id") == parent_asset_id
            ]
        elif len(videos_list) == 1 and isinstance(videos_list[0], dict):
            target_videos = [videos_list[0]]
        else:
            target_videos = []
        for vid in target_videos:
            t_events = vid.get("timeline_events")
            if not isinstance(t_events, list):
                continue
            if resolved_pts is None:
                for ev in t_events:
                    if (
                        isinstance(ev, dict)
                        and ev.get("source") == "representative_frame"
                        and asset_id in (ev.get("frame_refs") or [])
                    ):
                        parsed_pts = _safe_pts_int(ev.get("pts_ms"))
                        if parsed_pts is not None:
                            resolved_pts = parsed_pts
                            break
            for ev in t_events:
                if not isinstance(ev, dict):
                    continue
                if ev.get("source") != "ocr_frame":
                    continue
                ev_pts_int = _safe_pts_int(ev.get("pts_ms"))
                pts_match = (
                    resolved_pts is not None
                    and ev_pts_int is not None
                    and abs(ev_pts_int - int(resolved_pts)) <= 50
                )
                if _entry_matches_frame(ev) or pts_match:
                    ev_copy = deepcopy(ev)
                    has_bbox_norm = (
                        isinstance(ev_copy.get("bbox_norm"), (list, tuple))
                        and len(ev_copy["bbox_norm"]) == 4
                    )
                    has_frame_dims = (
                        isinstance(ev_copy.get("frame_width"), (int, float))
                        and ev_copy["frame_width"] > 0
                        and isinstance(ev_copy.get("frame_height"), (int, float))
                        and ev_copy["frame_height"] > 0
                    )
                    if not has_bbox_norm and not has_frame_dims:
                        proxy_dims = (
                            _find_proxy_frame_dimensions(
                                work_root,
                                ev_pts_int,
                                video_subdir_key=video_subdir_key,
                            )
                            if ev_pts_int is not None
                            else None
                        )
                        if proxy_dims is None:
                            # Cannot verify 480px proxy dimensions (e.g. cache-hit video_pipeline);
                            # do NOT misapply proxy coords 1:1 to full-res frame — let Scale 1 OCR run.
                            continue
                        ev_copy["frame_width"], ev_copy["frame_height"] = proxy_dims
                    matched_events.append(ev_copy)
        if matched_events:
            return matched_events, resolved_pts

    # Schema 2: `frames` dict or list
    frames_obj = payload.get("frames")
    if isinstance(frames_obj, dict):
        for fkey, fval in frames_obj.items():
            if not (fkey in frame_keys or Path(str(fkey)).name == basename):
                continue
            if isinstance(fval, list):
                for ev in fval:
                    if isinstance(ev, dict):
                        matched_events.append(_with_dimensions(ev, payload))
            elif isinstance(fval, dict):
                fval_pts = _safe_pts_int(fval.get("pts_ms"))
                if resolved_pts is None and fval_pts is not None:
                    resolved_pts = fval_pts
                evs = fval.get("ocr_events") or fval.get("events") or []
                for ev in evs:
                    if isinstance(ev, dict):
                        ev_copy = _with_dimensions(ev, fval)
                        if "pts_ms" not in ev_copy and fval_pts is not None:
                            ev_copy["pts_ms"] = fval_pts
                        matched_events.append(ev_copy)
        if matched_events:
            return matched_events, resolved_pts

    if isinstance(frames_obj, list):
        for fentry in frames_obj:
            if not isinstance(fentry, dict):
                continue
            f_pts_int = _safe_pts_int(fentry.get("pts_ms"))
            pts_match = (
                resolved_pts is not None
                and f_pts_int is not None
                and abs(f_pts_int - int(resolved_pts)) <= 50
            )
            if not (_entry_matches_frame(fentry) or pts_match):
                continue
            if resolved_pts is None and f_pts_int is not None:
                resolved_pts = f_pts_int
            evs = fentry.get("ocr_events") or fentry.get("events") or []
            for ev in evs:
                if isinstance(ev, dict):
                    ev_copy = _with_dimensions(ev, fentry)
                    if "pts_ms" not in ev_copy and f_pts_int is not None:
                        ev_copy["pts_ms"] = f_pts_int
                    matched_events.append(ev_copy)
        if matched_events:
            return matched_events, resolved_pts

    # Schema 3: top-level `ocr_events` or `timeline_events` list
    for list_key in ("ocr_events", "timeline_events"):
        ev_list = payload.get(list_key)
        if not isinstance(ev_list, list):
            continue
        for ev in ev_list:
            if not isinstance(ev, dict):
                continue
            src = ev.get("source")
            if src is not None and src != "ocr_frame":
                continue
            ev_pts_int = _safe_pts_int(ev.get("pts_ms"))
            ev_parent = ev.get("asset_id")
            parent_ok = (not ev_parent) or (not parent_asset_id) or (ev_parent == parent_asset_id)
            pts_match = (
                parent_ok
                and resolved_pts is not None
                and ev_pts_int is not None
                and abs(ev_pts_int - int(resolved_pts)) <= 50
            )
            if _entry_matches_frame(ev) or pts_match:
                matched_events.append(deepcopy(ev))
        if matched_events:
            return matched_events, resolved_pts

    # Schema 4: top-level dict directly keyed by frame path / basename / asset_id
    for k, val in payload.items():
        if not (k in frame_keys or Path(str(k)).name == basename):
            continue
        if isinstance(val, list):
            for ev in val:
                if isinstance(ev, dict):
                    matched_events.append(_with_dimensions(ev, payload))
        elif isinstance(val, dict):
            val_pts = _safe_pts_int(val.get("pts_ms"))
            if resolved_pts is None and val_pts is not None:
                resolved_pts = val_pts
            evs = val.get("ocr_events") or val.get("events") or []
            for ev in evs:
                if isinstance(ev, dict):
                    ev_copy = _with_dimensions(ev, val)
                    if "pts_ms" not in ev_copy and val_pts is not None:
                        ev_copy["pts_ms"] = val_pts
                    matched_events.append(ev_copy)

    if matched_events and resolved_pts is None:
        for ev in matched_events:
            if ev.get("pts_ms") is not None:
                resolved_pts = int(round(float(ev["pts_ms"])))
                break
    return matched_events, resolved_pts


def _pkg_version_safe(pkg_name: str, fallback: str = "installed") -> str:
    try:
        return importlib_metadata.version(pkg_name)
    except importlib_metadata.PackageNotFoundError:
        return fallback


class ScreenFontInspectionDetector(Detector):
    """B-line pure-CPU screen/artistic text font detector with full-region crop evidence & multi-char voting."""

    def __init__(
        self,
        *,
        font_db_dir: Path | None = None,
        font_corpus_dirs: list[Path] | None = None,
        catalog: FontCatalog | None = None,
        local_font_index: LocalFontIndex | None = None,
        matcher: ScreenFontMatcher | None = None,
        ocr_engine_factory: Callable[..., Any] | None = None,
        use_system_commercial_anchors: bool = False,
        system_anchor_checker: SystemCommercialNegativeAnchorChecker | None = None,
        enable_fontdna: bool = False,
        fontdna_model_path: Path | None = None,
    ) -> None:
        self.catalog = catalog or FontCatalog.load_builtin()
        self.local_index = local_font_index or LocalFontIndex.load(
            cache_dir=font_db_dir,
            extra_corpus_dirs=font_corpus_dirs,
            catalog=self.catalog,
        )
        self._custom_matcher = matcher
        self._renderable_fonts = self.local_index.renderable_fonts()
        self._renderable_by_fid: dict[str, list[dict[str, Any]]] = {}
        for ent in self._renderable_fonts:
            fid_k = _entry_font_id(ent)
            self._renderable_by_fid.setdefault(fid_k, []).append(ent)
        self.matcher: ScreenFontMatcher = (
            matcher if matcher is not None else LocalFreeFontGlyphMatcher(
                self.local_index, renderable_fonts=self._renderable_fonts,
            )
        )
        self._ocr_engine_factory = ocr_engine_factory

        self.use_system_commercial_anchors = bool(use_system_commercial_anchors or system_anchor_checker is not None)
        if system_anchor_checker is not None:
            self._system_anchor_checker: SystemCommercialNegativeAnchorChecker | None = system_anchor_checker
        elif self.use_system_commercial_anchors:
            excluded_shas = frozenset(
                str(e.get("sha256") or "").lower()
                for e in self._renderable_fonts
                if e.get("sha256")
            )
            self._system_anchor_checker = SystemCommercialNegativeAnchorChecker(
                excluded_sha256s=excluded_shas,
            )
        else:
            self._system_anchor_checker = None

        self.enable_fontdna = bool(enable_fontdna)
        resolved_dna_path = find_local_fontdna_model(fontdna_model_path) if self.enable_fontdna else None
        self._fontdna_reranker: FontDNAReranker | None = (
            FontDNAReranker(resolved_dna_path) if resolved_dna_path is not None else None
        )

        ocr_fp = _rapidocr_capability_fingerprint()
        cfg: dict[str, Any] = {
            "catalog_version": self.catalog.catalog_version,
            "local_index_fingerprint": self.local_index.fingerprint(),
            "rapidocr_models_digest": ocr_fp.get("models_digest"),
            "rules_version": SCREEN_FONT_RULES_VERSION,
        }
        if self._system_anchor_checker is not None:
            cfg["system_commercial_anchors_fingerprint"] = self._system_anchor_checker.fingerprint()
        if self._fontdna_reranker is not None:
            cfg["fontdna_model_digest"] = self._fontdna_reranker.model_digest()
        super().__init__(
            detector_id="screen_font_inspect",
            version=__version__,
            supported_kinds={"image"},
            scope="workspace",
            requires_network=False,
            context_sensitive=False,
            config=cfg,
            rules_version=SCREEN_FONT_RULES_VERSION,
        )

    def check_available(self) -> AvailabilityResult:
        missing_mods: list[str] = []
        for mod_name in (
            "PIL.Image",
            "PIL.ImageFont",
            "cv2",
            "numpy",
            "skimage.metrics",
            "fontTools.ttLib",
        ):
            try:
                importlib.import_module(mod_name)
            except Exception:
                missing_mods.append(mod_name)
        if missing_mods:
            return AvailabilityResult(
                available=False,
                reason=f"Required pure-CPU vision dependencies missing: {', '.join(missing_mods)}",
            )

        mod_name, paths, reason = _find_local_rapidocr_models()
        if not mod_name or not paths:
            return AvailabilityResult(
                available=False,
                reason=f"Local RapidOCR ONNX models unavailable ({reason or 'missing'})",
            )

        fp = _rapidocr_capability_fingerprint()
        return AvailabilityResult(
            available=True,
            reason="Pure-CPU screen/artistic font inspector ready (local RapidOCR ONNX + Pillow FreeType + OpenCV + scikit-image)",
            detected_version=__version__,
            build_info={
                "rapidocr_engine": mod_name,
                "rapidocr_models_digest": fp.get("models_digest"),
                "renderable_free_fonts": len(self._renderable_fonts),
            },
        )

    def components(self) -> list[ComponentRecord]:
        cv2_ver = _pkg_version_safe("opencv-python", "")
        if not cv2_ver:
            cv2_ver = _pkg_version_safe("opencv-python-headless", getattr(cv2, "__version__", "installed"))
        records = [
            ComponentRecord(
                name="rights-precheck-screen-font-inspector",
                version=__version__,
                role="detector",
                code_license="project-internal",
                commercial_status="verified",
                notes="纯 CPU 多尺度 RapidOCR 定位、边缘外扩完整截图留证、防拆偏旁 DP 单字切分与本地免费商用字体动态渲染多字投票；零 GPU、零 PyTorch、零非商用权重",
            ),
            ComponentRecord(
                name="rapidocr_onnxruntime",
                version=_pkg_version_safe("rapidocr-onnxruntime"),
                role="model",
                code_license="Apache-2.0",
                asset_license="Apache-2.0",
                source_url="https://github.com/RapidAI/RapidOCR",
                commercial_status="verified",
                notes="纯 CPU 本地 PP-OCRv4 ONNX 推理，禁止自动外网下载模型",
            ),
            ComponentRecord(
                name="Pillow",
                version=_pkg_version_safe("Pillow"),
                role="tool",
                code_license="MIT-CMU",
                source_url="https://github.com/python-pillow/Pillow",
                commercial_status="verified",
                notes="内置 FreeType 用于离线渲染本地免费商用字体比对样本",
            ),
            ComponentRecord(
                name="opencv-python",
                version=cv2_ver,
                role="tool",
                code_license="Apache-2.0",
                source_url="https://github.com/opencv/opencv-python",
                commercial_status="verified",
                notes="纯 CPU 图像预处理、透视拉平、双极性二值化与 Chamfer 距离变换",
            ),
        ]
        try:
            sk_ver = importlib_metadata.version("scikit-image")
            records.append(
                ComponentRecord(
                    name="scikit-image",
                    version=sk_ver,
                    role="tool",
                    code_license="BSD-3-Clause",
                    source_url="https://scikit-image.org/",
                    commercial_status="verified",
                    notes="用于 64x64 精排阶段结构相似度（SSIM）计算",
                )
            )
        except importlib_metadata.PackageNotFoundError:
            pass
        if self._fontdna_reranker is not None:
            records.append(
                ComponentRecord(
                    name="ClosedBrain/FontDNA-V2",
                    version=f"onnx-{self._fontdna_reranker.model_digest()}",
                    role="model",
                    code_license="MIT",
                    source_url="https://huggingface.co/ClosedBrain/FontDNA-V2",
                    commercial_status="review_required",
                    notes="显式可选离线 ONNX 近分重排模型（MIT 模型卡，训练字体集未完整披露）；仅作近分排序辅助，不抬高几何分数或放宽低风险门槛",
                )
            )
        return records

    @staticmethod
    def _load_video_timeline_for_item(
        item: "InventoryItem",
        run_ctx: RunContext,
        json_cache: dict[Path, Any],
    ) -> tuple[list[dict[str, Any]], int | None]:
        frame_pts = _extract_frame_pts_ms(item)
        asset = item.asset
        basename = item.absolute_path.name
        frame_keys = {
            asset.asset_id,
            asset.path,
            str(item.absolute_path),
            item.absolute_path.as_posix(),
            basename,
        }
        work_parent = run_ctx.work_dir.parent
        candidates = [
            work_parent / "video_pipeline" / "video_timeline.json",
            work_parent / "raw" / "video_pipeline" / "video_timeline.json",
            work_parent.parent / "raw" / "video_pipeline" / "video_timeline.json",
            work_parent.parent / "raw" / "video_pipeline" / "workspace.json",
            work_parent / "raw" / "video_pipeline" / "workspace.json",
        ]

        parent_dir_name = item.absolute_path.parent.name
        video_subdir_key = parent_dir_name[:16] if parent_dir_name else None

        resolved_pts = frame_pts
        for cand_path in candidates:
            if cand_path not in json_cache:
                if cand_path.is_file():
                    try:
                        json_cache[cand_path] = json.loads(cand_path.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError, ValueError):
                        json_cache[cand_path] = None
                else:
                    json_cache[cand_path] = None
            payload = json_cache[cand_path]
            if payload is None:
                continue
            events, pts = _extract_ocr_events_from_payload(
                payload,
                frame_keys=frame_keys,
                basename=basename,
                asset_id=asset.asset_id,
                parent_asset_id=asset.parent_asset_id,
                frame_pts_ms=resolved_pts,
                work_root=work_parent,
                video_subdir_key=video_subdir_key,
            )
            if pts is not None:
                resolved_pts = pts
            if events:
                return events, resolved_pts
        return [], resolved_pts

    def workspace_cache_inputs(
        self, items: list["InventoryItem"], run_ctx: RunContext,
    ) -> str | None:
        timelines: dict[Path, Any] = {}
        inputs: list[tuple[str, Any]] = []
        for item in items:
            if not item.asset.parent_asset_id:
                continue
            try:
                loaded = self._load_video_timeline_for_item(item, run_ctx, timelines)
            except Exception as exc:
                loaded = {"error": f"{type(exc).__name__}: {exc}"}
            inputs.append((item.asset.asset_id, loaded))
        if not inputs:
            return None
        return hashlib.sha256(json.dumps(inputs, sort_keys=True, default=str).encode("utf-8")).hexdigest()

    def _inspect_single_image(
        self,
        item: "InventoryItem",
        run_ctx: RunContext,
        *,
        crops_dir: Path,
        has_local_corpus: bool,
        timeline_json_cache: dict[Path, Any],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        asset = item.asset
        original_bgr = _decode_image_bgr(item.absolute_path)
        image_bgr, scale_to_orig = _resize_detection_canvas(original_bgr, 2400)

        img_h, img_w = image_bgr.shape[:2]
        orig_h, orig_w = original_bgr.shape[:2]
        scale_x, scale_y = orig_w / img_w, orig_h / img_h
        report_dir = run_ctx.run_dir or run_ctx.work_dir
        precomputed_ocr: list[dict[str, Any]] | None = None
        video_pts_ms: int | None = None
        if asset.parent_asset_id:
            loaded_events, video_pts_ms = self._load_video_timeline_for_item(
                item, run_ctx, timeline_json_cache
            )
            if loaded_events:
                precomputed_ocr = loaded_events
                for event in precomputed_ocr:
                    event.setdefault("frame_width", orig_w)
                    event.setdefault("frame_height", orig_h)

        regions = detect_text_regions_multiscale(
            image_bgr,
            ocr_engine_factory=self._ocr_engine_factory,
            precomputed_ocr=precomputed_ocr,
        )

        asset_stem = asset.asset_id[6:] if asset.asset_id.startswith("asset_") else asset.asset_id
        asset_short = re.sub(r"[^A-Za-z0-9_-]", "_", asset_stem)[:16] or "img"

        region_crops_map: dict[int, list[ExtractedCharCrop]] = {}
        region_line_grays: dict[int, tuple[np.ndarray, str]] = {}
        raw_region_records: list[dict[str, Any]] = []
        full_bboxes: list[list[float]] = []

        for r_idx, region in enumerate(regions):
            crop_bgr, crop_box = expand_and_crop_region(image_bgr, region.poly)
            x1, y1, x2, y2 = crop_box
            full_box = [
                math.floor(x1 * scale_x), math.floor(y1 * scale_y),
                min(orig_w, math.ceil(x2 * scale_x)), min(orig_h, math.ceil(y2 * scale_y)),
            ]
            fx1, fy1, fx2, fy2 = full_box
            region.crop_path = _save_crop_png(
                crops_dir, asset_short, original_bgr[fy1:fy2, fx1:fx2], report_dir
            )
            full_bbox = [
                v * scale for v, scale in zip(region.bbox, (scale_x, scale_y, scale_x, scale_y))
            ]
            full_bboxes.append(full_bbox)

            art_diag: dict[str, Any] = {}
            art_flag, art_reasons, _cleaned_mask = analyze_artistic_effects(
                crop_bgr,
                rec_failed=region.rec_failed,
                ocr_conf=region.ocr_conf,
                diagnostics=art_diag,
            )
            if art_flag:
                region.artistic_text_detected = True
            for rsn in art_reasons:
                if rsn not in region.artistic_reasons:
                    region.artistic_reasons.append(rsn)

            extracted_chars: list[ExtractedCharCrop] = []
            if (not region.rec_failed) and region.text.strip():
                if region.scale == "single_char_direct":
                    line_bgr = crop_bgr
                else:
                    padded_poly = _pad_quad_for_rectification(region.poly, img_w, img_h)
                    line_bgr = rectify_text_line(image_bgr, padded_poly)
                if art_flag:
                    base_line_mask, _ = extract_dual_polarity_mask(line_bgr)
                    core_line_mask = _maybe_strip_mild_outline_lab(line_bgr, base_line_mask)
                    if (
                        cv2.countNonZero(core_line_mask) >= 30
                        and not np.array_equal(core_line_mask, base_line_mask)
                    ):
                        core_gray = np.where(core_line_mask > 0, 20, 250).astype(np.uint8)
                        line_bgr = cv2.cvtColor(core_gray, cv2.COLOR_GRAY2BGR)
                extracted_chars = segment_line_into_chars(
                    line_bgr,
                    region.text,
                    word_boxes=region.word_boxes,
                    region_index=r_idx,
                )
                if self._fontdna_reranker is not None and region.text.strip():
                    l_mask, _ = extract_dual_polarity_mask(line_bgr)
                    l_gray = cv2.cvtColor(line_bgr, cv2.COLOR_BGR2GRAY)
                    ly, lx = np.where(l_mask > 0)
                    if ly.size > 0:
                        gy0, gy1 = max(0, int(ly.min()) - 4), min(l_gray.shape[0], int(ly.max()) + 5)
                        gx0, gx1 = max(0, int(lx.min()) - 6), min(l_gray.shape[1], int(lx.max()) + 7)
                        sg = l_gray[gy0:gy1, gx0:gx1]
                        sm = l_mask[gy0:gy1, gx0:gx1] > 0
                        fg_m = float(np.mean(sg[sm])) if np.any(sm) else 0.0
                        bg_m = float(np.mean(sg[~sm])) if np.any(~sm) else 255.0
                        if fg_m > bg_m:
                            sg = 255 - sg
                        region_line_grays[r_idx] = (sg, region.text.strip()[:24])
            region_crops_map[r_idx] = extracted_chars
            raw_region_records.append(
                {
                    "region_index": r_idx,
                    "bbox": [round(float(v), 1) for v in full_bbox],
                    "crop_box": full_box,
                    "text": region.text,
                    "ocr_conf": round(float(region.ocr_conf), 4),
                    "scale": region.scale,
                    "crop_path": region.crop_path,
                    "artistic_text_detected": region.artistic_text_detected,
                    "artistic_reasons": list(region.artistic_reasons),
                    "artistic_diagnostics": art_diag,
                    "rec_failed": region.rec_failed,
                    "char_crop_count": len(extracted_chars),
                }
            )

        # Cluster recognized regions and rec_failed artistic regions separately so
        # unrecognized artistic text is never silently swallowed by normal text.
        region_to_idx = {id(r): idx for idx, r in enumerate(regions)}
        rec_regions = [r for r in regions if not r.rec_failed]
        failed_regions = [r for r in regions if r.rec_failed]

        all_clusters: list[tuple[str, list[DetectedTextRegion]]] = []
        for cid, members in cluster_regions_by_style(rec_regions).items():
            all_clusters.append((cid, members))
        for idx_f, (_cid, members) in enumerate(cluster_regions_by_style(failed_regions).items()):
            all_clusters.append((f"artistic_{idx_f}", members))

        cluster_summaries: list[dict[str, Any]] = []
        asset_findings: list[dict[str, Any]] = []
        for cluster_id, members in all_clusters:
            cluster_crops: list[ExtractedCharCrop] = []
            for reg in members:
                r_idx = region_to_idx[id(reg)]
                cluster_crops.extend(region_crops_map.get(r_idx, []))

            selected_crops = select_discriminative_chars(cluster_crops, max_chars=10)
            char_crop_paths: list[str] = []
            for ch_crop in selected_crops[:3]:
                char_img = cv2.copyMakeBorder(
                    255 - ch_crop.glyph_mask,
                    4,
                    4,
                    4,
                    4,
                    cv2.BORDER_CONSTANT,
                    value=255,
                )
                rel_ch = _save_crop_png(crops_dir, asset_short, char_img, report_dir)
                if rel_ch is not None:
                    ch_crop.crop_path = rel_ch
                    char_crop_paths.append(rel_ch)

            cluster_artistic = any(r.artistic_text_detected for r in members)
            cluster_rec_failed = all(r.rec_failed for r in members)
            cluster_artistic_reasons: list[str] = []
            for r in members:
                for rsn in r.artistic_reasons:
                    if rsn not in cluster_artistic_reasons:
                        cluster_artistic_reasons.append(rsn)

            if selected_crops and has_local_corpus and not cluster_rec_failed:
                match_result = self.matcher.match_crops(selected_crops, top_k=5)
            else:
                match_result = {
                    "matched_chars": 0,
                    "total_chars_attempted": len(selected_crops),
                    "distinct_fonts_compared": 0,
                    "top1_score": None,
                    "top2_score": None,
                    "margin": None,
                    "consensus_ratio": 0.0,
                    "top_candidates": [],
                }

            fontdna_rerank_info: dict[str, Any] | None = None
            if (
                self._fontdna_reranker is not None
                and has_local_corpus
                and not cluster_rec_failed
                and match_result.get("top_candidates")
            ):
                cl_grays = [
                    region_line_grays[region_to_idx[id(reg)]]
                    for reg in members
                    if region_to_idx[id(reg)] in region_line_grays
                ]
                if cl_grays:
                    fontdna_rerank_info = self._fontdna_reranker.tie_break_rerank(
                        match_result,
                        query_line_grays=cl_grays,
                        renderable_by_fid=self._renderable_by_fid,
                        get_font_fn=_get_cached_freetype_font,
                        get_weights_fn=_get_font_variation_weights,
                    )

            commercial_anchor_hit: dict[str, Any] | None = None
            if (
                self._system_anchor_checker is not None
                and has_local_corpus
                and selected_crops
                and not cluster_rec_failed
            ):
                is_cjk_cluster = any(_is_cjk_char(c.char) for c in selected_crops)
                commercial_anchor_hit = self._system_anchor_checker.check_crops(
                    selected_crops,
                    free_top1_score=match_result.get("top1_score"),
                    is_cjk=is_cjk_cluster,
                    render_char_fn=render_char_glyph_mask,
                    build_coarse_fn=_build_coarse_features,
                    build_fine_fn=_build_fine_features,
                    coarse_sim_fn=_coarse_similarity,
                    fine_sim_fn=_fine_similarity,
                    aggregate_fn=_aggregate_char_scores,
                    ssim_fn=_get_ssim_func(),
                )

            method = (
                "screen_artistic_text_detected"
                if (cluster_artistic and (cluster_rec_failed or not selected_crops))
                else "screen_font_glyph_match"
            )

            crop_paths: list[str] = []
            for r in members:
                if r.crop_path and r.crop_path not in crop_paths:
                    crop_paths.append(r.crop_path)
            for cp in char_crop_paths:
                if cp not in crop_paths:
                    crop_paths.append(cp)

            ocr_text_sample = " | ".join(
                r.text.strip() for r in members if r.text.strip()
            )[:160]

            cluster_pts_ms = video_pts_ms
            for r in members:
                meta_pts = r.source_meta.get("pts_ms")
                if isinstance(meta_pts, (int, float)):
                    cluster_pts_ms = int(round(meta_pts))
                    break

            member_boxes = [full_bboxes[region_to_idx[id(r)]] for r in members]
            bx1 = round(min(box[0] for box in member_boxes), 1)
            by1 = round(min(box[1] for box in member_boxes), 1)
            bx2 = round(max(box[2] for box in member_boxes), 1)
            by2 = round(max(box[3] for box in member_boxes), 1)
            location: dict[str, Any] = {"bbox": [bx1, by1, bx2, by2]}
            if cluster_pts_ms is not None:
                location["pts_ms"] = cluster_pts_ms

            top_candidates = list(match_result.get("top_candidates") or [])
            top1 = top_candidates[0] if top_candidates else None
            candidate: dict[str, Any] = (
                {
                    "title": top1.get("display_name") or top1.get("family"),
                    "font_id": top1.get("font_id"),
                    "source_url": top1.get("source_url") or None,
                    "license_category": top1.get("license_category"),
                }
                if isinstance(top1, dict)
                else {
                    "title": None,
                    "author": None,
                    "version": None,
                    "source_url": None,
                    "landing_page": None,
                }
            )
            license_info: dict[str, Any] = {
                "declared": None,
                "detected": None,
                "concluded": None,
                "license_url": (top1.get("source_url") or None) if isinstance(top1, dict) else None,
                "conditions": [],
                "scope_checked": False,
            }
            evidence: dict[str, Any] = {
                "raw_score": match_result.get("top1_score"),
                "candidate_reference_license": top1.get("license_spdx") if isinstance(top1, dict) else None,
                "candidate_reference_name": candidate.get("title"),
                "calibrated_confidence": None,
                "style_cluster_id": cluster_id,
                "region_count": len(members),
                "ocr_text_sample": ocr_text_sample,
                "selected_chars": [c.char for c in selected_crops],
                "matched_chars": match_result.get("matched_chars", 0),
                "coverage_ratio": match_result.get("coverage_ratio"),
                "cjk_total": match_result.get("cjk_total", 0),
                "latin_total": match_result.get("latin_total", 0),
                "total_chars_attempted": match_result.get("total_chars_attempted", 0),
                "distinct_fonts_compared": match_result.get("distinct_fonts_compared", 0),
                "same_script_fonts_compared": match_result.get("same_script_fonts_compared"),
                "top1_score": match_result.get("top1_score"),
                "top2_score": match_result.get("top2_score"),
                "margin": match_result.get("margin"),
                "equivalent_siblings": list(match_result.get("equivalent_siblings") or []),
                "consensus_ratio": match_result.get("consensus_ratio", 0.0),
                "top_candidates": top_candidates,
                "artistic_text_detected": cluster_artistic,
                "artistic_reasons": cluster_artistic_reasons,
                "rec_failed": cluster_rec_failed,
                "has_local_corpus": has_local_corpus,
                "crop_paths": crop_paths,
                "reused_video_timeline": bool(precomputed_ocr),
            }
            if fontdna_rerank_info is not None:
                evidence["fontdna_rerank"] = fontdna_rerank_info
            if commercial_anchor_hit is not None:
                evidence["commercial_negative_anchor"] = commercial_anchor_hit
            if cluster_pts_ms is not None:
                evidence["video_pts_ms"] = cluster_pts_ms

            asset_findings.append(
                {
                    "method": method,
                    "status": "needs_information",
                    "risk": "medium",
                    "location": location,
                    "candidate": candidate,
                    "license": license_info,
                    "evidence": evidence,
                    "coverage": {
                        "database": (
                            "local-free-font-glyph-matcher"
                            if has_local_corpus
                            else "screen-ocr-crop-only"
                        ),
                        "limitations": [
                            "画面字形比对仅基于本地已同步/挂载的免费商用字体动态渲染候选，不替代原始字库文件 SHA-256 核验",
                            "重度艺术字、单字或极少字符样本、低分或低分差匹配一律默认存疑并保留完整截图供人工复核",
                        ],
                    },
                }
            )
            cluster_summaries.append(
                {
                    "cluster_id": cluster_id,
                    "method": method,
                    "region_count": len(members),
                    "selected_chars": [c.char for c in selected_crops],
                    "top1_score": match_result.get("top1_score"),
                    "margin": match_result.get("margin"),
                    "consensus_ratio": match_result.get("consensus_ratio"),
                    "artistic_text_detected": cluster_artistic,
                    "crop_paths": crop_paths,
                }
            )

        raw_record = {
            "asset_id": asset.asset_id,
            "path": asset.path,
            "image_size": [orig_w, orig_h],
            "detection_image_size": [img_w, img_h],
            "scale_to_orig": round(float(scale_to_orig), 4),
            "reused_video_timeline": bool(precomputed_ocr),
            "video_pts_ms": video_pts_ms,
            "region_count": len(regions),
            "regions": raw_region_records,
            "clusters": cluster_summaries,
        }
        return raw_record, asset_findings

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        raw_images: list[dict[str, Any]] = []
        failed_asset_ids: list[str] = []
        errors: list[dict[str, Any]] = []
        timeline_json_cache: dict[Path, Any] = {}

        has_local_corpus = bool(self._renderable_fonts) or self._custom_matcher is not None
        # The engine already namespaces derived_dir by detector ID.
        crops_dir = (run_ctx.derived_dir or run_ctx.work_dir) / "crops"

        for item in items:
            asset = item.asset
            if item.absolute_path.suffix.lower() == ".svg" or asset.mime == "image/svg+xml":
                raw_images.append(
                    {
                        "asset_id": asset.asset_id,
                        "path": asset.path,
                        "skipped_reason": "vector_svg_not_raster",
                    }
                )
                continue

            try:
                raw_record, asset_findings = self._inspect_single_image(
                    item,
                    run_ctx,
                    crops_dir=crops_dir,
                    has_local_corpus=has_local_corpus,
                    timeline_json_cache=timeline_json_cache,
                )
            except Exception as exc:
                failed_asset_ids.append(asset.asset_id)
                err_code = (
                    "screen_font_image_load_failed"
                    if isinstance(exc, (FileNotFoundError, ValueError, OSError))
                    else "screen_font_inspect_failed"
                )
                errors.append(
                    {
                        "code": err_code,
                        "path": asset.path,
                        "message": f"画面字体检测失败: {exc}",
                        "retryable": True,
                    }
                )
                findings_by_asset.setdefault(asset.asset_id, []).append(
                    {
                        "method": "screen_font_inspect_error",
                        "status": "not_detectable",
                        "risk": "not_assessable",
                        "_skip_policy": True,
                        "evidence": {"failure_reason": str(exc)},
                        "missing_evidence": [f"画面字体检测失败: {exc}"],
                        "recommendations": [
                            "请检查图像文件完整性或人工核验画面文字及商业字库授权"
                        ],
                    }
                )
                continue

            raw_images.append(raw_record)
            if asset_findings:
                findings_by_asset.setdefault(asset.asset_id, []).extend(asset_findings)

        return WorkspaceDetectorResult(
            raw={
                "has_local_corpus": has_local_corpus,
                "renderable_free_fonts": len(self._renderable_fonts),
                "images": raw_images,
            },
            findings_by_asset=findings_by_asset,
            failed_asset_ids=sorted(set(failed_asset_ids)),
            errors=errors,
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

                ev = template.get("evidence", {}) if isinstance(template.get("evidence"), dict) else {}
                match_result = {
                    "matched_chars": ev.get("matched_chars", 0),
                    "total_chars_attempted": ev.get("total_chars_attempted", 0),
                    "cjk_total": ev.get("cjk_total", 0),
                    "latin_total": ev.get("latin_total", 0),
                    "distinct_fonts_compared": ev.get("distinct_fonts_compared", 0),
                    "same_script_fonts_compared": ev.get("same_script_fonts_compared"),
                    "top1_score": ev.get("top1_score"),
                    "top2_score": ev.get("top2_score"),
                    "margin": ev.get("margin"),
                    "consensus_ratio": ev.get("consensus_ratio", 0.0),
                    "top_candidates": ev.get("top_candidates") or [],
                }
                commercial_anchor = (
                    ev.get("commercial_negative_anchor")
                    if isinstance(ev.get("commercial_negative_anchor"), dict)
                    else None
                )
                status, risk, conditions, missing_evidence, recommendations = (
                    evaluate_screen_font_cluster(
                        match_result,
                        artistic_text_detected=bool(ev.get("artistic_text_detected")),
                        rec_failed=bool(ev.get("rec_failed")),
                        has_local_corpus=bool(ev.get("has_local_corpus")),
                        usage=usage,
                        commercial_negative_anchor=commercial_anchor,
                    )
                )
                template["status"] = status
                template["risk"] = risk
                lic = template.setdefault(
                    "license",
                    {
                        "declared": None,
                        "detected": None,
                        "concluded": None,
                        "license_url": None,
                        "conditions": [],
                        "scope_checked": False,
                    },
                )
                if (
                    commercial_anchor is not None
                    and commercial_anchor.get("verdict_kind") == "commercial_strong_hit"
                ):
                    template["candidate"] = {
                        "title": commercial_anchor.get("display_name"),
                        "author": commercial_anchor.get("foundry"),
                        "font_id": commercial_anchor.get("anchor_id"),
                        "license_category": "commercial_system_reference",
                        "source_url": None,
                        "landing_page": None,
                    }
                    ev["candidate_reference_name"] = commercial_anchor.get("display_name")
                    ev["candidate_reference_license"] = None
                    lic["detected"] = None
                    lic["license_url"] = None
                elif status != "candidate_match":
                    template["candidate"] = {
                        "title": None,
                        "author": None,
                        "version": None,
                        "source_url": None,
                        "landing_page": None,
                    }
                    lic["detected"] = None
                    lic["license_url"] = None
                lic["conditions"] = conditions
                template["missing_evidence"] = missing_evidence
                template["recommendations"] = recommendations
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
