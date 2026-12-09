from __future__ import annotations

import importlib
from pathlib import Path
import re
import threading
from typing import Any

# ---------------------------------------------------------------------------
# Tier 1: Commercial stock-photo & design-template agencies
# ---------------------------------------------------------------------------
# - _STRONG_WATERMARK_PATTERNS: unique agency brands/domains that are never ordinary photo text.
# - _CONTEXTUAL_WATERMARK_PATTERNS: short tokens (e.g. "vcg", "veer", "ic photo") that require
#   repetition (>=2 hits across the image) or stock-id/copyright co-occurrence.
_STRONG_WATERMARK_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("vcg", "视觉中国 (VCG)", re.compile(r"(?:视觉中国|vcg\s*\.\s*com|visual\s*china\s*group)", re.IGNORECASE)),
    ("shutterstock", "Shutterstock", re.compile(r"shutter\s*st[o0]ck(?:\s*\.\s*com)?", re.IGNORECASE)),
    ("gettyimages", "Getty Images", re.compile(r"getty\s*images?(?:\s*\.\s*com)?", re.IGNORECASE)),
    ("istock", "iStock (Getty Images)", re.compile(r"\bi\s*st[o0]ck(?:photo)?(?:\s*by\s*getty|\s*\.\s*com)?\b", re.IGNORECASE)),
    ("123rf", "123RF", re.compile(r"\b123\s*rf(?:\s*\.\s*com)?\b", re.IGNORECASE)),
    ("alamy", "Alamy Stock Photo", re.compile(r"\balamy(?:\s*stock\s*photo|\s*\.\s*com)?\b", re.IGNORECASE)),
    ("adobe_stock", "Adobe Stock", re.compile(r"adobe\s*st[o0]ck", re.IGNORECASE)),
    ("dreamstime", "Dreamstime", re.compile(r"dreams\s*time(?:\s*\.\s*com)?", re.IGNORECASE)),
    ("depositphotos", "Depositphotos", re.compile(r"deposit\s*photos?(?:\s*\.\s*com)?", re.IGNORECASE)),
    ("58pic", "千图网 (58pic)", re.compile(r"(?:千图网|58\s*pic(?:\s*\.\s*com)?)", re.IGNORECASE)),
    ("699pic", "摄图网 (699pic)", re.compile(r"(?:摄图网|699\s*pic(?:\s*\.\s*com)?)", re.IGNORECASE)),
    ("ibaotu", "包图网 (ibaotu)", re.compile(r"(?:包图网|ibaotu(?:\s*\.\s*com)?)", re.IGNORECASE)),
    ("nipic", "昵图网 (nipic)", re.compile(r"(?:昵图网|nipic(?:\s*\.\s*com)?)", re.IGNORECASE)),
    ("hellorf", "站酷海洛 (HelloRF)", re.compile(r"(?:站酷海洛|hellorf(?:\s*\.\s*com)?)", re.IGNORECASE)),
    ("tuchong", "图虫创意 (Tuchong)", re.compile(r"(?:图虫创意|tuchong(?:\s*\.\s*com)?)", re.IGNORECASE)),
    ("quanjing", "全景视觉 (Quanjing)", re.compile(r"(?:全景视觉|quanjing(?:\s*\.\s*com)?)", re.IGNORECASE)),
    ("ruijing", "锐景创意 (VCG/Ruijing)", re.compile(r"锐景创意", re.IGNORECASE)),
    ("dongfang_ic", "东方IC (IC Photo)", re.compile(r"(?:东方\s*ic|ic\s*photo\s*\.\s*cn)", re.IGNORECASE)),
    ("ooopic", "我图网 (ooopic)", re.compile(r"(?:我图网|ooopic(?:\s*\.\s*com)?)", re.IGNORECASE)),
    ("588ku", "千库网 (588ku)", re.compile(r"(?:千库网|588\s*ku(?:\s*\.\s*com)?)", re.IGNORECASE)),
    ("veer", "Veer 图库", re.compile(r"(?:veer\s*图库|veer\s*\.\s*com)", re.IGNORECASE)),
    ("huaban_meisu", "花瓣美素 (Meisu)", re.compile(r"(?:花瓣美素|meisupic(?:\s*\.\s*com)?)", re.IGNORECASE)),
    ("gaoding", "稿定设计 (Gaoding)", re.compile(r"(?:稿定设计|gaoding\s*\.\s*com)", re.IGNORECASE)),
    ("chuangkit", "创客贴 (Chuangkit)", re.compile(r"(?:创客贴|chuangkit\s*\.\s*com)", re.IGNORECASE)),
    ("818ps", "图怪兽 (818ps)", re.compile(r"(?:图怪兽|818ps\s*\.\s*com)", re.IGNORECASE)),
    ("freepik", "Freepik", re.compile(r"freepik\s*\.\s*com", re.IGNORECASE)),
    ("bigstock", "Bigstock", re.compile(r"big\s*st[o0]ck(?:photo)?(?:\s*\.\s*com)?", re.IGNORECASE)),
    ("canstockphoto", "Can Stock Photo", re.compile(r"can\s*st[o0]ck\s*photo", re.IGNORECASE)),
    ("pond5", "Pond5", re.compile(r"\bpond\s*5(?:\s*\.\s*com)?\b", re.IGNORECASE)),
    ("vecteezy", "Vecteezy", re.compile(r"vecteezy(?:\s*\.\s*com)?", re.IGNORECASE)),
    ("envato", "Envato Elements", re.compile(r"envato\s*elements", re.IGNORECASE)),
    ("storyblocks", "Storyblocks", re.compile(r"storyblocks(?:\s*\.\s*com)?", re.IGNORECASE)),
    ("agefotostock", "agefotostock", re.compile(r"age\s*foto\s*st[o0]ck", re.IGNORECASE)),
    ("bridgeman", "Bridgeman Images", re.compile(r"bridgeman\s*images", re.IGNORECASE)),
    ("corbis", "Corbis Images", re.compile(r"corbis\s*images?", re.IGNORECASE)),
    ("sipa", "Sipa Photo", re.compile(r"(?:sipa\s*(?:usa|photo)|希帕中国)", re.IGNORECASE)),
    ("stocksy", "Stocksy", re.compile(r"\bstocksy(?:\s*\.\s*com)?\b", re.IGNORECASE)),
    ("eyeem", "EyeEm", re.compile(r"\beyeem(?:\s*\.\s*com)?\b", re.IGNORECASE)),
)

_CONTEXTUAL_WATERMARK_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("vcg", "视觉中国 (VCG)", re.compile(r"\bvcg\b", re.IGNORECASE)),
    ("ic_photo", "东方IC (IC Photo)", re.compile(r"\bic\s*photo\b", re.IGNORECASE)),
    ("veer", "Veer 图库", re.compile(r"\bveer\b", re.IGNORECASE)),
    ("stockphoto", "StockPhoto / iStock", re.compile(r"\bstock\s*photo\b", re.IGNORECASE)),
)

_STOCK_ID_OR_COPYRIGHT_RE = re.compile(
    r"(?:vcg\d{6,}|id[:：\s#]*\d{5,}|编号[:：\s]*\d{5,}|\b\d{8,12}\b|版权|图库|样图|预览|watermark|royalty[\s-]*free|\bcredit\s*[:：]|©)",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Tier 2: Content / Social-Media / Video Platform Repost Watermarks
# ---------------------------------------------------------------------------
# Explicit ID/handle syntax can trigger anywhere; bare platform brands trigger ONLY inside
# corner/edge watermark margins on 0-degree frames so normal prose screenshots never false-trigger!
_PLATFORM_EXPLICIT_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("xiaohongshu", "小红书 (平台水印)", re.compile(r"(?:小红书号\s*[:：]?\s*[A-Za-z0-9_.-]{4,}|小红书\s*ID\s*[:：]?\s*[A-Za-z0-9_.-]{4,}|RED\s*ID\s*[:：]?\s*[A-Za-z0-9_.-]{4,}|小红书\s*@[A-Za-z0-9_\u4e00-\u9fff.-]{2,})", re.IGNORECASE)),
    ("douyin", "抖音 / TikTok (平台水印)", re.compile(r"(?:抖音号\s*[:：]?\s*[A-Za-z0-9_.-]{3,}|抖音\s*@[A-Za-z0-9_\u4e00-\u9fff.-]{2,}|tik\s*tok\s*@[A-Za-z0-9_.-]{2,})", re.IGNORECASE)),
    ("kuaishou", "快手 (平台水印)", re.compile(r"(?:快手号\s*[:：]?\s*[A-Za-z0-9_.-]{3,}|快手\s*@[A-Za-z0-9_\u4e00-\u9fff.-]{2,})", re.IGNORECASE)),
    ("weibo", "微博 (平台水印)", re.compile(r"(?:微博\s*@[A-Za-z0-9_\u4e00-\u9fff.-]{2,}|@[A-Za-z0-9_\u4e00-\u9fff.-]{2,}\s*(?:来自微博|微博)|weibo\s*\.\s*com/[A-Za-z0-9_.-]+)", re.IGNORECASE)),
    ("bilibili", "哔哩哔哩 / B站 (平台水印)", re.compile(r"(?:bilibili\s*\.\s*com/(?:video/)?[A-Za-z0-9]+|哔哩哔哩\s*@[A-Za-z0-9_\u4e00-\u9fff.-]{2,}|B站\s*UP主?\s*[:：@]?\s*[A-Za-z0-9_\u4e00-\u9fff.-]{2,})", re.IGNORECASE)),
    ("zhihu", "知乎 (平台水印)", re.compile(r"(?:知乎\s*@[A-Za-z0-9_\u4e00-\u9fff.-]{2,}|zhihu\s*\.\s*com)", re.IGNORECASE)),
    ("toutiao", "今日头条 / 西瓜视频 (平台水印)", re.compile(r"(?:(?:今日头条|西瓜视频)\s*@[A-Za-z0-9_\u4e00-\u9fff.-]{2,}|(?:今日头条|西瓜视频)\s*[:：]\s*[A-Za-z0-9_\u4e00-\u9fff.-]{2,})", re.IGNORECASE)),
    ("video_platform", "视频平台角标 (腾/爱/优/芒)", re.compile(r"(?:腾讯视频|爱奇艺|优酷视频|芒果\s*TV)\s*(?:独播|出品|VIP|水印|@)", re.IGNORECASE)),
)

_PLATFORM_CORNER_BRAND_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("xiaohongshu", "小红书 (平台角标)", re.compile(r"小红书")),
    ("douyin", "抖音 / TikTok (平台角标)", re.compile(r"(?:抖音|tik\s*tok)", re.IGNORECASE)),
    ("kuaishou", "快手 (平台角标)", re.compile(r"快手")),
    ("weibo", "微博 (平台角标)", re.compile(r"(?:新浪微博|微博)")),
    ("bilibili", "哔哩哔哩 / B站 (平台角标)", re.compile(r"(?:哔哩哔哩|\bbilibili\b)", re.IGNORECASE)),
    ("zhihu", "知乎 (平台角标)", re.compile(r"知乎")),
    ("toutiao", "今日头条 / 西瓜视频 (平台角标)", re.compile(r"(?:今日头条|西瓜视频|百家号)")),
    ("tencent_video", "腾讯视频 (平台角标)", re.compile(r"腾讯视频")),
    ("iqiyi", "爱奇艺 (平台角标)", re.compile(r"(?:爱奇艺|\biqiyi\b)", re.IGNORECASE)),
    ("youku", "优酷 (平台角标)", re.compile(r"(?:优酷|\byouku\b)", re.IGNORECASE)),
    ("mgtv", "芒果TV (平台角标)", re.compile(r"(?:芒果\s*tv|\bmgtv\b)", re.IGNORECASE)),
    ("jianying", "剪映 / CapCut (模板角标)", re.compile(r"(?:剪映|capcut)", re.IGNORECASE)),
)

# ---------------------------------------------------------------------------
# Tier 3: Generic Proof / Anti-Theft Phrases & Custom Repeated Tiled Watermarks
# ---------------------------------------------------------------------------
_STRONG_PROOF_WATERMARK_RE = re.compile(
    r"(?:盗图必究|盗图可耻|防盗水印|版权水印|仅供预览|仅供审核|仅供内部参考|样图禁止商用|样本禁止商用|未授权样图|水印样图|严禁盗图|未经授权禁止(?:商用|转载|使用)|"
    r"\bDO\s*NOT\s*(?:COPY|REPRODUCE|DISTRIBUTE)\b|"
    r"\bFOR\s*(?:REVIEW|PREVIEW|EVALUATION)\s*ONLY\b|"
    r"\bUNLICENSED\s*(?:PREVIEW|PROOF|SAMPLE)\b|"
    r"\bPROOF\s*ONLY\b|"
    r"\bWATERMARK(?:ED)?\s*(?:PREVIEW|SAMPLE|PROOF)\b|"
    r"\bSAMPLE\s*WATERMARK\b)",
    re.IGNORECASE,
)

# Contextual short proof words trigger ONLY on diagonal passes (+/-35 deg) OR repeated >= 2 times across image
_CONTEXTUAL_PROOF_WORD_RE = re.compile(
    r"(?:样图|样片|水印|\b(?:SAMPLE|PREVIEW|WATERMARK|CONFIDENTIAL|DRAFT)\b)",
    re.IGNORECASE,
)

# Horizontal repeated custom tiling requires attribution/copyright marker so normal spreadsheets/tables don't false-trigger
_HORIZONTAL_TILE_MARKER_RE = re.compile(
    r"(?:@|©|\(c\)|版权|摄影|设计|水印|样图|图库|工作室|传媒|影像|\.(?:com|cn|net|org)\b|(?:studio|photo|photography|design|copyright|media|official)\b)",
    re.IGNORECASE,
)

_WM_OCR_LOCK = threading.Lock()
_WM_OCR_ENGINE: Any = None
_WM_OCR_INIT_FAILED = False
_WM_OCR_ENGINE_NAME: str | None = None


def _get_watermark_ocr_engine() -> tuple[Any | None, str | None]:
    global _WM_OCR_ENGINE, _WM_OCR_INIT_FAILED, _WM_OCR_ENGINE_NAME
    if _WM_OCR_ENGINE is not None:
        return _WM_OCR_ENGINE, _WM_OCR_ENGINE_NAME
    if _WM_OCR_INIT_FAILED:
        return None, None
    with _WM_OCR_LOCK:
        if _WM_OCR_ENGINE is not None:
            return _WM_OCR_ENGINE, _WM_OCR_ENGINE_NAME
        if _WM_OCR_INIT_FAILED:
            return None, None
        for mod_name in ("rapidocr_onnxruntime", "rapidocr"):
            try:
                mod = importlib.import_module(mod_name)
                cls = getattr(mod, "RapidOCR", None)
                if cls is not None:
                    _WM_OCR_ENGINE = cls()
                    _WM_OCR_ENGINE_NAME = mod_name
                    return _WM_OCR_ENGINE, _WM_OCR_ENGINE_NAME
            except Exception:
                continue
        _WM_OCR_INIT_FAILED = True
        return None, None


def _run_ocr_boxes(engine: Any, img: Any) -> list[dict[str, Any]]:
    """Invoke RapidOCR thread-safely and return normalized box records [{text, conf, cx, cy, w_norm, h_norm}]."""
    try:
        with _WM_OCR_LOCK:
            res = engine(img)
    except Exception:
        return []
    entries = res[0] if isinstance(res, tuple) else res
    if not entries:
        return []
    img_h, img_w = img.shape[:2]
    denom_w = float(max(1, img_w))
    denom_h = float(max(1, img_h))
    out: list[dict[str, Any]] = []
    for item in entries:
        if not (isinstance(item, (list, tuple)) and len(item) >= 3):
            continue
        txt = str(item[1] or "").strip()
        try:
            conf = float(item[2])
        except (TypeError, ValueError):
            conf = 0.0
        if not txt or conf < 0.45:
            continue
        cx, cy, w_norm, h_norm = 0.5, 0.5, 0.0, 0.0
        pts = item[0]
        if isinstance(pts, (list, tuple)) and pts:
            try:
                xs = [float(p[0]) for p in pts]
                ys = [float(p[1]) for p in pts]
                min_x, max_x = min(xs), max(xs)
                min_y, max_y = min(ys), max(ys)
                cx = ((min_x + max_x) / 2.0) / denom_w
                cy = ((min_y + max_y) / 2.0) / denom_h
                w_norm = (max_x - min_x) / denom_w
                h_norm = (max_y - min_y) / denom_h
            except Exception:
                pass
        out.append({
            "text": txt,
            "conf": conf,
            "cx": round(cx, 4),
            "cy": round(cy, 4),
            "w_norm": round(w_norm, 4),
            "h_norm": round(h_norm, 4),
        })
    return out


def _run_ocr_texts(engine: Any, img: Any) -> list[tuple[str, float]]:
    """Backward-compatible wrapper returning [(text, confidence), ...] (used by scanned PDF OCR too)."""
    return [(b["text"], float(b["conf"])) for b in _run_ocr_boxes(engine, img)]


def _is_corner_or_edge_margin(box: dict[str, Any]) -> bool:
    """Return True when a 0-deg text box lies in a classic platform watermark corner or top/bottom edge strip."""
    cx = float(box.get("cx", 0.5))
    cy = float(box.get("cy", 0.5))
    in_corner = (cx <= 0.30 or cx >= 0.70) and (cy <= 0.22 or cy >= 0.78)
    in_edge_strip = cy <= 0.12 or cy >= 0.88
    return in_corner or in_edge_strip


def _norm_tile_key(text: str) -> str:
    """Normalize text for tiled repetition detection (strip whitespace & noisy edge punctuation)."""
    cleaned = re.sub(r"[\s·•\-_—|~`'\"“”‘’()（）\[\]【】]+", "", text.lower())
    return cleaned


def _spatial_spread(boxes: list[dict[str, Any]]) -> tuple[float, float]:
    xs = [float(b.get("cx", 0.5)) for b in boxes]
    ys = [float(b.get("cy", 0.5)) for b in boxes]
    return (max(xs) - min(xs), max(ys) - min(ys)) if boxes else (0.0, 0.0)


def _match_watermarks_in_boxes(
    boxes: list[dict[str, Any]],
    *,
    angle: int,
    horizontal_tokens_seen: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Match Tier 1 stock agencies, Tier 2 platform corner/ID watermarks, and Tier 3 proof/tiled watermarks."""
    hits: list[dict[str, Any]] = []
    contextual_stock: dict[str, list[tuple[str, str, float]]] = {}
    joined_all = " ".join(b["text"] for b in boxes)
    has_stock_context = bool(_STOCK_ID_OR_COPYRIGHT_RE.search(joined_all))

    # --- Tier 1: Commercial Stock Agencies ---
    for box in boxes:
        txt = box["text"]
        conf = float(box["conf"])
        for agency_id, agency_label, pat in _STRONG_WATERMARK_PATTERNS:
            m = pat.search(txt)
            if m:
                hits.append({
                    "agency_id": agency_id,
                    "agency_label": agency_label,
                    "watermark_category": "stock_agency",
                    "matched_text": m.group(0),
                    "ocr_line": txt[:140],
                    "ocr_conf": round(conf, 4),
                    "angle": angle,
                    "match_strength": "strong",
                })
        for agency_id, agency_label, pat in _CONTEXTUAL_WATERMARK_PATTERNS:
            m = pat.search(txt)
            if m:
                contextual_stock.setdefault(agency_id, []).append((agency_label, txt[:140], conf))

    strong_ids = {h["agency_id"] for h in hits}
    for agency_id, occurrences in contextual_stock.items():
        if agency_id in strong_ids:
            continue
        if len(occurrences) >= 2 or has_stock_context:
            label, sample_line, top_conf = max(occurrences, key=lambda x: x[2])
            hits.append({
                "agency_id": agency_id,
                "agency_label": label,
                "watermark_category": "stock_agency",
                "matched_text": agency_id.upper(),
                "ocr_line": sample_line,
                "ocr_conf": round(top_conf, 4),
                "angle": angle,
                "match_strength": "contextual_corroborated",
                "occurrence_count": len(occurrences),
            })

    # --- Tier 2: Social-Media / Video Platform Watermarks ---
    seen_platforms: set[str] = set()
    for box in boxes:
        txt = box["text"]
        conf = float(box["conf"])
        for pid, plabel, pat in _PLATFORM_EXPLICIT_PATTERNS:
            if pid in seen_platforms:
                continue
            m = pat.search(txt)
            if m:
                seen_platforms.add(pid)
                hits.append({
                    "agency_id": f"platform_{pid}",
                    "agency_label": plabel,
                    "watermark_category": "platform_repost",
                    "matched_text": m.group(0),
                    "ocr_line": txt[:140],
                    "ocr_conf": round(conf, 4),
                    "angle": angle,
                    "match_strength": "platform_explicit_id",
                })
        if angle == 0 and _is_corner_or_edge_margin(box):
            for pid, plabel, pat in _PLATFORM_CORNER_BRAND_PATTERNS:
                if pid in seen_platforms:
                    continue
                m = pat.search(txt)
                if m:
                    seen_platforms.add(pid)
                    hits.append({
                        "agency_id": f"platform_{pid}",
                        "agency_label": plabel,
                        "watermark_category": "platform_repost",
                        "matched_text": m.group(0),
                        "ocr_line": txt[:140],
                        "ocr_conf": round(conf, 4),
                        "angle": angle,
                        "match_strength": "platform_corner_badge",
                        "box_center": [box["cx"], box["cy"]],
                    })

    # --- Tier 3A: Explicit Proof / Anti-Theft Watermark Phrases ---
    contextual_proof_boxes: list[tuple[str, dict[str, Any]]] = []
    for box in boxes:
        txt = box["text"]
        conf = float(box["conf"])
        m_strong = _STRONG_PROOF_WATERMARK_RE.search(txt)
        if m_strong:
            hits.append({
                "agency_id": "generic_proof_watermark",
                "agency_label": "通用防盗/样图水印",
                "watermark_category": "generic_proof_or_tiled",
                "matched_text": m_strong.group(0),
                "ocr_line": txt[:140],
                "ocr_conf": round(conf, 4),
                "angle": angle,
                "match_strength": "strong_proof",
            })
            continue
        m_ctx = _CONTEXTUAL_PROOF_WORD_RE.search(txt)
        if m_ctx:
            # On rotated diagonal passes, ignore horizontal UI labels (e.g. a single "Preview" button) already read at 0 deg
            if angle != 0 and horizontal_tokens_seen and _norm_tile_key(txt) in horizontal_tokens_seen:
                continue
            contextual_proof_boxes.append((m_ctx.group(0), box))

    if contextual_proof_boxes and (angle != 0 or len(contextual_proof_boxes) >= 2):
        # For horizontal (0 deg) contextual proof words, require spatial repetition (>=2 spread hits) so a single UI button never triggers
        dx, dy = _spatial_spread([b for _, b in contextual_proof_boxes])
        if angle != 0 or (len(contextual_proof_boxes) >= 2 and (dx >= 0.12 or dy >= 0.12)):
            sample_tok, top_box = max(contextual_proof_boxes, key=lambda pair: float(pair[1]["conf"]))
            hits.append({
                "agency_id": "generic_sample_watermark",
                "agency_label": f"通用样图/预览水印 ({sample_tok})",
                "watermark_category": "generic_proof_or_tiled",
                "matched_text": sample_tok,
                "ocr_line": top_box["text"][:140],
                "ocr_conf": round(float(top_box["conf"]), 4),
                "angle": angle,
                "match_strength": "diagonal_or_repeated_sample",
                "occurrence_count": len(contextual_proof_boxes),
            })

    # --- Tier 3B: Custom / Personal Repeated Tiled Watermark ---
    # Skip if a named stock agency already matched in this pass
    has_named_stock = any(h["watermark_category"] == "stock_agency" for h in hits)
    if not has_named_stock and len(boxes) >= 3:
        groups: dict[str, list[dict[str, Any]]] = {}
        for box in boxes:
            key = _norm_tile_key(box["text"])
            # Ignore very short tokens (<3 chars) or purely numeric counters
            if len(key) < 3 or key.isdigit():
                continue
            # On rotated diagonal passes, ignore tokens that already appeared horizontally at 0 deg
            if angle != 0 and horizontal_tokens_seen and key in horizontal_tokens_seen:
                continue
            groups.setdefault(key, []).append(box)

        for key, grp in groups.items():
            if len(grp) < 3:
                continue
            dx, dy = _spatial_spread(grp)
            if dx < 0.18 and dy < 0.18:
                continue
            sample_box = max(grp, key=lambda b: float(b["conf"]))
            sample_txt = sample_box["text"].strip()
            if angle == 0 and not _HORIZONTAL_TILE_MARKER_RE.search(sample_txt):
                continue
            hits.append({
                "agency_id": "custom_tiled_watermark",
                "agency_label": f"自定义平铺水印 ({sample_txt[:32]})",
                "watermark_category": "generic_proof_or_tiled",
                "matched_text": sample_txt[:60],
                "ocr_line": sample_txt[:140],
                "ocr_conf": round(float(sample_box["conf"]), 4),
                "angle": angle,
                "match_strength": "custom_diagonal_tiled" if angle != 0 else "custom_horizontal_tiled",
                "occurrence_count": len(grp),
            })
            break

    return hits


def _rotate_image_bound(cv2: Any, np: Any, img: Any, angle_deg: float) -> Any:
    """Rotate image around center expanding canvas so diagonal watermark corners are never clipped."""
    h, w = img.shape[:2]
    cx, cy = w / 2.0, h / 2.0
    mat = cv2.getRotationMatrix2D((cx, cy), angle_deg, 1.0)
    cos_v = abs(mat[0, 0])
    sin_v = abs(mat[0, 1])
    new_w = int((h * sin_v) + (w * cos_v))
    new_h = int((h * cos_v) + (w * sin_v))
    mat[0, 2] += (new_w / 2.0) - cx
    mat[1, 2] += (new_h / 2.0) - cy
    border_val = 128 if img.ndim == 2 else (128, 128, 128)
    return cv2.warpAffine(img, mat, (new_w, new_h), flags=cv2.INTER_LINEAR, borderValue=border_val)


def detect_stock_agency_metadata(meta_fields: dict[str, str] | None) -> list[dict[str, str]]:
    """Inspect EXIF/IPTC/XMP metadata fields for commercial stock-agency credit/source mentions."""
    if not isinstance(meta_fields, dict) or not meta_fields:
        return []
    hits: list[dict[str, str]] = []
    seen_agencies: set[str] = set()
    for key, raw_val in meta_fields.items():
        low_k = key.lower()
        if not any(tok in low_k for tok in ("credit", "source", "copyright", "rights", "usageterms", "description", "creator", "artist", "license")):
            continue
        val = str(raw_val or "").strip()
        if not val:
            continue
        for agency_id, agency_label, pat in _STRONG_WATERMARK_PATTERNS:
            if agency_id in seen_agencies:
                continue
            m = pat.search(val)
            if m:
                seen_agencies.add(agency_id)
                hits.append({
                    "agency_id": agency_id,
                    "agency_label": agency_label,
                    "field": key,
                    "matched_text": m.group(0),
                    "snippet": val[:160],
                })
    return hits


def detect_stock_watermark_offline(
    path: Path,
    *,
    meta_fields: dict[str, str] | None = None,
    max_side: int = 1080,
) -> dict[str, Any]:
    """Offline multi-tier watermark detector:
      1. Commercial stock-photo agency watermarks (0 deg + +/-35 deg CLAHE/unsharp OCR + EXIF/IPTC/XMP metadata)
      2. Content / social-media / video platform corner & ID watermarks (Xiaohongshu, Douyin/TikTok, Weibo, Bilibili, etc.)
      3. Generic proof/anti-theft phrases & custom repeated diagonal/grid watermarks
    """
    metadata_hits = detect_stock_agency_metadata(meta_fields)
    if path.suffix.lower() == ".svg":
        return {
            "status": "skipped_svg",
            "detected": False,
            "engine": None,
            "watermark_categories": [],
            "agencies": [],
            "pixel_hits": [],
            "metadata_agency_hits": metadata_hits,
        }

    engine, eng_name = _get_watermark_ocr_engine()
    if engine is None:
        return {
            "status": "ocr_unavailable",
            "detected": False,
            "engine": None,
            "watermark_categories": [],
            "agencies": [],
            "pixel_hits": [],
            "metadata_agency_hits": metadata_hits,
        }

    try:
        cv2 = importlib.import_module("cv2")
        np = importlib.import_module("numpy")
        raw = np.fromfile(str(path), dtype=np.uint8)
        bgr = cv2.imdecode(raw, cv2.IMREAD_COLOR) if raw.size > 0 else None
        if bgr is None or bgr.size == 0:
            pil_img = importlib.import_module("PIL.Image").open(path).convert("RGB")
            bgr = cv2.cvtColor(np.array(pil_img), cv2.COLOR_RGB2BGR)
    except Exception:
        return {
            "status": "decode_failed",
            "detected": False,
            "engine": eng_name,
            "watermark_categories": [],
            "agencies": [],
            "pixel_hits": [],
            "metadata_agency_hits": metadata_hits,
        }

    h, w = bgr.shape[:2]
    orig_h, orig_w = h, w
    if min(h, w) < 80:
        return {
            "status": "skipped_too_small",
            "detected": False,
            "engine": eng_name,
            "watermark_categories": [],
            "agencies": [],
            "pixel_hits": [],
            "metadata_agency_hits": metadata_hits,
            "low_resolution_ocr_limit": True,
            "image_dimensions": [orig_w, orig_h],
        }

    if max(h, w) > max_side:
        scale = float(max_side) / float(max(h, w))
        bgr = cv2.resize(bgr, (max(1, int(round(w * scale))), max(1, int(round(h * scale)))), interpolation=cv2.INTER_AREA)

    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    if float(np.std(gray)) < 1.5:
        return {
            "status": "skipped_uniform",
            "detected": False,
            "engine": eng_name,
            "watermark_categories": [],
            "agencies": [],
            "pixel_hits": [],
            "metadata_agency_hits": metadata_hits,
        }

    # CLAHE + gentle unsharp-mask view lifts 15-35% opacity semi-transparent watermarks
    clahe = cv2.createCLAHE(clipLimit=3.2, tileGridSize=(8, 8))
    enhanced_gray = clahe.apply(gray)
    blurred = cv2.GaussianBlur(enhanced_gray, (0, 0), 1.5)
    sharpened = cv2.addWeighted(enhanced_gray, 1.55, blurred, -0.55, 0)
    enhanced_bgr = cv2.cvtColor(sharpened, cv2.COLOR_GRAY2BGR)

    all_hits: list[dict[str, Any]] = []
    checked_angles: list[int] = []
    horizontal_tokens: set[str] = set()

    # Pass 1: 0 deg raw BGR (crisp horizontal banners, corner badges, proof stamps)
    checked_angles.append(0)
    boxes_0 = _run_ocr_boxes(engine, bgr)
    for b in boxes_0:
        k = _norm_tile_key(b["text"])
        if len(k) >= 3:
            horizontal_tokens.add(k)
    all_hits.extend(_match_watermarks_in_boxes(boxes_0, angle=0))

    def has_strong_or_stock(hs: list[dict[str, Any]]) -> bool:
        return any(
            h.get("watermark_category") in {"stock_agency", "generic_proof_or_tiled"} for h in hs
        )

    # Pass 2: 0 deg contrast-enhanced if no stock/proof watermark found yet
    if not has_strong_or_stock(all_hits):
        boxes_0_enh = _run_ocr_boxes(engine, enhanced_bgr)
        for b in boxes_0_enh:
            k = _norm_tile_key(b["text"])
            if len(k) >= 3:
                horizontal_tokens.add(k)
        all_hits.extend(_match_watermarks_in_boxes(boxes_0_enh, angle=0))

    # Pass 3 & 4: +35 deg and -35 deg rotated contrast-enhanced (diagonal tiled stock / custom watermarks)
    if not has_strong_or_stock(all_hits):
        for angle in (35, -35):
            checked_angles.append(angle)
            rot = _rotate_image_bound(cv2, np, enhanced_bgr, float(angle))
            boxes_rot = _run_ocr_boxes(engine, rot)
            rot_hits = _match_watermarks_in_boxes(
                boxes_rot,
                angle=angle,
                horizontal_tokens_seen=horizontal_tokens,
            )
            all_hits.extend(rot_hits)
            if has_strong_or_stock(rot_hits):
                break

    # Deduplicate by (agency_id, angle, ocr_line)
    dedup_hits: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int, str]] = set()
    for hit in all_hits:
        k = (hit["agency_id"], int(hit["angle"]), hit["ocr_line"].lower())
        if k not in seen_keys:
            seen_keys.add(k)
            dedup_hits.append(hit)

    # Sort hits by severity: stock_agency > generic_proof_or_tiled > platform_repost
    cat_rank = {"stock_agency": 0, "generic_proof_or_tiled": 1, "platform_repost": 2}
    dedup_hits.sort(key=lambda h: (cat_rank.get(str(h.get("watermark_category")), 9), -float(h.get("ocr_conf") or 0.0)))

    agencies = list(dict.fromkeys(h["agency_label"] for h in dedup_hits))
    categories = list(dict.fromkeys(str(h.get("watermark_category") or "stock_agency") for h in dedup_hits))
    top_conf = max((float(h["ocr_conf"]) for h in dedup_hits), default=None)
    low_res_limit = min(orig_h, orig_w) < 200 and not dedup_hits
    return {
        "status": "ok",
        "detected": bool(dedup_hits),
        "engine": eng_name,
        "checked_angles": checked_angles,
        "watermark_categories": categories,
        "agencies": agencies,
        "top_ocr_conf": top_conf,
        "pixel_hits": dedup_hits[:12],
        "metadata_agency_hits": metadata_hits,
        **({"low_resolution_ocr_limit": True, "image_dimensions": [orig_w, orig_h]} if low_res_limit else {}),
    }
