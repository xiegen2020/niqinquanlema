"""Optional local enhancers for B-line screen font inspection:
1. SystemCommercialNegativeAnchorChecker: read-only local OS commercial system-font reference
   comparison (never bundled, never redistributed, never whitelisted) to suppress false free-font
   candidates and flag likely commercial system fonts in rendered images/frames.
2. FontDNAReranker: explicit opt-in offline ONNX tie-break reranker using locally cached
   ClosedBrain/FontDNA-V2 (MIT) word-crop embeddings without inflating geometric risk thresholds.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import importlib
import os
from pathlib import Path
import sys
import threading
from typing import Any, Callable

try:
    import cv2
except (ImportError, OSError):
    cv2 = None  # type: ignore[assignment]

try:
    import numpy as np
except (ImportError, OSError):
    np = None  # type: ignore[assignment]

try:
    from PIL import Image, ImageDraw
except (ImportError, OSError):
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]

from ..font_catalog import _read_cmap_codepoints
from ..inventory import sha256_file

FONTDNA_MODEL_ENV_VAR = "RIGHTS_PRECHECK_FONTDNA_MODEL"
SYSTEM_COMMERCIAL_ANCHORS_ENV_VAR = "RIGHTS_PRECHECK_SYSTEM_COMMERCIAL_ANCHORS"


@dataclass(frozen=True)
class SystemCommercialAnchor:
    anchor_id: str
    display_name: str
    foundry: str
    scripts: tuple[str, ...]
    path: Path
    sha256: str


# Well-known OS-bundled commercial / proprietary system fonts (read-only local reference only).
_WINDOWS_COMMERCIAL_SPECS: tuple[tuple[str, str, str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("sys-msyh", "微软雅黑 (Microsoft YaHei)", "Microsoft / 北大方正", ("zh", "latin"), ("msyh.ttc", "msyh.ttf")),
    ("sys-msyhbd", "微软雅黑粗体 (Microsoft YaHei Bold)", "Microsoft / 北大方正", ("zh", "latin"), ("msyhbd.ttc", "msyhbd.ttf")),
    ("sys-msyhl", "微软雅黑细体 (Microsoft YaHei Light)", "Microsoft / 北大方正", ("zh", "latin"), ("msyhl.ttc",)),
    ("sys-msjh", "微软正黑体 (Microsoft JhengHei)", "Microsoft / Monotype", ("zh", "latin"), ("msjh.ttc", "msjh.ttf")),
    ("sys-msjhbd", "微软正黑粗体 (Microsoft JhengHei Bold)", "Microsoft / Monotype", ("zh", "latin"), ("msjhbd.ttc",)),
    ("sys-deng", "等线 (DengXian)", "Microsoft / 北大方正", ("zh", "latin"), ("Deng.ttf", "deng.ttf")),
    ("sys-dengb", "等线粗体 (DengXian Bold)", "Microsoft / 北大方正", ("zh", "latin"), ("Dengb.ttf", "dengb.ttf")),
    ("sys-dengl", "等线细体 (DengXian Light)", "Microsoft / 北大方正", ("zh", "latin"), ("Dengl.ttf", "dengl.ttf")),
    ("sys-simsun", "中易宋体 (SimSun)", "北京中易中标", ("zh", "latin"), ("simsun.ttc", "simsun.ttf")),
    ("sys-simhei", "中易黑体 (SimHei)", "北京中易中标", ("zh", "latin"), ("simhei.ttf",)),
    ("sys-simkai", "中易楷体 (KaiTi / SimKai)", "北京中易中标", ("zh", "latin"), ("simkai.ttf",)),
    ("sys-simfang", "中易仿宋 (FangSong / SimFang)", "北京中易中标", ("zh", "latin"), ("simfang.ttf",)),
    ("sys-simli", "隶书 (LiSu / SimLi)", "四通利方", ("zh", "latin"), ("SIMLI.TTF", "simli.ttf")),
    ("sys-simyou", "幼圆 (YouYuan / SimYou)", "四通利方", ("zh", "latin"), ("SIMYOU.TTF", "simyou.ttf")),
    ("sys-stfangso", "华文仿宋 (STFangsong)", "常州华文字库", ("zh", "latin"), ("STFANGSO.TTF", "stfangso.ttf")),
    ("sys-sthupo", "华文琥珀 (STHupo)", "常州华文字库", ("zh", "latin"), ("STHUPO.TTF", "sthupo.ttf")),
    ("sys-stxinwei", "华文新魏 (STXinwei)", "常州华文字库", ("zh", "latin"), ("STXIWEI.TTF", "STXINWEI.TTF", "stxinwei.ttf")),
    ("sys-stkaiti", "华文楷体 (STKaiti)", "常州华文字库", ("zh", "latin"), ("STKAITI.TTF", "stkaiti.ttf")),
    ("sys-stsong", "华文宋体 (STSong)", "常州华文字库", ("zh", "latin"), ("STSONG.TTF", "stsong.ttf")),
    ("sys-stzhongs", "华文中宋 (STZhongsong)", "常州华文字库", ("zh", "latin"), ("STZHONGS.TTF", "stzhongs.ttf")),
    ("sys-stliti", "华文隶书 (STLiti)", "常州华文字库", ("zh", "latin"), ("STLITI.TTF", "stliti.ttf")),
    ("sys-stxingka", "华文行楷 (STXingkai)", "常州华文字库", ("zh", "latin"), ("STXINGKA.TTF", "stxingka.ttf")),
    ("sys-stcaiyun", "华文彩云 (STCaiyun)", "常州华文字库", ("zh", "latin"), ("STCAIYUN.TTF", "stcaiyun.ttf")),
    ("sys-stxihei", "华文细黑 (STXihei)", "常州华文字库", ("zh", "latin"), ("STXIHEI.TTF", "stxihei.ttf")),
    ("sys-fzstk", "方正舒体 (FZShuTi)", "北大方正", ("zh", "latin"), ("FZSTK.TTF", "fzstk.ttf")),
    ("sys-fzytk", "方正姚体 (FZYaoTi)", "北大方正", ("zh", "latin"), ("FZYTK.TTF", "fzytk.ttf")),
    ("sys-arial", "Arial", "Monotype", ("latin",), ("arial.ttf",)),
    ("sys-arialbd", "Arial Bold", "Monotype", ("latin",), ("arialbd.ttf",)),
    ("sys-calibri", "Calibri", "Microsoft / LucasFonts", ("latin",), ("calibri.ttf",)),
    ("sys-calibrib", "Calibri Bold", "Microsoft / LucasFonts", ("latin",), ("calibrib.ttf",)),
    ("sys-cambria", "Cambria", "Microsoft / Monotype", ("latin",), ("cambria.ttc", "cambria.ttf")),
    ("sys-cambriab", "Cambria Bold", "Microsoft / Monotype", ("latin",), ("cambriab.ttf",)),
    ("sys-times", "Times New Roman", "Monotype", ("latin",), ("times.ttf",)),
    ("sys-timesbd", "Times New Roman Bold", "Monotype", ("latin",), ("timesbd.ttf",)),
    ("sys-georgia", "Georgia", "Microsoft", ("latin",), ("georgia.ttf",)),
    ("sys-georgiab", "Georgia Bold", "Microsoft", ("latin",), ("georgiab.ttf",)),
    ("sys-verdana", "Verdana", "Microsoft", ("latin",), ("verdana.ttf",)),
    ("sys-verdanab", "Verdana Bold", "Microsoft", ("latin",), ("verdanab.ttf",)),
)

_MACOS_COMMERCIAL_SPECS: tuple[tuple[str, str, str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("sys-pingfang", "苹方 (PingFang SC)", "Apple / 威锋数位", ("zh", "latin"), ("PingFang.ttc", "Supplemental/PingFang.ttc")),
    ("sys-stheiti", "华文黑体 (STHeiti)", "Apple / 常州华文", ("zh", "latin"), ("STHeiti Medium.ttc", "STHeiti Light.ttc")),
    ("sys-songti", "华文宋体 (Songti SC)", "Apple / 常州华文", ("zh", "latin"), ("Supplemental/Songti.ttc", "Songti.ttc")),
    ("sys-kaiti", "华文楷体 (Kaiti SC)", "Apple / 常州华文", ("zh", "latin"), ("Supplemental/Kaiti.ttc", "Kaiti.ttc")),
    ("sys-helvetica-neue", "Helvetica Neue", "Linotype / Monotype", ("latin",), ("HelveticaNeue.ttc",)),
    ("sys-arial", "Arial", "Monotype", ("latin",), ("Supplemental/Arial.ttf", "Arial.ttf")),
    ("sys-times", "Times New Roman", "Monotype", ("latin",), ("Supplemental/Times New Roman.ttf", "Times New Roman.ttf")),
    ("sys-georgia", "Georgia", "Microsoft", ("latin",), ("Supplemental/Georgia.ttf", "Georgia.ttf")),
    ("sys-verdana", "Verdana", "Microsoft", ("latin",), ("Supplemental/Verdana.ttf", "Verdana.ttf")),
)


def discover_system_commercial_anchors(
    *,
    excluded_sha256s: frozenset[str] = frozenset(),
    font_dirs: list[Path] | None = None,
) -> list[SystemCommercialAnchor]:
    """Discover read-only local OS commercial system fonts (never bundled or whitelisted)."""
    search_dirs: list[Path] = []
    specs: tuple[tuple[str, str, str, tuple[str, ...], tuple[str, ...]], ...] = ()
    if font_dirs is not None:
        search_dirs = [Path(d) for d in font_dirs if Path(d).is_dir()]
        specs = _WINDOWS_COMMERCIAL_SPECS + _MACOS_COMMERCIAL_SPECS
    elif os.name == "nt":
        windir = Path(os.environ.get("WINDIR") or r"C:\Windows")
        candidate_dir = windir / "Fonts"
        if candidate_dir.is_dir():
            search_dirs = [candidate_dir]
        specs = _WINDOWS_COMMERCIAL_SPECS
    elif sys.platform == "darwin":
        for d in (Path("/System/Library/Fonts"), Path("/Library/Fonts")):
            if d.is_dir():
                search_dirs.append(d)
        specs = _MACOS_COMMERCIAL_SPECS
    else:
        return []

    if not search_dirs:
        return []

    # Build case-insensitive filename index per directory so lookups are O(1) and case-safe.
    dir_files: list[tuple[Path, dict[str, Path]]] = []
    for root in search_dirs:
        mapping: dict[str, Path] = {}
        try:
            for item in root.iterdir():
                if item.is_file() and not item.is_symlink():
                    mapping[item.name.lower()] = item
            supp = root / "Supplemental"
            if supp.is_dir() and not supp.is_symlink():
                for item in supp.iterdir():
                    if item.is_file() and not item.is_symlink():
                        mapping[f"supplemental/{item.name.lower()}"] = item
        except OSError:
            continue
        dir_files.append((root, mapping))

    anchors: list[SystemCommercialAnchor] = []
    seen_ids: set[str] = set()
    seen_shas: set[str] = set()
    for anchor_id, display_name, foundry, scripts, filenames in specs:
        if anchor_id in seen_ids:
            continue
        found_path: Path | None = None
        for fname in filenames:
            key = fname.replace("\\", "/").lower()
            for _root, fmap in dir_files:
                cand = fmap.get(key)
                if cand is not None:
                    found_path = cand
                    break
            if found_path is not None:
                break
        if found_path is None:
            continue
        try:
            digest = sha256_file(found_path)
        except OSError:
            continue
        if digest in excluded_sha256s or f"sha256:{digest}" in excluded_sha256s:
            continue
        if digest in seen_shas:
            continue
        seen_ids.add(anchor_id)
        seen_shas.add(digest)
        anchors.append(
            SystemCommercialAnchor(
                anchor_id=anchor_id,
                display_name=display_name,
                foundry=foundry,
                scripts=scripts,
                path=found_path,
                sha256=digest,
            )
        )
    return anchors


class SystemCommercialNegativeAnchorChecker:
    """Compare extracted screen glyphs against read-only local OS commercial system fonts."""

    def __init__(
        self,
        *,
        anchors: list[SystemCommercialAnchor] | None = None,
        excluded_sha256s: frozenset[str] = frozenset(),
        font_dirs: list[Path] | None = None,
    ) -> None:
        self.anchors: list[SystemCommercialAnchor] = (
            list(anchors)
            if anchors is not None
            else discover_system_commercial_anchors(
                excluded_sha256s=excluded_sha256s,
                font_dirs=font_dirs,
            )
        )
        self._cmap_cache: dict[str, frozenset[int]] = {}
        self._coarse_cache: OrderedDict[tuple[str, str], Any] = OrderedDict()
        self._fine_cache: OrderedDict[tuple[str, str], Any] = OrderedDict()
        self._lock = threading.RLock()

    def fingerprint(self) -> str:
        if not self.anchors:
            return "none"
        payload = "|".join(f"{a.anchor_id}:{a.sha256[:16]}" for a in self.anchors)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    def _codepoints(self, path_str: str) -> frozenset[int]:
        with self._lock:
            cached = self._cmap_cache.get(path_str)
            if cached is not None:
                return cached
        cps = _read_cmap_codepoints(Path(path_str), max_bytes=128 * 1024 * 1024)
        with self._lock:
            self._cmap_cache[path_str] = cps
        return cps

    def check_crops(
        self,
        crops: list[Any],
        *,
        free_top1_score: float | None,
        is_cjk: bool,
        render_char_fn: Callable[..., tuple[Any, float] | None],
        build_coarse_fn: Callable[[Any, float], Any],
        build_fine_fn: Callable[[Any, float], Any],
        coarse_sim_fn: Callable[[Any, Any], float],
        fine_sim_fn: Callable[[Any, Any, Callable[..., Any]], float],
        aggregate_fn: Callable[[list[float]], float],
        ssim_fn: Callable[..., Any],
    ) -> dict[str, Any] | None:
        if not self.anchors or len(crops) < 2:
            return None
        target_script = "zh" if is_cjk else "latin"
        candidates = [a for a in self.anchors if target_script in a.scripts]
        if not candidates:
            return None

        crop_coarse = [build_coarse_fn(c.glyph_mask, c.aspect_ratio) for c in crops]
        coarse_hits: dict[int, list[float]] = {}
        eligible_per_crop: dict[int, set[int]] = {}

        for ci, crop in enumerate(crops):
            cp = ord(crop.char)
            elig: set[int] = set()
            scored_c: list[tuple[float, int]] = []
            for ai, anchor in enumerate(candidates):
                fp = str(anchor.path)
                if cp not in self._codepoints(fp):
                    continue
                key = (fp, crop.char)
                with self._lock:
                    ref_c = self._coarse_cache.get(key)
                    in_cache = key in self._coarse_cache
                if not in_cache:
                    rendered = render_char_fn(fp, crop.char, size=96)
                    ref_c = build_coarse_fn(rendered[0], rendered[1]) if rendered is not None else None
                    with self._lock:
                        self._coarse_cache[key] = ref_c
                        while len(self._coarse_cache) > 2048:
                            self._coarse_cache.popitem(last=False)
                if ref_c is None:
                    continue
                elig.add(ai)
                scored_c.append((coarse_sim_fn(crop_coarse[ci], ref_c), ai))
            eligible_per_crop[ci] = elig
            scored_c.sort(reverse=True)
            for sc, ai in scored_c[:6]:
                coarse_hits.setdefault(ai, []).append(sc)

        if not coarse_hits:
            return None

        finalists = sorted(
            coarse_hits.keys(),
            key=lambda ai: (len(coarse_hits[ai]), float(np.mean(coarse_hits[ai]))),
            reverse=True,
        )[:6]

        crop_fine = [build_fine_fn(c.glyph_mask, c.aspect_ratio) for c in crops]
        best_score = -1.0
        best_anchor: SystemCommercialAnchor | None = None
        best_matched = 0

        for ai in finalists:
            anchor = candidates[ai]
            fp = str(anchor.path)
            scores: list[float] = []
            for ci, crop in enumerate(crops):
                if ai not in eligible_per_crop.get(ci, set()):
                    continue
                key = (fp, crop.char)
                with self._lock:
                    ref_f = self._fine_cache.get(key)
                    in_cache = key in self._fine_cache
                if not in_cache:
                    rendered = render_char_fn(fp, crop.char, size=96)
                    ref_f = build_fine_fn(rendered[0], rendered[1]) if rendered is not None else None
                    with self._lock:
                        self._fine_cache[key] = ref_f
                        while len(self._fine_cache) > 2048:
                            self._fine_cache.popitem(last=False)
                if ref_f is None:
                    continue
                scores.append(fine_sim_fn(crop_fine[ci], ref_f, ssim_fn))
            if not scores:
                continue
            agg = aggregate_fn(scores)
            cov = len(scores) / float(len(crops))
            if cov < 0.70:
                agg *= 0.85 + 0.15 * (cov / 0.70)
            if agg > best_score:
                best_score = agg
                best_anchor = anchor
                best_matched = len(scores)

        if best_anchor is None or best_matched < 2:
            return None

        free_s = float(free_top1_score) if free_top1_score is not None else 0.0
        margin_over_free = round(best_score - free_s, 4)

        # Tier 1: Strong visual match to a local commercial system font clearly beating every free font.
        if best_matched >= 3 and best_score >= 0.85 and (
            free_top1_score is None or best_score >= free_s + 0.03
        ):
            verdict_kind = "commercial_strong_hit"
        # Tier 2: Commercial system font outscores the top free candidate -> suppress false free-font naming.
        elif best_score >= 0.78 and free_top1_score is not None and best_score >= free_s:
            verdict_kind = "commercial_suppresses_free"
        else:
            return None

        return {
            "verdict_kind": verdict_kind,
            "anchor_id": best_anchor.anchor_id,
            "display_name": best_anchor.display_name,
            "foundry": best_anchor.foundry,
            "score": round(best_score, 4),
            "free_top1_score": round(free_s, 4) if free_top1_score is not None else None,
            "margin_over_free": margin_over_free,
            "matched_chars": best_matched,
            "source": "local_os_readonly_reference",
        }


def default_fontdna_model_path() -> Path:
    override = os.environ.get(FONTDNA_MODEL_ENV_VAR, "").strip()
    if override:
        return Path(override)
    return Path.home() / ".cache" / "rights-precheck" / "models" / "fontdna-v2" / "glyphdna.onnx"


def find_local_fontdna_model(explicit_path: Path | None = None) -> Path | None:
    """Return an existing local glyphdna.onnx path strictly offline (never downloads)."""
    cand = Path(explicit_path) if explicit_path is not None else default_fontdna_model_path()
    try:
        if cand.is_file() and not cand.is_symlink() and cand.stat().st_size > 1024:
            return cand.resolve()
    except OSError:
        return None
    return None


class FontDNAReranker:
    """Offline ONNX tie-break reranker using ClosedBrain/FontDNA-V2 (MIT) word-crop embeddings.

    Strictly conservative: never modifies geometric `raw_score` or promotes candidates across
    low-risk thresholds; only breaks tight geometric ties (within 0.045) among candidates >= 0.72.
    """

    def __init__(self, model_path: Path) -> None:
        self.model_path = Path(model_path).resolve()
        self._session: Any | None = None
        self._lock = threading.RLock()
        self._digest: str | None = None

    def model_digest(self) -> str:
        if self._digest is None:
            self._digest = sha256_file(self.model_path)[:16]
        return self._digest

    def _get_session(self) -> Any | None:
        with self._lock:
            if self._session is not None:
                return self._session
            try:
                ort = importlib.import_module("onnxruntime")
                self._session = ort.InferenceSession(
                    str(self.model_path),
                    providers=["CPUExecutionProvider"],
                )
                return self._session
            except Exception:
                return None

    @staticmethod
    def _prep_gray(gray_u8: Any) -> tuple[Any, int]:
        h, w = gray_u8.shape[:2]
        scale = 40.0 / float(max(1, h))
        new_w = max(8, min(320, int(round(w * scale))))
        resized = cv2.resize(
            gray_u8,
            (new_w, 40),
            interpolation=cv2.INTER_AREA if scale < 1.0 else cv2.INTER_CUBIC,
        )
        padded_w = min(320, max(8, ((new_w + 7) // 8) * 8))
        if padded_w > new_w:
            bg_val = int(np.median(resized[:, -2:]))
            canvas = np.full((40, padded_w), bg_val, dtype=np.uint8)
            canvas[:, :new_w] = resized
        else:
            canvas = resized[:, :padded_w]
        arr = canvas.astype(np.float32) / 255.0
        arr = (arr - float(arr.mean())) / (float(arr.std()) + 1e-4)
        return arr[None, None, :, :], max(1, new_w // 8)

    def _embed_grays(self, grays: list[Any]) -> Any | None:
        sess = self._get_session()
        if sess is None or not grays:
            return None
        prepped = [self._prep_gray(g) for g in grays]
        max_w = max(p[0].shape[3] for p in prepped)
        batch = np.zeros((len(prepped), 1, 40, max_w), dtype=np.float32)
        cols = np.zeros((len(prepped),), dtype=np.int64)
        for idx, (arr, col_cnt) in enumerate(prepped):
            batch[idx, :, :, : arr.shape[3]] = arr[0]
            cols[idx] = col_cnt
        with self._lock:
            outputs = sess.run(None, {"img": batch, "cols": cols})
        emb = outputs[0]
        norms = np.maximum(np.linalg.norm(emb, axis=1, keepdims=True), 1e-8)
        return emb / norms

    @staticmethod
    def _render_word_gray(
        font_path: str,
        text: str,
        *,
        get_font_fn: Callable[..., tuple[Any, Any] | None],
        weight: int | None = None,
    ) -> Any | None:
        loaded = get_font_fn(font_path, 48, weight=weight)
        if loaded is None:
            return None
        font_obj, _ = loaded
        try:
            bbox = font_obj.getbbox(text)
        except Exception:
            return None
        if bbox is None or bbox[2] <= bbox[0] or bbox[3] <= bbox[1]:
            return None
        pad = 8
        w = int(bbox[2] - bbox[0]) + 2 * pad
        h = int(bbox[3] - bbox[1]) + 2 * pad
        if w <= 0 or h <= 0 or w > 4000 or h > 600:
            return None
        canvas = Image.new("L", (w, h), 255)
        ImageDraw.Draw(canvas).text((pad - bbox[0], pad - bbox[1]), text, font=font_obj, fill=0)
        arr = np.asarray(canvas, dtype=np.uint8)
        ys, xs = np.where(arr < 240)
        if ys.size == 0:
            return None
        y0 = max(0, int(ys.min()) - 4)
        y1 = min(arr.shape[0], int(ys.max()) + 5)
        x0 = max(0, int(xs.min()) - 6)
        x1 = min(arr.shape[1], int(xs.max()) + 7)
        return arr[y0:y1, x0:x1]

    def tie_break_rerank(
        self,
        match_result: dict[str, Any],
        *,
        query_line_grays: list[tuple[Any, str]],
        renderable_by_fid: dict[str, list[dict[str, Any]]],
        get_font_fn: Callable[..., tuple[Any, Any] | None],
        get_weights_fn: Callable[[str], tuple[int | None, ...]],
    ) -> dict[str, Any] | None:
        """Optionally reorder tightly tied top geometric candidates (gap <= 0.045, score >= 0.72).

        Never inflates geometric raw_score; returns audit telemetry when evaluated.
        """
        cands = list(match_result.get("top_candidates") or [])
        if len(cands) < 2 or not query_line_grays:
            return None
        top1_raw = float(cands[0].get("raw_score") or 0.0)
        top2_raw = float(cands[1].get("raw_score") or 0.0)
        if top1_raw < 0.72 or (top1_raw - top2_raw) > 0.045:
            return None

        contenders = [c for c in cands[:5] if (top1_raw - float(c.get("raw_score") or 0.0)) <= 0.045]
        if len(contenders) < 2:
            return None

        q_grays = [pair[0] for pair in query_line_grays[:3]]
        q_texts = [pair[1][:24] for pair in query_line_grays[:3]]
        q_embs = self._embed_grays(q_grays)
        if q_embs is None:
            return None

        dna_scores: dict[str, float] = {}
        for cand in contenders:
            fid = str(cand.get("font_id") or "")
            best_sim = -1.0
            for ent in renderable_by_fid.get(fid, [])[:2]:
                fp = str(ent.get("path") or "")
                if not fp:
                    continue
                for w_val in get_weights_fn(fp):
                    r_grays: list[Any] = []
                    valid_qi: list[int] = []
                    for qi, txt in enumerate(q_texts):
                        rg = self._render_word_gray(fp, txt, get_font_fn=get_font_fn, weight=w_val)
                        if rg is not None:
                            r_grays.append(rg)
                            valid_qi.append(qi)
                    if not r_grays:
                        continue
                    r_embs = self._embed_grays(r_grays)
                    if r_embs is None:
                        continue
                    sims = [float(np.dot(q_embs[qi], r_embs[j])) for j, qi in enumerate(valid_qi)]
                    mean_sim = float(np.mean(sims))
                    if mean_sim > best_sim:
                        best_sim = mean_sim
            if best_sim >= 0.0:
                dna_scores[fid] = round(min(1.0, best_sim), 4)
                cand["fontdna_score"] = dna_scores[fid]

        if len(dna_scores) < 2:
            return None

        orig_top1_fid = str(cands[0].get("font_id") or "")
        orig_dna = dna_scores.get(orig_top1_fid, -1.0)
        best_fid, best_dna = max(dna_scores.items(), key=lambda kv: kv[1])
        reordered = False
        if best_fid != orig_top1_fid and best_dna >= 0.80 and (best_dna - orig_dna) >= 0.025:
            winner_idx = next(i for i, c in enumerate(cands) if str(c.get("font_id") or "") == best_fid)
            winner = cands.pop(winner_idx)
            cands.insert(0, winner)
            match_result["top_candidates"] = cands
            # Preserve conservative geometric raw_score (never inflate!) and record tie-break reorder.
            match_result["top1_score"] = winner.get("raw_score")
            match_result["margin"] = 0.0
            reordered = True

        return {
            "model": "ClosedBrain/FontDNA-V2",
            "model_digest": self.model_digest(),
            "reordered": reordered,
            "original_top1": orig_top1_fid,
            "selected_top1": str(cands[0].get("font_id") or ""),
            "contender_scores": dna_scores,
        }
