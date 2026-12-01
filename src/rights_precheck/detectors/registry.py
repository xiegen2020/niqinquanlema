from __future__ import annotations

from pathlib import Path

from ..ledger import FontWhitelist, LyricsCorpus, RightsLedger
from .article_extract import ArticleInspectionDetector
from .article_similarity import ArticleSimilarityDetector
from .audio_inspect import AudioInspectionDetector
from .base import Detector
from .code_declarations import BuiltinCodeDeclarationDetector
from .font_inspect import FontInspectionDetector
from .icon_inspect import IconInspectionDetector
from .image_inspect import ImageInspectionDetector
from .reuse import ReuseDetector
from .scancode import ScanCodeDetector
from .screen_font_inspect import ScreenFontInspectionDetector
from .video_pipeline import VideoPipelineDetector

# Topological order ensures container unpackers run before downstream specialized detectors
TOPOLOGICAL_ORDER: tuple[str, ...] = (
    "video_pipeline",
    "article_inspect",
    "builtin_code_declarations",
    "icon_inspect",
    "scancode",
    "reuse",
    "article_similarity",
    "audio_inspect",
    "image_inspect",
    "font_inspect",
    "screen_font_inspect",
)

GROUP_ALIASES: dict[str, tuple[str, ...]] = {
    "all": TOPOLOGICAL_ORDER,
    "code": ("builtin_code_declarations", "icon_inspect", "scancode", "reuse"),
    "icons": ("icon_inspect",),
    "articles": ("article_inspect", "article_similarity"),
    "audio": ("audio_inspect",),
    "images": ("image_inspect", "screen_font_inspect"),
    "fonts": ("font_inspect", "screen_font_inspect"),
    "screen_font": ("screen_font_inspect",),
    "video": (
        "video_pipeline",
        "audio_inspect",
        "article_inspect",
        "article_similarity",
        "image_inspect",
        "screen_font_inspect",
    ),
}

CANONICAL_NAMES: dict[str, str] = {
    "builtin": "builtin_code_declarations",
    "builtin_code_declarations": "builtin_code_declarations",
    "icon_inspect": "icon_inspect",
    "icons": "icon_inspect",
    "scancode": "scancode",
    "reuse": "reuse",
    "article_inspect": "article_inspect",
    "article_similarity": "article_similarity",
    "audio_inspect": "audio_inspect",
    "image_inspect": "image_inspect",
    "font_inspect": "font_inspect",
    "screen_font": "screen_font_inspect",
    "screen_font_inspect": "screen_font_inspect",
    "video_pipeline": "video_pipeline",
}

OPTIONAL_IN_AUTO: frozenset[str] = frozenset(
    {"scancode", "reuse", "video_pipeline", "screen_font_inspect"}
)


def _build_detector(
    canonical: str,
    *,
    reference_corpus: Path | None,
    searxng_url: str | None,
    network_enabled: bool,
    rights_ledger: RightsLedger | None,
    font_whitelist: FontWhitelist | None,
    lyrics_corpus: LyricsCorpus | None,
    allow_lyrics_search: bool,
    enable_stem_separation: bool,
    font_corpus_dir: Path | None = None,
    font_db_dir: Path | None = None,
) -> Detector:
    extra_dirs = [font_corpus_dir] if font_corpus_dir is not None else None
    if canonical == "builtin_code_declarations":
        return BuiltinCodeDeclarationDetector()
    if canonical == "icon_inspect":
        return IconInspectionDetector(rights_ledger=rights_ledger)
    if canonical == "scancode":
        return ScanCodeDetector()
    if canonical == "reuse":
        return ReuseDetector()
    if canonical == "article_inspect":
        return ArticleInspectionDetector()
    if canonical == "article_similarity":
        return ArticleSimilarityDetector(
            reference_corpus=reference_corpus,
            searxng_url=searxng_url,
            network_enabled=network_enabled,
        )
    if canonical == "audio_inspect":
        return AudioInspectionDetector(
            rights_ledger=rights_ledger,
            lyrics_corpus=lyrics_corpus,
            network_enabled=network_enabled,
            allow_lyrics_search=allow_lyrics_search,
        )
    if canonical == "image_inspect":
        return ImageInspectionDetector(rights_ledger=rights_ledger, network_enabled=network_enabled)
    if canonical == "font_inspect":
        return FontInspectionDetector(
            font_whitelist=font_whitelist,
            font_db_dir=font_db_dir,
            font_corpus_dirs=extra_dirs,
        )
    if canonical == "screen_font_inspect":
        return ScreenFontInspectionDetector(
            font_db_dir=font_db_dir,
            font_corpus_dirs=extra_dirs,
        )
    if canonical == "video_pipeline":
        return VideoPipelineDetector(enable_stem_separation=enable_stem_separation)
    raise ValueError(f"unsupported detector: {canonical}")


def resolve_detectors(
    spec: str = "auto",
    *,
    reference_corpus: Path | None = None,
    searxng_url: str | None = None,
    network_enabled: bool = False,
    rights_ledger: RightsLedger | None = None,
    font_whitelist: FontWhitelist | None = None,
    lyrics_corpus: LyricsCorpus | None = None,
    allow_lyrics_search: bool = False,
    enable_stem_separation: bool = False,
    font_corpus_dir: Path | None = None,
    font_db_dir: Path | None = None,
) -> tuple[list[Detector], frozenset[str]]:
    """Resolve CLI --detectors specification into topologically ordered (detectors, optional_ids)."""
    cleaned = spec.strip().lower()
    if not cleaned or cleaned == "auto":
        detectors = [
            _build_detector(
                name,
                reference_corpus=reference_corpus,
                searxng_url=searxng_url,
                network_enabled=network_enabled,
                rights_ledger=rights_ledger,
                font_whitelist=font_whitelist,
                lyrics_corpus=lyrics_corpus,
                allow_lyrics_search=allow_lyrics_search,
                enable_stem_separation=enable_stem_separation,
                font_corpus_dir=font_corpus_dir,
                font_db_dir=font_db_dir,
            )
            for name in TOPOLOGICAL_ORDER
        ]
        return detectors, OPTIONAL_IN_AUTO
    if cleaned == "none":
        return [], frozenset()

    requested: set[str] = set()
    for raw_token in cleaned.split(","):
        token = raw_token.strip()
        if not token:
            continue
        if token in GROUP_ALIASES:
            requested.update(GROUP_ALIASES[token])
        elif token in CANONICAL_NAMES:
            requested.add(CANONICAL_NAMES[token])
        else:
            supported = ", ".join(
                [
                    "auto", "none", "all", "code", "icons", "articles", "audio", "images", "fonts",
                    "screen_font", "video", "builtin", "icon_inspect", "scancode", "reuse",
                    "article_inspect", "article_similarity", "audio_inspect", "image_inspect",
                    "font_inspect", "screen_font_inspect", "video_pipeline",
                ]
            )
            raise ValueError(f"unknown detector '{token}' (supported: {supported})")

    ordered_names = [name for name in TOPOLOGICAL_ORDER if name in requested]
    detectors = [
        _build_detector(
            name,
            reference_corpus=reference_corpus,
            searxng_url=searxng_url,
            network_enabled=network_enabled,
            rights_ledger=rights_ledger,
            font_whitelist=font_whitelist,
            lyrics_corpus=lyrics_corpus,
            allow_lyrics_search=allow_lyrics_search,
            enable_stem_separation=enable_stem_separation,
            font_corpus_dir=font_corpus_dir,
            font_db_dir=font_db_dir,
        )
        for name in ordered_names
    ]
    return detectors, frozenset()
