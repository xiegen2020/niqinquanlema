from __future__ import annotations

from pathlib import Path

from ..audio_recognition import AudioRecognitionConfig
from ..font_catalog import FontCatalog, LocalFontIndex
from ..ledger import FontWhitelist, LyricsCorpus, RightsLedger
from .article_extract import ArticleInspectionDetector
from .article_similarity import ArticleSimilarityDetector
from .audio_inspect import AudioInspectionDetector
from .base import Detector
from .code_declarations import BuiltinCodeDeclarationDetector
from .editing_project_inspect import EditingProjectInspectionDetector
from .font_inspect import FontInspectionDetector
from .icon_inspect import IconInspectionDetector
from .image_inspect import ImageInspectionDetector
from .photoshop_inspect import PhotoshopInspectionDetector
from .reuse import ReuseDetector
from .scancode import ScanCodeDetector
from .screen_font_inspect import ScreenFontInspectionDetector
from .video_pipeline import VideoPipelineDetector

# Topological order ensures container unpackers run before downstream specialized detectors
TOPOLOGICAL_ORDER: tuple[str, ...] = (
    "editing_project_inspect",
    "video_pipeline",
    "photoshop_inspect",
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
    "images": ("photoshop_inspect", "image_inspect", "screen_font_inspect"),
    "photoshop": ("photoshop_inspect", "image_inspect", "screen_font_inspect"),
    "fonts": ("font_inspect", "screen_font_inspect"),
    "screen_font": ("screen_font_inspect",),
    "video": (
        "editing_project_inspect",
        "video_pipeline",
        "photoshop_inspect",
        "audio_inspect",
        "article_inspect",
        "article_similarity",
        "image_inspect",
        "font_inspect",
        "screen_font_inspect",
    ),
}

CANONICAL_NAMES: dict[str, str] = {
    "builtin": "builtin_code_declarations",
    "builtin_code_declarations": "builtin_code_declarations",
    "editing_project": "editing_project_inspect",
    "editing_project_inspect": "editing_project_inspect",
    "icon_inspect": "icon_inspect",
    "photoshop_inspect": "photoshop_inspect",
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

OPTIONAL_IN_GROUP_ALIASES = frozenset({"screen_font_inspect"})
OPTIONAL_IN_AUTO = frozenset({"scancode", "reuse", "video_pipeline"}) | OPTIONAL_IN_GROUP_ALIASES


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
    audio_recognition_config: AudioRecognitionConfig | None,
    allow_audio_recognition: bool,
    enable_stem_separation: bool,
    font_catalog: FontCatalog | None,
    local_font_index: LocalFontIndex | None,
    jobs: int = 1,
    follow_project_media: bool = False,
    check_system_commercial_fonts: bool = False,
    enable_fontdna: bool = False,
) -> Detector:
    if canonical == "builtin_code_declarations":
        return BuiltinCodeDeclarationDetector()
    if canonical == "editing_project_inspect":
        return EditingProjectInspectionDetector(follow_project_media=follow_project_media)
    if canonical == "photoshop_inspect":
        return PhotoshopInspectionDetector()
    if canonical == "icon_inspect":
        return IconInspectionDetector(rights_ledger=rights_ledger)
    if canonical == "scancode":
        return ScanCodeDetector(processes=max(1, int(jobs)))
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
            audio_recognition_config=audio_recognition_config,
            allow_audio_recognition=allow_audio_recognition,
        )
    if canonical == "image_inspect":
        return ImageInspectionDetector(rights_ledger=rights_ledger, network_enabled=network_enabled)
    if canonical == "font_inspect":
        return FontInspectionDetector(
            font_whitelist=font_whitelist,
            catalog=font_catalog,
            local_font_index=local_font_index,
        )
    if canonical == "screen_font_inspect":
        return ScreenFontInspectionDetector(
            catalog=font_catalog,
            local_font_index=local_font_index,
            use_system_commercial_anchors=check_system_commercial_fonts,
            enable_fontdna=enable_fontdna,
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
    audio_recognition_config: AudioRecognitionConfig | None = None,
    allow_audio_recognition: bool = False,
    enable_stem_separation: bool = False,
    font_corpus_dir: Path | None = None,
    font_db_dir: Path | None = None,
    jobs: int = 1,
    follow_project_media: bool = False,
    check_system_commercial_fonts: bool = False,
    enable_fontdna: bool = False,
) -> tuple[list[Detector], frozenset[str]]:
    """Resolve CLI --detectors specification into topologically ordered (detectors, optional_ids)."""
    cleaned = spec.strip().lower()
    automatic = not cleaned or cleaned == "auto"
    if automatic:
        cleaned = "all"
    if cleaned == "none":
        return [], frozenset()

    requested: set[str] = set()
    explicit: set[str] = set()
    for raw_token in cleaned.split(","):
        token = raw_token.strip()
        if not token:
            continue
        if token in CANONICAL_NAMES:
            canonical = CANONICAL_NAMES[token]
            requested.add(canonical)
            explicit.add(canonical)
        elif token in GROUP_ALIASES:
            requested.update(GROUP_ALIASES[token])
        else:
            supported = ", ".join(
                [
                    "auto", "none", "all", "code", "icons", "articles", "audio", "images", "fonts",
                    "screen_font", "video", "editing_project", "photoshop", "photoshop_inspect",
                    "builtin", "icon_inspect", "scancode",
                    "reuse", "article_inspect", "article_similarity", "audio_inspect", "image_inspect",
                    "font_inspect", "screen_font_inspect", "video_pipeline",
                ]
            )
            raise ValueError(f"unknown detector '{token}' (supported: {supported})")

    ordered_names = [name for name in TOPOLOGICAL_ORDER if name in requested]
    font_catalog = local_font_index = None
    if requested & {"font_inspect", "screen_font_inspect"}:
        font_catalog = FontCatalog.load_builtin()
        local_font_index = LocalFontIndex.load(
            cache_dir=font_db_dir,
            extra_corpus_dirs=[font_corpus_dir] if font_corpus_dir is not None else None,
            catalog=font_catalog,
        )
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
            audio_recognition_config=audio_recognition_config,
            allow_audio_recognition=allow_audio_recognition,
            enable_stem_separation=enable_stem_separation,
            font_catalog=font_catalog,
            local_font_index=local_font_index,
            jobs=jobs,
            follow_project_media=follow_project_media,
            check_system_commercial_fonts=check_system_commercial_fonts,
            enable_fontdna=enable_fontdna,
        )
        for name in ordered_names
    ]
    optional = OPTIONAL_IN_AUTO if automatic else (OPTIONAL_IN_GROUP_ALIASES & requested) - explicit
    return detectors, optional
