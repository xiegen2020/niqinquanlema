from __future__ import annotations

from pathlib import Path

from .article_extract import ArticleInspectionDetector
from .article_similarity import ArticleSimilarityDetector
from .base import Detector
from .code_declarations import BuiltinCodeDeclarationDetector
from .reuse import ReuseDetector
from .scancode import ScanCodeDetector

GROUP_ALIASES: dict[str, tuple[str, ...]] = {
    "code": ("builtin_code_declarations", "scancode", "reuse"),
    "articles": ("article_inspect", "article_similarity"),
}

CANONICAL_NAMES: dict[str, str] = {
    "builtin": "builtin_code_declarations",
    "builtin_code_declarations": "builtin_code_declarations",
    "scancode": "scancode",
    "reuse": "reuse",
    "article_inspect": "article_inspect",
    "article_similarity": "article_similarity",
}


def _build_detector(
    canonical: str,
    *,
    reference_corpus: Path | None,
    searxng_url: str | None,
    network_enabled: bool,
) -> Detector:
    if canonical == "builtin_code_declarations":
        return BuiltinCodeDeclarationDetector()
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
    raise ValueError(f"unsupported detector: {canonical}")


def resolve_detectors(
    spec: str = "auto",
    *,
    reference_corpus: Path | None = None,
    searxng_url: str | None = None,
    network_enabled: bool = False,
) -> tuple[list[Detector], frozenset[str]]:
    """Resolve CLI --detectors specification into (detector_instances, optional_detector_ids)."""
    cleaned = spec.strip().lower()
    if not cleaned or cleaned == "auto":
        order = (
            "builtin_code_declarations",
            "scancode",
            "reuse",
            "article_inspect",
            "article_similarity",
        )
        detectors = [
            _build_detector(
                name,
                reference_corpus=reference_corpus,
                searxng_url=searxng_url,
                network_enabled=network_enabled,
            )
            for name in order
        ]
        return detectors, frozenset({"scancode", "reuse"})
    if cleaned == "none":
        return [], frozenset()

    seen: set[str] = set()
    detectors = []
    for raw_token in cleaned.split(","):
        token = raw_token.strip()
        if not token:
            continue
        if token in GROUP_ALIASES:
            targets = GROUP_ALIASES[token]
        elif token in CANONICAL_NAMES:
            targets = (CANONICAL_NAMES[token],)
        else:
            supported = ", ".join(
                ["auto", "none", "code", "articles", "builtin", "scancode", "reuse", "article_inspect", "article_similarity"]
            )
            raise ValueError(f"unknown detector '{token}' (supported: {supported})")
        for canonical in targets:
            if canonical in seen:
                continue
            seen.add(canonical)
            detectors.append(
                _build_detector(
                    canonical,
                    reference_corpus=reference_corpus,
                    searxng_url=searxng_url,
                    network_enabled=network_enabled,
                )
            )
    return detectors, frozenset()
