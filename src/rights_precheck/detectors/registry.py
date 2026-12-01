from __future__ import annotations

from typing import Callable

from .base import Detector
from .code_declarations import BuiltinCodeDeclarationDetector
from .reuse import ReuseDetector
from .scancode import ScanCodeDetector

DETECTOR_FACTORIES: dict[str, Callable[[], Detector]] = {
    "builtin": BuiltinCodeDeclarationDetector,
    "builtin_code_declarations": BuiltinCodeDeclarationDetector,
    "scancode": ScanCodeDetector,
    "reuse": ReuseDetector,
}

CANONICAL_NAMES: dict[str, str] = {
    "builtin": "builtin_code_declarations",
    "builtin_code_declarations": "builtin_code_declarations",
    "scancode": "scancode",
    "reuse": "reuse",
}


def resolve_detectors(spec: str = "auto") -> tuple[list[Detector], frozenset[str]]:
    """Resolve CLI --detectors specification into (detector_instances, optional_detector_ids)."""
    cleaned = spec.strip().lower()
    if not cleaned or cleaned == "auto":
        return (
            [
                BuiltinCodeDeclarationDetector(),
                ScanCodeDetector(),
                ReuseDetector(),
            ],
            frozenset({"scancode", "reuse"}),
        )
    if cleaned == "none":
        return [], frozenset()

    seen: set[str] = set()
    detectors: list[Detector] = []
    for raw_token in cleaned.split(","):
        token = raw_token.strip()
        if not token:
            continue
        if token not in DETECTOR_FACTORIES:
            supported = ", ".join(["auto", "none", "builtin", "scancode", "reuse"])
            raise ValueError(f"unknown detector '{token}' (supported: {supported})")
        canonical = CANONICAL_NAMES[token]
        if canonical in seen:
            continue
        seen.add(canonical)
        detectors.append(DETECTOR_FACTORIES[token]())
    return detectors, frozenset()
