from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import sys

from . import __version__
from .detectors.audio_inspect import find_local_whisper_model
from .detectors.cli_tool import probe_external_tools, probe_optional_python_packages
from .detectors.ffmpeg_utils import inspect_ffmpeg_build
from .detectors.registry import TOPOLOGICAL_ORDER, resolve_detectors
from .engine import ScanEngine, ScanRunError
from .ledger import FontWhitelist, LyricsCorpus, RightsLedger
from .models import SCHEMA_VERSION, UsageContext
from .rights_taxonomy import NETWORK_CAPABILITY_MATRIX
from .search_providers import load_search_provider_config, validate_local_path
from .snapshot import looks_like_http_url


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rights-precheck")
    subcommands = parser.add_subparsers(dest="command", required=True)
    scan = subcommands.add_parser("scan", help="Inventory and precheck a local path or public blog URL")
    scan.add_argument("path", help="Local file/directory path, or http(s) URL (requires dual network consent)")
    scan.add_argument("--output", default="rights-precheck-output")
    scan.add_argument("--context")
    scan.add_argument(
        "--detectors",
        default="auto",
        help="Detector selection: auto (default), none, all, code, icons, articles, audio, images, fonts, video, or comma-separated list",
    )
    scan.add_argument(
        "--reference-corpus",
        help="Optional local directory/file of reference articles for offline similarity comparison",
    )
    scan.add_argument(
        "--lyrics-corpus",
        help="Optional local free offline song-lyrics corpus (.json/.jsonl/.lrc or directory) for Audio -> Transcript -> Lyrics -> Song matching",
    )
    scan.add_argument(
        "--searxng-url",
        help="Optional controlled SearXNG instance URL for candidate discovery (EXCLUDED by default; requires dual network consent)",
    )
    scan.add_argument(
        "--search-config",
        help="Optional JSON config for web-search providers (see references/search-providers.template.json; default prefers host agent's native free search)",
    )
    scan.add_argument(
        "--rights-ledger",
        help="Optional JSON authorization ledger for audio (recording + composition + sync), icons, images, and asset rights verification",
    )
    scan.add_argument(
        "--font-whitelist",
        help="Optional per-font SHA-256 open-license whitelist JSON for font file verification",
    )
    scan.add_argument(
        "--export-spdx",
        action="store_true",
        help="Also export an optional SPDX 2.3 JSON supplement (spdx.json) alongside internal evidence files",
    )
    scan.add_argument(
        "--enable-stem-separation",
        action="store_true",
        help="Explicit opt-in to use locally installed offline Demucs (requires RIGHTS_PRECHECK_DEMUCS_REPO local weights; default uses free built-in FFmpeg isolation)",
    )
    scan.add_argument(
        "--allow-lyrics-search",
        action="store_true",
        help="Explicit opt-in to query free public LRCLIB lyrics API (EXCLUDED by default; also requires dual network consent)",
    )
    scan.add_argument("--allow-network", action="store_true")
    scan.add_argument(
        "--allow-private-urls",
        action="store_true",
        help="Explicit opt-in to allow fetching localhost/private-network URLs when dual network consent is enabled",
    )
    subcommands.add_parser(
        "doctor",
        help="Inspect local Python runtime, built-in detectors, free-offline policy, optional packages, FFmpeg buildconf, and external CLI availability",
    )
    return parser


def _context(path: str | None) -> UsageContext:
    if path is None:
        return UsageContext()
    context_path = validate_local_path(path, label="context")
    payload = json.loads(context_path.read_text(encoding="utf-8"))
    return UsageContext.from_dict(payload)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "doctor":
        ffmpeg_build = inspect_ffmpeg_build()
        whisper_path, whisper_label = find_local_whisper_model()
        payload = {
            "schema_version": SCHEMA_VERSION,
            "package_version": __version__,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "default_mode": "auto",
            "topological_detectors": list(TOPOLOGICAL_ORDER),
            "builtin_detectors": [
                "builtin_code_declarations",
                "icon_inspect",
                "article_inspect",
                "article_similarity",
                "audio_inspect",
                "image_inspect",
                "font_inspect",
            ],
            "free_offline_policy": NETWORK_CAPABILITY_MATRIX,
            "search_providers": load_search_provider_config(None),
            "local_whisper_offline": {
                "ready": bool(whisper_path),
                "model": whisper_label,
                "network_download_allowed": False,
            },
            "external_tools": probe_external_tools(),
            "optional_python_packages": probe_optional_python_packages(),
            "ffmpeg_build_audit": {
                "version": ffmpeg_build.get("version"),
                "effective_license": ffmpeg_build.get("effective_license"),
                "enable_gpl": ffmpeg_build.get("enable_gpl"),
                "enable_version3": ffmpeg_build.get("enable_version3"),
                "enable_nonfree": ffmpeg_build.get("enable_nonfree"),
                "redistributable": ffmpeg_build.get("redistributable"),
                "notable_external_libs": ffmpeg_build.get("notable_external_libs"),
            },
            "searxng_configured": bool(os.environ.get("RIGHTS_PRECHECK_SEARXNG_URL", "").strip()),
        }
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
        return 0
    if args.command != "scan":
        return 2

    raw_target = args.path
    try:
        output_root = validate_local_path(args.output, label="output")
        input_target: Path | str
        if looks_like_http_url(raw_target):
            input_target = raw_target.strip()
        else:
            local_path = validate_local_path(raw_target, label="input")
            if not local_path.exists():
                print(f"input_not_found: {local_path}", file=sys.stderr)
                return 3
            if not local_path.is_file() and not local_path.is_dir():
                print(f"input_not_found: unsupported input type: {local_path}", file=sys.stderr)
                return 3
            input_target = local_path

        reference_corpus = validate_local_path(args.reference_corpus, label="reference corpus") if args.reference_corpus else None
        if reference_corpus is not None and not reference_corpus.exists():
            print(f"input_not_found: reference corpus does not exist: {reference_corpus}", file=sys.stderr)
            return 3

        lyrics_corpus_path = validate_local_path(args.lyrics_corpus, label="lyrics corpus") if args.lyrics_corpus else None
        if lyrics_corpus_path is not None and not lyrics_corpus_path.exists():
            print(f"input_not_found: lyrics corpus does not exist: {lyrics_corpus_path}", file=sys.stderr)
            return 3

        ledger_path = validate_local_path(args.rights_ledger, label="rights ledger") if args.rights_ledger else None
        if ledger_path is not None and not ledger_path.is_file():
            print(f"input_not_found: rights ledger does not exist: {ledger_path}", file=sys.stderr)
            return 3

        wl_path = validate_local_path(args.font_whitelist, label="font whitelist") if args.font_whitelist else None
        if wl_path is not None and not wl_path.is_file():
            print(f"input_not_found: font whitelist does not exist: {wl_path}", file=sys.stderr)
            return 3

        search_cfg_path = validate_local_path(args.search_config, label="search config") if args.search_config else None
        if search_cfg_path is not None and not search_cfg_path.is_file():
            print(f"input_not_found: search config does not exist: {search_cfg_path}", file=sys.stderr)
            return 3
    except ValueError as exc:
        print(f"scan_setup_error: {exc}", file=sys.stderr)
        return 3

    try:
        context = _context(args.context)
        rights_ledger = RightsLedger.from_file(ledger_path) if ledger_path else None
        font_whitelist = FontWhitelist.from_file(wl_path) if wl_path else None
        lyrics_corpus = LyricsCorpus.from_path(lyrics_corpus_path) if lyrics_corpus_path else None
        search_provider_status = load_search_provider_config(search_cfg_path)
        network_enabled = bool(args.allow_network and context.allow_external_services)
        detectors, optional_ids = resolve_detectors(
            args.detectors,
            reference_corpus=reference_corpus,
            searxng_url=args.searxng_url,
            network_enabled=network_enabled,
            rights_ledger=rights_ledger,
            font_whitelist=font_whitelist,
            lyrics_corpus=lyrics_corpus,
            allow_lyrics_search=bool(args.allow_lyrics_search),
            enable_stem_separation=bool(args.enable_stem_separation),
        )
        summary = ScanEngine(
            detectors=detectors,
            allow_network=args.allow_network,
            allow_private_urls=args.allow_private_urls,
            optional_detector_ids=optional_ids,
            export_spdx=args.export_spdx,
            search_provider_status=search_provider_status,
        ).run(
            input_path=input_target,
            output_root=output_root,
            context=context,
        )
    except ScanRunError as exc:
        print(f"scan_run_error: {exc}", file=sys.stderr)
        return 5
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"scan_setup_error: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"internal_error: {exc}", file=sys.stderr)
        return 5

    print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    if summary["status"] == "completed_with_errors":
        return 4
    if summary["status"] == "failed":
        return 5
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
