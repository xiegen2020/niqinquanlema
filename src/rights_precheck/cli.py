from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import sys

from . import __version__
from .detectors.cli_tool import probe_external_tools, probe_optional_python_packages
from .detectors.registry import resolve_detectors
from .engine import ScanEngine, ScanRunError
from .models import SCHEMA_VERSION, UsageContext
from .snapshot import is_http_url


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
        help="Detector selection: auto (default), none, code, articles, or comma-separated list",
    )
    scan.add_argument(
        "--reference-corpus",
        help="Optional local directory/file of reference articles for offline similarity comparison",
    )
    scan.add_argument(
        "--searxng-url",
        help="Optional controlled SearXNG instance URL for candidate discovery (requires dual network consent)",
    )
    scan.add_argument("--allow-network", action="store_true")
    subcommands.add_parser(
        "doctor",
        help="Inspect local Python runtime, built-in detectors, optional packages, and external CLI availability",
    )
    return parser


def _context(path: str | None) -> UsageContext:
    if path is None:
        return UsageContext()
    context_path = Path(path).expanduser().absolute()
    payload = json.loads(context_path.read_text(encoding="utf-8"))
    return UsageContext.from_dict(payload)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "doctor":
        payload = {
            "schema_version": SCHEMA_VERSION,
            "package_version": __version__,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "default_mode": "auto",
            "builtin_detectors": [
                "builtin_code_declarations",
                "article_inspect",
                "article_similarity",
            ],
            "external_tools": probe_external_tools(),
            "optional_python_packages": probe_optional_python_packages(),
            "searxng_configured": bool(os.environ.get("RIGHTS_PRECHECK_SEARXNG_URL", "").strip()),
        }
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
        return 0
    if args.command != "scan":
        return 2

    raw_target = args.path
    output_root = Path(args.output).expanduser().absolute()
    input_target: Path | str
    if is_http_url(raw_target):
        input_target = raw_target.strip()
    else:
        local_path = Path(raw_target).expanduser().absolute()
        if not local_path.exists():
            print(f"input_not_found: {local_path}", file=sys.stderr)
            return 3
        if not local_path.is_file() and not local_path.is_dir():
            print(f"input_not_found: unsupported input type: {local_path}", file=sys.stderr)
            return 3
        input_target = local_path

    reference_corpus = Path(args.reference_corpus).expanduser().absolute() if args.reference_corpus else None
    if reference_corpus is not None and not reference_corpus.exists():
        print(f"input_not_found: reference corpus does not exist: {reference_corpus}", file=sys.stderr)
        return 3

    try:
        context = _context(args.context)
        network_enabled = bool(args.allow_network and context.allow_external_services)
        detectors, optional_ids = resolve_detectors(
            args.detectors,
            reference_corpus=reference_corpus,
            searxng_url=args.searxng_url,
            network_enabled=network_enabled,
        )
        summary = ScanEngine(
            detectors=detectors,
            allow_network=args.allow_network,
            optional_detector_ids=optional_ids,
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
