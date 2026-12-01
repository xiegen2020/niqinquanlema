from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import sys

from . import __version__
from .detectors.cli_tool import probe_external_tools
from .detectors.registry import resolve_detectors
from .engine import ScanEngine, ScanRunError
from .models import SCHEMA_VERSION, UsageContext


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rights-precheck")
    subcommands = parser.add_subparsers(dest="command", required=True)
    scan = subcommands.add_parser("scan", help="Inventory and precheck a local file or directory")
    scan.add_argument("path")
    scan.add_argument("--output", default="rights-precheck-output")
    scan.add_argument("--context")
    scan.add_argument(
        "--detectors",
        default="auto",
        help="Detector selection: auto (default), none, or comma-separated list (builtin,scancode,reuse)",
    )
    scan.add_argument("--allow-network", action="store_true")
    subcommands.add_parser(
        "doctor",
        help="Inspect local Python runtime, built-in detectors, and external open-source CLI availability",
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
            "builtin_detectors": ["builtin_code_declarations"],
            "external_tools": probe_external_tools(),
        }
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
        return 0
    if args.command != "scan":
        return 2

    input_path = Path(args.path).expanduser().absolute()
    output_root = Path(args.output).expanduser().absolute()
    if not input_path.exists():
        print(f"input_not_found: {input_path}", file=sys.stderr)
        return 3
    if not input_path.is_file() and not input_path.is_dir():
        print(f"input_not_found: unsupported input type: {input_path}", file=sys.stderr)
        return 3

    try:
        context = _context(args.context)
        detectors, optional_ids = resolve_detectors(args.detectors)
        summary = ScanEngine(
            detectors=detectors,
            allow_network=args.allow_network,
            optional_detector_ids=optional_ids,
        ).run(
            input_path=input_path,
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
