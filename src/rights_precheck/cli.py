from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import sys
from typing import Any

from . import __version__
from .audio_recognition import load_audio_recognition_config
from .detectors.audio_inspect import find_local_whisper_model
from .detectors.cli_tool import probe_external_tools, probe_optional_python_packages
from .detectors.ffmpeg_utils import inspect_ffmpeg_build
from .detectors.font_inspect import parse_font_metadata
from .detectors.screen_font_enhancers import (
    SYSTEM_COMMERCIAL_ANCHORS_ENV_VAR,
    discover_system_commercial_anchors,
    find_local_fontdna_model,
)
from .commercial_fonts import lookup_commercial_font
from .detectors.registry import TOPOLOGICAL_ORDER, resolve_detectors
from .engine import ScanEngine, ScanRunError
from .exports import build_pr_comment_markdown, write_pr_comment_markdown
from .font_catalog import (
    FontCatalog,
    LocalFontIndex,
    _validate_font_local_path,
    default_font_db_dir,
    get_font_db_status,
    index_local_font_dir,
    sync_free_fonts,
)
from .governance import (
    FAIL_ON_CHOICES,
    PolicyConfig,
    WaiverRegistry,
    convert_review_csv_to_waivers,
)
from .inventory import guess_mime, kind_for, resolve_git_changed_paths, sha256_file
from .ledger import FontWhitelist, LyricsCorpus, RightsLedger
from .models import SCHEMA_VERSION, UsageContext
from .report_bundle import write_markdown_report_bundle_from_run_dir
from .rights_taxonomy import NETWORK_CAPABILITY_MATRIX
from .search_providers import load_search_provider_config, validate_local_path
from .snapshot import looks_like_http_url


def _print_json(payload: object, *, sort_keys: bool = False) -> None:
    output = json.dumps(payload, ensure_ascii=False, sort_keys=sort_keys)
    encoding = getattr(sys.stdout, "encoding", None)
    if encoding:
        try:
            output.encode(encoding)
        except UnicodeEncodeError:
            output = json.dumps(payload, ensure_ascii=True, sort_keys=sort_keys)
    print(output)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rights-precheck")
    subcommands = parser.add_subparsers(dest="command", required=True)
    scan = subcommands.add_parser("scan", help="Inventory and precheck a local path or public blog URL")
    scan.add_argument("path", help="Local file/directory path, or http(s) URL (requires dual network consent)")
    scan.add_argument("--output", default="rights-precheck-output")
    scan.add_argument(
        "--report-dir",
        help="Export a standalone Markdown report with a risk overview, evidence, AI review, and an audit appendix",
    )
    scan.add_argument("--context")
    scan.add_argument(
        "--detectors",
        default="auto",
        help="Detector selection: auto (default), none, all, code, icons, articles, audio, images, photoshop, fonts, screen_font, video, editing_project, or comma-separated list",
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
        "--audio-recognition-config",
        help="Optional JSON config for user-supplied paid domestic audio recognition APIs (see references/audio-recognition-providers.template.json; disabled by default)",
    )
    scan.add_argument(
        "--allow-audio-recognition",
        action="store_true",
        help="Explicit opt-in to invoke user-configured paid domestic music recognition APIs (EXCLUDED by default; also requires dual network consent)",
    )
    scan.add_argument(
        "--rights-ledger",
        help="Optional (advanced) JSON authorization ledger for audio (recording + composition + sync), icons, images, and asset rights verification; see references/input-contracts.md section 2",
    )
    scan.add_argument(
        "--font-whitelist",
        help="Optional per-font SHA-256 open-license whitelist JSON for font file verification",
    )
    scan.add_argument(
        "--font-corpus-dir",
        help="Optional local directory of free-commercial font files (.ttf/.otf) to mount for offline SHA-256 verification and screen glyph comparison",
    )
    scan.add_argument(
        "--check-system-commercial-fonts",
        action="store_true",
        help="Read-only local comparison against OS-bundled commercial system fonts (never bundled/whitelisted) to suppress false free-font candidates and flag likely commercial system fonts",
    )
    scan.add_argument(
        "--enable-fontdna",
        action="store_true",
        help="Explicit opt-in to run locally cached ClosedBrain/FontDNA-V2 ONNX tie-break reranking on tight screen-font candidates (strictly offline, never downloads)",
    )
    scan.add_argument(
        "--export-spdx",
        action="store_true",
        help="Also export an optional SPDX 2.3 JSON supplement (spdx.json) alongside internal evidence files",
    )
    scan.add_argument(
        "--export-cyclonedx",
        action="store_true",
        help="Also export a CycloneDX 1.5 JSON SBOM (cyclonedx.json) covering assets and resolved lockfile dependencies",
    )
    scan.add_argument(
        "--export-notices",
        action="store_true",
        help="Also export an aggregated release-ready THIRD-PARTY-NOTICES.md attribution file",
    )
    scan.add_argument(
        "--export-sarif",
        action="store_true",
        help="Also export a SARIF 2.1.0 report (results.sarif) for GitHub Code Scanning / IDE viewers",
    )
    scan.add_argument(
        "--export-all",
        action="store_true",
        help="Export all compliance supplements (SPDX 2.3, CycloneDX 1.5, THIRD-PARTY-NOTICES.md, and SARIF 2.1.0)",
    )
    scan.add_argument(
        "--policy",
        help="Optional project Policy-as-Code JSON/YAML file defining allow_licenses, deny_licenses, review_licenses, and exceptions",
    )
    scan.add_argument(
        "--waivers",
        help="Optional waivers JSON file or edited review-queue.csv for auditable human-review closure",
    )
    scan.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="none",
        help="CI gate threshold: return exit code 2 if any unwaived finding meets or exceeds this risk level (default: none)",
    )
    scan.add_argument(
        "--git-diff",
        help="Incremental git scan: only scan files added/modified since <git-ref> (plus root license/manifest context)",
    )
    scan.add_argument(
        "--changed-only",
        action="store_true",
        help="Incremental git scan: only scan uncommitted/staged/untracked working-tree changes (plus root license/manifest context)",
    )
    scan.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=1,
        help="Parallel worker count for file-scope detectors and ScanCode --processes (default: 1)",
    )
    scan.add_argument(
        "--enable-stem-separation",
        action="store_true",
        help="Explicit opt-in to use locally installed offline Demucs (requires RIGHTS_PRECHECK_DEMUCS_REPO local weights; default uses free built-in FFmpeg isolation)",
    )
    scan.add_argument(
        "--follow-project-media",
        action="store_true",
        help=(
            "Explicit opt-in to read media referenced by editing projects (Premiere .prproj, CapCut/JianYing drafts, "
            "FCPXML, MLT) that live OUTSIDE the scan root; network/UNC paths are never followed. Off by default: "
            "such references are only listed"
        ),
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
    font_db = subcommands.add_parser(
        "font-db",
        help="Inspect, index, or explicitly sync the local offline free-commercial font database",
    )
    font_db_sub = font_db.add_subparsers(dest="font_db_command", required=True)

    fdb_status = font_db_sub.add_parser(
        "status",
        help="Show built-in free-commercial font catalog and local indexed font cache status",
    )
    fdb_status.add_argument("--dir", help="Optional local font DB cache directory override")

    fdb_lookup = font_db_sub.add_parser(
        "commercial-lookup",
        help="Find a family or PostScript name in the bundled commercial font reference catalog (offline)",
    )
    fdb_lookup.add_argument("name", help="Exact family, style, or PostScript name")

    fdb_list = font_db_sub.add_parser(
        "list",
        help="List built-in catalog fonts with local synced status",
    )
    fdb_list.add_argument("--script", choices=["zh", "latin"], help="Filter by script")
    fdb_list.add_argument(
        "--category",
        choices=["open_source", "free_commercial_proprietary", "conditional_free_commercial"],
        help="Filter by license category",
    )
    fdb_list.add_argument(
        "--synced-only",
        action="store_true",
        help="Only include fonts currently indexed in the local font DB",
    )
    fdb_list.add_argument("--dir", help="Optional local font DB cache directory override")

    fdb_sync = font_db_sub.add_parser(
        "sync",
        help="Explicitly download and index catalog-whitelisted official free-commercial fonts over HTTPS",
    )
    fdb_sync.add_argument(
        "--profile",
        choices=["zh-core", "latin-core", "all"],
        default="zh-core",
        help="Sync profile when --families is not provided (default: zh-core)",
    )
    fdb_sync.add_argument(
        "--families",
        help="Comma-separated catalog font_id list to sync (overrides --profile)",
    )
    fdb_sync.add_argument("--dir", help="Optional local font DB cache directory override")

    fdb_index = font_db_sub.add_parser(
        "index",
        help="Offline-index a local directory of .ttf/.otf free-commercial font files into the local font DB",
    )
    fdb_index.add_argument(
        "--dir",
        required=True,
        help="Local source directory containing .ttf/.otf font files to index",
    )
    fdb_index.add_argument(
        "--cache-dir",
        help="Optional local font DB cache directory override",
    )

    # Scaffold subcommands: ledger, whitelist, waiver
    ledger_cmd = subcommands.add_parser(
        "ledger",
        help="Advanced: initialize or add SHA-256-bound records to a --rights-ledger JSON file",
    )
    ledger_sub = ledger_cmd.add_subparsers(dest="ledger_command", required=True)
    l_init = ledger_sub.add_parser("init", help="Create a blank rights-ledger JSON file")
    l_init.add_argument("ledger_file", help="Target rights ledger JSON path")
    l_add = ledger_sub.add_parser("add", help="Compute SHA-256 of an asset and upsert a schema-valid ledger record")
    l_add.add_argument("ledger_file", help="Target rights ledger JSON path")
    l_add.add_argument("asset_file", help="Local audio/image/icon asset file")
    l_add.add_argument("--license", required=True, help="License identifier or agreement name")
    l_add.add_argument("--author", default="", help="Author / rightsholder / artist")
    l_add.add_argument("--title", default="", help="Asset or song title")
    l_add.add_argument("--source-url", default="", help="Purchase / official source URL")
    l_add.add_argument("--commercial-ok", action="store_true", help="Mark commercial_ok=true")
    l_add.add_argument("--redistribution-ok", action="store_true", help="Mark redistribution_ok=true")
    l_add.add_argument("--modification-ok", action="store_true", help="Mark modification_ok=true")
    l_add.add_argument("--sync-ok", action="store_true", help="Mark sync_ok=true (for video synchronization)")
    l_add.add_argument("--regions", default="global", help="Comma-separated allowed regions (default: global)")
    l_add.add_argument("--platforms", default="all", help="Comma-separated allowed platforms (default: all)")
    l_add.add_argument("--notes", default="", help="Optional authorization proof / invoice reference")

    wl_cmd = subcommands.add_parser(
        "whitelist",
        help="Manage per-font SHA-256 --font-whitelist JSON records",
    )
    wl_sub = wl_cmd.add_subparsers(dest="whitelist_command", required=True)
    wl_add = wl_sub.add_parser("add", help="Inspect a font file, compute SHA-256, and upsert into whitelist JSON")
    wl_add.add_argument("whitelist_file", help="Target font whitelist JSON path")
    wl_add.add_argument("font_file", help="Local font file (.ttf/.otf/.woff/.woff2/.ttc)")
    wl_add.add_argument("--license", required=True, help="Verified SPDX or commercial license")
    wl_add.add_argument("--source-url", default="", help="Official font source URL")
    wl_add.add_argument("--commercial-use", action="store_true", help="Mark commercial_use=true")
    wl_add.add_argument("--redistribution-allowed", action="store_true", help="Mark redistribution_allowed=true")
    wl_add.add_argument("--embedding-allowed", action="store_true", help="Mark embedding_allowed=true")
    wl_add.add_argument("--modification-allowed", action="store_true", help="Mark modification_allowed=true")
    wl_add.add_argument("--rfn", default="", help="Optional Reserved Font Name")
    wl_add.add_argument("--regions", default="global", help="Comma-separated allowed regions (default: global)")
    wl_add.add_argument("--platforms", default="all", help="Comma-separated allowed platforms (default: all)")

    waiver_cmd = subcommands.add_parser(
        "waiver",
        help="Convert edited review-queue.csv approvals into SHA-256-bound waivers.json",
    )
    waiver_sub = waiver_cmd.add_subparsers(dest="waiver_command", required=True)
    w_apply = waiver_sub.add_parser("apply", help="Build waivers.json from an edited review-queue.csv")
    w_apply.add_argument("--review-csv", required=True, help="Path to edited review-queue.csv")
    w_apply.add_argument("--output", required=True, help="Output waivers.json path")
    w_apply.add_argument("--assets-jsonl", help="Optional assets.jsonl for SHA-256 binding (auto-detected if sibling)")
    w_apply.add_argument("--reviewer", default="manual-reviewer", help="Default reviewer identity")
    w_apply.add_argument("--expires-at", help="Optional default expiration date (YYYY-MM-DD)")

    pr_cmd = subcommands.add_parser(
        "pr-comment",
        help="Render an idempotent Markdown PR review comment from a completed scan run directory",
    )
    pr_cmd.add_argument("--run-dir", required=True, help="Scan output root or specific run directory containing findings.jsonl")
    pr_cmd.add_argument("--output", help="Optional Markdown file path to write (prints to stdout when omitted)")
    pr_cmd.add_argument("--max-rows", type=int, default=30, help="Maximum rows per table section (default: 30)")
    pr_cmd.add_argument(
        "--include-context-only",
        action="store_true",
        help="Also include untouched root context-only findings from incremental scans",
    )
    rb_cmd = subcommands.add_parser(
        "report-bundle",
        help="Generate or export a standalone Markdown review report folder from a completed scan run directory",
    )
    rb_cmd.add_argument("--run-dir", required=True, help="Scan output root or specific run directory containing findings.jsonl")
    rb_cmd.add_argument("--output", required=True, help="Target directory for the Markdown review report folder")
    return parser


def _context(path: str | None) -> UsageContext:
    if path is None:
        return UsageContext()
    context_path = validate_local_path(path, label="context")
    payload = json.loads(context_path.read_text(encoding="utf-8"))
    return UsageContext.from_dict(payload)


def _run_font_db(args: argparse.Namespace) -> int:
    subcmd = args.font_db_command
    try:
        if subcmd == "commercial-lookup":
            _print_json({"query": args.name, "match": lookup_commercial_font(args.name)})
            return 0

        if subcmd == "status":
            cache_dir = _validate_font_local_path(args.dir, label="font db dir") if args.dir else None
            if cache_dir is not None and cache_dir.exists() and not cache_dir.is_dir():
                print(f"font_db_error: font db dir is not a directory: {cache_dir}", file=sys.stderr)
                return 3
            payload = get_font_db_status(cache_dir=cache_dir)
            _print_json(payload, sort_keys=True)
            return 0

        if subcmd == "list":
            cache_dir = _validate_font_local_path(args.dir, label="font db dir") if args.dir else None
            if cache_dir is not None and cache_dir.exists() and not cache_dir.is_dir():
                print(f"font_db_error: font db dir is not a directory: {cache_dir}", file=sys.stderr)
                return 3
            catalog = FontCatalog.load_builtin()
            index = LocalFontIndex.load(cache_dir=cache_dir, catalog=catalog)
            renderable = index.renderable_fonts()
            synced_ids = {
                str(entry.get("catalog_font_id", "")).strip().lower()
                for entry in renderable
                if str(entry.get("catalog_font_id", "")).strip()
            }
            fonts_out: list[dict[str, object]] = []
            for entry in catalog.list_fonts(script=args.script, category=args.category):
                is_synced = str(entry.get("font_id", "")).strip().lower() in synced_ids
                if args.synced_only and not is_synced:
                    continue
                item = dict(entry)
                item["synced"] = is_synced
                fonts_out.append(item)
            resolved_dir = cache_dir if cache_dir is not None else default_font_db_dir()
            payload = {
                "catalog_version": catalog.catalog_version,
                "cache_dir": str(resolved_dir),
                "count": len(fonts_out),
                "live_renderable_files_count": len(renderable),
                "indexed_records_count": index.indexed_records_count,
                "fonts": fonts_out,
            }
            _print_json(payload, sort_keys=True)
            return 0

        if subcmd == "sync":
            cache_dir = _validate_font_local_path(args.dir, label="font db dir") if args.dir else None
            if cache_dir is not None and cache_dir.exists() and not cache_dir.is_dir():
                print(f"font_db_error: font db dir is not a directory: {cache_dir}", file=sys.stderr)
                return 3
            families: list[str] | None = None
            if args.families is not None:
                families = [tok.strip() for tok in args.families.split(",") if tok.strip()]
                if not families:
                    print("font_db_error: --families must contain at least one font_id", file=sys.stderr)
                    return 3
            result = sync_free_fonts(
                profile=args.profile,
                families=families,
                cache_dir=cache_dir,
            )
            _print_json(result, sort_keys=True)
            if result.get("errors"):
                return 4
            return 0

        if subcmd == "index":
            source_dir = _validate_font_local_path(args.dir, label="font source dir")
            if not source_dir.exists() or not source_dir.is_dir():
                print(
                    f"input_not_found: font source dir does not exist or is not a directory: {source_dir}",
                    file=sys.stderr,
                )
                return 3
            cache_dir = (
                _validate_font_local_path(args.cache_dir, label="font db cache dir")
                if args.cache_dir
                else None
            )
            if cache_dir is not None and cache_dir.exists() and not cache_dir.is_dir():
                print(
                    f"font_db_error: font db cache dir is not a directory: {cache_dir}",
                    file=sys.stderr,
                )
                return 3
            result = index_local_font_dir(source_dir, cache_dir=cache_dir, persist=True)
            _print_json(result, sort_keys=True)
            return 0
    except (OSError, ValueError) as exc:
        print(f"font_db_error: {exc}", file=sys.stderr)
        return 3
    return 2


def _load_json_list_or_records(path: Path, key: str) -> tuple[list[dict[str, object]], bool]:
    if not path.exists():
        return [], True
    raw = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(raw, list):
        return [dict(r) for r in raw if isinstance(r, dict)], False
    if isinstance(raw, dict) and isinstance(raw.get(key), list):
        return [dict(r) for r in raw[key] if isinstance(r, dict)], True
    raise ValueError(f"existing file must be a JSON list or object containing '{key}': {path}")


def _write_json_records(path: Path, records: list[dict[str, object]], key: str, wrapped: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: object = {"schema_version": "1.0", key: records} if wrapped else records
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _run_ledger(args: argparse.Namespace) -> int:
    try:
        ledger_path = validate_local_path(args.ledger_file, label="ledger file")
        if args.ledger_command == "init":
            if ledger_path.exists():
                print(f"ledger_error: file already exists: {ledger_path}", file=sys.stderr)
                return 3
            _write_json_records(ledger_path, [], "records", wrapped=True)
            _print_json({"ledger_file": str(ledger_path), "record_count": 0})
            return 0
        if args.ledger_command == "add":
            asset_path = validate_local_path(args.asset_file, label="asset file")
            if not asset_path.is_file():
                print(f"input_not_found: asset file does not exist: {asset_path}", file=sys.stderr)
                return 3
            digest = sha256_file(asset_path)
            asset_kind = kind_for(asset_path, guess_mime(asset_path))
            regions = [r.strip() for r in str(args.regions).split(",") if r.strip()] or ["global"]
            platforms = [p.strip() for p in str(args.platforms).split(",") if p.strip()] or ["all"]
            today = datetime.now(timezone.utc).date().isoformat()
            entry: dict[str, object] = {
                "sha256": digest,
                "path": asset_path.name,
                "license": args.license.strip(),
                "author": args.author.strip() or None,
                "source_url": args.source_url.strip() or None,
                "checked_at": today,
                "cleared": True,
                "commercial_ok": bool(args.commercial_ok),
                "redistribution_ok": bool(args.redistribution_ok),
                "modification_ok": bool(args.modification_ok),
                "regions": regions,
                "platforms": platforms,
            }
            if args.notes.strip():
                entry["notes"] = args.notes.strip()
            if asset_kind == "audio":
                entry["song_title"] = args.title.strip() or asset_path.stem
                entry["artist"] = args.author.strip() or None
                entry["sync_ok"] = bool(args.sync_ok)
                layer = {
                    "cleared": True,
                    "license": args.license.strip(),
                    "commercial_ok": bool(args.commercial_ok),
                    "redistribution_ok": bool(args.redistribution_ok),
                    "modification_ok": bool(args.modification_ok),
                    "sync_ok": bool(args.sync_ok),
                    "regions": regions,
                    "platforms": platforms,
                    "checked_at": today,
                }
                entry["recording_rights"] = dict(layer)
                entry["composition_rights"] = dict(layer)
            records, wrapped = _load_json_list_or_records(ledger_path, "records")
            records = [r for r in records if str(r.get("sha256", "")).removeprefix("sha256:").lower() != digest.lower()]
            records.append(entry)
            _write_json_records(ledger_path, records, "records", wrapped=wrapped)
            _print_json({"ledger_file": str(ledger_path), "sha256": digest, "kind": asset_kind, "record_count": len(records)})
            return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ledger_error: {exc}", file=sys.stderr)
        return 3
    return 2


def _run_whitelist(args: argparse.Namespace) -> int:
    try:
        wl_path = validate_local_path(args.whitelist_file, label="whitelist file")
        if args.whitelist_command == "add":
            font_path = validate_local_path(args.font_file, label="font file")
            if not font_path.is_file():
                print(f"input_not_found: font file does not exist: {font_path}", file=sys.stderr)
                return 3
            digest = sha256_file(font_path)
            parsed = parse_font_metadata(font_path)
            summary = parsed.get("summary") if isinstance(parsed, dict) else {}
            font_name = str((summary or {}).get("full_name") or (summary or {}).get("family") or font_path.stem).strip()
            version = str((summary or {}).get("version") or "1.0").strip()
            regions = [r.strip() for r in str(args.regions).split(",") if r.strip()] or ["global"]
            platforms = [p.strip() for p in str(args.platforms).split(",") if p.strip()] or ["all"]
            today = datetime.now(timezone.utc).date().isoformat()
            entry: dict[str, object] = {
                "font_name": font_name,
                "version": version,
                "sha256": digest,
                "license": args.license.strip(),
                "source_url": args.source_url.strip() or "https://example.invalid/local-reviewed-font",
                "checked_at": today,
                "commercial_use": bool(args.commercial_use),
                "redistribution_allowed": bool(args.redistribution_allowed),
                "embedding_allowed": bool(args.embedding_allowed),
                "modification_allowed": bool(args.modification_allowed),
                "regions": regions,
                "platforms": platforms,
            }
            if args.rfn.strip():
                entry["reserved_font_name"] = args.rfn.strip()
            records, wrapped = _load_json_list_or_records(wl_path, "fonts")
            records = [r for r in records if str(r.get("sha256", "")).removeprefix("sha256:").lower() != digest.lower()]
            records.append(entry)
            _write_json_records(wl_path, records, "fonts", wrapped=wrapped)
            _print_json({"whitelist_file": str(wl_path), "font_name": font_name, "version": version, "sha256": digest, "record_count": len(records)})
            return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"whitelist_error: {exc}", file=sys.stderr)
        return 3
    return 2


def _run_waiver(args: argparse.Namespace) -> int:
    try:
        if args.waiver_command == "apply":
            csv_path = validate_local_path(args.review_csv, label="review csv")
            out_path = validate_local_path(args.output, label="waivers output")
            assets_jsonl = validate_local_path(args.assets_jsonl, label="assets jsonl") if args.assets_jsonl else None
            if not csv_path.is_file():
                print(f"input_not_found: review csv does not exist: {csv_path}", file=sys.stderr)
                return 3
            doc = convert_review_csv_to_waivers(
                csv_path,
                assets_jsonl=assets_jsonl,
                default_reviewer=args.reviewer,
                expires_at=args.expires_at,
            )
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            _print_json({"output": str(out_path), "waiver_count": len(doc["waivers"])})
            return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"waiver_error: {exc}", file=sys.stderr)
        return 3
    return 2


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "doctor":
        ffmpeg_build = inspect_ffmpeg_build()
        whisper_path, whisper_label = find_local_whisper_model()
        try:
            font_db_status: dict[str, Any] = get_font_db_status()
        except (ValueError, OSError) as exc:
            font_db_status = {"valid": False, "error": str(exc)}
        sys_anchors = discover_system_commercial_anchors()
        fontdna_model = find_local_fontdna_model()
        payload = {
            "schema_version": SCHEMA_VERSION,
            "package_version": __version__,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "default_mode": "auto",
            "topological_detectors": list(TOPOLOGICAL_ORDER),
            "builtin_detectors": [
                "editing_project_inspect",
                "builtin_code_declarations",
                "icon_inspect",
                "article_inspect",
                "article_similarity",
                "audio_inspect",
                "image_inspect",
                "photoshop_inspect",
                "font_inspect",
                "screen_font_inspect",
                "video_pipeline",
            ],
            "font_db": font_db_status,
            "screen_font_enhancers": {
                "system_commercial_anchors_count": len(sys_anchors),
                "system_commercial_anchors_opt_in_flag": "--check-system-commercial-fonts",
                "fontdna_model_ready": fontdna_model is not None,
                "fontdna_model_path": str(fontdna_model) if fontdna_model is not None else None,
                "fontdna_opt_in_flag": "--enable-fontdna",
                "network_download_allowed": False,
            },
            "free_offline_policy": NETWORK_CAPABILITY_MATRIX,
            "search_providers": load_search_provider_config(None),
            "audio_recognition_providers": load_audio_recognition_config(None).to_public_dict(),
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
        _print_json(payload, sort_keys=True)
        return 0
    if args.command == "font-db":
        return _run_font_db(args)
    if args.command == "ledger":
        return _run_ledger(args)
    if args.command == "whitelist":
        return _run_whitelist(args)
    if args.command == "waiver":
        return _run_waiver(args)
    if args.command == "pr-comment":
        try:
            rdir = validate_local_path(args.run_dir, label="run dir")
            if args.output:
                out_p = validate_local_path(args.output, label="pr comment output")
                write_pr_comment_markdown(
                    rdir,
                    out_p,
                    max_rows=max(1, int(args.max_rows)),
                    include_context_only=bool(args.include_context_only),
                )
                _print_json({"pr_comment_path": str(out_p)})
            else:
                print(
                    build_pr_comment_markdown(
                        rdir,
                        max_rows=max(1, int(args.max_rows)),
                        include_context_only=bool(args.include_context_only),
                    ),
                    end="",
                )
            return 0
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"pr_comment_error: {exc}", file=sys.stderr)
            return 3
    if args.command == "report-bundle":
        try:
            rdir = validate_local_path(args.run_dir, label="run dir")
            out_dir = validate_local_path(args.output, label="report bundle dir")
            bundle_path = write_markdown_report_bundle_from_run_dir(rdir, out_dir)
            _print_json({"report_bundle_dir": str(bundle_path)})
            return 0
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"report_bundle_error: {exc}", file=sys.stderr)
            return 3
    if args.command != "scan":
        return 2

    raw_target = args.path
    try:
        output_root = validate_local_path(args.output, label="output")
        report_dir = validate_local_path(args.report_dir, label="report dir") if args.report_dir else None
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

        policy_path = validate_local_path(args.policy, label="policy") if args.policy else None
        if policy_path is not None and not policy_path.is_file():
            print(f"input_not_found: policy file does not exist: {policy_path}", file=sys.stderr)
            return 3

        waivers_path = validate_local_path(args.waivers, label="waivers") if args.waivers else None
        if waivers_path is not None and not waivers_path.is_file():
            print(f"input_not_found: waivers file does not exist: {waivers_path}", file=sys.stderr)
            return 3

        font_corpus_dir = (
            _validate_font_local_path(args.font_corpus_dir, label="font corpus dir")
            if args.font_corpus_dir
            else None
        )
        if font_corpus_dir is not None and (not font_corpus_dir.exists() or not font_corpus_dir.is_dir()):
            print(
                f"input_not_found: font corpus dir does not exist or is not a directory: {font_corpus_dir}",
                file=sys.stderr,
            )
            return 3

        search_cfg_path = validate_local_path(args.search_config, label="search config") if args.search_config else None
        if search_cfg_path is not None and not search_cfg_path.is_file():
            print(f"input_not_found: search config does not exist: {search_cfg_path}", file=sys.stderr)
            return 3

        audio_rec_cfg_path = (
            validate_local_path(args.audio_recognition_config, label="audio recognition config")
            if args.audio_recognition_config
            else None
        )
        if audio_rec_cfg_path is not None and not audio_rec_cfg_path.is_file():
            print(f"input_not_found: audio recognition config does not exist: {audio_rec_cfg_path}", file=sys.stderr)
            return 3

        include_paths: set[str] | None = None
        if args.git_diff or args.changed_only:
            if not isinstance(input_target, Path) or not input_target.is_dir():
                print("scan_setup_error: --git-diff / --changed-only requires a local git directory input", file=sys.stderr)
                return 3
            include_paths = resolve_git_changed_paths(input_target, args.git_diff if args.git_diff else None)
    except ValueError as exc:
        print(f"scan_setup_error: {exc}", file=sys.stderr)
        return 3

    try:
        context = _context(args.context)
        rights_ledger = RightsLedger.from_file(ledger_path) if ledger_path else None
        font_whitelist = FontWhitelist.from_file(wl_path) if wl_path else None
        policy_cfg = PolicyConfig.from_file(policy_path) if policy_path else None
        waiver_reg = WaiverRegistry.from_file(waivers_path) if waivers_path else None
        lyrics_corpus = LyricsCorpus.from_path(lyrics_corpus_path) if lyrics_corpus_path else None
        search_provider_status = load_search_provider_config(search_cfg_path)
        audio_recognition_config = load_audio_recognition_config(
            audio_rec_cfg_path,
            allow_env_enable=bool(args.allow_audio_recognition),
        )
        network_enabled = bool(args.allow_network and context.allow_external_services)
        jobs = max(1, int(args.jobs))
        check_sys_comm = bool(
            args.check_system_commercial_fonts
            or os.environ.get(SYSTEM_COMMERCIAL_ANCHORS_ENV_VAR, "").strip().lower() in {"1", "true", "yes"}
        )
        detectors, optional_ids = resolve_detectors(
            args.detectors,
            reference_corpus=reference_corpus,
            searxng_url=args.searxng_url,
            network_enabled=network_enabled,
            rights_ledger=rights_ledger,
            font_whitelist=font_whitelist,
            lyrics_corpus=lyrics_corpus,
            allow_lyrics_search=bool(args.allow_lyrics_search),
            audio_recognition_config=audio_recognition_config,
            allow_audio_recognition=bool(args.allow_audio_recognition),
            enable_stem_separation=bool(args.enable_stem_separation),
            font_corpus_dir=font_corpus_dir,
            jobs=jobs,
            follow_project_media=bool(args.follow_project_media),
            check_system_commercial_fonts=check_sys_comm,
            enable_fontdna=bool(args.enable_fontdna),
        )
        export_all = bool(args.export_all)
        summary = ScanEngine(
            detectors=detectors,
            allow_network=args.allow_network,
            allow_private_urls=args.allow_private_urls,
            optional_detector_ids=optional_ids,
            export_spdx=bool(args.export_spdx or export_all),
            export_cyclonedx=bool(args.export_cyclonedx or export_all),
            export_notices=bool(args.export_notices or export_all),
            export_sarif=bool(args.export_sarif or export_all),
            policy=policy_cfg,
            waivers=waiver_reg,
            fail_on=args.fail_on,
            include_paths=include_paths,
            jobs=jobs,
            search_provider_status=search_provider_status,
            report_dir=report_dir,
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

    _print_json(summary, sort_keys=True)
    if summary["status"] == "completed_with_errors":
        return 4
    if summary["status"] == "failed":
        return 5
    if summary.get("gate_failed"):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
