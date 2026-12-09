from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import traceback
from typing import Any, Iterable
import uuid

from .cache import Cache, bundle_content_id, canonical_json
from .detectors.base import (
    AvailabilityResult,
    Detector,
    DetectorResult,
    RunContext,
    WorkspaceDetectorResult,
)
from .detectors.cli_tool import ToolMissingError, set_untrusted_roots
from .exports import write_cyclonedx_document, write_sarif_document, write_third_party_notices
from .governance import PolicyConfig, WaiverRegistry, evaluate_fail_on
from .inventory import InventoryItem, scan_inventory, sha256_file
from .models import Asset, ErrorRecord, Finding, UsageContext, make_finding_id
from .report import write_reports
from .report_bundle import write_markdown_report_bundle
from .rights_taxonomy import infer_rights_implicated
from .snapshot import SnapshotError, fetch_url_snapshot, looks_like_http_url, sanitize_url_for_report
from .spdx_export import write_spdx_document


class ScanRunError(RuntimeError):
    """An error after a run directory has been created."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _atomic_text(path: Path, text: str) -> None:
    temporary = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def _atomic_json(path: Path, payload: Any) -> None:
    _atomic_text(path, canonical_json(payload))


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value)


def _mark(items: Iterable[InventoryItem], coverage: str) -> None:
    for item in items:
        if coverage == "failed":
            item.asset.coverage = "failed"
        elif coverage == "checked" and item.asset.coverage != "failed":
            item.asset.coverage = "checked"


def _finding_for(
    template: dict[str, Any],
    detector: Detector,
    asset_id: str,
    index: int,
    raw_result_path: str,
    cache_hit: bool,
) -> Finding:
    method = template.get("method", "metadata")
    if not isinstance(method, str) or not method:
        raise ValueError("finding method must be a non-empty string")
    optional_names = (
        "location", "candidate", "license", "coverage", "rights_implicated",
        "missing_evidence", "recommendations", "review_status",
    )
    options = {
        name: deepcopy(template[name])
        for name in optional_names
        if name in template
    }
    evidence = deepcopy(template.get("evidence", {}))
    if not isinstance(evidence, dict):
        raise ValueError("finding evidence must be a dictionary")
    evidence["raw_result_path"] = raw_result_path
    evidence["cache_hit"] = cache_hit
    options["evidence"] = evidence
    status_val = template.get("status", "needs_information")
    risk_val = template.get("risk", "needs_evidence")
    if not options.get("rights_implicated"):
        options["rights_implicated"] = infer_rights_implicated(
            detector=detector.detector_id,
            method=method,
            status=status_val,
            risk=risk_val,
            license_info=options.get("license"),
            evidence=evidence,
            candidate=options.get("candidate"),
        )
    return Finding(
        finding_id=make_finding_id(detector.detector_id, asset_id, method, index),
        asset_id=asset_id,
        detector=detector.detector_id,
        detector_version=detector.version,
        method=method,
        status=status_val,
        risk=risk_val,
        **options,
    )


def _manifest_entry(
    detector: Detector,
    availability: AvailabilityResult,
    *,
    execution_status: str = "not_applicable",
) -> dict[str, Any]:
    return {
        "detector_id": detector.detector_id,
        "version": detector.version,
        "scope": detector.scope,
        "requires_network": detector.requires_network,
        "context_sensitive": detector.context_sensitive,
        "execution_status": execution_status,
        "availability": availability.to_dict(),
        "components": [component.to_dict() for component in detector.components()],
    }


def _run_document(
    run_id: str,
    input_target: Path | str,
    started_at: str,
    finished_at: str | None,
    status: str,
    assets: list[Asset],
    findings: list[Finding],
    errors: list[ErrorRecord],
    warnings: list[dict[str, Any]],
    detectors_manifest: list[dict[str, Any]],
    input_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "run_id": run_id,
        "input_path": str(input_target),
        "input_snapshot": input_snapshot,
        "started_at": started_at,
        "finished_at": finished_at,
        "status": status,
        "asset_count": len(assets),
        "finding_count": len(findings),
        "failure_count": len(errors),
        "detectors_manifest": detectors_manifest,
        "errors": [error.to_dict() for error in errors],
        "warnings": warnings,
    }


def _derived_asset_from_dict(payload: dict[str, Any]) -> Asset:
    return Asset(
        asset_id=payload["asset_id"],
        content_id=payload["content_id"],
        kind=payload["kind"],
        path=payload["path"],
        mime=payload.get("mime", "application/octet-stream"),
        size=int(payload.get("size", 0)),
        source_path=payload.get("source_path", payload["path"]),
        source_url=payload.get("source_url"),
        container_path=payload.get("container_path"),
        parent_asset_id=payload.get("parent_asset_id"),
        location=payload.get("location"),
        metadata=dict(payload.get("metadata", {})),
        provenance=list(payload.get("provenance", [])),
        extraction=dict(
            payload.get(
                "extraction",
                {"tool": "derived", "version": "1.0", "parameters": {}, "warnings": []},
            )
        ),
        warnings=list(payload.get("warnings", [])),
        coverage=payload.get("coverage", "out_of_scope"),
    )


def _cached_derived_assets_intact(result: WorkspaceDetectorResult) -> bool:
    """Verify every locally extracted derived file referenced by a cached result still exists and matches its SHA-256."""
    for payload in result.derived_assets:
        meta = payload.get("metadata") if isinstance(payload, dict) else None
        if not isinstance(meta, dict):
            continue
        local_str = meta.get("local_extracted_path")
        if not isinstance(local_str, str) or not local_str:
            continue
        local_path = Path(local_str)
        if not local_path.is_file():
            return False
        expected_cid = str(payload.get("content_id", ""))
        if expected_cid.startswith("sha256:"):
            try:
                actual_cid = "sha256:" + sha256_file(local_path)
            except OSError:
                return False
            if actual_cid != expected_cid:
                return False
    return True


class ScanEngine:
    def __init__(
        self,
        detectors: Iterable[Detector] = (),
        *,
        allow_network: bool = False,
        allow_private_urls: bool = False,
        optional_detector_ids: Iterable[str] = (),
        export_spdx: bool = False,
        export_cyclonedx: bool = False,
        export_notices: bool = False,
        export_sarif: bool = False,
        policy: PolicyConfig | None = None,
        waivers: WaiverRegistry | None = None,
        fail_on: str = "none",
        include_paths: set[str] | None = None,
        jobs: int = 1,
        search_provider_status: dict[str, Any] | None = None,
        report_dir: Path | None = None,
    ) -> None:
        self.detectors = tuple(detectors)
        self.allow_network = allow_network
        self.allow_private_urls = allow_private_urls
        self.optional_detector_ids = frozenset(optional_detector_ids)
        self.export_spdx = bool(export_spdx)
        self.export_cyclonedx = bool(export_cyclonedx)
        self.export_notices = bool(export_notices)
        self.export_sarif = bool(export_sarif)
        self.policy = policy
        self.waivers = waivers
        self.fail_on = str(fail_on or "none").strip().lower()
        self.include_paths = include_paths
        self.jobs = max(1, int(jobs))
        self.search_provider_status = search_provider_status
        self.report_dir = report_dir.absolute() if report_dir is not None else None

    def run(
        self,
        input_path: Path | str,
        output_root: Path,
        context: UsageContext,
    ) -> dict[str, Any]:
        is_url = looks_like_http_url(input_path)
        transport_url: str | None = None
        raw_input_label: Path | str
        resolved_local_path: Path | None = None
        output_root = output_root.absolute()

        if is_url:
            transport_url = str(input_path).strip()
            raw_input_label = sanitize_url_for_report(transport_url)
        else:
            resolved_local_path = Path(input_path).absolute()
            raw_input_label = resolved_local_path
            if not resolved_local_path.exists():
                raise ValueError(f"input_not_found: {resolved_local_path}")
            if resolved_local_path.is_dir() and resolved_local_path == output_root:
                raise ValueError("output directory must not equal the scan root")
            if self.report_dir is not None and resolved_local_path.is_dir() and resolved_local_path == self.report_dir:
                raise ValueError("report directory must not equal the scan root")

        output_root.mkdir(parents=True, exist_ok=True)
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
        run_dir = output_root / "runs" / run_id
        raw_dir = run_dir / "raw"
        work_root = run_dir / "work"
        derived_root = output_root / "derived"
        raw_dir.mkdir(parents=True, exist_ok=False)
        work_root.mkdir(parents=True, exist_ok=False)
        derived_root.mkdir(parents=True, exist_ok=True)
        (run_dir / "errors.log").touch()

        started_at = _utc_now()
        assets: list[Asset] = []
        findings: list[Finding] = []
        errors: list[ErrorRecord] = []
        warnings: list[dict[str, Any]] = []
        detectors_manifest: list[dict[str, Any]] = []
        actually_run_detectors: list[str] = []
        cli_network_operations: list[str] = []
        input_snapshot: dict[str, Any] | None = None
        log_details: list[str] = []
        cache = Cache(output_root / "cache")

        _atomic_json(
            run_dir / "run.json",
            _run_document(
                run_id, raw_input_label, started_at, None, "running",
                assets, findings, errors, warnings, detectors_manifest, input_snapshot,
            ),
        )

        try:
            _atomic_json(run_dir / "context.json", context.to_dict())
            network_allowed = self.allow_network and context.allow_external_services

            items: list[InventoryItem] = []
            input_root: Path = run_dir
            target_path: Path | None = None
            input_is_file = False
            if is_url:
                if not network_allowed:
                    errors.append(ErrorRecord(
                        "network_disabled",
                        "Fetching a remote URL requires both --allow-network and context.allow_external_services=true",
                        str(raw_input_label),
                        "url_snapshot",
                        retryable=True,
                    ))
                else:
                    assert transport_url is not None
                    try:
                        snap = fetch_url_snapshot(
                            transport_url,
                            run_dir / "snapshots",
                            allow_private=self.allow_private_urls or None,
                            on_network_connect=lambda: cli_network_operations.append("url_snapshot"),
                        )
                        input_snapshot = snap.to_dict()
                        input_root = snap.file_path.parent
                        target_path = snap.file_path
                        input_is_file = True
                        inventory = scan_inventory(snap.file_path, output_root, source_url=snap.final_url)
                        errors.extend(inventory.errors)
                        warnings.extend(inventory.warnings)
                        items = inventory.items
                    except SnapshotError as exc:
                        errors.append(ErrorRecord(
                            "fetch_failed",
                            str(exc),
                            str(raw_input_label),
                            "url_snapshot",
                            retryable=True,
                        ))
                    except Exception:
                        errors.append(ErrorRecord(
                            "fetch_failed",
                            "unexpected_snapshot_error",
                            str(raw_input_label),
                            "url_snapshot",
                            retryable=True,
                        ))
            else:
                assert resolved_local_path is not None
                input_is_file = resolved_local_path.is_file()
                target_path = resolved_local_path
                input_root = resolved_local_path if resolved_local_path.is_dir() else resolved_local_path.parent
                inventory = scan_inventory(
                    resolved_local_path,
                    output_root,
                    excluded_paths=[self.report_dir] if self.report_dir is not None else (),
                    include_paths=self.include_paths,
                )
                errors.extend(inventory.errors)
                warnings.extend(inventory.warnings)
                items = inventory.items

            set_untrusted_roots([input_root] + ([target_path] if target_path is not None else []))

            assets = [item.asset for item in items]
            known_asset_ids = {item.asset.asset_id for item in items}
            asset_paths_by_id: dict[str, Path] = {item.asset.asset_id: item.absolute_path for item in items}

            groups: dict[str, list[InventoryItem]] = {}
            for item in items:
                groups.setdefault(item.asset.content_id, []).append(item)

            for detector in self.detectors:
                availability = detector.check_available()
                manifest_record = _manifest_entry(detector, availability, execution_status="not_applicable")
                detectors_manifest.append(manifest_record)

                applicable_items = [
                    item for item in items if item.asset.kind in detector.supported_kinds
                ]
                if not applicable_items:
                    continue

                if not availability.available:
                    manifest_record["execution_status"] = "unavailable"
                    if detector.detector_id in self.optional_detector_ids:
                        warnings.append({
                            "code": "optional_tool_unavailable",
                            "detector": detector.detector_id,
                            "path": str(raw_input_label),
                            "message": availability.reason or f"Optional detector unavailable: {detector.detector_id}",
                        })
                        continue
                    _mark(applicable_items, "failed")
                    errors.append(ErrorRecord(
                        "tool_missing",
                        availability.reason or f"Detector unavailable: {detector.detector_id}",
                        None,
                        detector.detector_id,
                        retryable=True,
                    ))
                    continue

                if detector.requires_network and not network_allowed:
                    manifest_record["execution_status"] = "skipped_network_disabled"
                    _mark(applicable_items, "failed")
                    errors.append(ErrorRecord(
                        "network_disabled",
                        "Detector requires both network consent flags",
                        applicable_items[0].asset.path if detector.scope == "file" else str(raw_input_label),
                        detector.detector_id,
                        retryable=True,
                    ))
                    continue

                detector_work_dir = work_root / _safe_name(detector.detector_id)
                detector_work_dir.mkdir(parents=True, exist_ok=True)
                detector_derived_dir = derived_root / _safe_name(detector.detector_id)
                detector_derived_dir.mkdir(parents=True, exist_ok=True)
                run_ctx = RunContext(
                    usage=context,
                    input_root=input_root,
                    work_dir=detector_work_dir,
                    network_allowed=network_allowed,
                    derived_dir=detector_derived_dir,
                    target_path=target_path,
                    input_is_file=input_is_file,
                    on_network_event=cli_network_operations.append,
                    run_dir=run_dir,
                    include_paths=frozenset(self.include_paths) if self.include_paths is not None else None,
                )

                if detector.scope in {"workspace", "batch"}:
                    bundle_id = bundle_content_id(
                        (item.asset.path, item.asset.content_id) for item in applicable_items
                    )
                    meta_fingerprint_rows = []
                    for item in applicable_items:
                        meta = item.asset.metadata or {}
                        meta_sig = {
                            "path": item.asset.path,
                            "parent_asset_id": item.asset.parent_asset_id,
                            "container_path": item.asset.container_path,
                            "location": item.asset.location,
                            "audio_role": meta.get("audio_role"),
                            "source_role": meta.get("source_role"),
                            "derived_from_video": meta.get("derived_from_video"),
                            "used_on_video_timeline": meta.get("used_on_video_timeline"),
                            "separation_method": meta.get("separation_method"),
                            "narration_transcript_dispatched": meta.get("narration_transcript_dispatched"),
                            "narration_asr_status": meta.get("narration_asr_status"),
                            "narration_asr_truncated": meta.get("narration_asr_truncated"),
                            "narration_asr_covered_end_ms": meta.get("narration_asr_covered_end_ms"),
                            "truncated": meta.get("truncated"),
                            "covered_end_ms": meta.get("covered_end_ms"),
                            "pre_extracted_transcript": meta.get("pre_extracted_transcript"),
                        }
                        if any(v is not None for k, v in meta_sig.items() if k != "path"):
                            meta_fingerprint_rows.append(meta_sig)
                    extra_id = {
                        "input_is_file": input_is_file,
                        "network_allowed": bool(network_allowed),
                        "source_urls": sorted(
                            (item.asset.path, item.asset.source_url or "")
                            for item in applicable_items
                            if item.asset.source_url
                        ),
                        "asset_metadata_digest": (
                            bundle_content_id(
                                (row["path"], canonical_json(row))
                                for row in sorted(meta_fingerprint_rows, key=lambda r: r["path"])
                            )
                            if meta_fingerprint_rows
                            else None
                        ),
                    }
                    raw_path = raw_dir / _safe_name(detector.detector_id) / "workspace.json"
                    raw_path.parent.mkdir(parents=True, exist_ok=True)
                    relative_raw_path = raw_path.relative_to(run_dir).as_posix()
                    try:
                        workspace_inputs = detector.workspace_cache_inputs(applicable_items, run_ctx)
                        if workspace_inputs is not None:
                            extra_id["workspace_inputs"] = workspace_inputs
                        cached = cache.load(
                            bundle_id,
                            detector,
                            usage_context=context,
                            extra_identity=extra_id,
                        )
                        if isinstance(cached, WorkspaceDetectorResult) and not _cached_derived_assets_intact(cached):
                            cached = None
                        cache_hit = cached is not None
                        raw_result = (
                            cached
                            if cached is not None
                            else detector.detect_workspace(applicable_items, run_ctx)
                        )
                        if not isinstance(raw_result, WorkspaceDetectorResult):
                            raise TypeError("detect_workspace() must return WorkspaceDetectorResult")
                        evaluated = detector.evaluate_with_context(raw_result, context)
                        if not isinstance(evaluated, WorkspaceDetectorResult):
                            raise TypeError("evaluate_with_context() must return WorkspaceDetectorResult")

                        for derived_payload in evaluated.derived_assets:
                            derived_asset = _derived_asset_from_dict(derived_payload)
                            if derived_asset.asset_id not in known_asset_ids:
                                assets.append(derived_asset)
                                known_asset_ids.add(derived_asset.asset_id)
                                local_path_str = derived_asset.metadata.get("local_extracted_path")
                                if isinstance(local_path_str, str) and local_path_str:
                                    local_derived_path = Path(local_path_str)
                                    if local_derived_path.is_file():
                                        asset_paths_by_id[derived_asset.asset_id] = local_derived_path
                                        derived_item = InventoryItem(
                                            asset=derived_asset,
                                            absolute_path=local_derived_path,
                                        )
                                        items.append(derived_item)
                                        groups.setdefault(derived_asset.content_id, []).append(derived_item)

                        expanded: list[Finding] = []
                        for target_key, templates in evaluated.findings_by_asset.items():
                            resolved_asset_id = (
                                "workspace" if target_key == "__workspace__" else target_key
                            )
                            if resolved_asset_id != "workspace" and resolved_asset_id not in known_asset_ids:
                                raise ValueError(f"unknown asset_id from workspace detector: {target_key}")
                            for index, template in enumerate(templates):
                                expanded.append(_finding_for(
                                    template,
                                    detector,
                                    resolved_asset_id,
                                    index,
                                    relative_raw_path,
                                    cache_hit,
                                ))

                        for warn in evaluated.warnings:
                            if isinstance(warn, dict):
                                warnings.append(warn)

                        failed_ids = set(evaluated.failed_asset_ids)
                        for err in evaluated.errors:
                            if isinstance(err, dict):
                                errors.append(ErrorRecord(
                                    code=str(err.get("code", "detector_item_failed")),
                                    message=str(err.get("message", "detector reported an asset failure")),
                                    path=err.get("path"),
                                    detector=detector.detector_id,
                                    retryable=bool(err.get("retryable", True)),
                                ))
                        if failed_ids and not evaluated.errors:
                            id_to_path = {it.asset.asset_id: it.asset.path for it in applicable_items}
                            for fid in sorted(failed_ids):
                                errors.append(ErrorRecord(
                                    code="detector_item_failed",
                                    message=f"{detector.detector_id} could not inspect asset",
                                    path=id_to_path.get(fid, fid),
                                    detector=detector.detector_id,
                                    retryable=True,
                                ))

                        _atomic_json(raw_path, {
                            "bundle_content_id": bundle_id,
                            "detector": detector.cache_identity(),
                            "cache_hit": cache_hit,
                            "result": raw_result.to_dict(),
                        })
                        if not cache_hit and not failed_ids and not evaluated.errors:
                            cache.save(
                                bundle_id,
                                detector,
                                raw_result,
                                usage_context=context,
                                extra_identity=extra_id,
                            )
                        findings.extend(expanded)
                        failed_items = [it for it in applicable_items if it.asset.asset_id in failed_ids]
                        ok_items = [it for it in applicable_items if it.asset.asset_id not in failed_ids]
                        is_skipped = bool(isinstance(evaluated.raw, dict) and evaluated.raw.get("skipped") is True)
                        _mark(ok_items, "checked")
                        _mark(failed_items, "failed")
                        if is_skipped:
                            manifest_record["execution_status"] = "skipped"
                        else:
                            manifest_record["execution_status"] = (
                                "completed_with_errors" if (failed_ids or evaluated.errors) else (
                                    "cache_hit" if cache_hit else "completed"
                                )
                            )
                            actually_run_detectors.append(detector.detector_id)
                    except ToolMissingError as exc:
                        manifest_record["execution_status"] = "failed"
                        _mark(applicable_items, "failed")
                        errors.append(ErrorRecord("tool_missing", str(exc), None, detector.detector_id, retryable=True))
                        log_details.append(traceback.format_exc())
                    except Exception as exc:
                        manifest_record["execution_status"] = "failed"
                        _mark(applicable_items, "failed")
                        errors.append(ErrorRecord(
                            "detector_failed",
                            str(exc),
                            str(raw_input_label),
                            detector.detector_id,
                            retryable=True,
                        ))
                        log_details.append(traceback.format_exc())
                    continue

                applicable_groups = [
                    group
                    for group in groups.values()
                    if group[0].asset.kind in detector.supported_kinds
                ]
                group_had_error = False

                def _run_file_group(group: list[InventoryItem]) -> tuple[list[InventoryItem], list[Finding], ErrorRecord | None, str | None]:
                    content_id = group[0].asset.content_id
                    source_path = group[0].absolute_path
                    raw_path = raw_dir / _safe_name(detector.detector_id) / f"{content_id.split(':', 1)[1]}.json"
                    raw_path.parent.mkdir(parents=True, exist_ok=True)
                    relative_raw_path = raw_path.relative_to(run_dir).as_posix()
                    try:
                        cached = cache.load(content_id, detector, usage_context=context)
                        cache_hit = cached is not None
                        raw_result = (
                            cached
                            if cached is not None
                            else detector.detect_file(content_id, source_path, run_ctx)
                        )
                        if not isinstance(raw_result, DetectorResult):
                            raise TypeError("detect_file() must return DetectorResult")
                        evaluated = detector.evaluate_with_context(raw_result, context)
                        if not isinstance(evaluated, DetectorResult):
                            raise TypeError("evaluate_with_context() must return DetectorResult")
                        expanded = []
                        for item in group:
                            for index, template in enumerate(evaluated.findings):
                                expanded.append(_finding_for(
                                    template,
                                    detector,
                                    item.asset.asset_id,
                                    index,
                                    relative_raw_path,
                                    cache_hit,
                                ))
                        _atomic_json(raw_path, {
                            "content_id": content_id,
                            "detector": detector.cache_identity(),
                            "cache_hit": cache_hit,
                            "result": raw_result.to_dict(),
                        })
                        if not cache_hit:
                            cache.save(content_id, detector, raw_result, usage_context=context)
                        return group, expanded, None, None
                    except ToolMissingError as exc:
                        return group, [], ErrorRecord(
                            "tool_missing",
                            str(exc),
                            group[0].asset.path,
                            detector.detector_id,
                            retryable=True,
                        ), traceback.format_exc()
                    except Exception as exc:
                        return group, [], ErrorRecord(
                            "detector_failed",
                            str(exc),
                            group[0].asset.path,
                            detector.detector_id,
                            retryable=True,
                        ), traceback.format_exc()

                if self.jobs > 1 and len(applicable_groups) > 1:
                    with ThreadPoolExecutor(max_workers=min(self.jobs, len(applicable_groups))) as pool:
                        group_outcomes = list(pool.map(_run_file_group, applicable_groups))
                else:
                    group_outcomes = [_run_file_group(group) for group in applicable_groups]

                for grp, expanded, err_rec, tb_str in group_outcomes:
                    if err_rec is not None:
                        group_had_error = True
                        _mark(grp, "failed")
                        errors.append(err_rec)
                        if tb_str:
                            log_details.append(tb_str)
                    else:
                        findings.extend(expanded)
                        _mark(grp, "checked")
                manifest_record["execution_status"] = "completed_with_errors" if group_had_error else "completed"
                actually_run_detectors.append(detector.detector_id)

            assets_by_id = {asset.asset_id: asset for asset in assets}
            context_only_ids = {
                asset.asset_id
                for asset in assets
                if asset.metadata.get("changed_only_context_only") is True
            }
            context_only_paths = {
                asset.path.replace("\\", "/")
                for asset in assets
                if asset.metadata.get("changed_only_context_only") is True
            }
            if context_only_ids:
                for f in findings:
                    if f.asset_id in context_only_ids:
                        f.evidence["changed_only_context_only"] = True
                    elif f.asset_id in {"workspace", "__workspace__"}:
                        contributor_paths: list[str] = []
                        decl_map = f.evidence.get("declarations_by_expression")
                        if isinstance(decl_map, dict):
                            for p_list in decl_map.values():
                                if isinstance(p_list, list):
                                    contributor_paths.extend(str(p).replace("\\", "/") for p in p_list if p)
                        for list_key in ("apache_declared_in", "paths", "duplicate_paths"):
                            raw_list = f.evidence.get(list_key)
                            if isinstance(raw_list, list):
                                contributor_paths.extend(str(p).replace("\\", "/") for p in raw_list if p)
                        if contributor_paths and all(p in context_only_paths for p in contributor_paths):
                            f.evidence["changed_only_context_only"] = True
            policy_stats: dict[str, int] | None = None
            if self.policy is not None:
                policy_stats = self.policy.apply(findings, assets_by_id)
            waiver_stats: dict[str, int] | None = None
            if self.waivers is not None:
                waiver_stats = self.waivers.apply(findings, assets_by_id)

            gate_findings = (
                [f for f in findings if not f.evidence.get("changed_only_context_only")]
                if context_only_ids
                else findings
            )
            gate_failed, gate_triggered_ids = evaluate_fail_on(gate_findings, self.fail_on)

            status = "completed_with_errors" if errors else "completed"
            log_lines = [canonical_json(warning) for warning in warnings]
            log_lines.extend(canonical_json(error.to_dict()) for error in errors)
            log_lines.extend(log_details)
            _atomic_text(run_dir / "errors.log", "\n".join(log_lines) + ("\n" if log_lines else ""))
            unique_network_ops = sorted(set(cli_network_operations))
            write_reports(
                run_dir,
                assets,
                findings,
                errors,
                warnings,
                status,
                detectors_manifest=detectors_manifest,
                search_provider_status=self.search_provider_status,
                cli_network_executed=bool(unique_network_ops),
                cli_network_operations=unique_network_ops,
            )
            spdx_path: str | None = None
            if self.export_spdx:
                spdx_file = write_spdx_document(
                    run_dir / "spdx.json",
                    run_id=run_id,
                    input_label=str(raw_input_label),
                    assets=assets,
                    findings=findings,
                    asset_paths_by_id=asset_paths_by_id,
                )
                spdx_path = str(spdx_file)
            cyclonedx_path: str | None = None
            if self.export_cyclonedx:
                cdx_file = write_cyclonedx_document(
                    run_dir / "cyclonedx.json",
                    run_id=run_id,
                    input_target=str(raw_input_label),
                    assets=assets,
                    findings=findings,
                )
                cyclonedx_path = str(cdx_file)
            notices_path: str | None = None
            if self.export_notices:
                n_file = write_third_party_notices(
                    run_dir / "THIRD-PARTY-NOTICES.md",
                    input_target=str(raw_input_label),
                    assets=assets,
                    findings=findings,
                )
                notices_path = str(n_file)
            sarif_path: str | None = None
            if self.export_sarif:
                s_file = write_sarif_document(
                    run_dir / "results.sarif",
                    run_id=run_id,
                    input_target=str(raw_input_label),
                    assets=assets,
                    findings=findings,
                )
                sarif_path = str(s_file)
            run_bundle_dir = write_markdown_report_bundle(
                run_dir / "report",
                run_id=run_id,
                input_label=str(raw_input_label),
                status=status,
                context=context,
                assets=assets,
                findings=findings,
                errors=errors,
                warnings=warnings,
                detectors_manifest=detectors_manifest,
                asset_paths_by_id=asset_paths_by_id,
                run_dir=run_dir,
                input_root=resolved_local_path if (resolved_local_path and resolved_local_path.is_dir()) else None,
            )
            primary_bundle_dir = run_bundle_dir
            if self.report_dir is not None and self.report_dir != run_bundle_dir:
                primary_bundle_dir = write_markdown_report_bundle(
                    self.report_dir,
                    run_id=run_id,
                    input_label=str(raw_input_label),
                    status=status,
                    context=context,
                    assets=assets,
                    findings=findings,
                    errors=errors,
                    warnings=warnings,
                    detectors_manifest=detectors_manifest,
                    asset_paths_by_id=asset_paths_by_id,
                    run_dir=run_dir,
                    input_root=resolved_local_path if (resolved_local_path and resolved_local_path.is_dir()) else None,
                )
            finished_at = _utc_now()
            _atomic_json(
                run_dir / "run.json",
                _run_document(
                    run_id, raw_input_label, started_at, finished_at, status,
                    assets, findings, errors, warnings, detectors_manifest, input_snapshot,
                ),
            )
            summary: dict[str, Any] = {
                "run_id": run_id,
                "run_directory": str(run_dir),
                "status": status,
                "asset_count": len(assets),
                "finding_count": len(findings),
                "failure_count": len(errors),
                "detectors_run": actually_run_detectors,
                "report_path": str(run_dir / "report.md"),
                "report_bundle_dir": str(primary_bundle_dir),
                "web_search_queries_path": str(run_dir / "web-search-queries.json"),
            }
            if spdx_path:
                summary["spdx_path"] = spdx_path
            if cyclonedx_path:
                summary["cyclonedx_path"] = cyclonedx_path
            if notices_path:
                summary["notices_path"] = notices_path
            if sarif_path:
                summary["sarif_path"] = sarif_path
            if policy_stats is not None:
                summary["policy_stats"] = policy_stats
            if waiver_stats is not None:
                summary["waiver_stats"] = waiver_stats
            if self.fail_on != "none":
                summary["fail_on"] = self.fail_on
                summary["gate_failed"] = gate_failed
                summary["gate_triggered_count"] = len(gate_triggered_ids)
            return summary
        except Exception as exc:
            code = "output_write_failed" if isinstance(exc, OSError) else "internal_error"
            errors.append(ErrorRecord(code, str(exc), str(raw_input_label)))
            log_details.append(traceback.format_exc())
            log_lines = [canonical_json(warning) for warning in warnings]
            log_lines.extend(canonical_json(error.to_dict()) for error in errors)
            log_lines.extend(log_details)
            try:
                _atomic_text(run_dir / "errors.log", "\n".join(log_lines) + "\n")
                _atomic_json(
                    run_dir / "run.json",
                    _run_document(
                        run_id, raw_input_label, started_at, _utc_now(), "failed",
                        assets, findings, errors, warnings, detectors_manifest, input_snapshot,
                    ),
                )
            except Exception as status_exc:
                raise ScanRunError(str(status_exc)) from status_exc
            raise ScanRunError(str(exc)) from exc
        finally:
            set_untrusted_roots(())
