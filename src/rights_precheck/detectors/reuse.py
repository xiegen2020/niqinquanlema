from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any

from ..models import ComponentRecord, UsageContext
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .cli_tool import ToolExecutionError, ToolMissingError, find_executable, run_cli
from .policy import normalize_license_fields

if TYPE_CHECKING:
    from ..inventory import InventoryItem

REUSE_VERSION_RE = re.compile(r"reuse(?:,\s*version)?\s+([0-9][^\s]*)", re.IGNORECASE)


def _norm_path(raw_path: str, input_root: Path | None = None) -> str:
    candidate = Path(raw_path)
    if input_root is not None and candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(input_root.resolve()).as_posix()
        except ValueError:
            pass
    cleaned = raw_path.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _extract_id_list(raw: Any) -> list[str]:
    if isinstance(raw, dict):
        return sorted(str(key) for key in raw)
    if isinstance(raw, list):
        return sorted(str(item) for item in raw if item is not None)
    return []


_INVALID_SPDX_LITERAL_RE = re.compile(r"(?:\\[sSwWdDbBnrt]|[\"']\s*$|^\s*[\"']|[\[\]{}*+?^$])")


def _extract_values(entries: Any) -> list[str]:
    values: list[str] = []
    if not isinstance(entries, list):
        return values
    for entry in entries:
        raw_val = entry if isinstance(entry, str) else (entry.get("value") if isinstance(entry, dict) else None)
        if not isinstance(raw_val, str) or not raw_val.strip():
            continue
        cleaned = raw_val.strip()
        # Filter regex/string-literal false positives returned by external reuse lint (e.g. r"SPDX-License-Identifier:\s*GPL-3.0-only")
        if _INVALID_SPDX_LITERAL_RE.search(cleaned):
            continue
        values.append(cleaned)
    return values


class ReuseDetector(Detector):
    """External CLI adapter for FSFE REUSE Tool (GPL-3.0-or-later, invoked out-of-process)."""

    def __init__(
        self,
        *,
        binary: str | None = None,
        timeout_seconds: float = 180.0,
    ) -> None:
        self._explicit_binary = binary
        self.timeout_seconds = float(timeout_seconds)
        self._cached_availability: AvailabilityResult | None = None
        super().__init__(
            detector_id="reuse",
            version="external",
            supported_kinds={"code"},
            scope="workspace",
            requires_network=False,
            context_sensitive=False,
            config={"spec": "REUSE-3.3", "json": True},
            rules_version="reuse-lint",
        )

    def _resolve_binary(self) -> str | None:
        if self._explicit_binary:
            return find_executable([self._explicit_binary])
        return find_executable(["reuse"], env_var="RIGHTS_PRECHECK_REUSE")

    def check_available(self) -> AvailabilityResult:
        if self._cached_availability is not None:
            return self._cached_availability
        resolved = self._resolve_binary()
        if not resolved:
            self._cached_availability = AvailabilityResult(
                available=False,
                reason="reuse CLI not found on PATH (install via `uv tool install reuse` or set RIGHTS_PRECHECK_REUSE)",
            )
            return self._cached_availability

        detected_version = "unknown"
        try:
            ver = run_cli([resolved, "--version"], timeout_seconds=20.0)
            if ver.timed_out or ver.returncode != 0:
                detail = (ver.stderr or ver.stdout).strip().splitlines()[-1:] or ["unknown error"]
                self._cached_availability = AvailabilityResult(
                    available=False,
                    resolved_binary=resolved,
                    reason=(
                        f"reuse binary failed health check (--version exit {ver.returncode}): "
                        f"{detail[0][:200]}"
                    ),
                )
                return self._cached_availability
            combined = f"{ver.stdout}\n{ver.stderr}"
            match = REUSE_VERSION_RE.search(combined)
            if match:
                detected_version = match.group(1)
                self.version = detected_version
        except Exception as exc:
            self._cached_availability = AvailabilityResult(
                available=False,
                resolved_binary=resolved,
                reason=f"reuse binary failed health check: {exc}",
            )
            return self._cached_availability

        self._cached_availability = AvailabilityResult(
            available=True,
            reason="FSFE REUSE CLI resolved (isolated external process)",
            resolved_binary=resolved,
            detected_version=detected_version,
        )
        return self._cached_availability

    def components(self) -> list[ComponentRecord]:
        avail = self.check_available()
        return [
            ComponentRecord(
                name="reuse-tool",
                version=avail.detected_version or self.version,
                role="detector",
                code_license="GPL-3.0-or-later",
                source_url="https://codeberg.org/fsfe/reuse-tool",
                commercial_status="review_required",
                notes="GPL-3.0-or-later 外部独立 CLI，不打包进 Skill 分发包；若二次分发需履行相应 copyleft 义务",
            )
        ]

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        avail = self.check_available()
        if not avail.available or not avail.resolved_binary:
            raise ToolMissingError(avail.reason or "reuse executable not found")

        if run_ctx.input_is_file:
            return WorkspaceDetectorResult(
                raw={"skipped": True, "reason": "single_file_input"},
                findings_by_asset={},
                warnings=[{
                    "code": "reuse_skipped_single_file",
                    "detector": self.detector_id,
                    "path": str(run_ctx.target_path or run_ctx.input_root),
                    "message": "REUSE lint requires a repository root; skipped for isolated single-file target to avoid reading sibling files",
                }],
            )

        command = [
            avail.resolved_binary,
            "--root",
            str(run_ctx.input_root),
            "lint",
            "--json",
        ]
        result = run_cli(command, cwd=run_ctx.work_dir, timeout_seconds=self.timeout_seconds)
        if result.timed_out:
            raise ToolExecutionError(f"reuse lint timed out after {self.timeout_seconds}s")
        # REUSE lint exits 0 when compliant and 1 when non-compliant; both produce JSON on stdout.
        if result.returncode not in {0, 1}:
            detail = (result.stderr or result.stdout).strip()[:500]
            raise ToolExecutionError(f"reuse exited with code {result.returncode}: {detail}")

        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            snippet = (result.stderr or result.stdout).strip()[:300]
            raise ToolExecutionError(f"reuse lint did not return valid JSON: {snippet}") from exc

        return self.parse_reuse_payload(payload, items, input_root=run_ctx.input_root)

    def parse_reuse_payload(
        self,
        payload: dict[str, Any],
        items: list["InventoryItem"],
        *,
        input_root: Path | None = None,
    ) -> WorkspaceDetectorResult:
        path_to_asset = {item.asset.path: item.asset.asset_id for item in items}
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        workspace_findings: list[dict[str, Any]] = []

        non_compliant = payload.get("non_compliant") or {}
        if not isinstance(non_compliant, dict):
            non_compliant = {}

        # Workspace-level REUSE issues (supports both REUSE v3-v5 dicts and REUSE v6+ lists)
        missing_licenses = non_compliant.get("missing_licenses")
        missing_lic_ids = _extract_id_list(missing_licenses)
        if missing_lic_ids:
            workspace_findings.append({
                "method": "reuse_missing_license_texts",
                "status": "needs_information",
                "risk": "medium",
                "_skip_policy": True,
                "evidence": {"missing_licenses": missing_licenses},
                "missing_evidence": [
                    f"REUSE 检查发现 LICENSES/ 目录下缺少许可证全文：{', '.join(missing_lic_ids)}"
                ],
                "recommendations": ["使用 `reuse download --all` 或手动在 LICENSES/ 目录下补齐对应 SPDX 许可证文本"],
            })

        bad_licenses = non_compliant.get("bad_licenses")
        bad_lic_ids = _extract_id_list(bad_licenses)
        if bad_lic_ids:
            workspace_findings.append({
                "method": "reuse_bad_licenses",
                "status": "needs_information",
                "risk": "medium",
                "_skip_policy": True,
                "evidence": {"bad_licenses": bad_licenses},
                "missing_evidence": [
                    f"REUSE 发现非法或非标准许可证标识：{', '.join(bad_lic_ids)}"
                ],
                "recommendations": ["将非法许可证标识更正为有效 SPDX ID，或使用 LicenseRef-* 并在 LICENSES/ 补齐文本"],
            })

        deprecated_licenses = _extract_id_list(non_compliant.get("deprecated_licenses"))
        if deprecated_licenses:
            workspace_findings.append({
                "method": "reuse_deprecated_licenses",
                "status": "needs_information",
                "risk": "low",
                "_skip_policy": True,
                "evidence": {"deprecated_licenses": deprecated_licenses},
                "missing_evidence": [
                    f"REUSE 发现已弃用的 SPDX 许可证标识：{', '.join(deprecated_licenses)}"
                ],
                "recommendations": ["更新为最新 SPDX 表达式（例如 GPL-3.0-only / GPL-3.0-or-later）"],
            })

        # File-level missing copyright / licensing sets (REUSE v6 may output absolute paths)
        missing_copy_paths = {
            _norm_path(p, input_root)
            for p in (non_compliant.get("missing_copyright_info") or [])
            if isinstance(p, str)
        }
        missing_lic_paths = {
            _norm_path(p, input_root)
            for p in (non_compliant.get("missing_licensing_info") or [])
            if isinstance(p, str)
        }
        read_error_paths = {
            _norm_path(p, input_root)
            for p in (non_compliant.get("read_errors") or [])
            if isinstance(p, str)
        }

        for rel_path in sorted(missing_copy_paths | missing_lic_paths):
            asset_id = path_to_asset.get(rel_path)
            if asset_id is None:
                continue
            gaps: list[str] = []
            if rel_path in missing_copy_paths:
                gaps.append("缺少 SPDX-FileCopyrightText 版权声明")
            if rel_path in missing_lic_paths:
                gaps.append("缺少 SPDX-License-Identifier 许可声明")
            findings_by_asset.setdefault(asset_id, []).append({
                "method": "reuse_missing_file_declaration",
                "status": "needs_information",
                "risk": "needs_evidence",
                "_skip_policy": True,
                "evidence": {
                    "missing_copyright": rel_path in missing_copy_paths,
                    "missing_licensing": rel_path in missing_lic_paths,
                },
                "coverage": {
                    "database": f"REUSE-{payload.get('reuse_spec_version', '3.3')}",
                    "limitations": ["REUSE 仅校验逐文件声明完整性，不做依赖树解析或全文相似检索"],
                },
                "missing_evidence": gaps,
                "recommendations": [
                    "在文件头补充 SPDX-FileCopyrightText / SPDX-License-Identifier，或通过相邻 .license 文件 / REUSE.toml 声明"
                ],
            })

        failed_asset_ids: list[str] = []
        reuse_errors: list[dict[str, Any]] = []
        for rel_path in sorted(read_error_paths):
            asset_id = path_to_asset.get(rel_path)
            if asset_id is None:
                continue
            failed_asset_ids.append(asset_id)
            reuse_errors.append({
                "code": "reuse_read_error",
                "path": rel_path,
                "message": "REUSE could not read file declaration",
                "retryable": True,
            })
            findings_by_asset.setdefault(asset_id, []).append({
                "method": "reuse_read_error",
                "status": "not_detectable",
                "risk": "not_assessable",
                "_skip_policy": True,
                "missing_evidence": ["REUSE 无法读取该文件声明"],
                "recommendations": ["人工检查文件权限或编码格式"],
            })

        # File-level declared SPDX expressions discovered by REUSE (header / .license / REUSE.toml)
        for file_entry in payload.get("files") or []:
            if not isinstance(file_entry, dict):
                continue
            raw_path = file_entry.get("path")
            if not isinstance(raw_path, str):
                continue
            rel_path = _norm_path(raw_path, input_root)
            asset_id = path_to_asset.get(rel_path)
            if asset_id is None:
                continue
            exprs = _extract_values(file_entry.get("spdx_expressions"))
            copyrights = _extract_values(file_entry.get("copyrights"))
            if not exprs:
                continue
            unique_exprs = list(dict.fromkeys(e.strip() for e in exprs if isinstance(e, str) and e.strip()))
            if len(unique_exprs) > 1:
                combined_expr = " AND ".join(
                    f"({e})" if " " in e else e for e in unique_exprs
                )
            else:
                combined_expr = unique_exprs[0]
            sources = [
                {
                    "source": e.get("source"),
                    "source_type": e.get("source_type"),
                }
                for e in (file_entry.get("spdx_expressions") or [])
                if isinstance(e, dict)
            ]
            findings_by_asset.setdefault(asset_id, []).append({
                "method": "reuse_spdx_declaration",
                "candidate": {
                    "title": None,
                    "author": copyrights[0] if copyrights else None,
                    "version": None,
                    "source_url": None,
                    "landing_page": None,
                },
                "license": {
                    "declared": combined_expr,
                    "detected": None,
                    "concluded": None,
                    "license_url": None,
                    "conditions": [],
                    "scope_checked": False,
                },
                "evidence": {
                    "raw_score": None,
                    "calibrated_confidence": None,
                    "copyrights": copyrights[:10],
                    "declaration_sources": sources[:10],
                },
                "coverage": {
                    "database": f"REUSE-{payload.get('reuse_spec_version', '3.3')}",
                    "limitations": ["REUSE 仅证明已存在逐文件声明，不自动核验上游源码来源真实性"],
                },
            })

        if workspace_findings:
            findings_by_asset["__workspace__"] = workspace_findings

        return WorkspaceDetectorResult(
            raw=payload,
            findings_by_asset=findings_by_asset,
            failed_asset_ids=sorted(set(failed_asset_ids)),
            errors=reuse_errors,
        )

    def evaluate_with_context(
        self,
        result: WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> WorkspaceDetectorResult:
        evaluated_map: dict[str, list[dict[str, Any]]] = {}
        for asset_key, templates in result.findings_by_asset.items():
            evaluated_map[asset_key] = [
                normalize_license_fields(deepcopy(template), usage, source_kind="declaration_only")
                for template in templates
            ]
        return WorkspaceDetectorResult(
            raw=result.raw,
            findings_by_asset=evaluated_map,
            derived_assets=result.derived_assets,
            failed_asset_ids=result.failed_asset_ids,
            errors=result.errors,
            warnings=result.warnings,
        )
