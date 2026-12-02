from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import posixpath
import re
import tomllib
from typing import TYPE_CHECKING, Any

from ..inventory import is_license_artifact
from ..models import ComponentRecord, UsageContext
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .cli_tool import ToolExecutionError, ToolMissingError, find_executable, run_cli
from .policy import classify_license_expression, normalize_license_fields

if TYPE_CHECKING:
    from ..inventory import InventoryItem

SCANCODE_VERSION_RE = re.compile(r"ScanCode version:?\s+([^\s]+)", re.IGNORECASE)
_UNKNOWN_LICENSE_REFERENCE = {"licenseref-scancode-unknown-license-reference", "unknown-license-reference"}
_LICENSE_FILE_POINTER_RE = re.compile(r"license-files?\s*=\s*.+", re.DOTALL)
_EXPRESSION_OPERATORS_RE = re.compile(r"[()]|(?<![\w.-])(?:AND|OR)(?![\w.-])", re.IGNORECASE)


def _normalize_rel_path(raw_path: str, root_name: str, known_paths: set[str]) -> str | None:
    cleaned = raw_path.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if cleaned in known_paths:
        return cleaned
    prefix = f"{root_name}/"
    if cleaned.startswith(prefix):
        stripped = cleaned[len(prefix):]
        if stripped in known_paths:
            return stripped
    return None


def _extract_matches(file_entry: dict[str, Any]) -> tuple[list[dict[str, Any]], float | None, dict[str, int] | None]:
    matches: list[dict[str, Any]] = []
    scores: list[float] = []
    start_lines: list[int] = []
    end_lines: list[int] = []

    detections = file_entry.get("license_detections")
    if isinstance(detections, list):
        for detection in detections:
            if not isinstance(detection, dict):
                continue
            for match in detection.get("matches", []) or []:
                if not isinstance(match, dict):
                    continue
                score = match.get("score")
                if isinstance(score, (int, float)):
                    scores.append(float(score))
                s_line = match.get("start_line")
                e_line = match.get("end_line")
                if isinstance(s_line, int):
                    start_lines.append(s_line)
                if isinstance(e_line, int):
                    end_lines.append(e_line)
                matches.append({
                    "license_expression_spdx": match.get("license_expression_spdx") or match.get("license_expression"),
                    "score": score,
                    "start_line": s_line,
                    "end_line": e_line,
                    "rule_identifier": match.get("rule_identifier"),
                    "matched_text": match.get("matched_text") or "",
                })
    else:
        # Backward compatibility with older ScanCode JSON schemas
        for legacy in file_entry.get("licenses", []) or []:
            if not isinstance(legacy, dict):
                continue
            score = legacy.get("score")
            if isinstance(score, (int, float)):
                scores.append(float(score))
            s_line = legacy.get("start_line")
            e_line = legacy.get("end_line")
            if isinstance(s_line, int):
                start_lines.append(s_line)
            if isinstance(e_line, int):
                end_lines.append(e_line)
            matches.append({
                "license_expression_spdx": legacy.get("spdx_license_key") or legacy.get("key"),
                "score": score,
                "start_line": s_line,
                "end_line": e_line,
                "rule_identifier": legacy.get("matched_rule", {}).get("identifier")
                if isinstance(legacy.get("matched_rule"), dict)
                else None,
                "matched_text": legacy.get("matched_text") or "",
            })

    min_score = min(scores) if scores else None
    location = (
        {"line_start": min(start_lines), "line_end": max(end_lines)}
        if start_lines and end_lines
        else None
    )
    return matches, min_score, location


def _is_local_license_file_pointer(
    text: str, manifest_path: str, items_by_path: dict[str, "InventoryItem"],
) -> bool:
    if not _LICENSE_FILE_POINTER_RE.fullmatch(text.strip()):
        return False
    try:
        fields = tomllib.loads(text.strip())
    except tomllib.TOMLDecodeError:
        return False
    if len(fields) != 1:
        return False
    targets = fields.get("license-files", [fields.get("license-file")])
    if not isinstance(targets, list) or not targets:
        return False
    for target in targets:
        if not isinstance(target, str) or not target or re.search(r"[:\\\x00]", target) or target.startswith("/"):
            return False
        path = posixpath.normpath(posixpath.join(posixpath.dirname(manifest_path), target))
        item = items_by_path.get(path)
        if not item or not is_license_artifact(item.absolute_path) or not item.absolute_path.is_file():
            return False
    return True


def _without_local_manifest_reference(
    detected: str, matches: list[dict[str, Any]], manifest_path: str,
    items_by_path: dict[str, "InventoryItem"],
) -> tuple[str, list[dict[str, Any]]]:
    pointers = [m for m in matches if str(m.get("license_expression_spdx")).lower() in _UNKNOWN_LICENSE_REFERENCE]
    if not pointers or not all(_is_local_license_file_pointer(m["matched_text"], manifest_path, items_by_path) for m in pointers):
        return detected, matches

    remaining = [m for m in matches if m not in pointers]
    has_explicit_spdx = any(
        isinstance(m.get("score"), (int, float)) and m["score"] >= 95
        and isinstance(m.get("license_expression_spdx"), str)
        and classify_license_expression(m["license_expression_spdx"]) not in {"unknown", "missing", "other"}
        for m in remaining
    )
    if not has_explicit_spdx:
        return detected, matches
    if not any(ref in detected.lower() for ref in _UNKNOWN_LICENSE_REFERENCE):
        return detected, remaining

    # Remove standalone AND terms. Preserve nested groups and any genuine OR alternatives.
    terms: list[str] = []
    depth = start = 0
    for token in _EXPRESSION_OPERATORS_RE.finditer(detected):
        operator = token.group().upper()
        if operator == "(":
            depth += 1
        elif operator == ")":
            depth -= 1
        elif depth == 0:
            if operator == "OR":
                return detected, matches
            terms.append(detected[start:token.start()].strip())
            start = token.end()
        if depth < 0:
            return detected, matches
    if depth:
        return detected, matches
    terms.append(detected[start:].strip())
    filtered = [term for term in terms if term.strip("()").strip().lower() not in _UNKNOWN_LICENSE_REFERENCE]
    if filtered and len(filtered) < len(terms):
        return " AND ".join(filtered), remaining
    return detected, matches


class ScanCodeDetector(Detector):
    """External CLI adapter for AboutCode ScanCode Toolkit (workspace scope)."""

    def __init__(
        self,
        *,
        binary: str | None = None,
        processes: int = 1,
        timeout_seconds: float = 600.0,
    ) -> None:
        self._explicit_binary = binary
        self.processes = max(1, int(processes))
        self.timeout_seconds = float(timeout_seconds)
        self._cached_availability: AvailabilityResult | None = None
        super().__init__(
            detector_id="scancode",
            version="external",
            supported_kinds={"code", "text"},
            scope="workspace",
            requires_network=False,
            context_sensitive=False,
            config={"processes": self.processes, "license_text": True, "policy_matches_schema": 2},
            rules_version="scancode-builtin-rules-v4",
        )

    def _resolve_binary(self) -> str | None:
        if self._explicit_binary:
            return find_executable([self._explicit_binary])
        return find_executable(["scancode"], env_var="RIGHTS_PRECHECK_SCANCODE")

    def check_available(self) -> AvailabilityResult:
        if self._cached_availability is not None:
            return self._cached_availability
        resolved = self._resolve_binary()
        if not resolved:
            self._cached_availability = AvailabilityResult(
                available=False,
                reason="scancode CLI not found on PATH (install via `uv tool install scancode-toolkit` or set RIGHTS_PRECHECK_SCANCODE)",
            )
            return self._cached_availability

        detected_version = "unknown"
        try:
            ver = run_cli([resolved, "--version"], timeout_seconds=30.0)
            if ver.timed_out or ver.returncode != 0:
                detail = (ver.stderr or ver.stdout).strip().splitlines()[-1:] or ["unknown error"]
                self._cached_availability = AvailabilityResult(
                    available=False,
                    resolved_binary=resolved,
                    reason=(
                        f"scancode binary failed health check (--version exit {ver.returncode}): "
                        f"{detail[0][:200]}"
                    ),
                )
                return self._cached_availability
            combined = f"{ver.stdout}\n{ver.stderr}"
            match = SCANCODE_VERSION_RE.search(combined)
            if match:
                detected_version = match.group(1)
                self.version = detected_version
        except Exception as exc:
            self._cached_availability = AvailabilityResult(
                available=False,
                resolved_binary=resolved,
                reason=f"scancode binary failed health check: {exc}",
            )
            return self._cached_availability

        self._cached_availability = AvailabilityResult(
            available=True,
            reason="ScanCode Toolkit CLI resolved",
            resolved_binary=resolved,
            detected_version=detected_version,
        )
        return self._cached_availability

    def components(self) -> list[ComponentRecord]:
        avail = self.check_available()
        return [
            ComponentRecord(
                name="scancode-toolkit",
                version=avail.detected_version or self.version,
                role="detector",
                code_license="Apache-2.0",
                asset_license="CC-BY-4.0",
                source_url="https://github.com/aboutcode-org/scancode-toolkit",
                commercial_status="review_required",
                notes="参考许可数据集采用 CC-BY-4.0，发布或分发报告时需保留对应署名与第三方 notices",
            )
        ]

    def _build_ignore_args(self, run_ctx: RunContext) -> list[str]:
        ignores = [
            ".git", ".hg", ".svn", "__pycache__",
            "*.mp4", "*.mkv", "*.mov", "*.avi", "*.webm", "*.m4v",
            "*.mp3", "*.wav", "*.flac", "*.m4a", "*.ogg", "*.opus",
        ]
        try:
            rel_work = run_ctx.work_dir.resolve().relative_to(run_ctx.input_root.resolve())
            if rel_work.parts:
                top_dir = rel_work.parts[0]
                if top_dir not in ignores:
                    ignores.append(top_dir)
        except ValueError:
            pass
        args: list[str] = []
        for pattern in ignores:
            args.extend(["--ignore", pattern])
        return args

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        avail = self.check_available()
        if not avail.available or not avail.resolved_binary:
            raise ToolMissingError(avail.reason or "scancode executable not found")

        scan_target = (
            run_ctx.target_path
            if (run_ctx.input_is_file and run_ctx.target_path is not None)
            else run_ctx.input_root
        )
        output_json = run_ctx.work_dir / "scancode-raw.json"
        command = [
            avail.resolved_binary,
            "--license",
            "--copyright",
            "--package",
            "--license-text",
            "--strip-root",
            "--processes",
            str(self.processes),
            *self._build_ignore_args(run_ctx),
            "--json-pp",
            str(output_json),
            str(scan_target),
        ]
        result = run_cli(command, cwd=run_ctx.work_dir, timeout_seconds=self.timeout_seconds)
        if result.timed_out:
            raise ToolExecutionError(f"scancode timed out after {self.timeout_seconds}s")
        if result.returncode != 0 or not output_json.is_file():
            detail = (result.stderr or result.stdout).strip()[:500]
            raise ToolExecutionError(f"scancode exited with code {result.returncode}: {detail}")

        payload = json.loads(output_json.read_text(encoding="utf-8"))
        return self.parse_scancode_payload(payload, items, scan_target.name)

    def parse_scancode_payload(
        self,
        payload: dict[str, Any],
        items: list["InventoryItem"],
        root_name: str,
    ) -> WorkspaceDetectorResult:
        eligible_items = [item for item in items if item.asset.kind in self.supported_kinds]
        path_to_asset = {item.asset.path: item.asset.asset_id for item in eligible_items}
        items_by_path = {item.asset.path: item for item in eligible_items}
        known_paths = set(path_to_asset)
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        failed_asset_ids: list[str] = []
        scan_error_records: list[dict[str, Any]] = []
        headers = payload.get("headers") or []
        tool_version = (
            headers[0].get("tool_version")
            if isinstance(headers, list) and headers and isinstance(headers[0], dict)
            else self.version
        )
        if isinstance(tool_version, str) and tool_version:
            self.version = tool_version

        for entry in payload.get("files") or []:
            if not isinstance(entry, dict) or entry.get("type") != "file":
                continue
            raw_path = entry.get("path")
            if not isinstance(raw_path, str):
                continue
            normalized = _normalize_rel_path(raw_path, root_name, known_paths)
            if normalized is None:
                continue
            asset_id = path_to_asset[normalized]

            detected = (
                entry.get("detected_license_expression_spdx")
                or entry.get("detected_license_expression")
            )
            matches, min_score, location = _extract_matches(entry)
            copyrights = [
                {
                    "copyright": c.get("copyright"),
                    "start_line": c.get("start_line"),
                    "end_line": c.get("end_line"),
                }
                for c in (entry.get("copyrights") or [])
                if isinstance(c, dict) and c.get("copyright")
            ]
            holders = [
                h.get("holder")
                for h in (entry.get("holders") or [])
                if isinstance(h, dict) and h.get("holder")
            ]

            packages = entry.get("package_data") or []
            declared_from_pkg: str | None = None
            pkg_summaries: list[dict[str, Any]] = []
            for pkg in packages:
                if not isinstance(pkg, dict):
                    continue
                pkg_declared = (
                    pkg.get("declared_license_expression_spdx")
                    or pkg.get("declared_license_expression")
                )
                if pkg_declared and declared_from_pkg is None:
                    declared_from_pkg = str(pkg_declared)
                deps = pkg.get("dependencies") or []
                pkg_summaries.append({
                    "purl": pkg.get("purl"),
                    "name": pkg.get("name"),
                    "version": pkg.get("version"),
                    "declared_license": pkg_declared,
                    "dependency_count": len(deps) if isinstance(deps, list) else 0,
                })

            policy_matches = matches
            if isinstance(detected, str) and (pkg_summaries or Path(normalized).name.lower() in {"pyproject.toml", "cargo.toml"}):
                detected, policy_matches = _without_local_manifest_reference(detected, matches, normalized, items_by_path)
                if policy_matches is not matches:
                    min_score = min(float(m["score"]) for m in policy_matches if isinstance(m.get("score"), (int, float)))

            evidence_matches = sorted(matches, key=lambda m: float(m.get("score") or 0.0), reverse=True)[:20]
            if policy_matches is not matches:
                evidence_matches.extend(m for m in matches if m not in policy_matches and m not in evidence_matches)

            scan_errors = [err for err in (entry.get("scan_errors") or []) if isinstance(err, str)]
            if scan_errors:
                failed_asset_ids.append(asset_id)
                scan_error_records.append({
                    "code": "scancode_scan_error",
                    "path": normalized,
                    "message": "; ".join(scan_errors[:3]),
                    "retryable": True,
                })
                findings_by_asset.setdefault(asset_id, []).append({
                    "method": "scancode_scan_error",
                    "status": "not_detectable",
                    "risk": "not_assessable",
                    "_skip_policy": True,
                    "evidence": {"scan_errors": scan_errors},
                    "missing_evidence": [f"ScanCode 扫描该文件报错：{'; '.join(scan_errors[:3])}"],
                    "recommendations": ["人工检查该文件内容与编码后重试"],
                })

            if not detected and not declared_from_pkg and not copyrights and not pkg_summaries:
                continue

            has_conflict = False
            if detected and declared_from_pkg:
                det_cat = classify_license_expression(str(detected))
                dec_cat = classify_license_expression(declared_from_pkg)
                if det_cat != dec_cat and det_cat not in {"missing", "unknown"} and dec_cat not in {"missing", "unknown"}:
                    has_conflict = True

            first_pkg = pkg_summaries[0] if pkg_summaries else {}
            findings_by_asset.setdefault(asset_id, []).append({
                "method": "scancode_license_scan",
                "location": location,
                "candidate": {
                    "title": first_pkg.get("name"),
                    "author": holders[0] if holders else (copyrights[0]["copyright"] if copyrights else None),
                    "version": first_pkg.get("version"),
                    "source_url": None,
                    "landing_page": None,
                },
                "license": {
                    "declared": declared_from_pkg,
                    "detected": str(detected) if detected else None,
                    "concluded": None,
                    "license_url": None,
                    "conditions": [],
                    "scope_checked": False,
                },
                "evidence": {
                    "raw_score": min_score,
                    "calibrated_confidence": None,
                    "matched_fragments": [m["matched_text"][:300] for m in matches if m.get("matched_text")][:5],
                    "matches": [
                        {**m, "matched_text": m["matched_text"][:300]}
                        for m in evidence_matches
                    ],
                    "_policy_matches": [
                        {
                            "license_expression_spdx": m.get("license_expression_spdx"),
                            "score": m.get("score"),
                        }
                        for m in policy_matches
                    ],
                    "copyrights": copyrights[:20],
                    "packages": pkg_summaries[:10],
                    "license_conflict": has_conflict,
                },
                "coverage": {
                    "database": "scancode-license-rules",
                    "database_version": str(tool_version),
                    "limitations": ["仅扫描本地已落地文件，不自动下载未落地的传递依赖源码"],
                },
            })

        return WorkspaceDetectorResult(
            raw=payload,
            findings_by_asset=findings_by_asset,
            failed_asset_ids=sorted(set(failed_asset_ids)),
            errors=scan_error_records,
        )

    def evaluate_with_context(
        self,
        result: WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> WorkspaceDetectorResult:
        evaluated_map: dict[str, list[dict[str, Any]]] = {}
        for asset_key, templates in result.findings_by_asset.items():
            evaluated_map[asset_key] = [
                normalize_license_fields(deepcopy(template), usage, source_kind="scancode_scan")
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
