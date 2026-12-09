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
from .lockfile_deps import LOCKFILE_FILENAMES
from .policy import (
    _extract_expr_atoms,
    classify_license_expression,
    expressions_compatible_for_conflict,
    normalize_license_fields,
)

if TYPE_CHECKING:
    from ..inventory import InventoryItem

SCANCODE_VERSION_RE = re.compile(r"ScanCode version:?\s+([^\s]+)", re.IGNORECASE)
_UNKNOWN_LICENSE_REFERENCE = {"licenseref-scancode-unknown-license-reference", "unknown-license-reference"}
_LICENSE_FILE_POINTER_RE = re.compile(r"license-files?\s*=\s*.+", re.DOTALL)
_EXPRESSION_OPERATORS_RE = re.compile(r"[()]|(?<![\w.-])(?:AND|OR)(?![\w.-])", re.IGNORECASE)
_PROSE_NOISE_PROPRIETARY_EXPRS = frozenset({
    "licenseref-scancode-proprietary-license",
    "licenseref-scancode-commercial-license",
    "proprietary-license",
    "commercial-license",
})
_EXPLICIT_LICENSE_WORDING_RE = re.compile(
    r"\b(?:copyright|all\s+rights\s+reserved|spdx-license-identifier|licen[cs]ed?\s+(?:under|for)|for\s+non-?commercial\s+use\s+only|non-?commercial\s+use\s+only)\b",
    re.IGNORECASE,
)
_REGEX_LITERAL_HINT_RE = re.compile(
    r"(?:\\s\*|\\S|\\w\+|\\d\+|\\r\\n|\(\?:|\(\?P<|re\.compile\s*\()",
)
_COMMENT_LINE_PREFIXES = ("#", "//", "/*", "*", "--", ";", "<!--", "REM ", "rem ")
_CODE_STRING_ASSIGN_RE = re.compile(
    r"""(?:^|\s)(?:r|u|f|b|rf|fr|br|rb)?["']|assert\s+|return\s+|pytest\.|expect\s*\(|re\.(?:compile|search|match|findall)\s*\(""",
    re.IGNORECASE,
)


def _line_looks_like_code_string_or_regex_literal(line_text: str, matched_text: str) -> bool:
    """Detect regex patterns or test string literals embedded in non-comment source code lines."""
    if _REGEX_LITERAL_HINT_RE.search(matched_text) or _REGEX_LITERAL_HINT_RE.search(line_text):
        return True
    stripped = line_text.strip()
    if not stripped or stripped.startswith(_COMMENT_LINE_PREFIXES):
        return False
    if _CODE_STRING_ASSIGN_RE.search(stripped):
        return True
    return False


def _read_source_lines_bounded(path: Path, max_bytes: int = 256 * 1024) -> list[str]:
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes)
        if b"\x00" in raw[:4096]:
            return []
        return raw.decode("utf-8-sig", errors="replace").splitlines()
    except OSError:
        return []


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
                    "matched_length": match.get("matched_length"),
                    "from_file": match.get("from_file"),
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
                "matched_length": legacy.get("matched_length"),
                "from_file": legacy.get("from_file"),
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


_GPL1_EXPLICIT_VERSION_RE = re.compile(r"\b(?:version\s+1|gpl[\s-]*1\.0|gplv1)\b", re.IGNORECASE)
_HIGHER_GPL_EXPRS = frozenset({"gpl-2.0-only", "gpl-2.0-or-later", "gpl-3.0-only", "gpl-3.0-or-later"})


def _prune_redundant_bare_gpl1_in_license_file(
    detected: str,
    matches: list[dict[str, Any]],
) -> tuple[str, list[dict[str, Any]], bool]:
    """When a LICENSE/COPYING file matches full GPL-2.0/3.0 plus an appendix mentioning bare 'GNU GPL',
    ScanCode emits redundant GPL-1.0-or-later alongside real exceptions (e.g. htop PLPA exception).
    Strip only the unversioned GPL-1.0-or-later artifact while preserving higher GPL and real exceptions."""
    if "gpl-1.0-or-later" not in detected.lower():
        return detected, matches, False
    has_authoritative_higher_gpl = any(
        m.get("provenance") == "same_file"
        and isinstance(m.get("score"), (int, float))
        and float(m["score"]) >= 95.0
        and any(atom in _HIGHER_GPL_EXPRS for atom in _extract_expr_atoms(str(m.get("license_expression_spdx") or ""))[0])
        for m in matches
    )
    if not has_authoritative_higher_gpl:
        return detected, matches, False
    gpl1_matches = [
        m for m in matches
        if str(m.get("license_expression_spdx") or "").strip().lower() == "gpl-1.0-or-later"
    ]
    if not gpl1_matches:
        return detected, matches, False
    # Never prune if any match explicitly mentions GPL version 1
    for m in gpl1_matches:
        m_txt = str(m.get("matched_text") or "")
        if _GPL1_EXPLICIT_VERSION_RE.search(m_txt):
            return detected, matches, False
        rule_id = str(m.get("rule_identifier") or "").lower()
        if not any(tok in rule_id for tok in ("bare", "gpl-1.0-plus", "gpl_")):
            return detected, matches, False

    # Cleanly remove GPL-1.0-or-later conjuncts from detected expression while keeping all other terms/exceptions
    cleaned = re.sub(r"\s+AND\s+GPL-1\.0-or-later\b", "", detected, flags=re.IGNORECASE)
    cleaned = re.sub(r"\bGPL-1\.0-or-later\s+AND\s+", "", cleaned, flags=re.IGNORECASE)
    # Collapse single-atom redundant parens e.g. "(LicenseRef-scancode-generic-exception)" -> "LicenseRef-scancode-generic-exception"
    cleaned = re.sub(r"\(\s*([A-Za-z0-9._-]+)\s*\)", r"\1", cleaned).strip()
    if not cleaned or cleaned == detected:
        return detected, matches, False
    remaining = [m for m in matches if m not in gpl1_matches]
    return cleaned, remaining, True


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
            config={"processes": self.processes, "license_text": True, "policy_matches_schema": 3},
            rules_version="scancode-builtin-rules-v9",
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

    def _build_ignore_args(self, run_ctx: RunContext, items: list["InventoryItem"] | None = None) -> list[str]:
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
        # G3: Under --changed-only, ignore untouched top-level entries outside items so ScanCode avoids full-repo walks
        if run_ctx.include_paths is not None and not run_ctx.input_is_file and items is not None:
            needed_top: set[str] = set()
            for it in items:
                p_norm = it.asset.path.replace("\\", "/")
                if p_norm:
                    needed_top.add(p_norm.split("/", 1)[0])
            try:
                for child in sorted(run_ctx.input_root.iterdir()):
                    cname = child.name
                    if cname not in needed_top and cname not in ignores:
                        ignores.append(cname)
            except OSError:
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
            *self._build_ignore_args(run_ctx, items),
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
            item = items_by_path[normalized]

            detected = (
                entry.get("detected_license_expression_spdx")
                or entry.get("detected_license_expression")
            )
            matches, min_score, location = _extract_matches(entry)
            if not detected and matches:
                legacy_exprs = list(
                    dict.fromkeys(
                        str(m.get("license_expression_spdx") or m.get("license_expression") or "").strip()
                        for m in matches
                        if isinstance(m, dict)
                        and (m.get("license_expression_spdx") or m.get("license_expression"))
                    )
                )
                if len(legacy_exprs) > 1:
                    detected = " AND ".join(f"({e})" if " " in e else e for e in legacy_exprs)
                elif legacy_exprs:
                    detected = legacy_exprs[0]

            # Suppress ultra-short prose-word false positives (e.g. bare 2-word "non-commercial") on non-license articles/docs.
            if item.asset.kind == "text" and not is_license_artifact(item.absolute_path) and matches:
                filtered_matches: list[dict[str, Any]] = []
                dropped_prose_noise = False
                for m in matches:
                    m_expr = str(m.get("license_expression_spdx") or "").strip().lower()
                    m_text = str(m.get("matched_text") or "")
                    m_len = m.get("matched_length")
                    word_len = int(m_len) if isinstance(m_len, int) else len(m_text.split())
                    if (
                        m_expr in _PROSE_NOISE_PROPRIETARY_EXPRS
                        and word_len <= 3
                        and not _EXPLICIT_LICENSE_WORDING_RE.search(m_text)
                    ):
                        dropped_prose_noise = True
                        continue
                    filtered_matches.append(m)
                if dropped_prose_noise:
                    matches = filtered_matches
                    if not matches and str(detected or "").strip().lower() in _PROSE_NOISE_PROPRIETARY_EXPRS:
                        detected = None
                        min_score = None
                        location = None
                    elif matches:
                        rem_scores = [float(m["score"]) for m in matches if isinstance(m.get("score"), (int, float))]
                        min_score = min(rem_scores) if rem_scores else None

            # C3: Annotate match provenance (same_file / inherited_cross_file / test_or_string_literal)
            # and exclude obvious regex/code string literals from authoritative detected expressions (raw matches preserved!).
            is_lockfile_asset = Path(normalized).name.lower() in LOCKFILE_FILENAMES
            is_config_or_manifest = Path(normalized).suffix.lower() in {
                ".toml", ".json", ".json5", ".yaml", ".yml", ".cfg", ".ini", ".xml", ".lock", ".mod", ".sum", ".txt", ".md", ".rst",
            }
            source_lines_cache: list[str] | None = None
            non_license_code = (
                item.asset.kind == "code"
                and not is_license_artifact(item.absolute_path)
                and not is_lockfile_asset
                and not is_config_or_manifest
            )
            if matches:
                for m in matches:
                    ff = m.get("from_file")
                    is_cross = (
                        isinstance(ff, str)
                        and bool(ff.strip())
                        and _normalize_rel_path(ff, root_name, known_paths) != normalized
                    )
                    if is_cross:
                        m["provenance"] = "inherited_cross_file"
                        continue
                    if non_license_code:
                        s_ln = m.get("start_line")
                        e_ln = m.get("end_line")
                        m_text = str(m.get("matched_text") or "")
                        if _REGEX_LITERAL_HINT_RE.search(m_text):
                            m["provenance"] = "test_or_string_literal"
                            continue
                        if isinstance(s_ln, int) and s_ln >= 1 and (not isinstance(e_ln, int) or e_ln - s_ln <= 2):
                            if source_lines_cache is None:
                                source_lines_cache = _read_source_lines_bounded(item.absolute_path)
                            if 1 <= s_ln <= len(source_lines_cache):
                                src_line = source_lines_cache[s_ln - 1]
                                if _line_looks_like_code_string_or_regex_literal(src_line, m_text):
                                    m["provenance"] = "test_or_string_literal"
                                    continue
                    m["provenance"] = "same_file"

            filtered_literal_matches = [m for m in matches if m.get("provenance") == "test_or_string_literal"]
            authoritative_matches = [m for m in matches if m.get("provenance") != "test_or_string_literal"]
            if filtered_literal_matches:
                auth_exprs = list(
                    dict.fromkeys(
                        str(m.get("license_expression_spdx") or m.get("license_expression") or "").strip()
                        for m in authoritative_matches
                        if isinstance(m, dict)
                        and (m.get("license_expression_spdx") or m.get("license_expression"))
                    )
                )
                if len(auth_exprs) > 1:
                    detected = " AND ".join(f"({e})" if " " in e else e for e in auth_exprs)
                elif auth_exprs:
                    detected = auth_exprs[0]
                else:
                    detected = None
                rem_scores = [float(m["score"]) for m in authoritative_matches if isinstance(m.get("score"), (int, float))]
                min_score = min(rem_scores) if rem_scores else None

            # Never let ScanCode's cross-file LICENSE reference resolver silently overwrite a file's own incompatible license header!
            same_file_cross_file_conflict = False
            if isinstance(detected, str) and detected.strip() and authoritative_matches:
                has_cross_file_match = any(
                    m.get("provenance") == "inherited_cross_file"
                    for m in authoritative_matches
                )
                if has_cross_file_match:
                    det_atoms, _ = _extract_expr_atoms(detected)
                    preserved_exprs: list[str] = []
                    for m in authoritative_matches:
                        if m.get("provenance") != "same_file":
                            continue
                        score = m.get("score")
                        if isinstance(score, (int, float)) and float(score) < 90.0:
                            continue
                        sf_expr = str(m.get("license_expression_spdx") or "").strip()
                        if (
                            not sf_expr
                            or sf_expr.lower() in _UNKNOWN_LICENSE_REFERENCE
                            or sf_expr.lower() in {"unknown", "noassertion", "none"}
                        ):
                            continue
                        sf_atoms, _ = _extract_expr_atoms(sf_expr)
                        if not expressions_compatible_for_conflict(detected, sf_expr) and not (
                            sf_atoms and sf_atoms.issubset(det_atoms)
                        ):
                            if sf_expr not in preserved_exprs:
                                preserved_exprs.append(sf_expr)
                    if preserved_exprs:
                        same_file_cross_file_conflict = True
                        parts = [*preserved_exprs, detected.strip()]
                        detected = " AND ".join(f"({p})" if " " in p else p for p in parts)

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

            # C3/R12: Pure non-license lockfiles contain no license text; strip inherited repo LICENSE leakage from package_data
            _pure_lockfiles = {
                "go.sum", "cargo.lock", "poetry.lock", "uv.lock",
                "yarn.lock", "pnpm-lock.yaml", "gemfile.lock",
                "gradle.lockfile", "packages.lock.json", "package.resolved", "podfile.lock",
            }
            if Path(normalized).name.lower() in _pure_lockfiles and not any(
                m.get("provenance") == "same_file" for m in authoritative_matches
            ):
                declared_from_pkg = None
                detected = None
                pkg_summaries = []

            policy_matches = authoritative_matches
            raw_detected_before_prune: str | None = None
            if isinstance(detected, str) and (pkg_summaries or Path(normalized).name.lower() in {"pyproject.toml", "cargo.toml"}):
                detected, policy_matches = _without_local_manifest_reference(detected, authoritative_matches, normalized, items_by_path)
                if policy_matches is not authoritative_matches:
                    min_score = min(float(m["score"]) for m in policy_matches if isinstance(m.get("score"), (int, float)))
            if isinstance(detected, str) and is_license_artifact(item.absolute_path):
                pruned_det, pruned_pm, was_pruned = _prune_redundant_bare_gpl1_in_license_file(detected, policy_matches)
                if was_pruned:
                    raw_detected_before_prune = detected
                    detected = pruned_det
                    policy_matches = pruned_pm
                    rem_scores = [float(m["score"]) for m in policy_matches if isinstance(m.get("score"), (int, float))]
                    if rem_scores:
                        min_score = min(rem_scores)

            evidence_matches = sorted(matches, key=lambda m: float(m.get("score") or 0.0), reverse=True)[:20]
            if policy_matches is not matches:
                evidence_matches.extend(m for m in matches if m not in policy_matches and m not in evidence_matches)

            provenance_summary = {
                "same_file_count": sum(1 for m in matches if m.get("provenance") == "same_file"),
                "inherited_cross_file_count": sum(1 for m in matches if m.get("provenance") == "inherited_cross_file"),
                "filtered_literal_count": len(filtered_literal_matches),
            }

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

            has_conflict = same_file_cross_file_conflict
            if detected and declared_from_pkg:
                if not expressions_compatible_for_conflict(str(detected), declared_from_pkg):
                    has_conflict = True

            first_pkg = pkg_summaries[0] if pkg_summaries else {}
            sc_ev: dict[str, Any] = {
                "raw_score": min_score,
                "calibrated_confidence": None,
                "matched_fragments": [m["matched_text"][:300] for m in authoritative_matches if m.get("matched_text")][:5],
                "matches": [
                    {**m, "matched_text": m["matched_text"][:300]}
                    for m in evidence_matches
                ],
                "match_provenance_summary": provenance_summary,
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
            }
            if raw_detected_before_prune:
                sc_ev["raw_detected_license_expression"] = raw_detected_before_prune
            if is_lockfile_asset:
                sc_ev["lockfile_structured_authoritative"] = True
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
                "evidence": sc_ev,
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
