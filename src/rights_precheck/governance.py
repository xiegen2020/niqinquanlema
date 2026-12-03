from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
import fnmatch
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from .detectors.policy import _EXPR_TOKEN_RE, _SpdxExprParser, _extract_expr_atoms, classify_license_expression
from .models import Asset, Finding

VALID_WAIVER_STATUSES = frozenset({"approved", "mitigated", "accepted_risk", "waived"})
FAIL_ON_CHOICES = ("none", "low", "medium", "high")
_RISK_GATE_RANK = {
    "low": 1,
    "needs_evidence": 1,
    "medium": 2,
    "not_assessable": 2,
    "high": 3,
}
_GATE_THRESHOLD = {
    "none": 99,
    "low": 1,
    "medium": 2,
    "high": 3,
}


def _parse_simple_yaml_or_json(path: Path) -> dict[str, Any]:
    """Load JSON or a clean subset of YAML (maps, string lists, inline lists) without external dependencies."""
    raw = path.read_text(encoding="utf-8-sig").strip()
    if not raw:
        return {}
    if raw.startswith("{"):
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError(f"policy file must be a mapping: {path}")
        return parsed
    # Try PyYAML if available
    try:
        import yaml  # type: ignore[import-not-found]

        loaded = yaml.safe_load(raw)
        if isinstance(loaded, dict):
            return loaded
        raise ValueError(f"policy file must be a YAML mapping: {path}")
    except ImportError:
        pass
    # Pure-stdlib minimal YAML mapping + list parser
    out: dict[str, Any] = {}
    cur_key: str | None = None
    cur_list_obj: dict[str, Any] | None = None
    for raw_line in raw.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if indent == 0 and ":" in stripped:
            cur_list_obj = None
            k, v = stripped.split(":", 1)
            key = k.strip()
            val = v.strip()
            cur_key = key
            if not val:
                out[key] = []
            elif val.startswith("[") and val.endswith("]"):
                inner = val[1:-1].strip()
                out[key] = [x.strip().strip("\"'") for x in inner.split(",") if x.strip()] if inner else []
            else:
                out[key] = val.strip("\"'")
        elif cur_key is not None and stripped.startswith("- "):
            item_str = stripped[2:].strip()
            if not isinstance(out.get(cur_key), list):
                out[cur_key] = []
            if ":" in item_str and not item_str.startswith(("http://", "https://")):
                ik, iv = item_str.split(":", 1)
                cur_list_obj = {ik.strip(): _coerce_scalar(iv.strip())}
                out[cur_key].append(cur_list_obj)
            else:
                cur_list_obj = None
                out[cur_key].append(item_str.strip("\"'"))
        elif cur_list_obj is not None and indent >= 2 and ":" in stripped:
            ik, iv = stripped.split(":", 1)
            cur_list_obj[ik.strip()] = _coerce_scalar(iv.strip())
    return out


def _coerce_scalar(val: str) -> Any:
    cleaned = val.strip().strip("\"'")
    low = cleaned.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return cleaned


def _parse_iso_date(raw: str | None) -> date | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        if "T" in cleaned:
            return datetime.fromisoformat(cleaned.replace("Z", "+00:00")).date()
        return date.fromisoformat(cleaned[:10])
    except ValueError:
        return None


def _norm_sha(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    if not cleaned:
        return None
    if cleaned.startswith("sha256:"):
        return cleaned
    if re.fullmatch(r"[0-9a-f]{64}", cleaned):
        return f"sha256:{cleaned}"
    return cleaned


def _eval_policy_ast(
    node: Any,
    allow_set: set[str],
    deny_set: set[str],
    review_set: set[str],
) -> tuple[str, list[str], list[str], str | None]:
    """Evaluate policy rules over an SPDX AND/OR/WITH AST.

    Returns (decision, denied_hits, review_hits, selected_branch) where decision is one of:
    'denied', 'review', 'allowed', 'neutral'.
    For OR nodes, an expression is denied ONLY when ALL disjunctive branches are denied.
    """
    kind = node[0]
    if kind in {"ATOM", "WITH"}:
        atom = str(node[1]).strip()
        low = atom.lower()
        full_low = f"{low} with {str(node[2]).strip().lower()}" if kind == "WITH" else low
        check_keys = {low, full_low}
        if kind == "WITH":
            check_keys.add(str(node[2]).strip().lower())
        d_hits = sorted(check_keys & deny_set)
        if d_hits:
            return "denied", d_hits, [], None
        r_hits = sorted(check_keys & review_set)
        if r_hits:
            return "review", [], r_hits, None
        if allow_set and (low in allow_set or full_low in allow_set):
            return "allowed", [], [], atom
        return "neutral", [], [], atom

    if kind == "AND":
        d_all: set[str] = set()
        r_all: set[str] = set()
        all_allowed = bool(allow_set)
        selected_parts: list[str] = []
        for child in node[1]:
            dec, dh, rh, sel = _eval_policy_ast(child, allow_set, deny_set, review_set)
            d_all.update(dh)
            r_all.update(rh)
            if dec != "allowed":
                all_allowed = False
            if sel:
                selected_parts.append(sel)
        if d_all:
            return "denied", sorted(d_all), sorted(r_all), None
        if r_all:
            return "review", [], sorted(r_all), None
        if all_allowed:
            return "allowed", [], [], " AND ".join(selected_parts)
        return "neutral", [], [], " AND ".join(selected_parts) if selected_parts else None

    if kind == "OR":
        branch_res = [_eval_policy_ast(child, allow_set, deny_set, review_set) for child in node[1]]
        # Prefer an explicitly allowed branch, then neutral, then review; deny ONLY if every branch is denied!
        for dec, _dh, _rh, sel in branch_res:
            if dec == "allowed":
                return "allowed", [], [], sel
        for dec, _dh, _rh, sel in branch_res:
            if dec == "neutral":
                return "neutral", [], [], sel
        for dec, _dh, rh, sel in branch_res:
            if dec == "review":
                return "review", [], rh, sel
        d_all = sorted({h for _, dh, _, _ in branch_res for h in dh})
        return "denied", d_all, [], None

    return "neutral", [], [], None


def _evaluate_policy_expression(
    expr: str,
    allow_set: set[str],
    deny_set: set[str],
    review_set: set[str],
) -> tuple[str, list[str], list[str], str | None]:
    cleaned = expr.strip()
    if not cleaned:
        return "neutral", [], [], None
    low = cleaned.lower()
    if low in deny_set:
        return "denied", [low], [], None
    tokens = _EXPR_TOKEN_RE.findall(cleaned)
    if tokens:
        try:
            ast = _SpdxExprParser(tokens).parse()
            return _eval_policy_ast(ast, allow_set, deny_set, review_set)
        except ValueError:
            pass
    atoms, has_or = _extract_expr_atoms(cleaned)
    atoms_plus = atoms | {low}
    d_hits = sorted(atoms_plus & deny_set)
    if d_hits and not (has_or and (atoms - deny_set)):
        return "denied", d_hits, [], None
    r_hits = sorted(atoms_plus & review_set)
    if r_hits and not (has_or and (atoms - review_set - deny_set)):
        return "review", [], r_hits, None
    if allow_set and ((atoms and atoms.issubset(allow_set)) or (has_or and bool(atoms & allow_set)) or low in allow_set):
        return "allowed", [], [], cleaned
    return "neutral", [], [], cleaned


@dataclass
class PolicyConfig:
    """Enterprise / project-level Policy-as-Code license governance rules."""

    policy_version: str = "1.0"
    allow_licenses: list[str] = field(default_factory=list)
    deny_licenses: list[str] = field(default_factory=list)
    review_licenses: list[str] = field(default_factory=list)
    exceptions: list[dict[str, Any]] = field(default_factory=list)
    source_path: str | None = None

    @classmethod
    def from_file(cls, path: Path) -> "PolicyConfig":
        data = _parse_simple_yaml_or_json(path)
        return cls(
            policy_version=str(data.get("policy_version") or "1.0"),
            allow_licenses=[str(x).strip() for x in (data.get("allow_licenses") or []) if str(x).strip()],
            deny_licenses=[str(x).strip() for x in (data.get("deny_licenses") or []) if str(x).strip()],
            review_licenses=[str(x).strip() for x in (data.get("review_licenses") or []) if str(x).strip()],
            exceptions=[dict(e) for e in (data.get("exceptions") or []) if isinstance(e, dict)],
            source_path=str(path),
        )

    def fingerprint(self) -> str:
        payload = json.dumps(
            {
                "policy_version": self.policy_version,
                "allow_licenses": sorted(x.lower() for x in self.allow_licenses),
                "deny_licenses": sorted(x.lower() for x in self.deny_licenses),
                "review_licenses": sorted(x.lower() for x in self.review_licenses),
                "exceptions": self.exceptions,
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    def _matches_exception(self, asset_path: str, expr: str, package_name: str | None = None) -> dict[str, Any] | None:
        expr_low = expr.strip().lower()
        atoms, _ = _extract_expr_atoms(expr)
        for exc in self.exceptions:
            if exc.get("allow") is False:
                continue
            pat = str(exc.get("path_glob") or exc.get("path") or "*").strip()
            lic = str(exc.get("license") or "").strip().lower()
            pkg_pat = str(exc.get("package") or "").strip()
            path_ok = pat == "*" or fnmatch.fnmatch(asset_path.replace("\\", "/"), pat.replace("\\", "/"))
            lic_ok = not lic or lic == expr_low or lic in atoms
            pkg_ok = not pkg_pat or (package_name is not None and fnmatch.fnmatch(package_name, pkg_pat))
            if path_ok and lic_ok and pkg_ok:
                return exc
        return None

    def apply(self, findings: list[Finding], assets_by_id: dict[str, Asset]) -> dict[str, int]:
        """Apply policy allow/deny/review rules in-place using AST-aware OR/AND evaluation; returns intervention counts."""
        allow_set = {x.strip().lower() for x in self.allow_licenses}
        deny_set = {x.strip().lower() for x in self.deny_licenses}
        review_set = {x.strip().lower() for x in self.review_licenses}
        stats = {"denied": 0, "review_escalated": 0, "allowed": 0, "exception_matched": 0}
        if not (allow_set or deny_set or review_set or self.exceptions):
            return stats

        for finding in findings:
            asset = assets_by_id.get(finding.asset_id)
            asset_path = asset.path if asset else "__workspace__"
            lic = finding.license or {}

            # Lockfile findings evaluate each dependency expression independently (respecting OR dual-license & per-pkg exceptions!)
            if finding.method == "lockfile_transitive_dependencies":
                pkgs = [
                    p for p in (finding.evidence.get("packages") or [])
                    if isinstance(p, dict)
                    and p.get("entry_kind") != "checksum_only_historical"
                    and isinstance(p.get("license"), str)
                    and p["license"].strip()
                ]
                if not pkgs:
                    continue
                denied_hits: set[str] = set()
                review_hits: set[str] = set()
                excepted_pkgs: list[str] = []
                for pkg in pkgs:
                    p_name = str(pkg.get("name") or "")
                    p_expr = str(pkg["license"]).strip()
                    if self._matches_exception(asset_path, p_expr, package_name=p_name) is not None:
                        excepted_pkgs.append(p_name)
                        continue
                    dec, dh, rh, _sel = _evaluate_policy_expression(p_expr, allow_set, deny_set, review_set)
                    if dec == "denied":
                        denied_hits.update(dh)
                    elif dec == "review":
                        review_hits.update(rh)
                if excepted_pkgs:
                    finding.evidence["policy_excepted_packages"] = excepted_pkgs[:50]
                if denied_hits:
                    sorted_d = sorted(denied_hits)
                    finding.evidence["policy_decision"] = "denied"
                    finding.evidence["policy_denied_licenses"] = sorted_d
                    finding.status = "confirmed_conflict"
                    finding.risk = "high"
                    conds = list(lic.get("conditions") or [])
                    if "policy_denied_license" not in conds:
                        conds.append("policy_denied_license")
                    lic["conditions"] = sorted(set(conds))
                    lic["scope_checked"] = True
                    finding.license = lic
                    msg = f"命中项目策略禁止许可证列表（deny_licenses）：{', '.join(sorted_d)}"
                    if msg not in finding.missing_evidence:
                        finding.missing_evidence.append(msg)
                    rec = "按企业/项目策略移除或替换上述禁止许可证组件，或向法务申请书面策略例外"
                    if rec not in finding.recommendations:
                        finding.recommendations.append(rec)
                    stats["denied"] += 1
                    continue
                if review_hits:
                    sorted_r = sorted(review_hits)
                    finding.evidence["policy_decision"] = "review_required"
                    finding.evidence["policy_review_licenses"] = sorted_r
                    conds = list(lic.get("conditions") or [])
                    if "policy_review_required" not in conds:
                        conds.append("policy_review_required")
                    lic["conditions"] = sorted(set(conds))
                    finding.license = lic
                    if finding.risk in {"low", "needs_evidence"}:
                        finding.risk = "medium"
                        finding.status = "needs_information"
                    msg = f"命中项目策略必审许可证列表（review_licenses）：{', '.join(sorted_r)}"
                    if msg not in finding.missing_evidence:
                        finding.missing_evidence.append(msg)
                    stats["review_escalated"] += 1
                    continue
                if excepted_pkgs and len(excepted_pkgs) == len(pkgs):
                    finding.evidence["policy_decision"] = "exception_allowed"
                    stats["exception_matched"] += 1
                continue

            primary_expr = lic.get("concluded") or lic.get("detected") or lic.get("declared")
            if not isinstance(primary_expr, str) or not primary_expr.strip():
                continue
            primary_expr = primary_expr.strip()

            exc_hit = self._matches_exception(asset_path, primary_expr)
            if exc_hit is not None:
                reason = str(exc_hit.get("reason") or "匹配项目级策略例外规则")
                finding.evidence["policy_decision"] = "exception_allowed"
                finding.evidence["policy_exception"] = exc_hit
                if finding.risk in {"high", "medium"} and finding.status != "not_detectable":
                    finding.evidence["original_risk_before_policy"] = finding.risk
                    finding.risk = "low"
                    finding.status = "candidate_match"
                finding.recommendations = list(
                    dict.fromkeys([*finding.recommendations, f"策略例外放行：{reason}"])
                )
                stats["exception_matched"] += 1
                continue

            dec, denied_hits_list, review_hits_list, selected_branch = _evaluate_policy_expression(
                primary_expr, allow_set, deny_set, review_set
            )
            if dec == "denied":
                finding.evidence["policy_decision"] = "denied"
                finding.evidence["policy_denied_licenses"] = denied_hits_list
                finding.status = "confirmed_conflict"
                finding.risk = "high"
                conds = list(lic.get("conditions") or [])
                if "policy_denied_license" not in conds:
                    conds.append("policy_denied_license")
                lic["conditions"] = sorted(set(conds))
                lic["scope_checked"] = True
                finding.license = lic
                msg = f"命中项目策略禁止许可证列表（deny_licenses）：{', '.join(denied_hits_list)}"
                if msg not in finding.missing_evidence:
                    finding.missing_evidence.append(msg)
                rec = "按企业/项目策略移除或替换上述禁止许可证组件，或向法务申请书面策略例外"
                if rec not in finding.recommendations:
                    finding.recommendations.append(rec)
                stats["denied"] += 1
                continue

            if dec == "review":
                finding.evidence["policy_decision"] = "review_required"
                finding.evidence["policy_review_licenses"] = review_hits_list
                conds = list(lic.get("conditions") or [])
                if "policy_review_required" not in conds:
                    conds.append("policy_review_required")
                lic["conditions"] = sorted(set(conds))
                finding.license = lic
                if finding.risk in {"low", "needs_evidence"}:
                    finding.risk = "medium"
                    finding.status = "needs_information"
                msg = f"命中项目策略必审许可证列表（review_licenses）：{', '.join(review_hits_list)}"
                if msg not in finding.missing_evidence:
                    finding.missing_evidence.append(msg)
                stats["review_escalated"] += 1
                continue

            if (
                dec == "allowed"
                and not finding.evidence.get("license_conflict")
                and finding.status != "confirmed_conflict"
                and classify_license_expression(primary_expr) not in {"missing", "unknown"}
            ):
                if selected_branch:
                    finding.evidence["policy_selected_branch"] = selected_branch
                if finding.risk in {"medium", "high"}:
                    finding.evidence["original_risk_before_policy"] = finding.risk
                    finding.risk = "low"
                    finding.status = "candidate_match"
                finding.evidence["policy_decision"] = "allowed_by_policy"
                finding.recommendations = list(
                    dict.fromkeys([
                        *finding.recommendations,
                        f"该许可证（选用分支：{selected_branch or primary_expr}）已列入项目策略允许清单（allow_licenses），请按条款保留版权声明与通知",
                    ])
                )
                stats["allowed"] += 1
        return stats


@dataclass
class WaiverEntry:
    waiver_id: str
    status: str
    reason: str
    reviewer: str
    finding_id: str | None = None
    asset_path: str | None = None
    content_id: str | None = None
    detector: str | None = None
    method: str | None = None
    expires_at: str | None = None

    def is_expired(self, today: date | None = None) -> bool:
        exp = _parse_iso_date(self.expires_at)
        if exp is None:
            return False
        ref_day = today or datetime.now(timezone.utc).date()
        return exp < ref_day


class WaiverRegistry:
    """Auditable waiver / human-review closure registry supporting JSON and edited review-queue.csv."""

    def __init__(self, entries: list[WaiverEntry] | None = None, source_path: str | None = None) -> None:
        self.entries: list[WaiverEntry] = entries or []
        self.source_path = source_path

    @classmethod
    def from_file(cls, path: Path) -> "WaiverRegistry":
        if path.suffix.lower() == ".csv":
            return cls._from_review_csv(path)
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        rows = raw.get("waivers") if isinstance(raw, dict) else raw
        if not isinstance(rows, list):
            raise ValueError("waivers JSON must be a list or an object containing 'waivers' list")
        entries: list[WaiverEntry] = []
        for idx, row in enumerate(rows):
            if not isinstance(row, dict):
                continue
            status = str(row.get("status") or row.get("review_status") or "approved").strip().lower()
            if status not in VALID_WAIVER_STATUSES:
                continue
            entries.append(
                WaiverEntry(
                    waiver_id=str(row.get("waiver_id") or f"waiver_{idx + 1:03d}"),
                    status=status,
                    reason=str(row.get("reason") or row.get("notes") or "人工法务复核通过").strip(),
                    reviewer=str(row.get("reviewer") or "unspecified").strip(),
                    finding_id=str(row.get("finding_id") or "").strip() or None,
                    asset_path=str(row.get("asset_path") or row.get("path") or "").strip().replace("\\", "/") or None,
                    content_id=_norm_sha(row.get("content_id") or row.get("sha256")),
                    detector=str(row.get("detector") or "").strip() or None,
                    method=str(row.get("method") or "").strip() or None,
                    expires_at=str(row.get("expires_at") or "").strip() or None,
                )
            )
        return cls(entries=entries, source_path=str(path))

    @classmethod
    def _from_review_csv(cls, path: Path) -> "WaiverRegistry":
        entries: list[WaiverEntry] = []
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            for idx, row in enumerate(reader):
                entry_type = str(row.get("entry_type") or "finding").strip().lower()
                if entry_type not in {"", "finding"}:
                    continue
                status = str(row.get("review_status") or "").strip().lower()
                if status not in VALID_WAIVER_STATUSES:
                    continue
                raw_fid = str(row.get("finding_id") or row.get("entry_id") or "").strip().lstrip("'")
                raw_loc = str(row.get("asset_path") or row.get("location") or "").strip().lstrip("'").replace("\\", "/")
                clean_path = re.sub(r":(?:L\d+(?:-L\d+)?|chars \d+-\d+|\d+ms-\d+ms)$", "", raw_loc)
                entries.append(
                    WaiverEntry(
                        waiver_id=f"csv_row_{idx + 1:03d}",
                        status=status,
                        reason=str(row.get("notes") or row.get("reason") or "通过 review-queue.csv 人工复核确认").strip(),
                        reviewer=str(row.get("reviewer") or "csv_reviewer").strip(),
                        finding_id=raw_fid or None,
                        asset_path=clean_path or None,
                        content_id=_norm_sha(row.get("content_id") or row.get("sha256")),
                        detector=str(row.get("detector") or "").strip() or None,
                        method=str(row.get("method") or "").strip() or None,
                        expires_at=str(row.get("expires_at") or "").strip() or None,
                    )
                )
        return cls(entries=entries, source_path=str(path))

    def apply(
        self,
        findings: list[Finding],
        assets_by_id: dict[str, Asset],
        *,
        today: date | None = None,
    ) -> dict[str, int]:
        stats = {"applied": 0, "expired": 0, "hash_mismatch": 0}
        if not self.entries:
            return stats

        for finding in findings:
            asset = assets_by_id.get(finding.asset_id)
            asset_path = (asset.path if asset else "__workspace__").replace("\\", "/")
            asset_cid = _norm_sha(asset.content_id) if asset else None

            matched_entry: WaiverEntry | None = None
            expired_entry: WaiverEntry | None = None
            hash_mismatch_entry: WaiverEntry | None = None

            for entry in self.entries:
                target_match = False
                if entry.finding_id and entry.finding_id == finding.finding_id:
                    target_match = True
                elif entry.asset_path and entry.asset_path == asset_path:
                    det_ok = not entry.detector or entry.detector == finding.detector
                    meth_ok = not entry.method or entry.method == finding.method
                    if det_ok and meth_ok:
                        target_match = True
                elif entry.content_id and asset_cid and entry.content_id == asset_cid:
                    det_ok = not entry.detector or entry.detector == finding.detector
                    meth_ok = not entry.method or entry.method == finding.method
                    if det_ok and meth_ok:
                        target_match = True

                if not target_match:
                    continue

                # Anti-tamper SHA-256 check: fail CLOSED whenever waiver binds content_id and current hash is absent or changed!
                if entry.content_id and (not asset_cid or entry.content_id != asset_cid):
                    hash_mismatch_entry = entry
                    continue

                if entry.is_expired(today=today):
                    if expired_entry is None:
                        expired_entry = entry
                    continue

                matched_entry = entry
                break

            if matched_entry is None:
                if expired_entry is not None:
                    finding.evidence["waiver_status"] = "expired"
                    finding.evidence["expired_waiver_id"] = expired_entry.waiver_id
                    finding.missing_evidence.append(
                        f"豁免记录 {expired_entry.waiver_id} 已于 {expired_entry.expires_at} 过期，需重新履行人工复核"
                    )
                    stats["expired"] += 1
                elif hash_mismatch_entry is not None:
                    finding.evidence["waiver_status"] = "hash_mismatch"
                    finding.missing_evidence.append(
                        f"豁免记录 {hash_mismatch_entry.waiver_id} 绑定的文件 SHA-256 与当前文件不一致（文件已变更），豁免已自动失效"
                    )
                    stats["hash_mismatch"] += 1
                continue

            finding.evidence["original_risk"] = finding.risk
            finding.evidence["original_status"] = finding.status
            finding.evidence["waiver_status"] = "applied"
            finding.evidence["waiver"] = {
                "waiver_id": matched_entry.waiver_id,
                "status": matched_entry.status,
                "reviewer": matched_entry.reviewer,
                "reason": matched_entry.reason,
                "expires_at": matched_entry.expires_at,
            }
            finding.review_status = matched_entry.status
            finding.risk = "low"
            finding.status = "verified_license" if matched_entry.status == "approved" else "candidate_match"
            finding.recommendations = list(
                dict.fromkeys([
                    *finding.recommendations,
                    f"已命中有效人工复核豁免（{matched_entry.waiver_id} / {matched_entry.status} / 审核人：{matched_entry.reviewer}）：{matched_entry.reason}",
                ])
            )
            stats["applied"] += 1
        return stats


def evaluate_fail_on(findings: list[Finding], fail_on: str) -> tuple[bool, list[str]]:
    """Return (should_fail, triggering_finding_ids) for CI gate enforcement."""
    level = (fail_on or "none").strip().lower()
    threshold = _GATE_THRESHOLD.get(level, 99)
    if threshold >= 99:
        return False, []
    triggered: list[str] = []
    for finding in findings:
        if finding.review_status in VALID_WAIVER_STATUSES:
            continue
        rank = _RISK_GATE_RANK.get(finding.risk, 0)
        if rank >= threshold:
            triggered.append(finding.finding_id)
    return bool(triggered), triggered


def convert_review_csv_to_waivers(
    csv_path: Path,
    *,
    assets_jsonl: Path | None = None,
    default_reviewer: str = "manual-reviewer",
    expires_at: str | None = None,
) -> dict[str, Any]:
    """Convert human-edited review-queue.csv rows into a SHA-256-bound waivers.json artifact."""
    cid_by_path: dict[str, str] = {}
    cid_by_id: dict[str, str] = {}
    resolved_assets = assets_jsonl
    if resolved_assets is None:
        sibling = csv_path.parent / "assets.jsonl"
        if sibling.is_file():
            resolved_assets = sibling
    if resolved_assets is not None and resolved_assets.is_file():
        for line in resolved_assets.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                if isinstance(rec, dict) and rec.get("content_id"):
                    if rec.get("path"):
                        cid_by_path[str(rec["path"]).replace("\\", "/")] = str(rec["content_id"])
                    if rec.get("asset_id"):
                        cid_by_id[str(rec["asset_id"])] = str(rec["content_id"])
            except json.JSONDecodeError:
                pass

    waivers: list[dict[str, Any]] = []
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, row in enumerate(reader):
            entry_type = str(row.get("entry_type") or "finding").strip().lower()
            if entry_type not in {"", "finding"}:
                continue
            status = str(row.get("review_status") or "").strip().lower()
            if status not in VALID_WAIVER_STATUSES:
                continue
            raw_loc = str(row.get("asset_path") or row.get("location") or "").strip().lstrip("'").replace("\\", "/")
            asset_path = re.sub(r":(?:L\d+(?:-L\d+)?|chars \d+-\d+|\d+ms-\d+ms)$", "", raw_loc)
            aid = str(row.get("asset_id") or "").strip().lstrip("'")
            raw_fid = str(row.get("finding_id") or row.get("entry_id") or "").strip().lstrip("'")
            cid = _norm_sha(row.get("content_id") or row.get("sha256")) or cid_by_id.get(aid) or cid_by_path.get(asset_path)
            waivers.append({
                "waiver_id": f"waiver_{idx + 1:03d}",
                "finding_id": raw_fid or None,
                "asset_path": asset_path or None,
                "content_id": cid,
                "detector": str(row.get("detector") or "").strip() or None,
                "method": str(row.get("method") or "").strip() or None,
                "status": status,
                "reviewer": str(row.get("reviewer") or default_reviewer).strip(),
                "reason": str(row.get("notes") or row.get("reason") or "人工复核确认放行").strip(),
                "expires_at": str(row.get("expires_at") or expires_at or "").strip() or None,
                "created_at": datetime.now(timezone.utc).date().isoformat(),
            })
    return {
        "schema_version": "1.0",
        "source_csv": str(csv_path),
        "waivers": waivers,
    }
