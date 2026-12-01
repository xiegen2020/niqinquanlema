from __future__ import annotations

import re
from typing import Any

from ..models import UsageContext

PERMISSIVE_TOKENS = (
    "mit",
    "apache-2.0",
    "apache 2.0",
    "bsd-2-clause",
    "bsd-3-clause",
    "bsd-0-clause",
    "0bsd",
    "isc",
    "unlicense",
    "cc0-1.0",
    "zlib",
    "bsl-1.0",
    "wtfpl",
    "artistic-2.0",
    "psf-2.0",
)

WEAK_COPYLEFT_TOKENS = (
    "lgpl-",
    "mpl-2.0",
    "mpl-1.1",
    "epl-1.0",
    "epl-2.0",
    "cddl-",
    "cc-by-sa",
)

STRONG_COPYLEFT_TOKENS = (
    "agpl-",
    "gpl-",
    "sspl-",
    "eupl-",
    "oscl-",
)

NON_COMMERCIAL_PATTERN = re.compile(
    r"(cc-by-nc|by-nc|non-?commercial|personal[-_\s]+use[-_\s]+only|academic[-_\s]+only)",
    re.IGNORECASE,
)
PROPRIETARY_PATTERN = re.compile(
    r"(unlicensed|proprietary|all[-_\s]+rights[-_\s]+reserved|see\s+license\s+in)",
    re.IGNORECASE,
)
UNKNOWN_PATTERN = re.compile(
    r"(^unknown$|unknown-license|licenseref-scancode-unknown|noassertion|none)",
    re.IGNORECASE,
)


def classify_license_expression(expression: str | None) -> str:
    """Categorize a license string into broad evidence buckets without legal determination."""
    if not expression or not expression.strip():
        return "missing"
    normalized = expression.strip()
    lowered = normalized.lower()

    if UNKNOWN_PATTERN.search(lowered):
        return "unknown"
    if NON_COMMERCIAL_PATTERN.search(lowered):
        return "non_commercial"
    if PROPRIETARY_PATTERN.search(lowered):
        return "proprietary"

    # Check strong copyleft before permissive so dual/AND expressions don't silently downgrade.
    if any(token in lowered for token in STRONG_COPYLEFT_TOKENS):
        if " or " in lowered and any(token in lowered for token in PERMISSIVE_TOKENS):
            return "dual_or_choice"
        return "strong_copyleft"
    if any(token in lowered for token in WEAK_COPYLEFT_TOKENS):
        if " or " in lowered and any(token in lowered for token in PERMISSIVE_TOKENS):
            return "dual_or_choice"
        return "weak_copyleft"
    if any(token in lowered for token in PERMISSIVE_TOKENS):
        return "permissive"
    return "other"


def evaluate_license_finding(
    *,
    expression: str | None,
    usage: UsageContext,
    source_kind: str,
    raw_score: float | None = None,
    has_conflict: bool = False,
) -> tuple[str, str, list[str], list[str], list[str]]:
    """Return (status, risk, conditions, missing_evidence, recommendations)."""
    category = classify_license_expression(expression)
    conditions: list[str] = []
    missing_evidence: list[str] = []
    recommendations: list[str] = []

    if has_conflict:
        missing_evidence.append("存在多处不一致的许可证声明或检测结果")
        recommendations.append("人工核对仓库顶层 LICENSE、包清单与源码文件头，消除声明冲突")
        if category == "non_commercial" and usage.commercial_use == "yes":
            conditions.append("non_commercial_restriction")
            return "confirmed_conflict", "high", conditions, missing_evidence, recommendations
        return "needs_information", "medium", conditions, missing_evidence, recommendations

    if category == "non_commercial":
        conditions.append("non_commercial_restriction")
        if usage.commercial_use == "yes":
            recommendations.append("当前为商业使用场景，与非商用许可冲突：请替换素材/代码或另行取得商业授权")
            return "confirmed_conflict", "high", conditions, missing_evidence, recommendations
        if usage.commercial_use == "unknown":
            missing_evidence.append("未明确是否商业使用，无法核验非商用条款覆盖范围")
            recommendations.append("补充 commercial_use 场景信息；如计划商用须替换或取得书面授权")
            return "needs_information", "medium", conditions, missing_evidence, recommendations
        recommendations.append("确认非商业使用边界与署名条件，避免后续转入商用发布")
        return "candidate_match", "low", conditions, missing_evidence, recommendations

    if category == "proprietary":
        conditions.append("explicit_authorization_required")
        missing_evidence.append("缺少针对专有或未授权声明的书面授权凭证")
        recommendations.append("核查授权合同或权利人书面许可；无有效授权请勿对外发布或商用")
        risk = "high" if (usage.commercial_use == "yes" or usage.distribution != "internal") else "medium"
        return "needs_information", risk, conditions, missing_evidence, recommendations

    if category in {"missing", "unknown"}:
        missing_evidence.append("未识别到明确的标准化许可证标识")
        recommendations.append("补充明确的 SPDX 许可证标识与完整 LICENSE 文件，并人工核实来源")
        return "needs_information", "medium", conditions, missing_evidence, recommendations

    if raw_score is not None and raw_score < 90.0:
        missing_evidence.append(f"规则匹配原始分数较低（{raw_score:.1f}），可能为片段或近似文本")
        recommendations.append("人工复核原始匹配片段与源码上下文，确认实际适用许可证")
        return "candidate_match", "medium", conditions, missing_evidence, recommendations

    if category == "strong_copyleft":
        conditions.extend(["copyleft_source_disclosure", "retain_copyright_and_license"])
        if usage.distribution in {"distribution", "public"} or usage.commercial_use == "yes":
            recommendations.append(
                "GPL/AGPL 不等同于禁止商用，但需核验分发/网络交互触发的源码披露与许可传递义务"
            )
            return "candidate_match", "medium", conditions, missing_evidence, recommendations
        if usage.distribution == "unknown":
            missing_evidence.append("未明确分发方式（内部/公开/对外分发），无法核验 Copyleft 触发条件")
        recommendations.append("确认分发形态与链接边界，按需履行对应 Copyleft 源码披露义务")
        return "candidate_match", "medium", conditions, missing_evidence, recommendations

    if category == "weak_copyleft":
        conditions.extend(["weak_copyleft_modification_disclosure", "retain_copyright_and_license"])
        recommendations.append("核验是否修改原文件以及动态链接/文件级源码提供义务")
        risk = "medium" if usage.modifications == "yes" else "low"
        return "candidate_match", risk, conditions, missing_evidence, recommendations

    if category == "dual_or_choice":
        conditions.append("dual_license_selection_required")
        missing_evidence.append("检测到多许可 OR 选择表达式，尚未记录项目选用的具体许可证")
        recommendations.append("在项目合规台账中显式选定并固定采用的许可证分支")
        return "needs_information", "medium", conditions, missing_evidence, recommendations

    if category == "permissive":
        conditions.append("retain_copyright_and_license")
        if expression and "apache-2.0" in expression.lower():
            conditions.append("preserve_notice_if_present")
        if source_kind == "declaration_only":
            missing_evidence.append("当前仅基于清单或文件头声明，未经 ScanCode 全文与传递依赖核验")
            recommendations.append("保留版权声明与 LICENSE/NOTICE；建议结合 ScanCode 与依赖分析复核完整源码")
            return "candidate_match", "needs_evidence", conditions, missing_evidence, recommendations
        recommendations.append("保留原始版权声明、LICENSE 全文及 NOTICE（如适用），并核实传递依赖许可")
        return "candidate_match", "low", conditions, missing_evidence, recommendations

    # category == "other" (e.g. LicenseRef-* or uncommon SPDX ID)
    missing_evidence.append("检测到非常规或自定义许可证标识，需人工核验条款文本")
    recommendations.append("查阅对应许可证全文并确认是否覆盖当前商业与分发场景")
    return "needs_information", "medium", conditions, missing_evidence, recommendations


def normalize_license_fields(template: dict[str, Any], usage: UsageContext, source_kind: str) -> dict[str, Any]:
    """Apply context-aware policy evaluation to a finding template without losing raw facts."""
    updated = dict(template)
    license_info = dict(updated.get("license", {}))
    evidence = dict(updated.get("evidence", {}))

    if updated.get("_skip_policy"):
        updated.pop("_skip_policy", None)
        return updated

    expression = license_info.get("detected") or license_info.get("declared")
    raw_score = evidence.get("raw_score")
    score_val = float(raw_score) if isinstance(raw_score, (int, float)) else None
    has_conflict = bool(evidence.get("license_conflict"))

    status, risk, conditions, missing, recs = evaluate_license_finding(
        expression=expression,
        usage=usage,
        source_kind=source_kind,
        raw_score=score_val,
        has_conflict=has_conflict,
    )
    license_info["conditions"] = sorted(set(license_info.get("conditions", [])) | set(conditions))
    license_info["scope_checked"] = usage.commercial_use != "unknown" or usage.distribution != "unknown"

    existing_missing = list(updated.get("missing_evidence", []))
    for item in missing:
        if item not in existing_missing:
            existing_missing.append(item)

    existing_recs = list(updated.get("recommendations", []))
    for item in recs:
        if item not in existing_recs:
            existing_recs.append(item)

    updated["status"] = status
    updated["risk"] = risk
    updated["license"] = license_info
    updated["missing_evidence"] = existing_missing
    updated["recommendations"] = existing_recs
    return updated
