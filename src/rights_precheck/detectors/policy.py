from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from ..models import UsageContext

PERMISSIVE_RE = re.compile(
    r"^(?:"
    r"mit(?:-0)?|apache-2\.0|apache\s+2\.0|bsd-[023]-clause(?:-clear)?|0bsd|"
    r"isc|unlicense|cc0-1\.0|zlib|bsl-1\.0|wtfpl|artistic-2\.0|psf-2\.0|"
    r"ofl-1\.1(?:-no-rfn|-rfn)?|cc-by-(?:3\.0|4\.0)"
    r")$",
    re.IGNORECASE,
)
WEAK_COPYLEFT_RE = re.compile(
    r"^(?:lgpl-[0-9.]+[^\s)]*|mpl-(?:1\.1|2\.0)|epl-(?:1\.0|2\.0)|cddl-[0-9.]+|cc-by-sa[^\s)]*)$",
    re.IGNORECASE,
)
STRONG_COPYLEFT_RE = re.compile(
    r"^(?:agpl-[0-9.]+[^\s)]*|gpl-[0-9.]+[^\s)]*|sspl-[0-9.]+|eupl-[0-9.]+|oscl-[0-9.]+)$",
    re.IGNORECASE,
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
    r"(^unknown$|unknown-license|licenseref-scancode-unknown|^noassertion$|^none$)",
    re.IGNORECASE,
)

# Precedence when combining conjunctive (AND) operands: strictest / most uncertain governs primary risk!
_AND_SEVERITY = {
    "non_commercial": 70,
    "proprietary": 60,
    "unknown": 55,
    "other": 50,
    "strong_copyleft": 40,
    "weak_copyleft": 30,
    "dual_or_choice": 25,
    "permissive": 10,
    "missing": 55,
}

_EXPR_TOKEN_RE = re.compile(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[^\s()]+", re.IGNORECASE)


@dataclass(frozen=True)
class _ExprAnalysis:
    category: str
    obligations: frozenset[str]
    categories_seen: frozenset[str]
    has_unknown: bool
    has_or: bool


def _classify_atom(atom: str) -> str:
    cleaned = atom.strip()
    if not cleaned:
        return "missing"
    lowered = cleaned.lower()
    if UNKNOWN_PATTERN.search(lowered):
        return "unknown"
    if NON_COMMERCIAL_PATTERN.search(lowered):
        return "non_commercial"
    if PROPRIETARY_PATTERN.search(lowered):
        return "proprietary"
    if STRONG_COPYLEFT_RE.fullmatch(cleaned):
        return "strong_copyleft"
    if WEAK_COPYLEFT_RE.fullmatch(cleaned):
        return "weak_copyleft"
    if PERMISSIVE_RE.fullmatch(cleaned):
        return "permissive"
    return "other"


def _obligations_for_atom(atom: str, category: str) -> frozenset[str]:
    if category == "non_commercial":
        return frozenset({"non_commercial_restriction"})
    if category == "proprietary":
        return frozenset({"explicit_authorization_required"})
    if category == "strong_copyleft":
        return frozenset({"copyleft_source_disclosure", "retain_copyright_and_license"})
    if category == "weak_copyleft":
        return frozenset({"weak_copyleft_modification_disclosure", "retain_copyright_and_license"})
    if category == "permissive":
        obs = {"retain_copyright_and_license"}
        if "apache-2.0" in atom.lower() or "apache 2.0" in atom.lower():
            obs.add("preserve_notice_if_present")
        return frozenset(obs)
    return frozenset()


class _SpdxExprParser:
    """Recursive-descent SPDX expression parser supporting nested parentheses, OR, AND, and WITH."""

    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> Any:
        node = self.parse_or()
        if self.pos != len(self.tokens):
            raise ValueError("unexpected trailing token")
        return node

    def parse_or(self) -> Any:
        left = self.parse_and()
        branches = [left]
        while (tok := self.peek()) is not None and tok.upper() == "OR":
            self.consume()
            branches.append(self.parse_and())
        return ("OR", branches) if len(branches) > 1 else left

    def parse_and(self) -> Any:
        left = self.parse_primary()
        terms = [left]
        while (tok := self.peek()) is not None and tok.upper() == "AND":
            self.consume()
            terms.append(self.parse_primary())
        return ("AND", terms) if len(terms) > 1 else left

    def parse_primary(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise ValueError("unexpected end of expression")
        if tok == "(":
            self.consume()
            inner = self.parse_or()
            if self.peek() != ")":
                raise ValueError("unbalanced parenthesis")
            self.consume()
            return inner
        if tok == ")" or tok.upper() in {"AND", "OR", "WITH"}:
            raise ValueError(f"unexpected operator {tok}")
        atom = self.consume()
        if (nxt := self.peek()) is not None and nxt.upper() == "WITH":
            self.consume()
            exc = self.peek()
            if exc is None or exc in {"(", ")"} or exc.upper() in {"AND", "OR", "WITH"}:
                raise ValueError("expected exception identifier after WITH")
            self.consume()
            return ("WITH", atom, exc)
        return ("ATOM", atom)


def _eval_ast_full(node: Any) -> _ExprAnalysis:
    """Evaluate AST while preserving ALL mandatory obligations across AND branches and nested OR choices."""
    kind = node[0]
    if kind in {"ATOM", "WITH"}:
        atom = node[1]
        cat = _classify_atom(atom)
        return _ExprAnalysis(
            category=cat,
            obligations=_obligations_for_atom(atom, cat),
            categories_seen=frozenset({cat}),
            has_unknown=cat in {"unknown", "other", "missing"},
            has_or=False,
        )
    if kind == "AND":
        children = [_eval_ast_full(child) for child in node[1]]
        primary = max((c.category for c in children), key=lambda cat: _AND_SEVERITY.get(cat, 50))
        all_obs: set[str] = set()
        all_cats: set[str] = set()
        for child in children:
            all_obs.update(child.obligations)
            all_cats.update(child.categories_seen)
        has_unknown = any(c.has_unknown for c in children)
        has_or = any(c.has_or or c.category == "dual_or_choice" for c in children)
        if has_or:
            all_obs.add("dual_license_selection_required")
        return _ExprAnalysis(
            category=primary,
            obligations=frozenset(all_obs),
            categories_seen=frozenset(all_cats),
            has_unknown=has_unknown,
            has_or=has_or,
        )
    if kind == "OR":
        children = [_eval_ast_full(child) for child in node[1]]
        cats = [c.category for c in children]
        if all(c == "non_commercial" for c in cats):
            return _ExprAnalysis(
                category="non_commercial",
                obligations=frozenset({"non_commercial_restriction", "dual_license_selection_required"}),
                categories_seen=frozenset({"non_commercial"}),
                has_unknown=False,
                has_or=True,
            )
        if all(c == "proprietary" for c in cats):
            return _ExprAnalysis(
                category="proprietary",
                obligations=frozenset({"explicit_authorization_required", "dual_license_selection_required"}),
                categories_seen=frozenset({"proprietary"}),
                has_unknown=False,
                has_or=True,
            )
        return _ExprAnalysis(
            category="dual_or_choice",
            obligations=frozenset({"dual_license_selection_required"}),
            categories_seen=frozenset({"dual_or_choice"}),
            has_unknown=all(c.has_unknown for c in children),
            has_or=True,
        )
    return _ExprAnalysis("other", frozenset(), frozenset({"other"}), True, False)


def _analyze_license_expression(expression: str | None) -> _ExprAnalysis:
    if not expression or not expression.strip():
        return _ExprAnalysis("missing", frozenset(), frozenset({"missing"}), True, False)
    normalized = expression.strip()
    lowered = normalized.lower()

    has_syntax = (
        "(" in normalized
        or ")" in normalized
        or bool(re.search(r"\b(?:AND|OR|WITH)\b", normalized, re.IGNORECASE))
    )
    if not has_syntax:
        if UNKNOWN_PATTERN.search(lowered):
            return _ExprAnalysis("unknown", frozenset(), frozenset({"unknown"}), True, False)
        if NON_COMMERCIAL_PATTERN.search(lowered):
            return _ExprAnalysis(
                "non_commercial", frozenset({"non_commercial_restriction"}), frozenset({"non_commercial"}), False, False
            )
        if PROPRIETARY_PATTERN.search(lowered):
            return _ExprAnalysis(
                "proprietary", frozenset({"explicit_authorization_required"}), frozenset({"proprietary"}), False, False
            )
        atom_cat = _classify_atom(normalized)
        if atom_cat != "other":
            return _ExprAnalysis(
                atom_cat,
                _obligations_for_atom(normalized, atom_cat),
                frozenset({atom_cat}),
                atom_cat in {"unknown", "other", "missing"},
                False,
            )

    tokens = _EXPR_TOKEN_RE.findall(normalized)
    if not tokens:
        return _ExprAnalysis("missing", frozenset(), frozenset({"missing"}), True, False)
    try:
        ast = _SpdxExprParser(tokens).parse()
        return _eval_ast_full(ast)
    except ValueError:
        if NON_COMMERCIAL_PATTERN.search(lowered):
            return _ExprAnalysis(
                "non_commercial", frozenset({"non_commercial_restriction"}), frozenset({"non_commercial"}), False, False
            )
        if PROPRIETARY_PATTERN.search(lowered):
            return _ExprAnalysis(
                "proprietary", frozenset({"explicit_authorization_required"}), frozenset({"proprietary"}), False, False
            )
        if UNKNOWN_PATTERN.search(lowered):
            return _ExprAnalysis("unknown", frozenset(), frozenset({"unknown"}), True, False)
        return _ExprAnalysis("other", frozenset(), frozenset({"other"}), True, False)


def classify_license_expression(expression: str | None) -> str:
    """Categorize a license expression using a real AST for AND/OR/WITH/parentheses."""
    return _analyze_license_expression(expression).category


def _analyze_high_confidence_matches(
    matches: list[dict[str, Any]] | None,
    *,
    min_score: float = 85.0,
) -> tuple[set[str], set[str], bool]:
    """Inspect per-match expressions with score >= min_score so one low-score match never masks another high-score match."""
    hc_cats: set[str] = set()
    hc_obs: set[str] = set()
    hc_has_or = False
    if not isinstance(matches, list):
        return hc_cats, hc_obs, hc_has_or
    for match in matches:
        if not isinstance(match, dict):
            continue
        score = match.get("score")
        if not isinstance(score, (int, float)) or float(score) < min_score:
            continue
        expr = match.get("license_expression_spdx") or match.get("license_expression")
        if not isinstance(expr, str) or not expr.strip():
            continue
        sub = _analyze_license_expression(expr)
        hc_cats.update(sub.categories_seen)
        hc_obs.update(sub.obligations)
        if sub.has_or:
            hc_has_or = True
    return hc_cats, hc_obs, hc_has_or


def evaluate_license_finding(
    *,
    expression: str | None,
    usage: UsageContext,
    source_kind: str,
    raw_score: float | None = None,
    has_conflict: bool = False,
    matches: list[dict[str, Any]] | None = None,
) -> tuple[str, str, list[str], list[str], list[str]]:
    """Return (status, risk, conditions, missing_evidence, recommendations)."""
    analysis = _analyze_license_expression(expression)
    category = analysis.category
    hc_cats, hc_obs, hc_has_or = _analyze_high_confidence_matches(matches, min_score=85.0)

    conditions_set: set[str] = set()
    missing_evidence: list[str] = []
    recommendations: list[str] = []

    # High-confidence obligations from per-match evidence (or full AST when score is high/absent)
    score_is_high_85 = raw_score is None or raw_score >= 85.0
    if score_is_high_85:
        conditions_set.update(analysis.obligations)
    else:
        conditions_set.update(hc_obs)
        if analysis.has_or and hc_has_or:
            conditions_set.add("dual_license_selection_required")

    if analysis.has_or and category != "dual_or_choice":
        conditions_set.add("dual_license_selection_required")
        missing_evidence.append("复合许可证表达式内包含 OR 选择分支，需在合规台账中显式记录选用的许可证分支")
        recommendations.append("记录复合表达式中 OR 子分支实际选定的许可证并核对组合义务")

    # Preserve known Copyleft guidance even when AND also contains unknown/other or low-score companion matches
    if "copyleft_source_disclosure" in conditions_set and category != "strong_copyleft":
        recommendations.append(
            "复合表达式包含 GPL/AGPL 强 Copyleft 组件：不等同于禁止商用，但需核验分发/网络交互触发的源码披露与许可传递义务"
        )
    elif "weak_copyleft_modification_disclosure" in conditions_set and category != "weak_copyleft":
        recommendations.append("复合表达式包含 LGPL/MPL 等弱 Copyleft 组件：需核验修改披露与链接义务")

    # Determine whether a high-confidence non-commercial restriction exists (never masked by another low-score match!)
    has_hc_non_commercial = (
        (category == "non_commercial" and score_is_high_85)
        or (category == "non_commercial" and "non_commercial" in hc_cats)
        or ("non_commercial" in hc_cats and "non_commercial" in analysis.categories_seen)
    )
    if has_hc_non_commercial:
        conditions_set.add("non_commercial_restriction")
        if raw_score is not None and raw_score < 85.0:
            missing_evidence.append(f"同文件另含低分匹配（最低分 {raw_score:.1f}），但不影响已高置信度命中的非商用限制")
        if has_conflict:
            missing_evidence.append("存在多处不一致的许可证声明或检测结果")
            recommendations.append("人工核对仓库顶层 LICENSE、包清单与源码文件头，消除声明冲突")
        if usage.commercial_use == "yes":
            recommendations.append("当前为商业使用场景，与非商用许可冲突：请替换素材/代码或另行取得商业授权")
            return "confirmed_conflict", "high", sorted(conditions_set), missing_evidence, recommendations
        if usage.commercial_use == "unknown":
            missing_evidence.append("未明确是否商业使用，无法核验非商用条款覆盖范围")
            recommendations.append("补充 commercial_use 场景信息；如计划商用须替换或取得书面授权")
            return "needs_information", "medium", sorted(conditions_set), missing_evidence, recommendations
        recommendations.append("确认非商业使用边界与署名条件，避免后续转入商用发布")
        return "candidate_match", "low", sorted(conditions_set), missing_evidence, recommendations

    # Low-score (< 85) without any high-confidence non-commercial conflict: keep high-confidence obligations, stay candidate_match
    if raw_score is not None and raw_score < 85.0:
        missing_evidence.append(f"规则匹配原始分数较低（{raw_score:.1f}），可能为片段或近似文本")
        recommendations.append("人工复核原始匹配片段与源码上下文，确认实际适用许可证")
        return "candidate_match", "medium", sorted(conditions_set), missing_evidence, recommendations

    if has_conflict:
        missing_evidence.append("存在多处不一致的许可证声明或检测结果")
        recommendations.append("人工核对仓库顶层 LICENSE、包清单与源码文件头，消除声明冲突")
        return "needs_information", "medium", sorted(conditions_set), missing_evidence, recommendations

    if category == "proprietary":
        conditions_set.add("explicit_authorization_required")
        missing_evidence.append("缺少针对专有或未授权声明的书面授权凭证")
        recommendations.append("核查授权合同或权利人书面许可；无有效授权请勿对外发布或商用")
        risk = "high" if (usage.commercial_use == "yes" or usage.distribution != "internal") else "medium"
        return "needs_information", risk, sorted(conditions_set), missing_evidence, recommendations

    if category in {"missing", "unknown"}:
        missing_evidence.append("未识别到明确的标准化许可证标识")
        recommendations.append("补充明确的 SPDX 许可证标识与完整 LICENSE 文件，并人工核实来源")
        return "needs_information", "medium", sorted(conditions_set), missing_evidence, recommendations

    if raw_score is not None and raw_score < 90.0:
        missing_evidence.append(f"规则匹配原始分数低于 90（{raw_score:.1f}），建议核对原文上下文")
        recommendations.append("人工复核原始匹配片段与源码上下文，确认实际适用许可证")
        return "candidate_match", "medium", sorted(conditions_set), missing_evidence, recommendations

    if category == "strong_copyleft":
        conditions_set.update({"copyleft_source_disclosure", "retain_copyright_and_license"})
        if usage.distribution in {"distribution", "public"} or usage.commercial_use == "yes":
            recommendations.append(
                "GPL/AGPL 不等同于禁止商用，但需核验分发/网络交互触发的源码披露与许可传递义务"
            )
            return "candidate_match", "medium", sorted(conditions_set), missing_evidence, recommendations
        if usage.distribution == "unknown":
            missing_evidence.append("未明确分发方式（内部/公开/对外分发），无法核验 Copyleft 触发条件")
        recommendations.append("确认分发形态与链接边界，按需履行对应 Copyleft 源码披露义务")
        return "candidate_match", "medium", sorted(conditions_set), missing_evidence, recommendations

    if category == "weak_copyleft":
        conditions_set.update({"weak_copyleft_modification_disclosure", "retain_copyright_and_license"})
        recommendations.append("核验是否修改原文件以及动态链接/文件级源码提供义务")
        risk = "medium" if usage.modifications == "yes" else "low"
        return "candidate_match", risk, sorted(conditions_set), missing_evidence, recommendations

    if category == "dual_or_choice":
        conditions_set.add("dual_license_selection_required")
        missing_evidence.append("检测到多许可 OR 选择表达式，尚未记录项目选用的具体许可证")
        recommendations.append("在项目合规台账中显式选定并固定采用的许可证分支")
        return "needs_information", "medium", sorted(conditions_set), missing_evidence, recommendations

    if category == "permissive":
        conditions_set.add("retain_copyright_and_license")
        if expression and ("apache-2.0" in expression.lower() or "apache 2.0" in expression.lower()):
            conditions_set.add("preserve_notice_if_present")
        if source_kind == "declaration_only":
            missing_evidence.append("当前仅基于清单或文件头声明，未经 ScanCode 全文与传递依赖核验")
            recommendations.append("保留版权声明与 LICENSE/NOTICE；建议结合 ScanCode 与依赖分析复核完整源码")
            return "candidate_match", "needs_evidence", sorted(conditions_set), missing_evidence, recommendations
        recommendations.append("保留原始版权声明、LICENSE 全文及 NOTICE（如适用），并核实传递依赖许可")
        return "candidate_match", "low", sorted(conditions_set), missing_evidence, recommendations

    missing_evidence.append("检测到非常规或自定义许可证标识，需人工核验条款文本")
    recommendations.append("查阅对应许可证全文并确认是否覆盖当前商业与分发场景")
    return "needs_information", "medium", sorted(conditions_set), missing_evidence, recommendations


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
    policy_matches = evidence.pop("_policy_matches", None)
    matches = (
        policy_matches
        if isinstance(policy_matches, list)
        else (evidence.get("matches") if isinstance(evidence.get("matches"), list) else None)
    )

    status, risk, conditions, missing, recs = evaluate_license_finding(
        expression=expression,
        usage=usage,
        source_kind=source_kind,
        raw_score=score_val,
        has_conflict=has_conflict,
        matches=matches,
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
    updated["evidence"] = evidence
    updated["missing_evidence"] = existing_missing
    updated["recommendations"] = existing_recs
    return updated
