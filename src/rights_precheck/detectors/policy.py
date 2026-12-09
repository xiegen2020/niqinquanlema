from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from ..models import UsageContext

PERMISSIVE_RE = re.compile(
    r"^(?:"
    r"mit(?:-0)?|apache-2\.0|apache\s+2\.0|bsd-[023]-clause(?:-clear)?|0bsd|"
    r"isc|unlicense|cc0-1\.0|zlib|bsl-1\.0|wtfpl|artistic-2\.0|psf-2\.0|python-2\.0|"
    r"curl|ofl-1\.1(?:-no-rfn|-rfn)?|cc-by-(?:3\.0|4\.0)|(?:licenseref-scancode-)?public-domain"
    r")$",
    re.IGNORECASE,
)
WEAK_COPYLEFT_RE = re.compile(
    r"^(?:lgpl-[0-9.]+[^\s)]*|mpl-(?:1\.1|2\.0)|epl-(?:1\.0|2\.0)|cddl-[0-9.]+)$",
    re.IGNORECASE,
)
STRONG_COPYLEFT_RE = re.compile(
    r"^(?:agpl-[0-9.]+[^\s)]*|gpl-[0-9.]+[^\s)]*|eupl-[0-9.]+|oscl-[0-9.]+)$",
    re.IGNORECASE,
)
SOURCE_AVAILABLE_RE = re.compile(
    r"(?:busl-1\.1|bsl-1\.1|sspl-1\.0|elastic-2\.0|sul-1\.0|"
    r"mscl-\d+(?:\.\d+)*(?:-[a-z0-9.]+)?|"
    r"(?:licenseref-(?:scancode-)?)?sustainable-(?:use|core)(?:-license)?(?:-\d+(?:\.\d+)*)?|"
    r"(?:licenseref-(?:scancode-)?)?faircode|"
    r"fsl-1\.1(?:-(?:alv2|apache-2\.0|mit))?|"
    r"(?:licenseref-scancode-)?rsal(?:v?2)?|"
    r"(?:licenseref-scancode-)?tsl(?:-\d+)?|"
    r"(?:licenseref-)?timescale(?:-license)?|"
    r"(?:licenseref-scancode-)?cockroachdb(?:-[0-9-]+)?|"
    r"(?:licenseref-)?cockroachdb(?:-software-license)?|"
    r"(?:licenseref-(?:scancode-)?)?commons-clause|"
    r"polyform-(?:noncommercial|strict)-\d+(?:\.\d+)+)",
    re.IGNORECASE,
)
_KNOWN_PERMISSIVE_OR_LINKING_EXCEPTIONS = frozenset({
    "classpath-exception-2.0",
    "gcc-exception-3.1",
    "autoconf-exception-2.0",
    "autoconf-exception-3.0",
    "bison-exception-2.2",
    "font-exception-2.0",
    "libtool-exception",
    "llvm-exception",
    "openssl-exception",
    "openjdk-assembly-exception-1.0",
    "licenseref-scancode-oracle-openjdk-exception-2.0",
    "swift-exception",
    "universal-foss-exception-1.0",
    "wxwindows-exception-3.1",
    "qt-gpl-exception-1.0",
    "qt-lgpl-exception-1.1",
    "fltk-exception",
    "mif-exception",
    "freertos-exception-2.0",
    "openvpn-openssl-exception",
    "u-boot-exception-2.0",
    "linux-syscall-note",
    "gnu-javamail-exception",
    "ecos-exception-2.0",
})
_RESTRICTIVE_SOURCE_AVAILABLE_EXCEPTIONS = frozenset({
    "commons-clause",
    "licenseref-commons-clause",
    "licenseref-scancode-commons-clause",
})
CC_SHARE_ALIKE_RE = re.compile(r"cc-by(?:-nc)?-sa(?:-\d+\.\d+)?", re.IGNORECASE)
CC_NO_DERIVATIVES_RE = re.compile(r"cc-by(?:-nc)?-nd(?:-\d+\.\d+)?", re.IGNORECASE)
_VERSIONLESS_CC_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?:CC-BY(?:-NC)?(?:-SA|-ND)?|CC0)(?![A-Za-z0-9-])",
    re.IGNORECASE,
)


def is_versionless_cc_expression(expression: str | None) -> bool:
    """Return True when an expression declares a Creative Commons license without an explicit version (e.g. CC-BY, CC-BY-SA)."""
    if not expression or not isinstance(expression, str):
        return False
    return bool(_VERSIONLESS_CC_RE.search(expression.strip()))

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
_EXACT_CC_LICENSE_URL_RE = re.compile(
    r"^https?://(?:www\.)?creativecommons\.org/licenses/(by(?:-[a-z]+)*)/([0-9.]+)(?:/[a-z]{2,10})?(?:/(?:(?:legalcode|deed)(?:\.[a-z0-9-]+)?))?/?$",
    re.IGNORECASE,
)
_EXACT_CC0_URL_RE = re.compile(
    r"^https?://(?:www\.)?creativecommons\.org/publicdomain/zero/([0-9.]+)(?:/(?:(?:legalcode|deed)(?:\.[a-z0-9-]+)?))?/?$",
    re.IGNORECASE,
)
# RFC 3986 IPv6-literal host aware URL token matcher (handles https://[2001:db8::1]/... while stopping at prose <>"'[])
_ANY_HTTP_URL_TOKEN_RE = re.compile(r"https?://(?:\[[0-9A-Fa-f:.%]+\][^\s<>\"'\[\]]*|[^\s<>\"'\[\]]+)", re.IGNORECASE)


def _trim_url_token(raw_tok: str) -> str:
    """Trim trailing prose punctuation and unbalanced closing parens while keeping balanced vendor URL parens intact."""
    tok = raw_tok.rstrip(".,;:")
    while tok.endswith(")") and tok.count(")") > tok.count("("):
        tok = tok[:-1].rstrip(".,;:")
    return tok


def _normalize_url_atom(atom: str) -> tuple[bool, str]:
    """Return (is_single_http_url, canonical_token). Unwraps matching <...>/[...]/\"...\"/'...' delimiters on single URL atoms."""
    cleaned = atom.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return False, cleaned
    for open_d, close_d in (("<", ">"), ("[", "]"), ('"', '"'), ("'", "'")):
        if len(cleaned) >= 2 and cleaned[0] == open_d and cleaned[-1] == close_d:
            cleaned = cleaned[1:-1].strip()
            break
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return False, cleaned
    if not cleaned.lower().startswith(("http://", "https://")):
        return False, cleaned
    m_cc = _EXACT_CC_LICENSE_URL_RE.match(cleaned)
    if m_cc:
        return True, f"CC-{m_cc.group(1).upper()}-{m_cc.group(2)}"
    m_cc0 = _EXACT_CC0_URL_RE.match(cleaned)
    if m_cc0:
        return True, f"CC0-{m_cc0.group(1)}"
    return True, ""


def _sanitize_urls_for_fallback(text: str) -> str:
    """Replace official CC URLs with canonical SPDX tokens and strip non-CC vendor URLs before fallback regex scans."""
    def _repl(m: re.Match[str]) -> str:
        raw_match = m.group(0)
        tok = _trim_url_token(raw_match)
        trailing = raw_match[len(tok):]
        is_u, mapped = _normalize_url_atom(tok)
        return (f"{mapped}{trailing}" if (is_u and mapped) else f" {trailing}")

    return _ANY_HTTP_URL_TOKEN_RE.sub(_repl, text)

# Precedence when combining conjunctive (AND) operands: strictest / most uncertain governs primary risk!
_AND_SEVERITY = {
    "non_commercial": 70,
    "proprietary": 60,
    "unknown": 55,
    "other": 50,
    "source_available": 45,
    "strong_copyleft": 40,
    "no_derivatives": 35,
    "weak_copyleft": 30,
    "share_alike": 29,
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
    is_url, mapped = _normalize_url_atom(cleaned)
    if is_url:
        if not mapped:
            return "other"
        cleaned = mapped
    lowered = cleaned.lower()
    if UNKNOWN_PATTERN.search(lowered):
        return "unknown"
    if SOURCE_AVAILABLE_RE.fullmatch(cleaned):
        return "source_available"
    if NON_COMMERCIAL_PATTERN.search(lowered):
        return "non_commercial"
    if PROPRIETARY_PATTERN.search(lowered):
        return "proprietary"
    if STRONG_COPYLEFT_RE.fullmatch(cleaned):
        return "strong_copyleft"
    if WEAK_COPYLEFT_RE.fullmatch(cleaned):
        return "weak_copyleft"
    if CC_SHARE_ALIKE_RE.fullmatch(cleaned):
        return "share_alike"
    if CC_NO_DERIVATIVES_RE.fullmatch(cleaned):
        return "no_derivatives"
    if PERMISSIVE_RE.fullmatch(cleaned):
        return "permissive"
    return "other"


def _obligations_for_atom(atom: str, category: str) -> frozenset[str]:
    _, mapped = _normalize_url_atom(atom)
    effective = mapped or atom.strip()
    share_alike = frozenset({"share_alike_required", "retain_copyright_and_license"}) if CC_SHARE_ALIKE_RE.fullmatch(effective) else frozenset()
    no_deriv = frozenset({"no_derivatives_restriction", "retain_copyright_and_license"}) if CC_NO_DERIVATIVES_RE.fullmatch(effective) else frozenset()
    if category == "non_commercial":
        return frozenset({"non_commercial_restriction"}) | share_alike | no_deriv
    if category == "no_derivatives":
        return no_deriv
    if category == "share_alike":
        return share_alike
    if category == "source_available":
        obs = {"source_available_commercial_restriction", "retain_copyright_and_license"}
        if atom.strip().lower().startswith("fsl-"):
            obs.add("fsl_competing_use_restriction")
        return frozenset(obs)
    if category == "proprietary":
        return frozenset({"explicit_authorization_required"})
    if category == "strong_copyleft":
        obs = {"copyleft_source_disclosure", "retain_copyright_and_license"}
        if atom.lower().startswith("agpl-"):
            obs.add("agpl_network_source_disclosure")
        return frozenset(obs)
    if category == "weak_copyleft":
        return frozenset({"weak_copyleft_modification_disclosure", "retain_copyright_and_license"})
    if category == "permissive":
        low = atom.strip().lower()
        if low in {"public-domain", "licenseref-scancode-public-domain", "unlicense", "cc0-1.0"}:
            return frozenset()
        obs = {"retain_copyright_and_license"}
        if "apache-2.0" in low or "apache 2.0" in low:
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
        obligations = _obligations_for_atom(atom, cat)
        has_unknown = cat in {"unknown", "other", "missing"}
        cats_seen = {cat}
        if kind == "WITH":
            exc_raw = str(node[2]).strip()
            exc_low = exc_raw.lower()
            if exc_low in _RESTRICTIVE_SOURCE_AVAILABLE_EXCEPTIONS:
                cat = "source_available"
                cats_seen.add(cat)
                obligations |= _obligations_for_atom(exc_raw, cat)
            elif exc_low in _KNOWN_PERMISSIVE_OR_LINKING_EXCEPTIONS:
                obligations |= {"linking_or_special_exception_present"}
            else:
                has_unknown = True
                cats_seen.add("unknown")
                obligations |= {"unknown_license_exception"}
                cat = max((cat, "unknown"), key=lambda c: _AND_SEVERITY.get(c, 50))
        return _ExprAnalysis(
            category=cat,
            obligations=obligations,
            categories_seen=frozenset(cats_seen),
            has_unknown=has_unknown,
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
        if len(set(cats)) == 1 and cats[0] in {"non_commercial", "source_available", "share_alike"}:
            return _ExprAnalysis(
                category=cats[0],
                obligations=frozenset.intersection(*(c.obligations for c in children)) | {"dual_license_selection_required"},
                categories_seen=frozenset({cats[0]}),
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
        if all(c in {"source_available", "strong_copyleft", "non_commercial", "proprietary"} for c in cats):
            return _ExprAnalysis(
                category="dual_or_choice",
                obligations=frozenset({"dual_license_selection_required", "all_branches_restrictive"}),
                categories_seen=frozenset(cats) | {"dual_or_choice"},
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

    # Check single whitespace-free HTTP(S) URL BEFORE checking parentheses/SPDX syntax
    # so vendor URLs containing parentheses in query strings never enter fallback regex scans!
    is_single_url, mapped_single_url = _normalize_url_atom(normalized)
    if is_single_url:
        if not mapped_single_url:
            return _ExprAnalysis("other", frozenset(), frozenset({"other"}), True, False)
        normalized = mapped_single_url

    has_syntax = (
        "(" in normalized
        or ")" in normalized
        or bool(re.search(r"\b(?:AND|OR|WITH)\b", normalized, re.IGNORECASE))
    )
    if not has_syntax:
        safe_prose = _sanitize_urls_for_fallback(normalized).strip()
        if not safe_prose:
            return _ExprAnalysis("other", frozenset(), frozenset({"other"}), True, False)
        atom_cat = _classify_atom(safe_prose)
        if atom_cat != "other":
            return _ExprAnalysis(
                atom_cat,
                _obligations_for_atom(safe_prose, atom_cat),
                frozenset({atom_cat}),
                atom_cat in {"unknown", "other", "missing"},
                False,
            )
        # No SPDX operators or parens present: never fall through to parse unsanitized raw URLs!
        return _ExprAnalysis("other", frozenset(), frozenset({"other"}), True, False)

    tokens = _EXPR_TOKEN_RE.findall(normalized)
    if not tokens:
        return _ExprAnalysis("missing", frozenset(), frozenset({"missing"}), True, False)
    try:
        ast = _SpdxExprParser(tokens).parse()
        return _eval_ast_full(ast)
    except ValueError:
        safe_fallback = _sanitize_urls_for_fallback(normalized).lower()
        if NON_COMMERCIAL_PATTERN.search(safe_fallback):
            return _ExprAnalysis(
                "non_commercial", frozenset({"non_commercial_restriction"}), frozenset({"non_commercial"}), False, False
            )
        if PROPRIETARY_PATTERN.search(safe_fallback):
            return _ExprAnalysis(
                "proprietary", frozenset({"explicit_authorization_required"}), frozenset({"proprietary"}), False, False
            )
        if UNKNOWN_PATTERN.search(safe_fallback):
            return _ExprAnalysis("unknown", frozenset(), frozenset({"unknown"}), True, False)
        return _ExprAnalysis("other", frozenset(), frozenset({"other"}), True, False)


def _extract_expr_atoms(expression: str | None) -> tuple[set[str], bool]:
    """Return normalized lowercase SPDX atom identifiers and whether top/nested OR choice exists."""
    if not expression or not expression.strip():
        return set(), False
    tokens = _EXPR_TOKEN_RE.findall(expression.strip())
    if not tokens:
        return set(), False
    try:
        ast = _SpdxExprParser(tokens).parse()
    except ValueError:
        return {expression.strip().lower()}, False

    atoms: set[str] = set()
    has_or = False

    def _walk(node: Any) -> None:
        nonlocal has_or
        kind = node[0]
        if kind == "ATOM":
            atoms.add(str(node[1]).strip().lower())
            return
        if kind == "WITH":
            base_low = str(node[1]).strip().lower()
            exc_low = str(node[2]).strip().lower()
            if exc_low in _KNOWN_PERMISSIVE_OR_LINKING_EXCEPTIONS:
                atoms.add(base_low)
            else:
                atoms.add(f"{base_low} with {exc_low}")
            return
        if kind == "OR":
            has_or = True
        for child in node[1]:
            _walk(child)

    _walk(ast)
    return atoms, has_or


def _extract_or_branches(expression: str | None) -> list[frozenset[str]]:
    """Expand an SPDX expression into disjunctive (OR) branches, each a frozenset of required AND-atoms."""
    if not expression or not expression.strip():
        return []
    tokens = _EXPR_TOKEN_RE.findall(expression.strip())
    if not tokens:
        return []
    try:
        ast = _SpdxExprParser(tokens).parse()
    except ValueError:
        return [frozenset({expression.strip().lower()})]

    def _expand(node: Any) -> list[frozenset[str]]:
        kind = node[0]
        if kind == "ATOM":
            return [frozenset({str(node[1]).strip().lower()})]
        if kind == "WITH":
            base_low = str(node[1]).strip().lower()
            exc_low = str(node[2]).strip().lower()
            atom = base_low if exc_low in _KNOWN_PERMISSIVE_OR_LINKING_EXCEPTIONS else f"{base_low} with {exc_low}"
            return [frozenset({atom})]
        if kind == "OR":
            out: list[frozenset[str]] = []
            for child in node[1]:
                for br in _expand(child):
                    if br not in out:
                        out.append(br)
                        if len(out) >= 32:
                            return out
            return out
        # AND: Cartesian product of disjunctive branches (bounded to 32)
        acc: list[frozenset[str]] = [frozenset()]
        for child in node[1]:
            c_branches = _expand(child)
            nxt: list[frozenset[str]] = []
            for left in acc:
                for right in c_branches:
                    merged = left | right
                    if merged not in nxt:
                        nxt.append(merged)
                        if len(nxt) >= 32:
                            break
                if len(nxt) >= 32:
                    break
            acc = nxt or acc
        return acc

    return _expand(ast)


def expressions_compatible_for_conflict(expr_a: str | None, expr_b: str | None) -> bool:
    """Return True when two license expressions are compatible while preserving AND vs OR semantics."""
    if not expr_a or not expr_b:
        return True
    if expr_a.strip().lower() == expr_b.strip().lower():
        return True
    cat_a = classify_license_expression(expr_a)
    cat_b = classify_license_expression(expr_b)
    if cat_a in {"missing", "unknown"} or cat_b in {"missing", "unknown"}:
        return True
    if cat_a == cat_b and cat_a not in {"non_commercial", "proprietary"}:
        return True
    branches_a = _extract_or_branches(expr_a)
    branches_b = _extract_or_branches(expr_b)
    if branches_a and branches_b:
        all_atoms = {atom for br in (*branches_a, *branches_b) for atom in br}
        if all_atoms and all(classify_license_expression(atom) == "permissive" for atom in all_atoms):
            return True
        set_a = set(branches_a)
        set_b = set(branches_b)
        # Compatible ONLY when both represent identical DNF branch sets, or one OR expression offers a branch
        # that matches every required branch of the other (e.g. `MIT OR BUSL-1.1` vs `MIT` -> True,
        # while `MIT OR BUSL-1.1` vs `MIT AND BUSL-1.1` -> False because `{mit, busl-1.1}` is NOT a branch of OR!).
        if set_a == set_b:
            return True
        if len(set_a) > 1 and set_b.issubset(set_a):
            return True
        if len(set_b) > 1 and set_a.issubset(set_b):
            return True
    return False


NO_DERIVATIVES_PATTERN = re.compile(
    r"(?:cc-by(?:-nc)?-nd(?:-?[0-9.]+)?|\bby(?:-nc)?-nd\b|no-?derivatives|prohibits\s+derivativeworks)",
    re.IGNORECASE,
)


def _atom_requires_no_derivatives(atom: str) -> bool:
    is_url, mapped = _normalize_url_atom(atom)
    if is_url:
        return bool(mapped and NO_DERIVATIVES_PATTERN.search(mapped))
    return bool(NO_DERIVATIVES_PATTERN.search(atom))


def _ast_requires_no_derivatives(node: Any) -> bool:
    kind = node[0]
    if kind in {"ATOM", "WITH"}:
        return _atom_requires_no_derivatives(node[1])
    if kind == "AND":
        return any(_ast_requires_no_derivatives(child) for child in node[1])
    if kind == "OR":
        return bool(node[1]) and all(_ast_requires_no_derivatives(child) for child in node[1])
    return False


def expression_requires_no_derivatives(expression: str | None) -> bool:
    """Return True only when a license expression mandates NoDerivatives across all valid OR alternatives."""
    if not isinstance(expression, str) or not expression.strip():
        return False
    normalized = " ".join(expression.strip().split())
    is_url, mapped_url = _normalize_url_atom(normalized)
    if is_url:
        return bool(mapped_url and NO_DERIVATIVES_PATTERN.search(mapped_url))
    tokens = _EXPR_TOKEN_RE.findall(normalized)
    if not tokens:
        return False
    try:
        ast = _SpdxExprParser(tokens).parse()
        return _ast_requires_no_derivatives(ast)
    except ValueError:
        safe_fallback = _sanitize_urls_for_fallback(normalized)
        return bool(NO_DERIVATIVES_PATTERN.search(safe_fallback))


def _eval_atom_usage_restrictions(atom: str, usage: UsageContext) -> tuple[str, set[str]]:
    """Evaluate NC and ND restrictions JOINTLY on a single license atom against UsageContext."""
    is_nc = _classify_atom(atom) == "non_commercial"
    is_nd = _atom_requires_no_derivatives(atom)
    conflict_reasons: set[str] = set()
    needs_info_reasons: set[str] = set()

    if is_nc:
        if usage.commercial_use == "yes":
            conflict_reasons.add("non_commercial_restriction")
        elif usage.commercial_use == "unknown":
            needs_info_reasons.add("non_commercial_restriction")
    if is_nd:
        if usage.modifications == "yes" and usage.distribution in {"public", "distribution"}:
            conflict_reasons.add("no_derivatives_restriction")
        elif (
            (usage.modifications == "yes" and usage.distribution == "unknown")
            or (usage.modifications == "unknown" and usage.distribution in {"public", "distribution", "unknown"})
        ):
            needs_info_reasons.add("no_derivatives_restriction")

    if conflict_reasons:
        return "conflict", conflict_reasons | needs_info_reasons
    if needs_info_reasons:
        return "needs_info", needs_info_reasons
    return "compatible", set()


def _eval_ast_usage_restrictions(node: Any, usage: UsageContext) -> tuple[str, set[str]]:
    kind = node[0]
    if kind in {"ATOM", "WITH"}:
        return _eval_atom_usage_restrictions(node[1], usage)
    if kind == "AND":
        child_results = [_eval_ast_usage_restrictions(child, usage) for child in node[1]]
        conflict_reasons: set[str] = set()
        needs_reasons: set[str] = set()
        has_conflict = False
        has_needs = False
        for state, reasons in child_results:
            if state == "conflict":
                has_conflict = True
                conflict_reasons.update(reasons)
            elif state == "needs_info":
                has_needs = True
                needs_reasons.update(reasons)
        if has_conflict:
            return "conflict", conflict_reasons | needs_reasons
        if has_needs:
            return "needs_info", needs_reasons
        return "compatible", set()
    if kind == "OR":
        child_results = [_eval_ast_usage_restrictions(child, usage) for child in node[1]]
        if any(state == "compatible" for state, _ in child_results):
            return "compatible", set()
        all_reasons: set[str] = set()
        for _, reasons in child_results:
            all_reasons.update(reasons)
        if any(state == "needs_info" for state, _ in child_results):
            return "needs_info", all_reasons
        return ("conflict", all_reasons) if child_results else ("compatible", set())
    return "compatible", set()


def evaluate_expression_usage_restrictions(
    expression: str | None,
    usage: UsageContext,
) -> tuple[str, list[str]]:
    """Jointly evaluate NC and ND restrictions across SPDX AND/OR branches (prevents CC-BY-NC OR CC-BY-ND false clearance)."""
    if not isinstance(expression, str) or not expression.strip():
        return "compatible", []
    normalized = " ".join(expression.strip().split())
    is_url, mapped_url = _normalize_url_atom(normalized)
    if is_url:
        if not mapped_url:
            return "compatible", []
        state, reasons = _eval_atom_usage_restrictions(mapped_url, usage)
        return state, sorted(reasons)

    tokens = _EXPR_TOKEN_RE.findall(normalized)
    if not tokens:
        return "compatible", []
    try:
        ast = _SpdxExprParser(tokens).parse()
        state, reasons = _eval_ast_usage_restrictions(ast, usage)
        return state, sorted(reasons)
    except ValueError:
        safe_fallback = _sanitize_urls_for_fallback(normalized)
        state, reasons = _eval_atom_usage_restrictions(safe_fallback, usage)
        return state, sorted(reasons)


def evaluate_conjunctive_usage_restrictions(
    expressions: list[str],
    usage: UsageContext,
) -> tuple[str, list[str], list[str]]:
    """Evaluate a conjunctive list of independent declarations; returns (worst_state, sorted_reasons, triggering_exprs)."""
    worst_state = "compatible"
    all_reasons: set[str] = set()
    triggering: list[str] = []
    for expr in expressions:
        state, reasons = evaluate_expression_usage_restrictions(expr, usage)
        if state == "conflict":
            worst_state = "conflict"
            all_reasons.update(reasons)
            triggering.append(expr)
        elif state == "needs_info":
            if worst_state != "conflict":
                worst_state = "needs_info"
            all_reasons.update(reasons)
            triggering.append(expr)
    return worst_state, sorted(all_reasons), triggering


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
        # Source-available license texts (e.g. BUSL-1.1 with custom Additional Use Grant/Change License)
        # commonly score 60-84 in ScanCode; never drop their commercial-restriction obligation.
        if "source_available" in analysis.categories_seen:
            sa_cats, sa_obs, _ = _analyze_high_confidence_matches(matches, min_score=60.0)
            if "source_available" in sa_cats:
                conditions_set.update(sa_obs)

    if "copyleft_source_disclosure" in conditions_set:
        recommendations.append("核验 GPL/AGPL 强 Copyleft 的分发触发条件，并按适用许可提供对应源码和许可声明")
    if "agpl_network_source_disclosure" in conditions_set and (usage.distribution == "public" or "web" in usage.platforms):
        recommendations.append("核验 AGPL 网络交互及 SaaS 使用场景，并按适用条款向通过网络与修改版交互的用户提供对应源码")
    if "share_alike_required" in conditions_set:
        recommendations.append("署名并按相同方式共享（CC ShareAlike）：公开分享改编内容时，按适用的相同或兼容许可协议发布")
    source_available = "source_available_commercial_restriction" in conditions_set
    restricted_use = usage.commercial_use == "yes" or usage.distribution in {"public", "distribution"}
    if source_available:
        recommendations.append("核验适用的 Additional Use Grant（附加使用授权）、Change Date（变更日期）及生产使用、商业竞争或托管服务限制")
        if "fsl_competing_use_restriction" in conditions_set:
            recommendations.append("FSL 许可证限制商业竞争用途（Competing Use），需确认当前用途不构成竞争性使用，并核验两年后的 Apache-2.0/MIT 转换生效日期")

    if analysis.has_or and category != "dual_or_choice":
        conditions_set.add("dual_license_selection_required")
        missing_evidence.append("复合许可证表达式内包含 OR 选择分支，需在合规台账中显式记录选用的许可证分支")
        recommendations.append("记录复合表达式中 OR 子分支实际选定的许可证并核对组合义务")

    if "copyleft_source_disclosure" not in conditions_set and "weak_copyleft_modification_disclosure" in conditions_set and category != "weak_copyleft":
        recommendations.append("复合表达式包含 LGPL/MPL 等弱 Copyleft 组件：需核验修改披露与链接义务")

    # Determine whether a high-confidence NC / ND / joint-OR usage conflict exists
    # (never let a low-score companion match in ScanCode min_score mask a >=85 high-confidence NC/ND match!)
    full_joint_state, full_joint_reasons = evaluate_expression_usage_restrictions(expression, usage)
    if score_is_high_85:
        joint_state, joint_reasons = full_joint_state, full_joint_reasons
    else:
        hc_exprs: list[str] = []
        if isinstance(matches, list):
            for match in matches:
                if not isinstance(match, dict):
                    continue
                m_score = match.get("score")
                if not isinstance(m_score, (int, float)) or float(m_score) < 85.0:
                    continue
                m_expr = match.get("license_expression_spdx") or match.get("license_expression")
                if isinstance(m_expr, str) and m_expr.strip():
                    hc_exprs.append(m_expr.strip())
        hc_state, hc_reasons, _ = evaluate_conjunctive_usage_restrictions(hc_exprs, usage)
        if hc_state == "conflict" and full_joint_state == "conflict":
            joint_state = "conflict"
            joint_reasons = sorted(set(hc_reasons) | set(full_joint_reasons))
        elif hc_state == "needs_info" and full_joint_state in {"conflict", "needs_info"}:
            joint_state = "needs_info"
            joint_reasons = hc_reasons
        else:
            joint_state, joint_reasons = "compatible", []
    has_hc_non_commercial = (
        (category == "non_commercial" and score_is_high_85)
        or (category == "non_commercial" and "non_commercial" in hc_cats)
        or ("non_commercial" in hc_cats and "non_commercial" in analysis.categories_seen)
    )
    # Joint NC / ND / OR-alternative conflict ALWAYS takes precedence (never swallowed by has_hc_non_commercial on CC-BY-NC-ND!)
    if joint_state == "conflict":
        conditions_set.update(joint_reasons)
        if has_hc_non_commercial:
            conditions_set.add("non_commercial_restriction")
        if raw_score is not None and raw_score < 85.0:
            missing_evidence.append(f"同文件另含低分匹配（最低分 {raw_score:.1f}），但不影响已高置信度命中的许可限制冲突")
        if has_conflict:
            missing_evidence.append("存在多处不一致的许可证声明或检测结果")
            recommendations.append("人工核对仓库顶层 LICENSE、包清单与源码文件头，消除声明冲突")
        missing_evidence.append("许可证表达式的所有可选分支均与当前使用场景（商业使用或修改分发）存在明确限制冲突")
        recommendations.append("替换为允许当前商业/修改分发场景的开源或商业许可素材，或另行取得书面授权")
        return "confirmed_conflict", "high", sorted(conditions_set), missing_evidence, recommendations
    if source_available and restricted_use:
        missing_evidence.append("需确认源码可用许可证覆盖当前商业使用或公开分发范围")
        return "needs_information", "high", sorted(conditions_set), missing_evidence, recommendations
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
        if joint_state == "needs_info" or usage.commercial_use == "unknown":
            conditions_set.update(joint_reasons)
            if usage.commercial_use == "unknown":
                missing_evidence.append("未明确是否商业使用，无法核验非商用条款覆盖范围")
            if "no_derivatives_restriction" in joint_reasons:
                missing_evidence.append("许可证包含禁止演绎（NoDerivatives）条款，尚未明确修改/分发场景，无法确认清权")
            recommendations.append("补充商业使用及修改分发场景信息；如涉及受限用途须替换或另行取得书面授权")
            return "needs_information", "medium", sorted(conditions_set), missing_evidence, recommendations
        recommendations.append("确认非商业使用边界与署名条件，避免后续转入商用发布")
        return "candidate_match", "low", sorted(conditions_set), missing_evidence, recommendations
    if joint_state == "needs_info":
        conditions_set.update(joint_reasons)
        if has_conflict:
            missing_evidence.append("存在多处不一致的许可证声明或检测结果")
            recommendations.append("人工核对仓库顶层 LICENSE、包清单与源码文件头，消除声明冲突")
        missing_evidence.append("许可证包含受限条款（如禁止演绎 NoDerivatives 或组合 OR 限制），需明确商业/修改/分发场景后方可确认清权")
        recommendations.append("补充商业使用与修改分发场景信息；如涉及受限用途须替换或另行取得书面授权")
        return "needs_information", "medium", sorted(conditions_set), missing_evidence, recommendations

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
        if "unknown_license_exception" in conditions_set:
            missing_evidence.append("许可证表达式包含未识别的 WITH 例外条款，无法自动核验附加限制或豁免范围")
            recommendations.append("人工核查 WITH 例外条款全文，确认不存在类似 Commons Clause 等商业限制")
        else:
            missing_evidence.append("未识别到明确的标准化许可证标识")
            recommendations.append("补充明确的 SPDX 许可证标识与完整 LICENSE 文件，并人工核实来源")
        return "needs_information", "medium", sorted(conditions_set), missing_evidence, recommendations

    if raw_score is not None and raw_score < 90.0:
        missing_evidence.append(f"规则匹配原始分数低于 90（{raw_score:.1f}），建议核对原文上下文")
        recommendations.append("人工复核原始匹配片段与源码上下文，确认实际适用许可证")
        return "candidate_match", "medium", sorted(conditions_set), missing_evidence, recommendations

    if source_available:
        missing_evidence.append("需核实源码可用许可证的具体使用条件及适用范围")
        return "needs_information", "medium", sorted(conditions_set), missing_evidence, recommendations

    if "copyleft_source_disclosure" in conditions_set:
        if usage.distribution == "unknown":
            missing_evidence.append("未明确分发方式（内部/公开/对外分发），无法核验 Copyleft 触发条件")
        return "candidate_match", "medium", sorted(conditions_set), missing_evidence, recommendations

    if category == "no_derivatives":
        conditions_set.update({"no_derivatives_restriction", "retain_copyright_and_license"})
        recommendations.append("禁止演绎（CC NoDerivatives）：仅允许原样分发并保留署名，禁止公开传播改编、剪辑或派生版本")
        return "candidate_match", "low", sorted(conditions_set), missing_evidence, recommendations

    if category == "share_alike":
        risk = "medium" if usage.modifications == "yes" else "low"
        return "candidate_match", risk, sorted(conditions_set), missing_evidence, recommendations

    if category == "weak_copyleft":
        conditions_set.update({"weak_copyleft_modification_disclosure", "retain_copyright_and_license"})
        recommendations.append("核验是否修改原文件以及动态链接/文件级源码提供义务")
        risk = "medium" if usage.modifications == "yes" else "low"
        return "candidate_match", risk, sorted(conditions_set), missing_evidence, recommendations

    if category == "dual_or_choice":
        conditions_set.add("dual_license_selection_required")
        missing_evidence.append("检测到多许可 OR 选择表达式，尚未记录项目选用的具体许可证")
        recommendations.append("在项目合规台账中显式选定并固定采用的许可证分支")
        if "all_branches_restrictive" in conditions_set and restricted_use:
            missing_evidence.append("多许可 OR 表达式的所有可选分支均含强约束（如源码可用、AGPL/GPL 强 Copyleft 或专有/非商用限制）")
            recommendations.append("结合业务模式逐一评估各可选分支的源码披露或商业竞争限制条款，并在台账中固定选用分支")
            return "needs_information", "high", sorted(conditions_set), missing_evidence, recommendations
        return "needs_information", "medium", sorted(conditions_set), missing_evidence, recommendations

    if category == "permissive":
        low_expr = (expression or "").strip().lower()
        is_pd_like = low_expr in {"public-domain", "licenseref-scancode-public-domain", "unlicense", "cc0-1.0"}
        if not is_pd_like:
            conditions_set.add("retain_copyright_and_license")
        if expression and ("apache-2.0" in low_expr or "apache 2.0" in low_expr):
            conditions_set.add("preserve_notice_if_present")
        if source_kind == "article_declaration":
            if is_pd_like:
                missing_evidence.append("当前仅基于文章自身公有领域声明，建议核验原始发布页与适用法域公版有效性")
                recommendations.append("核实原文公有领域声明来源与适用法域边界，注意保留引用出处")
            else:
                missing_evidence.append("当前仅基于网页/文章内嵌许可声明，尚未核验上游原始来源页与内嵌第三方配图授权")
                recommendations.append("按适用开放许可保留署名、来源链接与许可声明，并独立核验配图等内嵌素材")
            return "candidate_match", "needs_evidence", sorted(conditions_set), missing_evidence, recommendations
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
    expr_cat = classify_license_expression(expression)
    has_usage_ctx = usage.commercial_use != "unknown" or usage.distribution != "unknown"
    license_info["scope_checked"] = bool(
        status == "confirmed_conflict"
        or (
            has_usage_ctx
            and status != "needs_information"
            and expr_cat not in {"missing", "unknown", "other"}
            and (score_val is None or score_val >= 85.0)
        )
    )

    existing_missing = list(updated.get("missing_evidence", []))
    for item in missing:
        if item not in existing_missing:
            existing_missing.append(item)

    existing_recs = list(updated.get("recommendations", []))
    for item in recs:
        if item not in existing_recs:
            existing_recs.append(item)

    if is_versionless_cc_expression(expression):
        evidence["license_version_unspecified"] = True
        ver_msg = "文件内许可声明未标明具体版本号（如 CC-BY / CC-BY-SA），需回源确认具体协议版本（如 3.0 / 4.0）"
        ver_rec = "回溯原始发布页确认该 CC 协议的具体版本号及署名/共享要求，请勿默认假定为 4.0"
        if ver_msg not in existing_missing:
            existing_missing.append(ver_msg)
        if ver_rec not in existing_recs:
            existing_recs.append(ver_rec)

    updated["status"] = status
    updated["risk"] = risk
    updated["license"] = license_info
    updated["evidence"] = evidence
    updated["missing_evidence"] = existing_missing
    updated["recommendations"] = existing_recs
    return updated
