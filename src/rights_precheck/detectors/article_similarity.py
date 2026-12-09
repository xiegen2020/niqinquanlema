from __future__ import annotations

import base64
from collections.abc import Callable
from datetime import datetime, timezone
from difflib import SequenceMatcher
import hashlib
import http.client
import importlib
from importlib import metadata as importlib_metadata
import json
import os
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from .. import __version__
from ..inventory import scan_inventory
from ..models import ComponentRecord
from ..search_providers import is_valid_http_url
from ..snapshot import DEFAULT_USER_AGENT, SnapshotError, fetch_url_snapshot, redact_url_for_report
from .article_extract import ExtractedArticle, extract_article_document, extract_salient_sentences
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult

if TYPE_CHECKING:
    from ..inventory import InventoryItem


def _article_text_digest(text: str) -> str:
    normalized = " ".join(text.casefold().split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]+")
_BOILERPLATE_FRAGMENT_RE = re.compile(
    r"^(?:creative\s+commons(?:\s+attribution|\s+license|\s+zero)?|"
    r"cc[- ]by(?:[- ](?:sa|nc|nd))?(?:\s+\d+\.\d+)?|"
    r"all\s+rights\s+reserved|"
    r"terms\s+of\s+use|privacy\s+policy|cookie\s+policy|"
    r"text\s+is\s+available\s+under\s+the\s+creative\s+commons|"
    r"content\s+available\s+under\s+a\s+creative\s+commons|"
    r"portions\s+of\s+this\s+content\s+are\s+©)",
    re.IGNORECASE,
)


def _is_boilerplate_fragment(excerpt: str) -> bool:
    cleaned = " ".join(excerpt.strip().split())
    if not cleaned:
        return True
    if len(cleaned) < 64 and _BOILERPLATE_FRAGMENT_RE.search(cleaned):
        return True
    return False


def _min_span_for_excerpt(excerpt: str) -> int:
    cjk_count = sum(len(m) for m in _CJK_RUN_RE.findall(excerpt))
    if cjk_count >= 12:
        return 24
    return 40


def _shingles(text: str, *, char_k: int = 5) -> set[str]:
    result: set[str] = set()
    cjk_compact = "".join(_CJK_RUN_RE.findall(text))
    if len(cjk_compact) >= char_k:
        for i in range(0, len(cjk_compact) - char_k + 1):
            result.add("c:" + cjk_compact[i : i + char_k])
    words = re.findall(r"[a-z0-9]{2,}", text.lower())
    if len(words) >= 3:
        for i in range(0, len(words) - 2):
            result.add("w:" + " ".join(words[i : i + 3]))
    # Compact alphanumeric 12-grams make similarity resilient to OCR outputs (e.g. PP-OCRv4) that drop inter-word spaces
    latin_compact = re.sub(r"[^a-z0-9]+", "", text.lower())[:24000]
    if len(latin_compact) >= 36:
        step = 2 if len(latin_compact) > 6000 else 1
        for i in range(0, len(latin_compact) - 11, step):
            result.add("a:" + latin_compact[i : i + 12])
    if not result:
        compact = re.sub(r"[\s\W_]+", "", text.lower())
        fallback_k = max(char_k, 8)
        if len(compact) >= fallback_k:
            for i in range(0, len(compact) - fallback_k + 1):
                result.add("f:" + compact[i : i + fallback_k])
    return result


def _estimate_similarity(shingles_a: set[str], shingles_b: set[str]) -> tuple[float, float, str, str]:
    """Return (jaccard, containment, engine_name, engine_version)."""
    if not shingles_a or not shingles_b:
        return 0.0, 0.0, "builtin-shingle", __version__
    inter = len(shingles_a & shingles_b)
    containment = inter / max(1, min(len(shingles_a), len(shingles_b)))

    try:
        ds = importlib.import_module("datasketch")
        m1 = ds.MinHash(num_perm=128)
        m2 = ds.MinHash(num_perm=128)
        for token in shingles_a:
            m1.update(token.encode("utf-8"))
        for token in shingles_b:
            m2.update(token.encode("utf-8"))
        est_jaccard = float(m1.jaccard(m2))
        ver = importlib_metadata.version("datasketch")
        return est_jaccard, containment, "datasketch-minhash", ver
    except Exception:
        union = len(shingles_a | shingles_b)
        exact_jaccard = inter / max(1, union)
        return exact_jaccard, containment, "builtin-shingle-jaccard", __version__


def _split_paragraphs_with_offsets(text: str) -> list[dict[str, Any]]:
    paragraphs: list[dict[str, Any]] = []
    pos = 0
    for block in re.split(r"(\n+)", text):
        if block and not block.startswith("\n"):
            stripped = block.strip()
            if len(stripped) >= 24:
                lead = len(block) - len(block.lstrip())
                paragraphs.append({
                    "text": stripped,
                    "start": pos + lead,
                    "end": pos + lead + len(stripped),
                })
        pos += len(block)
    if not paragraphs and len(text.strip()) >= 24:
        stripped = text.strip()
        lead = len(text) - len(text.lstrip())
        paragraphs.append({"text": stripped, "start": lead, "end": lead + len(stripped)})
    return paragraphs


def _align_fragments(source_text: str, candidate_text: str) -> tuple[list[dict[str, Any]], float, str, str]:
    """Return (matched_fragments, best_score_0_100, align_engine, align_version)."""
    src_paras = _split_paragraphs_with_offsets(source_text)
    cand_paras = _split_paragraphs_with_offsets(candidate_text)
    matches: list[dict[str, Any]] = []
    best_score = 0.0

    try:
        rf_fuzz = importlib.import_module("rapidfuzz.fuzz")
        rf_ver = importlib_metadata.version("rapidfuzz")
        for sp in src_paras[:80]:
            best_local: dict[str, Any] | None = None
            for cp in cand_paras[:120]:
                alignment = rf_fuzz.partial_ratio_alignment(sp["text"], cp["text"])
                if alignment is None:
                    continue
                score = float(alignment.score)
                span_len = min(alignment.src_end - alignment.src_start, alignment.dest_end - alignment.dest_start)
                if score >= 78.0 and span_len >= 24:
                    src_s = sp["start"] + alignment.src_start
                    src_e = sp["start"] + alignment.src_end
                    cand_s = cp["start"] + alignment.dest_start
                    cand_e = cp["start"] + alignment.dest_end
                    excerpt = source_text[src_s:src_e][:240]
                    if span_len < _min_span_for_excerpt(excerpt) or _is_boilerplate_fragment(excerpt):
                        continue
                    if best_local is None or score > best_local["ratio"]:
                        best_local = {
                            "ratio": round(score, 2),
                            "matched_chars": span_len,
                            "input_start": src_s,
                            "input_end": src_e,
                            "input_excerpt": excerpt,
                            "candidate_start": cand_s,
                            "candidate_end": cand_e,
                            "candidate_excerpt": candidate_text[cand_s:cand_e][:240],
                        }
            if best_local is not None:
                best_score = max(best_score, best_local["ratio"])
                matches.append(best_local)
        matches.sort(key=lambda m: (-m["ratio"], -m["matched_chars"]))
        return matches[:8], round(best_score, 2), "rapidfuzz", rf_ver
    except Exception:
        pass

    # Pure standard-library fallback using SequenceMatcher
    for sp in src_paras[:80]:
        best_local = None
        for cp in cand_paras[:120]:
            matcher = SequenceMatcher(None, sp["text"], cp["text"], autojunk=False)
            longest = matcher.find_longest_match(0, len(sp["text"]), 0, len(cp["text"]))
            if longest.size >= 24:
                src_s = sp["start"] + longest.a
                src_e = src_s + longest.size
                excerpt = source_text[src_s:src_e][:240]
                if longest.size < _min_span_for_excerpt(excerpt) or _is_boilerplate_fragment(excerpt):
                    continue
                ratio = round(
                    max(
                        matcher.ratio() * 100.0,
                        (longest.size / max(1, min(len(sp["text"]), len(cp["text"])))) * 100.0,
                    ),
                    2,
                )
                if ratio >= 60.0 and (best_local is None or longest.size > best_local["matched_chars"]):
                    cand_s = cp["start"] + longest.b
                    cand_e = cand_s + longest.size
                    best_local = {
                        "ratio": min(100.0, ratio),
                        "matched_chars": longest.size,
                        "input_start": src_s,
                        "input_end": src_e,
                        "input_excerpt": excerpt,
                        "candidate_start": cand_s,
                        "candidate_end": cand_e,
                        "candidate_excerpt": candidate_text[cand_s:cand_e][:240],
                    }
        if best_local is not None:
            best_score = max(best_score, best_local["ratio"])
            matches.append(best_local)
    matches.sort(key=lambda m: (-m["matched_chars"], -m["ratio"]))
    return matches[:8], round(best_score, 2), "builtin-difflib", __version__


_TRACKING_QUERY_PARAMS = frozenset({
    "fbclid", "gclid", "yclid", "msclkid", "mc_cid", "mc_eid",
    "spm", "from", "ref", "si", "share_id", "vd_source", "_hsenc", "_hsmi",
})


def _normalize_url_for_citation(url: str) -> str:
    try:
        parsed = urllib_parse.urlsplit(url.strip())
    except ValueError:
        return ""
    host = parsed.netloc.lower()
    path = parsed.path.rstrip("/")
    kept_query = [
        (k, v)
        for k, v in urllib_parse.parse_qsl(parsed.query, keep_blank_values=False)
        if not (k.lower().startswith("utm_") or k.lower() in _TRACKING_QUERY_PARAMS)
    ]
    kept_query.sort()
    query_str = urllib_parse.urlencode(kept_query)
    return f"{host}{path}?{query_str}" if query_str else f"{host}{path}"


def _safe_searxng_origin(url: str) -> str:
    """Return scheme://host[:port] with userinfo, path, query, and fragment stripped to prevent credential leaks."""
    cleaned = url.strip()
    if not is_valid_http_url(cleaned):
        return "searxng://redacted"
    try:
        parsed = urllib_parse.urlsplit(cleaned)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            port = f":{parsed.port}" if parsed.port else ""
            return f"{parsed.scheme}://{host}{port}"
    except ValueError:
        pass
    return "searxng://redacted"


def _build_searxng_request(base_url: str, query: str) -> tuple[urllib_request.Request, str]:
    """Validate and construct a SearXNG search Request from parsed URL components without leaking credentials."""
    cleaned = base_url.strip()
    if not is_valid_http_url(cleaned):
        raise ValueError("invalid_searxng_url")
    try:
        parsed = urllib_parse.urlsplit(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("invalid_searxng_url") from exc
    if not parsed.hostname:
        raise ValueError("invalid_searxng_url")

    host_only = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    host_port = f"{host_only}:{port}" if port else host_only
    safe_origin = f"{parsed.scheme}://{host_port}"

    base_path = parsed.path.rstrip("/")
    search_path = base_path if base_path.endswith("/search") else f"{base_path}/search"

    existing_params = [
        (k, v)
        for k, v in urllib_parse.parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in {"q", "format"}
    ]
    merged_query = urllib_parse.urlencode([*existing_params, ("q", query), ("format", "json")])
    endpoint = urllib_parse.urlunsplit((parsed.scheme, host_port, search_path, merged_query, ""))

    headers = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "application/json"}
    if parsed.username is not None or parsed.password is not None:
        raw_user = urllib_parse.unquote(parsed.username or "")
        raw_pass = urllib_parse.unquote(parsed.password or "")
        token = base64.b64encode(f"{raw_user}:{raw_pass}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"

    req = urllib_request.Request(endpoint, headers=headers, method="GET")
    return req, safe_origin


class _SafeSearxngRedirectHandler(urllib_request.HTTPRedirectHandler):
    """Block cross-origin and HTTPS->HTTP redirects so Basic credentials & query tokens never leak off-origin."""

    @staticmethod
    def _origin_tuple(url: str) -> tuple[str, str, int] | None:
        try:
            p = urllib_parse.urlsplit(url)
            scheme = p.scheme.lower()
            if scheme not in {"http", "https"} or not p.hostname:
                return None
            port = p.port or (443 if scheme == "https" else 80)
            return (scheme, p.hostname.lower(), port)
        except ValueError:
            return None

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved_newurl = urllib_parse.urljoin(req.full_url, newurl)
        orig = self._origin_tuple(req.full_url)
        dest = self._origin_tuple(resolved_newurl)
        if orig is None or dest is None or dest != orig or (orig[0] == "https" and dest[0] != "https"):
            raise urllib_error.HTTPError(req.full_url, int(code), "blocked_redirect", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, resolved_newurl)


def _query_searxng(
    base_url: str,
    query: str,
    *,
    timeout_seconds: float = 15.0,
    max_results: int = 5,
    on_network_request: Callable[[], None] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    queried_at = datetime.now(timezone.utc).isoformat()
    try:
        req, safe_origin = _build_searxng_request(base_url, query)
    except ValueError:
        return [], {
            "engine": "searxng://redacted",
            "query": query,
            "queried_at": queried_at,
            "status_code": None,
            "result_count": 0,
            "error": "invalid_searxng_url",
        }

    log: dict[str, Any] = {
        "engine": safe_origin,
        "query": query,
        "queried_at": queried_at,
        "status_code": None,
        "result_count": 0,
        "error": None,
    }
    if on_network_request is not None:
        on_network_request()
    opener = urllib_request.build_opener(_SafeSearxngRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            log["status_code"] = int(getattr(resp, "status", 200))
            payload = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace"))
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            log["error"] = "invalid_response_shape"
            return [], log
        raw_results = payload["results"]
        candidates: list[dict[str, Any]] = []
        for rank, entry in enumerate(raw_results[:max_results], start=1):
            if not isinstance(entry, dict) or not isinstance(entry.get("url"), str):
                continue
            candidates.append({
                "rank": rank,
                "url": entry["url"],
                "title": entry.get("title"),
                "content": entry.get("content"),
                "engine": entry.get("engine"),
            })
        log["result_count"] = len(candidates)
        return candidates, log
    except urllib_error.HTTPError as exc:
        log["status_code"] = int(exc.code)
        log["error"] = "blocked_redirect" if exc.reason == "blocked_redirect" else f"http_error:{int(exc.code)}"
        return [], log
    except http.client.HTTPException:
        log["error"] = "http_protocol_error"
        return [], log
    except TimeoutError:
        log["error"] = "timeout"
        return [], log
    except json.JSONDecodeError:
        log["error"] = "invalid_json"
        return [], log
    except (urllib_error.URLError, OSError, UnicodeError, ValueError):
        log["error"] = "network_error"
        return [], log


class ArticleSimilarityDetector(Detector):
    """Local near-duplicate, bilateral fragment alignment, and optional SearXNG candidate retrieval."""

    def __init__(
        self,
        *,
        reference_corpus: Path | None = None,
        searxng_url: str | None = None,
        network_enabled: bool = False,
        max_search_queries_per_article: int = 2,
        max_candidates_per_article: int = 3,
    ) -> None:
        self.reference_corpus = reference_corpus.expanduser().absolute() if reference_corpus else None
        env_searxng = os.environ.get("RIGHTS_PRECHECK_SEARXNG_URL", "").strip()
        self.searxng_url = (searxng_url or env_searxng or "").strip() or None
        self.max_search_queries_per_article = max(1, int(max_search_queries_per_article))
        self.max_candidates_per_article = max(1, int(max_candidates_per_article))

        ref_fingerprint = self._compute_reference_fingerprint()
        super().__init__(
            detector_id="article_similarity",
            version=__version__,
            supported_kinds={"text", "webpage", "document"},
            scope="batch",
            requires_network=False,
            context_sensitive=bool(self.searxng_url),
            config={
                "reference_corpus": str(self.reference_corpus) if self.reference_corpus else None,
                "reference_fingerprint": ref_fingerprint,
                "searxng_configured": bool(self.searxng_url),
                "searxng_fingerprint": (
                    hashlib.sha256(self.searxng_url.encode("utf-8")).hexdigest()[:16]
                    if self.searxng_url
                    else None
                ),
                "network_enabled": bool(network_enabled and self.searxng_url),
            },
            rules_version="article-sim-2026-12-v8",
        )

    def _compute_reference_fingerprint(self) -> str | None:
        if self.reference_corpus is None or not self.reference_corpus.exists():
            return None
        entries: list[str] = []
        if self.reference_corpus.is_file():
            digest = hashlib.sha256(self.reference_corpus.read_bytes()[:4 * 1024 * 1024]).hexdigest()
            entries.append(f"{self.reference_corpus.name}:{digest}")
        else:
            for path in sorted(self.reference_corpus.rglob("*")):
                if path.is_file() and ".git" not in path.parts:
                    rel = path.relative_to(self.reference_corpus).as_posix()
                    with path.open("rb") as fh:
                        digest = hashlib.sha256(fh.read(4 * 1024 * 1024)).hexdigest()
                    entries.append(f"{rel}:{digest}")
        return hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()[:16]

    def check_available(self) -> AvailabilityResult:
        if self.reference_corpus is not None and not self.reference_corpus.exists():
            return AvailabilityResult(
                available=False,
                reason=f"reference corpus path does not exist: {self.reference_corpus}",
            )
        return AvailabilityResult(
            available=True,
            reason="Local near-duplicate and bilateral alignment ready (optional datasketch/rapidfuzz & SearXNG)",
            detected_version=__version__,
        )

    def components(self) -> list[ComponentRecord]:
        records = [
            ComponentRecord(
                name="rights-precheck-article-similarity",
                version=__version__,
                role="detector",
                code_license="project-internal",
                commercial_status="verified",
                notes="仅输出字面/片段相似候选与双侧定位，不作侵权判定",
            )
        ]
        for pkg, lic in (("datasketch", "MIT"), ("rapidfuzz", "MIT")):
            try:
                ver = importlib_metadata.version(pkg)
                records.append(ComponentRecord(name=pkg, version=ver, role="tool", code_license=lic, commercial_status="verified"))
            except importlib_metadata.PackageNotFoundError:
                pass
        if self.searxng_url:
            records.append(ComponentRecord(
                name="searxng-external-instance",
                version="external",
                role="database",
                code_license="AGPL-3.0",
                source_url="https://github.com/searxng/searxng",
                commercial_status="review_required",
                notes="外部 SearXNG 实例会将特征句发往上游搜索引擎，需用户显式开启双联网开关并核查 AGPL/隐私条款（私有实例地址不写入运行产物）",
            ))
        return records

    def _load_reference_pool(self, work_dir: Path) -> list[dict[str, Any]]:
        if self.reference_corpus is None:
            return []
        ref_inv = scan_inventory(self.reference_corpus, work_dir)
        pool: list[dict[str, Any]] = []
        for item in ref_inv.items:
            if item.asset.kind not in self.supported_kinds:
                continue
            extracted = extract_article_document(item.absolute_path, item.asset.kind, work_dir=work_dir)
            if extracted.failed or len(extracted.text) < 40:
                continue
            pool.append({
                "source_type": "reference_corpus",
                "id": f"ref:{item.asset.path}",
                "title": extracted.title or item.asset.path,
                "author": extracted.authors[0] if extracted.authors else None,
                "url": extracted.canonical_url,
                "path": str(item.absolute_path),
                "content_id": item.asset.content_id,
                "text": extracted.text,
                "text_digest": _article_text_digest(extracted.text),
                "shingles": _shingles(extracted.text),
            })
        return pool

    def _build_match_finding(
        self,
        *,
        source_extracted: ExtractedArticle,
        candidate: dict[str, Any],
        jaccard: float,
        containment: float,
        sim_engine: str,
        sim_version: str,
        fragments: list[dict[str, Any]],
        frag_score: float,
        align_engine: str,
        align_version: str,
        search_scope_note: str,
    ) -> dict[str, Any]:
        aliases = candidate.get("aliases", [])
        cand_url = candidate.get("url") or next((a["url"] for a in aliases if a["url"]), None)
        cited_urls = {
            _normalize_url_for_citation(lnk["href"])
            for lnk in source_extracted.links
            if lnk.get("href", "").startswith(("http://", "https://"))
        } | {
            _normalize_url_for_citation(u)
            for u in source_extracted.same_as
            if u.startswith(("http://", "https://"))
        }
        candidate_urls = {a["url"] for a in aliases if a["url"]}
        if cand_url:
            candidate_urls.add(cand_url)
        citation_linked = any(_normalize_url_for_citation(url) in cited_urls for url in candidate_urls)

        top_frag = fragments[0] if fragments else None
        location = (
            {"text_start": top_frag["input_start"], "text_end": top_frag["input_end"]}
            if top_frag
            else None
        )
        matched_chars = sum(f["matched_chars"] for f in fragments)
        high_overlap = containment >= 0.45 or jaccard >= 0.35 or matched_chars >= 80
        risk = "low" if citation_linked else ("medium" if high_overlap else "needs_evidence")

        recommendations = [
            "核对双侧匹配片段、创作时间先后与授权关系；相似度不等于侵权判定",
        ]
        if citation_linked:
            recommendations.append("正文已包含指向候选来源的链接，请确认引用比例与许可条款满足要求")
        else:
            recommendations.append("如属于引用或转载，请补充明确署名、原文链接并核实许可授权范围")

        return {
            "method": "article_text_similarity",
            "status": "candidate_match",
            "risk": risk,
            "location": location,
            "candidate": {
                "title": candidate.get("title"),
                "author": candidate.get("author"),
                "version": None,
                "source_url": cand_url or candidate.get("path"),
                "landing_page": cand_url,
            },
            "evidence": {
                "raw_score": frag_score if frag_score > 0 else round(max(jaccard, containment) * 100.0, 2),
                "calibrated_confidence": None,
                "jaccard": round(jaccard, 4),
                "containment": round(containment, 4),
                "similarity_engine": f"{sim_engine}@{sim_version}",
                "alignment_engine": f"{align_engine}@{align_version}",
                "candidate_source_type": candidate.get("source_type"),
                **({"candidate_aliases": aliases} if aliases else {}),
                "citation_linked": citation_linked,
                "matched_fragments": fragments[:5],
            },
            "coverage": {
                "database": search_scope_note,
                "limitations": [
                    "仅覆盖字面/局部近重复，不承诺识别语义改写、翻译或跨语言复述",
                    "未命中不表示全网不存在相似来源，不构成版权安全保证",
                ],
            },
            "missing_evidence": [] if citation_linked else ["缺少候选来源的授权记录或明确引用链接"],
            "recommendations": recommendations,
        }

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        extracted_items: list[dict[str, Any]] = []
        query_logs: list[dict[str, Any]] = []
        candidate_snapshots: list[dict[str, Any]] = []
        search_skipped_reason: str | None = None

        for item in items:
            extracted = extract_article_document(
                item.absolute_path,
                item.asset.kind,
                source_url=item.asset.source_url,
                work_dir=run_ctx.work_dir,
            )
            if extracted.failed or len(extracted.text) < 40:
                continue
            extracted_items.append({
                "item": item,
                "extracted": extracted,
                "text_digest": _article_text_digest(extracted.text),
                "shingles": _shingles(extracted.text),
                "salient": extract_salient_sentences(extracted.text, max_sentences=self.max_search_queries_per_article),
            })

        ref_pool = self._load_reference_pool(run_ctx.work_dir)
        search_scope_parts = ["local-batch"]
        if ref_pool:
            search_scope_parts.append(f"reference-corpus({len(ref_pool)})")

        # Optional controlled SearXNG discovery (strictly gated by dual network consent)
        web_candidates_by_asset: dict[str, list[dict[str, Any]]] = {}
        if self.searxng_url:
            if not run_ctx.network_allowed:
                search_skipped_reason = (
                    "SearXNG URL configured, but network execution requires both --allow-network "
                    "and context.allow_external_services=true; private article sentences were NOT sent externally."
                )
            else:
                search_scope_parts.append(f"searxng({_safe_searxng_origin(self.searxng_url)})")
                seen_urls: dict[str, dict[str, Any]] = {}
                for entry in extracted_items:
                    asset = entry["item"].asset
                    asset_candidates: list[dict[str, Any]] = []
                    for sentence in entry["salient"][: self.max_search_queries_per_article]:
                        results, log = _query_searxng(
                            self.searxng_url,
                            sentence["text"],
                            max_results=self.max_candidates_per_article,
                            on_network_request=lambda: run_ctx.record_network_event("article_similarity:searxng"),
                        )
                        log["asset_id"] = asset.asset_id
                        log["text_start"] = sentence["text_start"]
                        log["text_end"] = sentence["text_end"]
                        log["language_hint"] = sentence["language_hint"]
                        query_logs.append(log)

                        for cand in results:
                            raw_url = cand.get("url")
                            if not isinstance(raw_url, str) or not is_valid_http_url(raw_url.strip()):
                                candidate_snapshots.append({
                                    "requested_url": "redacted_invalid_url",
                                    "error": "invalid_candidate_url",
                                })
                                continue
                            url = raw_url.strip()
                            if asset.source_url and _normalize_url_for_citation(url) == _normalize_url_for_citation(asset.source_url):
                                continue
                            if url not in seen_urls:
                                slug = hashlib.sha256(url.encode("utf-8")).hexdigest()[:12]
                                try:
                                    snap = fetch_url_snapshot(
                                        url,
                                        run_ctx.work_dir / "candidates",
                                        filename_stem=f"cand_{slug}",
                                        on_network_connect=lambda: run_ctx.record_network_event(
                                            "article_similarity:candidate_snapshot"
                                        ),
                                    )
                                    cand_ext = extract_article_document(snap.file_path, "webpage", source_url=snap.final_url)
                                    candidate_snapshots.append(snap.to_dict())
                                    if not cand_ext.failed and len(cand_ext.text) >= 40:
                                        seen_urls[url] = {
                                            "source_type": "searxng_candidate",
                                            "id": f"url:{snap.final_url}",
                                            "title": cand_ext.title or cand.get("title") or snap.final_url,
                                            "author": cand_ext.authors[0] if cand_ext.authors else None,
                                            "url": snap.final_url,
                                            "path": str(snap.file_path),
                                            "text": cand_ext.text,
                                            "text_digest": _article_text_digest(cand_ext.text),
                                            "shingles": _shingles(cand_ext.text),
                                        }
                                except SnapshotError as exc:
                                    candidate_snapshots.append({
                                        "requested_url": redact_url_for_report(url),
                                        "error": str(exc),
                                    })
                            if url in seen_urls and seen_urls[url] not in asset_candidates:
                                asset_candidates.append(seen_urls[url])
                    web_candidates_by_asset[asset.asset_id] = asset_candidates[: self.max_candidates_per_article]

        scope_note = " + ".join(search_scope_parts)

        # Pairwise comparison: batch peers + reference corpus + optional SearXNG candidates
        for idx, entry in enumerate(extracted_items):
            asset = entry["item"].asset
            src_ext: ExtractedArticle = entry["extracted"]
            src_shingles: set[str] = entry["shingles"]

            source_url = src_ext.canonical_url or asset.source_url
            source_url_key = _normalize_url_for_citation(source_url) if source_url else ""
            candidate_pool = []
            for ref in ref_pool:
                if ref["text_digest"] == entry["text_digest"]:
                    ref_url_key = _normalize_url_for_citation(ref["url"]) if ref["url"] else ""
                    same_url = bool(source_url_key and source_url_key == ref_url_key)
                    distinct_urls = bool(source_url_key and ref_url_key and source_url_key != ref_url_key)
                    if same_url or (ref["content_id"] == asset.content_id and not distinct_urls):
                        continue
                candidate_pool.append(ref)
            for other_idx, other in enumerate(extracted_items):
                if other_idx == idx:
                    continue
                other_asset = other["item"].asset
                candidate_pool.append({
                    "source_type": "batch_peer",
                    "id": other_asset.asset_id,
                    "title": other["extracted"].title or other_asset.path,
                    "author": other["extracted"].authors[0] if other["extracted"].authors else None,
                    "url": other["extracted"].canonical_url or other_asset.source_url,
                    "path": other_asset.path,
                    "text": other["extracted"].text,
                    "text_digest": other["text_digest"],
                    "shingles": other["shingles"],
                })
            candidate_pool.extend(web_candidates_by_asset.get(asset.asset_id, []))

            candidates_by_digest: dict[str, dict[str, Any]] = {}
            for cand in candidate_pool:
                primary = candidates_by_digest.get(cand["text_digest"])
                if primary is None:
                    candidates_by_digest[cand["text_digest"]] = {**cand, "aliases": []}
                else:
                    primary["aliases"].append({key: cand[key] for key in ("id", "path", "url", "source_type")})

            for cand in candidates_by_digest.values():
                jaccard, containment, sim_engine, sim_ver = _estimate_similarity(src_shingles, cand["shingles"])
                if jaccard < 0.12 and containment < 0.20:
                    continue
                fragments, frag_score, align_engine, align_ver = _align_fragments(src_ext.text, cand["text"])
                if not fragments and jaccard < 0.35:
                    continue
                finding = self._build_match_finding(
                    source_extracted=src_ext,
                    candidate=cand,
                    jaccard=jaccard,
                    containment=containment,
                    sim_engine=sim_engine,
                    sim_version=sim_ver,
                    fragments=fragments,
                    frag_score=frag_score,
                    align_engine=align_engine,
                    align_version=align_ver,
                    search_scope_note=scope_note,
                )
                findings_by_asset.setdefault(asset.asset_id, []).append(finding)

        return WorkspaceDetectorResult(
            raw={
                "compared_articles": len(extracted_items),
                "reference_corpus_count": len(ref_pool),
                "search_scope": scope_note,
                "search_skipped_reason": search_skipped_reason,
                "query_logs": query_logs,
                "candidate_snapshots": candidate_snapshots,
            },
            findings_by_asset=findings_by_asset,
        )
