from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from email.parser import HeaderParser
from email.utils import getaddresses
import hashlib
from html.parser import HTMLParser
import importlib
from importlib import metadata as importlib_metadata
import json
import os
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any
from urllib import parse as urllib_parse
import xml.etree.ElementTree as ET
import zipfile

from .. import __version__
from ..commercial_fonts import commercial_catalog_fingerprint, lookup_commercial_font
from ..inventory import guess_mime, is_safe_child_path, kind_for, sha256_file
from ..models import ComponentRecord, UsageContext, make_asset_id
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .cli_tool import find_executable, run_cli
from .office_pdf_extract import (
    classify_document_fonts,
    extract_pdf_document,
    extract_pptx_document,
    extract_xlsx_document,
    extract_zip_embedded_fonts,
)
from .policy import (
    evaluate_expression_usage_restrictions,
    expressions_compatible_for_conflict,
    normalize_license_fields,
)

if TYPE_CHECKING:
    from ..inventory import InventoryItem

MAX_ARTICLE_BYTES = 4 * 1024 * 1024
MAX_DOCX_MEMBERS = 250
MAX_DOCX_MEMBER_BYTES = 20 * 1024 * 1024
MAX_DOCX_TOTAL_BYTES = 50 * 1024 * 1024


def _read_bounded_bytes(path: Path, limit: int = MAX_ARTICLE_BYTES) -> bytes:
    with path.open("rb") as fh:
        return fh.read(limit)


def _read_zip_member_bounded(archive: zipfile.ZipFile, member: str, limit: int) -> bytes:
    with archive.open(member, "r") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"DOCX member '{member}' exceeded uncompressed limit ({limit} bytes)")
    return data

CC_OR_LICENSE_INLINE_RE = re.compile(
    r"(?:\b(CC[- ]BY(?:[- ]NC)?(?:[- ]SA|[- ]ND)?(?:[- ]\d\.\d)?|CC0[- ]1\.0|"
    r"MIT|Apache[- ]2\.0|GPL[- ]\d\.\d(?:-(?:only|or-later))?|AGPL[- ]\d\.\d|"
    r"BSD-[23]-Clause|All\s*Rights\s*Reserved|Do\s*Not\s*Redistribute)\b|"
    r"(禁止商业转载|非商业性使用|未经授权禁止商用))",
    re.IGNORECASE,
)
_INLINE_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
_INLINE_URL_HOST_RE = re.compile(r"https?://[^\s/]+", re.IGNORECASE)
_MIT_LICENSE_CONTEXT_RE = re.compile(
    r"\b(?:licen[cs]e[ds]?|under\s+(?:the\s+)?mit|spdx|mit\s+licen[cs]e)\b|许可|协议",
    re.IGNORECASE,
)
_COPYRIGHT_ASSERTION_CONTEXT_RE = re.compile(
    r"(?:copyright|©|\(c\)|版权所有|著作权归)",
    re.IGNORECASE,
)


def _find_inline_license_expressions(text: str) -> list[str]:
    """Scan inline article/footer/PDF text for license notices (handling PDF soft-line wraps) while ignoring email/host substrings and encyclopedic prose mentions."""
    found: list[str] = []
    seen: set[str] = set()
    # Split on blank lines so cross-line PDF soft-wraps (e.g. "All rights\nreserved.", "CC-BY-\nNC-4.0") unwrap cleanly
    for raw_para in re.split(r"\r?\n[ \t]*\r?\n+", text):
        if not raw_para.strip():
            continue
        # Rejoin hyphenated wrapped tokens (e.g. "CC-BY-\nNC-4.0") then collapse single soft-wrap newlines to spaces
        unwrapped = re.sub(r"-\s*\r?\n[ \t]*", "-", raw_para)
        unwrapped = re.sub(r"[ \t]*\r?\n[ \t]*", " ", unwrapped)
        sanitized = _INLINE_EMAIL_RE.sub(" ", unwrapped)
        sanitized = _INLINE_URL_HOST_RE.sub(" ", sanitized)
        for match in CC_OR_LICENSE_INLINE_RE.finditer(sanitized):
            raw_tok = match.group(1) or match.group(2)
            if not raw_tok:
                continue
            tok_low = raw_tok.lower()
            local_ctx = sanitized[max(0, match.start() - 100) : min(len(sanitized), match.end() + 100)]
            if tok_low == "mit" and not _MIT_LICENSE_CONTEXT_RE.search(local_ctx):
                continue
            if re.sub(r"\s+", "", tok_low) == "allrightsreserved":
                before = sanitized[: match.start()].rstrip()
                after = sanitized[match.end() :].lstrip()
                is_conceptual_mention = (
                    before.endswith(("(", "（", '"', "'", "“", "「", "『", "`"))
                    and after.startswith((")", "）", '"', "'", "”", "」", "』", "`"))
                )
                if is_conceptual_mention and not _COPYRIGHT_ASSERTION_CONTEXT_RE.search(local_ctx):
                    continue
            expr = _normalize_license_label(raw_tok)
            if expr.lower() not in seen:
                seen.add(expr.lower())
                found.append(expr)
    return found
REPOST_HINT_RE = re.compile(
    r"(转载自|原文链接|原文地址|本文转自|摘自|来源[:：]|reposted from|originally published at|source[:：])",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://[^\s<>)\"']+")
MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
SENTENCE_SPLIT_RE = re.compile(r"[^。！？!?\n]+(?:[。！？!?]+|\n+|$)")
LICENSE_LINK_LABEL_RE = re.compile(r"\b(?:creative commons|cc[-\s]+by|copyright|licen[cs]e)\b", re.IGNORECASE)
PUBLIC_DOMAIN_NOTICE_RE = re.compile(r"\bthis\s+document\s+has\s+been\s+placed\s+in\s+the\s+public\s+domain\b", re.IGNORECASE)
FOOTNOTE_MARKER_RE = re.compile(r"\[\s*\d+\s*\]")
FOOTNOTE_LINK_RE = re.compile(r"^#(?:cite[_-]note|fn(?:ref)?[-_:]?\d|footnote)", re.IGNORECASE)
ADJACENT_CITATION_LEAD_RE = re.compile(r"[-–—(\s]*(?:(?:source|citation)\s*:\s*)?", re.IGNORECASE)
CC_LICENSE_PATH_RE = re.compile(r"^/(?:licenses/by(?:-[a-z]+)*/\d+\.\d+|publicdomain/zero/\d+\.\d+)(?:/|$)", re.IGNORECASE)
LICENSE_POLICY_PATH_RE = re.compile(r"(?:^|/)(?:copyright|licen[cs]e|licensing)(?:-policy)?(?:\.html?)?/?$", re.IGNORECASE)


@dataclass
class ExtractedArticle:
    title: str | None = None
    text: str = ""
    extractor_tool: str = "builtin-plaintext"
    extractor_version: str = __version__
    metadata_tool: str = "builtin"
    authors: list[str] = field(default_factory=list)
    author_source: str | None = None
    declared_licenses: list[dict[str, Any]] = field(default_factory=list)
    canonical_url: str | None = None
    same_as: list[str] = field(default_factory=list)
    links: list[dict[str, str]] = field(default_factory=list)
    blockquotes: list[dict[str, Any]] = field(default_factory=list)
    embedded_media: list[dict[str, Any]] = field(default_factory=list)
    embedded_fonts: list[dict[str, Any]] = field(default_factory=list)
    referenced_fonts: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    failed: bool = False
    failure_reason: str | None = None


_JSONLD_MEDIA_TYPES = frozenset({
    "imageobject", "videoobject", "audioobject", "photograph",
    "mediaobject", "musicrecording", "visualartwork",
})
_JSONLD_PAGE_TYPES = frozenset({
    "article", "newsarticle", "blogposting", "webpage",
    "techarticle", "scholarlyarticle", "report", "book", "creativework",
})


def _normalize_license_label(raw: str) -> str:
    cleaned = raw.strip()
    lowered = cleaned.lower()
    if "禁止商业转载" in cleaned or "非商业性使用" in cleaned:
        return "NonCommercial"
    if "developer.mozilla.org" in lowered and "attrib_copyright_license" in lowered:
        return "CC-BY-SA-2.5"
    if "creativecommons.org/licenses/" in lowered:
        match = re.search(r"licenses/([a-z-]+)/(\d\.\d)", lowered)
        if match:
            return f"CC-{match.group(1).upper()}-{match.group(2)}"
    if "creativecommons.org/publicdomain/zero/" in lowered:
        return "CC0-1.0"
    if lowered.startswith("cc "):
        return cleaned.replace(" ", "-").upper()
    if re.sub(r"\s+", "", lowered) == "donotredistribute":
        return "All Rights Reserved"
    if re.sub(r"\s+", "", lowered) == "allrightsreserved" and lowered != "all rights reserved":
        return "All Rights Reserved"
    if cleaned == "未经授权禁止商用":
        return "NonCommercial"
    return cleaned


def _add_unique(target: list[str], value: str | None) -> None:
    if not value:
        return
    cleaned = value.strip()
    if cleaned and cleaned not in target:
        target.append(cleaned)


def _jsonld_type_tokens(node: dict[str, Any]) -> set[str]:
    raw_type = node.get("@type")
    entries = raw_type if isinstance(raw_type, list) else ([raw_type] if isinstance(raw_type, str) else [])
    tokens: set[str] = set()
    for entry in entries:
        if isinstance(entry, str) and entry.strip():
            tok = entry.strip().rsplit("/", 1)[-1].rsplit("#", 1)[-1].rsplit(":", 1)[-1].lower()
            if tok:
                tokens.add(tok)
    return tokens


def _walk_json_ld(node: Any, out: dict[str, Any]) -> None:
    if isinstance(node, list):
        for item in node:
            _walk_json_ld(item, out)
        return
    if not isinstance(node, dict):
        return
    if "@graph" in node:
        _walk_json_ld(node["@graph"], out)
    node_types = _jsonld_type_tokens(node)
    is_media_only = bool(node_types and (node_types & _JSONLD_MEDIA_TYPES) and not (node_types & _JSONLD_PAGE_TYPES))

    if is_media_only:
        lic = node.get("license")
        lic_entries = lic if isinstance(lic, list) else [lic]
        media_kind = (
            "video" if "videoobject" in node_types
            else ("audio" if ("audioobject" in node_types or "musicrecording" in node_types) else "image")
        )
        media_src = str(node.get("contentUrl") or node.get("url") or "").strip()
        for entry in lic_entries:
            val: str | None = None
            if isinstance(entry, str) and entry.strip():
                val = entry.strip()
            elif isinstance(entry, dict):
                raw_v = entry.get("url") or entry.get("name")
                if isinstance(raw_v, str) and raw_v.strip():
                    val = raw_v.strip()
            if val:
                out.setdefault("media_licenses", []).append({
                    "kind": media_kind,
                    "src": media_src,
                    "expression": _normalize_license_label(val),
                    "url": val if val.startswith("http") else None,
                    "scope": "json-ld-media",
                })
        return

    if not out.get("title"):
        for key in ("headline", "name"):
            if isinstance(node.get(key), str) and node[key].strip():
                out["title"] = node[key].strip()
                break
    for key in ("author", "creator", "copyrightHolder"):
        val = node.get(key)
        entries = val if isinstance(val, list) else [val]
        for entry in entries:
            if isinstance(entry, str):
                _add_unique(out["authors"], entry)
            elif isinstance(entry, dict) and isinstance(entry.get("name"), str):
                _add_unique(out["authors"], entry["name"])
    lic = node.get("license")
    lic_entries = lic if isinstance(lic, list) else [lic]
    for entry in lic_entries:
        if isinstance(entry, str) and entry.strip():
            out["licenses"].append({
                "expression": _normalize_license_label(entry),
                "url": entry if entry.startswith("http") else None,
                "scope": "json-ld",
            })
        elif isinstance(entry, dict):
            val = entry.get("url") or entry.get("name")
            if isinstance(val, str) and val.strip():
                out["licenses"].append({
                    "expression": _normalize_license_label(val),
                    "url": val if val.startswith("http") else None,
                    "scope": "json-ld",
                })
    for key in ("sameAs", "isBasedOn"):
        val = node.get(key)
        entries = val if isinstance(val, list) else [val]
        for entry in entries:
            if isinstance(entry, str) and entry.strip():
                _add_unique(out["same_as"], entry)
    for nested_key in ("image", "audio", "video", "associatedMedia", "thumbnail", "primaryImageOfPage"):
        nested_val = node.get(nested_key)
        if isinstance(nested_val, (dict, list)):
            _walk_json_ld(nested_val, out)


class _HtmlDomInspector(HTMLParser):
    SKIP_TAGS = {"script", "style", "noscript", "svg", "template"}
    CHROME_TAGS = {"nav", "header", "footer", "aside"}
    CHROME_ATTR_RE = re.compile(
        r"\b(?:mw-footer|mw-navigation|mw-panel|vector-header|vector-column|vector-page-toolbar|"
        r"navbox|catlinks|printfooter|site-footer|page-footer|mdn-footer|breadcrumb|toc|sidebar)\b",
        re.IGNORECASE,
    )
    FOOTER_ATTR_RE = re.compile(
        r"\b(?:mw-footer|site-footer|page-footer|mdn-footer|printfooter|footer)\b",
        re.IGNORECASE,
    )
    BLOCK_TAGS = {"p", "div", "article", "section", "h1", "h2", "h3", "h4", "h5", "h6", "li", "br", "blockquote", "figcaption"}

    def __init__(self, base_url: str | None = None) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title_parts: list[str] = []
        self.text_chunks: list[str] = []
        self.all_text_chunks: list[str] = []
        self.footer_text_chunks: list[str] = []
        self.authors: list[str] = []
        self.licenses: list[dict[str, Any]] = []
        self.media_licenses: list[dict[str, Any]] = []
        self.canonical_url: str | None = None
        self.same_as: list[str] = []
        self.links: list[dict[str, str]] = []
        self.blockquotes: list[dict[str, Any]] = []
        self.media: list[dict[str, Any]] = []

        self._skip_depth = 0
        self._tag_depths: dict[str, int] = {}
        self._chrome_stack: list[tuple[str, int]] = []
        self._footer_stack: list[tuple[str, int]] = []
        self._in_title = False
        self._in_json_ld = False
        self._json_ld_buf: list[str] = []
        self._in_a: dict[str, Any] | None = None
        self._in_blockquote: dict[str, Any] | None = None
        self._pending_quote: dict[str, Any] | None = None
        self._paragraph_text: list[str] | None = None
        self._paragraph_citation: str | None = None
        self._paragraph_link: str | None = None
        self._previous_paragraph_citation: str | None = None
        self._sup_text: list[str] | None = None
        self._in_figcaption = False
        self._figcaption_buf: list[str] = []
        self._figure_media_start: int | None = None
        self._current_media_tag: str | None = None

    def _resolve(self, url: str | None) -> str | None:
        if not url:
            return None
        cleaned = url.strip()
        if not cleaned or cleaned.startswith(("data:", "javascript:", "#")):
            return cleaned or None
        base = self.base_url or self.canonical_url
        try:
            urllib_parse.urlsplit(cleaned)
            return urllib_parse.urljoin(base, cleaned) if base else cleaned
        except ValueError:
            return None

    def _record_anchor_license(self, href: str, rel: str, label: str, in_footer: bool) -> None:
        explicit = "license" in rel.lower().split()
        url = urllib_parse.urlsplit(href)
        canonical = self.canonical_url or self.base_url or ""
        try:
            page = urllib_parse.urlsplit(canonical)
        except ValueError:
            page = urllib_parse.urlsplit("")
        cc_hosts = {"creativecommons.org", "www.creativecommons.org"}
        is_cc_license = url.hostname in cc_hosts and CC_LICENSE_PATH_RE.match(url.path)
        if is_cc_license and page.hostname in cc_hosts and CC_LICENSE_PATH_RE.match(page.path) and not in_footer:
            # A deed describes its subject license. Its footer gives the license on the site content.
            return
        is_mdn_policy = (
            url.hostname in {None, "developer.mozilla.org"}
            and url.path.lower().rstrip("/").endswith("/mdn/writing_guidelines/attrib_copyright_license")
        )
        has_license_label = bool(LICENSE_LINK_LABEL_RE.search(label))
        is_site_policy = (
            in_footer and has_license_label and url.hostname in {None, page.hostname}
            and LICENSE_POLICY_PATH_RE.search(url.path)
        )
        if explicit or is_mdn_policy or is_site_policy or (is_cc_license and (in_footer or has_license_label)):
            self.licenses.append({
                "expression": _normalize_license_label(href),
                "url": href if href.startswith(("http://", "https://")) or is_mdn_policy or is_site_policy else None,
                "scope": "a-rel-license" if explicit else "footer-license" if in_footer else "a-license-link",
            })

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if lower == "script" and "ld+json" in attr_map.get("type", "").lower():
            self._in_json_ld = True
            self._json_ld_buf = []
            self._skip_depth += 1
            return
        if lower in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return

        attr_id_class = f"{attr_map.get('id', '')} {attr_map.get('class', '')}"
        is_footer_elem = lower == "footer" or (
            lower in {"div", "section", "aside"} and bool(self.FOOTER_ATTR_RE.search(attr_id_class))
        )
        if lower in self.CHROME_TAGS or lower in {"div", "section", "ul", "ol"}:
            depth = self._tag_depths.get(lower, 0) + 1
            self._tag_depths[lower] = depth
            if lower in self.CHROME_TAGS or self.CHROME_ATTR_RE.search(attr_id_class):
                self._chrome_stack.append((lower, depth))
            if is_footer_elem:
                self._footer_stack.append((lower, depth))
                self._pending_quote = None
                self._previous_paragraph_citation = None
        if lower == "p" and self._in_blockquote is None:
            self._paragraph_text = []
            self._paragraph_link = self._paragraph_citation = None
        elif lower in self.BLOCK_TAGS - {"blockquote", "br"} and self._in_blockquote is None:
            self._pending_quote = None
            self._previous_paragraph_citation = None
        if lower == "sup":
            self._sup_text = []

        if lower == "title":
            self._in_title = True
        elif lower == "link":
            rels = {r.lower() for r in attr_map.get("rel", "").split()}
            href = self._resolve(attr_map.get("href"))
            if "canonical" in rels and href:
                self.canonical_url = href
            if "license" in rels and href:
                self.licenses.append({
                    "expression": _normalize_license_label(href),
                    "url": href if href.startswith("http") else None,
                    "scope": "page-rel-license",
                })
        elif lower == "meta":
            name = (attr_map.get("name") or attr_map.get("property") or "").lower()
            content = attr_map.get("content", "").strip()
            if content:
                if name in {
                    "author",
                    "article:author",
                    "dc.creator",
                    "dcterms.creator",
                    "citation_author",
                    "bepress_citation_author",
                    "parsely-author",
                    "sailthru.author",
                }:
                    _add_unique(self.authors, content)
                elif name in {"copyright", "dc.rights", "dcterms.rights", "license", "dcterms.license"}:
                    self.licenses.append({
                        "expression": _normalize_license_label(content),
                        "url": content if content.startswith("http") else None,
                        "scope": f"meta:{name}",
                    })
                elif name == "og:url" and not self.canonical_url:
                    self.canonical_url = content
        elif lower == "a":
            href = self._resolve(attr_map.get("href"))
            rel = attr_map.get("rel", "")
            self._in_a = {"href": href or "", "rel": rel, "text": [], "in_footer": bool(self._footer_stack)}
        elif lower == "blockquote":
            self._pending_quote = None
            self._in_blockquote = {
                "cite": self._resolve(attr_map.get("cite")) or self._previous_paragraph_citation,
                "chunks": [],
            }
            self._previous_paragraph_citation = None
        elif lower == "figure":
            self._figure_media_start = len(self.media)
        elif lower == "figcaption":
            self._in_figcaption = True
            self._figcaption_buf = []
        elif lower == "img":
            src = self._resolve(attr_map.get("src") or attr_map.get("data-src"))
            if src and not _is_page_chrome_image(src, attr_map, in_footer=bool(self._footer_stack)):
                self.media.append({
                    "kind": "image",
                    "src": src,
                    "alt": attr_map.get("alt", "").strip(),
                    "caption": "",
                    "container_path": f"dom:img[{len(self.media)}]",
                })
        elif lower in {"audio", "video"}:
            self._current_media_tag = lower
            src = self._resolve(attr_map.get("src"))
            if src:
                self.media.append({
                    "kind": lower,
                    "src": src,
                    "alt": "",
                    "caption": "",
                    "container_path": f"dom:{lower}[{len(self.media)}]",
                })
        elif lower == "source":
            src = self._resolve(attr_map.get("src"))
            media_kind = self._current_media_tag or ("audio" if attr_map.get("type", "").startswith("audio/") else "video")
            if src:
                self.media.append({
                    "kind": media_kind,
                    "src": src,
                    "alt": "",
                    "caption": "",
                    "container_path": f"dom:source[{len(self.media)}]",
                })

        if lower in self.BLOCK_TAGS and self._skip_depth == 0:
            self.all_text_chunks.append("\n")
            if self._footer_stack:
                self.footer_text_chunks.append("\n")
            if not self._chrome_stack:
                self.text_chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower == "script" and self._in_json_ld:
            self._in_json_ld = False
            self._skip_depth = max(0, self._skip_depth - 1)
            raw_json = "".join(self._json_ld_buf).strip()
            if raw_json:
                try:
                    parsed = json.loads(raw_json)
                    bag: dict[str, Any] = {"title": None, "authors": [], "licenses": [], "media_licenses": [], "same_as": []}
                    _walk_json_ld(parsed, bag)
                    if bag["title"] and not self.title_parts:
                        self.title_parts.append(bag["title"])
                    for author in bag["authors"]:
                        _add_unique(self.authors, author)
                    self.licenses.extend(bag["licenses"])
                    self.media_licenses.extend(bag["media_licenses"])
                    for item in bag["same_as"]:
                        _add_unique(self.same_as, item)
                except json.JSONDecodeError:
                    pass
            return

        if lower in self.SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth:
            return

        if lower == "title":
            self._in_title = False
        elif lower == "a" and self._in_a is not None:
            href = self._in_a["href"]
            if href:
                rel = self._in_a["rel"]
                label = "".join(self._in_a["text"]).strip()
                self.links.append({
                    "href": href,
                    "rel": rel,
                    "text": label[:200],
                })
                self._record_anchor_license(href, rel, label, self._in_a["in_footer"])
                footnote = bool(FOOTNOTE_LINK_RE.match(href) or FOOTNOTE_MARKER_RE.fullmatch(label))
                source_link = href.startswith(("http://", "https://", "//")) or not href.startswith(("#", "data:", "javascript:", "mailto:"))
                if self._in_blockquote is not None and (footnote or source_link):
                    self._in_blockquote["cite"] = self._in_blockquote["cite"] or href
                elif self._pending_quote is not None and (footnote or source_link):
                    self._pending_quote["cite"] = self._pending_quote["cite"] or href
                if self._paragraph_text is not None:
                    if footnote:
                        self._paragraph_citation = href
                    elif source_link:
                        self._paragraph_link = href
            self._in_a = None
        elif lower == "sup" and self._sup_text is not None:
            marker = "".join(self._sup_text).strip().strip("[]").strip()
            quote = self._in_blockquote if self._in_blockquote is not None else self._pending_quote
            if quote is not None and marker.isdecimal():
                quote["citation_marker"] = True
            self._sup_text = None
        elif lower == "blockquote" and self._in_blockquote is not None:
            quote_text = re.sub(r"\s+", " ", "".join(self._in_blockquote["chunks"])).strip()
            if quote_text:
                self._pending_quote = {
                    "text": quote_text,
                    "cite": self._in_blockquote["cite"],
                }
                if self._in_blockquote.get("citation_marker") or FOOTNOTE_MARKER_RE.search(quote_text):
                    self._pending_quote["citation_marker"] = True
                self.blockquotes.append(self._pending_quote)
            self._in_blockquote = None
        elif lower == "p" and self._paragraph_text is not None:
            paragraph = "".join(self._paragraph_text).strip()
            self._previous_paragraph_citation = self._paragraph_citation
            if not self._previous_paragraph_citation and paragraph.endswith((":", "：")):
                self._previous_paragraph_citation = self._paragraph_link
            self._paragraph_text = None
            self._pending_quote = None
        elif lower == "figcaption" and self._in_figcaption:
            self._in_figcaption = False
            caption = re.sub(r"\s+", " ", "".join(self._figcaption_buf)).strip()
            if caption and self._figure_media_start is not None:
                for idx in range(self._figure_media_start, len(self.media)):
                    self.media[idx]["caption"] = caption
        elif lower == "figure":
            self._figure_media_start = None
        elif lower in {"audio", "video"}:
            self._current_media_tag = None

        if lower in self._tag_depths and self._tag_depths[lower] > 0:
            cur_depth = self._tag_depths[lower]
            self._chrome_stack = [
                entry for entry in self._chrome_stack
                if not (entry[0] == lower and entry[1] >= cur_depth)
            ]
            self._footer_stack = [
                entry for entry in self._footer_stack
                if not (entry[0] == lower and entry[1] >= cur_depth)
            ]
            self._tag_depths[lower] = cur_depth - 1

        if lower in self.BLOCK_TAGS and self._skip_depth == 0:
            self.all_text_chunks.append("\n")
            if self._footer_stack:
                self.footer_text_chunks.append("\n")
            if not self._chrome_stack:
                self.text_chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_json_ld:
            self._json_ld_buf.append(data)
            return
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
        if self._in_a is not None:
            self._in_a["text"].append(data)
        if self._sup_text is not None:
            self._sup_text.append(data)
        if self._in_blockquote is not None:
            self._in_blockquote["chunks"].append(data)
        elif self._pending_quote is not None and self._sup_text is None and self._in_a is None and not ADJACENT_CITATION_LEAD_RE.fullmatch(data):
            if FOOTNOTE_MARKER_RE.fullmatch(data.strip()):
                self._pending_quote["citation_marker"] = True
            self._pending_quote = None
        if self._paragraph_text is not None:
            self._paragraph_text.append(data)
        elif self._in_blockquote is None and data.strip():
            self._previous_paragraph_citation = None
        if self._in_figcaption:
            self._figcaption_buf.append(data)
        if self._footer_stack:
            self.footer_text_chunks.append(data)
        self.all_text_chunks.append(data)
        if not self._chrome_stack and not self._in_title:
            self.text_chunks.append(data)


def _is_page_chrome_image(src: str, attrs: dict[str, str], *, in_footer: bool) -> bool:
    url = urllib_parse.urlsplit(src)
    path = url.path.lower()
    if path == "/static/images/icons/wikipedia.png" or path.startswith("/static/images/mobile/copyright/"):
        return True
    dimensions = [re.fullmatch(r"(\d{1,5})(?:px)?", attrs.get(key, "").strip()) for key in ("width", "height")]
    if all(dimension and int(dimension[1]) <= 1 for dimension in dimensions):
        return True
    if in_footer and (path.startswith("/static/images/footer/") or path == "/w/resources/assets/mediawiki_compact.svg"):
        return True
    if url.hostname in {"thumb.wikimedia.org", "upload.wikimedia.org"}:
        return bool(re.search(r"/(?:zh_conversion_icon|ambox_|edit-clear\.svg|oojs_ui_icon_)", path))
    return False


def _clean_text(raw: str) -> str:
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.replace("\r\n", "\n").splitlines()]
    collapsed: list[str] = []
    for line in lines:
        if line:
            collapsed.append(line)
        elif collapsed and collapsed[-1] != "":
            collapsed.append("")
    return "\n".join(collapsed).strip()


def _try_trafilatura(html_text: str, base_url: str | None) -> tuple[str | None, str | None]:
    try:
        mod = importlib.import_module("trafilatura")
        extracted = mod.extract(html_text, url=base_url, include_links=False, include_comments=False)
        version = getattr(mod, "__version__", None) or importlib_metadata.version("trafilatura")
        if isinstance(extracted, str) and extracted.strip():
            return _clean_text(extracted), str(version)
    except Exception:
        pass
    return None, None


def _try_extruct(html_text: str, base_url: str | None) -> tuple[dict[str, Any] | None, str | None]:
    try:
        mod = importlib.import_module("extruct")
        data = mod.extract(html_text, base_url=base_url or "", syntaxes=["json-ld", "microdata", "opengraph", "dublincore"])
        version = importlib_metadata.version("extruct")
        if isinstance(data, dict):
            return data, str(version)
    except Exception:
        pass
    return None, None


def _extract_html(path: Path, source_url: str | None) -> ExtractedArticle:
    raw_bytes = _read_bounded_bytes(path, MAX_ARTICLE_BYTES)
    html_text = raw_bytes.decode("utf-8", errors="replace")

    inspector = _HtmlDomInspector(base_url=source_url)
    inspector.feed(html_text)
    inspector.close()

    body_text = _clean_text("".join(inspector.text_chunks))
    if len(body_text) < 20:
        body_text = _clean_text("".join(inspector.all_text_chunks))

    result = ExtractedArticle(
        title="".join(inspector.title_parts).strip() or None,
        text=body_text,
        extractor_tool="builtin-html",
        extractor_version=__version__,
        metadata_tool="builtin-dom-jsonld",
        authors=list(inspector.authors),
        declared_licenses=list(inspector.licenses),
        canonical_url=inspector.canonical_url or source_url,
        same_as=list(inspector.same_as),
        links=list(inspector.links),
        blockquotes=list(inspector.blockquotes),
        embedded_media=list(inspector.media),
    )

    # Attach JSON-LD media-only object licenses to embedded_media without leaking onto page-level article license
    for ml in inspector.media_licenses:
        src = str(ml.get("src") or "").strip()
        attached = False
        if src:
            for m in result.embedded_media:
                if str(m.get("src") or "").strip() == src:
                    m["license"] = ml["expression"]
                    if ml.get("url"):
                        m["license_url"] = ml["url"]
                    attached = True
                    break
        if not attached:
            result.embedded_media.append({
                "kind": ml.get("kind") or "image",
                "src": src,
                "alt": "",
                "caption": "",
                "license": ml["expression"],
                "license_url": ml.get("url"),
                "container_path": f"jsonld:media[{len(result.embedded_media)}]",
            })

    # Prefer Trafilatura for main-body extraction if installed
    traf_text, traf_ver = _try_trafilatura(html_text, source_url)
    if traf_text:
        result.text = traf_text
        result.extractor_tool = "trafilatura"
        result.extractor_version = traf_ver or "installed"

    # Enrich structured declarations via Extruct if installed
    ext_data, ext_ver = _try_extruct(html_text, source_url or result.canonical_url)
    if ext_data:
        result.metadata_tool = f"extruct@{ext_ver}"
        for dc in ext_data.get("dublincore") or []:
            if not isinstance(dc, dict):
                continue
            for elem in dc.get("elements") or []:
                if not isinstance(elem, dict):
                    continue
                name = str(elem.get("name", "")).lower()
                content = str(elem.get("content", "")).strip()
                if name == "creator" and content:
                    _add_unique(result.authors, content)
                elif name == "rights" and content:
                    result.declared_licenses.append({
                        "expression": _normalize_license_label(content),
                        "url": content if content.startswith("http") else None,
                        "scope": "extruct:dublincore",
                    })

    # Visible HTML <footer> / footer-classed container license text (always scanned alongside structured metadata so conflicting footer restrictions survive!)
    footer_text = _clean_text("".join(inspector.footer_text_chunks))
    if footer_text:
        if PUBLIC_DOMAIN_NOTICE_RE.search(footer_text) and not any(
            item["expression"].lower() == "public-domain" for item in result.declared_licenses
        ):
            result.declared_licenses.append({
                "expression": "Public-Domain",
                "url": None,
                "scope": "html-footer-text",
            })
        for expr in _find_inline_license_expressions(footer_text[:2000]):
            if not any(item["expression"].lower() == expr.lower() for item in result.declared_licenses):
                result.declared_licenses.append({
                    "expression": expr,
                    "url": None,
                    "scope": "html-footer-text",
                })
    return result


def _extract_markdown_or_text(path: Path) -> ExtractedArticle:
    raw_text = _read_bounded_bytes(path, MAX_ARTICLE_BYTES).decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
    result = ExtractedArticle(
        extractor_tool="builtin-markdown" if path.suffix.lower() == ".md" else "builtin-plaintext",
        extractor_version=__version__,
        metadata_tool="builtin-frontmatter",
    )
    body = raw_text

    # Parse simple YAML frontmatter (key: value)
    if raw_text.startswith("---\n"):
        end_idx = raw_text.find("\n---\n", 4)
        if end_idx != -1:
            fm_text = raw_text[4:end_idx]
            body = raw_text[end_idx + 5:]
            for line in fm_text.splitlines():
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                k = key.strip().lower()
                v = value.strip().strip("\"'")
                if not v:
                    continue
                if k == "title" and not result.title:
                    result.title = v
                elif k in {"author", "authors", "creator"}:
                    _add_unique(result.authors, v)
                elif k in {"license", "copyright"}:
                    result.declared_licenses.append({
                        "expression": _normalize_license_label(v),
                        "url": v if v.startswith("http") else None,
                        "scope": f"frontmatter:{k}",
                    })
                elif k in {"canonical_url", "source", "source_url", "original_url"}:
                    if not result.canonical_url and v.startswith("http"):
                        result.canonical_url = v
                    _add_unique(result.same_as, v)

    if path.suffix.lower() in {".rst", ".txt"}:
        header_text = body.lstrip("\n").partition("\n\n")[0]
        header_text = re.sub(r"(?m)^:([A-Za-z][\w-]*):", r"\1:", header_text)
        headers = HeaderParser().parsestr(header_text)
        authors = [" ".join(value.split()) for value in headers.get_all("Author", [])]
        if authors:
            result.metadata_tool = "builtin-rfc822-headers"
            if not result.title and headers.get("Title"):
                result.title = " ".join(headers["Title"].split())
            for author in authors:
                if "<" in author:
                    for name, address in getaddresses([author]):
                        _add_unique(result.authors, name or address)
                else:
                    _add_unique(result.authors, author)
        if PUBLIC_DOMAIN_NOTICE_RE.search(body):
            result.declared_licenses.append({"expression": "Public-Domain", "url": None, "scope": "inline-text"})

    # Extract Markdown title, blockquotes, links, images
    quote_lines: list[str] = []
    plain_lines: list[str] = []
    for line in body.splitlines():
        stripped = line.strip()
        if not result.title and stripped.startswith("# "):
            result.title = stripped[2:].strip()
        if stripped.startswith(">"):
            quote_lines.append(stripped.lstrip(">").strip())
        else:
            if quote_lines:
                q_text = " ".join(q for q in quote_lines if q).strip()
                if q_text:
                    urls = URL_RE.findall(q_text)
                    result.blockquotes.append({"text": q_text, "cite": urls[0] if urls else None})
                quote_lines = []
        plain_lines.append(line)
    if quote_lines:
        q_text = " ".join(q for q in quote_lines if q).strip()
        if q_text:
            urls = URL_RE.findall(q_text)
            result.blockquotes.append({"text": q_text, "cite": urls[0] if urls else None})

    for match in MD_LINK_RE.finditer(body):
        result.links.append({"text": match.group(1).strip(), "href": match.group(2).strip(), "rel": ""})
    for idx, match in enumerate(MD_IMAGE_RE.finditer(body)):
        result.embedded_media.append({
            "kind": "image",
            "src": match.group(2).strip(),
            "alt": match.group(1).strip(),
            "caption": "",
            "container_path": f"md:img[{idx}]",
        })

    # Detect inline CC / license notices in prose
    for expr in _find_inline_license_expressions(body[:4000] + "\n" + body[-2000:]):
        if not any(item["expression"].lower() == expr.lower() for item in result.declared_licenses):
            result.declared_licenses.append({
                "expression": expr,
                "url": None,
                "scope": "inline-text",
            })

    # Strip Markdown image/link syntax softly for clean text similarity while keeping prose intact
    cleaned_body = MD_IMAGE_RE.sub(r"\1", "\n".join(plain_lines))
    cleaned_body = MD_LINK_RE.sub(r"\1", cleaned_body)
    result.text = _clean_text(cleaned_body)
    return result


def _extract_docx(path: Path, work_dir: Path | None) -> ExtractedArticle:
    result = ExtractedArticle(
        extractor_tool="builtin-docx",
        extractor_version=__version__,
        metadata_tool="builtin-docx-core",
    )
    try:
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_DOCX_MEMBERS:
                raise ValueError(f"DOCX archive exceeded max member count ({MAX_DOCX_MEMBERS})")
            names = [info.filename for info in infos]
            total_extracted = 0
            if "word/document.xml" in names:
                doc_bytes = _read_zip_member_bounded(archive, "word/document.xml", MAX_ARTICLE_BYTES)
                total_extracted += len(doc_bytes)
                root = ET.fromstring(doc_bytes)
                paragraphs: list[str] = []
                for para in root.iter():
                    if para.tag.endswith("}p") or para.tag == "p":
                        runs = [
                            node.text for node in para.iter()
                            if (node.tag.endswith("}t") or node.tag == "t") and node.text
                        ]
                        text_line = "".join(runs).strip()
                        if text_line:
                            paragraphs.append(text_line)
                result.text = "\n".join(paragraphs)
                if paragraphs and not result.title:
                    result.title = paragraphs[0][:120]
                for elem in root.iter():
                    if elem.tag.rsplit("}", 1)[-1] == "rFonts":
                        for ak, av in elem.attrib.items():
                            local_a = ak.rsplit("}", 1)[-1]
                            if local_a in {"ascii", "hAnsi", "eastAsia", "cs"} and av and not av.startswith("+"):
                                _add_unique(result.referenced_fonts, av.strip())

            docx_font_keys_by_rid: dict[str, str] = {}
            if "word/fontTable.xml" in names:
                ft_bytes = _read_zip_member_bounded(archive, "word/fontTable.xml", 1024 * 1024)
                total_extracted += len(ft_bytes)
                ft_root = ET.fromstring(ft_bytes)
                for elem in ft_root.iter():
                    local_el = elem.tag.rsplit("}", 1)[-1]
                    if local_el == "font":
                        for ak, av in elem.attrib.items():
                            if ak.rsplit("}", 1)[-1] == "name" and av and not av.startswith("+"):
                                _add_unique(result.referenced_fonts, av.strip())
                    elif local_el in {"embedRegular", "embedBold", "embedItalic", "embedBoldItalic"}:
                        rid_val = ""
                        fkey_val = ""
                        for ak, av in elem.attrib.items():
                            al = ak.rsplit("}", 1)[-1].lower()
                            if al == "id":
                                rid_val = av.strip()
                            elif al == "fontkey":
                                fkey_val = av.strip()
                        if rid_val and fkey_val:
                            docx_font_keys_by_rid[rid_val] = fkey_val

            docx_font_keys_by_member: dict[str, str] = {}
            if docx_font_keys_by_rid and "word/_rels/fontTable.xml.rels" in names:
                try:
                    frels_bytes = _read_zip_member_bounded(archive, "word/_rels/fontTable.xml.rels", 512 * 1024)
                    frels = ET.fromstring(frels_bytes)
                    for rel in frels:
                        rid = rel.attrib.get("Id", "").strip()
                        tgt = rel.attrib.get("Target", "").strip().lstrip("/")
                        if rid in docx_font_keys_by_rid and tgt:
                            member_norm = tgt if tgt.startswith("word/") else f"word/{tgt}"
                            docx_font_keys_by_member[member_norm] = docx_font_keys_by_rid[rid]
                except (ET.ParseError, ValueError):
                    pass

            if result.text:
                for expr in _find_inline_license_expressions(result.text[:6000] + "\n" + result.text[-2000:]):
                    if not any(d["expression"].lower() == expr.lower() for d in result.declared_licenses):
                        result.declared_licenses.append({"expression": expr, "url": None, "scope": "docx:inline-text"})

            if "docProps/core.xml" in names:
                core_bytes = _read_zip_member_bounded(archive, "docProps/core.xml", 1024 * 1024)
                total_extracted += len(core_bytes)
                core = ET.fromstring(core_bytes)
                for elem in core.iter():
                    local = elem.tag.rsplit("}", 1)[-1].lower()
                    val = (elem.text or "").strip()
                    if not val:
                        continue
                    if local == "title":
                        result.title = val
                    elif local in {"creator", "lastmodifiedby"}:
                        _add_unique(result.authors, val)
                    elif local == "rights":
                        result.declared_licenses.append({
                            "expression": _normalize_license_label(val),
                            "url": val if val.startswith("http") else None,
                            "scope": "docx:core-rights",
                        })

            if "word/_rels/document.xml.rels" in names:
                rels_bytes = _read_zip_member_bounded(archive, "word/_rels/document.xml.rels", 1024 * 1024)
                total_extracted += len(rels_bytes)
                rels = ET.fromstring(rels_bytes)
                for rel in rels:
                    target_mode = rel.attrib.get("TargetMode", "")
                    target = rel.attrib.get("Target", "")
                    if target_mode == "External" and target:
                        result.links.append({"href": target, "text": "", "rel": "docx-hyperlink"})

            media_entries = sorted(n for n in names if n.startswith("word/media/") and not n.endswith("/"))
            for member in media_entries:
                data = _read_zip_member_bounded(archive, member, MAX_DOCX_MEMBER_BYTES)
                total_extracted += len(data)
                if total_extracted > MAX_DOCX_TOTAL_BYTES:
                    raise ValueError(f"DOCX archive exceeded cumulative uncompressed limit ({MAX_DOCX_TOTAL_BYTES} bytes)")
                digest = "sha256:" + hashlib.sha256(data).hexdigest()
                member_path = Path(member)
                mime = guess_mime(member_path)
                media_kind = kind_for(member_path, mime)
                if media_kind not in {"image", "audio", "video"}:
                    media_kind = "image"
                extracted_file: str | None = None
                if work_dir is not None:
                    dest_dir = work_dir / "docx_media" / hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:12]
                    dest_dir.mkdir(parents=True, exist_ok=True)
                    member_slug = hashlib.sha256(member.encode("utf-8")).hexdigest()[:8]
                    safe_base = re.sub(r"[^A-Za-z0-9._-]", "_", member_path.name) or "media.bin"
                    dest = dest_dir / f"{member_slug}_{safe_base}"
                    dest.write_bytes(data)
                    extracted_file = str(dest)
                result.embedded_media.append({
                    "kind": media_kind,
                    "src": member,
                    "alt": "",
                    "caption": "",
                    "container_path": member,
                    "sha256": digest,
                    "size": len(data),
                    "mime": mime,
                    "local_extracted_path": extracted_file,
                })

            emb_fonts, total_extracted = extract_zip_embedded_fonts(
                archive,
                names,
                prefix="word/fonts/",
                doc_path=path,
                work_dir=work_dir,
                subdir_name="docx_fonts",
                total_extracted=total_extracted,
                font_keys_by_member=docx_font_keys_by_member,
            )
            result.embedded_fonts.extend(emb_fonts)
    except (zipfile.BadZipFile, ET.ParseError, OSError, ValueError) as exc:
        result.failed = True
        result.failure_reason = f"failed to parse DOCX archive: {exc}"
    return result


def _extract_via_docling(
    path: Path,
    work_dir: Path | None,
    *,
    network_allowed: bool = False,
) -> ExtractedArticle:
    binary = find_executable(["docling"], env_var="RIGHTS_PRECHECK_DOCLING")
    if not binary:
        return ExtractedArticle(
            extractor_tool="docling",
            extractor_version="missing",
            failed=True,
            failure_reason=(
                f"Cannot extract {path.suffix.lower()} document without Docling CLI "
                "(install via `uv tool install docling` or set RIGHTS_PRECHECK_DOCLING)"
            ),
        )
    doc_slug = hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:12]
    out_dir = (work_dir / "docling_out" / doc_slug) if work_dir is not None else path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    sub_env = dict(os.environ)
    if not network_allowed:
        sub_env["HF_HUB_OFFLINE"] = "1"
        sub_env["TRANSFORMERS_OFFLINE"] = "1"
        sub_env["HF_DATASETS_OFFLINE"] = "1"
        sub_env["NO_PROXY"] = "*"
        for proxy_var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            sub_env.pop(proxy_var, None)
    cmd = run_cli(
        [binary, "--to", "md", "--output", str(out_dir), str(path)],
        cwd=out_dir,
        timeout_seconds=300.0,
        env=sub_env,
    )
    if cmd.timed_out or cmd.returncode != 0:
        detail = (cmd.stderr or cmd.stdout).strip()[:300]
        return ExtractedArticle(
            extractor_tool="docling",
            extractor_version="external",
            failed=True,
            failure_reason=f"docling failed (exit {cmd.returncode}): {detail}",
        )
    md_candidate = out_dir / f"{path.stem}.md"
    if not md_candidate.is_file():
        candidates = sorted(out_dir.glob("*.md"))
        md_candidate = candidates[0] if len(candidates) == 1 else md_candidate
    if not md_candidate.is_file():
        return ExtractedArticle(
            extractor_tool="docling",
            extractor_version="external",
            failed=True,
            failure_reason="docling completed without generating a Markdown output file",
        )
    parsed = _extract_markdown_or_text(md_candidate)
    parsed.extractor_tool = "docling"
    parsed.extractor_version = "external"
    return parsed


def _dict_to_extracted_article(payload: dict[str, Any]) -> ExtractedArticle:
    return ExtractedArticle(
        title=payload.get("title"),
        text=str(payload.get("text") or ""),
        extractor_tool=str(payload.get("extractor_tool") or "builtin"),
        extractor_version=str(payload.get("extractor_version") or __version__),
        metadata_tool=str(payload.get("metadata_tool") or "builtin"),
        authors=list(payload.get("authors") or []),
        author_source=payload.get("author_source"),
        declared_licenses=list(payload.get("declared_licenses") or []),
        links=list(payload.get("links") or []),
        embedded_media=list(payload.get("embedded_media") or []),
        embedded_fonts=list(payload.get("embedded_fonts") or []),
        referenced_fonts=list(payload.get("referenced_fonts") or []),
        warnings=list(payload.get("warnings") or []),
        failed=bool(payload.get("failed")),
        failure_reason=payload.get("failure_reason"),
    )


def extract_article_document(
    path: Path,
    kind: str,
    *,
    source_url: str | None = None,
    work_dir: Path | None = None,
    network_allowed: bool = False,
) -> ExtractedArticle:
    ext = path.suffix.lower()
    if kind == "webpage" or ext in {".html", ".htm", ".xhtml"}:
        return _extract_html(path, source_url=source_url)
    if ext == ".docx":
        return _extract_docx(path, work_dir=work_dir)
    if ext == ".pptx":
        return _dict_to_extracted_article(
            extract_pptx_document(
                path,
                work_dir=work_dir,
                normalize_license=_normalize_license_label,
                find_inline_licenses=_find_inline_license_expressions,
            )
        )
    if ext == ".xlsx":
        return _dict_to_extracted_article(
            extract_xlsx_document(
                path,
                work_dir=work_dir,
                normalize_license=_normalize_license_label,
                find_inline_licenses=_find_inline_license_expressions,
            )
        )
    if ext == ".pdf":
        # Prefer Docling if installed; always fall back to lightweight offline pypdf/stdlib PDF extractor!
        if find_executable(["docling"], env_var="RIGHTS_PRECHECK_DOCLING"):
            docling_res = _extract_via_docling(path, work_dir=work_dir, network_allowed=network_allowed)
            if not docling_res.failed:
                # Supplement with lightweight font/XMP metadata scan from raw PDF
                pdf_meta = extract_pdf_document(
                    path,
                    work_dir=work_dir,
                    normalize_license=_normalize_license_label,
                    find_inline_licenses=_find_inline_license_expressions,
                )
                docling_res.referenced_fonts = list(pdf_meta.get("referenced_fonts") or [])
                for lic in pdf_meta.get("declared_licenses") or []:
                    if not any(d["expression"].lower() == lic["expression"].lower() for d in docling_res.declared_licenses):
                        docling_res.declared_licenses.append(lic)
                if len(docling_res.text.strip()) < 80 and str(pdf_meta.get("text") or "").strip():
                    docling_res.text = str(pdf_meta["text"])
                    for w in pdf_meta.get("warnings") or []:
                        if w not in docling_res.warnings:
                            docling_res.warnings.append(w)
                if not docling_res.authors and pdf_meta.get("authors"):
                    docling_res.authors.extend(pdf_meta["authors"])
                    docling_res.author_source = pdf_meta.get("author_source")
                if not docling_res.embedded_media and pdf_meta.get("embedded_media"):
                    docling_res.embedded_media.extend(pdf_meta["embedded_media"])
                if not docling_res.embedded_fonts and pdf_meta.get("embedded_fonts"):
                    docling_res.embedded_fonts.extend(pdf_meta["embedded_fonts"])
                return docling_res
        return _dict_to_extracted_article(
            extract_pdf_document(
                path,
                work_dir=work_dir,
                normalize_license=_normalize_license_label,
                find_inline_licenses=_find_inline_license_expressions,
            )
        )
    if kind == "document":
        return _extract_via_docling(path, work_dir=work_dir, network_allowed=network_allowed)
    return _extract_markdown_or_text(path)


def extract_salient_sentences(text: str, *, max_sentences: int = 8) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for match in SENTENCE_SPLIT_RE.finditer(text):
        raw_sentence = match.group(0)
        sentence = raw_sentence.strip()
        if not sentence:
            continue
        if URL_RE.fullmatch(sentence):
            continue
        cjk_count = sum("\u4e00" <= ch <= "\u9fff" for ch in sentence)
        latin_words = re.findall(r"[A-Za-z0-9]{2,}", sentence)
        if cjk_count < 14 and len(latin_words) < 7:
            continue
        if len(sentence) > 320:
            sentence = sentence[:320]
        # Simple informativeness score: unique chars / length weighted by length
        unique_ratio = len(set(sentence)) / max(1, len(sentence))
        score = round(unique_ratio * min(len(sentence), 120), 2)
        start = match.start() + (len(raw_sentence) - len(raw_sentence.lstrip()))
        end = start + len(sentence)
        candidates.append({
            "text": sentence,
            "text_start": start,
            "text_end": end,
            "language_hint": "zh" if cjk_count >= 6 else "en_or_other",
            "salience_score": score,
        })
    candidates.sort(key=lambda entry: (-entry["salience_score"], entry["text_start"]))
    selected = candidates[:max_sentences]
    selected.sort(key=lambda entry: entry["text_start"])
    return selected


class ArticleInspectionDetector(Detector):
    """Extracts article content, structured rights declarations, citations, and embedded media assets."""

    def __init__(self) -> None:
        super().__init__(
            detector_id="article_inspect",
            version=__version__,
            supported_kinds={"text", "webpage", "document"},
            scope="workspace",
            requires_network=False,
            context_sensitive=False,
            config={"commercial_catalog_fingerprint": commercial_catalog_fingerprint()},
            rules_version="article-rules-2026-12-v11",
        )

    def check_available(self) -> AvailabilityResult:
        return AvailabilityResult(
            available=True,
            reason="Built-in HTML/Markdown/DOCX extractor with optional Trafilatura/Extruct/Docling enrichment",
            detected_version=__version__,
        )

    def components(self) -> list[ComponentRecord]:
        records = [
            ComponentRecord(
                name="rights-precheck-article-inspector",
                version=__version__,
                role="detector",
                code_license="project-internal",
                commercial_status="verified",
                notes="标准库 DOM/JSON-LD/Markdown/DOCX 提取与引用声明核查",
            )
        ]
        for pkg_name, lic in (("trafilatura", "Apache-2.0"), ("extruct", "BSD-3-Clause")):
            try:
                ver = importlib_metadata.version(pkg_name)
                records.append(ComponentRecord(
                    name=pkg_name,
                    version=ver,
                    role="tool",
                    code_license=lic,
                    commercial_status="verified",
                ))
            except importlib_metadata.PackageNotFoundError:
                pass
        return records

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        derived_assets: list[dict[str, Any]] = []
        raw_articles: list[dict[str, Any]] = []
        failed_asset_ids: list[str] = []
        article_errors: list[dict[str, Any]] = []

        for item in items:
            asset = item.asset
            extracted = extract_article_document(
                item.absolute_path,
                asset.kind,
                source_url=asset.source_url,
                work_dir=run_ctx.derived_dir or run_ctx.work_dir,
                network_allowed=run_ctx.network_allowed,
            )
            salient = extract_salient_sentences(extracted.text) if not extracted.failed else []

            raw_articles.append({
                "asset_id": asset.asset_id,
                "path": asset.path,
                "source_url": asset.source_url,
                "title": extracted.title,
                "extractor_tool": extracted.extractor_tool,
                "extractor_version": extracted.extractor_version,
                "metadata_tool": extracted.metadata_tool,
                "text_length": len(extracted.text),
                "authors": extracted.authors,
                "declared_licenses": extracted.declared_licenses,
                "canonical_url": extracted.canonical_url,
                "same_as": extracted.same_as,
                "link_count": len(extracted.links),
                "blockquote_count": len(extracted.blockquotes),
                "embedded_media_count": len(extracted.embedded_media),
                "salient_sentences": salient,
                "failed": extracted.failed,
                "failure_reason": extracted.failure_reason,
            })

            if extracted.failed:
                failed_asset_ids.append(asset.asset_id)
                article_errors.append({
                    "code": "article_extraction_failed",
                    "path": asset.path,
                    "message": extracted.failure_reason or "文档正文提取失败",
                    "retryable": True,
                })
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "article_extraction",
                    "status": "not_detectable",
                    "risk": "not_assessable",
                    "_skip_policy": True,
                    "evidence": {"failure_reason": extracted.failure_reason},
                    "missing_evidence": [extracted.failure_reason or "文档正文提取失败"],
                    "recommendations": ["安装 Docling CLI（`uv tool install docling`）或转换为 Markdown/DOCX 后重新预检"],
                })
                continue

            # 1. Emit derived embedded media assets (images / audio / video) into unified inventory
            for idx, media in enumerate(extracted.embedded_media):
                src = str(media.get("src", "") or "").strip()
                container_path = media.get("container_path") or f"embedded[{idx}]"
                media_kind = media.get("kind", "image")
                resolved_local_extracted: str | None = media.get("local_extracted_path")
                if media.get("sha256"):
                    cid = media["sha256"]
                    size = int(media.get("size", 0))
                    mime = media.get("mime") or guess_mime(Path(src))
                    src_url = None
                else:
                    # Strictly resolve local relative media paths ONLY in directory-scan mode inside run_ctx.input_root.
                    # Decode BEFORE lexical checks so %5C%5C (encoded UNC) NEVER touches exists()/stat()/SMB!
                    local_candidate: Path | None = None
                    if src and not run_ctx.input_is_file:
                        raw_clean = src.split("#", 1)[0].split("?", 1)[0]
                        decoded_src = urllib_parse.unquote(raw_clean).strip()
                        lowered_dec = decoded_src.lower()
                        is_remote_or_device = (
                            not decoded_src
                            or lowered_dec.startswith(("http://", "https://", "data:", "file:", "ftp:", "//", "\\\\"))
                            or decoded_src.startswith(("/", "\\"))
                            or (len(decoded_src) >= 2 and decoded_src[1] == ":")
                            or "\x00" in decoded_src
                        )
                        if not is_remote_or_device:
                            rel_parts = Path(decoded_src.replace("\\", "/")).parts
                            if rel_parts and ".." not in rel_parts and not Path(decoded_src).is_absolute():
                                probe = item.absolute_path.parent / Path(*rel_parts)
                                # Verify safe containment BEFORE checking exists/is_file
                                if is_safe_child_path(probe, run_ctx.input_root) and probe.is_file():
                                    local_candidate = probe.resolve()
                    if local_candidate is not None:
                        cid = "sha256:" + sha256_file(local_candidate)
                        size = local_candidate.stat().st_size
                        mime = guess_mime(local_candidate)
                        src_url = None
                        resolved_local_extracted = str(local_candidate)
                    else:
                        # Un-downloaded external URL or unresolved reference: NEVER fake a file SHA-256
                        cid = "urlref:" + hashlib.sha256(f"ref:{src}".encode("utf-8")).hexdigest()
                        size = 0
                        mime = guess_mime(Path(urllib_parse.urlparse(src).path or "media.bin"))
                        src_url = src if src.startswith(("http://", "https://")) else None

                child_path = f"{asset.path}#{container_path}"
                child_id = make_asset_id(child_path, container_path, cid)
                derived_assets.append({
                    "asset_id": child_id,
                    "content_id": cid,
                    "kind": media_kind,
                    "path": child_path,
                    "source_path": asset.path,
                    "source_url": src_url,
                    "container_path": container_path,
                    "parent_asset_id": asset.asset_id,
                    "mime": mime,
                    "size": size,
                    "metadata": {
                        "embedded_src": src,
                        "alt": media.get("alt", ""),
                        "caption": media.get("caption", ""),
                        "local_extracted_path": resolved_local_extracted,
                    },
                    "extraction": {
                        "tool": extracted.extractor_tool,
                        "version": extracted.extractor_version,
                        "parameters": {},
                        "warnings": [],
                    },
                    "coverage": "out_of_scope",
                })

            # 1b. Emit extracted embedded font binaries (PDF /FontFile2|/FontFile3, DOCX word/fonts, PPTX ppt/fonts)
            # into unified inventory with kind="font" so downstream font_inspect verifies SFNT name tables & SHA-256!
            for f_idx, emb_font in enumerate(extracted.embedded_fonts):
                f_local = emb_font.get("local_extracted_path")
                f_cid = emb_font.get("sha256")
                if not f_local or not f_cid:
                    continue
                f_cpath = emb_font.get("container_path") or f"embedded_font[{f_idx}]"
                f_child_path = f"{asset.path}#{f_cpath}"
                f_child_id = make_asset_id(f_child_path, f_cpath, f_cid)
                derived_assets.append({
                    "asset_id": f_child_id,
                    "content_id": f_cid,
                    "kind": "font",
                    "path": f_child_path,
                    "source_path": asset.path,
                    "source_url": None,
                    "container_path": f_cpath,
                    "parent_asset_id": asset.asset_id,
                    "mime": emb_font.get("mime") or "font/ttf",
                    "size": int(emb_font.get("size", 0)),
                    "metadata": {
                        "local_extracted_path": f_local,
                        "embedded_in_document": True,
                        "font_name": emb_font.get("font_name"),
                        "base_font": emb_font.get("base_font"),
                        "page_num": emb_font.get("page_num"),
                        "pdf_object_ref": emb_font.get("pdf_object_ref"),
                        "pdf_stream_key": emb_font.get("pdf_stream_key"),
                        "pdf_font_subtype": emb_font.get("pdf_font_subtype"),
                        "subset_embedded": bool(emb_font.get("subset_embedded")),
                        "deobfuscated_odttf": bool(emb_font.get("deobfuscated_odttf")),
                        "eot_unwrapped": bool(emb_font.get("eot_unwrapped")),
                        "eot_compressed": bool(emb_font.get("eot_compressed")),
                    },
                    "extraction": {
                        "tool": extracted.extractor_tool,
                        "version": extracted.extractor_version,
                        "parameters": {"embedded_font_binary": True},
                        "warnings": [],
                    },
                    "coverage": "out_of_scope",
                })

            if extracted.embedded_media:
                media_licenses = [
                    {
                        "kind": m.get("kind") or "image",
                        "src": m.get("src") or "",
                        "license": m.get("license"),
                        "license_url": m.get("license_url"),
                    }
                    for m in extracted.embedded_media
                    if isinstance(m.get("license"), str) and m.get("license").strip()
                ]
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "article_embedded_media_inventory",
                    "status": "needs_information",
                    "risk": "needs_evidence",
                    "_skip_policy": True,
                    "evidence": {
                        "embedded_media_count": len(extracted.embedded_media),
                        "samples": [m.get("src", "") for m in extracted.embedded_media[:10]],
                        **({"media_licenses": media_licenses[:10]} if media_licenses else {}),
                    },
                    "missing_evidence": [
                        f"文章内包含 {len(extracted.embedded_media)} 个内嵌图片/音视频引用，页面级许可不自动覆盖内嵌第三方素材"
                    ],
                    "recommendations": ["核实每张配图与音视频的独立来源与授权凭证；后续可交由图片/音频/视频检测器进一步核验"],
                })

            if extracted.referenced_fonts or extracted.embedded_fonts:
                all_ref_names = list(extracted.referenced_fonts)
                for ef in extracted.embedded_fonts:
                    ef_name = str(ef.get("base_font") or ef.get("font_name") or "").strip()
                    if ef_name and ef_name not in all_ref_names:
                        all_ref_names.append(ef_name)
                comm_fonts, other_fonts = classify_document_fonts(all_ref_names)
                emb_refs = [
                    {
                        k: v
                        for k, v in (
                            ("font_name", ef.get("font_name")),
                            ("base_font", ef.get("base_font")),
                            ("page_num", ef.get("page_num")),
                            ("pdf_object_ref", ef.get("pdf_object_ref")),
                            ("pdf_stream_key", ef.get("pdf_stream_key")),
                            ("container_path", ef.get("container_path")),
                            ("subset_embedded", ef.get("subset_embedded")),
                        )
                        if v is not None
                    }
                    for ef in extracted.embedded_fonts[:30]
                ]
                font_ev: dict[str, Any] = {
                    "commercial_risk_fonts": comm_fonts[:30],
                    "commercial_catalog_matches": [
                        match for name in comm_fonts[:30] if (match := lookup_commercial_font(name))
                    ],
                    "other_fonts": other_fonts[:30],
                    "total_referenced_fonts": len(comm_fonts) + len(other_fonts),
                    "embedded_font_binary_count": len(extracted.embedded_fonts),
                    **({"embedded_font_refs": emb_refs} if emb_refs else {}),
                }
                if comm_fonts:
                    findings_by_asset.setdefault(asset.asset_id, []).append({
                        "method": "document_embedded_font_reference",
                        "status": "needs_information",
                        "risk": "medium",
                        "_skip_policy": True,
                        "evidence": font_ev,
                        "missing_evidence": [
                            f"文档内引用或嵌入了疑似商业/系统受限字库（{', '.join(comm_fonts[:8])}），对外商用分发须确认对应字库商业授权"
                        ],
                        "recommendations": [
                            "核实文档所引用商业字体的正式商业授权，或将文档正文与母版统一替换为已审核开放字体（如 Noto Sans CJK / 思源黑体 / SIL OFL 1.1 字体）"
                        ],
                    })
                else:
                    findings_by_asset.setdefault(asset.asset_id, []).append({
                        "method": "document_embedded_font_reference",
                        "status": "needs_information",
                        "risk": "low",
                        "_skip_policy": True,
                        "evidence": font_ev,
                        "missing_evidence": [
                            f"文档共引用 {len(other_fonts)} 种字体（未命中常见商业字库黑名单，其中提取内嵌字体二进制 {len(extracted.embedded_fonts)} 个），对外商用仍需核实来源许可"
                        ],
                        "recommendations": [
                            "结合下游 font_inspect 对提取的内嵌字体二进制核查实际许可来源，或替换为已核验白名单开放字体"
                        ],
                    })

            # 2. License declarations (prefer authoritative page-level scopes over incidental body anchor links)
            authoritative_entries = [
                entry for entry in extracted.declared_licenses
                if entry.get("expression") and entry.get("scope") != "a-license-link"
            ]
            referenced_body_entries = [
                entry for entry in extracted.declared_licenses
                if entry.get("expression") and entry.get("scope") == "a-license-link"
            ]
            effective_entries = authoritative_entries if authoritative_entries else referenced_body_entries
            distinct_exprs = list(dict.fromkeys(entry["expression"] for entry in effective_entries if entry.get("expression")))
            if distinct_exprs:
                has_conflict = False
                for i in range(len(distinct_exprs)):
                    for j in range(i + 1, len(distinct_exprs)):
                        if not expressions_compatible_for_conflict(distinct_exprs[i], distinct_exprs[j]):
                            has_conflict = True
                            break
                    if has_conflict:
                        break
                primary = distinct_exprs[0] if not has_conflict else " AND ".join(distinct_exprs)
                first_url = next((e.get("url") for e in effective_entries if e.get("url")), None)
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "article_license_declaration",
                    "candidate": {
                        "title": extracted.title,
                        "author": extracted.authors[0] if extracted.authors else None,
                        "version": None,
                        "source_url": extracted.canonical_url or asset.source_url,
                        "landing_page": extracted.canonical_url or asset.source_url,
                    },
                    "license": {
                        "declared": primary,
                        "detected": None,
                        "concluded": None,
                        "license_url": first_url,
                        "conditions": [],
                        "scope_checked": False,
                    },
                    "evidence": {
                        "raw_score": None,
                        "calibrated_confidence": None,
                        "declarations": effective_entries,
                        **(
                            {"referenced_body_licenses": referenced_body_entries[:10]}
                            if authoritative_entries and referenced_body_entries
                            else {}
                        ),
                        "license_conflict": has_conflict,
                        "extractor_tool": extracted.extractor_tool,
                        "metadata_tool": extracted.metadata_tool,
                        "authors": extracted.authors,
                        "author_source": extracted.author_source or ("metadata" if extracted.authors else None),
                        "author_extraction_status": "extracted" if extracted.authors else "not_found",
                        "salient_sentences": salient[:5],
                    },
                    "coverage": {
                        "database": extracted.metadata_tool,
                        "limitations": [
                            "结构化或文本声明仅说明页面/文档宣称了什么，不自动证明声明真实有效，也不覆盖内嵌第三方素材"
                        ],
                    },
                })
            elif (
                len(extracted.text) >= 80
                or (
                    Path(asset.path).suffix.lower() in {".docx", ".pptx", ".xlsx", ".pdf"}
                    and (bool(extracted.text.strip()) or bool(extracted.referenced_fonts) or bool(extracted.embedded_media))
                )
                or (asset.parent_asset_id is not None and len(extracted.text.strip()) >= 12)
            ):
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "article_missing_declaration",
                    "status": "needs_information",
                    "risk": "needs_evidence",
                    "_skip_policy": True,
                    "candidate": {
                        "title": extracted.title,
                        "author": extracted.authors[0] if extracted.authors else None,
                        "version": None,
                        "source_url": extracted.canonical_url or asset.source_url,
                        "landing_page": extracted.canonical_url or asset.source_url,
                    },
                    "evidence": {
                        "raw_score": None,
                        "calibrated_confidence": None,
                        "authors": extracted.authors,
                        "author_source": extracted.author_source or ("metadata" if extracted.authors else None),
                        "author_extraction_status": "extracted" if extracted.authors else "not_found",
                        "citation_status": "attribution_without_license" if extracted.authors else "no_declaration_found",
                        "salient_sentences": salient[:5],
                    },
                    "missing_evidence": ["文章未发现明确的开放许可声明（如 CC 协议或版权授权说明）"],
                    "recommendations": ["确认文章为原创、已获书面授权或补充明确的来源链接与许可协议"],
                })

            # 3. Citation & repost attribution checks
            unlinked_quotes = [
                q for q in extracted.blockquotes
                if len(q["text"]) >= 40 and not (q.get("cite") or q.get("citation_marker"))
            ]
            has_repost_hint = bool(REPOST_HINT_RE.search(extracted.text))
            external_links = [
                lnk["href"] for lnk in extracted.links
                if lnk.get("href", "").startswith(("http://", "https://"))
            ]
            if unlinked_quotes:
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "article_citation_check",
                    "status": "needs_information",
                    "risk": "medium",
                    "_skip_policy": True,
                    "evidence": {
                        "citation_status": "quote_without_source_link",
                        "unlinked_quotes": [q["text"][:160] for q in unlinked_quotes[:5]],
                        "salient_sentences": salient[:5],
                    },
                    "missing_evidence": [f"发现 {len(unlinked_quotes)} 处较长引文块未附带明确的出处链接（cite/URL）"],
                    "recommendations": ["为每处引用补充原文标题、作者、来源 URL 与引用范围说明"],
                })
            elif has_repost_hint and not external_links and not extracted.same_as:
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "article_citation_check",
                    "status": "needs_information",
                    "risk": "medium",
                    "_skip_policy": True,
                    "evidence": {
                        "citation_status": "attribution_without_link",
                        "salient_sentences": salient[:5],
                    },
                    "missing_evidence": ["正文包含转载或来源提示，但未发现指向原文的可追溯 URL 链接"],
                    "recommendations": ["补充原文链接并确认已取得原权利人转载授权"],
                })

        return WorkspaceDetectorResult(
            raw={"articles": raw_articles},
            findings_by_asset=findings_by_asset,
            derived_assets=derived_assets,
            failed_asset_ids=sorted(set(failed_asset_ids)),
            errors=article_errors,
        )

    def evaluate_with_context(
        self,
        result: WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> WorkspaceDetectorResult:
        evaluated_map: dict[str, list[dict[str, Any]]] = {}
        for asset_key, templates in result.findings_by_asset.items():
            out_list: list[dict[str, Any]] = []
            for template in templates:
                tpl = deepcopy(template)
                if tpl.get("method") == "article_embedded_media_inventory":
                    media_lics = tpl.get("evidence", {}).get("media_licenses") or []
                    conflict_media: list[str] = []
                    conflict_reasons: set[str] = set()
                    for ml in media_lics:
                        if not isinstance(ml, dict) or not ml.get("license"):
                            continue
                        m_state, m_reasons = evaluate_expression_usage_restrictions(str(ml["license"]), usage)
                        if m_state == "conflict":
                            src_lbl = ml.get("src") or ml.get("kind") or "embedded_media"
                            conflict_media.append(f"{src_lbl} ({ml['license']})")
                            conflict_reasons.update(m_reasons)
                    if conflict_media:
                        tpl["risk"] = "high"
                        lic_block = dict(tpl.get("license") or {})
                        lic_block["conditions"] = sorted(
                            set(lic_block.get("conditions") or [])
                            | conflict_reasons
                            | {"embedded_media_license_conflict"}
                        )
                        tpl["license"] = lic_block
                        tpl["missing_evidence"] = [
                            f"文章内嵌媒体声明的许可与当前使用场景冲突：{'; '.join(conflict_media[:5])}（页面正文许可不覆盖内嵌媒体限制）",
                            *list(tpl.get("missing_evidence") or []),
                        ]
                        tpl["recommendations"] = [
                            "移除或替换存在非商用/禁止演绎冲突的内嵌配图或媒体，或向对应媒体权利人另行取得书面授权",
                            *list(tpl.get("recommendations") or []),
                        ]
                out_list.append(normalize_license_fields(tpl, usage, source_kind="article_declaration"))
            evaluated_map[asset_key] = out_list
        return WorkspaceDetectorResult(
            raw=result.raw,
            findings_by_asset=evaluated_map,
            derived_assets=result.derived_assets,
            failed_asset_ids=result.failed_asset_ids,
            errors=result.errors,
            warnings=result.warnings,
        )
