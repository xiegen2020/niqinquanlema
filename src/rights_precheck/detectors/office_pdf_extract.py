from __future__ import annotations

import hashlib
import importlib
from importlib import metadata as importlib_metadata
from pathlib import Path
import re
from typing import Any
import xml.etree.ElementTree as ET
import zipfile
import zlib

from .. import __version__
from ..inventory import guess_mime, kind_for

MAX_ARCHIVE_MEMBERS = 400
MAX_MEMBER_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 60 * 1024 * 1024
MAX_PDF_BYTES = 16 * 1024 * 1024
MAX_PDF_PAGES = 60
MAX_PDF_IMAGES = 24

_XMP_BLOCK_RE = re.compile(rb"<x:xmpmeta\b.*?</x:xmpmeta>|<rdf:RDF\b.*?</rdf:RDF>", re.DOTALL | re.IGNORECASE)
_PDF_BASEFONT_RE = re.compile(rb"/BaseFont\s*/([A-Za-z0-9_+.-]{2,120})")
_PDF_INFO_LITERAL_RE = re.compile(
    rb"/(Title|Author|Subject|Creator|Producer|Rights)\s*\(([^()\\]*(?:\\.[^()\\]*)*)\)",
)
_PDF_INFO_HEX_RE = re.compile(
    rb"/(Title|Author|Subject|Creator|Producer|Rights)\s*<([0-9A-Fa-f\s]{4,4096})>",
)
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_PDF_TJ_STR_RE = re.compile(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj")
_PDF_TJ_ARR_RE = re.compile(rb"\[(.*?)\]\s*TJ", re.DOTALL)
_PDF_PAREN_STR_RE = re.compile(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)")
_SLIDE_NUM_RE = re.compile(r"(\d+)")

COMMERCIAL_DOCUMENT_FONT_RE = re.compile(
    r"(?:^|\b)(?:"
    r"microsoft\s+yahei|微软雅黑|simhei|simsun|nsimsun|fangsong|kaiti|dengxian|等线|"
    r"stsong|stkaiti|stfangsong|stzhongsong|stxinwei|stxingkai|stxihei|华文|"
    r"fzlth|fzltzh|fzss|fzht|fzkt|方正|founder|"
    r"hyqihei|hyzh|汉仪|hanyi|"
    r"pingfang|苹方|sf\s*pro|san\s*francisco|"
    r"helvetica|arial|times\s+new\s+roman|calibri|cambria|consolas|segoe\s+ui|georgia|verdana|tahoma|"
    r"monotype|linotype|din\s+pro|avenir|gotham|proxima\s+nova|futura|frutiger|myriad|minion|"
    r"造字工房|字魂|文鼎|汉鼎|锐字|叶根友|禹卫|腾祥|经典"
    r")",
    re.IGNORECASE,
)


def classify_document_fonts(font_names: list[str]) -> tuple[list[str], list[str]]:
    """Split referenced font names into (commercial_risk_fonts, other_fonts)."""
    commercial: list[str] = []
    other: list[str] = []
    seen: set[str] = set()
    for raw in font_names:
        cleaned = raw.strip()
        if not cleaned or cleaned.startswith("+"):
            continue
        # Strip 6-uppercase-letter PDF subset prefix e.g. ABCDEF+MicrosoftYaHei -> MicrosoftYaHei
        cleaned = re.sub(r"^[A-Z]{6}\+", "", cleaned)
        low = cleaned.lower()
        if low in seen:
            continue
        seen.add(low)
        if COMMERCIAL_DOCUMENT_FONT_RE.search(cleaned):
            commercial.append(cleaned)
        else:
            other.append(cleaned)
    return commercial, other


def _read_zip_member(archive: zipfile.ZipFile, member: str, limit: int = MAX_MEMBER_BYTES) -> bytes:
    with archive.open(member, "r") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"ZIP member '{member}' exceeded limit ({limit} bytes)")
    return data


def _extract_core_props(
    archive: zipfile.ZipFile,
    names: list[str],
    scope_prefix: str,
    normalize_license: Any,
) -> tuple[str | None, list[str], list[dict[str, Any]], int]:
    title: str | None = None
    authors: list[str] = []
    licenses: list[dict[str, Any]] = []
    consumed = 0
    if "docProps/core.xml" not in names:
        return title, authors, licenses, consumed
    core_bytes = _read_zip_member(archive, "docProps/core.xml", 1024 * 1024)
    consumed += len(core_bytes)
    core = ET.fromstring(core_bytes)
    for elem in core.iter():
        local = elem.tag.rsplit("}", 1)[-1].lower()
        val = (elem.text or "").strip()
        if not val:
            continue
        if local == "title" and not title:
            title = val
        elif local in {"creator", "lastmodifiedby"} and val not in authors:
            authors.append(val)
        elif local == "rights":
            licenses.append({
                "expression": normalize_license(val),
                "url": val if val.startswith("http") else None,
                "scope": f"{scope_prefix}:core-rights",
            })
    return title, authors, licenses, consumed


def _extract_zip_media(
    archive: zipfile.ZipFile,
    names: list[str],
    prefix: str,
    doc_path: Path,
    work_dir: Path | None,
    subdir_name: str,
    total_extracted: int,
) -> tuple[list[dict[str, Any]], int]:
    media_out: list[dict[str, Any]] = []
    members = sorted(n for n in names if n.startswith(prefix) and not n.endswith("/"))
    for member in members:
        data = _read_zip_member(archive, member, MAX_MEMBER_BYTES)
        total_extracted += len(data)
        if total_extracted > MAX_TOTAL_BYTES:
            raise ValueError(f"archive exceeded cumulative uncompressed limit ({MAX_TOTAL_BYTES} bytes)")
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        member_path = Path(member)
        mime = guess_mime(member_path)
        media_kind = kind_for(member_path, mime)
        if media_kind not in {"image", "audio", "video"}:
            media_kind = "image"
        extracted_file: str | None = None
        if work_dir is not None:
            dest_dir = work_dir / subdir_name / hashlib.sha256(str(doc_path).encode("utf-8")).hexdigest()[:12]
            dest_dir.mkdir(parents=True, exist_ok=True)
            slug = hashlib.sha256(member.encode("utf-8")).hexdigest()[:8]
            safe_base = re.sub(r"[^A-Za-z0-9._-]", "_", member_path.name) or "media.bin"
            dest = dest_dir / f"{slug}_{safe_base}"
            dest.write_bytes(data)
            extracted_file = str(dest)
        media_out.append({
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
    return media_out, total_extracted


def _slide_sort_key(name: str) -> tuple[int, str]:
    m = _SLIDE_NUM_RE.search(Path(name).stem)
    return (int(m.group(1)) if m else 999999, name)


def extract_pptx_document(
    path: Path,
    work_dir: Path | None,
    *,
    normalize_license: Any,
    find_inline_licenses: Any,
) -> dict[str, Any]:
    """Zero-dependency pure-stdlib PPTX extractor: slides, notes, links, embedded media, and font references."""
    out: dict[str, Any] = {
        "title": None,
        "text": "",
        "extractor_tool": "builtin-pptx",
        "extractor_version": __version__,
        "metadata_tool": "builtin-pptx-core",
        "authors": [],
        "declared_licenses": [],
        "links": [],
        "embedded_media": [],
        "referenced_fonts": [],
        "warnings": [],
        "failed": False,
        "failure_reason": None,
    }
    try:
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                raise ValueError(f"PPTX archive exceeded max member count ({MAX_ARCHIVE_MEMBERS})")
            names = [info.filename for info in infos]
            total_extracted = 0

            title, authors, lics, consumed = _extract_core_props(archive, names, "pptx", normalize_license)
            total_extracted += consumed
            out["title"] = title
            out["authors"].extend(authors)
            out["declared_licenses"].extend(lics)

            paragraphs: list[str] = []
            fonts: list[str] = []
            slide_xmls = sorted(
                (n for n in names if (n.startswith("ppt/slides/slide") or n.startswith("ppt/notesSlides/notesSlide")) and n.endswith(".xml")),
                key=_slide_sort_key,
            )
            theme_xmls = sorted(
                n for n in names
                if (n.startswith("ppt/slideMasters/") or n.startswith("ppt/slideLayouts/") or n.startswith("ppt/theme/"))
                and n.endswith(".xml")
            )
            for member in slide_xmls:
                data = _read_zip_member(archive, member, 4 * 1024 * 1024)
                total_extracted += len(data)
                if total_extracted > MAX_TOTAL_BYTES:
                    raise ValueError("PPTX exceeded cumulative uncompressed limit")
                root = ET.fromstring(data)
                for elem in root.iter():
                    local = elem.tag.rsplit("}", 1)[-1]
                    if local == "p":
                        runs = [n.text for n in elem.iter() if n.tag.rsplit("}", 1)[-1] == "t" and n.text]
                        line = "".join(runs).strip()
                        if line:
                            paragraphs.append(line)
                    elif local in {"latin", "ea", "cs", "font"}:
                        tf = elem.attrib.get("typeface", "").strip()
                        if tf and not tf.startswith("+") and tf not in fonts:
                            fonts.append(tf)
            for member in theme_xmls[:20]:
                try:
                    data = _read_zip_member(archive, member, 2 * 1024 * 1024)
                    total_extracted += len(data)
                    root = ET.fromstring(data)
                    for elem in root.iter():
                        local = elem.tag.rsplit("}", 1)[-1]
                        if local in {"latin", "ea", "cs", "font"}:
                            tf = elem.attrib.get("typeface", "").strip()
                            if tf and not tf.startswith("+") and tf not in fonts:
                                fonts.append(tf)
                except (ET.ParseError, ValueError):
                    continue

            for rel_member in sorted(n for n in names if n.startswith("ppt/slides/_rels/") and n.endswith(".rels")):
                try:
                    rbytes = _read_zip_member(archive, rel_member, 1024 * 1024)
                    rels = ET.fromstring(rbytes)
                    for rel in rels:
                        if rel.attrib.get("TargetMode") == "External" and rel.attrib.get("Target"):
                            out["links"].append({"href": rel.attrib["Target"], "text": "", "rel": "pptx-hyperlink"})
                except (ET.ParseError, ValueError):
                    continue

            media, total_extracted = _extract_zip_media(
                archive, names, "ppt/media/", path, work_dir, "pptx_media", total_extracted
            )
            out["embedded_media"].extend(media)
            out["referenced_fonts"] = fonts
            out["text"] = "\n".join(paragraphs)
            if paragraphs and not out["title"]:
                out["title"] = paragraphs[0][:120]
            for expr in find_inline_licenses(out["text"][:4000] + "\n" + out["text"][-2000:]):
                if not any(d["expression"].lower() == expr.lower() for d in out["declared_licenses"]):
                    out["declared_licenses"].append({"expression": expr, "url": None, "scope": "pptx:inline-text"})
    except (zipfile.BadZipFile, ET.ParseError, OSError, ValueError) as exc:
        out["failed"] = True
        out["failure_reason"] = f"failed to parse PPTX archive: {exc}"
    return out


def extract_xlsx_document(
    path: Path,
    work_dir: Path | None,
    *,
    normalize_license: Any,
    find_inline_licenses: Any,
) -> dict[str, Any]:
    """Zero-dependency pure-stdlib XLSX extractor: shared strings, cells, embedded media, and style fonts."""
    out: dict[str, Any] = {
        "title": None,
        "text": "",
        "extractor_tool": "builtin-xlsx",
        "extractor_version": __version__,
        "metadata_tool": "builtin-xlsx-core",
        "authors": [],
        "declared_licenses": [],
        "links": [],
        "embedded_media": [],
        "referenced_fonts": [],
        "warnings": [],
        "failed": False,
        "failure_reason": None,
    }
    try:
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                raise ValueError(f"XLSX archive exceeded max member count ({MAX_ARCHIVE_MEMBERS})")
            names = [info.filename for info in infos]
            total_extracted = 0

            title, authors, lics, consumed = _extract_core_props(archive, names, "xlsx", normalize_license)
            total_extracted += consumed
            out["title"] = title
            out["authors"].extend(authors)
            out["declared_licenses"].extend(lics)

            chunks: list[str] = []
            if "xl/sharedStrings.xml" in names:
                ss_bytes = _read_zip_member(archive, "xl/sharedStrings.xml", 8 * 1024 * 1024)
                total_extracted += len(ss_bytes)
                root = ET.fromstring(ss_bytes)
                for si in root.iter():
                    if si.tag.rsplit("}", 1)[-1] == "si":
                        txt = "".join(t.text for t in si.iter() if t.tag.rsplit("}", 1)[-1] == "t" and t.text).strip()
                        if txt:
                            chunks.append(txt)

            for sheet in sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))[:30]:
                sbytes = _read_zip_member(archive, sheet, 4 * 1024 * 1024)
                total_extracted += len(sbytes)
                if total_extracted > MAX_TOTAL_BYTES:
                    break
                sroot = ET.fromstring(sbytes)
                for is_node in sroot.iter():
                    if is_node.tag.rsplit("}", 1)[-1] == "is":
                        txt = "".join(t.text for t in is_node.iter() if t.tag.rsplit("}", 1)[-1] == "t" and t.text).strip()
                        if txt:
                            chunks.append(txt)

            fonts: list[str] = []
            if "xl/styles.xml" in names:
                try:
                    st_bytes = _read_zip_member(archive, "xl/styles.xml", 2 * 1024 * 1024)
                    st_root = ET.fromstring(st_bytes)
                    for elem in st_root.iter():
                        if elem.tag.rsplit("}", 1)[-1] == "name" and elem.attrib.get("val"):
                            fn = elem.attrib["val"].strip()
                            if fn and fn not in fonts:
                                fonts.append(fn)
                except (ET.ParseError, ValueError):
                    pass

            for rel_member in sorted(n for n in names if n.startswith("xl/worksheets/_rels/") and n.endswith(".rels")):
                try:
                    rbytes = _read_zip_member(archive, rel_member, 1024 * 1024)
                    rels = ET.fromstring(rbytes)
                    for rel in rels:
                        if rel.attrib.get("TargetMode") == "External" and rel.attrib.get("Target"):
                            out["links"].append({"href": rel.attrib["Target"], "text": "", "rel": "xlsx-hyperlink"})
                except (ET.ParseError, ValueError):
                    continue

            media, total_extracted = _extract_zip_media(
                archive, names, "xl/media/", path, work_dir, "xlsx_media", total_extracted
            )
            out["embedded_media"].extend(media)
            out["referenced_fonts"] = fonts
            out["text"] = "\n".join(chunks)
            if chunks and not out["title"]:
                out["title"] = chunks[0][:120]
            for expr in find_inline_licenses(out["text"][:4000] + "\n" + out["text"][-2000:]):
                if not any(d["expression"].lower() == expr.lower() for d in out["declared_licenses"]):
                    out["declared_licenses"].append({"expression": expr, "url": None, "scope": "xlsx:inline-text"})
    except (zipfile.BadZipFile, ET.ParseError, OSError, ValueError) as exc:
        out["failed"] = True
        out["failure_reason"] = f"failed to parse XLSX archive: {exc}"
    return out


def _decode_pdf_literal(raw: bytes) -> str:
    # Unescape basic PDF literal escapes
    unescaped = re.sub(rb"\\([()\\])", rb"\1", raw)
    if unescaped.startswith((b"\xfe\xff", b"\xff\xfe")):
        return unescaped.decode("utf-16", errors="replace").strip()
    return unescaped.decode("latin-1", errors="replace").strip()


def _decode_pdf_hex(hex_bytes: bytes) -> str:
    cleaned = re.sub(rb"\s+", b"", hex_bytes)
    if len(cleaned) % 2:
        cleaned += b"0"
    try:
        raw = bytes.fromhex(cleaned.decode("ascii"))
    except ValueError:
        return ""
    if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
        return raw.decode("utf-16", errors="replace").strip()
    return raw.decode("utf-8", errors="replace").strip()


def _extract_pdf_xmp(raw_bytes: bytes, normalize_license: Any) -> tuple[str | None, list[str], list[dict[str, Any]]]:
    title: str | None = None
    authors: list[str] = []
    licenses: list[dict[str, Any]] = []
    match = _XMP_BLOCK_RE.search(raw_bytes)
    if not match:
        return title, authors, licenses
    try:
        root = ET.fromstring(match.group(0).decode("utf-8", errors="replace"))
    except ET.ParseError:
        return title, authors, licenses
    for elem in root.iter():
        local = elem.tag.rsplit("}", 1)[-1].lower()
        text_parts = [t.strip() for t in elem.itertext() if t and t.strip()]
        joined = " ".join(text_parts).strip()
        if local == "title" and joined and not title:
            title = joined[:200]
        elif local in {"creator", "author"} and joined and joined not in authors:
            authors.append(joined[:160])
        elif local in {"rights", "usageterms", "license"}:
            if joined:
                licenses.append({
                    "expression": normalize_license(joined),
                    "url": joined if joined.startswith("http") else None,
                    "scope": f"pdf:xmp-{local}",
                })
            for attr_k, attr_v in elem.attrib.items():
                if attr_k.lower().endswith("resource") and attr_v.strip():
                    licenses.append({
                        "expression": normalize_license(attr_v.strip()),
                        "url": attr_v.strip() if attr_v.strip().startswith("http") else None,
                        "scope": f"pdf:xmp-{local}",
                    })
    return title, authors, licenses


def _extract_pdf_stdlib_text(raw_bytes: bytes) -> str:
    chunks: list[str] = []
    for m in _PDF_STREAM_RE.finditer(raw_bytes):
        if len(chunks) >= 2000:
            break
        stream_data = m.group(1)
        decoded = stream_data
        if len(stream_data) <= 2 * 1024 * 1024:
            try:
                decompressor = zlib.decompressobj()
                candidate = decompressor.decompress(stream_data, 2 * 1024 * 1024)
                if candidate:
                    decoded = candidate
            except zlib.error:
                pass
        if b"Tj" not in decoded and b"TJ" not in decoded:
            continue
        for tm in _PDF_TJ_STR_RE.finditer(decoded):
            val = _decode_pdf_literal(tm.group(1))
            if val:
                chunks.append(val)
        for am in _PDF_TJ_ARR_RE.finditer(decoded):
            parts = [_decode_pdf_literal(sm.group(1)) for sm in _PDF_PAREN_STR_RE.finditer(am.group(1))]
            joined = "".join(p for p in parts if p).strip()
            if joined:
                chunks.append(joined)
    return "\n".join(chunks)


def extract_pdf_document(
    path: Path,
    work_dir: Path | None,
    *,
    normalize_license: Any,
    find_inline_licenses: Any,
) -> dict[str, Any]:
    """Lightweight offline PDF extractor using pypdf when installed, with a pure-stdlib PDF fallback."""
    out: dict[str, Any] = {
        "title": None,
        "text": "",
        "extractor_tool": "builtin-pdf",
        "extractor_version": __version__,
        "metadata_tool": "builtin-pdf-xmp",
        "authors": [],
        "declared_licenses": [],
        "links": [],
        "embedded_media": [],
        "referenced_fonts": [],
        "warnings": [],
        "failed": False,
        "failure_reason": None,
    }
    try:
        with path.open("rb") as fh:
            raw_bytes = fh.read(MAX_PDF_BYTES)
    except OSError as exc:
        out["failed"] = True
        out["failure_reason"] = f"unable to read PDF: {exc}"
        return out

    if not raw_bytes.lstrip().startswith(b"%PDF-"):
        out["failed"] = True
        out["failure_reason"] = "file is not a valid PDF header (%PDF-)"
        return out

    # Always extract XMP and /BaseFont names from raw PDF structure
    xmp_title, xmp_authors, xmp_lics = _extract_pdf_xmp(raw_bytes, normalize_license)
    if xmp_title:
        out["title"] = xmp_title
    for a in xmp_authors:
        if a not in out["authors"]:
            out["authors"].append(a)
    out["declared_licenses"].extend(xmp_lics)

    fonts: list[str] = []
    for fm in _PDF_BASEFONT_RE.finditer(raw_bytes):
        fname = fm.group(1).decode("latin-1", errors="replace").strip()
        if fname and fname not in fonts:
            fonts.append(fname)

    # Tier 1: pypdf when installed
    pypdf_ok = False
    try:
        pypdf = importlib.import_module("pypdf")
        ver = importlib_metadata.version("pypdf")
        reader = pypdf.PdfReader(str(path))
        if reader.is_encrypted:
            out["failed"] = True
            out["failure_reason"] = "PDF 已加密，无法离线解析正文与嵌入资源"
            return out
        meta = reader.metadata or {}
        if meta.get("/Title") and not out["title"]:
            out["title"] = str(meta.get("/Title")).strip()
        if meta.get("/Author"):
            auth = str(meta.get("/Author")).strip()
            if auth and auth not in out["authors"]:
                out["authors"].append(auth)
        for rk in ("/Rights", "/Copyright", "/License"):
            rval = str(meta.get(rk) or "").strip()
            if rval:
                out["declared_licenses"].append({
                    "expression": normalize_license(rval),
                    "url": rval if rval.startswith("http") else None,
                    "scope": f"pdf:info-{rk.lstrip('/').lower()}",
                })
        page_texts: list[str] = []
        img_count = 0
        for p_idx, page in enumerate(reader.pages[:MAX_PDF_PAGES]):
            try:
                pt = page.extract_text() or ""
                if pt.strip():
                    page_texts.append(pt.strip())
            except Exception:
                pass
            # Extract embedded fonts from page resources
            try:
                res = page.get("/Resources")
                if res and "/Font" in res:
                    font_dict = res["/Font"].get_object()
                    for fobj in font_dict.values():
                        fo = fobj.get_object()
                        bf = fo.get("/BaseFont")
                        if bf:
                            fn = str(bf).lstrip("/").strip()
                            if fn and fn not in fonts:
                                fonts.append(fn)
            except Exception:
                pass
            # Extract bounded embedded images for downstream image_inspect (unique container_path per occurrence!)
            if work_dir is not None and img_count < MAX_PDF_IMAGES:
                try:
                    for im_idx, img_obj in enumerate(getattr(page, "images", []) or []):
                        if img_count >= MAX_PDF_IMAGES:
                            break
                        data = getattr(img_obj, "data", None)
                        if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_MEMBER_BYTES:
                            continue
                        img_name = getattr(img_obj, "name", f"page{p_idx + 1}_img{im_idx + 1}.bin")
                        digest = "sha256:" + hashlib.sha256(data).hexdigest()
                        dest_dir = work_dir / "pdf_media" / hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:12]
                        dest_dir.mkdir(parents=True, exist_ok=True)
                        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(img_name).name) or f"img_{img_count}.bin"
                        dest = dest_dir / f"p{p_idx + 1}_{img_count}_{safe_name}"
                        dest.write_bytes(bytes(data))
                        mime = guess_mime(dest)
                        cpath = f"pdf:page{p_idx + 1}/img{im_idx + 1}_{safe_name}"
                        out["embedded_media"].append({
                            "kind": "image",
                            "src": cpath,
                            "alt": "",
                            "caption": "",
                            "container_path": cpath,
                            "sha256": digest,
                            "size": len(data),
                            "mime": mime,
                            "local_extracted_path": str(dest),
                        })
                        img_count += 1
                except Exception:
                    pass
        out["text"] = "\n\n".join(page_texts)
        out["extractor_tool"] = "pypdf"
        out["extractor_version"] = ver
        out["metadata_tool"] = "pypdf+xmp"
        pypdf_ok = True
    except ImportError:
        pass
    except Exception as exc:
        out["warnings"].append(f"pypdf fallback triggered: {exc}")

    # Tier 2: Pure-stdlib PDF Info + FlateDecode Tj/TJ text fallback
    if not pypdf_ok:
        if b"/Encrypt" in raw_bytes:
            out["failed"] = True
            out["failure_reason"] = "PDF 已加密，无法离线解析正文与嵌入资源"
            return out
        for im in _PDF_INFO_LITERAL_RE.finditer(raw_bytes):
            key = im.group(1).decode("ascii")
            val = _decode_pdf_literal(im.group(2))
            if not val:
                continue
            if key == "Title" and not out["title"]:
                out["title"] = val
            elif key == "Author" and val not in out["authors"]:
                out["authors"].append(val)
            elif key == "Rights":
                out["declared_licenses"].append({
                    "expression": normalize_license(val),
                    "url": val if val.startswith("http") else None,
                    "scope": "pdf:info-rights",
                })
        for hm in _PDF_INFO_HEX_RE.finditer(raw_bytes):
            key = hm.group(1).decode("ascii")
            val = _decode_pdf_hex(hm.group(2))
            if not val:
                continue
            if key == "Title" and not out["title"]:
                out["title"] = val
            elif key == "Author" and val not in out["authors"]:
                out["authors"].append(val)
            elif key == "Rights":
                out["declared_licenses"].append({
                    "expression": normalize_license(val),
                    "url": val if val.startswith("http") else None,
                    "scope": "pdf:info-rights",
                })
        out["text"] = _extract_pdf_stdlib_text(raw_bytes)

    out["referenced_fonts"] = fonts
    if out["text"]:
        for expr in find_inline_licenses(out["text"][:14000] + "\n" + out["text"][-4000:]):
            if not any(d["expression"].lower() == expr.lower() for d in out["declared_licenses"]):
                out["declared_licenses"].append({"expression": expr, "url": None, "scope": "pdf:inline-text"})
    if not out["text"] and not out["declared_licenses"] and not out["referenced_fonts"] and not out["embedded_media"]:
        out["failed"] = True
        out["failure_reason"] = "PDF 未提取到可选文本、XMP 声明或内嵌字体（可能为纯扫描件图像 PDF，请安装 pypdf/docling 或转图片走 OCR）"
    return out
