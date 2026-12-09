from __future__ import annotations

import hashlib
import importlib
from importlib import metadata as importlib_metadata
from pathlib import Path
import re
import struct
from typing import Any
import xml.etree.ElementTree as ET
import zipfile
import zlib

from .. import __version__
from ..commercial_fonts import lookup_commercial_font
from ..inventory import guess_mime, kind_for

MAX_ARCHIVE_MEMBERS = 400
MAX_MEMBER_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 60 * 1024 * 1024
MAX_PDF_BYTES = 16 * 1024 * 1024
MAX_PDF_PAGES = 60
MAX_PDF_IMAGES = 24
MAX_EMBEDDED_FONTS = 24
MAX_EMBEDDED_FONT_BYTES = 16 * 1024 * 1024
MAX_SCANNED_PDF_OCR_PAGES = 10

_SFNT_MAGICS = (b"\x00\x01\x00\x00", b"OTTO", b"true", b"ttcf")
_GUID_HEX_RE = re.compile(r"[0-9A-Fa-f]{32}")


def _detect_sfnt_extension(data: bytes) -> str | None:
    """Return canonical font file extension when bytes begin with a valid SFNT/TTC header."""
    if len(data) < 12:
        return None
    head = data[:4]
    if head in (b"\x00\x01\x00\x00", b"true"):
        return ".ttf"
    if head == b"OTTO":
        return ".otf"
    if head == b"ttcf":
        return ".ttc"
    return None


def deobfuscate_odttf_bytes(data: bytes, font_key_guid: str) -> bytes | None:
    """De-obfuscate OOXML .odttf font bytes using ISO/IEC 29500-2 §14.2.9.1 GUID XOR on first 32 bytes."""
    if len(data) < 32 or not font_key_guid:
        return None
    compact = re.sub(r"[^0-9A-Fa-f]", "", font_key_guid)
    if not _GUID_HEX_RE.fullmatch(compact):
        return None
    try:
        key_bytes = bytes.fromhex(compact)
    except ValueError:
        return None
    buf = bytearray(data)
    for i in range(32):
        buf[i] ^= key_bytes[15 - (i % 16)]
    out = bytes(buf)
    if _detect_sfnt_extension(out) is None:
        return None
    return out


def unwrap_eot_font_bytes(data: bytes) -> tuple[bytes, str, dict[str, Any]] | None:
    """Parse Microsoft EOT (.fntdata/.eot) header and unwrap uncompressed SFNT payload when present."""
    if len(data) < 82 or data[34:36] != b"LP":
        return None
    _eot_size, font_data_size, _version, flags = struct.unpack("<IIII", data[:16])
    if font_data_size == 0 or font_data_size > len(data) - 82:
        return None
    pos = 82
    names: list[str] = []
    for _ in range(4):
        if pos + 2 > len(data):
            break
        byte_len = struct.unpack("<H", data[pos : pos + 2])[0]
        pos += 2
        if pos + byte_len > len(data):
            break
        names.append(data[pos : pos + byte_len].decode("utf-16-le", errors="replace").rstrip("\x00").strip())
        pos += byte_len + 2  # trailing UTF-16 null padding
    family = names[0] if len(names) > 0 and names[0] else None
    subfamily = names[1] if len(names) > 1 and names[1] else None
    version_name = names[2] if len(names) > 2 and names[2] else None
    full_name = names[3] if len(names) > 3 and names[3] else None

    payload = data[-font_data_size:]
    if flags & 0x10000000:  # TTEMBED_XORENCRYPTDATA
        payload = bytes(b ^ 0x50 for b in payload)

    sfnt_ext = _detect_sfnt_extension(payload)
    meta: dict[str, Any] = {
        "family": family,
        "subfamily": subfamily,
        "version": version_name,
        "full_name": full_name or family,
        "eot_flags": flags,
        "subset_embedded": bool(flags & 0x01),
    }
    if sfnt_ext is not None:
        meta["eot_unwrapped"] = True
        meta["eot_compressed"] = False
        return payload, sfnt_ext, meta

    meta["eot_unwrapped"] = False
    meta["eot_compressed"] = True
    # PowerPoint MTX-compressed EOT streams are routinely subsetted for presentation embedding
    if flags & 0x05:
        meta["subset_embedded"] = True
    return data, ".eot", meta


def _detect_pdf_font_stream(data: bytes, stream_key: str, subtype: str) -> tuple[str, str] | None:
    """Detect supported embedded PDF font stream binaries (SFNT TTF/OTF/TTC, Type 1 PFA/PFB, or CFF)."""
    sfnt_ext = _detect_sfnt_extension(data)
    if sfnt_ext is not None:
        mime = "font/otf" if sfnt_ext == ".otf" else ("font/collection" if sfnt_ext == ".ttc" else "font/ttf")
        return sfnt_ext, mime

    if stream_key == "/FontFile" or data.startswith((b"%!PS-AdobeFont", b"%!FontType1", b"\x80\x01")):
        head_probe = data[:4096]
        if (
            b"%!PS-AdobeFont" in head_probe
            or b"%!FontType1" in head_probe
            or b"/FontName" in head_probe
        ):
            ext = ".pfb" if data.startswith(b"\x80\x01") else ".pfa"
            return ext, "font/type1"

    if stream_key == "/FontFile3":
        sub_norm = subtype.strip()
        is_cff_header = (
            len(data) >= 8
            and data[0] in (1, 2)
            and data[1] == 0
            and data[2] >= 4
            and 1 <= data[3] <= 4
        )
        if sub_norm in {"/Type1C", "/CIDFontType0C"} or is_cff_header:
            return ".cff", "font/cff"

    return None


def extract_zip_embedded_fonts(
    archive: zipfile.ZipFile,
    names: list[str],
    *,
    prefix: str,
    doc_path: Path,
    work_dir: Path | None,
    subdir_name: str,
    total_extracted: int,
    font_keys_by_member: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Extract embedded binary fonts (.ttf/.otf/.ttc/.odttf/.fntdata/.eot) from OOXML archives for font_inspect."""
    fonts_out: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    key_map = {k.lower(): v for k, v in (font_keys_by_member or {}).items()}
    members = sorted(n for n in names if n.startswith(prefix) and not n.endswith("/"))
    for member in members:
        if len(fonts_out) >= MAX_EMBEDDED_FONTS:
            break
        try:
            raw = _read_zip_member(archive, member, MAX_EMBEDDED_FONT_BYTES)
        except ValueError:
            continue
        total_extracted += len(raw)
        if total_extracted > MAX_TOTAL_BYTES:
            raise ValueError(f"archive exceeded cumulative uncompressed limit ({MAX_TOTAL_BYTES} bytes)")
        ext = _detect_sfnt_extension(raw)
        deobfuscated = False
        eot_unwrapped = False
        eot_compressed = False
        subset_embedded = False
        font_name = Path(member).stem
        font_bytes = raw
        if ext is None and member.lower().endswith(".odttf"):
            guid = key_map.get(member.lower()) or Path(member).stem
            decoded = deobfuscate_odttf_bytes(raw, guid)
            if decoded is not None:
                font_bytes = decoded
                ext = _detect_sfnt_extension(font_bytes)
                deobfuscated = True
        if ext is None:
            eot_res = unwrap_eot_font_bytes(raw)
            if eot_res is not None:
                font_bytes, ext, eot_meta = eot_res
                eot_unwrapped = bool(eot_meta.get("eot_unwrapped"))
                eot_compressed = bool(eot_meta.get("eot_compressed"))
                subset_embedded = bool(eot_meta.get("subset_embedded"))
                if eot_meta.get("full_name"):
                    font_name = str(eot_meta["full_name"])
        if ext is None:
            continue
        sha_hex = hashlib.sha256(font_bytes).hexdigest()
        if sha_hex in seen_hashes:
            continue
        seen_hashes.add(sha_hex)
        extracted_file: str | None = None
        if work_dir is not None:
            dest_dir = work_dir / subdir_name / hashlib.sha256(str(doc_path).encode("utf-8")).hexdigest()[:12]
            dest_dir.mkdir(parents=True, exist_ok=True)
            safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", font_name or Path(member).stem) or "font"
            dest = dest_dir / f"{sha_hex[:10]}_{safe_stem}{ext}"
            dest.write_bytes(font_bytes)
            extracted_file = str(dest)
        mime_map = {
            ".otf": "font/otf",
            ".ttc": "font/collection",
            ".eot": "application/vnd.ms-fontobject",
        }
        fonts_out.append({
            "kind": "font",
            "src": member,
            "container_path": member,
            "font_name": font_name,
            "subset_embedded": subset_embedded,
            "sha256": f"sha256:{sha_hex}",
            "size": len(font_bytes),
            "mime": mime_map.get(ext, "font/ttf"),
            "local_extracted_path": extracted_file,
            "deobfuscated_odttf": deobfuscated,
            "eot_unwrapped": eot_unwrapped,
            "eot_compressed": eot_compressed,
        })
    return fonts_out, total_extracted


def _ocr_scanned_pdf_images(image_paths: list[Path]) -> tuple[list[str], str | None]:
    """Run bounded offline RapidOCR on scanned PDF page raster images to recover text for rights/similarity checks."""
    if not image_paths:
        return [], None
    from .watermark_inspect import _get_watermark_ocr_engine, _run_ocr_texts

    engine, eng_name = _get_watermark_ocr_engine()
    if engine is None:
        return [], None
    try:
        cv2 = importlib.import_module("cv2")
        np = importlib.import_module("numpy")
    except Exception:
        return [], eng_name

    recovered: list[str] = []
    for img_p in image_paths[:MAX_SCANNED_PDF_OCR_PAGES]:
        if not img_p.is_file():
            continue
        try:
            raw = np.fromfile(str(img_p), dtype=np.uint8)
            bgr = cv2.imdecode(raw, cv2.IMREAD_COLOR) if raw.size > 0 else None
            if bgr is None or bgr.size == 0:
                pil_im = importlib.import_module("PIL.Image").open(img_p).convert("RGB")
                bgr = cv2.cvtColor(np.array(pil_im), cv2.COLOR_RGB2BGR)
            h, w = bgr.shape[:2]
            if min(h, w) < 40:
                continue
            if max(h, w) > 2000:
                scale = 2000.0 / float(max(h, w))
                bgr = cv2.resize(bgr, (max(1, int(round(w * scale))), max(1, int(round(h * scale)))), interpolation=cv2.INTER_AREA)
            lines = _run_ocr_texts(engine, bgr)
            page_txt = "\n".join(txt for txt, _conf in lines if txt.strip()).strip()
            if page_txt:
                recovered.append(page_txt)
        except Exception:
            continue
    return recovered, eng_name


def _extract_pdf_page_embedded_fonts(
    font_dict: Any,
    *,
    doc_path: Path,
    work_dir: Path | None,
    seen_hashes: set[str],
    out_fonts: list[dict[str, Any]],
    page_num: int,
) -> None:
    """Extract embedded TrueType/OpenType font binaries (/FontFile2, /FontFile3) from PDF page font descriptors."""
    if not hasattr(font_dict, "values"):
        return
    for fobj in font_dict.values():
        if len(out_fonts) >= MAX_EMBEDDED_FONTS:
            return
        try:
            fo = fobj.get_object()
        except Exception:
            continue
        descriptors: list[tuple[str, Any]] = []
        base_name = str(fo.get("/BaseFont") or "").lstrip("/").strip()
        if "/FontDescriptor" in fo:
            try:
                descriptors.append((base_name, fo["/FontDescriptor"].get_object()))
            except Exception:
                pass
        if "/DescendantFonts" in fo:
            try:
                for desc_ref in fo["/DescendantFonts"].get_object():
                    dfo = desc_ref.get_object()
                    d_name = str(dfo.get("/BaseFont") or base_name).lstrip("/").strip()
                    if "/FontDescriptor" in dfo:
                        descriptors.append((d_name, dfo["/FontDescriptor"].get_object()))
            except Exception:
                pass
        for fname, fd in descriptors:
            if len(out_fonts) >= MAX_EMBEDDED_FONTS:
                return
            for stream_key in ("/FontFile2", "/FontFile3", "/FontFile"):
                if stream_key not in fd:
                    continue
                try:
                    raw_ref = fd.raw_get(stream_key) if hasattr(fd, "raw_get") else fd[stream_key]
                    obj_ref = (
                        f"{raw_ref.idnum} {raw_ref.generation} R"
                        if hasattr(raw_ref, "idnum") and hasattr(raw_ref, "generation")
                        else None
                    )
                    stream_obj = fd[stream_key].get_object()
                    subtype = str(stream_obj.get("/Subtype") or "").strip()
                    data = stream_obj.get_data()
                except Exception:
                    continue
                if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_EMBEDDED_FONT_BYTES:
                    continue
                font_bytes = bytes(data)
                detected = _detect_pdf_font_stream(font_bytes, stream_key, subtype)
                if detected is None:
                    continue
                ext, mime = detected
                sha_hex = hashlib.sha256(font_bytes).hexdigest()
                if sha_hex in seen_hashes:
                    continue
                seen_hashes.add(sha_hex)
                clean_name = re.sub(r"^[A-Z]{6}\+", "", fname) if fname else f"pdf_font_{len(out_fonts) + 1}"
                is_subset = bool(fname and re.match(r"^[A-Z]{6}\+", fname))
                safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", clean_name) or f"font_{len(out_fonts) + 1}"
                extracted_file: str | None = None
                if work_dir is not None:
                    dest_dir = work_dir / "pdf_fonts" / hashlib.sha256(str(doc_path).encode("utf-8")).hexdigest()[:12]
                    dest_dir.mkdir(parents=True, exist_ok=True)
                    dest = dest_dir / f"{sha_hex[:10]}_{safe_stem}{ext}"
                    dest.write_bytes(font_bytes)
                    extracted_file = str(dest)
                cpath = f"pdf:page{page_num}/font_{safe_stem}_{sha_hex[:6]}{ext}"
                out_fonts.append({
                    "kind": "font",
                    "src": cpath,
                    "container_path": cpath,
                    "font_name": clean_name,
                    "base_font": fname or None,
                    "page_num": page_num,
                    "pdf_object_ref": obj_ref,
                    "pdf_stream_key": stream_key,
                    "pdf_font_subtype": subtype or None,
                    "subset_embedded": is_subset,
                    "sha256": f"sha256:{sha_hex}",
                    "size": len(font_bytes),
                    "mime": mime,
                    "local_extracted_path": extracted_file,
                })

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
        if lookup_commercial_font(cleaned) or COMMERCIAL_DOCUMENT_FONT_RE.search(cleaned):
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
        "author_source": None,
        "declared_licenses": [],
        "links": [],
        "embedded_media": [],
        "embedded_fonts": [],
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
            emb_fonts, total_extracted = extract_zip_embedded_fonts(
                archive,
                names,
                prefix="ppt/fonts/",
                doc_path=path,
                work_dir=work_dir,
                subdir_name="pptx_fonts",
                total_extracted=total_extracted,
            )
            out["embedded_fonts"].extend(emb_fonts)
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
        "author_source": None,
        "declared_licenses": [],
        "links": [],
        "embedded_media": [],
        "embedded_fonts": [],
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


_PDF_PAGE1_STOP_RE = re.compile(
    r"^(?:abstract|introduction|table\s+of\s+contents|contents|keywords|index\s+terms|1\.?\s+introduction)\b",
    re.IGNORECASE,
)
_PDF_REPORT_OF_RE = re.compile(
    r"^A\s+Report\s+(?:of|by)\s+(?:the\s+)?([A-Z][A-Za-z0-9&,\- ]{3,100}?)(?:\s*$|\s*[|•·])",
)
_PDF_BYLINE_RE = re.compile(r"^(?:Authors?|By)\s*[:：]\s*(.+)$", re.IGNORECASE)
_PDF_EMAIL_LINE_RE = re.compile(r"[\w.{},+-]+@[\w.-]+\.[A-Za-z]{2,}")
_PDF_AFFILIATION_LINE_RE = re.compile(
    r"\b(?:university|institute|research|laboratory|labs?|brain|openai|google|microsoft|meta|deepmind|"
    r"department|college|school\s+of|faculty|academy|corporation|corp\.|inc\.|center|centre|ai\s+language)\b",
    re.IGNORECASE,
)
_PDF_NON_AUTHOR_WORDS = frozenset({
    "abstract", "acknowledgments", "acknowledgements", "agreement", "all", "and", "appendix",
    "attention", "attribution", "based", "bidirectional", "brain", "change", "chapter", "climate",
    "confidential", "contract", "copyright", "deep", "department", "document", "draft", "encoders",
    "few", "figure", "for", "from", "google", "grants", "hereby", "image", "in", "institute",
    "introduction", "invoice", "is", "journalistic", "language", "learners", "learning", "license",
    "microsoft", "models", "need", "network", "networks", "neural", "of", "on", "openai", "paper",
    "permission", "policymakers", "pre", "proper", "provided", "recognition", "report", "reproduce",
    "research", "residual", "scholarly", "section", "shot", "solely", "summary", "synthesis",
    "table", "tables", "terms", "the", "this", "to", "training", "transformers", "understanding",
    "university", "use", "with", "works", "you",
})
_NAME_WORD_RE = re.compile(r"^[A-ZÀ-ÖØ-ÞŁŚŻŹĆŃ][a-zà-öø-ÿłśżźćńA-Z'’-]{1,24}$")
_NAME_INITIAL_RE = re.compile(r"^[A-Z]\.$")
_NAME_FOOTNOTE_SPLIT_RE = re.compile(r"[∗*†‡§¶0-9,;|]+|\s+\band\b\s+|\s{2,}")


def _parse_person_names_from_line(line: str) -> list[str]:
    """Extract plausible personal author names from a single academic paper header line."""
    if not line or len(line) > 220 or "@" in line or "http" in line.lower():
        return []
    if _PDF_AFFILIATION_LINE_RE.search(line):
        return []
    # Reject lines ending with sentence punctuation or containing prose verbs
    if line.rstrip().endswith((".", "!", "?", ":")):
        return []
    raw_chunks = [c.strip(" -–—·•") for c in _NAME_FOOTNOTE_SPLIT_RE.split(line) if c.strip(" -–—·•")]
    names: list[str] = []
    for chunk in raw_chunks:
        tokens = [t for t in chunk.split() if t]
        if len(tokens) < 2:
            continue
        # Every token must look like a capitalized name word or middle initial (e.g. "B.")
        if not all(_NAME_WORD_RE.fullmatch(t) or _NAME_INITIAL_RE.fullmatch(t) for t in tokens):
            continue
        if any(t.lower().rstrip(".") in _PDF_NON_AUTHOR_WORDS for t in tokens):
            continue
        # Single name chunk (2-3 tokens, e.g. "Ashish Vaswani", "Tom B. Brown", "Dong Hun Lee")
        if len(tokens) <= 3:
            if not _NAME_INITIAL_RE.fullmatch(tokens[0]) and not _NAME_INITIAL_RE.fullmatch(tokens[-1]):
                names.append(" ".join(tokens))
            continue
        # Multiple space-separated names on one line (e.g. "Jacob Devlin Ming-Wei Chang Kenton Lee")
        idx = 0
        parsed_chunk: list[str] = []
        valid_split = True
        while idx < len(tokens):
            rem = len(tokens) - idx
            if rem >= 3 and _NAME_INITIAL_RE.fullmatch(tokens[idx + 1]):
                cand = tokens[idx : idx + 3]
                idx += 3
            elif rem >= 2:
                cand = tokens[idx : idx + 2]
                idx += 2
            else:
                valid_split = False
                break
            if _NAME_INITIAL_RE.fullmatch(cand[0]) or _NAME_INITIAL_RE.fullmatch(cand[-1]):
                valid_split = False
                break
            parsed_chunk.append(" ".join(cand))
        if valid_split and parsed_chunk:
            names.extend(parsed_chunk)
    return names


def _extract_pdf_page1_authors(page1_text: str) -> list[str]:
    """Conservatively extract authors from PDF page 1 only when strong structural anchors exist."""
    if not page1_text or len(page1_text.strip()) < 30:
        return []
    lines = [re.sub(r"\s+", " ", ln).strip() for ln in page1_text.splitlines() if ln.strip()]
    if not lines:
        return []

    # Anchor 1: Explicit byline ("Author: ...", "By: ...") or institutional report header ("A Report of the ...")
    for ln in lines[:12]:
        m_rep = _PDF_REPORT_OF_RE.match(ln)
        if m_rep:
            org = m_rep.group(1).strip(" .,:;")
            if org and len(org) >= 4:
                return [org[:160]]
        m_by = _PDF_BYLINE_RE.match(ln)
        if m_by:
            raw_val = m_by.group(1).strip()
            parts = [p.strip() for p in re.split(r"[,;]+|\band\b", raw_val) if p.strip()]
            valid = [p[:120] for p in parts if 2 <= len(p) <= 80]
            if valid:
                return valid[:12]

    # Anchor 2: Academic paper header block — requires Abstract heading or email line in top header
    header_lines: list[str] = []
    has_abstract = False
    for ln in lines[:35]:
        if _PDF_PAGE1_STOP_RE.match(ln):
            has_abstract = True
            break
        header_lines.append(ln)
    has_email = any(_PDF_EMAIL_LINE_RE.search(ln) for ln in header_lines)
    if not has_abstract and not has_email:
        return []

    authors: list[str] = []
    for ln in header_lines[1:] if len(header_lines) > 1 else header_lines:
        for cand in _parse_person_names_from_line(ln):
            if cand not in authors:
                authors.append(cand)
        if len(authors) >= 16:
            break
    return authors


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
        "author_source": None,
        "declared_licenses": [],
        "links": [],
        "embedded_media": [],
        "embedded_fonts": [],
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
    if out["authors"] and not out["author_source"]:
        out["author_source"] = "pdf_xmp"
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
                if not out["author_source"]:
                    out["author_source"] = "pdf_metadata"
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
        seen_font_hashes: set[str] = set()
        low_text_page_images: list[Path] = []
        for p_idx, page in enumerate(reader.pages[:MAX_PDF_PAGES]):
            pt_clean = ""
            try:
                pt = page.extract_text() or ""
                pt_clean = pt.strip()
                if pt_clean:
                    page_texts.append(pt_clean)
            except Exception:
                pass
            # Extract embedded font names AND font binaries (/FontFile, /FontFile2, /FontFile3) from page & Form XObject resources
            try:
                res = page.get("/Resources")
                res_list = [res.get_object() if hasattr(res, "get_object") else res] if res else []
                if res_list and isinstance(res_list[0], dict) and "/XObject" in res_list[0]:
                    try:
                        xobjs = res_list[0]["/XObject"].get_object()
                        if hasattr(xobjs, "values"):
                            for x_ref in list(xobjs.values())[:20]:
                                xo = x_ref.get_object()
                                if str(xo.get("/Subtype") or "") == "/Form" and "/Resources" in xo:
                                    xres = xo["/Resources"].get_object()
                                    if isinstance(xres, dict):
                                        res_list.append(xres)
                    except Exception:
                        pass
                for cur_res in res_list:
                    if not isinstance(cur_res, dict) or "/Font" not in cur_res:
                        continue
                    font_dict = cur_res["/Font"].get_object()
                    if hasattr(font_dict, "values"):
                        for fobj in font_dict.values():
                            fo = fobj.get_object()
                            bf = fo.get("/BaseFont")
                            if bf:
                                fn = str(bf).lstrip("/").strip()
                                if fn and fn not in fonts:
                                    fonts.append(fn)
                    _extract_pdf_page_embedded_fonts(
                        font_dict,
                        doc_path=path,
                        work_dir=work_dir,
                        seen_hashes=seen_font_hashes,
                        out_fonts=out["embedded_fonts"],
                        page_num=p_idx + 1,
                    )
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
                        if len(pt_clean) < 30 and len(low_text_page_images) < MAX_SCANNED_PDF_OCR_PAGES:
                            low_text_page_images.append(dest)
                        img_count += 1
                except Exception:
                    pass

        # Scanned image-only PDF page auto-OCR: recover text from image-only pages for inline license & similarity checks
        if low_text_page_images and (not page_texts or len("\n".join(page_texts)) < 80):
            ocr_texts, ocr_eng = _ocr_scanned_pdf_images(low_text_page_images)
            if ocr_texts:
                page_texts.extend(ocr_texts)
                out["ocr_applied"] = True
                out["ocr_page_count"] = len(ocr_texts)
                out["warnings"].append(
                    f"检测到 {len(low_text_page_images)} 页无文本层扫描图像，已自动执行离线 OCR（{ocr_eng}）回流正文声明与查重"
                )
        out["text"] = "\n\n".join(page_texts)
        if not out["authors"] and not out.get("ocr_applied") and page_texts:
            p1_authors = _extract_pdf_page1_authors(page_texts[0])
            if p1_authors:
                out["authors"].extend(p1_authors)
                out["author_source"] = "pdf_page1_heuristic"
        out["extractor_tool"] = f"pypdf+{ocr_eng}" if out.get("ocr_applied") else "pypdf"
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
                if not out["author_source"]:
                    out["author_source"] = "pdf_metadata"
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
                if not out["author_source"]:
                    out["author_source"] = "pdf_metadata"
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
    if not out["text"] and not out["declared_licenses"] and not out["referenced_fonts"] and not out["embedded_media"] and not out["embedded_fonts"]:
        out["failed"] = True
        out["failure_reason"] = "PDF 未提取到可选文本、XMP 声明或内嵌字体（可能为纯扫描件图像 PDF，请安装 pypdf/docling 或转图片走 OCR）"
    return out
