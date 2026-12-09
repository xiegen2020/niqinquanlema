from __future__ import annotations

from copy import deepcopy
import importlib
from importlib import metadata as importlib_metadata
import json
import os
from pathlib import Path
import re
import struct
from typing import TYPE_CHECKING, Any
import xml.etree.ElementTree as ET
import zlib

from .. import __version__
from ..ledger import RightsLedger, ledger_covers_usage, summarize_ledger_record
from ..models import ComponentRecord, UsageContext
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .cli_tool import find_executable, run_cli
from .icon_inspect import (
    _extract_svg_embedded_licenses_with_status,
    _inspect_svg_embedded_rasters,
    _read_bounded_svg_text,
)
from .policy import (
    evaluate_conjunctive_usage_restrictions,
    evaluate_expression_usage_restrictions,
    is_versionless_cc_expression,
)
from .watermark_inspect import detect_stock_watermark_offline

if TYPE_CHECKING:
    from ..inventory import InventoryItem

FACE_NOTICE = "检测到人脸，可能涉及人像授权，请确认素材授权是否覆盖当前用途。"
XMP_RE = re.compile(rb"<x:xmpmeta\b.*?</x:xmpmeta>", re.DOTALL | re.IGNORECASE)
RDF_RE = re.compile(rb"<rdf:RDF\b.*?</rdf:RDF>", re.DOTALL | re.IGNORECASE)
RIGHTS_XML_KEYS = (
    "rights",
    "usageterms",
    "webstatement",
    "license",
    "copyright",
    "creator",
    "author",
    "source",
    "provenance",
)
_C2PA_PROVENANCE_URL_RE = re.compile(
    r"""(?:dcterms:provenance\s*=\s*["']([^"']+)["']|<dcterms:provenance\b[^>]*>([^<]+)</dcterms:provenance>)""",
    re.IGNORECASE,
)
_ICC_KEY_RE = re.compile(r"(?:^|:)icc(?:_profile)?(?::|$)", re.IGNORECASE)


def _extract_xmp_fields(xml_bytes: bytes) -> dict[str, str]:
    fields: dict[str, str] = {}
    try:
        root = ET.fromstring(xml_bytes.decode("utf-8", errors="replace"))
    except ET.ParseError:
        return fields
    for elem in root.iter():
        local = elem.tag.rsplit("}", 1)[-1].lower()
        if local in RIGHTS_XML_KEYS:
            text_parts = [t.strip() for t in elem.itertext() if t and t.strip()]
            if text_parts:
                fields[f"xmp:{local}"] = " ".join(text_parts)[:300]
            for attr_k, attr_v in elem.attrib.items():
                if attr_k.lower().endswith("resource") and attr_v.strip():
                    fields[f"xmp:{local}:url"] = attr_v.strip()
        for attr_k, attr_v in elem.attrib.items():
            attr_local = attr_k.rsplit("}", 1)[-1].lower()
            if attr_local in RIGHTS_XML_KEYS and attr_v.strip():
                fields[f"xmp:{attr_local}"] = attr_v.strip()[:300]
    return fields


MAX_IMAGE_METADATA_BYTES = 8 * 1024 * 1024
MAX_ZLIB_TEXT_BYTES = 512 * 1024
_EXIF_INTERESTING_TAGS = {
    270: "exif:imagedescription",
    271: "exif:make",
    272: "exif:model",
    305: "exif:software",
    315: "exif:artist",
    33432: "exif:copyright",
    40093: "exif:xpauthor",
    40092: "exif:xpcomment",
}
_IPTC_INTERESTING_DATASETS = {
    80: "iptc:byline",
    105: "iptc:headline",
    110: "iptc:credit",
    115: "iptc:source",
    116: "iptc:copyright",
}


class _BitHash:
    """Minimal 64-bit perceptual hash supporting subtraction (Hamming distance) like imagehash.ImageHash."""

    def __init__(self, bits: int) -> None:
        self.bits = int(bits)

    def __sub__(self, other: "_BitHash") -> int:
        return int((self.bits ^ other.bits).bit_count())

    def __str__(self) -> str:
        return f"{self.bits:016x}"


def _extract_iptc_fields(raw: bytes) -> dict[str, str]:
    """Bounded pure-Python IPTC-IIM record 2 (2:80 By-line, 2:110 Credit, 2:115 Source, 2:116 Copyright) scanner."""
    fields: dict[str, str] = {}
    idx = raw.find(b"Photoshop 3.0\x00")
    if idx < 0:
        return fields
    # Scan bounded region after Photoshop APP13 header for 8BIM 0x0404 IPTC resource or direct 0x1C 0x02 markers
    end_limit = min(len(raw), idx + 65536)
    pos = idx
    while pos + 5 <= end_limit:
        hit = raw.find(b"\x1c\x02", pos, end_limit)
        if hit < 0 or hit + 5 > end_limit:
            break
        dataset = raw[hit + 2]
        size = struct.unpack(">H", raw[hit + 3 : hit + 5])[0]
        if size & 0x8000:
            pos = hit + 5
            continue
        val_start = hit + 5
        val_end = val_start + size
        if val_end > end_limit:
            break
        if dataset in _IPTC_INTERESTING_DATASETS and 0 < size <= 1024:
            key = _IPTC_INTERESTING_DATASETS[dataset]
            val = raw[val_start:val_end].decode("utf-8", errors="replace").strip("\x00 ").strip()
            if val and key not in fields:
                fields[key] = val[:400]
        pos = val_end
    return fields


def _extract_pillow_exif_fields(path: Path) -> tuple[int | None, int | None, dict[str, str]]:
    fields: dict[str, str] = {}
    w: int | None = None
    h: int | None = None
    try:
        pil_image = importlib.import_module("PIL.Image")
        with pil_image.open(path) as img:
            w, h = img.width, img.height
            exif = img.getexif()
            if exif:
                for tag_id, field_name in _EXIF_INTERESTING_TAGS.items():
                    raw_val = exif.get(tag_id)
                    if raw_val is None:
                        continue
                    if isinstance(raw_val, bytes):
                        if tag_id in {40092, 40093}:
                            val = raw_val.decode("utf-16-le", errors="replace").strip("\x00").strip()
                        else:
                            val = raw_val.decode("utf-8", errors="replace").strip("\x00").strip()
                    else:
                        val = str(raw_val).strip("\x00").strip()
                    if val:
                        fields[field_name] = val[:400]
    except Exception:
        pass
    return w, h, fields


def _detect_c2pa_jumbf_builtin(
    path: Path,
    meta_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Bounded pure-Python C2PA JUMBF container & XMP remote provenance probe when c2patool is absent."""
    try:
        with path.open("rb") as fh:
            raw = fh.read(MAX_IMAGE_METADATA_BYTES)
    except OSError:
        return {"tool": "builtin-c2pa-probe", "status": "not_installed", "present": False}

    present = False
    container_kind: str | None = None
    # JPEG APP11 (0xFFEB) JUMBF segment carrying c2pa / c2ma superbox
    if raw.startswith(b"\xff\xd8"):
        pos = 2
        while pos + 4 <= len(raw):
            if raw[pos] != 0xFF:
                break
            marker = raw[pos + 1]
            if marker in {0xD8, 0xD9, 0x01}:
                pos += 2
                continue
            if marker == 0xDA:  # Start of Scan
                break
            seg_len = struct.unpack(">H", raw[pos + 2 : pos + 4])[0]
            if marker == 0xEB and pos + 2 + seg_len <= len(raw):
                seg = raw[pos + 4 : pos + 2 + seg_len]
                if b"jumb" in seg and (b"c2pa" in seg or b"c2ma" in seg):
                    present = True
                    container_kind = "jpeg_app11_jumbf"
                    break
            pos += 2 + max(2, seg_len)
    # PNG caBX chunk
    elif raw.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        while pos + 8 <= len(raw):
            length, chunk_type = struct.unpack(">I4s", raw[pos : pos + 8])
            if chunk_type == b"caBX":
                present = True
                container_kind = "png_cabx"
                break
            pos += 12 + length
    # WebP RIFF C2PA chunk
    elif raw.startswith(b"RIFF") and raw[8:12] == b"WEBP":
        pos = 12
        while pos + 8 <= len(raw):
            fourcc = raw[pos : pos + 4]
            csize = struct.unpack("<I", raw[pos + 4 : pos + 8])[0]
            if fourcc in {b"C2PA", b"JUMB"}:
                present = True
                container_kind = "webp_c2pa"
                break
            pos += 8 + csize + (csize & 1)

    if present:
        return {
            "tool": "builtin-c2pa-probe",
            "status": "detected_unverified_without_c2patool",
            "present": True,
            "container": container_kind,
            "network_trust_checked": False,
            "note": "检测到 C2PA JUMBF 内容凭证结构（未安装 c2patool，尚未校验密码学签名与断言详情）",
        }

    # Check XMP dcterms:provenance remote C2PA manifest reference (e.g. PNG iTXt XMP pointing to *.c2pa)
    remote_prov: str | None = None
    if isinstance(meta_fields, dict):
        for k in ("xmp:provenance", "xmp:provenance:url"):
            val = str(meta_fields.get(k) or "").strip()
            if val and ("c2pa" in val.lower() or val.lower().endswith(".c2pa")):
                remote_prov = val
                break
    if remote_prov is None:
        m_xmp = XMP_RE.search(raw)
        if m_xmp:
            xmp_txt = m_xmp.group(0).decode("utf-8", errors="replace")
            m_prov = _C2PA_PROVENANCE_URL_RE.search(xmp_txt)
            if m_prov:
                cand_url = (m_prov.group(1) or m_prov.group(2) or "").strip()
                if cand_url and ("c2pa" in cand_url.lower() or cand_url.lower().endswith(".c2pa")):
                    remote_prov = cand_url
    if remote_prov:
        return {
            "tool": "builtin-c2pa-probe",
            "status": "remote_manifest_reference_unfetched",
            "present": True,
            "container": "xmp_dcterms_provenance_remote",
            "remote_manifest_url": remote_prov[:300],
            "network_trust_checked": False,
            "note": "检测到 XMP dcterms:provenance 外置 C2PA 清单引用（离线模式未拉取远端清单与验签）",
        }

    return {
        "tool": "builtin-c2pa-probe",
        "status": "no_manifest",
        "present": False,
        "network_trust_checked": False,
    }


def _safe_zlib_decompress(payload: bytes, max_bytes: int = MAX_ZLIB_TEXT_BYTES) -> bytes:
    decompressor = zlib.decompressobj()
    out = decompressor.decompress(payload, max_bytes + 1)
    if len(out) > max_bytes or decompressor.unconsumed_tail:
        raise zlib.error("compressed text chunk exceeded safety bound")
    return out


def _builtin_image_metadata(path: Path) -> dict[str, Any]:
    with path.open("rb") as fh:
        raw = fh.read(MAX_IMAGE_METADATA_BYTES)
    meta: dict[str, Any] = {
        "tool": "builtin-image-parser",
        "width": None,
        "height": None,
        "fields": {},
    }
    ext = path.suffix.lower()

    # PNG chunks: IHDR + tEXt / iTXt / zTXt
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        while pos + 8 <= len(raw):
            length, chunk_type = struct.unpack(">I4s", raw[pos : pos + 8])
            data_start = pos + 8
            data_end = data_start + length
            if data_end > len(raw):
                break
            chunk = raw[data_start:data_end]
            if chunk_type == b"IHDR" and len(chunk) >= 8:
                meta["width"], meta["height"] = struct.unpack(">II", chunk[:8])
            elif chunk_type == b"tEXt" and b"\x00" in chunk:
                key_b, val_b = chunk.split(b"\x00", 1)
                key = key_b.decode("latin-1", errors="replace").strip()
                val = val_b.decode("latin-1", errors="replace").strip()
                if key and val:
                    meta["fields"][f"png:{key.lower()}"] = val[:400]
            elif chunk_type == b"zTXt" and b"\x00" in chunk:
                key_b, rest = chunk.split(b"\x00", 1)
                if len(rest) >= 2 and rest[0] == 0:
                    try:
                        val = _safe_zlib_decompress(rest[1:]).decode("latin-1", errors="replace").strip()
                        meta["fields"][f"png:{key_b.decode('latin-1', errors='replace').lower()}"] = val[:400]
                    except zlib.error:
                        pass
            elif chunk_type == b"iTXt" and b"\x00" in chunk:
                parts = chunk.split(b"\x00", 4)
                if len(parts) == 5:
                    key = parts[0].decode("utf-8", errors="replace").strip()
                    comp_flag = parts[1][:1]
                    text_bytes = parts[4]
                    if comp_flag == b"\x01":
                        try:
                            text_bytes = _safe_zlib_decompress(text_bytes)
                        except zlib.error:
                            text_bytes = b""
                    val = text_bytes.decode("utf-8", errors="replace").strip()
                    if key and val:
                        if "xmp" in key.lower():
                            meta["fields"].update(_extract_xmp_fields(text_bytes))
                        else:
                            meta["fields"][f"png:{key.lower()}"] = val[:400]
            pos = data_end + 4

    # WebP RIFF chunks: XMP / ICOP / IART / INAM
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        pos = 12
        while pos + 8 <= len(raw):
            chunk_id = raw[pos : pos + 4]
            chunk_size = struct.unpack("<I", raw[pos + 4 : pos + 8])[0]
            data_start = pos + 8
            data_end = data_start + chunk_size
            if data_end > len(raw):
                break
            chunk = raw[data_start:data_end]
            if chunk_id == b"XMP ":
                meta["fields"].update(_extract_xmp_fields(chunk))
            elif chunk_id == b"ICOP":
                val = chunk.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
                if val:
                    meta["fields"]["webp:copyright"] = val[:400]
            elif chunk_id == b"IART":
                val = chunk.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
                if val:
                    meta["fields"]["webp:artist"] = val[:400]
            elif chunk_id == b"INAM":
                val = chunk.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
                if val:
                    meta["fields"]["webp:title"] = val[:400]
            pos = data_end + (chunk_size & 1)

    # Generic XMP / IPTC / Pillow EXIF scan for raster images;
    # SVGs are handled strictly via the shared namespace-aware SVG extractor so unrelated namespaces never pollute license evidence!
    if ext != ".svg":
        xmp_match = XMP_RE.search(raw) or RDF_RE.search(raw)
        if xmp_match:
            meta["fields"].update(_extract_xmp_fields(xmp_match.group(0)))
        iptc_fields = _extract_iptc_fields(raw)
        if iptc_fields:
            meta["fields"].update(iptc_fields)
        pw, ph, exif_fields = _extract_pillow_exif_fields(path)
        if pw and not meta["width"]:
            meta["width"] = pw
        if ph and not meta["height"]:
            meta["height"] = ph
        for k, v in exif_fields.items():
            meta["fields"].setdefault(k, v)

    # JPEG SOF0/SOF2 dimensions
    if raw.startswith(b"\xff\xd8"):
        pos = 2
        while pos + 4 <= len(raw):
            if raw[pos] != 0xFF:
                break
            marker = raw[pos + 1]
            if marker in {0xD8, 0xD9, 0x01}:
                pos += 2
                continue
            seg_len = struct.unpack(">H", raw[pos + 2 : pos + 4])[0]
            if marker in {0xC0, 0xC1, 0xC2} and pos + 9 <= len(raw):
                meta["height"], meta["width"] = struct.unpack(">HH", raw[pos + 5 : pos + 9])
            elif marker == 0xFE and pos + 2 + seg_len <= len(raw):
                comment = raw[pos + 4 : pos + 2 + seg_len].decode("utf-8", errors="replace").strip()
                if comment:
                    meta["fields"]["jpeg:comment"] = comment[:400]
            pos += 2 + max(2, seg_len)

    return meta


def _extract_image_metadata(path: Path, exiftool_bin: str | None) -> dict[str, Any]:
    if exiftool_bin:
        res = run_cli([exiftool_bin, "-j", "-G1", "-a", "-u", str(path)], timeout_seconds=30.0)
        if not res.timed_out and res.returncode == 0:
            try:
                parsed = json.loads(res.stdout)
                if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                    raw_tags = parsed[0]
                    interesting: dict[str, Any] = {}
                    for key, val in raw_tags.items():
                        lower = key.lower()
                        if _ICC_KEY_RE.search(lower):
                            continue
                        if (
                            any(tok in lower for tok in ("copyright", "rights", "license", "author", "artist", "creator", "credit", "source", "usageterms", "webstatement", "comment", "provenance"))
                            or lower in {"exif:make", "exif:model", "ifd0:make", "ifd0:model"}
                        ):
                            out_key = "exif:make" if lower == "ifd0:make" else ("exif:model" if lower == "ifd0:model" else key)
                            interesting[out_key] = str(val)[:400]
                    return {
                        "tool": "exiftool",
                        "width": raw_tags.get("File:ImageWidth") or raw_tags.get("PNG:ImageWidth"),
                        "height": raw_tags.get("File:ImageHeight") or raw_tags.get("PNG:ImageHeight"),
                        "fields": interesting,
                        "exiftool_raw": raw_tags,
                    }
            except json.JSONDecodeError:
                pass
    return _builtin_image_metadata(path)


def _check_c2pa(
    path: Path,
    c2patool_bin: str | None,
    *,
    work_dir: Path | None = None,
    network_allowed: bool = False,
    meta_fields: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    if not c2patool_bin:
        return _detect_c2pa_jumbf_builtin(path, meta_fields=meta_fields)
    # Offline-safe invocation: explicitly disable remote manifest fetches and remote trust checks
    cmd = [c2patool_bin, str(path), "--no_trust"]
    if not network_allowed and work_dir is not None:
        settings_path = work_dir / "c2pa_offline_settings.json"
        if not settings_path.is_file():
            settings_path.write_text(
                json.dumps({
                    "verify": {
                        "remote_manifest_fetch": False,
                        "verify_trust": False,
                    }
                }),
                encoding="utf-8",
            )
        cmd.extend(["--settings", str(settings_path)])
    res = run_cli(cmd, timeout_seconds=30.0)
    if res.timed_out:
        return {"tool": "c2patool", "status": "error", "present": False, "error": "timeout"}
    if res.returncode != 0:
        stderr = (res.stderr or res.stdout).strip()[:300]
        lowered = stderr.lower()
        if (
            "no claim" in lowered
            or "no jumb" in lowered
            or "no manifest" in lowered
            or "not found" in lowered
            or "remote" in lowered
        ):
            builtin_c2pa = _detect_c2pa_jumbf_builtin(path, meta_fields=meta_fields)
            if isinstance(builtin_c2pa, dict) and builtin_c2pa.get("present"):
                builtin_c2pa["c2patool_note"] = stderr
                return builtin_c2pa
            return {"tool": "c2patool", "status": "no_manifest", "present": False, "note": stderr}
        return {"tool": "c2patool", "status": "error", "present": False, "error": stderr}
    try:
        payload = json.loads(res.stdout)
        if not isinstance(payload, dict):
            return {"tool": "c2patool", "status": "error", "present": False, "error": "unexpected JSON payload"}
        active_manifest = payload.get("active_manifest")
        manifests = payload.get("manifests")
        if not active_manifest and not manifests:
            return {
                "tool": "c2patool",
                "status": "no_manifest",
                "present": False,
                "network_trust_checked": False,
                "remote_manifest_fetch_allowed": bool(network_allowed),
                "active_manifest": None,
                "raw": payload,
            }
        raw_val_status = payload.get("validation_status")
        val_errors: list[str] = []
        if isinstance(raw_val_status, list):
            for entry in raw_val_status:
                if not isinstance(entry, dict):
                    continue
                code = str(entry.get("code") or "")
                low_code = code.lower()
                # Under --no_trust, signingCredential.untrusted is expected offline; flag integrity/signature/expired/revoked failures
                if any(tok in low_code for tok in ("mismatch", "invalid", "corrupt", "missing", "expired", "revoked", "failed", "error")):
                    val_errors.append(code)
        c2pa_status = "validation_errors_offline" if val_errors else "verified_offline"
        return {
            "tool": "c2patool",
            "status": c2pa_status,
            "present": True,
            "network_trust_checked": False,
            "remote_manifest_fetch_allowed": bool(network_allowed),
            "active_manifest": active_manifest,
            "validation_errors": val_errors,
            "raw": payload,
        }
    except json.JSONDecodeError:
        return {"tool": "c2patool", "status": "error", "present": False, "error": "non-JSON output"}


def _flatten_alpha_to_rgb(pil_image_mod: Any, img: Any) -> Any:
    """Composite transparent RGBA/LA/palette images onto a solid white background so alpha visibility affects hashes."""
    has_alpha = (
        img.mode in {"RGBA", "LA", "PA"}
        or (img.mode == "P" and "transparency" in (getattr(img, "info", None) or {}))
    )
    if has_alpha:
        rgba = img.convert("RGBA")
        bg = pil_image_mod.new("RGB", rgba.size, (255, 255, 255))
        bg.paste(rgba, mask=rgba.getchannel("A"))
        return bg
    return img.convert("RGB")


def _is_uniform_grayscale(gray_img: Any) -> bool:
    """Return True for completely flat/blank/invisible solid-color frames whose degenerate 0-hash falsely matches sparse graphics."""
    try:
        lo, hi = gray_img.getextrema()
        if int(hi) - int(lo) <= 2:
            return True
    except Exception:
        pass
    try:
        stat_mod = importlib.import_module("PIL.ImageStat")
        return float(stat_mod.Stat(gray_img).stddev[0]) < 2.0
    except Exception:
        return False


def _compute_perceptual_hashes(path: Path) -> dict[str, Any] | None:
    if path.suffix.lower() == ".svg":
        return None
    try:
        pil_image = importlib.import_module("PIL.Image")
    except Exception:
        return None
    try:
        imagehash = importlib.import_module("imagehash")
        with pil_image.open(path) as img:
            rgb = _flatten_alpha_to_rgb(pil_image, img)
            is_uniform = _is_uniform_grayscale(rgb.convert("L"))
            ph = imagehash.phash(rgb)
            dh = imagehash.dhash(rgb)
            return {
                "engine": "imagehash",
                "version": importlib_metadata.version("imagehash"),
                "phash": str(ph),
                "dhash": str(dh),
                "_phash_obj": ph,
                "_dhash_obj": dh,
                "width": rgb.width,
                "height": rgb.height,
                "is_uniform": is_uniform,
            }
    except Exception:
        pass
    # Pure-Pillow + NumPy/OpenCV 64-bit 2D DCT pHash + dHash offline fallback when `imagehash` is not installed
    try:
        with pil_image.open(path) as img:
            rgb = _flatten_alpha_to_rgb(pil_image, img)
            w, h = rgb.width, rgb.height
            resampling = getattr(pil_image, "Resampling", pil_image)
            lanczos = getattr(resampling, "LANCZOS", getattr(pil_image, "ANTIALIAS", 1))
            gray_img = rgb.convert("L")
            is_uniform = _is_uniform_grayscale(gray_img)
            gray_d = gray_img.resize((9, 8), lanczos)
            px_d = list(gray_d.getdata())
            d_bits = 0
            for row in range(8):
                base = row * 9
                for col in range(8):
                    if px_d[base + col] > px_d[base + col + 1]:
                        d_bits |= 1 << (row * 8 + col)

            gray_32 = gray_img.resize((32, 32), lanczos)
            p_bits = 0
            engine_name = "pillow-dct-phash-builtin"
            try:
                np_mod = importlib.import_module("numpy")
                arr32 = np_mod.asarray(gray_32, dtype=np_mod.float32)
                try:
                    cv2_mod = importlib.import_module("cv2")
                    dct2 = cv2_mod.dct(arr32)
                except Exception:
                    # Pure NumPy orthonormal 2D DCT-II (32x32)
                    n = 32
                    k = np_mod.arange(n, dtype=np_mod.float32)[:, None]
                    i = np_mod.arange(n, dtype=np_mod.float32)[None, :]
                    basis = np_mod.cos(np_mod.pi * (2.0 * i + 1.0) * k / (2.0 * n))
                    basis[0, :] *= 1.0 / np_mod.sqrt(float(n))
                    basis[1:, :] *= np_mod.sqrt(2.0 / float(n))
                    dct2 = (basis @ arr32) @ basis.T
                low = dct2[:8, :8].flatten()
                med = float(np_mod.median(low[1:]))
                for idx, val in enumerate(low):
                    if float(val) > med:
                        p_bits |= 1 << idx
            except Exception:
                # Pure stdlib fallback if numpy is absent
                import math

                px32 = list(gray_32.getdata())
                rows32 = [px32[r * 32 : (r + 1) * 32] for r in range(32)]
                cos_tbl = [
                    [math.cos(math.pi * (2 * i + 1) * k / 64.0) for i in range(32)]
                    for k in range(8)
                ]
                low_vals: list[float] = []
                for u in range(8):
                    for v in range(8):
                        s = 0.0
                        cu = cos_tbl[u]
                        cv = cos_tbl[v]
                        for y in range(32):
                            ry = rows32[y]
                            cy = cu[y]
                            row_sum = 0.0
                            for x in range(32):
                                row_sum += ry[x] * cv[x]
                            s += cy * row_sum
                        low_vals.append(s)
                sorted_ac = sorted(low_vals[1:])
                med = 0.5 * (sorted_ac[31] + sorted_ac[30])
                for idx, val in enumerate(low_vals):
                    if val > med:
                        p_bits |= 1 << idx

            ph_obj = _BitHash(p_bits)
            dh_obj = _BitHash(d_bits)
            return {
                "engine": engine_name,
                "version": importlib_metadata.version("Pillow"),
                "phash": str(ph_obj),
                "dhash": str(dh_obj),
                "_phash_obj": ph_obj,
                "_dhash_obj": dh_obj,
                "width": w,
                "height": h,
                "is_uniform": is_uniform,
            }
    except Exception:
        return None


def _box_iou_xywh(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> float:
    x1 = max(a[0], b[0])
    y1 = max(a[1], b[1])
    x2 = min(a[0] + a[2], b[0] + b[2])
    y2 = min(a[1] + a[3], b[1] + b[3])
    inter = max(0, x2 - x1) * max(0, y2 - y1)
    union = a[2] * a[3] + b[2] * b[3] - inter
    return float(inter) / float(max(1, union))


def _dedup_face_boxes(boxes: list[tuple[int, int, int, int]], iou_thresh: float = 0.35) -> list[tuple[int, int, int, int]]:
    ranked = sorted(boxes, key=lambda b: b[2] * b[3], reverse=True)
    kept: list[tuple[int, int, int, int]] = []
    for cand in ranked:
        if any(_box_iou_xywh(cand, ex) >= iou_thresh for ex in kept):
            continue
        kept.append(cand)
    return kept


def _detect_face_presence_yunet(path: Path) -> dict[str, Any] | None:
    """Minimal offline face existence signal (OpenCV YuNet when configured, else dual Haar alt2+alt with eye or skin consensus); never identifies or stores embeddings."""
    if path.suffix.lower() == ".svg":
        return None
    try:
        cv2 = importlib.import_module("cv2")
    except Exception as exc:
        return {"detected": False, "face_count": 0, "engine": "unavailable", "status": "unavailable", "error": str(exc)}

    model_path_str = os.environ.get("RIGHTS_PRECHECK_YUNET_MODEL", "").strip()
    if model_path_str:
        model_path = Path(model_path_str).expanduser()
        if model_path.is_file():
            try:
                img = cv2.imread(str(path))
                if img is None:
                    return {"detected": False, "face_count": 0, "engine": "opencv-yunet", "status": "decode_failed"}
                h, w = img.shape[:2]
                detector = cv2.FaceDetectorYN.create(str(model_path), "", (w, h), 0.7, 0.3, 50)
                _, faces = detector.detect(img)
                count = 0 if faces is None else int(len(faces))
                return {"detected": count > 0, "face_count": count, "engine": "opencv-yunet", "status": "ok"}
            except Exception as exc:
                return {"detected": False, "face_count": 0, "engine": "opencv-yunet", "status": "error", "error": str(exc)}

    # Built-in offline fallback using OpenCV's bundled Haar alt2 + alt + eye/skin consensus (zero network/external downloads)
    try:
        hc_dir = Path(cv2.data.haarcascades)
        face_alt2_xml = hc_dir / "haarcascade_frontalface_alt2.xml"
        face_alt_xml = hc_dir / "haarcascade_frontalface_alt.xml"
        eye_xml = hc_dir / "haarcascade_eye.xml"
        eye_glass_xml = hc_dir / "haarcascade_eye_tree_eyeglasses.xml"
        if not face_alt2_xml.is_file():
            return {"detected": False, "face_count": 0, "engine": "opencv-haar-dual", "status": "cascade_missing"}
        # Support Unicode paths on Windows via numpy.fromfile + cv2.imdecode
        np_mod = importlib.import_module("numpy")
        buf = np_mod.fromfile(str(path), dtype=np_mod.uint8)
        img = cv2.imdecode(buf, cv2.IMREAD_COLOR) if buf.size > 0 else None
        if img is None:
            return {"detected": False, "face_count": 0, "engine": "opencv-haar-dual", "status": "decode_failed"}
        h, w = img.shape[:2]
        if min(h, w) < 64:
            return {"detected": False, "face_count": 0, "engine": "opencv-haar-dual", "status": "ok"}
        scale = min(1.0, 1400.0 / float(max(h, w)))
        if scale < 1.0:
            img = cv2.resize(img, (max(1, int(w * scale)), max(1, int(h * scale))))
        gray_raw = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8)).apply(gray_raw)
        alt2_clf = cv2.CascadeClassifier(str(face_alt2_xml))
        alt_clf = cv2.CascadeClassifier(str(face_alt_xml)) if face_alt_xml.is_file() else None
        eye_clf = cv2.CascadeClassifier(str(eye_xml)) if eye_xml.is_file() else None
        eye_g_clf = cv2.CascadeClassifier(str(eye_glass_xml)) if eye_glass_xml.is_file() else None

        min_face = max(24, int(min(gray_raw.shape[:2]) * 0.03))
        cand_raw = [
            tuple(int(v) for v in box)
            for box in alt2_clf.detectMultiScale(gray_raw, scaleFactor=1.08, minNeighbors=4, minSize=(min_face, min_face))
        ]
        cand_clahe = [
            tuple(int(v) for v in box)
            for box in alt2_clf.detectMultiScale(clahe, scaleFactor=1.08, minNeighbors=4, minSize=(min_face, min_face))
        ]
        alt2_boxes = _dedup_face_boxes(cand_raw + cand_clahe, iou_thresh=0.40)

        alt_boxes: list[tuple[int, int, int, int]] = []
        if alt2_boxes and alt_clf is not None:
            alt_raw = [
                tuple(int(v) for v in box)
                for box in alt_clf.detectMultiScale(gray_raw, scaleFactor=1.08, minNeighbors=4, minSize=(min_face, min_face))
            ]
            alt_cl = [
                tuple(int(v) for v in box)
                for box in alt_clf.detectMultiScale(clahe, scaleFactor=1.08, minNeighbors=4, minSize=(min_face, min_face))
            ]
            alt_boxes = _dedup_face_boxes(alt_raw + alt_cl, iou_thresh=0.40)

        verified_boxes: list[tuple[int, int, int, int]] = []
        for (fx, fy, fw, fh) in alt2_boxes:
            has_eye = False
            if eye_clf is not None or eye_g_clf is not None:
                roi_raw = gray_raw[fy : fy + max(1, int(fh * 0.65)), fx : fx + fw]
                roi_cl = clahe[fy : fy + max(1, int(fh * 0.65)), fx : fx + fw]
                for roi in (roi_raw, roi_cl):
                    if eye_clf is not None and len(eye_clf.detectMultiScale(roi, scaleFactor=1.1, minNeighbors=3, minSize=(6, 6))) >= 1:
                        has_eye = True
                        break
                    if eye_g_clf is not None and len(eye_g_clf.detectMultiScale(roi, scaleFactor=1.1, minNeighbors=3, minSize=(6, 6))) >= 1:
                        has_eye = True
                        break
            if has_eye:
                verified_boxes.append((fx, fy, fw, fh))
                continue

            # Secondary consensus path for small/group/glasses faces where Haar eye cascade misses:
            # require independent alt-cascade spatial agreement AND plausible natural skin tone in color photos.
            dual_agree = any(_box_iou_xywh((fx, fy, fw, fh), ab) >= 0.35 for ab in alt_boxes)
            if dual_agree:
                patch = img[fy : fy + fh, fx : fx + fw]
                if patch.size > 0:
                    hsv = cv2.cvtColor(patch, cv2.COLOR_BGR2HSV)
                    sat_mean = float(hsv[:, :, 1].mean())
                    ycrcb = cv2.cvtColor(patch, cv2.COLOR_BGR2YCrCb)
                    cr = ycrcb[:, :, 1]
                    cb = ycrcb[:, :, 2]
                    skin_ratio = float(((cr >= 133) & (cr <= 178) & (cb >= 77) & (cb <= 128)).mean())
                    if sat_mean >= 18.0 and sat_mean <= 145.0 and skin_ratio >= 0.35:
                        verified_boxes.append((fx, fy, fw, fh))

        # Strict side-profile fallback ONLY when frontal cascades find 0 faces (avoids double-counting frontal portraits)
        if not verified_boxes:
            profile_xml = hc_dir / "haarcascade_profileface.xml"
            if profile_xml.is_file():
                prof_clf = cv2.CascadeClassifier(str(profile_xml))
                min_prof = max(32, int(min(gray_raw.shape[:2]) * 0.04))
                prof_cands: list[tuple[int, int, int, int]] = [
                    tuple(int(v) for v in box)
                    for box in prof_clf.detectMultiScale(gray_raw, scaleFactor=1.08, minNeighbors=5, minSize=(min_prof, min_prof))
                ]
                flipped_gray = cv2.flip(gray_raw, 1)
                gw = gray_raw.shape[1]
                for box in prof_clf.detectMultiScale(flipped_gray, scaleFactor=1.08, minNeighbors=5, minSize=(min_prof, min_prof)):
                    bx, by, bw, bh = (int(v) for v in box)
                    prof_cands.append((max(0, gw - bx - bw), by, bw, bh))
                verified_boxes.extend(_dedup_face_boxes(prof_cands, iou_thresh=0.35))

        verified_boxes = _dedup_face_boxes(verified_boxes, iou_thresh=0.35)
        return {
            "detected": len(verified_boxes) > 0,
            "face_count": len(verified_boxes),
            "engine": "opencv-haar-dual",
            "status": "ok",
        }
    except Exception as exc:
        return {"detected": False, "face_count": 0, "engine": "opencv-haar-dual", "status": "error", "error": str(exc)}


_COPYRIGHT_LICENSE_HINT_RE = re.compile(
    r"(?:creative\s+commons|\bcc[- ]?by|\bcc0\b|all\s+rights\s+reserved|public\s+domain|"
    r"non-?commercial|no[- ]?derivatives|\bmit\b|\bgpl\b|\bapache\b|\bbsd\b|licen[cs]e|https?://)",
    re.IGNORECASE,
)


def _extract_declared_from_fields(fields: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    license_val: str | None = None
    author_val: str | None = None
    source_val: str | None = None
    for key, raw_val in fields.items():
        val = str(raw_val).strip()
        if not val:
            continue
        lk = key.lower()
        # Never treat color profile ICC metadata (e.g. png:icc:copyright "Hewlett-Packard sRGB") as image author/license!
        if _ICC_KEY_RE.search(lk):
            continue
        if any(tok in lk for tok in ("license", "usageterms")) and license_val is None:
            license_val = val
        elif any(tok in lk for tok in ("copyright", "rights")):
            if license_val is None and _COPYRIGHT_LICENSE_HINT_RE.search(val):
                license_val = val
            elif author_val is None:
                author_val = val
        elif any(tok in lk for tok in ("author", "artist", "creator", "credit")) and author_val is None:
            author_val = val
        elif any(tok in lk for tok in ("source", "webstatement")) and source_val is None:
            source_val = val
    return license_val, author_val, source_val


def _extract_all_declared_licenses_from_fields(fields: dict[str, Any]) -> list[str]:
    """Collect ALL license/rights/usageterms declarations across PNG/XMP/EXIF/IPTC so conflicting NC/ND tags are never masked."""
    all_licenses: list[str] = []
    seen_lower: set[str] = set()
    for key, raw_val in fields.items():
        val = str(raw_val).strip()
        if not val:
            continue
        lk = key.lower()
        if _ICC_KEY_RE.search(lk):
            continue
        if any(tok in lk for tok in ("license", "usageterms")) or (
            any(tok in lk for tok in ("copyright", "rights")) and _COPYRIGHT_LICENSE_HINT_RE.search(val)
        ):
            low = val.lower()
            if low not in seen_lower:
                seen_lower.add(low)
                all_licenses.append(val)
    return all_licenses


class ImageInspectionDetector(Detector):
    """Image metadata (ExifTool/builtin), C2PA provenance, perceptual near-duplicates, minimal face notice, and ledger checks."""

    def __init__(
        self,
        *,
        rights_ledger: RightsLedger | None = None,
        network_enabled: bool = False,
    ) -> None:
        self.rights_ledger = rights_ledger or RightsLedger()
        self._exiftool_cache: str | None = None
        self._c2patool_cache: str | None = None
        self._tools_resolved = False
        super().__init__(
            detector_id="image_inspect",
            version=__version__,
            supported_kinds={"image"},
            scope="batch",
            requires_network=False,
            context_sensitive=False,
            config={
                "ledger_fingerprint": self.rights_ledger.fingerprint(),
                "c2pa_network_enabled": bool(network_enabled),
            },
            rules_version="image-rules-2026-12-v15",
        )

    def _resolve_tools(self) -> tuple[str | None, str | None]:
        if not self._tools_resolved:
            self._exiftool_cache = find_executable(["exiftool"], env_var="RIGHTS_PRECHECK_EXIFTOOL")
            self._c2patool_cache = find_executable(["c2patool"], env_var="RIGHTS_PRECHECK_C2PATOOL")
            self._tools_resolved = True
            self.config["has_exiftool"] = bool(self._exiftool_cache)
            self.config["has_c2patool"] = bool(self._c2patool_cache)
        return self._exiftool_cache, self._c2patool_cache

    def check_available(self) -> AvailabilityResult:
        exiftool, c2patool = self._resolve_tools()
        return AvailabilityResult(
            available=True,
            reason="Built-in image metadata & ledger inspection ready (optional ExifTool/c2patool/ImageHash/OpenCV)",
            resolved_binary=exiftool or c2patool,
            detected_version=__version__,
        )

    def components(self) -> list[ComponentRecord]:
        exiftool, c2patool = self._resolve_tools()
        records = [
            ComponentRecord(
                name="rights-precheck-image-inspector",
                version=__version__,
                role="detector",
                code_license="project-internal",
                commercial_status="verified",
                notes="图片元数据、C2PA 离线核验、本地近重复预分组与人脸最小存在性提醒",
            )
        ]
        if exiftool:
            records.append(ComponentRecord(
                name="exiftool",
                version="external",
                role="tool",
                code_license="Artistic-1.0-Perl OR GPL-1.0-or-later",
                source_url="https://exiftool.org/",
                commercial_status="verified",
            ))
        if c2patool:
            records.append(ComponentRecord(
                name="c2patool",
                version="external",
                role="tool",
                code_license="MIT OR Apache-2.0",
                source_url="https://github.com/contentauth/c2patool",
                commercial_status="verified",
                notes="离线模式运行；C2PA 验证通过不等于授权完整",
            ))
        for pkg, lic in (("imagehash", "BSD-2-Clause"), ("opencv-python", "Apache-2.0")):
            try:
                ver = importlib_metadata.version(pkg)
                records.append(ComponentRecord(name=pkg, version=ver, role="tool", code_license=lic, commercial_status="verified"))
            except importlib_metadata.PackageNotFoundError:
                pass
        return records

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        raw_images: list[dict[str, Any]] = []
        hash_entries: list[dict[str, Any]] = []
        sha_groups: dict[str, list[InventoryItem]] = {}
        failed_asset_ids: list[str] = []
        errors: list[dict[str, Any]] = []

        exiftool, c2patool = self._resolve_tools()
        for item in items:
            asset = item.asset
            sha_groups.setdefault(asset.content_id, []).append(item)
            meta = _extract_image_metadata(item.absolute_path, exiftool)
            c2pa = _check_c2pa(
                item.absolute_path,
                c2patool,
                work_dir=run_ctx.work_dir,
                network_allowed=run_ctx.network_allowed,
                meta_fields=meta.get("fields"),
            )
            if isinstance(c2pa, dict) and c2pa.get("status") == "error":
                # Record transient c2patool failure/timeout as retryable error so engine does NOT cache a failed probe!
                if asset.asset_id not in failed_asset_ids:
                    failed_asset_ids.append(asset.asset_id)
                errors.append({
                    "code": "c2pa_probe_failed",
                    "path": asset.path,
                    "message": f"c2patool 探测失败（{c2pa.get('error') or 'unknown_error'}），本次结果不写入缓存以便恢复后重试",
                    "retryable": True,
                })
            phash_info = _compute_perceptual_hashes(item.absolute_path)
            face_info = _detect_face_presence_yunet(item.absolute_path)
            ledger_entry, ledger_basis = self.rights_ledger.lookup_with_basis(asset.content_id, asset.path)
            wm_info = detect_stock_watermark_offline(
                item.absolute_path,
                meta_fields=meta.get("fields"),
            )

            if phash_info:
                hash_entries.append({"item": item, "hash": phash_info})

            raw_images.append({
                "asset_id": asset.asset_id,
                "path": asset.path,
                "metadata_tool": meta.get("tool"),
                "width": meta.get("width") or (phash_info.get("width") if phash_info else None),
                "height": meta.get("height") or (phash_info.get("height") if phash_info else None),
                "fields": meta.get("fields", {}),
                "c2pa": c2pa,
                "perceptual_hash": (
                    {"engine": phash_info["engine"], "phash": phash_info["phash"], "dhash": phash_info["dhash"]}
                    if phash_info
                    else None
                ),
                "face_signal": face_info,
                "watermark_signal": wm_info,
                "ledger_matched": ledger_entry is not None,
            })

            meta_lic, meta_author, meta_src = _extract_declared_from_fields(meta.get("fields", {}))
            raster_declared_licenses = _extract_all_declared_licenses_from_fields(meta.get("fields", {}))
            svg_embedded_licenses: list[str] = []
            svg_metadata_incomplete = False
            if item.absolute_path.suffix.lower() == ".svg":
                svg_text, svg_trunc, svg_dec_err = _read_bounded_svg_text(item.absolute_path)
                svg_embedded_licenses, svg_xml_err = (
                    _extract_svg_embedded_licenses_with_status(svg_text) if svg_text else ([], False)
                )
                svg_raster_lics, _ = _inspect_svg_embedded_rasters(svg_text) if svg_text else ([], [])
                for rl in svg_raster_lics:
                    if rl.lower() not in {x.lower() for x in svg_embedded_licenses}:
                        svg_embedded_licenses.append(rl)
                svg_metadata_incomplete = bool(svg_trunc or svg_dec_err or svg_xml_err)
                # For SVGs, derive license evidence EXCLUSIVELY from the namespace-aware SVG extractor + embedded rasters
                meta_lic = (
                    " AND ".join(f"({e})" if " " in e else e for e in svg_embedded_licenses)
                    if len(svg_embedded_licenses) > 1
                    else (svg_embedded_licenses[0] if svg_embedded_licenses else None)
                )
                embedded_declared_licenses = svg_embedded_licenses
            else:
                embedded_declared_licenses = raster_declared_licenses

            eff_w = meta.get("width") or (phash_info.get("width") if phash_info else None)
            eff_h = meta.get("height") or (phash_info.get("height") if phash_info else None)
            is_raster = item.absolute_path.suffix.lower() != ".svg"
            face_decode_failed = isinstance(face_info, dict) and face_info.get("status") in {"decode_failed", "error"}
            has_any_metadata_signal = bool(meta_lic or embedded_declared_licenses or (c2pa and c2pa.get("present")))
            if (
                is_raster
                and phash_info is None
                and face_decode_failed
                and not has_any_metadata_signal
                and ledger_entry is None
                and (eff_w is None or eff_h is None or not meta.get("fields"))
            ):
                if asset.asset_id not in failed_asset_ids:
                    failed_asset_ids.append(asset.asset_id)
                errors.append({
                    "code": "image_decode_failed",
                    "path": asset.path,
                    "message": "图片文件无法解码（可能损坏、截断或非有效图像编码）",
                    "retryable": False,
                })
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "image_decode",
                    "status": "not_detectable",
                    "risk": "not_assessable",
                    "_skip_policy": True,
                    "evidence": {
                        "metadata_tool": meta.get("tool"),
                        "face_signal_status": face_info.get("status") if isinstance(face_info, dict) else None,
                        "c2pa_status": c2pa.get("status") if c2pa else "not_installed",
                    },
                    "missing_evidence": ["图片文件无法解码（可能损坏、截断或格式异常），无法执行元数据、感知哈希与人脸核查"],
                    "recommendations": ["确认图片文件未损坏且编码有效后重新扫描"],
                })
                continue

            findings_by_asset.setdefault(asset.asset_id, []).append({
                "method": "image_metadata_and_rights",
                "candidate": {
                    "title": None,
                    "author": (ledger_entry.get("author") if ledger_entry else None) or meta_author,
                    "version": ledger_entry.get("license_version") if ledger_entry else None,
                    "source_url": (ledger_entry.get("source_url") if ledger_entry else None) or meta_src or asset.source_url,
                    "landing_page": ledger_entry.get("landing_page") if ledger_entry else None,
                },
                "license": {
                    "declared": (
                        (ledger_entry.get("license") if ledger_entry else None)
                        or meta_lic
                        or (" AND ".join(embedded_declared_licenses) if embedded_declared_licenses else None)
                    ),
                    "detected": (
                        " AND ".join(embedded_declared_licenses)
                        if embedded_declared_licenses
                        else meta_lic
                    ),
                    "concluded": None,
                    "license_url": ledger_entry.get("license_url") if ledger_entry else None,
                    "conditions": [],
                    "scope_checked": False,
                },
                "evidence": {
                    "raw_score": None,
                    "calibrated_confidence": None,
                    "metadata_tool": meta.get("tool"),
                    "metadata_fields": meta.get("fields", {}),
                    "c2pa_present": bool(c2pa and c2pa.get("present")),
                    "c2pa_status": c2pa.get("status") if c2pa else "not_installed",
                    "c2pa_scope": "offline_manifest_presence_and_structure_only",
                    **(
                        {"watermark_low_resolution_limit": True, "image_dimensions": wm_info.get("image_dimensions")}
                        if isinstance(wm_info, dict) and wm_info.get("low_resolution_ocr_limit")
                        else {}
                    ),
                    "perceptual_hash": phash_info["phash"] if phash_info else None,
                    "meta_declared_license": meta_lic,
                    "embedded_declared_licenses": embedded_declared_licenses,
                    "svg_metadata_incomplete": svg_metadata_incomplete,
                    "ledger_record": summarize_ledger_record(ledger_entry),
                    "ledger_match_basis": (
                        "sha256_verified"
                        if ledger_basis == "sha256"
                        else ("path_candidate_only" if ledger_basis == "path" else "none")
                    ),
                },
                "coverage": {
                    "database": "local-image-metadata-and-ledger",
                    "limitations": [
                        "元数据可能缺失或被篡改，不自动证明版权归属或授权完整",
                        "离线 C2PA 仅检测签名/清单结构存在性与基础完整性（不联网校验信任链，不代表真实性验证或授权完整）" if c2pa else "未安装 c2patool，仅做本地 JUMBF 结构存在性探测，未校验密码学签名",
                        "未执行全网视觉反向搜图；未发现候选不等于安全",
                    ],
                },
            })

            # Minimal face presence notice (strictly no identity, no embeddings, no web face search)
            if face_info and face_info.get("detected"):
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "image_face_presence_notice",
                    "status": "needs_information",
                    "risk": "needs_evidence",
                    "_skip_policy": True,
                    "evidence": {"face_detected": True, "face_count": face_info["face_count"]},
                    "missing_evidence": [FACE_NOTICE],
                    "recommendations": [FACE_NOTICE],
                })

            # Offline commercial stock / platform / generic proof & custom tiled watermark detection
            if isinstance(wm_info, dict) and (wm_info.get("detected") or wm_info.get("metadata_agency_hits")):
                wm_agencies = list(wm_info.get("agencies") or [])
                wm_categories = list(wm_info.get("watermark_categories") or [])
                meta_agencies = sorted({
                    h["agency_label"]
                    for h in (wm_info.get("metadata_agency_hits") or [])
                    if isinstance(h, dict) and h.get("agency_label")
                })
                all_agencies = list(dict.fromkeys([*wm_agencies, *meta_agencies]))
                primary_cat = (
                    "stock_agency"
                    if ("stock_agency" in wm_categories or (not wm_categories and meta_agencies))
                    else (wm_categories[0] if wm_categories else "stock_agency")
                )
                detected_label = (
                    "Commercial Stock License Required"
                    if primary_cat == "stock_agency"
                    else (
                        "Proof / Custom Watermark Detected"
                        if primary_cat == "generic_proof_or_tiled"
                        else "Platform Repost Watermark Detected"
                    )
                )
                findings_by_asset.setdefault(asset.asset_id, []).append({
                    "method": "image_stock_watermark",
                    "candidate": {
                        "title": ", ".join(all_agencies[:4]) if all_agencies else "Watermarked Asset",
                        "author": ", ".join(all_agencies[:3]) if all_agencies else None,
                        "version": None,
                        "source_url": None,
                        "landing_page": None,
                    },
                    "license": {
                        "declared": None,
                        "detected": detected_label,
                        "concluded": None,
                        "license_url": None,
                        "conditions": [],
                        "scope_checked": False,
                    },
                    "evidence": {
                        "raw_score": wm_info.get("top_ocr_conf"),
                        "calibrated_confidence": None,
                        "watermark_pixel_detected": bool(wm_info.get("detected")),
                        "watermark_category": primary_cat,
                        "watermark_categories": wm_categories,
                        "agencies": all_agencies,
                        "pixel_hits": wm_info.get("pixel_hits") or [],
                        "metadata_agency_hits": wm_info.get("metadata_agency_hits") or [],
                        "checked_angles": wm_info.get("checked_angles") or [],
                        "ocr_engine": wm_info.get("engine"),
                        "ledger_record": summarize_ledger_record(ledger_entry),
                        "ledger_match_basis": (
                            "sha256_verified"
                            if ledger_basis == "sha256"
                            else ("path_candidate_only" if ledger_basis == "path" else "none")
                        ),
                    },
                    "coverage": {
                        "database": "local-stock-platform-and-tiled-watermark-rules",
                        "limitations": [
                            "覆盖商业图库水印、主流内容/短视频平台角标与账号水印、通用防盗/样图词及自定义平铺水印（0°与±35°对比度增强 OCR）及元数据署名；纯图形无字水印或隐形数字盲水印仍需结合 AI 二审看图与人工复核"
                        ],
                    },
                })

        # Local near-duplicate grouping (perceptual hashes via ImageHash, or exact SHA-256 fallback)
        if len(hash_entries) >= 2:
            for i in range(len(hash_entries)):
                for j in range(i + 1, len(hash_entries)):
                    a_item = hash_entries[i]["item"]
                    b_item = hash_entries[j]["item"]
                    if a_item.asset.content_id == b_item.asset.content_id:
                        continue
                    if (
                        a_item.asset.parent_asset_id
                        and a_item.asset.parent_asset_id == b_item.asset.parent_asset_id
                    ):
                        continue
                    ha = hash_entries[i]["hash"]
                    hb = hash_entries[j]["hash"]
                    if ha.get("is_uniform") or hb.get("is_uniform"):
                        continue
                    dist_p = int(ha["_phash_obj"] - hb["_phash_obj"])
                    dist_d = int(ha["_dhash_obj"] - hb["_dhash_obj"])
                    wa, h_a = ha.get("width") or 0, ha.get("height") or 0
                    wb, h_b = hb.get("width") or 0, hb.get("height") or 0
                    aspect_ok = True
                    if wa > 0 and h_a > 0 and wb > 0 and h_b > 0:
                        ar_a = float(wa) / float(h_a)
                        ar_b = float(wb) / float(h_b)
                        aspect_ok = max(ar_a / max(1e-6, ar_b), ar_b / max(1e-6, ar_a)) <= 1.35
                    best_dist = min(dist_p, dist_d)
                    if aspect_ok and dist_p <= 8 and dist_d <= 10:
                        findings_by_asset.setdefault(a_item.asset.asset_id, []).append({
                            "method": "image_near_duplicate",
                            "status": "candidate_match",
                            "risk": "low",
                            "_skip_policy": True,
                            "candidate": {"title": b_item.asset.path, "source_url": b_item.asset.path},
                            "evidence": {
                                "raw_score": best_dist,
                                "calibrated_confidence": None,
                                "phash_hamming": dist_p,
                                "dhash_hamming": dist_d,
                                "duplicate_level": "suspected_near_duplicate",
                            },
                            "recommendations": ["两张图片感知哈希接近（疑似近重复/缩放/压缩副本），请确认来源与授权关系"],
                        })

        for cid, dup_items in sha_groups.items():
            if len(dup_items) > 1:
                findings_by_asset.setdefault("__workspace__", []).append({
                    "method": "image_exact_duplicate",
                    "status": "candidate_match",
                    "risk": "low",
                    "_skip_policy": True,
                    "evidence": {
                        "content_id": cid,
                        "duplicate_paths": [it.asset.path for it in dup_items],
                        "duplicate_level": "exact_duplicate",
                    },
                    "recommendations": ["以下图片文件内容完全一致（SHA-256 相同），可统一归档同一份来源与授权凭证"],
                })

        return WorkspaceDetectorResult(
            raw={"images": raw_images},
            findings_by_asset=findings_by_asset,
            failed_asset_ids=failed_asset_ids,
            errors=errors,
        )

    def evaluate_with_context(
        self,
        result: WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> WorkspaceDetectorResult:
        evaluated_map: dict[str, list[dict[str, Any]]] = {}
        for asset_key, templates in result.findings_by_asset.items():
            out_list: list[dict[str, Any]] = []
            for raw_template in templates:
                template = deepcopy(raw_template)
                if template.get("_skip_policy"):
                    template.pop("_skip_policy", None)
                    out_list.append(template)
                    continue

                if template.get("method") == "image_stock_watermark":
                    evidence = template.get("evidence", {})
                    ledger = evidence.get("ledger_record")
                    match_basis = str(evidence.get("ledger_match_basis") or "none")
                    agencies = [str(a) for a in (evidence.get("agencies") or []) if a]
                    agency_str = " / ".join(agencies[:4]) or "商业图库"
                    pixel_hit = bool(evidence.get("watermark_pixel_detected"))
                    wm_cat = str(evidence.get("watermark_category") or "stock_agency")
                    pixel_hits = evidence.get("pixel_hits") or []
                    restricted_use = usage.commercial_use == "yes" or usage.distribution in {"public", "distribution"}

                    ledger_ok = False
                    if isinstance(ledger, dict) and match_basis == "sha256_verified":
                        ok_scope, _gaps = ledger_covers_usage(ledger, usage)
                        ledger_ok = bool(ok_scope and ledger.get("license") and (ledger.get("source_url") or ledger.get("landing_page")))

                    if pixel_hit:
                        if ledger_ok:
                            template["status"] = "candidate_match"
                            template["risk"] = "medium"
                            template["license"]["conditions"] = ["watermarked_preview_replace_with_master"]
                            template["license"]["scope_checked"] = False
                            template["missing_evidence"] = [
                                f"图片像素中仍检出可见水印（{agency_str}）；即使台账已登记授权，对外发布前仍须替换为无水印正版原件"
                            ]
                            template["recommendations"] = [
                                f"替换为无水印正版原件（{agency_str}），并更新 --rights-ledger 中的新文件 SHA-256"
                            ]
                        elif wm_cat == "platform_repost":
                            template["status"] = "candidate_match"
                            template["risk"] = "medium" if restricted_use else "needs_evidence"
                            template["license"]["conditions"] = ["platform_watermark_repost_check"]
                            template["license"]["scope_checked"] = False
                            template["missing_evidence"] = [
                                f"图片/帧中检出内容或短视频平台角标/账号水印（{agency_str}），疑似二次搬运或平台来源素材，缺少原作者授权证明"
                            ]
                            template["recommendations"] = [
                                f"核实该素材（{agency_str}）的原作者书面授权并获取无水印原件，或替换为自有/已清权开放许可素材"
                            ]
                        elif wm_cat == "generic_proof_or_tiled":
                            has_strong_proof = any(
                                isinstance(h, dict) and h.get("match_strength") == "strong_proof"
                                for h in pixel_hits
                            )
                            template["status"] = (
                                "confirmed_conflict"
                                if (restricted_use and has_strong_proof)
                                else "candidate_match"
                            )
                            template["risk"] = "high" if restricted_use else "medium"
                            template["license"]["conditions"] = ["custom_or_proof_watermark_detected", "commercial_license_required"]
                            template["license"]["scope_checked"] = bool(restricted_use and has_strong_proof)
                            template["missing_evidence"] = [
                                f"图片像素中检出通用防盗/样图或自定义平铺水印（{agency_str}），且没有对应的有效授权凭证"
                            ]
                            template["recommendations"] = [
                                f"立即清除或替换该带水印素材（{agency_str}）；如确属自有或已获权利人授权，请换用无水印原件并留存授权凭证"
                            ]
                        else:
                            template["status"] = "confirmed_conflict" if restricted_use else "candidate_match"
                            template["risk"] = "high" if restricted_use else "medium"
                            template["license"]["conditions"] = ["stock_watermark_unlicensed_preview", "commercial_license_required"]
                            template["license"]["scope_checked"] = bool(restricted_use)
                            template["missing_evidence"] = [
                                f"图片像素中检出商业图库样图水印（{agency_str}），且没有对应的有效商业授权凭证"
                            ]
                            template["recommendations"] = [
                                f"立即清除或替换该带水印样图；如需继续使用请向 {agency_str} 购买正式商业授权并下载无水印原图，并留存授权凭证"
                            ]
                        out_list.append(template)
                        continue

                    # Metadata-only stock agency credit/source without visible pixel watermark
                    if ledger_ok:
                        template["status"] = "verified_license"
                        template["risk"] = "low"
                        template["license"]["concluded"] = ledger.get("license")
                        template["license"]["scope_checked"] = True
                        template["missing_evidence"] = []
                        template["recommendations"] = [f"图片元数据标注商业图库来源（{agency_str}），已在精确 SHA-256 台账中完成商业授权核验"]
                    else:
                        template["status"] = "candidate_match"
                        template["risk"] = "medium" if restricted_use else "needs_evidence"
                        template["license"]["conditions"] = ["stock_agency_license_verification_required"]
                        template["license"]["scope_checked"] = False
                        template["missing_evidence"] = [
                            f"图片元数据（EXIF/IPTC/XMP）标注商业图库来源（{agency_str}），缺少对应的商业授权购买凭证与授权范围核验"
                        ]
                        template["recommendations"] = [
                            f"向 {agency_str} 核对订单授权范围（用途/区域/期限/印数）并留存购买凭证，或替换为已核验开源图片"
                        ]
                    out_list.append(template)
                    continue

                evidence = template.get("evidence", {})
                ledger = evidence.get("ledger_record")
                match_basis = str(evidence.get("ledger_match_basis") or "none")
                meta_declared = evidence.get("meta_declared_license")
                embedded_list = [
                    str(x)
                    for x in (evidence.get("embedded_declared_licenses") or [])
                    if isinstance(x, str) and x.strip()
                ]
                # Combine embedded SVG declarations (preferred) or raster metadata declaration for conjunctive evaluation
                meta_exprs = embedded_list if embedded_list else ([meta_declared] if isinstance(meta_declared, str) and meta_declared.strip() else [])
                meta_state, meta_reasons, _meta_triggers = evaluate_conjunctive_usage_restrictions(meta_exprs, usage)

                ledger_lic = ledger.get("license") if isinstance(ledger, dict) else None
                ledger_state, ledger_reasons = (
                    evaluate_expression_usage_restrictions(ledger_lic, usage)
                    if (isinstance(ledger, dict) and match_basis == "sha256_verified")
                    else ("compatible", [])
                )
                all_dims_known = (
                    usage.distribution != "unknown" and usage.modifications != "unknown"
                )

                # Joint NC / ND / OR-alternative conflict from embedded metadata OR exact-SHA256 ledger -> confirmed_conflict
                trigger_exprs: list[str] = []
                if meta_state in {"conflict", "needs_info"}:
                    for trig in (_meta_triggers or ([meta_declared] if meta_declared else [])):
                        if isinstance(trig, str) and trig.strip() and trig.strip() not in trigger_exprs:
                            trigger_exprs.append(trig.strip())
                if ledger_state in {"conflict", "needs_info"} and isinstance(ledger_lic, str) and ledger_lic.strip():
                    if ledger_lic.strip() not in trigger_exprs:
                        trigger_exprs.append(ledger_lic.strip())
                trigger_expr_str = " AND ".join(trigger_exprs) if trigger_exprs else None

                if meta_state == "conflict" or ledger_state == "conflict":
                    extra_invalid: list[str] = []
                    if isinstance(ledger, dict):
                        _ok_tmp, tmp_gaps = ledger_covers_usage(ledger, usage)
                        extra_invalid = [g for g in tmp_gaps if "类型无效" in g or "cleared == false" in g]
                    conds = sorted(set(meta_reasons) | set(ledger_reasons))
                    template["status"] = "confirmed_conflict"
                    template["risk"] = "high"
                    if trigger_expr_str:
                        template["evidence"]["conflicting_trigger_licenses"] = list(trigger_exprs)
                        template["license"]["detected"] = trigger_expr_str
                        if not template["license"].get("declared"):
                            template["license"]["declared"] = trigger_expr_str
                    template["license"]["concluded"] = None
                    template["license"]["conditions"] = conds
                    template["license"]["scope_checked"] = bool(
                        (usage.commercial_use != "unknown" or "non_commercial_restriction" in conds)
                        and all_dims_known
                        and not extra_invalid
                        and match_basis != "path_candidate_only"
                    )
                    template["missing_evidence"] = [
                        "图片内嵌许可或授权记录声明的所有可选许可分支均与当前商业/修改分发场景冲突",
                        *extra_invalid,
                    ]
                    template["recommendations"] = [
                        "替换为允许当前商业与修改分发场景的开放/商业许可素材，或另行取得权利人书面授权"
                    ]
                    out_list.append(template)
                    continue

                if meta_state == "needs_info" or ledger_state == "needs_info":
                    extra_invalid = []
                    if isinstance(ledger, dict):
                        _ok_tmp, tmp_gaps = ledger_covers_usage(ledger, usage)
                        extra_invalid = [g for g in tmp_gaps if "类型无效" in g or "cleared == false" in g]
                    conds = sorted(set(meta_reasons) | set(ledger_reasons))
                    template["status"] = "needs_information"
                    template["risk"] = "medium"
                    if trigger_expr_str:
                        template["evidence"]["conflicting_trigger_licenses"] = list(trigger_exprs)
                        template["license"]["detected"] = trigger_expr_str
                        if not template["license"].get("declared"):
                            template["license"]["declared"] = trigger_expr_str
                    template["license"]["concluded"] = None
                    template["license"]["conditions"] = conds
                    template["license"]["scope_checked"] = False
                    template["missing_evidence"] = [
                        "图片声明包含受限许可条款（如禁止演绎 ND 或组合 OR 限制），需明确 modifications/distribution 场景后方可确认清权",
                        *extra_invalid,
                    ]
                    template["recommendations"] = ["补充修改与分发场景信息；若涉及冲突用途须替换或另行取得书面授权"]
                    out_list.append(template)
                    continue

                if isinstance(ledger, dict):
                    missing: list[str] = []
                    if not ledger.get("landing_page") and not ledger.get("source_url"):
                        missing.append("授权台账缺少原始落地页或来源 URL")
                    if not ledger.get("license"):
                        missing.append("授权台账缺少具体作品许可版本")
                    ok_scope, scope_gaps = ledger_covers_usage(ledger, usage)
                    if not ok_scope:
                        missing.extend(scope_gaps)
                    if evidence.get("svg_metadata_incomplete"):
                        missing.append("SVG 文件超限截断、编码异常或 XML 解析失败，未能完整读取内嵌许可与 RDF 元数据")
                    if not missing and usage.commercial_use != "unknown" and match_basis == "sha256_verified":
                        template["status"] = "verified_license"
                        template["risk"] = "low"
                        template["license"]["concluded"] = ledger.get("license")
                        template["license"]["scope_checked"] = True
                        template["missing_evidence"] = []
                        template["recommendations"] = ["图片许可与来源已在精确 SHA-256 台账核验；请按要求保留署名并注意人像/商标等独立权利边界"]
                    elif match_basis == "path_candidate_only":
                        cand_state, cand_reasons = evaluate_expression_usage_restrictions(ledger_lic, usage)
                        cand_conflict = cand_state == "conflict"
                        template["status"] = "candidate_match"
                        template["risk"] = (
                            "high"
                            if cand_conflict
                            else ("medium" if (missing or usage.commercial_use == "yes" or cand_state == "needs_info") else "needs_evidence")
                        )
                        template["license"]["concluded"] = None
                        template["license"]["scope_checked"] = False
                        if cand_conflict:
                            template["license"]["conditions"] = [f"{r}_candidate" for r in cand_reasons]
                        template["missing_evidence"] = [
                            (
                                "路径同名候选台账标明与当前场景冲突的限制条款（未绑定精确 SHA-256），请核验当前图片真实来源与许可"
                                if cand_conflict
                                else "授权台账仅按相对路径匹配（未绑定精确 SHA-256），无法防止同名替换图片误用旧授权"
                            ),
                            *missing,
                        ]
                        template["recommendations"] = ["请核验图片文件内容并将其精确 SHA-256 写入 --rights-ledger 后完成清权"]
                    else:
                        if not missing and usage.commercial_use == "unknown":
                            missing.append("未提供商业使用场景（commercial_use=unknown），无法完成授权范围最终核对")
                        template["status"] = "needs_information"
                        template["risk"] = "medium" if usage.commercial_use == "yes" else "needs_evidence"
                        template["missing_evidence"] = missing
                        template["recommendations"] = ["在授权台账中补齐原始落地页、许可版本、署名要求及适用场景"]
                else:
                    template["status"] = "needs_information"
                    template["risk"] = "medium" if usage.commercial_use == "yes" else "needs_evidence"
                    no_ledger_missing = ["图片仅有文件本身，缺少可追溯来源页与授权凭证"]
                    if evidence.get("svg_metadata_incomplete"):
                        no_ledger_missing.append("SVG 文件超限截断或编码解析异常，未能完整读取内嵌许可与 RDF 元数据")
                    template["missing_evidence"] = no_ledger_missing
                    template["recommendations"] = [
                        "补充原始下载落地页、作者、许可版本与授权凭证；或替换为经核验的开放许可图片"
                    ]
                # P2-2: Flag versionless CC declarations (e.g. CC-BY / CC-BY-SA without version) without fabricating 4.0
                lic_expr_check = (template.get("license") or {}).get("declared") or (template.get("license") or {}).get("detected")
                if is_versionless_cc_expression(lic_expr_check):
                    template["evidence"]["license_version_unspecified"] = True
                    ver_msg = "文件内许可声明未标明具体版本号（如 CC-BY / CC-BY-SA），需回源确认具体协议版本（如 3.0 / 4.0）"
                    ver_rec = "回溯原始发布页确认该 CC 协议的具体版本号及署名/共享要求，请勿默认假定为 4.0"
                    if ver_msg not in template.get("missing_evidence", []):
                        template.setdefault("missing_evidence", []).append(ver_msg)
                    if ver_rec not in template.get("recommendations", []):
                        template.setdefault("recommendations", []).append(ver_rec)
                out_list.append(template)
            evaluated_map[asset_key] = out_list
        return WorkspaceDetectorResult(
            raw=result.raw,
            findings_by_asset=evaluated_map,
            derived_assets=result.derived_assets,
            failed_asset_ids=result.failed_asset_ids,
            errors=result.errors,
            warnings=result.warnings,
        )
