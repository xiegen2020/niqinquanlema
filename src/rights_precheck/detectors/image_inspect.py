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
    _read_bounded_svg_text,
)
from .policy import (
    classify_license_expression,
    evaluate_conjunctive_usage_restrictions,
    evaluate_expression_usage_restrictions,
    expression_requires_no_derivatives,
)

if TYPE_CHECKING:
    from ..inventory import InventoryItem

FACE_NOTICE = "检测到人脸，可能涉及人像授权，请确认素材授权是否覆盖当前用途。"
XMP_RE = re.compile(rb"<x:xmpmeta\b.*?</x:xmpmeta>", re.DOTALL | re.IGNORECASE)
RIGHTS_XML_KEYS = ("rights", "usageterms", "webstatement", "license", "copyright", "creator", "author", "source")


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


def _detect_c2pa_jumbf_builtin(path: Path) -> dict[str, Any]:
    """Bounded pure-Python C2PA JUMBF container probe (JPEG APP11 / PNG caBX / WebP C2PA) when c2patool is absent."""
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

    # Generic XMP / IPTC / Pillow EXIF scan for raster images;
    # SVGs are handled strictly via the shared namespace-aware SVG extractor so unrelated namespaces never pollute license evidence!
    if ext != ".svg":
        xmp_match = XMP_RE.search(raw)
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
                        if any(tok in lower for tok in ("copyright", "rights", "license", "author", "artist", "creator", "credit", "source", "usageterms", "webstatement", "comment")):
                            interesting[key] = str(val)[:400]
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
) -> dict[str, Any] | None:
    if not c2patool_bin:
        return _detect_c2pa_jumbf_builtin(path)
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
        if "no claim" in lowered or "no jumb" in lowered or "no manifest" in lowered or "not found" in lowered:
            return {"tool": "c2patool", "status": "no_manifest", "present": False, "note": stderr}
        return {"tool": "c2patool", "status": "error", "present": False, "error": stderr}
    try:
        payload = json.loads(res.stdout)
        return {
            "tool": "c2patool",
            "status": "verified_offline",
            "present": True,
            "network_trust_checked": False,
            "remote_manifest_fetch_allowed": bool(network_allowed),
            "active_manifest": payload.get("active_manifest") if isinstance(payload, dict) else None,
            "raw": payload,
        }
    except json.JSONDecodeError:
        return {"tool": "c2patool", "status": "error", "present": False, "error": "non-JSON output"}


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
            rgb = img.convert("RGB")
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
            }
    except Exception:
        pass
    # Pure-Pillow 64-bit dHash + aHash offline fallback when `imagehash` is not installed
    try:
        with pil_image.open(path) as img:
            w, h = img.width, img.height
            resampling = getattr(pil_image, "Resampling", pil_image)
            lanczos = getattr(resampling, "LANCZOS", getattr(pil_image, "ANTIALIAS", 1))
            gray_d = img.convert("L").resize((9, 8), lanczos)
            px_d = list(gray_d.getdata())
            d_bits = 0
            for row in range(8):
                base = row * 9
                for col in range(8):
                    if px_d[base + col] > px_d[base + col + 1]:
                        d_bits |= 1 << (row * 8 + col)
            gray_a = img.convert("L").resize((8, 8), lanczos)
            px_a = list(gray_a.getdata())
            avg = sum(px_a) / 64.0
            a_bits = 0
            for idx, val in enumerate(px_a):
                if val > avg:
                    a_bits |= 1 << idx
            ph_obj = _BitHash(a_bits)
            dh_obj = _BitHash(d_bits)
            return {
                "engine": "pillow-dhash-builtin",
                "version": importlib_metadata.version("Pillow"),
                "phash": str(ph_obj),
                "dhash": str(dh_obj),
                "_phash_obj": ph_obj,
                "_dhash_obj": dh_obj,
                "width": w,
                "height": h,
            }
    except Exception:
        return None


def _detect_face_presence_yunet(path: Path) -> dict[str, Any] | None:
    """Minimal offline face existence signal (OpenCV YuNet when configured, else OpenCV built-in Haar alt2 + eye confirmation); never identifies or stores embeddings."""
    if path.suffix.lower() == ".svg":
        return None
    try:
        cv2 = importlib.import_module("cv2")
    except Exception:
        return None

    model_path_str = os.environ.get("RIGHTS_PRECHECK_YUNET_MODEL", "").strip()
    if model_path_str:
        model_path = Path(model_path_str).expanduser()
        if model_path.is_file():
            try:
                img = cv2.imread(str(path))
                if img is None:
                    return None
                h, w = img.shape[:2]
                detector = cv2.FaceDetectorYN.create(str(model_path), "", (w, h), 0.7, 0.3, 50)
                _, faces = detector.detect(img)
                count = 0 if faces is None else int(len(faces))
                return {"detected": count > 0, "face_count": count, "engine": "opencv-yunet"}
            except Exception:
                return None

    # Built-in offline fallback using OpenCV's bundled Haar alt2 + eye verification (zero network/external downloads)
    try:
        hc_dir = Path(cv2.data.haarcascades)
        face_xml = hc_dir / "haarcascade_frontalface_alt2.xml"
        eye_xml = hc_dir / "haarcascade_eye.xml"
        eye_glass_xml = hc_dir / "haarcascade_eye_tree_eyeglasses.xml"
        if not face_xml.is_file():
            return None
        # Support Unicode paths on Windows via numpy.fromfile + cv2.imdecode
        np_mod = importlib.import_module("numpy")
        buf = np_mod.fromfile(str(path), dtype=np_mod.uint8)
        img = cv2.imdecode(buf, cv2.IMREAD_COLOR) if buf.size > 0 else None
        if img is None:
            return None
        h, w = img.shape[:2]
        if min(h, w) < 64:
            return {"detected": False, "face_count": 0, "engine": "opencv-haar-alt2"}
        scale = min(1.0, 1000.0 / float(max(h, w)))
        if scale < 1.0:
            img = cv2.resize(img, (max(1, int(w * scale)), max(1, int(h * scale))))
        gray = cv2.equalizeHist(cv2.cvtColor(img, cv2.COLOR_BGR2GRAY))
        face_clf = cv2.CascadeClassifier(str(face_xml))
        min_face = max(36, int(min(gray.shape[:2]) * 0.05))
        raw_faces = face_clf.detectMultiScale(
            gray, scaleFactor=1.1, minNeighbors=5, minSize=(min_face, min_face)
        )
        if len(raw_faces) == 0:
            return {"detected": False, "face_count": 0, "engine": "opencv-haar-alt2"}
        eye_clf = cv2.CascadeClassifier(str(eye_xml)) if eye_xml.is_file() else None
        eye_g_clf = cv2.CascadeClassifier(str(eye_glass_xml)) if eye_glass_xml.is_file() else None
        verified = 0
        for (fx, fy, fw, fh) in raw_faces:
            if eye_clf is None and eye_g_clf is None:
                verified += 1
                continue
            roi = gray[fy : fy + max(1, int(fh * 0.65)), fx : fx + fw]
            eyes = (
                eye_clf.detectMultiScale(roi, scaleFactor=1.1, minNeighbors=3, minSize=(8, 8))
                if eye_clf is not None
                else ()
            )
            if len(eyes) == 0 and eye_g_clf is not None:
                eyes = eye_g_clf.detectMultiScale(roi, scaleFactor=1.1, minNeighbors=3, minSize=(8, 8))
            if len(eyes) >= 1:
                verified += 1
        return {"detected": verified > 0, "face_count": verified, "engine": "opencv-haar-alt2"}
    except Exception:
        return None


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
            rules_version="image-rules-2026-12-v8",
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
                "ledger_matched": ledger_entry is not None,
            })

            meta_lic, meta_author, meta_src = _extract_declared_from_fields(meta.get("fields", {}))
            svg_embedded_licenses: list[str] = []
            svg_metadata_incomplete = False
            if item.absolute_path.suffix.lower() == ".svg":
                svg_text, svg_trunc, svg_dec_err = _read_bounded_svg_text(item.absolute_path)
                svg_embedded_licenses, svg_xml_err = (
                    _extract_svg_embedded_licenses_with_status(svg_text) if svg_text else ([], False)
                )
                svg_metadata_incomplete = bool(svg_trunc or svg_dec_err or svg_xml_err)
                # For SVGs, derive license evidence EXCLUSIVELY from the namespace-aware SVG extractor
                meta_lic = " AND ".join(svg_embedded_licenses) if svg_embedded_licenses else None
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
                    "declared": (ledger_entry.get("license") if ledger_entry else None) or meta_lic,
                    "detected": None,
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
                    "perceptual_hash": phash_info["phash"] if phash_info else None,
                    "meta_declared_license": meta_lic,
                    "embedded_declared_licenses": svg_embedded_licenses,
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
                        "C2PA 验证通过不等于版权清晰或授权完整" if c2pa else "未安装 c2patool，未执行 C2PA 签名验证",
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
                    dist_p = int(hash_entries[i]["hash"]["_phash_obj"] - hash_entries[j]["hash"]["_phash_obj"])
                    dist_d = int(hash_entries[i]["hash"]["_dhash_obj"] - hash_entries[j]["hash"]["_dhash_obj"])
                    best_dist = min(dist_p, dist_d)
                    if best_dist <= 8:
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
                if meta_state == "conflict" or ledger_state == "conflict":
                    extra_invalid: list[str] = []
                    if isinstance(ledger, dict):
                        _ok_tmp, tmp_gaps = ledger_covers_usage(ledger, usage)
                        extra_invalid = [g for g in tmp_gaps if "类型无效" in g or "cleared == false" in g]
                    conds = sorted(set(meta_reasons) | set(ledger_reasons))
                    template["status"] = "confirmed_conflict"
                    template["risk"] = "high"
                    template["license"]["concluded"] = None
                    template["license"]["conditions"] = conds
                    template["license"]["scope_checked"] = bool(
                        (usage.commercial_use != "unknown" or "non_commercial_restriction" in conds)
                        and all_dims_known
                        and not extra_invalid
                        and match_basis != "path_candidate_only"
                    )
                    template["missing_evidence"] = [
                        "图片内嵌许可或精确台账声明的所有可选许可分支均与当前商业/修改分发场景冲突",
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
                    no_ledger_missing = ["图片仅有文件本身，缺少可追溯来源页与授权台账凭证"]
                    if evidence.get("svg_metadata_incomplete"):
                        no_ledger_missing.append("SVG 文件超限截断或编码解析异常，未能完整读取内嵌许可与 RDF 元数据")
                    template["missing_evidence"] = no_ledger_missing
                    template["recommendations"] = [
                        "补充原始下载落地页、作者、许可版本与授权凭证至 --rights-ledger；或替换为经核验的开放许可图片"
                    ]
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
