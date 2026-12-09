# Third-Party Notices and Component Licenses

`rights-precheck` itself is licensed under the MIT License (`LICENSE`). Its core runtime uses only the Python standard library (`dependencies = []`).

When optional Python packages, external CLI tools, models, datasets, or font catalogs are installed or invoked by the user, their respective licenses and distribution terms apply independently:

## 1. Optional External CLI Tools

| Component | Role | Code / Binary License | Dataset / Output License | Commercial & Distribution Notes |
|---|---|---|---|---|
| **ScanCode Toolkit** (`scancode-toolkit`) | Code license & copyright scanner | Apache-2.0 | **CC-BY-4.0** (reference license dataset) | Retain attribution and third-party notices when redistributing reports derived from ScanCode reference rules. |
| **REUSE Tool** (`reuse`) | SPDX header & DEP-5/REUSE.toml compliance | GPL-3.0-or-later | N/A | Invoked out-of-process via CLI; do not bundle GPL binary without complying with GPL-3.0 source obligations. |
| **FFmpeg / ffprobe** | Audio/video demuxing, filtering & frame extraction | LGPL-2.1+ or GPL-2.0+/GPL-3.0+ (check `ffmpeg -buildconf`) | N/A | Never distribute builds compiled with `--enable-nonfree`. Inspect `doctor` output (`ffmpeg_build_audit`) before bundling. |
| **c2patool** | Offline C2PA Content Credentials verification | MIT OR Apache-2.0 | N/A | Verification confirms cryptographic provenance only, not copyright clearance. |
| **ExifTool** | Deep EXIF/IPTC/XMP metadata extraction | Artistic-1.0-Perl OR GPL-1.0-or-later | N/A | Invoked out-of-process via CLI. |
| **Chromaprint (`fpcalc`)** | Local acoustic fingerprinting | LGPL-2.1 (or GPL if built with FFTW3) | N/A | AcoustID public lookup service is non-commercial by default and disabled unless explicitly opted in. |
| **Docling** | Advanced PDF/Office document extraction | MIT | Model weights reviewed separately | Optional external CLI; verify downloaded model weight licenses prior to commercial redistribution. |
| **OSS Review Toolkit (ORT)** | Full transitive dependency analyzer | Apache-2.0 | N/A | Optional external CLI. |

## 2. Optional Python Packages

| Package | Role | License | Notes |
|---|---|---|---|
| **Pillow** | Image decoding, EXIF, glyph rendering | MIT-CMU | Permissive. |
| **psd-tools** | Offline Photoshop PSD/PSB layer metadata and saved composite extraction | MIT | Optional package. |
| **fontTools** (`fonttools`, `brotli`) | SFNT/WOFF/WOFF2/TTC font inspection | MIT | Tool is MIT; inspected font files must be cleared individually by SHA-256. |
| **RapidFuzz** | Sentence alignment & fuzzy similarity | MIT | Permissive. |
| **datasketch** | MinHash LSH near-duplicate indexing | MIT | Permissive. |
| **Trafilatura** | HTML main-content extraction | Apache-2.0 (>= 1.8.0) | Ensure version >= 1.8.0 (earlier versions used GPL-3.0). |
| **Extruct** | JSON-LD / Microdata / OpenGraph / RDFa extraction | BSD-3-Clause | Permissive. |
| **pypdf** | Lightweight offline PDF text/metadata/font fallback | BSD-3-Clause | Optional lightweight PDF fallback when Docling is not installed. |
| **ImageHash** | Perceptual hashing (pHash/dHash) | BSD-2-Clause | Permissive. |
| **OpenCV (`opencv-python`)** | Offline Haar/YuNet face presence notice & image processing | Apache-2.0 | Only outputs face-presence notice; no identity recognition or embeddings stored. |
| **RapidOCR (`rapidocr-onnxruntime`)** | Offline OCR for video frames & screen-font inspection | Apache-2.0 (code) | Verify bundled PaddleOCR/ONNX weight licenses separately before commercial redistribution. |
| **scikit-learn** | Unsupervised visual style clustering | BSD-3-Clause | Permissive. |
| **faster-whisper** | Offline audio-to-text transcription | MIT (code) | OpenAI Whisper model weights are MIT; verify custom checkpoints independently. Never downloads weights unless pre-cached locally. |
| **pysubs2** | ASS/SSA/SRT/WebVTT subtitle parsing | MIT | Permissive. |
| **PySceneDetect (`scenedetect`)** | Video scene boundary detection | BSD-3-Clause | Permissive. |

## 3. Built-in Catalogs & Excluded Non-Commercial Models

- **Commercial Font Reference Catalog (`src/rights_precheck/data/commercial_fonts.json`)**: Selected family, variation and PostScript name metadata from the [Adobe Typekit API](https://fonts.adobe.com/docs/api/font_library). This catalog contains metadata and source links. The font software and its usage terms are supplied by the respective providers.

- **Built-in Free-Commercial Font Catalog (`src/rights_precheck/data/free_commercial_fonts.json`)**: Metadata directory only (112 cataloged free-commercial fonts, 63 with verified official HTTPS sync sources; no commercial font binaries are redistributed in this repository). Downloaded fonts via `font-db sync` remain governed by their upstream font licenses (SIL OFL-1.1, Apache-2.0, MIT, or vendor free-commercial terms).
- **Optional Read-Only Local OS Commercial System-Font Anchors (`--check-system-commercial-fonts`)**: Inspects locally installed Windows/macOS commercial system fonts (`.ttf`/`.ttc`) read-only in place solely as negative comparison anchors to suppress false free-font matches and flag likely commercial system fonts. No OS font binaries are copied, bundled, cached, redistributed, or whitelisted.
- **Optional Offline FontDNA-V2 Tie-Break Reranker (`--enable-fontdna`, `ClosedBrain/FontDNA-V2`)**: Opt-in strictly offline ONNX reranker (`glyphdna.onnx`, never auto-downloaded, not bundled in this repository). Model card specifies MIT license, but the underlying training font dataset is not fully disclosed; therefore registered in `detectors_manifest` with `commercial_status = "review_required"` and strictly restricted to tie-breaking without inflating geometric scores or loosening low-risk thresholds.
- **Strictly Excluded from Default Distribution**: Non-commercial ML weights (`Mixfont Lens`, `Fontina`, `FontCLIP`), unreviewed `Demucs` weights (opt-in only), unbundled `FontDNA-V2` weights (opt-in offline only), and AGPL/patent-sensitive audio fingerprint engines (`Panako`, `Essentia`) are excluded from default installation.
