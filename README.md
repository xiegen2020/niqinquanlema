<p align="center">
  <img src="./docs/assets/icon.png" alt="你侵权了吗 / rights-precheck" width="120" />
</p>

<h1 align="center">你侵权了吗？ · niqinquanlema (<code>rights-precheck</code>)</h1>

<p align="center">
  <strong>跨媒介版权、商标与许可风险离线预检 Skill / Offline Cross-Media Copyright, Trademark &amp; License Precheck</strong>
</p>

<p align="center">
  <a href="#简体中文">简体中文</a> · <a href="#english">English</a>
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-0.3.0-111111" />
  <img alt="Python" src="https://img.shields.io/badge/python-3.11%2B-111111" />
  <img alt="Core Dependencies" src="https://img.shields.io/badge/core_deps-stdlib_only-2ea44f" />
  <img alt="License" src="https://img.shields.io/badge/license-MIT-D93829" />
</p>

---

<a id="简体中文"></a>
## 简体中文

### 为什么做这个工具？

**核心目的：帮你在代码上线、文章发布、设计交付或视频导出前，纯离线规避版权、商标与商用授权风险，尽量避免作品发布后踩雷、收到侵权律师函、被索赔甚至被起诉。**

工具采用**确定性脚本一审取证 + AI 灰区二审**架构，零第三方必需依赖即可在本地离线运行，直接交付带截图依据的红黄绿 Markdown 审查报告文件夹（`README.md`、`details.md`、`ai-review.md`、`review-queue.csv`、`appendix/audit-metadata.md` 与 `evidence/`）。

> **合规边界声明**：本工具用于发版前**风险预检与证据留痕**，不构成正式司法侵权判定；检测命中不证明侵权，未命中也不代表绝对安全。

#### 典型使用场景
- **程序员 / 独立开发者**：交付商业项目或发布开源仓库前，排查误引入的 GPL/AGPL 强传染依赖、商业收费图标库或漏带的第三方开源声明，避免项目上线后引发协议违约与版权纠纷。
- **视频创作者 / 剪辑师**：成片导出或接商单投稿前，提前查清未导出剪辑工程或成片里的商用字体、带水印素材与配乐 BGM 授权风险，避免视频下架或被版权方追责索赔。
- **淘宝 / 电商商家与设计师**：上架主图、详情页 PSD 或宣传物料前，排查误用的未授权商业字库、图库残留水印、品牌商标与真人肖像风险，避免遭批量维权起诉。

---

### 7 大核心检测模块（覆盖 110+ 种常见文件格式）

| 模块 | 覆盖能力与检测重点 |
|---|---|
| **1. 代码、开源协议与传递依赖** | 57 种源码/配置、`LICENSE*`/SPDX 头、12 大生态离线锁文件（npm/pnpm/Cargo/Go/uv/Poetry/Composer/Maven/Gradle/NuGet/SwiftPM/CocoaPods）+ 可选 ScanCode / REUSE；支持导出 SPDX 2.3、CycloneDX、SARIF、`THIRD-PARTY-NOTICES.md` 与 GitHub PR 门禁评论。 |
| **2. 图标与第三方商标** | 扫描包清单、代码静态引用（阿里 iconfont / FontAwesome / Flaticon / Noun Project / Iconify / CSS / ArkTS）及 `.svg`/`.ico` 内嵌许可与第三方品牌商标提醒。 |
| **3. 文章、网页与办公文档** | 支持 HTML/JSON-LD/Markdown/DOCX/PPTX/XLSX/PDF（含纯扫描版 PDF 离线 RapidOCR 回填、HTML `citation_author` 与 PDF 首页保守作者抽取、PDF/DOCX/PPTX 内嵌图与字库拆包回流）；支持本地交叉查重与 `--reference-corpus` 双侧对齐查重。 |
| **4. 图片与 Photoshop 工程** | 覆盖 13 种位图/矢量图 + PSD/PSB：权利相关 EXIF/IPTC/XMP 元数据、38+ 家国内外商业图库与内容平台离线水印检测（短边 `<80px` 跳过、`<200px` 标低分辨率提示）、离线 C2PA 清单结构检查、近重复分组、本地 YuNet/Haar 正面+侧脸人脸提醒；安装 `psd-tools` 后可解析 PSD/PSB 文字图层、字体名、智能对象清单及合成预览。 |
| **5. 字体 A+B 线与商业名录** | A 线解析 TTF/OTF/TTC/WOFF/WOFF2 及文档内嵌字库（Type 1/CFF/EOT/ODTTF）+ 官方 SHA-256 逐字体白名单核验；B 线纯 CPU RapidOCR + **112 款**免费商用字体目录（63 款官方直连源）画面字体比对，支持 `--check-system-commercial-fonts` 本机系统商字负锚点、`--enable-fontdna` 纯离线近分重排，及随包 Adobe Fonts 商业字体名录离线查询（`font-db commercial-lookup`）。 |
| **6. 音视频与字幕** | 10 种音频 + 4 种字幕 + 10 种视频容器：FFmpeg 许可审计与视频自动拆包（主音轨降噪与 M/S 解说/BGM 隔离、内嵌字幕、原分辨率代表帧重取），按“离线转文字 → 离线歌词库查曲 → 录音权 + 词曲权 + 视频同步权”三步核验。 |
| **7. 未导出剪辑工程与动效模板** | 只读拆包 Premiere `.prproj`、剪映/CapCut 明文草稿（`draft_content.json`/`draft_info.json`）、Final Cut `.fcpxml`、Kdenlive/Shotcut（MLT XML）及 AE `.aep`/`.mogrt`/`.aegraphic`，把时间轴引用素材、字幕文案与画面字体回流下游检测器；剪映 6.0+ 加密草稿、DaVinci Resolve（`.drp`/`.drt`）、VEGAS（`.veg`）不解密，显式披露并给替代方案。 |

> 完整参数、输入 JSON 契约与信任边界见 [skills/rights-precheck/SKILL.md](./skills/rights-precheck/SKILL.md) 与 [input-contracts.md](./skills/rights-precheck/references/input-contracts.md)。

---

### 快速开始

```bash
# 1. 环境、组件与 FFmpeg 构建许可自检
python scripts/rights_precheck.py doctor

# 2. 全媒介一键离线预检并输出独立 Markdown 审查报告文件夹
python scripts/rights_precheck.py scan ./your-project --output ./rights-precheck-output --report-dir ./rights-precheck-report

# 3. 带场景配置、字体白名单、参考语料与合规导出（SPDX / CycloneDX / Notices / SARIF）
python scripts/rights_precheck.py scan ./your-project --context ./context.json --font-whitelist ./font-whitelist.json --export-all

# 4. 仅扫描指定模块（code / icons / articles / audio / images / photoshop / fonts / screen_font / video / editing_project）
python scripts/rights_precheck.py scan ./design.psd --detectors photoshop
python scripts/rights_precheck.py scan ./my-edit-project --detectors editing_project --follow-project-media

# 5. 离线查询商业字体名录 / 同步免费商用字体样本
python scripts/rights_precheck.py font-db commercial-lookup AdobeSongStd-Light
python scripts/rights_precheck.py font-db sync --profile all

# 6. 构建自包含 Skill 分发目录与扁平纯文本 ZIP（SkillPay / Agent 通用）
python scripts/package_skill.py --zip dist/rights-precheck-skillpay.zip
```

#### 安装可选增强包（按需启用）

内核仅依赖 Python 3.11+ 标准库（`dependencies = []`），开箱即可运行；安装可选包后自动激活 PDF 扫描 OCR、水印/人脸/画面字体、PSD 图层与音频转写等增强能力：

```bash
# 一键安装全部 Python 可选增强包（也可按需换为 [articles]/[images]/[fonts]/[audio]/[video]）
pip install -e ".[full]"

# 可选外部 CLI 工具（推荐通过 uv 隔离安装，自动探测）
uv tool install "reuse[charset-normalizer]"
uv tool install --python 3.11 --with "pluggy==1.5.0" scancode-toolkit
uv tool install docling
```

> 第三方开源组件、字体元数据目录及模型权重许可详见 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)。如需在拉取请求中运行预检，可使用 [GitHub Actions 模板](./skills/rights-precheck/references/github-actions-pr-workflow.yml)。

---

<a id="english"></a>
## English

### Purpose

**`rights-precheck` (`niqinquanlema`, literally *"Are You Infringing?"*) helps you catch copyright, trademark, and license compliance risks locally and offline before shipping—so you can avoid takedowns, demand letters, statutory damages, and lawsuits.**

Built with a **deterministic offline scanner + AI gray-area review** architecture, the core engine runs on **Python 3.11+ standard library only (`dependencies = []`)** and produces an evidence-backed Markdown review report bundle (`README.md`, `details.md`, `ai-review.md`, `review-queue.csv`, `appendix/audit-metadata.md`, and cropped `evidence/` visuals).

> **Legal Boundary**: This tool performs pre-release **risk precheck and evidence organization**—it is **not** a legal determination of infringement. A finding does not prove infringement, and zero findings do not guarantee legal safety.

#### Real-World Scenarios
- **Developers & Indie Builders**: Before shipping commercial software or publishing an open-source repo, detect accidental copyleft dependencies (`GPL`/`AGPL`), paid icon kits, missing `NOTICE`/SPDX headers, and lockfile license conflicts.
- **Video Creators & Editors**: Before exporting or publishing sponsored videos, audit unexported editing timelines or rendered videos for commercial fonts, stock-watermarked assets, and uncleared BGM / sync rights.
- **E-Commerce Sellers & Designers**: Before launching product pages, PSD creatives, or marketing collateral, catch unlicensed commercial fonts, residual stock/platform watermarks, third-party trademarks, and human-portrait authorization prompts.

---

### 7 Core Inspection Modules (110+ File Formats)

| Module | Capabilities & Coverage |
|---|---|
| **1. Code, Licenses & Transitive Dependencies** | 57 source/config extensions, `LICENSE*` & SPDX headers, offline lockfile resolution across 12 ecosystems (`npm`, `pnpm`, `Cargo`, `Go`, `uv`, `Poetry`, `Composer`, `Maven`, `Gradle`, `NuGet`, `SwiftPM`, `CocoaPods`) + optional ScanCode / REUSE; exports SPDX 2.3, CycloneDX, SARIF, `THIRD-PARTY-NOTICES.md`, and idempotent GitHub PR comments. |
| **2. Icons & Third-Party Trademarks** | Static analysis of package manifests, code references (`iconfont`, FontAwesome, Flaticon, Noun Project, Iconify, CSS, ArkTS), and `.svg`/`.ico` embedded licenses + third-party brand trademark notices. |
| **3. Articles, Webpages & Office Documents** | Native inspection for HTML/JSON-LD/Markdown/DOCX/PPTX/XLSX/PDF (including offline RapidOCR backfill for scanned PDFs, `citation_author` & conservative PDF page-1 author extraction, and embedded image/font extraction from PDF/DOCX/PPTX); local & `--reference-corpus` dual-sided similarity matching. |
| **4. Images & Photoshop Projects** | 13 raster/vector formats + `.psd`/`.psb`: rights-relevant EXIF/IPTC/XMP metadata, offline watermark detection across 38+ stock agencies and social platforms (`<80px` skipped, `<200px` flagged with low-res OCR limit), offline C2PA manifest presence/structure checks, near-duplicate grouping, local YuNet/Haar frontal+profile face notices; optional `psd-tools` reads PSD/PSB text layers, font names, smart objects, and saved composites. |
| **5. Fonts (Binary + On-Screen) & Commercial Catalog** | Line A parses SFNT `name` tables across TTF/OTF/TTC/WOFF/WOFF2 and embedded document fonts (Type 1/CFF/EOT/ODTTF) with strict SHA-256 whitelist verification; Line B runs CPU-only RapidOCR + **112** cataloged free-commercial fonts (63 direct official sync sources) for on-screen glyph matching, opt-in read-only OS commercial font anchors (`--check-system-commercial-fonts`), opt-in offline `FontDNA-V2` tie-break reranking (`--enable-fontdna`), and bundled Adobe Fonts metadata lookup (`font-db commercial-lookup`). |
| **6. Audio, Subtitles & Video Pipeline** | 10 audio + 4 subtitle + 10 video formats: FFmpeg build license audit (`-buildconf`), single-pass main-track extraction with denoising & M/S speech/BGM isolation, embedded subtitle extraction, full-resolution representative frame re-extraction, and layered audio verification (recording rights + composition rights + video sync rights). |
| **7. Unexported Editing Projects & Motion Templates** | Read-only unpacking of Adobe Premiere `.prproj`, Jianying/CapCut plaintext drafts (`draft_content.json`/`draft_info.json`), Final Cut `.fcpxml`, Kdenlive/Shotcut (MLT XML), and After Effects `.aep`/`.mogrt`/`.aegraphic` text layers & fonts, routing referenced media into downstream detectors. Encrypted Jianying 6.0+ drafts, DaVinci Resolve (`.drp`/`.drt`), and VEGAS (`.veg`) are explicitly reported as unsupported without decryption or guesswork. |

> For full CLI contracts, JSON schemas, and security/trust boundaries, see [skills/rights-precheck/SKILL.md](./skills/rights-precheck/SKILL.md) and [input-contracts.md](./skills/rights-precheck/references/input-contracts.md).

---

### Quick Start

```bash
# 1. Inspect local environment, optional dependencies, and FFmpeg -buildconf license flags
python scripts/rights_precheck.py doctor

# 2. Run offline cross-media precheck and generate a standalone Markdown report bundle
python scripts/rights_precheck.py scan ./your-project --output ./rights-precheck-output --report-dir ./rights-precheck-report

# 3. Scan with usage context, SHA-256 font whitelist, and full compliance exports (SPDX / CycloneDX / Notices / SARIF)
python scripts/rights_precheck.py scan ./your-project --context ./context.json --font-whitelist ./font-whitelist.json --export-all

# 4. Target specific detectors (code, icons, articles, audio, images, photoshop, fonts, screen_font, video, editing_project)
python scripts/rights_precheck.py scan ./design.psd --detectors photoshop
python scripts/rights_precheck.py scan ./my-edit-project --detectors editing_project --follow-project-media

# 5. Offline commercial font lookup & free-commercial font catalog sync
python scripts/rights_precheck.py font-db commercial-lookup AdobeSongStd-Light
python scripts/rights_precheck.py font-db sync --profile all

# 6. Build self-contained Agent Skill bundle and flat plain-text ZIP
python scripts/package_skill.py --zip dist/rights-precheck-skillpay.zip
```

#### Optional Enhancements

The core engine has **zero required third-party dependencies**. Install optional extras to unlock scanned-PDF OCR, watermark/face/on-screen font vision, PSD layer inspection, and offline speech transcription:

```bash
# Install all optional Python extras (or pick [articles], [images], [fonts], [audio], [video])
pip install -e ".[full]"

# Optional external CLI tools (auto-detected when available on PATH)
uv tool install "reuse[charset-normalizer]"
uv tool install --python 3.11 --with "pluggy==1.5.0" scancode-toolkit
uv tool install docling
```

---

### License & Third-Party Notices

- Licensed under the [MIT License](./LICENSE).
- Third-party tools, optional packages, bundled Adobe Typekit metadata attribution, and excluded non-commercial models are documented in [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
- To run the precheck on pull requests, use the [GitHub Actions template](./skills/rights-precheck/references/github-actions-pr-workflow.yml).
