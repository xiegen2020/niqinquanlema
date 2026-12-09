---
name: rights-precheck
license: MIT
description: Cross-media copyright, trademark, and license risk precheck for code repositories, icons, articles/blogs, audio, images, fonts, videos, and unexported editing projects (跨媒介版权/商标与许可风险预检：开源代码与图标引用审计、文章查重、音频转文字搜歌词查商用授权、视频降噪与解说/歌曲隔离、图片水印与字体商业风险核验、未导出剪辑工程拆包（Premiere .prproj / 剪映·CapCut 明文草稿 / FCPXML / MLT）、法定权利映射与独立 Markdown 审查报告文件夹生成). Free-first & offline-by-default (network search excluded unless explicitly opted in). Use when users ask to audit code licenses, check icon/brand references, inspect article citations/overlap, check audio lyrics/music commercial rights, isolate video speech vs BGM, inspect image watermarks/font rights, precheck an editing project before it is exported to video, or generate a rights-precheck review report folder.
---

# 跨媒介版权、商标与许可风险预检（脚本一审 + AI 灰区二审 + MD 审查报告交付）

由脚本完成离线一审取证，AI 复核灰区疑难项。每次审核输出报告文件夹：简明版 `README.md`、详细版 `details.md`、二审记录 `ai-review.md`、技术附录 `appendix/audit-metadata.md`、`evidence/` 截图与 `review-queue.csv`。

> **默认离线**：URL 抓取、SearXNG、AcoustID、LRCLIB 与听歌识曲 API 默认关闭；完整契约与 API 槽位见 `$SKILL_DIR/references/input-contracts.md`。

## 一审引擎覆盖能力（脚本自动拓扑编排，无需 AI 手工解析二进制）

1. **项目代码与传递依赖（`builtin_code_declarations`, `scancode`, `reuse`）**：许可证文件、SPDX 头、12 生态离线锁文件（npm/pnpm/Cargo/Go/uv/Poetry/Composer/Maven/Gradle/NuGet/SwiftPM/CocoaPods）+ 可选 ScanCode / REUSE。
2. **图标与商标（`icon_inspect`）**：包清单、代码静态引用（阿里 iconfont/FontAwesome/Flaticon/Noun Project/Iconify/CSS/ArkTS）及 `.svg`/`.ico` 注释与第三方**注册商标专用权**告警。
3. **文章与文档（`article_inspect`, `article_similarity`）**：HTML/JSON-LD/Markdown/DOCX/PPTX/PDF（纯扫描 PDF 离线 RapidOCR 回填；支持 `citation_author` 与 PDF 首页保守作者抽取；PDF `/FontFile`·`/FontFile2`·`/FontFile3`、DOCX `.odttf` XOR 反混淆与 PPTX EOT `.fntdata` 内嵌字库回流 `font_inspect`）；引文署名核查与双侧对齐查重。
4. **图片与全场景水印（`image_inspect`）**：EXIF/IPTC/XMP/SVG 元数据（EXIF 仅输出权利与来源字段：`Artist`/`Copyright`/`Software`/`ImageDescription`/`XPAuthor`/`XPComment`/`Make`/`Model`）；**离线多层级水印检测**（38+ 商业图库斜铺/横幅水印与元数据署名、主流内容平台角标水印与重复网格水印；短边 `<80px` 跳过、`<200px` 标 `watermark_low_resolution_limit` 不保证 OCR 召回）；离线 C2PA（仅校验清单/签名结构存在性，非在线信任链验证）；近重复预分组与本地 YuNet / Haar 正面+侧脸**自然人肖像权**提醒（Haar 最小人脸约短边 3%–4%，过小或遮挡不保证召回）。
   - **Photoshop（`photoshop_inspect`）**：识别 PSD/PSB 文件头；安装 `psd-tools>=1.27,<2` 后读取文字图层、字体名、智能对象清单，并将合成预览送入图片与画面字体检测（可用 `--detectors photoshop` 单独预检；智能对象源内容及无预览画面需人工复核）。
5. **字体 A+B 线（`font_inspect`, `screen_font_inspect`）**：A 线解析 SFNT `name` 表 + 商业字库词典 + 官方 SHA-256 逐字体白名单硬核验；B 线纯 CPU RapidOCR + 空格感知 DP 切字 + **112 款**免费商用字体目录（**63 款**直连同步源）可变字重渲染比对并裁视觉证据图；支持显式开启 `--check-system-commercial-fonts` 只读比对本机商业系统字（`.ttf`/`.ttc`，绝不打包或放行）抑误报，及 `--enable-fontdna` 启用本机预置离线 `FontDNA-V2` ONNX 近分重排（不自动下载、不抬高几何分）。
   - **商业字体名录**：随包附带 Adobe Fonts 元数据，支持 `font-db commercial-lookup <名称>` 离线核对家族/全名/PostScript 名，实际商用仍须核对授权凭证。
6. **音视频（`video_pipeline`, `audio_inspect`）**：视频拆包 + FFmpeg 降噪与 M/S 解说/BGM 隔离（可选离线 Demucs）+ 原分辨率代表帧重取；音轨按“离线转文字 → 离线歌词库查曲 → 核验录音权 + 词曲权 + 同步权”运行。
7. **未导出剪辑工程（`editing_project_inspect`）**：只读拆包 Premiere `.prproj`、剪映/CapCut 明文草稿（`draft_content.json`/`draft_info.json`）、Final Cut `.fcpxml`、Kdenlive/Shotcut（MLT XML），将引用素材回流对应检测器，盘点时间轴缺失/未读取媒体、素材库资源与字体引用（未上时间轴素材仅列清单不告警）；读取 Premiere 标题/文字图层/字幕/模板控件与 AE `.aep`/`.mogrt`/`.aegraphic` 文字字体（已渲染进画面文字读不到）；达芬奇/VEGAS 仅输出替代路径；**不解密**剪映 6.0+ 加密草稿（详规见 `references/input-contracts.md` 第 7 节）。

## 标准四步工作流程（严格执行）

记技能根目录为 `SKILL_DIR`，目标绝对路径为 `TARGET`，默认报告目录 `$PWD/rights-precheck-report`（绝不可等于 `TARGET` 根目录）。

### 第 1 步：只问一次使用场景，执行脚本一审

1. 若场景未明，**仅用一次简短提问**确认：是否商用、发布平台与地区、分发方式（内部/公开/二次分发）、是否修改素材、有无歌词库/字体白名单、以及是否允许对灰区联网补查（默认 `allow_external_services: false`）。
2. 将场景写成 `context.json`（键名见 `references/input-contracts.md`；**严禁写入 `TARGET` 目录内**，须放临时路径或输出目录旁），先跑环境自检再执行一审（跨平台单行命令，Windows PowerShell / macOS / Linux 通用）：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" doctor
python "$SKILL_DIR/scripts/rights_precheck.py" scan "$TARGET" --output "$PWD/rights-precheck-output" --report-dir "$PWD/rights-precheck-report" --context "$CONTEXT"
```

- **按需安装增强依赖**：内核零依赖可直跑；若 `doctor` 提示待审媒介所需的增强包缺失（如 PDF `pypdf`、水印/人脸 `Pillow`/`opencv-python`/`rapidocr-onnxruntime`、PSD `psd-tools`、画面字体 `fonttools`、音频 `faster-whisper` 或本机 `ffmpeg`），**征得用户同意后**可执行 `pip install "$SKILL_DIR[full]"`（或按媒介安装 `[articles]`/`[images]`/`[fonts]`/`[audio]`/`[video]`），未安装时照常运行并在报告中如实披露受限范围。

常用参数与子命令：
- 外部输入：`--lyrics-corpus` / `--font-whitelist` / `--font-corpus-dir` / `--reference-corpus` / `--policy` / `--waivers` / `--rights-ledger`（进阶，已持书面授权时用）
- 范围与增强：`--detectors auto|code|icons|articles|audio|images|photoshop|fonts|screen_font|video|editing_project|<列表>`、`--changed-only` / `--git-diff <ref>`、`--jobs <N>`、`--check-system-commercial-fonts`（或 `RIGHTS_PRECHECK_SYSTEM_COMMERCIAL_ANCHORS=1`）、`--enable-fontdna`
- 工程跨目录素材：`--follow-project-media`（**仅限扫描本人本机工程时开启**；UNC/网络路径永不跟随；审外部交付工程须关闭）
- 合规导出与子命令：`--export-spdx` / `--export-cyclonedx` / `--export-notices` / `--export-sarif` / `--export-all`、`--fail-on none|low|medium|high`；子命令 `font-db status|list|index|sync|commercial-lookup`、`whitelist add`、`waiver apply`、`pr-comment`、`report-bundle`（PR 模板见 `references/github-actions-pr-workflow.yml`）
- 退出码：`0` 完成；`2` 命中 `--fail-on`；`4` `completed_with_errors`（如实披露失败项，**不自动重试**）；`3/5` 参数或运行错误。

### 第 2 步：AI 灰区二审（受控写回报告目录）

解析 stdout JSON 中的 `report_bundle_dir`，读取 `README.md`、`ai-review.md` 与 `details.md`，对**灰区素材（`medium` / `needs_evidence` / `not_assessable`）**做针对性复核：

1. **非标准协议精读**：直读 `ai-review.md` 第 2 节列出的自定义/未识别 `LICENSE` 原文，结合 `context.json` 逐条核对商用、修改、分发、署名及 SaaS/竞品限制；发现实质禁令须在研判与摘要中升级预警。
2. **视觉证据抽检降噪**：查看 `<report_bundle_dir>/evidence/` 中整图与每组主截图（`#1`），重点判别：
   - 区分真人照片（肖像权）与二次元/卡通/雕塑/插画误报；
   - 区分商业图库/媒体水印与实拍自然文字；
   - 识别纯几何图形触发的 `screen_artistic_text_detected` 误报（仅建议豁免该字体项，不得借此豁免图片权属）；
   - 将已确认水印图引发的 `screen_font_inspect` 次生告警归并至“替换/删除水印图”；
   - 辅助辨认画面艺术字是否疑似注册商标 Logo 或商业美术字。
3. **查重与常规补证**：区分双侧相似片段属合理引用还是实质搬运；整理多许可混用、缺 `LICENSES/` 或 SPDX 头的清理优先级。
4. **剪辑工程复核**：对照 `details.md` 的“工程引用素材清单”与“文字字体清单”，对缺失/未读取媒体提示挂载或（仅限本人工程）加 `--follow-project-media` 复扫；未上时间轴素材仅提醒剪入后再扫；素材库音乐/特效/字体**不得凭会员身份推断可商用**；加密草稿/私有格式/读不出或已渲染文字须建议导出成片（或 FCPXML）复扫，不得臆测。
5. **可选联网补查**：**仅用户明确同意时**读取 `web-search-queries.json`，优先用宿主 Agent 原生免费搜索核查歌曲版权方、未知商业字体协议或文章出处（无内置搜索时参考 `references/search-providers.template.json`）。
6. **受控写回**：完整研判写入 `ai-review.md` 顶部 `## 🤖 AI 辅助二审研判记录`；核心 1–3 条结论写入 `README.md` 的 `<!-- AI-SUMMARY-START --> ... <!-- AI-SUMMARY-END -->`（写清文件、问题、下一步及证据充分性）。**严禁篡改脚本统计数字、风险表格、`details.md`、`appendix/audit-metadata.md` 与 `review-queue.csv`**。

### 第 3 步：交付审查报告文件夹

交付 `<report_bundle_dir>` 并精炼汇报：
- 发布判断、按素材去重后的待处理清单与立即可执行的下一步；
- 报告文件索引（`README.md`、`details.md`、`ai-review.md`、`appendix/audit-metadata.md`、`review-queue.csv`）；
- 视频按时间列出画面文字/水印、字幕、配乐、解说窗口（单帧标时间点，仅轨道覆盖时说明具体时间未定位）；
- 剪辑工程如实区分“已检测 / 已读文字字体 / 本机缺失 / 未读取 / 未纳入 / 未上时间轴未检测”，缺失或未读素材严禁表述为已核验；
- 高危项（含 AI 升级预警）清理方案、法定权利映射，以及误报归并与待法务拍板项。

### 第 4 步：可选闭环修复（经用户确认后执行）

经用户确认后直接执行：替换高危依赖/商业图标/商业字体、补 SPDX 头或导出 `THIRD-PARTY-NOTICES.md`；用 `whitelist add` 写入逐字体白名单、`waiver apply` 将审批后的 `review-queue.csv` 转为 SHA-256 防篡改豁免并复扫清零（已持书面授权可用 `ledger add`）。

## 不可逾越的结论边界

- **AI 二审绝不越权放行**：须标注**「AI 辅助初审建议」**，严禁覆写脚本 `verified_license` 硬门槛；正式消警仅限人工落盘白名单或豁免文件。
- **法律与权利边界**：不构成司法侵权判定，未命中不等于安全；`raw_score` 不得称为版权置信度；开源 SVG 许可（含 MIT/CC0）不授予第三方商标权；音频 ID3 不等于商用/视频同步授权；字体词典与 `nameID 13` 不替代 SHA-256 白名单。
- **只读与隐私红线**：绝不篡改原素材；声道隔离单声道/伪立体声残留须如实披露；人脸提醒严格沿用固定措辞：“检测到人脸，可能涉及人像授权，请确认素材授权是否覆盖当前用途。”
- **工程文件不等于授权凭证**：工程仅记引用、素材库 ID 与字体名，不含授权状态；加密草稿（剪映 6.0+）、私有格式及无法解析的标题/字幕只如实披露并给替代路径，**不解密、不臆测内容、不猜测字体**。
