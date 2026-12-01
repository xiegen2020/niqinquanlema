---
name: rights-precheck
description: Cross-media copyright and license risk precheck for code repositories, articles/blogs, audio, images, fonts, and videos. Preserves SHA-256 evidence, occurrence locations, cross-media derived assets, authorization ledger verification, and review queues. Use when users ask to audit code licenses, check article citations/overlap, inspect audio/image/font/video rights, or generate a rights-precheck report.
---

# 跨媒介版权与许可风险预检

本技能调用本地 Python CLI 对**代码、文章/博客、声音、图片、字体和视频**执行统一素材盘点、风险预检与证据整理，输出 `assets.jsonl`、`findings.jsonl`、`raw/`、`report.md`、`review-queue.csv`（及可选 `spdx.json`）。

## 已集成模块（拓扑自动编排）

1. **视频拆包与时间轴（`video_pipeline`）**：`ffprobe` 流盘点、导出并解析文本字幕（`pysubs2`/内置）、一次抽音轨、`PySceneDetect` + 周期并集采样、可选 `RapidOCR` + `scikit-learn` 样式聚类，并按 PTS 从原视频重取全分辨率代表帧，将音轨/字幕/帧自动流转给下游检测器。
2. **文章与博客（`article_inspect`, `article_similarity`）**：HTML DOM/JSON-LD/Markdown/DOCX 拆包 + 可选 `Trafilatura`/`Extruct`/`Docling`；引用/署名核查与内嵌媒体派生回流；本地近重复与双侧字符偏移对齐（`datasketch`/`RapidFuzz` 或内置兜底），支持 `--reference-corpus` 与双授权受控 SearXNG。
3. **项目代码（`builtin_code_declarations`, `scancode`, `reuse`）**：包清单与 SPDX 头零依赖预检 + 本机已安装时自动启用的 ScanCode Toolkit 与 REUSE Tool（独立外部进程）。
4. **声音（`audio_inspect`）**：`ffprobe` 流/标签盘点、FFmpeg `-buildconf` 许可审计、可配置重叠分段、离线 Chromaprint 指纹、可选 `faster-whisper` 歌词辅助与受控 AcoustID，严格区分**录音制品权**与**词曲作品权**两层授权台账。
5. **图片（`image_inspect`）**：`ExifTool`/内置 PNG/JPEG/SVG/XMP 元数据、`c2patool` 离线 C2PA 验证、`ImageHash` 近重复预分组、授权台账核验；可选本地 YuNet 仅输出人脸授权提醒（不识别身份、不存向量、不联网搜脸）。
6. **字体（`font_inspect`）**：`fontTools`/内置 SFNT `name` 表解析（`nameID 0/1/4/8/9/11/13/14`）、按文件 SHA-256 逐字体白名单核验与 Reserved Font Name 提醒，提供已审核开放字体安全替换建议（禁用非商用识别权重）。

## 工作流程

1. 确认待检本地文件/目录，或公开 `http://`/`https://` 博客 URL。
2. 只询问一次全局使用场景：商业使用、发布平台和地区、分发方式、是否修改、已有授权凭证（台账/字体白名单）、是否允许外部服务。未回答的业务字段填 `unknown`，不要反复追问。
3. **外部服务默认关闭**：抓取远程 URL、调用 SearXNG 或 AcoustID，均必须用户明确同意，并同时在场景 JSON 中设 `allow_external_services: true` 且命令行加 `--allow-network`。
4. 将技能目录记为 `SKILL_DIR`，本地输入解析为绝对路径 `TARGET`（URL 保持原样）。
5. 可先执行环境与组件自检：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" doctor
```

6. 运行预检（默认 `--detectors auto`）：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" scan "$TARGET" --output "$PWD/rights-precheck-output" --context "$CONTEXT"
```

可选参数按需追加：
- `--rights-ledger "$LEDGER_JSON"`（音频两层授权/图片来源落地页授权台账）
- `--font-whitelist "$FONT_WHITELIST_JSON"`（逐字体 SHA-256 白名单）
- `--reference-corpus "$REF_DIR"`（离线文章参考库比对）
- `--detectors code|articles|audio|images|fonts|video|all|none`（指定模块或强制门禁）
- `--export-spdx`（额外导出 `spdx.json`）
- `--allow-network --searxng-url "$SEARXNG_URL"`（仅在双授权通过后）

7. 解析 stdout 的 JSON 摘要（含 `detectors_run` 与 `report_path`），读取 `report.md` 向用户汇报报告位置、覆盖情况、高/中风险发现与待补证队列。
8. 退出码 `0` 表示完成，`4` 表示 `completed_with_errors`（读取部分报告并明确说明扫描不完整，不自动重试），`2`/`3`/`5` 表示参数、输入或内部错误。

## 结论边界

- 检测命中不构成侵权判定，未命中也不表示许可安全；相似度与算法分数 `raw_score` 不得改名为版权置信度。
- 页面级许可不自动覆盖文章内嵌的图片/音视频；C2PA 验证通过不等于授权完整；音频标签元数据不等于授权；字体 `nameID 13` 文本不替代 SHA-256 逐字体白名单。
- 音频未命中曲库统一表述为“未识别／曲库未命中，版权状态未知”；视频不修改原文件、不擦除烧录文字、不把样式聚类说成字体鉴定。
- 检测到人脸时仅提示：“检测到人脸，可能涉及人像授权，请确认素材授权是否覆盖当前用途。”
- 不把 GPL/AGPL 简述为“禁止商用”，应如实说明分发/网络交互义务；不绕过登录、付费墙或反爬限制。
