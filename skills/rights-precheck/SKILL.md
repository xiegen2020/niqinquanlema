---
name: rights-precheck
description: Cross-media copyright and license risk precheck for code repositories, articles/blogs, audio, images, fonts, and videos (跨媒介版权与许可风险预检：开源代码许可证审计、文章/博客引文与查重核查、音频/配乐/图片/字体/视频版权预检、授权台账与字体白名单核验、SPDX 导出与复核队列生成). Preserves SHA-256 evidence, occurrence locations, cross-media derived assets, authorization ledger verification, and review queues. Use when users ask to audit code licenses, check article citations/overlap, inspect audio/image/font/video rights, check whether files are safe for commercial use, or generate a rights-precheck report.
---

# 跨媒介版权与许可风险预检

本技能调用本地 Python 3.11+ 标准库 CLI 对**代码、文章/博客、声音、图片、字体和视频**执行统一素材盘点、风险预检与证据整理，输出位于 `<output>/runs/<run_id>/`（含 `run.json`、`context.json`、`assets.jsonl`、`findings.jsonl`、`raw/`、`report.md`、`review-queue.csv`、可选 `spdx.json`）及 `<output>/derived/`、`<output>/cache/`。

## 已集成模块（拓扑自动编排）

1. **视频拆包与时间轴（`video_pipeline`）**：`ffprobe` 流盘点、文本字幕导出与解析、单次抽音轨、场景+周期并集采样、可选 `RapidOCR` + `scikit-learn` 样式聚类，按 PTS 从原视频重取全分辨率代表帧并流转下游检测器。
2. **文章与博客（`article_inspect`, `article_similarity`）**：HTML DOM/JSON-LD/Markdown/DOCX 拆包 + 可选 `Trafilatura`/`Extruct`/`Docling`；引用/署名核查与内嵌媒体派生；本地近重复与双侧字符偏移对齐，支持 `--reference-corpus` 与双授权受控 SearXNG。
3. **项目代码（`builtin_code_declarations`, `scancode`, `reuse`）**：包清单与 SPDX 头零依赖预检 + 已健康安装时自动启用的 ScanCode Toolkit 与 REUSE Tool（独立外部进程；`reuse` 仅面向代码仓库）。
4. **声音（`audio_inspect`）**：`ffprobe` 流/标签盘点、FFmpeg `-buildconf` 许可审计、重叠分段清单、离线 Chromaprint 指纹、可选 `faster-whisper` 歌词辅助与受控 AcoustID，严格区分**录音制品权**与**词曲作品权**两层授权台账。
5. **图片（`image_inspect`）**：`ExifTool`/内置 PNG/JPEG/SVG/XMP 元数据、`c2patool` 离线 C2PA 验证、`ImageHash` 近重复预分组、授权台账核验；可选本地 YuNet 仅输出人脸存在提醒（不识别身份、不存向量、不联网搜脸）。
6. **字体（`font_inspect`）**：`fontTools`/内置 SFNT `name` 表解析（`nameID 0/1/4/8/9/11/13/14`）、按文件 SHA-256 逐字体白名单核验与 Reserved Font Name 提醒，提供已审核开放字体安全替换建议（禁用非商用识别权重）。

## 输入 JSON 契约（直接使用，无需读源码）

### 1. 使用场景 `--context context.json`（严格键校验；仅支持下列字段）

```json
{
  "commercial_use": "yes",
  "platforms": ["web"],
  "regions": ["CN"],
  "distribution": "public",
  "modifications": "no",
  "evidence_available": "no",
  "allow_external_services": false
}
```

- `commercial_use` / `modifications` / `evidence_available`：枚举 `"yes" | "no" | "unknown"`（未回答填 `"unknown"`）。
- `distribution`：枚举 `"internal" | "public" | "distribution" | "unknown"`。
- `platforms` / `regions`：**字符串数组**（未知填 `[]` 或 `["unknown"]`，禁止填裸字符串）。
- `allow_external_services`：**布尔值** `true | false`（默认 `false`）；归档的 `context.json`（含 `schema_version`）可直接原样重放。

### 2. 授权台账 `--rights-ledger ledger.json`（JSON 数组或 `{"records": [...]}`）

```json
[
  {
    "sha256": "<64位小写hex或sha256:...>",
    "license": "Commercial Royalty-Free",
    "source_url": "https://...",
    "recording_rights": {"cleared": true, "commercial_ok": true},
    "composition_rights": {"cleared": true, "commercial_ok": true}
  },
  {
    "sha256": "<64位小写hex>",
    "author": "Author",
    "license": "CC0-1.0",
    "landing_page": "https://...",
    "commercial_ok": true,
    "redistribution_ok": true,
    "modification_ok": true,
    "platforms": ["web"],
    "regions": ["global"]
  }
]
```

> 含 `sha256` 的记录只精确按哈希命中，不会跨内容沿用旧路径授权；若场景指定了具体 `platforms`/`regions`、修改或对外分发原文件，须显式填写对应字段（全球/全平台可用 `["global"]` / `["all"]`，`CC0-1.0`/`Unlicense` 例外）。

### 3. 字体白名单 `--font-whitelist font_whitelist.json`（JSON 数组或 `{"fonts": [...]}`）

```json
[
  {
    "name": "Noto Sans SC",
    "version": "2.004",
    "sha256": "<64位小写hex>",
    "source_url": "https://github.com/notofonts/noto-cjk",
    "license": "OFL-1.1",
    "checked_at": "2026-12-01",
    "commercial_use": true,
    "redistribution_allowed": true,
    "modification_allowed": true,
    "platforms": ["all"],
    "regions": ["global"]
  }
]
```

> 需具备具体 `version`、`checked_at`、`source_url`、`license`、覆盖当前请求的 `platforms`/`regions`（全平台/全球可填 `["all"]`/`["global"]`）及对应布尔字段（如 `commercial_use: true`；对外分发/修改场景还需 `redistribution_allowed: true` / `modification_allowed: true`）才可判定 `verified_license`。

## 工作流程

1. 确认待检本地文件/目录，或公开 `http://`/`https://` 博客 URL。
2. 只询问一次全局使用场景（商业使用、平台与地区、分发方式、是否修改、已有台账/字体白名单、是否允许外部服务）；未回答字段按上方默认值填写，不要反复追问。
3. **外部服务默认关闭**：抓取远程 URL、调用 SearXNG 或 AcoustID，均必须用户明确同意，并同时设 `context.json` 中 `"allow_external_services": true` 且命令行加 `--allow-network`。默认阻止 `localhost`/内网 IP（SSRF 防护）；仅当用户明确要求扫描本机预览地址时追加 `--allow-private-urls`。
4. 将技能目录记为 `SKILL_DIR`，本地目标解析为绝对路径 `TARGET`（URL 保持原样）。在 Windows 若 `python` 不在 PATH，优先尝试 `py -3` 或本机已安装的 Python 3.11+（`rights_precheck.py` 核心仅依赖标准库，任意 Python 3.11+ 均可直接运行）。
5. 可先执行环境与组件健康自检（含外部 CLI `--version` 健康检查）：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" doctor
```

6. 运行预检（默认 `--detectors auto`；PowerShell 请用 UTF-8 无 BOM 写 `context.json`）：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" scan "$TARGET" --output "$PWD/rights-precheck-output" --context "$CONTEXT"
```

常用可选参数：
- `--rights-ledger "$LEDGER_JSON"` / `--font-whitelist "$FONT_WHITELIST_JSON"` / `--reference-corpus "$REF_DIR"`
- `--detectors auto|none|all|code|articles|audio|images|fonts|video|<comma-list>`
- `--export-spdx`（导出含 SHA-1 与 SHA-256 的 SPDX 2.3 JSON 补充件）
- `--allow-network` / `--searxng-url "$SEARXNG_URL"` / `--allow-private-urls`（仅双授权且明确需要时）

7. 解析 stdout JSON 摘要（`run_id`、`status`、`detectors_run`、`report_path`、`spdx_path`），读取 `report.md` 汇报报告路径、覆盖统计、高/中风险发现、检测器实际执行与跳过情况及 `review-queue.csv`。
8. 退出码：`0` 完成；`4` `completed_with_errors`（读取部分报告并明确说明扫描不完整，**不自动重试**）；`2` 参数错误；`3` 输入或配置错误；`5` 内部或落盘错误。

## 结论边界

- 检测命中不构成侵权判定，未命中也不表示许可安全；相似度与算法分数 `raw_score` 不得改名为版权置信度。
- 页面级许可不自动覆盖文章内嵌的图片/音视频；未下载外部媒体链接以 `urlref:` 标识，不等同于文件 SHA-256；C2PA 验证通过不等于授权完整；音频标签元数据不等于授权；字体 `nameID 13` 文本不替代 SHA-256 逐字体白名单。
- 音频未命中曲库统一表述为“未识别／曲库未命中，版权状态未知”；视频不修改原文件、不擦除烧录文字、不把样式聚类说成字体鉴定。
- 检测到人脸时仅提示：“检测到人脸，可能涉及人像授权，请确认素材授权是否覆盖当前用途。”
- 不把 GPL/AGPL 简述为“禁止商用”，应如实说明分发/网络交互义务；不绕过登录、付费墙或反爬限制。
