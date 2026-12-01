---
name: rights-precheck
description: Precheck local code repositories, articles, DOCX/HTML/Markdown documents, and public blog URLs for copyright, license declarations, citation gaps, and text near-duplicates using built-in checks plus ScanCode Toolkit, REUSE Tool, and optional Trafilatura/Extruct/Docling/datasketch/RapidFuzz. Use when users ask to check repository licenses, audit blog or document copyrights, find text overlap candidates, or generate a rights-precheck report.
---

# 跨媒介版权与许可风险预检

本技能调用本地 Python CLI 对代码仓库、文章/博客与本地素材做版权、许可证声明预检与证据整理。当前已覆盖**第 0 阶段共用底座**、**第 1 阶段项目代码检测**与**第 2 阶段文章与博客预检**：

- **项目代码检测**：
  - `builtin_code_declarations`（零依赖内置）：`pyproject.toml`/`package.json`/`Cargo.toml`/`go.mod` 声明、文件头 SPDX/Copyright 行号、`LICENSE`/`NOTICE` 缺失与声明冲突；
  - `scancode`（ScanCode Toolkit，已安装时 `auto` 自动启用）：文件级全文许可证、版权、包清单与行号匹配证据；
  - `reuse`（REUSE Tool，已安装时 `auto` 自动启用）：逐文件 SPDX 声明、`LICENSES/` 全文、`.license` 与 `REUSE.toml` 校验。
- **文章与博客预检**：
  - `article_inspect`（内置 DOM/JSON-LD/Markdown/DOCX 拆包 + 可选 Trafilatura/Extruct/Docling）：正文与结构化声明提取、引文/转载缺出处检查，并将内嵌图片/音视频作为派生素材回流 `assets.jsonl`；
  - `article_similarity`（内置 Shingle/difflib + 可选 datasketch/RapidFuzz）：本地多文档交叉查重、`--reference-corpus` 参考语料查重与双侧字符偏移对齐，支持在用户显式双授权后接入受控 SearXNG 候选检索。
- 图片、字体、音频、视频素材进入统一素材清单并明确标为 `out_of_scope`（当前阶段未启用对应媒体内容检测器）。

## 工作流程

1. 确认用户要扫描的本地文件/目录，或公开的 `http://`/`https://` 博客 URL（不接受远程仓库克隆或私有加密压缩包拆包请求）。
2. 只询问一次全局使用场景：商业使用、发布平台和地区、分发方式、是否修改、已有授权凭证、是否允许外部服务。用户不回答时，业务字段使用 `unknown`，不要反复追问。
3. **外部服务默认关闭**：抓取远程博客 URL 或通过 SearXNG 外发文章特征句，都必须用户明确允许，并同时在使用场景 JSON 中设置 `allow_external_services: true` 且命令行传入 `--allow-network`。未公开私密文章默认严禁外发特征句。
4. 将技能目录记为 `SKILL_DIR`，将本地输入解析为绝对路径 `TARGET`（URL 保持原样）。如有使用场景，写入 JSON 文件记为 `CONTEXT`。
5. 如需查看本机外部开源工具与可选 Python 包状态，运行：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" doctor
```

6. 从用户希望保存结果的工作目录运行扫描（默认 `--detectors auto`）：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" scan "$TARGET" --output "$PWD/rights-precheck-output" --context "$CONTEXT"
```

- 没有使用场景文件时省略 `--context "$CONTEXT"`。
- 离线比对参考文章库时追加 `--reference-corpus "$REF_DIR"`。
- 受控联网查重时，在取得用户明确同意后追加 `--allow-network --searxng-url "$SEARXNG_URL"`（且 `CONTEXT` 中 `allow_external_services` 为 `true`）。
- 强制门禁模式可显式传 `--detectors code`、`--detectors articles` 或 `--detectors builtin,scancode,reuse,article_inspect,article_similarity`。
- 路径必须作为完整参数传递，不要手动拼接未经引用的 shell 命令。

7. 解析 stdout 的 JSON 摘要（含 `detectors_run` 和 `report_path`），再读取摘要中的 `report_path`。不要根据文件名猜测扫描结果。
8. 向用户汇报报告路径、实际运行的检测器、素材与派生素材数量、主要发现（区分 `declared`/`detected`/`concluded` 以及双侧匹配片段）与覆盖限制。
9. 退出码 `0` 表示执行完成，`4` 表示 `completed_with_errors`。退出码 `4` 时仍读取并展示部分报告，同时明确说明扫描不完整；不要自动重试。退出码 `2`、`3`、`5` 时报告对应参数、输入或内部错误。

## 结论边界

- 检测命中不构成侵权判定，未命中也不表示许可安全；相似度分数只表示字面接近程度，绝不自动等同于抄袭或侵权。
- 页面级许可声明不自动覆盖文章内嵌的图片、音频或视频。
- 不把 `out_of_scope`、内置声明匹配、或无外部搜索结果写成“许可已核验”。
- 不把 GPL/AGPL 简单描述为“禁止商用”，应如实说明分发或网络交互触发的源码披露义务。
- 不自行编造许可证、版权主体、授权来源或检测分数；`raw_score` 不得改名为版权置信度。
- 建议用户结合 `review-queue.csv` 补充来源、引用授权、传递依赖与内嵌媒体凭证。
- 不修改源文件，不自动删除扫描目录，不绕过登录、付费墙或反爬限制。
