# 第 2 阶段设计规格：文章与博客预检模块

- 日期：2026-12-01
- 状态：实现中
- 依赖底座：第 0 阶段共用底座 + 第 1 阶段代码检测 MVP
- 对应调研：[docs/research/02-articles.md](../../research/02-articles.md)

## 1. 目标与边界

第 2 阶段面向 Markdown、纯文本、HTML 网页、DOCX/PDF 文档以及公开博客 URL，提供**正文与元数据提取 → 引用与声明核查 → 内嵌媒体派生盘点 → 本地近重复与双侧句段对齐 → 可选受控联网候选检索**的完整预检流水线。

### 核心边界

1. **隐私默认离线**：私有本地文章默认绝不外发任何特征句。抓取目标 URL 或向 SearXNG 发起候选检索，均必须同时满足命令行 `--allow-network` 与使用场景 `allow_external_services: true`，且不绕过登录、付费墙、CAPTCHA 或反爬限制。
2. **相似度 ≠ 侵权**：本地近重复（`datasketch` / N-gram Jaccard）与精细对齐（`RapidFuzz` / `SequenceMatcher`）只输出 `candidate_match` 与原始分数 `raw_score`；不设置跨语言、跨体裁通用“侵权阈值”；搜索无结果只记录“未发现候选”，绝不进入 `verified_license`。
3. **页面级许可不自动覆盖内嵌素材**：HTML/Markdown/DOCX 中提取出的图片、音频、视频作为派生子素材（`parent_asset_id`）进入 `assets.jsonl` 并保持 `out_of_scope`，同时明确提示页面级许可不自动覆盖内嵌第三方素材。
4. **双侧定位可复核**：每条相似发现必须保留输入侧文本偏移（`text_start` / `text_end`）、候选来源侧偏移及双侧匹配原文片段，并标注正文中是否已包含指向候选来源的引用链接。

## 2. 底座增量扩展（完全向后兼容）

1. **`models.py`**：`Asset` 新增 `source_url: str | None = None`。
2. **`inventory.py`**：将 `.html` / `.htm` / `.xhtml` 归为独立 `kind="webpage"`，避免把代码文件与网页文章混排（代码检测器同步兼容 `webpage`）；支持单文件抓取快照附带 `source_url`。
3. **`snapshot.py`**：新增安全只读 URL 快照抓取器（仅允许 `http`/`https` 协议、显式超时与字节上限、记录原始 URL、最终重定向 URL、HTTP 状态码、抓取时间与 SHA-256，原始正文写入 `runs/RUN_ID/snapshots/`）。
4. **`detectors/base.py` & `engine.py`**：`WorkspaceDetectorResult` 新增可选字段 `derived_assets: list[dict[str, Any]]`，支持检测器将文章内嵌图片/音视频作为子 `Asset` 回流至 `assets.jsonl`；引擎支持 `http://` / `https://` URL 输入并在未双授权时精确记录 `network_disabled`。

## 3. 新增检测器与组件分层

### 3.1 `article_inspect`（`ArticleInspectionDetector`，`scope="workspace"`）

- **覆盖类型**：`text`、`webpage`、`document`。
- **提取器分层（自动优先调用开源主选组件，未装则无损降级至纯标准库实现并如实记录）**：
  - **网页正文**：优先调用已安装的 `trafilatura`（Apache-2.0），回退到内置 HTML 正文提取器；
  - **结构化元数据**：优先调用已安装的 `extruct`（BSD-3-Clause），回退到内置 JSON-LD / Open Graph / Dublin Core / `<link rel="license">` / `<meta>` 提取器；
  - **原始 DOM 规则**：始终由标准库 HTMLParser 从原始 DOM 单独提取 `<a>`、`<blockquote>`、`<figure>/<figcaption>`、`<img>`、`<audio>`、`<video>`、`<source>`；
  - **Markdown / TXT / RST**：提取 YAML frontmatter（`author`、`license`、`source`、`canonical_url`）、引用块、链接与图片引用；
  - **DOCX**：纯标准库 `zipfile` + `xml.etree.ElementTree` 提取正文、`docProps/core.xml` 元数据及 `word/media/*` 内嵌媒体（直接拆出到派生目录计算真实 SHA-256 并回流 `assets.jsonl`）；
  - **PDF / 其他办公文档**：优先调用已安装的 `docling` CLI（MIT）转 Markdown；未安装时诚实输出 `not_detectable` 并给出安装提示。
- **核查输出**：
  - 声明许可与场景风险评估（调用共享 `policy.py`）；
  - 引用与署名事实状态（有链接、有署名无链接、存在长引文/转载线索但缺出处链接、未发现作者/许可声明）；
  - 特征句列表（含字符偏移）归档至 `raw/article_inspect/workspace.json`；
  - 内嵌图片/音视频派生子素材列表回流至 `assets.jsonl`。

### 3.2 `article_similarity`（`ArticleSimilarityDetector`，`scope="batch"`）

- **覆盖类型**：`text`、`webpage`、`document`。
- **比对范围**：
  1. **输入集合内交叉比对**：自动检测同一目录内多篇文章之间的全文近重复与局部段落复制；
  2. **外部本地参考语料比对**：通过 CLI `--reference-corpus PATH` 指定本地参考文章目录，离线执行全量近重复与句段精排；
  3. **受控 SearXNG 联网候选检索（可选）**：仅当同时提供 `--allow-network`、`context.allow_external_services == true` 且指定 `--searxng-url`（或环境变量 `RIGHTS_PRECHECK_SEARXNG_URL`）时，用特征句查询 SearXNG，记录完整查询日志，抓取候选页面快照并做本地双侧对齐。
- **算法分层**：
  - 全文近重复候选：优先使用 `datasketch`（MIT，MinHash/LSH），未安装时使用内置确定性字符/词 N-gram Shingle Jaccard；
  - 句段精排与双侧对齐：优先使用 `rapidfuzz`（MIT，`fuzz.partial_ratio_alignment` / `fuzz.ratio`），未安装时使用内置 `difflib.SequenceMatcher` 块对齐；
  - 原始分数、算法名称、版本、双侧字符偏移与匹配片段完整写入 `evidence`。

## 4. CLI 与 Skill 扩展

- `rights-precheck scan <PATH_OR_URL>` 新增选项：
  - `--reference-corpus PATH`：指定本地参考文章目录进行离线相似度比对；
  - `--searxng-url URL`：指定受控 SearXNG 实例地址（需配合双联网开关使用）；
  - `--detectors` 新增 `article_inspect`、`article_similarity` 及别名 `articles`；`auto` 模式下默认自动启用 `builtin_code_declarations`、`article_inspect`、`article_similarity` 以及本机已安装的 `scancode`、`reuse`。
- `rights-precheck doctor` 新增第 2 阶段开源组件探测：`docling`（CLI）以及 Python 可选包 `trafilatura`、`extruct`、`datasketch`、`rapidfuzz` 与 `RIGHTS_PRECHECK_SEARXNG_URL` 配置状态。
