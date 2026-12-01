# niqinquanlema (`rights-precheck`)

跨媒介版权与许可风险预检 Skill（Python 3.11+ 标准库核心 + JSON CLI + 通用 Agent `SKILL.md`）。

> 本工具用于**风险预检与证据整理**，不构成法律意义上的侵权判定：检测命中不证明侵权，未命中也不证明安全。

## 当前已实现能力

- **第 0 阶段：共用底座**
  - 本地目录/代码仓库/公开博客 URL 只读盘点与快照留存、SHA-256 内容寻址缓存、`asset_id` 出现位置保留与 `parent_asset_id` 派生子素材回流；
  - 多粒度检测器契约（`file` / `workspace` / `batch`）、外部 CLI 安全封装、组件许可登记（`detectors_manifest`）、场景感知缓存与 `UsageContext` 解耦；
  - 统一输出 `assets.jsonl`、`findings.jsonl`、`raw/`、`report.md`、`review-queue.csv`、`run.json`、`context.json`。
- **第 1 阶段：项目代码检测 MVP**
  - **内置零依赖代码声明预检器（`builtin_code_declarations`）**：解析 `pyproject.toml`、`package.json`、`Cargo.toml`、`go.mod` 声明许可与直接依赖、源码文件头 `SPDX-License-Identifier` / `Copyright` 行号，检查顶层 `LICENSE` / `NOTICE` 缺失与多声明冲突；
  - **ScanCode Toolkit 适配器（`scancode`）**：文件级全文许可证、版权、包清单与行号原始匹配证据（Apache-2.0 / 参考数据 CC-BY-4.0）；
  - **REUSE Tool 适配器（`reuse`）**：FSFE REUSE 3.3 逐文件 SPDX 声明、`LICENSES/` 全文、`.license` 与 `REUSE.toml` 校验（GPL-3.0-or-later，外部独立进程调用）。
- **第 2 阶段：文章与博客预检**
  - **文章提取与声明核查（`article_inspect`）**：内置 HTML DOM/JSON-LD/Markdown/DOCX 拆包，装有 `trafilatura`、`extruct`、`docling` 时自动启用增强；核查引文/转载缺出处链接与声明许可，并将内嵌图片/音视频作为派生素材回流 `assets.jsonl`（明确标注页面级许可不自动覆盖内嵌素材）；
  - **文章近重复与双侧对齐（`article_similarity`）**：支持目录内交叉查重、`--reference-corpus` 离线参考语料查重与双授权受控 SearXNG 候选检索；装有 `datasketch` / `rapidfuzz` 时自动启用，未装时无缝回退至标准库确定性算法；输出双侧字符偏移与匹配片段。

## 快速使用

```bash
# 1. 检查本机 Python、内置检测器、可选 Python 包与外部开源 CLI 状态
python scripts/rights_precheck.py doctor

# 2. 扫描本地代码仓库或文章目录（默认 auto）
python scripts/rights_precheck.py scan ./your-project --output ./rights-precheck-output

# 3. 携带使用场景 JSON 与离线参考文章库进行比对
python scripts/rights_precheck.py scan ./articles --context ./context.json --reference-corpus ./ref-articles

# 4. 在用户双授权下抓取公开博客 URL 并通过受控 SearXNG 发现候选来源
python scripts/rights_precheck.py scan "https://example.com/post" --context ./context_allow_net.json --allow-network --searxng-url "http://localhost:8080"

# 5. 强制门禁模式（按模块或具体检测器指定）
python scripts/rights_precheck.py scan ./your-repo --detectors code
python scripts/rights_precheck.py scan ./articles --detectors articles

# 6. 生成自包含可分发 Skill 目录（dist/rights-precheck/）
python scripts/package_skill.py
```

可选外部开源工具与增强包安装：

```bash
# 第 1 阶段外部 CLI（推荐用 uv 隔离安装，自动被 rights-precheck 探测）
uv tool install "reuse[charset-normalizer]"
uv tool install --python 3.11 --with "pluggy==1.5.0" scancode-toolkit

# 第 2 阶段可选增强包（不装也可运行纯标准库内置版本）
uv tool install docling
pip install trafilatura extruct datasketch rapidfuzz
```

## 文档与路线图

- 规划与调研总索引：[docs/README.md](./docs/README.md)
- 产品范围与统一结论：[docs/plan/00-product-scope.md](./docs/plan/00-product-scope.md)
- 技术架构与数据格式：[docs/plan/01-architecture-and-schema.md](./docs/plan/01-architecture-and-schema.md)
- 分阶段实施路线：[docs/plan/02-roadmap.md](./docs/plan/02-roadmap.md)
- 许可证与外部服务合规红线：[docs/research/07-license-risks.md](./docs/research/07-license-risks.md)
