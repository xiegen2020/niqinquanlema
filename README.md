# niqinquanlema (`rights-precheck`)

跨媒介版权与许可风险预检 Skill（Python 3.11+ 标准库核心 + JSON CLI + 通用 Agent `SKILL.md`）。

> 本工具用于**风险预检与证据整理**，不构成法律意义上的侵权判定：检测命中不证明侵权，未命中也不证明安全。

## 当前已实现能力

- **第 0 阶段：共用底座**
  - 本地目录/代码仓库只读遍历、SHA-256 内容寻址缓存、`asset_id` 出现位置保留、默认透明排除 `.git`/`.hg`/`.svn`；
  - 多粒度检测器契约（`file` / `workspace` / `batch`）、外部 CLI 安全封装、组件许可登记（`detectors_manifest`）、场景感知缓存与 `UsageContext` 解耦；
  - 统一输出 `assets.jsonl`、`findings.jsonl`、`raw/`、`report.md`、`review-queue.csv`、`run.json`、`context.json`。
- **第 1 阶段：项目代码检测 MVP**
  - **内置零依赖代码声明预检器（`builtin_code_declarations`）**：解析 `pyproject.toml`、`package.json`、`Cargo.toml`、`go.mod` 声明许可与直接依赖、源码文件头 `SPDX-License-Identifier` / `Copyright` 行号，检查顶层 `LICENSE` / `NOTICE` 缺失与多声明冲突；
  - **ScanCode Toolkit 适配器（`scancode`）**：文件级全文许可证、版权、包清单与行号原始匹配证据（Apache-2.0 / 参考数据 CC-BY-4.0）；
  - **REUSE Tool 适配器（`reuse`）**：FSFE REUSE 3.3 逐文件 SPDX 声明、`LICENSES/` 全文、`.license` 与 `REUSE.toml` 校验（GPL-3.0-or-later，外部独立进程调用）；
  - 仓库内图片、字体、音频、视频、文档文件进入素材清单并明确标为 `out_of_scope`。

## 快速使用

```bash
# 1. 检查本机 Python 与外部开源工具状态
python scripts/rights_precheck.py doctor

# 2. 扫描本地代码仓库（默认 auto：内置预检 + 已安装的 ScanCode / REUSE）
python scripts/rights_precheck.py scan ./your-repo --output ./rights-precheck-output

# 3. 携带使用场景 JSON（例如商业使用 + 对外分发）
python scripts/rights_precheck.py scan ./your-repo --context ./context.json

# 4. 严格门禁模式（要求必须安装指定检测器，否则退出码 4）
python scripts/rights_precheck.py scan ./your-repo --detectors builtin,scancode,reuse

# 5. 生成自包含可分发 Skill 目录（dist/rights-precheck/）
python scripts/package_skill.py
```

可选外部开源工具安装（推荐使用 `uv` 隔离安装，自动被 `rights-precheck` 探测）：

```bash
uv tool install "reuse[charset-normalizer]"
uv tool install --python 3.11 --with "pluggy==1.5.0" scancode-toolkit
```

## 文档与路线图

- 规划与调研总索引：[docs/README.md](./docs/README.md)
- 产品范围与统一结论：[docs/plan/00-product-scope.md](./docs/plan/00-product-scope.md)
- 技术架构与数据格式：[docs/plan/01-architecture-and-schema.md](./docs/plan/01-architecture-and-schema.md)
- 分阶段实施路线：[docs/plan/02-roadmap.md](./docs/plan/02-roadmap.md)
- 许可证与外部服务合规红线：[docs/research/07-license-risks.md](./docs/research/07-license-risks.md)
