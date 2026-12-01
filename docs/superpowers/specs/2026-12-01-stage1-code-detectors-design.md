# 第 1 阶段设计规格：项目代码许可证与声明预检 MVP

- 日期：2026-12-01
- 状态：实现中
- 依赖底座：第 0 阶段共用底座（`rights-precheck` 0.1.0）
- 目标范围：最小可用代码检测闭环（内置声明预检 + ScanCode Toolkit + REUSE Tool），不引入 ORT/全网代码抄袭检索

## 1. 设计目标与边界

第 1 阶段在不破坏底座纯 Python 标准库零依赖特性的前提下，为代码仓库提供三层互补检测能力：

1. **`builtin_code_declarations`（内置纯标准库）**：始终可用。提取项目包清单（`pyproject.toml`、`package.json`、`Cargo.toml`、`go.mod`）中的 `declared` 许可与依赖清单、文本文件前 60 行内的 `SPDX-License-Identifier` / `SPDX-FileCopyrightText` / `Copyright` 行号证据，以及顶层 `LICENSE` / `NOTICE` 缺失与声明冲突检查。
2. **`scancode`（ScanCode Toolkit，外部 CLI，Apache-2.0 / 参考数据 CC-BY-4.0）**：文件级全文许可证、版权、包清单、行号与原始匹配分数检测，归档完整 ScanCode 原始 JSON。
3. **`reuse`（REUSE Tool，外部 CLI，GPL-3.0-or-later）**：基于 REUSE 3.3 规范检查第一方代码与素材的逐文件版权与许可声明、`LICENSES/` 全文完整性、旁路 `.license` 和 `REUSE.toml`。通过独立子进程边界调用，不 `import`、不打包进 Skill 分发目录。

### 硬边界

- **三许可严格分离**：`license.declared`（包清单或文件头声明）、`license.detected`（ScanCode 规则匹配）、`license.concluded`（人工复核结论，自动流程默认 `null`）互不覆盖。
- **不以未命中或声明存在冒充安全**：内置预检器不输出 `verified_license`；ScanCode 匹配分数只进入 `evidence.raw_score`，未经独立验证集校准不写入 `calibrated_confidence`。
- **GPL / AGPL 不误标为“禁止商用”**：对 Copyleft 许可区分“许可条款要求履行的分发/源码披露义务（`medium` 复核）”与“明确非商用条款在商用场景下的冲突（`confirmed_conflict` / `high`）”。
- **仓库内媒体资产保持透明**：代码检测器只覆盖 `kind == "code"` 与 `kind == "text"`（REUSE 按全仓文件），仓库内 `image`/`font`/`audio`/`video`/`document` 在无对应媒体检测器前保持 `out_of_scope`（REUSE 若覆盖逐文件声明则单独记录来源，不冒充图片/字体内容识别）。

## 2. 调度模式：`auto` 与显式强制模式

CLI `scan` 新增 `--detectors` 参数（默认 `auto`）：

- `--detectors auto`（默认）：
  - 始终启用 `builtin_code_declarations`；
  - 自动探活 `scancode` 和 `reuse`：本机可用则纳入执行；未安装则写入 `detectors_manifest`（`available: false`）并追加 `optional_tool_unavailable` 警告及安装指引，不影响已可用检测器正常完成（返回退出码 `0`）。
- `--detectors builtin,scancode,reuse`（显式指定）：
  - 任何显式指定的检测器不可用时，严格按底座契约报 `tool_missing`、记录为 `completed_with_errors` 并返回退出码 `4`。
- `--detectors none`：
  - 仅执行第 0 阶段素材盘点，保持向后兼容。

## 3. 二进制探测顺序

`detectors/cli_tool.py` 按以下顺序探测外部 CLI：

1. 显式环境变量覆盖（`RIGHTS_PRECHECK_SCANCODE`、`RIGHTS_PRECHECK_REUSE` 等）；
2. 当前 `PATH`（`shutil.which`）；
3. 本机 `uv` 工具目录（`~/.local/bin`、`%USERPROFILE%\.local\bin` 及当前 Python `Scripts/` 目录），便于通过 `uv tool install` 隔离安装外部开源工具。

## 4. 风险与场景评估规则（后置 `evaluate_with_context`）

所有三个代码检测器均采用**事实与场景解耦**模式：缓存保存场景无关的检测事实，命中缓存后统一通过 `evaluate_with_context(result, usage)` 结合 `UsageContext` 产出最终 `status` 和 `risk`：

- 含明确非商用标识（如 `CC-BY-NC*`、`NonCommercial`）且 `commercial_use == "yes"` → `confirmed_conflict` / `high`；
- 明确专有/未授权标记（`UNLICENSED`、`LicenseRef-scancode-proprietary-license`、`all-rights-reserved`）且 `distribution != "internal"` 或 `commercial_use == "yes"` → `needs_information` / `high`（待补授权凭证）；
- 未知许可（`unknown`、`LicenseRef-scancode-unknown*`）或 `declared` 与 `detected` 存在多套不兼容/冲突表达 → `needs_information` / `medium`；
- 强 Copyleft（`AGPL-*`、`GPL-*`）且涉及公开服务/对外分发/商用 → `candidate_match` / `medium`（提示审查 copyleft 源码与分发义务，而非直接判禁止商用）；
- 弱 Copyleft（`LGPL-*`、`MPL-2.0`、`EPL-*`）→ `candidate_match` / `medium` 或 `low`（提示履行修改/动态链接/文件级源码义务）；
- 常见宽松许可（`MIT`、`Apache-2.0`、`BSD-*`、`ISC`、`0BSD`、`Unlicense`）：
  - ScanCode 高分匹配（`>= 90`）且无冲突 → `candidate_match` / `low`（提示保留版权声明、LICENSE 与 NOTICE）；
  - 内置声明提取（未经全文规则核验）→ `candidate_match` / `needs_evidence`（提示建议运行 ScanCode 复核全文与传递依赖）；
  - ScanCode 低分匹配（`< 90`）→ `candidate_match` / `medium`（人工复核匹配文本）。

## 5. 产物与验收标准

- 新增模块：
  - `src/rights_precheck/detectors/policy.py`：统一的许可分类与 `UsageContext` 风险评估纯函数；
  - `src/rights_precheck/detectors/code_declarations.py`：内置纯标准库代码声明与包清单预检器；
  - `src/rights_precheck/detectors/scancode.py`：ScanCode Toolkit CLI 适配器；
  - `src/rights_precheck/detectors/reuse.py`：REUSE Tool CLI 适配器；
  - `src/rights_precheck/detectors/registry.py`：检测器注册与 `--detectors` 解析。
- 验收标准：
  - 在无任何外部工具的环境中，扫描样例代码仓库能真实检出 `LICENSE`/`NOTICE` 缺失、SPDX 头、`package.json`/`pyproject.toml` 声明、声明冲突与非商用商用冲突，并透明提示 `scancode`/`reuse` 未安装；
  - 在安装了 `reuse` / `scancode` 的隔离环境中，真实运行外部 CLI 扫描测试仓库，归档原始 JSON 到 `raw/`，并精确映射文件级与仓库级发现；
  - 同一仓库第二次扫描命中缓存，修改 `UsageContext(commercial_use="yes")` 后非商用素材立即翻为 `confirmed_conflict`/`high`，不会串缓存；
  - 便携打包后的 `dist/rights-precheck/` 在外部目录运行无依赖报错。
