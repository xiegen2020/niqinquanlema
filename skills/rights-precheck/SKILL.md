---
name: rights-precheck
description: Precheck local code repositories and files for copyright, license declarations, and open-source compliance risks using built-in manifest/SPDX checks plus ScanCode Toolkit and REUSE Tool when installed. Use when users ask to check repository licenses, audit copyright notices, inventory code and media assets, or generate a rights-precheck report.
---

# 跨媒介版权与许可风险预检

本技能调用本地 Python CLI 对代码仓库与本地素材做版权、许可证声明预检与证据整理。当前已覆盖**第 0 阶段共用底座**和**第 1 阶段项目代码检测**：

- **内置声明预检器（`builtin_code_declarations`，零依赖默认启用）**：提取 `pyproject.toml`、`package.json`、`Cargo.toml`、`go.mod` 声明许可与直接依赖、文件头 `SPDX-License-Identifier` / `Copyright` 行号证据，检查顶层 `LICENSE` / `NOTICE` 缺失与多声明冲突。
- **ScanCode Toolkit（`scancode`，已安装时 `auto` 自动启用）**：文件级全文许可证、版权、包元数据与行号原始匹配证据。
- **REUSE Tool（`reuse`，已安装时 `auto` 自动启用）**：逐文件 SPDX 声明、`LICENSES/` 全文、`.license` 与 `REUSE.toml` 校验。
- 仓库内的图片、字体、音频、视频、文档文件会进入素材清单并明确标为 `out_of_scope`（当前阶段未启用对应媒体内容检测器）。

## 工作流程

1. 确认用户要扫描的本地文件或目录。不要接受博客 URL、远程仓库 URL 或压缩包拆包请求。
2. 只询问一次全局使用场景：商业使用、发布平台和地区、分发方式、是否修改、已有授权凭证、是否允许外部服务。用户不回答时，业务字段使用 `unknown`，不要反复追问。
3. 外部服务默认关闭。只有用户明确允许时，才在使用场景中设置 `allow_external_services: true` 并添加 `--allow-network`；当前版本全部代码检测均本地离线执行。
4. 将技能目录记为 `SKILL_DIR`，将输入解析为绝对路径 `TARGET`。如果使用场景已收集，将其写入 JSON 文件并记为 `CONTEXT`。
5. 如需先检查本机是否安装了 ScanCode / REUSE 等外部开源工具，运行：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" doctor
```

6. 从用户希望保存结果的工作目录运行扫描（默认 `--detectors auto`）：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" scan "$TARGET" --output "$PWD/rights-precheck-output" --context "$CONTEXT"
```

- 没有使用场景文件时省略 `--context "$CONTEXT"`。
- 若需强制门禁（缺少 ScanCode 或 REUSE 时返回错误码 `4`），显式传递 `--detectors builtin,scancode,reuse`。
- 路径必须作为完整参数传递，不要手动拼接未经引用的 shell 命令。

7. 解析 stdout 的 JSON 摘要（含 `detectors_run` 和 `report_path`），再读取摘要中的 `report_path`。不要根据文件名猜测扫描结果。
8. 向用户汇报报告路径、实际运行的检测器、素材数量、主要风险发现（区分 `declared` / `detected` / `concluded`）、覆盖缺口与未安装的可选工具。
9. 退出码 `0` 表示执行完成，`4` 表示 `completed_with_errors`。退出码 `4` 时仍读取并展示部分报告，同时明确说明扫描不完整；不要自动重试。退出码 `2`、`3`、`5` 时报告对应参数、输入或内部错误。

## 结论边界

- 检测命中不构成侵权判定，未命中也不表示许可安全。
- 不把 `out_of_scope`、内置声明匹配或未安装 ScanCode/REUSE 时的空结果写成“许可已核验”。
- 不把 GPL/AGPL 简单描述为“禁止商用”，应如实说明分发或网络交互触发的源码披露义务。
- 不自行编造许可证、版权主体、授权来源或检测分数；`raw_score` 不得改名为版权置信度。
- 建议用户结合 `review-queue.csv` 补充来源、传递依赖和授权凭证。
- 不修改源文件，不自动删除扫描目录，不自动上传任何素材。
