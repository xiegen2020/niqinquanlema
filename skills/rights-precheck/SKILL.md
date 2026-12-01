---
name: rights-precheck
description: Inventory local code repositories and files for rights and license precheck, preserving SHA-256, occurrence-level evidence, coverage limits, and review queues. Use when users ask to inspect a local project, inventory code and media assets, prepare for license scanning, or generate a rights-precheck report.
---

# 跨媒介版权与许可风险预检

本技能调用真实 Python CLI 生成本地素材盘点和证据报告。当前版本不包含实际代码许可证检测器，不得将盘点结果描述为许可证扫描或法律结论。

## 工作流程

1. 确认用户要扫描的本地文件或目录。不要接受博客 URL、远程仓库 URL 或压缩包拆包请求。
2. 只询问一次全局使用场景：商业使用、发布平台和地区、分发方式、是否修改、已有授权凭证、是否允许外部服务。用户不回答时，业务字段使用 `unknown`，不要反复追问。
3. 外部服务默认关闭。只有用户明确允许时，才在使用场景中设置 `allow_external_services: true` 并添加 `--allow-network`；当前版本没有联网检测器。
4. 将技能目录记为 `SKILL_DIR`，将输入解析为绝对路径 `TARGET`。如果使用场景已收集，将其写入 JSON 文件并记为 `CONTEXT`。
5. 从用户希望保存结果的工作目录运行：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" scan "$TARGET" --output "$PWD/rights-precheck-output" --context "$CONTEXT"
```

没有使用场景文件时省略 `--context "$CONTEXT"`。路径必须作为完整参数传递，不要手动拼接未经引用的 shell 命令。如需检查本机已安装的外部开源工具（如 ScanCode、REUSE、FFmpeg 等），可运行：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" doctor
```

6. 解析 stdout 的 JSON 摘要，再读取摘要中的 `report_path`。不要根据文件名猜测扫描结果。
7. 向用户提供报告路径、素材数量、发现数量、失败数量和覆盖限制。明确区分已检查、未纳入当前范围和检查失败。
8. 退出码 `0` 表示执行完成，`4` 表示 `completed_with_errors`。退出码 `4` 时仍读取并展示部分报告，同时明确说明扫描不完整；不要自动重试。退出码 `2`、`3`、`5` 时报告对应参数、输入或内部错误。

## 结论边界

- 检测命中不构成侵权判定，未命中也不表示许可安全。
- 不把 `out_of_scope` 或未检测素材写成许可已核验。
- 不自行编造许可证、版权主体、授权来源或检测分数。
- 建议用户通过 `review-queue.csv` 补充来源和授权证据。
- 不修改源文件，不自动删除扫描目录，不自动上传任何素材。
