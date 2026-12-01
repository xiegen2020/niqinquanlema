# 跨媒介版权与许可风险预检：共用底座设计

- 日期：2026-12-01
- 状态：已逐节确认
- 工作标识：`rights-precheck`
- 范围：共用底座，不包含实际代码许可证检测器

## 1. 背景与目标

项目的首要目标是做出可安装、可演示、可真实扫描的 Skill，用于参加支付宝 Skill Pay 相关比赛。赛后可能开源基础能力并持续维护收费升级能力，但版本分层、定价、开源范围和长期商业模式不属于本设计。

当前阶段只交付可运行的共用底座。下一阶段按以下顺序扩展：

**共用底座 → 代码 → 文章 → 音频 → 图片／字体 → 视频。**

共用底座必须形成真实闭环：接收本地输入，盘点素材，保存证据，调度当前可用检测器，生成报告，并由 Skill 如实解释结果。没有接入代码检测器前，不得把素材盘点报告描述为代码许可证扫描结果。

## 2. 已确认的产品约束

- 采用通用 Agent Skill 结构，不做特定客户端的专属适配。
- 采用 Python 核心库、JSON CLI 和薄 `SKILL.md`。
- 首版本地执行，共用底座不发起外部请求。
- 源文件只读，所有输出写入独立目录。
- 检测命中不证明侵权，检测未命中不证明安全。
- 素材身份、许可条件核验和法律风险判断分开表达。
- 报告必须公开已检查、未纳入范围和检查失败的内容。

## 3. 方案选择

### 采用：模块化 Python 核心＋JSON CLI＋薄 Skill

`SKILL.md` 负责确认输入、收集使用场景、调用命令和解释结果。Python 包负责确定性处理。CLI 是 Skill 与核心之间唯一必需的调用边界，也可以独立使用。

### 不采用：SKILL.md 直接编排多个脚本

该方式会使执行顺序、失败处理和缓存一致性依赖模型行为，不利于复核和扩展。

### 不采用：完整插件框架＋SQLite＋通用任务调度器

首版不需要动态插件发现、关系数据库或复杂任务依赖。文件缓存和 JSONL 已能满足当前闭环，避免拖延代码检测 MVP。

## 4. 首版范围

### 包含

- 接收本地单文件、目录和代码仓库路径。
- 递归遍历、MIME 识别（含跨平台扩展名兜底与无后缀版权关键文件识别）、SHA-256、素材类型路由，并默认透明排除 `.git`/`.hg`/`.svn` 等版本库内部目录。
- 为相同内容建立共享检测缓存，为每个出现位置保留独立记录，并区分场景无关与场景敏感检测的缓存键。
- 保存全局使用场景和第三方上传选择。
- 提供面向真实开源检测器的精简接口：支持 `file`（单文件）、`workspace`（整仓/目录）和 `batch`（集合比对）三种粒度，提供外部 CLI 安全子进程封装、工具探活（`tool_missing`）、组件许可登记和错误模型。
- 预留派生素材与精确定位字段（`parent_asset_id`、`location`、`metadata`、`provenance`），为后续文档/音视频拆包铺平道路。
- 保存原始检测结果、标准化结果、检测器与组件清单（`detectors_manifest`）和运行状态。
- 生成 `assets.jsonl`、`findings.jsonl`、`raw/`、`report.md` 和 `review-queue.csv`，并提供 `doctor` 子命令探活调研清单中的外部开源工具。
- 盘点仓库内代码、文档与媒体文件，并将没有对应检测器的项目明确标为未纳入当前检测范围。

### 不包含

- 博客 URL、压缩包递归拆包和远程仓库克隆。
- ScanCode、REUSE、ORT 及其他实际检测器；它们在后续阶段接入。
- 文章、音频、图片、字体和视频内容识别。
- 外部搜索、云服务、数据库、Web 界面和 SBOM 导出。
- 自动侵权判断、自动修复或源文件修改。
- 基础版／升级版功能拆分和支付接口实现。

## 5. 总体架构与数据流

```text
用户自然语言
     ↓
SKILL.md：确认输入和使用场景
     ↓
Python CLI：生成扫描配置并启动任务
     ↓
输入快照与素材盘点
     ↓
检测器路由（本阶段可以为空）
     ↓
原始证据保存、结果标准化、缓存与跨位置复用
     ↓
JSONL＋Markdown 报告＋人工复核清单
     ↓
Skill 摘要结果、限制和下一步建议
```

### 5.1 输入与素材盘点

`inventory` 负责递归遍历、相对路径规范化、MIME 推断、大小和 SHA-256。目录输入的相对路径以扫描根目录为基准；单文件输入使用文件名。首版使用 Python 标准库 `mimetypes` 配合显式扩展名与特殊文件名映射：

- 识别无后缀版权与构建关键文件（如 `LICENSE`、`NOTICE`、`COPYING`、`PATENTS`、`AUTHORS`、`REUSE.toml`、`Dockerfile`、`Makefile`）及 REUSE 旁路文件（`*.license`），归入 `code` 并在 `metadata` 中标记版权线索；
- 识别 `.pdf`、`.docx`、`.pptx`、`.xlsx`、`.epub` 等文档格式为 `document`（对齐后续 Docling 入口）；
- 为 `.webp`、`.avif`、`.flac`、`.opus`、`.mkv`、`.m4a` 等常见跨平台 MIME 缺失格式提供扩展名兜底；
- 无法可靠判断时使用 `application/octet-stream` 和 `kind=unknown`，不得猜测。

首版不跟随符号链接，跳过的链接在运行记录中写入 `symlink_skipped` 警告，不将其计为扫描成功。默认排除 `.git`、`.hg`、`.svn` 等版本库内部元数据目录，并在运行记录中写入 `directory_excluded` 警告保持透明。如果输出目录位于输入目录内，遍历必须排除该输出目录。扫描不得写入源文件。

### 5.2 检测器接口与外部工具封装

每个检测器声明：

- 唯一 ID、版本和执行粒度 `scope`：`file`（单内容，如 ExifTool／c2patool／fontTools／Panako 单音频）、`workspace`（整仓或目录，如 ScanCode／REUSE／ORT）、`batch`（同模态集合比对，如 ImageHash／datasketch）；
- 支持的素材类型；
- 是否需要联网（`requires_network`）及结论是否依赖使用场景（`context_sensitive`）；
- 配置、规则、模型和数据库版本，以及组件许可登记列表（`ComponentRecord`，对齐开源选型风险门禁）；
- 可用性探活入口 `check_available()`，缺失外部二进制或运行时应返回不可用并由引擎精确记录 `tool_missing`；
- 执行入口接收 `RunContext`（含只读输入根、全局 `UsageContext`、独立可写工作目录 `work_dir` 和联网双开关状态），返回原始结果和标准化发现，原始结果不得被标准化结果覆盖。

首版只定义同步执行接口，并提供纯标准库外部 CLI 封装辅助模块（`detectors/cli_tool.py`），统一处理二进制探测、参数列表安全执行（禁止 shell 拼接）、超时和 stderr 归档，供后续开源 CLI 工具直接复用。

### 5.3 证据与结果标准化

`models` 定义素材、发现、使用场景、组件许可登记（`ComponentRecord`）、运行记录和错误。检测器原始分数只进入 `raw_score`。未经独立业务验证集校准，`calibrated_confidence` 必须为 `null`；只有同时提供 `calibration_dataset` 说明时才允许写入已校准置信度。

### 5.4 缓存

`cache` 按内容和检测器完整执行身份复用成功结果：

- `file` 粒度按 `content_id` 复用，并保留每个出现位置；
- `workspace` 与 `batch` 粒度按参与资产有序 `(path, content_id)` 摘要形成的集合指纹复用；
- 当检测器声明 `context_sensitive=True` 时，缓存键自动包含规范化 `UsageContext`，避免不同商用／分发场景误命中旧结论；
- 场景无关的事实型检测器可在缓存命中后通过 `evaluate_with_context()` 按当前 `UsageContext` 动态判定风险；
- 缓存命中仍保留每个出现位置，并在结果中记录缓存来源和原始输出引用。

### 5.5 报告

`report` 输出完整素材清单、发现、原始证据、检测器与组件清单、用户摘要和复核队列。报告必须分别列出已检查、未纳入范围和检查失败项目；`review-queue.csv` 同时保留可读文件路径和 `asset_id`。

## 6. 项目结构

```text
pyproject.toml
skills/rights-precheck/
└── SKILL.md
src/rights_precheck/
├── cli.py
├── models.py
├── inventory.py
├── cache.py
├── engine.py
├── report.py
└── detectors/
    ├── base.py
    └── cli_tool.py
scripts/
├── rights_precheck.py
└── package_skill.py
```

- `pyproject.toml` 要求 Python 3.11 或更高版本，声明项目元数据和开发用 CLI 入口。
- `scripts/rights_precheck.py` 是随 Skill 分发的跨平台启动脚本，直接加载本项目的 `src/`，不要求用户全局安装项目。
- 核心首版只使用 Python 标准库。
- 保留现有 `docs/`、`scripts/check_docs.py` 和路线图生成脚本。

## 7. 数据契约

所有 JSONL 记录和运行配置包含 `schema_version`，本阶段固定为字符串 `1.0`。模型使用标准库数据类和显式校验，拒绝缺失必需字段或包含未知结论状态的记录。

### 7.1 内容身份与出现位置

- `content_id`：格式为 `sha256:` 加小写十六进制 SHA-256，标识文件内容。
- `asset_id`：标识一次具体出现。使用 UTF-8 编码的 POSIX 相对路径、空字符、容器内路径或空字符串、空字符、`content_id` 拼接后计算 SHA-256，并添加 `asset_` 前缀。
- 首版不拆压缩包，`container_path` 固定为 `null`，字段为后续容器素材保留。

`assets.jsonl` 每行代表一个出现位置。因此，相同内容出现在两个路径时有两个 `asset_id`、一个 `content_id`。

每条素材至少保存：

- `asset_id`、`content_id`、`kind`；
- 相对路径、容器内路径、`parent_asset_id`、`location`、MIME、大小；
- 来源文件、`metadata`、`provenance` 和提取工具、版本、参数、警告；
- 当前扫描中的覆盖状态。

### 7.2 发现与风险

结论状态只能为：

- `verified_license`
- `candidate_match`
- `needs_information`
- `confirmed_conflict`
- `not_detectable`

风险等级只能为：

- `high`
- `medium`
- `needs_evidence`
- `low`
- `not_assessable`

每条发现关联具体 `asset_id`，保存检测器及版本、方法、`location`（行号、文本偏移、音视频时间段或画面区域）、候选来源、许可证据、原始分数、覆盖限制、缺失证据、建议和复核状态。声明许可、检测许可和人工确认许可分别保存。

没有候选匹配不得自动进入 `verified_license`。算法分数不得改名为版权置信度或侵权概率。

### 7.3 使用场景

使用场景只采集一次，所有检测器共享。字段覆盖：

- 是否商业使用；
- 发布平台和国家／地区；
- 内部使用、公开访问或对外分发；
- 是否修改、翻译或二次创作；
- 是否已有来源记录和授权凭证；
- 是否允许外部服务。

未提供的业务字段使用 `unknown`，不得推断为肯定或否定。`allow_external_services` 默认为 `false`。

### 7.4 组件与工具许可登记

每次运行在 `run.json` 中记录 `detectors_manifest`，汇总已注册检测器的 ID、版本、`scope`、可用性状态、解析到的外部二进制路径以及依赖的开源组件许可登记（`ComponentRecord`：代码许可、模型／字体／参考数据许可、来源 URL、SHA-256、构建参数和商用审查状态），为后续接入 ScanCode（CC-BY-4.0 数据）、REUSE（GPL-3.0）、FFmpeg（`-buildconf`）和模型权重提供统一合规归档入口。

## 8. 输出与缓存布局

默认输出根目录是当前工作目录下的 `rights-precheck-output/`：

```text
rights-precheck-output/
├── cache/
└── runs/
    └── RUN_ID/
        ├── run.json
        ├── context.json
        ├── assets.jsonl
        ├── findings.jsonl
        ├── raw/
        ├── work/
        ├── errors.log
        ├── report.md
        └── review-queue.csv
```

`RUN_ID` 由 UTC 时间和随机后缀组成，已有运行目录不得覆盖。

缓存键包含：

```text
content_id（或 workspace/batch 集合指纹）
＋检测器 ID、版本与 scope
＋规范化配置
＋规则／模型／数据库版本
＋规范化 UsageContext（仅当 detector.context_sensitive 为 true 时）
```

规范化配置使用键排序、无多余空白的 JSON 序列化。只有成功完成的检测结果可以写入缓存；超时、权限失败、工具缺失、网络关闭和其他临时错误不得缓存。命中缓存时，运行报告必须显示该结果来自缓存，不得声称重新执行了检测。

## 9. CLI 与 Skill 协作

### 9.1 CLI

首版提供 `scan` 与 `doctor` 两个子命令：

```text
python scripts/rights_precheck.py scan PATH [--output OUTPUT] [--context CONTEXT] [--allow-network]
python scripts/rights_precheck.py doctor
```

- `scan`：`PATH` 是必须存在的本地文件或目录。
- `OUTPUT` 默认为当前工作目录下的 `rights-precheck-output/`。
- `CONTEXT` 是 JSON 文件；省略时业务字段为 `unknown`，外部服务关闭。
- `--allow-network` 是未来检测器的命令行授权开关，默认关闭；本阶段没有联网实现。
- 未来只有命令行包含 `--allow-network` 且使用场景中的 `allow_external_services` 为 `true` 时，才允许调度联网检测器；两项未同时允许时均按未授权处理。
- `doctor`：只读探测本机 PATH 中已安装或缺失的调研开源外部工具（`scancode`、`reuse`、`ort`、`exiftool`、`c2patool`、`ffmpeg`、`ffprobe`）及 Python 运行环境，输出 JSON 诊断清单，不联网、不修改环境。

stdout 只输出一份 JSON 摘要，包含 `run_id`、运行目录、运行状态、素材数、发现数、失败数和报告路径。日志写 stderr。输出写失败时允许无法生成报告，但必须向 stderr 给出明确错误并返回非零退出码。

### 9.2 Skill

`SKILL.md` 必须遵循固定流程：

1. 确认待扫描路径并收集一次全局使用场景。
2. 将路径解析为绝对路径，安全处理空格和特殊字符。
3. 调用 CLI，不由模型重写遍历、哈希或缓存逻辑；只有用户明确允许外部服务时，才同时设置使用场景授权和 `--allow-network`。
4. 解析 JSON 摘要，读取 `report.md`。
5. 展示报告位置、主要发现、待补证项目和覆盖限制。
6. 部分失败时明确说明扫描不完整，不自动重试，不隐藏失败项。
7. 只陈述证据和处理建议，不宣称已经构成法律意义上的侵权。

## 10. 错误处理与运行状态

### 10.1 运行状态

`run.json` 的状态只能为：

- `running`
- `completed`
- `completed_with_errors`
- `failed`

异常中断留下的 `running` 目录不得被视为完整报告。报告读取器必须将其显示为“扫描中断”；新扫描必须创建新的 `RUN_ID`，不得续写或自动删除遗留目录。

### 10.2 退出码

| 退出码 | 含义 |
|---|---|
| `0` | 本次计划执行的任务均已完成，可能存在风险发现 |
| `2` | 命令参数错误 |
| `3` | 输入、配置或输出目录错误，扫描无法开始 |
| `4` | 部分文件或检测器失败，已生成不完整报告 |
| `5` | 未预期的内部错误 |

发现许可冲突或高风险项目不改变成功执行的退出码。

### 10.3 错误分类

首版稳定错误码包括：

- `input_not_found`
- `permission_denied`
- `unsupported_format`
- `tool_missing`
- `network_disabled`
- `detector_failed`
- `output_write_failed`

每条错误包含用户可读说明、相关路径或检测器、是否可重试。详细堆栈只保存在对应运行目录的本地日志中。单个文件或检测器失败不得掩盖其他成功结果，也不得静默转换为“未发现问题”。

需要联网但未获授权的检测器不进入执行，记录 `network_disabled`。本阶段不承诺通过操作系统沙箱阻断第三方工具联网；默认离线通过不实现、不调度联网路径保证。

## 11. 验证与验收

当前项目没有测试体系，本阶段不新增测试框架或测试文件。使用临时样例和一次性验证命令覆盖以下场景，验证完成后清理临时产物。

1. **基础盘点**：单文件和嵌套目录的路径、MIME、大小和 SHA-256 正确；默认排除 `.git/` 并写入透明警告；无后缀 `LICENSE`/`NOTICE`、`*.license` 和 `.pdf`/`.docx` 等文档正确分类。
2. **重复内容与多粒度检测**：两个路径的相同内容产生两个 `asset_id`、一个 `content_id`，`file` 粒度模拟检测只执行一次且两个位置均出现在报告中；`workspace` 和 `batch` 粒度模拟检测一次接收全仓或同模态集合并按 `asset_id` 准确归属发现。
3. **缓存失效与场景隔离**：相同内容、版本和配置命中缓存；版本或配置变化后重新执行；`context_sensitive=True` 检测器在 `UsageContext` 变化时自动失效不误复用旧风险结论。
4. **源文件只读**：扫描前后源文件哈希不变；输出位于输入目录内时不递归扫描输出；检测器工作目录隔离在运行目录下。
5. **失败与工具缺失可见**：不存在路径、未知格式、不可读文件、模拟 `tool_missing` 和模拟检测器失败均有精确错误码记录，且 `run.json` 记录 `detectors_manifest` 与组件许可登记。
6. **部分成功**：一个文件失败不妨碍其他文件完成，退出码为 `4`，状态为 `completed_with_errors`。
7. **隐私默认**：需要联网的模拟检测器默认不运行，并产生 `network_disabled` 记录。
8. **机器可读与环境自检**：`scan` 和 `doctor` 的 stdout 均可解析为 JSON，五类报告产物及 `run.json`、`context.json` 存在，未检查范围可见。
9. **真实 Skill 闭环**：在通用 Agent Skill 环境中通过自然语言指定临时代码目录，实际调用 CLI 并返回真实报告。
10. **文档回归**：`python scripts/check_docs.py` 通过，路线图顺序与第 1 节一致。

## 12. 完成定义与下一阶段

本阶段完成的标志是：用户可以通过 Skill 或 CLI 扫描本地输入，获得可复核的真实素材盘点报告；缓存、失败、隐私和覆盖范围行为符合本规格。

下一阶段实现 ScanCode／REUSE 检测器并接入现有流水线，形成代码检测 MVP。不得为了展示完成度，在共用底座阶段生成虚构的许可证或版权结论。
