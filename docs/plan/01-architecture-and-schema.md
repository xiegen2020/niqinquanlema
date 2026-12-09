# 技术架构与数据格式

## 1. 总体流水线

```text
输入文件／目录／仓库／URL
        ↓
输入快照、格式识别、递归拆包
        ↓
统一素材清单＋SHA-256＋全局使用场景
        ↓
代码／文字／图片／字体／音频／视频检测器
        ↓
原始证据保存＋结果标准化＋跨模块去重
        ↓
来源与许可核验＋人工复核队列
        ↓
统一 JSON 报告＋人工可读报告＋修复建议
```

视频只是最复杂的一种素材容器。视频拆出的音轨交给音频检测器，字幕文本交给文章检测器，关键帧交给图片检测器，文字区域交给字体检测器，最后由自研调度器统一时间轴，避免重新发明一套识别算法。

## 2. 共用底座职责

### 输入快照

- 保存原始路径或最终 URL、抓取时间、重定向、HTTP 状态和文件哈希。
- 原始文件只读，所有裁剪、缩放、代理视频和文本规范化都生成派生副本。
- 记录解析器版本、参数和失败原因，不能把提取失败静默当成空内容。

### 素材清单

- 递归识别代码、文本、图片、字体、音频、视频、字幕和压缩包内素材。
- 记录 MIME、扩展名、大小、SHA-256、来源文件和容器内路径。
- 对相同哈希复用检测结果，但保留每个出现位置和不同使用场景。
- 记录相邻 `.license`、`REUSE.toml`、授权台账和外部凭证链接。

### 检测任务调度

- 每个检测器声明支持的 MIME、是否离线、是否需要外部服务、所需模型和输出格式。
- 外部服务默认关闭，只有用户明确允许时才启用。
- 相同派生素材只处理一次，例如视频音轨只抽取一次，代表帧只从原视频重取一次。
- 检测器原始结果不得被标准化结果覆盖，应单独归档。

## 3. 建议的素材记录

```json
{
  "asset_id": "sha256:...",
  "kind": "image|font|audio|video|text|code|subtitle|editing_project|unknown",
  "path": "relative/path.png",
  "container_path": null,
  "mime": "image/png",
  "size": 123456,
  "sha256": "...",
  "source_url": null,
  "parent_asset_id": null,
  "location": {
    "line_start": null,
    "line_end": null,
    "text_start": null,
    "text_end": null,
    "start_ms": null,
    "end_ms": null,
    "bbox_norm": null
  },
  "metadata": {},
  "provenance": [],
  "extraction": {
    "tool": "example",
    "version": "0.0.0",
    "parameters": {},
    "warnings": []
  }
}
```

## 4. 建议的发现记录

```json
{
  "finding_id": "finding-...",
  "asset_id": "sha256:...",
  "detector": "scancode|trafilatura|imagehash|fonttools|panako|...",
  "detector_version": "...",
  "method": "license_scan|text_similarity|metadata|fingerprint|ocr|...",
  "status": "verified_license|candidate_match|needs_information|confirmed_conflict|not_detectable",
  "risk": "high|medium|needs_evidence|low|not_assessable",
  "candidate": {
    "title": null,
    "author": null,
    "version": null,
    "source_url": null,
    "landing_page": null
  },
  "license": {
    "declared": null,
    "detected": null,
    "concluded": null,
    "license_url": null,
    "conditions": [],
    "scope_checked": false
  },
  "evidence": {
    "raw_score": null,
    "calibrated_confidence": null,
    "matched_fragments": [],
    "raw_result_path": null,
    "source_snapshot": null
  },
  "coverage": {
    "database": null,
    "database_version": null,
    "searched_at": null,
    "limitations": []
  },
  "missing_evidence": [],
  "recommendations": [],
  "review_status": "unreviewed|confirmed|rejected|needs_human"
}
```

`raw_score` 和 `calibrated_confidence` 必须分开。没有经过独立业务验证集校准时，后者应为空，不应把任意算法分数映射成百分比置信度。

## 5. 代码结果的额外字段

代码模块需要保留 PURL、包名、版本、直接与传递依赖关系、源码是否获取成功、许可证文本位置、版权主体、SPDX 表达式和政策评估结果。`declaredLicense`、`detectedLicense` 和 `concludedLicense` 不得互相覆盖；无法映射到标准 SPDX ID 时使用 `LicenseRef-*`，不要强行猜测。

SPDX 或 CycloneDX 适合交换依赖与 SBOM 信息，但不应取代更详细的内部证据模型。原始扫描 JSON、行号、匹配文本和政策版本仍需保存。

## 6. 视频事件格式

```text
event_id, asset_id, source, stream_id, scene_id,
start_ms, end_ms, pts_ms,
text_raw, text_norm, bbox_norm/polygon, ocr_conf,
style_cluster_id, frame_refs, audio_match_refs,
evidence, tool_versions, model_ids, model_sha256
```

场景切换和定时采样只负责候选帧；OCR 负责文字区域；文本、位置、时间和图像特征共同决定文字事件；样式聚类只表示视觉样式相似，不等于识别出字体名称。最终代表帧应按保存的 PTS 从原视频重取全分辨率图像。

## 7. 离线模式与可复现性

离线模式不是一个全局假设，而是每个检测器的显式能力。ScanCode 基础扫描可离线，但依赖下载可能联网；SearXNG 自建实例仍把查询传给外部搜索引擎；C2PA 验证可能获取远程清单；OCR 和 ASR 模型首次使用通常需要下载。

每次运行至少归档：

- 工具版本、规则版本和配置参数；
- 模型来源 URL、模型卡、许可证、SHA-256 和本地缓存位置；
- 外部服务名称、查询时间、请求类型和限流／失败记录；
- 原始输出、标准化输出和人工修改记录；
- FFmpeg 实际二进制的构建参数与第三方 notices；
- 数据库或私有索引版本。

## 8. 报告输出

每次扫描建议同时生成：

1. `assets.jsonl`：完整素材清单；
2. `findings.jsonl`：标准化发现和证据；
3. `raw/`：各检测器原始输出；
4. `report.md`：面向用户的摘要、位置、证据和处理建议；
5. `review-queue.csv`：需要补证或人工复核的项目；
6. 可选的 SPDX／CycloneDX：用于代码依赖和 SBOM 交换。

报告应明确区分“本次已检查”“未能检查”和“未纳入检测范围”，避免用户把空白部分理解为安全。
