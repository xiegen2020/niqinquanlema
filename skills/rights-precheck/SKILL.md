---
name: rights-precheck
description: Cross-media copyright, trademark, and license risk precheck for code repositories, icons, articles/blogs, audio, images, fonts, and videos (跨媒介版权/商标与许可风险预检：开源代码与图标引用审计、文章查重、音频转文字搜歌词查商用授权、视频降噪与解说/歌曲隔离、图片/字体商业风险词典与白名单核验、法定权利映射与复核队列生成). Free-first & offline-by-default (network search excluded unless explicitly opted in). Use when users ask to audit code licenses, check icon/brand references, inspect article citations/overlap, check audio lyrics/music commercial rights, isolate video speech vs BGM, inspect image/font rights, or generate a rights-precheck report.
---

# 跨媒介版权与许可风险预检

本技能采用**优先免费、默认纯离线**架构，调用本地 Python 3.11+ 标准库 CLI 对**代码、图标、文章/博客、声音、图片、字体和视频**执行统一素材盘点、法定权利映射（`rights_implicated`）与证据整理。输出位于 `<output>/runs/<run_id>/`（含 `run.json`、`context.json`、`assets.jsonl`、`findings.jsonl`、`raw/`、`report.md`、`review-queue.csv`、可选 `spdx.json`）及 `<output>/derived/`、`<output>/cache/`。

> **默认排除联网搜索**：远程 URL 抓取、SearXNG 查重、AcoustID 指纹查曲、LRCLIB 免费搜歌词均**默认关闭且排除在标准免费离线流程之外**；可通过 `doctor` 查看完整的 `free_offline_policy` 清单。

## 已集成模块（拓扑自动编排）

1. **视频拆包与声道降噪隔离（`video_pipeline`）**：`ffprobe` 流盘点、字幕导出，对音轨执行**免费内置 FFmpeg 降噪 + 解说人声/歌曲 BGM 隔离**（立体声 M/S 中置解说 vs 侧声道伴奏，自动检测伪立体声并安全回退；可选 `--enable-stem-separation` 调用本地离线 Demucs）。隔离后的**解说人声轨**离线转文字后流向文章/台词查重，**歌曲/BGM 轨**流向 `audio_inspect` 核验歌曲商业授权与视频同步权；并按 PTS 从原视频重取全分辨率代表帧。
2. **文章与博客（`article_inspect`, `article_similarity`）**：HTML DOM/JSON-LD/Markdown/DOCX 拆包 + 可选 `Trafilatura`/`Extruct`/`Docling`；引文署名核查、工作区内近重复与 `--reference-corpus` 离线比对（SearXNG 联网查重默认排除）。
3. **项目代码（`builtin_code_declarations`, `scancode`, `reuse`）**：包清单与 SPDX 头零依赖预检 + 已健康安装时自动启用的 ScanCode Toolkit 与 REUSE Tool（`reuse` 仅面向代码仓库）。
4. **图标与品牌引用（`icon_inspect`）**：100% 免费离线扫描包清单（`package.json` / `oh-package.json5` / `pubspec.yaml` / `build.gradle`）、代码静态引用（精确到行号：阿里 `at.alicdn.com` iconfont、FontAwesome Free/Pro、Flaticon、Noun Project、Iconify 集合前缀、CSS 类、静态路径与 ArkTS `$r('app.media.ic_...')`）及本地 `.svg`/`.ico` 注释与第三方品牌 Logo **注册商标专用权**告警。
5. **声音与歌词商业授权链路（`audio_inspect`）**：按三步列表流水线运行：
   - **Step 1 音频转文字列表**：提取内嵌歌词标签 + 自动使用本地已缓存 `faster-whisper`（严格 `local_files_only=True`，绝不静默联网下载）生成带时间戳文字/歌词列表；
   - **Step 2 文字搜歌词找歌曲**：默认完全离线比对 `--lyrics-corpus`（本地 `.json`/`.jsonl`/`.lrc` 歌词库）与 `--rights-ledger` 曲目（联网免费 LRCLIB 检索默认排除，仅显式 `--allow-lyrics-search` + 双网络授权时触发）；
   - **Step 3 查歌曲商业授权**：核验录音制作者权（`recording_rights`）、词曲作品著作权（`composition_rights`），视频派生音轨额外强制核查音画同步权（`sync_ok` / `video` 平台范围）。
6. **图片（`image_inspect`）**：`ExifTool`/内置 PNG/JPEG/SVG/XMP 元数据、`c2patool` 离线 C2PA、`ImageHash` 近重复、台账核验与可选本地 YuNet 人脸存在提醒（标明**自然人肖像权**风险）。
7. **字体与画面字形比对（`font_inspect`, `screen_font_inspect`）**：
   - **A 线字库文件核验（`font_inspect`）**：`fontTools`/内置 SFNT `name` 表解析 + **内置主流免费商用字体目录**（覆盖 `open_source` 开源免费商用、`free_commercial_proprietary` 大厂免费商用专有、`conditional_free_commercial` 有条件免费商用，以及扩展商业/专有字库风险词典如方正/汉仪/华康/蒙纳/造字工房/微软雅黑/苹方/腾讯/百度/京东等）+ 本地免费字体 SHA-256 索引（`font-db sync/index` 或 `--font-corpus-dir`）与 `--font-whitelist` 逐字体白名单硬校验。
   - **B 线画面/艺术字识别（`screen_font_inspect`）**：纯 CPU 离线流水线（多尺度本地 RapidOCR 定位 + 边缘外扩完整艺术字/文字区域截图留证 + 防拆偏旁 DP 单字切分 + 离线 Pillow/FreeType 免费商用字库动态渲染多字投票比对）；高置信命中仅输出 `candidate_match / low` 候选预检（绝不越权输出 `verified_license`），艺术字/未命中/空字库默认存疑并留存截图。

## 专业权利映射（`rights_implicated`）

每条 Finding 均结构化标注可能涉及的法定权利、权利人角色与法律/许可依据（同时展示在 `report.md` 和 `review-queue.csv` 中）：
- 代码：计算机软件著作权（复制/修改/发行/信息网络传播权）+ 开源许可合同义务（Copyleft/署名/NC）
- 图标：美术作品著作权 + 图标库商业/单作者许可 + 第三方品牌**注册商标专用权**（《商标法》第57条）
- 文章/字幕/解说词：文字作品著作权（署名/复制/信息网络传播/改编/翻译权）
- 音频/歌曲：音乐作品著作权（词曲）+ 录音制作者权 + 表演者权 + 视频音画**摄制权/同步权**
- 图片：摄影/美术作品著作权 + 含人脸时的**自然人肖像权**（《民法典》第1018-1019条）
- 字体与画面文字：字库计算机软件著作权（嵌入/再分发）+ 商业美术字形著作权 + OFL 保留字体名（RFN）/署名声明义务（`screen_font_inspect` 画面字形比对仅作候选预检，不替代原始字库文件核验）

## 输入 JSON 契约（直接使用，无需读源码）

### 1. 使用场景 `--context context.json`（严格键校验）

```json
{
  "commercial_use": "yes",
  "platforms": ["web", "video"],
  "regions": ["CN"],
  "distribution": "public",
  "modifications": "no",
  "evidence_available": "no",
  "allow_external_services": false
}
```

- `commercial_use` / `modifications` / `evidence_available`：`"yes" | "no" | "unknown"`；`distribution`：`"internal" | "public" | "distribution" | "unknown"`。
- `platforms` / `regions`：字符串数组（未知填 `[]` 或 `["unknown"]`）；`allow_external_services`：布尔值（默认 `false`）。

### 2. 授权台账 `--rights-ledger ledger.json`（支持按文件 `sha256`、歌曲 `song_title`+`artist` 或图标 `icon_package`/`icon_source` 登记）

```json
[
  {
    "sha256": "<64位小写hex>",
    "song_title": "示例商业配乐",
    "artist": "示例作者",
    "license": "Commercial Royalty-Free",
    "recording_rights": {"cleared": true, "commercial_ok": true, "sync_ok": true, "platforms": ["web", "video"], "regions": ["CN"]},
    "composition_rights": {"cleared": true, "commercial_ok": true, "sync_ok": true, "platforms": ["web", "video"], "regions": ["CN"]}
  },
  {
    "sha256": "<64位小写hex>",
    "song_title": "示例公版纯音乐",
    "artist": "Public Domain",
    "recording_rights": {"cleared": true, "license": "CC0-1.0", "commercial_ok": true},
    "composition_rights": {"cleared": true, "license": "CC0-1.0", "commercial_ok": true}
  },
  {
    "icon_package": "@fortawesome/pro-solid-svg-icons",
    "license": "Font Awesome Pro Commercial",
    "commercial_ok": true,
    "platforms": ["web", "video"],
    "regions": ["CN"]
  }
]
```

> 严格核验规则：
> - 仅精确 `sha256` 命中（音频/图片/本地 SVG）或独立资源键命中（代码/清单引用的图标 `icon_package`/`icon_source`）方可输出 `verified_license`；路径同名（`path`-only）、歌曲级记录或可编辑 ID3 标签在**身份归属与清权放行**上仅作 `candidate_match` 线索，绝不跨内容继承授权或自动放行（但音频元数据或文件内嵌标签自身明确声明 `CC-BY-NC` 等非商用限制且当前为商用场景时，仍会直接触发 `confirmed_conflict` 高风险告警）。
> - 凡存在布尔权限字段（`cleared`/`sync_ok`/`commercial_ok`/`redistribution_ok`/`modification_ok`），**必须为有效布尔值 `true | false`**（不得填 `null` 或非布尔类型）。对两层音频台账记录，顶层上述任一字段为 `false` 或无效类型均无条件阻断清权；嵌套层（`recording_rights` 与 `composition_rights`）须各自设置 `"cleared": true`，其任意字段为无效类型均阻断清权，其显式 `false` 按当前请求的使用维度生效（`commercial_use="yes"` 核验 `commercial_ok`、`distribution="distribution"` 核验 `redistribution_ok`、`modifications="yes"` 核验 `modification_ok`、视频派生音轨强制核验 `sync_ok`），平台通配符不得覆盖显式拒绝（扁平图片/图标台账按对应使用维度及类型规则核验）。
> - 视频派生音轨要求 `recording_rights` 与 `composition_rights` 两层各自显式 `"sync_ok": true`，且 `platforms` 同时覆盖 `"video"` 与使用场景请求的所有其它平台（或 `"all"`/`"global"`/`"*"`）；`CC0-1.0`/`Unlicense` 公版对地区/平台/未声明同步权的豁免按**每层独立的** `recording_rights.license` 与 `composition_rights.license` 分别判定（商用场景仍须确认 `commercial_ok: true`，且针对当前请求维度的任一显式 `false` 或任一字段的无效类型均阻断清权）；音频两层核验要求 `commercial_use`、`distribution`、`modifications` 三项均非 `"unknown"` 方可得出 `verified_license` 与 `scope_checked: true`。

### 3. 本地离线歌词库 `--lyrics-corpus lyrics.json`（支持 `.json` / `.jsonl` / `.lrc` 或目录）

```json
[
  {
    "song_id": "song_001",
    "title": "示例歌曲",
    "artist": "示例歌手",
    "lyrics": "第一句歌词\n第二句歌词",
    "commercial_status": "commercial_restricted",
    "license": "All Rights Reserved",
    "copyright_holder": "权利人公司"
  }
]
```

### 4. 字体白名单 `--font-whitelist font_whitelist.json`（按官方文件 SHA-256 逐字体登记）

需包含精确 `sha256`、`version`（须与字体内嵌 SFNT `nameID 5` 版本号对齐，若发行版号与内部版本号不同可额外填写 `embedded_version` 映射）、`source_url`、`license`、`checked_at`、`platforms`、`regions` 及标准布尔权限字段（`commercial_use`、`redistribution_allowed`、`embedding_allowed`、`modification_allowed`，注意不要误写为 `*_ok`），方可判定 `verified_license`；仅命中内置参考目录或 `nameID 13` 绝不自动放行：

```json
[
  {
    "sha256": "64位十六进制SHA256",
    "version": "3.0",
    "embedded_version": "2.100",
    "source_url": "https://github.com/example/font-repo",
    "license": "OFL-1.1",
    "checked_at": "2026-12-03",
    "commercial_use": true,
    "redistribution_allowed": true,
    "embedding_allowed": true,
    "modification_allowed": true,
    "regions": ["global"],
    "platforms": ["all"]
  }
]
```

### 5. 联网搜索分层与主流 API 留空配置（优先宿主 Agent 自带搜索）

本技能严格按**三层递进策略**处理联网搜索：
1. **默认第 0 层（100% 离线免费）**：CLI 扫描默认**零外网请求**，并在 `<run_dir>/web-search-queries.json` 自动生成待补查查询清单（含歌词短句搜歌、候选歌曲版权方/商业授权核查、文章显著句出处、商业字体/图标官方许可）。
2. **优先第 1 层（宿主 Agent 原生免费搜索）**：若用户同意补充联网核查，且当前宿主 AI Agent 本身具备联网搜索工具（如 `search_web` / `WebSearch` / 内置联网 MCP），**默认优先直接由宿主 Agent 免费检索 `web-search-queries.json` 中的查询词**，无需申请任何第三方 API Key。
3. **可选第 2 层（主流搜索 API 留空配置槽位）**：模板位于 `$SKILL_DIR/references/search-providers.template.json`（也可通过 `--search-config <json>` 或环境变量注入；所有槽位默认留空，且 CLI 发起外网请求仍须双网络授权 `--allow-network` + `allow_external_services: true`）：

| 提供商标识 | 区域 | 免费额度 / 成本参考 | 留空配置槽位（JSON 键 / 环境变量） | 适用场景 |
|---|---|---|---|---|
| `agent_native` | 全球 | **免费（默认首选）** | `preferred_provider: "agent_native"` | 宿主 Agent 自带联网搜索消费 `web-search-queries.json` |
| `lrclib` | 全球 | **完全免费免 Key** | `providers.lrclib.enabled` / `--allow-lyrics-search` | 音频歌词查歌专项 API |
| `searxng` | 全球 | **开源免费自托管** | `base_url: ""` / `RIGHTS_PRECHECK_SEARXNG_URL` | 私有元搜索引擎（AGPL-3.0） |
| `baidu_qianfan` | 国内 | 日均约 100 次免费 | `api_key: ""` / `RIGHTS_PRECHECK_BAIDU_QIANFAN_API_KEY` | 中文歌词、国内公众号与版权方核查 |
| `bocha` | 国内 | 新手约 1000 次试用 | `api_key: ""` / `RIGHTS_PRECHECK_BOCHA_API_KEY` | 中文 AI Search / RAG 结构化摘要 |
| `volcengine_doubao` | 国内 | 月度基础免费试用 | `api_key: ""`, `endpoint: ""` / `RIGHTS_PRECHECK_VOLCENGINE_SEARCH_*` | 字节生态与国内全网搜索 |
| `aliyun_bailian` | 国内 | 平台权益 / 按量 | `api_key: ""`, `endpoint: ""` / `RIGHTS_PRECHECK_ALIYUN_BAILIAN_*` | 阿里云百炼 / 夸克联网搜索 |
| `tavily` | 国际 | 每月 ~1000 次免绑卡 | `api_key: ""` / `RIGHTS_PRECHECK_TAVILY_API_KEY` | AI Agent 通用联网检索与正文提纯 |
| `exa` | 国际 | 新户 ~$10-$20 免绑卡 | `api_key: ""` / `RIGHTS_PRECHECK_EXA_API_KEY` | 神经语义搜索与长文出处发现 |
| `serper` | 国际 | 新户 ~2500 次免绑卡 | `api_key: ""` / `RIGHTS_PRECHECK_SERPER_API_KEY` | 原始 Google SERP JSON 检索 |
| `brave` | 国际 | 每月 ~$5（需绑卡） | `api_key: ""` / `RIGHTS_PRECHECK_BRAVE_API_KEY` | 独立网页索引，隐私友好 |
| `jina` | 国际 | 提供免费额度 | `api_key: ""` / `RIGHTS_PRECHECK_JINA_API_KEY` | `s.jina.ai` / `r.jina.ai` Markdown 检索 |

### 6. 国内听歌识曲可选付费 API 留空配置（默认关闭，用户自备 Key）

现有音频离线检测链路（本地 `faster-whisper` 转文字 + 离线歌词库 + Chromaprint + 两层台账）保持默认不变；如需识别**纯音乐/无歌词曲目**或补强全网识曲，可由用户**自行开通/付费并填写 API Key**，通过 `$SKILL_DIR/references/audio-recognition-providers.template.json`（复制后填入 Key 并改 `mode: "configured_api_enabled"` 及对应提供商 `enabled: true`，传入 `--audio-recognition-config <json>`）或对应环境变量启用，且必须同时显式传入三重开关：`--allow-audio-recognition` + `--allow-network` + `context.allow_external_services: true`（默认 `trigger_policy: "unresolved_only"`，仅对本地未清权且未命中的曲目裁 1 段 12 秒片段识别以节省额度）：

| 提供商标识 | 区域 | 免费试用 / 付费参考（用户自购） | 留空配置槽位（JSON 键 / 环境变量） | 能力与输入边界 |
|---|---|---|---|---|
| `xfyun_music` | 国内 | 个人实名通常送 500 次；正式包约 ¥224/1万次/年 | `app_id`, `api_key` / `RIGHTS_PRECHECK_XFYUN_MUSIC_*` | 讯飞歌曲识别 WebAPI：原声 + 哼唱，支持本地短片段直传（<=2MB） |
| `acrcloud_cn` | 国内 | 14 天免费试用免绑卡；商用按量报价 | `host`, `access_key`, `access_secret` / `RIGHTS_PRECHECK_ACRCLOUD_*` | ACRCloud 华北节点：纯音乐/原声/哼唱/翻唱，直传片段并返回唱片公司 `label` 与 `ISRC` |
| `tencent_mps_music` | 国内 | 个人实名可开通，按音频时长后付费 | `secret_id`, `secret_key`, `cos_bucket` / `RIGHTS_PRECHECK_TENCENT_MPS_*` | 腾讯云 MPS（QQ音乐/酷狗曲库，原声 + 翻唱）；仅支持公网 URL 或已上传 COS 对象，纯本地文件自动跳过 |

## 工作流程

1. 确认待检本地文件/目录（默认纯免费离线；不开启联网搜索）。
2. 只询问一次全局使用场景（商业使用、平台与地区、分发方式、是否修改、已有台账/歌词库/字体白名单、是否允许补充联网核查）；默认 `allow_external_services: false`。
3. 记技能目录为 `SKILL_DIR`，目标解析为绝对路径 `TARGET`：

```bash
python "$SKILL_DIR/scripts/rights_precheck.py" doctor
python "$SKILL_DIR/scripts/rights_precheck.py" scan "$TARGET" --output "$PWD/rights-precheck-output" --context "$CONTEXT"
# 管理本地离线免费商用字体库（默认缓存于 ~/.cache/rights-precheck/font-db 或 RIGHTS_PRECHECK_FONT_DB_DIR）
python "$SKILL_DIR/scripts/rights_precheck.py" font-db status
python "$SKILL_DIR/scripts/rights_precheck.py" font-db list --script zh
python "$SKILL_DIR/scripts/rights_precheck.py" font-db index --dir "$LOCAL_FREE_FONTS_DIR"
# 仅在显式执行 font-db sync 时访问内置目录白名单中的官方 HTTPS 字体源
python "$SKILL_DIR/scripts/rights_precheck.py" font-db sync --profile zh-core
```

`scan` 中的字库文件核验（`font_inspect`）与画面字形比对（`screen_font_inspect`）始终完全离线，即使同时开启两项联网许可。本地 `font-db index` 与 `--font-corpus-dir` 提供候选样本。字库文件授权结论需要匹配经核验的官方同步构件或逐字体人工审核白名单，并符合当前使用范围。

常用可选参数：
- `--rights-ledger "$LEDGER_JSON"` / `--lyrics-corpus "$LYRICS_JSON_OR_DIR"` / `--font-whitelist "$FONT_WHITELIST_JSON"` / `--font-corpus-dir "$LOCAL_FREE_FONTS_DIR"` / `--reference-corpus "$REF_DIR"` / `--search-config "$SEARCH_CFG_JSON"` / `--audio-recognition-config "$AUDIO_REC_CFG_JSON"`
- `--detectors auto|none|all|code|icons|articles|audio|images|fonts|screen_font|video|<comma-list>`
- 合规交付物导出：`--export-spdx`（SPDX 2.3）、`--export-cyclonedx`（CycloneDX 1.5 SBOM，含锁文件传递依赖）、`--export-notices`（发版用 `THIRD-PARTY-NOTICES.md`）、`--export-sarif`（SARIF 2.1.0，支持 GitHub Code Scanning 及豁免抑制）、或 `--export-all` 一键全导出
- 企业治理与 CI 门禁：`--policy "$POLICY_JSON_OR_YAML"`（自定义 `allow_licenses` / `deny_licenses` / `review_licenses` / `exceptions`）、`--waivers "$WAIVERS_JSON_OR_REVIEW_CSV"`（SHA-256 防篡改绑定与过期校验的人工复核豁免闭环）、`--fail-on none|low|medium|high`（命中未豁免风险时返回门禁退出码 `2`）、`--git-diff <ref>` / `--changed-only`（Git 增量扫描）、`--jobs <N>`（并发数）
- 脚手架子命令（自动算 SHA-256 与双层结构，无需手写 JSON）：`ledger init/add`、`whitelist add`、`waiver apply --review-csv <review-queue.csv> --output <waivers.json>`
- `--enable-stem-separation`（可选：配合 `RIGHTS_PRECHECK_DEMUCS_REPO` 本地权重仓库启用离线 Demucs 做深度视频人声/伴奏分离；绝不联网下载权重）
- URL 快照、SearXNG、LRCLIB、AcoustID 与国内付费听歌识曲 API 等其他可选联网功能默认关闭。须明确要求，并同时开启 `--allow-network` 与使用场景中的 `allow_external_services: true`。相关可选参数包括 `--allow-lyrics-search`、`--allow-audio-recognition`、`--searxng-url` 和 `--allow-private-urls`。

4. 解析 stdout JSON 摘要（含 `report_path` 与 `web_search_queries_path`），读取 `report.md` 汇报覆盖统计、高/中风险发现、**可能涉及的具体法定权利**与 `review-queue.csv`。
5. **可选联网补查（宿主 Agent 优先）**：仅当用户明确要求补充联网核查（如搜歌词找对应歌曲、查歌曲版权方与商业授权、查未知文章原文出处或未知商业字体授权）时，优先由宿主 Agent 读取 `web-search-queries.json` 并调用**自身内置免费联网搜索工具**逐条核查；若宿主 Agent 无内置搜索，则提示用户按 `references/search-providers.template.json` 填入任一主流搜索 API 槽位。
6. 退出码：`0` 完成；`2` 命中 `--fail-on` 风险门禁（CI 阻断）；`4` `completed_with_errors`（读取部分报告并明确说明，**不自动重试**）；`3/5` 参数或运行时错误。

## 结论边界

- 预检发现与权利映射不构成司法侵权判定，未命中也不表示许可安全；`raw_score` 不得改名为版权置信度。
- 第三方品牌图标的开源 SVG 许可（含 CC0/MIT）不授予商标权许可；音频标签不等于商业或同步授权；内置字体参考词典与 `nameID 13` 不替代 SHA-256 白名单。
- 视频不修改原文件；FFmpeg 声道/频段隔离对单声道或伪立体声混音存在物理残留边界，报告会如实披露。
- 检测到人脸时仅提示：“检测到人脸，可能涉及人像授权，请确认素材授权是否覆盖当前用途。”
