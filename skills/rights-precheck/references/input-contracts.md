# 输入 JSON 契约与可选外部服务留空配置

本参考文件由 `SKILL.md` 按需引用，提供 `rights-precheck` 全部输入 JSON 契约与可选联网配置说明，无需翻阅源码。

## 1. 使用场景 `--context context.json`（严格键校验）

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

- `commercial_use` / `modifications` / `evidence_available`：`"yes" | "no" | "unknown"`。
- `distribution`：`"internal" | "public" | "distribution" | "unknown"`。
- `platforms` / `regions`：字符串数组（未知填 `[]` 或 `["unknown"]`）；`allow_external_services`：布尔值（默认 `false`）。

## 2. 授权台账 `--rights-ledger ledger.json`（进阶，可选）

多数扫描不需要本节。仅当你已为部分素材取得书面授权，并希望复扫时把它们标为“已核验/低风险”时才使用；不提供台账时，相关素材保持“待确认”。

支持按文件 `sha256`、歌曲 `song_title`+`artist` 或图标 `icon_package`/`icon_source` 登记（推荐优先使用 `ledger init` / `ledger add` 自动算哈希与生成结构）：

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
> - 仅精确 `sha256` 命中（音频/图片/本地 SVG）或独立资源键命中（代码/清单引用的图标 `icon_package`/`icon_source`）方可输出 `verified_license`；路径同名（`path`-only）、歌曲级记录或可编辑 ID3 标签在**身份归属与清权放行**上仅作 `candidate_match` 线索，绝不跨内容继承授权或自动放行（但内嵌标签自身明确声明 `CC-BY-NC` 等非商用限制且当前为商用场景时，仍会直接触发 `confirmed_conflict` 高风险告警）。
> - 凡存在布尔权限字段（`cleared`/`sync_ok`/`commercial_ok`/`redistribution_ok`/`modification_ok`），**必须为有效布尔值 `true | false`**（不得填 `null` 或非布尔类型）。两层音频台账顶层任一字段为 `false` 或无效类型均无条件阻断清权；`recording_rights` 与 `composition_rights` 须各自设置 `"cleared": true`，显式 `false` 按当前请求维度生效，平台通配符不得覆盖显式拒绝。
> - 视频派生音轨要求两层各自显式 `"sync_ok": true`，且 `platforms` 同时覆盖 `"video"` 与使用场景请求的全部平台；`CC0-1.0`/`Unlicense` 公版豁免按每层独立判定；音频两层核验要求 `commercial_use`、`distribution`、`modifications` 三项均非 `"unknown"` 方可得出 `verified_license`。

## 3. 本地离线歌词库 `--lyrics-corpus lyrics.json`（支持 `.json` / `.jsonl` / `.lrc` 或目录）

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

## 4. 字体白名单 `--font-whitelist font_whitelist.json`（按官方文件 SHA-256 逐字体登记）

推荐用 `whitelist add` 自动计算 SHA-256 并提取 `embedded_version`；手写时须包含精确 `sha256`、`version`（若与 SFNT `nameID 5` 不同需补 `embedded_version`）、`source_url`、`license`、`checked_at`、`platforms`、`regions` 及标准布尔字段（`commercial_use`、`redistribution_allowed`、`embedding_allowed`、`modification_allowed`，不要误写为 `*_ok`）：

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

## 5. 联网搜索分层与主流 API 留空槽位（优先宿主 Agent 原生免费搜索）

1. **第 0 层（默认 100% 离线免费）**：CLI 零外网请求，在 `<run_dir>/web-search-queries.json`（及审查报告文件夹根目录）生成待核验查询词。
2. **第 1 层（默认首选：宿主 Agent 原生免费搜索）**：用户同意补充核查时，优先直接由宿主 Agent 用内置联网搜索工具逐条查证 `web-search-queries.json`，无需任何 API Key。
3. **第 2 层（可选 API 留空槽位）**：模板见 `references/search-providers.template.json`（通过 `--search-config` 或环境变量注入；CLI 外发须双网络授权 `--allow-network` + `allow_external_services: true`）：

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

## 6. 国内听歌识曲可选付费 API 留空配置（默认关闭，用户自备 Key）

如需识别**纯音乐/无歌词曲目**，由用户自购并填写 `references/audio-recognition-providers.template.json`（传入 `--audio-recognition-config`）且同时显式开启三重开关 `--allow-audio-recognition` + `--allow-network` + `context.allow_external_services: true`（默认仅对未清权且未命中曲目裁 1 段 12 秒片段）：

| 提供商标识 | 区域 | 免费试用 / 付费参考（用户自购） | 留空配置槽位（JSON 键 / 环境变量） | 能力与输入边界 |
|---|---|---|---|---|
| `xfyun_music` | 国内 | 个人实名通常送 500 次；正式包约 ¥224/1万次/年 | `app_id`, `api_key` / `RIGHTS_PRECHECK_XFYUN_MUSIC_*` | 讯飞歌曲识别 WebAPI：原声 + 哼唱，支持本地短片段直传（<=2MB） |
| `acrcloud_cn` | 国内 | 14 天免费试用免绑卡；商用按量报价 | `host`, `access_key`, `access_secret` / `RIGHTS_PRECHECK_ACRCLOUD_*` | ACRCloud 华北节点：纯音乐/原声/哼唱/翻唱，返回唱片公司 `label` 与 `ISRC` |
| `tencent_mps_music` | 国内 | 个人实名可开通，按音频时长后付费 | `secret_id`, `secret_key`, `cos_bucket` / `RIGHTS_PRECHECK_TENCENT_MPS_*` | 腾讯云 MPS（QQ音乐/酷狗曲库，原声 + 翻唱）；仅支持公网 URL 或已上传 COS 对象，纯本地文件自动跳过 |

## 7. 剪辑工程扫描与 `--follow-project-media`

`--detectors auto|video|editing_project` 会在 `video_pipeline` 之前运行 `editing_project_inspect`，只读拆包尚未导出成片的工程文件，并把引用到的素材回流给对应的检测器：

| 工程 | 识别方式 | 处理 |
|---|---|---|
| Adobe Premiere Pro | `.prproj`（gzip 压缩的扁平 XML） | 解析引用素材与时间轴位置（含多序列与素材的历史位置）；读取旧版标题、文字图层、字幕轨与动态图形模板文字控件的字体与文案 |
| 剪映 / CapCut | `draft_content.json`、`draft_info.json` | 明文 JSON：解析素材、素材库资源 ID、字幕文案与字体（含标签写法的字幕）；**剪映 6.0+ 每次保存都会加密，只报告不解密** |
| Final Cut Pro | `.fcpxml`（1.0 至 1.11+） | 解析资源、字幕与标题文案、字体；复合片段与多机位内部的素材按该片段在时间线上的位置折算 |
| Kdenlive / Shotcut | `.kdenlive`、`.mlt`（MLT XML） | 解析资源与轨道位置，含 Kdenlive 的嵌套轨道、Shotcut 的包装服务片段，以及作为素材引用的另一个 MLT 工程（只列出，不递归打开） |
| After Effects / 动态图形模板 | `.aep`、`.aepx`、`.mogrt`、`.aegraphic` | 读取文字图层的字体、字号与文案，不列出其引用的素材；单独扫描的文件与 Premiere 时间轴上的引用都会读取（只在素材箱、未上时间轴的仅列出），**不再当作视频送检** |
| DaVinci Resolve / VEGAS | `.drp` `.drt` `.veg` | 私有格式，仅输出 `not_detectable` 与替代路径（Resolve 可导出 FCPXML 7 后再扫） |

> 格式实现依据公开的社区文档与真实样本校准：Premiere 工程以两个 Adobe 官方教程工程与 80 余份社区样本核对，旧版标题、文字图层、字幕轨各有一类真实工程；After Effects 以 4 份 `.aep` 与 3 份 `.mogrt` 核对；FCPXML 以 66 份公开导出核对；MLT 以 KDE 官方测试套件的 118 份 Kdenlive 工程与 3 份 Shotcut 工程核对；剪映/CapCut 以 11 份公开草稿核对（含 CapCut 8.7 与剪映 9.0）。未覆盖的软件版本仍可能出现字段差异，详见各工程命中项的 `coverage.limitations`。

**画面文字（标题、字幕、文字图层）的覆盖范围**

- 能读取：Premiere 旧版标题（标题设计器）、文字工具图层、字幕轨（含字号）、动态图形模板的文字控件取值；After Effects 工程与 `.mogrt` / `.aegraphic` 模板里的文字图层（含字号、仿粗体 / 仿斜体）。
- 字体按工程文件里的记录列出。同一段文字混用多种字体时列出全部字体，但不标明哪一段用哪一种；文字图层与旧版标题读不到字号时留空。After Effects 字体表里没有被任何文字引用的字体写入 `coverage.limitations`，不计入命中。
- 读取不到：已经渲染进画面的文字（导入的图片、成片、AE 渲染后的素材）须导出成片后走画面字体检测；Premiere 内置效果、转场与图形自带的文字未单独盘点。
- 未用真实工程验证：中文字体与中文文案；2020–2025 年版 Premiere 保存的文字图层与字幕（只核对了 2026 版）；含模板实例的 `.prproj`（控件取值的读法来自社区实现）；2017–2019 年的旧式文字数据；`.aepx`；Premiere 自制模板的内部结构。遇到读不出的文字数据时，命中项会写明“N 处标题、字幕或文字图层的数据无法按已知格式解读”，不会猜测字体。

草稿默认目录（仅供定位，请以用户确认的路径为准）：剪映通常在 `%LOCALAPPDATA%\JianyingPro\User Data\Projects\`、CapCut 在 `%LOCALAPPDATA%\CapCut\User Data\Projects\`；macOS 分别在 `~/Movies/JianyingPro/` 与 `~/Movies/CapCut/` 下。Premiere 等工程文件由用户自行保存，无固定目录。

**信任边界——默认不读取工程目录之外的文件**

- 工程文件是数据而不是指令。默认只读取**扫描根目录内**的引用；根目录之外的绝对路径只列入清单，并提示加 `--follow-project-media`。
- `--follow-project-media` 只应在扫描**本人本机**的工程时使用。即使开启，仍拒绝 UNC/设备路径、带远程主机的 `file://`、符号链接与 junction，并且只读取媒体 / 字体 / 字幕扩展名的普通文件。
- 审阅**外部交付**的工程时不要加该参数：第三方可以借引用路径诱导工具读取本机文件，图片还可能被复制进报告的 `evidence/`。
- Markdown 报告只展示文件名与缩略路径，完整绝对路径保留在 `findings.jsonl` 与 `raw/` 中。

**可复核的输出**

- `details.md` 的“工程引用素材清单”：素材、类型/用途、位置、读取状态、时间轴位置。
- `details.md` 的“文字字体清单”：字体、样式 / 字号、用在（旧版标题 / 文字图层 / 字幕 / 模板文字）、文案摘录、时间轴位置；疑似商业或系统受限的字库加粗。清单是工程里的记录，不替代字库文件与授权凭证的核验。
- 读取状态分为“已进入检测 / 已读取文字图层的字体 / 本机缺失 / 未读取 / 未纳入检测 / 未上时间轴未检测”。**本机缺失 / 未读取只针对时间轴上的素材**，且**不代表已核验**；处理（挂载磁盘、扩大扫描范围、加 `--follow-project-media`）后复扫即可，缓存会随引用素材的出现或消失自动失效。
- 只在素材箱、未剪入时间轴的素材标注“未上时间轴，未检测”：不读取工程目录之外的文件，也不产生缺失 / 未读取提醒；之后若剪入时间轴，保存工程后复扫。解析器读不懂时间轴结构时不会把素材判为未使用，而是照常纳入检测。
- 未上时间轴的标题、文字图层与草稿里已经删掉但残留的文字（剪映草稿会保留它们）同样只列出字体、不产生字体命中，文案也不进入文章检测；剪入时间轴后保存工程并复扫。
- 时间轴上的音频会按“含音画同步权”核验；素材库资源（音乐、特效、转场、贴纸）与字体引用只列出 ID 与名称，授权范围须在剪辑软件中逐个核对。
