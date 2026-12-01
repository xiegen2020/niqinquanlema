# 音乐与声音：项目调研

> 核查日期：2026-12-01。开源音频算法、公共识别服务、参考曲库和授权数据库是四种不同资源，不能混为一谈。

## 1. 推荐结论

建议把声音模块拆成四条路线：

1. **私有离线 POC**：可配置重叠分段＋Panako 私有指纹库＋faster-whisper／合法歌词索引＋授权台账。Panako 适合短片段、变速、时间拉伸和变调，但 AGPL 与专利提示是默认集成前的硬门槛。
2. **整轨原版补充**：Chromaprint＋pyacoustid＋AcoustID，用于完整音频文件的候选识别和元数据补全，不作为视频短片段主引擎。
3. **端侧／嵌入式备选**：Olaf 私有索引，同样需要处理 AGPL 与专利提示。
4. **翻唱／旋律相似研究**：Essentia chroma／CoverSongSimilarity 做成对候选二审，只输出作品层面的相似候选，不自动定案。

如果目标是快速获得广泛商业曲库覆盖，商业识别 API 往往比自建曲库现实，但它属于用户显式选择的外部服务，不是开源能力。

## 2. 候选项目对比

| 项目 | 输入输出与私有部署 | 许可证及权利限制 | 维护观察 | 首版定位 |
|---|---|---|---|---|
| [Chromaprint](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Facoustid%2Fchromaprint "citation") | 音频 → 指纹；本身不输出歌曲名或艺术家，需另配索引和匹配层 | 自有源码含 MIT 部分，但整体应按 LGPL-2.1 处理；FFTW3 构建会使结果二进制转为 GPL。[LICENSE](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Facoustid%2Fchromaprint%2Fmaster%2FLICENSE.md "citation") | 2026-10-15 有提交 | 原版近相同录音的指纹组件，不是完整识别系统 |
| [pyacoustid](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fbeetbox%2Fpyacoustid "citation")＋AcoustID | 本地音频 → Chromaprint 指纹 → 在线 lookup → score、MusicBrainz recording ID、title、artist | pyacoustid MIT；AcoustID 的服务、曲库和数据条款独立适用 | pyacoustid 2026-04-09 有提交 | 整轨补充候选，不返回业务所需的双侧片段对齐时间 |
| [Panako](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FJorenSix%2FPanako "citation") | store／query／monitor；输出 query／reference 起止时间、匹配指纹数、time factor、frequency factor；可完全私有离线 | AGPLv3，官方提示 US7627477 B2、US6990453 及其他可能专利，需知识产权复核。[README](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2FJorenSix%2FPanako%2Fmaster%2FREADME.textile "citation") | 2026-09-17 有提交 | **私有曲库 POC 主选**，但默认商业集成前必须通过合规门 |
| [Olaf](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FJorenSix%2FOlaf "citation") | C 应用／库，私有 store／query，输出 ID、match_count、offset 和参考区间；支持桌面、嵌入式、WASM | AGPLv3，具有与 Panako 相同的专利提示 | 2026-10-16 有提交 | 端侧或资源受限备选；REST 无认证，只能部署在可信网络 |
| [audfprint](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fdpwe%2Faudfprint "citation") | 音频 → 本地 `.pklz` 指纹库；支持 new／add／match／merge，可输出双侧匹配区间 | MIT | 默认分支最近提交为 2019-09-23 | 含噪片段基线；多年低活跃，生产采用需自行维护 |
| [dejavu](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fworldveil%2Fdejavu "citation") | 文件／麦克风 → song_name、confidence、offset_seconds；本地 MySQL／PostgreSQL 私有曲库 | MIT | 默认分支最近提交为 2020-06-03 | 教学或对照基线，不作为新版生产主引擎 |
| [Essentia](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FMTG%2Fessentia "citation") | chromagram → ChromaCrossSimilarity、CoverSongSimilarity 和局部对齐；适合成对翻唱相似实验 | AGPLv3，可申请专有商业许可；MTG 预训练模型通常另标 CC BY-NC-SA 4.0。[官方许可说明](kimi-cite://web?url=https%3A%2F%2Fessentia.upf.edu%2Flicensing_information.html "citation") | 2026-11-18 有提交 | 翻唱研究分支，不是现成大规模曲库或原版指纹替代品 |
| [Whisper](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fopenai%2Fwhisper "citation")＋[faster-whisper](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FSYSTRAN%2Ffaster-whisper "citation") | 音频 → 文本、语言、segment 时间；可输出词级时间，供歌词候选检索 | 代码均 MIT，OpenAI 官方 Whisper 权重也为 MIT；转换、蒸馏或微调 checkpoint 逐卡核查 | Whisper 2026-08-31、faster-whisper 2026-11-12 有提交 | **歌词辅助识别**。不是歌曲识别器，歌声幻觉不能作为作品身份凭证 |
| [Demucs](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fadefossez%2Fdemucs "citation") | 混音 → vocals／drums／bass／other stems，可作 ASR 前处理 | 代码 MIT，但作者明确提示预训练权重许可不清晰，部分训练数据只可用于研究 | 作者分支 2026-10-26 有提交，原 Facebook 仓库已归档 | 默认不启用，只有具体权重权利清理后才作为可选前处理 |

## 3. 原版、变调变速与翻唱不是同一个问题

| 场景 | 可用组件 | 证据边界 |
|---|---|---|
| 完整原始音频文件 | Chromaprint＋pyacoustid＋AcoustID | 适合整轨候选；AcoustID 官方明确当前不支持短片段主流程 |
| 私有库中的短片段 | Panako、Olaf、audfprint | 只覆盖已导入参考曲库，未命中不能外推到全网 |
| 同一录音的变速、时间拉伸、变调 | Panako | 官方明确支持这类变形，但抗变调不等于翻唱识别 |
| 翻唱、重新演奏、旋律相似 | Essentia chroma／CoverSongSimilarity | 成对相似候选，需要另建召回、索引、阈值和人工复核 |
| 有歌词的人声 | Whisper／faster-whisper＋歌词检索 | ASR 只是文本线索，可能受混响、背景音乐和幻觉影响 |
| 纯音乐、间奏、无人声伴奏 | 音频指纹为主 | 歌词路径基本无效 |

AcoustID 官方 FAQ 写明服务设计用于完整音频文件，而不是短音频片段；即使未来支持片段，也主要匹配原始音频，不是手机背景噪声录音。[AcoustID FAQ](kimi-cite://web?url=https%3A%2F%2Facoustid.org%2Ffaq "citation")

## 4. AcoustID 外部服务边界

- 公共免费服务只面向非商业使用，商业应用需要另行安排。[Web service 文档](kimi-cite://web?url=https%3A%2F%2Facoustid.org%2Fwebservice "citation")
- 应用 key 是必需项；官方说明查询从 2027-01-01 起还将要求用户 key。
- 需要处理限流、429 退避、外部传输和用户授权。
- 曲库依赖用户提交，不是全量商业音乐库；其全局匹配统计不能外推为本项目业务识别率。
- 数据可下载不代表官方支持轻松自托管；acoustid-server 明确说明不支持在用户自己的服务器上运行。[acoustid-server](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Facoustid%2Facoustid-server "citation")

## 5. 推荐第一版流程

### 私有曲库 POC

1. 对音频或视频音轨进行可配置重叠分段。
2. 用 Panako 建立私有参考库并查询，保存 query／reference 双侧时间、匹配指纹数、time factor、frequency factor。
3. 用 faster-whisper 生成歌词候选，再检索合法歌词来源作辅助证据。
4. 将候选 recording ID 映射到自建的歌曲、艺术家和录音版本元数据。
5. 另外检查录音制品权和词曲作品权授权凭证。
6. 对未命中、低分、复杂混音和疑似翻唱进入人工复核。

Panako `monitor` 默认可将音频切成 25 秒窗口、5 秒重叠，但这只能作为首测参数，后续必须配置化并用业务数据调参。[Panako 使用说明](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2FJorenSix%2FPanako%2Fmaster%2FREADME.textile "citation")

### 商业默认版本的合规门

Panako 和 Olaf 的 AGPL 与专利提示未解决前，不应直接打包进默认闭源商业 Skill。可以保留检测器接口和独立 POC，同时评估：

- 自维护的宽松许可指纹基线，例如 audfprint，但接受其维护成本；
- 用户显式选择的商业托管识别 API；
- 只做歌词辅助和授权台账，明确指纹能力暂未启用。

## 6. 输出契约

每个分段至少保存：

- `segment_id`、`query_start/end`、`reference_start/end`；
- `title`、`artist`、`recording_id／MBID／private_id`；
- `method`、`raw_score`、`match_count`、`time_factor`、`frequency_factor`；
- ASR 文本、词级时间、算法版本、模型 checkpoint、索引版本和分段参数；
- 经业务数据校准的识别置信档、人工复核状态和授权凭证状态。

Panako 匹配指纹数、AcoustID score、ASR probability 和 Essentia distance 不可混成统一“版权置信度”。

## 7. 权利核验与强制输出

授权台账至少分两层：

- **录音制品权**：本次使用的具体录音版本是否获得授权；
- **词曲作品权**：作曲、作词、改编、翻唱和同步等使用权是否覆盖当前场景。

识别命中只表示“发现相似候选”，不证明侵权，也不证明已有授权；未识别统一输出“未识别／曲库未命中，版权状态未知”。翻唱或旋律相似只能进入人工复核，不能让通用 AI 凭听感断案。

[ACRCloud](kimi-cite://web?url=https%3A%2F%2Fwww.acrcloud.com%2F "citation") 和 [AudD](kimi-cite://web?url=https%3A%2F%2Faudd.io%2F "citation") 可作为未来可选商业托管服务，但其 SDK 或示例开源不代表识别服务和曲库开源。
