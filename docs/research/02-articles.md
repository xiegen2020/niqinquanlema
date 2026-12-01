# 文章与博客：项目调研

> 核查日期：2026-12-01。文章模块需要组合正文提取、候选来源检索、本地相似计算和引用元数据提取，没有一个项目能可靠包办全部工作。

## 1. 推荐结论

第一版采用 **Docling＋Trafilatura＋原始 DOM 规则＋Extruct＋SearXNG＋datasketch＋RapidFuzz**。GROBID 只用于学术 PDF 分支，text-dedup 用于批量去重或精确重复片段场景，不与 datasketch 默认重复堆叠。

SearXNG 只发现候选 URL，不计算全文相似；datasketch 主要发现字面近重复；RapidFuzz 只对候选对做精细字符串比对。三者都不能输出“侵权”结论。

## 2. 候选项目对比

| 项目 | 输入与输出 | 许可证 | 维护观察 | 推荐定位与限制 |
|---|---|---|---|---|
| [Docling](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fdocling-project%2Fdocling "citation") | PDF、DOCX、PPTX、XLSX、HTML、EPUB、图片等 → DoclingDocument、Markdown、HTML、JSON | MIT | 2026-11-30 有提交。[仓库记录](kimi-cite://web?url=https%3A%2F%2Fapi.github.com%2Frepos%2Fdocling-project%2Fdocling%2Fcommits%3Fper_page%3D1 "citation") | **文件输入主力**。PDF 高级理解需模型权重，离线部署须预取；模型资产不能由代码 MIT 自动覆盖 |
| [Trafilatura](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fadbar%2Ftrafilatura "citation") | URL、HTML 或解析树 → 正文、标题、作者、日期、评论；支持 TXT、Markdown、CSV、JSON、HTML、XML-TEI | 当前 Apache-2.0；v1.8.0 之前为 GPLv3+。[许可说明](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Fadbar%2Ftrafilatura%2Fmaster%2FREADME.md "citation") | 2026-11-27 有提交 | **网页正文主力**。图片和链接需显式保留；不绕过网站访问限制 |
| [newspaper4k](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FAndyTheFactory%2Fnewspaper4k "citation") | 新闻／文章 URL 或 HTML → title、text、authors、top image、all images 等 | MIT | 2026-11-01 有提交 | 网页新闻提取备选。`nlp()` 的关键词和摘要目前只适用于西方语言，不能依赖它处理中文特征句。[Quickstart](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FAndyTheFactory%2Fnewspaper4k%2Fblob%2Fmaster%2Fdocs%2Fuser_guide%2Fquickstart.rst "citation") |
| [Mozilla Readability](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fmozilla%2Freadability "citation") | DOM document → title、正文 HTML、textContent、excerpt、byline | Apache-2.0 | 2026-07-09 有提交 | 已有浏览器渲染 DOM 时作回退；不直接抓 URL、不执行 JS，输入安全清洗需另行处理 |
| [Extruct](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fscrapinghub%2Fextruct "citation") | HTML＋base URL → JSON-LD、Microdata、RDFa、Open Graph、Dublin Core 等元数据 | BSD-3-Clause | 2026-10-15 有提交 | 提取 author、creator、license、sameAs 等声明；只能证明“页面声明了什么”，不能证明授权真实有效 |
| [SearXNG](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fsearxng%2Fsearxng "citation") | 查询词 → 外部搜索服务的候选结果，可输出 JSON、CSV、RSS | AGPL-3.0 | 2026-11-30 有提交 | 只做联网候选发现。自建实例仍把查询传给外部搜索服务，公共实例常禁用 JSON；需处理限流和 AGPL。[API](kimi-cite://web?url=https%3A%2F%2Fdocs.searxng.org%2Fdev%2Fsearch_api.html "citation") |
| [datasketch](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fekzhu%2Fdatasketch "citation") | 文本 shingles／token → MinHash、Jaccard／containment 估算、LSH 候选 | MIT | 2026-10-10 有提交 | **本地全文近重复主力**。近似方法不保证召回所有超阈值结果，不处理语义、翻译或跨语言相似 |
| [text-dedup](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FChenghaoMou%2Ftext-dedup "citation") | MinHash／LSH、SimHash、SuffixArray、Bloom Filter 等批量去重脚本 | Apache-2.0 | 2026-03-09 有提交 | 批量去重和精确重复参考实现；官方定位为需按场景修改的脚本，不是通用稳定 API |
| [RapidFuzz](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Frapidfuzz%2FRapidFuzz "citation") | 字符串／序列 → ratio、partial_ratio、token 系列、编辑距离和批量距离 | MIT | 2026-11-28 有提交 | 候选句段精排与对齐。`token_set_ratio` 在子集情况下可给 100，不能独立支撑全文结论。[算法说明](kimi-cite://web?url=https%3A%2F%2Frapidfuzz.github.io%2FRapidFuzz%2FUsage%2Ffuzz.html "citation") |
| [GROBID](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FgrobidOrg%2Fgrobid "citation") | 学术／科技 PDF 或参考文献字符串 → TEI、全文结构、引文和书目字段 | Apache-2.0 | 2026-11-29 有提交 | 学术 PDF 引用增强，不处理普通博客；可选 consolidation 会调用外部 biblio-glutton 或 Crossref |

## 3. 其他备选

| 项目 | 适用场景 | 暂不默认采用的原因 |
|---|---|---|
| [anystyle](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Finukshuk%2Fanystyle "citation") | BSD-2-Clause，Ruby／CRF 参考文献解析 | 偏学术书目，需要 Ruby sidecar；最近观察到 2025-05-11 有提交 |
| [simhash](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2F1e0ng%2Fsimhash "citation") | 轻量 SimHash | 能力已由 text-dedup 覆盖，无需新增依赖；仓库活动较早 |
| [refextract](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Finspirehep%2Frefextract "citation") | 参考文献提取 | GPLv2，偏高能物理文献，平台安装限制较多 |
| [Apache Tika](kimi-cite://web?url=https%3A%2F%2Ftika.apache.org%2F "citation") | 大量格式的文本、元数据和递归嵌入文档提取 | 可作为未来格式覆盖回退；第一版优先 Docling 的结构和阅读顺序 |

## 4. 能力边界

| 能力 | 组件 | 能输出 | 不能输出 |
|---|---|---|---|
| 正文／文档提取 | Docling、Trafilatura、newspaper4k、Readability | 正文、结构、部分元数据和素材线索 | 不判断来源先后、许可或授权 |
| 引用／声明提取 | Extruct、GROBID | 页面声明、结构化书目和引文定位 | 声明不等于事实，引文存在不等于合规 |
| 联网候选检索 | SearXNG | 候选 URL、标题、摘要、排名和原始响应 | 不证明全文相似，无结果不等于不存在来源 |
| 本地近重复 | datasketch、text-dedup | 估算相似度、候选簇和重复片段 | 不是语义抄袭或侵权结论 |
| 候选精细比对 | RapidFuzz | 句段分数、编辑距离和匹配位置 | 不能代替候选检索或全文索引 |

## 5. 第一版流水线

1. **输入快照**：保存最终 URL、抓取时间、状态码、重定向、原始 HTML／文件哈希。
2. **双路提取**：文件走 Docling，网页走 Trafilatura；必要时使用备选提取器。
3. **素材与引用清单**：从原始 DOM 提取 `<a>`、blockquote、figure、img、音视频 source；Extruct 保存结构化声明。
4. **特征句与查询日志**：记录原文、偏移、查询词、时间、语言和引擎；私有文本默认不外发。
5. **候选抓取**：规范化 canonical URL，保存排名、摘要、重定向、原始响应和失败项。
6. **本地相似计算**：MinHash／LSH 产候选，RapidFuzz 做句段精排和双侧对齐。
7. **引用核查**：输出有链接、有署名但无链接、链接不对应、无法访问、作用域不明、未发现声明等事实状态。
8. **证据包**：保存输入与候选快照、哈希、查询日志、相似指标、匹配片段和引用／许可字段。

## 6. 不承诺的能力

- 不承诺全网穷尽或零漏检；
- 不承诺可靠识别语义改写、翻译和跨语言复述；
- 不设置适用于所有语言和文本长度的通用阈值；
- 不绕过登录、付费墙、CAPTCHA 或反爬；
- 不把页面级许可自动套用到所有内嵌素材；
- 不把相似度超过某个数值直接等同于抄袭或侵权。
