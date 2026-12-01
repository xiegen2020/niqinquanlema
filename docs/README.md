# 跨媒介版权与许可风险预检 Skill

> 调研与规划日期：2026-12-01  
> 当前阶段：已完成第 0 阶段共用底座与第 1 阶段项目代码检测 MVP（内置声明预检 + ScanCode Toolkit + REUSE Tool）。

## 1. 项目目标

我们要开发一个面向代码仓库、文章／博客、图片、字体、音乐和视频的统一 Skill。它先递归盘点输入中的素材，再调用不同检测器收集来源、许可和相似性证据，最终生成一份跨媒介权利清单：用了什么、出现在哪里、可能来自哪里、适用什么许可、缺少哪些授权证据，以及接下来如何处理。

这个 Skill 的定位是**风险预检与证据整理**，不是“一键判定侵权”。检测命中不证明侵权，检测未命中也不证明安全；AI 负责疑难项分流、补充提问和综合报告，普通工具负责提取、匹配、去重和定位。

## 2. 范围约定

### 第一版要做

- 统一接收文件、目录、代码仓库和博客 URL。
- 建立素材清单、SHA-256 缓存和全局使用场景。
- 检查代码依赖、许可证、版权声明、LICENSE／NOTICE 和未知项。
- 检查文章相似来源候选、引用、署名和内嵌素材。
- 检查图片元数据、来源凭证、近重复素材和开放素材候选。
- 检查字体文件元数据与开放授权白名单，并提供安全替换路径。
- 后续接入音频指纹、歌词辅助识别和视频时间轴分析。
- 所有结论附带证据、检测方法、工具版本和限制说明。

### 第一版不做

- 不做全网代码抄袭穷尽检索。
- 不把文本、图片、字体或音频相似度直接等同于侵权。
- 不做人物身份识别、联网搜脸或肖像权法律判定。
- 不自动擦除或替换视频中已经烧录的文字。
- 不承诺全网曲库、图库或字体库完整覆盖。
- 不把商业 API、公开源码但限制商用的模型混称为可自由商用的开源组件。

### 人脸提示规则

人物肖像不设置独立模块。图片或视频中检测到可辨识人脸时，只增加一条提示：**“检测到人脸，可能涉及人像授权，请确认素材授权是否覆盖当前用途。”** 不识别身份，不保存人脸向量，不联网搜脸。

## 3. 推荐技术路线

![开源组件集成路线](./assets/open-source-selection-roadmap.png)

| 阶段 | 主选组件 | 可选补充 | 核心边界 |
|---|---|---|---|
| 共用底座 | 自研素材清单、证据模型、哈希缓存、统一报告 | SPDX／CycloneDX 导出 | 原始检测结果与法律风险状态分开保存 |
| 代码 | ORT＋ScanCode Toolkit＋REUSE Tool | licensee、Syft、Trivy、FOSSology | ORT 管编排，ScanCode 管检测，REUSE 管逐文件声明 |
| 文章 | Docling＋Trafilatura＋Extruct＋SearXNG＋datasketch＋RapidFuzz | newspaper4k、Readability、text-dedup、GROBID | 搜索只产候选，相似度只表示文本接近程度 |
| 声音 | Panako 私有库 POC＋faster-whisper；按场景补 Chromaprint／AcoustID | Olaf、audfprint、Essentia | Panako／Olaf 有 AGPL 与专利门槛；公共曲库未命中不等于安全 |
| 图片 | ExifTool＋c2patool＋ImageHash＋OpenCV | imagededup、Openverse | C2PA 和元数据不自动证明版权或授权完整 |
| 字体 | fontTools＋FreeType＋google/fonts＋Noto CJK＋OCR | Mixfont Lens 等仅作研究参考 | 截图只能返回开放字体候选，不能直接放行原图 |
| 视频 | FFmpeg＋PySceneDetect＋pysubs2＋RapidOCR＋OpenCV＋ImageHash＋scikit-learn | PyAV、PaddleOCR、Tesseract | 不逐帧送大模型，复用图片、字体、文章和音频检测器 |

## 4. 文档索引

### 开发规划

| 文档 | 内容 |
|---|---|
| [产品范围与统一结论](./plan/00-product-scope.md) | 要做什么、不做什么、五种结论、人脸轻量提示 |
| [技术架构与数据格式](./plan/01-architecture-and-schema.md) | 检测流水线、模块接口、素材与证据字段、报告结构 |
| [分阶段实施路线](./plan/02-roadmap.md) | 从共用底座到视频的任务清单、验收标准与合规门 |

### 开源项目调研

| 文档 | 内容 |
|---|---|
| [代码与开源许可证](./research/01-code.md) | ORT、ScanCode、REUSE、FOSSology、Syft、Trivy 等 |
| [文章与博客](./research/02-articles.md) | Docling、Trafilatura、SearXNG、datasketch、RapidFuzz 等 |
| [图片与来源凭证](./research/03-images.md) | ExifTool、c2patool、ImageHash、OpenCV、Openverse 等 |
| [字体文件与画面字体](./research/04-fonts.md) | fontTools、FreeType、开放字体库及图像识字研究项目 |
| [音乐与声音](./research/05-audio.md) | Chromaprint、Panako、Olaf、Essentia、Whisper 等 |
| [视频预处理与调度](./research/06-video.md) | FFmpeg、PySceneDetect、RapidOCR、pysubs2、聚类组件等 |
| [许可证与外部服务风险](./research/07-license-risks.md) | AGPL／GPL、模型权重、字体、曲库、FFmpeg 构建等红线 |

## 5. 调研说明

项目维护状态来自本轮官方仓库、发布页或提交页观察，只说明当时可见的活动迹象，不代表质量、安全性或长期维护保证。尚未对这些组件做本地准确率、吞吐量、中文语料阈值或端到端基准测试；实际集成前应锁定版本，并用业务样本重新验证。
