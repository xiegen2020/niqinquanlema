# 视频预处理与调度：项目调研

> 核查日期：2026-12-01。视频阶段的重点是拆包、采样、去重、样式聚类、代表帧和时间轴，不是重新开发图片、字体或音乐识别算法。

## 1. 推荐结论

首版采用 **FFmpeg＋PySceneDetect＋pysubs2＋RapidOCR＋OpenCV＋ImageHash＋scikit-learn**，由自研调度器统一时间轴、去重、聚类、代表帧选择和报告。

PyAV、PaddleOCR、Tesseract 保留为备选，不建议全部并行引入。处理范围仅限检测和报告，不擦除或替换烧录文字，不修改原视频；音轨只抽取一次，最终清晰代表帧交图片模块。

## 2. 候选项目对比

| 项目 | 角色与输入输出 | 许可证及依赖 | 维护观察 | 首版判断 |
|---|---|---|---|---|
| [FFmpeg](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FFFmpeg%2FFmpeg "citation") | ffprobe 盘点流、拆包、代理视频、定时采样、字幕导出、按 PTS 重取原图、一次抽音轨 | 多数代码默认 LGPL-2.1-or-later；启用 GPL 组件后整体变为 GPL，外部库会改变组合许可 | 9.1 发布于 2026-11-20。[下载页](kimi-cite://web?url=https%3A%2F%2Fffmpeg.org%2Fdownload.html "citation") | **主拆包器**，完全本地，无 AI 模型 |
| [PyAV](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FPyAV-Org%2FPyAV "citation") | FFmpeg 的 Pythonic binding，可访问 streams、packets、frames 和 PTS，并转 NumPy／Pillow | BSD-3-Clause；底层 FFmpeg 许可义务不因此消失 | 当前仍维护，README 支持 FFmpeg 9.x | 仅在需要精细 seek、VFR／PTS 控制时引入，否则与 CLI 重复 |
| [PySceneDetect](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FBreakthrough%2FPySceneDetect "citation") | 检测 fast cuts、fades 等场景边界，返回起止 FrameTimecode，可输出 CSV 和候选图片 | BSD-3-Clause；Python≥3.10，切分视频才另需 ffmpeg／mkvmerge | v0.7.3 发布于 2026-11-08 | **低清代理场景边界主选**；API 尚未稳定，应锁定 minor 版本 |
| [OpenCV](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fopencv%2Fopencv "citation") | ROI 裁剪放大、清晰度、颜色、边缘、笔画和图像特征；也可解码视频 | 4.5.0 起主库 Apache-2.0；视频后端和第三方模型另查 | 5.1.0 发布于 2026-11-06 | **图像处理主选但非主拆包器**，避免与 FFmpeg 维护双解码路径 |
| [pysubs2](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Ftkarabela%2Fpysubs2 "citation") | SRT、ASS／SSA、WebVTT、TTML、SAMI 等 → 统一字幕事件，使用整数毫秒 | MIT，纯 Python，无额外依赖 | 项目仍有维护 | **文本字幕主选**；不能自行从容器抽轨，不能直接识别 PGS／VobSub 位图字幕 |
| [RapidOCR](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FRapidAI%2FRapidOCR "citation") | 图像 → boxes、txts、scores、word_results 等，可配 ONNX Runtime 本地运行 | 代码 Apache-2.0；模型来源和随包模型许可需另行归档。[LICENSE](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2FRapidAI%2FRapidOCR%2Fmain%2FLICENSE "citation") | Releases 已有 v3.10.0，维护活跃 | **OCR 首选**，优先测试中文和复杂烧录文字 |
| [PaddleOCR](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FPaddlePaddle%2FPaddleOCR "citation") | 文本检测、识别、方向、去畸变，输出 rec_texts、rec_scores、polygons、boxes | 工程 Apache-2.0；模型逐个核查，离线需预置 | PaddleOCR 3.7.0 发布于 2026-06-11 | 精度不足或需训练调优时的备选，不与 RapidOCR 默认双跑 |
| [Tesseract](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Ftesseract-ocr%2Ftesseract "citation") | PNG／JPEG／TIFF → text、hOCR、PDF、TSV、ALTO、PAGE；TSV 含位置和 conf | 代码 Apache-2.0；需要 Leptonica 和 traineddata | 当前 Releases 有 5.5.5 | 英文、清晰排版的轻量 fallback，不把 bold／italic 估计当字体名称 |
| [ImageHash](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FJohannesBuchner%2Fimagehash "citation") | Pillow Image → 多种感知哈希和 Hamming distance | BSD-2-Clause；依赖 Pillow、NumPy，pHash 另用 SciPy | 2026-11-25 有提交 | 整帧和文字 ROI 近重复预过滤，不单独决定文字事件或识别字体 |
| [scikit-learn](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fscikit-learn%2Fscikit-learn "citation") | Agglomerative、DBSCAN 等聚类，返回样式簇标签和离群点 | BSD-3-Clause；依赖 NumPy／SciPy／joblib 等 | 当前 Releases 有 1.9.1 | **视觉样式聚类组件**，输出不能称为字体鉴定 |

## 3. FFmpeg 构建许可必须单独审计

FFmpeg 不是笼统的“LGPL，可随意商用”：

- 默认多数文件为 LGPL-2.1-or-later；
- `--enable-gpl` 会启用可选 GPL 部分，整体变为 GPL v2+；
- libx264、libx265 等 GPL 外部库参与组合时，也会改变二进制许可；
- `--enable-version3` 和外部库组合可能升级到相应 v3 条款；
- `--enable-nonfree` 会使结果二进制不可再分发。

以上均见[FFmpeg 官方 LICENSE](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2FFFmpeg%2FFFmpeg%2Fmaster%2FLICENSE.md "citation")。需要对外分发时，不应启用 `--enable-nonfree`；使用第三方现成构建或 wheel 时，也要保存其 `-buildconf`、configure 参数、第三方 notices 和对应源码获取方式。编解码器专利费与版权许可证是另一个独立问题。

## 4. OCR 模型许可不能由仓库许可代替

PaddleOCR 和 RapidOCR 工程采用 Apache-2.0，不代表所有检测、识别、多语言、VL、第三方微调或比赛模型都自动采用相同许可。

本次已直接核实 PP-OCRv5 mobile det 和 mobile rec 模型卡均标 Apache-2.0，但证据只覆盖这两个权重，不能外推到全部 PaddleOCR／PaddleOCR-VL 或 RapidOCR 当前默认模型。[检测模型卡](kimi-cite://web?url=https%3A%2F%2Fhuggingface.co%2FPaddlePaddle%2FPP-OCRv5_mobile_det "citation")、[识别模型卡](kimi-cite://web?url=https%3A%2F%2Fhuggingface.co%2FPaddlePaddle%2FPP-OCRv5_mobile_rec "citation")

Tesseract 的 tessdata_fast 数据仓库标 Apache-2.0，也应固定具体 traineddata 版本。[tessdata_fast](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Ftesseract-ocr%2Ftessdata_fast "citation") RapidOCRLite 的部分 Indra 权重含不同许可和商业限制，不应混入默认可商用模型集合。[RapidOCRLite](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FRapidAI%2FRapidOCRLite "citation")

## 5. 推荐首版流水线

| 阶段 | 组件与职责 | 交接结果与约束 |
|---|---|---|
| 媒体盘点 | FFmpeg／ffprobe 记录容器、流索引、codec、time_base、帧率、时长，识别文本与位图字幕 | 文本字幕导出给 pysubs2，位图字幕进入 OCR |
| 音轨交接 | FFmpeg 对选定音轨只抽取一次 | 音频文件＋stream_id＋时间基交音频模块 |
| 代理与采样 | FFmpeg 低清代理；PySceneDetect 场景边界与固定周期采样取并集 | 保存原流 PTS 映射，不能只依赖场景切换 |
| 文字识别 | RapidOCR＋ONNX Runtime，必要时 OpenCV 放大 ROI | 保存原文、置信度、polygon／bbox、PTS、scene_id |
| 字幕解析 | pysubs2 输出 start／end ms、plaintext、样式事件 | 位图字幕仍走 OCR；首版不擅自删除疑似重复来源 |
| 去重与聚类 | ImageHash 预过滤；自研规则结合文本、bbox IoU、时间邻近和 scene_id；OpenCV＋scikit-learn 形成样式簇 | hash 不单独决定去重，样式簇不等于字体识别 |
| 代表帧选择 | 按 OCR 置信度、清晰度、文字完整性和重复度选 1—3 张 | 按 PTS 从原视频重取全分辨率帧，不用低清代理作最终证据 |
| 时间轴报告 | 自研调度器统一字幕、OCR、音频和图片事件 | 输出 JSON，并可渲染 HTML／CSV／Markdown |

固定周期可从 1—2 秒起步，但这是可调工程参数，不是官方标准；需要通过业务视频验证集调整。

## 6. 首版不引入或不执行

- 没有精细帧级控制需求时不引入 PyAV；
- 不让 OpenCV VideoCapture 再承担主拆包；
- 不默认全量并行 PaddleOCR、RapidOCR 和 Tesseract；
- 不再维护第二套 FFmpeg 场景滤镜逻辑；
- 不让 ImageHash 单独决定去重，不让 scikit-learn 单独识别字体；
- 不做 delogo、inpaint、烧录文字替换或原视频修改；
- 不把 OCR 文本、样式簇或字体候选直接转成侵权结论。

落地时至少归档精确依赖版本、FFmpeg 构建参数、第三方 notices、模型来源／模型卡／LICENSE／SHA-256、离线模型目录、抽样帧和 OCR 原始结果。
