# 第 3–5 阶段设计规格：声音、图片与字体、视频跨模态预检

- 日期：2026-12-01
- 状态：实现中
- 依赖：第 0 阶段共用底座（含 `RightsLedger`、`FontWhitelist`、`ffmpeg_utils`、派生素材流转）+ 第 1 阶段代码 + 第 2 阶段文章
- 对应调研：[05-audio.md](../../research/05-audio.md)、[03-images.md](../../research/03-images.md)、[04-fonts.md](../../research/04-fonts.md)、[06-video.md](../../research/06-video.md)、[07-license-risks.md](../../research/07-license-risks.md)

## 1. 第 3 阶段：声音 (`audio_inspect`)

- **覆盖类型**：`audio`（包含独立音频文件与由视频拆包派生出的音轨子素材）。
- **核心能力**：
  1. 用 `ffprobe` 盘点容器、编码、时长、采样率、声道及内嵌标签（ID3/Vorbis/MP4），无 `ffprobe` 时对 WAV 用标准库 `wave` 兜底；同时运行 `ffmpeg -buildconf` 审计实际构建的 GPL/LGPL/nonfree 许可属性并写入 `detectors_manifest`。
  2. 可配置重叠分段计划（默认 25s 窗口、5s 重叠），保留双侧时间基与 `segment_id`。
  3. 离线本地指纹：若 `ffmpeg` 支持 `--enable-chromaprint` 或系统装有 `fpcalc`，本地生成 Chromaprint 指纹用于同批精确/近似音频去重，默认不联网。
  4. 可选外部与隔离接口：
     - **AcoustID**：严格受双联网开关 + API Key + 非商用/显式商用授权门禁控制；
     - **Panako 私有库 POC**：仅在用户显式配置隔离命令时调用，强制登记 `AGPLv3` 与专利提示；
     - **faster-whisper 歌词辅助**：需显式开启本地模型路径以避免静默联网下载权重，结果仅作辅助线索；
     - **Demucs** 默认禁用（权重许可未清理）。
  5. **两层授权台账核验**：通过 `--rights-ledger` 分别核验**录音制品权**与**词曲作品权**，缺任一层即入人工复核队列；未识别曲库统一输出“未识别／曲库未命中，版权状态未知”。

## 2. 第 4 阶段：图片与字体 (`image_inspect`, `font_inspect`)

### 2.1 图片 (`image_inspect`)
- **覆盖类型**：`image`（含本地图片、DOCX 拆包内嵌图片与视频重取全分辨率代表帧）。
- **元数据**：优先调用 `exiftool -j -G1 -a -u`，未安装时启用纯标准库 PNG（`tEXt`/`iTXt`）、JPEG（EXIF/XMP）、WebP/GIF/SVG 元数据解析器。
- **C2PA 来源凭证**：若安装 `c2patool` 则默认离线解析（不拉远程 manifest/信任清单），原始 JSON 完整归档，强制附注 C2PA 验证通过不等于授权完整。
- **本地近重复预分组**：优先使用 `imagehash`（pHash/dHash + Hamming distance）与可选 `OpenCV` 局部特征复核；未装时退回精确 SHA-256 与尺寸/格式预分组并声明覆盖限制。
- **人脸最小提醒**：仅在本地显式配置 `OpenCV + YuNet` 模型时检测人脸存在性，不识别身份、不保存人脸向量、不联网搜脸，命中只输出固定提示：“检测到人脸，可能涉及人像授权，请确认素材授权是否覆盖当前用途。”
- **授权台账**：通过 `--rights-ledger` 核对落地页、作者、许可版本、署名与用途范围；未命中台账绝不判 `verified_license`。

### 2.2 字体 (`font_inspect`)
- **覆盖类型**：`font`（A 线确定性检查）及派生/指定文字截图的 B 线开放字体候选。
- **A 线（字体文件）**：优先调用 `fontTools` 解析 TTF/OTF/WOFF/WOFF2 的 `name` 表（`nameID 0/1/4/8/9/11/13/14`）；未装时用纯标准库 `struct` 解析 TTF/OTF 的 SFNT `name` 表（WOFF/WOFF2 缺 `fontTools` 诚实报 `not_detectable`）。
- **逐字体白名单 (`--font-whitelist`)**：白名单键严格绑定 `sha256 + 官方来源 URL + 逐字体 LICENSE + 核验日期`，绝不只凭文件内含“OFL”字样放行；检测 `demo` / `personal use only` / `subset` / 冲突声明统一标 `needs_information`。
- **B 线（画面字体候选）**：仅允许接入已审核开放字体样本（Google Fonts / Noto CJK）与共享 OCR，**禁止引入 Mixfont Lens / Fontina / FontCLIP 等非商用权重**；结果状态只能是 `candidate_match` 或 `needs_information`，并给出“重新排版为已核验开放字体”的安全替换建议。

## 3. 第 5 阶段：视频预处理与跨模态调度 (`video_pipeline`)

- **覆盖类型**：`video`（以及独立 `subtitle` 文件经 `pysubs2`/内置解析）。
- **流水线**：
  1. `ffprobe` 盘点容器、视频流、音频流、文本/位图字幕流、`time_base`、帧率与时长。
  2. 文本字幕流通过 `ffmpeg` 导出并用 `pysubs2`（或内置 SRT/ASS/VTT 解析器）转成整数毫秒事件；位图字幕标记为需 OCR 处理。
  3. 主音轨通过 `ffmpeg` **只抽取一次**至持久化派生目录，作为 `audio` 子素材自动流转给 `audio_inspect`。
  4. 生成低清代理，并将 `PySceneDetect` 场景边界（如已安装）与固定周期采样（默认 2s）**取并集**，避免静态镜头内字幕变化漏检。
  5. 若安装 `RapidOCR` 则执行文字框检测与文本/IoU/时间去重；若同时安装 `OpenCV + scikit-learn` 则构建视觉样式簇（明确标注样式簇≠字体鉴定）。
  6. 为每个事件/采样点选出代表时间戳，按保存的 `pts_ms` 从**原视频重取全分辨率 PNG 代表帧**，作为 `image` 子素材自动流转给 `image_inspect`（与 `font_inspect`）。
  7. 输出统一 `video_timeline.json`（存入 `raw/video_pipeline/`），绝不修改原视频或擦除烧录文字。
