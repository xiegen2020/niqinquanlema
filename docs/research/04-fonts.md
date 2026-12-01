# 字体文件与画面字体：项目调研

> 核查日期：2026-12-01。字体模块分为两条路径：字体文件的确定性检查，以及图片／视频文字截图的开放字体候选匹配。

## 1. 推荐结论

本轮未发现同时满足“通用图片找字体、成熟、可商用、开放许可、完全自部署、中文能力已验证”的开箱即用方案。

第一版建议：

- **A 线可靠落地**：fontTools 提取字体元数据，以“官方字体文件 SHA-256＋逐字体 LICENSE＋来源 URL”建立开放授权白名单。
- **B 线少量自研**：OCR 检测并裁剪文字，用 FreeType 渲染已审核开放字体样本，再做形状／轮廓相似度排序。
- **替换闭环**：使用 google/fonts 和 Noto CJK 提供经过逐字体审核的合法替换来源。
- **研究项目不直接商用**：Mixfont Lens、Fontina 等存在非商用限制；DeepFont、FontCLIP、YuzuMarker 等需要额外处理数据、权重或中文验证。

## 2. 候选项目对比

| 项目 | 能力与中文情况 | 许可证／模型／数据边界 | 维护观察 | 首版判断 |
|---|---|---|---|---|
| [fontTools](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Ffonttools%2Ffonttools "citation") | 解析 TTF、OTF、WOFF、WOFF2 的 name、cmap 等表；可读取多语言记录，不做图像识字 | 代码 MIT；被解析字体仍独立审查。[LICENSE](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Ffonttools%2Ffonttools%2Fmain%2FLICENSE "citation") | 2026-11-29 有仓库活动 | **A 线主解析器**；WOFF2 需要 Brotli，SHA-256 由 Skill 计算 |
| [FreeType](kimi-cite://web?url=https%3A%2F%2Fgitlab.freedesktop.org%2Ffreetype%2Ffreetype "citation") | 将字体和字符渲染为位图／轮廓，可生成 CJK 受控样本，不是识别器 | 可选 FTL 或 GPLv2；FTL 为带 credit 要求的 BSD-style 许可。[官方许可页](kimi-cite://web?url=https%3A%2F%2Ffreetype.org%2Flicense.html "citation") | 活跃，精确日期未单独核实 | **A／B 线渲染组件**，通常选择 FTL 并保留 credit |
| [google/fonts](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fgoogle%2Ffonts "citation") | 字体文件、METADATA.pb、逐家族 LICENSE，可建立白名单、哈希基线和替换库 | 不能给整个仓库套统一许可；字体可能分别采用 OFL、Apache-2.0、Ubuntu Font License。[许可说明](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Fgoogle%2Ffonts%2Fmain%2FREADME.md "citation") | 2026-11-30 有仓库活动 | **白名单和样本来源**，必须逐家族核验 |
| [Noto CJK](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fnotofonts%2Fnoto-cjk "citation") | 简中、繁中、日、韩等开放字体，适合中文替换和渲染样本 | Sans 等字体文件采用 SIL OFL 1.1；再分发和修改需遵守相应条件。[LICENSE](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Fnotofonts%2Fnoto-cjk%2Fmain%2FSans%2FLICENSE "citation") | 最近观察到 2025-12-16 有仓库活动 | **中文开放替换基线**，不是识别器 |
| [PaddleOCR](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FPaddlePaddle%2FPaddleOCR "citation") | 图片／视频帧 → 文本框、裁剪、rec_text、rec_score；PP-OCRv5 支持简繁中文等 | 代码 Apache-2.0；具体模型需逐卡核查。已核实的 PP-OCRv5 server det／rec 模型卡标 Apache-2.0 | 2026-09-16 有仓库活动观察 | **B 线文字检测备选**。不返回字体家族，OCR 分数不是字体置信度 |
| [Mixfont Lens](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fmixfont%2Flens "citation") | 图片中最大单词 → top-k 开放字体和 score；覆盖开放字体，中文能力未验证 | 项目明确仅限个人、学术和非商业使用，商业使用须书面许可；应按非商用项目处理代码和随附权重。[许可原文](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Fmixfont%2Flens%2Fmain%2FREADME.md "citation") | 2026-06-02 有仓库活动 | **不进入商业默认依赖**，只作技术路线参考 |
| [DeepFont Keras](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Frobinreni96%2FFont_Recognition-DeepFont "citation") | DeepFont 分类训练／复现，使用 AdobeVFR 思路；默认中文能力无证据 | 代码 MIT；AdobeVFR 数据和相关发布权重不能由代码 MIT 自动覆盖，需另核 | 最近观察到 2024-08-22 有仓库活动 | 研究原型，需要自建中文合成数据和训练验证 |
| [Fontina](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FDexterp37%2Ffontina "citation") | PyTorch VFR 训练和推理，可配置自己的 TTF 合成训练数据 | 代码 MIT，但发布模型仅允许非商业使用；训练字体也需逐款授权。[README](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2FDexterp37%2Ffontina%2Fmain%2FREADME.md "citation") | 最近观察到 2023-12-05 有仓库活动 | 可借代码自研，不可直接采用其发布权重 |
| [FontCLIP](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fyukistavailable%2FFontCLIP "citation") | 文本、图像或二者 → 相近字体；偏语义相似检索，不等于精确字体鉴定 | 主代码标 MIT，但部分代码带 CC BY-NC／CC BY-NC-SA；外置权重许可未充分核实，候选字体另审 | 最近观察到 2024-07-29 有仓库活动 | 研究参考，不能简称“全项目 MIT 可商用” |
| [YuzuMarker.FontDetection](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FJeffersonQin%2FYuzuMarker.FontDetection "citation") | 面向 CJK 的字体分类／样式提取，提供预训练模型、Gradio、Docker | 代码、模型卡和数据集卡标 MIT，但底层字体包和训练素材权利不会因此自动清算 | 最近观察到 2025-02-22 有仓库活动 | CJK 研究候选，商用前必须逐字体、逐素材审计 |

## 3. 为什么 Mixfont Lens 不能直接采用

Lens 的技术路线与需求很接近：本地推理、OCR 找最大单词、返回开放字体 top-k 和分数。但其 README 同时明确：

- “This project is provided for personal, academic, and non-commercial use only.”
- “Commercial use is strictly prohibited without written permission.”

因此它属于**公开代码／权重但限制商用**的项目，不能作为商业 Skill 的宽松开源依赖。除非另行取得书面商业授权，否则只保留为研究参考。[官方 README](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Fmixfont%2Flens%2Fmain%2FREADME.md "citation")

## 4. A 线：字体文件检查规则

对每个 TTF／OTF／WOFF／WOFF2 文件：

1. 计算 SHA-256。
2. 用 fontTools 保存 name 表原始字段和语言信息，重点包括 ID 0、1、4、8、9、11、13、14。
3. OpenType name ID 13 为 License Description，ID 14 为 License Info URL。[Microsoft OpenType 规范](kimi-cite://web?url=https%3A%2F%2Flearn.microsoft.com%2Fen-us%2Ftypography%2Fopentype%2Fspec%2Fname "citation")
4. 白名单键使用“官方来源 URL＋具体版本文件 SHA-256＋该字体 LICENSE＋核验日期”，不要只匹配 OFL 或 Apache 字符串。
5. 空许可、personal use only、demo、unknown、元数据与官方 LICENSE 冲突，统一标 `needs_information`。
6. 子集化、格式转换和修改字体需要重新核查许可及 Reserved Font Name。

OFL 允许在条件满足时使用、修改和再分发字体，但要求保留版权与许可，并处理 Reserved Font Name 等条件。[OFL 官方文本](kimi-cite://web?url=https%3A%2F%2Fopenfontlicense.org%2Fopen-font-license-official-text%2F "citation")

## 5. B 线：截图和视频文字候选

建议流程：

```text
图片／视频代表帧
    ↓
共享 OCR：文字检测、识别和裁剪
    ↓
同一 OCR 文本 × 已审核开放字体 × FreeType 渲染
    ↓
字号、字重、倾斜、背景和压缩等受控增强
    ↓
形状／轮廓／图像特征比对
    ↓
top-k 开放字体候选＋原始分数＋独立校准置信度
    ↓
官方许可证据＋安全替换来源
```

“渲染样本—形状比较—top-k 排序”需要少量自研，不能宣传成已有成熟开源产品。视频模块可统一使用 RapidOCR，字体模块通过共享 OCR 接口接收裁剪结果；PaddleOCR 作为精度不足或需要训练调优时的备选。

## 6. 输出字段与强制规则

每条截图字体结果至少包含：

- OCR 文本、裁剪框；视频另带起止时间和代表帧；
- top-k 开放字体家族、字重和替换来源；
- 每款字体的官方许可证据；
- 字体比对 `raw_score`、独立验证集校准后的 `confidence`、OCR 分数和裁剪质量；
- 状态只能是 `candidate_match` 或 `needs_information`，不能直接变成许可已核验。

以下情况必须标待核验：未命中、低分、top-1／top-2 间隔过小、库外字体、多字体混排、艺术变形、低分辨率或许可证据不完整。

**OCR confidence、字体相似度和法律风险结论必须是三个不同字段。** 图片高相似匹配也只能说明“疑似开放字体候选”，不能证明原图实际使用该字体；最可靠的消除不确定性方式，是用已核验开放字体重新排版并再次检查实际字体文件。
