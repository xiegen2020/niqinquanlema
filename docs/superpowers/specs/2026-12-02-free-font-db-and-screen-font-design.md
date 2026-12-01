# 主流免费商用字体数据库与画面单字/艺术字识别设计规格

- 日期：2026-12-02
- 状态：待审阅
- 适用模块：`font_catalog`（新增）、`font_inspect`（增强）、`screen_font_inspect`（新增）、`cli`、`registry`、`rights_taxonomy`
- 核心目标：
  1. 建立覆盖国内外主流**免费商用字体**（开源 + 官方明确允许免费商用的大厂/平台字体）的内置结构化目录与一键本地同步缓存机制，彻底替代仅有 15 条写死正则和默认为空白名单的现状。
  2. 打通**图片 / 视频代表帧 → 纯 CPU 多尺度文字与艺术字定位 → 完整截图归档 + 防拆偏旁单字切分 → 本地免费商用字体动态渲染比对 → 多字联合投票**的纯离线识别流水线。
  3. 严格执行**白名单默认存疑（Fail-Closed）+ 分层判定**口径，面向全平台普通用户纯 CPU 运行（零 GPU、零 PyTorch 依赖、全部组件商业许可安全）。

---

## 1. 设计约束与非目标

### 1.1 硬约束
- **纯 CPU、面向全用户**：仅依赖轻量全平台 CPU 库：`rapidocr_onnxruntime`（PP-OCRv4 ONNX，~15 MB，Apache-2.0）、`Pillow`（内置 FreeType）、`opencv-python`、`numpy`、`scikit-image`、`fontTools`（MIT）。**禁止引入 GPU 依赖、PyTorch 权重、CRAFT/Hi-SAM 重型模型或 Mixfont Lens / Fontina / FontCLIP 等非商用模型权重。**
- **扫描纯离线**：`rights-precheck scan` 永远不联网；只有用户显式执行 `rights-precheck font-db sync` 时才从官方源下载免费商用字体到本地缓存。
- **不分发商业付费字库**：仓库绝不打包付费商业 `.ttf/.otf` 文件；免费商用字体仓库侧只存轻量结构化元数据 JSON，真实字体文件通过 `font-db sync` 下载到用户本地缓存或通过 `--font-corpus-dir` 挂载。
- **宁可存疑、绝不误放**：重度艺术字、特效变形字、模糊小字、低分或分差过小、未同步样本库，一律完整保存截图并输出 `needs_information` / `candidate_match (medium)`（存疑），永不静默跳过或误判可用。

### 1.2 非目标（本阶段不做）
- 不接入 LikeFont / WhatFontIs 等付费联网识字体 API（仅预留 `ScreenFontMatcher` 扩展协议接口）。
- 不建立付费商业字库的视觉字形模板库（商业字库仅在元数据词典层做高危风险预警，已购商业字库通过 `--font-whitelist` 录入管理）。
- 不做重度艺术字像素级深度学习去特效重建（通过多尺度定位 + 完整截图 + 特效复杂度检测实现“不漏检、完整留证、强制标存疑”）。

---

## 2. 系统架构与数据流

```text
                       ┌─────────────────────────────────────────────┐
                       │   内置目录 data/free_commercial_fonts.json  │
                       │  (open_source / free_commercial_proprietary │
                       │   / conditional_free / commercial_risk)     │
                       └──────────────┬───────────────┬──────────────┘
                                      │               │
                 font-db sync/index ──┘               │ 元数据与商业预警
                                      ▼               │
                 ┌────────────────────────────────┐   │
                 │ 本地字库缓存 + local_font_index │   │
                 │ (~/.cache/rights-precheck/     │   │
                 │  font-db/ 或 --font-corpus-dir)│   │
                 └──────┬─────────────────┬───────┘   │
                        │ SHA-256 索引    │ .ttf/.otf  │
                        ▼                 │ 样本渲染   ▼
┌──────────────┐   ┌──────────────────┐   │   ┌───────────────────────────┐
│ .ttf/.otf/   │──▶│ font_inspect     │◀──┼───│ --font-whitelist (最高优) │
│ .woff/.woff2 │   │ (A 线：文件检查)  │   │   └───────────────────────────┘
└──────────────┘   └──────────────────┘   │
                                          ▼
┌──────────────┐   ┌──────────────────────────────────────────────────────┐
│ 图片 / 视频  │──▶│ screen_font_inspect (B 线：画面单字与艺术字识别)       │
│ 代表帧 PNG   │   │ 1. 多尺度 RapidOCR (原尺度+缩略尺度) / 复用视频 OCR   │
└──────────────┘   │ 2. 艺术字边缘感知外扩完整截图归档                     │
                   │ 3. 透视拉平 + 双极性二值化 + 防拆偏旁 DP 单字切分     │
                   │ 4. 样式聚类 + 选 Top-5~12 高辨识度单字               │
                   │ 5. 粗排(32x32) → 精排(64x64 Chamfer+SSIM+IoU) → 投票 │
                   └──────────────────────┬───────────────────────────────┘
                                          ▼
                   ┌──────────────────────────────────────────────────────┐
                   │ 分层风险评估 → findings / review_queue / report.md    │
                   └──────────────────────────────────────────────────────┘
```

---

## 3. 模块详细设计

### 3.1 主流免费商用字体目录与本地同步（`font_catalog.py` + `data/free_commercial_fonts.json`）

#### 3.1.1 目录结构与合规分层
内置数据文件位于 `src/rights_precheck/data/free_commercial_fonts.json`，通过 `importlib.resources` 读取（打包进 wheel 后同样零路径问题），顶层包含：
- `schema_version`: `"1.0"`
- `catalog_version`: `"2026-12-02"`
- `fonts`: 免费商用字体条目数组，按 `license_category` 严格区分 3 类：
  1. **`open_source`**（SIL OFL 1.1 / Apache-2.0 / MIT）：
     - 中文主力：思源黑体 (`Source Han Sans SC`)、思源宋体 (`Source Han Serif SC`)、思源等宽 (`Source Han Mono`)、Google Noto Sans/Serif CJK SC、霞鹜文楷 (`LXGW WenKai`)、霞鹜文楷等宽、霞鹜新晰黑 (`LXGW Neo XiHei`)、霞鹜漫黑 (`LXGW Marker Gothic`)、抖音美好体 (`Douyin Sans`)、得意黑 (`Smiley Sans`)、站酷快乐体 (`ZCOOL KuaiLe`)、站酷庆科黄油体 (`ZCOOL QingKe HuangYou`)、站酷小薇 LOGO 体 (`ZCOOL XiaoWei`)、马善政毛笔楷书 (`Ma Shan Zheng`)、钟齐流江毛草 (`Liu Jian Mao Cao`)、有字工厂龙藏体 (`Long Cang`)、钟齐志莽行书 (`Zhi Mang Xing`)、更纱黑体 (`Sarasa Gothic`)、Maple Mono CN、文泉驿微米黑/正黑 (`WenQuanYi Micro Hei` / `Zen Hei`)、jf open 粉圆 (`jf-openhuninn`)、未来荧黑 (`Glow Sans`)、源石黑体 (`GenSekiGothic`)、资源圆体 (`Resource Han Rounded`)、源泉圆体 (`GenSenRounded`)、源云明体 (`GenWanMin`)、源样黑体 (`GenYoGothic`)、寒蝉全圆体 (`ChillRound`)、汇文明朝体 (`Huiwen-mincho`)、朱雀仿宋 (`Zhuque Fangsong`)、悠哉字体 (`Yozai Font`)、江西拙楷、清松手写体、猫啃珠圆体/忘形圆/什锦黑等。
     - 西文/UI/代码主力：Inter、Roboto、Roboto Mono、Open Sans、Lato、Montserrat、Poppins、Source Sans 3、Source Serif 4、Source Code Pro、JetBrains Mono、Fira Code、Fira Sans、IBM Plex Sans/Serif/Mono、Ubuntu、DejaVu Sans/Serif/Mono、Liberation Sans/Serif/Mono、Cascadia Code、DM Sans、Plus Jakarta Sans、Work Sans、Merriweather、Playfair Display、Oswald、Nunito、Noto Sans/Serif/Mono 等。
  2. **`free_commercial_proprietary`**（官方明确允许全社会免费商用，但非 OSI 开源，字段精确标明 `modification_allowed: false`、`redistribution_allowed: false` 等真实条款）：
     - 阿里巴巴普惠体 2.0/3.0 (`Alibaba PuHuiTi`)、阿里妈妈数黑体/东方大楷/方圆体/刀隶体/灵动体、HarmonyOS Sans、MiSans（`conditions` 显式带 `attribution_required`）、OPPO Sans、Honor Sans、钉钉进步体 (`DingTalk JinBuTi`)、金山云技术体 (`Kingsoft Cloud Font`，`embedding_allowed: false`)、站酷高端黑/酷黑/文艺体/仓耳渔阳体、仓耳今楷、庞门正道标题体/粗书体、优设标题黑、杨任东竹石体、胡晓波骚包体/男神体/真帅体、包图小白体、鸿雷板书简体/行书简体、演示夏行楷/悠然小楷/秋鸿楷/佛系体、标小智无界黑、字魂扁桃体（精确匹配全名，绝不泛匹配“字魂”）。
  3. **`conditional_free_commercial`**（有前置审批条件，绝不自动放行）：
     - 方正免费 4 款（方正黑体/书宋/仿宋/楷体）：`commercial_use: false`（未获书面授权前不可静默放行），备注需向方正官网申请免费商业书面授权。
- `commercial_risk_foundries`: 商业/专有高危字库词典（沿用并扩展原有 8 组，新增**腾讯体 `TencentSans`、京东朗正体 `JD ZhengHei`、vivo Type** 等常见被误用为免费的大厂品牌专有字库）。

每条 `fonts` 记录结构：
```json
{
  "font_id": "source-han-sans-sc",
  "display_name": "思源黑体 (Source Han Sans SC)",
  "family_names": ["Source Han Sans SC", "Source Han Sans CN", "思源黑体 CN"],
  "postscript_prefixes": ["SourceHanSansSC", "SourceHanSansCN"],
  "exact_only": false,
  "scripts": ["zh-Hans", "latin"],
  "style": "sans",
  "license_category": "open_source",
  "license_spdx": "OFL-1.1",
  "commercial_use": true,
  "redistribution_allowed": true,
  "embedding_allowed": true,
  "modification_allowed": true,
  "attribution_required": false,
  "reserved_font_name": "Source Han",
  "source_url": "https://github.com/adobe-fonts/source-han-sans",
  "sync_sources": [
    {
      "url": "https://github.com/adobe-fonts/source-han-sans/releases/download/2.004R/SourceHanSansSC.zip",
      "archive": "zip",
      "include_globs": ["*Regular*.otf", "*Bold*.otf"]
    }
  ],
  "notes": "SIL OFL 1.1；修改或子集化不得沿用保留字体名 Source Han"
}
```
注：
- `exact_only: true` 仅用于像 `字魂扁桃体` 这类归属高危商业字厂、但官方单独开放免费的单品，匹配时必须精确命中全名，且在商业高危预警检查之前先匹配 `exact_only` 白名单条目。
- 官网需手动点击协议下载的大厂字体（如 HarmonyOS Sans、OPPO Sans），`sync_sources` 为空，提供 `source_url` 供 `font-db status` 提示手动下载后通过 `font-db index` 纳入本地索引。

#### 3.1.2 本地字库缓存、索引与 CLI 管理
默认缓存目录：`~/.cache/rights-precheck/font-db/`（可通过 `RIGHTS_PRECHECK_FONT_DB_DIR` 覆盖）。
索引文件：`local_font_index.json`，记录每个本地 `.ttf/.otf` 的：
- `sha256`、`path`（绝对路径）、`catalog_font_id`、`family`、`subfamily`、`postscript_name`、`scripts`、`license_category`、`license_spdx`、`commercial_use`、`redistribution_allowed`、`embedding_allowed`、`modification_allowed`、`attribution_required`、`reserved_font_name`、`source_url`、`checked_at`、`cmap_codepoints_count`。

新增 CLI 子命令 `rights-precheck font-db`：
- `font-db status [--dir ...]`：输出 JSON/摘要，展示内置目录总数、已同步本地文件数、按语系（zh/latin）统计的渲染样本覆盖率、以及未同步但可手动下载的官方链接提示。
- `font-db list [--script zh|latin] [--category open_source|free_commercial_proprietary|conditional_free_commercial] [--synced-only]`：列出目录条目与本地同步状态。
- `font-db sync [--profile zh-core|latin-core|all] [--families id1,id2] [--dir ...]`：
  - **严格安全门禁**：只下载 `free_commercial_fonts.json` 中硬编码登记的官方 HTTPS URL（不接受任意未信任 URL 注入），限制单下载包 ≤ 120 MB、解压单文件 ≤ 40 MB、总解压 ≤ 500 MB，强校验 Zip-Slip 路径防穿越，只提取 `.ttf/.otf`；
  - 对每个提取出的字体文件用 `fontTools` 解析 SFNT `name` 表校验与 `catalog_font_id` 一致，拒绝不匹配或命中 `commercial_risk_foundries` 的文件，计算 SHA-256 原子写入 `local_font_index.json`。
- `font-db index --dir <用户本地字体目录> [--cache-dir ...]`：
  - 扫描用户本地目录中的 `.ttf/.otf`，解析 SFNT `name` 表，**仅将明确匹配内置 `open_source` / `free_commercial_proprietary` 且不触发商业高危词典冲突的字体**写入本地索引（同时跳过并汇报商业/未知字体数量，绝不把 Windows 系统微软雅黑误入免费库）。

`scan` 命令新增可选参数：
- `--font-corpus-dir <dir>`：扫描时临时追加一个本地免费字体目录（同样只采纳匹配内置免费目录的字体，不污染全局缓存）。

---

### 3.2 A 线增强：字体文件检查（`font_inspect.py`）

1. **三层查询优先级**：
   - 第 1 层：用户显式 `--font-whitelist`（SHA-256 精确匹配，允许登记企业已购商业授权覆盖内置判断）；
   - 第 2 层：本地 `local_font_index.json`（及 `--font-corpus-dir` 临时索引）中的 SHA-256 精确匹配；
   - 第 3 层：内置 `free_commercial_fonts.json` 名称/PostScript 元数据参考 + `commercial_risk_foundries` 商业高危预警。
2. **精准分层判定**：
   - **SHA-256 命中第 1/2 层**，校验 `UsageContext`：
     - `commercial_use == "yes"` 且条目 `commercial_use is False`（如 `conditional_free_commercial`）→ `needs_information / medium`（或显式禁止商用为 `confirmed_conflict / high`）；
     - `modifications == "yes"` 且 `modification_allowed is False`（如大厂专有免费商用字体禁止修改字库）→ `confirmed_conflict / high`；
     - `distribution == "distribution"` 且 `redistribution_allowed is False` 或 `embedding_allowed is False` → `confirmed_conflict / high`；
     - 存在 `reserved_font_name` 且触发修改/子集化 → `needs_information / medium`；
     - 全部通过 → **`verified_license / low`（可用）**（若 `attribution_required` 为真，在 `conditions` 写入 `attribution_required` 并在建议中提示署名要求）。
   - **未命中 SHA-256，但元数据命中内置免费商用目录**：不自动放行（防同名魔改包），返回 **`candidate_match / medium`（存疑：元数据疑似免费商用字体，建议运行 `font-db sync` 或核对官方文件 SHA-256）**。
   - **命中商业高危词典**（微软雅黑/苹方/方正/汉仪/华康/蒙纳/腾讯体/京东朗正体/vivo Type 等）：商用返回 **`candidate_match / high`（高危存疑）**，非商用返回 `candidate_match / medium`。
   - **其余未知**：`needs_information / medium`（存疑）。

---

### 3.3 B 线新增：图片/视频画面单字与艺术字识别（`screen_font_inspect.py`）

新增独立检测器 `ScreenFontInspectionDetector`（`detector_id = "screen_font_inspect"`，`supported_kinds = {"image"}`，`scope = "workspace"`，`requires_network = False`）。

#### 3.3.1 图像输入与 OCR 复用
- **独立图片**：直接执行本模块的多尺度 RapidOCR 流水线；超大图（长边 > 2400px）按比例缩放处理并还原原图坐标，避免 OOM。
- **视频代表帧 PNG**：若该图片 asset 带有 `parent_asset_id` 且在 `run_ctx.work_dir.parent / "raw" / "video_pipeline" / "video_timeline.json"` 中已有该帧的 `ocr_events`，先复用已有 OCR 文本框及时间戳元数据，并对其再补跑一次**缩略尺度检测**专门兜底视频封面的超大艺术主标题，合并去重（IoU ≥ 0.6 保留分数更高/外接更完整的框）。
- **单字截图直通**：若输入图本身极小（宽、高均 ≤ 256px 且近似单字比例）或 OCR 仅检出 1 个单字符，跳过行切分，直接以整图/单框进入单字提取流程。

#### 3.3.2 多尺度检测 + 艺术字定位与完整截图留证
仅用纯 CPU `rapidocr_onnxruntime`（PP-OCRv4 ONNX，零显卡、零 PyTorch）：
1. **双尺度 DBNet 召回**：
   - 尺度 1（常规）：`limit_side_len=736, limit_type="min", box_thresh=0.45, unclip_ratio=1.7, return_word_box=True`——精准捕捉正文、字幕、中小标题；
   - 尺度 2（缩略大图）：先将图片等比缩放到长边 640px，再用 `box_thresh=0.35, unclip_ratio=2.0` 跑检测并将坐标映射回原图——专门弥补 DBNet 卷积感受野看不到**占半屏的超大艺术主标题**的缺陷；
   - 另开启一次“仅 `det`（`use_rec=False`）低阈值补检”，捕捉那些**被检测器高置信判定为文字区但 `rec` 因艺术变形完全认不出字**的区域，防止重度艺术字被 `text_score` 静默滤掉！
2. **边缘感知外扩完整截图**：
   - 对每个去重后的文字区域框，计算四周 12% padding 内的边缘梯度（Sobel/Canny），向外微扩直至贴合文字外沿（上限 20% 防止越界吃进相邻段落），从**原分辨率图像**裁下完整区域 PNG，保存至 `raw/screen_font_inspect/crops/<asset_short>_r<idx>.png`。
3. **艺术字 / 特效复杂度探测**：
   - 对裁剪区域计算：
     - `rec_failed`（检测器命中文字区但 OCR 无法识别有效字符或 `ocr_conf < 0.55`）；
     - `color_variance`（前景像素在 LAB 空间的色彩方差，捕捉多色渐变/金属质感填充）；
     - `stroke_halo_ratio`（双层强描边/投影占比）与 `aspect_irregularity`（高度极大且非规则横排）；
   - 当 `rec_failed` 或特效指标超过阈值时，标记 `artistic_text_detected = True`：
     - 若 `rec_failed` → 跳过单字渲染比对，直接以完整截图进入“存疑”报告；
     - 若 OCR 仍能准确认出字符且特效温和（单色+轻描边）→ 做色彩 K=2 聚类提取主字形核心掩码后继续进单字比对，但最终结论附注 `artistic_effect_hint`。

#### 3.3.3 透视拉平、双极性二值化与防拆偏旁单字切分
1. **透视拉平**：对 4 点多边形 `poly` 做 `cv2.getPerspectiveTransform` 校正为水平文字行（竖排文字当 `h > 1.8 * w` 且字符数 ≥ 2 时旋转 90° 统一处理）。
2. **双极性自适应前景提取**：统计裁剪框外圈 2px 边界的中位亮度作为背景基准；若内部主体更暗则判“浅底深字”，反之判“深底浅字”并反相，采用 Otsu + 局部自适应阈值融合提取干净二值字形掩码（文字像素=255，背景=0）。
3. **防拆偏旁的中文单字切分**：
   - 优先读取 RapidOCR `return_word_box=True` 返回的 CTC 字级横坐标区间作为初始先验；
   - 结合**连通域边界 + 垂直投影谷值 + 动态规划（DP）槽位切分**：根据 OCR 有效字符序列（中文字符期望宽高比 ~1.0，英数期望宽高比 ~0.55），在投影谷值处寻找总代价最小（谷值深、不切断连通域、单字宽度接近期望比例）的 $N-1$ 个切分点，确保“明、休、好、做、谢”等左右结构汉字不被拦腰切碎成偏旁。
4. **单字质量门禁与高辨识度优选**：
   - 过滤脏单字：字高 `< 16px`、前景墨量 `< 5%` 或 `> 75%`、边缘触框截断过重（四边任意一边超过 50% 为前景像素）的样本丢弃；
   - **视觉样式聚类**：按文字行字高（对数尺度）+ 前景主色简单聚类，把“大标题”“副标题”“正文字幕”拆成独立样式簇，绝不把不同字体的字混在一个桶里投票；
   - **单字区分度打分优选 Top 5–12 个不同单字**：剔除“一、二、三、十、口、日、0、1、I、l、-”等极简撞脸字符，按前景笔画边缘复杂度（Sobel 边缘像素比）降序取互不重复的 5–12 个单字，保存前 3 个代表单字图到 `crops/` 留证。

#### 3.3.4 两级离线动态渲染比对 + 多字联合投票
抽象匹配器协议 `ScreenFontMatcher`（未来可扩展外部 API），默认实现 `LocalFreeFontGlyphMatcher`：
1. **语系与 `cmap` 预检**：加载本地已索引免费商用字体的 `cmap`（内存/JSON 缓存），中文字符只比包含该 Unicode 码位的中文字库，缺字字体直接跳过。
2. **动态样本渲染**：用 `Pillow` `ImageFont.truetype` 渲染对应字符 → 紧致外接框裁剪 → **严格保持原始宽高比**等比缩放居中贴入画布（不拉伸变形）。
3. **第 1 级粗排（`32×32`）**：计算前景 IoU + 水平/垂直归一化投影余弦相似度，毫秒级从百款字体筛出 Top-15 候选。
4. **第 2 级精排（`64×64`）**：对 Top-15 计算抗抗锯齿与抗视频压缩模糊的加权综合分 `char_score ∈ [0, 1]`：
   - **±1px 容差双向 Chamfer / 边缘距离转换相似度**（权重 `0.45`）：对边缘像素用 `cv2.distanceTransform` 计算双向平均距离（≤1px 误差计 0 惩罚），大幅提升对视频模糊和轻微加粗的鲁棒性；
   - **结构相似度 SSIM**（`skimage.metrics.structural_similarity`，权重 `0.35`）：捕捉笔画顿挫、衬线与拐角；
   - **归一化 IoU × 宽高比一致性因子**（权重 `0.20`）：精准区分窄体/宽体/斜体（如得意黑 vs 思源黑体）。
5. **多字联合投票聚合**：
   - 对样式簇内每个候选字体，汇总其在所有有效优选单字上的得分，取**中位数与截尾均值的平均**作为 `final_score`（防止个别脏单字拉偏）；
   - 计算 `top1_score`、`margin = top1_score - top2_score`、以及 `consensus_ratio`（该字体落入单字 Top-2 的比例）。

#### 3.3.5 B 线分层判定规则
对每个视觉样式簇产出 1 条 finding（`method = "screen_font_glyph_match"` 或 `"screen_artistic_text_detected"`）：

| 触发条件 | `status` | `risk` | 说明与建议 |
|---|---|---|---|
| 存在文字区，但本地无任何已同步/挂载免费字体 `.ttf/.otf` 样本 | `needs_information` | `medium` | 存疑：已保存文字与艺术字完整截图；提示运行 `rights-precheck font-db sync` 或传 `--font-corpus-dir` |
| `artistic_text_detected=True` 且 OCR 无法识别或无可比对有效单字 | `needs_information` | `medium` | 存疑：检测到疑似艺术字/特效标题，已保存完整截图，请核实字库授权或人工复核 |
| 有效单字 `≥ 3`，`top1_score ≥ 0.82`，`margin ≥ 0.04`，`consensus_ratio ≥ 0.60`，命中 `open_source` 或条款兼容的 `free_commercial_proprietary` | `candidate_match` | **`low`** | **高概率免费商用**：高度疑似 `<display_name>`（`<license_spdx>`），大概率可免费商用；提示留存/核对排版源文件与对应条款（如 MiSans 署名 / OFL RFN） |
| `0.72 ≤ top1_score < 0.82`，或有效单字 `< 3`（含单字截图），或 `margin < 0.04`，或命中 `conditional_free_commercial` | `candidate_match` | `medium` | 存疑：存在候选免费商用字体但区分度/样本数不足或存在前置授权条件，列 Top-5 候选与截图供复核 |
| `top1_score < 0.72` 或未命中任何免费商用字体 | `needs_information` | `medium` | 存疑：未匹配到主流免费商用字体，存在商业字库侵权风险；附完整截图与免费商用替换建议 |

*注*：B 线检查的是**已渲染图文/视频画面输出**，不同于 A 线的 `.ttf` 字库文件嵌入/修改/转售分发。因此当 B 线高分命中 `free_commercial_proprietary`（如阿里普惠体、MiSans、OPPO Sans、Honor Sans、钉钉进步体、金山云技术体）时，即便该字体禁止修改或禁止单独再分发字库文件，**用于商业图文/视频成品发布仍归类为高概率免费商用 (`candidate_match / low`)**，仅在 `conditions` 与建议中透出附加提示（如 MiSans 须注明字体署名、金山云技术体不建议用于商标注册、不可二次修改或单独分发字库文件）。

---

## 4. 系统集成、缓存与安全

1. **检测器注册表（[registry.py](file:///E:/AAAAproject/qinquanskill/src/rights_precheck/detectors/registry.py)）**：
   - `TOPOLOGICAL_ORDER` 末尾加入 `"screen_font_inspect"`（位于 `video_pipeline`、`image_inspect`、`font_inspect` 之后）。
   - `GROUP_ALIASES` 更新：
     - `"fonts": ("font_inspect", "screen_font_inspect")`
     - `"screen_font": ("screen_font_inspect",)`
     - `"images": ("image_inspect", "screen_font_inspect")`
     - `"video": ("video_pipeline", "audio_inspect", "article_inspect", "article_similarity", "image_inspect", "screen_font_inspect")`
   - `OPTIONAL_IN_AUTO` 加入 `"screen_font_inspect"`：当用户未装 `rapidocr_onnxruntime` 或 `Pillow` 时，自动模式温和降级记录原因，不阻断其他媒介扫描。
2. **缓存键（`Detector.config`）**：
   - `font_inspect` 纳入：`catalog_version`、`local_font_index_fingerprint`、`whitelist_fingerprint`、`rules_version`。
   - `screen_font_inspect` 纳入：`catalog_version`、`local_font_index_fingerprint`、`rapidocr_models_digest`、`rules_version`。
   - 任何一次 `font-db sync` / `font-db index` 或 `--font-corpus-dir` 变更都会自动刷新缓存键，杜绝脏缓存。
3. **权利分类与报告（[rights_taxonomy.py](file:///E:/AAAAproject/qinquanskill/src/rights_precheck/rights_taxonomy.py)）**：
   - `infer_rights_implicated` 扩展支持 `detector == "screen_font_inspect"`，归类为“美术作品著作权与字体许可合同义务”，并注明“画面字形比对仅作候选预检，不替代原始字库文件核验”。
   - 报告输出中保留 `crops` 相对路径、Top-5 候选字体名与得分、`artistic_text_detected` 标记，便于人工快速核查。
4. **文件拆分边界与打包配置（防止单文件膨胀与数据丢失）**：
   - `src/rights_precheck/data/free_commercial_fonts.json`：内置免费商用目录 + 商业高危预警词典（在 `pyproject.toml` 新增 `[tool.setuptools.package-data]` `rights_precheck = ["data/*.json"]`，确保 wheel 与 Skill 分发包完整包含该数据文件）。
   - `src/rights_precheck/font_catalog.py`：目录加载、名称/PostScript 匹配、安全 `sync` 下载解压、`index` 本地扫描、SHA-256 与 `cmap` 索引缓存。
   - `src/rights_precheck/detectors/font_inspect.py`：精简内置硬编码正则（改从 `font_catalog` 读取），接入 `local_font_index` 三层校验；保留 `assess_screen_font_candidate` 作为向后兼容导出。
   - `src/rights_precheck/detectors/screen_font_inspect.py`：多尺度 RapidOCR 封装、艺术字定位与边缘外扩完整截图、单字 DP 切分、粗排/精排动态渲染比对器与检测器。

---

## 5. 测试与验收标准（纯离线 TDD）

全部自动化测试均**不依赖外网**：
1. **目录与同步测试（`tests/test_font_catalog.py`）**：
   - 校验 `free_commercial_fonts.json` schema 完整、无重复 `font_id`、无商业违禁字库（微软雅黑/苹方/腾讯体/京东朗正体/vivo Type）误入 `open_source` 或 `free_commercial_proprietary`。
   - 校验 `exact_only` 规则：`字魂扁桃体` 匹配免费商用，而 `字魂剑豪体` 命中商业高危词典。
   - 校验 `font-db index`：自动识别本地免费字体建 SHA-256 索引，同时拒绝把模拟微软雅黑/方正字库混入白名单。
   - 校验 `font-db sync` 安全边界：用本地 HTTP/zip mock 测试正常下载解压建索引、拒绝非白名单域名、拒绝 Zip-Slip (`../evil.ttf`)、拒绝超限解压炸弹。
2. **A 线字体文件回归与增强测试（`tests/test_font_inspect.py`）**：
   - 同步/索引后的开源字体 SHA-256 命中 → `verified_license / low`。
   - 大厂免费专有字体（`modification_allowed=false`）在 `modifications=yes` 场景下触发 `confirmed_conflict / high`。
   - 方正免费 4 款返回 `needs_information / medium`（不静默放行）。
   - MiSans 命中后 `conditions` 携带 `attribution_required`。
3. **B 线画面单字与艺术字测试（`tests/test_screen_font_inspect.py`）**：
   - 使用本机真实 TTF 字体（如测试夹具/系统或开源测试字体）用 `Pillow` 合成 6 类场景图：
     1. 浅底黑字常规中文多字行（含左右结构字“明休林好谢”）；
     2. 深底白字字幕图；
     3. 倾斜 12° 文字图；
     4. 占画面高度 45% 的超大艺术主标题；
     5. 重度渐变 + 粗描边 + 强干扰艺术字；
     6. 单个大字裁剪图。
   - 断言：
     - 多字常规/深底/倾斜/超大字均能检出位置、切出完整单字且高分命中目标字体 → `candidate_match / low`；
     - 用未收录于免费库的字体渲染图 → 完整截图归档并输出 `needs_information / medium`（存疑）；
     - 重度艺术字渲染图 → 保存完整区域截图，`artistic_text_detected=True`，输出 `needs_information / medium`（存疑）；
     - 本地无同步字库时 → 仍保存完整文字与单字截图并输出 `needs_information / medium` 及 `font-db sync` 指引；
     - 视频代表帧资产自动复用 `video_timeline.json` OCR 结果。
4. **端到端 CLI 与缓存测试**：
   - `rights-precheck font-db status` / `list` / `index` 命令退出码与 JSON 输出校验；
   - 同步前后缓存键自动更新验证；
   - 全量现有 `pytest` 套件零回归通过。
