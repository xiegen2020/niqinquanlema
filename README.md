# niqinquanlema (`rights-precheck`)

跨媒介版权与许可风险预检 Skill（Python 3.11+ 纯标准库核心 + JSON CLI + 通用 Agent `SKILL.md`）。

> 本工具用于**风险预检与证据整理**，不构成法律意义上的侵权判定：检测命中不证明侵权，未命中也不证明安全。

## 已实现全媒介能力（第 0–5 阶段）

- **第 0 阶段｜共用底座**：只读本地盘点、公开 URL 双授权快照、SHA-256 场景感知缓存、跨媒介派生子素材自动流转（`parent_asset_id`）、统一授权台账（`--rights-ledger`）与字体白名单（`--font-whitelist`）、组件许可登记（`detectors_manifest`）、`assets.jsonl` / `findings.jsonl` / `raw/` / `report.md` / `review-queue.csv` 及可选 `spdx.json`（SPDX 2.3）。
- **第 1 阶段｜项目代码**：内置零依赖清单与 SPDX 头声明预检（`builtin_code_declarations`）+ 外部 **ScanCode Toolkit**（Apache-2.0 / CC-BY-4.0 数据）+ 外部独立进程 **REUSE Tool**（GPL-3.0-or-later）。
- **第 2 阶段｜文章与博客**：HTML DOM/JSON-LD/Markdown/DOCX 拆包 + 可选 **Trafilatura / Extruct / Docling**；引用与转载缺出处检查、内嵌媒体派生回流；本地交叉查重、`--reference-corpus` 参考语料查重与双授权受控 **SearXNG** 检索（**datasketch / RapidFuzz** 或内置兜底），输出双侧字符偏移与匹配片段。
- **第 3 阶段｜声音**：`ffprobe` 流与内嵌标签盘点、**FFmpeg `-buildconf` 许可审计**、可配置 25s/5s 重叠分段、离线 **Chromaprint** 指纹、可选 `faster-whisper` 歌词辅助与受控 AcoustID，严格核验**录音制品权 + 词曲作品权**两层授权台账。
- **第 4 阶段｜图片与字体**：
  - 图片：**ExifTool** / 内置 PNG·JPEG·SVG·XMP 元数据、离线 **c2patool** C2PA 凭证、**ImageHash** 近重复预分组、落地页授权台账核验、可选本地 YuNet 人脸最小提醒（不识别身份、不存向量、不联网搜脸）；
  - 字体：**fontTools** / 内置 TTF·OTF SFNT `name` 表解析（`nameID 0/1/4/8/9/11/13/14`）、按文件 SHA-256 逐字体白名单与 Reserved Font Name 校验、已审核开放字体替换建议（禁用非商用识别权重）。
- **第 5 阶段｜视频**：`ffprobe` 流盘点、导出并解析文本字幕（**pysubs2** / 内置）、**单次抽取主音轨**、低清代理 + **PySceneDetect** 与固定周期并集采样、可选 **RapidOCR + scikit-learn** 视觉样式聚类、按 PTS 从**原视频重取全分辨率代表帧**，并自动将派生音轨、字幕与代表帧流转至下游音频、文章和图片检测器。

## 快速使用

```bash
# 1. 环境、组件与 FFmpeg -buildconf 自检
python scripts/rights_precheck.py doctor

# 2. 全媒介一键预检（默认 auto 拓扑执行全部适用检测器）
python scripts/rights_precheck.py scan ./your-project --output ./rights-precheck-output

# 3. 带使用场景、授权台账、逐字体白名单、参考语料与 SPDX 2.3 导出
python scripts/rights_precheck.py scan ./your-project \
  --context ./context.json \
  --rights-ledger ./ledger.json \
  --font-whitelist ./font-whitelist.json \
  --reference-corpus ./ref-articles \
  --export-spdx

# 4. 仅运行指定模块或强制门禁模式
python scripts/rights_precheck.py scan ./repo --detectors code
python scripts/rights_precheck.py scan ./media --detectors video

# 5. 双授权抓取公开博客 URL 并通过受控 SearXNG 检索候选
python scripts/rights_precheck.py scan "https://example.com/post" \
  --context ./context_allow_net.json --allow-network --searxng-url "http://localhost:8080"

# 6. 构建自包含可分发 Agent Skill 目录（dist/rights-precheck/）
python scripts/package_skill.py
```

## 可选外部开源工具与增强包

核心程序零第三方依赖即可运行；安装以下开源组件后自动被探测并启用增强路径：

```bash
# 外部 CLI（推荐通过 uv 隔离安装至 ~/.local/bin，自动探测）
uv tool install "reuse[charset-normalizer]"
uv tool install --python 3.11 --with "pluggy==1.5.0" scancode-toolkit
uv tool install docling

# Python 可选增强包
pip install trafilatura extruct datasketch rapidfuzz Pillow imagehash fonttools pysubs2 scenedetect rapidocr-onnxruntime scikit-learn
```

## 文档索引

- 规划与调研总索引：[docs/README.md](./docs/README.md)
- 产品范围与统一结论：[docs/plan/00-product-scope.md](./docs/plan/00-product-scope.md)
- 技术架构与数据格式：[docs/plan/01-architecture-and-schema.md](./docs/plan/01-architecture-and-schema.md)
- 分阶段实施路线：[docs/plan/02-roadmap.md](./docs/plan/02-roadmap.md)
- 许可证与外部服务合规红线：[docs/research/07-license-risks.md](./docs/research/07-license-risks.md)
