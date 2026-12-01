# 许可证与外部服务风险清单

> 本文用于组件选型和开发门禁，不构成法律意见。这里的“主选”表示技术上值得验证，不代表可以不做许可证审查就直接分发。

## 1. 必须分开的五类许可

1. **工具代码许可**：例如 MIT、Apache-2.0、BSD、GPL、LGPL、AGPL。
2. **模型权重许可**：代码 MIT 不代表权重也可商用，转换或微调 checkpoint 还要逐卡核验。
3. **训练数据／参考数据许可**：字体包、AdobeVFR、音乐数据集、ScanCode 参考数据等都有独立条款。
4. **被检测素材许可**：字体文件、图片、音乐、代码和文档不会因为被宽松许可工具处理就改变自身授权。
5. **外部服务和数据库条款**：AcoustID、商业识别 API、公共 SearXNG 实例、Openverse 聚合内容都要单独处理。

报告也不能一概标成 CC0 或 Apache-2.0，因为其中可能复制被扫描项目的许可证文本、版权、歌词、文章片段和第三方元数据。

## 2. 重点组件风险表

| 组件／资源 | 已核实情况 | 默认集成决策 |
|---|---|---|
| ScanCode Toolkit | 总体 Apache-2.0，参考数据 CC-BY-4.0，第三方组件与测试数据另有许可。[官方说明](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Faboutcode-org%2Fscancode-toolkit%2Fdevelop%2FREADME.rst "citation") | 可进入技术验证；保留数据署名和第三方 notices |
| ORT | Apache-2.0 | 可进入技术验证；示例规则和分类不能直接当法律政策 |
| REUSE Tool | 核心 GPL-3.0-or-later | 可做独立 CLI 技术验证；实际分发方式需审查 copyleft 义务 |
| FOSSology | 总体 GPL-2.0，部分 LGPL-2.1 | 组织级审查备选，不进入轻量默认包 |
| Exiv2 | GPL-2.0-or-later，另有 BMFF 专利提示 | 首版优先 ExifTool，避免重复和较高集成成本 |
| SearXNG | AGPL-3.0；自建实例仍向外部搜索服务发送查询 | 作为可配置独立服务，需同时处理 AGPL、隐私和上游限流 |
| FFmpeg | 默认多为 LGPL-2.1+；`--enable-gpl`、外部库和 `--enable-nonfree` 会改变结果二进制许可与可分发性 | 固定实际构建并归档参数、notices 和源码获取方式，禁止默认启用 nonfree |
| Panako／Olaf | AGPLv3，官方有专利提示 | 只做隔离 POC；法务和知识产权审查通过前不进入默认商业包 |
| Essentia | AGPLv3，可另购专有许可；官方预训练模型通常 CC BY-NC-SA 4.0 | 翻唱研究分支；模型不得默认用于商业路径 |
| Mixfont Lens | 公开代码／权重，但 README 明确仅限个人、学术和非商业使用 | **不进入默认商业依赖**，除非另获书面商业授权 |
| DeepFont／Fontina | 代码可为 MIT，但数据集或发布权重存在非商用限制 | 只借架构自研，不能直接复用未清理权重 |
| FontCLIP | 主代码与部分组件许可混合，含 CC BY-NC／CC BY-NC-SA，外置权重待核 | 不进入默认商业包 |
| Demucs | 代码 MIT，作者明确提示预训练权重许可不清晰 | 默认不启用，不用未清理权重做人声分离 |
| Whisper／faster-whisper | 代码 MIT；OpenAI 官方 Whisper 权重 MIT，但其他转换／蒸馏／微调权重需逐卡核验 | 可进入技术验证，固定具体 checkpoint 和模型卡 |
| OCR 模型 | PaddleOCR／RapidOCR 工程 Apache-2.0，不代表所有模型同许可 | 固定具体模型 ID、模型卡、LICENSE 和 SHA-256 |
| google/fonts | 仓库中各字体家族分别采用 OFL、Apache-2.0、Ubuntu Font License 等 | 逐字体进入白名单，不全库统一放行 |
| Openverse | 软件 MIT，但聚合素材各自许可，官方不逐项验证许可或署名准确性 | 只作发现候选，回到原始落地页核验 |
| C2PA | c2patool MIT OR Apache-2.0；验证可能获取远程 manifest | 可使用，但显式配置网络；验证通过不等于授权完整 |
| AcoustID | 公共免费服务仅非商业使用，有 key、限流和未来的用户 key 要求 | 只作用户允许的外部服务；商业使用另行安排 |

## 3. AGPL／GPL 不等于“禁止商用”

GPL 和 AGPL 并不简单禁止商业使用，真正需要评估的是复制、修改、分发、网络交互、链接方式和对应的源代码及许可传递义务。不能为了规避义务而简单宣称“独立进程一定没问题”，也不能把 copyleft 项目一律描述为不可商用。

工程上可以采用隔离服务、插件接口或独立 CLI 来降低耦合，但法律义务取决于实际交付和部署方式。默认商业 Skill 应在分发前由专业人员审查具体打包、链接、网络服务和修改情况。

## 4. FFmpeg 的构建审查清单

- [ ] 保存 `ffmpeg -buildconf` 和 configure 参数。
- [ ] 确认是否启用 `--enable-gpl`、`--enable-version3` 或 `--enable-nonfree`。
- [ ] 列出 libx264、libx265、OpenSSL、FDK AAC 等外部库。
- [ ] 保存实际二进制、第三方 notices 和对应源代码获取方式。
- [ ] 需要对外分发时不启用 `--enable-nonfree`。
- [ ] 使用第三方 wheel 或预编译包时，也执行同样审查。
- [ ] 编解码器专利问题与版权许可分开评估。

[FFmpeg 官方 LICENSE](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2FFFmpeg%2FFFmpeg%2Fmaster%2FLICENSE.md "citation")

## 5. 模型和字体的准入清单

每个模型或字体进入默认资源包前必须记录：

```text
name, version, source_url, landing_page,
code_license, model_or_font_license,
training_data_or_reference_data_license,
file_sha256, downloaded_at, checked_at,
commercial_use, modification, redistribution,
attribution, reserved_font_name,
reviewer, review_status, notes
```

以下情况一律不进入默认商业包：

- 只找到代码 LICENSE，没有找到模型／字体 LICENSE；
- 模型卡写非商用、研究专用或仅限个人使用；
- 训练数据或字体包来源不清；
- 依赖第三方下载页但无法保存许可快照；
- 代码、模型和数据许可相互冲突且未解决；
- 项目主分支许可与 release 资产许可不一致且未核实。

## 6. 外部服务准入清单

- [ ] 用户是否明确允许发送文本片段、图片或音频；
- [ ] 服务是否允许当前商业用途；
- [ ] 是否需要应用 key、用户 key、合同或额外付费；
- [ ] 请求和响应如何保存，是否包含私有内容；
- [ ] 限流、429、超时、CAPTCHA 和服务不可用如何处理；
- [ ] 数据库覆盖和未命中语义是否写入报告；
- [ ] 是否可以撤销授权、删除数据或切换供应商；
- [ ] 离线模式下是否完全禁用该检测器并明确标记缺口。

## 7. 默认依赖分层

### 可优先进入技术验证

ORT、ScanCode、Docling、当前版本 Trafilatura、Extruct、datasketch、RapidFuzz、ExifTool、c2patool、ImageHash、OpenCV、fontTools、FreeType FTL、Noto CJK、PySceneDetect、pysubs2、RapidOCR 工程、scikit-learn、faster-whisper。

“优先”仍需保留对应 LICENSE、NOTICE、模型或字体证据，不表示零义务。

### 需要专项合规或服务配置

REUSE、SearXNG、FFmpeg、AcoustID、Openverse、C2PA 远程验证、所有 OCR／ASR 模型、google/fonts 中每个具体字体、任何商业识别 API。

### 不进入默认商业包

Mixfont Lens、Fontina 发布权重、Essentia 非商用模型、权利未清理的 Demucs 权重、FontCLIP 混合许可部分、未经许可审查的 Panako／Olaf／Essentia 集成。

## 8. 发布前最终检查

- 固定工具、规则、模型和字体版本，不直接跟随主分支。
- 对每个交付包重新运行依赖和许可证扫描。
- 保存原始项目许可、模型卡、字体许可和服务条款快照。
- 检查文档中的“开源”“可商用”“离线”“识别率”等措辞是否有证据。
- 把未覆盖的数据库、语言、格式、外部服务失败和未启用模块写入报告。
- 不把检测命中写成侵权，不把未命中写成安全，不把许可已核验写成所有权利均已清理。
