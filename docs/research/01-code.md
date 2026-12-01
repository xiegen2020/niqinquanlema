# 代码与开源许可证：项目调研

> 核查日期：2026-12-01。维护日期只表示官方页面可见的近期活动，不是质量或准确率评价。

## 1. 推荐结论

第一版不寻找“全能扫描器”，而采用 **ORT＋ScanCode Toolkit＋REUSE Tool＋自建素材清单器**：

- ORT 解析依赖、获取源码、编排扫描、执行政策和生成通知报告；
- ScanCode 做文件级许可证、版权和包信息检测，保留证据；
- REUSE 检查第一方代码及图片、字体、音频、视频等素材的逐文件声明；
- 自建素材清单器记录路径、MIME、大小、哈希、来源和授权凭证。

如果只做最轻量本地目录扫描，可先运行 ScanCode＋REUSE；需要直接与传递依赖、源码下载和政策评估时再加入 ORT。Syft、Trivy、cdxgen 不应默认全部叠加。

## 2. 候选项目对比

| 项目 | 角色与能力 | 许可证与数据边界 | 维护观察 | 集成判断 |
|---|---|---|---|---|
| [ScanCode Toolkit](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Faboutcode-org%2Fscancode-toolkit "citation") | 检测源码和二进制中的许可证、版权、包清单及直接依赖；输出 JSON、YAML、HTML、CycloneDX、SPDX | 总体 Apache-2.0；参考数据 CC-BY-4.0；第三方组件和测试数据另有多种许可。[官方许可说明](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Faboutcode-org%2Fscancode-toolkit%2Fdevelop%2FREADME.rst "citation") | v32.5.0 发布于 2026-01-15；2026-11-23 有提交。[发布页](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Faboutcode-org%2Fscancode-toolkit%2Freleases%2Ftag%2Fv32.5.0 "citation") | **核心检测器**。不会自动下载尚未落地的依赖源码，也不负责完整政策判断 |
| [OSS Review Toolkit（ORT）](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Foss-review-toolkit%2Fort "citation") | Analyzer、Downloader、Scanner、Evaluator、Reporter；支持自定义规则、分类、curations 和通知报告 | Apache-2.0。[LICENSE](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Foss-review-toolkit%2Fort%2Fmain%2FLICENSE "citation") | 99.3.0 发布于 2026-11-27；2026-11-30 有提交。[发布页](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Foss-review-toolkit%2Fort%2Freleases%2Ftag%2F99.3.0 "citation") | **编排与政策主干**。JVM 和规则体系较重；示例分类不能直接当企业法律政策 |
| [REUSE Tool](kimi-cite://web?url=https%3A%2F%2Fcodeberg.org%2Ffsfe%2Freuse-tool "citation") | 校验 SPDX-FileCopyrightText、SPDX-License-Identifier、许可证文件、相邻 `.license` 和 REUSE.toml | 核心工具 GPL-3.0-or-later，文档另有 CC-BY-SA-4.0；应以逐文件声明为准 | v6.3.0 发布于 2026-10-30；镜像 2026-11-28 有提交。[发布页](kimi-cite://web?url=https%3A%2F%2Fcodeberg.org%2Ffsfe%2Freuse-tool%2Freleases%2Ftag%2Fv6.3.0 "citation") | **逐文件声明校验首选**。不是通用许可证全文发现器，也不解析依赖版本 |
| [FOSSology](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Ffossology%2Ffossology "citation") | 许可证、版权、出口管制扫描，Web 人工 clearing、结果复用和长期审计 | 总体 GPL-2.0，部分库为 LGPL-2.1。[LICENSE](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Ffossology%2Ffossology%2Fmaster%2FLICENSE "citation") | 4.7.3 发布于 2026-11-14；2026-11-30 有提交。[发布页](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Ffossology%2Ffossology%2Freleases%2Ftag%2F4.7.3 "citation") | 适合组织级持续人工审查；Linux、PHP、PostgreSQL、Web 部署对轻量 Skill 过重 |
| [Syft](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fanchore%2Fsyft "citation") | 从容器镜像、文件系统和归档生成 SBOM，覆盖多种包生态 | Apache-2.0。[LICENSE](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Fanchore%2Fsyft%2Fmain%2FLICENSE "citation") | v1.57.2 发布于 2026-11-16；2026-11-27 有提交。[发布页](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fanchore%2Fsyft%2Freleases%2Ftag%2Fv1.57.2 "citation") | 容器／文件系统 SBOM 补充，不是版权主体扫描器或素材授权工具 |
| [Trivy](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Faquasecurity%2Ftrivy "citation") | 包和文件许可证分类，可结合安全扫描；完整许可证模式需显式开启 | 工具 Apache-2.0；分类数据和第三方数据库另行核查 | v0.76.2 发布于 2026-11-05；2026-11-30 有提交。[许可证文档](kimi-cite://web?url=https%3A%2F%2Faquasecurity.github.io%2Ftrivy%2Flatest%2Fdocs%2Fscanner%2Flicense%2F "citation") | 适合作为容器安全与许可证旁路，不替代 ScanCode 的版权和证据提取 |
| [licensee](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Flicensee%2Flicensee "citation") | 针对 LICENSE、包元数据和 README 的轻量项目级许可证识别 | MIT。[LICENSE](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Flicensee%2Flicensee%2Fmain%2FLICENSE.md "citation") | v10.1.0 发布于 2026-08-07；2026-11-20 有提交。[检测范围](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Flicensee%2Flicensee%2Fblob%2Fmain%2Fdocs%2Fwhat-we-look-at.md "citation") | 可用于顶层许可证交叉验证，不做文件级版权或完整依赖图 |
| [FOSSLight Scanner](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Ffosslight%2Ffosslight_scanner "citation") | 串联 Source、Dependency、Binary 扫描，底层可使用 ScanCode、SCANOSS 和知识库 | 外层 Apache-2.0；各扫描器、服务和数据库条款分别适用 | v2.1.35 发布于 2026-11-02。[官方指南](kimi-cite://web?url=https%3A%2F%2Ffosslight.org%2Ffosslight-guide-en%2Fscanner%2F "citation") | 一体化候选，但外部服务和数据库增加部署复杂度，不作为默认主干 |
| [cdxgen](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fcdxgen%2Fcdxgen "citation") | CycloneDX／SPDX 生成、校验、签名和格式转换，可获取注册表许可元数据 | Apache-2.0；注册表元数据和输出内容按来源处理 | v13.9.0 发布于 2026-11-27；2026-11-30 有提交。[发布页](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fcdxgen%2Fcdxgen%2Freleases%2Ftag%2Fv13.9.0 "citation") | 仅在需要特定 SBOM 版本或签名流程时补充，不是独立版权扫描器 |

## 3. 推荐流水线

1. **ORT Analyzer／Downloader**：解析直接与传递依赖、版本和包元数据，获取项目及依赖源码；失败项必须显式记录。
2. **ScanCode**：对已落地源码、依赖和二进制扫描许可证、版权及包信息，保存原始 JSON 和行号证据。
3. **REUSE**：对第一方代码和素材运行声明完整性检查，处理不可注释文件的 `.license` 和批量素材的 REUSE.toml。
4. **自建素材清单器**：记录图片、字体、音频、视频的路径、MIME、SHA-256、来源说明和授权记录。
5. **版本化政策**：配置允许、禁止、需复核的许可证、使用场景、例外和 curations。
6. **统一输出**：规范 JSON／NDJSON、人工复核队列、原始报告归档，以及可选 SPDX／CycloneDX。

REUSE 对批量素材的声明方式见[规范 3.3](kimi-cite://web?url=https%3A%2F%2Freuse.software%2Fspec-3.3%2F "citation")；`lint` 可输出 JSON，`spdx` 可生成 SPDX BOM。[lint 文档](kimi-cite://web?url=https%3A%2F%2Freuse.readthedocs.io%2Fen%2Fstable%2Fman%2Freuse-lint.html "citation")

## 4. 必须进入人工复核的情况

- Unknown 或无法规范化的许可证；
- declared、detected 和 concluded license 相互冲突；
- 缺少版权声明、许可证全文或依赖版本；
- 多个声明可能存在冲突，或多许可证 AND／OR 语义不清；
- 离线解析失败、依赖源码未获取；
- 素材只有文件，没有可追溯的来源和授权证据；
- 低置信匹配、政策默认分类或工具异常。

## 5. 离线与许可注意事项

ScanCode 基础扫描、REUSE lint／SPDX、已有 ORT 结果的评估报告可本地执行；依赖解析、源码下载、注册表丰富化、SCANOSS／OSSKB 和安全数据库更新可能联网。离线模式应禁用网络丰富化，并把因此产生的信息缺口写入报告。

工具许可不等于参考数据许可，也不等于扫描输出许可。ScanCode 参考数据集要求 CC-BY-4.0 署名，扫描报告还可能复制被扫描项目的许可证文本、版权和包元数据。GPL 工具并不禁止商业使用，但分发工具或修改版时需要履行相应 copyleft 义务，不能把“子进程调用”当成当然豁免。

## 6. 第一版明确不做

- 不做全网代码抄袭比对；
- 不自动确认代码作者、创作先后或授权链；
- 不把所有 SPDX 许可证简单分成“安全／危险”；
- 不把 SBOM 生成等同于版权清理完成；
- 不默认引入 FOSSology、Syft、Trivy、cdxgen 等所有工具。
