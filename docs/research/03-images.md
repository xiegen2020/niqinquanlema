# 图片与来源凭证：项目调研

> 核查日期：2026-12-01。图片模块负责元数据、来源凭证、本地近重复候选和开放素材发现，不承担“全网图片侵权判定”。

## 1. 推荐结论

推荐组合为 **ExifTool＋c2patool＋ImageHash＋OpenCV**，按需要增加 Openverse：

- ExifTool 读取 EXIF、GPS、IPTC、XMP 等元数据；
- c2patool 保存 C2PA 解析与验证报告；
- ImageHash 做感知哈希和小集合近重复预分组；
- OpenCV 做派生副本的缩放、裁剪、图像哈希和局部特征复核；
- Openverse 只用于开放素材关键词／元数据发现和替换候选，不是上传图片进行视觉反搜的工具。

如果希望更快做出本地图库去重原型，可测试 imagededup；长期仍应保留原始哈希、参数和自建索引能力。

## 2. 本地工具与算法库

| 项目 | 能力 | 许可证与集成限制 | 维护观察 | 首版定位 |
|---|---|---|---|---|
| [ExifTool](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fexiftool%2Fexiftool "citation") | 读取、写入和编辑多种文件的元数据，支持 JSON／XML；可读取部分 C2PA JUMBF | 与 Perl 相同，可选 Artistic License 或 GPL。[官网](kimi-cite://web?url=https%3A%2F%2Fexiftool.org%2F "citation") | 2026-11-16 有提交 | **元数据主选**。不能写 C2PA，也不能代替 C2PA 签名验证或相似图片检索 |
| [Exiv2](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FExiv2%2Fexiv2 "citation") | C++ 库和 CLI，读取、写入、删除 Exif、IPTC、XMP、ICC | GPL-2.0-or-later；BMFF 支持另有专利提示。[COPYING](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2FExiv2%2Fexiv2%2Fmain%2FCOPYING "citation") | v0.28.9 发布于 2026-08-30 | 与 ExifTool 重叠且 copyleft 集成成本较高，首版不默认采用 |
| [c2pa-rs](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fcontentauth%2Fc2pa-rs "citation") | Rust SDK／C API，创建、签名、解析和验证 C2PA manifest | MIT OR Apache-2.0；0.x beta，主分支 API 不稳定 | 2026-11-25 有仓库发布活动 | 需要深度嵌入或主动签名时再锁定正式 crate，首版优先 CLI |
| [c2patool](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fcontentauth%2Fc2patool "citation") | 输出 summary JSON、详细 manifest 报告、证书链或添加 manifest 后的新媒体 | MIT OR Apache-2.0。[Cargo.toml](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcontentauth%2Fc2patool%2Fmain%2FCargo.toml "citation") | v0.29.0 发布于 2026-11-12 | **C2PA 主选**。远程 manifest、信任清单和 OCSP 可能联网，需显式配置 |
| [ImageHash](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FJohannesBuchner%2Fimagehash "citation") | average、perceptual、difference、wavelet、HSV、crop-resistant 等哈希和 Hamming distance | BSD-2-Clause | 2026-11-25 有提交；PyPI 4.3.2 上传于 2025-02-01 | **近重复预分组主选**。不是完整检索引擎，大规模使用需自建索引 |
| [imagededup](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fidealo%2Fimagededup "citation") | 图片目录或 encoding map → CNN／PHash／DHash／WHash／AHash 和 duplicates mapping | Apache-2.0 | 最近可核实发布及提交为 2025-08-15 | 适合快速原型；不是互联网反搜，CNN 权重离线和旧基准适用性需另核 |
| [OpenCV](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2Fopencv%2Fopencv "citation") | 图像处理、img_hash、描述子和 BF／FLANN 匹配，可构建局部相似候选 | 主库 Apache-2.0；编解码器、第三方模型和权重另查 | 5.1.0 发布于 2026-11-06 | **图像处理与复核组件**。不是现成素材数据库；跨大版本需重新测试接口 |

c2patool 在验证资产时可能自动获取远程 manifest，不能笼统称默认全流程离线。[使用文档](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcontentauth%2Fc2patool%2Fmain%2Fdocs%2Fusage.md "citation")

## 3. Openverse 的真实作用

[Openverse](kimi-cite://web?url=https%3A%2F%2Fgithub.com%2FWordPress%2Fopenverse "citation") 是开放许可媒体搜索引擎，可按关键词、许可类型、来源、扩展名、尺寸等条件检索，并返回原始文件 URL、落地页、作者、许可及版本、署名文本和缩略图。

它使用全文索引和元数据搜索，不是通用视觉反向搜图引擎。[搜索算法文档](kimi-cite://web?url=https%3A%2F%2Fdocs.openverse.org%2Fapi%2Freference%2Fsearch_algorithm.html "citation") `related` 端点要求已有 Openverse UUID，主要根据标题、标签或作者扩展结果，不能描述成图片像素或向量相似检索。

Openverse 软件采用 MIT，但聚合素材各自适用 CC 或公共领域条款。官方明确说明不会逐项验证作品许可信息或生成署名是否准确完整，因此 API 返回的许可字段不能直接作为放行依据。[Openverse 关于页](kimi-cite://web?url=https%3A%2F%2Fopenverse.org%2Fabout "citation")

## 4. 人脸最小提示实现

如后续需要自动触发提醒，可使用 OpenCV 的 YuNet 人脸检测模型，只输出“检测到人脸”和位置，不识别身份。OpenCV 主库为 Apache-2.0，YuNet 模型目录标为 MIT，但实际锁定版本仍需保存模型来源和许可证。[YuNet 模型说明](kimi-cite://web?url=https%3A%2F%2Fraw.githubusercontent.com%2Fopencv%2Fopencv_zoo%2Fmain%2Fmodels%2Fface_detection_yunet%2FREADME.md "citation")

报告中只写：**“检测到人脸，可能涉及人像授权，请确认素材授权是否覆盖当前用途。”** 不保存人脸向量，不联网搜脸，不判断人物身份或是否侵权。

## 5. 推荐处理流程

1. ExifTool 输出只读元数据 JSON，保留原始字段和解析失败项。
2. c2patool 保存原始 C2PA 报告，记录远程清单和信任清单的网络行为。
3. 计算原文件 SHA-256，再计算一个或多个感知哈希。
4. 小集合可全量比较，大集合后续建设 Hamming 或向量索引。
5. OpenCV 只对派生副本做缩放、裁剪和局部特征复核，不修改原图。
6. 如有开放素材检索需求，用 Openverse 发现候选并回到原始落地页核验许可和署名。
7. 建立来源与授权台账，保存作者、来源、许可版本、授权范围、证据快照和人工结论。

## 6. 结果等级建议

- **精确重复**：SHA-256 相同，只说明文件内容一致。
- **疑似近重复**：感知哈希或局部特征相似，需要确认来源关系。
- **局部相似待复核**：可能是裁剪、模板、公共元素或独立创作。
- **未发现候选**：只说明本次数据库和算法未找到候选，不能写“安全”。
- **开放许可已核验**：必须另有原始落地页、具体作品许可和当前用途核对证据。

## 7. 必须保留的限制

C2PA 验证通过不等于内容真实、来源声明完整或版权授权完整。C2PA 规范本身也提示 provenance 并不总是完整。[C2PA Explainer](kimi-cite://web?url=https%3A%2F%2Fc2pa.org%2Fspecifications%2Fspecifications%2F2.4%2Fexplainer%2FExplainer.html "citation")

元数据可能缺失或被修改；开放许可不自动覆盖人像、商标、隐私、场地和第三方素材；第三方反向搜图必须经用户显式授权。首版建议使用 200—500 张带已知重复、裁剪、压缩和授权边界标签的样本校准阈值，而不是直接采用项目宣传参数。
