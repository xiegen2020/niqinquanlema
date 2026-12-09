from __future__ import annotations

from typing import Any

PRECHECK_RIGHTS_NOTICE = "仅表示预检提示可能触及的法定权利或合同义务，不构成司法侵权判定"

NETWORK_CAPABILITY_MATRIX: dict[str, Any] = {
    "policy": "free_offline_first_network_search_excluded",
    "default_network_search_excluded": True,
    "free_offline_builtin": [
        {
            "capability": "code_license_and_reuse",
            "cost": "free",
            "network_required": False,
            "summary": "包清单、SPDX 头声明、ScanCode Toolkit 与 REUSE Tool 本地离线审计",
        },
        {
            "capability": "icon_reference_and_trademark_precheck",
            "cost": "free",
            "network_required": False,
            "summary": "包清单图标依赖、代码静态引用（阿里 iconfont/FontAwesome/Iconify/CDN/CSS/SVG）、本地 SVG/ICO 元数据与第三方品牌商标权离线预检",
        },
        {
            "capability": "article_extract_and_local_similarity",
            "cost": "free",
            "network_required": False,
            "summary": "文章拆包、引文署名核验、工作区内近重复及 --reference-corpus 本地语料离线查重",
        },
        {
            "capability": "audio_lyrics_pipeline_offline",
            "cost": "free",
            "network_required": False,
            "summary": "本地 faster-whisper 离线转文字列表（仅用本地缓存权重）、音频内嵌歌词解析、--lyrics-corpus 离线歌词查歌、Chromaprint 本地指纹与 --rights-ledger 商业授权核验",
        },
        {
            "capability": "image_metadata_c2pa_hash_face",
            "cost": "free",
            "network_required": False,
            "summary": "图片 EXIF/XMP 元数据、离线 C2PA、ImageHash 近重复、YuNet 本地人脸存在提醒与台账核验",
        },
        {
            "capability": "photoshop_project_inspection",
            "cost": "free",
            "network_required": False,
            "summary": "PSD/PSB 格式与画布识别，使用可选 psd-tools 读取文字图层字体、智能对象清单和合成预览",
        },
        {
            "capability": "font_metadata_foundry_dict_whitelist",
            "cost": "free",
            "network_required": False,
            "summary": "字体 SFNT name 表解析、内置主流免费商用字库目录与商业风险词典（支持 font-db sync/index 与 --font-corpus-dir 离线 SHA-256 核验）、--font-whitelist 逐字体白名单核验，以及纯 CPU 画面/艺术字字形比对（screen_font_inspect）",
        },
        {
            "capability": "video_audio_isolation_and_keyframes",
            "cost": "free",
            "network_required": False,
            "summary": "视频流拆包、字幕导出、FFmpeg 免费降噪与解说人声/歌曲 BGM 声道频段隔离、场景+周期原分辨率抽帧与本地 RapidOCR",
        },
        {
            "capability": "editing_project_reference_unpack",
            "cost": "free",
            "network_required": False,
            "summary": "剪辑工程离线拆包（Premiere .prproj、剪映/CapCut 明文草稿、FCPXML、MLT）：引用素材回流下游检测器，并盘点缺失/未读取媒体、素材库资源与字体引用；不解密加密草稿",
        },
    ],
    "excluded_network_search": [
        {
            "capability": "remote_url_snapshot",
            "default_status": "excluded_by_default",
            "cost": "free",
            "opt_in_requirement": "--allow-network + context.allow_external_services=true",
            "summary": "抓取远程公开博客 URL 快照（含 DNS-pinned SSRF 防护）",
        },
        {
            "capability": "article_searxng_search",
            "default_status": "excluded_by_default",
            "cost": "free_self_hosted",
            "opt_in_requirement": "--searxng-url + --allow-network + context.allow_external_services=true",
            "summary": "受控 SearXNG 实例全网文章候选检索（联网搜索已从默认模式排除）",
        },
        {
            "capability": "audio_lrclib_lyrics_search",
            "default_status": "excluded_by_default",
            "cost": "free_no_api_key",
            "opt_in_requirement": "--allow-lyrics-search + --allow-network + context.allow_external_services=true",
            "summary": "免费公开 LRCLIB 歌词查歌检索（联网搜索已从默认模式排除；开启时仅发送提取的歌词短句）",
        },
        {
            "capability": "audio_acoustid_lookup",
            "default_status": "excluded_by_default",
            "cost": "free_non_commercial_only",
            "opt_in_requirement": "RIGHTS_PRECHECK_ACOUSTID_API_KEY + --allow-network + context.allow_external_services=true",
            "summary": "AcoustID 公共音频指纹联网查询（免费服务仅限非商业用途；联网搜索已从默认模式排除）",
        },
        {
            "capability": "audio_domestic_recognition_api",
            "default_status": "excluded_by_default",
            "cost": "user_supplied_paid_api_key",
            "opt_in_requirement": "--audio-recognition-config <json> (or env keys) + --allow-audio-recognition + --allow-network + context.allow_external_services=true",
            "summary": "国内可选付费听歌识曲接口（讯飞歌曲识别 / ACRCloud 华北节点 / 腾讯云 MPS 音乐识别）；全部密钥默认留空且默认关闭，由用户自行开通付费并显式开启",
        },
    ],
}


def _right_entry(
    *,
    right_category: str,
    right_holder_role: str,
    specific_rights: list[str],
    legal_or_license_basis: str,
) -> dict[str, Any]:
    return {
        "right_category": right_category,
        "right_holder_role": right_holder_role,
        "specific_rights": specific_rights,
        "legal_or_license_basis": legal_or_license_basis,
        "precheck_notice": PRECHECK_RIGHTS_NOTICE,
    }


def infer_rights_implicated(
    *,
    detector: str,
    method: str,
    status: str,
    risk: str,
    license_info: dict[str, Any] | None = None,
    evidence: dict[str, Any] | None = None,
    candidate: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Map a normalized finding to structured statutory rights & contractual obligations."""
    lic = license_info or {}
    ev = evidence or {}
    conditions = {str(c).lower() for c in (lic.get("conditions") or []) if c}
    rights: list[dict[str, Any]] = []

    # 1. Code repositories & open-source licenses
    if detector in {"builtin_code_declarations", "scancode", "reuse"}:
        specific = ["复制权", "修改权", "发行权", "信息网络传播权"]
        basis_parts = ["《中华人民共和国著作权法》第3条、第10条；《计算机软件保护条例》第8条"]
        if any("copyleft" in c for c in conditions):
            specific.append("开源许可传染/源码披露合同义务（Copyleft）")
            basis_parts.append("对应 Copyleft 开源许可证（如 GPL/LGPL/AGPL）分发或网络交互源码提供条款")
        if any("non_commercial" in c for c in conditions):
            specific.append("非商业用途限制违约风险")
            basis_parts.append("许可证非商业（NC）限制条款")
        if any("attribution" in c or "retain" in c for c in conditions) or status == "verified_license":
            specific.append("保留版权声明与许可证文本义务")
        rights.append(
            _right_entry(
                right_category="计算机软件著作权与开源许可合同义务",
                right_holder_role="开源项目作者 / 版权持有人（Copyright Holder）",
                specific_rights=specific,
                legal_or_license_basis="；".join(basis_parts),
            )
        )
        return rights

    # 2. Icons (package deps, static references, SVG/ICO files, brand logos)
    if detector == "icon_inspect":
        has_trademark = bool(ev.get("trademark_brand_detected")) or method == "icon_brand_trademark_notice"
        if method != "icon_brand_trademark_notice":
            specific = ["复制权", "发行权", "信息网络传播权"]
            basis = "《中华人民共和国著作权法》第10条（美术作品著作权）及对应图标库许可协议"
            if ev.get("commercial_seat_required") or "commercial_license_required" in conditions:
                specific.append("付费商业图标库席位授权义务")
                basis = "商业图标库（如 FontAwesome Pro/Flaticon/Noun Project）付费商用许可协议及美术作品著作权"
            elif ev.get("per_icon_author_check_required"):
                specific.append("单图标作者独立授权核验义务")
                basis = "《著作权法》第10条；阿里 iconfont 等平台无统一商用授权，著作权归各上传作者分别享有"
            elif any("attribution" in c or "cc-by" in c for c in conditions):
                specific.append("署名权与许可声明保留义务")
            rights.append(
                _right_entry(
                    right_category="美术作品著作权与图标库许可义务",
                    right_holder_role="图标原作者 / 图标库发行方（如 FontAwesome / 平台上传作者）",
                    specific_rights=specific,
                    legal_or_license_basis=basis,
                )
            )
        if has_trademark:
            rights.append(
                _right_entry(
                    right_category="注册商标专用权（品牌标识）",
                    right_holder_role="第三方品牌商标权利人",
                    specific_rights=["商标使用许可权", "禁止混淆性商业标识使用权"],
                    legal_or_license_basis="《中华人民共和国商标法》第57条；开源 SVG 图标库（含 CC0/MIT）的著作权许可不授予第三方品牌商标许可",
                )
            )
        return rights

    # 3. Articles, blogs, documents & subtitles
    if detector in {"article_inspect", "article_similarity"} or method == "subtitle_timeline_parse":
        specific = ["署名权", "复制权", "信息网络传播权"]
        if method in {"article_text_similarity", "subtitle_timeline_parse"}:
            specific.extend(["改编权", "翻译权（若涉译文/字幕）"])
        rights.append(
            _right_entry(
                right_category="文字作品著作权",
                right_holder_role="文章/脚本/译文原作者或原首发出版方",
                specific_rights=specific,
                legal_or_license_basis="《中华人民共和国著作权法》第10条、第24条（适当引用与合理使用边界）",
            )
        )
        return rights

    # 4. Audio & songs (distinguish isolated narration speech vs music/BGM/songs)
    if detector == "audio_inspect":
        audio_role = str(ev.get("audio_role") or "")
        derived_from_video = bool(ev.get("derived_from_video"))
        if audio_role == "narration_speech":
            rights.append(
                _right_entry(
                    right_category="解说词文字著作权与配音表演者/录音权",
                    right_holder_role="解说稿作者 / 配音演员 / 录音制作者",
                    specific_rights=["文字作品复制权与信息网络传播权", "表演者权", "录音制作者权"],
                    legal_or_license_basis="《中华人民共和国著作权法》第10条、第39条、第44条",
                )
            )
            return rights

        is_spoken_prose = bool(ev.get("likely_spoken_prose") or ev.get("pure_speech_like"))
        has_song_match = bool(ev.get("matched_songs") or ev.get("domestic_recognition_matches"))
        if is_spoken_prose and not has_song_match and method == "audio_rights_precheck":
            rights.append(
                _right_entry(
                    right_category="演讲/访谈/口播文字著作权与录音表演者权",
                    right_holder_role="演讲人 / 受访者 / 撰稿人 / 录音制作者",
                    specific_rights=["口述/文字作品复制权与信息网络传播权", "表演者权", "录音制作者权"],
                    legal_or_license_basis="《中华人民共和国著作权法》第3条、第10条、第39条、第44条",
                )
            )
            return rights

        comp_rights = ["复制权", "信息网络传播权", "表演权/改编权"]
        comp_basis = "《中华人民共和国著作权法》第10条（音乐作品词曲著作权）"
        if derived_from_video:
            comp_rights.append("摄制权 / 音画同步权（Sync License）")
            comp_basis += "；将音乐配入视频画面须额外取得词曲音画同步授权（Sync License）"
        rights.append(
            _right_entry(
                right_category="音乐作品著作权（词曲）" + ("及音画同步权" if derived_from_video else ""),
                right_holder_role="作词人、作曲人 / 音乐版权代理商或集体管理组织（如音著协）",
                specific_rights=comp_rights,
                legal_or_license_basis=comp_basis,
            )
        )
        rec_rights = ["录音制品复制权", "发行权", "信息网络传播权", "录音获酬权"]
        if derived_from_video:
            rec_rights.append("母带同步使用授权（Master Use License）")
        rights.append(
            _right_entry(
                right_category="录音制作者权与表演者权（邻接权）",
                right_holder_role="唱片公司/录音制作者及演唱/演奏表演者",
                specific_rights=rec_rights,
                legal_or_license_basis="《中华人民共和国著作权法》第39条、第44条、第45条",
            )
        )
        return rights

    # 5. Images
    if detector == "image_inspect":
        if method == "image_face_presence_notice" or ev.get("face_detected"):
            rights.append(
                _right_entry(
                    right_category="自然人肖像权",
                    right_holder_role="画面中被拍摄的自然人（肖像权人）",
                    specific_rights=["肖像制作、使用、公开及商业许可权"],
                    legal_or_license_basis="《中华人民共和国民法典》第1018条、第1019条（未经肖像权人同意不得商业使用其肖像，素材著作权授权不自动包含肖像授权）",
                )
            )
        if method != "image_face_presence_notice":
            rights.append(
                _right_entry(
                    right_category="摄影作品 / 美术作品著作权",
                    right_holder_role="摄影师、插画师 / 图库或作品著作权人",
                    specific_rights=["复制权", "发行权", "信息网络传播权", "改编权", "署名权"],
                    legal_or_license_basis="《中华人民共和国著作权法》第10条及对应素材授权协议",
                )
            )
        return rights

    # 6. Fonts
    if detector == "font_inspect":
        rights.append(
            _right_entry(
                right_category="字库计算机软件著作权",
                right_holder_role="字库厂商 / 字体开发者",
                specific_rights=["字库文件复制权", "软件嵌入与网页/安装包再分发权", "修改与子集化许可权"],
                legal_or_license_basis="《计算机软件保护条例》第8条（针对 .ttf/.otf/.woff/.woff2 字库程序文件的打包、嵌入与分发）",
            )
        )
        font_specific = ["商业宣传/海报/视频字幕/品牌标识美术字形使用权"]
        font_basis = "《中华人民共和国著作权法》第10条（具有独创性的商业美术字形）"
        if any("reserved_font_name" in c for c in conditions) or ev.get("has_subset_hint"):
            font_specific.append("OFL 保留字体名称（RFN）限制义务")
            font_basis += "；SIL OFL 1.1 修改或子集化版本不得沿用保留字体名"
        if ev.get("commercial_foundry_hit"):
            font_specific.append("商业字库/专有系统字体授权范围核查（区分字库文件嵌入分发与已渲染输出）")
            font_basis += "；系统预装字体（如微软雅黑/苹方）及方正/汉仪/华康/蒙纳等商业字库须严格区分“字库程序文件嵌入/转换/再分发”与“已渲染图文/视频画面输出”，按具体字体版本与厂商许可条款核验授权"
        rights.append(
            _right_entry(
                right_category="美术作品著作权与字体许可合同义务",
                right_holder_role="商业字库厂商（如方正/汉仪/华康/蒙纳/微软/苹果）或开放字体作者",
                specific_rights=font_specific,
                legal_or_license_basis=font_basis,
            )
        )
        return rights

    if detector == "screen_font_inspect":
        screen_specific = ["商业宣传/海报/视频字幕/品牌标识美术字形使用权"]
        screen_basis = (
            "《中华人民共和国著作权法》第10条（具有独创性的商业美术字形）及对应字体许可条款；"
            "画面字形比对仅作候选预检，不替代原始字库文件核验"
        )
        if ev.get("artistic_text_detected"):
            screen_specific.append("艺术字/特效标题人工授权核验")
            screen_basis += "；含描边/渐变/阴影等特效或未识别艺术字须结合完整截图人工核验原始字库授权"
        if "attribution_required" in conditions:
            screen_specific.append("字体署名声明义务")
            screen_basis += "；候选字体许可要求发布时注明字体来源与版权署名"
        if any("reserved_font_name" in c for c in conditions):
            screen_specific.append("保留字体名（RFN）限制义务")
            screen_basis += "；该字体含保留字体名（RFN），修改或子集化须核对命名限制"
        if "written_commercial_authorization_required" in conditions:
            screen_specific.append("有条件免费商用字库书面商业授权义务")
            screen_basis += "；有条件免费商用字库商业使用前须向字库厂商取得正式书面授权"
        rights.append(
            _right_entry(
                right_category="美术作品著作权与字体许可合同义务",
                right_holder_role="商业字库厂商（如方正/汉仪/华康/蒙纳/微软/苹果）或开放/免费商用字体版权方",
                specific_rights=screen_specific,
                legal_or_license_basis=screen_basis,
            )
        )
        return rights

    # 7. Video container orchestrator
    if detector == "video_pipeline":
        rights.append(
            _right_entry(
                right_category="视听作品著作权及跨媒介复合权利",
                right_holder_role="视听作品制作者 + 内部嵌入素材（画面/字幕/解说/音乐/人物）各自权利人",
                specific_rights=[
                    "视听作品复制权与信息网络传播权",
                    "背景音乐/歌曲词曲同步权与录音母带权",
                    "解说词与字幕文字著作权",
                    "画面美术/摄影/字体著作权及人物肖像权",
                ],
                legal_or_license_basis="《中华人民共和国著作权法》第10条、第17条及《民法典》第1018-1019条",
            )
        )
        return rights

    if detector == "photoshop_inspect":
        if method == "photoshop_font_reference":
            return [_right_entry(
                right_category="美术作品著作权与字体许可合同义务",
                right_holder_role="字库厂商或字体权利人",
                specific_rights=["设计稿字形使用许可", "发布成图时的字体授权范围"],
                legal_or_license_basis="对应字体的许可条款及授权凭证",
            )]
        if method != "photoshop_smart_object_reference":
            return []

    # 8. Editing projects (unexported timelines): the rights are those of what the project pulls into the video
    if detector == "editing_project_inspect":
        if method == "editing_project_font_reference":
            rights.append(
                _right_entry(
                    right_category="美术作品著作权与字体许可合同义务",
                    right_holder_role="商业字库厂商（如方正/汉仪/华康/蒙纳/微软/苹果）或开放/免费商用字体版权方",
                    specific_rights=["商业宣传/视频字幕/品牌标识美术字形使用权", "字库在剪辑软件中的使用许可核验义务"],
                    legal_or_license_basis="《中华人民共和国著作权法》第10条（具有独创性的商业美术字形）及对应字体许可条款；工程内的字体引用不替代字库文件与授权凭证核验",
                )
            )
            return rights
        if method == "editing_project_timeline_audio":
            rights.append(
                _right_entry(
                    right_category="音乐作品著作权（词曲）及音画同步权",
                    right_holder_role="作词人、作曲人 / 音乐版权代理商或集体管理组织（如音著协）",
                    specific_rights=["复制权", "信息网络传播权", "摄制权 / 音画同步权（Sync License）"],
                    legal_or_license_basis="《中华人民共和国著作权法》第10条；将音乐配入视频画面须取得词曲音画同步授权（Sync License）",
                )
            )
            rights.append(
                _right_entry(
                    right_category="录音制作者权与表演者权（邻接权）",
                    right_holder_role="唱片公司/录音制作者及演唱/演奏表演者",
                    specific_rights=["录音制品复制权", "信息网络传播权", "母带同步使用授权（Master Use License）"],
                    legal_or_license_basis="《中华人民共和国著作权法》第39条、第44条、第45条",
                )
            )
            return rights
        if method == "editing_project_library_assets":
            rights.append(
                _right_entry(
                    right_category="素材库著作权与素材使用许可合同义务",
                    right_holder_role="素材库运营方（如剪映/CapCut）及各素材原作者、音乐版权方",
                    specific_rights=["复制权", "信息网络传播权", "商用/非商用与发布平台范围许可核验义务"],
                    legal_or_license_basis="《中华人民共和国著作权法》第10条；对应素材库的用户协议与素材使用许可协议（商用范围、可发布平台、授权期限）",
                )
            )
            return rights
        rights.append(
            _right_entry(
                right_category="视听作品著作权及跨媒介复合权利（待核验素材）",
                right_holder_role="视听作品制作者 + 工程引用素材（画面/字幕/解说/音乐/人物）各自权利人",
                specific_rights=[
                    "视听作品复制权与信息网络传播权",
                    "引用素材的摄影/美术/文字著作权与音乐词曲、录音权利",
                    "人物肖像权",
                ],
                legal_or_license_basis="《中华人民共和国著作权法》第10条、第17条及《民法典》第1018-1019条",
            )
        )
        return rights

    # Generic fallback
    rights.append(
        _right_entry(
            right_category="著作权与许可合同权利（待细分）",
            right_holder_role="原始著作权人 / 许可方",
            specific_rights=["复制权", "发行权", "信息网络传播权"],
            legal_or_license_basis="《中华人民共和国著作权法》第10条",
        )
    )
    return rights


def format_rights_summary(rights_implicated: list[dict[str, Any]]) -> str:
    """Compact human-readable summary of implicated rights for Markdown tables & CSV."""
    if not rights_implicated:
        return "-"
    parts: list[str] = []
    for item in rights_implicated:
        if not isinstance(item, dict):
            continue
        cat = str(item.get("right_category") or "").strip()
        spec = item.get("specific_rights")
        if isinstance(spec, list) and spec:
            spec_text = "、".join(str(x) for x in spec[:3])
            parts.append(f"{cat}（{spec_text}）" if cat else spec_text)
        elif cat:
            parts.append(cat)
    return "；".join(parts) or "-"
