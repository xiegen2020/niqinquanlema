from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DESTINATION = ROOT / "dist" / "rights-precheck"
SHIPPED_REFERENCES: tuple[str, ...] = (
    "search-providers.template.json",
    "audio-recognition-providers.template.json",
)

# Canonical public blank template: exact validation guarantees ZERO secrets or private endpoints
# can ever leak through api_key, endpoint, base_url, cost, scope, notes, or undeclared fields.
CANONICAL_SEARCH_TEMPLATE: dict[str, Any] = {
    "schema_version": "1.0",
    "mode": "offline_only",
    "preferred_provider": "agent_native",
    "fallback_order": [
        "agent_native",
        "lrclib",
        "searxng",
        "baidu_qianfan",
        "bocha",
        "tavily",
        "exa",
        "serper",
        "brave",
        "jina",
        "volcengine_doubao",
        "aliyun_bailian",
    ],
    "providers": {
        "agent_native": {
            "enabled": True,
            "cost": "free_with_host_agent",
            "notes": "默认首选：由宿主 AI Agent 直接调用自身内置免费联网搜索工具，消费 <run_dir>/web-search-queries.json；无需填任何 API Key",
        },
        "lrclib": {
            "enabled": False,
            "base_url": "https://lrclib.net/api/search",
            "api_key": "",
            "cost": "free_no_key",
            "scope": "lyrics_only",
            "notes": "免费免 Key 公开歌词查歌 API（CLI 开启需 --allow-lyrics-search + 双网络授权）",
        },
        "searxng": {
            "enabled": False,
            "base_url": "",
            "api_key": "",
            "cost": "free_self_hosted",
            "notes": "开源免费自托管元搜索引擎（AGPL-3.0），填写私有实例 URL（也可通过 --searxng-url 或 RIGHTS_PRECHECK_SEARXNG_URL）",
        },
        "baidu_qianfan": {
            "enabled": False,
            "base_url": "https://qianfan.baidubce.com/v2/ai_search/web_search",
            "api_key": "",
            "cost": "free_daily_quota_then_paid",
            "notes": "国内主流：百度千帆搜索（通常提供每日约100次免费额度），中文歌词/公众号文章/国内版权方检索覆盖广",
        },
        "bocha": {
            "enabled": False,
            "base_url": "https://api.bochaai.com/v1/web-search",
            "api_key": "",
            "cost": "trial_credits_then_paid",
            "notes": "国内主流：博查 AI Search API（新手约1000次试用，按量约 ¥0.036/次），结构化中文 RAG 摘要友好",
        },
        "volcengine_doubao": {
            "enabled": False,
            "endpoint": "",
            "api_key": "",
            "cost": "free_monthly_trial_then_paid",
            "notes": "国内主流：火山引擎 / 豆包搜索服务（基础月度免费试用额度，覆盖国内全网与字节内容生态）",
        },
        "aliyun_bailian": {
            "enabled": False,
            "endpoint": "",
            "api_key": "",
            "cost": "platform_quota_or_paid",
            "notes": "国内主流：阿里云百炼 / 夸克联网搜索（结合百炼控制台搜索权益或联网 MCP）",
        },
        "tavily": {
            "enabled": False,
            "base_url": "https://api.tavily.com/search",
            "api_key": "",
            "cost": "free_1000_monthly_no_card",
            "notes": "国际主流：Tavily AI Search（每月约1000次免费额度，免信用卡，专为 AI Agent/RAG 优化）",
        },
        "exa": {
            "enabled": False,
            "base_url": "https://api.exa.ai/search",
            "api_key": "",
            "cost": "free_signup_credits_no_card",
            "notes": "国际主流：Exa 神经语义搜索（新用户约 $10-$20 免费额度 / ~2500次，免信用卡）",
        },
        "serper": {
            "enabled": False,
            "base_url": "https://google.serper.dev/search",
            "api_key": "",
            "cost": "free_2500_signup_no_card",
            "notes": "国际主流：Serper.dev Google SERP JSON（新用户约2500次免费额度，免信用卡）",
        },
        "brave": {
            "enabled": False,
            "base_url": "https://api.search.brave.com/res/v1/web/search",
            "api_key": "",
            "cost": "free_monthly_credit_card_required",
            "notes": "国际主流：Brave Search 独立网页索引（每月约 $5 / 1000次免费额度，新账号需绑卡验证）",
        },
        "jina": {
            "enabled": False,
            "base_url": "https://s.jina.ai/",
            "api_key": "",
            "cost": "free_tier_available",
            "notes": "国际主流：Jina Search/Reader（直接返回 LLM 友好的 Markdown 内容与摘要）",
        },
    },
}


CANONICAL_AUDIO_RECOGNITION_TEMPLATE: dict[str, Any] = {
    "schema_version": "1.0",
    "mode": "disabled",
    "trigger_policy": "unresolved_only",
    "clip_duration_seconds": 12,
    "max_clips_per_track": 1,
    "fallback_order": [
        "xfyun_music",
        "acrcloud_cn",
        "tencent_mps_music",
    ],
    "providers": {
        "xfyun_music": {
            "enabled": False,
            "app_id": "",
            "api_key": "",
            "endpoint": "https://webqbh.xfyun.cn/v1/service/v1/qbh",
            "engine_type": "afs",
            "sample_rate": "16000",
            "cost": "free_500_trial_then_paid_pack",
            "notes": "国内首选：科大讯飞开放平台歌曲识别 WebAPI（个人实名通常送 500 次体验，正式包约 ¥224/1万次/年；支持原声与哼唱、本地短片段直传；由用户自行付费并填写 app_id/api_key）",
        },
        "acrcloud_cn": {
            "enabled": False,
            "host": "identify-cn-north-1.acrcloud.com",
            "access_key": "",
            "access_secret": "",
            "data_type": "audio",
            "cost": "free_14d_trial_then_usage_paid",
            "notes": "国内节点：ACRCloud 华北节点识别 API v1（14天免费试用免绑卡，商用按量报价；支持纯音乐/原声/哼唱/翻唱，返回唱片公司 label 与 ISRC；由用户自行开通填写 access_key/access_secret）",
        },
        "tencent_mps_music": {
            "enabled": False,
            "secret_id": "",
            "secret_key": "",
            "region": "ap-guangzhou",
            "endpoint": "https://mps.tencentcloudapi.com",
            "definition": 21,
            "cos_bucket": "",
            "cos_region": "",
            "poll_timeout_seconds": 30,
            "cost": "postpaid_by_audio_duration",
            "notes": "国内大曲库：腾讯云媒体处理 MPS 音乐识别（QQ音乐/酷狗曲库，支持原声与翻唱，按音频时长后付费；仅支持公网 URL 或已上传的腾讯云 COS 对象，本地纯文件默认跳过）",
        },
    },
}


def _strict_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate JSON key in shipped search-providers template")
        obj[k] = v
    return obj


def _verify_blank_template(template_path: Path, canonical: dict[str, Any], label: str) -> None:
    """Strict canonical verification ensuring zero secrets, private endpoints, or altered metadata can ship."""
    payload = json.loads(
        template_path.read_text(encoding="utf-8"),
        object_pairs_hook=_strict_pairs,
    )
    if not isinstance(payload, dict):
        raise ValueError(f"{label} must be a JSON object")
    if set(payload.keys()) != set(canonical.keys()):
        raise ValueError(f"{label} top-level keys do not match canonical schema")
    for scalar_key, expected_scalar in canonical.items():
        if scalar_key == "providers":
            continue
        actual_scalar = payload.get(scalar_key)
        if type(actual_scalar) is not type(expected_scalar) or actual_scalar != expected_scalar:
            raise ValueError(f"{label} '{scalar_key}' deviates from canonical blank template")

    providers = payload.get("providers")
    canonical_providers = canonical["providers"]
    if not isinstance(providers, dict) or set(providers.keys()) != set(canonical_providers.keys()):
        raise ValueError(f"{label} providers do not match canonical provider set")

    for name, expected_cfg in canonical_providers.items():
        actual_cfg = providers[name]
        if not isinstance(actual_cfg, dict):
            raise ValueError(f"{label} provider '{name}' must be a JSON object")
        if set(actual_cfg.keys()) != set(expected_cfg.keys()):
            raise ValueError(f"{label} provider '{name}' keys deviate from canonical schema (refusing to package)")
        for field_name, expected_val in expected_cfg.items():
            actual_val = actual_cfg[field_name]
            if type(actual_val) is not type(expected_val) or actual_val != expected_val:
                raise ValueError(
                    f"{label} provider '{name}' field '{field_name}' deviates from canonical blank value (refusing to package)"
                )


def _verify_blank_search_template(template_path: Path) -> None:
    _verify_blank_template(template_path, CANONICAL_SEARCH_TEMPLATE, "search-providers.template.json")


def _verify_blank_audio_recognition_template(template_path: Path) -> None:
    _verify_blank_template(
        template_path,
        CANONICAL_AUDIO_RECOGNITION_TEMPLATE,
        "audio-recognition-providers.template.json",
    )


def build_package() -> Path:
    refs_src = ROOT / "skills" / "rights-precheck" / "references"
    for rel_name in SHIPPED_REFERENCES:
        src_file = refs_src / rel_name
        if not src_file.is_file():
            raise FileNotFoundError(f"missing required shipped reference file: {rel_name}")
    _verify_blank_search_template(refs_src / "search-providers.template.json")
    _verify_blank_audio_recognition_template(refs_src / "audio-recognition-providers.template.json")

    if DESTINATION.exists():
        shutil.rmtree(DESTINATION)
    DESTINATION.mkdir(parents=True)

    try:
        shutil.copy2(
            ROOT / "skills" / "rights-precheck" / "SKILL.md",
            DESTINATION / "SKILL.md",
        )
        refs_dst = DESTINATION / "references"
        refs_dst.mkdir()
        for rel_name in SHIPPED_REFERENCES:
            shutil.copy2(refs_src / rel_name, refs_dst / rel_name)

        shutil.copy2(ROOT / "pyproject.toml", DESTINATION / "pyproject.toml")
        (DESTINATION / "scripts").mkdir()
        shutil.copy2(
            ROOT / "scripts" / "rights_precheck.py",
            DESTINATION / "scripts" / "rights_precheck.py",
        )
        shutil.copytree(
            ROOT / "src",
            DESTINATION / "src",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
        )
    except Exception:
        if DESTINATION.exists():
            shutil.rmtree(DESTINATION)
        raise
    return DESTINATION


if __name__ == "__main__":
    try:
        out = build_package()
    except Exception as exc:
        print(f"package_skill_error: {exc}", file=sys.stderr)
        raise SystemExit(1)
    print(out)
