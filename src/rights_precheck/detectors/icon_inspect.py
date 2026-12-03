from __future__ import annotations

from copy import deepcopy
import base64
import html
import json
from pathlib import Path
import re
import struct
from typing import TYPE_CHECKING, Any
import xml.etree.ElementTree as ET
import zlib

from .. import __version__
from ..ledger import RightsLedger, ledger_covers_usage, summarize_ledger_record
from ..models import ComponentRecord, UsageContext
from .base import AvailabilityResult, Detector, RunContext, WorkspaceDetectorResult
from .policy import (
    classify_license_expression,
    evaluate_conjunctive_usage_restrictions,
    evaluate_expression_usage_restrictions,
    expression_requires_no_derivatives,
)

if TYPE_CHECKING:
    from ..inventory import InventoryItem

MAX_ICON_SCAN_BYTES = 1024 * 1024  # 1 MiB safety bound per source/SVG file

CODE_SCAN_EXTENSIONS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
    ".vue", ".svelte", ".html", ".htm", ".xhtml",
    ".css", ".scss", ".sass", ".less",
    ".ets", ".dart", ".py", ".xml",
}

MANIFEST_FILENAMES = {
    "package.json",
    "oh-package.json5",
    "pubspec.yaml",
    "build.gradle",
    "build.gradle.kts",
    "pyproject.toml",
}

# Built-in zero-cost offline registry of icon libraries
# tier: "permissive" | "attribution_or_mixed" | "brand_trademark" | "commercial_paid" | "aggregator"
ICON_PACKAGE_REGISTRY: dict[str, dict[str, Any]] = {
    "lucide": {"label": "Lucide Icons", "license": "ISC", "tier": "permissive"},
    "lucide-react": {"label": "Lucide React", "license": "ISC", "tier": "permissive"},
    "lucide-vue-next": {"label": "Lucide Vue", "license": "ISC", "tier": "permissive"},
    "lucide-svelte": {"label": "Lucide Svelte", "license": "ISC", "tier": "permissive"},
    "lucide-solid": {"label": "Lucide Solid", "license": "ISC", "tier": "permissive"},
    "@heroicons/react": {"label": "Heroicons React", "license": "MIT", "tier": "permissive"},
    "@heroicons/vue": {"label": "Heroicons Vue", "license": "MIT", "tier": "permissive"},
    "@tabler/icons": {"label": "Tabler Icons", "license": "MIT", "tier": "permissive"},
    "@tabler/icons-react": {"label": "Tabler Icons React", "license": "MIT", "tier": "permissive"},
    "@tabler/icons-vue": {"label": "Tabler Icons Vue", "license": "MIT", "tier": "permissive"},
    "@phosphor-icons/react": {"label": "Phosphor Icons React", "license": "MIT", "tier": "permissive"},
    "@phosphor-icons/vue": {"label": "Phosphor Icons Vue", "license": "MIT", "tier": "permissive"},
    "phosphor-react": {"label": "Phosphor Icons React", "license": "MIT", "tier": "permissive"},
    "remixicon": {"label": "Remix Icon", "license": "Apache-2.0", "tier": "permissive"},
    "@remixicon/react": {"label": "Remix Icon React", "license": "Apache-2.0", "tier": "permissive"},
    "@remixicon/vue": {"label": "Remix Icon Vue", "license": "Apache-2.0", "tier": "permissive"},
    "lucide_icons": {"label": "Lucide Icons (Flutter)", "license": "ISC", "tier": "permissive"},
    "lucide_icons_flutter": {"label": "Lucide Icons Flutter", "license": "ISC", "tier": "permissive"},
    "cupertino_icons": {
        "label": "Cupertino Icons (Flutter)",
        "license": "MIT",
        "tier": "permissive",
        "note": "Flutter 官方 Cupertino Icons 字体资产包采用 MIT 许可；若替换使用 Apple 官方 SF Symbols 须另行遵守 Apple 平台协议",
    },
    "font_awesome_flutter": {
        "label": "Font Awesome Flutter",
        "license": "MIT (Code) AND CC-BY-4.0 (Icons) AND OFL-1.1 (Fonts)",
        "tier": "attribution_or_mixed",
        "note": "Flutter 封装默认包含 Font Awesome Free 图标（CC-BY-4.0）与字体（OFL-1.1），商用须保留署名与许可声明；如导入 Pro 资产须商业席位",
    },
    "@icon-park/react": {"label": "ByteDance IconPark React", "license": "Apache-2.0", "tier": "permissive"},
    "@icon-park/vue": {"label": "ByteDance IconPark Vue", "license": "Apache-2.0", "tier": "permissive"},
    "@icon-park/vue-next": {"label": "ByteDance IconPark Vue3", "license": "Apache-2.0", "tier": "permissive"},
    "@icon-park/svg": {"label": "ByteDance IconPark SVG", "license": "Apache-2.0", "tier": "permissive"},
    "@ant-design/icons": {"label": "Ant Design Icons", "license": "MIT", "tier": "permissive"},
    "@ant-design/icons-vue": {"label": "Ant Design Icons Vue", "license": "MIT", "tier": "permissive"},
    "@element-plus/icons-vue": {"label": "Element Plus Icons", "license": "MIT", "tier": "permissive"},
    "bootstrap-icons": {"label": "Bootstrap Icons", "license": "MIT", "tier": "permissive"},
    "@mui/icons-material": {"label": "MUI Material Icons", "license": "Apache-2.0", "tier": "permissive"},
    "@mdi/js": {"label": "Material Design Icons (@mdi/js)", "license": "Apache-2.0", "tier": "permissive"},
    "@mdi/font": {"label": "Material Design Icons Font", "license": "Pictogrammers-Free / Apache-2.0", "tier": "attribution_or_mixed"},
    "feather-icons": {"label": "Feather Icons", "license": "MIT", "tier": "permissive"},
    "ionicons": {"label": "Ionicons", "license": "MIT", "tier": "permissive"},
    "androidx.compose.material:material-icons-core": {
        "label": "AndroidX Compose Material Icons Core",
        "license": "Apache-2.0",
        "tier": "permissive",
    },
    "androidx.compose.material:material-icons-extended": {
        "label": "AndroidX Compose Material Icons Extended",
        "license": "Apache-2.0",
        "tier": "permissive",
    },
    "com.mikepenz:google-material-typeface": {
        "label": "Android-Iconics Google Material Typeface",
        "license": "Apache-2.0",
        "tier": "permissive",
    },
    "com.mikepenz:community-material-typeface": {
        "label": "Android-Iconics Community Material Typeface",
        "license": "Apache-2.0",
        "tier": "permissive",
    },
    "com.mikepenz:fontawesome-typeface": {
        "label": "Android-Iconics Font Awesome Typeface",
        "license": "CC-BY-4.0 (Icons) AND OFL-1.1 (Fonts) AND Apache-2.0 (Code)",
        "tier": "attribution_or_mixed",
        "note": "包含 Font Awesome Free 图标（CC-BY-4.0）与字体（OFL-1.1），商用须保留版权署名与许可声明；若包含 Pro 资产须商业席位",
    },
    "@ohos/icons": {
        "label": "OpenHarmony / HarmonyOS Icons (@ohos/icons)",
        "license": "Apache-2.0",
        "tier": "permissive",
    },
    "@ohos/material-icons": {
        "label": "OpenHarmony Material Icons (@ohos/material-icons)",
        "license": "Apache-2.0",
        "tier": "permissive",
    },
    "@ohos/iconfont-pro": {
        "label": "HarmonyOS Iconfont Pro (@ohos/iconfont-pro)",
        "license": "Commercial Iconfont Pro License",
        "tier": "commercial_paid",
    },
    "lucide-icons": {"label": "Lucide Icons (lucide-icons)", "license": "ISC", "tier": "permissive"},
    "boxicons": {"label": "Boxicons", "license": "MIT / CC-BY-4.0 (Icons)", "tier": "attribution_or_mixed"},
    "react-icons": {
        "label": "react-icons (多套图标库聚合包)",
        "license": "MIT (wrapper) + per-collection licenses",
        "tier": "aggregator",
        "note": "react-icons 包装器为 MIT，但不同子路径图标集各自独立许可（如 fa=CC-BY-4.0，si=CC0+商标权），须按实际 import 子路径核对",
    },
    "@iconify/react": {"label": "Iconify React (多集合加载器)", "license": "MIT (runtime) + per-collection licenses", "tier": "aggregator"},
    "@iconify/vue": {"label": "Iconify Vue (多集合加载器)", "license": "MIT (runtime) + per-collection licenses", "tier": "aggregator"},
    "@iconify/svelte": {"label": "Iconify Svelte (多集合加载器)", "license": "MIT (runtime) + per-collection licenses", "tier": "aggregator"},
    "@iconify/json": {"label": "Iconify JSON Collections", "license": "Mixed per collection", "tier": "aggregator"},
    "@fortawesome/fontawesome-free": {
        "label": "Font Awesome Free",
        "license": "CC-BY-4.0 (Icons) AND OFL-1.1 (Fonts) AND MIT (Code)",
        "tier": "attribution_or_mixed",
        "note": "Font Awesome Free 图标采用 CC-BY-4.0，商用须保留署名与许可声明",
    },
    "@fortawesome/free-solid-svg-icons": {
        "label": "Font Awesome Free Solid",
        "license": "CC-BY-4.0 (Icons) AND MIT (Code)",
        "tier": "attribution_or_mixed",
        "note": "图标采用 CC-BY-4.0，商业使用须保留版权署名",
    },
    "@fortawesome/free-regular-svg-icons": {
        "label": "Font Awesome Free Regular",
        "license": "CC-BY-4.0 (Icons) AND MIT (Code)",
        "tier": "attribution_or_mixed",
        "note": "图标采用 CC-BY-4.0，商业使用须保留版权署名",
    },
    "@fortawesome/free-brands-svg-icons": {
        "label": "Font Awesome Free Brands",
        "license": "CC-BY-4.0 (Icons) + Third-Party Trademarks",
        "tier": "brand_trademark",
        "note": "包含第三方品牌 Logo，除 CC-BY-4.0 署名外，还须遵守各品牌商标使用规范",
    },
    "simple-icons": {
        "label": "Simple Icons (第三方品牌 SVG 集合)",
        "license": "CC0-1.0 (SVG) + Third-Party Trademarks",
        "tier": "brand_trademark",
        "note": "图形虽为 CC0-1.0，但所有品牌标志均受各自权利人注册商标专用权保护，不得产生官方背书或混淆性商业使用",
    },
    "fontawesome-pro": {
        "label": "Font Awesome Pro (商业付费库)",
        "license": "Font Awesome Pro Commercial License",
        "tier": "commercial_paid",
        "note": "商业付费图标库，须持有有效商业席位订阅并在授权台账归档凭证",
    },
    "@fortawesome/fontawesome-pro": {
        "label": "Font Awesome Pro (商业付费库)",
        "license": "Font Awesome Pro Commercial License",
        "tier": "commercial_paid",
        "note": "商业付费图标库，须持有有效商业席位订阅并在授权台账归档凭证",
    },
}

COMMERCIAL_PACKAGE_PREFIXES: tuple[tuple[str, dict[str, Any]], ...] = (
    (
        "@fortawesome/pro-",
        {
            "label": "Font Awesome Pro SVG Pack (商业付费库)",
            "license": "Font Awesome Pro Commercial License",
            "tier": "commercial_paid",
            "note": "Font Awesome Pro 付费包，无有效商业席位授权严禁用于商业发布或对外分发",
        },
    ),
    (
        "@fortawesome/sharp-",
        {
            "label": "Font Awesome Sharp Pro Pack (商业付费库)",
            "license": "Font Awesome Pro Commercial License",
            "tier": "commercial_paid",
            "note": "Font Awesome Sharp 属于 Pro 商业付费图标集，须核验商业席位凭证",
        },
    ),
)

REACT_ICONS_SUBPACKS: dict[str, dict[str, Any]] = {
    "lu": {"label": "react-icons/lu (Lucide)", "license": "ISC", "tier": "permissive"},
    "hi": {"label": "react-icons/hi (Heroicons)", "license": "MIT", "tier": "permissive"},
    "hi2": {"label": "react-icons/hi2 (Heroicons v2)", "license": "MIT", "tier": "permissive"},
    "tb": {"label": "react-icons/tb (Tabler)", "license": "MIT", "tier": "permissive"},
    "ri": {"label": "react-icons/ri (Remix Icon)", "license": "Apache-2.0", "tier": "permissive"},
    "md": {"label": "react-icons/md (Material Design)", "license": "Apache-2.0", "tier": "permissive"},
    "bs": {"label": "react-icons/bs (Bootstrap Icons)", "license": "MIT", "tier": "permissive"},
    "fi": {"label": "react-icons/fi (Feather)", "license": "MIT", "tier": "permissive"},
    "ai": {"label": "react-icons/ai (Ant Design)", "license": "MIT", "tier": "permissive"},
    "pi": {"label": "react-icons/pi (Phosphor)", "license": "MIT", "tier": "permissive"},
    "io": {"label": "react-icons/io (Ionicons)", "license": "MIT", "tier": "permissive"},
    "io5": {"label": "react-icons/io5 (Ionicons v5)", "license": "MIT", "tier": "permissive"},
    "fa": {"label": "react-icons/fa (Font Awesome 5 Free)", "license": "CC-BY-4.0", "tier": "attribution_or_mixed"},
    "fa6": {"label": "react-icons/fa6 (Font Awesome 6 Free)", "license": "CC-BY-4.0", "tier": "attribution_or_mixed"},
    "bi": {"label": "react-icons/bi (Boxicons)", "license": "CC-BY-4.0", "tier": "attribution_or_mixed"},
    "si": {"label": "react-icons/si (Simple Icons 品牌图标)", "license": "CC0-1.0 + Third-Party Trademarks", "tier": "brand_trademark"},
}

ICONIFY_COLLECTION_REGISTRY: dict[str, dict[str, Any]] = {
    "lucide": {"label": "Iconify lucide", "license": "ISC", "tier": "permissive"},
    "heroicons": {"label": "Iconify heroicons", "license": "MIT", "tier": "permissive"},
    "tabler": {"label": "Iconify tabler", "license": "MIT", "tier": "permissive"},
    "ri": {"label": "Iconify remix-icon", "license": "Apache-2.0", "tier": "permissive"},
    "ph": {"label": "Iconify phosphor", "license": "MIT", "tier": "permissive"},
    "ep": {"label": "Iconify element-plus", "license": "MIT", "tier": "permissive"},
    "ant-design": {"label": "Iconify ant-design", "license": "MIT", "tier": "permissive"},
    "mdi": {"label": "Iconify Material Design Icons", "license": "Apache-2.0", "tier": "permissive"},
    "material-symbols": {"label": "Iconify Material Symbols", "license": "Apache-2.0", "tier": "permissive"},
    "ic": {"label": "Iconify Google Material Icons", "license": "Apache-2.0", "tier": "permissive"},
    "bi": {"label": "Iconify Bootstrap Icons", "license": "MIT", "tier": "permissive"},
    "icon-park": {"label": "Iconify IconPark", "license": "Apache-2.0", "tier": "permissive"},
    "icon-park-outline": {"label": "Iconify IconPark Outline", "license": "Apache-2.0", "tier": "permissive"},
    "fa6-solid": {"label": "Iconify Font Awesome 6 Solid", "license": "CC-BY-4.0", "tier": "attribution_or_mixed"},
    "fa6-regular": {"label": "Iconify Font Awesome 6 Regular", "license": "CC-BY-4.0", "tier": "attribution_or_mixed"},
    "fa-solid": {"label": "Iconify Font Awesome 5 Solid", "license": "CC-BY-4.0", "tier": "attribution_or_mixed"},
    "fa6-brands": {"label": "Iconify Font Awesome 6 Brands", "license": "CC-BY-4.0 + Trademarks", "tier": "brand_trademark"},
    "fa-brands": {"label": "Iconify Font Awesome 5 Brands", "license": "CC-BY-4.0 + Trademarks", "tier": "brand_trademark"},
    "simple-icons": {"label": "Iconify Simple Icons", "license": "CC0-1.0 + Trademarks", "tier": "brand_trademark"},
    "logos": {"label": "Iconify SVG Logos", "license": "CC0-1.0 + Trademarks", "tier": "brand_trademark"},
    "cib": {"label": "Iconify CoreUI Brands", "license": "CC0-1.0 + Trademarks", "tier": "brand_trademark"},
    "bxl": {"label": "Iconify Boxicons Logos", "license": "CC-BY-4.0 + Trademarks", "tier": "brand_trademark"},
}

BRAND_TRADEMARK_KEYWORDS: frozenset[str] = frozenset({
    "wechat", "weixin", "alipay", "taobao", "tmall", "douyin", "tiktok",
    "weibo", "bilibili", "xiaohongshu", "baidu", "jd", "qq", "dingtalk", "feishu",
    "apple", "google", "github", "gitlab", "microsoft", "windows", "android",
    "openai", "chatgpt", "claude", "anthropic", "meta", "facebook", "instagram",
    "twitter", "youtube", "linkedin", "whatsapp", "telegram", "discord", "slack",
    "figma", "adobe", "visa", "mastercard", "paypal", "stripe", "amazon", "aws",
    "huawei", "harmonyos", "xiaomi", "bytedance", "tencent", "alibaba",
    "nike", "adidas", "puma", "mercedes", "benz", "mercedes-benz", "bmw", "audi",
    "tesla", "toyota", "honda", "hdmi", "usb", "bluetooth", "wikimedia", "wikipedia",
    "python", "react", "docker", "kubernetes", "linux", "ubuntu", "spotify", "netflix",
    "disney", "starbucks", "mcdonalds", "cocacola", "coca-cola", "pepsi", "sony",
    "samsung", "nintendo", "playstation", "xbox", "intel", "amd", "nvidia", "qualcomm",
    "oracle", "ibm", "cisco", "sap", "salesforce", "shopify", "uber", "airbnb", "reddit",
    "pinterest", "snapchat", "twitch", "steam", "chrome", "firefox", "safari", "edge",
    "cloudflare", "vercel", "supabase", "meituan", "pinduoduo", "kuaishou", "zhihu",
    "netease", "sina", "sohu", "unionpay", "didi", "oppo", "vivo", "honor", "lenovo",
    "dji", "byd", "nio", "geely",
    # Major global tech / commerce / fintech / developer brands
    "ebay", "notion", "zoom", "binance", "coinbase", "dropbox", "jetbrains",
    "mongodb", "signal", "wordpress", "canva", "databricks", "digitalocean",
    "duckduckgo", "atlassian", "coursera", "etsy", "epicgames", "hashicorp",
    "postgresql", "mysql", "sqlite", "grafana", "prometheus", "terraform",
    "ansible", "jenkins", "bitbucket", "jira", "confluence", "trello", "miro",
    "webflow", "squarespace", "mailchimp", "hubspot", "zendesk", "twilio",
    "sendgrid", "algolia", "auth0", "datadog", "sentry", "snowflake",
    "patreon", "kickstarter", "behance", "dribbble", "shutterstock", "gettyimages",
    "blender", "roblox", "minecraft", "ubisoft", "blizzard", "riotgames", "capcom",
    "logitech", "corsair", "fujifilm", "leica", "philips", "siemens", "panasonic",
    "toshiba", "epson", "seagate", "kingston", "tsmc", "broadcom",
    "mastodon", "bluesky", "substack", "kakaotalk", "webex", "skype",
})
_AMBIGUOUS_BRAND_WORDS = {
    "chrome", "edge", "honor", "notion", "python", "react", "safari",
    "signal", "steam", "twitch", "zoom",
}
_BRAND_CONTEXT_WORDS = {"brand", "brands", "browser", "language", "logo", "microsoft"}
_ICON_NAME_MARKERS = {"ic", "icon", "ico", "svg"}

# Regexes for static icon references in code / HTML / CSS
ALICDN_ICONFONT_RE = re.compile(
    r"(?:https?:)?//at\.alicdn\.com/t/(?:c/)?font_[A-Za-z0-9_]+\.[A-Za-z0-9]+|iconfont\.cn",
    re.IGNORECASE,
)
FA_KIT_CDN_RE = re.compile(
    r"(?:https?:)?//(?:kit|use)\.fontawesome\.com/[^\s\"'<>)]+",
    re.IGNORECASE,
)
FLATICON_CDN_RE = re.compile(
    r"(?:https?:)?//(?:cdn-icons-png\.|www\.)?flaticon\.com/[^\s\"'<>)]+",
    re.IGNORECASE,
)
NOUN_PROJECT_RE = re.compile(
    r"(?:https?:)?//(?:static\.|www\.)?thenounproject\.com/[^\s\"'<>)]+",
    re.IGNORECASE,
)
GOOGLE_MATERIAL_CDN_RE = re.compile(
    r"(?:https?:)?//fonts\.googleapis\.com/(?:icon|css2?\?[^\s\"'<>)]*Material\+(?:Icons|Symbols))[^\s\"'<>)]*",
    re.IGNORECASE,
)
IMPORT_FROM_RE = re.compile(
    r"""(?:import\s+(?:[\s\S]{0,160}?\s+from\s+)?|require\s*\(\s*)["']([^"'\n]+)["']""",
)
# Match ONLY complete static Iconify attributes (single/multiline braced JSX strings, static template literals, or quoted props).
# Rejects dynamic expressions like icon={"custom:foo" + suffix}, multiline JS concat, or template interpolations `${...}`.
ICONIFY_BRACED_RE = re.compile(
    r"""\bicon\s*=\s*\{\s*(?:(["'])([a-z0-9][a-z0-9-]{0,24}):([a-z0-9][a-z0-9_-]{0,60})\1|`([a-z0-9][a-z0-9-]{0,24}):([a-z0-9][a-z0-9_-]{0,60})`)\s*\}""",
    re.IGNORECASE,
)
ICONIFY_QUOTED_RE = re.compile(
    r"""(?:\bicon\s*([:=])\s*|Icon\s+icon(=))(?:(["'])([a-z0-9][a-z0-9-]{0,24}):([a-z0-9][a-z0-9_-]{0,60})\3|`([a-z0-9][a-z0-9-]{0,24}):([a-z0-9][a-z0-9_-]{0,60})`)""",
    re.IGNORECASE,
)
_URI_SCHEME_EXCLUSIONS: frozenset[str] = frozenset({
    # Standard IANA web, network, messaging, media, and document URI schemes
    "http", "https", "ftp", "ftps", "sftp", "tftp", "file", "data", "blob",
    "mailto", "tel", "sms", "smsto", "mms", "mmsto", "fax", "callto",
    "geo", "maps", "webcal", "webcals", "caldav", "carddav", "dav",
    "ws", "wss", "rtsp", "rtsps", "rtspu", "rtmp", "rtmps", "rtp",
    "sip", "sips", "xmpp", "irc", "ircs", "irc6", "news", "nntp",
    "imap", "imaps", "pop", "pops", "smtp", "smtps", "ldap", "ldaps",
    "dns", "dhcp", "snmp", "stun", "stuns", "turn", "turns",
    "ssh", "telnet", "vnc", "rdp", "smb", "nfs", "afp", "rsync",
    "git", "svn", "hg", "cvs", "ed2k", "magnet", "torrent", "ipfs", "ipns",
    "urn", "uri", "url", "uuid", "oid", "doi", "isbn", "issn", "tag", "cid", "mid",
    "about", "javascript", "vbscript", "view-source", "chrome", "chrome-extension",
    "edge", "moz-extension", "safari-extension", "vscode", "vscode-insiders",
    "feed", "finger", "gopher", "dict", "whois", "ipp", "ipps", "h323", "aaa", "aaas",
    # Payment & cryptocurrency URI schemes
    "bitcoin", "bitcoincash", "ethereum", "litecoin", "dogecoin", "monero",
    "solana", "lightning", "payto", "upi",
    # Cloud, storage, database, and message broker URI schemes
    "s3", "gs", "gcs", "az", "abfs", "abfss", "wasb", "wasbs", "hdfs", "dbfs",
    "jdbc", "odbc", "mongodb", "postgres", "postgresql",
    "mysql", "mariadb", "sqlite", "redis", "rediss", "memcached",
    "amqp", "amqps", "mqtt", "mqtts", "kafka", "nats", "pulsar",
    # App deep-link schemes
    "weixin", "wechat", "alipays", "alipay", "taobao", "tmall", "snssdk",
    "intent", "android-app", "market", "itms", "itms-apps", "itms-services",
    "facetime", "facetime-audio", "skype", "zoommtg", "zoomus", "msteams",
    "slack", "discord", "tg", "telegram", "whatsapp", "signal", "viber", "line",
    "matrix", "nostr", "acct", "coap", "coaps",
    "spotify", "steam", "epic", "figma", "notion", "obsidian", "raycast",
})


_JS_LINE_TERMINATORS: frozenset[str] = frozenset("\r\n\u2028\u2029")
_JS_WHITESPACE: frozenset[str] = frozenset(" \t\v\f\r\n\u00a0\u2028\u2029\ufeff")
_JS_EXPR_START_KEYWORDS: frozenset[str] = frozenset({
    "return", "yield", "await", "throw", "case", "default", "else", "do",
    "of", "in", "typeof", "void", "delete", "new", "export",
})
_HTML_VOID_TAGS: frozenset[str] = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
})
_HTML_RAW_TEXT_TAGS: frozenset[str] = frozenset({"style", "textarea", "title", "xmp"})
_JS_CONTROL_PAREN_KEYWORDS: frozenset[str] = frozenset({"if", "while", "for", "with"})
# HTML5 tokenizer closes </script> on whitespace, '/', or '>' immediately after '</script'
_SCRIPT_END_RE = re.compile(r"</script(?=$|[\t\n\f\r />])[^>]*>", re.IGNORECASE)
_TAG_OPEN_RE = re.compile(r"<([A-Za-z][A-Za-z0-9_.:-]*)(?=[\s/>]|$)")
_TS_GENERIC_EXTENDS_RE = re.compile(r"<\s*[A-Za-z_][A-Za-z0-9_]*\s+extends\b")
_ATTR_NAME_RE = re.compile(r"[A-Za-z_@:$][A-Za-z0-9_.:-]*")
# HTML5 tokenizer §13.2.5.38: unquoted attribute values run until whitespace or '>' (stop before '/>' for self-closing tags)
_HTML_UNQUOTED_ATTR_RE = re.compile(r"(?:[^\s>/]|/(?!>))+")
_JS_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_STATIC_ICONIFY_BODY_RE = re.compile(r"^([a-z0-9][a-z0-9-]{0,24}):([a-z0-9][a-z0-9_-]{0,60})$", re.IGNORECASE)


def _skip_ws_and_comments(text: str, i: int, *, allow_html_comments: bool = True) -> tuple[int, bool]:
    """Advance past JS/JSX whitespace and comments (//, /*...*/, and Annex B classic-script <!-- / -->)."""
    n = len(text)
    crossed_newline = False
    at_line_start = i == 0 or text[i - 1] in _JS_LINE_TERMINATORS
    while i < n:
        ch = text[i]
        if ch in _JS_WHITESPACE:
            if ch in _JS_LINE_TERMINATORS:
                crossed_newline = True
                at_line_start = True
            i += 1
            continue
        if (
            text.startswith("//", i)
            or (allow_html_comments and text.startswith("<!--", i))
            or (allow_html_comments and at_line_start and text.startswith("-->", i))
        ):
            step = 4 if text.startswith("<!--", i) else (3 if text.startswith("-->", i) else 2)
            j = i + step
            while j < n and text[j] not in _JS_LINE_TERMINATORS:
                j += 1
            if j >= n:
                return n, crossed_newline
            crossed_newline = True
            at_line_start = True
            if text[j] == "\r" and j + 1 < n and text[j + 1] == "\n":
                i = j + 2
            else:
                i = j + 1
            continue
        if text.startswith("/*", i):
            close = text.find("*/", i + 2)
            if close == -1:
                return n, crossed_newline
            if any(lt in text[i:close] for lt in _JS_LINE_TERMINATORS):
                crossed_newline = True
                at_line_start = True
            i = close + 2
            continue
        break
    return i, crossed_newline


def _skip_regex_literal(text: str, i: int) -> int:
    """Skip a JS regular-expression literal /pattern/flags starting at i."""
    n = len(text)
    j = i + 1
    in_class = False
    while j < n:
        ch = text[j]
        if ch == "\\" and j + 1 < n:
            if text[j + 1] in _JS_LINE_TERMINATORS:
                return i + 1
            j += 2
            continue
        if ch in _JS_LINE_TERMINATORS:
            return i + 1
        if ch == "[":
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        elif ch == "/" and not in_class:
            j += 1
            while j < n and text[j].isalpha():
                j += 1
            return j
        j += 1
    return i + 1


def _read_quoted_literal(text: str, i: int, *, allow_multiline: bool = False) -> tuple[str | None, int]:
    """Read a single/double-quoted string (multiline-capable for HTML/JSX attributes) or static template literal."""
    n = len(text)
    if i >= n or text[i] not in ('"', "'", "`"):
        return None, i
    quote = text[i]
    j = i + 1
    chars: list[str] = []
    while j < n:
        ch = text[j]
        if not allow_multiline and ch == "\\" and j + 1 < n:
            chars.append(text[j + 1])
            j += 2
            continue
        if quote == "`" and text.startswith("${", j):
            # Dynamic template interpolation: NOT a static literal!
            return None, i
        if ch == quote:
            return "".join(chars), j + 1
        if quote != "`" and not allow_multiline and ch in _JS_LINE_TERMINATORS:
            return None, j
        chars.append(ch)
        j += 1
    return None, n


def _parse_static_iconify_literal(text: str, i: int, *, allow_multiline: bool = False) -> tuple[str, str, int] | None:
    """Parse a static quoted/backtick Iconify ID literal at i -> (prefix, icon_name, end_pos) or None."""
    val, end_pos = _read_quoted_literal(text, i, allow_multiline=allow_multiline)
    if val is None:
        return None
    m = _STATIC_ICONIFY_BODY_RE.fullmatch(val)
    if not m:
        return None
    return m.group(1).lower(), m.group(2).lower(), end_pos


def _is_static_js_terminator(text: str, end_pos: int) -> bool:
    """Pure JS/TS expression terminator check: rejects +, ., ?, <, >, ==, ||, &&, ??, /, [, (, etc."""
    j, crossed_nl = _skip_ws_and_comments(text, end_pos, allow_html_comments=True)
    if j >= len(text):
        return True
    rest = text[j:]
    if rest.startswith((
        "+", ".", "?", "||", "&&", "??", "===", "!==", "==", "!=",
        "<=", ">=", "<", ">", "[", "(", "`", "*", "/", "%", "^", "~", "|", "&", "-",
    )):
        return False
    if re.match(r"^(?:in|instanceof)\b", rest):
        return False
    if rest[0] in ",;})]":
        return True
    if crossed_nl and re.match(r"^(?:[A-Za-z_$]|</?)", rest):
        return True
    return False


def _is_static_iconify_terminator(
    raw_text: str,
    end_pos: int,
    op: str,
    *,
    is_backtick: bool,
    match_start: int | None = None,
) -> bool:
    """Compatibility helper delegating JS expression boundary checks to _is_static_js_terminator."""
    _ = (op, is_backtick, match_start)
    return _is_static_js_terminator(raw_text, end_pos)


def _collect_static_iconify_references(raw_text: str, *, is_markup_root: bool = False) -> list[tuple[int, str, str, str]]:
    """Forward lexical JS/JSX/HTML scanner handling comments (incl. Annex B), regexes (incl. after if/while/for), raw-text <style>/<script>, multiline attrs, and template ${...}."""
    results: list[tuple[int, str, str, str]] = []
    n = len(raw_text)
    i = 0

    def _new_js_frame(mode_name: str, **extra: Any) -> dict[str, Any]:
        return {
            "mode": mode_name,
            "prev": "expr_start",
            "last_ident": "",
            "after_dot": False,
            "paren_stack": [],
            **extra,
        }

    stack: list[dict[str, Any]] = [
        {"mode": "jsx_children", "root": True} if is_markup_root else _new_js_frame("js")
    ]
    js_modes = {"js", "js_brace", "tpl_brace"}

    def _skip_tag_ws(pos: int) -> int:
        # In HTML markup, tags NEVER have JS // or /* comments (unquoted href=//cdn... or data=/* are valid HTML5 values!)
        if is_markup_root:
            while pos < n and raw_text[pos] in _JS_WHITESPACE:
                pos += 1
            return pos
        next_pos, _ = _skip_ws_and_comments(raw_text, pos, allow_html_comments=False)
        return next_pos

    def _collect_data_icon(frame: dict[str, Any]) -> None:
        if frame.get("iconify_class") or str(frame.get("tag")).lower() == "iconify-icon":
            results.extend(frame.get("data_icon_hits", []))
        else:
            for hit in frame.get("data_icon_hits", []):
                if hit[1] in ICONIFY_COLLECTION_REGISTRY:
                    results.append(hit)

    while i < n:
        frame = stack[-1]
        mode = frame["mode"]

        if mode == "raw_text":
            end_re = frame["end_re"]
            m_end = end_re.search(raw_text, i)
            stack.pop()
            i = m_end.end() if m_end else n
            continue

        if mode == "template_body":
            ch = raw_text[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "`":
                stack.pop()
                i += 1
                if stack and stack[-1]["mode"] in js_modes:
                    stack[-1]["prev"] = "value"
                    stack[-1]["last_ident"] = ""
                continue
            if raw_text.startswith("${", i):
                stack.append(_new_js_frame("tpl_brace", depth=1))
                i += 2
                continue
            i += 1
            continue

        if mode == "open_tag":
            i = _skip_tag_ws(i)
            if i >= n:
                break
            if raw_text.startswith("/>", i):
                _collect_data_icon(frame)
                stack.pop()
                i += 2
                if stack and stack[-1]["mode"] in js_modes:
                    stack[-1]["prev"] = "value"
                    stack[-1]["last_ident"] = ""
                continue
            if raw_text[i] == ">":
                tag_name = str(frame.get("tag") or "").lower()
                _collect_data_icon(frame)
                stack.pop()
                i += 1
                if tag_name == "script":
                    # Establish HTML5 </script> boundary BEFORE scanning JS contents (handles // comment </script>!)
                    m_end = _SCRIPT_END_RE.search(raw_text, i)
                    script_end = m_end.start() if m_end else n
                    if script_end > i:
                        for sub_pos, sub_p, sub_n, sub_sn in _collect_static_iconify_references(
                            raw_text[i:script_end], is_markup_root=False
                        ):
                            results.append((i + sub_pos, sub_p, sub_n, sub_sn))
                    i = m_end.end() if m_end else n
                elif tag_name in _HTML_RAW_TEXT_TAGS:
                    stack.append({
                        "mode": "raw_text",
                        "end_re": re.compile(rf"</{re.escape(tag_name)}(?=$|[\t\n\f\r />])[^>]*>", re.IGNORECASE),
                    })
                elif tag_name not in _HTML_VOID_TAGS:
                    stack.append({"mode": "jsx_children", "tag": tag_name, "root": False})
                elif stack and stack[-1]["mode"] in js_modes:
                    stack[-1]["prev"] = "value"
                    stack[-1]["last_ident"] = ""
                continue
            if raw_text[i] == "{":
                stack.append(_new_js_frame("js_brace", depth=1))
                i += 1
                continue
            m_attr = _ATTR_NAME_RE.match(raw_text, i)
            if m_attr:
                attr_start = i
                attr_name = m_attr.group(0).lower()
                i = m_attr.end()
                j = _skip_tag_ws(i)
                if j < n and raw_text[j] == "=":
                    v_pos = _skip_tag_ws(j + 1)
                    if v_pos >= n:
                        i = n
                        break
                    if attr_name in {"icon", "data-icon"}:
                        hits = results if attr_name == "icon" else frame.setdefault("data_icon_hits", [])
                        if raw_text[v_pos] in ('"', "'"):
                            parsed = _parse_static_iconify_literal(raw_text, v_pos, allow_multiline=True)
                            if parsed is not None:
                                p, name, lit_end = parsed
                                hits.append((attr_start, p, name, raw_text[attr_start:lit_end]))
                                i = lit_end
                            else:
                                _, i = _read_quoted_literal(raw_text, v_pos, allow_multiline=True)
                            continue
                        if raw_text[v_pos] == "{":
                            inner_pos, _ = _skip_ws_and_comments(raw_text, v_pos + 1, allow_html_comments=True)
                            parsed = _parse_static_iconify_literal(raw_text, inner_pos)
                            if parsed is not None:
                                p, name, lit_end = parsed
                                after_lit, _ = _skip_ws_and_comments(raw_text, lit_end, allow_html_comments=True)
                                if after_lit < n and raw_text[after_lit] == "}":
                                    hits.append((attr_start, p, name, raw_text[attr_start : after_lit + 1]))
                                    i = after_lit + 1
                                    continue
                            stack.append(_new_js_frame("js_brace", depth=1))
                            i = v_pos + 1
                            continue
                        # Valid HTML5 unquoted attribute value (e.g. <iconify-icon icon=mdi:home>)
                        m_unq = _HTML_UNQUOTED_ATTR_RE.match(raw_text, v_pos)
                        if m_unq:
                            m_body = _STATIC_ICONIFY_BODY_RE.fullmatch(m_unq.group(0))
                            if m_body:
                                hits.append((
                                    attr_start,
                                    m_body.group(1).lower(),
                                    m_body.group(2).lower(),
                                    raw_text[attr_start : m_unq.end()],
                                ))
                            i = m_unq.end()
                            continue
                    # Non-icon attribute value (multiline-safe for HTML/JSX quotes and HTML5 unquoted values!)
                    if raw_text[v_pos] in ('"', "'"):
                        value, i = _read_quoted_literal(raw_text, v_pos, allow_multiline=True)
                        if attr_name in {"class", "classname"} and value:
                            frame["iconify_class"] = bool({"iconify", "iconify-inline"}.intersection(value.split()))
                        continue
                    if raw_text[v_pos] == "{":
                        stack.append(_new_js_frame("js_brace", depth=1))
                        i = v_pos + 1
                        continue
                    m_unq_other = _HTML_UNQUOTED_ATTR_RE.match(raw_text, v_pos)
                    if m_unq_other:
                        if attr_name == "class" and m_unq_other.group(0) in {"iconify", "iconify-inline"}:
                            frame["iconify_class"] = True
                        i = m_unq_other.end()
                        continue
                    i = v_pos
                else:
                    i = j
                continue
            i += 1
            continue

        if mode == "jsx_children":
            if raw_text.startswith("<!--", i):
                end_c = raw_text.find("-->", i + 4)
                i = n if end_c == -1 else end_c + 3
                continue
            if raw_text.startswith("</>", i):
                i += 3
                if not frame.get("root") and len(stack) > 1:
                    stack.pop()
                    if stack[-1]["mode"] in js_modes:
                        stack[-1]["prev"] = "value"
                        stack[-1]["last_ident"] = ""
                continue
            if raw_text.startswith("</", i):
                gt = raw_text.find(">", i + 2)
                i = n if gt == -1 else gt + 1
                if not frame.get("root") and len(stack) > 1:
                    stack.pop()
                    if stack[-1]["mode"] in js_modes:
                        stack[-1]["prev"] = "value"
                        stack[-1]["last_ident"] = ""
                continue
            if raw_text.startswith("<>", i):
                stack.append({"mode": "jsx_children", "tag": "", "root": False})
                i += 2
                continue
            if raw_text[i] == "<":
                m_tag = _TAG_OPEN_RE.match(raw_text, i)
                if m_tag:
                    stack.append({"mode": "open_tag", "tag": m_tag.group(1)})
                    i = m_tag.end()
                    continue
                i += 1
                continue
            if raw_text[i] == "{" and not is_markup_root:
                stack.append(_new_js_frame("js_brace", depth=1))
                i += 1
                continue
            i += 1
            continue

        # JS / TS / js_brace / tpl_brace mode
        new_i, _ = _skip_ws_and_comments(raw_text, i, allow_html_comments=True)
        if new_i != i:
            i = new_i
            continue

        ch = raw_text[i]
        if ch in ('"', "'"):
            _, i = _read_quoted_literal(raw_text, i)
            frame["prev"] = "value"
            frame["last_ident"] = ""
            frame["after_dot"] = False
            continue
        if ch == "`":
            stack.append({"mode": "template_body"})
            frame["last_ident"] = ""
            frame["after_dot"] = False
            i += 1
            continue
        if ch == "/" and frame.get("prev") == "expr_start" and not raw_text.startswith(("//", "/*"), i):
            next_re = _skip_regex_literal(raw_text, i)
            if next_re > i + 1:
                i = next_re
                frame["prev"] = "value"
                frame["last_ident"] = ""
                frame["after_dot"] = False
                continue
        if ch == "{":
            if mode in {"js_brace", "tpl_brace"}:
                frame["depth"] += 1
            frame["prev"] = "expr_start"
            frame["last_ident"] = ""
            frame["after_dot"] = False
            i += 1
            continue
        if ch == "}":
            if mode in {"js_brace", "tpl_brace"}:
                frame["depth"] -= 1
                if frame["depth"] == 0:
                    stack.pop()
                    i += 1
                    continue
            frame["prev"] = "expr_start"
            frame["last_ident"] = ""
            frame["after_dot"] = False
            i += 1
            continue

        if ch == "<" and frame.get("prev") == "expr_start":
            if raw_text.startswith("<>", i):
                stack.append({"mode": "jsx_children", "tag": "", "root": False})
                frame["last_ident"] = ""
                frame["after_dot"] = False
                i += 2
                continue
            m_tag = _TAG_OPEN_RE.match(raw_text, i)
            if m_tag and not _TS_GENERIC_EXTENDS_RE.match(raw_text, i):
                stack.append({"mode": "open_tag", "tag": m_tag.group(1)})
                frame["last_ident"] = ""
                frame["after_dot"] = False
                i = m_tag.end()
                continue

        m_id = _JS_IDENT_RE.match(raw_text, i)
        if m_id:
            ident_start = i
            ident = m_id.group(0)
            i = m_id.end()
            was_after_dot = bool(frame.get("after_dot"))
            frame["after_dot"] = False
            if ident.lower() == "icon":
                op_pos, _ = _skip_ws_and_comments(raw_text, i, allow_html_comments=True)
                if op_pos < n and (
                    raw_text[op_pos] == ":"
                    or (raw_text[op_pos] == "=" and not raw_text.startswith(("==", "=>"), op_pos))
                ):
                    val_pos, _ = _skip_ws_and_comments(raw_text, op_pos + 1, allow_html_comments=True)
                    parsed = _parse_static_iconify_literal(raw_text, val_pos)
                    if parsed is not None:
                        p, name, lit_end = parsed
                        if _is_static_js_terminator(raw_text, lit_end):
                            results.append((ident_start, p, name, raw_text[ident_start:lit_end]))
                        i = lit_end
                        frame["prev"] = "value"
                        frame["last_ident"] = ""
                        continue
            # Member names after '.' or '?.' (e.g. obj.if(1)) are property identifiers, NEVER control keywords!
            frame["last_ident"] = "" if was_after_dot else ident
            frame["prev"] = (
                "value"
                if was_after_dot
                else ("expr_start" if ident in _JS_EXPR_START_KEYWORDS else "value")
            )
            continue

        if raw_text.startswith("...", i):
            frame["prev"] = "expr_start"
            frame["last_ident"] = ""
            frame["after_dot"] = False
            i += 3
            continue
        if raw_text.startswith("?.", i):
            frame["prev"] = "value"
            frame["last_ident"] = ""
            frame["after_dot"] = True
            i += 2
            continue
        if ch == ".":
            if i + 1 < n and raw_text[i + 1].isdigit():
                i += 1
                while i < n and (raw_text[i].isalnum() or raw_text[i] == "_"):
                    i += 1
                frame["prev"] = "value"
                frame["last_ident"] = ""
                frame["after_dot"] = False
            else:
                frame["prev"] = "value"
                frame["last_ident"] = ""
                frame["after_dot"] = True
                i += 1
            continue
        if raw_text.startswith(("===", "!==", "=>", "&&", "||", "??", "==", "!=", "<=", ">="), i):
            step = 3 if raw_text.startswith(("===", "!=="), i) else 2
            frame["prev"] = "expr_start"
            frame["last_ident"] = ""
            frame["after_dot"] = False
            i += step
            continue
        if raw_text.startswith(("++", "--"), i):
            frame["last_ident"] = ""
            frame["after_dot"] = False
            i += 2
            continue
        if ch == "(":
            frame["paren_stack"].append(frame.get("last_ident") in _JS_CONTROL_PAREN_KEYWORDS)
            frame["prev"] = "expr_start"
            frame["last_ident"] = ""
            frame["after_dot"] = False
            i += 1
            continue
        if ch == ")":
            was_ctrl = frame["paren_stack"].pop() if frame["paren_stack"] else False
            frame["prev"] = "expr_start" if was_ctrl else "value"
            frame["last_ident"] = ""
            frame["after_dot"] = False
            i += 1
            continue
        if ch == "]":
            frame["prev"] = "value"
            frame["last_ident"] = ""
            frame["after_dot"] = False
            i += 1
            continue
        if ch in "[,;:?=+-*/%&|^~<>!":
            frame["prev"] = "expr_start"
            frame["last_ident"] = ""
            frame["after_dot"] = False
            i += 1
            continue
        if ch == "#":
            # ES2022 PrivateIdentifier (e.g. this.#if(1) / ...): following identifier is a private member name, NEVER a control keyword!
            frame["prev"] = "value"
            frame["last_ident"] = ""
            frame["after_dot"] = True
            i += 1
            continue
        if ch.isdigit():
            while i < n and (raw_text[i].isalnum() or raw_text[i] in "._"):
                i += 1
            frame["prev"] = "value"
            frame["last_ident"] = ""
            frame["after_dot"] = False
            continue
        frame["last_ident"] = ""
        frame["after_dot"] = False
        i += 1

    return results
ICONFONT_CLASS_RE = re.compile(r"""class(?:Name)?\s*=\s*["'][^"']*\biconfont\b[^"']*\bicon-([A-Za-z0-9_-]+)""", re.IGNORECASE)
FA_PRO_CLASS_RE = re.compile(
    r"""(?<![A-Za-z0-9_-])fa-(?:duotone|thin|light|sharp)(?![A-Za-z0-9_-])|(?<![A-Za-z0-9_-])fa[dlt]\s+fa-[a-z0-9-]+""",
    re.IGNORECASE,
)
FA_BRANDS_CLASS_RE = re.compile(r"""\bfa-brands\s+fa-([a-z0-9-]+)|\bfab\s+fa-([a-z0-9-]+)""", re.IGNORECASE)
FA_FREE_CLASS_RE = re.compile(r"""\bfa-(?:solid|regular)\s+fa-([a-z0-9-]+)|\bfas\s+fa-([a-z0-9-]+)|\bfar\s+fa-([a-z0-9-]+)""", re.IGNORECASE)
STATIC_ICON_PATH_RE = re.compile(
    r"""(?:src|href|url)\s*[=(]\s*["']?([^"'\s)>]*?(?:icons?/|ic_|icon[-_])[^"'\s)>]*\.(?:svg|ico|png|webp))["']?""",
    re.IGNORECASE,
)
ARKTS_ICON_RES_RE = re.compile(r"""\$r\(\s*["'](app\.media\.(?:ic_|icon_)[A-Za-z0-9_]+)["']\s*\)""")
SVG_FA_PRO_RE = re.compile(r"font\s*awesome\s*pro|fontawesome\.com/license/commercial", re.IGNORECASE)
SVG_FA_FREE_RE = re.compile(r"font\s*awesome\s*free|fontawesome\.com/license/free", re.IGNORECASE)
SVG_PLATFORM_RE = re.compile(r"(flaticon|thenounproject|iconfont\.cn|iconfinder|shutterstock|istockphoto|vcg\.com|nipic)", re.IGNORECASE)
SVG_LICENSE_COMMENT_RE = re.compile(
    r"(?:SPDX-License-Identifier|License)\s*[:=]\s*(.+?)(?=(?:\s*[;|]\s*(?:SPDX-License-Identifier|License)\s*[:=])|\s*(?:-->|\*/|[;|]|[\r\n<>\"'])|$)",
    re.IGNORECASE,
)
SVG_LICENSED_UNDER_COMMENT_RE = re.compile(
    r"\blicensed\s+under(?:\s+the)?\s+("
    r"MIT|Apache-2\.0|BSD-[23]-Clause|ISC|Unlicense|CC0-1\.0|"
    r"CC-BY(?:-NC)?(?:-SA|-ND)?-\d\.\d|"
    r"(?:A|L)?GPL-\d\.\d(?:-only|-or-later)?|MPL-2\.0|BUSL-1\.1|SUL-1\.0"
    r")\b",
    re.IGNORECASE,
)
_SVG_CDATA_RE = re.compile(r"<!\[CDATA\[.*?\]\]>", re.DOTALL)
_SVG_COMMENT_OR_CDATA_RE = re.compile(r"(<!\[CDATA\[.*?\]\]>)|<!--(.*?)-->", re.DOTALL)
_SVG_STYLE_BLOCK_RE = re.compile(r"<style\b[^>]*>(.*?)</style>", re.IGNORECASE | re.DOTALL)
_SVG_CSS_COMMENT_RE = re.compile(r"/\*(.*?)\*/", re.DOTALL)
_SVG_COMMENT_URL_TOKEN_RE = re.compile(r"https?://(?:\[[0-9A-Fa-f:.%]+\][^\s<>\"'\[\]]*|[^\s<>\"'\[\]]+)", re.IGNORECASE)
SVG_FULL_CC_URI_RE = re.compile(
    r"^https?://(?:www\.)?creativecommons\.org/(?:licenses/(by(?:-nc)?(?:-sa|-nd)?)|publicdomain/(zero))/([0-9]+\.[0-9]+)"
    r"(?:/[a-z]{2,10})?(?:/(?:(?:legalcode|deed)(?:\.[a-z0-9-]+)?))?/?$",
    re.IGNORECASE,
)
SVG_XML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
# XML 1.0 §2.8: XML declaration MUST start at byte offset 0 (optionally right after UTF-8 BOM), NEVER inside comments!
SVG_XML_ENCODING_RE = re.compile(
    rb'^(?:\xef\xbb\xbf)?<\?xml\s[^>]{0,200}?encoding\s*=\s*["\']([A-Za-z0-9._-]+)["\'][^>]{0,200}?\?>',
    re.IGNORECASE,
)
SVG_CC_PROHIBITS_COMMERCIAL_RE = re.compile(
    r"<[A-Za-z0-9_-]*:prohibits\b[^>]*CommercialUse[^>]*>",
    re.IGNORECASE,
)
SVG_CC_PROHIBITS_DERIVATIVES_RE = re.compile(
    r"<[A-Za-z0-9_-]*:prohibits\b[^>]*DerivativeWorks[^>]*>",
    re.IGNORECASE,
)
SVG_RDF_LICENSE_TEXT_RE = re.compile(
    r"<(?:dc|dcterms|cc|xmpRights):(?:license|rights|UsageTerms|WebStatement)\b[^>]*>([^<]{2,200})</(?:dc|dcterms|cc|xmpRights):(?:license|rights|UsageTerms|WebStatement)>",
    re.IGNORECASE,
)
SVG_RDF_RESOURCE_ATTR_RE = re.compile(
    r"<(?:dc|dcterms|cc|xmpRights):(?:license|rights|UsageTerms|WebStatement)\b[^>]*\brdf:resource\s*=\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
SVG_RDF_PROP_ATTR_RE = re.compile(
    r"\b(?:dc|dcterms|cc|xmpRights):(?:license|rights|UsageTerms|WebStatement)\s*=\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
SVG_RDF_LICENSE_CLASS_ABOUT_RE = re.compile(
    r"<(?:dc|dcterms|cc):License\b[^>]*\b(?:rdf:)?about\s*=\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
SVG_TITLE_RE = re.compile(r"<(?:title|desc)\b[^>]*>(.*?)</(?:title|desc)>", re.IGNORECASE | re.DOTALL)

_RDF_NS = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
_XMP_RIGHTS_NS = "http://ns.adobe.com/xap/1.0/rights/"
_RDF_LICENSE_NS = frozenset({
    "http://creativecommons.org/ns#",
    "http://web.resource.org/cc/",
    "http://purl.org/dc/elements/1.1/",
    "http://purl.org/dc/terms/",
})
_CC_PROHIBITS_NS = frozenset({
    "http://creativecommons.org/ns#",
    "http://web.resource.org/cc/",
})
_RDF_RESOURCE_ATTR = f"{{{_RDF_NS}}}resource"
_RDF_ABOUT_ATTR = f"{{{_RDF_NS}}}about"
_RDF_CONTAINER_TAGS = frozenset({f"{{{_RDF_NS}}}Alt", f"{{{_RDF_NS}}}Bag", f"{{{_RDF_NS}}}Seq"})
_RDF_LI_TAG = f"{{{_RDF_NS}}}li"
_XMP_RIGHTS_PROPS = frozenset({"UsageTerms", "WebStatement"})


def _trim_comment_url_token(raw_tok: str) -> str:
    """Trim trailing prose punctuation and unmatched ')' while preserving balanced parens in vendor URLs."""
    tok = raw_tok.rstrip(".,;:")
    while tok.endswith(")") and tok.count(")") > tok.count("("):
        tok = tok[:-1].rstrip(".,;:")
    return tok


def _normalize_cc_uri_exact(value: str, *, unescape_html: bool = False) -> str:
    """Normalize ONLY complete recognized Creative Commons URIs (incl. legalcode/deed); preserve other URLs verbatim."""
    cleaned = html.unescape(value) if unescape_html else value
    cleaned = cleaned.strip()
    if not cleaned:
        return ""
    m = SVG_FULL_CC_URI_RE.fullmatch(cleaned)
    if m:
        lic_slug = m.group(1)
        pd_slug = m.group(2)
        ver = m.group(3)
        if lic_slug:
            return f"CC-{lic_slug.upper()}-{ver}"
        if pd_slug and pd_slug.lower() == "zero":
            return f"CC0-{ver}"
    if cleaned.lower().startswith(("http://", "https://")):
        return cleaned
    return cleaned.rstrip(".;,/ ")


def _is_no_derivatives_license(expr: str | None) -> bool:
    return expression_requires_no_derivatives(expr)


def _extract_svg_embedded_licenses_with_status(svg_text: str) -> tuple[list[str], bool]:
    """Extract embedded SVG license declarations; returns (licenses, xml_parse_failed)."""
    if not svg_text:
        return [], False
    found: list[str] = []
    seen_lower: set[str] = set()

    def _add(expr: str) -> None:
        cleaned = expr.strip()
        if not cleaned or cleaned.lower() in seen_lower:
            return
        seen_lower.add(cleaned.lower())
        found.append(cleaned)

    # 1. Single-pass left-to-right XML comment vs CDATA lexer:
    #    - skips <![CDATA[...]]> so comment-like text inside CDATA is never mistaken for XML comments
    #    - keeps <!-- ... --> intact even if comment text mentions "<![CDATA[" or "]]>"!
    for tok in _SVG_COMMENT_OR_CDATA_RE.finditer(svg_text):
        comment_body = tok.group(2)
        if comment_body is None:
            continue
        for m in SVG_LICENSE_COMMENT_RE.finditer(comment_body):
            raw = m.group(1).split("-->", 1)[0].split("*/", 1)[0]
            raw = re.sub(r"\s*--+\s*$", "", raw)
            norm = _normalize_cc_uri_exact(raw, unescape_html=True)
            if norm:
                _add(norm)
        for lm in SVG_LICENSED_UNDER_COMMENT_RE.finditer(comment_body):
            cand = lm.group(1).strip()
            if cand:
                _add(cand)
        # Tokenize whole URLs first so CC URLs nested inside parenthesized/delimited vendor URL query params NEVER match!
        for um in _SVG_COMMENT_URL_TOKEN_RE.finditer(comment_body):
            cand_url = _trim_comment_url_token(um.group(0))
            if SVG_FULL_CC_URI_RE.fullmatch(cand_url):
                _add(_normalize_cc_uri_exact(cand_url, unescape_html=False))

    no_cdata = _SVG_COMMENT_OR_CDATA_RE.sub(lambda m: "" if m.group(1) is not None else m.group(0), svg_text)
    for sm in _SVG_STYLE_BLOCK_RE.finditer(no_cdata):
        for css_cm in _SVG_CSS_COMMENT_RE.finditer(sm.group(1)):
            for m in SVG_LICENSE_COMMENT_RE.finditer(css_cm.group(1)):
                raw = m.group(1).split("*/", 1)[0]
                norm = _normalize_cc_uri_exact(raw, unescape_html=True)
                if norm:
                    _add(norm)

    # 2. Strict namespace-aware XML/RDF/XMP metadata parsing
    xml_parsed = False
    try:
        root = ET.fromstring(svg_text)
        xml_parsed = True
        for elem in root.iter():
            # 2a. Namespace-qualified RDF/XML & XMP property attributes (e.g. <rdf:Description dcterms:license="..." xmpRights:UsageTerms="...">)
            for attr_k, attr_v in elem.attrib.items():
                if not isinstance(attr_k, str) or not isinstance(attr_v, str) or not attr_v.strip():
                    continue
                if attr_k.startswith("{") and "}" in attr_k:
                    a_ns, a_local = attr_k[1:].split("}", 1)
                    if (
                        (a_ns in _RDF_LICENSE_NS and a_local in {"license", "rights"})
                        or (a_ns == _XMP_RIGHTS_NS and a_local in _XMP_RIGHTS_PROPS)
                    ):
                        _add(_normalize_cc_uri_exact(attr_v, unescape_html=False))

            tag = elem.tag
            if not isinstance(tag, str) or not (tag.startswith("{") and "}" in tag):
                continue
            ns, local = tag[1:].split("}", 1)
            local_low = local.lower()
            if ns in _RDF_LICENSE_NS and local == "License":
                # RDF Class <cc:License rdf:about="...">: read ONLY its own rdf:about URI
                about_uri = elem.attrib.get(_RDF_ABOUT_ATTR)
                if isinstance(about_uri, str) and about_uri.strip():
                    _add(_normalize_cc_uri_exact(about_uri, unescape_html=False))
            elif (
                (ns in _RDF_LICENSE_NS and local in {"license", "rights"})
                or (ns == _XMP_RIGHTS_NS and local in _XMP_RIGHTS_PROPS)
            ):
                direct_res = elem.attrib.get(_RDF_RESOURCE_ATTR)
                if isinstance(direct_res, str) and direct_res.strip():
                    _add(_normalize_cc_uri_exact(direct_res, unescape_html=False))
                # Read direct child RDF object URIs and standard XMP/RDF Alt/Bag/Seq -> li (both rdf:resource/about AND text!)
                # (never walk itertext() into <cc:License><cc:requires>...</cc:requires></cc:License>!)
                for child in list(elem):
                    for attr_k in (_RDF_ABOUT_ATTR, _RDF_RESOURCE_ATTR):
                        nested_uri = child.attrib.get(attr_k)
                        if isinstance(nested_uri, str) and nested_uri.strip():
                            _add(_normalize_cc_uri_exact(nested_uri, unescape_html=False))
                    if child.tag in _RDF_CONTAINER_TAGS:
                        for li in list(child):
                            if li.tag == _RDF_LI_TAG:
                                for attr_k in (_RDF_RESOURCE_ATTR, _RDF_ABOUT_ATTR):
                                    li_uri = li.attrib.get(attr_k)
                                    if isinstance(li_uri, str) and li_uri.strip():
                                        _add(_normalize_cc_uri_exact(li_uri, unescape_html=False))
                                for li_child in list(li):
                                    for attr_k in (_RDF_ABOUT_ATTR, _RDF_RESOURCE_ATTR):
                                        lc_uri = li_child.attrib.get(attr_k)
                                        if isinstance(lc_uri, str) and lc_uri.strip():
                                            _add(_normalize_cc_uri_exact(lc_uri, unescape_html=False))
                                li_text = (li.text or "").strip()
                                if li_text:
                                    _add(_normalize_cc_uri_exact(li_text, unescape_html=False))
                direct_text = (elem.text or "").strip()
                if direct_text:
                    _add(_normalize_cc_uri_exact(direct_text, unescape_html=False))
            elif ns in _CC_PROHIBITS_NS and local_low == "prohibits":
                prohibit_uris: list[str] = []
                direct_res = elem.attrib.get(_RDF_RESOURCE_ATTR)
                if isinstance(direct_res, str) and direct_res.strip():
                    prohibit_uris.append(direct_res)
                for child in elem.iter():
                    if child is elem:
                        continue
                    for attr_k in (_RDF_ABOUT_ATTR, _RDF_RESOURCE_ATTR):
                        nested_uri = child.attrib.get(attr_k)
                        if isinstance(nested_uri, str) and nested_uri.strip():
                            prohibit_uris.append(nested_uri)
                for p_uri in prohibit_uris:
                    low_p = p_uri.lower()
                    if low_p.endswith("#commercialuse"):
                        _add("Non-Commercial (cc:prohibits CommercialUse)")
                    if low_p.endswith("#derivativeworks"):
                        _add("No-Derivatives (cc:prohibits DerivativeWorks)")
    except ET.ParseError:
        xml_parsed = False

    # 3. Regex fallback ONLY when XML failed to parse (malformed SVG / undeclared prefixes)
    if not xml_parsed:
        for m in SVG_RDF_LICENSE_CLASS_ABOUT_RE.finditer(no_cdata):
            _add(_normalize_cc_uri_exact(m.group(1), unescape_html=True))
        for m in SVG_RDF_RESOURCE_ATTR_RE.finditer(no_cdata):
            _add(_normalize_cc_uri_exact(m.group(1), unescape_html=True))
        for m in SVG_RDF_PROP_ATTR_RE.finditer(no_cdata):
            _add(_normalize_cc_uri_exact(m.group(1), unescape_html=True))
        for m in SVG_RDF_LICENSE_TEXT_RE.finditer(no_cdata):
            _add(_normalize_cc_uri_exact(m.group(1), unescape_html=True))
        if SVG_CC_PROHIBITS_COMMERCIAL_RE.search(no_cdata):
            _add("Non-Commercial (cc:prohibits CommercialUse)")
        if SVG_CC_PROHIBITS_DERIVATIVES_RE.search(no_cdata):
            _add("No-Derivatives (cc:prohibits DerivativeWorks)")

    return found, (not xml_parsed)


_TABLER_COMMENT_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|[\r\n;,])\s*category\s*:\s*\S+", re.IGNORECASE),
    re.compile(r"(?:^|[\r\n;,])\s*tags\s*:\s*\S+", re.IGNORECASE),
    re.compile(r"(?:^|[\r\n;,])\s*unicode\s*:\s*\S+", re.IGNORECASE),
)


def _detect_svg_library_signature(svg_text: str) -> dict[str, Any] | None:
    """Detect unmistakable standalone open-source UI icon SVG structural signatures."""
    if not svg_text:
        return None
    try:
        root = ET.fromstring(svg_text)
    except ET.ParseError:
        return None

    tag = root.tag if isinstance(root.tag, str) else ""
    local_tag = tag.rsplit("}", 1)[-1].lower()
    if local_tag != "svg":
        return None

    attrs_ci = {
        k.rsplit("}", 1)[-1].lower(): v.strip()
        for k, v in root.attrib.items()
        if isinstance(k, str) and isinstance(v, str)
    }
    raw_class = attrs_ci.get("class", "")
    class_tokens = [tok.lower() for tok in raw_class.split() if tok]
    class_set = set(class_tokens)

    if "bi" in class_set and any(tok.startswith("bi-") and len(tok) > 3 for tok in class_tokens):
        return {
            "icon_source": "bootstrap-icons",
            "label": "Bootstrap Icons (SVG 结构签名)",
            "license": "MIT",
            "signature_kind": "bootstrap_icons_class",
            "snippet": f'class="{raw_class}"',
            "class_attr": raw_class,
            "note": "SVG 根节点命中 Bootstrap Icons 特征类名（bi bi-*），参考许可为 MIT",
        }

    if "icon" in class_set and any(tok == "icon-tabler" or tok.startswith("icon-tabler-") for tok in class_tokens):
        return {
            "icon_source": "@tabler/icons",
            "label": "Tabler Icons (SVG 结构签名)",
            "license": "MIT",
            "signature_kind": "tabler_icons_class",
            "snippet": f'class="{raw_class}"',
            "class_attr": raw_class,
            "note": "SVG 根节点命中 Tabler Icons 特征类名（icon icon-tabler*），参考许可为 MIT",
        }

    if "feather" in class_set and any(tok.startswith("feather-") and len(tok) > 8 for tok in class_tokens):
        return {
            "icon_source": "feather-icons",
            "label": "Feather Icons (SVG 结构签名)",
            "license": "MIT",
            "signature_kind": "feather_icons_class",
            "snippet": f'class="{raw_class}"',
            "class_attr": raw_class,
            "note": "SVG 根节点命中 Feather Icons 特征类名（feather feather-*），参考许可为 MIT",
        }

    if "lucide" in class_set and any(tok.startswith("lucide-") and len(tok) > 7 for tok in class_tokens):
        return {
            "icon_source": "lucide",
            "label": "Lucide Icons (SVG 结构签名)",
            "license": "ISC",
            "signature_kind": "lucide_icons_class",
            "snippet": f'class="{raw_class}"',
            "class_attr": raw_class,
            "note": "SVG 根节点命中 Lucide Icons 特征类名（lucide lucide-*），参考许可为 ISC",
        }

    view_box = " ".join(attrs_ci.get("viewbox", "").split())
    child_elems = [ch for ch in list(root) if isinstance(ch.tag, str)]
    child_paths = [ch for ch in child_elems if ch.tag.rsplit("}", 1)[-1].lower() == "path"]
    has_nonempty_path = any(
        isinstance(p.attrib.get("d"), str) and len(p.attrib.get("d", "").strip()) >= 4
        for p in child_paths
    )
    if (
        attrs_ci.get("aria-hidden", "").lower() == "true"
        and attrs_ci.get("data-slot", "").lower() == "icon"
        and view_box in {"0 0 24 24", "0 0 20 20", "0 0 16 16"}
        and has_nonempty_path
        and (
            (attrs_ci.get("stroke-width") == "1.5" and attrs_ci.get("stroke", "").lower() == "currentcolor")
            or attrs_ci.get("fill", "").lower() == "currentcolor"
        )
    ):
        return {
            "icon_source": "@heroicons/react",
            "label": "Heroicons v2 (SVG 结构签名)",
            "license": "MIT",
            "signature_kind": "heroicons_v2_attrs",
            "snippet": f'aria-hidden="true" data-slot="icon" viewBox="{view_box}"',
            "class_attr": raw_class,
            "note": "SVG 根节点命中 Heroicons v2 特征属性与路径几何签名（aria-hidden/data-slot/viewBox + stroke/fill），参考许可为 MIT",
        }

    # Official raw Heroicons v2 outline SVGs (`tailwindlabs/heroicons/src/24/outline/*.svg`):
    # <svg width="24" height="24" viewBox="0 0 24 24" fill="none"> with <path stroke="#0F172A" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
    if (
        view_box == "0 0 24 24"
        and attrs_ci.get("width") == "24"
        and attrs_ci.get("height") == "24"
        and attrs_ci.get("fill", "").lower() == "none"
        and attrs_ci.get("role", "").lower() != "img"
        and not any((ch.tag.rsplit("}", 1)[-1].lower() == "title") for ch in child_elems)
        and child_paths
        and has_nonempty_path
        and all(
            (
                {k.rsplit("}", 1)[-1].lower(): v.strip().lower() for k, v in p.attrib.items() if isinstance(k, str) and isinstance(v, str)}.get("stroke") in {"#0f172a", "currentcolor"}
                and {k.rsplit("}", 1)[-1].lower(): v.strip().lower() for k, v in p.attrib.items() if isinstance(k, str) and isinstance(v, str)}.get("stroke-width") == "1.5"
                and {k.rsplit("}", 1)[-1].lower(): v.strip().lower() for k, v in p.attrib.items() if isinstance(k, str) and isinstance(v, str)}.get("stroke-linecap") == "round"
                and {k.rsplit("}", 1)[-1].lower(): v.strip().lower() for k, v in p.attrib.items() if isinstance(k, str) and isinstance(v, str)}.get("stroke-linejoin") == "round"
            )
            for p in child_paths
        )
    ):
        return {
            "icon_source": "@heroicons/react",
            "label": "Heroicons v2 (SVG 原始仓库结构签名)",
            "license": "MIT",
            "signature_kind": "heroicons_v2_raw_outline",
            "snippet": 'width="24" height="24" viewBox="0 0 24 24" fill="none" + <path stroke="#0F172A" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">',
            "class_attr": raw_class,
            "note": "SVG 命中 Heroicons v2 官方原始 24x24 描边结构与路径几何签名，参考许可为 MIT",
        }

    for tok in _SVG_COMMENT_OR_CDATA_RE.finditer(svg_text):
        comment_body = tok.group(2)
        if comment_body is None:
            continue
        if all(pat.search(comment_body) for pat in _TABLER_COMMENT_KEY_PATTERNS):
            compact = re.sub(r"\s+", " ", comment_body).strip()[:140]
            return {
                "icon_source": "@tabler/icons",
                "label": "Tabler Icons (SVG 结构签名)",
                "license": "MIT",
                "signature_kind": "tabler_icons_header_comment",
                "snippet": f"<!-- {compact} -->",
                "class_attr": raw_class,
                "note": "SVG 头部注释命中 Tabler Icons 元数据签名（category/tags/unicode），参考许可为 MIT",
            }

    if (
        view_box == "0 0 24 24"
        and attrs_ci.get("width") == "24"
        and attrs_ci.get("height") == "24"
        and attrs_ci.get("fill", "").lower() == "none"
        and attrs_ci.get("stroke", "").lower() == "currentcolor"
        and attrs_ci.get("stroke-width") == "2"
        and attrs_ci.get("stroke-linecap", "").lower() == "round"
        and attrs_ci.get("stroke-linejoin", "").lower() == "round"
        and attrs_ci.get("role", "").lower() != "img"
        and not any((ch.tag.rsplit("}", 1)[-1].lower() == "title") for ch in list(root) if isinstance(ch.tag, str))
    ):
        return {
            "icon_source": "lucide",
            "label": "Lucide Icons (SVG 原始仓库结构签名)",
            "license": "ISC",
            "signature_kind": "lucide_raw_svg_attrs",
            "snippet": 'viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"',
            "class_attr": raw_class,
            "note": "SVG 根节点命中 Lucide 官方原始 24x24 描边属性签名，参考许可为 ISC",
        }

    return None


_GENERIC_UI_SVG_TITLES: frozenset[str] = frozenset({
    "home", "search", "settings", "close", "menu", "check", "star", "heart",
    "user", "mail", "lock", "bell", "calendar", "camera", "clock", "download",
    "upload", "edit", "trash", "share", "plus", "minus", "arrow", "chevron",
    "info", "warning", "error", "help", "file", "folder", "image", "video",
    "music", "play", "pause", "stop", "volume", "wifi", "battery", "globe",
    "map", "pin", "phone", "link", "copy", "save", "print", "filter", "sort",
    "refresh", "sync", "eye", "key", "shield", "tag", "bookmark", "flag",
    "code", "terminal", "database", "server", "cloud",
})


def _detect_simple_icons_brand_title(svg_text: str) -> str | None:
    """Detect official Simple Icons brand SVG structure: <svg role='img' viewBox='0 0 24 24'><title>Brand</title><path .../></svg>."""
    if not svg_text:
        return None
    try:
        root = ET.fromstring(svg_text)
    except ET.ParseError:
        return None
    if not isinstance(root.tag, str) or root.tag.rsplit("}", 1)[-1].lower() != "svg":
        return None
    attrs_ci = {
        k.rsplit("}", 1)[-1].lower(): v.strip()
        for k, v in root.attrib.items()
        if isinstance(k, str) and isinstance(v, str)
    }
    if attrs_ci.get("role", "").lower() != "img":
        return None
    if " ".join(attrs_ci.get("viewbox", "").split()) != "0 0 24 24":
        return None
    if attrs_ci.get("class") or attrs_ci.get("stroke", "").lower() == "currentcolor":
        return None
    children = [ch for ch in list(root) if isinstance(ch.tag, str)]
    child_tags = [ch.tag.rsplit("}", 1)[-1].lower() for ch in children]
    if sorted(child_tags) != ["path", "title"]:
        return None
    title_el = next((ch for ch in children if ch.tag.rsplit("}", 1)[-1].lower() == "title"), None)
    if title_el is None or not title_el.text:
        return None
    title_clean = re.sub(r"\s+", " ", title_el.text).strip()
    if not title_clean or len(title_clean) > 48:
        return None
    if title_clean.lower() in _GENERIC_UI_SVG_TITLES:
        return None
    return title_clean


def _is_fontawesome_source(icon_source: str) -> bool:
    low = icon_source.lower()
    return (
        "fontawesome" in low
        or "fortawesome" in low
        or low.startswith(("react-icons/fa", "iconify:fa-", "iconify:fa6-"))
    )


def _tailored_attribution_or_mixed_recommendation(icon_source: str) -> str:
    low = icon_source.lower()
    if low == "thenounproject-cdn":
        return (
            "核实 The Noun Project 对应单枚图标的 CC-BY-3.0 署名要求，"
            "或在 --rights-ledger 中补充 NounPro 商业授权购买凭证"
        )
    if low == "flaticon-cdn":
        return (
            "核实 Flaticon 免费版显著署名要求，"
            "或在 --rights-ledger 中补充 Flaticon Premium 商业订阅授权凭证"
        )
    if low == "fontawesome-kit-cdn":
        return (
            "核实 Font Awesome Kit 对应账号属于 Free（CC-BY-4.0 + 页面浏览量额度）还是 Pro 商业订阅，"
            "并在 --rights-ledger 中补充对应凭证或改用自托管开源图标库"
        )
    if _is_fontawesome_source(icon_source):
        return "核对 Font Awesome Free 具体 LICENSE，保留 CC-BY-4.0 图标署名与 OFL 字体许可声明"
    return "核对对应图标集具体 LICENSE，确认按适用协议保留署名与许可声明，或补充商业授权凭证至 --rights-ledger"


def _extract_svg_embedded_licenses(svg_text: str) -> list[str]:
    """Extract and normalize ALL embedded SVG license declarations via comments + strict namespace-aware XML/RDF parsing."""
    found, _parse_failed = _extract_svg_embedded_licenses_with_status(svg_text)
    return found


def _read_bounded_svg_text(path: Path, max_bytes: int = MAX_ICON_SCAN_BYTES) -> tuple[str, bool, bool]:
    """XML/BOM encoding-aware bounded reader for SVG files (supports UTF-8, UTF-16, UTF-32, byte-0 XML encoding decl)."""
    try:
        with path.open("rb") as fh:
            chunk = fh.read(max_bytes + 1)
    except OSError:
        return "", False, True
    truncated = len(chunk) > max_bytes
    if truncated:
        chunk = chunk[:max_bytes]
    if not chunk:
        return "", truncated, False

    encoding: str | None = None
    if chunk.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        encoding = "utf-32"
    elif chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    elif chunk.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8-sig"
    elif chunk.startswith(b"\x00<"):
        encoding = "utf-16-be"
    elif chunk.startswith(b"<\x00"):
        encoding = "utf-16-le"
    else:
        # Strictly anchored to byte offset 0 so <?xml encoding="..."?> inside comments NEVER overrides UTF-8!
        m_enc = SVG_XML_ENCODING_RE.match(chunk[:300])
        if m_enc:
            encoding = m_enc.group(1).decode("ascii", errors="ignore").strip() or "utf-8"
        else:
            encoding = "utf-8"

    try:
        return chunk.decode(encoding, errors="strict"), truncated, False
    except (UnicodeDecodeError, LookupError):
        fallback_enc = encoding if encoding in {"utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32"} else "utf-8"
        return chunk.decode(fallback_enc, errors="replace"), truncated, True


_NPM_ALIAS_SPEC_RE = re.compile(r"^npm:(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)(?:@(.+))?$", re.IGNORECASE)
_SVG_DATA_IMAGE_RE = re.compile(
    r"""data:image/(png|jpeg|jpg|webp|gif|tiff)\s*;\s*base64\s*,\s*([A-Za-z0-9+/=\s]{16,})""",
    re.IGNORECASE,
)
_EMBEDDED_RASTER_CC_URL_RE = re.compile(
    r"https?://(?:www\.)?creativecommons\.org/(?:licenses/(by(?:-nc)?(?:-sa|-nd)?)|publicdomain/(zero))/([0-9]+\.[0-9]+)",
    re.IGNORECASE,
)
_EMBEDDED_RASTER_LIC_RE = re.compile(
    r"\b(CC-BY(?:-NC)?(?:-SA|-ND)?-[0-9.]+|CC0-1\.0|Non-?Commercial(?:\s+Use\s+Only)?|All\s+Rights\s+Reserved)\b",
    re.IGNORECASE,
)
_MAX_EMBEDDED_RASTERS_PER_SVG = 8
_MAX_EMBEDDED_RASTER_DECODED_BYTES = 512 * 1024


def _resolve_npm_alias_spec(ver: str | None) -> tuple[str | None, str | None]:
    """Parse npm alias version spec like `npm:@fortawesome/pro-solid-svg-icons@6.7.2`."""
    if not isinstance(ver, str):
        return None, None
    m = _NPM_ALIAS_SPEC_RE.match(ver.strip())
    if not m:
        return None, None
    return m.group(1), m.group(2)


def _extract_png_text_chunks(raw: bytes) -> dict[str, str]:
    """Parse PNG tEXt / zTXt / iTXt metadata chunks with stdlib only."""
    if len(raw) < 8 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        return {}
    out: dict[str, str] = {}
    pos = 8
    n = len(raw)
    while pos + 12 <= n:
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        if data_end + 4 > n:
            break
        data = raw[data_start:data_end]
        pos = data_end + 4
        if ctype == b"tEXt" and b"\x00" in data:
            key_b, val_b = data.split(b"\x00", 1)
            key = key_b.decode("latin-1", errors="ignore").strip().lower()
            val = val_b.decode("latin-1", errors="replace").strip()
            if key and val:
                out[key] = val[:4000]
        elif ctype == b"zTXt" and b"\x00" in data:
            key_b, rest = data.split(b"\x00", 1)
            if len(rest) >= 2 and rest[0] == 0:
                try:
                    val = zlib.decompress(rest[1:], bufsize=65536)[:8192].decode("latin-1", errors="replace").strip()
                except zlib.error:
                    val = ""
                key = key_b.decode("latin-1", errors="ignore").strip().lower()
                if key and val:
                    out[key] = val[:4000]
        elif ctype == b"iTXt" and b"\x00" in data:
            key_b, rest = data.split(b"\x00", 1)
            if len(rest) >= 2:
                comp_flag, comp_method = rest[0], rest[1]
                tail = rest[2:]
                parts = tail.split(b"\x00", 2)
                if len(parts) == 3:
                    text_b = parts[2]
                    if comp_flag == 1 and comp_method == 0:
                        try:
                            text_b = zlib.decompress(text_b, bufsize=65536)[:8192]
                        except zlib.error:
                            text_b = b""
                    key = key_b.decode("latin-1", errors="ignore").strip().lower()
                    val = text_b.decode("utf-8", errors="replace").strip()
                    if key and val:
                        out[key] = val[:4000]
        elif ctype == b"IEND":
            break
    return out


def _inspect_svg_embedded_rasters(svg_text: str) -> tuple[list[str], list[dict[str, Any]]]:
    """Decode bounded data:image/*;base64 payloads in SVG and extract embedded raster license declarations."""
    if not svg_text or "data:image/" not in svg_text.lower():
        return [], []
    found_licenses: list[str] = []
    raster_summaries: list[dict[str, Any]] = []

    def _add_lic(val: str) -> None:
        cleaned = val.strip()
        if cleaned and cleaned.lower() not in {x.lower() for x in found_licenses}:
            found_licenses.append(cleaned)

    for idx, m in enumerate(_SVG_DATA_IMAGE_RE.finditer(svg_text)):
        if idx >= _MAX_EMBEDDED_RASTERS_PER_SVG:
            break
        img_fmt = m.group(1).lower()
        b64_payload = re.sub(r"\s+", "", m.group(2))
        if len(b64_payload) > int(_MAX_EMBEDDED_RASTER_DECODED_BYTES * 4 / 3) + 64:
            b64_payload = b64_payload[: int(_MAX_EMBEDDED_RASTER_DECODED_BYTES * 4 / 3)]
        try:
            raw = base64.b64decode(b64_payload, validate=False)
        except Exception:
            continue
        if not raw:
            continue

        item_lics: list[str] = []
        meta_texts: list[str] = []
        if img_fmt == "png":
            chunks = _extract_png_text_chunks(raw)
            for ck, cv in chunks.items():
                if any(tok in ck for tok in ("license", "rights", "copyright", "xmp", "usageterms", "comment", "description")):
                    meta_texts.append(cv)
                    if ck in {"license", "rights", "usageterms"} and cv.strip():
                        item_lics.append(cv.strip()[:120])
        # Also scan raw bytes for XMP / EXIF embedded license URLs or declarations (PNG/JPEG/WebP/TIFF)
        ascii_scan = raw.decode("latin-1", errors="ignore")
        meta_texts.append(ascii_scan)
        combined = "\n".join(meta_texts)
        for cm in _EMBEDDED_RASTER_CC_URL_RE.finditer(combined):
            code = (cm.group(1) or cm.group(2) or "").upper()
            ver = cm.group(3)
            norm = f"CC0-{ver}" if code == "ZERO" else f"CC-{code}-{ver}"
            if norm not in item_lics:
                item_lics.append(norm)
        for lm in _EMBEDDED_RASTER_LIC_RE.finditer(combined):
            tok = lm.group(1).strip()
            if tok.lower() not in {x.lower() for x in item_lics}:
                item_lics.append(tok)
        for lic in item_lics:
            _add_lic(lic)
        raster_summaries.append({
            "index": idx,
            "format": img_fmt,
            "decoded_bytes": len(raw),
            "licenses": item_lics,
        })
    return found_licenses, raster_summaries


def _lookup_package_info(pkg_name: str) -> dict[str, Any] | None:
    lower = pkg_name.strip().lower()
    if lower in ICON_PACKAGE_REGISTRY:
        return ICON_PACKAGE_REGISTRY[lower]
    if lower.count(":") >= 2:
        ga = ":".join(lower.split(":")[:2])
        if ga in ICON_PACKAGE_REGISTRY:
            return ICON_PACKAGE_REGISTRY[ga]
    for prefix, info in COMMERCIAL_PACKAGE_PREFIXES:
        if lower.startswith(prefix):
            return info
    if lower.startswith("react-icons/"):
        sub = lower.split("/", 1)[1].split("/", 1)[0]
        if sub in REACT_ICONS_SUBPACKS:
            return REACT_ICONS_SUBPACKS[sub]
        return ICON_PACKAGE_REGISTRY["react-icons"]
    return None


def _extract_brand_hits(text: str) -> list[str]:
    tokens = re.findall(r"[a-z0-9]+", text.lower())
    words = set(tokens)
    phrases = {f"{first}-{second}" for first, second in zip(tokens, tokens[1:])} & BRAND_TRADEMARK_KEYWORDS
    singles = words & BRAND_TRADEMARK_KEYWORDS
    if len(words - _ICON_NAME_MARKERS) > 1 and not words & _BRAND_CONTEXT_WORDS:
        singles -= _AMBIGUOUS_BRAND_WORDS
    return sorted((singles - {word for phrase in phrases for word in phrase.split("-")}) | phrases)


def _read_bounded_text(path: Path, max_bytes: int = MAX_ICON_SCAN_BYTES) -> tuple[str, bool]:
    """Stream-read at most max_bytes + 1 bytes without loading oversized files into memory."""
    try:
        with path.open("rb") as fh:
            chunk = fh.read(max_bytes + 1)
    except OSError:
        return "", False
    truncated = len(chunk) > max_bytes
    if truncated:
        chunk = chunk[:max_bytes]
    return chunk.decode("utf-8", errors="replace"), truncated


def _parse_manifest_dependencies(path: Path) -> tuple[list[tuple[str, str | None, int | None]], bool]:
    """Extract (package_name, version_spec, line_no) from common frontend/mobile/Python manifests."""
    name = path.name.lower()
    raw, truncated = _read_bounded_text(path, MAX_ICON_SCAN_BYTES)
    if not raw:
        return [], truncated

    deps: list[tuple[str, str | None, int | None]] = []
    lines = raw.splitlines()

    def _find_line(needle: str) -> int | None:
        low = needle.lower()
        for idx, line in enumerate(lines, start=1):
            if low in line.lower():
                return idx
        return None

    if name == "package.json":
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                bag = payload.get(section)
                if isinstance(bag, dict):
                    for pkg, ver in bag.items():
                        if isinstance(pkg, str):
                            deps.append((pkg, str(ver) if ver is not None else None, _find_line(pkg)))
            return deps, truncated

    # JSON5 / YAML / Gradle / TOML lightweight line extraction
    is_yaml = name.endswith((".yaml", ".yml"))
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*")):
            continue
        json5_hits = list(re.finditer(r"""["']?(@?[A-Za-z0-9._/-]+)["']?\s*:\s*["']([^"']+)["']""", stripped))
        if json5_hits:
            for m_json5 in json5_hits:
                deps.append((m_json5.group(1), m_json5.group(2), idx))
            continue
        if is_yaml:
            m_yaml = re.match(r"""^["']?(@?[A-Za-z0-9._/-]+)["']?\s*:\s*([^\s#][^#]*?)\s*$""", stripped)
            if m_yaml:
                val = m_yaml.group(2).strip().strip("\"'")
                if val and not val.startswith(("{", "[")):
                    deps.append((m_yaml.group(1), val, idx))
                    continue
            m_yaml_block = re.match(r"""^["']?(@?[A-Za-z0-9._/-]+)["']?\s*:\s*(?:#.*)?$""", stripped)
            if m_yaml_block and _lookup_package_info(m_yaml_block.group(1)) is not None:
                deps.append((m_yaml_block.group(1), None, idx))
                continue
        m_gradle = re.search(
            r"""["']([A-Za-z0-9._-]+:[A-Za-z0-9._-]+)(?::([A-Za-z0-9._+-]+))?(?:@[A-Za-z0-9._-]+)?["']""",
            stripped,
        )
        if m_gradle:
            deps.append((m_gradle.group(1), m_gradle.group(2), idx))
    return deps, truncated


class IconInspectionDetector(Detector):
    """Offline zero-cost icon dependency, code static reference, SVG metadata, and third-party brand trademark precheck."""

    def __init__(self, *, rights_ledger: RightsLedger | None = None) -> None:
        self.rights_ledger = rights_ledger or RightsLedger()
        super().__init__(
            detector_id="icon_inspect",
            version=__version__,
            supported_kinds={"code", "webpage", "image"},
            scope="workspace",
            requires_network=False,
            context_sensitive=False,
            config={
                "ledger_fingerprint": self.rights_ledger.fingerprint(),
            },
            rules_version="icon-rules-2026-12-v18",
        )

    def check_available(self) -> AvailabilityResult:
        return AvailabilityResult(
            available=True,
            reason="Built-in zero-dependency offline icon reference & brand trademark precheck ready",
            detected_version=__version__,
        )

    def components(self) -> list[ComponentRecord]:
        return [
            ComponentRecord(
                name="rights-precheck-icon-inspector",
                version=__version__,
                role="detector",
                code_license="project-internal",
                commercial_status="verified",
                notes="纯离线零成本扫描包清单图标依赖、代码静态引用（阿里 iconfont/FontAwesome/Iconify/CDN/CSS/SVG）、SVG 元数据与第三方品牌商标权风险",
            )
        ]

    def _template_for_tier(
        self,
        *,
        method: str,
        icon_source: str,
        label: str,
        declared_license: str | None,
        tier: str,
        line_no: int | None,
        snippet: str,
        extra_evidence: dict[str, Any] | None = None,
        note: str | None = None,
        asset_ledger_entry: dict[str, Any] | None = None,
        asset_ledger_basis: str = "none",
        allow_resource_ledger: bool = True,
    ) -> dict[str, Any]:
        # Standalone .svg/.ico files NEVER fall back to generic detection labels via lookup_icon_source;
        # they strictly require exact SHA-256 file ledger entries.
        # Code/manifest references resolve independent resource-specific icon_package/icon_source grants!
        extra_dict = extra_evidence if isinstance(extra_evidence, dict) else {}
        if not allow_resource_ledger:
            resource_ledger = asset_ledger_entry
            if resource_ledger is None:
                match_basis = "none"
            else:
                match_basis = "sha256_verified" if asset_ledger_basis == "sha256" else "path_candidate_only"
        elif asset_ledger_entry is not None:
            resource_ledger = asset_ledger_entry
            match_basis = "sha256_verified" if asset_ledger_basis == "sha256" else "path_candidate_only"
        else:
            resource_ledger = self.rights_ledger.lookup_icon_source(
                icon_source,
                extra_dict.get("package"),
                extra_dict.get("import_specifier"),
                extra_dict.get("iconify_id"),
                extra_dict.get("collection_prefix"),
                extra_dict.get("url"),
            )
            match_basis = "resource_verified" if resource_ledger is not None else "none"
        ev: dict[str, Any] = {
            "raw_score": None,
            "calibrated_confidence": None,
            "icon_source": icon_source,
            "icon_tier": tier,
            "snippet": snippet[:200],
            "ledger_record": summarize_ledger_record(resource_ledger),
            "ledger_match_basis": match_basis,
        }
        if extra_evidence:
            ev.update(extra_evidence)
        if note:
            ev["note"] = note
        if tier == "commercial_paid":
            ev["commercial_seat_required"] = True
        if tier == "brand_trademark":
            ev["trademark_brand_detected"] = True

        return {
            "method": method,
            "location": {"line_start": line_no, "line_end": line_no} if isinstance(line_no, int) else None,
            "candidate": {
                "title": label,
                "author": None,
                "version": extra_evidence.get("version") if isinstance(extra_evidence, dict) else None,
                "source_url": extra_evidence.get("url") if isinstance(extra_evidence, dict) else None,
                "landing_page": None,
            },
            "license": {
                "declared": declared_license,
                "detected": declared_license,
                "concluded": None,
                "license_url": None,
                "conditions": [],
                "scope_checked": False,
            },
            "evidence": ev,
            "coverage": {
                "database": "builtin-offline-icon-and-brand-registry",
                "limitations": [
                    "图标静态引用检测基于本地包清单、代码引用模式与 SVG 头部元数据，无法对未经命名的自定义矢量路径做视觉查重",
                    "第三方品牌图标的开源 SVG 许可不等于商标使用许可",
                ],
            },
        }

    def detect_workspace(
        self,
        items: list["InventoryItem"],
        run_ctx: RunContext,
    ) -> WorkspaceDetectorResult:
        findings_by_asset: dict[str, list[dict[str, Any]]] = {}
        raw_hits: list[dict[str, Any]] = []
        icon_warnings: list[dict[str, Any]] = []

        # Pre-scan package.json manifests to capture npm:<real-pkg>@<ver> alias bindings for import resolution
        npm_alias_map: dict[str, str] = {}
        for pre_item in items:
            if pre_item.absolute_path.name.lower() == "package.json":
                pre_deps, _ = _parse_manifest_dependencies(pre_item.absolute_path)
                for p_name, p_ver, _p_line in pre_deps:
                    real_pkg, _real_ver = _resolve_npm_alias_spec(p_ver)
                    if real_pkg:
                        npm_alias_map[p_name.strip().lower()] = real_pkg

        for item in items:
            asset = item.asset
            path = item.absolute_path
            ext = path.suffix.lower()
            fname = path.name.lower()
            asset_findings: list[dict[str, Any]] = []
            seen_keys: set[tuple[str, str]] = set()
            # File-level ledger ONLY applies to standalone local icon files (.svg/.ico), NEVER to containing code/manifest files!
            if asset.kind == "image" and ext in {".svg", ".ico"}:
                icon_file_ledger, icon_file_ledger_basis = self.rights_ledger.lookup_with_basis(
                    asset.content_id, asset.path
                )
            else:
                icon_file_ledger, icon_file_ledger_basis = None, "none"

            def _add_unique(dedup_key: tuple[str, str], template: dict[str, Any]) -> None:
                if dedup_key in seen_keys:
                    return
                seen_keys.add(dedup_key)
                asset_findings.append(template)
                raw_hits.append({
                    "asset_id": asset.asset_id,
                    "path": asset.path,
                    "method": template["method"],
                    "icon_source": template["evidence"].get("icon_source"),
                    "tier": template["evidence"].get("icon_tier"),
                    "line_start": (template.get("location") or {}).get("line_start"),
                })

            # 1. Package manifest icon dependency detection
            if fname in MANIFEST_FILENAMES:
                manifest_deps, manifest_truncated = _parse_manifest_dependencies(path)
                if manifest_truncated:
                    icon_warnings.append({
                        "code": "icon_file_truncated",
                        "detector": self.detector_id,
                        "path": asset.path,
                        "message": f"清单文件超过 {MAX_ICON_SCAN_BYTES} 字节安全读取上限，已截断扫描，末尾依赖可能未覆盖",
                    })
                for pkg_name, ver, line_no in manifest_deps:
                    resolved_pkg = pkg_name
                    resolved_ver = ver
                    info = _lookup_package_info(pkg_name)
                    alias_used: str | None = None
                    if info is None:
                        alias_target, alias_ver = _resolve_npm_alias_spec(ver)
                        if alias_target:
                            info = _lookup_package_info(alias_target)
                            if info is not None:
                                alias_used = pkg_name
                                resolved_pkg = alias_target
                                resolved_ver = alias_ver or ver
                    if info is None:
                        continue
                    extra_ev: dict[str, Any] = {"package": resolved_pkg, "version": resolved_ver}
                    if alias_used:
                        extra_ev["npm_alias"] = alias_used
                    _add_unique(
                        ("manifest", resolved_pkg.lower()),
                        self._template_for_tier(
                            method="icon_package_dependency",
                            icon_source=resolved_pkg,
                            label=info["label"],
                            declared_license=info["license"],
                            tier=info["tier"],
                            line_no=line_no,
                            snippet=(
                                f"{alias_used} -> {resolved_pkg}: {resolved_ver or '*'}"
                                if alias_used
                                else f"{resolved_pkg}: {resolved_ver or '*'}"
                            ),
                            extra_evidence=extra_ev,
                            note=info.get("note"),
                        ),
                    )

            # 2. Code / HTML / CSS static reference scanning
            if asset.kind in {"code", "webpage"} and ext in CODE_SCAN_EXTENSIONS and fname not in MANIFEST_FILENAMES:
                raw_text, code_truncated = _read_bounded_text(path, MAX_ICON_SCAN_BYTES)
                if code_truncated:
                    icon_warnings.append({
                        "code": "icon_file_truncated",
                        "detector": self.detector_id,
                        "path": asset.path,
                        "message": f"代码/网页文件超过 {MAX_ICON_SCAN_BYTES} 字节安全读取上限，仅扫描前 1 MiB 内容",
                    })
                if raw_text:
                    # Forward lexical JS/JSX/HTML scanner (distinguishes comments, strings, JSX open tags, children, and JS expressions)
                    is_markup_root = ext in {".html", ".htm", ".xhtml", ".vue", ".svelte", ".xml"}
                    iconify_matches = _collect_static_iconify_references(raw_text, is_markup_root=is_markup_root)
                    for start_pos, prefix, icon_name, raw_snip in iconify_matches:
                        if not prefix or not icon_name or prefix in _URI_SCHEME_EXCLUSIONS:
                            continue
                        match_line = raw_text.count("\n", 0, start_pos) + 1
                        col_info = ICONIFY_COLLECTION_REGISTRY.get(prefix)
                        brands = _extract_brand_hits(icon_name)
                        if col_info is not None:
                            tier = "brand_trademark" if (col_info["tier"] == "brand_trademark" or brands) else col_info["tier"]
                            label = f"{col_info['label']} ({prefix}:{icon_name})"
                            declared_lic = col_info["license"]
                            brand_list = brands or ([icon_name] if col_info["tier"] == "brand_trademark" else [])
                            col_note = None
                        else:
                            tier = "brand_trademark" if brands else "unverified_custom"
                            label = f"未收录 Iconify 图标集合引用（{prefix}:{icon_name}）"
                            declared_lic = None
                            brand_list = brands
                            col_note = f"Iconify 图标集合 '{prefix}' 未在内置目录收录，须核验该集合实际开源/商业许可并在 --rights-ledger 登记"
                        _add_unique(
                            ("iconify", f"{prefix}:{icon_name}"),
                            self._template_for_tier(
                                method="icon_iconify_reference",
                                icon_source=f"iconify:{prefix}:{icon_name}",
                                label=label,
                                declared_license=declared_lic,
                                tier=tier,
                                line_no=match_line,
                                snippet=re.sub(r"\s+", " ", raw_snip).strip()[:160],
                                extra_evidence={
                                    "collection_prefix": prefix,
                                    "icon_name": icon_name,
                                    "iconify_id": f"{prefix}:{icon_name}",
                                    "brand_names": brand_list,
                                },
                                note=col_note,
                            ),
                        )

                    for lineno, line in enumerate(raw_text.splitlines(), start=1):
                        if not line.strip():
                            continue

                        # 2a. Alibaba iconfont CDN / URL (high-frequency real-world risk in CN projects)
                        m_ali = ALICDN_ICONFONT_RE.search(line)
                        if m_ali:
                            _add_unique(
                                ("cdn", "alibaba_iconfont"),
                                self._template_for_tier(
                                    method="icon_cdn_reference",
                                    icon_source="alibaba-iconfont",
                                    label="阿里 Iconfont 平台外链字体/图标",
                                    declared_license="Per-Icon Author License (No Platform Commercial Grant)",
                                    tier="per_icon_author_risk",
                                    line_no=lineno,
                                    snippet=m_ali.group(0),
                                    extra_evidence={
                                        "url": m_ali.group(0),
                                        "per_icon_author_check_required": True,
                                    },
                                    note="阿里 iconfont 平台本身不提供统一商业授权，每个图标版权归各自上传作者所有，商业项目须逐一核对项目内每个图标的来源与商用授权",
                                ),
                            )

                        # 2b. FontAwesome Kit / Flaticon / Noun Project / Google Material CDN
                        m_fa_kit = FA_KIT_CDN_RE.search(line)
                        if m_fa_kit:
                            _add_unique(
                                ("cdn", "fontawesome_kit"),
                                self._template_for_tier(
                                    method="icon_cdn_reference",
                                    icon_source="fontawesome-kit-cdn",
                                    label="Font Awesome Kit / CDN 外链",
                                    declared_license="Font Awesome Free (CC-BY-4.0) or Pro Commercial",
                                    tier="attribution_or_mixed",
                                    line_no=lineno,
                                    snippet=m_fa_kit.group(0),
                                    extra_evidence={"url": m_fa_kit.group(0)},
                                    note="Font Awesome Kit 可能使用 Free 免费版或 Pro 付费图标，且存在页面浏览量额度条款，须核对所属账号订阅状态与授权凭证",
                                ),
                            )

                        m_flat = FLATICON_CDN_RE.search(line)
                        if m_flat:
                            _add_unique(
                                ("cdn", "flaticon"),
                                self._template_for_tier(
                                    method="icon_cdn_reference",
                                    icon_source="flaticon-cdn",
                                    label="Flaticon 图标外链",
                                    declared_license="Flaticon License (Attribution or Paid Commercial)",
                                    tier="attribution_or_mixed",
                                    line_no=lineno,
                                    snippet=m_flat.group(0),
                                    extra_evidence={"url": m_flat.group(0)},
                                    note="Flaticon 免费版强制要求显著署名，去署名商用须持有 Flaticon Premium 商业订阅凭证",
                                ),
                            )

                        m_noun = NOUN_PROJECT_RE.search(line)
                        if m_noun:
                            _add_unique(
                                ("cdn", "noun_project"),
                                self._template_for_tier(
                                    method="icon_cdn_reference",
                                    icon_source="thenounproject-cdn",
                                    label="The Noun Project 图标外链",
                                    declared_license="CC-BY-3.0 (Free) or NounPro Commercial",
                                    tier="attribution_or_mixed",
                                    line_no=lineno,
                                    snippet=m_noun.group(0),
                                    extra_evidence={"url": m_noun.group(0)},
                                    note="Noun Project 免费图标须按 CC-BY 署名，免署名商用须提供 NounPro 购买凭证",
                                ),
                            )

                        m_mat = GOOGLE_MATERIAL_CDN_RE.search(line)
                        if m_mat:
                            _add_unique(
                                ("cdn", "google_material_icons"),
                                self._template_for_tier(
                                    method="icon_cdn_reference",
                                    icon_source="google-material-icons-cdn",
                                    label="Google Material Icons / Symbols CDN",
                                    declared_license="Apache-2.0",
                                    tier="permissive",
                                    line_no=lineno,
                                    snippet=m_mat.group(0),
                                    extra_evidence={"url": m_mat.group(0)},
                                    note="Google Material Icons/Symbols 采用 Apache-2.0；对外发布建议自托管并保留 LICENSE 声明",
                                ),
                            )

                        # 2c. Code import / require of icon libraries
                        for m_imp in IMPORT_FROM_RE.finditer(line):
                            mod = m_imp.group(1).strip()
                            resolved_mod = mod
                            info = _lookup_package_info(mod)
                            if info is None and npm_alias_map:
                                mod_low = mod.lower()
                                alias_root = (
                                    "/".join(mod_low.split("/")[:2])
                                    if mod_low.startswith("@") and "/" in mod_low
                                    else mod_low.split("/", 1)[0]
                                )
                                mapped_pkg = npm_alias_map.get(mod_low) or npm_alias_map.get(alias_root)
                                if mapped_pkg:
                                    subpath = mod[len(alias_root):] if mod_low != alias_root and mod_low.startswith(alias_root) else ""
                                    resolved_mod = f"{mapped_pkg}{subpath}"
                                    info = _lookup_package_info(resolved_mod)
                            if info is None:
                                continue
                            extra_imp: dict[str, Any] = {"import_specifier": mod}
                            if resolved_mod != mod:
                                extra_imp["resolved_package"] = resolved_mod
                            _add_unique(
                                ("import", resolved_mod.lower()),
                                self._template_for_tier(
                                    method="icon_code_import",
                                    icon_source=resolved_mod,
                                    label=info["label"],
                                    declared_license=info["license"],
                                    tier=info["tier"],
                                    line_no=lineno,
                                    snippet=line.strip()[:160],
                                    extra_evidence=extra_imp,
                                    note=info.get("note"),
                                ),
                            )

                        # (Iconify static references are scanned across multiline source above)

                        # 2e. CSS iconfont / FontAwesome classes
                        m_icf = ICONFONT_CLASS_RE.search(line)
                        if m_icf:
                            _add_unique(
                                ("css", "iconfont_class"),
                                self._template_for_tier(
                                    method="icon_css_class_reference",
                                    icon_source=f"iconfont:icon-{m_icf.group(1)}",
                                    label="CSS iconfont 字体图标引用",
                                    declared_license="Per-Icon Author License (Verify Source)",
                                    tier="per_icon_author_risk",
                                    line_no=lineno,
                                    snippet=m_icf.group(0),
                                    extra_evidence={
                                        "css_icon": f"icon-{m_icf.group(1)}",
                                        "per_icon_author_check_required": True,
                                    },
                                    note="检测到 iconfont 字体图标类引用，请逐一核实对应图标字体的来源（尤其是阿里 iconfont 各上传作者商用授权）",
                                ),
                            )

                        m_fapro = FA_PRO_CLASS_RE.search(line)
                        if m_fapro:
                            _add_unique(
                                ("css", "fa_pro_style"),
                                self._template_for_tier(
                                    method="icon_css_class_reference",
                                    icon_source="fontawesome-pro-css-style",
                                    label="Font Awesome Pro 专属样式类（duotone/thin/light/sharp）",
                                    declared_license="Font Awesome Pro Commercial License",
                                    tier="commercial_paid",
                                    line_no=lineno,
                                    snippet=line.strip()[:160],
                                    extra_evidence={"matched_class": m_fapro.group(0)},
                                    note="fa-duotone / fa-thin / fa-light / fa-sharp 属于 Font Awesome Pro 商业付费样式，须提供有效商业席位凭证",
                                ),
                            )

                        m_fab = FA_BRANDS_CLASS_RE.search(line)
                        if m_fab:
                            bname = (m_fab.group(1) or m_fab.group(2) or "").lower()
                            _add_unique(
                                ("css", f"fa_brand:{bname}"),
                                self._template_for_tier(
                                    method="icon_css_class_reference",
                                    icon_source=f"fa-brands:{bname}",
                                    label=f"Font Awesome Brands 品牌图标（{bname}）",
                                    declared_license="CC-BY-4.0 (Icon) + Third-Party Trademark",
                                    tier="brand_trademark",
                                    line_no=lineno,
                                    snippet=m_fab.group(0),
                                    extra_evidence={"brand_names": [bname] if bname else []},
                                ),
                            )
                        elif FA_FREE_CLASS_RE.search(line):
                            m_faf = FA_FREE_CLASS_RE.search(line)
                            assert m_faf is not None
                            _add_unique(
                                ("css", "fa_free_style"),
                                self._template_for_tier(
                                    method="icon_css_class_reference",
                                    icon_source="fontawesome-free-css",
                                    label="Font Awesome CSS 图标引用",
                                    declared_license="CC-BY-4.0 (Icons) AND OFL-1.1 (Fonts)",
                                    tier="attribution_or_mixed",
                                    line_no=lineno,
                                    snippet=m_faf.group(0),
                                    note="若使用 Font Awesome Free 须保留 CC-BY-4.0 署名与字体许可声明；若实际图标来自 Pro 集须商业授权",
                                ),
                            )

                        # 2f. Local / external static icon asset references in HTML/JS/CSS/ArkTS
                        m_sp = STATIC_ICON_PATH_RE.search(line)
                        if m_sp:
                            ref_path = m_sp.group(1)
                            ref_low = ref_path.lower()
                            is_wiki_desc_page = bool(re.search(r"/wiki/(?:file|image):", ref_low))
                            is_apple_touch_chrome = bool(
                                re.search(r"apple[-_]?touch[-_]?icon", ref_low)
                                or re.search(r"""\brel\s*=\s*["'][^"']*apple-touch-icon[^"']*["']""", line, re.IGNORECASE)
                            )
                            is_webpage_link_chrome = (
                                asset.kind == "webpage"
                                and (
                                    is_apple_touch_chrome
                                    or bool(re.search(r"""<link\b[^>]*\brel\s*=\s*["'][^"']*icon[^"']*["']""", line, re.IGNORECASE))
                                    or bool(re.search(r"""<a\b[^>]*\bhref\s*=""", line, re.IGNORECASE))
                                    or "favicon" in ref_low
                                    or ref_low.startswith(("/static/images/icons/", "/wp-content/themes/"))
                                    or bool(re.search(r"/(?:zh_conversion_icon|oojs_ui_icon_)", ref_low))
                                )
                            )
                            if not is_wiki_desc_page and not is_webpage_link_chrome:
                                clean_stem = re.sub(r"apple[-_]?touch[-_]?icon", "", Path(ref_path.split("?", 1)[0]).stem, flags=re.IGNORECASE)
                                brands = _extract_brand_hits(clean_stem)
                                is_external_ref = ref_low.startswith(("http://", "https://", "//"))
                                ref_label = (
                                    f"代码引用外部图标资源：{ref_path}"
                                    if is_external_ref
                                    else f"代码引用本地图标文件：{ref_path}"
                                )
                                ref_note = (
                                    "代码引用了外部静态图标 URL，请核实对应图标的来源授权并建议在合规确认后自托管"
                                    if is_external_ref
                                    else "代码直接引用了静态图标文件，请核实该图标文件的原创/设计稿来源或开源图标库归属"
                                )
                                _add_unique(
                                    ("static_ref", ref_low),
                                    self._template_for_tier(
                                        method="icon_static_asset_reference",
                                        icon_source=ref_path,
                                        label=ref_label,
                                        declared_license=None,
                                        tier="brand_trademark" if brands else "unverified_custom",
                                        line_no=lineno,
                                        snippet=m_sp.group(0),
                                        extra_evidence={
                                            "referenced_path": ref_path,
                                            "is_external_url": is_external_ref,
                                            "brand_names": brands,
                                        },
                                        note=ref_note,
                                    ),
                                )

                        m_ets = ARKTS_ICON_RES_RE.search(line)
                        if m_ets:
                            res_id = m_ets.group(1)
                            brands = _extract_brand_hits(res_id)
                            _add_unique(
                                ("arkts_res", res_id.lower()),
                                self._template_for_tier(
                                    method="icon_static_asset_reference",
                                    icon_source=res_id,
                                    label=f"ArkTS 图标资源引用：{res_id}",
                                    declared_license=None,
                                    tier="brand_trademark" if brands else "unverified_custom",
                                    line_no=lineno,
                                    snippet=m_ets.group(0),
                                    extra_evidence={"resource_ref": res_id, "brand_names": brands},
                                    note="检测到鸿蒙 ArkTS 媒体图标引用，请确认对应 resources/base/media 图标源文件授权",
                                ),
                            )

            # 3. Local .svg / .ico icon files
            if asset.kind == "image" and ext in {".svg", ".ico"}:
                svg_text = ""
                svg_incomplete = False
                if ext == ".svg":
                    svg_text, svg_truncated, svg_decode_err = _read_bounded_svg_text(path, MAX_ICON_SCAN_BYTES)
                    svg_incomplete = bool(svg_truncated or svg_decode_err)
                    if svg_truncated:
                        icon_warnings.append({
                            "code": "icon_file_truncated",
                            "detector": self.detector_id,
                            "path": asset.path,
                            "message": f"SVG 文件超过 {MAX_ICON_SCAN_BYTES} 字节安全读取上限，仅检查前 1 MiB 头部元数据",
                        })
                    if svg_decode_err:
                        icon_warnings.append({
                            "code": "icon_svg_decode_error",
                            "detector": self.detector_id,
                            "path": asset.path,
                            "message": "SVG 文件编码解析异常，可能存在未完整读取的内嵌许可或 RDF 元数据",
                        })

                titles = [
                    re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()
                    for m in SVG_TITLE_RE.finditer(SVG_XML_COMMENT_RE.sub("", svg_text))
                ]
                brand_hits = sorted({brand for probe in [Path(asset.path).stem, *titles] for brand in _extract_brand_hits(probe)})
                simple_icons_brand = _detect_simple_icons_brand_title(svg_text) if (svg_text and not svg_incomplete) else None
                if simple_icons_brand and simple_icons_brand.lower() not in {b.lower() for b in brand_hits}:
                    brand_hits = sorted(set(brand_hits) | {simple_icons_brand.lower()})
                embedded_licenses, svg_xml_parse_err = (
                    _extract_svg_embedded_licenses_with_status(svg_text) if svg_text else ([], False)
                )
                embedded_raster_licenses, embedded_rasters = (
                    _inspect_svg_embedded_rasters(svg_text) if svg_text else ([], [])
                )
                for rlic in embedded_raster_licenses:
                    if rlic.lower() not in {x.lower() for x in embedded_licenses}:
                        embedded_licenses.append(rlic)
                if svg_xml_parse_err:
                    svg_incomplete = True
                    icon_warnings.append({
                        "code": "icon_svg_xml_parse_error",
                        "detector": self.detector_id,
                        "path": asset.path,
                        "message": "SVG 文件 XML 解析失败，可能存在未完整读取的内嵌许可或 RDF 元数据",
                    })
                declared_lic = (
                    " AND ".join(f"({e})" if " " in e else e for e in embedded_licenses)
                    if len(embedded_licenses) > 1
                    else (embedded_licenses[0] if embedded_licenses else None)
                )
                svg_lib_sig = _detect_svg_library_signature(svg_text) if (svg_text and not svg_incomplete) else None
                if svg_lib_sig and svg_lib_sig.get("class_attr"):
                    brand_hits = sorted(set(brand_hits) | set(_extract_brand_hits(str(svg_lib_sig["class_attr"]))))

                if svg_text and SVG_FA_PRO_RE.search(svg_text):
                    _add_unique(
                        ("svg", "fa_pro"),
                        self._template_for_tier(
                            method="icon_svg_header_inspection",
                            icon_source="svg-fontawesome-pro",
                            label="本地 SVG 文件包含 Font Awesome Pro 商业头注释",
                            declared_license="Font Awesome Pro Commercial License",
                            tier="commercial_paid",
                            line_no=1,
                            snippet=svg_text[:160].replace("\n", " "),
                            extra_evidence={
                                "svg_titles": titles[:3],
                                "embedded_declared_license": declared_lic,
                                "embedded_declared_licenses": embedded_licenses,
                                "svg_metadata_incomplete": svg_incomplete,
                            },
                            note="该 SVG 文件头部包含 Font Awesome Pro 标识，商用前须核验有效商业授权凭证",
                            asset_ledger_entry=icon_file_ledger,
                            asset_ledger_basis=icon_file_ledger_basis,
                            allow_resource_ledger=False,
                        ),
                    )
                elif svg_text and SVG_PLATFORM_RE.search(svg_text):
                    m_plat = SVG_PLATFORM_RE.search(svg_text)
                    assert m_plat is not None
                    plat_name = m_plat.group(1)
                    _add_unique(
                        ("svg", f"platform:{plat_name.lower()}"),
                        self._template_for_tier(
                            method="icon_svg_header_inspection",
                            icon_source=f"svg-{plat_name.lower()}",
                            label=f"本地 SVG 文件包含外部图标/素材平台标识（{plat_name}）",
                            declared_license=declared_lic or f"{plat_name} Platform License",
                            tier="per_icon_author_risk",
                            line_no=1,
                            snippet=m_plat.group(0),
                            extra_evidence={
                                "platform": plat_name,
                                "per_icon_author_check_required": True,
                                "embedded_declared_license": declared_lic,
                                "embedded_declared_licenses": embedded_licenses,
                                "svg_metadata_incomplete": svg_incomplete,
                            },
                            note=f"SVG 注释/元数据包含 {plat_name} 来源标识，须保留原始单图标商业授权或署名凭证",
                            asset_ledger_entry=icon_file_ledger,
                            asset_ledger_basis=icon_file_ledger_basis,
                            allow_resource_ledger=False,
                        ),
                    )
                elif svg_text and SVG_FA_FREE_RE.search(svg_text):
                    _add_unique(
                        ("svg", "fa_free"),
                        self._template_for_tier(
                            method="icon_svg_header_inspection",
                            icon_source="svg-fontawesome-free",
                            label="本地 SVG 文件来自 Font Awesome Free",
                            declared_license="CC-BY-4.0",
                            tier="attribution_or_mixed",
                            line_no=1,
                            snippet=svg_text[:160].replace("\n", " "),
                            extra_evidence={
                                "embedded_declared_license": declared_lic,
                                "embedded_declared_licenses": embedded_licenses,
                                "svg_metadata_incomplete": svg_incomplete,
                            },
                            note="Font Awesome Free SVG 采用 CC-BY-4.0，请按协议保留版权与来源署名",
                            asset_ledger_entry=icon_file_ledger,
                            asset_ledger_basis=icon_file_ledger_basis,
                            allow_resource_ledger=False,
                        ),
                    )
                elif embedded_licenses:
                    all_permissive = all(
                        classify_license_expression(expr) == "permissive" for expr in embedded_licenses
                    )
                    _add_unique(
                        ("svg", "declared_license"),
                        self._template_for_tier(
                            method="icon_svg_header_inspection",
                            icon_source="svg-embedded-license",
                            label=f"本地 SVG 声明许可：{declared_lic}",
                            declared_license=declared_lic,
                            tier="permissive" if all_permissive else "attribution_or_mixed",
                            line_no=1,
                            snippet="; ".join(embedded_licenses)[:160],
                            extra_evidence={
                                "embedded_declared_license": declared_lic,
                                "embedded_declared_licenses": embedded_licenses,
                                "svg_metadata_incomplete": svg_incomplete,
                            },
                            asset_ledger_entry=icon_file_ledger,
                            asset_ledger_basis=icon_file_ledger_basis,
                            allow_resource_ledger=False,
                        ),
                    )
                elif svg_lib_sig and not brand_hits:
                    _add_unique(
                        ("svg", f"lib_sig:{svg_lib_sig['icon_source']}"),
                        self._template_for_tier(
                            method="icon_svg_library_signature",
                            icon_source=svg_lib_sig["icon_source"],
                            label=svg_lib_sig["label"],
                            declared_license=svg_lib_sig["license"],
                            tier="permissive",
                            line_no=1,
                            snippet=svg_lib_sig["snippet"],
                            extra_evidence={
                                "library": svg_lib_sig["icon_source"],
                                "signature_kind": svg_lib_sig["signature_kind"],
                                "svg_titles": titles[:3],
                                "embedded_declared_license": declared_lic,
                                "embedded_declared_licenses": embedded_licenses,
                                "svg_metadata_incomplete": svg_incomplete,
                            },
                            note=svg_lib_sig["note"],
                            asset_ledger_entry=icon_file_ledger,
                            asset_ledger_basis=icon_file_ledger_basis,
                            allow_resource_ledger=False,
                        ),
                    )
                elif icon_file_ledger is not None or svg_incomplete:
                    _add_unique(
                        ("svg", "ledger_bound_icon"),
                        self._template_for_tier(
                            method="icon_svg_header_inspection",
                            icon_source=f"local-icon:{asset.path}",
                            label=f"本地独立图标文件台账核验（{asset.path}）",
                            declared_license=(icon_file_ledger.get("license") if icon_file_ledger else None),
                            tier="unverified_custom",
                            line_no=1 if ext == ".svg" else None,
                            snippet=asset.path,
                            extra_evidence={
                                "embedded_declared_license": declared_lic,
                                "embedded_declared_licenses": embedded_licenses,
                                "svg_metadata_incomplete": svg_incomplete,
                            },
                            asset_ledger_entry=icon_file_ledger,
                            asset_ledger_basis=icon_file_ledger_basis,
                            allow_resource_ledger=False,
                        ),
                    )

                if brand_hits:
                    _add_unique(
                        ("svg_brand", ",".join(brand_hits)),
                        self._template_for_tier(
                            method="icon_brand_trademark_notice",
                            icon_source=f"brand-logo:{','.join(brand_hits)}",
                            label=f"疑似第三方品牌 Logo 图标文件（{', '.join(brand_hits)}）",
                            declared_license=declared_lic,
                            tier="brand_trademark",
                            line_no=1 if ext == ".svg" else None,
                            snippet=f"{asset.path} (brands: {', '.join(brand_hits)})",
                            extra_evidence={
                                "brand_names": brand_hits,
                                "trademark_brand_detected": True,
                                "embedded_declared_license": declared_lic,
                                "embedded_declared_licenses": embedded_licenses,
                                "svg_metadata_incomplete": svg_incomplete,
                            },
                            note="文件名或 SVG 标题命中第三方知名品牌商标关键词；即使图形来自开源 SVG 库，仍受《商标法》保护，商业展示不得造成官方背书或商标混淆",
                            asset_ledger_entry=icon_file_ledger,
                            asset_ledger_basis=icon_file_ledger_basis,
                            allow_resource_ledger=False,
                        ),
                    )

            if asset_findings:
                findings_by_asset[asset.asset_id] = asset_findings

        return WorkspaceDetectorResult(
            raw={"icon_references": raw_hits, "total_hits": len(raw_hits)},
            findings_by_asset=findings_by_asset,
            warnings=icon_warnings,
        )

    def evaluate_with_context(
        self,
        result: WorkspaceDetectorResult,
        usage: UsageContext,
    ) -> WorkspaceDetectorResult:
        evaluated_map: dict[str, list[dict[str, Any]]] = {}
        for asset_key, templates in result.findings_by_asset.items():
            out_list: list[dict[str, Any]] = []
            for raw_template in templates:
                template = deepcopy(raw_template)
                ev = template.get("evidence", {})
                tier = str(ev.get("icon_tier") or "unverified_custom")
                ledger = ev.get("ledger_record")
                note = str(ev.get("note") or "")
                icon_source = str(ev.get("icon_source") or "icon")

                # Check if explicitly cleared in resource-specific or exact-SHA256 standalone-icon rights ledger
                match_basis = str(ev.get("ledger_match_basis") or "none")
                declared_lic = template["license"].get("declared")
                declared_lic_cat = classify_license_expression(declared_lic)
                embedded_lic_list: list[str] = []
                raw_emb_list = ev.get("embedded_declared_licenses")
                if isinstance(raw_emb_list, list):
                    embedded_lic_list = [str(x) for x in raw_emb_list if isinstance(x, str) and x.strip()]
                elif isinstance(ev.get("embedded_declared_license"), str) and ev["embedded_declared_license"].strip():
                    embedded_lic_list = [ev["embedded_declared_license"].strip()]
                emb_state, emb_reasons, emb_triggers = evaluate_conjunctive_usage_restrictions(
                    embedded_lic_list, usage
                )
                all_icon_dims_known = (
                    usage.distribution != "unknown" and usage.modifications != "unknown"
                )

                # Independent embedded NC / ND / joint-OR restrictions inside the SVG file ALWAYS take precedence
                # (evaluated BEFORE catalog inference, path-only handling, or exact-hash ledger clearance!)
                if emb_state == "conflict":
                    extra_invalid: list[str] = []
                    if isinstance(ledger, dict):
                        _ok_tmp, tmp_gaps = ledger_covers_usage(ledger, usage)
                        extra_invalid = [g for g in tmp_gaps if "类型无效" in g or "cleared == false" in g]
                    conds = list(emb_reasons)
                    if tier == "brand_trademark":
                        conds.append("third_party_trademark_guidelines_apply")
                    template["status"] = "confirmed_conflict"
                    template["risk"] = "high"
                    template["license"]["concluded"] = None
                    template["license"]["conditions"] = conds
                    template["license"]["scope_checked"] = bool(
                        (usage.commercial_use != "unknown" or "non_commercial_restriction" in emb_reasons)
                        and all_icon_dims_known
                        and not extra_invalid
                        and match_basis != "path_candidate_only"
                    )
                    template["missing_evidence"] = [
                        f"本地图标文件内嵌许可声明与当前使用场景冲突（{'；'.join(emb_triggers)}）；不得由外部台账或目录推断直接覆盖",
                        *extra_invalid,
                    ]
                    template["recommendations"] = [
                        "替换为允许当前商业/修改分发场景的开源或商业授权图标，或另行获取权利人书面授权并替换不含限制声明的正式授权文件"
                    ]
                    out_list.append(template)
                    continue

                if emb_state == "needs_info":
                    extra_invalid = []
                    if isinstance(ledger, dict):
                        _ok_tmp, tmp_gaps = ledger_covers_usage(ledger, usage)
                        extra_invalid = [g for g in tmp_gaps if "类型无效" in g or "cleared == false" in g]
                    conds = list(emb_reasons)
                    if tier == "brand_trademark":
                        conds.append("third_party_trademark_guidelines_apply")
                    template["status"] = "needs_information"
                    template["risk"] = "medium"
                    template["license"]["concluded"] = None
                    template["license"]["conditions"] = conds
                    template["license"]["scope_checked"] = False
                    template["missing_evidence"] = [
                        f"本地图标文件内嵌受限条款（{'；'.join(emb_triggers)}），但尚未明确修改或分发场景（modifications/distribution=unknown）",
                        *extra_invalid,
                    ]
                    template["recommendations"] = ["明确修改与分发范围；若涉及修改并公开/分发须替换或另行取得书面授权"]
                    out_list.append(template)
                    continue

                if isinstance(ledger, dict):
                    ok_l, gaps_l = ledger_covers_usage(ledger, usage)
                    ledger_lic = ledger.get("license")
                    effective_lic_expr = ledger_lic if ledger_lic else declared_lic
                    led_state, led_reasons = evaluate_expression_usage_restrictions(effective_lic_expr, usage)
                    if match_basis == "path_candidate_only":
                        path_conflict = led_state == "conflict"
                        template["status"] = "candidate_match"
                        template["risk"] = (
                            "high"
                            if path_conflict
                            else ("medium" if (gaps_l or usage.commercial_use == "yes" or led_state == "needs_info") else "needs_evidence")
                        )
                        template["license"]["concluded"] = None
                        template["license"]["scope_checked"] = False
                        if path_conflict:
                            template["license"]["conditions"] = [f"{r}_candidate" for r in led_reasons]
                        template["missing_evidence"] = [
                            (
                                "本地图标文件仅按相对路径匹配到标明限制条款（NC/ND）的候选台账（未绑定 SHA-256），请核验当前文件真实来源与适用授权"
                                if path_conflict
                                else "本地图标文件仅按相对路径匹配到未绑定 SHA-256 的授权台账，无法防止替换文件误用旧授权"
                            ),
                            *gaps_l,
                        ]
                        template["recommendations"] = [
                            "核实图标文件真实内容并将其精确 SHA-256 写入 --rights-ledger 后完成清权"
                        ]
                        out_list.append(template)
                        continue
                    # Joint NC / ND / OR-alternative conflict in exact-hash / resource ledger overrides commercial_ok / modification_ok!
                    if match_basis in {"sha256_verified", "resource_verified"} and led_state == "conflict":
                        extra_invalid = [g for g in gaps_l if "类型无效" in g or "cleared == false" in g]
                        conds = list(led_reasons)
                        if tier == "brand_trademark":
                            conds.append("third_party_trademark_guidelines_apply")
                        template["status"] = "confirmed_conflict"
                        template["risk"] = "high"
                        template["license"]["concluded"] = None
                        template["license"]["conditions"] = conds
                        template["license"]["scope_checked"] = bool(
                            (usage.commercial_use != "unknown" or "non_commercial_restriction" in led_reasons)
                            and all_icon_dims_known
                            and not extra_invalid
                        )
                        template["missing_evidence"] = [
                            f"图标授权台账或文件声明许可（{effective_lic_expr}）的所有可选分支均与当前使用场景冲突；不得仅凭布尔标记覆盖 NC/ND 限制",
                            *extra_invalid,
                        ]
                        template["recommendations"] = [
                            "替换为允许当前商业与修改分发场景的开源或商业授权图标，或另行取得权利人书面授权协议"
                        ]
                        out_list.append(template)
                        continue
                    if match_basis in {"sha256_verified", "resource_verified"} and led_state == "needs_info":
                        extra_invalid = [g for g in gaps_l if "类型无效" in g or "cleared == false" in g]
                        conds = list(led_reasons)
                        if tier == "brand_trademark":
                            conds.append("third_party_trademark_guidelines_apply")
                        template["status"] = "needs_information"
                        template["risk"] = "medium"
                        template["license"]["concluded"] = None
                        template["license"]["conditions"] = conds
                        template["license"]["scope_checked"] = False
                        template["missing_evidence"] = [
                            f"图标授权台账声明许可（{effective_lic_expr}）包含限制条款，需补充修改/分发场景信息后方可确认清权",
                            *extra_invalid,
                        ]
                        template["recommendations"] = ["补充修改与分发范围；若涉及冲突用途须替换或另行取得书面授权"]
                        out_list.append(template)
                        continue
                    if ok_l and usage.commercial_use != "unknown" and all_icon_dims_known and match_basis in {"sha256_verified", "resource_verified"}:
                        if ev.get("svg_metadata_incomplete"):
                            template["status"] = "needs_information"
                            template["risk"] = "medium" if usage.commercial_use == "yes" else "needs_evidence"
                            template["license"]["concluded"] = None
                            template["license"]["scope_checked"] = False
                            template["missing_evidence"] = [
                                "SVG 文件超出读取上限或编码解析异常，未能完整读取内嵌许可与 RDF 元数据，暂不自动授予 verified_license"
                            ]
                            template["recommendations"] = [
                                "人工核查该 SVG 文件完整编码与尾部 RDF 元数据，确认无隐藏非商用或禁止演绎限制后再完成清权"
                            ]
                            out_list.append(template)
                            continue
                        if tier == "brand_trademark":
                            template["status"] = "candidate_match"
                            template["risk"] = "low"
                            template["license"]["concluded"] = ledger.get("license") or declared_lic
                            template["license"]["scope_checked"] = True
                            template["license"]["conditions"] = ["third_party_trademark_guidelines_apply"]
                            template["missing_evidence"] = [
                                "图标图形授权已在台账核验，但涉及第三方品牌标识，仍须遵守对应品牌商标使用规范（Brand Guidelines）"
                            ]
                            template["recommendations"] = [
                                "请确保仅在规范指示性场景下使用该品牌标识，避免产生官方背书或商标混淆"
                            ]
                        else:
                            template["status"] = "verified_license"
                            template["risk"] = "low"
                            template["license"]["concluded"] = ledger.get("license") or declared_lic
                            template["license"]["scope_checked"] = True
                            template["missing_evidence"] = []
                            template["recommendations"] = [
                                "图标资产已在 --rights-ledger 授权台账按精确资源/哈希核验通过；请保留必要版权声明"
                            ]
                        out_list.append(template)
                        continue
                    elif gaps_l:
                        template["missing_evidence"] = list(gaps_l)
                else:
                    dec_state, dec_reasons = evaluate_expression_usage_restrictions(declared_lic, usage)
                    if dec_state == "conflict":
                        conds = list(dec_reasons)
                        if tier == "brand_trademark":
                            conds.append("third_party_trademark_guidelines_apply")
                        template["status"] = "confirmed_conflict"
                        template["risk"] = "high"
                        template["license"]["concluded"] = None
                        template["license"]["conditions"] = conds
                        template["license"]["scope_checked"] = bool(
                            (usage.commercial_use != "unknown" or "non_commercial_restriction" in dec_reasons)
                            and all_icon_dims_known
                        )
                        template["missing_evidence"] = [
                            f"图标声明许可（{declared_lic}）的所有可选分支均与当前使用场景冲突"
                        ]
                        template["recommendations"] = [
                            "替换为允许当前商业/修改分发场景的开源或商业授权图标，或另行取得权利人书面授权并写入 --rights-ledger"
                        ]
                        out_list.append(template)
                        continue

                if tier == "commercial_paid":
                    template["status"] = "candidate_match"
                    template["risk"] = "high" if usage.commercial_use == "yes" else "medium"
                    template["license"]["conditions"] = ["commercial_license_required"]
                    template["missing_evidence"] = [
                        note or f"检测到商业付费图标资源（{icon_source}），授权台账中未查到有效商业席位或订阅凭证"
                    ]
                    if icon_source.lower() == "flaticon-cdn":
                        template["recommendations"] = [
                            "核实 Flaticon 免费版显著署名要求，或在 --rights-ledger 中补充 Flaticon Premium 商业订阅授权凭证；也可替换为 Lucide（ISC）/ Heroicons（MIT）/ Tabler（MIT）/ Remix Icon（Apache-2.0）等开源商用图标库"
                        ]
                    else:
                        template["recommendations"] = [
                            "在 --rights-ledger 中补充商业图标库订阅/席位凭证，或替换为 Lucide（ISC）/ Heroicons（MIT）/ Tabler（MIT）/ Remix Icon（Apache-2.0）等开源商用图标库"
                        ]
                elif tier == "per_icon_author_risk":
                    template["status"] = "needs_information"
                    template["risk"] = "high" if usage.commercial_use == "yes" else "medium"
                    template["license"]["conditions"] = ["per_icon_author_verification_required"]
                    template["missing_evidence"] = [
                        note or f"检测到多作者混杂图标平台引用（{icon_source}），平台不提供统一商用授权"
                    ]
                    template["recommendations"] = [
                        "逐一核对所用每枚图标的原始上传作者与商用授权并留存截图，或统一迁移至明确宽松开源图标库（如 Lucide / IconPark / Remix Icon）"
                    ]
                elif tier == "brand_trademark":
                    template["status"] = "candidate_match"
                    template["risk"] = "medium" if usage.commercial_use in {"yes", "unknown"} else "low"
                    template["license"]["conditions"] = ["third_party_trademark_guidelines_apply"]
                    template["missing_evidence"] = [
                        note or f"图标涉及第三方品牌标识（{icon_source}），开源图标库许可不授予商标使用权"
                    ]
                    template["recommendations"] = [
                        "核对对应品牌官方 Brand Guidelines，仅在合理指示性说明场景下规范使用，避免误导为官方合作或背书"
                    ]
                elif tier == "attribution_or_mixed":
                    template["status"] = "candidate_match"
                    template["risk"] = "medium" if usage.commercial_use == "yes" else "low"
                    template["license"]["conditions"] = ["retain_attribution_and_license"]
                    template["missing_evidence"] = [
                        note or f"图标库（{icon_source}）包含 CC-BY 或混合许可条款，须确认署名与许可文本随附"
                    ]
                    template["recommendations"] = [
                        _tailored_attribution_or_mixed_recommendation(icon_source)
                    ]
                elif tier == "aggregator":
                    template["status"] = "needs_information"
                    template["risk"] = "needs_evidence"
                    template["license"]["conditions"] = ["check_sub_collection_licenses"]
                    template["missing_evidence"] = [
                        note or f"图标聚合包（{icon_source}）包含多套不同许可的子图标集，须核查代码实际导入的子集前缀"
                    ]
                    template["recommendations"] = [
                        "结合下方代码具体 import/icon 前缀发现，逐套确认所选子图标集的许可与商标边界"
                    ]
                elif tier == "permissive":
                    template["status"] = "candidate_match"
                    template["risk"] = "low"
                    template["license"]["concluded"] = None
                    template["license"]["scope_checked"] = False
                    template["license"]["conditions"] = ["retain_copyright_notice"]
                    template["missing_evidence"] = (
                        ["命中已知宽松开源图标库参考目录；仍请以实际安装版本包内 LICENSE 文件或 lockfile 核验为准"]
                        if usage.commercial_use != "unknown"
                        else [
                            "命中已知宽松开源图标库参考目录，但尚未提供商业/分发使用场景（commercial_use=unknown）",
                            "仍请以实际安装版本包内 LICENSE 文件为准",
                        ]
                    )
                    template["recommendations"] = [
                        f"已识别常见宽松开源图标库（参考许可：{template['license'].get('declared')}）；对外分发时请在第三方致谢/NOTICE 中保留实际版本版权声明与许可文本"
                    ]
                else:
                    template["status"] = "needs_information"
                    template["risk"] = "needs_evidence"
                    template["missing_evidence"] = [
                        note or f"代码引用了自定义/本地图标文件（{icon_source}），缺少原创设计稿或第三方图库授权凭证"
                    ]
                    template["recommendations"] = [
                        "确认该本地图标是团队原创（保留设计源文件）或补充第三方来源与商用授权至 --rights-ledger"
                    ]

                out_list.append(template)
            evaluated_map[asset_key] = out_list

        return WorkspaceDetectorResult(
            raw=result.raw,
            findings_by_asset=evaluated_map,
            derived_assets=result.derived_assets,
            failed_asset_ids=result.failed_asset_ids,
            errors=result.errors,
            warnings=result.warnings,
        )
