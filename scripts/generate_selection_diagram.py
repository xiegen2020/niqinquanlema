from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

ROOT = Path(__file__).resolve().parent
OUT = ROOT.parent / "docs" / "assets" / "open-source-selection-roadmap.png"


def choose_cjk_font():
    preferred = [
        "Noto Sans CJK SC", "Noto Sans CJK JP", "Source Han Sans SC",
        "Microsoft YaHei", "SimHei", "WenQuanYi Zen Hei", "Arial Unicode MS",
    ]
    available = {f.name for f in font_manager.fontManager.ttflist}
    for name in preferred:
        if name in available:
            return name
    return "DejaVu Sans"


font_name = choose_cjk_font()
plt.rcParams["font.family"] = font_name
plt.rcParams["axes.unicode_minus"] = False

fig, ax = plt.subplots(figsize=(18, 10), dpi=160)
fig.patch.set_facecolor("#F7F8FC")
ax.set_facecolor("#F7F8FC")
ax.set_xlim(0, 18)
ax.set_ylim(0, 10)
ax.axis("off")

ax.text(
    0.7, 9.35, "跨媒介版权与许可风险预检：开源组件集成路线",
    fontsize=25, fontweight="bold", color="#172033", va="center"
)
ax.text(
    0.72, 8.86, "普通工具负责提取、匹配与去重；AI 负责疑难项和证据报告",
    fontsize=13, color="#5A6475", va="center"
)


def box(x, y, w, h, title, lines, color, title_color="#FFFFFF", body_color="#172033"):
    shadow = FancyBboxPatch(
        (x + 0.05, y - 0.06), w, h,
        boxstyle="round,pad=0.02,rounding_size=0.16",
        linewidth=0, facecolor="#D9DDE8", alpha=0.55, zorder=1
    )
    ax.add_patch(shadow)
    outer = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.02,rounding_size=0.16",
        linewidth=1.2, edgecolor=color, facecolor="#FFFFFF", zorder=2
    )
    ax.add_patch(outer)
    header = FancyBboxPatch(
        (x, y + h - 0.72), w, 0.72,
        boxstyle="round,pad=0.02,rounding_size=0.16",
        linewidth=0, facecolor=color, zorder=3
    )
    ax.add_patch(header)
    ax.add_patch(plt.Rectangle((x, y + h - 0.72), w, 0.35, linewidth=0, facecolor=color, zorder=3))
    ax.text(x + 0.22, y + h - 0.37, title, fontsize=16, fontweight="bold", color=title_color, va="center", zorder=4)
    for idx, line in enumerate(lines):
        ax.text(x + 0.25, y + h - 1.10 - idx * 0.43, line, fontsize=11.5, color=body_color, va="center", zorder=4)


def arrow(x1, y1, x2, y2, color="#8993A7"):
    ax.add_patch(FancyArrowPatch(
        (x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=16,
        linewidth=1.7, color=color, connectionstyle="arc3,rad=0", zorder=5
    ))


box(0.7, 5.65, 4.0, 2.55, "第 0 步｜共用底座", [
    "• 素材清单与 MIME 路由",
    "• SHA-256、缓存与去重",
    "• 全局使用场景与授权台账",
    "• 统一证据、风险等级和报告",
], "#3E5C76")

box(5.35, 5.65, 3.65, 2.55, "第 1 步｜代码", [
    "ORT：依赖解析与政策编排",
    "ScanCode：许可与版权检测",
    "REUSE：逐文件声明校验",
    "备选：licensee / Syft / Trivy",
], "#2B6F77")

box(9.65, 5.65, 3.65, 2.55, "第 2 步｜文章", [
    "Docling / Trafilatura：提取",
    "Extruct：署名与许可元数据",
    "SearXNG*：候选来源检索",
    "datasketch + RapidFuzz：比对",
], "#4361A8")

box(13.95, 5.65, 3.35, 2.55, "第 3 步｜声音", [
    "Panako*：私有曲库 POC",
    "Chromaprint + AcoustID*",
    "faster-whisper：歌词辅助",
    "Essentia*：翻唱研究分支",
], "#6C5A9E")

box(5.35, 1.55, 3.65, 2.75, "第 4 步｜图片／字体", [
    "ExifTool / c2patool",
    "ImageHash / OpenCV",
    "fontTools / FreeType",
    "Google Fonts / Noto CJK",
], "#A45A2A")

box(9.65, 1.55, 3.65, 2.75, "第 5 步｜视频", [
    "FFmpeg：拆包、代理与抽帧",
    "PySceneDetect：场景边界",
    "pysubs2 / RapidOCR：文字",
    "OpenCV / ImageHash / sklearn",
], "#8A4B63")

box(13.95, 1.55, 3.35, 2.75, "自研编排层", [
    "文字事件去重与样式聚类",
    "原视频代表帧和时间轴",
    "检测器结果标准化",
    "人工复核与安全替换建议",
], "#5B6472")

arrow(4.72, 6.93, 5.28, 6.93)
arrow(9.02, 6.93, 9.58, 6.93)
arrow(13.32, 6.93, 13.88, 6.93)
arrow(15.62, 5.58, 7.18, 4.40)
arrow(9.02, 2.93, 9.58, 2.93)
arrow(13.32, 2.93, 13.88, 2.93)

ax.text(
    0.78, 0.76,
    "*  AGPL、专利、外部服务、字体或模型／数据许可必须单独核验；未命中不等于无风险。",
    fontsize=12.2, color="#8B3A3A", va="center", fontweight="bold"
)
ax.text(
    0.78, 0.35,
    "人物肖像不设模块：检测到人脸时只提示可能涉及人像授权，不识别身份、不联网搜脸。",
    fontsize=12.2, color="#4C566A", va="center"
)

plt.savefig(OUT, bbox_inches="tight", facecolor=fig.get_facecolor())
print(f"saved={OUT}")
print(f"font={font_name}")
