from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
EXPECTED = {
    "README.md",
    "plan/00-product-scope.md",
    "plan/01-architecture-and-schema.md",
    "plan/02-roadmap.md",
    "research/01-code.md",
    "research/02-articles.md",
    "research/03-images.md",
    "research/04-fonts.md",
    "research/05-audio.md",
    "research/06-video.md",
    "research/07-license-risks.md",
}

files = sorted(DOCS.rglob("*.md"))
relative = {p.relative_to(DOCS).as_posix() for p in files}
missing = EXPECTED - relative
extra = relative - EXPECTED
broken = []
empty = []

link_pattern = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
for path in files:
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        empty.append(path.relative_to(ROOT).as_posix())
    for match in link_pattern.finditer(text):
        raw = match.group(1).strip()
        if raw.startswith(("kimi-cite://", "https://", "http://", "mailto:", "#")):
            continue
        target = raw.split("#", 1)[0].strip()
        if not target:
            continue
        if " " in target and target.endswith(('"citation"', "'citation'")):
            target = target.rsplit(" ", 1)[0]
        resolved = (path.parent / target).resolve()
        if not resolved.exists():
            broken.append((path.relative_to(ROOT).as_posix(), raw))

print(f"markdown_files={len(files)}")
print(f"total_bytes={sum(p.stat().st_size for p in files)}")
print(f"missing={sorted(missing)}")
print(f"extra={sorted(extra)}")
print(f"empty={empty}")
print(f"broken_local_links={broken}")
for path in files:
    print(f"{path.relative_to(ROOT).as_posix()}: {path.stat().st_size} bytes")

if missing or empty or broken:
    sys.exit(1)
