from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
DOCUMENTS = (
    "README.md",
    "THIRD_PARTY_NOTICES.md",
    "skills/rights-precheck/SKILL.md",
    "skills/rights-precheck/references/input-contracts.md",
)

missing = []
broken = []
empty = []

markdown_link = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
html_link = re.compile(r"<(?:a|img)\b[^>]*?\s(?:href|src)\s*=\s*([\"'])(.*?)\1", re.IGNORECASE)
for name in DOCUMENTS:
    path = ROOT / name
    if not path.is_file():
        missing.append(name)
        continue
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        empty.append(name)
    targets = markdown_link.findall(text)
    targets.extend(match.group(2) for match in html_link.finditer(text))
    for raw in targets:
        raw = raw.strip()
        if raw.startswith(("https://", "http://", "mailto:", "#")):
            continue
        target = raw.split("#", 1)[0].strip()
        if target and not (path.parent / target).exists():
            broken.append((name, raw))

print(f"markdown_files={len(DOCUMENTS) - len(missing)}")
print(f"missing={missing}")
print(f"empty={empty}")
print(f"broken_local_links={broken}")

if missing or empty or broken:
    sys.exit(1)
