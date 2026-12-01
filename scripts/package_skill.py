from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]
DESTINATION = ROOT / "dist" / "rights-precheck"

if DESTINATION.exists():
    shutil.rmtree(DESTINATION)
DESTINATION.mkdir(parents=True)

shutil.copy2(
    ROOT / "skills" / "rights-precheck" / "SKILL.md",
    DESTINATION / "SKILL.md",
)
shutil.copy2(ROOT / "pyproject.toml", DESTINATION / "pyproject.toml")
(DESTINATION / "scripts").mkdir()
shutil.copy2(
    ROOT / "scripts" / "rights_precheck.py",
    DESTINATION / "scripts" / "rights_precheck.py",
)
shutil.copytree(
    ROOT / "src",
    DESTINATION / "src",
    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
)
print(DESTINATION)
