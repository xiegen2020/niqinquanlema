"""Regression tests for v0.3.0 release-hardening fixes (P1/P2 audit findings)."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import zipfile

from PIL import Image, PngImagePlugin
import pytest

from rights_precheck import cli
from rights_precheck.detectors.image_inspect import ImageInspectionDetector
from rights_precheck.engine import ScanEngine
from rights_precheck.inventory import resolve_git_changed_paths, scan_inventory, sha256_file
from rights_precheck.models import UsageContext
from rights_precheck.report_bundle import write_markdown_report_bundle_from_run_dir


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(cwd), check=True, capture_output=True, text=True)


def _load_package_skill_module():
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "package_skill.py"
    spec = importlib.util.spec_from_file_location("package_skill_mod", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_git_incremental_scan_handles_unicode_dotfiles_and_invalid_ref(tmp_path: Path) -> None:
    repo = tmp_path / "git_repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")
    # Force Git default quotepath=true to reproduce octal escaping of CJK filenames.
    _git(repo, "config", "core.quotepath", "true")

    (repo / "base.md").write_text("baseline\n", encoding="utf-8")
    (repo / "剪辑稿.md").write_text("v1\n", encoding="utf-8")
    (repo / ".rights-policy.yaml").write_text("version: 1\n", encoding="utf-8")
    (repo / "plain.md").write_text("v1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # Modify tracked Chinese file, dotfile, and plain file, plus add an untracked Chinese dotfile.
    (repo / "剪辑稿.md").write_text("v2 modified\n", encoding="utf-8")
    (repo / ".rights-policy.yaml").write_text("version: 2\n", encoding="utf-8")
    (repo / "plain.md").write_text("v2 modified\n", encoding="utf-8")
    (repo / ".隐藏稿.md").write_text("new untracked\n", encoding="utf-8")

    changed = resolve_git_changed_paths(repo)
    assert {"剪辑稿.md", ".rights-policy.yaml", "plain.md", ".隐藏稿.md"} <= changed

    inv = scan_inventory(repo, tmp_path / "out", include_paths=changed)
    paths = {item.asset.path for item in inv.items}
    assert {"剪辑稿.md", ".rights-policy.yaml", "plain.md", ".隐藏稿.md"} <= paths
    assert "base.md" not in paths

    with pytest.raises(ValueError, match="invalid git ref"):
        resolve_git_changed_paths(repo, "refs/heads/does-not-exist-xyz")

    with pytest.raises(ValueError, match="invalid git ref"):
        resolve_git_changed_paths(repo, "--help")

    rc = cli.main([
        "scan",
        str(repo),
        "--output",
        str(tmp_path / "cli_out"),
        "--detectors",
        "none",
        "--git-diff",
        "nonexistent-branch-ref",
    ])
    assert rc == 3


def test_report_bundle_reexport_uses_archived_evidence_and_rejects_mutated_source(tmp_path: Path) -> None:
    media = tmp_path / "media"
    media.mkdir()
    img_path = media / "stock.png"
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Credit", "Getty Images / Staff Photographer")
    Image.new("RGB", (64, 64), (200, 30, 30)).save(img_path, format="PNG", pnginfo=meta)
    orig_sha = sha256_file(img_path)

    out_root = tmp_path / "scan_out"
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")
    summary = ScanEngine(detectors=[ImageInspectionDetector()]).run(media, out_root, usage)
    run_dir = Path(summary["run_directory"])

    # Replace the original source image with a completely different image after scanning.
    Image.new("RGB", (64, 64), (30, 200, 30)).save(img_path, format="PNG")
    new_sha = sha256_file(img_path)
    assert new_sha != orig_sha

    # 1. Re-export should reuse the immutable archived evidence copy inside run_dir/report/evidence/.
    reexport_archived = tmp_path / "reexport_archived"
    write_markdown_report_bundle_from_run_dir(run_dir, reexport_archived)
    exported_imgs = list((reexport_archived / "evidence").glob("*.png"))
    assert len(exported_imgs) == 1
    assert sha256_file(exported_imgs[0]) == orig_sha

    # 2. If the archived copy is missing too, re-export must NOT attach the mutated replacement image.
    shutil.rmtree(run_dir / "report" / "evidence")
    reexport_missing = tmp_path / "reexport_missing"
    write_markdown_report_bundle_from_run_dir(run_dir, reexport_missing)
    assert not list((reexport_missing / "evidence").glob("*.png")) if (reexport_missing / "evidence").exists() else True
    details_md = (reexport_missing / "details.md").read_text(encoding="utf-8")
    assert "哈希已变化" in details_md
    assert "视觉证据状态提醒" in details_md


def test_rescan_preserves_ai_review_archives_history_and_cleans_stale_attachments(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge.\n", encoding="utf-8")
    (proj / "app.py").write_text("# SPDX-License-Identifier: LicenseRef-Custom\nprint(1)\n", encoding="utf-8")

    out_root = tmp_path / "out"
    report_dir = tmp_path / "shared_report"
    rc1 = cli.main([
        "scan",
        str(proj),
        "--output",
        str(out_root),
        "--report-dir",
        str(report_dir),
        "--detectors",
        "builtin_code_declarations",
        "--export-notices",
    ])
    assert rc1 == 0
    assert (report_dir / "THIRD-PARTY-NOTICES.md").is_file()
    assert "THIRD-PARTY-NOTICES.md" in (report_dir / "README.md").read_text(encoding="utf-8")

    # Simulate human/AI triage notes written into README.md and ai-review.md.
    readme_text = (report_dir / "README.md").read_text(encoding="utf-8")
    (report_dir / "README.md").write_text(
        readme_text.replace("_待补充。_", "- [AI 二审] app.py 自定义协议已通知法务确认。"),
        encoding="utf-8",
    )
    ai_text = (report_dir / "ai-review.md").read_text(encoding="utf-8")
    (report_dir / "ai-review.md").write_text(
        ai_text.replace(
            "_（待宿主 AI Agent 补充二审结论，或由法务/人工直接审阅下方清单后更新 `review-queue.csv`。）_",
            "### 已核查结论\n- `app.py`: 已确认属内部许可草案，待替换为 MIT。",
        ),
        encoding="utf-8",
    )

    # Re-scan into the SAME report_dir WITHOUT --export-notices.
    rc2 = cli.main([
        "scan",
        str(proj),
        "--output",
        str(out_root),
        "--report-dir",
        str(report_dir),
        "--detectors",
        "builtin_code_declarations",
    ])
    assert rc2 == 0

    new_readme = (report_dir / "README.md").read_text(encoding="utf-8")
    new_ai = (report_dir / "ai-review.md").read_text(encoding="utf-8")
    assert "[AI 二审] app.py 自定义协议已通知法务确认。" in new_readme
    assert "已确认属内部许可草案，待替换为 MIT。" in new_ai

    # Stale THIRD-PARTY-NOTICES.md from previous run must be removed and not linked on the new README.
    assert not (report_dir / "THIRD-PARTY-NOTICES.md").exists()
    assert "THIRD-PARTY-NOTICES.md" not in new_readme

    # Previous run report must be preserved as an independent snapshot under history/<prev_run_id>/.
    history_dirs = [p for p in (report_dir / "history").iterdir() if p.is_dir()]
    assert len(history_dirs) == 1
    assert (history_dirs[0] / "THIRD-PARTY-NOTICES.md").is_file()
    assert "[AI 二审] app.py 自定义协议已通知法务确认。" in (history_dirs[0] / "README.md").read_text(encoding="utf-8")

    # Every relative Markdown link across both current and archived reports must resolve cleanly.
    link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
    for md_file in report_dir.rglob("*.md"):
        if md_file.name == "THIRD-PARTY-NOTICES.md":
            continue
        for target in link_re.findall(md_file.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "#")):
                continue
            path_part = target.split("#", 1)[0]
            assert (md_file.parent / path_part).resolve().exists(), f"Broken link {target} in {md_file}"


def test_rescan_excludes_report_dir_inside_project(tmp_path: Path) -> None:
    proj = tmp_path / "workspace"
    proj.mkdir()
    (proj / "note.md").write_text("# Demo\nHello world.\n", encoding="utf-8")

    out_root = tmp_path / "scan_out"
    nested_report = proj / "rights-report"
    usage = UsageContext(commercial_use="yes", distribution="public", modifications="no")

    res1 = ScanEngine(detectors=[], report_dir=nested_report).run(proj, out_root, usage)
    res2 = ScanEngine(detectors=[], report_dir=nested_report).run(proj, out_root, usage)
    assert res1["asset_count"] == 1
    assert res2["asset_count"] == 1
    assert (nested_report / "README.md").is_file()


def test_package_skill_refuses_unmanaged_dir_and_preserves_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pkg = _load_package_skill_module()

    # 1. Refuses to wipe an unmanaged non-empty directory.
    user_dir = tmp_path / "my_notes"
    user_dir.mkdir()
    keep_file = user_dir / "important.txt"
    keep_file.write_text("do not delete", encoding="utf-8")
    with pytest.raises(ValueError, match="unmanaged directory"):
        pkg.build_package(user_dir)
    assert keep_file.read_text(encoding="utf-8") == "do not delete"

    # 2. Normal install into a fresh target succeeds and passes check_package.
    managed = tmp_path / "installed_skill"
    pkg.build_package(managed)
    assert pkg.check_package(managed) == []

    # 3. If a later copy fails mid-flight, existing installation remains intact.
    orig_copy2 = pkg.shutil.copy2
    calls = {"n": 0}

    def failing_copy2(src, dst, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] >= 3:
            raise OSError("simulated disk full")
        return orig_copy2(src, dst, *args, **kwargs)

    monkeypatch.setattr(pkg.shutil, "copy2", failing_copy2)
    with pytest.raises(OSError, match="simulated disk full"):
        pkg.build_package(managed)
    monkeypatch.setattr(pkg.shutil, "copy2", orig_copy2)
    assert pkg.check_package(managed) == []


def test_pr_workflow_template_uses_step_output_not_tmp_hashfiles() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    docs_tpl = (repo_root / "docs" / "templates" / "github-actions-rights-precheck-pr.yml").read_text(encoding="utf-8")
    skill_tpl = (repo_root / "skills" / "rights-precheck" / "references" / "github-actions-pr-workflow.yml").read_text(
        encoding="utf-8"
    )
    assert docs_tpl == skill_tpl
    assert "hashFiles('/tmp/pr-comment.md')" not in docs_tpl
    assert "has_comment=" in docs_tpl
    assert "steps.scan.outputs.has_comment == 'true'" in docs_tpl


def test_package_skill_flat_zip_meets_skillpay_constraints(tmp_path: Path) -> None:
    pkg = _load_package_skill_module()
    zip_out = tmp_path / "rights-precheck-skillpay.zip"
    built = pkg.build_zip_package(zip_out)
    assert built == zip_out and zip_out.is_file()
    assert zip_out.stat().st_size < 3 * 1024 * 1024

    with zipfile.ZipFile(zip_out, "r") as zf:
        infos = zf.infolist()
        names = {i.filename for i in infos}
        assert "SKILL.md" in names
        assert "README.md" in names
        assert "pyproject.toml" in names
        assert "LICENSE" in names
        assert "THIRD_PARTY_NOTICES.md" in names
        assert len(infos) <= 200
        assert zf.getinfo("SKILL.md").file_size <= 16_000
        for info in infos:
            assert "__pycache__" not in info.filename and not info.filename.endswith(".pyc")
            assert info.file_size <= 512 * 1024
            raw = zf.read(info.filename)
            assert b"\x00" not in raw
            raw.decode("utf-8")
