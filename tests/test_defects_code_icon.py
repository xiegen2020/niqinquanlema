from __future__ import annotations

from pathlib import Path
import sys

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from rights_precheck.detectors.base import RunContext
from rights_precheck.detectors.code_declarations import (
    BuiltinCodeDeclarationDetector,
    _guess_license_file_hint,
)
from rights_precheck.detectors.icon_inspect import IconInspectionDetector
from rights_precheck.detectors.scancode import ScanCodeDetector
from rights_precheck.inventory import scan_inventory
from rights_precheck.models import UsageContext


ELASTICSEARCH_LICENSE_TEXT = (
    'Source code in this repository is covered by (i) a triple license under the '
    '"GNU Affero General Public License v3.0 only", "the Server Side Public License, v 1", '
    'and the "Elastic License 2.0", or (ii) an "Apache License 2.0" compatible license '
    'or (iii) solely under the "Elastic License 2.0", depending on the directory or file.\n'
)


def test_guess_license_file_hint_elasticsearch_triple_license() -> None:
    assert _guess_license_file_hint(ELASTICSEARCH_LICENSE_TEXT) == "AGPL-3.0-only OR SSPL-1.0 OR Elastic-2.0"

    # Even when verbatim AGPLv3 appendix text is appended, AGPL-3.0-only must not duplicate with AGPL-3.0-or-later
    with_appendix = (
        ELASTICSEARCH_LICENSE_TEXT
        + "\nGNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\n"
    )
    assert _guess_license_file_hint(with_appendix) == "AGPL-3.0-only OR SSPL-1.0 OR Elastic-2.0"


def test_guess_license_file_hint_dual_license_and_single_license_preservation() -> None:
    dual_text = (
        "This project is dual licensed under either the MIT License or the Apache License.\n\n"
        "The MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy.\n\n"
        "Apache License\nVersion 2.0, January 2004\n"
    )
    assert _guess_license_file_hint(dual_text) == "MIT OR Apache-2.0"

    # HashiCorp BUSL-1.1 mentions Change License: Mozilla Public License Version 2.0 without multi-license choice phrasing
    busl_text = (
        "Business Source License 1.1\n\n"
        "Licensor: HashiCorp, Inc.\n"
        "Change License: Mozilla Public License Version 2.0\n"
    )
    assert _guess_license_file_hint(busl_text) == "BUSL-1.1"

    gpl2_copying = (
        "GNU GENERAL PUBLIC LICENSE\n"
        "Version 2, June 1991\n\n"
        "Everyone is permitted to copy and distribute verbatim copies of this license document.\n"
    )
    assert _guess_license_file_hint(gpl2_copying) == "GPL-2.0-only"

    agpl3_only = 'Licensed under the "GNU Affero General Public License v3.0".\n'
    assert _guess_license_file_hint(agpl3_only) == "AGPL-3.0-only"


def test_builtin_code_declarations_multi_branch_license_file_no_crash(tmp_path: Path) -> None:
    (tmp_path / "LICENSE.txt").write_text(ELASTICSEARCH_LICENSE_TEXT, encoding="utf-8")
    (tmp_path / "main.py").write_text("print('hello')\n", encoding="utf-8")

    items = scan_inventory(tmp_path, tmp_path / "out").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = BuiltinCodeDeclarationDetector()
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "work", network_allowed=False)

    raw_res = det.detect_workspace(items, ctx)
    eval_res = det.evaluate_with_context(raw_res, usage)

    lic_item = next(it for it in items if it.asset.path == "LICENSE.txt")
    lic_findings = eval_res.findings_by_asset.get(lic_item.asset.asset_id, [])
    assert len(lic_findings) == 1
    finding = lic_findings[0]
    assert finding["method"] == "license_file_declaration"
    assert finding["license"]["declared"] == "AGPL-3.0-only OR SSPL-1.0 OR Elastic-2.0"
    assert finding["evidence"]["matched_fragments"]
    assert "dual_license_selection_required" in finding["license"]["conditions"]


def test_scancode_excludes_webpage_kind_and_skips_html_faq_prose(tmp_path: Path) -> None:
    det = ScanCodeDetector()
    assert "webpage" not in det.supported_kinds
    assert {"code", "text"}.issubset(det.supported_kinds)

    (tmp_path / "en_gnu_gpl_faq.html").write_text(
        "<html><body><p>FAQ discussing GPL, LGPL, AGPL, and CC-BY-NC.</p>"
        "<footer>Licensed under CC-BY-ND-4.0.</footer></body></html>",
        encoding="utf-8",
    )
    (tmp_path / "LICENSE.txt").write_text("MIT License\nPermission is hereby granted, free of charge.\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("Apache License Version 2.0\n", encoding="utf-8")

    items = scan_inventory(tmp_path, tmp_path / "out").items
    by_path = {it.asset.path: it for it in items}
    assert by_path["en_gnu_gpl_faq.html"].asset.kind == "webpage"
    assert by_path["LICENSE.txt"].asset.kind == "code"
    assert by_path["notes.txt"].asset.kind == "text"

    payload = {
        "headers": [{"tool_version": "32.3.0"}],
        "files": [
            {
                "path": "en_gnu_gpl_faq.html",
                "type": "file",
                "detected_license_expression_spdx": "GPL-3.0-or-later AND LGPL-3.0-or-later AND AGPL-3.0-or-later AND CC-BY-NC-4.0",
                "license_detections": [
                    {
                        "matches": [
                            {
                                "license_expression_spdx": "CC-BY-NC-4.0",
                                "score": 100.0,
                                "start_line": 1,
                                "end_line": 1,
                                "matched_text": "CC-BY-NC",
                            }
                        ]
                    }
                ],
            },
            {
                "path": "LICENSE.txt",
                "type": "file",
                "detected_license_expression_spdx": "MIT",
                "license_detections": [
                    {
                        "matches": [
                            {
                                "license_expression_spdx": "MIT",
                                "score": 100.0,
                                "start_line": 1,
                                "end_line": 2,
                                "matched_text": "MIT License",
                            }
                        ]
                    }
                ],
            },
            {
                "path": "notes.txt",
                "type": "file",
                "detected_license_expression_spdx": "Apache-2.0",
                "license_detections": [
                    {
                        "matches": [
                            {
                                "license_expression_spdx": "Apache-2.0",
                                "score": 100.0,
                                "start_line": 1,
                                "end_line": 1,
                                "matched_text": "Apache License Version 2.0",
                            }
                        ]
                    }
                ],
            },
        ],
    }

    parsed = det.parse_scancode_payload(payload, items, tmp_path.name)
    usage = UsageContext(commercial_use="yes", distribution="public")
    evaluated = det.evaluate_with_context(parsed, usage)

    assert by_path["en_gnu_gpl_faq.html"].asset.asset_id not in evaluated.findings_by_asset
    assert by_path["LICENSE.txt"].asset.asset_id in evaluated.findings_by_asset
    assert by_path["notes.txt"].asset.asset_id in evaluated.findings_by_asset


def test_icon_cdn_recommendations_tailored_for_noun_project_flaticon_and_fontawesome(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text(
        '<html><body>'
        '<img src="https://static.thenounproject.com/png/12345-200.png" />'
        '<img src="https://cdn-icons-png.flaticon.com/512/123/123456.png" />'
        '<i class="fa-solid fa-house"></i>'
        '</body></html>\n',
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        '{"name": "demo", "dependencies": {"boxicons": "^2.1.4"}}\n',
        encoding="utf-8",
    )

    items = scan_inventory(tmp_path, tmp_path / "out").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = IconInspectionDetector()
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "work", network_allowed=False)
    eval_res = det.evaluate_with_context(det.detect_workspace(items, ctx), usage)

    all_findings = [f for flist in eval_res.findings_by_asset.values() for f in flist]
    by_source = {f["evidence"]["icon_source"]: f for f in all_findings}

    noun_recs = " ".join(by_source["thenounproject-cdn"]["recommendations"])
    assert "Font Awesome" not in noun_recs
    assert "Noun Project" in noun_recs
    assert "CC-BY-3.0" in noun_recs
    assert "NounPro" in noun_recs
    assert "--rights-ledger" in noun_recs

    flaticon_recs = " ".join(by_source["flaticon-cdn"]["recommendations"])
    assert "Font Awesome" not in flaticon_recs
    assert "Flaticon" in flaticon_recs
    assert "Flaticon Premium" in flaticon_recs
    assert "--rights-ledger" in flaticon_recs

    fa_recs = " ".join(by_source["fontawesome-free-css"]["recommendations"])
    assert "Font Awesome Free" in fa_recs
    assert "CC-BY-4.0" in fa_recs
    assert "OFL" in fa_recs

    boxicons_recs = " ".join(by_source["boxicons"]["recommendations"])
    assert "Font Awesome" not in boxicons_recs


def test_icon_standalone_svg_unambiguous_library_signatures(tmp_path: Path) -> None:
    fixtures: dict[str, tuple[str, str, str]] = {
        "alarm.svg": (
            '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" fill="currentColor" '
            'class="bi bi-alarm" viewBox="0 0 16 16"><path d="M8 3.5v5l3 2"/></svg>',
            "bootstrap-icons",
            "MIT",
        ),
        "tabler_home.svg": (
            '<svg xmlns="http://www.w3.org/2000/svg" class="icon icon-tabler icon-tabler-home" '
            'width="24" height="24" viewBox="0 0 24 24" stroke="currentColor" fill="none">'
            '<path d="M5 12l7-7 7 7"/></svg>',
            "@tabler/icons",
            "MIT",
        ),
        "tabler_comment.svg": (
            '<!--\n'
            'category: Buildings\n'
            'tags: [house, main, dashboard]\n'
            'version: "1.0"\n'
            'unicode: "eac1"\n'
            '-->\n'
            '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" '
            'fill="none" stroke="currentColor"><path d="M5 12l7-7 7 7"/></svg>',
            "@tabler/icons",
            "MIT",
        ),
        "activity.svg": (
            '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" '
            'fill="none" stroke="currentColor" stroke-width="2" class="feather feather-activity">'
            '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
            "feather-icons",
            "MIT",
        ),
        "camera.svg": (
            '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" '
            'fill="none" stroke="currentColor" stroke-width="2" class="lucide lucide-camera">'
            '<circle cx="12" cy="13" r="3"/></svg>',
            "lucide",
            "ISC",
        ),
        "bell.svg": (
            '<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" '
            'stroke-width="1.5" stroke="currentColor" aria-hidden="true" data-slot="icon">'
            '<path d="M12 3v18"/></svg>',
            "@heroicons/react",
            "MIT",
        ),
    }

    for fname, (content, _expected_src, _expected_lic) in fixtures.items():
        (tmp_path / fname).write_text(content, encoding="utf-8")

    items = scan_inventory(tmp_path, tmp_path / "out").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = IconInspectionDetector()
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "work", network_allowed=False)
    eval_res = det.evaluate_with_context(det.detect_workspace(items, ctx), usage)
    by_path = {it.asset.path: eval_res.findings_by_asset.get(it.asset.asset_id, []) for it in items}

    for fname, (_content, expected_src, expected_lic) in fixtures.items():
        findings = by_path[fname]
        assert len(findings) == 1, f"{fname}: expected 1 finding, got {findings}"
        f = findings[0]
        assert f["method"] == "icon_svg_library_signature", f"{fname}: wrong method {f['method']}"
        assert f["status"] == "candidate_match"
        assert f["risk"] == "low"
        assert f["evidence"]["icon_tier"] == "permissive"
        assert f["evidence"]["icon_source"] == expected_src
        assert f["license"]["declared"] == expected_lic


def test_icon_standalone_svg_generic_no_false_positive_and_brand_not_suppressed(tmp_path: Path) -> None:
    (tmp_path / "generic.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" stroke="currentColor">'
        '<path d="M0 0h24v24H0z"/></svg>',
        encoding="utf-8",
    )
    (tmp_path / "partial_hero.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" aria-hidden="true">'
        '<path d="M0 0h24v24H0z"/></svg>',
        encoding="utf-8",
    )
    (tmp_path / "github.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" class="bi bi-github" viewBox="0 0 16 16">'
        '<path d="M8 0a8 8 0 0 0 0 16"/></svg>',
        encoding="utf-8",
    )
    (tmp_path / "social_icon.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" class="bi bi-github" viewBox="0 0 16 16">'
        '<path d="M8 0a8 8 0 0 0 0 16"/></svg>',
        encoding="utf-8",
    )
    (tmp_path / "restricted_bi.svg").write_text(
        '<!-- SPDX-License-Identifier: CC-BY-NC-4.0 -->\n'
        '<svg xmlns="http://www.w3.org/2000/svg" class="bi bi-alarm" viewBox="0 0 16 16">'
        '<path d="M8 3.5v5l3 2"/></svg>',
        encoding="utf-8",
    )

    items = scan_inventory(tmp_path, tmp_path / "out").items
    usage = UsageContext(commercial_use="yes", distribution="public")
    det = IconInspectionDetector()
    ctx = RunContext(usage=usage, input_root=tmp_path, work_dir=tmp_path / "work", network_allowed=False)
    eval_res = det.evaluate_with_context(det.detect_workspace(items, ctx), usage)
    by_path = {it.asset.path: eval_res.findings_by_asset.get(it.asset.asset_id, []) for it in items}

    assert by_path["generic.svg"] == []
    assert by_path["partial_hero.svg"] == []

    for brand_file in ("github.svg", "social_icon.svg"):
        methods = [f["method"] for f in by_path[brand_file]]
        assert "icon_brand_trademark_notice" in methods, f"{brand_file}: missing brand alert"
        assert "icon_svg_library_signature" not in methods, f"{brand_file}: should not emit permissive signature"

    restricted_findings = by_path["restricted_bi.svg"]
    assert any(f["status"] == "confirmed_conflict" for f in restricted_findings)
    assert all(f["method"] != "icon_svg_library_signature" for f in restricted_findings)
