import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rights_precheck import cli
from rights_precheck.detectors import registry
from rights_precheck.detectors.photoshop_inspect import PhotoshopInspectionDetector


def _flat_photoshop_file(path: Path, version: int) -> bytes:
    header = struct.pack(">4sH6sHIIHH", b"8BPS", version, b"", 3, 2, 2, 8, 3)
    empty_sections = bytes(4 + 4 + (4 if version == 1 else 8))
    raw_rgb_planes = b"\0\0" + bytes([20] * 4 + [40] * 4 + [80] * 4)
    data = header + empty_sections + raw_rgb_planes
    path.write_bytes(data)
    return data


def _scan(source: Path, output: Path, capsys, detectors: str) -> tuple[Path, list[dict], list[dict]]:
    assert cli.main(["scan", str(source), "--output", str(output), "--detectors", detectors]) == 0
    run_dir = Path(json.loads(capsys.readouterr().out)["run_directory"])
    assets = [json.loads(row) for row in (run_dir / "assets.jsonl").read_text(encoding="utf-8").splitlines()]
    findings = [json.loads(row) for row in (run_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines()]
    return run_dir, assets, findings


def test_photoshop_header_recognition_without_optional_backend(tmp_path, capsys, monkeypatch):
    monkeypatch.setitem(sys.modules, "psd_tools", None)
    source = tmp_path / "input"
    source.mkdir()
    _flat_photoshop_file(source / "design.PSD", 1)
    _flat_photoshop_file(source / "poster.psb", 2)
    (source / "broken.psd").write_bytes(b"not a PSD")
    _, assets, findings = _scan(source, tmp_path / "out", capsys, "photoshop")
    assert {asset["kind"] for asset in assets} == {"photoshop"}
    assert {f["evidence"]["format"] for f in findings if f["method"] == "photoshop_inventory"} == {"PSD", "PSB"}
    assert len([f for f in findings if f["method"] == "photoshop_inspection_incomplete"]) == 3


@pytest.mark.parametrize(("extension", "version"), [("psd", 1), ("psb", 2)])
def test_photoshop_saved_composite_reaches_image_inspector(extension, version, tmp_path, capsys):
    pytest.importorskip("psd_tools", minversion="1.27")
    source = tmp_path / f"artwork.{extension}"
    original = _flat_photoshop_file(source, version)
    _, assets, findings = _scan(source, tmp_path / "out", capsys, "photoshop_inspect,image_inspect")
    parent, preview = assets
    assert preview["kind"] == "image"
    assert preview["parent_asset_id"] == parent["asset_id"]
    assert preview["container_path"] == "photoshop/composite.png"
    assert any(f["detector"] == "image_inspect" and f["asset_id"] == preview["asset_id"] for f in findings)
    assert source.read_bytes() == original


def test_photoshop_report_shows_font_names_and_linked_object_without_loading_it(tmp_path, capsys, monkeypatch):
    def type_layer(name, font, visible):
        style = SimpleNamespace(font_name=font)
        run = SimpleNamespace(text="样例文字", style=style)
        return SimpleNamespace(
            kind="type", name=name, is_visible=lambda: visible, text=run.text,
            typesetting=SimpleNamespace(runs=(run,)),
        )

    class LinkedObject:
        kind = "external"
        filename = "C:/original-artwork/linked.png"

        @property
        def data(self):
            pytest.fail("linked smart object was opened")

    layers = [
        type_layer("标题", "ArialMT", True),
        type_layer("隐藏说明", "HiddenFont", False),
        SimpleNamespace(kind="smartobject", name="底图", is_visible=lambda: True, smart_object=LinkedObject()),
    ]
    document = SimpleNamespace(descendants=lambda: iter(layers), has_preview=lambda: False)
    detector = PhotoshopInspectionDetector()
    monkeypatch.setattr(detector, "_backend", SimpleNamespace(open=lambda *args, **kwargs: document))
    monkeypatch.setattr(registry, "PhotoshopInspectionDetector", lambda: detector)
    source = tmp_path / "design.psd"
    _flat_photoshop_file(source, 1)
    run_dir, _, findings = _scan(source, tmp_path / "out", capsys, "photoshop_inspect")
    fonts = next(f for f in findings if f["method"] == "photoshop_font_reference")
    assert fonts["evidence"]["fonts"] == ["ArialMT"]
    details = (run_dir / "report" / "details.md").read_text(encoding="utf-8")
    assert "ArialMT" in details and "HiddenFont" in details and "linked.png" in details
    assert "C:/original-artwork" not in details
    assert any(f["method"] == "photoshop_inspection_incomplete" for f in findings)
