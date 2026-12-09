import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rights_precheck import cli
from rights_precheck.commercial_fonts import lookup_commercial_font
from rights_precheck.detectors.office_pdf_extract import classify_document_fonts


def test_commercial_font_catalog_uses_source_postscript_names():
    song = lookup_commercial_font("AdobeSongStd-Light")
    assert song["family"] == "Adobe Song Std"
    assert song["foundry"] == "Adobe Originals"
    assert song["source_url"] == "https://fonts.adobe.com/fonts/adobe-song-std"
    assert song["weight"] == "300"
    assert lookup_commercial_font("ADOBE  SONG STD")["family_id"] == song["family_id"]
    assert lookup_commercial_font("AdobeSongStd-Light Trial") is None
    assert lookup_commercial_font("Droid Serif") is None


def test_commercial_lookup_and_pdf_subset_share_the_catalog(capsys):
    assert cli.main(["font-db", "commercial-lookup", "AGaramondPro-Regular"]) == 0
    match = json.loads(capsys.readouterr().out)["match"]
    assert match["family"] == "Adobe Garamond Pro"
    assert match["postscript_name"] == "AGaramondPro-Regular"
    assert classify_document_fonts(["ABCDEF+AGaramondPro-Regular", "Noto Sans"]) == (
        ["AGaramondPro-Regular"], ["Noto Sans"],
    )
