"""Refresh the commercial font reference catalog using Adobe's public metadata API."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


API_ROOT = "https://typekit.com/api/v1/json/families"
LICENSE_URL = "https://helpx.adobe.com/fonts/web/font-licensing/font-licensing.html"
OUTPUT = Path(__file__).resolve().parents[1] / "src/rights_precheck/data/commercial_fonts.json"
FAMILIES = (
    "adobe-song-std", "adobe-heiti-std", "adobe-kaiti-std", "adobe-fangsong-std",
    "adobe-ming-std", "adobe-gothic-std", "adobe-myungjo-std", "kozuka-gothic-pr6n",
    "kozuka-mincho-pr6n", "heisei-mincho-std", "minion-pro", "myriad-pro", "acumin-pro",
    "adobe-garamond-pro", "arno-pro", "chaparral-pro", "adobe-caslon-pro", "trajan-pro-3",
    "futura-pt", "proxima-nova", "din-2014", "aktiv-grotesk", "bookmania", "calibri",
    "verdana", "georgia", "trade-gothic-next", "neue-haas-grotesk-display",
)
MAX_RESPONSE_BYTES = 512 * 1024


def _fetch(path: str) -> dict:
    request = Request(
        f"{API_ROOT}/{path}",
        headers={"Accept": "application/json", "User-Agent": "rights-precheck-commercial-font-catalog/1"},
    )
    for attempt in range(3):
        try:
            with urlopen(request, timeout=18) as response:  # nosec: fixed HTTPS origin and validated path
                data = response.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise ValueError(f"Typekit response was too large for {path}")
            return json.loads(data)
        except HTTPError as exc:
            if exc.code not in {429, 500, 502, 503, 504} or attempt == 2:
                raise
            retry_after = exc.headers.get("Retry-After", "")
            if exc.code == 429 and (not retry_after.isdigit() or int(retry_after) > 20):
                raise
            sleep(max(2 ** attempt, int(retry_after) if retry_after.isdigit() else 0))
        except (URLError, OSError):
            if attempt == 2:
                raise
            sleep(2 ** attempt)
    raise AssertionError("request retry loop must return or raise")


def _family(slug: str) -> dict:
    if not re.fullmatch(r"[a-z0-9-]+", slug):
        raise ValueError(f"Invalid Typekit family slug: {slug}")
    raw = _fetch(slug)["family"]
    family_id = raw["id"]
    if not re.fullmatch(r"[a-z0-9]+", family_id):
        raise ValueError(f"Invalid Typekit family ID: {family_id}")
    if raw["foundry"]["slug"] == "open-source":
        raise ValueError(f"{slug} is marked as open source in Typekit")
    variants = []
    for stub in raw["variations"]:
        fvd = stub["fvd"]
        if not re.fullmatch(r"[a-z0-9]+", fvd):
            raise ValueError(f"Invalid Typekit variation for {slug}: {fvd}")
        face = _fetch(f"{family_id}/{fvd}")["variation"]
        if face["family"]["id"] != family_id or face["id"] != stub["id"]:
            raise ValueError(f"Unexpected Typekit variation for {slug}: {fvd}")
        variants.append({
            "id": face["id"],
            "name": face["name"].strip(),
            "postscript_name": (face.get("postscript_name") or "").strip() or None,
            "style": face.get("font_style"),
            "weight": face.get("font_weight"),
        })
    if not variants or not any(face["postscript_name"] for face in variants):
        raise ValueError(f"No PostScript names returned for {slug}")
    return {
        "id": family_id,
        "name": raw["name"].strip(),
        "foundry": raw["foundry"]["name"].strip(),
        "source_url": f"https://fonts.adobe.com/fonts/{slug}",
        "api_url": f"{API_ROOT}/{family_id}",
        "variations": sorted(variants, key=lambda face: face["id"]),
    }


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    with ThreadPoolExecutor(max_workers=4) as executor:
        families = sorted(executor.map(_family, FAMILIES), key=lambda row: row["name"].casefold())
    document = {
        "schema_version": "1.0",
        "source": "Adobe Fonts Typekit API",
        "source_documentation": "https://fonts.adobe.com/docs/api/font_library",
        "license_url": LICENSE_URL,
        "retrieved_on": datetime.now(timezone.utc).date().isoformat(),
        "families": families,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.output.parent, delete=False) as stream:
        staged = Path(stream.name)
        json.dump(document, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    try:
        staged.replace(args.output)
    finally:
        staged.unlink(missing_ok=True)
    print(f"{len(families)} families / {sum(len(row['variations']) for row in families)} variations")


if __name__ == "__main__":
    main()
