"""Offline exact-name lookup for the commercial font reference catalog."""

from functools import cache
from hashlib import sha256
from importlib.resources import files
import json
import unicodedata


def _key(name: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", name).casefold().split())


@cache
def _catalog() -> tuple[str, dict, dict]:
    data = files("rights_precheck").joinpath("data/commercial_fonts.json").read_bytes()
    document = json.loads(data)
    if document["schema_version"] != "1.0":
        raise ValueError("unsupported commercial font catalog schema")
    postscript = {}
    display = {}

    def add(index: dict, name: str, record: dict) -> None:
        previous = index.setdefault(_key(name), record)
        if previous is not None and previous["family_id"] != record["family_id"]:
            index[_key(name)] = None

    for family in document["families"]:
        record = {
            "family_id": family["id"],
            "family": family["name"],
            "foundry": family["foundry"],
            "source": document["source"],
            "source_url": family["source_url"],
            "license_url": document["license_url"],
            "retrieved_on": document["retrieved_on"],
        }
        add(display, family["name"], record)
        for variation in family["variations"]:
            face = {
                **record,
                "name": variation["name"],
                "postscript_name": variation["postscript_name"],
                "style": variation["style"],
                "weight": variation["weight"],
            }
            add(display, variation["name"], face)
            if variation["postscript_name"]:
                add(postscript, variation["postscript_name"], face)
    return sha256(data).hexdigest(), postscript, display


def commercial_catalog_fingerprint() -> str:
    return _catalog()[0]


def lookup_commercial_font(name: str) -> dict | None:
    _, postscript, display = _catalog()
    key = _key(name)
    match = postscript.get(key) if key in postscript else display.get(key)
    return dict(match) if match else None
