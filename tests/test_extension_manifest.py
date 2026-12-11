"""Validates Chrome Manifest V3 configuration and referenced extension files."""

import json
import pathlib

EXT_DIR = pathlib.Path(__file__).resolve().parents[1] / "extension"


def test_manifest_v3_validity():
    manifest_path = EXT_DIR / "manifest.json"
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert manifest["manifest_version"] == 3
    assert manifest["background"]["service_worker"] == "background.js"
    assert (EXT_DIR / manifest["background"]["service_worker"]).exists()
    assert (EXT_DIR / manifest["action"]["default_popup"]).exists()

    for size, icon_rel in manifest["icons"].items():
        assert (EXT_DIR / icon_rel).exists(), f"Missing icon for size {size}: {icon_rel}"

    for cs in manifest["content_scripts"]:
        for js_file in cs.get("js", []):
            assert (EXT_DIR / js_file).exists()
        for css_file in cs.get("css", []):
            assert (EXT_DIR / css_file).exists()
