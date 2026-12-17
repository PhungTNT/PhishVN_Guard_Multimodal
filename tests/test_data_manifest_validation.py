from pathlib import Path
from integration.validate_dataset import inspect_manifest

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_handover_manifest_is_valid():
    manifest_csv = ROOT_DIR / "data" / "manifest.csv"
    data_root = ROOT_DIR / "data"
    assert manifest_csv.exists(), "data/manifest.csv must exist"
    res = inspect_manifest(manifest_csv, data_root)
    assert res["ok"] is True, f"Manifest validation failed: {res.get('errors')}"
    assert res["samples"] > 0
    assert len(res["errors"]) == 0
