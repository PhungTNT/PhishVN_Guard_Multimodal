"""
Step 4: Generate and verify CHECKSUMS.sha256 for all core M2 handover artifacts
in m2_viphish_mm_dataset/.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

M2_ROOT = Path(__file__).resolve().parent

CORE_FILES = [
    "provenance.json",
    "m2_dataset_summary.json",
    "e4_cloaking_summary.json",
    "e4_cloaking_breakdown.png",
    "annotation_kappa_report.json",
    "M2_HANDOVER_REPORT.md",
    "manifest_p1_p4.csv",
    "cloaking_URL_LEVEL.csv",
    "annotation_review_sheet.csv",
    "transformer_inputs.jsonl",
    "crawl_state.jsonl",
    "seeds/seed_summary.json",
    "seeds/seed_urls.csv",
    "collect_seeds.py",
    "crawl_m2_local.py",
    "export_and_verify.py",
    "step1_enrich_and_summarize.py",
    "step2_e4_cloaking_report.py",
    "step3_auto_dual_verify_kappa.py",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    lines = []
    for rel in CORE_FILES:
        p = M2_ROOT / rel
        if p.exists():
            digest = sha256_file(p)
            lines.append(f"{digest}  {rel}")
        else:
            print(f"[WARN] Missing expected file: {rel}")

    out = M2_ROOT / "CHECKSUMS.sha256"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Self-verify every line
    verified = 0
    for line in out.read_text(encoding="utf-8").splitlines():
        expected, rel = line.split("  ", 1)
        actual = sha256_file(M2_ROOT / rel)
        assert actual == expected, f"Checksum mismatch for {rel}"
        verified += 1

    print(f"[OK] Step 4 complete: {verified}/{len(lines)} files hashed & 100% VERIFIED -> {out.name}")


if __name__ == "__main__":
    main()
