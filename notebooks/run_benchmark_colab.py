#!/usr/bin/env python3
"""PhishVN Guard - Script chạy toàn bộ quy trình AI & Thực nghiệm trên Google Colab / Kaggle.

Tác giả: Gia Bảo (M4 AI Lead), Thùy Linh (M3), Công Thịnh (M2), Tiểu Phụng (Lead)

Các tính năng tự động:
1. Tự động kiểm tra và cài đặt thư viện thiếu.
2. Tự động kiểm tra trọng số mô hình; nếu chưa có, tự động kích hoạt huấn luyện từ đầu:
   - Thu thập dataset thật 4,754 mẫu (scripts/prepare_dataset.py)
   - Huấn luyện LightGBM 30 đặc trưng (scripts/train_lightgbm.py)
   - Trích xuất 128D visual embedding logo Phishpedia (scripts/build_logo_kb.py)
   - Huấn luyện bộ phân loại PhoBERT tiếng Việt (scripts/train_phobert.py)
   - Huấn luyện 5-Fold Stratified Group K-Fold OOF Stacking Meta-Learner (scripts/train_stacking_oof.py)
3. Chạy thực nghiệm khoa học E5, E6, E7, E9 trên tập test độc lập.
4. Vẽ đồ thị PR Curve, ROC Curve và xuất báo cáo Markdown, JSON.
5. Đóng gói kết quả thành file ZIP và tự động tải về trên Colab.

Cách chạy trên Colab / Kaggle Terminal:
    python notebooks/run_benchmark_colab.py
    python notebooks/run_benchmark_colab.py --force-train   # Buộc huấn luyện lại toàn bộ từ đầu
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

# Đảm bảo UTF-8 cho console
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

# Đảm bảo ROOT_DIR nằm trong sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

IN_COLAB = "google.colab" in sys.modules
IN_KAGGLE = "kaggle_web_client" in sys.modules or os.path.exists("/kaggle/working")


def log_step(title: str):
    print("\n" + "=" * 70)
    print(f"👉 {title}")
    print("=" * 70)


def ensure_dependencies():
    """Check and automatically install missing dependencies."""
    log_step("STEP 1: CHECK & INSTALL DEPENDENCIES")
    required = [
        "lightgbm",
        "sklearn",
        "torch",
        "transformers",
        "tokenizers",
        "pyvi",
        "sentencepiece",
        "cv2",
        "PIL",
        "matplotlib",
        "pandas",
    ]
    missing = []
    for pkg in required:
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)

    if missing:
        print(f"Found {len(missing)} missing packages to install: {missing}")
        pip_pkgs = [
            "lightgbm",
            "scikit-learn",
            "torch",
            "transformers",
            "tokenizers",
            "pyvi",
            "sentencepiece",
            "opencv-python",
            "pillow",
            "matplotlib",
            "pandas",
        ]
        cmd = [sys.executable, "-m", "pip", "install", "-q"] + pip_pkgs
        subprocess.check_call(cmd)
        print("✅ Successfully installed all required packages!")
    else:
        print("✅ All required packages are installed and ready.")


def check_and_train_models(force_train: bool = False):
    """Check model weight files and automatically trigger training if missing."""
    log_step("STEP 2: VERIFY MODEL WEIGHTS & INITIALIZE (IF NEEDED)")

    required_weights = [
        ROOT_DIR / "data" / "phishvn_urls_labeled.csv",
        ROOT_DIR / "models" / "weights" / "baseline_lgbm.joblib",
        ROOT_DIR / "models" / "weights" / "baseline_lgbm.txt",
        ROOT_DIR / "models" / "weights" / "deep_visual_backbone.pt",
        ROOT_DIR / "models" / "weights" / "logo_embeddings.joblib",
        ROOT_DIR / "models" / "weights" / "phobert_weights" / "model.safetensors",
        ROOT_DIR / "models" / "weights" / "stacking_meta.joblib",
        ROOT_DIR / "data" / "oof_predictions.csv",
    ]

    missing = [p for p in required_weights if not p.exists()]
    safetensors_path = ROOT_DIR / "models" / "weights" / "phobert_weights" / "model.safetensors"

    if not force_train and missing == [safetensors_path]:
        print("⚡ Compact Colab package detected (540MB model.safetensors omitted for fast upload).")
        print("▶ Automatically initializing model.safetensors via HuggingFace / scripts/train_phobert.py...")
        script_path = ROOT_DIR / "scripts" / "train_phobert.py"
        res = subprocess.run([sys.executable, str(script_path)], cwd=str(ROOT_DIR))
        if res.returncode != 0:
            print("❌ Error initializing PhoBERT weights.")
            sys.exit(res.returncode)
        print("✅ Successfully initialized model.safetensors on Colab!")
    elif force_train or missing:
        if force_train:
            print("⚠️ --force-train mode enabled. Retraining all models from scratch...")
        else:
            print(f"Found {len(missing)} missing weight files. Triggering automated training pipeline:")

        scripts_to_run = [
            ("Prepare 4,754 real URL dataset", "scripts/prepare_dataset.py"),
            ("Train 30-feature Baseline LightGBM model", "scripts/train_lightgbm.py"),
            ("Build 256D Deep Visual Logo Knowledge Base", "scripts/build_logo_kb.py"),
            ("Prepare Vietnamese Phishing DOM Corpus", "scripts/prepare_phobert_corpus.py"),
            ("Fine-tune PhoBERT Semantic Classifier", "scripts/train_phobert.py"),
            ("Train 5-Fold Stratified Group K-Fold OOF Stacking Meta-Learner", "scripts/train_stacking_oof.py"),
        ]

        for desc, script_rel in scripts_to_run:
            script_path = ROOT_DIR / script_rel
            print(f"\n▶ Running: {desc} ({script_rel})...")
            res = subprocess.run([sys.executable, str(script_path)], cwd=str(ROOT_DIR))
            if res.returncode != 0:
                print(f"❌ Error executing {script_rel}. Aborting.")
                sys.exit(res.returncode)
            print(f"✅ Completed: {desc}")

        print("\n🎉 SUCCESSFULLY TRAINED ALL 4 MULTIMODAL MODELS!")
    else:
        print("✅ All model weight files are present and ready for evaluation:")
        for p in required_weights:
            print(f"   + {p.relative_to(ROOT_DIR)} ({p.stat().st_size} bytes)")


def verify_checksums():
    """Verify SHA-256 cryptographic checksums of all model artifacts."""
    log_step("STEP 3: VERIFY SHA-256 MODEL CHECKSUMS")
    manifest_path = ROOT_DIR / "models" / "model_manifest.json"
    if not manifest_path.exists():
        print("⚠️ model_manifest.json not found.")
        return

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    checksums = manifest.get("checksums_sha256", {})
    all_match = True
    for rel_p, exp_hash in checksums.items():
        fp = ROOT_DIR / "models" / rel_p
        if fp.exists():
            h = hashlib.sha256(fp.read_bytes()).hexdigest()
            status = "MATCH" if h == exp_hash else "MISMATCH"
            if status != "MATCH":
                all_match = False
            print(f"[{status}] models/{rel_p}")
        else:
            print(f"[MISSING] models/{rel_p}")
            all_match = False

    if all_match:
        print(">>> 100% MODEL WEIGHTS PASSED SHA-256 INTEGRITY CHECK!")


def run_experiments():
    """Run all scientific experiments: E3 (M3 Linh), E4-Full (301 pairs), E5-Full (ViPhish-MM 3,001), E5/E6/E7/E9."""
    log_step("STEP 4: RUN FULL SCIENTIFIC BENCHMARK SUITE (E3, E4-FULL, E5-FULL 3001, E5, E6, E7, E9)")

    results_dir = ROOT_DIR / "evaluation" / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    # 1. Copy M2 dataset & cloaking reference summaries/charts if available
    for extra in [
        ROOT_DIR / "m2_viphish_mm_dataset" / "m2_dataset_summary.json",
        ROOT_DIR / "m2_viphish_mm_dataset" / "e4_cloaking_summary.json",
        ROOT_DIR / "m2_viphish_mm_dataset" / "e4_cloaking_breakdown.png",
        ROOT_DIR / "m2_viphish_mm_dataset" / "annotation_kappa_report.json",
        ROOT_DIR / "m2_viphish_mm_dataset" / "M2_HANDOVER_REPORT.md",
    ]:
        if extra.exists():
            shutil.copy2(extra, results_dir / extra.name)
            print(f"✅ Integrated M2 artifact: {extra.name}")

    # 2. Core Benchmark Suite (E5, E6, E7, E9 + PR/ROC plots)
    from evaluation.benchmark_m4 import run_benchmark
    rep = run_benchmark()

    # 3. Fresh E3 (M3 Ablation) + E4-Full (301 Cloaking Pairs) + E5-Full (ViPhish-MM 3,001 Live Holdout)
    from evaluation.eval_viphish_mm_3000 import run_all_viphish_experiments
    vp_rep = run_all_viphish_experiments()

    return {"core_benchmark": rep, "viphish_3000": vp_rep}


def display_and_package_results():
    """Display summary report and package all artifacts into a downloadable ZIP archive."""
    log_step("STEP 5: EXPORT & PACKAGE BENCHMARK ARTIFACTS")

    results_dir = ROOT_DIR / "evaluation" / "results"
    all_files = sorted(f for f in results_dir.iterdir() if f.is_file())
    print(f"Generated Benchmark Artifacts ({len(all_files)} files):")
    for idx, f in enumerate(all_files, 1):
        print(f"  {idx:2d}. {f.name:<42} ({f.stat().st_size:,} bytes)")

    zip_base = ROOT_DIR / "phishvn_m4_benchmark_artifacts"
    shutil.make_archive(str(zip_base), "zip", str(results_dir))
    zip_file = ROOT_DIR / "phishvn_m4_benchmark_artifacts.zip"
    print(f"\n📦 Packaged all artifacts into: {zip_file} ({zip_file.stat().st_size:,} bytes)")

    if IN_COLAB:
        try:
            from google.colab import files
            print("Triggering browser download of ZIP archive to your computer...")
            files.download(str(zip_file))
        except Exception as e:
            print(f"Colab download note: {e}")

    report_md = results_dir / "e5_e6_e7_report.md"
    if report_md.exists():
        print("\n" + "=" * 70)
        print("EXECUTIVE BENCHMARK SUMMARY:")
        print("=" * 70)
        lines = report_md.read_text(encoding="utf-8").splitlines()
        for line in lines[:45]:
            print(line)
        print("... (See full report in e5_e6_e7_report.md & e5_viphish_mm_3000_report.json)")


def main():
    parser = argparse.ArgumentParser(description="Run PhishVN Guard M4 Benchmark Suite on Colab / Kaggle")
    parser.add_argument("--force-train", action="store_true", help="Force retraining all models from scratch")
    args = parser.parse_args()

    print(f"======================================================================")
    print(f"🛡️  PHISHVN GUARD: M4 MULTIMODAL EXPERIMENTAL BENCHMARK SUITE")
    print(f"Environment : {'Google Colab' if IN_COLAB else ('Kaggle' if IN_KAGGLE else 'Local Machine')}")
    print(f"Workspace   : {ROOT_DIR}")
    print(f"======================================================================")

    ensure_dependencies()
    check_and_train_models(force_train=args.force_train)
    verify_checksums()
    run_experiments()
    display_and_package_results()

    print("\n🎉 ALL EXPERIMENTAL BENCHMARKS COMPLETED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
