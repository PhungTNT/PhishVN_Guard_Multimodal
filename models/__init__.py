"""models — bộ phát hiện phishing PhishVN Guard.

Export chính:
    detector          — singleton PhishingDetector (dùng trong api/main.py)
    PhishingDetector  — lớp detector (dùng khi cần tạo instance riêng cho test)
    PhishVNLoader     — bộ đọc và kiểm tra dataset PhishVN (CSV/JSON/JSONL)
    DatasetSplitter   — chia dataset train/val/test chống data leakage

Ghi chú kỹ thuật:
    PhishingDetector hiện dùng heuristic rule-based (MODEL_VERSION = "heuristic-*").
    KHÔNG có mô hình ML đã huấn luyện. confidence không phải xác suất đã hiệu chuẩn.
    Xem models/detector.py để biết chi tiết từng tín hiệu và trọng số.
"""
from models.detector import detector, PhishingDetector, MODEL_VERSION, KB_VERSION
from models.data_loader import PhishVNLoader
from models.dataset_splitter import DatasetSplitter
from models.trained_pipeline import pipeline, MultimodalPipeline, PIPELINE_MODEL_VERSION, PIPELINE_KB_VERSION

__all__ = [
    "detector",
    "PhishingDetector",
    "MODEL_VERSION",
    "KB_VERSION",
    "PhishVNLoader",
    "DatasetSplitter",
    "pipeline",
    "MultimodalPipeline",
    "PIPELINE_MODEL_VERSION",
    "PIPELINE_KB_VERSION",
]

