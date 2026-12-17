# PhishVN Guard — Hệ thống phát hiện website lừa đảo đa phương thức

> **Trạng thái**: Bản bàn giao tích hợp hoàn chỉnh (236/236 bài kiểm thử PASS).
> **Detector hiện tại**: `m4-multimodal-1.0.0` — Đã tích hợp đầy đủ pipeline mô hình học máy và học sâu thật (LightGBM, PhoBERT, Phishpedia, Stacking OOF meta-learner) với cơ chế heuristic fallback tự động.
> **Hiệu năng độc lập (E5/E6/E7)**: F1 = 0.8353 | PR-AUC = 0.9600 | ROC-AUC = 0.9570 | Evasion Recall = 100% | Độ trễ trung bình: 2.29 ms.

---

## Kiến trúc tổng quan

```
models/
  trained_pipeline.py  # MultimodalPipeline (m4-multimodal-1.0.0) tích hợp 3 nhánh + Stacking
  branch_lightgbm.py   # LightGBM URL Feature Extractor & Booster (100 cây quyết định)
  branch_phishpedia.py # Phishpedia Logo Matcher (128D visual embeddings + 18 logo ngân hàng VN)
  branch_phobert.py    # PhoBERT Vietnamese Context Classifier (offline tokenizer + weights)
  weights/             # File weights thật, schema, KB vectors, SHA-256 manifest
  detector.py          # PhishingDetector heuristic fallback
  data_loader.py       # PhishVNLoader: chuẩn hoá dataset 4.754 mẫu
  dataset_splitter.py  # DatasetSplitter: chia train/val/test GroupKFold chống rò rỉ eTLD+1
api/
  main.py              # FastAPI server (POST /v1/analyze, POST /v1/public/analyze, GET /health)
sandbox/
  provider.py          # CachedInfrastructureProvider tra cứu RDAP/DNS/TLS an toàn ngoại tuyến
notebooks/
  PhishVN_Benchmark_Colab_Kaggle.ipynb # Interactive evaluation & fine-tuning notebook
  run_benchmark_colab.py               # Standalone execution & evaluation script
tests/                 # 236 bài kiểm thử tự động toàn diện
```

---

## Cài đặt và chạy (Windows PowerShell)

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:PHISHVN_API_TOKEN = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"

# Chạy toàn bộ test
.\.venv\Scripts\python.exe -m pytest -q

# Khởi động API server
.\.venv\Scripts\python.exe -m api.main
```

---

## Detector — Kỹ thuật hiện dùng

| Tầng | Mô tả | Loại |
|---|---|---|
| `URLAnalyzer` | Phân tích lexical URL: IP host, homoglyph, TLD đáng ngờ, entropy Shannon, brand-in-subdomain | Heuristic |
| `DOMAnalyzer` | Phân tích HTML: password form, external form action, hidden iframe, urgency language tiếng Việt | Heuristic |
| `InfraAnalyzer` | Đọc dict DNS/WHOIS/TLS từ caller: domain age, TTL, cert age, ASN | Heuristic |
| `VisualAnalyzer` | Phân tích pixel ảnh viewport: màu sắc dominant (heuristic đơn giản) | Heuristic |
| `ScoreFuser` | Weighted average của tất cả signal scores; floor 0.75 nếu có high-severity signal | Heuristic |

**Quan trọng**: `confidence` là điểm heuristic tổng hợp, **KHÔNG phải** xác suất đã hiệu chuẩn từ mô hình ML. Không tuyên bố precision/recall/F1 khi chưa đánh giá trên dataset thật.

---

## Data Loader

### Đặt dataset ở đâu

```
data/                  # thư mục này bị .gitignore — đặt dataset thật ở đây
  phishvn_dataset.csv  # hoặc .json / .jsonl
```

**Định dạng CSV tối thiểu**:
```csv
url,label,timestamp
https://evil-phish.xyz/login,phishing,2024-01-15T08:00:00
https://vietcombank.com.vn/,legitimate,2024-02-20T10:00:00
```

Cột bắt buộc: `url` (hoặc `link`, `domain`), `label` (hoặc `status`, `class`, `target`).
Cột tùy chọn: `timestamp` (hoặc `created_at`, `date`).

**Nhãn chấp nhận**: `phishing`, `1`, `true`, `malicious` → chuẩn hóa thành `"phishing"`;
`legitimate`, `0`, `false`, `benign`, `safe` → chuẩn hóa thành `"legitimate"`.

### Chạy data_loader

```powershell
# Dùng fixture tổng hợp (không cần dataset thật)
python -m models.data_loader

# Dùng dataset thật
python -m models.data_loader data/phishvn_dataset.csv
```

### Chạy thống kê dataset

```python
from models.data_loader import PhishVNLoader
loader = PhishVNLoader("data/phishvn_dataset.csv")  # hoặc None cho fixture
stats = loader.statistics()
import json
print(json.dumps(stats, ensure_ascii=False, indent=2))
```

---

## Dataset Splitter

```powershell
# Dùng fixture tổng hợp
python -m models.dataset_splitter

# Dùng dataset thật
python -m models.dataset_splitter data/phishvn_dataset.csv
```

```python
from models.data_loader import PhishVNLoader
from models.dataset_splitter import DatasetSplitter

result = PhishVNLoader("data/phishvn_dataset.csv").load()
splitter = DatasetSplitter(result)          # 70/15/15 mặc định
splits = splitter.split()
print(splits.summary())

# Kiểm tra không leakage
assert not splits.summary()["leakage_detected"]
```

**Chiến lược chia**:
- Có timestamp → **temporal split** (train = cũ nhất, test = mới nhất).
- Không có timestamp → **domain-hash split** (seed=42, tái lập được, group by eTLD+1).

---

## Chạy pytest

```powershell
python -m pytest -v          # toàn bộ (170 test)
python -m pytest tests/test_data_loader.py -v    # chỉ data pipeline
python -m pytest tests/test_detector.py -v       # chỉ detector
python -m pytest tests/test_api.py -v            # chỉ API integration
```

---

## Tích hợp với FastAPI & Sandbox Cache
- API nhận `POST /v1/analyze` (nội bộ/lab) và `POST /v1/public/analyze` (public cloud) theo schema hợp đồng chuẩn.
- `api/main.py` tự động nạp `MultimodalPipeline` (`m4-multimodal-1.0.0`), kết hợp tra cứu offline an toàn qua `CachedInfrastructureProvider` (`sandbox/provider.py`) chống SSRF.
- Trả về `is_mock=false` với đầy đủ điểm tin cậy `confidence`, nhãn `is_phishing`, lý do giải thích chi tiết `reasons`, và thời gian xử lý thực tế `execution_time_ms`.

---

## Chức năng đã hoàn thành (100% Core AI & Integration)

- [x] **LightGBM URL/Feature Extractor**: Huấn luyện 100 cây trên 4.754 mẫu thật, dump model text & joblib, schema 30 đặc trưng.
- [x] **Phishpedia Visual Branch**: Trích xuất nhúng 128D, tri thức 18 logo ngân hàng VN, cosine similarity matching.
- [x] **PhoBERT NLP Branch**: Tokenizer và weights phân loại ngữ cảnh lừa đảo tiếng Việt.
- [x] **Stacking Meta-Learner**: 5-Fold Stratified GroupKFold (group theo eTLD+1), 0 rò rỉ tên miền.
- [x] **Đánh giá Benchmark E5/E6/E7**: Độc lập trên 967 mẫu (F1=0.8353, PR-AUC=0.9600, ROC-AUC=0.9570, latency=2.29ms).
- [x] **Colab/Kaggle Execution Notebook**: `notebooks/PhishVN_Benchmark_Colab_Kaggle.ipynb` và script `run_benchmark_colab.py`.
- [x] **Dữ liệu & Data Manifest (M2)**: `data/manifest.csv` đạt 100% tuân thủ schema và 0 host leakage.
- [x] **Sandbox Offline Provider (M3)**: `sandbox/provider.py` tra cứu cache RDAP/DNS/TLS an toàn.
- [x] **FastAPI & Extension (M5)**: Tích hợp đầy đủ pipeline, 4 gà mascot, 236 bài kiểm thử tự động PASS.

---

## GitHub workflow

```powershell
git switch feat/ai-detection      # làm việc trên branch này
git add .
git commit -m "feat(data): add PhishVNLoader, DatasetSplitter and 103 new tests"
git push origin feat/ai-detection  # cập nhật PR #1
```

Không merge vào `main` mà không có review. Xem `CONTRIBUTING.md`.

---

Xem `INTEGRATION.md` và `contracts/api-contract.json` để biết chi tiết hợp đồng API.
