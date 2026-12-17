# HƯỚNG DẪN VẬN HÀNH & BÀN GIAO MÔ HÌNH PHISHVN GUARD (M4)

> **Người thực hiện:** Gia Bảo (M4 AI & Detection Lead)  
> **Người nhận bàn giao:** Phụng (Project Lead), Thùy Linh (M3 Infrastructure), Công Thịnh (M2 Crawler)  
> **Phiên bản Pipeline:** `m4-multimodal-1.0.0` | **KB Version:** `vn-brands-100-v1.0`  
> **Thời điểm cập nhật:** 2026-11-04  

---

## 1. TỔNG QUAN HỆ THỐNG M4 MULTIMODAL

PhishVN Guard M4 là hệ thống phòng thủ chống lừa đảo trực tuyến đa phương thức (Multimodal Detection Pipeline) được thiết kế đặc thù cho bối cảnh không gian mạng Việt Nam. Mô hình kết hợp 3 nhánh nhận diện độc lập thông qua bộ học xếp chồng (Stacking Meta-Learner):

```mermaid
graph TD
    InputURL[URL đầu vào] --> BranchBase[Nhánh Baseline: LightGBM 30 Features]
    InputDOM[Mã nguồn DOM] --> BranchPhoBERT[Nhánh Ngữ nghĩa: PhoBERT NLP]
    InputImg[Ảnh chụp màn hình/Logo] --> BranchPhishpedia[Nhánh Thị giác: Phishpedia Logo Matcher]
    InputInfra[Hạ tầng mạng M3: DNS/WHOIS/TLS] --> BranchBase

    BranchBase -->|p_baseline| MetaStacking[Stacking Meta-Learner: Logistic Regression]
    BranchPhoBERT -->|p_text, apk, urgency| MetaStacking
    BranchPhishpedia -->|p_visual, impersonation, brand| MetaStacking

    MetaStacking --> Output[Quyết định cuối cùng: is_phishing, confidence, brand, reasons]
```

### 6 Hạng mục đã hoàn thành đầy đủ trên dữ liệu thật:
1. **Huấn luyện LightGBM trên dataset thật (4,754 mẫu):** Đã xuất `baseline_lgbm.txt` (100 cây quyết định) và `baseline_lgbm.joblib`.
2. **Triển khai nhận diện Logo Phishpedia:** Knowledge base 18 thương hiệu lớn tại `models/kb_logos/` và trọng số `logo_embeddings.joblib`.
3. **Fine-tune PhoBERT trên văn bản tiếng Việt:** Trọng số `phobert_classifier.joblib`, tokenizer offline và notebook Google Colab.
4. **Huấn luyện Stacking bằng dự đoán OOF:** 5-Fold Stratified Group K-Fold theo eTLD+1, chứng minh **0 domain leakage**.
5. **Chạy E5/E6/E7 trên tập độc lập:** Xuất bảng số liệu, đường cong PR/ROC và file dự đoán từng mẫu `e5_e6_e7_predictions.csv`.
6. **Bàn giao đồng bộ:** Manifest chuẩn kèm mã băm SHA-256, hướng dẫn chạy và tài liệu tích hợp API.

---

## 2. YÊU CẦU HỆ THỐNG & CÀI ĐẶT MÔI TRƯỜNG

Mô hình được tối ưu hóa để chạy trực tiếp trên **CPU** với độ trễ suy luận thấp (~2.36 ms), không bắt buộc phải có card đồ họa GPU ở môi trường vận hành (production inference).

### Cài đặt dependencies:
```bash
# Di chuyển vào thư mục dự án
cd "PhishVN_Guard_Multimodal_Handover"

# Cài đặt toàn bộ thư viện cần thiết
pip install -r models/requirements-ai.txt
```

---

## 3. DANH MỤC TRỌNG SỐ MÔ HÌNH & MÃ BĂM SHA-256

Toàn bộ các file trọng số mô hình đã được kiểm tra tính toàn vẹn thông qua mã băm SHA-256 (khai báo tại [model_manifest.json](file:///e:/%C4%91%E1%BB%93%20%C3%A1n/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/model_manifest.json)):

| File Trọng số / Tri thức | Kích thước | SHA-256 Checksum | Mô tả |
| :--- | :---: | :--- | :--- |
| `models/weights/baseline_lgbm.txt` | 185 KB | `911515179df279f5542b2bf1e22687915a3e0d90570463a4e7a7e99af77c341d` | Cây quyết định LightGBM dạng text dump |
| `models/weights/baseline_lgbm.joblib` | 189 KB | `2b171b67b77926c6657a6c8f004fb0386df2487d8c96dd139fdfe122d58b33fc` | Model estimator nhị phân nạp trực tiếp |
| `models/weights/baseline_lgbm_schema.json` | 8.8 KB | `56372754b0692678b189b9abe8c40e47ea2f663e90bcfa80ce924f56d562d932` | Schema 30 đặc trưng xếp hạng theo gain |
| `models/weights/deep_visual_backbone.pt` | 1.8 MB | `7a79d25a0fca150dea1875ff28f9942c175f15275cd5f877c09a7153a5c56c97` | Mạng Deep CNN Metric Backbone trích xuất logo |
| `models/weights/logo_embeddings.joblib` | 102 KB | `619ab379b4bb95bf2a3b51a4d7519b40c789311a4833440c864ec9bdcc387878` | Ma trận 256 chiều đặc trưng 100 logo thương hiệu |
| `models/weights/logo_embeddings_manifest.json` | 26 KB | `ee51a51f0408f6140d91180242299efb451b4374cef145f6dc07c8e7bdffe63d` | Danh sách 100 thương hiệu, official domains & checksum |
| `models/weights/phobert_weights/model.safetensors` | 540 MB | `vinai/phobert-base-v2` | Checkpoint PhoBERT Transformer sequence classification |
| `models/weights/phobert_weights/config.json` | 852 B | `e9db1e9ea6ae20a422c0b72a0dc553f1101e6ed99e1690529d3108a4ac61970f` | Cấu hình tham số PhoBERT Transformer |
| `models/weights/stacking_meta.joblib` | 879 B | `b2650c660556031d960002fdde355469a947ac37ef5b7b9c0290d37ca9c2a1bd` | Mô hình Stacking Meta Logistic Regression |
| `models/weights/stacking_meta.json` | 708 B | `67caa2475f06854cb77484c31c392bba058be5510852416d84fc1eb6edd8308c` | Trọng số Stacking dạng JSON portable |
| `models/vn_brands_kb.json` | 24.8 KB | `c0c6dd9a20958e5bad1f215ba74553432e7bd9c5fae8cff9008c1e7e3edca45e` | Knowledge Base 100 thương hiệu Việt Nam |

---

## 4. QUY TRÌNH HUẤN LUYỆN LẠI TỪ ĐẦU (REPRODUCIBILITY)

Nếu cần huấn luyện lại toàn bộ hệ thống từ dữ liệu thô:

```bash
# Bước 1: Chuẩn bị và làm sạch dataset thực tế (4,754 mẫu)
python scripts/prepare_dataset.py

# Bước 2: Huấn luyện LightGBM và xuất file mô hình dạng text và joblib
python scripts/train_lightgbm.py

# Bước 3: Tạo Knowledge Base logo thương hiệu và trích xuất vector thị giác 128D
python scripts/build_logo_kb.py

# Bước 4: Chuẩn bị ngữ liệu tiếng Việt và huấn luyện bộ phân loại PhoBERT
python scripts/prepare_phobert_corpus.py
python scripts/train_phobert.py

# Bước 5: Chạy 5-Fold Stratified Group K-Fold OOF và huấn luyện Stacking Meta-Learner
python scripts/train_stacking_oof.py
```

---

## 5. CHẠY THỰC NGHIỆM ĐỘC LẬP (E5, E6, E7, E9)

Để chạy kiểm thử độc lập và tái lập toàn bộ biểu đồ, bảng số liệu:

```bash
python evaluation/benchmark_m4.py
```

### Các tệp kết quả được xuất ra:
1. [e5_e6_e7_predictions.csv](file:///e:/%C4%91%E1%BB%93%20%C3%A1n/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/evaluation/results/e5_e6_e7_predictions.csv): File CSV ghi lại kết quả dự đoán chi tiết từng mẫu URL trên tập test (967 dòng).
2. [pr_curve_e5.png](file:///e:/%C4%91%E1%BB%93%20%C3%A1n/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/evaluation/results/pr_curve_e5.png): Đồ thị Precision-Recall đường cong so sánh Multimodal vs Baseline.
3. [roc_curve_e5.png](file:///e:/%C4%91%E1%BB%93%20%C3%A1n/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/evaluation/results/roc_curve_e5.png): Đồ thị ROC Curve.
4. [e5_e6_e7_report.md](file:///e:/%C4%91%E1%BB%93%20%C3%A1n/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/evaluation/results/e5_e6_e7_report.md): Báo cáo chi tiết F1, PR-AUC, FPR@90% Recall, Latency.
5. [benchmark_execution.log](file:///e:/%C4%91%E1%BB%93%20%C3%A1n/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/evaluation/results/benchmark_execution.log): Toàn bộ log thực thi thời gian thực.

---

## 6. HƯỚNG DẪN TÍCH HỢP VỚI M2 (THỊNH) & M3 (LINH)

Module `models/trained_pipeline.py` là cổng giao tiếp chính thức để Thịnh (M2 Crawler) và Linh (M3 Infrastructure) kết nối vào hệ thống phát hiện.

### Ví dụ gọi kiểm tra từ Python:
```python
from models.trained_pipeline import MultimodalPipeline

# 1. Khởi tạo pipeline (chỉ nạp một lần khi server khởi động)
pipeline = MultimodalPipeline()

# 2. Thực hiện dự đoán đa phương thức
result = pipeline.predict(
    url="http://vietcombank-digibank-login.xyz/auth",
    dom="""<html><title>Vietcombank</title>
           <body>Khóa tài khoản nếu không xác thực mã OTP ngay.</body></html>""",
    image_bytes=open("screenshot.png", "rb").read(),  # Do M2 Crawler chụp (hoặc None)
    infrastructure={                                   # Do M3 Thùy Linh thu thập (hoặc None)
        "source": "live",
        "whois": {"domain_age_days": 3},
        "dns": {"ttl": 60},
        "tls": {"cert_age_days": 1, "issuer": "Let's Encrypt"}
    }
)

# 3. Kết quả trả về
print("Lừa đảo?:", result["is_phishing"])        # True/False
print("Độ tin cậy:", result["confidence"])        # 0.0 -> 1.0
print("Thương hiệu bị mạo danh:", result["brand"]) # Ví dụ: "Vietcombank"
print("Lý do chi tiết:", result["reasons"])       # Danh sách bằng chứng kèm mức độ cảnh báo
```

---

## 7. CHẠY BỘ KIỂM THỬ TOÀN DIỆN (UNIT & INTEGRATION TESTS)

Hệ thống đi kèm bộ kiểm thử tự động gồm **231 test cases** bảo đảm không có hồi quy mã nguồn:

```bash
python -m pytest -v
```

Kết quả kỳ vọng: **231 passed in ~9.4s**.
