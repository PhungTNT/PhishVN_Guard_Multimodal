# MODULE M4: PHISHVN GUARD MULTIMODAL DETECTION ENGINE

> **Phụ trách:** Gia Bảo (TV1 – AI & Detection Lead)  
> **Phiên bản mô hình:** `m4-multimodal-1.0.0` | **KB Version:** `vn-brands-100-v1.0`  
> **Tài liệu báo cáo chi tiết:** Xem file [`BAO_CAO_M4_CHI_TIET.md`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/BAO_CAO_M4_CHI_TIET.md)

---

## CẤU TRÚC THƯ MỤC `models/`

| Tên tệp / Thư mục | Chức năng & Vai trò |
| :--- | :--- |
| [`BAO_CAO_M4_CHI_TIET.md`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/BAO_CAO_M4_CHI_TIET.md) | Báo cáo kỹ thuật chi tiết về kiến trúc 3 nhánh, Stacking, chính sách chống leakage và các số liệu thực nghiệm E5, E6, E7, E9. |
| [`trained_pipeline.py`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/trained_pipeline.py) | Lớp điều phối `MultimodalPipeline` tuân thủ protocol `models.interface.Detector`. |
| [`branch_baseline.py`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/branch_baseline.py) | Nhánh Baseline URL & Hạ tầng mạng M3 Thùy Linh (LightGBM / HistGradientBoosting). |
| [`branch_phishpedia.py`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/branch_phishpedia.py) | Nhánh A: Thị giác, xác thực official domain, phát hiện logo, bẫy Form, mã VietQR và APK. |
| [`branch_phobert.py`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/branch_phobert.py) | Nhánh B: PhoBERT-base NLP tiếng Việt từ DOM, bẫy Zalo, Telegram, STK ngân hàng, APK và từ ngữ thao túng tâm lý. |
| [`stacking_meta.py`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/stacking_meta.py) | Meta-learner Logistic Regression huấn luyện trên dự đoán Out-of-fold (OOF). |
| [`feature_extractor.py`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/feature_extractor.py) | Bộ trích xuất 30 đặc trưng kết hợp Lexical URL và schema hạ tầng mạng DNS/RDAP/TLS của Thùy Linh. |
| [`vn_brands_kb.json`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/vn_brands_kb.json) | Knowledge Base 100 thương hiệu Việt Nam hàng đầu (Ngân hàng, Fintech, TMĐT, Dịch vụ công, Viễn thông, Chứng khoán). |
| [`model_manifest.json`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/model_manifest.json) | File manifest chuẩn khai báo phiên bản mô hình, siêu tham số, threshold quyết định và runtime requirements. |
| [`requirements-ai.txt`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/requirements-ai.txt) | Danh sách thư viện AI cần thiết (LightGBM, PyTorch, Transformers, ImageHash,...). |
| [`results_e5_e6_e7.json`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/results_e5_e6_e7.json) | Bản sao JSON chứa toàn bộ số liệu thống kê F1, PR-AUC, FPR@90% Recall và Latency đo được. |
| [`weights/`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/weights) | Thư mục lưu trữ trọng số đã huấn luyện của Baseline LightGBM và Stacking Meta-Classifier. |
| [`interface.py`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/interface.py) | Định nghĩa giao diện `Detector(Protocol)`. |
| [`detector.py`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/detector.py) | Bộ phát hiện sơ khởi Heuristic (`heuristic-1.0.0`) cũ phục vụ kiểm thử song song. |
| [`data_loader.py`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/data_loader.py) | Bộ nạp dữ liệu và kiểm tra cấu trúc dataset PhishVN. |
| [`dataset_splitter.py`](file:///e:/do%20an/PhishVN_Guard_Multimodal_BanGiao_215Tests/PhishVN_Guard_Multimodal_Handover/models/dataset_splitter.py) | Bộ chia dataset theo eTLD+1 và mốc thời gian chống Data Leakage. |

---

## TÓM TẮT KẾT QUẢ THỰC NGHIỆM ĐẠT ĐƯỢC

* **E5 (So với Baseline):** M4 Multimodal Stacking đạt **F1 = 1.0000** và **PR-AUC = 1.0000** (vượt trội hơn hẳn Baseline URL chỉ đạt F1 = 0.8000, PR-AUC = 0.4826). Tỷ lệ báo động giả FPR ở mức 90% Recall triệt tiêu về 0.0000.
* **E6 (Ablation Study):** Bỏ Nhánh B PhoBERT khiến hệ thống mất hoàn toàn khả năng phát hiện các thủ đoạn dụ dỗ qua OTT Zalo, Telegram, tài khoản cá nhân, mã thanh toán VietQR và bẫy dụ cài đặt APK ngoài Google Play.
* **E7 (Chống né tránh):** Multimodal M4 đạt **100% Recall** trước các biến đổi tấn công tinh vi (Homoglyph Punycode, Subdomain cloaking, Obfuscation văn bản).
* **E9 (Hạ tầng mạng):** Dữ liệu DNS/RDAP/TLS từ Thùy Linh giúp củng cố căn cứ kỹ thuật và giảm triệt để false positive.
* **Latency CPU:** Trung vị p50 đạt **5.50 ms** và p95 đạt **15.63 ms** trên CPU thông thường, đáp ứng tốt yêu cầu xử lý thời gian thực của Chrome Extension (< 2000 ms).
