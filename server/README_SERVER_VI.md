# PhishVN Guard trên máy chủ 4 vCPU / 8 GB RAM (khởi đầu)

**Máy chủ khởi đầu 4 vCPU / 8 GB RAM / SSD 40–60 GB; chưa có số liệu xác nhận đủ chạy đồng thời mọi nhánh M4. Nếu model thật quá RAM hoặc E10 chậm, nâng RAM 16 GB/32 GB hoặc tách inference service. Đây không phải cấu hình bắt buộc trong đề cương.** Cài trên Ubuntu Server 22.04/24.04, quyền sudo, IPv4 public hoặc NAT chuyển tiếp 80/443, tên miền DNS A trỏ đúng địa chỉ.

## Kiến trúc
Chrome Extension (auto-scan) → `https://scan.tenmien.vn/v1/public/analyze` → Nginx (TLS, rate limit) → Uvicorn FastAPI 127.0.0.1:8000 (systemd, một worker) → detector hiện tại. Website cùng tên miền tại `/`. Nginx KHÔNG công khai endpoint lab `/v1/analyze`.

**Tại sao một worker dù server 8 vCPU?** Bản này dùng rate limiter nằm trong bộ nhớ một process. Nâng workers phải thay bằng rate limiter dùng chung (Redis/WAF) và đo lại E10. Server 8 CPU/32 RAM không tự bảo đảm hiệu năng.

## Chuẩn bị server

1. Cấp máy Ubuntu 4 vCPU/8 GB, tài khoản sudo, địa chỉ IP; tên miền do nhóm sở hữu, DNS A record. Có thể dùng server trường có HTTPS public; nếu server chỉ trong LAN thì Extension ở Internet KHÔNG truy cập được.
2. Cài git; clone repo chứa bản source đã review vào một thư mục trên máy server.
3. Chạy từ thư mục root của source:

```bash
sudo bash server/install_ubuntu.sh scan.tenmien.vn
curl -fsS http://127.0.0.1:8000/health
sudo systemctl status phishvn --no-pager
sudo nginx -t
sudo certbot --nginx -d scan.tenmien.vn
curl -fsS https://scan.tenmien.vn/health
```

Chỉ sau khi DNS/HTTPS hoạt động, cấu hình Extension trong bản source ở máy quản lý:

```bash
python3 configure_extension.py https://scan.tenmien.vn
python3 verify_release.py
```

Mở `chrome://extensions` → Load unpacked `extension/`, thử trên máy **không chạy Python**, mở trang HTTP(S) thực để quét. Nếu muốn phát hành Chrome Web Store cần xét duyệt quyền và chính sách riêng tư.

## Cập nhật server

`git pull` trong bản source quản lý, chạy tests/CI; trên server chạy lại `sudo bash server/install_ubuntu.sh scan.tenmien.vn` từ source đã duyệt. Script đồng bộ code và restart service. Luôn sao lưu cấu hình/nhật ký và có rollback trước khi nâng cấp. Không chạy mã chưa review bằng sudo.

## Bảo mật phải hoàn tất trước phát hành đại trà

- Certbot cấp HTTPS và kiểm tra gia hạn: `sudo certbot renew --dry-run`.
- Firewall: chỉ cho SSH từ IP quản trị, 80/443 công khai; **không** mở 8000. Nếu dùng ufw: xác nhận SSH trước khi bật, rồi `sudo ufw allow 80/tcp` và `sudo ufw allow 443/tcp`.
- Giới hạn request tại Nginx và API; log không ghi đầy đủ URL chứa secrets; giám sát lỗi và backup. HTTP 429 không được hiểu là kết quả an toàn.
- Mô hình AI M4 (`m4-multimodal-1.0.0`) gồm LightGBM, Phishpedia Logo, PhoBERT và Stacking Meta-Learner đã được huấn luyện trên dataset thật và tích hợp trực tiếp vào FastAPI, có sẵn cơ chế heuristic fallback tự động. Kết quả âm tính hiển thị 'Chưa xác minh' để đảm bảo an toàn tuyệt đối cho người dùng.
- Tài liệu M5 gốc yêu cầu lab ở 127.0.0.1 để phân tích URL/DOM/ảnh; bản server HTTPS này là triển khai bổ sung. Không tráo kết quả thí nghiệm E8/E10 lab với cloud.

## Nghiệm thu

- `/health` trả 200 khi server còn chạy và máy cá nhân đã tắt.
- Extension mở tab tự quét, mascot vẫn hiển thị; server offline -> 'Chưa thể kiểm tra'.
- Nhóm phải có dữ liệu phishing hợp lệ, FPR/FNR, E8, E10 (500 trang), bảo mật và STIX/MISP/DNS lab mới bảo vệ đồ án hoàn chỉnh.
