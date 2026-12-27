# PVTA spamlocket

Công cụ CLI đa luồng hiệu năng cao hỗ trợ gửi/xoá yêu cầu kết bạn Locket qua **HTTP/2** (`curl_cffi` / `httpx`), tích hợp **Rotating Proxy**, **iPhone Wi-Fi MITM** và **MuMuPlayer ADB**.

## Cài đặt

Yêu cầu Python **3.12+**:

```bash
git clone https://github.com/phamtuan812/spam-locket.git
cd spam-locket
pip install -r requirements.txt
```

## Khởi chạy nhanh

- Interactive menu: chạy `start.bat` hoặc:

```bash
python PVTA-SpamLocket.py
```

- 3 chế độ chính trong menu (`PVTA SPAMLOCKET v2.0.0` — `Tự Lấy Token • Spam Kết Bạn • Hủy Kết Bạn`):
  - **`[01]` Tự Lấy Token**: Gồm 4 chế độ con + `[0] Quay lại`:
    - `[1]` Bắt từ iPhone qua Wi-Fi Proxy (1 lần, `--get-token` / `--ios-mitm`)
    - `[2]` Giữ MITM iPhone tự gia hạn liên tục (`--get-token --watch` / `--ios-mitm --watch`)
    - `[3]` Tự kết nối MuMuPlayer & bắt API/Token (`--get-token --capture-mode hybrid --serial ...` / `--capture-api`)
    - `[4]` Nhập URL HTTP (`--token-url`) hoặc nhập JWT thủ công (`--get-token --token-url ...` / `--manual-token ...`)
  - **`[02]` Spam Kết Bạn**: Chế độ Pure HTTP Requests (kiểm tra AppCheck upfront, không tự gọi MuMu), hỗ trợ `token.json`, `--manual-token`, `--token-url` (`PVTA_TOKEN_URL`) hoặc cấu hình `pvta_spamlocket_config.json` (`PVTA_*`):
    ```bash
    python PVTA-SpamLocket.py --target <uid_hoac_link_hoac_@username> --requests-per-account 1 --threads 20
    ```
  - **`[03]` Hủy Kết Bạn**: Xoá yêu cầu kết bạn đến (Locket endpoint + Firestore REST fallback):
    ```bash
    python PVTA-SpamLocket.py --delete-incoming --login-account email@example.com:password --limit 100
    ```
  - **`[00]` Thoát Tool**

## Rotating Proxy

Sao chép [proxy.example.txt](proxy.example.txt) thành `proxy.txt` rồi điền danh sách proxy của bạn (tự động nhận diện proxy xoay khi trùng lặp >= 5 dòng hoặc gắn prefix `(rotating)` / `# rotating`), hoặc truyền trực tiếp qua CLI:

```bash
python PVTA-SpamLocket.py --target <target> --proxy host:port:user:pass --rotating-proxy --strict-proxy --requests-per-account 1
```

## Kiểm thử

```bash
python -m pytest -v
```
