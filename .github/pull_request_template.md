## What and why / Thay đổi gì và vì sao

<!-- What this changes, and the problem it solves. Link the issue: "Fixes #123". -->
<!-- Thay đổi gì, giải quyết vấn đề nào. Liên kết issue: "Fixes #123". -->

## How it was tested / Đã kiểm thử thế nào

<!-- Commands you ran and what you checked by hand. Say which token you used (SoftHSM, or the CA and model of a real token), but nothing from its certificate. -->
<!-- Các lệnh đã chạy và những gì đã tự kiểm tra. Ghi rõ token đã dùng (SoftHSM, hoặc tên CA và loại token thật), nhưng không ghi thông tin trong chứng thư. -->

- [ ] `cargo test --workspace`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] With the SoftHSM test token / Với token thử SoftHSM (`source <(scripts/softhsm-fixture.sh)`)
- [ ] Changes under `adapters/opensc-castle/`: `bash adapters/opensc-castle/build.sh` passes / Có sửa trong `adapters/opensc-castle/`: `build.sh` chạy qua

## Checklist

- [ ] I am a person, not a bot or AI agent. I opened this pull request myself and will respond to review myself. The code may be AI-generated. See [CONTRIBUTING.md](https://github.com/CookieGMVN/OpenVNPKI/blob/main/CONTRIBUTING.md). / Tôi là người thật, không phải bot hay công cụ AI. Tôi tự mở pull request này và sẽ tự phản hồi review. Mã nguồn có thể do AI tạo ra.
- [ ] No real PIN, certificate, tax code, ID number, serial or token dump in code, tests, screenshots or this description. / Không có PIN, chứng thư, mã số thuế, số định danh, số sê-ri hay dữ liệu đọc từ token thật trong mã, test, ảnh chụp hay phần mô tả này.
- [ ] A change to the approval dialog, PIN handling, allowed sites or the gateway is explained above, including what a malicious website could do with it. / Thay đổi ở hộp thoại duyệt ký, xử lý PIN, trang web được phép hay cổng kết nối đã được giải thích ở trên, kể cả việc một trang web độc hại có thể lợi dụng gì.
- [ ] User-facing text is in both `en` and `vi`. Changed docs that have a `.vi.md` (or `README.VI.md`) twin are updated in both languages. / Chữ hiển thị cho người dùng có cả `en` và `vi`. Tài liệu có bản `.vi.md` (hoặc `README.VI.md`) được cập nhật cả hai thứ tiếng.
- [ ] Protocol changes update `docs/protocol/` (specification, OpenAPI and Vietnamese translation). / Thay đổi giao thức có cập nhật `docs/protocol/` (đặc tả, OpenAPI và bản tiếng Việt).
- [ ] I agree to license my contribution under the license of the files I changed: MIT for code, CC BY 4.0 for `docs/protocol/`, LGPL-2.1-or-later for `adapters/opensc-castle/`. / Tôi đồng ý cấp phép phần đóng góp theo giấy phép của các tệp đã sửa.
