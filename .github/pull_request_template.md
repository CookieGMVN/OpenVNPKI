## What and why / Thay đổi gì và vì sao

<!-- What does this change, and what problem does it solve? Link the issue if there is one: "Fixes #123". -->
<!-- Thay đổi gì, giải quyết vấn đề gì? Nếu có issue liên quan, hãy liên kết: "Fixes #123". -->

## How it was tested / Đã kiểm thử thế nào

<!-- Which commands did you run, and what did you check by hand? Say which token you used (SoftHSM, or the CA and model of a real token), but nothing from its certificate. -->
<!-- Bạn đã chạy những lệnh nào, tự kiểm tra những gì? Ghi rõ token đã dùng (SoftHSM, hoặc tên CA và loại token thật), nhưng đừng ghi thông tin trong chứng thư. -->

- [ ] `cargo test --workspace`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] With the SoftHSM test token / Với token thử SoftHSM (`source <(scripts/softhsm-fixture.sh)`)
- [ ] If you changed `adapters/opensc-castle/`: `bash adapters/opensc-castle/build.sh` passes / Nếu có sửa `adapters/opensc-castle/`: `bash adapters/opensc-castle/build.sh` chạy thành công

## Checklist

- [ ] I am a person, not a bot or AI agent. I opened this pull request myself and will respond to review myself. The code may be AI-generated. See [CONTRIBUTING.md](https://github.com/CookieGMVN/OpenVNPKI/blob/main/CONTRIBUTING.md). / Tôi là người thật, không phải bot hay công cụ AI. Tôi tự mở pull request này và sẽ tự phản hồi review. Mã nguồn có thể do AI viết. Xem [CONTRIBUTING.vi.md](https://github.com/CookieGMVN/OpenVNPKI/blob/main/CONTRIBUTING.vi.md).
- [ ] There's no real PIN, certificate, tax code, ID number, serial or token dump in the code, tests, screenshots or this description. / Không có PIN, chứng thư, mã số thuế, số định danh, số sê-ri hay dữ liệu đọc từ token thật trong mã, test, ảnh chụp hay phần mô tả này.
- [ ] If this touches the approval dialog, PIN handling, allowed sites or the gateway, the description above explains the change, including what a malicious website could do with it. / Nếu có đụng đến hộp thoại duyệt ký, xử lý PIN, trang web được phép hay cổng kết nối, phần mô tả ở trên đã giải thích thay đổi, kể cả việc một trang web độc hại có thể lợi dụng nó ra sao.
- [ ] User-facing text is in both `en` and `vi`. Changed docs that have a `.vi.md` (or `README.VI.md`) twin are updated in both languages. / Chữ hiển thị cho người dùng có cả `en` và `vi`. Tài liệu nào có bản `.vi.md` (hoặc `README.VI.md`) thì đã sửa cả hai thứ tiếng.
- [ ] If the protocol changed, `docs/protocol/` is updated too: the specification, the OpenAPI file and the Vietnamese translation. / Nếu giao thức thay đổi, `docs/protocol/` cũng đã được cập nhật: đặc tả, tệp OpenAPI và bản tiếng Việt.
- [ ] I agree to license my contribution under the license of the files I changed: MIT for code, CC BY 4.0 for `docs/protocol/`, LGPL-2.1-or-later for `adapters/opensc-castle/`. / Tôi đồng ý cấp phép phần đóng góp theo giấy phép của các tệp đã sửa: MIT cho mã nguồn, CC BY 4.0 cho `docs/protocol/`, LGPL-2.1-or-later cho `adapters/opensc-castle/`.
