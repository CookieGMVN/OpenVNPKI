# Phát hành OVNP

[English](releasing.md)

Đây là bản dịch. Nếu có chỗ khác nhau, [bản tiếng Anh](releasing.md) là bản gốc.

Chúng tôi dựng và ký bản phát hành bằng tay, trên máy Mac của người duy trì dự án, rồi đăng ở [opensource.maby.vn/ovnp](https://opensource.maby.vn/ovnp). Không có gì được tải lên GitHub, và không job CI nào chạm tới khóa ký. Cả hai chứng thư ký mã đều thuộc về **StickUpz LLC**. Trên macOS đó là chứng thư Developer ID Application của Apple; ứng dụng được công chứng (notarize) và gắn sẵn vé công chứng, nên Gatekeeper mở nó mà không cảnh báo, kể cả khi không có mạng. Bản Windows sẽ được ký bằng Azure Artifact Signing khi OVNP chạy được trên Windows (giai đoạn 3).

## Phát hành bản macOS

Tăng `[workspace.package] version` trong `Cargo.toml` ở thư mục gốc rồi chạy `cargo build` để `Cargo.lock` cập nhật theo. Script đóng gói dựng với `--locked`, nên tệp lock cũ sẽ làm nó dừng lại. Tiện thì chạy luôn `cargo test --workspace`.

Bạn cần chứng thư Developer ID trong keychain và một khóa API App Store Connect có vai trò Developer nằm đâu đó trên máy. Sau đó:

```sh
export APPLE_API_KEY_PATH=~/keys/AuthKey_XXXXXXXXXX.p8 APPLE_API_KEY_ID=… APPLE_API_ISSUER=…
scripts/package-macos.sh --sign "Developer ID Application: StickUpz LLC (TEAMID)" --dmg --notarize
```

Lệnh này ký ứng dụng, gửi cả ứng dụng lẫn tệp `.dmg` cho dịch vụ công chứng của Apple (mỗi lần vài phút), rồi gắn vé công chứng. Trước khi đăng, hãy kiểm tra kết quả:

```sh
spctl -a -vv target/release/OpenVNPKI.app       # phải hiện source=Notarized Developer ID
shasum -a 256 target/release/OpenVNPKI-*-macos-arm64.dmg
```

Nếu mọi thứ ổn, gắn tag cho commit rồi đẩy tag lên:

```sh
git tag -a v0.2.0 -m "OpenVNPKI 0.2.0"
git push origin v0.2.0
```

Cuối cùng, tải `OpenVNPKI-<phiên bản>-macos-arm64.dmg` lên opensource.maby.vn/ovnp kèm mã SHA-256 của nó.

Nếu bỏ `--sign`, `scripts/package-macos.sh` sẽ tạo bản ký ad-hoc. Bản đó đủ để thử trên máy của bạn, nhưng sẽ không mở được trên máy khác.

## Vì sao ứng dụng tắt kiểm tra thư viện

Công chứng đòi hỏi hardened runtime, mà mặc định hardened runtime chỉ cho ứng dụng nạp thư viện do Apple hoặc chính nhóm phát triển ứng dụng ký. Với OVNP thì đó là vấn đề, vì việc chính của nó là nạp trình điều khiển PKCS#11 mà CA của bạn phát hành, và trình điều khiển đó do nhà phát triển của CA ký. Vì vậy [scripts/macos/entitlements.plist](../scripts/macos/entitlements.plist) bật `com.apple.security.cs.disable-library-validation`, và chỉ bật đúng cái đó. Sau bản phát hành đã ký đầu tiên, hãy kiểm tra rằng trình điều khiển riêng của CA vẫn nạp được.
