# Phát hành OVNP

[English](releasing.md) · **Tiếng Việt**

Đây là bản dịch. Nếu có khác biệt, bản tiếng Anh là bản gốc.

Khi một tag phiên bản được đẩy lên, [.github/workflows/release.yml](../.github/workflows/release.yml) sẽ dựng, ký và soạn sẵn bản phát hành. Cả hai chứng thư ký mã đều cấp cho **StickUpz LLC**:

- **macOS:** chứng thư Developer ID Application do Apple cấp. Ứng dụng được Apple công chứng (notarize) và gắn sẵn vé công chứng (staple), nên Gatekeeper mở nó mà không cảnh báo, kể cả khi không có mạng.
- **Windows:** Azure Artifact Signing (trước đây là Trusted Signing). Job Windows tắt cho đến khi OVNP dựng được trên Windows (giai đoạn 3).

Workflow chỉ tạo bản nháp trên GitHub. Người duy trì dự án kiểm tra rồi mới đăng.

## Thiết lập một lần

### Apple

1. Với vai trò Account Holder của nhóm StickUpz LLC, tạo chứng thư **Developer ID Application** (developer.apple.com → Certificates). Cài nó, xuất từ Keychain Access thành tệp `.p12` với mật khẩu mạnh, rồi chuyển thành một dòng chữ: `base64 -i DeveloperID.p12 | pbcopy`.
2. Trong App Store Connect → Users and Access → Integrations → **App Store Connect API**, tạo một team key với vai trò **Developer**. Tải tệp `.p8` (Apple chỉ cho tải một lần) và ghi lại **Key ID** và **Issuer ID**. Sau đó: `base64 -i AuthKey_XXXXXXXXXX.p8 | pbcopy`.

### Azure

1. Cần một tài khoản Artifact Signing đã xác minh danh tính cho StickUpz LLC và một certificate profile loại **Public Trust**. Ghi lại endpoint của tài khoản (tùy theo vùng, ví dụ `https://eus.codesigning.azure.net/`), tên tài khoản và tên profile.
2. Trong Microsoft Entra ID, đăng ký một ứng dụng cho GitHub Actions. Ở **Certificates & secrets → Federated credentials**, thêm một credential loại GitHub Actions: organization `CookieGMVN`, repository `OpenVNPKI`, entity **Environment**, tên `release`. Subject là `repo:CookieGMVN/OpenVNPKI:environment:release`. Không cần client secret.
3. Cấp cho ứng dụng đó vai trò **Artifact Signing Certificate Profile Signer** trên certificate profile (hoặc trên tài khoản ký).

### GitHub

Trong **Settings → Environments** của repository, tạo environment tên `release`:

- **Deployment branches and tags:** chỉ cho phép mẫu tag `v*` và nhánh `main` (để chạy thử).
- **Required reviewers:** thêm chính bạn. Mỗi lần phát hành sẽ chờ bạn duyệt trước khi dùng bất kỳ khóa nào.

Thêm các mục sau vào environment `release`:

| Loại | Tên | Giá trị |
|---|---|---|
| Secret | `MACOS_CERTIFICATE_P12_BASE64` | chuỗi base64 của tệp `.p12` |
| Secret | `MACOS_CERTIFICATE_PASSWORD` | mật khẩu của nó |
| Variable | `MACOS_SIGN_IDENTITY` | `Developer ID Application: StickUpz LLC (TEAMID)`, đúng như `security find-identity -v -p codesigning` hiển thị |
| Secret | `APPLE_API_KEY_P8_BASE64` | chuỗi base64 của tệp `.p8` |
| Secret | `APPLE_API_KEY_ID` | Key ID |
| Secret | `APPLE_API_ISSUER` | Issuer ID |
| Secret | `AZURE_CLIENT_ID` | Application (client) ID của ứng dụng Entra |
| Secret | `AZURE_TENANT_ID` | Directory (tenant) ID |
| Secret | `AZURE_SUBSCRIPTION_ID` | subscription chứa tài khoản ký |
| Variable | `AZURE_SIGNING_ENDPOINT` | endpoint của tài khoản |
| Variable | `AZURE_SIGNING_ACCOUNT` | tên tài khoản |
| Variable | `AZURE_CERTIFICATE_PROFILE` | tên certificate profile |

`WINDOWS_RELEASE` thì khác: đặt nó là biến của **repository** (Settings → Secrets and variables → Actions → Variables), không phải của environment, vì GitHub quyết định có chạy job Windows hay không trước khi mở environment. Để trống cho đến khi dựng được trên Windows; khi đó đặt thành `true`.

Job macOS từ chối ký nếu `MACOS_SIGN_IDENTITY` không bắt đầu bằng `Developer ID Application: StickUpz LLC (`, và báo lỗi nếu Gatekeeper không xác nhận đây là ứng dụng của StickUpz LLC đã được công chứng. Job Windows báo lỗi nếu chữ ký không hợp lệ hoặc subject của chứng thư không có `O=StickUpz LLC`. Trên Windows, việc dựng chạy trong một job không có quyền truy cập Azure; một job riêng, không chạy gì từ repository, tải tệp `.exe` đã dựng về và ký, nên script dựng của một thư viện phụ thuộc không thể lấy được token Azure.

## Phát hành một phiên bản

1. Đặt phiên bản mới trong `Cargo.toml` ở thư mục gốc (`[workspace.package] version`) và chạy `cargo build` để `Cargo.lock` cập nhật theo. Bản phát hành dựng với `--locked` và sẽ lỗi nếu tệp lock cũ.
2. Commit, rồi tạo tag và đẩy tag lên:
   ```sh
   git tag -a v0.2.0 -m "OpenVNPKI 0.2.0"
   git push origin v0.2.0
   ```
   Tag phải là `v` cộng phiên bản trong `Cargo.toml`, nếu không workflow sẽ dừng.
3. Trong tab Actions, duyệt environment `release`. Job macOS chạy test, dựng, ký, gửi công chứng (vài phút mỗi lần, hai lần) và kiểm tra kết quả bằng Gatekeeper.
4. Một bản nháp xuất hiện với `OpenVNPKI-<version>-macos-arm64.dmg` và `SHA256SUMS`. Sửa ghi chú phát hành rồi đăng.

Để thử thiết lập mà không phát hành, chạy workflow **Release** thủ công từ `main` (Actions → Release → Run workflow). Nó vẫn ký và công chứng, giữ tệp `.dmg` dưới dạng artifact của workflow, nhưng không tạo bản phát hành.

## Dựng bản đã ký trên máy

Khi chứng thư đã nằm trong keychain và khóa API đã có trên máy:

```sh
export APPLE_API_KEY_PATH=~/keys/AuthKey_XXXXXXXXXX.p8 APPLE_API_KEY_ID=… APPLE_API_ISSUER=…
scripts/package-macos.sh --sign "Developer ID Application: StickUpz LLC (TEAMID)" --dmg --notarize
```

Không có `--sign`, `scripts/package-macos.sh` tạo bản ký ad-hoc, chỉ chạy được trên máy của bạn.

## Vì sao ứng dụng có một ngoại lệ hardened runtime

Công chứng đòi hỏi hardened runtime, mà mặc định chỉ cho ứng dụng nạp thư viện do Apple hoặc chính nhóm phát triển của nó ký. OVNP phải nạp trình điều khiển PKCS#11 mà mỗi CA phát hành, do nhà phát triển của CA đó ký, nên [scripts/macos/entitlements.plist](../scripts/macos/entitlements.plist) bật `com.apple.security.cs.disable-library-validation`. Đây là ngoại lệ duy nhất. Sau bản phát hành đã ký đầu tiên, hãy kiểm tra rằng trình điều khiển riêng của CA vẫn nạp được.
