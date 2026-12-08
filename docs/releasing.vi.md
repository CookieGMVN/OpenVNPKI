# Phát hành OVNP

[English](releasing.md)

Đây là bản dịch. Nếu có chỗ khác nhau, [bản tiếng Anh](releasing.md) là bản gốc.

Bản phát hành được dựng trên máy Mac của người duy trì dự án bằng [scripts/release.sh](../scripts/release.sh), không dựng trên GitHub. Script dựng ứng dụng, ký, gửi Apple công chứng (notarize), kiểm tra kết quả rồi tải tệp DMG lên bucket tải về của Maby. Trang tải về ở [opensource.maby.vn/ovnp](https://opensource.maby.vn/ovnp) đọc tệp manifest mà script đăng cạnh tệp DMG. Không job CI nào nhìn thấy khóa ký hay khóa của bucket.

Mọi thứ đều do **StickUpz LLC** ký, bằng chứng thư Developer ID Application của Apple. Script từ chối mọi danh tính khác, vì README dặn người dùng đừng chạy bản do ai khác ký. Hiện chỉ có một bản: macOS trên chip Apple Silicon. Bản Windows (ký bằng Azure Artifact Signing) và Linux có ở giai đoạn 3.

## Thiết lập một lần

Bạn cần một máy Mac chip Apple Silicon có Xcode, Rust, Python 3 (chỉ để chạy kiểm thử của script), và các công cụ mà [adapters/opensc-castle](../adapters/opensc-castle/README.vi.md#dựng-module) cần để dựng OpenSC.

**Chứng thư.** Chứng thư Developer ID Application cùng khóa riêng của nó nằm trong login keychain. Chỉ Account Holder của nhóm mới tạo được (developer.apple.com → Certificates → +). `security find-identity -v -p codesigning` phải liệt kê nó là hợp lệ; nếu không, hãy cài chứng thư trung gian "Developer ID - G2" từ [trang CA của Apple](https://www.apple.com/certificateauthority/).

**Công chứng.** Tạo một khóa API App Store Connect có vai trò Developer (Users and Access → Integrations → Team Keys) rồi lưu nó vào keychain một lần:

```sh
xcrun notarytool store-credentials ovnp-notary --key AuthKey_XXXXXXXXXX.p8 --key-id <key id> --issuer <issuer id>
```

Sau đó bạn có thể xóa tệp `.p8`. Nếu không muốn dùng keychain, script cũng nhận đường dẫn, ID và issuer của khóa qua `APPLE_API_KEY_PATH`, `APPLE_API_KEY_ID` và `APPLE_API_ISSUER`.

**Bucket.** Các tệp nằm trong một bucket tương thích S3; chúng tôi dùng Cloudflare R2. Bạn cần:

- một bucket, có tên miền riêng đứng trước để ai cũng tải được (R2 → bucket → Settings → Custom Domains);
- một quy tắc CORS trên bucket cho phép `GET` từ `https://opensource.maby.vn`, để trang tải về đọc được manifest;
- một API token chỉ dùng cho bucket đó, với quyền Object Read & Write.

**release.env.** Chép [release.env.example](../release.env.example) thành `release.env` ở thư mục gốc của repo, điền vào rồi `chmod 600`. Tệp này bị git bỏ qua. Khi dùng profile trong keychain, token của bucket là bí mật duy nhất trong đó.

## Phát hành

1. Tăng `[workspace.package] version` trong `Cargo.toml` ở thư mục gốc rồi chạy `cargo build` để `Cargo.lock` cập nhật theo. Dùng dạng `x.y.z`, hoặc `x.y.z-beta.N` cho bản beta. Bản beta có manifest riêng (`beta.json`), nên không bao giờ thay bản tải về ổn định.
2. Commit. Script không phát hành khi còn thay đổi chưa commit.
3. Chạy thử trước: `scripts/release.sh --dry-run`. Lệnh này làm mọi thứ trừ bước tải lên, kể cả dựng và công chứng, nên mất thời gian y như chạy thật.
4. Chạy `scripts/release.sh`.
5. Gắn tag cho commit đã dựng. Script in sẵn lệnh khi chạy xong.

Toàn bộ mất từ 10 đến 30 phút, phần lớn là chờ Apple.

## Script kiểm tra những gì

Script cố dừng sớm khi có thể. Trước khi dựng, nó kiểm tra rằng:

- đây là máy Mac chip Apple Silicon có notarytool và stapler của Xcode;
- `OVNP_SIGN_IDENTITY` chỉ đúng một danh tính Developer ID Application hợp lệ, và đó là của StickUpz LLC;
- Apple chấp nhận thông tin công chứng;
- tệp DMG của phiên bản này chưa có trong bucket. Tệp đã đăng thì không bao giờ bị thay, vì trình duyệt và bộ nhớ đệm vẫn giữ bản cũ. Nếu có trục trặc sau khi đã tải lên, hãy tăng phiên bản rồi phát hành lại;
- phiên bản này mới hơn phiên bản manifest đang đưa ra;
- `OVNP_DOWNLOAD_URL` thật sự phục vụ tệp của bucket cho mọi người. Script tải lên một tệp nhỏ ngẫu nhiên, đọc lại qua địa chỉ đó mà không dùng khóa, rồi xóa nó đi.

Sau đó nó chạy `cargo test --workspace` và kiểm thử của chính nó, rồi dựng bằng [scripts/package-macos.sh](../scripts/package-macos.sh). Script này ký ứng dụng và bản OpenSC đi kèm với hardened runtime và dấu thời gian an toàn, rồi công chứng và gắn vé cho cả ứng dụng lẫn tệp DMG.

Trước khi tải lên, script kiểm tra ứng dụng (riêng lẻ, rồi một lần nữa bên trong tệp DMG đã mount) theo cách Gatekeeper sẽ nhìn:

- do StickUpz LLC ký, có hardened runtime và dấu thời gian;
- module OpenSC đi kèm cũng do StickUpz LLC ký;
- đúng một entitlement, cái được giải thích ở dưới;
- đã công chứng và gắn vé, được `spctl` nhận là "Notarized Developer ID".

Rồi nó ghi manifest (`latest.json`) và tải tệp DMG lên trước, manifest sau. Tệp DMG đi trước để trang tải về không bao giờ trỏ tới một tệp chưa có. Cuối cùng, nó đọc lại cả hai qua địa chỉ công khai và cảnh báo nếu thiếu quy tắc CORS.

Manifest trông như sau:

```json
{
  "version": "0.2.0",
  "releaseDate": "2026-12-08T10:00:00Z",
  "downloads": {
    "mac": {
      "arm64": {
        "url": "https://downloads.example.com/ovnp/OpenVNPKI-0.2.0-macos-arm64.dmg",
        "size": 12345678,
        "sha256": "…"
      }
    }
  }
}
```

`scripts/release-test.sh` kiểm thử các quy tắc phiên bản, manifest và bước tải lên với một bucket giả trên 127.0.0.1. Bucket giả kiểm tra chữ ký AWS của từng request, nên nếu curl ký sai thì lỗi lộ ra ở đó chứ không phải vào ngày phát hành. CI chạy nó trên macOS.

## Vì sao ứng dụng tắt kiểm tra thư viện

Công chứng đòi hỏi hardened runtime, mà mặc định hardened runtime chỉ cho ứng dụng nạp thư viện do Apple hoặc chính nhóm phát triển ứng dụng ký. Với OVNP thì đó là vấn đề, vì việc chính của nó là nạp trình điều khiển PKCS#11 mà CA của bạn phát hành, và trình điều khiển đó do nhà phát triển của CA ký. Vì vậy [scripts/macos/entitlements.plist](../scripts/macos/entitlements.plist) bật `com.apple.security.cs.disable-library-validation`, và chỉ bật đúng cái đó. Script phát hành kiểm tra rằng đây vẫn là entitlement duy nhất. Sau bản phát hành đã ký đầu tiên, hãy kiểm tra rằng trình điều khiển riêng của CA vẫn nạp được.
