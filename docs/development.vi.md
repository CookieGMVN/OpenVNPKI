# Phát triển OVNP

[English](development.md) · **Tiếng Việt**

Đây là bản dịch. Nếu có khác biệt, bản tiếng Anh là bản gốc.

## Yêu cầu

- Rust 1.88 trở lên (workspace dùng edition 2024).
- Hiện mới chỉ kiểm thử trên macOS. Bản cho Windows và Linux dự kiến có ở giai đoạn 3.
- Để chạy các bài kiểm thử với token: SoftHSM và OpenSC.

```sh
brew install softhsm opensc
```

## Token thử

`scripts/softhsm-fixture.sh` tạo một token SoftHSM dùng tạm, có chứng thư RSA và EC P-256 (PIN `123456`), rồi in ra hai dòng `export`. Hãy `source` nó trong cùng shell mà bạn chạy test hoặc chạy ứng dụng:

```sh
source <(scripts/softhsm-fixture.sh)
```

## Chạy ứng dụng

Chạy trong chính shell đó, để SoftHSM tìm được tệp cấu hình qua biến `SOFTHSM2_CONF`:

```sh
cargo run -p ovnp
```

OVNP không tự tìm SoftHSM. Để thấy token thử:

1. Mở Cài đặt, đến mục Trình điều khiển.
2. Chọn "Thêm thư viện của nhà cung cấp…".
3. Chọn `/opt/homebrew/lib/softhsm/libsofthsm2.so`. Trong hộp thoại chọn tệp của macOS, bấm Cmd+Shift+G để gõ đường dẫn.

OVNP lưu thư viện này vào phần cài đặt. Bản build debug đọc biến `OVNP_CONFIG_DIR`, nên lệnh dưới đây sẽ không làm thay đổi phần cài đặt thường ngày của bạn:

```sh
OVNP_CONFIG_DIR=.ovnp-test/config cargo run -p ovnp
```

## Kiểm thử

Khi chưa có biến môi trường SoftHSM, các test dùng token tự bỏ qua và phần còn lại vẫn qua. Khi đã có, chúng chạy thật, kể cả test ký đầu-cuối trong `app/tests/e2e_softhsm.rs`:

```sh
cargo test --workspace                                           # không SoftHSM: test token tự bỏ qua
source <(scripts/softhsm-fixture.sh) && cargo test --workspace   # có SoftHSM
cargo clippy --workspace --all-targets -- -D warnings
```

## Ký từ trình duyệt

1. Để OVNP tiếp tục chạy với thư viện SoftHSM đã thêm.
2. Phục vụ trang thử từ một shell khác:

   ```sh
   python3 -m http.server 8000 -d tools/testpage
   ```

3. Mở http://localhost:8000.
4. OVNP sẽ hỏi có cho `http://localhost:8000` kết nối không. Hãy cho phép.
5. Chọn một chứng thư, bấm Sign rồi duyệt trong cửa sổ OVNP.

Trang tự kiểm tra chữ ký và hiện "Signature valid" hoặc mã lỗi.

Trang còn có mục "E-invoice (XML)", điền sẵn một hóa đơn mẫu do dự án tự tạo. Nút "Sign invoice" gửi cả hóa đơn đến `POST /v1/sign/xml`. Cửa sổ OVNP hiển thị số hóa đơn, người mua và tổng tiền mà OVNP đọc được từ hóa đơn. Với chứng thư RSA của SoftHSM, mã số thuế người bán khớp; với chứng thư EC, OVNP sẽ cảnh báo là không khớp. Sau khi bạn duyệt, trang cho tải về hóa đơn đã ký.

## Kiểm tra chữ ký PDF bằng một trình xác minh khác

OVNP tự xác minh mọi chữ ký PDF trước khi trả về. Để kiểm tra một tệp PDF đã ký bằng các công cụ độc lập, hãy chạy `scripts/verify-pdf.sh` kèm đường dẫn của tệp. Tập lệnh này dùng pyHanko (trong một virtualenv riêng) để xác thực chữ ký, dấu thời gian và bản cập nhật gia tăng, đồng thời chạy `openssl cms -verify` trên `ByteRange` của tệp:

```sh
scripts/verify-pdf.sh path/to/signed.pdf
```

Lần chạy đầu tiên cài pyHanko 0.38.2 (đã ghim phiên bản) từ PyPI vào `target/verify-pdf-venv`. pyHanko chạy mà không có gốc tin cậy nào, nên nó kiểm tra tính toàn vẹn, phạm vi phủ và chữ ký của dấu thời gian chứ không kiểm tra ai đã ký: dòng kết luận "judged INVALID" (chứng thư chưa được tin cậy) là bình thường, và kết quả do các dòng `RESULT` của chính tập lệnh quyết định. Để tạo mẫu đã ký bằng SoftHSM: `source <(scripts/softhsm-fixture.sh) && OVNP_PDF_SAMPLES=/thu/muc/tuyet/doi cargo test -p ovnp-gateway --test pdf_samples -- --ignored`.

Mục PDF của trang kiểm thử ký một tệp do bạn chọn và cho tải kết quả về. Hãy dùng tài liệu tự tạo, đừng dùng tài liệu thật.

## Kiểm tra chữ ký XML bằng một trình xác minh khác

OVNP tự xác minh mọi chữ ký XML trước khi trả về. Để kiểm tra kết quả bằng một bản triển khai độc lập là signxml (lxml và libxml2):

```sh
python3 -m venv .venv-xml && .venv-xml/bin/pip install signxml
mkdir -p .ovnp-test/xml
OVNP_XMLDSIG_SAMPLES="$PWD/.ovnp-test/xml" cargo test -p ovnp-xmldsig --test einvoice write_samples
.venv-xml/bin/python scripts/verify-xmldsig.py .ovnp-test/xml
```

Test này ghi ra bốn mẫu đã ký (RSA, EC, một hóa đơn có thêm namespace, và một hóa đơn không có `DSCKS`), đều từ dữ liệu tự tạo và khóa thử. Script in "valid" cho từng mẫu, hoặc lý do thất bại. Đường dẫn phải là đường dẫn tuyệt đối, vì cargo chạy test từ thư mục của crate.

## Thông báo trên macOS và ứng dụng dev

Trên macOS, `cargo run` chạy một tệp thực thi trần mà macOS không coi là ứng dụng. Thông báo của nó được gửi dưới tên một ứng dụng khác, và OVNP không bao giờ hiện trong System Settings → Notifications.

Để kiểm tra thông báo, hãy đóng gói bản debug thành ứng dụng. Sau đó chạy tệp thực thi bên trong, để các biến môi trường vẫn đến được nó:

```sh
scripts/make-dev-app.sh
target/debug/OpenVNPKI.app/Contents/MacOS/ovnp
```

Gói ứng dụng còn chứa bản OpenSC riêng của OVNP, nên script sẽ dựng bản này trước. Việc dựng cần các công cụ liệt kê trong [adapters/opensc-castle/README.vi.md](../adapters/opensc-castle/README.vi.md#dựng-module).

Tính năng ký không cần hộp thoại ("Không hỏi lại trong 10 phút") hiện đang tắt. Chỉ bản debug chạy với `OVNP_TEST_SILENT_GRANTS=1` mới bật nó, để một người kiểm tra rằng mỗi lần ký im lặng đều có thông báo.

## Ảnh chụp màn hình

Bản build debug có thể vẽ một khung hình ra tệp PNG rồi thoát. Các ảnh trong [docs/images/](images/) được tạo theo cách này, với token thử SoftHSM:

```sh
OVNP_SCREENSHOT=out.png OVNP_SHOT_PAGE=tokens OVNP_SHOT_THEME=dark OVNP_SHOT_LANG=vi cargo run -p ovnp
```

`OVNP_SHOT_PROMPT=approval` dựng sẵn một yêu cầu ký mẫu. Không thể ký thật qua yêu cầu này. Danh sách đầy đủ các tùy chọn nằm ở đầu tệp `app/src/debug_shot.rs`.

Đừng bao giờ chụp màn hình khi đang cắm token thật và đã nạp trình điều khiển của nó. Chứng thư thật hiển thị tên, mã số thuế và số định danh của chủ sở hữu.

## Bộ chuyển đổi Feitian Castle

Một số token ePass2003 của MATBAO-CA cần bản OpenSC riêng của OVNP. Bản này được đóng gói sẵn trong gói ứng dụng do `scripts/make-dev-app.sh` tạo ra, và thay cho bản OpenSC của hệ thống. Xem [adapters/opensc-castle/README.vi.md](../adapters/opensc-castle/README.vi.md) để biết cách dựng nó, và cách dùng nó khi chạy bằng `cargo run`.

## Cấu trúc dự án

| Đường dẫn | Nội dung |
|---|---|
| `app/` | ứng dụng máy tính (egui): cửa sổ, biểu tượng trên thanh menu, hộp thoại duyệt ký |
| `crates/core/` | các kiểu dữ liệu dùng chung |
| `crates/gateway/` | cổng kết nối HTTP cục bộ, cùng chính sách kiểm tra nguồn gọi và duyệt ký |
| `crates/pkcs11/` | tìm trình điều khiển, token worker, phân tích chứng thư và ký |
| `crates/store/` | cài đặt, danh sách trang web được phép và nhật ký yêu cầu |
| `crates/xmldsig/` | đọc và ký tài liệu XML: chuẩn hóa (canonicalization) và cấu hình hóa đơn điện tử |
| `adapters/opensc-castle/` | trình giả lập OpenSC cho token Feitian Castle (giấy phép LGPL) |
| `sdk/js/` | JavaScript SDK cho trang web (`npm test` chạy kiểm thử của nó) |
| `tools/testpage/` | trang web để thử giao thức |
| `docs/protocol/` | đặc tả giao thức và mô tả OpenAPI |

## Phát hành

Cách dựng các bản phát hành đã ký, và phần thiết lập một lần cho Apple, Azure và GitHub, nằm ở [releasing.vi.md](releasing.vi.md).
