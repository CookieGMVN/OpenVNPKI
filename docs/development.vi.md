# Phát triển OVNP

[English](development.md)

Đây là bản dịch. Nếu có chỗ khác nhau, [bản tiếng Anh](development.md) là bản gốc.

Trang này hướng dẫn dựng và kiểm thử OVNP, và chạy thử trọn quy trình với SoftHSM thay cho USB token.

## Cần có gì

Rust 1.88 trở lên, vì workspace dùng edition 2024. Đến giờ chúng tôi mới thử trên macOS. Bản cho Windows và Linux dự kiến có ở giai đoạn 3.

Các test dùng token còn cần SoftHSM và OpenSC:

```sh
brew install softhsm opensc
```

## Token thử

`scripts/softhsm-fixture.sh` tạo một token SoftHSM dùng tạm, trong đó có một chứng thư RSA và một chứng thư EC P-256. PIN là `123456`. Script in ra hai dòng `export`, nên bạn hãy `source` nó trong shell mà bạn sẽ chạy test hoặc chạy ứng dụng:

```sh
source <(scripts/softhsm-fixture.sh)
```

## Chạy ứng dụng

Chạy ngay trong shell đó. SoftHSM tìm tệp cấu hình qua biến `SOFTHSM2_CONF`, biến mà fixture vừa `export`:

```sh
cargo run -p ovnp
```

OVNP không tự đi tìm SoftHSM, nên bạn phải thêm nó vào:

1. Mở Cài đặt, vào mục Trình điều khiển.
2. Chọn "Thêm thư viện của nhà cung cấp…".
3. Chọn `/opt/homebrew/lib/softhsm/libsofthsm2.so`. Trong hộp thoại chọn tệp của macOS, bấm Cmd+Shift+G để gõ đường dẫn.

OVNP lưu thư viện này vào phần cài đặt. Bản debug có đọc biến `OVNP_CONFIG_DIR`, nên nếu không muốn thư viện thử lẫn vào cài đặt thường ngày, bạn chạy thế này:

```sh
OVNP_CONFIG_DIR=.ovnp-test/config cargo run -p ovnp
```

## Kiểm thử

Khi chưa có các biến môi trường của SoftHSM, test dùng token tự bỏ qua và phần còn lại vẫn qua. Khi đã có, chúng chạy thật, kể cả test ký trọn quy trình trong `app/tests/e2e_softhsm.rs`:

```sh
cargo test --workspace                                           # không SoftHSM: test token tự bỏ qua
source <(scripts/softhsm-fixture.sh) && cargo test --workspace   # có SoftHSM
cargo clippy --workspace --all-targets -- -D warnings
```

## Ký từ trình duyệt

1. Để OVNP chạy tiếp, với thư viện SoftHSM đã thêm.
2. Mở một shell khác và chạy trang thử:

   ```sh
   python3 -m http.server 8000 -d tools/testpage
   ```

3. Mở http://localhost:8000.
4. OVNP hỏi có cho `http://localhost:8000` kết nối không. Bạn chọn cho phép.
5. Chọn một chứng thư, bấm Sign rồi duyệt trong cửa sổ OVNP.

Trang tự kiểm tra chữ ký, rồi hiện "Signature valid" hoặc mã lỗi.

Phía dưới trang có mục "E-invoice (XML)", điền sẵn một hóa đơn bịa ra để thử. Nút "Sign invoice" gửi cả hóa đơn đến `POST /v1/sign/xml`, và cửa sổ OVNP hiện số hóa đơn, người mua và tổng tiền mà nó đọc được từ hóa đơn. Mã số thuế người bán khớp với chứng thư RSA của SoftHSM; nếu ký bằng chứng thư EC, OVNP sẽ cảnh báo là không khớp. Sau khi bạn duyệt, trang cho tải về hóa đơn đã ký.

## Kiểm tra chữ ký PDF bằng công cụ khác

OVNP tự xác minh mọi chữ ký PDF trước khi trả về. Để kiểm tra một tệp PDF đã ký bằng công cụ độc lập, bạn đưa đường dẫn tệp cho `scripts/verify-pdf.sh`. Script này dùng pyHanko (trong virtualenv riêng) để xác thực chữ ký, dấu thời gian và bản cập nhật gia tăng, đồng thời chạy `openssl cms -verify` trên `ByteRange` của tệp:

```sh
scripts/verify-pdf.sh path/to/signed.pdf
```

Lần chạy đầu tiên sẽ cài pyHanko 0.38.2 (đã ghim phiên bản) từ PyPI vào `target/verify-pdf-venv`.

pyHanko chạy mà không có gốc tin cậy nào. Nó kiểm tra tính toàn vẹn, phạm vi được ký và chữ ký của dấu thời gian, nhưng không kiểm tra ai đã ký, nên dòng kết luận cuối sẽ là "judged INVALID" (chứng thư chưa được tin cậy). Chuyện này là bình thường. Hãy xem các dòng `RESULT` của chính script để biết kết quả.

Để tạo mẫu đã ký bằng SoftHSM:

```sh
source <(scripts/softhsm-fixture.sh) && OVNP_PDF_SAMPLES=/thu/muc/tuyet/doi cargo test -p ovnp-gateway --test pdf_samples -- --ignored
```

Trang thử cũng có mục PDF, ký một tệp do bạn chọn rồi cho tải kết quả về. Hãy dùng tài liệu bịa ra, đừng dùng tài liệu thật.

## Kiểm tra chữ ký XML bằng công cụ khác

Chữ ký XML cũng vậy, OVNP tự xác minh trước khi trả về. Để đối chiếu với một bản triển khai độc lập, bạn dùng signxml (chạy trên lxml và libxml2):

```sh
python3 -m venv .venv-xml && .venv-xml/bin/pip install signxml
mkdir -p .ovnp-test/xml
OVNP_XMLDSIG_SAMPLES="$PWD/.ovnp-test/xml" cargo test -p ovnp-xmldsig --test einvoice write_samples
.venv-xml/bin/python scripts/verify-xmldsig.py .ovnp-test/xml
```

Test này ghi ra bốn mẫu đã ký: RSA, EC, một hóa đơn có thêm namespace, và một hóa đơn không có `DSCKS`. Tất cả đều dùng dữ liệu bịa và khóa thử. Script in "valid" cho từng mẫu, hoặc lý do thất bại. Đường dẫn trong `OVNP_XMLDSIG_SAMPLES` phải là đường dẫn tuyệt đối, vì cargo chạy test từ thư mục của crate.

## Thông báo trên macOS và ứng dụng dev

Trên macOS, `cargo run` chạy một tệp thực thi trần, và macOS không coi nó là ứng dụng. Thông báo của nó hiện dưới tên một ứng dụng khác, và OVNP không bao giờ có mặt trong System Settings → Notifications.

Muốn thử thông báo, bạn đóng gói bản debug thành ứng dụng, rồi chạy tệp thực thi bên trong để các biến môi trường vẫn đến được nó:

```sh
scripts/make-dev-app.sh
target/debug/OpenVNPKI.app/Contents/MacOS/ovnp
```

Gói ứng dụng còn chứa bản OpenSC riêng của OVNP, nên script sẽ dựng bản này trước. Bạn cần các công cụ liệt kê trong [adapters/opensc-castle/README.vi.md](../adapters/opensc-castle/README.vi.md#dựng-module).

Ký không cần hộp thoại ("Không hỏi lại trong 10 phút") hiện đang tắt. Cách duy nhất để bật là chạy bản debug với `OVNP_TEST_SILENT_GRANTS=1`, và biến này có là để một người kiểm tra xem mỗi lần ký im lặng có hiện thông báo hay không.

## Ảnh chụp màn hình

Bản debug có thể vẽ một khung hình ra tệp PNG rồi thoát. Các ảnh trong [docs/images/](images/) được tạo theo cách đó, với token thử SoftHSM:

```sh
OVNP_SCREENSHOT=out.png OVNP_SHOT_PAGE=tokens OVNP_SHOT_THEME=dark OVNP_SHOT_LANG=vi cargo run -p ovnp
```

`OVNP_SHOT_PROMPT=approval` dựng sẵn một yêu cầu ký mẫu; không ký được gì thật qua nó. Danh sách đầy đủ các tùy chọn nằm ở đầu tệp `app/src/debug_shot.rs`.

Đừng bao giờ chụp màn hình khi đang cắm token thật và đã nạp trình điều khiển của nó. Chứng thư thật có tên, mã số thuế và số định danh của chủ sở hữu.

## Bộ chuyển đổi Feitian Castle

Một số token ePass2003 của MATBAO-CA cần bản OpenSC riêng của OVNP. Bản này nằm sẵn trong gói ứng dụng do `scripts/make-dev-app.sh` tạo ra, và trong gói đó nó được dùng thay cho OpenSC của hệ thống. [adapters/opensc-castle/README.vi.md](../adapters/opensc-castle/README.vi.md) giải thích cách dựng nó và cách dùng nó khi chạy bằng `cargo run`.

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

Cách chúng tôi dựng, ký và đăng bản phát hành lên opensource.maby.vn/ovnp nằm ở [releasing.vi.md](releasing.vi.md).
