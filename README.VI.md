# OpenVNPKI (OVNP)

[English](README.md) · **Tiếng Việt**

Một ứng dụng máy tính duy nhất để ký số bằng USB token của các nhà cung cấp tại Việt Nam (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, Nacencomm CA2 và các nhà cung cấp khác), chạy trên macOS, Windows và Linux.

OVNP làm việc với token qua chuẩn PKCS#11. Ứng dụng chạy một cổng kết nối nhỏ tại `127.0.0.1` để các trang web và ứng dụng mà bạn cho phép có thể xem danh sách chứng thư số và gửi yêu cầu ký. Không có tài liệu nào được ký cho đến khi bạn đồng ý trong cửa sổ của OVNP và nhập mã PIN.

> **Trạng thái:** đang phát triển (giai đoạn 1). Chưa sẵn sàng để ký số trong môi trường thực tế.

## Về cách dự án này được viết

**Dự án này chủ yếu do AI viết, có người xem xét lại.** Mã nguồn, phần kiểm thử và tài liệu phần lớn do một trợ lý lập trình AI tạo ra. Con người định hướng và xem xét công việc, nhưng mã nguồn không được soát kỹ từng dòng như phần mềm bảo mật viết hoàn toàn bằng tay.

Bạn tự quyết định điều đó có phù hợp với mình hay không. Bạn có thể dùng, sao chép (fork), kiểm tra mã nguồn, hoặc không dùng. Nếu dùng để ký các văn bản có giá trị pháp lý, hãy tự xem lại mã nguồn và thử với token của bạn trước. Mọi báo cáo về lỗi và vấn đề bảo mật đều rất đáng quý.

## Chức năng (giai đoạn 1)

- Tìm các token đang cắm qua OpenSC và trình điều khiển của nhà cung cấp được cài ở những vị trí đã biết, hoặc qua thư viện PKCS#11 do bạn thêm trong phần Cài đặt.
- Hiển thị từng chứng thư số: chủ sở hữu, mã số thuế (MST) hoặc số định danh, tổ chức cấp, thời hạn hiệu lực và trạng thái PIN.
- Cung cấp `GET /v1/status`, `GET /v1/certificates` và `POST /v1/sign` tại `127.0.0.1:52080`, chỉ cho các trang web được phép.
- Hỏi bạn trước mỗi lần ký, bằng tiếng Việt hoặc tiếng Anh, với giao diện sáng và tối.
- Có thể tự mở khi bạn đăng nhập máy tính. Tính năng này tắt cho đến khi bạn bật nó trong phần Cài đặt.

Dự kiến tiếp theo: ký XML cho hóa đơn điện tử và tờ khai thuế, ký PDF, chứng chỉ HTTPS cục bộ (cho Safari), bộ cài đặt, và bộ chuyển đổi tương thích với giao thức plugin của các nhà cung cấp hiện có.

## Giao thức

Các trang web làm việc với OVNP qua **Giao thức ký cục bộ OVNP** (OVNP Local Signing Protocol), một giao thức HTTP mở chạy tại `127.0.0.1`:

- Đặc tả: [docs/protocol/ovnp-local-signing-protocol-v1.md](docs/protocol/ovnp-local-signing-protocol-v1.md)
- Mô tả theo chuẩn OpenAPI 3.1: [docs/protocol/openapi.yaml](docs/protocol/openapi.yaml)
- Bản tiếng Việt của đặc tả: [docs/protocol/ovnp-local-signing-protocol-v1.vi.md](docs/protocol/ovnp-local-signing-protocol-v1.vi.md)

Giao thức được viết để bất kỳ phần mềm hỗ trợ ký nào cũng có thể triển khai, không riêng OVNP.

## Lời mời gửi các tổ chức CA và nhà cung cấp plugin ký số

Hiện nay mỗi tổ chức cung cấp dịch vụ chứng thực chữ ký số (CA) và mỗi nhà cung cấp plugin lại có một plugin ký số riêng, với một giao diện lập trình (API) cục bộ riêng. Hệ quả là:

- một trang web muốn nhận token của năm nhà cung cấp phải tích hợp năm plugin;
- người dùng phải cài nhiều plugin cùng làm một việc;
- mỗi plugin tự giải quyết những vấn đề bảo mật giống nhau (kiểm tra nguồn gọi, xử lý mã PIN, xin người dùng xác nhận) theo một cách khác nhau.

Chúng tôi mong cùng thống nhất một giao thức mở duy nhất. Khi đó, trang web chỉ cần tích hợp một lần là dùng được với bất kỳ phần mềm hỗ trợ ký nào tuân theo giao thức mà người dùng đang có, dù đó là OVNP hay phần mềm của chính nhà cung cấp.

Chúng tôi trân trọng mời các tổ chức CA, các nhà cung cấp plugin, và đội ngũ phát triển các hệ thống dịch vụ công, thuế và hóa đơn điện tử cùng xem xét bản dự thảo và góp ý để hoàn thiện. Lời mời này gửi tới VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, Nacencomm và các đơn vị khác.

- **Góp ý cho bản dự thảo:** hãy mở một issue trong kho mã này. Khi phiên bản 1 còn là dự thảo, các thay đổi lớn vẫn có thể được đưa vào.
- **Triển khai trong phần mềm của bạn:** bản đặc tả được phát hành theo giấy phép [CC BY 4.0](docs/protocol/LICENSE.md), nên bạn có thể áp dụng, chỉnh sửa và dịch mà không cần xin phép, miễn là ghi nguồn. Nếu bạn báo cho chúng tôi biết, việc giữ tương thích sẽ dễ dàng hơn.
- **Cho chúng tôi biết giao thức hiện tại của bạn cần gì:** trong khi chưa có giao thức chung, OVNP dự kiến làm các bộ chuyển đổi tương thích với giao thức plugin hiện có. Nếu bạn mô tả giao thức của mình, bộ chuyển đổi có thể khớp chính xác mà không phải phỏng đoán.

OVNP là một dự án mã nguồn mở độc lập, không liên kết với và không được bảo trợ bởi bất kỳ tổ chức nào được nêu tên ở đây.

## Phát triển

Bạn cần Rust, cùng SoftHSM và OpenSC để chạy các bài kiểm tra với token:

```sh
brew install softhsm opensc
```

`scripts/softhsm-fixture.sh` tạo một token SoftHSM dùng tạm, có chứng thư RSA và EC P-256 (PIN `123456`), rồi in ra hai dòng `export`. Hãy `source` nó trong cùng shell mà bạn chạy test:

```sh
source <(scripts/softhsm-fixture.sh)
```

Chạy ứng dụng trong chính shell đó, để SoftHSM tìm được tệp cấu hình qua biến `SOFTHSM2_CONF`:

```sh
cargo run -p ovnp
```

OVNP không tự tìm SoftHSM. Để thấy token thử, hãy mở Cài đặt, đến mục Trình điều khiển, chọn "Thêm thư viện của nhà cung cấp…" rồi chọn `/opt/homebrew/lib/softhsm/libsofthsm2.so`. Trong hộp thoại chọn tệp của macOS, bấm Cmd+Shift+G để gõ đường dẫn. OVNP lưu thư viện này vào phần cài đặt của nó. Bản build debug đọc biến `OVNP_CONFIG_DIR`, nên chạy `OVNP_CONFIG_DIR=.ovnp-test/config cargo run -p ovnp` sẽ không làm thay đổi phần cài đặt thường ngày của bạn.

Chạy test. Khi chưa có biến môi trường SoftHSM, các test dùng token tự bỏ qua và phần còn lại vẫn qua. Khi đã có, chúng chạy thật, kể cả test ký đầu-cuối trong `app/tests/e2e_softhsm.rs`:

```sh
cargo test --workspace                                  # không SoftHSM: test token tự bỏ qua
source <(scripts/softhsm-fixture.sh) && cargo test --workspace   # có SoftHSM
```

Muốn thử ký từ trình duyệt, hãy để OVNP tiếp tục chạy với thư viện SoftHSM đã thêm, phục vụ trang thử từ một shell khác, rồi mở http://localhost:8000:

```sh
python3 -m http.server 8000 -d tools/testpage
```

OVNP sẽ hỏi có cho `http://localhost:8000` kết nối không. Hãy cho phép, chọn một chứng thư, bấm Sign rồi duyệt trong cửa sổ OVNP. Trang tự kiểm tra chữ ký và hiện "Signature valid" hoặc mã lỗi.

Trên macOS, `cargo run` chạy một tệp thực thi trần. macOS không coi đó là một ứng dụng, nên thông báo của nó được gửi dưới tên một ứng dụng khác và OVNP không bao giờ hiện trong System Settings → Notifications. Để kiểm tra thông báo, hãy đóng gói bản debug thành ứng dụng rồi chạy tệp thực thi bên trong:

```sh
scripts/make-dev-app.sh
target/debug/OpenVNPKI.app/Contents/MacOS/ovnp
```

Tính năng ký không cần hộp thoại ("Không hỏi lại trong 10 phút") hiện đang tắt. Chỉ bản debug chạy với `OVNP_TEST_SILENT_GRANTS=1` mới bật nó, để một người kiểm tra rằng mỗi lần ký im lặng đều có thông báo.

## Thiết kế

- Tài liệu thiết kế: [docs/superpowers/specs/2026-12-07-openvnpki-design.vi.md](docs/superpowers/specs/2026-12-07-openvnpki-design.vi.md) (bản gốc tiếng Anh: [2026-12-07-openvnpki-design.md](docs/superpowers/specs/2026-12-07-openvnpki-design.md))
- Kế hoạch giai đoạn 1: [docs/superpowers/plans/2026-12-07-ovnp-milestone-1.md](docs/superpowers/plans/2026-12-07-ovnp-milestone-1.md)
- Bản mô phỏng giao diện (mã nguồn canvas): [docs/design/canvas/](docs/design/canvas/)

Kế hoạch giai đoạn 1 là tài liệu làm việc nội bộ cho quá trình lập trình nên chỉ có bản tiếng Anh.

## Giấy phép

Mã nguồn: [MIT](LICENSE). Đặc tả giao thức (`docs/protocol/`): [CC BY 4.0](docs/protocol/LICENSE.md). OpenSC và các trình điều khiển PKCS#11 của nhà cung cấp giữ giấy phép riêng của chúng. OVNP không đóng gói kèm trình điều khiển độc quyền của nhà cung cấp.

Bộ chuyển đổi OpenSC trong [`adapters/opensc-castle/`](adapters/opensc-castle/) dùng giấy phép LGPL-2.1-or-later giống OpenSC, không phải MIT.
