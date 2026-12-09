# OpenVNPKI

[English](README.md)

Đây là bản dịch. Nếu có chỗ khác nhau, [bản tiếng Anh](README.md) là bản gốc.

OpenVNPKI (gọi tắt là OVNP) là ứng dụng máy tính cho phép trang web xin chữ ký từ USB token ký số của bạn, và để bạn quyết định có ký hay không.

Nếu bạn từng nộp tờ khai thuế hay xuất hóa đơn điện tử, hẳn bạn đã cài plugin ký số của CA mình. Đổi CA thì cài thêm một cái nữa, rồi có khi thêm cái thứ ba chỉ vì một cổng dịch vụ nào đó chỉ chạy với plugin đó. OVNP muốn thay tất cả chúng bằng một ứng dụng mã nguồn mở duy nhất. Ứng dụng làm việc với token qua PKCS#11, giao diện chuẩn mà trình điều khiển token nào cũng có, nên về nguyên tắc dùng được với token của VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, Nacencomm và các CA khác. Đến giờ chúng tôi mới thử được vài loại; [danh sách token](#token) ghi rõ loại nào.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/approval-dark-vi.png">
  <img src="docs/images/approval-light-vi.png" width="760" alt="OVNP hỏi người dùng có duyệt yêu cầu ký từ einvoice.example.vn hay không">
</picture>

> [!WARNING]
> OVNP còn rất mới. Ứng dụng đã chạy trọn vẹn trên macOS, nhưng chưa ai kiểm định độc lập và chưa được thử trên Windows hay Linux. Bạn đừng dùng nó cho những chữ ký có giá trị pháp lý vào lúc này.

## Cách hoạt động

OVNP nằm trên thanh menu và chạy một máy chủ HTTP nhỏ tại `127.0.0.1:52080`. Trang web bạn đã cho phép có thể hỏi nó danh sách chứng thư số trong token và xin chữ ký. Khi có yêu cầu ký, OVNP mở cửa sổ của chính nó, cho bạn thấy trang nào đang xin, tài liệu là gì và chứng thư nào sẽ ký. Bạn nhập PIN ở đó, không bao giờ nhập trên trang web, và chỉ khi đó token mới ký.

```mermaid
sequenceDiagram
    participant W as Trang web bạn cho phép
    participant O as OVNP (127.0.0.1:52080)
    participant U as Bạn
    participant T as USB token
    W->>O: POST /v1/sign (mã băm, tên tài liệu)
    O->>U: Hộp thoại duyệt: trang nào, tài liệu nào
    U->>O: Đồng ý và nhập PIN
    O->>T: Ký mã băm (PKCS#11)
    T-->>O: Chữ ký
    O-->>W: Chữ ký và chứng thư
```

Vài điều nên biết:

- Lần đầu một trang web muốn kết nối, OVNP sẽ hỏi bạn. Trang nào bạn đã chặn thì bị chặn luôn.
- Nếu bạn chọn "nhớ PIN", OVNP chỉ giữ PIN trong bộ nhớ, riêng cho token đó. PIN bị quên khi bạn rút token, khóa màn hình, cho máy ngủ hoặc thoát ứng dụng.
- Ô "Không hỏi lại trong 10 phút" đang bị làm mờ. Chúng tôi chưa muốn có chữ ký nào được tạo mà không qua hộp thoại, cho đến khi mỗi chữ ký như vậy ít nhất cũng hiện một thông báo, và phần đó chưa được kiểm tra xong.
- Mọi yêu cầu đều nằm ở trang Yêu cầu ký: trang web nào, tài liệu gì và kết quả ra sao.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/tokens-dark-vi.png">
  <img src="docs/images/tokens-light-vi.png" width="760" alt="Trang Token hiển thị một chứng thư thử với mã số thuế, tổ chức cấp, số sê-ri, thời hạn và trạng thái PIN">
</picture>

## Hiện làm được gì

OVNP tìm token đang cắm qua bản OpenSC đi kèm ứng dụng (đọc được cả token "Castle" của MATBAO-CA), qua trình điều khiển của nhà cung cấp cài ở các chỗ quen thuộc, hoặc qua bất kỳ thư viện PKCS#11 nào bạn chỉ cho nó trong Cài đặt. Với mỗi chứng thư, ứng dụng hiện chủ sở hữu, mã số thuế (MST) hoặc số định danh, tổ chức cấp, thời hạn và trạng thái PIN, và bạn có thể xuất chứng thư ra tệp.

Trang web nói chuyện với OVNP qua [Giao thức ký cục bộ OVNP](docs/protocol/ovnp-local-signing-protocol-v1.vi.md): `GET /v1/status`, `GET /v1/certificates`, `POST /v1/sign` (RSA hoặc ECDSA P-256 trên mã băm SHA-256), `POST /v1/sign/xml` và `POST /v1/sign/pdf`.

Hóa đơn điện tử theo định dạng XML của Tổng cục Thuế có thể được ký với vai trò người bán. Trang web gửi cả hóa đơn, và hộp thoại duyệt hiện số hóa đơn, người mua và tổng tiền mà OVNP tự đọc từ tệp, chứ không phải lời trang web nói. Nếu mã số thuế người bán không khớp với chứng thư của bạn, bạn sẽ thấy cảnh báo. Tính năng này mới, chưa được thử với hóa đơn thật của cơ quan thuế.

Tệp PDF được ký theo chuẩn PAdES, dạng B-B hoặc B-T kèm dấu thời gian từ TSA của CA Chính phủ, có thể kèm khung chữ ký hiển thị trên trang. OVNP thêm chữ ký dưới dạng cập nhật gia tăng nên các chữ ký có sẵn vẫn còn hiệu lực, và tự kiểm tra kết quả trước khi trả về. Tệp PDF bị mã hóa, biểu mẫu XFA và tệp đã được chứng nhận (DocMDP) sẽ bị từ chối.

Ứng dụng có tiếng Việt và tiếng Anh, giao diện sáng và tối. Nó có thể tự mở khi bạn đăng nhập máy, nhưng tính năng này tắt cho đến khi bạn bật.

## Token

| Token | OVNP kết nối qua | Đã thử |
|---|---|---|
| Feitian ePass2003 của MATBAO-CA (cấu trúc "Castle") | bản OpenSC đi kèm OVNP, với [bộ chuyển đổi Castle](adapters/opensc-castle/README.vi.md) | Đã ký được trên token thật |
| SoftHSM 2 (token phần mềm để thử) | thư viện PKCS#11 của nó | Kiểm thử tự động, kể cả ký trọn quy trình |
| Các token OpenSC hỗ trợ | bản OpenSC đi kèm OVNP | Có lẽ chạy được; chúng tôi chưa thử |
| Token dùng trình điều khiển riêng của CA (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, …) | thư viện PKCS#11 của CA, tự tìm hoặc thêm trong Cài đặt | Chưa thử |

Nếu bạn dùng OVNP với một token chưa có trong bảng, hãy [kể cho chúng tôi nghe](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose). Báo rằng không chạy được cũng có ích không kém.

## Cài đặt

Bản dựng đã ký cho máy Mac chip Apple Silicon sẽ có ở [opensource.maby.vn/ovnp](https://opensource.maby.vn/ovnp), không đăng trên GitHub. Bản Windows có ở giai đoạn 3. Trong lúc chưa có bản đầu tiên, bạn có thể tự dựng trên macOS với Rust 1.88 trở lên:

```sh
git clone https://github.com/CookieGMVN/OpenVNPKI.git
cd OpenVNPKI
scripts/make-dev-app.sh
open target/debug/OpenVNPKI.app
```

Script này dựng OVNP cùng bản OpenSC riêng của nó rồi gói cả hai vào một ứng dụng. Dựng OpenSC cần thêm vài công cụ; danh sách nằm ở [adapters/opensc-castle](adapters/opensc-castle/README.vi.md#dựng-module). Lệnh `cargo run --release -p ovnp` cũng chạy được, nhưng khi đó OVNP dùng OpenSC đã cài sẵn trên máy (nếu có) và không đọc được token Castle.

Khi chạy, OVNP xuất hiện trên thanh menu. Nếu không thấy token của bạn, hãy thêm thư viện PKCS#11 của nó ở **Cài đặt → Trình điều khiển**.

## Dành cho lập trình viên web

Trang của bạn tìm cổng của OVNP, băm tài liệu ngay trong trình duyệt và chỉ gửi đi mã băm:

```js
// base: cổng đầu tiên trong http://127.0.0.1:52080 … 52089 trả lời GET /v1/status
const res = await fetch(`${base}/v1/sign`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    certId,                  // một id lấy từ GET /v1/certificates
    digestAlg: "SHA-256",
    digest,                  // base64 của mã băm SHA-256 dài 32 byte
    document: { name: "To khai 01-GTGT.xml", kind: "xml", summary: "Tờ khai thuế GTGT tháng 11/2026" },
  }),
});
const { signature, certificate } = await res.json();
```

Với hóa đơn điện tử, hãy gửi chính hóa đơn đến `POST /v1/sign/xml` kèm `profile: "vn-einvoice"`, bạn sẽ nhận lại XML đã ký. Chi tiết ở [Mục 6.4](docs/protocol/ovnp-local-signing-protocol-v1.vi.md#64-post-v1signxml) của đặc tả.

[JavaScript SDK](sdk/js/README.vi.md) gói tất cả những việc trên trong một tệp, kể cả lời nhắc Local Network Access của Chrome. Ngoài ra còn có [đặc tả](docs/protocol/ovnp-local-signing-protocol-v1.vi.md) (bản gốc [tiếng Anh](docs/protocol/ovnp-local-signing-protocol-v1.md)), [tệp OpenAPI 3.1](docs/protocol/openapi.yaml), một ví dụ đầy đủ ở Phụ lục A của đặc tả, và một trang thử trong [tools/testpage/](tools/testpage/).

## Sắp tới

- **Giai đoạn 2**, gần xong: ký XML cho hóa đơn điện tử (còn phải đối chiếu với hóa đơn thật) và tờ khai thuế, ký PDF kèm dấu thời gian của CA Chính phủ, JS SDK và đổi PIN. Hỗ trợ Safari (chứng chỉ HTTPS cục bộ, bật trong Cài đặt) cũng đã có; còn lại việc ghép cặp.
- **Giai đoạn 3:** Windows, Linux, bộ cài đặt và tự động cập nhật.
- **Sau đó:** các bộ chuyển đổi nói được giao thức cục bộ của những plugin CA hiện có, để trang web làm cho các plugin đó chạy được với OVNP mà không phải sửa gì.

## Nếu bạn là CA hoặc nhà cung cấp plugin

Hiện mỗi CA và nhà cung cấp plugin ở Việt Nam có một plugin riêng với một API cục bộ riêng. Trang web nào muốn nhận token của năm CA thì phải tích hợp năm plugin, người dùng cài mấy chương trình cùng làm một việc, và mỗi plugin lại tự giải quyết chuyện kiểm tra nguồn gọi, xử lý PIN và xin người dùng xác nhận theo cách riêng.

Chúng tôi muốn có một giao thức mở chung, để trang web chỉ tích hợp một lần là chạy được với bất kỳ phần mềm hỗ trợ ký nào người dùng đang có, dù là OVNP hay plugin của chính bạn. [Bản dự thảo](docs/protocol/ovnp-local-signing-protocol-v1.vi.md) theo giấy phép CC BY 4.0, nên bạn cứ triển khai, chỉnh sửa hay dịch mà không cần hỏi. Phiên bản 1 vẫn là dự thảo và còn thay đổi được, nên nếu có chỗ nào không hợp với bạn, hãy [mở một issue](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose). Còn nếu bạn cho chúng tôi biết giao thức plugin hiện tại của bạn hoạt động thế nào, bộ chuyển đổi tương thích của OVNP có thể khớp chính xác.

OVNP là dự án độc lập. Không tổ chức nào được nêu tên ở đây liên kết với hay bảo trợ cho nó.

## Dự án này được viết thế nào

Phần lớn mã nguồn, kiểm thử và tài liệu ở đây do một công cụ AI viết. Con người quyết định làm gì và xem lại kết quả, nhưng mã không được soát kỹ từng dòng như phần mềm bảo mật viết tay thường được. Đó là một cách làm khác thường với phần mềm xử lý chữ ký số, và bạn nên cân nhắc điều này. Bạn có thể dùng, fork, tự kiểm tra hoặc bỏ qua nó. Nếu định ký văn bản có giá trị pháp lý, hãy đọc mã và thử với token của bạn trước.

## Đóng góp

Báo lỗi, báo cáo về token và góp ý cho giao thức đều được hoan nghênh; [các mẫu issue](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose) sẽ hỏi bạn những gì cần thiết. Lỗ hổng bảo mật thì gửi theo [SECURITY.md](SECURITY.md), đừng mở issue công khai.

Bạn được dùng công cụ AI để viết mã và commit, nhưng mỗi issue và pull request phải do một người thật mở và theo dõi. Issue hay pull request do bot hoặc công cụ AI mở sẽ tự động bị đóng. Phần còn lại ở [CONTRIBUTING.vi.md](CONTRIBUTING.vi.md).

[docs/development.vi.md](docs/development.vi.md) hướng dẫn dựng, kiểm thử và chạy OVNP với token phần mềm. Tài liệu thiết kế nằm ở [docs/superpowers/specs/2026-12-07-openvnpki-design.vi.md](docs/superpowers/specs/2026-12-07-openvnpki-design.vi.md).

## Ai làm OpenVNPKI

OpenVNPKI là một trong các dự án mã nguồn mở của [Maby](https://maby.vn). Bản phát hành được ký bằng chứng thư cấp cho **StickUpz LLC**. Nếu một tệp tự nhận là OpenVNPKI mà do ai khác ký, đừng chạy nó. Cách kiểm tra bản cho Mac:

```sh
codesign -dv --verbose=2 /Applications/OpenVNPKI.app   # Authority=Developer ID Application: StickUpz LLC (…)
spctl -a -vv /Applications/OpenVNPKI.app               # source=Notarized Developer ID
```

Trên Windows, người ký trong mục **Properties → Digital Signatures** của tệp phải là StickUpz LLC.

## Giấy phép

Mã nguồn theo giấy phép [MIT](LICENSE). Đặc tả giao thức trong `docs/protocol/` theo [CC BY 4.0](docs/protocol/LICENSE.md). Bộ chuyển đổi OpenSC trong [`adapters/opensc-castle/`](adapters/opensc-castle/) theo LGPL-2.1-or-later, giống OpenSC.

Gói ứng dụng có kèm bản OpenSC của OVNP (LGPL-2.1-or-later), trong đó liên kết sẵn OpenSSL (Apache-2.0). Giấy phép của chúng, và nơi lấy mã nguồn, nằm trong `OpenVNPKI.app/Contents/Resources/licenses/`. Trình điều khiển PKCS#11 của nhà cung cấp giữ giấy phép riêng, và OVNP không đóng gói kèm trình điều khiển độc quyền nào.
