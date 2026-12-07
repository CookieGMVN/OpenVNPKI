<p align="center">
  <img src="app/assets/icon-256.png" width="104" alt="Biểu tượng OpenVNPKI">
</p>

<h1 align="center">OpenVNPKI</h1>

<p align="center">
  Ký số bằng USB token của bạn trên những trang web bạn cho phép, qua một ứng dụng mã nguồn mở duy nhất.
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Tiếng Việt</b>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/code-MIT-3d6fb6" alt="Giấy phép mã nguồn: MIT"></a>
  <a href="docs/protocol/LICENSE.md"><img src="https://img.shields.io/badge/protocol-CC%20BY%204.0-3d6fb6" alt="Giấy phép giao thức: CC BY 4.0"></a>
  <img src="https://img.shields.io/badge/status-early%20development-b0413e" alt="Trạng thái: đang phát triển">
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/approval-dark-vi.png">
    <img src="docs/images/approval-light-vi.png" width="760" alt="OVNP hỏi người dùng có duyệt yêu cầu ký từ einvoice.example.vn hay không">
  </picture>
</p>

Đây là bản dịch. Nếu có khác biệt, bản tiếng Anh là bản gốc.

OpenVNPKI (gọi tắt là **OVNP**) là ứng dụng máy tính dùng cho USB token ký số do các CA tại Việt Nam cấp, như VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA và Nacencomm. Hiện nay mỗi CA phát hành một plugin trình duyệt riêng. OVNP hướng tới một ứng dụng duy nhất dùng được với tất cả.

OVNP làm việc với token qua PKCS#11, giao diện chuẩn mà trình điều khiển token nào cũng có. Ứng dụng chạy một cổng kết nối nhỏ tại `127.0.0.1` để các trang web bạn cho phép có thể gọi tới. Trang web có thể xem danh sách chứng thư số và yêu cầu ký, nhưng **không có gì được ký cho đến khi bạn đồng ý trong cửa sổ của chính OVNP và nhập mã PIN.**

> [!WARNING]
> OVNP đang trong giai đoạn phát triển đầu. Giai đoạn 1 đã chạy được từ đầu đến cuối, nhưng chưa được kiểm định độc lập và mới chỉ được kiểm thử trên macOS. Đừng dùng nó để ký các văn bản có giá trị pháp lý vào lúc này.

## Cách hoạt động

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

- **Trang web phải được cho phép trước.** Trang chưa biết sẽ được hỏi một lần xem có cho kết nối không. Trang đã bị chặn sẽ luôn bị chặn.
- **Mỗi chữ ký đều do bạn duyệt.** Hộp thoại hiện trang web, tài liệu và chứng thư. PIN được gõ vào OVNP, không bao giờ vào trang web, và chỉ được gửi tới token.
- **PIN được ghi nhớ chỉ nằm trong bộ nhớ, riêng cho từng token.** PIN bị xóa khi bạn rút token, khóa màn hình, cho máy ngủ hoặc thoát ứng dụng.
- **Ký không cần hộp thoại đang tắt.** Tùy chọn "Không hỏi lại trong 10 phút" sẽ tắt cho đến khi đã kiểm tra rằng mỗi lần ký im lặng đều có thông báo.
- **Mọi yêu cầu đều được ghi lại** ở trang Yêu cầu ký: trang web, tài liệu và kết quả.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/tokens-dark-vi.png">
    <img src="docs/images/tokens-light-vi.png" width="760" alt="Trang Token hiển thị một chứng thư thử với mã số thuế, tổ chức cấp, số sê-ri, thời hạn và trạng thái PIN">
  </picture>
</p>

## Đã làm được

- Tìm các token đang cắm qua bản OpenSC có sẵn trong ứng dụng (đọc được cả token "Castle" của MATBAO-CA), qua trình điều khiển của nhà cung cấp cài ở các vị trí đã biết, hoặc qua bất kỳ thư viện PKCS#11 nào bạn thêm trong Cài đặt.
- Hiển thị từng chứng thư số: chủ sở hữu, mã số thuế (MST) hoặc số định danh, tổ chức cấp, thời hạn và trạng thái PIN. Có thể xuất chứng thư ra tệp.
- Cung cấp [Giao thức ký cục bộ OVNP](docs/protocol/ovnp-local-signing-protocol-v1.vi.md) tại `127.0.0.1:52080`: `GET /v1/status`, `GET /v1/certificates`, `POST /v1/sign` (RSA, hoặc ECDSA P-256, trên mã băm SHA-256), `POST /v1/sign/xml` và `POST /v1/sign/pdf`.
- Ký hóa đơn điện tử theo định dạng XML của Tổng cục Thuế với vai trò người bán. Trang web gửi cả hóa đơn; OVNP tự đọc hóa đơn, hiển thị số hóa đơn, người mua và tổng tiền trong hộp thoại phê duyệt, cảnh báo khi mã số thuế người bán không phải mã số thuế trong chứng thư số, rồi trả về hóa đơn đã ký. Tính năng này mới, chưa được đối chiếu với hóa đơn thật của cơ quan thuế.
- Ký tệp PDF theo chuẩn PAdES (B-B, hoặc B-T kèm dấu thời gian từ TSA của CA Chính phủ), có thể kèm khung chữ ký hiển thị. Trang web gửi cả tệp; OVNP tự đọc, hiển thị tên tệp, tiêu đề, số trang và mã SHA-256 trong hộp thoại phê duyệt, rồi trả về tệp đã ký dưới dạng cập nhật gia tăng, nên các chữ ký trước đó vẫn còn hiệu lực. OVNP tự kiểm tra kết quả trước khi trả về. Tệp bị mã hóa, có XFA hoặc đã được chứng nhận (DocMDP) sẽ bị từ chối.
- Chạy trên thanh menu, bằng tiếng Việt hoặc tiếng Anh, với giao diện sáng và tối. Có thể tự mở khi bạn đăng nhập máy; tính năng này tắt cho đến khi bạn bật.

## Token

| Token | OVNP kết nối qua | Đã kiểm thử |
|---|---|---|
| Feitian ePass2003 của MATBAO-CA (cấu trúc "Castle") | bản OpenSC có sẵn trong OVNP, với [bộ chuyển đổi Castle](adapters/opensc-castle/README.vi.md) | Đã ký được trên token thật |
| SoftHSM 2 (token phần mềm dùng để thử) | thư viện PKCS#11 của nó | Kiểm thử tự động, kể cả ký đầu-cuối |
| Các token OpenSC hỗ trợ | bản OpenSC có sẵn trong OVNP | Dự kiến chạy được; chúng tôi chưa thử |
| Token dùng trình điều khiển riêng của CA (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, …) | thư viện PKCS#11 của CA, được tìm tự động hoặc thêm trong Cài đặt | Chưa thử |

Bạn đã thử OVNP với token chưa có trong bảng? Hãy [báo cho chúng tôi](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose), dù chạy được hay không.

## Cài đặt

Các bản phát hành đã ký được đăng ở [trang Releases](https://github.com/CookieGMVN/OpenVNPKI/releases): một tệp `.dmg` đã được Apple công chứng (notarize) cho máy Mac chip Apple Silicon, và bản Windows khi giai đoạn 3 hoàn tất. Các bản này do StickUpz LLC ký; xem [Ai làm OpenVNPKI](#ai-làm-openvnpki) để kiểm tra tệp đã tải. Trong lúc chưa có bản phát hành đầu tiên, hãy dựng từ mã nguồn trên macOS với Rust 1.88 trở lên:

```sh
git clone https://github.com/CookieGMVN/OpenVNPKI.git
cd OpenVNPKI
scripts/make-dev-app.sh
open target/debug/OpenVNPKI.app
```

Script này dựng OVNP cùng bản OpenSC riêng của nó, rồi gói cả hai vào một ứng dụng. Dựng OpenSC cần thêm vài công cụ; danh sách nằm ở [adapters/opensc-castle](adapters/opensc-castle/README.vi.md#dựng-module). Lệnh `cargo run --release -p ovnp` cũng chạy được, nhưng không có bản OpenSC có sẵn: nó dùng OpenSC đã cài trên máy Mac của bạn (nếu có) và không đọc được token Castle.

OVNP xuất hiện trên thanh menu. Nếu token của bạn không hiện, hãy thêm thư viện PKCS#11 của nó trong **Cài đặt → Trình điều khiển**.

## Dành cho lập trình viên web

Trang web gọi OVNP bằng `fetch`. Trang tìm cổng của OVNP, băm tài liệu ngay trong trình duyệt và chỉ gửi đi mã băm:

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

Với hóa đơn điện tử, hãy gửi chính hóa đơn đến `POST /v1/sign/xml` kèm `profile: "vn-einvoice"`. OVNP cho người dùng thấy nội dung của hóa đơn, chứ không phải lời mô tả của trang web, rồi trả về XML đã ký. Xem [Mục 6.4](docs/protocol/ovnp-local-signing-protocol-v1.vi.md#64-post-v1signxml) của đặc tả.

- Đặc tả: [docs/protocol/ovnp-local-signing-protocol-v1.vi.md](docs/protocol/ovnp-local-signing-protocol-v1.vi.md) (bản gốc tiếng Anh: [ovnp-local-signing-protocol-v1.md](docs/protocol/ovnp-local-signing-protocol-v1.md))
- OpenAPI 3.1: [docs/protocol/openapi.yaml](docs/protocol/openapi.yaml)
- [JavaScript SDK](sdk/js/README.vi.md) gói tất cả những việc trên trong một tệp, kể cả lời nhắc Local Network Access của Chrome.
- Ví dụ đầy đủ nằm ở Phụ lục A của đặc tả, và một trang thử chạy được nằm trong [tools/testpage/](tools/testpage/).

## Lộ trình

- **Giai đoạn 2:** ký XML cho hóa đơn điện tử (đã xong, cần đối chiếu với hóa đơn thật) và tờ khai thuế, ký PDF kèm dấu thời gian từ dịch vụ TSA của CA Chính phủ (đã xong, cần đối chiếu với TSA thật), chứng chỉ HTTPS cục bộ (cho Safari), bộ JS SDK, và đổi PIN (đã xong).
- **Giai đoạn 3:** Windows và Linux, bộ cài đặt, ký mã nguồn và tự động cập nhật.
- **Sau đó:** bộ chuyển đổi cho giao thức cục bộ của các plugin CA hiện có, để các trang web làm cho những plugin đó chạy được với OVNP mà không cần sửa.

## Lời mời gửi các tổ chức CA và nhà cung cấp plugin ký số

Mỗi tổ chức CA và nhà cung cấp plugin tại Việt Nam lại có một plugin ký số riêng, với một API cục bộ riêng. Một trang web muốn nhận token của năm nhà cung cấp phải tích hợp năm plugin. Người dùng phải cài nhiều plugin cùng làm một việc. Mỗi plugin tự giải quyết những vấn đề bảo mật giống nhau (kiểm tra nguồn gọi, xử lý mã PIN, xin người dùng xác nhận) theo một cách khác nhau.

Chúng tôi mong cùng thống nhất một giao thức mở duy nhất. Khi đó trang web chỉ cần tích hợp một lần là dùng được với bất kỳ phần mềm hỗ trợ ký nào tuân theo giao thức mà người dùng đang có, dù là OVNP hay phần mềm của chính nhà cung cấp.

Chúng tôi trân trọng mời các tổ chức CA, các nhà cung cấp plugin, và đội ngũ phát triển các hệ thống dịch vụ công, thuế và hóa đơn điện tử cùng xem xét bản dự thảo và góp ý:

- **Góp ý cho bản dự thảo:** hãy [mở một issue](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose). Khi phiên bản 1 còn là dự thảo, các thay đổi lớn vẫn có thể được đưa vào.
- **Triển khai trong phần mềm của bạn:** bản đặc tả được phát hành theo giấy phép [CC BY 4.0](docs/protocol/LICENSE.md), nên bạn có thể áp dụng, chỉnh sửa và dịch mà không cần xin phép, miễn là ghi nguồn.
- **Cho chúng tôi biết giao thức hiện tại của bạn cần gì:** trong khi chưa có giao thức chung, OVNP dự kiến làm các bộ chuyển đổi tương thích với giao thức plugin hiện có. Nếu bạn mô tả giao thức của mình, bộ chuyển đổi có thể khớp chính xác.

OVNP là một dự án mã nguồn mở độc lập, không liên kết với và không được bảo trợ bởi bất kỳ tổ chức nào được nêu tên ở đây.

## Về cách dự án này được viết

**Dự án này chủ yếu do AI viết, có người xem xét lại.** Mã nguồn, phần kiểm thử và tài liệu phần lớn do một trợ lý lập trình AI tạo ra. Con người định hướng và xem xét công việc, nhưng mã nguồn không được soát kỹ từng dòng như phần mềm bảo mật viết hoàn toàn bằng tay.

Bạn tự quyết định điều đó có phù hợp với mình hay không. Bạn có thể dùng, sao chép (fork), kiểm tra mã nguồn, hoặc không dùng. Nếu dùng để ký các văn bản có giá trị pháp lý, hãy tự xem lại mã nguồn và thử với token của bạn trước.

## Đóng góp

Chúng tôi rất hoan nghênh báo lỗi, báo cáo về token và góp ý cho giao thức. Hãy dùng [các mẫu issue](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose). Với lỗ hổng bảo mật, đừng mở issue công khai: xem [SECURITY.md](SECURITY.md).

Bạn được dùng công cụ AI để viết mã và commit, nhưng mỗi issue và pull request phải do một người thật mở và theo dõi. Issue hay pull request do bot hoặc công cụ AI mở sẽ tự động bị đóng. Xem [CONTRIBUTING.vi.md](CONTRIBUTING.vi.md).

Để dựng, kiểm thử và chạy OVNP với token phần mềm, xem [docs/development.vi.md](docs/development.vi.md). Tài liệu thiết kế nằm ở [docs/superpowers/specs/2026-12-07-openvnpki-design.vi.md](docs/superpowers/specs/2026-12-07-openvnpki-design.vi.md).

## Ai làm OpenVNPKI

OpenVNPKI là một trong các dự án mã nguồn mở của [Maby](https://maby.vn). Các bản phát hành được ký bằng chứng thư cấp cho **StickUpz LLC**. Nếu một tệp tải về tự nhận là OpenVNPKI nhưng do bất kỳ ai khác ký, đừng chạy nó. Cách kiểm tra:

- **macOS:** `codesign -dv --verbose=2 /Applications/OpenVNPKI.app` hiện `Authority=Developer ID Application: StickUpz LLC (…)`, và `spctl -a -vv /Applications/OpenVNPKI.app` hiện `source=Notarized Developer ID`.
- **Windows:** trong **Properties → Digital Signatures** của tệp, người ký là StickUpz LLC.

## Giấy phép

- Mã nguồn: [MIT](LICENSE).
- Đặc tả giao thức (`docs/protocol/`): [CC BY 4.0](docs/protocol/LICENSE.md).
- Bộ chuyển đổi OpenSC trong [`adapters/opensc-castle/`](adapters/opensc-castle/): LGPL-2.1-or-later, giống OpenSC.

Gói ứng dụng có kèm bản OpenSC của OVNP (LGPL-2.1-or-later), trong đó liên kết sẵn OpenSSL (Apache-2.0). Giấy phép của chúng, và nơi lấy mã nguồn, nằm trong `OpenVNPKI.app/Contents/Resources/licenses/`. Các trình điều khiển PKCS#11 của nhà cung cấp giữ giấy phép riêng của chúng. OVNP không đóng gói kèm trình điều khiển độc quyền của nhà cung cấp.
