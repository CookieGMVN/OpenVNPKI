# OVNP JavaScript SDK

[English](README.md)

Đây là bản dịch. Nếu có chỗ khác nhau, [bản tiếng Anh](README.md) là bản gốc.

Đây là một thư viện nhỏ để gọi [OVNP](../../README.VI.md), phần mềm hỗ trợ ký số mã nguồn mở cho USB token ở Việt Nam, từ trang web. Thư viện chỉ có một tệp, không phụ thuộc thư viện nào khác, không cần build, và làm việc với OVNP theo [Giao thức ký cục bộ OVNP, phiên bản 1](../../docs/protocol/ovnp-local-signing-protocol-v1.vi.md).

SDK chưa có trên npm. Bạn chép `ovnp.js` vào trang web của mình, thêm `ovnp.d.ts` nếu dùng TypeScript, hoặc import thẳng từ thư mục này.

```js
import { connect, helpText, OvnpError } from "./ovnp.js";

try {
  const ovnp = await connect();               // tìm OVNP tại 127.0.0.1:52080…52089
  const [cert] = await ovnp.certificates();   // các chứng thư số của người dùng

  // Ký bất kỳ dữ liệu nào: SDK băm bằng SHA-256 và chỉ gửi giá trị băm.
  const { signature, certificate } = await ovnp.sign({
    certId: cert.id,
    data: "Nội dung cần ký",                   // chuỗi, mảng byte hoặc Blob
    document: { name: "hop-dong.txt", kind: "text", summary: "Hợp đồng số 12/2026" },
  });

  // Hoặc một hóa đơn điện tử: OVNP tự đọc hóa đơn, cho người dùng thấy nội
  // dung, ký với vai trò người bán và trả về hóa đơn đã ký.
  const signed = await ovnp.signXml({ certId: cert.id, profile: "vn-einvoice", xml: invoiceXml });
  upload(signed.xml);

  // Hoặc một tệp PDF: OVNP đọc tệp, cho người dùng thấy những gì nó đọc được, ký
  // (PAdES, kèm dấu thời gian) rồi trả về tệp đã ký. Không có `appearance` thì chữ ký không hiển thị.
  const pdf = await ovnp.signPdf({
    certId: cert.id,
    pdf: fileInput.files[0],                   // Blob, ArrayBuffer hoặc Uint8Array
    fileName: fileInput.files[0].name,
    appearance: { page: 1, x: 360, y: 730, width: 200, height: 70 },
  });
  upload(pdf.pdf, pdf.timestamp);              // pdf.timestamp là { time: Date, tsa } hoặc null
} catch (e) {
  if (e instanceof OvnpError) showMessage(helpText(e, "vi"));
  else throw e;
}
```

Không có gì được ký cho đến khi người dùng đồng ý trong cửa sổ riêng của OVNP và nhập PIN ở đó. Việc này có thể mất một lúc, nên các lệnh ký không có thời hạn chờ. Nếu trang của bạn cần thôi chờ, hãy truyền một `AbortSignal` vào `signal`.

## API

### `connect({ ports?, timeoutMs?, promptTimeoutMs? })`

Thử `GET /v1/status` trên từng cổng và trả về client cho cổng đầu tiên trả lời. Mặc định nó thử từ 52080 đến 52089, mỗi cổng chờ 1 giây. Riêng cổng đầu tiên được chờ 60 giây, vì lúc đó trình duyệt có thể đang hỏi quyền người dùng.

Nếu không cổng nào trả lời, promise bị reject với mã `not_found`. Nếu OVNP đang chạy nhưng đã từ chối trang của bạn, mã lỗi là `origin_not_allowed`.

### `client.status()`

Trả về `{ version, tokens?, certificates? }`. OVNP chỉ cho biết các con số này với những trang người dùng đã cho phép.

### `client.certificates()`

Trả về các chứng thư số trên những token đang cắm. `certificate` là mảng byte DER, `notBefore` và `notAfter` là `Date`, còn `taxCode` (MST) và `personalId` (CCCD/CMND) được đọc từ phần chủ thể (subject) của chứng thư.

### `client.sign({ certId, data, document, signal? })` và `client.signDigest({ certId, digest, document, signal? })`

`signDigest` gửi một mã băm 32 byte đến `POST /v1/sign` và trả về `{ signature, certificate, publicKey }`, tất cả đều ở dạng mảng byte. `sign` băm `data` bằng SHA-256 giúp bạn rồi gọi `signDigest`.

Bạn có thể xác minh các chữ ký này trực tiếp bằng WebCrypto, dùng `publicKey`. Chữ ký là `RSASSA-PKCS1-v1_5` hoặc `ECDSA` (P-256), với SHA-256. Chữ ký EC trả về dạng `r‖s` dài 64 byte, đúng dạng WebCrypto cần.

### `client.signXml({ certId, profile, xml, signal? })`

Gửi tài liệu đến `POST /v1/sign/xml` và trả về `{ xml, certificate }`. OVNP tự xác minh chữ ký trước khi trả kết quả.

### `client.signPdf({ certId, pdf, fileName?, appearance?, timestamp?, signal? })`

Gửi tệp đến `POST /v1/sign/pdf`. `pdf` có thể là `Blob`, `ArrayBuffer` hoặc `Uint8Array`, tối đa 16 MiB.

`appearance` thêm một khung chữ ký hiển thị trên trang: `{ page, x, y, width, height }`, tính bằng point từ góc trên bên trái của trang như khi xem, tối thiểu 120 × 36. `timestamp` là `true` (mặc định), `false` hoặc `{ url }`.

Kết quả trả về là `{ pdf, certificate, timestamp }`. `pdf` và `certificate` là mảng byte, còn `timestamp` là `{ time: Date, tsa }`, hoặc `null` nếu bạn truyền `timestamp: false`. OVNP giữ nguyên các byte gốc, nên những chữ ký đã có trong tệp vẫn còn hiệu lực.

### `localNetworkPermission()`

Trả về quyết định của trình duyệt về Local Network Access: `granted`, `prompt`, `denied` hoặc `unknown`.

### `helpText(error, "en" | "vi")`

Trả về một câu để bạn hiển thị cho người dùng.

## Lời nhắc Local Network Access của Chrome

Từ Chrome 142, khi một trang web công khai gọi tới `127.0.0.1`, Chrome sẽ hỏi người dùng có cho trang đó truy cập các thiết bị trên máy tính của họ không. Các trình duyệt Chromium khác cũng đang làm theo.

Lần gọi đầu tiên sẽ hiện lời nhắc, và `connect()` chờ trong lúc người dùng quyết định. Nếu họ chặn trang của bạn, mọi lần gọi sau đều thất bại, và trình duyệt báo lỗi y hệt như khi "không có gì đang chạy". SDK cố phân biệt hai trường hợp này khi có thể. Khi không cổng nào trả lời, `connect()` reject với mã `not_found`, và đặt `error.blocked = true` nếu trình duyệt báo quyền `loopback-network` là `denied`. Khi đó `helpText` sẽ hướng dẫn người dùng cho phép lại trang của bạn, thay vì bảo họ mở OVNP.

Trang của bạn phải chạy HTTPS. Chrome không cấp quyền này cho trang `http://` thường, trừ `localhost` khi đang phát triển. Mọi yêu cầu SDK gửi đi đều kèm `targetAddressSpace: "loopback"`, thứ Chrome cần thì trang HTTPS mới gọi được `http://127.0.0.1`. Trình duyệt không biết tùy chọn này sẽ bỏ qua nó.

Nếu chạy trong iframe, trang nhúng phải ủy quyền: `<iframe src="…" allow="local-network; loopback-network">`.

Lời nhắc này khác với câu hỏi của chính OVNP. Lần đầu trang của bạn gọi, OVNP cũng hỏi người dùng trong cửa sổ riêng của nó có cho trang kết nối không, và bạn cần cả hai bên đồng ý.

## Lỗi

Mọi lỗi đều là `OvnpError` có `code` và `status`. `status` là mã trạng thái HTTP, hoặc 0 nếu không có phản hồi.

| `code` | Ý nghĩa |
|---|---|
| `not_found` | OVNP không trả lời trên cổng nào. Hãy xem `error.blocked`. |
| `blocked` | Trình duyệt chặn một lần gọi sau khi đã tìm thấy OVNP. |
| `network` | Kết nối thất bại sau khi đã tìm thấy OVNP. |
| `origin_not_allowed` | Người dùng chưa cho phép trang của bạn trong OVNP, hoặc đã chặn nó. |
| `denied`, `cancelled` | Người dùng từ chối, hoặc đóng yêu cầu. |
| `no_such_certificate`, `token_removed` | Token chứa chứng thư chưa được cắm, hoặc đã bị rút ra. |
| `pin_locked` | PIN đã bị khóa. OVNP từ chối mà không thử PIN. |
| `bad_digest`, `bad_request` | Yêu cầu sai định dạng. SDK cũng tự báo `bad_digest` trước khi gửi. |
| `unknown_profile`, `bad_document` | `signXml`, `signPdf`: phiên bản OVNP này không ký được loại tài liệu này, hoặc đã từ chối tài liệu này. |
| `timestamp_failed` | `signPdf`: không lấy được dấu thời gian nên chưa có gì được ký. Hãy thử lại, hoặc ký với `timestamp: false`. |
| `too_large` | Vượt giới hạn kích thước yêu cầu: 64 KiB với `sign`, 4 MiB với `signXml`, 22 MiB với `signPdf`. Tài liệu của `signXml` được gửi dạng base64 trong yêu cầu đó, nên chỉ được khoảng 3 MiB. Tệp PDF tối đa 16 MiB. |
| `bad_response` | Có thứ trả lời, nhưng không phải OVNP. |
| `internal` | OVNP gặp lỗi. Với `signXml` và `signPdf`, lỗi này gồm cả trường hợp chữ ký không xác minh được. |

Phiên bản OVNP mới hơn có thể gửi những mã không có trong bảng. SDK giữ nguyên các mã đó, nên gặp mã lạ thì bạn cứ coi là thất bại.

## Trình duyệt

SDK chạy trên Chrome, Edge và Firefox trên macOS. Safari không cho trang HTTPS gọi `http://127.0.0.1`, nên chỉ dùng được sau khi bạn bật Hỗ trợ Safari trong Cài đặt của ứng dụng OVNP. Chúng tôi vẫn khuyên dùng Chrome, Edge hoặc Firefox, vì phần lớn trang của cơ quan nhà nước giao tiếp với phần mềm ký qua HTTP thuần. Windows và Linux có ở giai đoạn 3.

## Chạy thử

`example/index.html` liệt kê chứng thư số của bạn và ký một đoạn văn bản, hóa đơn mẫu hoặc một tệp PDF bạn chọn. Chạy từ thư mục gốc của repo:

```sh
python3 -m http.server 8000 -d sdk/js
# mở http://localhost:8000/example/
```

Chạy kiểm thử:

```sh
cd sdk/js && npm test     # Node 20 trở lên, không cần thư viện
```

## Giấy phép

MIT, giống phần mã còn lại của OVNP.
