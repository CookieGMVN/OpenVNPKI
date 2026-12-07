# OVNP JavaScript SDK

[English](README.md) · **Tiếng Việt**

Gọi [OVNP](../../README.VI.md), phần mềm hỗ trợ ký số mã nguồn mở cho USB token của Việt Nam, từ một trang web. Chỉ một tệp, không phụ thuộc thư viện nào, không cần bước build. SDK hiện thực [Giao thức ký số cục bộ OVNP, phiên bản 1](../../docs/protocol/ovnp-local-signing-protocol-v1.vi.md).

> [!NOTE]
> Gói này chưa có trên npm. Hãy chép `ovnp.js` (và `ovnp.d.ts` nếu dùng TypeScript) vào trang web của bạn, hoặc import trực tiếp từ thư mục này.

## Bắt đầu nhanh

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

Mọi chữ ký đều chờ người dùng duyệt trong cửa sổ riêng của OVNP và nhập PIN tại đó. Các lệnh ký không có thời hạn chờ; hãy truyền `signal` (một `AbortSignal`) nếu trang cần dừng chờ.

## API

| Lệnh | Tác dụng |
|---|---|
| `connect({ ports?, timeoutMs?, promptTimeoutMs? })` | Thử `GET /v1/status` trên từng cổng (mặc định 52080 đến 52089, mỗi cổng 1 giây; 60 giây cho cổng đầu tiên khi trình duyệt có thể đang hỏi người dùng) và trả về client cho cổng đầu tiên trả lời. Thất bại với mã `not_found`, hoặc `origin_not_allowed` khi OVNP đang chạy nhưng đã từ chối trang web của bạn. |
| `client.status()` | `{ version, tokens?, certificates? }`. Các con số chỉ được gửi cho trang web được phép. |
| `client.certificates()` | Các chứng thư số trên token đang cắm. `certificate` là mảng byte DER, `notBefore`/`notAfter` là `Date`, `taxCode` (MST) và `personalId` (CCCD/CMND) lấy từ chủ thể. |
| `client.sign({ certId, data, document, signal? })` | Băm `data` bằng SHA-256 rồi gọi `signDigest`. |
| `client.signDigest({ certId, digest, document, signal? })` | `POST /v1/sign` với giá trị băm 32 byte. Trả về `{ signature, certificate, publicKey }` dạng mảng byte. |
| `client.signXml({ certId, profile, xml, signal? })` | `POST /v1/sign/xml`. Trả về `{ xml, certificate }`. OVNP tự xác minh chữ ký trước khi trả về. |
| `client.signPdf({ certId, pdf, fileName?, appearance?, timestamp?, signal? })` | `POST /v1/sign/pdf`. `pdf` là `Blob`, `ArrayBuffer` hoặc `Uint8Array`, tối đa 16 MiB. `appearance` là `{ page, x, y, width, height }`, tính bằng point từ góc trên bên trái của trang như khi xem, tối thiểu 120 × 36. `timestamp` là `true` (mặc định), `false` hoặc `{ url }`. Trả về `{ pdf, certificate, timestamp }`, trong đó `pdf` và `certificate` là byte, còn `timestamp` là `{ time: Date, tsa }`, hoặc `null` khi `timestamp` là `false`. Các byte gốc không thay đổi, nên những chữ ký đã có trong tệp vẫn còn hiệu lực. |
| `localNetworkPermission()` | Quyết định của trình duyệt về truy cập mạng cục bộ: `granted`, `prompt`, `denied` hoặc `unknown`. |
| `helpText(error, "en" \| "vi")` | Một câu để hiển thị cho người dùng. |

Chữ ký từ `sign` và `signDigest` xác minh được trực tiếp bằng WebCrypto: `RSASSA-PKCS1-v1_5` hoặc `ECDSA` (P-256) với SHA-256, dùng `publicKey`. Chữ ký EC là 64 byte `r‖s`, đúng dạng WebCrypto cần.

## Lời nhắc "Local Network Access" của Chrome

Từ Chrome 142, khi một trang web công khai gọi tới `127.0.0.1`, Chrome hỏi người dùng có cho trang đó truy cập các thiết bị trên máy tính của họ không. Các trình duyệt dựa trên Chromium khác cũng làm theo. Điều này có nghĩa là:

- **Lần gọi đầu tiên hiện lời nhắc.** `connect()` chờ trong lúc người dùng quyết định. Nếu họ chặn, mọi lần gọi sau đều thất bại, và trình duyệt báo lỗi giống hệt như khi "không có gì đang chạy".
- **SDK phân biệt hai trường hợp khi có thể.** Khi không cổng nào trả lời, `connect()` thất bại với `not_found`, và đặt `error.blocked = true` nếu trình duyệt báo quyền `loopback-network` là `denied`. Khi đó `helpText` hướng dẫn người dùng cho phép lại trang web, thay vì bảo họ mở OVNP.
- **Mọi yêu cầu đều kèm `targetAddressSpace: "loopback"`**, điều Chrome cần để một trang HTTPS gọi được `http://127.0.0.1`. Trình duyệt không biết tùy chọn này sẽ bỏ qua nó.
- **Trong iframe**, trang nhúng phải ủy quyền: `<iframe src="…" allow="local-network; loopback-network">`.
- **Trang web phải dùng HTTPS.** Chrome từ chối quyền này với trang `http://` thường (trừ `localhost` khi phát triển).

Lần đầu trang web của bạn gọi, OVNP cũng hỏi người dùng trong cửa sổ riêng của nó có cho trang kết nối không. Cần cả hai sự cho phép.

## Lỗi

Mọi lỗi đều là `OvnpError` với `code` và `status` (mã trạng thái HTTP, hoặc 0 khi không có phản hồi).

| `code` | Ý nghĩa |
|---|---|
| `not_found` | OVNP không trả lời trên cổng nào. Hãy xem `error.blocked`. |
| `blocked` | Trình duyệt chặn một lần gọi sau khi đã tìm thấy OVNP. |
| `network` | Kết nối thất bại sau khi đã tìm thấy OVNP. |
| `origin_not_allowed` | Người dùng chưa cho phép, hoặc đã chặn, trang web của bạn trong OVNP. |
| `denied`, `cancelled` | Người dùng từ chối, hoặc đóng yêu cầu. |
| `no_such_certificate`, `token_removed` | Token chứa chứng thư số chưa được cắm, hoặc đã bị rút ra. |
| `pin_locked` | PIN đã bị khóa. OVNP từ chối mà không thử PIN. |
| `bad_digest`, `bad_request` | Yêu cầu sai định dạng (`bad_digest` cũng do SDK báo trước khi gửi). |
| `unknown_profile`, `bad_document` | `signXml`, `signPdf`: phiên bản OVNP này chưa ký được loại tài liệu này, hoặc đã từ chối tài liệu này. |
| `timestamp_failed` | `signPdf`: không lấy được dấu thời gian nên chưa có gì được ký. Hãy thử lại, hoặc ký với `timestamp: false`. |
| `too_large` | Vượt giới hạn kích thước yêu cầu: 64 KiB với `sign`, 4 MiB với `signXml`, 22 MiB với `signPdf`. Tài liệu của `signXml` được gửi dạng base64 trong yêu cầu đó, nên chỉ được khoảng 3 MiB. Tệp PDF tối đa 16 MiB. |
| `bad_response` | Thứ trả lời không phải OVNP. |
| `internal` | OVNP gặp lỗi; với `signXml` và `signPdf`, bao gồm cả trường hợp chữ ký không xác minh được. |

Mã lỗi từ phiên bản OVNP mới hơn được giữ nguyên, nên hãy coi mã lạ là thất bại.

## Trình duyệt

Chrome, Edge và Firefox trên macOS. Safari không cho trang HTTPS gọi `http://127.0.0.1`; sẽ dùng được khi OVNP có HTTPS cục bộ (giai đoạn 2). Windows và Linux có ở giai đoạn 3.

## Chạy thử

`example/index.html` liệt kê chứng thư số và ký một đoạn văn bản, hóa đơn mẫu hoặc một tệp PDF do bạn chọn:

```sh
python3 -m http.server 8000 -d sdk/js
# mở http://localhost:8000/example/
```

## Kiểm thử

```sh
cd sdk/js && npm test     # Node 20 trở lên, không cần thư viện
```

## Giấy phép

MIT, giống phần mã còn lại của OVNP.
