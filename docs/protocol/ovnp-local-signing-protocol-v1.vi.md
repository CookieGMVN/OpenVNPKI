# Giao thức ký số cục bộ OVNP, phiên bản 1

| | |
|---|---|
| Tình trạng | Dự thảo, đang lấy ý kiến góp ý |
| Ngày | 2026-12-07 |
| Nhóm biên tập | Những người đóng góp cho OpenVNPKI |
| Dạng máy đọc được | [openapi.yaml](openapi.yaml) (OpenAPI 3.1) |
| Bản triển khai tham chiếu | OVNP (kho mã này), giai đoạn 1 |
| Giấy phép | [CC BY 4.0](LICENSE.md) |
| Bản dịch | [English](ovnp-local-signing-protocol-v1.md) (bản gốc tiếng Anh là văn bản chuẩn tắc; bản dịch tiếng Việt này chỉ mang tính tham khảo) |

## Tóm tắt

Tài liệu này định nghĩa một giao thức HTTP cho phép một trang web hoặc một chương trình máy tính để bàn yêu cầu phần mềm hỗ trợ ký (helper) chạy trên cùng máy tính liệt kê các chứng thư số (certificate) của người dùng và ký một giá trị băm (digest) SHA-256 bằng khóa bí mật lưu trên thiết bị PKCS#11, chẳng hạn token (thiết bị ký số) USB do một tổ chức cung cấp dịch vụ chứng thực chữ ký số (CA) của Việt Nam cấp. Phần mềm hỗ trợ ký chỉ lắng nghe trên giao diện loopback (loopback interface). Không có gì được ký cho đến khi người dùng phê duyệt (approval) yêu cầu trong chính cửa sổ của phần mềm hỗ trợ ký.

Giao thức này không gắn với OVNP. Phần mềm hỗ trợ ký của bất kỳ nhà cung cấp nào cũng có thể triển khai giao thức, nhờ đó một website chỉ cần tích hợp một lần là hoạt động được với mọi phần mềm hỗ trợ ký tuân thủ.

## Tình trạng của tài liệu

Đây là bản dự thảo. Phiên bản 1 mô tả những gì bản triển khai tham chiếu OVNP thực hiện ở giai đoạn 1 (milestone 1), cùng với tính năng ký XML có nhận biết định dạng ([Mục 6.4](#64-post-v1signxml)) và ký PDF ([Mục 6.5](#65-post-v1signpdf)), được bổ sung ở giai đoạn 2 dưới dạng phần mở rộng theo [Mục 10](#10-quản-lý-phiên-bản-và-phần-mở-rộng). Ký PDF là một bản sửa đổi nhỏ: thêm một điểm cuối và một mã lỗi mới, `timestamp_failed`. Các thay đổi được thảo luận trên trình theo dõi issue của kho mã. Những thay đổi phá vỡ tương thích sẽ được đưa vào một phiên bản chính mới (`/v2`); phiên bản 1 sẽ được giữ nguyên như đã viết sau khi không còn là dự thảo.

## Bản quyền và giấy phép

Bản quyền (c) 2026 thuộc những người đóng góp cho OpenVNPKI. Đặc tả này, bao gồm cả [openapi.yaml](openapi.yaml), được cấp phép theo Giấy phép Creative Commons Ghi công 4.0 Quốc tế (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/. Bạn được phép sao chép, chỉnh sửa, dịch và triển khai đặc tả, kể cả trong sản phẩm thương mại, miễn là ghi công. Mã nguồn trong kho này được cấp phép riêng theo giấy phép MIT.

## Bản dịch

Tài liệu này là bản dịch tiếng Việt của [ovnp-local-signing-protocol-v1.md](ovnp-local-signing-protocol-v1.md). Bản dịch chỉ mang tính tham khảo. Nếu hai bản có khác biệt, văn bản tiếng Anh được áp dụng. Mọi thay đổi đối với văn bản tiếng Anh phải được cập nhật vào bản dịch này trong cùng một commit.

## Mục lục

1. [Quy ước và thuật ngữ](#1-quy-ước-và-thuật-ngữ)
2. [Tổng quan](#2-tổng-quan)
3. [Truyền tải và phát hiện](#3-truyền-tải-và-phát-hiện)
4. [Nguồn gốc, sự đồng ý và CORS](#4-nguồn-gốc-sự-đồng-ý-và-cors)
5. [Kiểu dữ liệu](#5-kiểu-dữ-liệu)
6. [Các endpoint](#6-các-endpoint)
7. [Định dạng chữ ký số](#7-định-dạng-chữ-ký-số)
8. [Lỗi](#8-lỗi)
9. [Cơ chế phê duyệt](#9-cơ-chế-phê-duyệt)
10. [Quản lý phiên bản và phần mở rộng](#10-quản-lý-phiên-bản-và-phần-mở-rộng)
11. [Cân nhắc về bảo mật](#11-cân-nhắc-về-bảo-mật)
12. [Cân nhắc về quyền riêng tư](#12-cân-nhắc-về-quyền-riêng-tư)
13. [Cân nhắc về IANA](#13-cân-nhắc-về-iana)
14. [Tài liệu tham khảo](#14-tài-liệu-tham-khảo)
- [Phụ lục A. Máy khách mẫu](#phụ-lục-a-máy-khách-mẫu)
- [Phụ lục B. Dự kiến cho các phiên bản sau](#phụ-lục-b-dự-kiến-cho-các-phiên-bản-sau)

## 1. Quy ước và thuật ngữ

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

Bản dịch này dùng các từ tiếng Việt sau để tương ứng với các từ khóa trên. Khi và chỉ khi được viết hoa toàn bộ như trong bảng, các từ tiếng Việt này mang ý nghĩa quy định tại BCP 14:

| English | Vietnamese |
|---|---|
| MUST, REQUIRED, SHALL | PHẢI / BẮT BUỘC |
| MUST NOT, SHALL NOT | KHÔNG ĐƯỢC |
| SHOULD, RECOMMENDED | NÊN / KHUYẾN NGHỊ |
| SHOULD NOT, NOT RECOMMENDED | KHÔNG NÊN |
| MAY, OPTIONAL | CÓ THỂ / TÙY CHỌN |

- **Phần mềm hỗ trợ ký (helper):** chương trình trên máy tính của người dùng, triển khai phía máy chủ của giao thức này và giao tiếp với token.
- **Máy khách (client):** một trang web (chạy trong trình duyệt) hoặc một chương trình máy tính để bàn gửi yêu cầu đến phần mềm hỗ trợ ký.
- **Nguồn gốc (origin):** nguồn gốc web của máy khách theo định nghĩa tại [RFC6454], được tuần tự hóa dưới dạng `scheme://host[:port]`.
- **Token:** thiết bị hoặc mô-đun phần mềm PKCS#11 [PKCS11] chứa khóa bí mật và chứng thư số.
- **Phê duyệt (approval):** quyết định rõ ràng của người dùng, được đưa ra trong giao diện riêng của phần mềm hỗ trợ ký, nhằm cho phép một yêu cầu ký.
- **Cấp quyền ký không hỏi (silent grant):** một quyền không bắt buộc, do người dùng bật và có thời hạn, được mô tả tại [Mục 9.3](#93-cấp-quyền-ký-không-hỏi).

## 2. Tổng quan

Một phiên trao đổi điển hình:

```
Máy khách (https://site.example)    Phần mềm hỗ trợ ký (127.0.0.1:52080)   Người dùng
  |  GET /v1/status                          |                                     |
  |----------------------------------------->|                                     |
  |  200 {"version":"0.1.0",...}             |                                     |
  |<-----------------------------------------|                                     |
  |  GET /v1/certificates                    |                                     |
  |----------------------------------------->|-- lần đầu truy cập: "site.example   |
  |                                          |   muốn kết nối"  ------------------>|
  |                                          |<---------------------- Cho phép ----|
  |  200 [ {id, subjectCn, taxCode,...} ]    |                                     |
  |<-----------------------------------------|                                     |
  |  POST /v1/sign {certId, digest,...}      |                                     |
  |----------------------------------------->|-- hộp thoại phê duyệt: tài liệu, -> |
  |                                          |   chứng thư số, mã PIN              |
  |                                          |<--------------- mã PIN + Ký --------|
  |  200 {signature, certificate, publicKey} |                                     |
  |<-----------------------------------------|                                     |
```

Với `POST /v1/sign`, máy khách tự tính giá trị băm, và phần mềm hỗ trợ ký không bao giờ nhận tài liệu, mà chỉ nhận giá trị băm SHA-256 của tài liệu và một mô tả ngắn để hiển thị cho người dùng. Với `POST /v1/sign/xml` ([Mục 6.4](#64-post-v1signxml)), máy khách gửi cả tài liệu XML. Phần mềm hỗ trợ ký hiển thị cho người dùng nội dung của tài liệu, ký rồi trả về tài liệu đã ký.

## 3. Truyền tải và phát hiện

### 3.1 Truyền tải

1. Phần mềm hỗ trợ ký PHẢI phục vụ HTTP/1.1 [RFC9112] trên địa chỉ loopback IPv4 `127.0.0.1`.
2. Phần mềm hỗ trợ ký KHÔNG ĐƯỢC lắng nghe trên bất kỳ giao diện nào khác, kể cả `0.0.0.0`, `::` và các địa chỉ không phải loopback.
3. Phiên bản 1 dùng HTTP thuần. Trình duyệt coi `http://127.0.0.1` là nguồn gốc có khả năng tin cậy (potentially trustworthy origin) [SECURE-CONTEXTS], vì vậy các trang được phục vụ qua HTTPS có thể gọi đến địa chỉ này mà không bị chặn nội dung hỗn hợp (mixed content) trên những trình duyệt tuân theo quy tắc đó.
4. Một số trình duyệt, đáng chú ý là Safari, không tuân theo quy tắc này. Với các trình duyệt đó, phần mềm hỗ trợ ký có thể cung cấp thêm HTTPS (mục 6).
5. Thân yêu cầu và thân phản hồi là JSON [RFC8259] mã hóa UTF-8, với kiểu phương tiện (media type) `application/json`.
6. Phần mềm hỗ trợ ký CÓ THỂ nhận thêm TLS 1.2 trở lên trên cùng các cổng đó, song song với HTTP thuần. Mọi quy tắc trong tài liệu này, kể cả quy tắc về Host, Origin, CORS và phê duyệt, áp dụng y nguyên khi đi qua TLS, và `GET /v1/status` không đổi. Máy khách NÊN thử HTTP thuần trước, và CÓ THỂ thử `https://127.0.0.1:<cổng>` khi không kết nối được bằng HTTP. Chứng chỉ của phần mềm hỗ trợ ký là việc của riêng nó; chứng chỉ tự ký mà người dùng đã chọn tin cậy là đủ.

### 3.2 Cổng và phát hiện

1. Phần mềm hỗ trợ ký NÊN lắng nghe trên cổng `52080`. Nếu cổng này đã bị chiếm, phần mềm PHẢI lần lượt thử các cổng từ `52081` đến `52089` và lắng nghe trên cổng trống đầu tiên.
2. Để tìm phần mềm hỗ trợ ký, máy khách NÊN gửi `GET /v1/status` lần lượt đến các cổng từ `52080` đến `52089` và dùng cổng đầu tiên trả về phản hồi trạng thái hợp lệ (xem [Mục 6.1](#61-get-v1status)). Việc phát hiện vẫn hoạt động khi người dùng chưa cho phép nguồn gốc của máy khách: phần mềm hỗ trợ ký gửi header CORS trên `/v1/status` cho mọi nguồn gốc không bị từ chối ([Mục 4.3](#43-cors)).
3. Máy khách CÓ THỂ ghi nhớ cổng đã dùng được và thử cổng đó trước ở lần sau.
4. Máy khách NÊN đặt thời gian chờ ngắn cho mỗi cổng (KHUYẾN NGHỊ: 1 giây) để quá trình phát hiện kết thúc nhanh khi không có phần mềm hỗ trợ ký nào đang chạy.

## 4. Nguồn gốc, sự đồng ý và CORS

### 4.1 Kiểm tra nguồn gốc

1. Với `GET /v1/certificates` và `POST /v1/sign`, phần mềm hỗ trợ ký PHẢI đọc header yêu cầu `Origin` [RFC6454] và chuẩn hóa giá trị như sau:
   - chỉ chấp nhận scheme `http` và `https`;
   - chuyển scheme và host sang chữ thường;
   - bỏ cổng mặc định (80 với `http`, 443 với `https`).
2. Phần mềm hỗ trợ ký PHẢI trả về `403` với mã lỗi `origin_not_allowed` (xem [Mục 8](#8-lỗi)) khi xảy ra bất kỳ trường hợp nào sau đây:
   - không có header này;
   - giá trị của header là `null`;
   - không chuẩn hóa được giá trị;
   - nguồn gốc bị chặn, hoặc người dùng từ chối nguồn gốc đó ([Mục 4.2](#42-nguồn-gốc-được-phép-chưa-biết-và-bị-chặn)).
3. `GET /v1/status` CÓ THỂ được trả lời cho mọi bên gọi, dù có hay không có header `Origin`. Endpoint này KHÔNG ĐƯỢC hỏi người dùng bất cứ điều gì và KHÔNG ĐƯỢC thêm nguồn gốc vào danh sách nào. Những nguồn gốc nào nhận header CORS trên endpoint này được quy định tại [Mục 4.3](#43-cors). Chỉ các nguồn gốc được phép mới nhận số lượng token và chứng thư số ([Mục 6.1](#61-get-v1status)).

Các chương trình máy tính để bàn không gửi được header `Origin` nằm ngoài phạm vi của phiên bản 1. Một phương thức ghép cặp (pairing) cho các chương trình này đã được dự kiến (xem [Phụ lục B](#phụ-lục-b-dự-kiến-cho-các-phiên-bản-sau)).

### 4.2 Nguồn gốc được phép, chưa biết và bị chặn

Phần mềm hỗ trợ ký duy trì một danh sách nguồn gốc được phép và một danh sách nguồn gốc bị chặn.

1. Bản triển khai CÓ THỂ cài sẵn một số nguồn gốc được phép. Bản triển khai tham chiếu mặc định cho phép `https://thuedientu.gdt.gov.vn` và `https://dichvucong.gov.vn`.
2. Khi một yêu cầu đến từ nguồn gốc không thuộc danh sách được phép cũng không thuộc danh sách bị chặn, phần mềm hỗ trợ ký sẽ hỏi hoặc từ chối, tùy theo cấu hình:
   - **Hỏi:** phần mềm PHẢI hỏi người dùng, trong cửa sổ của chính nó, xem nguồn gốc đó có được phép kết nối không. Nếu người dùng đồng ý, nguồn gốc được thêm vào danh sách được phép. Nếu người dùng từ chối, phần mềm thêm nguồn gốc vào danh sách bị chặn, và yêu cầu nhận `403 origin_not_allowed`.
   - **Từ chối:** phần mềm PHẢI thêm nguồn gốc vào danh sách bị chặn và trả về `403 origin_not_allowed`.
3. Yêu cầu từ nguồn gốc bị chặn PHẢI nhận `403 origin_not_allowed` mà không hỏi người dùng.
4. Việc cho phép một nguồn gốc kết nối chỉ cho phép nguồn gốc đó liệt kê chứng thư số và *yêu cầu* ký. Mỗi chữ ký số vẫn cần được phê duyệt ([Mục 9](#9-cơ-chế-phê-duyệt)).

### 4.3 CORS

Phần mềm hỗ trợ ký tự triển khai giao thức CORS của chuẩn Fetch [FETCH]. Phần mềm KHÔNG ĐƯỢC dùng ký tự đại diện (wildcard) cho `Access-Control-Allow-Origin`.

**Phản hồi cho nguồn gốc được phép** PHẢI có:

```
Access-Control-Allow-Origin: <the request's Origin value>
Vary: Origin
```

**Phản hồi cho `GET /v1/status`** PHẢI có hai header trên cho mọi nguồn gốc mà yêu cầu kiểm tra trước sẽ được chấp nhận (mục 1 bên dưới): nguồn gốc được phép, hoặc nguồn gốc chưa biết khi phần mềm hỗ trợ ký được cấu hình ở chế độ hỏi. Nhờ vậy, một trang web có thể tìm thấy phần mềm hỗ trợ ký trước khi người dùng cho phép trang đó. Mọi phản hồi thành công của `/v1/status` PHẢI có `Vary: Origin`, bất kể nguồn gốc nào, vì header và thân phản hồi của endpoint này phụ thuộc vào nguồn gốc.

Các phản hồi khác cho nguồn gốc không được phép KHÔNG ĐƯỢC có `Access-Control-Allow-Origin`.

**Yêu cầu kiểm tra trước (preflight)** (`OPTIONS` có `Access-Control-Request-Method`) được xử lý như sau:

1. Nếu nguồn gốc được phép, hoặc chưa biết và phần mềm hỗ trợ ký được cấu hình ở chế độ hỏi, phần mềm PHẢI trả về `204 No Content` với:

   ```
   Access-Control-Allow-Origin: <origin>
   Vary: Origin
   Access-Control-Allow-Methods: GET, POST, OPTIONS
   Access-Control-Allow-Headers: content-type
   Access-Control-Max-Age: 600
   ```

2. Nếu yêu cầu kiểm tra trước mang `Access-Control-Request-Private-Network: true` [PNA], phản hồi cũng PHẢI mang `Access-Control-Allow-Private-Network: true`.
3. Các trình duyệt triển khai Local Network Access [LNA] thì thay vào đó sẽ hỏi quyền người dùng trước yêu cầu đầu tiên. Phần mềm hỗ trợ ký không cần thêm header nào cho việc này.
4. Nếu nguồn gốc bị chặn, hoặc chưa biết và phần mềm hỗ trợ ký được cấu hình ở chế độ từ chối, phần mềm PHẢI trả về `403`.

## 5. Kiểu dữ liệu

| Kiểu | Cách mã hóa |
|---|---|
| Dữ liệu nhị phân (giá trị băm, chữ ký số, DER) | Base64 có đệm (padding), bảng chữ cái chuẩn, [RFC4648] Mục 4. Không xuống dòng. |
| Mốc thời gian | date-time theo RFC 3339 [RFC3339], ví dụ `2027-03-01T00:00:00Z`. |
| Chứng thư số | Chứng thư số X.509 v3 [RFC5280] mã hóa DER, sau đó mã hóa base64. |
| Khóa công khai | `SubjectPublicKeyInfo` [RFC5280] Mục 4.1.2.7 mã hóa DER, sau đó mã hóa base64. Có thể nhập trực tiếp bằng WebCrypto `importKey("spki", ...)`. |
| Mã định danh chứng thư số (`certId`) | Chuỗi mờ (opaque) do phần mềm hỗ trợ ký tự chọn. Máy khách KHÔNG ĐƯỢC phân tích cú pháp chuỗi này. Giá trị giữ ổn định chừng nào vẫn là cùng một token đang được cắm, và NÊN giữ ổn định qua các lần rút ra cắm lại. |

Tên trường JSON dùng kiểu lowerCamelCase. Phần mềm hỗ trợ ký PHẢI bỏ qua các trường không xác định trong yêu cầu. Máy khách PHẢI bỏ qua các trường không xác định trong phản hồi.

## 6. Các endpoint

### 6.1 `GET /v1/status`

Cho biết có một phần mềm hỗ trợ ký đang chạy và, với các nguồn gốc được phép, phần mềm đó nhìn thấy bao nhiêu token và chứng thư số.

**Phản hồi `200`** cho nguồn gốc được phép:

```json
{ "version": "0.1.0", "tokens": 1, "certificates": 2 }
```

Cho mọi bên gọi khác, kể cả yêu cầu không có header `Origin`:

```json
{ "version": "0.1.0" }
```

| Trường | Kiểu | Ý nghĩa |
|---|---|---|
| `version` | string | Phiên bản của phần mềm hỗ trợ ký (không phải của giao thức này). Chỉ mang tính thông tin. Luôn có mặt. |
| `tokens` | integer | Số token hiện đang có mặt. Chỉ có khi nguồn gốc được phép. |
| `certificates` | integer | Tổng số chứng thư số trên các token đó. Chỉ có khi nguồn gốc được phép. |

Phản hồi trạng thái hợp lệ là phản hồi `200` có thân chứa trường `version` kiểu chuỗi. Máy khách KHÔNG ĐƯỢC dựa vào `tokens` hoặc `certificates` để phát hiện phần mềm hỗ trợ ký, vì nguồn gốc chưa được phép sẽ không nhận được hai trường này ([Mục 12](#12-cân-nhắc-về-quyền-riêng-tư)).

### 6.2 `GET /v1/certificates`

Liệt kê các chứng thư số trên tất cả các token đang có mặt. Cần có nguồn gốc được phép ([Mục 4](#4-nguồn-gốc-sự-đồng-ý-và-cors)).

**Phản hồi `200`:** một mảng JSON. Mỗi phần tử:

```json
{
  "id": "A1B2C3D4E5:01",
  "subjectCn": "CÔNG TY TNHH GIẢI PHÁP ABC",
  "organization": "CÔNG TY TNHH GIẢI PHÁP ABC",
  "taxCode": "0101234567",
  "personalId": null,
  "issuerCn": "VNPT Certification Authority",
  "serialHex": "5403a1f2c0de",
  "notBefore": "2025-03-01T00:00:00Z",
  "notAfter": "2027-03-01T00:00:00Z",
  "key": "RSA-2048",
  "pinState": "ok",
  "certificate": "MIIE..."
}
```

| Trường | Kiểu | Ý nghĩa |
|---|---|---|
| `id` | string | Mã định danh chứng thư số để truyền cho `/v1/sign`. |
| `subjectCn` | string | Tên chung (common name) của chủ thể, dạng văn bản Unicode. PHẢI giải mã được cả chủ thể mã hóa dạng UTF8String lẫn dạng BMPString. |
| `organization` | string hoặc null | Thuộc tính `O` của chủ thể. |
| `taxCode` | string hoặc null | Mã số thuế (MST, tax code) Việt Nam, lấy từ thuộc tính `UID` (OID 0.9.2342.19200300.100.1.1) của chủ thể có dạng `MST:<code>`. Mã số thuế chi nhánh như `0101234567-001` được giữ nguyên toàn bộ. |
| `personalId` | string hoặc null | Số CCCD/CMND (citizen ID), lấy từ thuộc tính `UID` của chủ thể có dạng `CCCD:<number>` hoặc `CMND:<number>`. |
| `issuerCn` | string | Tên chung của bên phát hành (issuer). |
| `serialHex` | string | Số hiệu (serial number) của chứng thư số, dạng thập lục phân chữ thường. |
| `notBefore`, `notAfter` | mốc thời gian | Thời hạn hiệu lực. |
| `key` | string | `RSA-<bits>` (ví dụ `RSA-2048`) hoặc `EC-P256`. Trong phiên bản 1, chứng thư số có khóa thuộc loại khác bị loại khỏi danh sách. |
| `pinState` | string | `ok`, `count_low`, `final_try` hoặc `locked`, lấy từ các cờ PKCS#11 của token (`CKF_USER_PIN_COUNT_LOW`, `CKF_USER_PIN_FINAL_TRY`, `CKF_USER_PIN_LOCKED`). Phần mềm hỗ trợ ký KHÔNG ĐƯỢC báo số lần thử mà nó không đọc được từ token. |
| `certificate` | string | Chứng thư số, dạng DER mã hóa base64. |

Mảng rỗng nghĩa là hiện không có token nào chứa chứng thư số sử dụng được.

### 6.3 `POST /v1/sign`

Yêu cầu người dùng phê duyệt một chữ ký số trên một giá trị băm SHA-256. Cần có nguồn gốc được phép. Thân yêu cầu KHÔNG ĐƯỢC vượt quá 64 KiB. Thân lớn hơn sẽ nhận `413 Content Too Large` [RFC9110].

**Yêu cầu:**

```json
{
  "certId": "A1B2C3D4E5:01",
  "digestAlg": "SHA-256",
  "digest": "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=",
  "document": {
    "name": "To khai 01/GTGT thang 11-2026.xml",
    "kind": "xml",
    "summary": "Tờ khai thuế GTGT tháng 11/2026"
  }
}
```

| Trường | Kiểu | Bắt buộc | Ý nghĩa |
|---|---|---|---|
| `certId` | string | có | Một giá trị `id` lấy từ `/v1/certificates`. |
| `digestAlg` | string | có | Trong phiên bản 1, PHẢI là `SHA-256`. |
| `digest` | string | có | Base64 của giá trị băm SHA-256 [FIPS180-4]. PHẢI giải mã ra đúng 32 byte. |
| `document.name` | string | có | Tên tệp hoặc tên tài liệu hiển thị cho người dùng. |
| `document.kind` | string | có | Nhãn ngắn cho loại tài liệu, chẳng hạn `xml`, `pdf` hoặc `invoice`. Hiển thị cho người dùng. |
| `document.summary` | string | không | Một dòng mô tả nội dung đang được ký, bằng ngôn ngữ của người dùng. Hiển thị cho người dùng. |

**Phản hồi `200`:**

```json
{
  "signature": "kZ3n...",
  "certificate": "MIIE...",
  "publicKey": "MIIBIjAN..."
}
```

| Trường | Kiểu | Ý nghĩa |
|---|---|---|
| `signature` | string | Chữ ký số, mã hóa base64. Định dạng xem tại [Mục 7](#7-định-dạng-chữ-ký-số). |
| `certificate` | string | Chứng thư số dùng để ký, dạng DER mã hóa base64. |
| `publicKey` | string | `SubjectPublicKeyInfo` của chứng thư số, dạng DER mã hóa base64. |

**Thứ tự xử lý.** Phần mềm hỗ trợ ký PHẢI kiểm tra tính hợp lệ của yêu cầu (cấu trúc JSON, `digestAlg`, độ dài giá trị băm, mã định danh chứng thư số) trước khi hiển thị hộp thoại phê duyệt. Yêu cầu sai định dạng không bao giờ đến được hộp thoại phê duyệt. Việc kiểm tra nguồn gốc tại [Mục 4.1](#41-kiểm-tra-nguồn-gốc) diễn ra trước, nên với nguồn gốc chưa biết, phần mềm hỗ trợ ký CÓ THỂ hỏi người dùng xem nguồn gốc đó có được phép kết nối không ([Mục 4.2](#42-nguồn-gốc-được-phép-chưa-biết-và-bị-chặn)) trước khi kiểm tra thân yêu cầu. Lời hỏi đó không phải là hộp thoại phê duyệt: nó chỉ hỏi về nguồn gốc và không hiển thị gì từ thân yêu cầu.

### 6.4 `POST /v1/sign/xml`

Yêu cầu người dùng phê duyệt một chữ ký số trên toàn bộ một tài liệu XML, do chính phần mềm hỗ trợ ký đọc. Cần có nguồn gốc được phép. Thân yêu cầu KHÔNG ĐƯỢC vượt quá 4 MiB. Thân lớn hơn sẽ nhận `413 Content Too Large` [RFC9110].

Khác với `/v1/sign`, máy khách gửi chính tài liệu chứ không gửi giá trị băm, và không gửi phần mô tả. Mọi thông tin về tài liệu hiển thị trong hộp thoại phê duyệt đều lấy từ chính tài liệu. Phần mềm hỗ trợ ký tự tính giá trị băm, hỏi người dùng, ký, rồi trả về tài liệu đã ký.

**Yêu cầu:**

```json
{
  "certId": "A1B2C3D4E5:01",
  "profile": "vn-einvoice",
  "xml": "PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4K..."
}
```

| Trường | Kiểu | Bắt buộc | Ý nghĩa |
|---|---|---|---|
| `certId` | string | có | Một giá trị `id` lấy từ `/v1/certificates`. |
| `profile` | string | có | Cấu hình (profile): loại tài liệu và cách ký. Là một trong các cấu hình dưới đây. |
| `xml` | string | có | Base64 của tài liệu, mã hóa UTF-8. Dấu thứ tự byte (BOM) ở đầu được bỏ qua. |

| Cấu hình | Tài liệu |
|---|---|
| `vn-einvoice` | Hóa đơn điện tử theo định dạng của Tổng cục Thuế [TCT-1450], do người bán ký ([Mục 6.4.1](#641-cấu-hình-vn-einvoice)). |

**Phản hồi `200`:**

```json
{
  "xml": "PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4K...",
  "certificate": "MIIE..."
}
```

| Trường | Kiểu | Ý nghĩa |
|---|---|---|
| `xml` | string | Base64 của tài liệu đã ký, mã hóa UTF-8: tài liệu như máy khách đã gửi, có chèn thêm chữ ký. Thay đổi duy nhất ngoài chữ ký là dấu thứ tự byte (BOM) ở đầu bị bỏ, và phần tử `NBan` rỗng viết dạng `<NBan/>` được viết lại thành `<NBan>…</NBan>`. |
| `certificate` | string | Chứng thư số dùng để ký, dạng DER mã hóa base64. |

**Thứ tự xử lý.** Như với `/v1/sign`, không có gì đến được hộp thoại phê duyệt hay token cho đến khi yêu cầu đã được kiểm tra: cấu trúc JSON và base64 (`bad_request`), cấu hình (`unknown_profile`), chứng thư số (`no_such_certificate`), rồi đến tài liệu (`bad_document`). Trước khi trả về tài liệu đã ký, phần mềm hỗ trợ ký PHẢI xác minh tài liệu đó: cả hai giá trị băm và giá trị chữ ký, đối chiếu với chứng thư số. Nếu xác minh thất bại, phần mềm trả về `500 internal` và không trả về tài liệu nào.

#### 6.4.1 Cấu hình `vn-einvoice`

1. **Tài liệu.** Phần tử gốc PHẢI là `HDon`, không thuộc namespace nào, và có đúng một phần tử con `DLHDon`. `DLHDon` PHẢI có thuộc tính `Id` chỉ gồm chữ cái, chữ số, `_`, `-` và `.`, và không thuộc tính `Id`, `ID`, `id` hay `xml:id` nào khác trong tài liệu được có cùng giá trị.
2. **Những gì người dùng thấy.** Phần mềm hỗ trợ ký hiển thị các giá trị đọc từ bên trong `DLHDon`: tên, ký hiệu và số hóa đơn (`TTChung/THDon`, `TTChung/KHMSHDon` cùng `TTChung/KHHDon`, `TTChung/SHDon`), người mua (`NDHDon/NMua/Ten`, hoặc `NDHDon/NMua/HVTNMHang` khi không có tên), và tổng tiền (`NDHDon/TToan/TgTTTBSo` theo đơn vị tiền tệ `TTChung/DVTTe`, mặc định là VND). Phần mềm hỗ trợ ký cảnh báo người dùng khi mã số thuế của người bán (`NDHDon/NBan/MST`) không phải là mã số thuế trong chứng thư số dùng để ký.
3. **Vị trí.** Chữ ký được đặt vào `HDon/DSCKS/NBan`, phần tử này PHẢI rỗng. Nếu `HDon` chưa có `DSCKS`, phần mềm hỗ trợ ký thêm `<DSCKS><NBan>…</NBan></DSCKS>` làm phần tử con cuối cùng của `HDon`.
4. **Chữ ký.** Một chữ ký XML [XMLDSIG] có `Id="seller"`, gồm:
   - `CanonicalizationMethod` là Canonical XML 1.0 không kèm chú thích [C14N] (`http://www.w3.org/TR/2001/REC-xml-c14n-20010315`);
   - `SignatureMethod` là `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` với khóa RSA hoặc `…#ecdsa-sha256` với khóa P-256 [RFC6931]. `SignatureValue` của ECDSA là `r ‖ s`, đúng như [XMLDSIG] quy định;
   - một `Reference` có `URI="#"` nối với giá trị `Id` của `DLHDon`, phép biến đổi enveloped-signature và SHA-256 (`http://www.w3.org/2001/04/xmlenc#sha256`);
   - một `Reference` có `URI="#SigningTime"` và SHA-256, trỏ đến một `Object` có `Id="SigningTime"` chứa `SignatureProperties/SignatureProperty` với `Target="#seller"` và một phần tử `SigningTime`: thời điểm phần mềm hỗ trợ ký nhận yêu cầu, theo giờ Việt Nam (UTC+07:00), viết dạng `YYYY-MM-DDThh:mm:ss`;
   - `KeyInfo/X509Data` gồm `X509SubjectName` (chủ thể của chứng thư dưới dạng chuỗi [RFC4514]) và `X509Certificate`.

   Các giá trị băm được tính khi chữ ký đã nằm đúng vị trí, để các khai báo namespace kế thừa từ tài liệu được chuẩn hóa đúng như phía xác minh sẽ thấy.
5. **Từ chối.** Phần mềm hỗ trợ ký PHẢI trả lời `400 bad_document`, trước khi hiển thị bất cứ thứ gì, khi tài liệu:
   - không phải XML UTF-8 đúng cú pháp, có khai báo kiểu tài liệu (DTD và entity không bao giờ được xử lý), hoặc có khai báo XML ghi phiên bản khác `1.0` hay mã hóa khác `UTF-8`. Phía xác minh giải mã theo mã hóa được khai báo, nên một khai báo khác sẽ khiến họ thấy văn bản khác với phần mềm hỗ trợ ký;
   - lồng phần tử sâu quá 64 cấp, có phần tử mang quá 64 thuộc tính (kể cả khai báo namespace), có quá 16 khai báo namespace hiệu lực trên một phần tử, hoặc dùng URI namespace không tuyệt đối. Các giới hạn này vượt xa hóa đơn thật và giúp việc đọc tài liệu luôn nhẹ;
   - không đáp ứng mục 1 và 3, hoặc `NBan` đã có nội dung;
   - có hơn một phần tử cùng tên cục bộ trên đường dẫn đến bất kỳ giá trị nào được hiển thị, hoặc có phần tử, chú thích hay chỉ thị xử lý nằm bên trong một giá trị như vậy;
   - có, ở bất kỳ đâu bên trong `DLHDon`, một phần tử mang tên cục bộ mà phần mềm hỗ trợ ký đọc (`TTChung`, `NDHDon`, `THDon`, `KHMSHDon`, `KHHDon`, `SHDon`, `DVTTe`, `NBan`, `NMua`, `TToan`, `TgTTTBSo`, `HVTNMHang`, cùng `Ten` và `MST` vốn thuộc `NBan` và `NMua`) nằm ngoài vị trí của nó ở mục 2, hoặc một phần tử tên `HDon`, `DLHDon` hay `DSCKS`. Nếu không, một chương trình tìm theo tên thay vì theo đường dẫn có thể hiển thị phần tử mồi đó, vốn cũng được chữ ký bao phủ;
   - có giá trị được hiển thị chứa ký tự điều khiển, ký tự mặc định bị bỏ qua khi hiển thị (như ký tự độ rộng bằng 0 hoặc ký tự điều khiển hướng chữ), hoặc ký tự khác ngoài chữ cái, chữ số, dấu kết hợp, ký tự ASCII in được và các dấu câu thông dụng;
   - có tổng tiền không phải số thập phân thuần, mã số thuế người bán không phải dãy chữ số kèm `-` và số chi nhánh (không bắt buộc), hoặc đơn vị tiền tệ không phải ba chữ cái in hoa;
   - đã dùng các giá trị `Id` là `seller` hoặc `SigningTime` (dưới dạng `Id`, `ID`, `id` hay `xml:id`);
   - có thuộc tính `xml:` trên `HDon`, `DSCKS` hoặc `NBan`. Các bản triển khai Canonical XML 1.0 xử lý việc kế thừa những thuộc tính này khác nhau, nên chữ ký nằm dưới chúng có thể không xác minh được ở mọi nơi.

### 6.5 `POST /v1/sign/pdf`

Yêu cầu người dùng phê duyệt một chữ ký số trên toàn bộ một tệp PDF, do chính phần mềm hỗ trợ ký đọc. Cần có nguồn gốc được phép. Tệp KHÔNG ĐƯỢC vượt quá 16 MiB sau khi giải mã, và thân yêu cầu KHÔNG ĐƯỢC vượt quá 22 MiB. Thân lớn hơn sẽ nhận `413 Content Too Large` [RFC9110].

Giống `/v1/sign/xml`, máy khách gửi chính tài liệu chứ không gửi giá trị băm. Phần mềm hỗ trợ ký đọc tệp PDF, cho người dùng thấy những gì nó đọc được, ký, lấy dấu thời gian, tự kiểm tra kết quả rồi trả về tệp đã ký. Trang web không quyết định được gì mà hộp thoại hay khung chữ ký hiển thị, trừ tên tệp, mà hộp thoại ghi rõ là do trang web đặt.

**Yêu cầu:**

```json
{
  "certId": "A1B2C3D4E5:01",
  "pdf": "JVBERi0xLjcK...",
  "fileName": "hop-dong-12.pdf",
  "appearance": { "page": 1, "x": 360, "y": 730, "width": 200, "height": 70 },
  "timestamp": true
}
```

| Trường | Kiểu | Bắt buộc | Ý nghĩa |
|---|---|---|---|
| `certId` | string | có | Một giá trị `id` lấy từ `/v1/certificates`. |
| `pdf` | string | có | Base64 của tệp, tối đa 16 MiB sau khi giải mã. |
| `fileName` | string | không | Tên tệp, hiển thị cho người dùng là do trang web đặt. Tối đa 255 ký tự sau khi bỏ các ký tự điều khiển, và không chứa ký tự vô hình hay ký tự ghi đè chiều văn bản (các điểm mã bị bỏ qua mặc định, default-ignorable). Tên này không được đưa vào tệp PDF. |
| `appearance` | object | không | Khung chữ ký hiển thị. Không có thì chữ ký không hiển thị trên trang. |
| `timestamp` | boolean hoặc object | không | `true` (mặc định): lấy dấu thời gian từ máy chủ được chọn theo quy tắc bên dưới. `false`: không có dấu thời gian. `{ "url": "http://…" }` hoặc `{ "url": "https://…" }`: dùng máy chủ dấu thời gian này trước. |

`appearance` có các trường sau, đều là số trừ khi ghi khác:

| Trường | Ý nghĩa |
|---|---|
| `page` | Trang, đếm từ 1. |
| `x`, `y` | Góc trên bên trái của khung, tính bằng point của PDF (1/72 inch), đo **theo trang như khi xem**: gốc tọa độ là góc trên bên trái của trang nhìn thấy (CropBox, hoặc MediaBox nếu không có CropBox), sau khi áp dụng `/Rotate`, x sang phải và y xuống dưới. Trang web vẽ trang bằng pdf.js ở tỉ lệ 1 có thể dùng nguyên tọa độ của lớp phủ của mình. |
| `width`, `height` | Kích thước khung tính bằng point, theo trang như khi xem. Tối thiểu 120 × 36. |

Khung PHẢI nằm trong trang nhìn thấy. Phần mềm hỗ trợ ký chuyển khung sang hệ tọa độ riêng của trang, có tính đến gốc của CropBox và `/Rotate` (0, 90, 180 hoặc 270); chữ luôn đọc xuôi khi xem trang. Nội dung và bố cục của khung do phần mềm hỗ trợ ký quyết định: bên trái là dấu tích màu xanh lá; bên phải là dòng `Signature valid` in đậm, rồi đến tên người ký (`Ký bởi: …`), tổ chức nếu chứng thư số có (`Tổ chức: …`), và thời điểm ký theo đồng hồ của phần mềm kèm chênh lệch múi giờ UTC (`Ngày ký: dd/MM/yyyy HH:mm`); tất cả nằm trong một đường viền mảnh. Trang web không thay đổi được các nội dung này.

**Phản hồi `200`:**

```json
{
  "pdf": "JVBERi0xLjcK...",
  "certificate": "MIIE...",
  "timestamp": { "time": "2026-12-07T05:01:02Z", "tsa": "tsa.ca.gov.vn" }
}
```

| Trường | Kiểu | Ý nghĩa |
|---|---|---|
| `pdf` | string | Base64 của tệp đã ký. |
| `certificate` | string | Chứng thư số dùng để ký, dạng DER mã hóa base64. |
| `timestamp` | object hoặc null | `null` khi yêu cầu có `timestamp: false`. Ngược lại, `time` là thời điểm ghi trong dấu thời gian, dạng `YYYY-MM-DDTHH:MM:SSZ`, và `tsa` là tên máy chủ đã thực sự trả lời. |

**Định dạng chữ ký.** PAdES mức cơ bản [PADES]: B-B, hoặc B-T khi có dấu thời gian. Chữ ký là CMS SignedData [RFC5652] với `SubFilter` là `ETSI.CAdES.detached`, trên giá trị băm SHA-256 của `ByteRange` của tệp, ký bằng RSA PKCS#1 v1.5 hoặc ECDSA P-256 (với ECDSA là `ECDSA-Sig-Value` dạng DER, không phải `r ‖ s`). Chữ ký được thêm vào dưới dạng cập nhật gia tăng: các byte gốc không đổi và được nối thêm các đối tượng mới, nên những chữ ký đã có trong tệp vẫn còn hiệu lực. Phần mềm hỗ trợ ký chỉ thêm đối tượng và thay thế catalog, trang được đặt khung và `/Annots` của trang đó, đúng như PDF cho phép khi thêm chữ ký. Chỉ chứng thư số của người ký được nhúng vào.

**Dấu thời gian.** Phần mềm hỗ trợ ký gửi yêu cầu RFC 3161 [RFC3161] sau khi token đã ký, nghĩa là người dùng đã nhập PIN rồi. Phần mềm dùng mục đầu tiên có trong danh sách sau:

1. `url` trong yêu cầu;
2. máy chủ dấu thời gian mà người dùng đặt trong phần cài đặt của phần mềm;
3. mặc định, `http://tsa.ca.gov.vn`, rồi `http://ca.gov.vn/tsa` nếu máy chủ mặc định không kết nối được (không phân giải được tên, bị từ chối, hoặc không kết nối được trong 5 giây). Máy chủ dự phòng không được thử với bất kỳ lỗi nào khác.

Mỗi yêu cầu chỉ dùng một trong các mục trên; cơ chế dự phòng chỉ áp dụng cho máy chủ mặc định. Với mọi máy chủ:

- URL PHẢI là `http` hoặc `https`, có tên máy chủ và không chứa thông tin người dùng;
- tên máy chủ được phân giải một lần, và mọi địa chỉ PHẢI là địa chỉ công khai (không phải loopback, riêng tư, link-local, địa chỉ dùng chung, multicast, chưa xác định hoặc địa chỉ dùng cho tài liệu, kể cả IPv6 ánh xạ từ IPv4); kết nối đi tới đúng địa chỉ đã kiểm tra;
- không dùng proxy, và không đi theo chuyển hướng;
- mỗi lần thử tối đa 15 giây, và phản hồi KHÔNG ĐƯỢC vượt quá 64 KiB.

Phần mềm hỗ trợ ký kiểm tra phản hồi: trạng thái là được cấp, nonce và dấu vân tay thông điệp (message imprint) khớp, chữ ký của dấu thời gian xác minh được bằng chứng thư số mà nó mang theo, chứng thư số đó có mục đích sử dụng khóa mở rộng là đóng dấu thời gian, và thời điểm trong dấu thời gian lệch không quá 10 phút so với đồng hồ của phần mềm. Phần mềm không kiểm tra chuỗi tin cậy của máy chủ dấu thời gian; việc đó do bên xác minh làm, và hộp thoại phê duyệt nêu tên máy chủ. Nếu không lấy được dấu thời gian, phần mềm hủy chữ ký đã tạo trên token, trả về `502 timestamp_failed` và không trả tệp nào. Máy khách chấp nhận ký không kèm dấu thời gian CÓ THỂ thử lại với `timestamp: false`.

**Xử lý đồng thời.** Phần mềm hỗ trợ ký xử lý tối đa 2 yêu cầu PDF cùng lúc. Các yêu cầu khác chờ có chỗ trước khi thân của chúng được đọc.

**Thứ tự xử lý.** Như các điểm cuối ký khác, không có gì đến được hộp thoại phê duyệt hay token cho đến khi yêu cầu được kiểm tra: cấu trúc JSON, base64, `fileName`, `appearance` và `timestamp.url` (`bad_request`); chứng thư số (`no_such_certificate`); rồi tệp và khung chữ ký (`bad_document`, hoặc `bad_request` với khung). Phần mềm trả `400 bad_request` khi khung nhỏ hơn 120 × 36 point hoặc không nằm trong trang nhìn thấy, khi `timestamp.url` không phải URL `http` hoặc `https` có tên máy chủ và không chứa thông tin người dùng, khi `fileName` quá dài hoặc có ký tự vô hình, và khi tên người ký có ký tự mà phông chữ của khung không hiển thị được (trang web có thể thử lại mà không có `appearance`).

Phần mềm hỗ trợ ký PHẢI trả `400 bad_document`, trước khi hiển thị bất cứ điều gì, khi tệp:

- không bắt đầu bằng `%PDF-1.` hoặc `%PDF-2.`, không đọc được, hoặc có chuỗi bảng tham chiếu chéo (cross-reference) bị hỏng;
- bị mã hóa;
- có biểu mẫu XFA;
- đã được chứng nhận bằng chữ ký DocMDP không cho phép thay đổi hoặc chỉ cho điền biểu mẫu (`/P 1` hoặc `/P 2`), vì chữ ký mà phần mềm thêm vào sẽ là một thay đổi bị cấm; `/P 3` được chấp nhận;
- có hơn 2.000 trang hoặc 500.000 đối tượng.

**Người dùng thấy gì.** Hộp thoại phê duyệt hiển thị tên tệp (do trang web đặt), tiêu đề, số trang, dung lượng, phiên bản PDF, vị trí đặt khung (bằng lời), máy chủ dấu thời gian (ghi là mặc định khi đúng như vậy) hoặc việc không có dấu thời gian, và giá trị SHA-256 rút gọn của tệp. Trên macOS có nút mở đúng tệp đó bằng Preview. Hộp thoại cảnh báo khi tệp đã có chữ ký, những chữ ký này vẫn còn hiệu lực, hoặc khi khung đè lên một chữ ký. Nếu dấu thời gian thất bại sau khi người dùng đã phê duyệt, người dùng được báo rằng chưa có gì được ký.

**Tự kiểm tra.** Trước khi trả tệp, phần mềm hỗ trợ ký PHẢI đọc lại tệp, kiểm tra `ByteRange` bao phủ toàn bộ tệp trừ `/Contents` của chữ ký, tính lại giá trị băm, xác minh chữ ký với chứng thư số và, khi có dấu thời gian, xác minh dấu thời gian. Nếu không đạt, phần mềm trả `500 internal` và không trả tệp.

## 7. Định dạng chữ ký số

Mục này áp dụng cho `POST /v1/sign`; chữ ký do `POST /v1/sign/xml` tạo ra được mô tả tại [Mục 6.4.1](#641-cấu-hình-vn-einvoice), và chữ ký do `POST /v1/sign/pdf` tạo ra tại [Mục 6.5](#65-post-v1signpdf). Phần mềm hỗ trợ ký ký trực tiếp giá trị băm nhận được. Phần mềm không băm lại.

| `key` | Thuật toán | Nội dung `signature` |
|---|---|---|
| `RSA-<bits>` | RSASSA-PKCS1-v1_5 [RFC8017] Mục 8.2, với SHA-256. | Chữ ký số dài `<bits>/8` byte. Phần mềm hỗ trợ ký dựng cấu trúc DER `DigestInfo` cho SHA-256 (tiền tố `30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20`, tiếp theo là giá trị băm 32 byte) và ký cấu trúc đó bằng PKCS#11 `CKM_RSA_PKCS`. |
| `EC-P256` | ECDSA trên đường cong NIST P-256 [FIPS186-5], áp dụng lên giá trị băm được cung cấp (PKCS#11 `CKM_ECDSA`). | Chuỗi 64 byte ghép nối `r ‖ s`, mỗi thành phần là một số nguyên không dấu 32 byte theo thứ tự big-endian, đúng dạng mà WebCrypto [WEBCRYPTO] và IEEE 1363 sử dụng. Máy khách cần dạng ASN.1 DER `ECDSA-Sig-Value` ([RFC5480]) PHẢI tự chuyển đổi. |

Cả hai dạng đều xác minh trực tiếp được bằng WebCrypto: `RSASSA-PKCS1-v1_5` với `hash: "SHA-256"`, hoặc `ECDSA` với `namedCurve: "P-256"` và `hash: "SHA-256"`, dùng khóa công khai nhập từ `publicKey`. Lưu ý rằng WebCrypto tự băm dữ liệu được truyền vào, nên máy khách xác minh trong trình duyệt sẽ truyền các byte gốc của tài liệu, không phải giá trị băm.

## 8. Lỗi

Mọi phản hồi lỗi được liệt kê dưới đây, trừ `413`, đều có thân:

```json
{ "error": "<code>" }
```

| Mã trạng thái HTTP | `error` | Khi nào |
|---|---|---|
| 400 Bad Request | `bad_request` | Thân không phải JSON hợp lệ, hoặc thiếu một trường bắt buộc, hoặc một trường có kiểu sai. Với `/v1/sign/pdf` còn gồm: khung quá nhỏ hoặc nằm ngoài trang, `timestamp.url` không chấp nhận được, `fileName` quá dài hoặc có ký tự vô hình, hoặc tên người ký có ký tự mà phông chữ của khung không hiển thị được ([Mục 6.5](#65-post-v1signpdf)). |
| 400 Bad Request | `bad_digest` | `digestAlg` không phải `SHA-256`, hoặc `digest` không phải base64 hợp lệ hoặc không giải mã ra đúng 32 byte. |
| 400 Bad Request | `unknown_profile` | `/v1/sign/xml`: phần mềm hỗ trợ ký không hỗ trợ cấu hình `profile` được yêu cầu. |
| 400 Bad Request | `bad_document` | `/v1/sign/xml`: không thể ký tài liệu theo cấu hình đó ([Mục 6.4.1](#641-cấu-hình-vn-einvoice)). `/v1/sign/pdf`: không thể đọc hoặc ký tệp ([Mục 6.5](#65-post-v1signpdf)). |
| 403 Forbidden | `origin_not_allowed` | Xem [Mục 4.1](#41-kiểm-tra-nguồn-gốc). |
| 403 Forbidden | `denied` | Người dùng từ chối ký. |
| 403 Forbidden | `cancelled` | Yêu cầu bị bỏ dở trước khi người dùng quyết định, ví dụ vì phần mềm hỗ trợ ký đang đóng. |
| 404 Not Found | `no_such_certificate` | `certId` không khớp với chứng thư số nào trên các token đang có mặt. |
| 409 Conflict | `token_removed` | Token bị rút ra trong khoảng giữa lúc liệt kê và lúc ký, hoặc trong quá trình phê duyệt. |
| 413 Content Too Large | (không định nghĩa thân) | Thân yêu cầu vượt quá 64 KiB (`/v1/sign`), 4 MiB (`/v1/sign/xml`) hoặc 22 MiB (`/v1/sign/pdf`), hoặc tệp PDF vượt quá 16 MiB sau khi giải mã. |
| 423 Locked [RFC4918] | `pin_locked` | Mã PIN người dùng (user PIN) của token đã bị khóa. Phần mềm hỗ trợ ký PHẢI từ chối mà không thử đăng nhập, nhờ đó không tốn lượt thử nào. |
| 502 Bad Gateway | `timestamp_failed` | `/v1/sign/pdf`: không lấy được dấu thời gian. Máy chủ dấu thời gian không kết nối được, từ chối, quá thời gian chờ, trả lời không hợp lệ, hoặc nằm ở địa chỉ không công khai. Không có gì được trả về; chữ ký đã tạo trên token bị hủy. |
| 500 Internal Server Error | `internal` | Mọi lỗi khác. Phần mềm hỗ trợ ký KHÔNG ĐƯỢC đưa mã PIN hoặc bất kỳ bí mật nào khác vào bất kỳ phản hồi nào. |

Phản hồi cho các đường dẫn hoặc phương thức mà đặc tả này không định nghĩa, chẳng hạn `404 Not Found` cho đường dẫn không tồn tại hoặc `405 Method Not Allowed`, không thuộc phạm vi định nghĩa của đặc tả này và CÓ THỂ không có thân.

Lỗi sai mã PIN không bao giờ được trả về cho máy khách. Phần mềm hỗ trợ ký báo cho người dùng và hỏi lại ngay trong cùng yêu cầu đó ([Mục 9.2](#92-nhập-mã-pin)).

Máy khách PHẢI coi mọi giá trị `error` mà mình không nhận ra là thất bại. Phần mềm hỗ trợ ký CÓ THỂ bổ sung mã lỗi mới trong các bản sửa đổi phụ sau này ([Mục 10](#10-quản-lý-phiên-bản-và-phần-mở-rộng)).

## 9. Cơ chế phê duyệt

### 9.1 Mỗi lần một yêu cầu

1. Phần mềm hỗ trợ ký PHẢI hiển thị tối đa một hộp thoại phê duyệt tại một thời điểm.
2. Các yêu cầu ký đồng thời, dù từ cùng một máy khách hay từ các máy khách khác nhau, PHẢI được đưa vào hàng đợi và hiển thị theo thứ tự đến. Không yêu cầu nào được phép bị bỏ qua.
3. Một yêu cầu ký có thể phải chờ lâu trong khi người dùng đọc, tìm token hoặc nhập mã PIN. Máy khách KHÔNG NÊN đặt thời gian chờ (timeout) cho `POST /v1/sign` ngắn hơn 5 phút.
4. Nếu máy khách đóng kết nối trong khi yêu cầu của nó đang chờ, phần mềm hỗ trợ ký PHẢI rút yêu cầu đó lại, không hiển thị cho người dùng nữa, và ghi nhận yêu cầu là đã hủy.

### 9.2 Nhập mã PIN

1. Mã PIN chỉ được nhập trong cửa sổ riêng của phần mềm hỗ trợ ký. Máy khách KHÔNG ĐƯỢC gửi mã PIN, và giao thức không có trường nào dành cho mã PIN.
2. Nếu token báo mã PIN không đúng, phần mềm hỗ trợ ký PHẢI báo cho người dùng và CÓ THỂ cho người dùng thử lại ngay trong cùng yêu cầu. Phần mềm KHÔNG ĐƯỢC tự động thử lại.
3. Phần mềm hỗ trợ ký KHÔNG ĐƯỢC ghi mã PIN ra đĩa hoặc vào nhật ký (log).
4. Phần mềm hỗ trợ ký CÓ THỂ giữ mã PIN trong bộ nhớ trong một khoảng thời gian giới hạn, nếu người dùng yêu cầu. Khi làm vậy, phần mềm PHẢI xóa mã PIN khỏi bộ nhớ khi xảy ra bất kỳ sự kiện nào sau đây:
   - hết thời hạn;
   - token bị rút ra;
   - màn hình bị khóa hoặc máy tính chuyển sang chế độ ngủ;
   - phần mềm hỗ trợ ký thoát.

### 9.3 Cấp quyền ký không hỏi

1. Phần mềm hỗ trợ ký CÓ THỂ cung cấp cho người dùng tính năng cấp quyền ký không hỏi. Cấp quyền ký không hỏi cho phép một nguồn gốc ký bằng một chứng thư số mà không cần hộp thoại, trong tối đa 10 phút.
2. Cấp quyền ký không hỏi PHẢI:
   - được người dùng chủ động bật một cách rõ ràng;
   - chỉ có hiệu lực khi mã PIN của token chứa chứng thư số đó đang được giữ trong bộ nhớ theo [Mục 9.2](#92-nhập-mã-pin);
   - chấm dứt khi mã PIN đó bị xóa khỏi bộ nhớ hoặc bị thay thế.
3. Mọi chữ ký số tạo ra theo cấp quyền ký không hỏi PHẢI tạo ra một thông báo hệ thống mà người dùng nhìn thấy được.
4. Máy khách không thể biết, và KHÔNG ĐƯỢC phụ thuộc vào việc, một chữ ký số được phê duyệt qua hộp thoại hay qua cấp quyền ký không hỏi.

## 10. Quản lý phiên bản và phần mở rộng

1. Phiên bản chính của giao thức là phân đoạn đầu tiên của đường dẫn (`/v1`). Phần mềm hỗ trợ ký CÓ THỂ phục vụ đồng thời nhiều phiên bản chính.
2. Trong cùng một phiên bản chính, CÓ THỂ bổ sung endpoint mới, trường yêu cầu không bắt buộc mới, trường phản hồi mới và mã `error` mới. Các trường hiện có KHÔNG ĐƯỢC thay đổi ý nghĩa hoặc kiểu, và không được loại bỏ trường nào.
3. Endpoint riêng của nhà cung cấp KHÔNG ĐƯỢC đặt dưới `/v1/`. Các endpoint này NÊN dùng đường dẫn dạng `/x-<vendor>/...`.

## 11. Cân nhắc về bảo mật

- **Kẻ tấn công cục bộ.** Một chương trình đã chạy dưới quyền người dùng có thể giao tiếp với phần mềm hỗ trợ ký như mọi máy khách khác, và còn có thể đọc màn hình và bàn phím. Giao thức này không phòng vệ trước chương trình như vậy. Hộp thoại phê duyệt và lời nhắc nhập mã PIN bảo vệ người dùng trước các yêu cầu từ xa không mong muốn, chứ không bảo vệ trước phần mềm độc hại cục bộ.
- **Kiểm tra nguồn gốc và tấn công DNS rebinding.** Vì phần mềm hỗ trợ ký chỉ chấp nhận yêu cầu từ các nguồn gốc được phép ([Mục 4](#4-nguồn-gốc-sự-đồng-ý-và-cors)), một trang web trỏ lại (rebind) tên máy chủ của chính nó về `127.0.0.1` vẫn gửi nguồn gốc của chính nó và bị từ chối. Phần mềm hỗ trợ ký KHÔNG ĐƯỢC dựa vào header `Host` hoặc đường dẫn yêu cầu để thay cho việc kiểm tra `Origin`. Như một lớp bảo vệ thứ hai, phần mềm hỗ trợ ký NÊN từ chối bằng `403 origin_not_allowed` mọi yêu cầu có header `Host` không phải là `127.0.0.1:<port>` hoặc `localhost:<port>`.
- **Header `Origin` không phải là cơ chế xác thực.** Trình duyệt đặt giá trị `Origin` và trang web không giả mạo được, nhưng bất kỳ chương trình cục bộ nào cũng giả mạo được. Việc kiểm tra nguồn gốc bảo vệ người dùng trước các website, chứ không bảo vệ trước các chương trình trên cùng máy tính. Trên một máy tính dùng chung bởi nhiều tài khoản hệ điều hành, mọi tài khoản đều dùng chung giao diện loopback, nên một chương trình trong tài khoản khác có thể mạo danh một nguồn gốc được phép. Với các yêu cầu cần phê duyệt, việc này không đem lại lợi ích gì, vì người dùng vẫn thấy hộp thoại. Tuy nhiên, chương trình đó có thể lợi dụng một cấp quyền ký không hỏi ([Mục 9.3](#93-cấp-quyền-ký-không-hỏi)) trong thời gian quyền này còn hiệu lực. Thông báo vẫn sẽ hiện ra. Phần mềm hỗ trợ ký NÊN chỉ cung cấp cấp quyền ký không hỏi ở những nơi rủi ro này là chấp nhận được. Việc kiểm tra tài khoản hệ điều hành nào sở hữu tiến trình đang kết nối, cùng với HTTPS cục bộ có ghép cặp, đã được dự kiến để khắc phục lỗ hổng này.
- **Chiếm cổng trước (port squatting).** Bất kỳ chương trình cục bộ nào, kể cả chương trình chạy dưới một tài khoản hệ điều hành khác trên máy tính dùng chung, đều có thể lắng nghe trên `127.0.0.1:52080` trước khi phần mềm hỗ trợ ký khởi động và trả lời như thể chính nó là phần mềm hỗ trợ ký. Máy khách thử cổng này trước tiên ([Mục 3.2](#32-cổng-và-phát-hiện)), nên sẽ giao tiếp với kẻ mạo danh. Kẻ mạo danh sẽ biết người dùng ký trên những trang nào, xem được phần mô tả tài liệu và giá trị băm mà máy khách gửi, và có thể trả về kết quả sai. Phiên bản 1 không cho máy khách cách nào để xác thực phần mềm hỗ trợ ký, và máy khách cũng như người dùng cần biết điều này. HTTPS tùy chọn ở [Mục 3.1](#31-truyền-tải) không khắc phục được: chương trình chiếm cổng cũng phục vụ được TLS, và máy khách không có cách nào phân biệt nó với phần mềm hỗ trợ ký. Việc ghép cặp đã được dự kiến để khắc phục lỗ hổng này ([Phụ lục B](#phụ-lục-b-dự-kiến-cho-các-phiên-bản-sau)).
- **Thấy gì ký nấy (what you see is what you sign).** Phần mềm hỗ trợ ký chỉ thấy giá trị băm và phần mô tả do máy khách cung cấp. Một nguồn gốc độc hại nhưng đã được phép có thể mô tả một tài liệu nhưng lại gửi giá trị băm của một tài liệu khác. Đây là lý do chỉ nên cho phép một trang web khi người dùng tin tưởng trang đó, và lý do các nguồn gốc được phép cài sẵn nên ít. Với tính năng ký có nhận biết định dạng ([Mục 6.4](#64-post-v1signxml)), phần mềm hỗ trợ ký tự đọc tài liệu và hiển thị nội dung của nó, nhờ đó khắc phục lỗ hổng này cho các loại tài liệu được hỗ trợ. Máy khách NÊN dùng tính năng này khi đã có cấu hình phù hợp, và dùng `POST /v1/sign/pdf` cho tệp PDF. Với PDF vẫn còn một phần rủi ro: một tệp PDF được chế tạo có thể hiển thị khác nhau trong các trình đọc khác nhau, và các bản cập nhật gia tăng đã có sẵn trong tệp được ký nguyên như vậy.
- **Đọc tài liệu.** Phần mềm hỗ trợ ký có đọc tài liệu KHÔNG ĐƯỢC xử lý DTD hay mở rộng entity. Phần mềm NÊN từ chối tài liệu có giá trị hiển thị có thể được đọc theo nhiều cách, chẳng hạn phần tử lặp lại, phần tử mồi ở nơi khác trong phần được ký, giá trị bị chú thích chia cắt, hoặc ký tự vô hình ([Mục 6.4.1](#641-cấu-hình-vn-einvoice)), vì một chương trình khác có thể hiển thị tài liệu đó khác với phần mềm hỗ trợ ký. Phần mềm NÊN giới hạn độ sâu, độ rộng và kích thước của những gì nó đọc, vì tài liệu đến từ các trang web.
- **Máy chủ dấu thời gian.** Trang web có thể nêu tên máy chủ dấu thời gian, nên nếu không có biện pháp, phần mềm hỗ trợ ký sẽ gửi yêu cầu tới những địa chỉ do trang web chọn. Phần mềm từ chối mọi máy chủ phân giải ra địa chỉ không công khai, kết nối tới đúng địa chỉ đã kiểm tra, không đi theo chuyển hướng, không dùng proxy, và giới hạn thời gian cũng như kích thước phản hồi ([Mục 6.5](#65-post-v1signpdf)).
- **Ai viết phần mô tả.** Một trang web dùng `POST /v1/sign` có thể viết phần mô tả giống như một tài liệu do phần mềm hỗ trợ ký tự đọc. Hộp thoại phê duyệt NÊN cho biết nó đang hiển thị gì: thông tin phần mềm đọc từ tài liệu, hay phần mô tả do trang web viết mà phần mềm không thể kiểm tra.
- **Đúng 32 byte.** Việc từ chối giá trị băm có bất kỳ độ dài nào khác ngăn máy khách lợi dụng nhánh xử lý RSA để ký các cấu trúc `DigestInfo` tùy ý hoặc dữ liệu khác.
- **Chỉ loopback.** Lắng nghe trên các giao diện khác sẽ làm lộ token ra mạng cục bộ. Phần mềm hỗ trợ ký KHÔNG ĐƯỢC làm vậy, kể cả dưới dạng một tùy chọn cấu hình.
- **Không dùng wildcard trong CORS.** `Access-Control-Allow-Origin` dạng wildcard sẽ cho phép mọi website đọc danh sách chứng thư số.
- **Cạn lượt thử mã PIN.** Việc từ chối token đã bị khóa trước khi đăng nhập, và không bao giờ tự động thử lại, giúp máy khách không thể đốt hết lượt thử mã PIN của người dùng.

## 12. Cân nhắc về quyền riêng tư

Danh sách chứng thư số chứa tên, tổ chức, mã số thuế và số CCCD/CMND của người sở hữu chứng thư số. Đây là dữ liệu cá nhân. Dữ liệu này chỉ được trả về cho các nguồn gốc mà người dùng đã cho phép. Các trang web chưa được người dùng cho phép vẫn đọc được `GET /v1/status` ([Mục 4.3](#43-cors)) để tìm phần mềm hỗ trợ ký. Những trang đó chỉ nhận được phiên bản của phần mềm hỗ trợ ký. Số lượng token và chứng thư số chỉ được gửi cho các nguồn gốc được phép, vì các con số này cho bất kỳ website nào biết người dùng có đang cắm token hay không và token đó có bao nhiêu chứng thư số, giúp nhận dạng (fingerprint) và nhắm vào người dùng. Riêng phiên bản cũng đã cho biết máy có cài phần mềm hỗ trợ ký. Đó là cái giá của việc phát hiện. Phần mềm hỗ trợ ký NÊN chỉ lưu nhật ký yêu cầu trên máy tính cục bộ, và NÊN xóa bớt nhật ký cũ. Bản triển khai tham chiếu lưu giữ 90 ngày.

## 13. Cân nhắc về IANA

Tài liệu này không có yêu cầu nào đối với IANA.

## 14. Tài liệu tham khảo

### Tài liệu chuẩn tắc

- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174.
- [RFC3339] Klyne, G. and C. Newman, "Date and Time on the Internet: Timestamps", RFC 3339.
- [RFC4648] Josefsson, S., "The Base16, Base32, and Base64 Data Encodings", RFC 4648.
- [RFC4918] Dusseault, L., "HTTP Extensions for Web Distributed Authoring and Versioning (WebDAV)", RFC 4918 (mã trạng thái 423).
- [RFC5280] Cooper, D., et al., "Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile", RFC 5280.
- [RFC6454] Barth, A., "The Web Origin Concept", RFC 6454.
- [RFC8017] Moriarty, K., et al., "PKCS #1: RSA Cryptography Specifications Version 2.2", RFC 8017.
- [RFC8259] Bray, T., "The JavaScript Object Notation (JSON) Data Interchange Format", RFC 8259.
- [RFC9110] Fielding, R., et al., "HTTP Semantics", RFC 9110.
- [RFC9112] Fielding, R., et al., "HTTP/1.1", RFC 9112.
- [FETCH] WHATWG, "Fetch Standard", https://fetch.spec.whatwg.org/ (giao thức CORS).
- [FIPS180-4] NIST, "Secure Hash Standard (SHS)", FIPS 180-4.
- [FIPS186-5] NIST, "Digital Signature Standard (DSS)", FIPS 186-5.
- [PKCS11] OASIS, "PKCS #11 Specification Version 3.1".
- [XMLDSIG] W3C, "XML Signature Syntax and Processing Version 1.1", https://www.w3.org/TR/xmldsig-core1/.
- [C14N] W3C, "Canonical XML Version 1.0", https://www.w3.org/TR/2001/REC-xml-c14n-20010315.
- [RFC4514] Zeilenga, K., "Lightweight Directory Access Protocol (LDAP): String Representation of Distinguished Names", RFC 4514.
- [RFC6931] Eastlake 3rd, D., "Additional XML Security Uniform Resource Identifiers (URIs)", RFC 6931.
- [RFC3161] Adams, C., et al., "Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)", RFC 3161.
- [RFC5652] Housley, R., "Cryptographic Message Syntax (CMS)", RFC 5652.
- [PADES] ETSI, "PAdES digital signatures", ETSI EN 319 142-1.

### Tài liệu tham khảo thêm

- [RFC5480] Turner, S., et al., "Elliptic Curve Cryptography Subject Public Key Information", RFC 5480.
- [SECURE-CONTEXTS] W3C, "Secure Contexts", https://www.w3.org/TR/secure-contexts/.
- [PNA] WICG, "Private Network Access", https://wicg.github.io/private-network-access/.
- [LNA] WICG, "Local Network Access", https://wicg.github.io/local-network-access/.
- [WEBCRYPTO] W3C, "Web Cryptography Level 2", https://w3c.github.io/webcrypto/.
- [OPENAPI] OpenAPI Initiative, "OpenAPI Specification 3.1.0".
- [TCT-1450] Tổng cục Thuế, Quyết định 1450/QĐ-TCT (2021) quy định về thành phần chứa dữ liệu nghiệp vụ hóa đơn điện tử, được sửa đổi bởi Quyết định 1510/QĐ-TCT (2022).

## Phụ lục A. Máy khách mẫu

Một máy khách tối giản chạy trên trình duyệt, không dùng thư viện nào:

```js
async function findHelper() {
  for (let port = 52080; port <= 52089; port++) {
    const base = `http://127.0.0.1:${port}`;
    try {
      const r = await fetch(`${base}/v1/status`, { signal: AbortSignal.timeout(1000) });
      if (r.ok && typeof (await r.json()).version === "string") return base;
    } catch { /* try the next port */ }
  }
  throw new Error("No signing helper found");
}

const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));

async function signText(text) {
  const base = await findHelper();
  const certs = await (await fetch(`${base}/v1/certificates`)).json();
  const cert = certs[0];
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const res = await fetch(`${base}/v1/sign`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      certId: cert.id,
      digestAlg: "SHA-256",
      digest: b64(digest),
      document: { name: "note.txt", kind: "text", summary: text.slice(0, 80) },
    }),
  });
  const body = await res.json();
  if (!res.ok) throw new Error(body.error);
  return body; // { signature, certificate, publicKey }
}
```

## Phụ lục B. Dự kiến cho các phiên bản sau

Các mục dưới đây không thuộc phiên bản 1. Chúng được liệt kê để người triển khai tránh những lựa chọn có thể xung đột với chúng.

- Ghép cặp, để máy khách xác thực được phần mềm hỗ trợ ký, và cho các chương trình máy tính để bàn không gửi được header `Origin`.
- Ký có nhận biết định dạng cho thêm loại tài liệu, chẳng hạn XML-DSig cho hồ sơ khai thuế. Hóa đơn điện tử đã có tại [Mục 6.4](#64-post-v1signxml) và PDF tại [Mục 6.5](#65-post-v1signpdf).
- PAdES B-LT và B-LTA cho PDF: nhúng dữ liệu thu hồi chứng thư và dấu thời gian cho tài liệu.
- Dấu thời gian (RFC 3161) cho `POST /v1/sign/xml`. Ký PDF ([Mục 6.5](#65-post-v1signpdf)) đã tự lấy dấu thời gian, từ máy chủ nêu trong yêu cầu, máy chủ người dùng đã cấu hình, hoặc máy chủ mặc định của phần mềm, và thất bại với `timestamp_failed` nếu không lấy được. Ký XML thì chưa; máy khách cần dấu thời gian ở đó thì tự lấy.
- Thuật toán băm khác SHA-256, và loại khóa khác RSA và P-256, nếu các tổ chức cung cấp dịch vụ chứng thực chữ ký số của Việt Nam yêu cầu.
- Các bộ chuyển đổi tương thích (adapter) cho phép OVNP đáp ứng các giao thức plugin hiện có của các nhà cung cấp. Các bộ chuyển đổi này nằm bên cạnh giao thức này, không nằm bên trong nó.
