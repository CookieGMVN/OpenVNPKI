# Token Feitian ePass2003 dùng cấu trúc Castle

[English](feitian-castle-epass2003.md)

Đây là bản dịch. Nếu có chỗ khác nhau, [bản tiếng Anh](feitian-castle-epass2003.md) là bản gốc.

Ghi chú nghiên cứu, ngày 07/12/2026. Đây là những gì chúng tôi quan sát được trên một token, không phải đặc tả của Feitian hay của CA nào.

## Vấn đề

Nhiều CA ở Việt Nam cấp token USB Feitian ePass2003. Trên macOS, OpenSC nhận ra con chip nhưng không đọc được dữ liệu bên trong:

```
$ opensc-tool -n
epass2003
$ pkcs11-tool --module /opt/homebrew/lib/opensc-pkcs11.so -L
Slot 0 (0x0): FT ePass2003Auto
  (token not recognized)
$ pkcs15-tool --dump
PKCS#15 binding failed: Unsupported card
```

Trình điều khiển thẻ `epass2003` của OpenSC không có vấn đề gì. Cái hỏng là lớp PKCS#15, vì trên token không có ứng dụng PKCS#15 nào: `3F00/5015` và `3F00/5031` đều trả về "File not found". Phần mềm trung gian của CA đọc token theo một cấu trúc tệp khác. Nếu OpenSC hiểu được cấu trúc đó, OVNP và mọi người dùng OpenSC khác đều đọc được loại token này mà không cần trình điều khiển của nhà cung cấp.

## Token và phần mềm của nhà cung cấp

- Token: Feitian ePass2003 (tên đầu đọc `FT ePass2003Auto`), do MATBAO-CA cấp.
- ATR: `3b:9f:95:81:31:fe:9f:00:66:46:53:05:10:52:39:71:df:00:00:84:00:00:fc`
- Phần mềm cho Windows: "MATBAO-CA Token Manager v1.0" và một công cụ đăng ký chứng thư, cả hai do Công ty Cổ phần Công nghệ và Dịch vụ Mobile-ID ký.

Một đường dẫn mã nguồn còn sót lại trong công cụ, `…\castle\project_branches\ePass2003_Mobile-ID_MATBAO-CA_…`, cho thấy đây là bản phần mềm trung gian Castle của Feitian được gắn thương hiệu CA. Bản thân module PKCS#11, "MATBAO-CA PKCS#11 Module v1.0", là một tệp DLL riêng cho Windows mà chúng tôi chưa thấy.

Các CA khác dùng phần mềm trung gian dựa trên Castle nhiều khả năng cũng dùng cấu trúc này, nhưng chúng tôi chưa kiểm tra trên token của họ.

## Chúng tôi đã xem bằng cách nào

Chúng tôi đọc cấu trúc tệp bằng OpenSC 0.27.1 (`opensc-explorer`), chỉ dùng SELECT, LIST FILES và READ BINARY. Không gửi PIN và không ghi gì vào token. Chúng tôi không dịch ngược hay decompile phần mềm nào của nhà cung cấp, chỉ đọc các chuỗi ký tự trong công cụ Windows để biết nhà cung cấp là ai. Sau đó, chủ token đã ghi lại một lần đăng nhập và một lần ký do chính trình điều khiển của CA thực hiện trên Windows (xem [bên dưới](#một-phiên-ký-cho-thấy-gì)).

## Cấu trúc tệp

```
3F00  MF  (tên DF "1PAY.SYS.DDF01")
├── 2F01  EF, 15 byte: bản sao các byte lịch sử của ATR
└── 2003  DF  (tên DF "ENTERSAFE-ESPK")
    ├── 6F01  EF, 1500 byte: bảng thư mục (xem dưới)
    ├── 2400  mscp/cmapfile          (không chọn được nếu chưa xác thực)
    ├── 2420  internal/containermap  EF, 1024 byte
    ├── 2440  tkinfdir/tokeninfo     (không chọn được)
    ├── 2460  cardid                 (không chọn được)
    ├── 2480  pkcs11/pubk0001        EF, 477 byte
    ├── 24A0  pkcs11/prvk0001        EF, 510 byte
    ├── 24C0  pkcs11/cert0001        EF, 1748 byte
    ├── 8000  EF nội bộ (hiển thị với kích thước 0)
    └── 9F00  (không chọn được)
```

Thẻ báo các điều kiện truy cập như sau: ở MF, DELETE và CREATE là `NONE`; ở DF 2003, DELETE là `CHV1` và CREATE là `NONE`.

### Bảng thư mục (EF 6F01)

Bảng gồm các mục 30 byte nối tiếp nhau:

| Vị trí | Độ dài | Ý nghĩa |
|---|---|---|
| 0 | 2 | Mã tệp (little-endian). `FF FF` đánh dấu mục thư mục. |
| 2 | 10 | Tên thư mục, ASCII, đệm số 0. Với mục thư mục, đây là tên của chính thư mục đó. |
| 12 | 12 | Tên tệp, ASCII, đệm số 0. Để trống với mục thư mục. |
| 24 | 1 | Đến nay luôn là `00` |
| 25 | 1 | Loại hoặc cờ: `D0` với hầu hết các tệp, `DB` với tokeninfo, `93` với cardid |
| 26 | 2 | Kích thước cấp phát (little-endian) |
| 28 | 2 | Kích thước đang dùng (little-endian) |

Trên token của chúng tôi, bảng liệt kê các thư mục `mscp`, `pkcs11`, `internal` và `tkinfdir`, rồi đến `mscp/cmapfile` (2400), `internal/containermap` (2420), `tkinfdir/tokeninfo` (2440), `cardid` (2460), `pkcs11/pubk0001` (2480), `pkcs11/prvk0001` (24A0) và `pkcs11/cert0001` (24C0). Kích thước ghi trong bảng khớp với kích thước EF mà thẻ báo.

Thư mục `mscp` và các tên `cmapfile`, `containermap` lấy từ hệ thống tệp minidriver thẻ thông minh của Microsoft. Thư mục `pkcs11` chứa các đối tượng PKCS#11.

### Các tệp đối tượng PKCS#11 (pkcs11/*)

Mỗi tệp đối tượng là một danh sách thuộc tính PKCS#11:

```
lặp lại:
  type    u32 little-endian   (giá trị CKA_*)
  length  u32 little-endian
  value   <length> byte
```

Tệp kết thúc ở thuộc tính cuối cùng; phần phía sau chỉ là phần đệm. Giá trị boolean dài 1 byte, còn giá trị CK_ULONG dài 4 byte, little-endian.

| Tệp | CKA_CLASS | Các thuộc tính quan sát được |
|---|---|---|
| `cert0001` | 1 (chứng thư) | TOKEN, PRIVATE=0, LABEL (UTF-8), VALUE (chứng thư X.509 dạng DER), CERTIFICATE_TYPE=X.509, ISSUER, SERIAL_NUMBER, TRUSTED, CERTIFICATE_CATEGORY, SUBJECT, ID, MODIFIABLE |
| `pubk0001` | 2 (khóa công khai) | KEY_TYPE=RSA, ID, ENCRYPT, WRAP, VERIFY, VERIFY_RECOVER, MODULUS (256 byte), MODULUS_BITS=2048, PUBLIC_EXPONENT=65537 |
| `prvk0001` | 3 (khóa bí mật) | PRIVATE=1, KEY_TYPE=RSA, ID, SENSITIVE=1, DECRYPT, UNWRAP, SIGN, SIGN_RECOVER, MODULUS, PUBLIC_EXPONENT, EXTRACTABLE=0, NEVER_EXTRACTABLE=1, ALWAYS_SENSITIVE=1 |

Ba đối tượng dùng chung một CKA_ID, là một GUID dạng ASCII dài 38 byte có dấu ngoặc nhọn. Tên là vậy nhưng tệp khóa bí mật không chứa dữ liệu khóa bí mật nào. Bản thân khóa vẫn nằm trong chip.

Cả ba tệp đều có thêm hai thuộc tính `0x171` và `0x172` (mỗi thuộc tính 1 byte) và một thuộc tính riêng của nhà cung cấp là `0x80000100` (4 byte). Trong `pubk0001`, thuộc tính này là `0x00008000`, khớp với EF nội bộ `8000`; trong `prvk0001` là `0x0000A020`. Chỉ nhìn danh sách tệp thì chúng trông như tham chiếu tới khóa nằm trong chip, nhưng chúng tôi chưa xác nhận được. Bản ghi phiên ký ở dưới đã xác nhận điều này với khóa bí mật. Khóa bí mật còn có thêm `0x202` và `0x210` (mỗi thuộc tính 1 byte).

Chứng thư, khóa công khai và phần mô tả khóa bí mật đều đọc được mà không cần PIN.

## Một phiên ký cho thấy gì

Chủ token đã ghi lại các lệnh gửi tới thẻ trong lúc trình điều khiển PKCS#11 cho Windows của chính CA (`matbaoca_csp11_v1.dll`, 64-bit, một module gộp cả CSP lẫn PKCS#11) đăng nhập một lần và ký một lần. Công cụ ghi, [`tools/castle-capture/`](../../tools/castle-capture/), chỉ bọc hàm `SCardTransmit`. Chúng tôi không dịch ngược trình điều khiển.

Mọi lệnh sau bước bắt tay đều đi qua kênh secure messaging, được mã hóa và gắn MAC. Bước bắt tay giống hệt bước mà trình điều khiển `epass2003` của OpenSC thực hiện (`80 50` INITIALIZE UPDATE, rồi `84 82 03 00` xác thực hai chiều), và dùng AES với các khóa mặc định đã công khai trong mã nguồn OpenSC. Vì vậy ai ghi được lưu lượng USB cũng giải mã được toàn bộ phiên.

Không có lệnh VERIFY nào. Để gửi PIN, trình điều khiển xin một chuỗi challenge 8 byte (`84 00 00 08`) rồi trả lời bằng một cryptogram 8 byte trong lệnh EXTERNAL AUTHENTICATE với khóa số 1 (`82 01 81`). Đây cũng là cặp lệnh mà trình điều khiển `epass2003` của OpenSC dùng. Nhưng cách OpenSC biến PIN thành khóa (3DES với khóa là SHA-1 của PIN), cùng hai biến thể gần với nó, đều không tạo ra đúng cryptogram đã ghi được. Castle suy ra khóa theo cách khác, và chúng tôi vẫn chưa biết là cách nào.

Khi ký, lệnh MANAGE SECURITY ENVIRONMENT `22 41 B6` mang `80 01 82` (thuật toán) và `81 02 A0 20`, tức tham chiếu tới tệp khóa `A020`. Đó đúng là giá trị của thuộc tính riêng `0x80000100` trong `prvk0001`, nên thuộc tính này chính là tham chiếu khóa.

Tiếp theo, lệnh PERFORM SECURITY OPERATION `2A 90 80` gửi nguyên văn bản cần ký, và token trả về giá trị băm SHA-256 của nó. `2A 9E 9A` trả về một chữ ký RSA PKCS#1 v1.5 dài 256 byte, và chữ ký này khớp với chứng thư trên token.

Trình điều khiển còn gửi các lệnh GET DATA từ `CA 01 81` đến `01 86` để lấy thông tin thẻ. `01 83` trả về ATR, `01 85` trả về bảng các khe khóa. Cờ của token là `0x0008040D`, trong đó có `CKF_USER_PIN_TO_BE_CHANGED`.

Đường ký của trình điều khiển `epass2003` trong OpenSC thì khác. Nó tính RSA thô (`22 41 B8`, thuật toán `84`, `2A 80 86`), và tính tệp khóa theo công thức `0x2900 + 0x20 × chỉ số`, nên không trỏ tới `A020` được.

## Các bản Castle khác

Trình điều khiển macOS của VNPT-CA (SecureMetric, bản nhị phân universal, chỉ ký ad-hoc) hiện một khe trống với token MATBAO-CA này. Có vẻ mỗi bản Castle bị khóa với CA của nó.

Các tệp header trong bộ SDK Castle chung của Feitian định nghĩa `CKA_CONTAINER_NAME` (`0x80455053`) và `CKA_REAL_KEY_INDEX` (`0x80455054`), cùng phần mở rộng `EP_GET_PIN_INFO`. Trình điều khiển MATBAO-CA báo tên container trùng với GUID trong `CKA_ID`, và báo `CKA_REAL_KEY_INDEX` không hợp lệ (`CKR_ATTRIBUTE_TYPE_INVALID`).

## Những gì còn chưa biết

1. Castle suy ra khóa đăng nhập từ PIN như thế nào. Bản ghi không khớp với cách nào chúng tôi biết. Pull request [#3835](https://github.com/OpenSC/OpenSC/pull/3835) của OpenSC cho biết một token ePass2003 có cấu trúc Castle chấp nhận bước kiểm tra PIN chuẩn của trình điều khiển `epass2003` trong OpenSC, nên có thể chúng tôi không cần đến cách của nhà cung cấp. Ngày 07/12/2026, một token MATBAO-CA đã chấp nhận cách này ngay lần đầu. Chưa biết mọi bản Castle có như vậy không. Mỗi cryptogram sai sẽ mất một lượt thử PIN, nên tuyệt đối đừng thử đoán trên token thật.
2. Cách đưa cho token một giá trị băm đã tính ở nơi khác, thay vì gửi cả văn bản.
3. Bản Castle của các CA khác có dùng cùng cấu trúc và cùng cách suy ra khóa từ PIN hay không.
4. `tokeninfo`, `cardid` và `containermap` có ý nghĩa gì.

## OVNP dùng những điều này thế nào

1. Một trình giả lập OpenSC cho cấu trúc này, nằm ở [`adapters/opensc-castle/`](../../adapters/opensc-castle/). Nó tìm DF `ENTERSAFE-ESPK`, đọc `6F01` và các đối tượng `pkcs11/*`, rồi đưa ra các chứng thư. Đã xong.
2. Chức năng ký, chuyển từ pull request #3835. Trình giả lập thêm PIN người dùng và các khóa bí mật RSA (mã khóa lấy từ `0x80000100`), còn trình điều khiển `epass2003` gọi khóa theo tệp `0xA000 | key reference`. Việc ký dùng phép RSA thô của OpenSC, không dùng chuỗi lệnh `B6` / `82` / băm của nhà cung cấp. Đã xong: ngày 07/12/2026, một token MATBAO-CA đã đăng nhập bằng bước kiểm tra PIN chuẩn và ký được, chữ ký khớp với chứng thư.
3. Đề xuất đưa trình giả lập vào OpenSC, để mọi người dùng OpenSC đều có.

## Nếu bạn muốn làm lại

Chỉ dùng SELECT, LIST FILES và READ BINARY. Không bao giờ ghi, và không bao giờ gửi VERIFY hay CHANGE REFERENCE DATA.

Cẩn thận với công cụ bạn dùng: trên token chúng tôi kiểm tra, MF cho phép CREATE và DELETE mà không cần PIN, nên một công cụ bất cẩn có thể làm hỏng cấu trúc của token.

Đừng công bố dữ liệu đọc ra từ token thật. Chứng thư có tên chủ token và mã số thuế hoặc số định danh. Hãy dùng dữ liệu thử nghiệm tự tạo.
