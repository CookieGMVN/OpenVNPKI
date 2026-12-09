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

Chúng tôi đọc cấu trúc tệp bằng OpenSC 0.27.1 (`opensc-explorer`), chỉ dùng SELECT, LIST FILES và READ BINARY. Không gửi PIN và không ghi gì vào token. Chúng tôi không dịch ngược hay decompile phần mềm nào của nhà cung cấp, chỉ đọc các chuỗi ký tự trong công cụ Windows để biết nhà cung cấp là ai. (Sau đó chúng tôi đã phân tích tĩnh DLL PKCS#11; xem [Module PKCS#11 của MATBAO-CA](#module-pkcs11-của-matbao-ca).) Sau đó, chủ token đã ghi lại một lần đăng nhập và một lần ký do chính trình điều khiển của CA thực hiện trên Windows (xem [bên dưới](#một-phiên-ký-cho-thấy-gì)).

## Cấu trúc tệp

```
3F00  MF  (tên DF "1PAY.SYS.DDF01")
├── 2F01  EF, 15 byte: bản sao các byte lịch sử của ATR
└── 2003  DF  (tên DF "ENTERSAFE-ESPK")
    ├── 6F01  EF, 1500 byte: bảng thư mục (xem dưới)
    ├── 2400  mscp/cmapfile          (không chọn được nếu chưa xác thực)
    ├── 2420  internal/containermap  EF, 1024 byte
    ├── 2440  tkinfdir/tokeninfo     EF, 40 byte
    ├── 2460  cardid                 EF, 16 byte
    ├── 2480  pkcs11/pubk0001        EF, 477 byte
    ├── 24A0  pkcs11/prvk0001        EF, 510 byte
    ├── 24C0  pkcs11/cert0001        EF, 1748 byte
    ├── 8000  EF nội bộ (hiển thị với kích thước 0)
    └── 9F00  EF, 2 byte: số lượt nhập PIN tối đa
```

Thẻ báo các điều kiện truy cập như sau: ở MF, DELETE và CREATE là `NONE`; ở DF 2003, DELETE là `CHV1` và CREATE là `NONE`.

Lần khảo sát đầu, chúng tôi ghi `2440`, `2460` và `9F00` là không chọn được. Điều đó sai: ngày 10/12/2026, `opensc-explorer` của OpenSC 0.27.1 đã chọn và đọc được cả ba mà không cần PIN. `tokeninfo` (2440) và `cardid` (2460) có READ và UPDATE là `NONE`; `9F00` có READ là `NONE` và UPDATE là `CHV1`. Trên token của chúng tôi, `tokeninfo` chứa nhãn `MATBAO-CA Token v1.0` và các cờ `0x0000040D`, còn `9F00` chứa `08 08`: mỗi PIN người dùng và PIN SO có 8 lượt.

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

Chủ token đã ghi lại các lệnh gửi tới thẻ trong lúc trình điều khiển PKCS#11 cho Windows của chính CA (`matbaoca_csp11_v1.dll`, 64-bit, một module gộp cả CSP lẫn PKCS#11) đăng nhập một lần và ký một lần. Công cụ ghi, [`tools/castle-capture/`](../../tools/castle-capture/), chỉ bọc hàm `SCardTransmit`. Khi làm bản ghi này chúng tôi không dịch ngược trình điều khiển; sau đó chúng tôi đã phân tích tĩnh nó, xem [Module PKCS#11 của MATBAO-CA](#module-pkcs11-của-matbao-ca).

Mọi lệnh sau bước bắt tay đều đi qua kênh secure messaging, được mã hóa và gắn MAC. Bước bắt tay giống hệt bước mà trình điều khiển `epass2003` của OpenSC thực hiện (`80 50` INITIALIZE UPDATE, rồi `84 82 03 00` xác thực hai chiều), và dùng AES với các khóa mặc định đã công khai trong mã nguồn OpenSC. Vì vậy ai ghi được lưu lượng USB cũng giải mã được toàn bộ phiên.

Không có lệnh VERIFY nào. Để gửi PIN, trình điều khiển xin một chuỗi challenge 8 byte (`84 00 00 08`) rồi trả lời bằng một cryptogram 8 byte trong lệnh EXTERNAL AUTHENTICATE với khóa số 1 (`82 01 81`). Đây cũng là cặp lệnh mà trình điều khiển `epass2003` của OpenSC dùng. Nhưng cách OpenSC biến PIN thành khóa (3DES với khóa là SHA-1 của PIN), cùng hai biến thể gần với nó, đều không tạo ra đúng cryptogram đã ghi được. Castle suy ra khóa theo cách khác; phần phân tích DLL bên dưới đã tìm ra cách đó.

Khi ký, lệnh MANAGE SECURITY ENVIRONMENT `22 41 B6` mang `80 01 82` (thuật toán) và `81 02 A0 20`, tức tham chiếu tới tệp khóa `A020`. Đó đúng là giá trị của thuộc tính riêng `0x80000100` trong `prvk0001`, nên thuộc tính này chính là tham chiếu khóa.

Tiếp theo, lệnh PERFORM SECURITY OPERATION `2A 90 80` gửi nguyên văn bản cần ký, và token trả về giá trị băm SHA-256 của nó. `2A 9E 9A` trả về một chữ ký RSA PKCS#1 v1.5 dài 256 byte, và chữ ký này khớp với chứng thư trên token.

Trình điều khiển còn gửi các lệnh GET DATA từ `CA 01 81` đến `01 86` để lấy thông tin thẻ. `01 83` trả về ATR, `01 85` trả về bảng các khe khóa. Cờ của token là `0x0008040D`, trong đó có `CKF_USER_PIN_TO_BE_CHANGED`.

Đường ký của trình điều khiển `epass2003` trong OpenSC thì khác. Nó tính RSA thô (`22 41 B8`, thuật toán `84`, `2A 80 86`), và tính tệp khóa theo công thức `0x2900 + 0x20 × chỉ số`, nên không trỏ tới `A020` được.

## Module PKCS#11 của MATBAO-CA

Ngày 10/12/2026, chúng tôi phân tích tĩnh `matbaoca_csp11_v1.dll` (PE32+ x86-64, 1.464.848 byte, SHA-256 `a093173e4b929c9818adcd01d96d6a66a8b5eefa18f994bdce7dc002ecbe2bd0`). Chúng tôi không chạy nó. Tệp xuất ba giao diện cùng lúc: CSP của CryptoAPI (`CPAcquireContext`, …), PKCS#11 (`C_Initialize`, …) và minidriver cho thẻ (`CardAcquireContext`, `GetKeyStorageInterface`), cùng vài hàm phụ `eb_*`. Tên RTTI của C++ (`CToken2003`, `CStore2003`, `CFileSystem2003`, `AuthManager2003`, `CFileCacheShm`, …) là các lớp trong bộ SDK Castle của Feitian.

Nó xác nhận cấu trúc tệp chúng tôi đã đọc từ token. Hàm mount của hệ thống tệp chọn `3F00` và `3F00/2003`, đọc `2F01` (15 byte) và `6F01` (1500 byte), và làm việc với các thư mục `mscp`, `internal`, `tkinfdir`, `pkcs11`, các tệp `cmapfile` (2400), `containermap` (2420), `tokeninfo` (2440), `cardid` (2460), cùng các tệp đối tượng `pkcs11/{cert,pubk,prvk,seck,data}NNNN`.

`tokeninfo` bắt đầu bằng nhãn 32 byte và một từ cờ 32-bit little-endian ở offset 0x20. DLL chép nhãn vào `CK_TOKEN_INFO.label`, OR các cờ vào `CK_TOKEN_INFO.flags` với `0x40d`, và báo `ulMinPinLen` là 8, `ulMaxPinLen` là 0xFF. Nhà sản xuất là `MATBAO-CA`, model là `ePass2003`; `cardid` cung cấp số sê-ri 14 byte.

Cryptogram của PIN giờ đã rõ. `AuthManager2003` xin token một challenge 8 byte, suy ra khóa 3DES 24 byte là `SHA-1(PIN)` nối với độ dài PIN dạng số 32-bit big-endian, mã hóa challenge bằng khóa đó (ECB, một khối), rồi gửi kết quả trong EXTERNAL AUTHENTICATE với tham chiếu khóa `0x401` cho PIN người dùng (`0x402` cho PIN SO). Chúng tôi kiểm tra bằng cách giả lập chính đoạn mã của DLL: các hàm SHA-1 của nó khớp với `hashlib.sha1` trên nhiều đầu vào, và hàm 3DES khớp với PyCryptodome với khóa suy ra được. Hàm `hash_data()` trong `card-epass2003.c` của OpenSC suy ra đúng khóa đó (SHA-1, rồi `REVERSE_ORDER4(datalen)`), nên bước đăng nhập chuẩn đã chạy được trên token.

DLL tự cập nhật các cờ PIN trong `tokeninfo`. Sau mỗi lần kiểm tra PIN, nó ghi lại từ cờ theo mã trạng thái của thẻ: `6983` hoặc `63C0` bật USER_PIN_LOCKED, `63C1` bật COUNT_LOW và FINAL_TRY, các `63Cx` khác bật COUNT_LOW, còn `9000` xóa cả ba. Nó chỉ ghi tệp khi các cờ thay đổi. Lệnh mở khóa PIN của nó xóa ba cờ đó và bật USER_PIN_TO_BE_CHANGED. Sau một lần kiểm tra thất bại, nó hỏi số lượt còn lại bằng GET CHALLENGE và một lệnh EXTERNAL AUTHENTICATE không kèm dữ liệu. OpenSC không bao giờ ghi các cờ này, nên chúng phản ánh lần cuối phần mềm của CA thấy.

Chức năng đổi PIN của nó gửi đúng các lệnh mà trình điều khiển `epass2003` của OpenSC gửi. Nó kiểm tra PIN cũ bằng GET CHALLENGE và EXTERNAL AUTHENTICATE, đọc tệp số lượt tối đa `9F00` (2 byte) trong DF 2003, rồi ghi khóa mới bằng `80 E5 04 01`, dữ liệu `[(max << 4) | max][khóa 24 byte]`, khóa suy ra như trên. Có hai khác biệt. OpenSC tìm `9F00` ở `3F00/5015`, nơi token Castle không có. Và OpenSC đọc `9F00` sau khi kiểm tra PIN, theo đường dẫn bắt đầu từ `3F00`, nên rời DF 2003 trong giây lát; token khi đó quên rằng PIN vừa được kiểm tra và trả lời lệnh ghi khóa bằng `6982`. DLL thì ở yên trong DF 2003 từ lúc kiểm tra tới lúc ghi. Hộp thoại PIN và bước khởi tạo token của DLL nhận PIN dài từ 8 đến 255 ký tự; hàm C_Login của nó không kiểm tra độ dài.

Khi ký, DLL dựng MANAGE SECURITY ENVIRONMENT `22 41 B6` với `80 01 <mã thuật toán> 81 02 <mã khóa>`, băm bằng PERFORM SECURITY OPERATION `2A 90 <…>`, và ký bằng `2A 9E 9A`, đúng như bản ghi cho thấy. Bảng tra khóa của nó gán khóa bí mật cho mã `0xA020` và khóa công khai cho `0x8000`, khớp với thuộc tính riêng `0x80000100`.

## Các bản Castle khác

Trình điều khiển macOS của VNPT-CA (SecureMetric, bản nhị phân universal, chỉ ký ad-hoc) hiện một khe trống với token MATBAO-CA này. Có vẻ mỗi bản Castle bị khóa với CA của nó.

Các tệp header trong bộ SDK Castle chung của Feitian định nghĩa `CKA_CONTAINER_NAME` (`0x80455053`) và `CKA_REAL_KEY_INDEX` (`0x80455054`), cùng phần mở rộng `EP_GET_PIN_INFO`. Trình điều khiển MATBAO-CA báo tên container trùng với GUID trong `CKA_ID`, và báo `CKA_REAL_KEY_INDEX` không hợp lệ (`CKR_ATTRIBUTE_TYPE_INVALID`).

## Những gì còn chưa biết

1. Mọi bản Castle có suy ra khóa đăng nhập như vậy không. DLL của MATBAO-CA thì có, và ngày 07/12/2026 một token MATBAO-CA đã chấp nhận bước kiểm tra PIN chuẩn của trình điều khiển `epass2003` trong OpenSC, vốn suy ra cùng khóa đó, ngay lần đầu. Chưa biết mọi bản Castle có như vậy không. Mỗi cryptogram sai sẽ mất một lượt thử PIN, nên tuyệt đối đừng thử đoán trên token thật.
2. Cách đưa cho token một giá trị băm đã tính ở nơi khác, thay vì gửi cả văn bản.
3. Bản Castle của các CA khác có dùng cùng cấu trúc và cùng cách suy ra khóa từ PIN hay không.
4. `containermap` có ý nghĩa gì, và `cardid` còn chứa gì. `tokeninfo` thì đã rõ: một nhãn và một từ cờ.

## OVNP dùng những điều này thế nào

1. Một trình giả lập OpenSC cho cấu trúc này, nằm ở [`adapters/opensc-castle/`](../../adapters/opensc-castle/). Nó tìm DF `ENTERSAFE-ESPK`, đọc `6F01` và các đối tượng `pkcs11/*`, rồi đưa ra các chứng thư. Đã xong.
2. Chức năng ký, chuyển từ pull request #3835. Trình giả lập thêm PIN người dùng và các khóa bí mật RSA (mã khóa lấy từ `0x80000100`), còn trình điều khiển `epass2003` gọi khóa theo tệp `0xA000 | key reference`. Việc ký dùng phép RSA thô của OpenSC, không dùng chuỗi lệnh `B6` / `82` / băm của nhà cung cấp. Đã xong: ngày 07/12/2026, một token MATBAO-CA đã đăng nhập bằng bước kiểm tra PIN chuẩn và ký được, chữ ký khớp với chứng thư.
3. Đọc `tokeninfo` để lấy nhãn của chính token, và các cờ PIN khi token có ghi. Đã xong: trình giả lập quay về "Feitian Castle" khi tệp không có hoặc không đọc được.
4. Đổi PIN người dùng. Ở chế độ MSCP của trình giả lập, trình điều khiển `epass2003` đọc số lượt tối đa từ `3F00/2003/9F00` trước khi kiểm tra PIN cũ, từ chối PIN mới ngoài khoảng 8 đến 16 ký tự trước khi bất kỳ PIN nào tới token, và báo model `ePass2003 Castle`, để OVNP biết mà cho đổi PIN trên token chống ghi này. Lần thử đầu trên token thật, ngày 10/12/2026, đọc `9F00` sau khi kiểm tra PIN và nhận `6982` ở lệnh ghi khóa; PIN cũ vẫn giữ nguyên. Sau khi chuyển bước đọc lên trước, một token MATBAO-CA đã nhận PIN mới ngay trong ngày. Phần mềm của CA có nhận PIN mới hay không thì vẫn cần kiểm tra.
5. Đề xuất đưa trình giả lập vào OpenSC, để mọi người dùng OpenSC đều có.

## Nếu bạn muốn làm lại

Chỉ dùng SELECT, LIST FILES và READ BINARY. Không bao giờ ghi, và không bao giờ gửi VERIFY hay CHANGE REFERENCE DATA.

Cẩn thận với công cụ bạn dùng: trên token chúng tôi kiểm tra, MF cho phép CREATE và DELETE mà không cần PIN, nên một công cụ bất cẩn có thể làm hỏng cấu trúc của token.

Đừng công bố dữ liệu đọc ra từ token thật. Chứng thư có tên chủ token và mã số thuế hoặc số định danh. Hãy dùng dữ liệu thử nghiệm tự tạo.
