# Bộ chuyển đổi OpenSC cho token Feitian Castle

[English](README.md) · **Tiếng Việt**

Đây là bản dịch. Nếu có khác biệt, bản tiếng Anh là bản gốc.

Trạng thái: **ký được**. Bộ chuyển đổi hiển thị chứng thư số, khóa riêng và PIN người dùng, và ký bằng khóa RSA của token. Phần ký số làm theo pull request [#3835](https://github.com/OpenSC/OpenSC/pull/3835) của OpenSC. Ngày 07/12/2026, một token MATBAO-CA đã chấp nhận cách đăng nhập PIN chuẩn ngay lần đầu và tạo ra chữ ký RSA SHA-256 được xác minh đúng với chứng thư của nó.

Một số token Feitian ePass2003 do CA Việt Nam cấp (hiện mới gặp ở MATBAO-CA) không có ứng dụng PKCS#15. Phần mềm trung gian chạy trên Windows của CA, vốn là bản gắn thương hiệu của phần mềm "Castle" của Feitian, lưu các đối tượng PKCS#11 theo cấu trúc tệp riêng. OpenSC bản gốc vẫn giao tiếp được với con chip nhưng không đọc được cấu trúc này, nên báo token là "not recognized". Cấu trúc tệp được mô tả trong [docs/research/feitian-castle-epass2003.vi.md](../../docs/research/feitian-castle-epass2003.vi.md).

Thư mục này bổ sung cho OpenSC 0.27.1 một trình giả lập PKCS#15 nhỏ dành cho cấu trúc đó, rồi dựng thành một module PKCS#11.

## Làm được gì và không làm gì

- Chỉ nhận thẻ ePass2003 (trình điều khiển `epass2003` của OpenSC) có DF `3F00/2003` mang tên DF `ENTERSAFE-ESPK`, và có EF `2003/6F01` đọc ra được bảng thư mục Castle hợp lệ. Mọi thẻ khác đều không bị động đến, và bản thân trình điều khiển `epass2003` giữ nguyên.
- Hiển thị từng chứng thư X.509 trong thư mục `pkcs11`, kèm nhãn và `CKA_ID`. OpenSC tự tạo đối tượng khóa công khai tương ứng từ chứng thư.
- Hiển thị từng khóa riêng RSA có mã khóa trên thẻ (key handle) nằm trong khoảng `0xA020` đến `0xA0FF`, với cùng `CKA_ID` như chứng thư của nó. Khóa ngoài khoảng này bị bỏ qua và ghi lại trong log, vì trình điều khiển ePass2003 chỉ truyền byte thấp của mã khóa, nên khóa đó sẽ bị hiểu thành một khóa khác.
- Tạo một PIN người dùng (từ 4 đến 16 ký tự). Nhãn token là "Feitian Castle". Số sê-ri là sê-ri của chính con chip, đọc bằng lệnh GET DATA của trình điều khiển.
- Khi liệt kê token, bộ chuyển đổi chỉ gửi các lệnh SELECT FILE, READ BINARY và GET DATA. PIN chỉ được gửi tới thẻ khi bạn đăng nhập, qua bước kiểm tra PIN chuẩn của trình điều khiển `epass2003` (GET CHALLENGE rồi EXTERNAL AUTHENTICATE).
- Không thể đọc số lượt nhập PIN còn lại khi chưa có PIN, nên con số này luôn được báo là không rõ. Vì vậy OVNP không thể cảnh báo trước khi bạn dùng đến lượt cuối. Hãy gõ PIN thật cẩn thận.
- Không đổi được PIN, và token được báo là chống ghi, nên OVNP không cho đổi PIN trên token này. Hãy dùng công cụ của nhà cung cấp chứng thư số để đổi PIN. Lệnh đổi PIN của trình điều khiển `epass2003` trong OpenSC đọc một tệp (`3F00/5015/9F00`) mà token Castle không có, nên nó thất bại sau khi kiểm tra PIN cũ và trước khi ghi bất cứ thứ gì. Kể cả khi chạy được, nó sẽ lưu PIN theo cách của OpenSC, và trình điều khiển của nhà cung cấp có thể không chấp nhận PIN đó.
- Token vẫn ở trạng thái chống ghi. Sau khi nhận token, trình điều khiển được chuyển sang "chế độ MSCP": ký bằng khóa ở tệp `0xA000 | key reference`, và từ chối xóa thẻ hay ghi khóa. Các thay đổi này trong trình điều khiển lấy từ pull request #3835 của Manoel Neto.
- Mọi dữ liệu đọc từ token đều bị coi là không đáng tin. Độ dài nào cũng được kiểm tra, đối tượng nào sai định dạng sẽ bị bỏ qua và ghi lại trong log.

Việc ký dùng phép toán RSA thô của thẻ: OpenSC băm và đệm dữ liệu trên máy tính, còn thẻ chỉ áp khóa riêng.

## Dựng module

Trên macOS có Homebrew:

```sh
brew install autoconf automake libtool pkgconf openssl@3 cmocka
bash adapters/opensc-castle/build.sh          # thêm --clean để dựng lại từ đầu
```

Script này sẽ:

1. tải mã OpenSC bản 0.27.1 về `target/opensc-castle/src` và kiểm tra đúng commit,
2. áp dụng `opensc-0.27.1-castle.patch` (các tệp build và danh sách trình giả lập), rồi chép các tệp nguồn mới từ `src/` vào,
3. cấu hình và dựng OpenSC, sau đó chạy kiểm thử đơn vị của trình giả lập (`src/tests/unittests/ftcastle.c`),
4. chép module ra **`target/opensc-castle/out/opensc-castle-pkcs11.so`**.

Thư mục `target/` không được đưa vào git. Không có gì được cài vào hệ thống.

Module có sẵn bản libopensc riêng, liên kết tĩnh bên trong, và không đọc tệp `opensc.conf` của hệ thống. Vì vậy nó chạy được cùng tiến trình với module `/opt/homebrew/lib/opensc-pkcs11.so` của Homebrew, module mà OVNP cũng nạp. Script dùng `otool -L` để kiểm tra rằng module không liên kết tới thư viện động libopensc nào.

## Dùng trong OVNP

1. Dựng module như trên.
2. Trong OVNP, mở **Cài đặt → Trình điều khiển → Thêm thư viện của nhà cung cấp…** rồi chọn `target/opensc-castle/out/opensc-castle-pkcs11.so`. Nếu muốn sửa tệp cài đặt, hãy thêm đường dẫn đầy đủ vào `custom_modules`.
3. Cắm token. Trang **Token** sẽ hiện token "Feitian Castle" cùng chứng thư số của nó.

## Thử mà không cần OVNP

Các lệnh dưới đây chỉ đọc từ token, không lệnh nào gửi PIN.

```sh
M=target/opensc-castle/out/opensc-castle-pkcs11.so
pkcs11-tool --module "$M" -L     # token chống ghi, không rõ số lượt nhập PIN còn lại
pkcs11-tool --module "$M" -O     # chứng thư và khóa công khai; khóa riêng chỉ hiện khi đã đăng nhập
target/opensc-castle/src/src/tools/pkcs15-tool -D   # PIN, khóa riêng và chứng thư
```

Không bao giờ dùng tùy chọn ghi hoặc khởi tạo nào với token Castle. Đừng đăng nhập bằng một PIN mà bạn không chắc: mỗi lần sai sẽ mất một trong số ít lượt thử của token, và bộ chuyển đổi không thể cho bạn biết còn bao nhiêu lượt.

## Các tệp

| Tệp | Nội dung |
|---|---|
| `src/libopensc/pkcs15-ftcastle.c` | trình giả lập: nhận diện thẻ, đọc tệp, thêm PIN, chứng thư và khóa riêng |
| `src/libopensc/ftcastle-parse.c`, `.h` | bộ phân tích thuần cho bảng thư mục và tệp đối tượng (không truy cập thẻ) |
| `src/tests/unittests/ftcastle.c` | kiểm thử đơn vị cmocka cho bộ phân tích |
| `src/tests/unittests/ftcastle-fixture.h` | chứng thư tự ký dùng để kiểm thử, với chủ thể bịa ra |
| `opensc-0.27.1-castle.patch` | đưa các tệp vào hệ thống build của OpenSC, thêm trình giả lập vào danh sách có sẵn, và thêm chế độ MSCP cho trình điều khiển `epass2003` (từ PR #3835) |
| `build.sh` | quy trình dựng có thể lặp lại như mô tả ở trên |

## Giấy phép

Khác với phần còn lại của OVNP (giấy phép MIT), **toàn bộ thư mục `adapters/opensc-castle/` dùng giấy phép GNU Lesser General Public License phiên bản 2.1 trở lên (LGPL-2.1-or-later)**, giống OpenSC. Mục đích là để có thể đóng góp ngược lại cho dự án OpenSC.

Chế độ MSCP trong `card-epass2003.c` và `cardctl.h`, cùng các thiết lập PIN và khóa riêng trong trình giả lập, được lấy từ [pull request #3835 của OpenSC](https://github.com/OpenSC/OpenSC/pull/3835) do Manoel Neto viết, theo cùng giấy phép.
