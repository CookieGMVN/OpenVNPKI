# Bộ chuyển đổi OpenSC cho token Feitian Castle (chỉ đọc)

[English](README.md) · **Tiếng Việt**

Đây là bản dịch. Nếu có khác biệt, bản tiếng Anh là bản gốc.

Trạng thái: **chỉ đọc**. Bộ chuyển đổi hiển thị được chứng thư số trên token nhưng chưa ký được.

Một số token Feitian ePass2003 do CA Việt Nam cấp (hiện mới gặp ở MATBAO-CA) không có ứng dụng PKCS#15. Phần mềm trung gian chạy trên Windows của CA, vốn là bản gắn thương hiệu của phần mềm "Castle" của Feitian, lưu các đối tượng PKCS#11 theo cấu trúc tệp riêng. OpenSC bản gốc vẫn giao tiếp được với con chip nhưng không đọc được cấu trúc này, nên báo token là "not recognized". Cấu trúc tệp được mô tả trong [docs/research/feitian-castle-epass2003.vi.md](../../docs/research/feitian-castle-epass2003.vi.md).

Thư mục này bổ sung cho OpenSC 0.27.1 một trình giả lập PKCS#15 nhỏ dành cho cấu trúc đó, rồi dựng thành một module PKCS#11.

## Làm được gì và không làm gì

- Chỉ nhận thẻ ePass2003 (trình điều khiển `epass2003` của OpenSC) có DF `3F00/2003` mang tên DF `ENTERSAFE-ESPK`, và có EF `2003/6F01` đọc ra được bảng thư mục Castle hợp lệ. Mọi thẻ khác đều không bị động đến, và bản thân trình điều khiển `epass2003` giữ nguyên.
- Hiển thị từng chứng thư X.509 trong thư mục `pkcs11`, kèm nhãn và `CKA_ID`. OpenSC tự tạo đối tượng khóa công khai tương ứng từ chứng thư.
- **Không tạo đối tượng PIN, cũng không tạo đối tượng khóa riêng.** Token tự báo là chống ghi và không có PIN người dùng (cờ `CKF_USER_PIN_INITIALIZED` không bật). Nhãn token là "Feitian Castle (read-only)". Số sê-ri là sê-ri của chính con chip, đọc bằng lệnh GET DATA của trình điều khiển.
- Bộ chuyển đổi chỉ gửi tới token các lệnh SELECT FILE, READ BINARY và GET DATA. Không bao giờ gửi VERIFY hay bất kỳ lệnh ghi nào. Hiện chưa rõ phần mềm Castle đưa PIN cho con chip theo cách nào, mà mỗi lần đoán sai lại mất một trong số ít lượt thử của token. Việc ký số phải đợi đến khi làm rõ điều đó.
- Mọi dữ liệu đọc từ token đều bị coi là không đáng tin. Độ dài nào cũng được kiểm tra, đối tượng nào sai định dạng sẽ bị bỏ qua và ghi lại trong log.

Nếu bạn chọn một chứng thư loại này để ký trong OVNP, OVNP sẽ từ chối ngay trước khi mở phiên làm việc với token, vì token không có PIN người dùng. PIN của bạn không bao giờ đến được token. Trang web nhận mã lỗi `internal`.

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
3. Cắm token. Trang **Token** sẽ hiện token "Feitian Castle (read-only)" cùng chứng thư số của nó.

## Thử mà không cần OVNP

Các lệnh dưới đây chỉ đọc từ token, không lệnh nào hỏi PIN.

```sh
M=target/opensc-castle/out/opensc-castle-pkcs11.so
pkcs11-tool --module "$M" -L     # token chỉ đọc, không cần đăng nhập
pkcs11-tool --module "$M" -O     # một chứng thư và khóa công khai của nó, không có khóa riêng
target/opensc-castle/src/src/tools/pkcs15-tool -D   # không có đối tượng PIN
```

Đừng dùng `--login`, `--pin` hay bất kỳ tùy chọn ghi hoặc khởi tạo nào với token Castle.

## Các tệp

| Tệp | Nội dung |
|---|---|
| `src/libopensc/pkcs15-ftcastle.c` | trình giả lập: nhận diện thẻ, đọc tệp, thêm chứng thư |
| `src/libopensc/ftcastle-parse.c`, `.h` | bộ phân tích thuần cho bảng thư mục và tệp đối tượng (không truy cập thẻ) |
| `src/tests/unittests/ftcastle.c` | kiểm thử đơn vị cmocka cho bộ phân tích |
| `src/tests/unittests/ftcastle-fixture.h` | chứng thư tự ký dùng để kiểm thử, với chủ thể bịa ra |
| `opensc-0.27.1-castle.patch` | đưa các tệp vào hệ thống build của OpenSC và thêm trình giả lập vào danh sách có sẵn |
| `build.sh` | quy trình dựng có thể lặp lại như mô tả ở trên |

## Giấy phép

Khác với phần còn lại của OVNP (giấy phép MIT), **toàn bộ thư mục `adapters/opensc-castle/` dùng giấy phép GNU Lesser General Public License phiên bản 2.1 trở lên (LGPL-2.1-or-later)**, giống OpenSC. Mục đích là để có thể đóng góp ngược lại cho dự án OpenSC.
