# Bộ chuyển đổi OpenSC cho token Feitian Castle

[English](README.md)

Đây là bản dịch. Nếu có chỗ khác nhau, [bản tiếng Anh](README.md) là bản gốc.

Một số token Feitian ePass2003 do CA Việt Nam cấp không có ứng dụng PKCS#15. Đến giờ chúng tôi mới gặp trường hợp này ở token của MATBAO-CA. Phần mềm trung gian chạy trên Windows của CA, thực chất là phần mềm "Castle" của Feitian được gắn thương hiệu CA, lưu các đối tượng PKCS#11 theo cấu trúc tệp riêng. OpenSC bản gốc vẫn nói chuyện được với con chip nhưng không đọc được cấu trúc này, nên báo token là "not recognized". Cấu trúc tệp được ghi lại trong [docs/research/feitian-castle-epass2003.vi.md](../../docs/research/feitian-castle-epass2003.vi.md).

Thư mục này thêm vào OpenSC 0.27.1 một trình giả lập PKCS#15 nhỏ cho cấu trúc đó, rồi dựng thành một module PKCS#11. Nó đã chạy được: bạn thấy chứng thư số, khóa riêng và PIN người dùng, và nó ký bằng khóa RSA của token. Phần ký làm theo pull request [#3835](https://github.com/OpenSC/OpenSC/pull/3835) của OpenSC. Ngày 07/12/2026, một token MATBAO-CA đã nhận cách đăng nhập PIN chuẩn ngay lần đầu và tạo ra chữ ký RSA SHA-256 khớp với chứng thư của nó.

## Làm được gì, không làm gì

Trình giả lập chỉ nhận thẻ ePass2003 (trình điều khiển `epass2003` của OpenSC) có DF `3F00/2003` mang tên DF `ENTERSAFE-ESPK`, và có EF `2003/6F01` đọc ra được một bảng thư mục Castle. Mọi thẻ khác đều không bị động đến. Những thay đổi trong trình điều khiển nói ở dưới chỉ bật lên sau khi trình giả lập đã nhận thẻ, nên với các thẻ khác, trình điều khiển `epass2003` chạy y như trước.

Với thẻ đã nhận, nó hiển thị:

- từng chứng thư X.509 trong thư mục `pkcs11`, kèm nhãn và `CKA_ID`. OpenSC tự tạo đối tượng khóa công khai tương ứng từ chứng thư.
- từng khóa riêng RSA có mã khóa trên thẻ (key handle) nằm trong khoảng `0xA020` đến `0xA0FF`, với cùng `CKA_ID` như chứng thư của nó.
- một PIN người dùng, dài từ 4 đến 16 ký tự.

Khóa có mã nằm ngoài khoảng đó bị bỏ qua và ghi vào log. Trình điều khiển ePass2003 chỉ truyền byte thấp của mã khóa, nên khóa đó sẽ bị hiểu thành một khóa khác. Nhãn token lấy từ tệp `tokeninfo` của token, hoặc là "Feitian Castle" khi token không có tệp đó; số sê-ri là sê-ri của chính con chip, đọc bằng lệnh GET DATA của trình điều khiển.

Khi liệt kê token, nó chỉ gửi SELECT FILE, READ BINARY và GET DATA. PIN chỉ được gửi tới thẻ khi bạn đăng nhập hoặc đổi PIN, qua bước kiểm tra PIN chuẩn của trình điều khiển `epass2003` (GET CHALLENGE rồi EXTERNAL AUTHENTICATE). Khi ký, nó dùng phép RSA thô của thẻ: OpenSC băm và đệm dữ liệu trên máy tính, thẻ chỉ áp khóa riêng.

Thường không đọc được số lượt nhập PIN còn lại nếu chưa có PIN, nên bộ chuyển đổi báo con số này là không rõ. Khi tệp `tokeninfo` của token nói PIN đã bị khóa hoặc còn lượt cuối, bộ chuyển đổi báo đúng như vậy để OVNP cảnh báo bạn. Chỉ phần mềm của CA cập nhật tệp đó, sau mỗi lần nó kiểm tra PIN; OpenSC không bao giờ ghi vào. Vì vậy những lần gõ sai PIN qua OVNP hay công cụ OpenSC nào đều không hiện ở đó, còn cảnh báo mà phần mềm của CA để lại sẽ nằm nguyên cho tới lần kế tiếp phần mềm đó kiểm tra PIN, kể cả khi PIN đã dùng được qua OVNP. Dù thế nào cũng hãy gõ PIN cẩn thận.

Bạn đổi được PIN người dùng, trong OVNP hoặc bằng bất kỳ công cụ PKCS#11 nào. PIN mới phải dài từ 8 đến 16 ký tự: phần mềm của CA không nhận PIN ngắn hơn, còn trình điều khiển `epass2003` không xử lý được PIN dài hơn. PIN mới nằm ngoài khoảng đó bị từ chối trước khi bất kỳ PIN nào tới token, nên không mất lượt nhập nào. Còn lại, trình điều khiển đọc số lượt tối đa của PIN từ `3F00/2003/9F00`, kiểm tra PIN cũ (sai thì mất một lượt), rồi ghi ngay khóa PIN mới bằng đúng các lệnh mà trình điều khiển của CA gửi. Thứ tự này quan trọng: nếu chọn bất cứ tệp nào từ `3F00` giữa lúc kiểm tra PIN và lúc ghi, token sẽ quên rằng PIN vừa được kiểm tra và từ chối lệnh ghi với mã `6982`. Một token MATBAO-CA đã nhận PIN mới theo cách này ngày 10/12/2026, và sau đó phần mềm của CA cũng nhận PIN mới. Nếu có trục trặc, CA có thể đặt lại PIN cho bạn. Model của token hiện là `ePass2003 Castle`; OVNP chỉ cho đổi PIN trên token chống ghi khi token mang model đó và do OpenSC đi kèm OVNP phục vụ.

Nói chung token vẫn ở trạng thái chống ghi. Khi trình giả lập đã nhận token, trình điều khiển được chuyển sang "chế độ MSCP": ký bằng khóa ở tệp `0xA000 | key reference`, và từ chối xóa thẻ hay ghi khóa. Các thay đổi này trong trình điều khiển lấy từ pull request #3835 của Manoel Neto. OVNP thêm phần đổi PIN: ở chế độ MSCP, trình điều khiển đọc số lượt tối đa từ `3F00/2003/9F00` thay vì `3F00/5015/9F00`, và đọc trước khi kiểm tra PIN cũ thay vì sau đó; trình điều khiển cũng từ chối PIN mới ngoài khoảng 8 đến 16 ký tự, và báo model.

Mọi thứ đọc từ token đều bị coi là không đáng tin. Độ dài nào cũng được kiểm tra, đối tượng nào sai định dạng thì bị bỏ qua và ghi vào log.

## Dựng module

Trên macOS có Homebrew:

```sh
brew install autoconf automake libtool pkgconf cmocka
bash adapters/opensc-castle/build.sh          # thêm --clean để dựng lại từ đầu
```

Script này sẽ:

1. tải OpenSSL 3.5.10, đối chiếu tệp nén với mã SHA-256 đã công bố, rồi dựng thành thư viện tĩnh có sẵn provider "legacy" bên trong,
2. clone OpenSC tag 0.27.1 về `target/opensc-castle/src` và kiểm tra đúng commit,
3. áp `opensc-0.27.1-castle.patch` (các tệp build và danh sách trình giả lập), rồi chép các tệp nguồn mới từ `src/` vào,
4. cấu hình và dựng OpenSC, sau đó chạy kiểm thử đơn vị của trình giả lập (`src/tests/unittests/ftcastle.c`),
5. chép module ra `target/opensc-castle/out/opensc-castle-pkcs11.so`, và chép giấy phép của OpenSC, OpenSSL cùng một ghi chú về nơi lấy mã nguồn vào `target/opensc-castle/out/licenses/`.

Mọi thứ nằm trong `target/`, thư mục mà git bỏ qua. Không có gì được cài vào hệ thống.

Module tự chứa đủ mọi thứ. libopensc và OpenSSL được liên kết tĩnh bên trong, và nó không nạp gì ngoài `/usr/lib` và `/System`, nên chạy được trên máy Mac không cài Homebrew. Module cần macOS 11 trở lên, trên máy Apple Silicon.

Nó cũng không đọc tệp `opensc.conf` của hệ thống hay tệp `openssl.cnf` nào. Các đường dẫn cấu hình gắn sẵn trong module đều nằm dưới `/nonexistent/ovnp`, thư mục mà chỉ quản trị viên mới tạo được. Script kiểm tra các thư viện bằng `otool -L`, và dùng `strings` để chắc rằng trong module không có đường dẫn nào trỏ vào thư mục dựng, hay vào thư mục khác mà người dùng thường ghi được (`/Users`, `/tmp`, `/opt` và các thư mục tương tự). Nếu một trong hai bước này không đạt, script dừng. Biến môi trường `OPENSC_CONF` và `OPENSSL_CONF` vẫn trỏ module tới tệp cấu hình khác được, nhưng chỉ ai đã chạy được chương trình dưới tài khoản của bạn mới đặt được chúng.

## Dùng trong OVNP

Module được đóng gói sẵn trong ứng dụng. `scripts/make-dev-app.sh` dựng nó và chép vào `OpenVNPKI.app/Contents/Frameworks/`, OVNP nạp nó từ đó; **Cài đặt → Trình điều khiển** ghi nó là "Có sẵn". Cắm token vào là trang **Token** hiện "Feitian Castle" cùng chứng thư số của nó.

Vì module này là một bản OpenSC đầy đủ, khi đó OVNP không nạp bản OpenSC của hệ thống nữa, chẳng hạn `/opt/homebrew/lib/opensc-pkcs11.so` của Homebrew. Hai bản OpenSC cùng làm việc với một token ePass2003 sẽ mỗi bản mở một phiên secure messaging riêng và có thể reset phiên của nhau. Thư viện bạn tự thêm trong Cài đặt thì vẫn được nạp, nên nếu trước đây bạn đã tự thêm một bản của module này, hãy xóa nó đi.

Tệp chạy từ `cargo run` không nằm trong gói ứng dụng nào. Muốn dùng module trong trường hợp đó, mở **Cài đặt → Trình điều khiển → Thêm thư viện của nhà cung cấp…** rồi chọn `target/opensc-castle/out/opensc-castle-pkcs11.so`.

## Thử mà không cần OVNP

Các lệnh dưới đây chỉ đọc từ token, không lệnh nào gửi PIN:

```sh
M=target/opensc-castle/out/opensc-castle-pkcs11.so
pkcs11-tool --module "$M" -L     # token chống ghi, không rõ số lượt nhập PIN còn lại
pkcs11-tool --module "$M" -O     # chứng thư và khóa công khai; khóa riêng chỉ hiện khi đã đăng nhập
target/opensc-castle/src/src/tools/pkcs15-tool -D   # PIN, khóa riêng và chứng thư
```

Tuyệt đối không dùng tùy chọn ghi hay khởi tạo nào với token Castle. Cũng đừng đăng nhập bằng PIN mà bạn không chắc: mỗi lần sai mất một trong số ít lượt thử của token, và bộ chuyển đổi không thể cho bạn biết còn bao nhiêu lượt.

## Các tệp

| Tệp | Nội dung |
|---|---|
| `src/libopensc/pkcs15-ftcastle.c` | trình giả lập: nhận diện thẻ, đọc tệp, thêm PIN, chứng thư và khóa riêng |
| `src/libopensc/ftcastle-parse.c`, `.h` | bộ phân tích thuần cho bảng thư mục và tệp đối tượng (không truy cập thẻ) |
| `src/tests/unittests/ftcastle.c` | kiểm thử đơn vị cmocka cho bộ phân tích |
| `src/tests/unittests/ftcastle-fixture.h` | chứng thư tự ký dùng để kiểm thử, với chủ thể bịa ra |
| `opensc-0.27.1-castle.patch` | đưa các tệp vào hệ thống build của OpenSC, thêm trình giả lập vào danh sách có sẵn, thêm chế độ MSCP cho trình điều khiển `epass2003` (từ PR #3835), và cho trình điều khiển đó đổi PIN người dùng của token Castle |
| `build.sh` | quy trình dựng có thể lặp lại như mô tả ở trên |

## Giấy phép

Toàn bộ thư mục `adapters/opensc-castle/` dùng giấy phép GNU Lesser General Public License phiên bản 2.1 trở lên (LGPL-2.1-or-later), giống OpenSC. Phần còn lại của OVNP thì dùng giấy phép MIT. Chúng tôi định đóng góp phần mã này ngược lại cho OpenSC.

Chế độ MSCP trong `card-epass2003.c` và `cardctl.h`, cùng các thiết lập PIN và khóa riêng trong trình giả lập, được lấy từ [pull request #3835 của OpenSC](https://github.com/OpenSC/OpenSC/pull/3835) do Manoel Neto viết, theo cùng giấy phép.
