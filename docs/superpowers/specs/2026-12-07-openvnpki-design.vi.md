# OpenVNPKI — Thiết kế

> Đây là bản dịch tiếng Việt. Nếu có điểm khác biệt, bản gốc tiếng Anh [`2026-12-07-openvnpki-design.md`](2026-12-07-openvnpki-design.md) là bản có giá trị chính thức.

Ngày: 2026-12-07 · Trạng thái: được người dùng phê duyệt ngày 2026-12-07

## 1. Mục đích

OpenVNPKI là một ứng dụng desktop native duy nhất cho macOS, Windows và Linux, thay thế các plugin ký riêng lẻ mà mỗi tổ chức cung cấp dịch vụ chứng thực chữ ký số (CA) của Việt Nam đang phát hành (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, Nacencomm CA2, …). Ứng dụng giao tiếp với token ký USB qua PKCS#11. Ứng dụng cũng chạy một cổng kết nối (gateway) trên `127.0.0.1` để các trang web và ứng dụng desktop có thể liệt kê chứng thư số và yêu cầu chữ ký số. Mỗi chữ ký đều do người dùng xác nhận trong một hộp thoại native.

Ai sẽ là người cài đặt đầu tiên và vì sao lại là lúc này thì chưa được xác định (câu hỏi mở O1).

## 2. Mục tiêu, phi mục tiêu, phản mục tiêu

**Mục tiêu (v1)**
- Phát hiện các token đang cắm và các chứng thư số trên token. Dùng OpenSC đi kèm, các thư viện PKCS#11 của nhà cung cấp đã được cài sẵn, và đường dẫn thư viện do người dùng chọn.
- Ký theo yêu cầu từ các trang web được phép (allowed sites) và các ứng dụng desktop đã ghép cặp, sau khi người dùng xác nhận và nhập mã PIN.
- Giao diện egui đơn giản, khớp với canvas đã duyệt (xem §6), có giao diện sáng và tối, hỗ trợ tiếng Việt và tiếng Anh.
- Chạy từ khay hệ thống (tray) hoặc thanh menu, và tự khởi động khi đăng nhập.

**Phi mục tiêu của giai đoạn (milestone) đầu tiên** (dự kiến làm sau, xem §8)
- XML-DSig (hóa đơn điện tử, tờ khai thuế), ký PDF theo PAdES, và các container CMS/PKCS#7.
- HTTPS cục bộ và hỗ trợ Safari.
- Bộ cài đặt, ký mã nguồn (code signing) và notarization, tự động cập nhật, và tự động cài driver.

**Phản mục tiêu** (những lỗi bị coi là thất bại dù mọi thứ khác đều chạy tốt)
- Ký bất cứ thứ gì mà không có xác nhận rõ ràng trong hộp thoại native. Ngoại lệ duy nhất là tùy chọn cấp quyền ký không hỏi (silent grant) do người dùng tự bật: "don't ask again for this site for 10 minutes" (không hỏi lại với trang này trong 10 phút).
- Lắng nghe trên bất kỳ giao diện mạng nào khác ngoài loopback.
- Ghi mã PIN ra đĩa, vào log, hoặc vào báo cáo lỗi (crash report).
- Giao diện kiểu dashboard chung chung. Tuân theo các quy tắc thiết kế giao diện mang tính con người mà người dùng đã chọn (không emoji, không lưới thẻ số liệu, chỉ dùng màu khi màu có ý nghĩa).

## 3. Ràng buộc và phát hiện

- **Giấy phép driver.** Phần lớn thư viện PKCS#11 của nhà cung cấp (SafeNet eToken và các thư viện mang thương hiệu của từng CA) là phần mềm độc quyền, và có thể chúng ta không được phép phân phối lại. Vì vậy chúng ta đóng gói kèm OpenSC (LGPL-2.1, nạp động), tìm các thư viện của nhà cung cấp tại các đường dẫn quen thuộc trên từng hệ điều hành, và cho phép người dùng trỏ tới một thư viện tùy chọn. Việc đóng gói kèm thư viện của một nhà cung cấp cần có sự cho phép bằng văn bản của nhà cung cấp đó.
- **Số lần thử PIN còn lại.** PKCS#11 chỉ cung cấp các cờ (`CKF_USER_PIN_COUNT_LOW`, `CKF_USER_PIN_FINAL_TRY`, `CKF_USER_PIN_LOCKED`), không cung cấp một con số cụ thể. Giao diện hiển thị "few tries left" (còn ít lượt thử), "last try" (lượt thử cuối) hoặc "locked" (đã khóa) dựa trên các cờ này. Giao diện chỉ hiện số lần chính xác ở nơi nào nhà cung cấp có cung cấp. Dòng chữ "3 of 10" (3 trên 10) trong canvas chỉ mang tính minh họa.
- **Driver chặn luồng và không an toàn đa luồng.** Các lời gọi PKCS#11 là lời gọi chặn (blocking), và một số driver của nhà cung cấp không an toàn đa luồng (thread-safe). Một luồng token worker riêng sở hữu toàn bộ các ngữ cảnh PKCS#11, và phần còn lại của ứng dụng giao tiếp với luồng đó qua các channel.
- **Trình duyệt.** Chrome 142+ hiển thị lời nhắc xin quyền "Local Network Access" (Truy cập mạng cục bộ) khi một trang web công khai gọi tới `127.0.0.1`, và JS SDK phải giải thích lời nhắc đó. Chrome và Firefox coi `http://127.0.0.1` là origin an toàn, nên các trang HTTPS được phép gọi tới đó. Safari thì không, nên Safari cần HTTPS cục bộ (M2).
- **egui khi không có cửa sổ nào hiển thị.** Trên một số nền tảng, eframe có thể ngừng chạy vòng lặp update khi cửa sổ bị ẩn. Một yêu cầu ký vẫn phải hiện được hộp thoại xác nhận. Giai đoạn 1 gồm một spike để chứng minh cách tiếp cận: giữ cửa sổ ở trạng thái thu nhỏ thay vì ẩn, hoặc mở hộp thoại xác nhận như một viewport riêng luôn nằm trên cùng.
- **Khay hệ thống.** Crate `tray-icon` cần vòng lặp sự kiện trên luồng chính, và trên Linux cần GTK (hoặc libappindicator).

## 4. Các hướng tiếp cận đã cân nhắc

| | Hướng tiếp cận | Đánh đổi |
|---|---|---|
| **A (được chọn, quyết định của tôi)** | Một tiến trình duy nhất: giao diện eframe trên luồng chính, một luồng gateway chạy tokio, và một luồng token worker | Một file thực thi và một lần cài đặt. Dễ phát hành nhất. Nếu giao diện bị crash thì gateway cũng sập theo. |
| B | Một daemon chạy nền (gateway và token) cùng một GUI client riêng giao tiếp qua IPC cục bộ | Bền vững hơn và giao diện có thể khởi động lại độc lập, nhưng IPC và hai vòng đời tiến trình làm tăng đáng kể khối lượng công việc. |
| C | Một tiện ích mở rộng trình duyệt dùng native messaging, không có gateway localhost | Tránh được lời nhắc LNA và các vấn đề về TLS, nhưng cần một tiện ích cho từng trình duyệt cùng quy trình duyệt của các cửa hàng ứng dụng, và không phục vụ được các ứng dụng desktop. |

Chọn A. Các crate được tách ra để việc chuyển sang B sau này chỉ cần thêm một lớp IPC chứ không phải viết lại.

## 5. Kiến trúc

Cargo workspace:

- `crates/core` chứa các kiểu dùng chung: `TokenInfo`, `CertInfo` (subject, issuer, serial, thời hạn hiệu lực, mã số thuế (MST), số CCCD/số định danh, vân tay SHA-256), `SignRequest`, `SignOutcome`, `RequestLogEntry`, các lỗi và sự kiện.
- `crates/pkcs11` đảm nhiệm việc phát hiện driver và token worker.
  - Phát hiện: đường dẫn OpenSC đi kèm, các đường dẫn nhà cung cấp quen thuộc trên từng hệ điều hành, và các đường dẫn tùy chọn từ phần cài đặt.
  - Dùng crate `cryptoki` để liệt kê slot và token, đọc chứng thư số (phân tích bằng `x509-parser`), và thăm dò (poll) các sự kiện cắm và rút token.
  - Ký bằng `CKM_RSA_PKCS` trên DigestInfo SHA-256, và bằng `CKM_ECDSA` cho khóa EC.
  - Mã số thuế (MST) và số định danh lấy từ thuộc tính UID của subject (`MST:…`, `CMND:…`/`CCCD:…`), đúng như cách các CA Việt Nam mã hóa chúng.
- `crates/gateway` là một máy chủ axum trên `127.0.0.1:52080`, dự phòng bằng các cổng 52081–52089, với các endpoint JSON có đánh phiên bản:
  - `GET /v1/status`
  - `GET /v1/certificates`
  - `POST /v1/sign`, với body `{certId, digestAlg: "SHA-256", digest: base64, document: {name, kind, summary}}`. Endpoint này giữ yêu cầu ở trạng thái mở cho đến khi người dùng đồng ý hoặc từ chối, sau đó trả về `{signature, certificate}` (DER mã hóa base64) hoặc một lỗi.

  Quy tắc truy cập: CORS chỉ được cho phép với các origin nằm trong danh sách cho phép. Một origin lạ sẽ kích hoạt lời nhắc "connect?" (kết nối?) hoặc bị chặn, tùy theo cài đặt. Gateway trả lời preflight `Access-Control-Allow-Private-Network`. Các ứng dụng desktop ghép cặp bằng mã 4 chữ số rồi gửi kèm bearer token.
- `crates/store` lưu phần cài đặt, các trang web được phép, các ứng dụng đã ghép cặp và nhật ký yêu cầu dưới dạng file trong thư mục cấu hình của nền tảng (tìm bằng crate `directories`). Nhật ký ở định dạng JSON Lines, được dọn sau 90 ngày. Mã PIN không bao giờ được lưu. "Remember PIN" (nhớ mã PIN) chỉ giữ mã PIN trong bộ nhớ.
- `app` là file thực thi: giao diện eframe/egui, `tray-icon`, các chuỗi dịch (`en` và `vi`, qua các file YAML của `rust-i18n`), font nhúng sẵn (Be Vietnam Pro và JetBrains Mono, cả hai đều theo OFL), và biểu tượng đã được duyệt.

Luồng dữ liệu cho một chữ ký: gateway nhận yêu cầu và kiểm tra origin của nó. Gateway gửi một `ApprovalRequest` kèm một reply channel tới giao diện và yêu cầu giao diện vẽ lại và tự hiện ra. Giao diện mở hộp thoại modal. Khi người dùng đồng ý, giao diện gửi mã PIN và ID chứng thư số tới token worker; token worker đăng nhập, ký rồi đăng xuất (trừ khi mã PIN đang được nhớ). Kết quả được trả về gateway và ghi vào nhật ký yêu cầu.

## 6. Giao diện (do người dùng quyết định)

Nguồn chuẩn là canvas "OpenVNPKI UI mock": https://claude.ai/artifact/Ey3aQJAoJZwAzUykH7aRbR

- egui (eframe), được chọn thay cho iced và gpui.
- Thanh bên trái gồm bốn mục chỉ có chữ: Tokens, Requests, Allowed sites, Settings. Một huy hiệu số đếm hiển thị các yêu cầu đang chờ. Có nút chuyển giao diện sáng/tối, và dòng "Version vX.X.X · Update" căn giữa ở cuối.
- Một thanh trạng thái trải hết chiều rộng, hiển thị trạng thái gateway và số lượng trong ngày hôm nay.
- Kích thước cửa sổ cố định. Các trang dài cuộn bên trong panel trung tâm và không bao giờ làm cửa sổ to ra.
- **Tokens:** một banner yêu cầu đang chờ (màu đỏ con dấu, seal red), sau đó là một mục thu gọn được cho mỗi token, với lưới các trường của chứng thư số và các nút Change PIN / Export certificate.
- **Requests:** một bảng kẻ sọc có bộ lọc, tìm kiếm và xuất CSV.
- **Allowed sites:** một bảng các trang web được phép, một mục Blocked, và cài đặt "ask about unknown sites" (hỏi về các trang lạ).
- **Settings:** các mục General, Drivers và Gateway.
- **Hộp thoại xác nhận (approval dialog):** một modal egui hiển thị tóm tắt tài liệu, digest, lựa chọn chứng thư số, mã PIN kèm trạng thái số lần thử, "don't ask for 10 minutes" (không hỏi trong 10 phút), và các nút Deny / Sign.
- Giao diện sáng và tối, tiếng Việt và tiếng Anh, mặc định theo hệ thống và có thể ghi đè trong Settings.
- Biểu tượng ứng dụng: phương án 4, "Signature" (một nét viết tay trên nền mực, với một chấm đỏ ở chỗ nhấc bút). Khay hệ thống dùng glyph một màu của biểu tượng này.

## 7. Giai đoạn 1: "the core things" (những phần cốt lõi)

Giai đoạn này là đề xuất của tôi về việc "build the core things first" (xây dựng những phần cốt lõi trước) có nghĩa là gì.

1. Workspace, các kiểu của `core` và bố cục sẵn sàng cho CI.
2. `pkcs11`: phát hiện driver, token worker, phân tích chứng thư số và ký. Được kiểm thử với SoftHSM2 bằng các khóa RSA và EC cùng các chứng thư số được sinh ra, có UID theo định dạng của Việt Nam.
3. `gateway`: các endpoint status, certificates và sign, danh sách origin được phép, và kênh xác nhận. Các bài kiểm thử tích hợp chạy với một bên xác nhận giả (fake approver).
4. `store`: cài đặt, các trang web được phép và nhật ký yêu cầu.
5. `app`: một khung egui với trang Tokens hoạt động thực, hộp thoại modal xác nhận được nối thông suốt từ đầu đến cuối, cùng thanh trạng thái và thanh bên. Các trang Requests, Allowed sites và Settings dùng được nhưng còn đơn giản. Bao gồm spike về xác nhận khi cửa sổ bị ẩn. Chuỗi EN/VI và cả hai giao diện sáng/tối.
6. Một trang kiểm thử HTML đơn giản được phục vụ từ localhost, liệt kê các chứng thư số, gửi yêu cầu ký, và xác minh chữ ký số nhận về dựa trên khóa công khai của chứng thư số.

**Tiêu chí hoàn thành:** trên macOS, trang kiểm thử liệt kê được các chứng thư số của SoftHSM, cộng với chứng thư số từ bất kỳ token nào được OpenSC hỗ trợ đang được cắm. Sau khi xác nhận trong ứng dụng, trang nhận được một chữ ký số xác minh thành công. Các bài kiểm thử đơn vị và tích hợp đều qua với `cargo test`.

## 8. Các giai đoạn sau

- **M2:** hỗ trợ Safari (tùy chọn) trên macOS: một chứng chỉ tự ký, chỉ dùng cho `127.0.0.1` và `localhost`, do người dùng tự tin cậy trong chuỗi khóa bằng mật khẩu hoặc Touch ID. Không dùng CA nào, và vẫn nên dùng trình duyệt khác thay vì Safari. XML-DSig cho hóa đơn điện tử và tờ khai thuế. CMS/PAdES cho PDF. Gói JS SDK, cũng xử lý lời nhắc LNA.
- **Sau đó: các bộ chuyển đổi giao thức của nhà cung cấp.** Dịch ngược các giao thức cục bộ của những plugin nhà cung cấp hiện có (schema, cổng và định dạng thông điệp của chúng), để các trang web đã xây dựng cho những plugin đó có thể hoạt động với OVNP mà không cần sửa. Mỗi nhà cung cấp có một bộ chuyển đổi riêng đặt trước cùng token worker và luồng xác nhận.
- **M3:** CI cho Windows và Linux. Bộ cài đặt (dmg/pkg, MSI, deb/rpm/AppImage), ký mã nguồn và notarization, tự động cập nhật, và danh sách đường dẫn driver nhà cung cấp được tuyển chọn cho từng CA.

## 9. Các quyết định của người xây dựng (đưa ra trong lúc viết tài liệu này, để người dùng kiểm tra)

- **Ký không hỏi và mã PIN được nhớ.**
  - "Remember PIN" giữ mã PIN trong bộ nhớ cho một token. Mã PIN bị xóa khi rút token, khóa màn hình hoặc máy ngủ, thoát ứng dụng, hoặc khi hết thời gian (các lựa chọn: không bao giờ, 5 phút, đến khi rút token).
  - "Don't ask again for 10 minutes" áp dụng cho một trang web và một chứng thư số. Tùy chọn này chỉ hoạt động khi mã PIN của chứng thư số đó đang được nhớ. Mặc định tắt, và mỗi chữ ký không hỏi vẫn hiển thị một thông báo hệ thống.
  - Mô hình mối đe dọa: mã độc đã chạy sẵn trên máy có thể giả mạo header `Origin`, và nằm ngoài phạm vi của M1. Đây là lý do việc ký không hỏi phải do người dùng chủ động bật, được giới hạn hẹp, và luôn được thông báo.
- **OpenSC trong M1** nghĩa là tìm một bản OpenSC đã được cài (đường dẫn Homebrew, và các đường dẫn của bộ cài chính thức trên từng hệ điều hành). Việc thực sự phát hành bản build OpenSC của riêng chúng ta diễn ra ở M3, cùng với các bộ cài đặt.
- **Quyền truy cập canvas.** Người xây dựng có canvas. Các file nguồn của canvas được sao chép vào `docs/design/canvas/` để kích thước cửa sổ, bố cục các trường, hộp thoại và màu sắc có sẵn khi không có mạng.
- **Cắt giảm tính năng của M1.** Export certificate (xuất chứng thư số) nằm trong M1 (chỉ đọc). Change PIN và việc ghép cặp ứng dụng desktop chuyển sang M2. Khi đó việc ghép cặp sẽ có giới hạn tần suất và mã dài hơn.

## 10. Câu hỏi mở

- **O1:** Ai sẽ là người cài đặt đầu tiên, và vì sao lại là lúc này? Điều này ảnh hưởng đến việc M2 ưu tiên token của những CA nào và các định dạng ký nào.

### Các quyết định được ghi nhận khi phê duyệt

- **D1 (trước đây là O2):** Hiện tại OVNP chỉ cung cấp API gateway localhost của riêng nó, và các trang web tích hợp với API đó. Khả năng tương thích với plugin của các nhà cung cấp khác sẽ có trong một bản cập nhật sau, thông qua các bộ chuyển đổi giao thức của nhà cung cấp (§8), được xây dựng bằng cách dịch ngược schema của các nhà cung cấp đó.
- **Đặt tên:** OVNP là tên viết tắt của OpenVNPKI.
- **D2, dấu thời gian (TSA), cho tính năng ký có nhận biết định dạng ở M2:**
  - Dịch vụ cấp dấu thời gian mặc định của OVNP là TSA công cộng của Tổ chức chứng thực điện tử chuyên dùng Chính phủ: `tsa.ca.gov.vn`, với `ca.gov.vn/tsa` là địa chỉ thay thế của cùng dịch vụ. Ngày 2026-12-07, người dùng đã xác nhận cả hai địa chỉ đều trả lời yêu cầu RFC 3161 với trạng thái `granted`.
  - Trang web có thể bỏ qua giá trị mặc định này. Trang web có thể tự lấy dấu thời gian ở máy chủ của mình (ở M1 đây là cách duy nhất, vì OVNP chỉ ký giá trị băm), hoặc chỉ định TSA riêng trong yêu cầu ký.
  - Người dùng có thể chọn TSA khác trong phần Cài đặt.
  - Thứ tự ưu tiên: TSA được chỉ định trong yêu cầu, rồi TSA trong Cài đặt của người dùng, rồi TSA mặc định.
  - Quyết định của người xây dựng: OVNP có thể kết nối tới TSA qua http hoặc https, nhưng không bao giờ tới địa chỉ loopback hay mạng nội bộ. Tính toàn vẹn đến từ chính token dấu thời gian: OVNP kiểm tra trạng thái phản hồi, nonce, giá trị băm được đóng dấu (message imprint) và chữ ký của TSA trước khi dùng token. Nếu yêu cầu bắt buộc có dấu thời gian mà không lấy được, yêu cầu đó thất bại với một mã lỗi; OVNP không bao giờ trả về kết quả thiếu dấu thời gian. Hộp thoại xác nhận hiển thị TSA sẽ được dùng.

## 11. Giao cho người xây dựng quyết định

Phiên bản crate cụ thể, cách bố trí module bên trong từng crate, dải cổng dự phòng, các mã lỗi, chi tiết định dạng nhật ký, cách đặt tên khóa dịch, và cách sinh dữ liệu kiểm thử (test fixture).
