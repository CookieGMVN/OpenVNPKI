# OpenVNPKI (OVNP)

[English](README.md) · **Tiếng Việt**

Một ứng dụng máy tính duy nhất để ký số bằng USB token của các nhà cung cấp tại Việt Nam (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, Nacencomm CA2 và các nhà cung cấp khác), chạy trên macOS, Windows và Linux.

OVNP làm việc với token qua chuẩn PKCS#11. Ứng dụng chạy một cổng kết nối nhỏ tại `127.0.0.1` để các trang web và ứng dụng mà bạn cho phép có thể xem danh sách chứng thư số và gửi yêu cầu ký. Không có tài liệu nào được ký cho đến khi bạn đồng ý trong cửa sổ của OVNP và nhập mã PIN.

> **Trạng thái:** đang phát triển (giai đoạn 1). Chưa sẵn sàng để ký số trong môi trường thực tế.

## Về cách dự án này được viết

**Dự án này chủ yếu do AI viết, có người xem xét lại.** Mã nguồn, phần kiểm thử và tài liệu phần lớn do một trợ lý lập trình AI tạo ra. Con người định hướng và xem xét công việc, nhưng mã nguồn không được soát kỹ từng dòng như phần mềm bảo mật viết hoàn toàn bằng tay.

Bạn tự quyết định điều đó có phù hợp với mình hay không. Bạn có thể dùng, sao chép (fork), kiểm tra mã nguồn, hoặc không dùng. Nếu dùng để ký các văn bản có giá trị pháp lý, hãy tự xem lại mã nguồn và thử với token của bạn trước. Mọi báo cáo về lỗi và vấn đề bảo mật đều rất đáng quý.

## Chức năng (giai đoạn 1)

- Tìm các token đang cắm qua OpenSC, qua trình điều khiển PKCS#11 của nhà cung cấp đã cài sẵn trên máy, hoặc qua thư viện do bạn chọn.
- Hiển thị từng chứng thư số: chủ sở hữu, mã số thuế (MST) hoặc số định danh, tổ chức cấp, thời hạn hiệu lực và trạng thái PIN.
- Cung cấp `GET /v1/status`, `GET /v1/certificates` và `POST /v1/sign` tại `127.0.0.1:52080`, chỉ cho các trang web được phép.
- Hỏi bạn trước mỗi lần ký, bằng tiếng Việt hoặc tiếng Anh, với giao diện sáng và tối.

Dự kiến tiếp theo: ký XML cho hóa đơn điện tử và tờ khai thuế, ký PDF, chứng chỉ HTTPS cục bộ (cho Safari), bộ cài đặt, và bộ chuyển đổi tương thích với giao thức plugin của các nhà cung cấp hiện có.

## Thiết kế

- Tài liệu thiết kế: [docs/superpowers/specs/2026-12-07-openvnpki-design.md](docs/superpowers/specs/2026-12-07-openvnpki-design.md)
- Kế hoạch giai đoạn 1: [docs/superpowers/plans/2026-12-07-ovnp-milestone-1.md](docs/superpowers/plans/2026-12-07-ovnp-milestone-1.md)
- Bản mô phỏng giao diện (mã nguồn canvas): [docs/design/canvas/](docs/design/canvas/)

Các tài liệu thiết kế hiện chỉ có bản tiếng Anh.

## Giấy phép

[MIT](LICENSE). OpenSC và các trình điều khiển PKCS#11 của nhà cung cấp giữ giấy phép riêng của chúng. OVNP không đóng gói kèm trình điều khiển độc quyền của nhà cung cấp.
