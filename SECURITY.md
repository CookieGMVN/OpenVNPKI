# Security policy

[Tiếng Việt](#tiếng-việt)

OVNP handles signing keys and PINs, so a security report matters more to us than any other kind of report.

## Reporting a vulnerability

Please don't open a public issue. Report it privately on GitHub instead, under [Security → Report a vulnerability](https://github.com/CookieGMVN/OpenVNPKI/security/advisories/new).

Tell us:

- what an attacker can do, and what they need first (a malicious website, another app on the same computer, physical access, and so on);
- how to reproduce it, ideally with the SoftHSM test token from [docs/development.md](docs/development.md);
- the OVNP version or commit, and your operating system.

Use test data. Never send us a real PIN, a private key, or the certificate of a real person or company.

We'll acknowledge your report, keep you posted, and credit you in the fix unless you'd rather we didn't. OVNP is a small, early-stage project, so there's no bug bounty.

## What we want to hear about

For example:

- a website that hasn't been allowed can list certificates or get a signature;
- a signature can be made without the user seeing and approving it;
- a PIN leaks: to a website, to disk, to logs, or after it should have been forgotten;
- a token loses PIN tries because of something OVNP did on its own;
- a malformed token, driver response or request crashes OVNP or corrupts its state.

Malware that's already running as your user on the same computer is out of scope, as the [design](docs/superpowers/specs/2026-12-07-openvnpki-design.md) says.

## Supported versions

While OVNP is in early development, only the latest commit on `main` is supported.

## Tiếng Việt

OVNP xử lý khóa ký số và PIN, nên với chúng tôi, báo cáo bảo mật quan trọng hơn mọi loại báo cáo khác.

Xin đừng mở issue công khai. Hãy báo cáo riêng qua GitHub, ở mục [Security → Report a vulnerability](https://github.com/CookieGMVN/OpenVNPKI/security/advisories/new).

Hãy cho chúng tôi biết:

- kẻ tấn công làm được gì, và cần có sẵn những gì (một trang web độc hại, một ứng dụng khác trên cùng máy, quyền tiếp cận máy trực tiếp, v.v.);
- cách tái hiện lỗi, tốt nhất là với token thử SoftHSM trong [docs/development.vi.md](docs/development.vi.md);
- phiên bản hoặc commit của OVNP, và hệ điều hành bạn dùng.

Hãy dùng dữ liệu thử. Đừng bao giờ gửi cho chúng tôi PIN thật, khóa bí mật, hay chứng thư của một người hoặc doanh nghiệp có thật.

Chúng tôi sẽ xác nhận đã nhận báo cáo, báo cho bạn biết tiến độ, và ghi công bạn trong bản sửa lỗi, trừ khi bạn không muốn. OVNP là dự án nhỏ, còn ở giai đoạn đầu, nên không có chương trình thưởng lỗi.

Những lỗi chúng tôi muốn nghe, chẳng hạn:

- một trang web chưa được cho phép mà vẫn xem được danh sách chứng thư hoặc lấy được chữ ký;
- có chữ ký được tạo ra mà người dùng không thấy và không duyệt;
- PIN bị lộ: cho trang web, ra đĩa, vào log, hoặc vẫn còn sau lúc lẽ ra đã bị quên;
- token bị mất lượt thử PIN vì OVNP tự làm gì đó;
- token, phản hồi của trình điều khiển hoặc yêu cầu bị lỗi định dạng làm OVNP sập hoặc hỏng trạng thái.

Mã độc đã chạy sẵn dưới tài khoản của bạn trên cùng máy nằm ngoài phạm vi, như [tài liệu thiết kế](docs/superpowers/specs/2026-12-07-openvnpki-design.vi.md) đã nêu.

Trong giai đoạn phát triển đầu, chỉ commit mới nhất trên nhánh `main` được hỗ trợ.
