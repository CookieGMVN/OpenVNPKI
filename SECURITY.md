# Security policy / Chính sách bảo mật

OVNP handles signing keys and PINs, so security reports matter more to us than any other kind.

## Reporting a vulnerability

**Don't open a public issue.** Report it privately through GitHub instead: [Security → Report a vulnerability](https://github.com/CookieGMVN/OpenVNPKI/security/advisories/new).

Please include:

- what an attacker can do, and what they need first (for example: a malicious website, another app on the same computer, physical access);
- steps to reproduce, ideally with the SoftHSM test token from [docs/development.md](docs/development.md);
- the OVNP version or commit, and your operating system.

Never send a real PIN, private key, or the certificate of a real person or company. Use test data.

We will acknowledge your report, keep you informed, and credit you in the fix unless you prefer otherwise. OVNP is a small, early-stage project, so there is no bug bounty.

## What counts

Examples of what we want to hear about:

- a website that is not allowed can list certificates or get a signature;
- a signature can be made without the user seeing and approving it;
- a PIN leaks: to a website, to disk, to logs, or after it should have been forgotten;
- a token loses PIN tries because of something OVNP did on its own;
- a malformed token, driver response or request crashes OVNP or corrupts its state.

Out of scope, as stated in the [design](docs/superpowers/specs/2026-12-07-openvnpki-design.md): malware already running as your user on the same computer.

## Supported versions

Only the latest commit on `main` is supported while OVNP is in early development.

---

## Báo cáo lỗ hổng (tiếng Việt)

OVNP xử lý khóa ký số và mã PIN, nên báo cáo bảo mật là loại báo cáo quan trọng nhất với chúng tôi.

**Đừng mở issue công khai.** Hãy báo cáo riêng qua GitHub: [Security → Report a vulnerability](https://github.com/CookieGMVN/OpenVNPKI/security/advisories/new).

Vui lòng cho biết:

- kẻ tấn công làm được gì, và cần có điều kiện gì trước (ví dụ: một trang web độc hại, một ứng dụng khác trên cùng máy, quyền truy cập trực tiếp vào máy);
- các bước tái hiện, tốt nhất là với token thử SoftHSM trong [docs/development.vi.md](docs/development.vi.md);
- phiên bản hoặc commit của OVNP, và hệ điều hành bạn dùng.

Đừng bao giờ gửi PIN thật, khóa bí mật, hay chứng thư của một người hoặc doanh nghiệp có thật. Hãy dùng dữ liệu thử.

Chúng tôi sẽ xác nhận đã nhận báo cáo, cập nhật tiến độ cho bạn, và ghi công bạn trong bản sửa lỗi nếu bạn đồng ý. OVNP là dự án nhỏ và còn ở giai đoạn đầu, nên chưa có chương trình thưởng.

Chỉ commit mới nhất trên nhánh `main` được hỗ trợ trong giai đoạn này. Mã độc đã chạy sẵn trên máy dưới tài khoản của bạn nằm ngoài phạm vi.
