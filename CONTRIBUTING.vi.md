# Đóng góp cho OpenVNPKI

[English](CONTRIBUTING.md) · **Tiếng Việt**

Đây là bản dịch. Nếu có khác biệt, bản tiếng Anh là bản gốc.

Cảm ơn bạn đã giúp sức. Trang này liệt kê những điều chúng tôi yêu cầu ở mọi issue và pull request.

## Mỗi issue và pull request do một người thật mở và theo dõi

Bạn được dùng công cụ AI để viết mã, commit, test và tài liệu.

Riêng issue hay pull request thì khác. Chính bạn, một người thật, mở nó, và tự theo dõi nó: tự trả lời câu hỏi, tự phản hồi review và tự quyết định sửa gì. Issue hay pull request do bot hoặc công cụ AI mở sẽ bị đóng mà không xem xét. Kể cả khi công cụ AI đó dùng chính tài khoản của bạn.

Lý do: OVNP xử lý khóa ký số, và thời gian review có hạn. Mỗi thay đổi cần một người hiểu nó và chịu trách nhiệm về nó.

Cách kiểm tra:

- Mọi mẫu issue và mẫu pull request đều có một ô bắt đầu bằng "I am a person, not a bot or AI agent" (Tôi là người thật, không phải bot hay công cụ AI). Hãy đánh dấu ô đó.
- Một workflow sẽ đóng issue hay pull request nếu ô đó chưa được đánh dấu, hoặc nếu người mở là tài khoản bot.
- Nếu issue hay pull request của bạn bị đóng nhầm, hãy sửa phần mô tả và đánh dấu ô đó. Nó sẽ tự mở lại.

Ô đánh dấu là lời cam kết của bạn; chúng tôi không kiểm chứng được. Người duy trì dự án cũng sẽ đóng mọi thứ rõ ràng do công cụ AI điều khiển, dù đã đánh dấu hay chưa.

## Issue

- Hãy dùng [các mẫu issue](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose).
- Với lỗ hổng bảo mật, đừng mở issue công khai. Xem [SECURITY.md](SECURITY.md).
- Đừng bao giờ đăng mã PIN, hay bất kỳ thông tin nào từ chứng thư thật: tên chủ sở hữu, mã số thuế, số định danh, số sê-ri. Tên CA và loại token là đủ.

## Pull request

- Để dựng, kiểm thử và chạy OVNP với token phần mềm, xem [docs/development.vi.md](docs/development.vi.md).
- Điền mẫu pull request, kể cả danh sách kiểm tra.
- Chữ hiển thị cho người dùng cần có cả tiếng Anh và tiếng Việt. Tài liệu có bản tiếng Việt (`.vi.md` hoặc `README.VI.md`) phải được sửa ở cả hai thứ tiếng.
- Phần đóng góp của bạn được cấp phép theo giấy phép của các tệp bạn sửa: MIT cho mã nguồn, CC BY 4.0 cho `docs/protocol/`, LGPL-2.1-or-later cho `adapters/opensc-castle/`.
