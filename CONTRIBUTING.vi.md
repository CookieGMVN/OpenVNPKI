# Đóng góp cho OpenVNPKI

[English](CONTRIBUTING.md)

Đây là bản dịch. Nếu có chỗ khác nhau, [bản tiếng Anh](CONTRIBUTING.md) là bản gốc.

Cảm ơn bạn đã muốn góp sức. Ở đây không có nhiều quy định, nhưng quy định đầu tiên thì rất chặt, nên bạn hãy đọc nó trước khi mở bất cứ thứ gì.

## Mỗi issue và pull request do một người thật mở và theo dõi

Bạn được dùng công cụ AI để viết mã, commit, test và tài liệu.

Riêng issue hay pull request thì khác. Chính bạn, một người thật, mở nó và tự theo dõi nó: tự trả lời câu hỏi, tự phản hồi review và tự quyết định sửa gì. Nếu bot hay công cụ AI mở, chúng tôi sẽ đóng mà không xem xét, kể cả khi công cụ AI đó dùng chính tài khoản của bạn.

Lý do là OVNP xử lý khóa ký số, còn thời gian để review thì không nhiều. Mỗi thay đổi cần một người hiểu nó và chịu trách nhiệm về nó.

Mọi mẫu issue và mẫu pull request đều có một ô bắt đầu bằng "I am a person, not a bot or AI agent" (Tôi là người thật, không phải bot hay công cụ AI). Hãy đánh dấu ô đó. Một workflow sẽ đóng issue hay pull request nào chưa đánh dấu ô này, hoặc do tài khoản bot mở. Nếu issue hay pull request của bạn bị đóng nhầm, bạn chỉ cần sửa phần mô tả và đánh dấu ô, nó sẽ tự mở lại.

Chúng tôi không kiểm chứng được ô đánh dấu, đó là lời cam kết của bạn. Người duy trì dự án cũng sẽ đóng những gì rõ ràng là do công cụ AI điều khiển, dù đã đánh dấu hay chưa.

## Issue

Hãy dùng [các mẫu issue](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose). Lỗ hổng bảo mật thì đừng mở issue công khai; xem [SECURITY.md](SECURITY.md).

Đừng bao giờ đăng mã PIN, hay bất kỳ thông tin nào từ chứng thư thật: tên chủ sở hữu, mã số thuế (MST), số định danh hay số sê-ri. Tên CA và loại token là đủ.

## Pull request

[docs/development.vi.md](docs/development.vi.md) hướng dẫn dựng, kiểm thử và chạy OVNP với token phần mềm. Khi mở pull request, bạn điền mẫu có sẵn, kể cả danh sách kiểm tra.

Chữ nào người dùng nhìn thấy thì phải có cả tiếng Anh và tiếng Việt. Nếu bạn sửa một tài liệu có bản tiếng Việt (`.vi.md` hoặc `README.VI.md`), hãy sửa cả hai.

Phần đóng góp của bạn được cấp phép theo giấy phép của các tệp bạn sửa: MIT cho mã nguồn, CC BY 4.0 cho `docs/protocol/`, và LGPL-2.1-or-later cho `adapters/opensc-castle/`.
