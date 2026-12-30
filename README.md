# Chương 09 · Khái niệm an toàn thông tin

**Khoa Công nghệ Thông tin 2**<br>
Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh<br>
**Học phần** INT1405 Hệ thống Phân tán<br>
**Sinh viên** Nguyễn Ngọc Duy · **Mã SV** N23DCCN015<br>
**Email trường** n23dccn015@student.ptithcm.edu.vn

## Lab 09 · Xác thực KDC và RPC bảo mật

Triển khai ba tiến trình KDC, client và server tài nguyên qua socket. Thực hiện cấp vé theo Needham–Schroeder, mã hóa dữ liệu RPC bằng AES-CBC với khóa phiên, kiểm tra HMAC-SHA256 và từ chối gói tin lặp bằng nonce. Ghi lại quá trình xác thực và kết quả gọi RPC.

[Mã nguồn](Lab09/code/) · [Nhật ký chạy](Lab09/console_trace.txt) · [Bài tập và lời giải](B%C3%A0i%20T%E1%BA%ADp.docx) · [Báo cáo thiết kế](B%C3%A1o%20C%C3%A1o.docx)

<details>
<summary>Đề bài gốc và tiêu chí chấm · Nhóm 2, dòng 8 trong bảng giao bài</summary>

**Secure RPC & KDC Authentication Proxy Simulator**<br>
Python, Java, or Go (Sockets + Crypto)

3 socket processes (KDC Daemon, Client, Secure Server) using Needham-Schroeder tickets, AES-CBC, HMAC-SHA256, and Nonces.

3-process simulator code, encrypted/authenticated RPC trace log, security report.

- KDC Handshake & Ticket Generation (35%): Implements Needham-Schroeder ticket granting sequence and session key K_AB.
- AES Encryption & HMAC Channel Security (30%): Encrypts RPC payloads with AES-CBC and attaches HMAC-SHA256 integrity tags.
- Nonce Replay Mitigation (25%): Enforces nonce verification to detect and reject replayed RPC packets.
- Documentation & Code Structure (10%): Clean modular cryptographic code and security design report.

</details>

Nội dung thực hành theo tài liệu Lecture 09, trang 45–46 của tệp PDF.

## Cài đặt và chạy

1. Cài Python 3.10 trở lên và kiểm tra bằng `python --version`. Nếu thiếu thư viện, `run.bat` sẽ cài các gói trong [requirements.txt](Lab09/code/requirements.txt) bằng pip.
2. Mở PowerShell tại thư mục `lect09-htpt` và chạy `.\Lab09\run.bat`. Bạn cũng có thể nhấp đúp vào [run.bat](Lab09/run.bat) trong File Explorer.
3. Đọc kết quả trong cửa sổ lệnh. Khi kịch bản hoàn tất, nhấn phím bất kỳ để đóng cửa sổ.

Để chạy trực tiếp từ `lect09-htpt`, dùng hai lệnh sau.

```powershell
python -m pip install -r .\Lab09\code\requirements.txt
python -X utf8 -u .\Lab09\code\main.py
```

## Kết quả chạy

KDC cấp vé cho Alice để truy cập Bob. Alice kiểm tra nonce của mình và chuyển vé cho Bob. Bob xác minh phản hồi thử thách rồi cho phép RPC. Lần ghi `Balance = 500` thành công. Gửi lại cùng gói tin nhận `REPLAY_DETECTED`. Lần đọc với nonce mới trả 500.

Vé có thời hạn 120 giây. Đã thử thêm một vé ngắn hạn và xác nhận server trả `SESSION_EXPIRED` cho RPC sau khi hết hạn. Bài mô phỏng dùng khóa dài hạn mẫu và dữ liệu trong RAM. KDC và Bob dùng hai cổng TCP 28091, 28092 trên localhost.

## Ảnh chụp màn hình

![Cấp vé, ghi và từ chối gói lặp](screenshots/demo.png)
