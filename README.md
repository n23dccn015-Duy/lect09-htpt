# Chương 09 · Khái niệm an toàn thông tin

**Khoa Công nghệ Thông tin 2**<br>
Học viện Công nghệ Bưu chính Viễn thông - Thành phố Hồ Chí Minh<br>
**Học phần** INT1405 Hệ thống Phân tán<br>
**Sinh viên** Nguyễn Ngọc Duy · **Mã SV** N23DCCN015<br>
**Email trường** n23dccn015@student.ptithcm.edu.vn

## Lab 09 · Xác thực KDC và RPC bảo mật

Triển khai ba tiến trình KDC, client và server tài nguyên qua socket. Thực hiện cấp vé theo Needham–Schroeder, mã hóa dữ liệu RPC bằng AES-CBC với khóa phiên, kiểm tra HMAC-SHA256 và từ chối gói tin lặp bằng nonce. Ghi lại quá trình xác thực và kết quả gọi RPC.

[Mã nguồn](Lab09/code/) · [Nhật ký chạy](Lab09/console_trace.txt) · [Bài tập và lời giải](B%C3%A0i%20T%E1%BA%ADp.pdf) · [Báo cáo thiết kế](B%C3%A1o%20C%C3%A1o.pdf)

## Cài đặt và chạy

1. Cài Python 3.10 trở lên và kiểm tra bằng `python --version`. Nếu thiếu thư viện, `run.bat` sẽ cài các gói trong [requirements.txt](Lab09/code/requirements.txt) bằng pip.
2. Mở PowerShell tại thư mục `lect09-htpt` và chạy `.\Lab09\run.bat`. Bạn cũng có thể nhấp đúp vào [run.bat](Lab09/run.bat) trong File Explorer.
3. Khi kịch bản kết thúc, nhấn phím bất kỳ để đóng cửa sổ.

### Giải thích lệnh chạy

`run.bat` kiểm tra thư viện `cryptography` rồi chạy `code\main.py`. Tiến trình chính đóng vai client Alice và khởi động hai tiến trình KDC, Bob trên localhost. KDC dùng cổng 28091, Bob dùng cổng 28092.

### Chạy trực tiếp bằng Python

```powershell
python -m pip install -r .\Lab09\code\requirements.txt
python -X utf8 -u .\Lab09\code\main.py
```

`python -m pip install -r` cài các thư viện liệt kê trong `requirements.txt`. Cờ `-X utf8` bật chế độ UTF-8 và `-u` hiển thị log ngay khi chương trình ghi ra.

## Tình huống demo

1. **Cấp vé.** Alice yêu cầu khóa phiên, kiểm tra nonce `R_A` trong phản hồi và chuyển vé cho Bob. Xem dòng `Nonce challenge verified` khi Bob xác minh thử thách `R_B`.
2. **Ghi dữ liệu.** Alice gửi RPC ghi `Balance = 500`. Bob kiểm tra HMAC-SHA256 rồi giải mã AES-CBC. Dòng `WRITE response` có trạng thái `OK`.
3. **Gửi lại gói cũ.** Alice gửi lại gói ghi với cùng nonce. Bob trả `REPLAY_DETECTED`. Lần đọc tiếp theo dùng nonce mới và trả 500.

## Kết quả chạy

Kịch bản mặc định hoàn tất với `New READ (fresh nonce) -> Balance=500`. Vé có thời hạn 120 giây. Trong lần kiểm tra riêng với vé ngắn hạn, server trả `SESSION_EXPIRED` cho RPC sau khi hết hạn. Bài mô phỏng dùng khóa dài hạn mẫu và dữ liệu trong RAM.

## Ảnh chụp màn hình

![Cấp vé, ghi và từ chối gói lặp](screenshots/demo.png)
