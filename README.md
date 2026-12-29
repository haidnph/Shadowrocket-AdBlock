# Hai AdBlock Ultimate

Module chặn quảng cáo và tracking cho Shadowrocket trên iPhone, phiên bản **3.1.0**, tác giả **Hai**. Module chỉ thêm rule trong `[Rule]`; không cấu hình proxy, DNS, routing, VPN hoặc proxy group.

## Chọn profile

- **Standard** (`Hai-AdBlock.sgmodule`): dùng nguồn hosts AdAway và rule cục bộ đã rà soát.
- **Aggressive** (`Hai-AdBlock-Aggressive.sgmodule`): thêm hostsVN, có thể chặn nhiều host quảng cáo/tracking hơn nhưng rủi ro ảnh hưởng ứng dụng hoặc quảng cáo nhận thưởng cao hơn.

Cài một profile phù hợp trong Shadowrocket, không cần bật cả hai:

- Standard: `https://raw.githubusercontent.com/haidnph/Shadowrocket-AdBlock/main/Hai-AdBlock.sgmodule`
- Aggressive: `https://raw.githubusercontent.com/haidnph/Shadowrocket-AdBlock/main/Hai-AdBlock-Aggressive.sgmodule`

Đường dẫn RAW của module Standard được giữ nguyên. Hai module tham chiếu file `RULE-SET` được tạo trong repository. URL RAW của rule-set sẽ dùng được sau khi bạn publish thay đổi lên nhánh `main`; Shadowrocket cần truy cập mạng để tải và cập nhật file đó. Nếu không tải được rule-set, 9 rule cục bộ trong module vẫn còn hiệu lực, còn các rule nguồn sẽ không áp dụng.

## Phạm vi và giới hạn

Build hiện tạo **6.525 rule Standard** và **22.400 rule Aggressive**, tính cả rule cục bộ và rule-set được tạo. Dữ liệu hosts đầu vào được giữ theo hostname chính xác, không tự mở rộng thành rule suffix. Các rule cục bộ và danh sách domain bảo vệ được kiểm tra riêng.

Chặn host mạng quảng cáo có thể làm hỏng SDK, attribution hoặc quảng cáo nhận thưởng trong ứng dụng. Khi game mất phần thưởng, hãy tắt module hoặc chuyển từ Aggressive sang Standard, khởi động lại game và xem Recent Requests để xác định rule liên quan.

Module không cam kết loại bỏ sponsored post hoặc quảng cáo video trong Facebook, Instagram, TikTok, YouTube hay livestream. Các dịch vụ này có thể phân phối quảng cáo và nội dung thường qua host/CDN dùng chung. Domain dịch vụ được bảo vệ khỏi rule tạo tự động. Sau lọc, hai nguồn hiện không đóng góp rule được gắn nhóm Facebook hoặc TikTok.

## Kiểm tra quảng cáo và Recent Requests

Mở game hoặc ứng dụng có quảng cáo, xem Recent Requests/Request log trong Shadowrocket và tìm request có policy `REJECT`. Ghi lại hostname và thời điểm trước khi thay đổi rule. Nếu ứng dụng lỗi, tắt module đang thử, đóng hẳn rồi mở lại ứng dụng. Nếu chỉ Aggressive gây lỗi, chuyển về Standard. Có thể gỡ module trong Shadowrocket để rollback; thao tác này không đổi subscription, DNS hoặc routing.

## Thêm rule và whitelist

Rule cục bộ nằm trong `rules/*.txt`, theo cú pháp Shadowrocket:

```text
DOMAIN,ads.example.com,REJECT
DOMAIN-SUFFIX,example-ad-network.test,REJECT
```

`DOMAIN` khớp hostname đã nêu. `DOMAIN-SUFFIX` khớp cả domain và subdomain; chỉ dùng khi toàn bộ suffix phù hợp để chặn. Không nhập URL/path, wildcard, regex, cú pháp AdGuard hoặc cosmetic filter vào các file rule.

Danh sách bảo vệ ở `rules/whitelist.txt` hỗ trợ `EXACT,hostname` và `SUFFIX,domain`; dòng cũ chỉ có hostname được hiểu là `SUFFIX`. Builder loại rule xung đột với domain bảo vệ. Ví dụ để bảo vệ đúng một hostname: `EXACT,api.example.com`; để bảo vệ domain cùng các subdomain: `SUFFIX,example.com`.

Parser nguồn được giới hạn có chủ đích: hosts file thành rule `DOMAIN` chính xác; AdBlock chỉ nhận dạng `||hostname^`. URL/path, regex, cosmetic và exception không được chuyển đổi thành rule domain. Không thể chuyển một exception an toàn thì build báo lỗi nguồn thay vì âm thầm đổi nghĩa.

## Build và kiểm tra trên Windows

Yêu cầu Python 3.11 trở lên. Mở PowerShell tại thư mục repository:

```powershell
python -m unittest discover -s tests -v
python scripts/build.py --offline
python scripts/validate.py
```

`--offline` dùng cache nguồn tốt gần nhất nếu có. Để tải lại nguồn được bật:

```powershell
python scripts/build.py --update
```

Nếu tải hoặc kiểm tra nguồn mới lỗi, builder báo lý do và dùng cache đã xác thực. Nếu chưa có cache tốt, build thất bại trước khi thay module. Để kiểm tra mà không ghi file đầu ra hoặc cache:

```powershell
python scripts/build.py --dry-run
```

GitHub Actions chạy test, cập nhật nguồn, build hai profile, validate, rồi chỉ commit/push khi output thay đổi. Xem tab **Actions** của repository để kiểm tra lần chạy và log. Workflow không thêm timestamp vào module.

## Nguồn và giấy phép

- [AdAway hosts](https://adaway.org/hosts.txt): nguồn ghi nhận Creative Commons Attribution 3.0 (CC BY 3.0). Dùng ở Standard và Aggressive.
- [BigDargon hostsVN](https://raw.githubusercontent.com/bigdargon/hostsVN/master/hosts): giấy phép MIT, chỉ dùng ở Aggressive.

Cách chuyển đổi và thông tin attribution/giấy phép được ghi trong [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Các danh sách AdBlock đầy đủ thường chứa cú pháp URL/cosmetic mà builder không thể giữ nguyên dưới dạng domain rule; các nguồn tổng hợp cũng có thể mang giấy phép riêng của danh sách thành phần.

## Tương thích

Module dùng cú pháp `RULE-SET` trỏ tới file domain hai trường được tạo trong repository. Cú pháp này xuất hiện trong ví dụ module Shadowrocket công khai, nhưng chưa được thử trên thiết bị của bạn hoặc mọi phiên bản Shadowrocket. Sau cài đặt, xác nhận request có policy `REJECT` trong Recent Requests. Rule-set RAW cần được publish và truy cập được thì rule nguồn mới tải vào.
