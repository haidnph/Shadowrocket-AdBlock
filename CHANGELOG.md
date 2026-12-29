# Changelog

## 3.1.0

- Add Standard and Aggressive profiles with generated self-hosted `RULE-SET` files.
- Enable AdAway for Standard and Aggressive, and hostsVN for Aggressive only.
- Add bounded downloads, source-format validation, last-known-good cache fallback, and dry-run builds.
- Support exact and suffix protected-domain entries and reject unsupported source syntax instead of broadening it.
- Expand unit coverage for parsing, profile generation, update fallback, and protected-domain validation.
- Document upstream attribution and license scope.

## 3.0.0

- Tách rule cục bộ theo nhóm quảng cáo/game, Facebook, TikTok, social, web, tracking và mobile.
- Thêm công cụ build offline, validate Shadowrocket và bộ unittest.
- Thêm danh sách domain bảo vệ dùng để phát hiện/xóa xung đột trong build.
- Thêm catalog nguồn upstream tắt mặc định và workflow GitHub Actions.
- Bỏ rule `facebook.net` cấp suffix để không chặn dịch vụ Meta rộng; không tuyên bố lọc sponsored/video Facebook hoặc TikTok.
- Giữ tác giả Hai và tên module `Hai-AdBlock.sgmodule`.

## 2.0.0

- Mở rộng danh sách quảng cáo di động.
- Bổ sung tracking.

## 1.0.0

- Chặn một số mạng quảng cáo cơ bản.
