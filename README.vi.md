# TrollVerify (Tiếng Việt)

> **Ngôn ngữ:** [English (README.md)](README.md) | **Tiếng Việt**

**TrollVerify** là ứng dụng chẩn đoán mã nguồn mở, hoạt động hoàn toàn ở chế độ **chỉ đọc (read-only)** dành cho **TrollStore** (`.tipa`, iOS 14.0–17.0). Ứng dụng kiểm tra các thành phần kích hoạt, dịch vụ thông báo đẩy (`apsd`), FairPlay, tài khoản iCloud/Find My và tính toàn vẹn hệ thống để phát hiện dấu hiệu **iPhone Bypass** hoặc **iPhone bị ẩn iCloud**.

---

## Các hạng mục kiểm tra

TrollVerify đi kèm một tiến trình trợ lý quyền Root (`TrollVerifyHelper`, chạy với `UID 0` thông qua quyền `com.apple.private.persona-mgmt` của TrollStore) để đọc các thư mục hệ thống được bảo vệ mà không làm thay đổi bất kỳ tệp nào:

1. **Activation Ticket & `data_ark`**
   - Tìm và phân tích `activation_record.plist` và `data_ark.plist` trong `/private/var/containers/Data/System/*/Library/`.
   - Phát hiện `WildcardTicket`, trạng thái `WildcardActivated` / `FactoryActivated` / `Unactivated` hoặc thiếu `FairPlayKeyData`.
   - Kiểm tra chứng chỉ X.509 (`AccountTokenCertificate`) và xác minh chữ ký mã hóa `AccountTokenSignature` của `AccountToken` bằng `Security.framework`.
   - Đối chiếu `SerialNumber`, `UniqueDeviceID`, `IMEI`, `ProductType` bên trong ticket với thông số phần cứng từ `libMobileGestalt`.
2. **APSD & Apple Push Services**
   - Kiểm tra tiến trình `apsd` có đang hoạt động hay không.
   - Kiểm tra `com.apple.apsd.plist` và `/private/var/Keychains/apsd.keychain`.
3. **FairPlay & CommCenter**
   - Kiểm tra tệp xác thực FairPlay `IC-Info.sisv` (tồn tại và dung lượng hợp lệ).
   - Kiểm tra thông tin ticket baseband trong `com.apple.commcenter.device_specific_nobackup.plist`.
4. **Phát hiện iCloud ẩn & Find My (`FMIP`)**
   - Đọc `Accounts3.sqlite` (chế độ chỉ đọc) và đối chiếu với `com.apple.icloud.findmydeviced.FMIPAccounts.plist`.
   - Cảnh báo ngay nếu có tài khoản `FMIPAccount` đang hoạt động nhưng không có tài khoản Apple ID tương ứng trong `Accounts3.sqlite`.
5. **Toàn vẹn hệ thống, `/etc/hosts`, Chặn Đặt lại (Fake Reset) & Chặn OTA**
   - Quét `/etc/hosts` để tìm các dòng chặn hoặc chuyển hướng tên miền Apple (`albert.apple.com`, `fmipmobile.icloud.com`, `setup.icloud.com`, `gdmf.apple.com`...).
   - Kiểm tra `disabled.plist` của `launchd` để phát hiện việc vô hiệu hóa các daemon quan trọng (`com.apple.mobileactivationd`, `com.apple.apsd`, `com.apple.icloud.findmydeviced`, `com.apple.mobile.obliteration`, `com.apple.accountsd`...).
   - Phát hiện **chặn Đặt lại (Factory Reset / Fake Reset)**: vô hiệu hóa `com.apple.mobile.obliteration`, khóa `allowEraseContentAndSettings = false` trong `EffectiveUserSettings.plist`, can thiệp `mobile_obliterator` hoặc cài tweak fake reset.
   - Phân biệt rõ **chặn OTA tầng sâu / daemon** (tắt `softwareupdated`/`softwareupdateservicesd`, chặn domain OTA trong `/etc/hosts`, đổi URL `MobileAsset`, khóa bất biến `/var/MobileSoftwareUpdate` — cảnh báo rủi ro) với **cấu hình (profile) chặn OTA như tvOS 26 Beta Profile** (chỉ hiển thị thông tin tham khảo với **+0 điểm rủi ro**, vì rất nhiều người dùng máy sạch / TrollStore chủ động cài profile để giữ phiên bản iOS).
   - Kiểm tra dấu vết sao lưu/can thiệp tệp `mobileactivationd`.
6. **MDM / Supervision & Trợ lý thiết lập**
   - Phát hiện cấu hình quản lý MDM / Supervision (`CloudConfigurationDetails.plist`).
   - Kiểm tra dấu hiệu bỏ qua bước thiết lập ban đầu trong `com.apple.purplebuddy.plist`.

---

## Cài đặt qua TrollStore

1. Tải tệp `TrollVerify.tipa` từ mục **Actions** (Artifact `TrollVerify-tipa`) hoặc **Releases** trên GitHub.
2. Chia sẻ / mở tệp `TrollVerify.tipa` bằng **TrollStore** trên iPhone (iOS 14.0–17.0).
3. Mở **TrollVerify**, xác nhận nhãn hiển thị `Root Helper: UID 0` và xem kết quả phân tích. Bạn có thể chuyển đổi ngôn ngữ **EN / VI** ngay ở góc trên bên trái hoặc xuất báo cáo JSON qua nút Chia sẻ.

---

## Tự động build bằng GitHub Actions (`macos-15-intel`)

Workflow [`.github/workflows/build.yml`](.github/workflows/build.yml) tự động chạy trên runner `macos-15-intel`:
- Cài `xcodegen` và `ldid` qua Homebrew.
- Sinh dự án Xcode từ `project.yml` và chạy bộ Unit Test (`TrollVerifyTests`).
- Biên dịch `TrollVerifyHelper` và `TrollVerify` cho `iphoneos` (`arm64`, `Release`).
- Nhúng `TrollVerifyHelper` vào `TrollVerify.app`, ký giả lập bằng `ldid` kèm entitlements TrollStore và đóng gói thành `TrollVerify.tipa`.

---

## Lưu ý miễn trừ trách nhiệm

TrollVerify là công cụ chẩn đoán cục bộ (offline, chỉ đọc) nhằm hỗ trợ kiểm tra nhanh tính toàn vẹn kích hoạt trên máy. Ứng dụng không truy vấn máy chủ Activation Lock nội bộ của Apple; khi mua máy cũ, cách chắc chắn tuyệt đối vẫn là kiểm tra trạng thái FMI từ máy chủ hoặc đặt lại/khôi phục DFU trực tiếp.
