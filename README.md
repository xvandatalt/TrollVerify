# TrollVerify

[![Build TrollVerify (.tipa)](https://github.com/xvandatalt/TrollVerify/actions/workflows/build.yml/badge.svg)](https://github.com/xvandatalt/TrollVerify/actions/workflows/build.yml)
![Platform](https://img.shields.io/badge/iOS-14.0--17.0%20(TrollStore)-blue)
![License](https://img.shields.io/badge/License-MIT-green)

> **Language / Ngôn ngữ:** **English (Primary)** | [Tiếng Việt (README.vi.md)](README.vi.md)

**TrollVerify** is an open-source, strictly **read-only** iOS diagnostic app built for **TrollStore** (`.tipa`). It inspects low-level iOS activation, push notification (`apsd`), FairPlay, iCloud/Find My, and system integrity subsystems to help detect whether an iPhone has been **Activation-Lock bypassed** or has a **Hidden iCloud (`iCloud ẩn`)** account.

---

## Features & Diagnostic Checks

TrollVerify uses a bundled TrollStore Root Helper (`TrollVerifyHelper`, spawned as `UID 0` via `com.apple.private.persona-mgmt`) to inspect protected system containers without modifying any files:

1. **Activation Ticket & `data_ark`**
   - Locates `activation_record.plist` and `data_ark.plist` inside `/private/var/containers/Data/System/*/Library/` (and legacy Lockdown paths).
   - Checks for `WildcardTicket`, `FactoryActivated`, `Unactivated`, or missing `FairPlayKeyData`.
   - Parses `AccountTokenCertificate` (X.509) and cryptographically verifies `AccountTokenSignature` over `AccountToken` via Apple's `Security.framework`.
   - Cross-checks signed `AccountToken` hardware fields (`SerialNumber`, `UniqueDeviceID`, `IMEI`, `ProductType`) against live `libMobileGestalt` values.
2. **APSD & Apple Push Services**
   - Verifies that the `apsd` daemon process is running (`sysctl KERN_PROC_ALL`).
   - Inspects `com.apple.apsd.plist` and `/private/var/Keychains/apsd.keychain` for valid push configuration and identity metadata.
3. **FairPlay & CommCenter**
   - Verifies `/private/var/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sisv` is present and non-stubbed.
   - Inspects CommCenter device-specific baseband ticket metadata (`com.apple.commcenter.device_specific_nobackup.plist`).
4. **Hidden iCloud & Find My iPhone (`FMIP`)**
   - Opens `/private/var/mobile/Library/Accounts/Accounts3.sqlite` in **read-only** mode and compares active Apple ID records against `com.apple.icloud.findmydeviced.FMIPAccounts.plist`.
   - Flags the classic **Hidden iCloud** state where an active `FMIPAccount` exists despite no signed-in Apple ID in Settings.
5. **System Integrity, `/etc/hosts`, Factory Reset (Fake Reset) & OTA Blocks**
   - Scans `/etc/hosts` for blocked or redirected Apple activation, iCloud, FMI, or OTA domains (`albert.apple.com`, `fmipmobile.icloud.com`, `setup.icloud.com`, `gdmf.apple.com`, etc.).
   - Inspects `launchd`'s `disabled.plist` for disabled critical daemons (`com.apple.mobileactivationd`, `com.apple.apsd`, `com.apple.icloud.findmydeviced`, `com.apple.mobile.obliteration`, `com.apple.accountsd`).
   - Detects **Factory Reset / Fake Reset blocking**: `com.apple.mobile.obliteration` disabled, `allowEraseContentAndSettings = false` in `EffectiveUserSettings.plist`, `mobile_obliterator` tampering, or fake-reset tweaks.
   - Distinguishes **Deep / Daemon-level OTA blocking** (disabled `softwareupdated`/`softwareupdateservicesd`, `/etc/hosts` OTA blocks, redirected `MobileAsset` URLs, or immutable `/var/MobileSoftwareUpdate` — flagged as a warning) from **Profile-based OTA blocking** (e.g., **tvOS 26 Beta Profile** — reported as **Informational / +0 risk**, since clean iPhone & TrollStore users commonly install tvOS profiles to prevent unwanted iOS updates).
   - Checks for known `mobileactivationd` backup/tampering artifacts.
6. **MDM / Supervision & Setup Assistant**
   - Inspects `CloudConfigurationDetails.plist` for MDM / Supervision profiles.
   - Checks `com.apple.purplebuddy.plist` for skipped Setup Assistant states.

- **Bilingual UI**: English (default) with an instant in-app **EN / VI** toggle.
- **JSON Report Export**: Export the full diagnostic report via the iOS Share Sheet.

---

## Installation (TrollStore)

1. Download the latest `TrollVerify.tipa` from the **GitHub Actions** workflow artifacts (or **Releases**).
2. Share or open `TrollVerify.tipa` in **TrollStore** on a compatible iOS 14.0–17.0 device.
3. Launch **TrollVerify**. Confirm the badge displays `Root Helper: UID 0` and review the scan results.

---

## Building via GitHub Actions (`macos-15-intel`)

This repository includes [`.github/workflows/build.yml`](.github/workflows/build.yml) configured for **`macos-15-intel`**:

1. Installs `xcodegen` and `ldid` via Homebrew.
2. Generates `TrollVerify.xcodeproj` from [`project.yml`](project.yml).
3. Runs `TrollVerifyTests` on an iOS Simulator.
4. Builds both `TrollVerifyHelper` and `TrollVerify` for `arm64` (`iphoneos`, `Release`, `CODE_SIGNING_ALLOWED=NO`).
5. Embeds `TrollVerifyHelper` into `TrollVerify.app`, fake-signs both binaries with `ldid` and their TrollStore entitlements (`Entitlements/Helper.entitlements` and `Entitlements/App.entitlements`), and packages `TrollVerify.tipa`.

---

## Disclaimer

TrollVerify is an **offline, read-only forensic/diagnostic utility** intended for device owners, technicians, and second-hand buyers to inspect local activation and authentication integrity. It cannot query Apple's private server-side Activation Lock database; for 100% certainty when purchasing a used device, always verify via a full DFU restore or Apple's official activation servers.

---

## Tiếng Việt (Tóm tắt)

**TrollVerify** là ứng dụng chẩn đoán **chỉ đọc** (không chỉnh sửa hệ thống) dành cho **TrollStore** (`.tipa`, hỗ trợ iOS 14.0–17.0), giúp kiểm tra xem iPhone có phải là **máy Bypass** hay **máy iCloud ẩn** hay không thông qua 6 nhóm kiểm tra:

1. **Activation Ticket & `data_ark`**: Kiểm tra `activation_record.plist`, xác minh chữ ký chứng chỉ Apple (X.509), phát hiện `WildcardTicket`/`FactoryActivated`, và đối chiếu Serial/UDID/IMEI trong ticket với phần cứng.
2. **APSD (Apple Push Service)**: Kiểm tra tiến trình `apsd`, `com.apple.apsd.plist` và `apsd.keychain`.
3. **FairPlay & CommCenter**: Kiểm tra `IC-Info.sisv` và cấu hình ticket baseband.
4. **iCloud ẩn & Find My (`FMIP`)**: Đối chiếu `Accounts3.sqlite` với `com.apple.icloud.findmydeviced.FMIPAccounts.plist` để phát hiện tài khoản Find My còn ẩn dù Cài đặt trống.
5. **Toàn vẹn hệ thống, chặn Reset (Fake Reset) & chặn OTA**: Kiểm tra chặn tên miền Apple trong `/etc/hosts`, daemon bị tắt (`mobileactivationd`, `apsd`, `findmydeviced`, `obliteration`...), chặn đặt lại gốc (`allowEraseContentAndSettings = false` / fake reset), và phân biệt **chặn OTA tầng sâu/daemon** (cảnh báo) với **profile chặn OTA như tvOS 26 Beta** (chỉ tham khảo, +0 điểm rủi ro vì máy sạch cũng hay dùng).
6. **MDM & Setup Assistant**: Kiểm tra hồ sơ MDM/Supervision và trạng thái bỏ qua màn hình kích hoạt (`purplebuddy`).

👉 Xem hướng dẫn chi tiết bằng tiếng Việt tại [README.vi.md](README.vi.md).
