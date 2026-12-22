# ipa-checker

Bộ sưu tập các tệp `.ipa` kiểm thử đa chiều độ tin cậy, bảo mật phần cứng, chống giả lập (anti-fraud / RASP) và nhất quán môi trường dành cho thiết bị iOS và máy ảo iOS (IPM).

Tất cả các tệp `.ipa` đều được biên dịch `arm64`, ký ad-hoc để cài trực tiếp lên máy ảo hoặc môi trường thử nghiệm, kèm xuất báo cáo JSON tự động vào thư mục `Documents/` của từng app.

## Danh sách IPA kiểm thử (`v1.0.0`)

| Tệp IPA | Bundle ID | Nguồn / Phiên bản SDK | Phạm vi kiểm tra | Tệp báo cáo JSON | Dung lượng |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [AntiFraudLab.ipa](https://github.com/mun0602/ipa-checker/releases/download/v1.0.0/AntiFraudLab.ipa) | `com.mun.antifraudlab` | Nội bộ (v2 — 49 kiểm tra / 8 nhóm) | Signing/CSOPS, Secure Enclave (EC P-256 sign/verify), DeviceCheck, App Attest, Biometrics, Keychain, Kernel/VM sysctl, Metal GPU, IOKit, APFS, Sandbox, CoreMotion/MSSDK, Battery, Network/MAC/Proxy, Built-In Microphone, Camera, CSPRNG/Clock | `Documents/antifraud-report.json` | 50 KB |
| [IOSSecuritySuiteBench.ipa](https://github.com/mun0602/ipa-checker/releases/download/v1.0.0/IOSSecuritySuiteBench.ipa) | `com.mun.iossecuritysuite.bench` | `securing/IOSSecuritySuite` v2.3.0 (nguyên bản, commit `7436aea7`) | 14 kiểm tra công khai: Jailbreak (3 chế độ), Debugger, Parent PID, Emulator, Reverse Engineering (port/dylib), Proxy & VPN, Tampering, Watchpoint, Mach-O hash, Loaded Dylibs, Lockdown Mode | `Documents/iossecuritysuite_report.json` | 86 KB |
| [FreeRASPBench.ipa](https://github.com/mun0602/ipa-checker/releases/download/v1.0.0/FreeRASPBench.ipa) | `com.mun.freerasp.bench` | `talsec/Free-RASP-iOS` v9.0.0 (nguyên bản `TalsecRuntime.framework`, commit `74ea218b`) | 15 callback `SecurityThreat` trong cửa sổ 5 giây: `appIntegrity`, `privilegedAccess`, `debug`, `hooks`, `passcode`, `passcodeChange`, `simulator`, `missingSecureEnclave`, `systemVPN`, `deviceBinding`, `deviceID`, `unofficialStore`, `screenshot`, `screenRecording`, `timeSpoofing` | `Documents/freerasp_report.json` | 2.2 MB |
| [MunEnvAudit.ipa](https://github.com/mun0602/ipa-checker/releases/download/v1.0.0/MunEnvAudit.ipa) | `com.mun.envaudit` | Nội bộ (EnvAudit) | Kiểm kê sâu thông số phần cứng, hệ điều hành, mạng, bộ nhớ, cảm biến và hồ sơ thiết bị iOS/iPadOS | Xuất trong hộp dữ liệu ứng dụng / màn hình | 48 KB |

## Mã kiểm tra toàn vẹn (SHA-256)

```text
ec8d0afbe85ee00a28824a9f798fc0ee7b80d69b70bff1e9fc586a2c0cefe49b  AntiFraudLab.ipa
79e713d16e3bc9bd92270f7e37f81a43af1725a38f44768e59d3f207bdd955c  IOSSecuritySuiteBench.ipa
a28f1a4a4c1b69f88bd3a2b3b7be3f54e136a8b64707dfcff18b9f31fba1f563  FreeRASPBench.ipa
4e375a43742da01ef8d4d9750cefdac68cb3a1323765517f236164c75c3f2dc1  MunEnvAudit.ipa
```

## Cách cài đặt và chạy nhanh trên IPM

```sh
# Cài toàn bộ bộ IPA kiểm thử lên thiết bị
ipm ipa install <device> ipas/AntiFraudLab.ipa
ipm ipa install <device> ipas/IOSSecuritySuiteBench.ipa
ipm ipa install <device> ipas/FreeRASPBench.ipa
ipm ipa install <device> ipas/MunEnvAudit.ipa

# Mở ứng dụng và lấy báo cáo JSON
ipm open <device> com.mun.antifraudlab
ipm app-data pull <device> com.mun.antifraudlab Documents/antifraud-report.json -o antifraud-report.json

ipm open <device> com.mun.iossecuritysuite.bench
ipm app-data pull <device> com.mun.iossecuritysuite.bench Documents/iossecuritysuite_report.json -o iossecuritysuite_report.json

ipm open <device> com.mun.freerasp.bench
ipm app-data pull <device> com.mun.freerasp.bench Documents/freerasp_report.json -o freerasp_report.json
```

## Mốc tham chiếu đã đo trên IPM (`iPhone14,7`, iOS 27.2.1)

- `AntiFraudLab v2`: **Overall 93/100** (`46/49 PASS`), **Software Stealth 99/100** (`42/43 PASS`, `0 FAIL`)
- `IOSSecuritySuite v2.3.0`: **12/12 PASS** (`overall_clean: true`)
- `Talsec freeRASP v9.0.0`: **12/15 CLEAN** (`appIntegrity`, `debug`, `hooks`, `passcode`, `passcodeChange`, `simulator`, `missingSecureEnclave`, `systemVPN`, `deviceID`, `screenshot`, `screenRecording`, `timeSpoofing`)
- Safari web fingerprint: `browserleaks.com/webgl` (`Apple Inc. / Apple GPU`), `iphey.com` (`Looks Trustworthy`)
