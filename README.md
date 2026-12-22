# ipa-checker

Bộ sưu tập 7 tệp `.ipa` kiểm thử đa chiều ở mức chuyên sâu về bảo mật phần cứng, chống giả lập (anti-fraud / RASP), syscall trực tiếp `svc #0x80`, chứng thực Apple SEP/App Attest và dấu vân tay `WKWebView`/cảm biến dành cho thiết bị iOS và máy ảo iOS (IPM).

Tất cả các tệp `.ipa` đều biên dịch `arm64`, ký ad-hoc để cài trực tiếp lên máy ảo hoặc môi trường thử nghiệm, kèm mã nguồn tái dựng (`src/` + `build-new-ipas.sh`) và tự động xuất báo cáo JSON vào thư mục `Documents/`.

## Danh sách 7 IPA kiểm thử (`v1.1.0`)

| Tệp IPA | Bundle ID | Nguồn / Phiên bản | Phạm vi kiểm tra | Báo cáo JSON | Dung lượng |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [AntiFraudLab.ipa](https://github.com/mun0602/ipa-checker/releases/download/v1.1.0/AntiFraudLab.ipa) | `com.mun.antifraudlab` | Nội bộ (v2 — 49 kiểm tra / 8 nhóm) | Signing/CSOPS, Secure Enclave (EC P-256 sign/verify), DeviceCheck, App Attest, Biometrics, Keychain, Kernel/VM sysctl, Metal GPU, IOKit, APFS, Sandbox, CoreMotion/MSSDK, Battery, Network/MAC/Proxy, Built-In Microphone, Camera, CSPRNG/Clock | `Documents/antifraud-report.json` | 50 KB |
| [IOSSecuritySuiteBench.ipa](https://github.com/mun0602/ipa-checker/releases/download/v1.1.0/IOSSecuritySuiteBench.ipa) | `com.mun.iossecuritysuite.bench` | `securing/IOSSecuritySuite` v2.3.0 (nguyên bản, commit `7436aea7`) | 14 kiểm tra công khai: Jailbreak (3 chế độ), Debugger, Parent PID, Emulator, Reverse Engineering (port/dylib), Proxy & VPN, Tampering, Watchpoint, Mach-O hash, Loaded Dylibs, Lockdown Mode | `Documents/iossecuritysuite_report.json` | 86 KB |
| [FreeRASPBench.ipa](https://github.com/mun0602/ipa-checker/releases/download/v1.1.0/FreeRASPBench.ipa) | `com.mun.freerasp.bench` | `talsec/Free-RASP-iOS` v9.0.0 (nguyên bản `TalsecRuntime.framework`, commit `74ea218b`) | 15 callback `SecurityThreat` trong cửa sổ 5 giây (`appIntegrity`, `privilegedAccess`, `debug`, `hooks`, `passcode`, `passcodeChange`, `simulator`, `missingSecureEnclave`, `systemVPN`, `deviceBinding`, `deviceID`, `unofficialStore`, `screenshot`, `screenRecording`, `timeSpoofing`) | `Documents/freerasp_report.json` | 2.2 MB |
| [DirectSyscallBench.ipa](https://github.com/mun0602/ipa-checker/releases/download/v1.1.0/DirectSyscallBench.ipa) | `com.mun.directsyscall.bench` | Nội bộ (v1.0.0 — `src/DirectSyscallBench`) | 12 kiểm tra thuần ARM64 `svc #0x80` bỏ qua `libc`: `getpid`/`getppid`, `fork`, `sysctl P_TRACED`, `csops` status/category, `stat64`/`access` 21 đường dẫn JB+VM, `DTTJailbreakDetection` symlink (`lstat64`), ghi ngoài container, `opendir` 5 thư mục nhạy cảm, quét cổng loopback (27042/27043/27048/8080/22), quét trang RWX `vm_region_recurse_64`, hash `__TEXT,__text` và `dladdr` kiểm tra hook `libc` | `Documents/directsyscall_report.json` | 16 KB |
| [AppAttestBench.ipa](https://github.com/mun0602/ipa-checker/releases/download/v1.1.0/AppAttestBench.ipa) | `com.mun.appattest.bench` | Nội bộ (v1.0.0 — `src/AppAttestBench`) | Kiểm tra trọn vòng Secure Enclave (P-256 keygen + ECDSA-SHA256 sign/verify + ECDH 32B đối chiếu 2 chiều), `LocalAuthentication` (`Biometrics`, `DeviceOwnerAuthentication`, `domainState.biometry.stateHash`), `DCDevice` (`isSupported` + `generateToken`), `DCAppAttestService` (`isSupported` + `generateKey` + `attestKey`) | `Documents/appattest_report.json` | 19 KB |
| [WebViewFingerprintBench.ipa](https://github.com/mun0602/ipa-checker/releases/download/v1.1.0/WebViewFingerprintBench.ipa) | `com.mun.webviewfp.bench` | Nội bộ (v1.0.0 — `src/WebViewFingerprintBench`) | Đo fingerprint ngay trong `WKWebView` nội bộ (Canvas hash, WebGL 2 Vendor/Renderer/hash, OfflineAudioContext hash, WebRTC ICE leak, Navigator/Screen/TZ), phím mở nhanh `browserleaks`/`iphey`/`creepjs`, kèm bảng đồ thị số thời gian thực `CoreMotion` + `UITouch` (`majorRadius`, `force`) | `Documents/webviewfp_report.json` | 20 KB |
| [MunEnvAudit.ipa](https://github.com/mun0602/ipa-checker/releases/download/v1.1.0/MunEnvAudit.ipa) | `com.mun.envaudit` | Nội bộ (EnvAudit) | Kiểm kê sâu thông số phần cứng, hệ điều hành, mạng, bộ nhớ, cảm biến và hồ sơ thiết bị iOS/iPadOS | Giao diện / hộp dữ liệu app | 48 KB |

## Mã kiểm tra toàn vẹn (SHA-256)

```text
ec8d0afbe85ee00a28824a9f798fc0ee7b80d69b70bff1e9fc586a2c0cefe49b  AntiFraudLab.ipa
0a48b7c3c8d1c84511c7d8e24aebd20db7dbf03b8d2b6984d70524d3e2088975  AppAttestBench.ipa
a98d847b4ad001dc423a177855ec86fb2883db679909cebbbe302de2789997c0  DirectSyscallBench.ipa
a28f1a4a4c1b69f88bd3a2b3b7be3f54e136a8b64707dfcff18b9f31fba1f563  FreeRASPBench.ipa
79e713d16e3bc9bd92270f7e737f81a43af1725a38f44768e59d3f207bdd955c  IOSSecuritySuiteBench.ipa
4e375a43742da01ef8d4d9750cefdac68cb3a1323765517f236164c75c3f2dc1  MunEnvAudit.ipa
356598656d6aae2428133654f618dc9a91ea2e29cc4f24e9208161f18ee77d6f  WebViewFingerprintBench.ipa
```

## Cách cài đặt và chạy nhanh trên IPM

```sh
# Cài toàn bộ 7 IPA kiểm thử lên thiết bị
for ipa in ipas/*.ipa; do ipm ipa install <device> "$ipa"; done

# Mở ứng dụng và lấy báo cáo JSON
ipm open <device> com.mun.antifraudlab
ipm app-data pull <device> com.mun.antifraudlab Documents/antifraud-report.json -o antifraud-report.json

ipm open <device> com.mun.iossecuritysuite.bench
ipm app-data pull <device> com.mun.iossecuritysuite.bench Documents/iossecuritysuite_report.json -o iossecuritysuite_report.json

ipm open <device> com.mun.freerasp.bench
ipm app-data pull <device> com.mun.freerasp.bench Documents/freerasp_report.json -o freerasp_report.json

ipm open <device> com.mun.directsyscall.bench
ipm app-data pull <device> com.mun.directsyscall.bench Documents/directsyscall_report.json -o directsyscall_report.json

ipm open <device> com.mun.appattest.bench
ipm app-data pull <device> com.mun.appattest.bench Documents/appattest_report.json -o appattest_report.json

ipm open <device> com.mun.webviewfp.bench
ipm app-data pull <device> com.mun.webviewfp.bench Documents/webviewfp_report.json -o webviewfp_report.json
```

## Mốc tham chiếu đã đo thực tế trên IPM (`iPhone14,7`, iOS 27.2.1)

- `AntiFraudLab v2`: **Overall 93/100** (`46/49 PASS`), **Software Stealth 99/100** (`42/43 PASS`, `0 FAIL`)
- `IOSSecuritySuite v2.3.0`: **12/12 PASS** (`overall_clean: true`)
- `DirectSyscallBench v1.0.0` (`svc #0x80`): **12/12 PASS** (`0 FAIL`, `0 RWX pages`, `flags=0x20007b01`, `cat=3`)
- `Talsec freeRASP v9.0.0`: **12/15 CLEAN** (`appIntegrity`, `debug`, `hooks`, `passcode`, `passcodeChange`, `simulator`, `missingSecureEnclave`, `systemVPN`, `deviceID`, `screenshot`, `screenRecording`, `timeSpoofing`)
- `AppAttestBench v1.0.0`: **8 PASS · 2 INFO · 0 FAIL** (`SEP P-256 keygen/ECDSA/ECDH 32B match`, `Face ID Enrolled`, `Passcode Available`, `domainState.stateHash 32B`, `DeviceCheck` & `App Attest isSupported=YES`; 2 mục INFO ghi nhận giới hạn BAA phần cứng Apple trên Soft-SEP)
- `WebViewFingerprintBench v1.0.0`: `Apple Inc. / Apple GPU` (`WebGL 2.0`, `maxTex=16384`, `390x844@3x`, `webdriver=false`, `0 WebRTC leak`, `CoreMotion` live) + Safari `iphey.com` (`Looks Trustworthy`)
