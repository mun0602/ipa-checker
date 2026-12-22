#!/usr/bin/env bash
set -euo pipefail
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

make_plist() {
  local out="$1" name="$2" bid="$3" scene="$4"
  cat >"$out" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>${name}</string>
  <key>CFBundleIdentifier</key><string>${bid}</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>${name}</string>
  <key>CFBundleDisplayName</key><string>${name}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSRequiresIPhoneOS</key><true/>
  <key>MinimumOSVersion</key><string>16.0</string>
  <key>UIApplicationSceneManifest</key><dict>
    <key>UIApplicationSupportsMultipleScenes</key><false/>
    <key>UISceneConfigurations</key><dict>
      <key>UIWindowSceneSessionRoleApplication</key><array><dict>
        <key>UISceneConfigurationName</key><string>Default</string>
        <key>UISceneDelegateClassName</key><string>${scene}</string>
      </dict></array>
    </dict>
  </dict>
  <key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array>
  <key>UILaunchScreen</key><dict/>
  <key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>
</dict></plist>
EOF
}

build_objc_ipa() {
  local name="$1" bid="$2" scene="$3" src="$4"
  shift 4
  local stage="$TMP/$name"
  local app="$stage/Payload/${name}.app"
  mkdir -p "$app"
  xcrun --sdk iphoneos clang -arch arm64 -isysroot "$SDK" -miphoneos-version-min=16.0 \
    -fobjc-arc -O2 -Wall -Wextra -Wno-unused-parameter \
    "$@" "$src" -o "$app/$name"
  make_plist "$app/Info.plist" "$name" "$bid" "$scene"
  plutil -lint "$app/Info.plist" >/dev/null
  codesign -s - --force --deep "$app"
  codesign --verify --deep --strict "$app"
  (cd "$stage" && zip -qr "$ROOT/ipas/${name}.ipa" Payload)
  echo "Built $ROOT/ipas/${name}.ipa ($(stat -f%z "$ROOT/ipas/${name}.ipa") bytes)"
}

build_objc_ipa DirectSyscallBench com.mun.directsyscall.bench DSBSceneDelegate \
  "$ROOT/src/DirectSyscallBench/main.m" -framework UIKit -framework Foundation

build_objc_ipa AppAttestBench com.mun.appattest.bench AABSceneDelegate \
  "$ROOT/src/AppAttestBench/main.m" -framework UIKit -framework Foundation -framework Security -framework LocalAuthentication -framework DeviceCheck

build_objc_ipa WebViewFingerprintBench com.mun.webviewfp.bench WVFSceneDelegate \
  "$ROOT/src/WebViewFingerprintBench/main.m" -framework UIKit -framework Foundation -framework CoreGraphics -framework WebKit -framework CoreMotion

(cd "$ROOT/ipas" && shasum -a 256 *.ipa > "$ROOT/SHA256SUMS.txt")
cat "$ROOT/SHA256SUMS.txt"
