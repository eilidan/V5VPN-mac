#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

echo "==> Building release binaries"
swift build -c release --product v5vpn
swift build -c release --product v5vpn-helper
swift build -c release --product V5VPNGui

APP="$PWD/V5VPN.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Helpers" "$APP/Contents/Resources"

cp ".build/release/V5VPNGui" "$APP/Contents/MacOS/V5VPN"
cp ".build/release/v5vpn" "$APP/Contents/Helpers/v5vpn"
cp ".build/release/v5vpn-helper" "$APP/Contents/Helpers/v5vpn-helper"
chmod +x "$APP/Contents/MacOS/V5VPN" "$APP/Contents/Helpers/v5vpn" "$APP/Contents/Helpers/v5vpn-helper"

# 应用图标：从 Sources/ICON 生成 AppIcon.icns
ICON_SRC="Sources/ICON/codicon_vm-connect.png"
if [ -f "$ICON_SRC" ]; then
  ICONSET="$(mktemp -d)/AppIcon.iconset"
  mkdir -p "$ICONSET"
  for size in 16 32 128 256 512; do
    sips -z $size $size "$ICON_SRC" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
    double=$((size * 2))
    sips -z $double $double "$ICON_SRC" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
  echo "==> AppIcon.icns 已生成"
fi

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>            <string>V5VPN</string>
    <key>CFBundleDisplayName</key>     <string>V5VPN</string>
    <key>CFBundleIdentifier</key>      <string>com.v5vpn.mac</string>
    <key>CFBundleVersion</key>         <string>1.0</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleExecutable</key>      <string>V5VPN</string>
    <key>CFBundleIconFile</key>        <string>AppIcon</string>
    <key>LSUIElement</key>             <true/>
    <key>CFBundlePackageType</key>     <string>APPL</string>
    <key>LSMinimumSystemVersion</key>  <string>13.0</string>
    <key>NSHighResolutionCapable</key> <true/>
    <key>NSPrincipalClass</key>        <string>NSApplication</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
</dict>
</plist>
PLIST

# Ad-hoc signature is enough for a locally built app.  Replace "-" with your
# Developer ID if you want to distribute it.
xattr -cr "$APP" 2>/dev/null || true
codesign --force --deep --sign - "$APP" >/dev/null 2>&1 || \
    echo "warning: codesign failed; the app may still run locally"

echo "==> Built $APP"
echo "    GUI : $APP/Contents/MacOS/V5VPN"
echo "    CLI : $APP/Contents/Helpers/v5vpn"
echo ""
echo "打开: open \"$APP\""
echo "命令行登录: \"$APP/Contents/Helpers/v5vpn\" login"
echo "命令行连接: sudo \"$APP/Contents/Helpers/v5vpn\" up"
