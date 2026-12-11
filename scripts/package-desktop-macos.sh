#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$ROOT/desktop-agent-ui/Cargo.toml" | head -n 1)"
APP_NAME="PPAASS Desktop Agent"
OUT_DIR="$ROOT/dist/macos"
APP_DIR="$OUT_DIR/$APP_NAME.app"

rm -rf "$OUT_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources/config" "$APP_DIR/Contents/Resources/icons"

cargo build --release --locked -p desktop-agent-ui --manifest-path "$ROOT/Cargo.toml"

cp "$ROOT/target/release/desktop-agent-ui" "$APP_DIR/Contents/MacOS/desktop-agent-ui"
cp "$ROOT/config/agent.toml" "$APP_DIR/Contents/Resources/config/agent.toml"
cp "$ROOT/desktop-agent-ui/icons/icon.icns" "$APP_DIR/Contents/Resources/icon.icns"
cp "$ROOT/desktop-agent-ui/icons/app-icon.svg" "$APP_DIR/Contents/Resources/icons/app-icon.svg"
cp "$ROOT/desktop-agent-ui/icons/icon.png" "$APP_DIR/Contents/Resources/icons/icon.png"

cat > "$APP_DIR/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleDisplayName</key>
  <string>$APP_NAME</string>
  <key>CFBundleExecutable</key>
  <string>desktop-agent-ui</string>
  <key>CFBundleIconFile</key>
  <string>icon.icns</string>
  <key>CFBundleIdentifier</key>
  <string>com.ppaass.agent</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>$APP_NAME</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>$VERSION</string>
  <key>CFBundleVersion</key>
  <string>$VERSION</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$APP_DIR" >/dev/null 2>&1 || true

DMG="$OUT_DIR/PPAASS-Desktop-Agent-$VERSION.dmg"
hdiutil create -volname "$APP_NAME" -srcfolder "$APP_DIR" -ov -format UDZO "$DMG" >/dev/null
echo "$DMG"
