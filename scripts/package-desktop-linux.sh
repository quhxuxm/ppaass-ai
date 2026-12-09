#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$ROOT/desktop-agent-ui/Cargo.toml" | head -n 1)"
ARCH="$(dpkg --print-architecture)"
OUT_DIR="$ROOT/dist/linux"
NAME="ppaass-desktop-agent_${VERSION}_${ARCH}"
STAGE="$OUT_DIR/$NAME"

rm -rf "$OUT_DIR"
mkdir -p "$STAGE/usr/bin/resources/config" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/icons/hicolor/128x128/apps" \
  "$STAGE/DEBIAN"

cargo build --release --locked -p desktop-agent-ui --manifest-path "$ROOT/Cargo.toml"

cp "$ROOT/target/release/desktop-agent-ui" "$STAGE/usr/bin/desktop-agent-ui"
cp "$ROOT/config/agent.toml" "$STAGE/usr/bin/resources/config/agent.toml"
cp "$ROOT/desktop-agent-ui/icons/128x128.png" \
  "$STAGE/usr/share/icons/hicolor/128x128/apps/ppaass-desktop-agent.png"

cat > "$STAGE/usr/share/applications/ppaass-desktop-agent.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=PPAASS Desktop Agent
Comment=PPAASS desktop proxy agent
Exec=desktop-agent-ui
Icon=ppaass-desktop-agent
Terminal=false
Categories=Network;Utility;
DESKTOP

INSTALLED_SIZE="$(du -sk "$STAGE/usr" | cut -f1)"
cat > "$STAGE/DEBIAN/control" <<CONTROL
Package: ppaass-desktop-agent
Version: $VERSION
Architecture: $ARCH
Maintainer: PPAASS
Installed-Size: $INSTALLED_SIZE
Depends: libgtk-3-0, libayatana-appindicator3-1, libxkbcommon0, libwayland-client0, libx11-6, libfontconfig1, libfreetype6, libvulkan1
Section: net
Priority: optional
Description: PPAASS Desktop Agent
 PPAASS desktop agent with login, managed proxy and TUN support.
CONTROL

cat > "$STAGE/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if command -v setcap >/dev/null 2>&1; then
  setcap cap_net_admin,cap_net_raw+ep /usr/bin/desktop-agent-ui || true
fi
POSTINST
chmod 0755 "$STAGE/DEBIAN/postinst"

dpkg-deb --build --root-owner-group "$STAGE" "$OUT_DIR/$NAME.deb" >/dev/null
tar -czf "$OUT_DIR/$NAME.tar.gz" -C "$STAGE" usr
echo "$OUT_DIR/$NAME.deb"
