#!/bin/bash
# 构建 空口归因.app (universal: arm64 + x86_64) 与 dmg 安装镜像
set -euo pipefail
cd "$(dirname "$0")"
TOOLCHAIN="$(cd .. && pwd)"
B="$PWD/build"
PYVER="3.12.16+20261201"
REL="20261201"
mkdir -p "$B/cache"

echo "[1/7] Python 运行时 (双架构, 自包含)"
for a in aarch64 x86_64; do
  case "$a" in aarch64) d=arm64 ;; *) d="$a" ;; esac
  tar="cpython-${PYVER}-${a}-apple-darwin-install_only.tar.gz"
  if [ ! -f "$B/cache/$tar" ]; then
    curl -fL --retry 3 -o "$B/cache/$tar" \
      "https://github.com/astral-sh/python-build-standalone/releases/download/${REL}/${tar//+/%2B}"
  fi
  if [ ! -x "$B/python-$d/bin/python3" ]; then
    mkdir -p "$B/python-$d"
    tar xzf "$B/cache/$tar" -C "$B/python-$d" --strip-components=1
  fi
done

echo "[2/7] 纯 Python 依赖 (openpyxl, 架构无关)"
if [ ! -d "$B/pydeps/openpyxl" ]; then
  /usr/local/bin/python3 -m pip install --quiet --target "$B/pydeps" "openpyxl>=3.1"
fi

echo "[3/7] Swift 原生窗口壳 (universal)"
swiftc -O -target arm64-apple-macos11.0 shell/main.swift -o "$B/shell-arm64"
swiftc -O -target x86_64-apple-macos11.0 shell/main.swift -o "$B/shell-x86_64"
lipo -create "$B/shell-arm64" "$B/shell-x86_64" -output "$B/AirtimeAnalyzer"

echo "[4/7] 组装 .app"
APP="$B/空口归因.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/app/web"
cp "$B/AirtimeAnalyzer" "$APP/Contents/MacOS/"
cp shell/Info.plist "$APP/Contents/"
cp -R "$B/python-arm64" "$B/python-x86_64" "$B/pydeps" "$APP/Contents/Resources/"
cp server.py "$APP/Contents/Resources/app/"
cp web/index.html web/app.js web/style.css "$APP/Contents/Resources/app/web/"
for f in aruba_ro.py locate.py collect.py analyze.py report.py; do
  cp "$TOOLCHAIN/$f" "$APP/Contents/Resources/app/"
done

echo "[5/7] 图标"
if [ -f "$B/AppIcon.icns" ]; then
  cp "$B/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
elif [ -f icon.png ]; then
  IS="$B/AppIcon.iconset"; rm -rf "$IS"; mkdir -p "$IS"
  for s in 16 32 128 256 512; do
    sips -z "$s" "$s" icon.png --out "$IS/icon_${s}x${s}.png" >/dev/null
    d=$((s * 2))
    sips -z "$d" "$d" icon.png --out "$IS/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$IS" -o "$B/AppIcon.icns"
  cp "$B/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
fi

echo "[6/7] ad-hoc 签名"
codesign --force --deep --sign - "$APP" 2>&1 | tail -1

echo "[7/7] dmg 安装镜像"
DMGROOT="$B/dmgroot"; rm -rf "$DMGROOT"; mkdir -p "$DMGROOT"
cp -R "$APP" "$DMGROOT/"
cp 安装说明.md "$DMGROOT/"
ln -s /Applications "$DMGROOT/Applications"
hdiutil create -volname "空口归因" -srcfolder "$DMGROOT" -ov -format UDZO \
  "$B/空口归因-4.0.1.dmg" >/dev/null

echo "DONE"
echo "  App: $APP"
echo "  DMG: $B/空口归因-4.0.1.dmg"