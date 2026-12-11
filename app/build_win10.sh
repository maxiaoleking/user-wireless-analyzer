#!/bin/bash
# 构建通用 Windows 10/11 (x64) 零依赖自包含安装包: 空口归因-4.0.1-Win10-x64.zip
# 可直接在 macOS 上交叉打包，目标 Win10 电脑无需安装 Python、无需联网、无需管理员权限
set -euo pipefail
cd "$(dirname "$0")"
TOOLCHAIN="$(cd .. && pwd)"
B="$PWD/build"
WIN_PYVER="3.12.8"
WIN_ZIP="python-${WIN_PYVER}-embed-amd64.zip"
WIN_URL="https://www.python.org/ftp/python/${WIN_PYVER}/${WIN_ZIP}"
STAGE="$B/win10/空口归因-Win10"
OUT_ZIP="$B/空口归因-4.0.1-Win10-x64.zip"

mkdir -p "$B/cache"

echo "[1/7] 获取官方 Python ${WIN_PYVER} Windows x64 Embeddable 运行时"
if [ ! -f "$B/cache/$WIN_ZIP" ]; then
  curl -fL --retry 3 -o "$B/cache/$WIN_ZIP" "$WIN_URL"
fi

echo "[2/7] 组装 Windows 10 目录结构"
rm -rf "$STAGE"
mkdir -p "$STAGE/python" "$STAGE/pydeps" "$STAGE/app/web"
unzip -q -o "$B/cache/$WIN_ZIP" -d "$STAGE/python"

# 配置 python312._pth 使嵌入式 Python 自动加载 app 与 pydeps
cat > "$STAGE/python/python312._pth" <<'PTH'
python312.zip
.
..\app
..\pydeps
import site
PTH

echo "[3/7] 同步纯 Python 依赖 (openpyxl) 与 v4.0.1 全量业务代码"
if [ ! -d "$B/pydeps/openpyxl" ]; then
  echo "ERROR: 缺少 $B/pydeps/openpyxl，请先安装 openpyxl 到 $B/pydeps" >&2
  exit 1
fi
cp -R "$B/pydeps/." "$STAGE/pydeps/"
cp server.py "$STAGE/app/"
cp win/win_launcher.pyw "$STAGE/app/"
cp web/index.html web/app.js web/style.css "$STAGE/app/web/"
for f in aruba_ro.py locate.py collect.py analyze.py report.py; do
  cp "$TOOLCHAIN/$f" "$STAGE/app/"
done

echo "[4/7] 生成 Windows 图标 AppIcon.ico"
if [ -f icon.png ]; then
  TMP_PNG="$B/cache/icon_256.png"
  sips -z 256 256 icon.png --out "$TMP_PNG" >/dev/null
  python3 - "$TMP_PNG" "$STAGE/AppIcon.ico" <<'PY'
import struct, sys
png = open(sys.argv[1], "rb").read()
# 标准 Windows ICO (内嵌 256x256 PNG, Vista/Win7/Win10/Win11 原生支持)
header = struct.pack("<HHH", 0, 1, 1)
entry = struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(png), 6 + 16)
with open(sys.argv[2], "wb") as f:
    f.write(header + entry + png)
PY
fi

echo "[5/7] 编译单文件启动器 空口归因.exe (可选: 需 mingw-w64 或 llvm-mingw 工具链)"
MINGW_CC=""
for c in x86_64-w64-mingw32-clang x86_64-w64-mingw32-gcc; do
  if command -v "$c" >/dev/null 2>&1; then MINGW_CC="$(command -v "$c")"; break; fi
done
if [ -z "$MINGW_CC" ]; then
  for d in "$HOME"/.local/opt/llvm-mingw*/bin /opt/homebrew/bin /usr/local/bin; do
    for c in x86_64-w64-mingw32-clang x86_64-w64-mingw32-gcc; do
      if [ -x "$d/$c" ]; then MINGW_CC="$d/$c"; break 2; fi
    done
  done
fi
if [ -n "$MINGW_CC" ]; then
  RC=""
  for r in "$(dirname "$MINGW_CC")/x86_64-w64-mingw32-windres" "$(dirname "$MINGW_CC")/llvm-windres"; do
    if [ -x "$r" ]; then RC="$r"; break; fi
  done
  printf '1 ICON "AppIcon.ico"\n' > "$B/cache/launcher.rc"
  RES=""
  if [ -n "$RC" ]; then
    if ( cd "$STAGE" && "$RC" -i "$B/cache/launcher.rc" -o "$B/cache/launcher_res.o" -O coff --include-dir . ); then
      RES="$B/cache/launcher_res.o"
    else
      echo "   warn: 图标资源编译失败, 将生成无图标 exe"
    fi
  fi
  "$MINGW_CC" -O2 -s -mwindows -o "$STAGE/空口归因.exe" win/launcher.c $RES
  ls -lh "$STAGE/空口归因.exe"
else
  echo "   跳过: 未找到 mingw-w64 工具链 (brew install mingw-w64 或 llvm-mingw)，保留 VBS/BAT 启动器"
fi

echo "[6/7] 生成 Windows 启动器、一键安装/卸载脚本与使用说明"
python3 - "$STAGE" "$PWD/win" <<'PY'
import os, sys
stage, win_dir = sys.argv[1], sys.argv[2]

def write_crlf(path, text, encoding="utf-8-sig"):
    with open(path, "w", encoding=encoding, newline="\r\n") as f:
        f.write(text)

# 1. 无黑框 VBS 启动器 (UTF-16LE / ASCII 安全，用相对路径)
write_crlf(os.path.join(stage, "启动空口归因.vbs"), """\
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
base = fso.GetParentFolderName(WScript.ScriptFullName)
pyw = base & "\\python\\pythonw.exe"
script = base & "\\app\\win_launcher.pyw"
sh.CurrentDirectory = base & "\\app"
sh.Run Chr(34) & pyw & Chr(34) & " " & Chr(34) & script & Chr(34), 0, False
""", encoding="ascii")

# 2. 备用 BAT 启动器 (若企业组策略禁用 VBS)
write_crlf(os.path.join(stage, "启动空口归因.bat"), """\
@echo off
chcp 65001 >nul
setlocal
set "BASE=%~dp0"
set "PYTHONUTF8=1"
start "" "%BASE%python\\pythonw.exe" "%BASE%app\\win_launcher.pyw"
""", encoding="ascii")

# 3. 一键安装脚本 (免管理员权限，调用 UTF-8 BOM PowerShell)
write_crlf(os.path.join(stage, "安装到本机.bat"), """\
@echo off
chcp 65001 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
pause
""", encoding="ascii")

# 4. 卸载脚本
write_crlf(os.path.join(stage, "卸载空口归因.bat"), """\
@echo off
chcp 65001 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1"
pause
""", encoding="ascii")

# 5. install.ps1 & uninstall.ps1 (必须带 UTF-8 BOM 以防 Win10 PowerShell 5.1 中文乱码)
for ps in ("install.ps1", "uninstall.ps1"):
    src = open(os.path.join(win_dir, ps), encoding="utf-8").read()
    write_crlf(os.path.join(stage, ps), src, encoding="utf-8-sig")

# 6. Win10 安装与使用说明.txt
readme_win = """\
======================================================================
  空口归因 v4.0.1 · Windows 10 / 11 通用版安装与使用说明
  Aruba AOS8 全栈 6 维只读无线故障取证工具 (零配置下发 / show-only)
======================================================================

一、运行环境要求
  - Windows 10 / Windows 11 (64 位)
  - 无需安装 Python、无需联网下载依赖、无需管理员权限
  - 已内置官方签名的 Python 3.12 运行时与 openpyxl，自动以 Edge/Chrome 独立窗口运行

二、两种使用方式
  【方式 A：一键安装到桌面与开始菜单（推荐）】
  1. 将整个压缩包完整解压到任意目录（不要直接在压缩包内双击运行）。
  2. 双击运行「安装到本机.bat」。
  3. 自动安装到 %LOCALAPPDATA%\\Programs\\AirtimeAnalyzer，并在桌面与开始菜单创建「空口归因」快捷方式，安装后自动启动。

  【方式 B：绿色免安装直接运行】
  1. 解压后双击根目录「空口归因.exe」（单文件 GUI 启动器，无控制台黑框，不依赖 Windows Script Host）。
  2. 若无「空口归因.exe」，双击「启动空口归因.vbs」；若企业组策略禁用了 VBS，则双击「启动空口归因.bat」。

三、数据归档与安全边界
  - 所有取证源数据、Excel/HTML 报告归档在本机：%LOCALAPPDATA%\\AirtimeAnalyzer\\runs\\
  - 账号密码仅驻留本次任务内存，任务结束立即清空，绝不写入磁盘。
  - 全程仅执行只读 show 命令，绝不自动下发配置或执行 write memory。

四、卸载
  - 双击「卸载空口归因.bat」移除桌面与开始菜单快捷方式；如需清空历史数据，删除 %LOCALAPPDATA%\\AirtimeAnalyzer 目录即可。
"""
write_crlf(os.path.join(stage, "Win10安装与使用说明.txt"), readme_win, encoding="utf-8-sig")
PY

echo "[7/7] 打包通用 Win10 ZIP 分发包 (UTF-8 标准标志位，防止 Win10 解压中文乱码)"
rm -f "$OUT_ZIP"
python3 - "$B/win10" "$OUT_ZIP" <<'PY'
import os, sys, zipfile
root, out_zip = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        for fn in filenames:
            if fn == ".DS_Store":
                continue
            full = os.path.join(dirpath, fn)
            arc = os.path.relpath(full, root).replace(os.sep, "/")
            zf.write(full, arc)
PY

echo "DONE"
ls -lh "$OUT_ZIP"
