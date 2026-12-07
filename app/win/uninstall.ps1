# 空口归因 v3.0.0 · Windows 10/11 卸载脚本
$ErrorActionPreference = "SilentlyContinue"
$Dest = Join-Path $env:LOCALAPPDATA "Programs\AirtimeAnalyzer"
$DesktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "空口归因.lnk"
$StartDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\空口归因"

if (Test-Path $DesktopLnk) { Remove-Item -Force $DesktopLnk }
if (Test-Path $StartDir) { Remove-Item -Recurse -Force $StartDir }

Write-Host "已移除桌面与开始菜单快捷方式。" -ForegroundColor Yellow
Write-Host "程序目录: $Dest (如需彻底删除可手动删除该文件夹)"
Write-Host "历史取证数据保留在: $env:LOCALAPPDATA\AirtimeAnalyzer"
