# 空口归因 v4.0.0 · Windows 10/11 安装脚本 (无需管理员权限)
$ErrorActionPreference = "Stop"
$Src = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dest = Join-Path $env:LOCALAPPDATA "Programs\AirtimeAnalyzer"

Write-Host "正在安装 空口归因 v4.0.0 到: $Dest ..." -ForegroundColor Cyan
if (Test-Path $Dest) {
    Remove-Item -Recurse -Force $Dest
}
New-Item -ItemType Directory -Path $Dest -Force | Out-Null

foreach ($item in @("python", "pydeps", "app", "AppIcon.ico", "空口归因.exe", "启动空口归因.vbs", "启动空口归因.bat", "卸载空口归因.bat", "uninstall.ps1", "Win10安装与使用说明.txt")) {
    $p = Join-Path $Src $item
    if (Test-Path $p) {
        Copy-Item -Recurse -Force $p (Join-Path $Dest $item)
    }
}

$Wsh = New-Object -ComObject WScript.Shell
$TargetVbs = Join-Path $Dest "启动空口归因.vbs"
$TargetExe = Join-Path $Dest "空口归因.exe"
$IconPath = Join-Path $Dest "AppIcon.ico"

# 优先使用单文件启动器 空口归因.exe；缺失时回退到 VBS 启动器
if (Test-Path $TargetExe) { $LaunchTarget = $TargetExe; $LaunchArgs = "" }
else { $LaunchTarget = "wscript.exe"; $LaunchArgs = "`"$TargetVbs`"" }

# 1. 创建桌面快捷方式
$DesktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "空口归因.lnk"
$sc1 = $Wsh.CreateShortcut($DesktopLnk)
$sc1.TargetPath = $LaunchTarget
$sc1.Arguments = $LaunchArgs
$sc1.WorkingDirectory = $Dest
if (Test-Path $IconPath) { $sc1.IconLocation = "$IconPath,0" }
$sc1.Description = "Aruba AOS8 全栈 6 维只读无线故障取证工具"
$sc1.Save()

# 2. 创建开始菜单快捷方式
$StartDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\空口归因"
New-Item -ItemType Directory -Path $StartDir -Force | Out-Null
$StartLnk = Join-Path $StartDir "空口归因.lnk"
$sc2 = $Wsh.CreateShortcut($StartLnk)
$sc2.TargetPath = $LaunchTarget
$sc2.Arguments = $LaunchArgs
$sc2.WorkingDirectory = $Dest
if (Test-Path $IconPath) { $sc2.IconLocation = "$IconPath,0" }
$sc2.Description = "Aruba AOS8 全栈 6 维只读无线故障取证工具"
$sc2.Save()

Write-Host ""
Write-Host "安装完成！已创建桌面快捷方式与开始菜单入口。" -ForegroundColor Green
Write-Host "安装路径: $Dest"
Write-Host "数据归档: $env:LOCALAPPDATA\AirtimeAnalyzer\runs"
Write-Host ""
Start-Process $LaunchTarget -ArgumentList $LaunchArgs
