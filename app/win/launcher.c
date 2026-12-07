/*
 * 空口归因 · Windows 10/11 单文件启动器 (GUI, 无控制台黑框)
 * ------------------------------------------------------------------
 * 作用: 由 zip 根目录的 空口归因.exe 定位同目录下自带的嵌入式
 *       python\pythonw.exe 与 app\win_launcher.pyw, 以隐藏窗口方式拉起。
 * 编译: x86_64-w64-mingw32-gcc -municode -mwindows -O2 -s \
 *         launcher.c launcher_res.o -o "空口归因.exe"
 * 说明: 不使用 VBS, 规避企业组策略禁用 Windows Script Host 的情形。
 */
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <stdio.h>

static void show_err(const wchar_t *msg)
{
    MessageBoxW(NULL, msg, L"空口归因", MB_ICONERROR | MB_OK);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmdAnsi, int nShow)
{
    wchar_t self[MAX_PATH + 2];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH + 2)) {
        show_err(L"无法定位程序自身路径。");
        return 1;
    }

    wchar_t dir[MAX_PATH + 2];
    wcsncpy(dir, self, MAX_PATH + 2);
    dir[MAX_PATH + 1] = L'\0';
    wchar_t *slash = wcsrchr(dir, L'\\');
    if (slash) *slash = L'\0';

    wchar_t py[MAX_PATH * 2], app[MAX_PATH * 2];
    _snwprintf(py, MAX_PATH * 2, L"%s\\python\\pythonw.exe", dir);
    _snwprintf(app, MAX_PATH * 2, L"%s\\app\\win_launcher.pyw", dir);

    if (GetFileAttributesW(py) == INVALID_FILE_ATTRIBUTES) {
        show_err(L"缺少 python\\pythonw.exe。\n\n请将压缩包完整解压到本地磁盘后再运行本程序（不要在压缩包内直接双击）。");
        return 2;
    }
    if (GetFileAttributesW(app) == INVALID_FILE_ATTRIBUTES) {
        show_err(L"缺少 app\\win_launcher.pyw。\n\n请将压缩包完整解压到本地磁盘后再运行本程序（不要在压缩包内直接双击）。");
        return 2;
    }

    wchar_t cmdline[MAX_PATH * 4];
    _snwprintf(cmdline, MAX_PATH * 4, L"\"%s\" \"%s\"", py, app);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    ZeroMemory(&pi, sizeof(pi));

    if (!CreateProcessW(py, cmdline, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, dir, &si, &pi)) {
        wchar_t buf[256];
        _snwprintf(buf, 256, L"启动本地服务失败 (error %lu)。\n\n请确认已将整个文件夹解压到本地磁盘。", GetLastError());
        show_err(buf);
        return 3;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
