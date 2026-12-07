#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""空口归因 Windows 10/11 桌面启动器（零黑框、原生 Edge/Chrome 独立应用窗口）。

特性:
  * 单实例复用: 若本地后端已在运行, 直接唤醒已有会话窗口
  * 强制 UTF-8: 避免 Windows GBK 编码导致的中文日志异常
  * 自动寻找内置 Microsoft Edge / Google Chrome 以 --app 独立窗口模式打开
  * 关闭独立应用窗口后自动退出后台 server.py, 不留僵尸进程
"""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
APP_NAME = "AirtimeAnalyzer"
DATA_DIR = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), APP_NAME)
SESSION_FILE = os.path.join(DATA_DIR, "last_session.json")
EDGE_PROFILE = os.path.join(DATA_DIR, "edge_app_profile")
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def msgbox(title, text, err=False):
    if sys.platform == "win32":
        try:
            import ctypes
            flags = 0x10 if err else 0x40
            ctypes.windll.user32.MessageBoxW(0, str(text), str(title), flags)
            return
        except Exception:
            pass
    print(f"[{title}] {text}")


def find_app_browser():
    """优先查找 Win10/11 内置 Edge 或 Chrome, 以独立桌面应用窗口运行。"""
    candidates = []
    for env_k in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        base = os.environ.get(env_k)
        if not base:
            continue
        candidates.extend([
            os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"),
        ])
    for name in ("msedge.exe", "chrome.exe"):
        w = shutil.which(name)
        if w:
            candidates.append(w)
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return None


def check_existing_session():
    if not os.path.isfile(SESSION_FILE):
        return None
    try:
        with open(SESSION_FILE, encoding="utf-8") as f:
            s = json.load(f)
        addr, tok = s.get("addr"), s.get("token")
        if not addr or not tok:
            return None
        req = urllib.request.Request(
            f"http://{addr}/api/health",
            headers={"X-Token": tok},
        )
        with urllib.request.urlopen(req, timeout=1.5) as r:
            if r.getcode() == 200:
                return f"http://{addr}/?token={tok}"
    except Exception:
        pass
    return None


def launch_browser(url):
    browser = find_app_browser()
    if browser:
        os.makedirs(EDGE_PROFILE, exist_ok=True)
        cmd = [
            browser,
            f"--app={url}",
            "--window-size=1260,860",
            f"--user-data-dir={EDGE_PROFILE}",
            "--no-first-run",
            "--no-default-browser-check",
        ]
        return subprocess.Popen(cmd), True
    webbrowser.open(url)
    return None, False


def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    # 若后端已在运行, 直接打开窗口并退出本启动器
    existing_url = check_existing_session()
    if existing_url:
        launch_browser(existing_url)
        return 0

    # 查找内置 python.exe (优先 python.exe 跑无窗口子进程以捕获 stdout)
    py_exe = os.path.join(ROOT, "python", "python.exe")
    if not os.path.isfile(py_exe):
        py_exe = sys.executable
    server_py = os.path.join(HERE, "server.py")
    if not os.path.isfile(server_py):
        msgbox("空口归因启动失败", f"找不到后端脚本:\n{server_py}", err=True)
        return 1

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    proc = subprocess.Popen(
        [py_exe, server_py, "--port", "0", "--data-dir", DATA_DIR],
        cwd=HERE,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        creationflags=CREATE_NO_WINDOW,
    )

    url = None
    deadline = time.time() + 25.0
    err_lines = []
    try:
        while time.time() < deadline:
            if proc.poll() is not None:
                rem = proc.stdout.read().decode("utf-8", "replace") if proc.stdout else ""
                err_lines.append(rem)
                break
            line = proc.stdout.readline().decode("utf-8", "replace").strip() if proc.stdout else ""
            if not line:
                time.sleep(0.05)
                continue
            err_lines.append(line)
            if line.startswith("LISTENING "):
                parts = line.split()
                if len(parts) >= 4:
                    addr, tok = parts[1], parts[3]
                    url = f"http://{addr}/?token={tok}"
                    try:
                        with open(SESSION_FILE, "w", encoding="utf-8") as f:
                            json.dump({"addr": addr, "token": tok, "pid": proc.pid}, f)
                    except OSError:
                        pass
                    break
        if not url:
            msgbox(
                "空口归因启动失败",
                "本地服务未能在 25 秒内就绪。\n\n" + "\n".join(err_lines[-8:]),
                err=True,
            )
            return 1

        bproc, is_app_mode = launch_browser(url)
        if bproc is not None and is_app_mode:
            # 独立 Edge/Chrome 窗口退出后自动关闭后端
            bproc.wait()
        else:
            # 普通浏览器模式: 保持后端存活直至外部结束
            proc.wait()
        return 0
    finally:
        try:
            if os.path.isfile(SESSION_FILE):
                os.remove(SESSION_FILE)
        except OSError:
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
