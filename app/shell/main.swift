import Cocoa
import WebKit

let bundleID = "local.ops.airtime-analyzer"

func machineArch() -> String {
    var size = 0
    sysctlbyname("hw.machine", nil, &size, nil, 0)
    var buf = [CChar](repeating: 0, count: size)
    sysctlbyname("hw.machine", &buf, &size, nil, 0)
    let m = String(cString: buf)
    return m.hasPrefix("arm") ? "arm64" : "x86_64"
}

final class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate {
    var window: NSWindow!
    var web: WKWebView!
    var backend: Process?
    var backendPipe: Pipe?
    var buf = Data()
    var loaded = false
    var terminating = false
    var homeURL: URL?

    func applicationDidFinishLaunching(_ note: Notification) {
        // 单实例
        let others = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
            .filter { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }
        if let other = others.first {
            other.activate(options: [.activateAllWindows])
            NSApp.terminate(nil)
            return
        }
        buildMenu()
        buildWindow()
        startBackend()
    }

    func buildWindow() {
        let cfg = WKWebViewConfiguration()
        cfg.preferences.setValue(true, forKey: "developerExtrasEnabled")
        web = WKWebView(frame: NSRect(x: 0, y: 0, width: 1240, height: 860), configuration: cfg)
        web.navigationDelegate = self
        web.uiDelegate = self
        web.setValue(false, forKey: "drawsBackground")
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1240, height: 860),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "空口归因 · Aruba 只读空口取证"
        window.contentView = web
        window.minSize = NSSize(width: 980, height: 640)
        window.center()
        window.setFrameAutosaveName("MainWindow")
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        let html = "<html><body style='background:#f7f8fa;color:#5b667a;font:14px -apple-system;display:flex;height:100vh;align-items:center;justify-content:center'>正在启动本地服务…</body></html>"
        web.loadHTMLString(html, baseURL: nil)
    }

    func startBackend() {
        guard let res = Bundle.main.resourceURL else { return fail("找不到 Resources") }
        let arch = machineArch()
        let py = res.appendingPathComponent("python-\(arch)/bin/python3")
        let server = res.appendingPathComponent("app/server.py")
        guard FileManager.default.fileExists(atPath: py.path) else {
            return fail("缺少 \(arch) Python 运行时")
        }
        let p = Process()
        p.executableURL = py
        p.arguments = [server.path, "--port", "0"]
        p.currentDirectoryURL = res.appendingPathComponent("app")
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        backendPipe = pipe
        pipe.fileHandleForReading.readabilityHandler = { [weak self] h in
            let d = h.availableData
            guard !d.isEmpty, let self = self else { return }
            self.buf.append(d)
            if let s = String(data: self.buf, encoding: .utf8),
               let line = s.split(separator: "\n").first(where: { $0.hasPrefix("LISTENING ") }) {
                let parts = line.split(separator: " ")
                if parts.count >= 4 {
                    let addr = parts[1], token = parts[3]
                    DispatchQueue.main.async { self.load(addr: String(addr), token: String(token)) }
                }
            }
        }
        p.terminationHandler = { [weak self] proc in
            DispatchQueue.main.async {
                guard let self = self, !self.terminating else { return }
                if !self.loaded {
                    self.fail("后端进程启动失败 (exit \(proc.terminationStatus))")
                } else {
                    self.fail("后端进程意外退出 (exit \(proc.terminationStatus))，请重新打开 App")
                }
            }
        }
        do { try p.run(); backend = p } catch { fail("无法启动后端: \(error.localizedDescription)") }
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) { [weak self] in
            guard let self = self, !self.loaded else { return }
            self.fail("后端 30 秒内未就绪")
        }
    }

    func load(addr: String, token: String) {
        guard !loaded else { return }
        loaded = true
        if let url = URL(string: "http://\(addr)/?token=\(token)") {
            homeURL = url
            web.load(URLRequest(url: url))
        }
    }

    func fail(_ msg: String) {
        let a = NSAlert()
        a.messageText = "空口归因启动失败"
        a.informativeText = msg
        a.alertStyle = .critical
        a.runModal()
        NSApp.terminate(nil)
    }

    func webView(_ wv: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url else {
            decisionHandler(.cancel)
            return
        }
        if url.host == "127.0.0.1" && url.path.hasSuffix("/file") {
            decisionHandler(.cancel)
            downloadToDownloads(url: url)
            return
        }
        if url.host == "127.0.0.1" || url.scheme == "about" {
            decisionHandler(.allow)
        } else {
            decisionHandler(.cancel)
        }
    }

    func webView(_ webView: WKWebView,
                 runOpenPanelWith parameters: WKOpenPanelParameters,
                 initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = parameters.allowsDirectories
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        panel.beginSheetModal(for: window) { resp in
            if resp == .OK {
                completionHandler(panel.urls)
            } else {
                completionHandler(nil)
            }
        }
    }

    func webView(_ webView: WKWebView,
                 runJavaScriptAlertPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping () -> Void) {
        let alert = NSAlert()
        alert.messageText = "空口归因"
        alert.informativeText = message
        alert.addButton(withTitle: "确定")
        alert.beginSheetModal(for: window) { _ in completionHandler() }
    }

    func webView(_ webView: WKWebView,
                 runJavaScriptConfirmPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping (Bool) -> Void) {
        let alert = NSAlert()
        alert.messageText = "空口归因"
        alert.informativeText = message
        alert.addButton(withTitle: "确定")
        alert.addButton(withTitle: "取消")
        alert.beginSheetModal(for: window) { resp in
            completionHandler(resp == .alertFirstButtonReturn)
        }
    }

    func downloadToDownloads(url: URL) {
        let task = URLSession.shared.downloadTask(with: url) { tmpURL, resp, err in
            guard let tmp = tmpURL, err == nil else { return }
            let fm = FileManager.default
            let dlDir = fm.urls(for: .downloadsDirectory, in: .userDomainMask).first!
            var fname = resp?.suggestedFilename ?? "report"
            if let http = resp as? HTTPURLResponse,
               let cd = http.allHeaderFields["Content-Disposition"] as? String,
               let r = cd.range(of: "filename=\"?([^\";]+)\"?", options: .regularExpression) {
                let sub = String(cd[r]).replacingOccurrences(of: "filename=", with: "").replacingOccurrences(of: "\"", with: "")
                if !sub.isEmpty { fname = sub }
            }
            let dest = dlDir.appendingPathComponent(fname)
            try? fm.removeItem(at: dest)
            do {
                try fm.moveItem(at: tmp, to: dest)
                DispatchQueue.main.async {
                    if fname.hasSuffix(".html") {
                        NSWorkspace.shared.open(dest)
                    } else {
                        NSWorkspace.shared.activateFileViewerSelecting([dest])
                    }
                }
            } catch {}
        }
        task.resume()
    }

    @objc func goHome() {
        if let u = homeURL { web.load(URLRequest(url: u)) }
    }

    @objc func goBackPage() {
        if web.canGoBack { web.goBack() } else { goHome() }
    }

    func buildMenu() {
        let mainMenu = NSMenu()
        let appItem = NSMenuItem()
        mainMenu.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "关于 空口归因", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "隐藏 空口归因", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        let hideOthers = appMenu.addItem(withTitle: "隐藏其他", action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h")
        hideOthers.keyEquivalentModifierMask = [.command, .option]
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "退出 空口归因", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu

        let editItem = NSMenuItem()
        mainMenu.addItem(editItem)
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(NSMenuItem.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu

        let navItem = NSMenuItem()
        mainMenu.addItem(navItem)
        let navMenu = NSMenu(title: "导航")
        navMenu.addItem(withTitle: "返回主页面", action: #selector(goHome), keyEquivalent: "1")
        navMenu.addItem(withTitle: "返回上一页", action: #selector(goBackPage), keyEquivalent: "[")
        navItem.submenu = navMenu

        let windowItem = NSMenuItem()
        mainMenu.addItem(windowItem)
        let windowMenu = NSMenu(title: "窗口")
        windowMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenu.addItem(withTitle: "缩放", action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        windowItem.submenu = windowMenu
        NSApp.mainMenu = mainMenu
        NSApp.windowsMenu = windowMenu
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ app: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ note: Notification) {
        terminating = true
        backendPipe?.fileHandleForReading.readabilityHandler = nil
        if let p = backend, p.isRunning {
            p.terminate()
            let deadline = Date().addingTimeInterval(3)
            while p.isRunning && Date() < deadline { usleep(100_000) }
            if p.isRunning { kill(p.processIdentifier, SIGKILL) }
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
