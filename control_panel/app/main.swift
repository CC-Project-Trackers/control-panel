// The control panel as a normal Mac app: a Dock icon and a window around the local web page.
// It starts the Python server if none is running, and stops only the one it started.
import Cocoa
import CryptoKit
import ServiceManagement
import UserNotifications
import WebKit
#if canImport(FoundationModels)
import FoundationModels
#endif

let info = Bundle.main.infoDictionary ?? [:]
let own = info["PanelFolder"] == nil                                               // downloaded: everything it needs is inside the app itself
let folder = info["PanelFolder"] as? String ?? Bundle.main.bundlePath + "/Contents/Resources/panel"
let settings = ProcessInfo.processInfo.environment
let port = Int(settings["CONTROL_PANEL_PORT"] ?? "") ?? 4747                      // both only for trying it out on a throwaway home
let home = settings["CONTROL_PANEL_HOME"].map { URL(fileURLWithPath: $0) } ?? FileManager.default.homeDirectoryForCurrentUser
let stateFolder = home.appendingPathComponent(".local/state/mac-control-panel")

// Used once by the build: draw the icon at every size macOS wants.
if CommandLine.arguments.count == 4, CommandLine.arguments[1] == "--draw-icon" {
    guard let image = NSImage(contentsOfFile: CommandLine.arguments[2]) else { exit(1) }
    for size in [16, 32, 128, 256, 512] {
        for scale in [1, 2] {
            let side = size * scale
            guard let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: side, pixelsHigh: side, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
                                                isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { exit(1) }
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
            let inset = CGFloat(side) * 0.09                 // the margin other Mac icons have
            image.draw(in: NSRect(x: inset, y: inset, width: CGFloat(side) - 2 * inset, height: CGFloat(side) - 2 * inset))
            NSGraphicsContext.restoreGraphicsState()
            let name = "icon_\(size)x\(size)\(scale == 2 ? "@2x" : "").png"
            let target = URL(fileURLWithPath: CommandLine.arguments[3]).appendingPathComponent(name)
            guard let png = bitmap.representation(using: .png, properties: [:]), (try? png.write(to: target)) != nil else { exit(1) }
        }
    }
    exit(0)
}

// The panel's Python side runs this same program for the two things only a Mac app can do: show a notification, and ask Apple's
// language model on this Mac. Both answer on standard output and stop.
func waitFor(_ work: @escaping () async -> Void) -> Never {
    Task { await work(); exit(0) }
    RunLoop.main.run()
    exit(0)
}

if CommandLine.arguments.count >= 2, ["--notify", "--may-notify"].contains(CommandLine.arguments[1]) {
    waitFor {
        let center = UNUserNotificationCenter.current()
        let allowed = (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false      // macOS asks once, then remembers
        guard allowed else { print("denied"); return }
        if CommandLine.arguments.count == 4 {
            let content = UNMutableNotificationContent()
            content.title = CommandLine.arguments[2]
            content.body = CommandLine.arguments[3]
            content.userInfo = ["page": "checkup"]
            do { try await center.add(UNNotificationRequest(identifier: "checkup", content: content, trigger: nil)) } catch { print("failed"); return }
            try? await Task.sleep(nanoseconds: 1_000_000_000)          // leaving at once can lose it
        }
        print("sent")
    }
}

// {"text": what was asked, "actions": […], "kinds": […], "filters": […], "apps": […]} on standard input; the same names back, filled in.
if CommandLine.arguments.count == 2, CommandLine.arguments[1] == "--understand" {
    #if canImport(FoundationModels)
    if #available(macOS 26.0, *) {
        waitFor {
            let model = SystemLanguageModel(guardrails: .permissiveContentTransformations)
            guard case .available = model.availability,
                  let input = try? JSONSerialization.jsonObject(with: FileHandle.standardInput.readDataToEndOfFile()) as? [String: Any],
                  let text = input["text"] as? String, let help = input["help"] as? String else { print("{}"); return }
            func choice(_ name: String, _ about: String) -> DynamicGenerationSchema.Property {
                .init(name: name, description: about, schema: DynamicGenerationSchema(name: name, anyOf: input[name] as? [String] ?? ["none"]))
            }
            do {
                let shape = DynamicGenerationSchema(name: "Request", properties: [
                    choice("action", "What the person wants done"), choice("kind", "The type of thing it is about"), choice("filter", "A condition the things have to meet"),
                    choice("app", "The AI app it is about, or none"), .init(name: "name", description: "The exact name of one thing, copied from the request, or empty", schema: DynamicGenerationSchema(type: String.self)),
                ])
                let session = LanguageModelSession(model: model, instructions: help)
                let reply = try await session.respond(to: text, schema: GenerationSchema(root: shape, dependencies: []), options: GenerationOptions(sampling: .greedy))
                print(reply.content.jsonString)
            } catch { print("{}") }
        }
    }
    #endif
    print("{}")
    exit(0)
}

// Straight to this Mac: never through a proxy, and never on to another address.
final class Stay: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler done: @escaping (URLRequest?) -> Void) { done(nil) }
}
let plain: URLSession = {
    let settings = URLSessionConfiguration.ephemeral
    settings.connectionProxyDictionary = [:]
    return URLSession(configuration: settings, delegate: Stay(), delegateQueue: nil)
}()

final class Delegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate, NSMenuItemValidation, WKNavigationDelegate, WKUIDelegate, UNUserNotificationCenterDelegate {
    var window: NSWindow!
    var page: WKWebView!
    var server: Process?
    var starts: [Date] = []
    var leaving = false
    var status: NSStatusItem?
    var shown: String?                                       // the version the page was loaded from
    var said: [String: Any] = [:]                            // the panel's last answer to "is all well?"
    var keepsIcon: Bool { UserDefaults.standard.object(forKey: "menuBarIcon") as? Bool ?? true }
    var wanted = ""                                          // the page a clicked notification asks for

    func applicationWillFinishLaunching(_ note: Notification) { UNUserNotificationCenter.current().delegate = self }
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse, withCompletionHandler done: @escaping () -> Void) {
        wanted = response.notification.request.content.userInfo["page"] as? String ?? ""
        if page?.url != nil { open("checkup") }
        done()
    }
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent note: UNNotification, withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void) { done([.banner, .list]) }

    func applicationDidFinishLaunching(_ note: Notification) {
        // From the disk image, or from Downloads, macOS runs it at a read-only place that is gone the next time. The weekly check-up and opening at sign-in would point there.
        if own && (try? Bundle.main.bundleURL.resourceValues(forKeys: [.volumeIsReadOnlyKey]))?.volumeIsReadOnly == true {
            return fail("Put it in your Applications folder first", "Drag Mac Control Panel into the Applications folder, and then open it from there.")
        }
        NSApp.mainMenu = menu()
        page = WKWebView(frame: .zero)
        page.navigationDelegate = self
        page.uiDelegate = self
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1320, height: 860), styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = "Mac Control Panel"
        window.minSize = NSSize(width: 720, height: 480)
        window.isReleasedWhenClosed = false
        window.contentView = page
        window.center()
        window.setFrameAutosaveName("panel")
        window.delegate = self
        icon()
        let event = NSAppleEventManager.shared().currentAppleEvent
        let atSignIn = event?.eventID == kAEOpenApplication && event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
        if atSignIn && keepsIcon { NSApp.setActivationPolicy(.accessory) } else { bringUp() }
        Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { _ in self.look() }
        ping { running in running ? self.show() : self.start() }
    }

    func key() -> String? {
        (try? String(contentsOf: stateFolder.appendingPathComponent("key"), encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    // Is our panel there? Any program can answer on this port, so it has to show that it has the panel's key before this app hands the key over (see local.py).
    // A panel from before 0.11.0 can't show it. Then macOS has to say that the one this app started itself is what listens there.
    func ping(_ done: @escaping (Bool) -> Void) {
        let word = SymmetricKey(size: .bits128).withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() }
        var request = URLRequest(url: URL(string: "http://127.0.0.1:\(port)/api/ping?word=\(word)")!)
        request.timeoutInterval = 2
        plain.dataTask(with: request) { data, _, _ in
            let answer = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
            DispatchQueue.main.async {
                guard answer?["app"] as? String == "mac-control-panel" else { return done(false) }
                guard let said = answer?["proof"] as? String else { return self.listens(done) }
                guard let key = self.key() else { return done(false) }
                let mine = HMAC<SHA256>.authenticationCode(for: Data("control-panel\n\(port)\n\(word)".utf8), using: SymmetricKey(data: Data(key.utf8)))
                done(mine.map { String(format: "%02x", $0) }.joined() == said)
            }
        }.resume()
    }

    func listens(_ done: @escaping (Bool) -> Void) {
        guard let server, server.isRunning else { return done(false) }
        let look = Process(), out = Pipe(), id = String(server.processIdentifier)
        look.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        look.arguments = ["-nP", "-a", "-p", id, "-iTCP:\(port)", "-sTCP:LISTEN", "-t"]
        look.standardOutput = out
        look.standardError = FileHandle.nullDevice
        look.terminationHandler = { _ in
            let said = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            DispatchQueue.main.async { done(said == id) }
        }
        do { try look.run() } catch { done(false) }
    }

    func start() {
        let launcher = folder + "/control_panel/Open Control Panel.command"
        guard FileManager.default.isExecutableFile(atPath: launcher) else {
            return own ? fail("Part of the app is missing", "Download Mac Control Panel again and put it in your Applications folder. What you did with it is kept.")
                : fail("The panel’s folder has moved", "This app was made for \(folder). Make it again from the new place with: python3 -m control_panel --make-app")
        }
        try? FileManager.default.createDirectory(at: stateFolder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let log = stateFolder.appendingPathComponent("app.log")
        FileManager.default.createFile(atPath: log.path, contents: nil, attributes: [.posixPermissions: 0o600])
        let process = Process()
        process.executableURL = URL(fileURLWithPath: launcher)
        process.arguments = ["--no-open", "--with-parent", "--port", String(port)]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = try? FileHandle(forWritingTo: log)
        // A new version that stops by itself is started again; after two tries it gives way to the one before (see versions.py).
        process.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async {
                guard let self, !self.leaving, self.server === process, self.starts.filter({ $0.timeIntervalSinceNow > -120 }).count < 4 else { return }
                self.start()
            }
        }
        starts.append(Date())
        do { try process.run() } catch { return fail("The panel could not start", error.localizedDescription) }
        server = process
        wait(80)
    }

    func wait(_ left: Int) {
        ping { running in
            if running { return self.show() }
            if left == 0 || (self.server?.isRunning != true && self.starts.filter({ $0.timeIntervalSinceNow > -120 }).count >= 4) {
                let said = (try? String(contentsOf: stateFolder.appendingPathComponent("app.log"), encoding: .utf8)) ?? ""
                return self.fail("The panel could not start", said.isEmpty ? (own ? "Restart your Mac and try again. If that does not help, download the app again." : "Try “Open Control Panel.command” in \(folder)/control_panel to see why.") : String(said.suffix(600)))
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { self.wait(left - 1) }
        }
    }

    func show() {
        guard let key = key() else { return fail("The panel’s key could not be read", stateFolder.path) }
        page.load(URLRequest(url: URL(string: "http://127.0.0.1:\(port)/#key=\(key)\(wanted.isEmpty ? "" : "&page=" + wanted)")!))
    }

    // An update can bring a new version of this app too. It is already in place then, so close and open again as that one.
    func reopenIfNew() {
        guard let now = NSDictionary(contentsOf: Bundle.main.bundleURL.appendingPathComponent("Contents/Info.plist")),
              let made = now["PanelSource"] as? String, made != info["PanelSource"] as? String else { return }
        let next = Process()
        next.executableURL = URL(fileURLWithPath: "/bin/sh")
        let set = ProcessInfo.processInfo.environment.filter { $0.key.hasPrefix("CONTROL_PANEL_") }.flatMap { ["--env", "\($0.key)=\($0.value)"] }     // for trying it out
        next.arguments = ["-c", "while kill -0 \(ProcessInfo.processInfo.processIdentifier) 2>/dev/null; do sleep 0.2; done; exec /usr/bin/open -n \"$@\"", "reopen"] + set + [Bundle.main.bundlePath]
        guard (try? next.run()) != nil else { return }
        NSApp.terminate(nil)
    }

    #if !SNAPSHOT
    func webView(_ view: WKWebView, didFinish navigation: WKNavigation!) { reopenIfNew(); look() }
    #endif

    #if SNAPSHOT                                              // test builds only: save a picture of the window's page, then quit
    func webView(_ view: WKWebView, didFinish navigation: WKNavigation!) {
        look()
        DispatchQueue.main.asyncAfter(deadline: .now() + 6) {
            view.evaluateJavaScript("document.body.innerText.slice(0, 1500) + '\\n[secure ' + isSecureContext + ']'") { text, error in
                print(text ?? "", error?.localizedDescription ?? "")
                if let menu = self.status?.menu {
                    self.menuNeedsUpdate(menu)
                    print("ICON", self.status?.button?.toolTip ?? "none", self.status?.button?.image?.size ?? .zero, "SHOWN", self.status?.isVisible ?? false)
                    for item in menu.items { print(item.isSeparatorItem ? "  ---" : "  \(item.isEnabled ? "" : "(grey) ")\(item.title)\(item.state == .on ? " [on]" : "")\((item.representedObject as? String).map { " -> " + $0 } ?? "")") }
                }
                view.takeSnapshot(with: nil) { image, _ in
                    if let data = image?.tiffRepresentation, let png = NSBitmapImageRep(data: data)?.representation(using: .png, properties: [:]) { try? png.write(to: URL(fileURLWithPath: settings["SNAPSHOT_TO"] ?? "/dev/null")) }
                    NSApp.terminate(nil)
                }
            }
        }
    }
    #endif

    // MARK: the menu bar icon. While it is there, closing the window leaves the panel running behind it.
    func icon() {
        if !keepsIcon {
            if let status { NSStatusBar.system.removeStatusItem(status) }
            status = nil
            return
        }
        if status == nil {
            status = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
            let menu = NSMenu()
            menu.delegate = self
            menu.autoenablesItems = false
            status?.menu = menu
        }
        let (symbol, text) = ["good": ("checkmark.circle", ""), "look": ("exclamationmark.triangle.fill", ""), "update": ("arrow.down.circle", "Updates are available"), "unsure": ("questionmark.circle", ""), "busy": ("arrow.triangle.2.circlepath", "")][said["state"] as? String ?? ""] ?? ("circle.dashed", "Starting")
        let title = text.isEmpty ? said["title"] as? String ?? "" : text
        status?.button?.image = NSImage(systemSymbolName: symbol, accessibilityDescription: "Mac Control Panel: " + title)
        status?.button?.toolTip = "Mac Control Panel: " + title
    }

    func ask(_ route: String, _ body: [String: Any]? = nil, _ done: @escaping ([String: Any]?) -> Void) {
        ping { ours in ours ? self.askIt(route, body, done) : done(nil) }
    }

    func askIt(_ route: String, _ body: [String: Any]?, _ done: @escaping ([String: Any]?) -> Void) {
        guard let key = key() else { return done(nil) }
        var request = URLRequest(url: URL(string: "http://127.0.0.1:\(port)/api/\(route)")!)
        request.timeoutInterval = 20
        request.setValue(key, forHTTPHeaderField: "X-Panel-Key")
        if let body {
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try? JSONSerialization.data(withJSONObject: body)
        }
        plain.dataTask(with: request) { data, _, _ in
            let answer = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
            DispatchQueue.main.async { done(answer) }
        }.resume()
    }

    func look() {
        guard status != nil else { return }
        ask("glance") { answer in
            self.said = answer?["state"] == nil ? [:] : answer!
            self.icon()
            // The page renews itself after an update, but macOS puts it to sleep while the window is closed or the screen is locked.
            if let version = self.said["version"] as? String {
                if self.shown != nil && self.shown != version { self.reopenIfNew(); self.show() }
                self.shown = version
            }
        }
    }

    func bringUp() {
        NSApp.setActivationPolicy(.regular)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
    func open(_ place: String) {
        bringUp()
        if !place.isEmpty { page.evaluateJavaScript("location.hash = '#/\(place)'") }
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        func add(_ title: String, _ action: Selector?, _ place: String? = nil, on: Bool? = nil) {
            let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
            item.target = action == #selector(NSApplication.terminate(_:)) ? NSApp : self
            item.isEnabled = action != nil
            item.representedObject = place
            if let on { item.state = on ? .on : .off }
            menu.addItem(item)
        }
        add(said["title"] as? String ?? "The panel is starting", nil)
        for line in said["lines"] as? [[String: Any]] ?? [] { add(line["text"] as? String ?? "", #selector(openPlace(_:)), line["page"] as? String ?? "") }
        menu.addItem(.separator())
        add("Open Mac Control Panel", #selector(openPlace(_:)), "")
        if said["updates"] as? Int ?? 0 > 0 { add("Update Everything Safely…", #selector(openPlace(_:)), "updates/all") }
        add("Check Now", said.isEmpty ? nil : #selector(checkNow))
        menu.addItem(.separator())
        add("Open at Sign-in", #selector(toggleSignIn), on: SMAppService.mainApp.status == .enabled)
        add("Keep in Menu Bar", #selector(toggleIcon), on: true)
        menu.addItem(.separator())
        add("Quit Mac Control Panel", #selector(NSApplication.terminate(_:)))
        look()
    }

    @objc func openPlace(_ item: NSMenuItem) { open(item.representedObject as? String ?? "") }
    @objc func checkNow() { ask("refresh", ["parts": ["walk", "tools", "updates"]]) { _ in self.look() } }
    @objc func toggleIcon() {
        UserDefaults.standard.set(!keepsIcon, forKey: "menuBarIcon")
        icon()
        look()
        if !keepsIcon && !window.isVisible { bringUp() }     // without the icon there would be no way back
    }
    @objc func toggleSignIn() {
        do {
            if SMAppService.mainApp.status == .enabled { try SMAppService.mainApp.unregister() } else { try SMAppService.mainApp.register() }
            if SMAppService.mainApp.status == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
        } catch {
            let alert = NSAlert()
            alert.messageText = "macOS did not accept that"
            alert.informativeText = error.localizedDescription
            alert.runModal()
        }
    }
    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        if item.action == #selector(toggleIcon) { item.state = keepsIcon ? .on : .off }
        return true
    }
    func windowWillClose(_ note: Notification) { if keepsIcon { NSApp.setActivationPolicy(.accessory) } }

    func fail(_ title: String, _ text: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = text
        alert.runModal()
        NSApp.terminate(nil)
    }

    // Links to other sites open in the normal browser; this window only ever shows the panel.
    func webView(_ view: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let url = action.request.url
        if url?.host == "127.0.0.1", url?.port == port { return decisionHandler(.allow) }
        if let url, url.scheme == "https" { NSWorkspace.shared.open(url) }
        decisionHandler(.cancel)
    }
    func webView(_ view: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if let url = action.request.url, url.scheme == "https" { NSWorkspace.shared.open(url) }
        return nil
    }

    func applicationShouldHandleReopen(_ app: NSApplication, hasVisibleWindows: Bool) -> Bool { bringUp(); return true }
    func applicationShouldTerminateAfterLastWindowClosed(_ app: NSApplication) -> Bool { !keepsIcon }
    func applicationWillTerminate(_ note: Notification) { leaving = true; server?.terminate() }       // the server finishes a change that is under way first
    // The address holds the key, so first see that it is still the panel that answers.
    @objc func reload() { ping { running in if running { self.show() } else if self.server?.isRunning != true { self.start() } } }

    func menu() -> NSMenu {
        let bar = NSMenu()
        func add(_ title: String, _ items: [NSMenuItem]) { let holder = NSMenuItem(), menu = NSMenu(title: title); items.forEach(menu.addItem); holder.submenu = menu; bar.addItem(holder) }
        let redo = NSMenuItem(title: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        add("Mac Control Panel", [NSMenuItem(title: "Keep in Menu Bar", action: #selector(toggleIcon), keyEquivalent: ""), .separator(), NSMenuItem(title: "Hide", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h"), .separator(), NSMenuItem(title: "Quit Mac Control Panel", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")])
        add("Edit", [NSMenuItem(title: "Undo", action: Selector(("undo:")), keyEquivalent: "z"), redo, .separator(), NSMenuItem(title: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x"),
                     NSMenuItem(title: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c"), NSMenuItem(title: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v"), NSMenuItem(title: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")])
        add("View", [NSMenuItem(title: "Reload", action: #selector(reload), keyEquivalent: "r")])
        add("Window", [NSMenuItem(title: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m"), NSMenuItem(title: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")])
        return bar
    }
}

let app = NSApplication.shared
let delegate = Delegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
