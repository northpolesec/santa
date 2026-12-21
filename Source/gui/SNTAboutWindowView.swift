/// Copyright 2024 North Pole Security, Inc.
///
/// Licensed under the Apache License, Version 2.0 (the "License");
/// you may not use this file except in compliance with the License.
/// You may obtain a copy of the License at
///
///     http://www.apache.org/licenses/LICENSE-2.0
///
/// Unless required by applicable law or agreed to in writing, software
/// distributed under the License is distributed on an "AS IS" BASIS,
/// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
/// See the License for the specific language governing permissions and
/// limitations under the License.

import SwiftUI

import santa_common_MOLCodesignChecker
import santa_common_MOLXPCConnection
import santa_common_SNTCommonEnums
import santa_common_SNTConfigurator
import santa_common_SNTLiteDetector
import santa_common_SNTXPCSyncServiceInterface
import santa_gui_SNTMessageView

@objc public class SNTAboutWindowViewFactory: NSObject {
  @objc public static func createWith(window: NSWindow) -> NSViewController {
    return NSHostingController(
      rootView: SNTAboutWindowView(w: window).fixedSize()
    )
  }
}

struct SNTAboutWindowView: View {
  // Weak: the window holds this view through its content, so a strong
  // reference would keep every closed About window alive.
  weak var w: NSWindow?
  let c = SNTConfigurator.configurator()
  let v = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "unknown"
  let isLite = santa.SNTIsLiteInstall()
  let signer = MOLCodesignChecker(binaryPath: Bundle.main.bundlePath)?.signerDescription

  @State private var isDragging = false
  @State private var menuItemEnabled: Bool = true

  var body: some View {
    SNTMessageView() {
      if let t = c.aboutText {
        Text(t).multilineTextAlignment(.center)
      } else {
        Text(
          """
          Santa is a security system providing application,
          device, and file-access controls.
          """,
          comment: "Explanation in About view"
        ).multilineTextAlignment(.center)
      }

      // Calling .init explicitly to get Markdown rendering
      let format =
        isLite
        ? NSLocalizedString("Version **%@** (Lite)", comment: "Version in About view for Lite edition")
        : NSLocalizedString("Version **%@**", comment: "Version in About view")
      let versionString = String.localizedStringWithFormat(format, v)
      VStack(spacing: 6.0) {
        Text(.init(versionString))
        if let signer {
          Text(
            String.localizedStringWithFormat(
              NSLocalizedString("Signed by %@", comment: "Signer in About view"),
              signer
            )
          )
          .font(.system(size: 10.0, weight: .regular))
          .foregroundColor(.secondary)
        }
      }.padding(10.0)

      HStack {
        if c.moreInfoURL?.absoluteString.isEmpty == false {
          Button(action: moreInfoButton) {
            Text("More Info...").frame(width: 90.0)
          }
        }

        Button(action: dismissButton) {
          Text("Dismiss").frame(width: 90.0)
        }
        .keyboardShortcut(.defaultAction)

        if c.syncBaseURL != nil {
          SyncButtonView()
        }
      }.padding(10.0)

      Text(
        """
        Santa is made with ❤️ by the elves at [North Pole Security](https://northpole.security)
        along with contributions from our wonderful community
        """
      )
      .font(.system(size: 10.0, weight: .regular))
      .foregroundColor(.secondary)
      .multilineTextAlignment(.center)
      .padding(10.0)

      Toggle(isOn: $menuItemEnabled) {
        Text("Show menu bar icon")
      }
      .toggleStyle(.checkbox)
      .onChange(of: menuItemEnabled) {
        updateMenuItemEnabled(menuItemEnabled)
      }
      .controlSize(.small)
      .padding([.bottom], 10.0)

    }
    .onAppear {
      menuItemEnabled = effectiveMenuItemEnabled()
    }
    .overlay(draggingOverlay, alignment: .top)
    .dropDestination(for: URL.self) { items, location in
      for item in items {
        // While the input is a URL, we need to standardize the path and then
        // turn it back into a URL.
        let url = URL(fileURLWithPath: item.standardized.path)

        // Now open the passed in file using ourself as the handler application.
        // This triggers the application:openURLs: method in SNTAppDelegate.
        NSWorkspace.shared.open(
          [url],
          withApplicationAt: Bundle.main.bundleURL,
          configuration: NSWorkspace.OpenConfiguration()
        )
      }
      return true
    } isTargeted: {
      isDragging = $0
    }
  }

  @ViewBuilder private var draggingOverlay: some View {
    if isDragging {
      ZStack {
        Color(white: 1, opacity: 1)
        VStack {
          Text("Drop for application info").tint(.white)
        }
      }
    }
  }

  func dismissButton() {
    w?.close()
  }

  func moreInfoButton() {
    if let u = c.moreInfoURL {
      NSWorkspace.shared.open(u)
    }
    w?.close()
  }

  /// Returns the effective menu item enabled state, considering user override and admin config.
  func effectiveMenuItemEnabled() -> Bool {
    if let userOverride = UserDefaults.standard.object(forKey: kEnableMenuItemUserOverride) as? Bool {
      return userOverride
    }
    return c.enableMenuItem
  }

  /// Updates the user's menu item enabled override.
  func updateMenuItemEnabled(_ enabled: Bool) {
    UserDefaults.standard.set(enabled, forKey: kEnableMenuItemUserOverride)
  }
}

// SyncLogReceiver is a helper class to receive logs from the sync service,
// storing them in an array for later retrieval if the sync fails.
class SyncLogReceiver: NSObject, SNTSyncServiceLogReceiverXPC {
  private var logs: [String] = []

  func didReceiveLog(_ log: String, with _: OSLogType) {
    logs.append(log)
  }

  func getLogs() -> [String] {
    return logs
  }

  func clear() {
    logs.removeAll()
  }
}

struct SyncButtonView: View {
  @State private var inProgress = false
  @State private var syncStatus: SNTSyncStatusType = .unknown
  @State private var lr: MOLXPCConnection?

  @StateObject private var modifierFlags = ModifierFlags()

  let logReceiver = SyncLogReceiver()

  func sync(clean: Bool = false) {
    logReceiver.clear()
    inProgress = true

    let logListener = NSXPCListener.anonymous()

    // Off the main thread: MOLXPCConnection.resume() blocks on a connection handshake, and both
    // initializers compute this process's designated requirement (securityd plus file-system
    // work). The handlers below run on XPC-owned queues, so UI state is updated with main.async
    // -- main.sync would deadlock if a handler ever ran on the main thread.
    DispatchQueue.global().async {
      let logConn = MOLXPCConnection(serverWith: logListener)
      logConn?.exportedObject = logReceiver
      logConn?.unprivilegedInterface = NSXPCInterface(with: SNTSyncServiceLogReceiverXPC.self)
      logConn?.resume()

      // lr is SwiftUI state, so it is only ever written on the main thread. This lands before
      // the reply block's `lr = nil` below, which is enqueued later on the same queue.
      DispatchQueue.main.async {
        lr = logConn
      }

      let ss = SNTXPCSyncServiceInterface.configuredConnection()
      ss?.invalidationHandler = {
        DispatchQueue.main.async {
          inProgress = false
          syncStatus = .failedXPCConnection
        }
      }
      ss?.resume()

      let proxy = ss?.remoteObjectProxy as? SNTSyncServiceXPC
      proxy?.sync(withLogListener: logListener.endpoint, syncType: clean ? .clean : .normal) {
        status in
        DispatchQueue.main.async {
          lr = nil
          inProgress = false
          syncStatus = status
        }

        if status == .success {
          DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
            inProgress = false
            syncStatus = .unknown
          }
        }

        // Captures ss to keep the connection alive for the reply, then tears it down.
        // The handler is cleared first so the teardown isn't reported as a sync failure.
        ss?.invalidationHandler = nil
        ss?.invalidate()
      }
    }
  }

  var body: some View {
    @State var showAlert = (syncStatus != .success && syncStatus != .unknown)

    Button(action: { sync(clean: modifierFlags.isOptionPressed()) }) {
      if inProgress {
        ProgressView().frame(width: 90.0).controlSize(.small)
      } else if syncStatus == .success {
        Image(systemName: "checkmark.circle.fill")
          .foregroundColor(.blue)
          .frame(width: 90.0)
      } else if modifierFlags.isOptionPressed() {
        Text("Clean Sync").frame(width: 90.0)
      } else {
        Text("Sync").frame(width: 90.0).help("Hold Option for Clean Sync")
      }
    }
    .disabled(inProgress || syncStatus != .unknown)
    .alert("Sync Failed", isPresented: $showAlert) {
      Text("The sync operation failed. Please try again.")
      Button("Copy Logs") {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(logReceiver.getLogs().joined(separator: "\n"), forType: .string)

        inProgress = false
        syncStatus = .unknown
      }
      Button("OK", role: .cancel) {
        inProgress = false
        syncStatus = .unknown
      }
    } message: {
      switch syncStatus {
      case .preflightFailed:
        Text("The preflight check failed. Please check your network connection and try again.")
      case .eventUploadFailed:
        Text("The event upload failed. Please check your network connection and try again.")
      case .ruleDownloadFailed:
        Text("The rule download failed. Please check your network connection and try again.")
      case .postflightFailed:
        Text("The postflight check failed. Please check your network connection and try again.")
      case .tooManySyncsInProgress:
        Text("Too many syncs are in progress. Please try again later.")
      case .failedXPCConnection:
        Text("Failed to connect to the sync service. Please try again later.")
      case .syncV2Unsupported:
        Text("This build of Santa can't sync with Workshop.")
      default:
        Text("An unknown error occurred. Please try again.")
      }
    }
  }
}

// Enable previews in Xcode.
struct SNTAboutWindow_Previews: PreviewProvider {
  static var previews: some View {
    SNTAboutWindowView(w: nil)
  }
}

final class ModifierFlags: ObservableObject {
  @Published var flags = NSEvent.ModifierFlags([])

  init() {
    NSEvent.addLocalMonitorForEvents(matching: .flagsChanged) { [weak self] event in
      self?.flags = event.modifierFlags
      return event;
    }
  }

  func isShiftPressed() -> Bool {
    return flags.contains(.shift)
  }

  func isOptionPressed() -> Bool {
    return flags.contains(.option)
  }
}
