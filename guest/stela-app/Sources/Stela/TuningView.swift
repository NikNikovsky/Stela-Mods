#if os(macOS)
  import SwiftUI

  @MainActor
  struct TuningView: View {
    @ObservedObject var model: AppModel
    @State private var values: [String: String] = TuningStore.defaults
    @State private var path: String = TuningStore.defaultPath

    var body: some View {
      VStack(alignment: .leading, spacing: 14) {
        Text("Runtime Tuning").font(.title2).bold()
        Text("Edits EFI/stela/tuning.cfg on the Stela boot volume. Values are loaded by Stela at boot. Save, then restart Stela/macOS to apply (no rebuild).")
          .foregroundStyle(.secondary).font(.callout)
        HStack {
          Text("File:").foregroundStyle(.secondary)
          TextField("path", text: $path).textFieldStyle(.roundedBorder)
          Button("Load") { values = TuningStore.load(path: path) }
        }
        Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 8) {
          ForEach(TuningStore.keys, id: \.key) { item in
            GridRow {
              Text(item.key).font(.system(.body, design: .monospaced))
              TextField(item.key, text: Binding(
                get: { values[item.key] ?? item.value },
                set: { values[item.key] = $0 }
              ))
              .frame(width: 90)
              .textFieldStyle(.roundedBorder)
              Text(item.help).foregroundStyle(.secondary).font(.caption)
            }
          }
        }
        HStack {
          Button("Save tuning.cfg") {
            do {
              try TuningStore.save(path: path, values: values)
              model.notice = "Saved \(path). Restart Stela/macOS to apply."
              model.error = nil
            } catch {
              model.error = "Could not save tuning.cfg: \(error.localizedDescription)"
            }
          }
          .buttonStyle(.borderedProminent)
          Button("Reset defaults") { values = TuningStore.defaults }
          if let notice = model.notice {
            Text(notice).foregroundStyle(.secondary).font(.caption)
          }
        }
      }
    }
  }

  enum TuningStore {
    struct Item { let key: String; let value: String; let help: String }
    static let keys: [Item] = [
      .init(key: "gpu_acpi_timeout_ms", value: "2000", help: "GPU ACPI/DSM timeout ms (lower = faster boot when DSM hangs)"),
      .init(key: "net_rx_poll_active_ms", value: "1", help: "RX poll ms when NIC burst full"),
      .init(key: "net_rx_poll_idle_ms", value: "6", help: "RX poll ms when idle"),
      .init(key: "net_rx_poll_partial_ms", value: "3", help: "RX poll ms after partial burst"),
      .init(key: "net_rx_burst_max", value: "96", help: "Max RX frames per service turn"),
      .init(key: "net_tx_nudge_ms", value: "2", help: "RX poll nudge after guest TX"),
      .init(key: "audio_target_lead_ms", value: "64", help: "Target audio lead ms"),
      .init(key: "audio_max_lead_ms", value: "192", help: "Max audio lead ms (caps drops)"),
      .init(key: "audio_max_pending_frames", value: "96", help: "Max queued guest audio frames"),
    ]
    static var defaults: [String: String] { Dictionary(uniqueKeysWithValues: keys.map { ($0.key, $0.value) }) }
    static let defaultPath = "/Volumes/EFI/EFI/stela/tuning.cfg"

    static func load(path: String) -> [String: String] {
      var out = defaults
      guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return out }
      for raw in text.split(separator: "\n") {
        let line = raw.trimmingCharacters(in: .whitespaces)
        if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
        let parts = line.split(separator: "=", maxSplits: 1).map(String.init)
        if parts.count == 2 { out[parts[0].trimmingCharacters(in: .whitespaces)] = parts[1].trimmingCharacters(in: .whitespaces) }
      }
      return out
    }

    static func save(path: String, values: [String: String]) throws {
      var text = "# Stela tuning (loaded at boot from \\EFI\\stela\\tuning.cfg)\n# Unknown keys are ignored. Delete file to restore defaults.\n"
      for item in keys {
        let v = values[item.key] ?? item.value
        text += "\(item.key)=\(v)\n"
      }
      let url = URL(fileURLWithPath: path)
      try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
      try text.data(using: .utf8)!.write(to: url, options: .atomic)
    }
  }
#endif
