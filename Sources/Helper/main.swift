import Foundation

let report = SystemInspector.runFullScan()

let encoder = JSONEncoder()
encoder.dateEncodingStrategy = .iso8601
encoder.outputFormatting = [.prettyPrinted, .sortedKeys]

do {
    let data = try encoder.encode(report)
    FileHandle.standardOutput.write(data)
    exit(0)
} catch {
    let message = "Failed to encode report: \(error.localizedDescription)\n"
    if let errData = message.data(using: .utf8) {
        FileHandle.standardError.write(errData)
    }
    exit(1)
}
