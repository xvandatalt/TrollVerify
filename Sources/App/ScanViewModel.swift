import Foundation
import Combine

final class ScanViewModel: ObservableObject {
    @Published var report: DiagnosticReport?
    @Published var isScanning: Bool = false
    @Published var helperStatusNote: String?
    @Published var exportJSONString: String?

    func runScan() {
        guard !isScanning else { return }
        isScanning = true
        helperStatusNote = nil

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (resultReport, note) = Self.executeScan()

            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let jsonStr = (try? encoder.encode(resultReport)).flatMap { String(data: $0, encoding: .utf8) }

            DispatchQueue.main.async {
                self?.report = resultReport
                self?.helperStatusNote = note
                self?.exportJSONString = jsonStr
                self?.isScanning = false
            }
        }
    }

    private static func executeScan() -> (DiagnosticReport, String?) {
        let helperPath = Bundle.main.bundlePath + "/TrollVerifyHelper"
        if FileManager.default.isExecutableFile(atPath: helperPath) {
            var exitCode: Int32 = -1
            var spawnError: NSError?
            if let data = RootSpawner.spawnRootHelper(
                atPath: helperPath,
                arguments: [],
                exitCode: &exitCode,
                error: &spawnError
            ), exitCode == 0 {
                let decoder = JSONDecoder()
                decoder.dateDecodingStrategy = .iso8601
                if let decoded = try? decoder.decode(DiagnosticReport.self, from: data) {
                    return (decoded, nil)
                }
            }
            let fallbackReport = SystemInspector.runFullScan()
            let errText = spawnError?.localizedDescription ?? "exitCode=\(exitCode)"
            return (fallbackReport, "Helper fallback (\(errText))")
        }

        return (SystemInspector.runFullScan(), "In-process mode (no root helper bundled)")
    }

    func checks(for category: CheckCategory) -> [CheckResult] {
        report?.checks.filter { $0.category == category } ?? []
    }
}
