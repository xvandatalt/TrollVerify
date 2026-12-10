import SwiftUI

struct ContentView: View {
    @EnvironmentObject var loc: LocalizationManager
    @EnvironmentObject var vm: ScanViewModel
    @State private var showingShareSheet = false

    var body: some View {
        NavigationView {
            List {
                if let report = vm.report {
                    Section {
                        verdictCard(report: report)
                    }
                    Section(header: Text(loc.localized("section.device_info"))) {
                        deviceSummaryRows(device: report.device)
                    }

                    ForEach(CheckCategory.allCases) { category in
                        let items = vm.checks(for: category)
                        if !items.isEmpty {
                            Section(header: Text(loc.localized(categoryTitleKey(category)))) {
                                ForEach(items) { item in
                                    NavigationLink(destination: CheckDetailView(check: item)) {
                                        checkRow(item)
                                    }
                                }
                            }
                        }
                    }
                } else {
                    Section {
                        VStack(spacing: 12) {
                            if vm.isScanning {
                                ProgressView()
                                Text(loc.localized("status.scanning"))
                                    .font(.subheadline)
                                    .foregroundColor(.secondary)
                            } else {
                                Image(systemName: "checkmark.shield")
                                    .font(.system(size: 40))
                                    .foregroundColor(.blue)
                                Text(loc.localized("status.ready"))
                                    .font(.subheadline)
                                    .foregroundColor(.secondary)
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 24)
                    }
                }
            }
            .listStyle(InsetGroupedListStyle())
            .navigationTitle("TrollVerify")
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(action: toggleLanguage) {
                        Text(loc.language.displayLabel)
                            .font(.caption.bold())
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(Color.blue.opacity(0.15))
                            .cornerRadius(6)
                    }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    HStack(spacing: 12) {
                        if vm.exportJSONString != nil {
                            Button(action: { showingShareSheet = true }) {
                                Image(systemName: "square.and.arrow.up")
                            }
                        }
                        Button(action: { vm.runScan() }) {
                            if vm.isScanning {
                                ProgressView()
                            } else {
                                Image(systemName: "arrow.clockwise")
                            }
                        }
                        .disabled(vm.isScanning)
                    }
                }
            }
            .sheet(isPresented: $showingShareSheet) {
                if let json = vm.exportJSONString {
                    ShareSheet(items: [json])
                }
            }
            .onAppear {
                if vm.report == nil {
                    vm.runScan()
                }
            }
        }
        .navigationViewStyle(StackNavigationViewStyle())
    }

    private func toggleLanguage() {
        loc.language = (loc.language == .english) ? .vietnamese : .english
    }

    @ViewBuilder
    private func verdictCard(report: DiagnosticReport) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Image(systemName: verdictIcon(report.verdict))
                    .font(.system(size: 34))
                    .foregroundColor(verdictColor(report.verdict))
                VStack(alignment: .leading, spacing: 4) {
                    Text(loc.localized(verdictTitleKey(report.verdict)))
                        .font(.headline)
                        .foregroundColor(verdictColor(report.verdict))
                    Text(loc.localized(verdictSubtitleKey(report.verdict)))
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }

            HStack {
                Text("\(loc.localized("label.risk_score")): \(report.riskScore)/100")
                    .font(.caption.bold())
                Spacer()
                Text(report.device.isRunningAsRoot
                     ? loc.localized("badge.root_active")
                     : loc.localized("badge.root_inactive"))
                    .font(.caption2.bold())
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background((report.device.isRunningAsRoot ? Color.green : Color.orange).opacity(0.18))
                    .foregroundColor(report.device.isRunningAsRoot ? .green : .orange)
                    .cornerRadius(6)
            }

            if let note = vm.helperStatusNote {
                Text(note)
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
        }
        .padding(.vertical, 6)
    }

    @ViewBuilder
    private func deviceSummaryRows(device: DeviceIdentity) -> some View {
        infoRow(loc.localized("label.model"), device.modelIdentifier)
        infoRow(loc.localized("label.ios_version"), "\(device.iosVersion) (\(device.buildVersion))")
        if let serial = device.serialNumber {
            infoRow(loc.localized("label.serial"), ActivationTicketAnalyzer.maskSensitive(serial))
        }
        infoRow(loc.localized("label.privilege"), "UID \(device.effectiveUID)")
    }

    private func infoRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
                .foregroundColor(.secondary)
            Spacer()
            Text(value)
                .font(.system(.body, design: .monospaced))
        }
    }

    private func checkRow(_ item: CheckResult) -> some View {
        HStack(spacing: 10) {
            Image(systemName: statusIcon(item.status))
                .foregroundColor(statusColor(item.status))
                .frame(width: 22)
            VStack(alignment: .leading, spacing: 3) {
                Text(loc.localized(item.titleKey))
                    .font(.subheadline.bold())
                Text(loc.localized(item.summaryKey))
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .lineLimit(2)
            }
        }
        .padding(.vertical, 2)
    }

    private func categoryTitleKey(_ category: CheckCategory) -> String {
        switch category {
        case .activationTicket: return "category.activation_ticket"
        case .apsd: return "category.apsd"
        case .fairPlay: return "category.fairplay"
        case .hiddenICloud: return "category.hidden_icloud"
        case .systemIntegrity: return "category.system_integrity"
        case .mdmAndSetup: return "category.mdm_setup"
        }
    }

    private func verdictTitleKey(_ verdict: VerdictLevel) -> String {
        switch verdict {
        case .genuine: return "verdict.genuine.title"
        case .suspicious: return "verdict.suspicious.title"
        case .bypassOrHiddenICloud: return "verdict.bypass.title"
        }
    }

    private func verdictSubtitleKey(_ verdict: VerdictLevel) -> String {
        switch verdict {
        case .genuine: return "verdict.genuine.subtitle"
        case .suspicious: return "verdict.suspicious.subtitle"
        case .bypassOrHiddenICloud: return "verdict.bypass.subtitle"
        }
    }

    private func verdictIcon(_ verdict: VerdictLevel) -> String {
        switch verdict {
        case .genuine: return "checkmark.shield.fill"
        case .suspicious: return "exclamationmark.triangle.fill"
        case .bypassOrHiddenICloud: return "xmark.shield.fill"
        }
    }

    private func verdictColor(_ verdict: VerdictLevel) -> Color {
        switch verdict {
        case .genuine: return .green
        case .suspicious: return .orange
        case .bypassOrHiddenICloud: return .red
        }
    }

    private func statusIcon(_ status: CheckStatus) -> String {
        switch status {
        case .pass: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .fail: return "xmark.octagon.fill"
        case .info: return "info.circle.fill"
        case .rootRequired: return "lock.shield.fill"
        }
    }

    private func statusColor(_ status: CheckStatus) -> Color {
        switch status {
        case .pass: return .green
        case .warning: return .orange
        case .fail: return .red
        case .info: return .blue
        case .rootRequired: return .gray
        }
    }
}
