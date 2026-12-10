import SwiftUI

struct CheckDetailView: View {
    @EnvironmentObject var loc: LocalizationManager
    let check: CheckResult

    var body: some View {
        List {
            Section(header: Text(loc.localized("section.summary"))) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(loc.localized(check.titleKey))
                        .font(.headline)
                    Text(loc.localized(check.summaryKey))
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                    HStack {
                        Text("\(loc.localized("label.status")): \(check.status.rawValue.uppercased())")
                            .font(.caption.bold())
                        Spacer()
                        Text("\(loc.localized("label.risk_weight")): +\(check.riskWeight)")
                            .font(.caption.bold())
                            .foregroundColor(check.riskWeight > 0 ? .red : .secondary)
                    }
                    .padding(.top, 4)
                }
                .padding(.vertical, 4)
            }

            Section(header: Text(loc.localized("section.evidence"))) {
                if check.evidence.isEmpty {
                    Text(loc.localized("label.no_evidence"))
                        .foregroundColor(.secondary)
                } else {
                    ForEach(check.evidence.keys.sorted(), id: \.self) { key in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(key)
                                .font(.caption.bold())
                                .foregroundColor(.secondary)
                            Text(check.evidence[key] ?? "")
                                .font(.system(.footnote, design: .monospaced))
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .listStyle(InsetGroupedListStyle())
        .navigationTitle(loc.localized(check.titleKey))
        .navigationBarTitleDisplayMode(.inline)
    }
}
