import Foundation

public struct FactoryResetSnapshot {
    public let obliterationDaemonDisabled: Bool
    public let eraseRestrictedInSettings: Bool
    public let obliteratorTamperedPaths: [String]
    public let fakeResetArtifacts: [String]

    public init(
        obliterationDaemonDisabled: Bool = false,
        eraseRestrictedInSettings: Bool = false,
        obliteratorTamperedPaths: [String] = [],
        fakeResetArtifacts: [String] = []
    ) {
        self.obliterationDaemonDisabled = obliterationDaemonDisabled
        self.eraseRestrictedInSettings = eraseRestrictedInSettings
        self.obliteratorTamperedPaths = obliteratorTamperedPaths
        self.fakeResetArtifacts = fakeResetArtifacts
    }
}

public struct OTAProfileMatch: Equatable {
    public let displayName: String
    public let identifier: String
    public let sourceFile: String

    public init(displayName: String, identifier: String, sourceFile: String) {
        self.displayName = displayName
        self.identifier = identifier
        self.sourceFile = sourceFile
    }
}

public struct OTABlockSnapshot {
    public let disabledOTADaemons: [String]
    public let hostsBlockedOTADomains: [String]
    public let mobileAssetRedirectedURLs: [String]
    public let otaDirectoryImmutable: Bool
    public let detectedOTAProfiles: [OTAProfileMatch]

    public init(
        disabledOTADaemons: [String] = [],
        hostsBlockedOTADomains: [String] = [],
        mobileAssetRedirectedURLs: [String] = [],
        otaDirectoryImmutable: Bool = false,
        detectedOTAProfiles: [OTAProfileMatch] = []
    ) {
        self.disabledOTADaemons = disabledOTADaemons
        self.hostsBlockedOTADomains = hostsBlockedOTADomains
        self.mobileAssetRedirectedURLs = mobileAssetRedirectedURLs
        self.otaDirectoryImmutable = otaDirectoryImmutable
        self.detectedOTAProfiles = detectedOTAProfiles
    }
}

public enum ResetAndOTAAnalyzer {

    public static let otaDaemons: [String] = [
        "com.apple.mobile.softwareupdated",
        "com.apple.softwareupdateservicesd",
        "com.apple.OTACrashCopier",
        "com.apple.mobileassetd"
    ]

    public static let otaDomains: [String] = [
        "mesu.apple.com",
        "gdmf.apple.com",
        "appldnld.apple.com",
        "updates-http.cdn-apple.com",
        "updates.cdn-apple.com",
        "swscan.apple.com",
        "xp.apple.com"
    ]

    /// Evaluates whether Factory Reset ("Erase All Content and Settings") is blocked or faked.
    public static func analyzeFactoryReset(_ snapshot: FactoryResetSnapshot) -> CheckResult {
        var reasons: [String] = []
        var evidence: [String: String] = [
            "obliteration_daemon_disabled": snapshot.obliterationDaemonDisabled ? "true" : "false",
            "erase_restricted_in_settings": snapshot.eraseRestrictedInSettings ? "true" : "false"
        ]

        if snapshot.obliterationDaemonDisabled {
            reasons.append("com.apple.mobile.obliteration disabled")
        }
        if snapshot.eraseRestrictedInSettings {
            reasons.append("allowEraseContentAndSettings = false")
        }
        if !snapshot.obliteratorTamperedPaths.isEmpty {
            evidence["obliterator_tampering"] = snapshot.obliteratorTamperedPaths.joined(separator: "; ")
            reasons.append("mobile_obliterator tampered")
        }
        if !snapshot.fakeResetArtifacts.isEmpty {
            evidence["fake_reset_artifacts"] = snapshot.fakeResetArtifacts.joined(separator: "; ")
            reasons.append("Fake Reset tweak/artifact present")
        }

        if !reasons.isEmpty {
            evidence["detected_methods"] = reasons.joined(separator: "; ")
            return CheckResult(
                id: "integrity.factory_reset",
                category: .systemIntegrity,
                titleKey: "check.factory_reset.title",
                summaryKey: "check.factory_reset.blocked",
                status: .fail,
                riskWeight: 35,
                evidence: evidence
            )
        }

        return CheckResult(
            id: "integrity.factory_reset",
            category: .systemIntegrity,
            titleKey: "check.factory_reset.title",
            summaryKey: "check.factory_reset.clean",
            status: .pass,
            riskWeight: 0,
            evidence: evidence
        )
    }

    /// Evaluates OTA blocking in two distinct layers:
    /// 1) Deep / daemon / hosts / MobileAsset redirection (warning, +20 risk)
    /// 2) Profile-based OTA blocking such as tvOS 26 Beta Profile (info only, +0 risk, since clean users use it too)
    public static func analyzeOTABlocking(_ snapshot: OTABlockSnapshot) -> [CheckResult] {
        var results: [CheckResult] = []

        // 1. Deep / Daemon-level OTA Blocking
        var deepIndicators: [String] = []
        var deepEvidence: [String: String] = [
            "ota_dir_immutable": snapshot.otaDirectoryImmutable ? "true" : "false"
        ]

        if !snapshot.disabledOTADaemons.isEmpty {
            deepEvidence["disabled_ota_daemons"] = snapshot.disabledOTADaemons.sorted().joined(separator: ", ")
            deepIndicators.append("Disabled OTA daemons")
        }
        if !snapshot.hostsBlockedOTADomains.isEmpty {
            deepEvidence["hosts_blocked_ota"] = snapshot.hostsBlockedOTADomains.sorted().joined(separator: "; ")
            deepIndicators.append("OTA domains blocked in /etc/hosts")
        }
        if !snapshot.mobileAssetRedirectedURLs.isEmpty {
            deepEvidence["mobileasset_redirects"] = snapshot.mobileAssetRedirectedURLs.joined(separator: "; ")
            deepIndicators.append("MobileAsset URL redirected")
        }
        if snapshot.otaDirectoryImmutable {
            deepIndicators.append("/var/MobileSoftwareUpdate locked (uchg)")
        }

        if !deepIndicators.isEmpty {
            deepEvidence["methods"] = deepIndicators.joined(separator: "; ")
            results.append(CheckResult(
                id: "integrity.ota_deep",
                category: .systemIntegrity,
                titleKey: "check.ota_deep.title",
                summaryKey: "check.ota_deep.blocked",
                status: .warning,
                riskWeight: 20,
                evidence: deepEvidence
            ))
        } else {
            results.append(CheckResult(
                id: "integrity.ota_deep",
                category: .systemIntegrity,
                titleKey: "check.ota_deep.title",
                summaryKey: "check.ota_deep.clean",
                status: .pass,
                riskWeight: 0,
                evidence: ["deep_ota_blocks": "None"]
            ))
        }

        // 2. Profile-based OTA Blocking (e.g., tvOS 17 / tvOS 18 / tvOS 26 Beta Profile)
        // Intentionally informational (+0 risk weight) because clean TrollStore users frequently install it.
        if !snapshot.detectedOTAProfiles.isEmpty {
            let names = snapshot.detectedOTAProfiles.map { "\($0.displayName) (\($0.identifier))" }
            results.append(CheckResult(
                id: "mdm.ota_profile",
                category: .mdmAndSetup,
                titleKey: "check.ota_profile.title",
                summaryKey: "check.ota_profile.detected",
                status: .info,
                riskWeight: 0,
                evidence: [
                    "profiles": names.joined(separator: "; "),
                    "risk_impact": "None (0) — commonly used on clean devices to stay on a specific iOS version"
                ]
            ))
        } else {
            results.append(CheckResult(
                id: "mdm.ota_profile",
                category: .mdmAndSetup,
                titleKey: "check.ota_profile.title",
                summaryKey: "check.ota_profile.none",
                status: .info,
                riskWeight: 0,
                evidence: ["profiles": "None"]
            ))
        }

        return results
    }

    /// Helper to extract OTA-blocked domains from /etc/hosts content.
    public static func extractBlockedOTADomains(from hostsContent: String?) -> [String] {
        guard let hostsContent = hostsContent else { return [] }
        var found: [String] = []
        for rawLine in hostsContent.components(separatedBy: .newlines) {
            let line = rawLine.components(separatedBy: "#").first?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !line.isEmpty else { continue }
            let tokens = line.components(separatedBy: .whitespaces).filter { !$0.isEmpty }
            guard tokens.count >= 2 else { continue }
            let ip = tokens[0]
            for host in tokens.dropFirst().map({ $0.lowercased() }) {
                if otaDomains.contains(host) {
                    found.append("\(host) -> \(ip)")
                }
            }
        }
        return found
    }

    /// Checks whether a parsed configuration profile dictionary looks like a tvOS/Beta OTA-blocking profile.
    public static func matchOTAProfile(plist: [String: Any], sourceFile: String) -> OTAProfileMatch? {
        let displayName = (plist["PayloadDisplayName"] as? String) ?? ""
        let identifier = (plist["PayloadIdentifier"] as? String) ?? ""
        let combined = "\(displayName) \(identifier)".lowercased()

        let isOTAProfile = combined.contains("tvos")
            || combined.contains("appletv")
            || combined.contains("noota")
            || combined.contains("blockota")
            || combined.contains("ota")
            || combined.contains("softwareupdateseed")
            || combined.contains("betaenrollment")

        if isOTAProfile {
            return OTAProfileMatch(
                displayName: displayName.isEmpty ? sourceFile : displayName,
                identifier: identifier.isEmpty ? "unknown" : identifier,
                sourceFile: sourceFile
            )
        }
        return nil
    }
}
