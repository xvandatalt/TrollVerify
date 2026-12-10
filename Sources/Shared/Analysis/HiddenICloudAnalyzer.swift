import Foundation

public struct AccountRecord: Equatable {
    public let accountTypeIdentifier: String
    public let username: String
    public let isActive: Bool

    public init(accountTypeIdentifier: String, username: String, isActive: Bool) {
        self.accountTypeIdentifier = accountTypeIdentifier
        self.username = username
        self.isActive = isActive
    }
}

public struct HiddenICloudSnapshot {
    public let accountsDBReadable: Bool
    public let appleAccounts: [AccountRecord]
    public let fmipAccountsPlist: [String: Any]?
    public let fmfdPlist: [String: Any]?
    public let aosNotificationPlist: [String: Any]?

    public init(
        accountsDBReadable: Bool,
        appleAccounts: [AccountRecord],
        fmipAccountsPlist: [String: Any]?,
        fmfdPlist: [String: Any]?,
        aosNotificationPlist: [String: Any]? = nil
    ) {
        self.accountsDBReadable = accountsDBReadable
        self.appleAccounts = appleAccounts
        self.fmipAccountsPlist = fmipAccountsPlist
        self.fmfdPlist = fmfdPlist
        self.aosNotificationPlist = aosNotificationPlist
    }
}

public enum HiddenICloudAnalyzer {

    /// Critical Apple domains frequently blocked in /etc/hosts by hidden iCloud or bypass tools.
    public static let watchedAppleDomains: [String] = [
        "albert.apple.com",
        "gs.apple.com",
        "setup.icloud.com",
        "fmipmobile.icloud.com",
        "fmip.icloud.com",
        "p01-fmip.icloud.com",
        "gdmf.apple.com",
        "mesu.apple.com",
        "ocsp.apple.com",
        "ppq.apple.com",
        "appldnld.apple.com",
        "xp.apple.com",
        "gsa.apple.com",
        "idmsa.apple.com"
    ]

    /// System daemons commonly disabled on bypassed or hidden-iCloud devices.
    public static let criticalDaemons: [String: (severity: CheckStatus, weight: Int, reason: String)] = [
        "com.apple.mobileactivationd": (.fail, 40, "Activation daemon disabled"),
        "com.apple.apsd": (.fail, 30, "Apple Push Service daemon disabled"),
        "com.apple.icloud.findmydeviced": (.fail, 35, "Find My Device daemon disabled (Hidden iCloud indicator)"),
        "com.apple.icloud.fmfd": (.warning, 20, "Find My Friends daemon disabled"),
        "com.apple.mobile.obliteration": (.fail, 30, "Erase All Content & Settings daemon disabled"),
        "com.apple.accountsd": (.fail, 30, "Accounts daemon disabled"),
        "com.apple.purplebuddy": (.warning, 15, "Setup Assistant disabled"),
        "com.apple.mobile.softwareupdated": (.warning, 10, "OTA software update daemon disabled"),
        "com.apple.softwareupdateservicesd": (.warning, 10, "OTA update service disabled")
    ]

    public static func analyzeICloudState(_ snapshot: HiddenICloudSnapshot) -> [CheckResult] {
        var results: [CheckResult] = []

        let activeAppleAccounts = snapshot.appleAccounts.filter {
            $0.accountTypeIdentifier.localizedCaseInsensitiveContains("AppleAccount") ||
            $0.accountTypeIdentifier.localizedCaseInsensitiveContains("iCloud")
        }

        // Extract FMIP account indicators from FMIPAccounts.plist
        var fmipIdentifiers: [String] = []
        if let fmip = snapshot.fmipAccountsPlist {
            for (key, value) in fmip {
                if key.localizedCaseInsensitiveContains("account") ||
                   key.localizedCaseInsensitiveContains("dsid") ||
                   key.localizedCaseInsensitiveContains("username") {
                    if let dict = value as? [String: Any], !dict.isEmpty {
                        fmipIdentifiers.append("\(key) (\(dict.keys.count) keys)")
                    } else if let arr = value as? [Any], !arr.isEmpty {
                        fmipIdentifiers.append("\(key) (\(arr.count) items)")
                    } else if let str = value as? String, !str.isEmpty {
                        fmipIdentifiers.append("\(key): \(ActivationTicketAnalyzer.maskSensitive(str))")
                    }
                }
            }
        }

        let hasActiveFMIP = !fmipIdentifiers.isEmpty
        var evidence: [String: String] = [
            "accounts_db_readable": snapshot.accountsDBReadable ? "true" : "false",
            "apple_accounts_count": "\(activeAppleAccounts.count)",
            "fmip_entries_found": hasActiveFMIP ? fmipIdentifiers.joined(separator: "; ") : "None"
        ]

        if !activeAppleAccounts.isEmpty {
            let maskedUsers = activeAppleAccounts.map { ActivationTicketAnalyzer.maskSensitive($0.username) }
            evidence["accounts_usernames"] = maskedUsers.joined(separator: ", ")
        }

        if !snapshot.accountsDBReadable {
            results.append(CheckResult(
                id: "icloud.hidden.mismatch",
                category: .hiddenICloud,
                titleKey: "check.hidden_icloud.title",
                summaryKey: "check.root_required.summary",
                status: .rootRequired,
                riskWeight: 0,
                evidence: evidence
            ))
            return results
        }

        // Core Hidden iCloud Heuristic:
        // FMIP account exists in findmydeviced preferences while no primary AppleAccount exists in Accounts3.sqlite
        if hasActiveFMIP && activeAppleAccounts.isEmpty {
            results.append(CheckResult(
                id: "icloud.hidden.mismatch",
                category: .hiddenICloud,
                titleKey: "check.hidden_icloud.title",
                summaryKey: "check.hidden_icloud.detected",
                status: .fail,
                riskWeight: 45,
                evidence: evidence
            ))
        } else if hasActiveFMIP && !activeAppleAccounts.isEmpty {
            results.append(CheckResult(
                id: "icloud.hidden.mismatch",
                category: .hiddenICloud,
                titleKey: "check.hidden_icloud.title",
                summaryKey: "check.hidden_icloud.consistent_signed_in",
                status: .pass,
                riskWeight: 0,
                evidence: evidence
            ))
        } else {
            results.append(CheckResult(
                id: "icloud.hidden.mismatch",
                category: .hiddenICloud,
                titleKey: "check.hidden_icloud.title",
                summaryKey: "check.hidden_icloud.clean",
                status: .pass,
                riskWeight: 0,
                evidence: evidence
            ))
        }

        return results
    }

    public static func analyzeHostsFile(_ content: String?) -> CheckResult {
        guard let content = content else {
            return CheckResult(
                id: "integrity.hosts",
                category: .systemIntegrity,
                titleKey: "check.hosts.title",
                summaryKey: "check.hosts.unreadable",
                status: .info,
                riskWeight: 0,
                evidence: ["path": "/etc/hosts"]
            )
        }

        var blockedDomains: [String] = []
        let lines = content.components(separatedBy: .newlines)

        for rawLine in lines {
            // Strip inline comments
            let line = rawLine.components(separatedBy: "#").first?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !line.isEmpty else { continue }

            let tokens = line.components(separatedBy: .whitespaces).filter { !$0.isEmpty }
            guard tokens.count >= 2 else { continue }

            let ip = tokens[0]
            let hosts = tokens.dropFirst().map { $0.lowercased() }

            for host in hosts {
                let isWatched = watchedAppleDomains.contains(host)
                    || host.hasSuffix(".icloud.com")
                    || host == "icloud.com"
                    || host.contains("fmip")
                    || host.contains("albert.apple.com")
                if isWatched {
                    blockedDomains.append("\(host) -> \(ip)")
                }
            }
        }

        if !blockedDomains.isEmpty {
            return CheckResult(
                id: "integrity.hosts",
                category: .systemIntegrity,
                titleKey: "check.hosts.title",
                summaryKey: "check.hosts.blocked_detected",
                status: .fail,
                riskWeight: 35,
                evidence: [
                    "path": "/etc/hosts",
                    "blocked_entries": blockedDomains.joined(separator: "; ")
                ]
            )
        }

        return CheckResult(
            id: "integrity.hosts",
            category: .systemIntegrity,
            titleKey: "check.hosts.title",
            summaryKey: "check.hosts.clean",
            status: .pass,
            riskWeight: 0,
            evidence: ["path": "/etc/hosts", "apple_blocks": "0"]
        )
    }

    public static func analyzeDisabledDaemons(_ disabledMap: [String: Bool]?) -> CheckResult {
        guard let disabledMap = disabledMap else {
            return CheckResult(
                id: "integrity.disabled_daemons",
                category: .systemIntegrity,
                titleKey: "check.daemons.title",
                summaryKey: "check.daemons.unreadable",
                status: .info,
                riskWeight: 0,
                evidence: ["path": "/private/var/db/com.apple.xpc.launchd/disabled.plist"]
            )
        }

        var flagged: [String] = []
        var highestStatus: CheckStatus = .pass
        var totalWeight = 0

        for (daemon, meta) in criticalDaemons {
            if disabledMap[daemon] == true {
                flagged.append("\(daemon) (\(meta.reason))")
                totalWeight += meta.weight
                if meta.severity == .fail {
                    highestStatus = .fail
                } else if meta.severity == .warning && highestStatus == .pass {
                    highestStatus = .warning
                }
            }
        }

        if !flagged.isEmpty {
            return CheckResult(
                id: "integrity.disabled_daemons",
                category: .systemIntegrity,
                titleKey: "check.daemons.title",
                summaryKey: "check.daemons.tampered",
                status: highestStatus,
                riskWeight: min(totalWeight, 50),
                evidence: [
                    "disabled_critical_daemons": flagged.sorted().joined(separator: "; ")
                ]
            )
        }

        return CheckResult(
            id: "integrity.disabled_daemons",
            category: .systemIntegrity,
            titleKey: "check.daemons.title",
            summaryKey: "check.daemons.clean",
            status: .pass,
            riskWeight: 0,
            evidence: ["disabled_critical_daemons": "None"]
        )
    }
}
