import Foundation
import SQLite3

public enum SystemInspector {

    public static func runFullScan() -> DiagnosticReport {
        let device = collectDeviceIdentity()
        var checks: [CheckResult] = []

        // 1. Activation Ticket & data_ark
        let activationRecord = loadActivationRecord()
        let dataArk = loadDataArk()
        checks.append(contentsOf: ActivationTicketAnalyzer.analyze(
            record: activationRecord,
            dataArk: dataArk,
            device: device
        ))

        // 2. APSD (Apple Push Service Daemon)
        checks.append(contentsOf: inspectAPSD(device: device))

        // 3. FairPlay & CommCenter
        checks.append(contentsOf: inspectFairPlayAndCommCenter(device: device))

        // 4. Hidden iCloud & Find My iPhone
        let icloudSnapshot = loadHiddenICloudSnapshot()
        checks.append(contentsOf: HiddenICloudAnalyzer.analyzeICloudState(icloudSnapshot))

        // 5. System Integrity (/etc/hosts, disabled.plist, tampering artifacts, fake reset & OTA blocks)
        let hostsContent = try? String(contentsOfFile: "/etc/hosts", encoding: .utf8)
        checks.append(HiddenICloudAnalyzer.analyzeHostsFile(hostsContent))

        let disabledMap = loadDisabledDaemonsMap()
        checks.append(HiddenICloudAnalyzer.analyzeDisabledDaemons(disabledMap))
        checks.append(inspectTamperingArtifacts())

        let factoryResetSnapshot = loadFactoryResetSnapshot(disabledMap: disabledMap)
        checks.append(ResetAndOTAAnalyzer.analyzeFactoryReset(factoryResetSnapshot))

        let otaSnapshot = loadOTABlockSnapshot(disabledMap: disabledMap, hostsContent: hostsContent)
        checks.append(contentsOf: ResetAndOTAAnalyzer.analyzeOTABlocking(otaSnapshot))

        // 6. MDM / Supervision & Setup Assistant (purplebuddy)
        checks.append(inspectMDMAndSupervision())
        checks.append(inspectSetupAssistant())

        let (score, verdict) = RiskScorer.evaluate(checks: checks)
        return DiagnosticReport(
            device: device,
            verdict: verdict,
            riskScore: score,
            checks: checks
        )
    }

    // MARK: - Device Identity

    public static func collectDeviceIdentity() -> DeviceIdentity {
        let uid = geteuid()
        let osVer = ProcessInfo.processInfo.operatingSystemVersion
        let fallbackIOS = "\(osVer.majorVersion).\(osVer.minorVersion).\(osVer.patchVersion)"

        let model = SystemBridge.gestaltString(forKey: "ProductType") ?? SystemBridge.hardwareModel()
        let iosVersion = SystemBridge.gestaltString(forKey: "ProductVersion") ?? fallbackIOS
        let buildVersion = SystemBridge.gestaltString(forKey: "BuildVersion") ?? "Unknown"
        let serial = SystemBridge.gestaltString(forKey: "SerialNumber")
        let udid = SystemBridge.gestaltString(forKey: "UniqueDeviceID")
        let imei = SystemBridge.gestaltString(forKey: "InternationalMobileEquipmentIdentity")

        return DeviceIdentity(
            modelIdentifier: model,
            iosVersion: iosVersion,
            buildVersion: buildVersion,
            serialNumber: serial,
            udid: udid,
            imei: imei,
            isRunningAsRoot: uid == 0,
            effectiveUID: uid
        )
    }

    // MARK: - 1. Activation Ticket & data_ark

    private static func loadActivationRecord() -> ActivationRecordSnapshot {
        let candidatePaths = findSystemContainerFiles(subpath: "Library/activation_records/activation_record.plist")
            + ["/private/var/root/Library/Lockdown/activation_records/activation_record.plist"]

        for path in candidatePaths {
            if let plist = readPlist(atPath: path) {
                let immutable = SystemBridge.isImmutableFlagSet(atPath: path)?.boolValue
                return ActivationRecordSnapshot(path: path, rawPlist: plist, isImmutableFlagSet: immutable)
            }
        }
        return ActivationRecordSnapshot(path: candidatePaths.first, rawPlist: nil, isImmutableFlagSet: nil)
    }

    private static func loadDataArk() -> DataArkSnapshot {
        let candidatePaths = findSystemContainerFiles(subpath: "Library/internal/data_ark.plist")
            + ["/private/var/root/Library/Lockdown/data_ark.plist"]

        for path in candidatePaths {
            if let plist = readPlist(atPath: path) {
                return DataArkSnapshot(path: path, rawPlist: plist)
            }
        }
        return DataArkSnapshot(path: candidatePaths.first, rawPlist: nil)
    }

    private static func findSystemContainerFiles(subpath: String) -> [String] {
        let baseDir = "/private/var/containers/Data/System"
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(atPath: baseDir) else {
            return []
        }

        var matches: [String] = []
        for entry in entries {
            let fullPath = (baseDir as NSString)
                .appendingPathComponent(entry)
                .appending("/\(subpath)")
            if fm.fileExists(atPath: fullPath) {
                matches.append(fullPath)
            }
        }
        return matches
    }

    // MARK: - 2. APSD (Apple Push Service Daemon)

    private static func inspectAPSD(device: DeviceIdentity) -> [CheckResult] {
        var results: [CheckResult] = []

        // 2a. Process status
        let apsdPid = SystemBridge.pid(forProcessNamed: "apsd")
        if apsdPid > 0 {
            results.append(CheckResult(
                id: "apsd.process",
                category: .apsd,
                titleKey: "check.apsd_process.title",
                summaryKey: "check.apsd_process.running",
                status: .pass,
                riskWeight: 0,
                evidence: ["pid": "\(apsdPid)", "daemon": "apsd"]
            ))
        } else {
            let status: CheckStatus = device.isRunningAsRoot ? .fail : .warning
            let weight = device.isRunningAsRoot ? 25 : 10
            results.append(CheckResult(
                id: "apsd.process",
                category: .apsd,
                titleKey: "check.apsd_process.title",
                summaryKey: "check.apsd_process.not_running",
                status: status,
                riskWeight: weight,
                evidence: ["pid": "Not found", "daemon": "apsd"]
            ))
        }

        // 2b. APSD Plists & Push Environment / Topics
        let apsdPaths = [
            "/private/var/mobile/Library/Preferences/com.apple.apsd.plist",
            "/private/var/root/Library/Preferences/com.apple.apsd.plist"
        ]
        var foundPlistPath: String?
        var mergedKeys: [String] = []
        var hasPushEnvironment = false
        var environmentNames: [String] = []
        var hasCachedIP = false
        var persistentTopicsCount = 0

        for path in apsdPaths {
            if let plist = readPlist(atPath: path) {
                foundPlistPath = foundPlistPath ?? path
                mergedKeys.append(contentsOf: plist.keys)

                if let envs = plist["APSEnvironments"] as? [String: Any], !envs.isEmpty {
                    hasPushEnvironment = true
                    environmentNames.append(contentsOf: envs.keys)
                }
                if plist["APSCachedIP"] != nil {
                    hasCachedIP = true
                    hasPushEnvironment = true
                }
                if let topics = plist["APSPersistentTopics"] as? [Any] {
                    persistentTopicsCount = max(persistentTopicsCount, topics.count)
                    if !topics.isEmpty { hasPushEnvironment = true }
                } else if let topicsDict = plist["APSPersistentTopics"] as? [String: Any] {
                    persistentTopicsCount = max(persistentTopicsCount, topicsDict.count)
                    if !topicsDict.isEmpty { hasPushEnvironment = true }
                }

                for key in plist.keys {
                    let lower = key.lowercased()
                    if lower.contains("production") || lower.contains("token") || lower.contains("cert") || lower.contains("courier") || lower.contains("apsenvironment") {
                        hasPushEnvironment = true
                    }
                }
            }
        }

        let unifiedKeychainSize = fileSize(atPath: "/private/var/Keychains/keychain-2.db")

        var evidence: [String: String] = [
            "plist_path": foundPlistPath ?? "Not found",
            "plist_keys_count": "\(Set(mergedKeys).count)",
            "has_cached_ip": hasCachedIP ? "true" : "false",
            "persistent_topics_count": "\(persistentTopicsCount)",
            "system_keychain_bytes": unifiedKeychainSize != nil ? "\(unifiedKeychainSize!)" : "Not found / unreadable"
        ]
        if !environmentNames.isEmpty {
            evidence["aps_environments"] = Array(Set(environmentNames).sorted()).joined(separator: ", ")
        }
        if !mergedKeys.isEmpty {
            evidence["sample_keys"] = Array(Set(mergedKeys).sorted().prefix(8)).joined(separator: ", ")
        }

        if foundPlistPath == nil {
            let status: CheckStatus = device.isRunningAsRoot ? .fail : .rootRequired
            results.append(CheckResult(
                id: "apsd.config",
                category: .apsd,
                titleKey: "check.apsd_config.title",
                summaryKey: device.isRunningAsRoot ? "check.apsd_config.missing" : "check.root_required.summary",
                status: status,
                riskWeight: device.isRunningAsRoot ? 25 : 0,
                evidence: evidence
            ))
        } else if !hasPushEnvironment {
            results.append(CheckResult(
                id: "apsd.config",
                category: .apsd,
                titleKey: "check.apsd_config.title",
                summaryKey: "check.apsd_config.incomplete",
                status: .warning,
                riskWeight: 15,
                evidence: evidence
            ))
        } else {
            results.append(CheckResult(
                id: "apsd.config",
                category: .apsd,
                titleKey: "check.apsd_config.title",
                summaryKey: "check.apsd_config.valid",
                status: .pass,
                riskWeight: 0,
                evidence: evidence
            ))
        }

        return results
    }

    // MARK: - 3. FairPlay & CommCenter

    private static func inspectFairPlayAndCommCenter(device: DeviceIdentity) -> [CheckResult] {
        var results: [CheckResult] = []

        // 3a. FairPlay IC-Info.sisv
        let fairPlayPaths = [
            "/private/var/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sisv",
            "/private/var/mobile/Media/FairPlay/iTunes_Control/iTunes/IC-Info.sisv",
            "/private/var/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-info.sisv"
        ]
        var foundFairPlayPath: String?
        var fairPlaySize: UInt64 = 0

        for path in fairPlayPaths {
            if let size = fileSize(atPath: path) {
                foundFairPlayPath = path
                fairPlaySize = size
                break
            }
        }

        if let path = foundFairPlayPath, fairPlaySize > 64 {
            results.append(CheckResult(
                id: "fairplay.ic_info",
                category: .fairPlay,
                titleKey: "check.fairplay.title",
                summaryKey: "check.fairplay.valid",
                status: .pass,
                riskWeight: 0,
                evidence: ["path": path, "size_bytes": "\(fairPlaySize)"]
            ))
        } else if let path = foundFairPlayPath {
            results.append(CheckResult(
                id: "fairplay.ic_info",
                category: .fairPlay,
                titleKey: "check.fairplay.title",
                summaryKey: "check.fairplay.stubbed",
                status: .fail,
                riskWeight: 25,
                evidence: ["path": path, "size_bytes": "\(fairPlaySize)"]
            ))
        } else {
            let status: CheckStatus = device.isRunningAsRoot ? .warning : .rootRequired
            results.append(CheckResult(
                id: "fairplay.ic_info",
                category: .fairPlay,
                titleKey: "check.fairplay.title",
                summaryKey: device.isRunningAsRoot ? "check.fairplay.missing" : "check.root_required.summary",
                status: status,
                riskWeight: device.isRunningAsRoot ? 20 : 0,
                evidence: ["checked_paths": fairPlayPaths.joined(separator: ", ")]
            ))
        }

        // 3b. CommCenter device-specific plist (baseband / cellular activation ticket)
        let commCenterPath = "/private/var/wireless/Library/Preferences/com.apple.commcenter.device_specific_nobackup.plist"
        if let ccPlist = readPlist(atPath: commCenterPath) {
            let keys = ccPlist.keys.sorted()
            let hasTicket = ccPlist["kPostponementTicket"] != nil
                || keys.contains(where: { $0.localizedCaseInsensitiveContains("ticket") || $0.localizedCaseInsensitiveContains("activation") })
            results.append(CheckResult(
                id: "commcenter.ticket",
                category: .fairPlay,
                titleKey: "check.commcenter.title",
                summaryKey: hasTicket ? "check.commcenter.present" : "check.commcenter.no_ticket",
                status: hasTicket ? .pass : .info,
                riskWeight: 0,
                evidence: [
                    "path": commCenterPath,
                    "keys_count": "\(keys.count)",
                    "has_postponement_ticket": hasTicket ? "true" : "false"
                ]
            ))
        } else {
            let status: CheckStatus = device.isRunningAsRoot ? .info : .rootRequired
            results.append(CheckResult(
                id: "commcenter.ticket",
                category: .fairPlay,
                titleKey: "check.commcenter.title",
                summaryKey: device.isRunningAsRoot ? "check.commcenter.missing" : "check.root_required.summary",
                status: status,
                riskWeight: 0,
                evidence: ["path": commCenterPath]
            ))
        }

        return results
    }

    // MARK: - 4. Hidden iCloud & Accounts3.sqlite

    private static func loadHiddenICloudSnapshot() -> HiddenICloudSnapshot {
        let accountsPath = "/private/var/mobile/Library/Accounts/Accounts3.sqlite"
        let (readable, accounts) = readAccountsSQLite(atPath: accountsPath)

        let fmipPlist = readPlist(atPath: "/private/var/mobile/Library/Preferences/com.apple.icloud.findmydeviced.FMIPAccounts.plist")
        let fmfdPlist = readPlist(atPath: "/private/var/mobile/Library/Preferences/com.apple.icloud.fmfd.plist")
        let aosPlist = readPlist(atPath: "/private/var/mobile/Library/Preferences/com.apple.AOSNotification.plist")

        return HiddenICloudSnapshot(
            accountsDBReadable: readable,
            appleAccounts: accounts,
            fmipAccountsPlist: fmipPlist,
            fmfdPlist: fmfdPlist,
            aosNotificationPlist: aosPlist
        )
    }

    private static func readAccountsSQLite(atPath path: String) -> (Bool, [AccountRecord]) {
        var db: OpaquePointer?
        let flags = SQLITE_OPEN_READONLY
        guard sqlite3_open_v2(path, &db, flags, nil) == SQLITE_OK, let database = db else {
            if db != nil { sqlite3_close(db) }
            return (false, [])
        }
        defer { sqlite3_close(database) }

        let sql = """
        SELECT t.ZIDENTIFIER, COALESCE(a.ZUSERNAME, ''), COALESCE(a.ZACTIVE, 1)
        FROM ZACCOUNT a
        JOIN ZACCOUNTTYPE t ON a.ZACCOUNTTYPE = t.Z_PK
        WHERE t.ZIDENTIFIER LIKE '%AppleAccount%'
           OR t.ZIDENTIFIER LIKE '%iCloud%'
           OR t.ZIDENTIFIER LIKE '%FindMy%'
           OR t.ZIDENTIFIER LIKE '%IDMS%';
        """

        var stmt: OpaquePointer?
        var records: [AccountRecord] = []

        if sqlite3_prepare_v2(database, sql, -1, &stmt, nil) == SQLITE_OK {
            defer { sqlite3_finalize(stmt) }
            while sqlite3_step(stmt) == SQLITE_ROW {
                let typeCStr = sqlite3_column_text(stmt, 0)
                let userCStr = sqlite3_column_text(stmt, 1)
                let activeInt = sqlite3_column_int(stmt, 2)

                let typeStr = typeCStr != nil ? String(cString: typeCStr!) : ""
                let userStr = userCStr != nil ? String(cString: userCStr!) : ""
                records.append(AccountRecord(
                    accountTypeIdentifier: typeStr,
                    username: userStr,
                    isActive: activeInt != 0
                ))
            }
        }
        return (true, records)
    }

    // MARK: - 5. Disabled Daemons & Tampering Artifacts

    private static func loadDisabledDaemonsMap() -> [String: Bool]? {
        let paths = [
            "/private/var/db/com.apple.xpc.launchd/disabled.plist",
            "/private/var/db/com.apple.xpc.launchd/disabled.501.plist"
        ]
        var merged: [String: Bool] = [:]
        var anyReadable = false

        for path in paths {
            if let plist = readPlist(atPath: path) {
                anyReadable = true
                for (k, v) in plist {
                    if let boolVal = v as? Bool {
                        merged[k] = (merged[k] ?? false) || boolVal
                    } else if let numVal = v as? NSNumber {
                        merged[k] = (merged[k] ?? false) || numVal.boolValue
                    }
                }
            }
        }
        return anyReadable ? merged : nil
    }

    private static func inspectTamperingArtifacts() -> CheckResult {
        let suspiciousPaths = [
            "/usr/libexec/mobileactivationd.bak",
            "/usr/libexec/mobileactivationd.orig",
            "/usr/libexec/mobileactivationd_orig",
            "/Library/MobileSubstrate/DynamicLibraries/mobileactivationd.dylib",
            "/var/jb/Library/MobileSubstrate/DynamicLibraries/mobileactivationd.dylib",
            "/private/var/mobile/Library/Preferences/com.apple.mobileactivationd.bypass.plist"
        ]

        let fm = FileManager.default
        let found = suspiciousPaths.filter { fm.fileExists(atPath: $0) }

        if !found.isEmpty {
            return CheckResult(
                id: "integrity.bypass_artifacts",
                category: .systemIntegrity,
                titleKey: "check.tampering.title",
                summaryKey: "check.tampering.found",
                status: .fail,
                riskWeight: 40,
                evidence: ["artifacts": found.joined(separator: "; ")]
            )
        }

        return CheckResult(
            id: "integrity.bypass_artifacts",
            category: .systemIntegrity,
            titleKey: "check.tampering.title",
            summaryKey: "check.tampering.clean",
            status: .pass,
            riskWeight: 0,
            evidence: ["checked_signatures": "\(suspiciousPaths.count)"]
        )
    }

    // MARK: - 5b. Factory Reset (Fake Reset) & OTA Blocking

    private static func loadFactoryResetSnapshot(disabledMap: [String: Bool]?) -> FactoryResetSnapshot {
        let obliterationDisabled = disabledMap?["com.apple.mobile.obliteration"] == true

        // Check EffectiveUserSettings.plist / UserSettings.plist for allowEraseContentAndSettings = false
        let settingsPaths = [
            "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles/EffectiveUserSettings.plist",
            "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles/UserSettings.plist",
            "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles/PublicInfo/EffectiveUserSettings.plist"
        ]
        var eraseRestricted = false
        for path in settingsPaths {
            if let plist = readPlist(atPath: path),
               let restrictedBool = plist["restrictedBool"] as? [String: Any],
               let eraseDict = restrictedBool["allowEraseContentAndSettings"] as? [String: Any],
               let value = eraseDict["value"] as? Bool,
               value == false {
                eraseRestricted = true
                break
            }
        }

        let fm = FileManager.default
        let tamperedPaths = [
            "/usr/libexec/mobile_obliterator.bak",
            "/usr/libexec/mobile_obliterator.orig",
            "/usr/libexec/mobile_obliterator_orig"
        ].filter { fm.fileExists(atPath: $0) }

        let tweakDirs = [
            "/Library/MobileSubstrate/DynamicLibraries",
            "/var/jb/Library/MobileSubstrate/DynamicLibraries"
        ]
        let fakeResetKeywords = ["fakereset", "noreset", "eraseblock", "blockerase", "resetblocker", "noerase"]
        var fakeResetArtifacts: [String] = []
        for dir in tweakDirs {
            if let files = try? fm.contentsOfDirectory(atPath: dir) {
                for file in files {
                    let lower = file.lowercased()
                    if fakeResetKeywords.contains(where: { lower.contains($0) }) {
                        fakeResetArtifacts.append("\(dir)/\(file)")
                    }
                }
            }
        }

        return FactoryResetSnapshot(
            obliterationDaemonDisabled: obliterationDisabled,
            eraseRestrictedInSettings: eraseRestricted,
            obliteratorTamperedPaths: tamperedPaths,
            fakeResetArtifacts: fakeResetArtifacts
        )
    }

    private static func loadOTABlockSnapshot(
        disabledMap: [String: Bool]?,
        hostsContent: String?
    ) -> OTABlockSnapshot {
        let disabledOTADaemons = ResetAndOTAAnalyzer.otaDaemons.filter { disabledMap?[$0] == true }
        let hostsBlockedOTA = ResetAndOTAAnalyzer.extractBlockedOTADomains(from: hostsContent)

        // Check MobileAsset.plist for redirected/loopback SoftwareUpdate URLs
        var redirectedURLs: [String] = []
        let mobileAssetPaths = [
            "/private/var/mobile/Library/Preferences/com.apple.MobileAsset.plist",
            "/private/var/root/Library/Preferences/com.apple.MobileAsset.plist"
        ]
        for path in mobileAssetPaths {
            if let plist = readPlist(atPath: path) {
                for (key, value) in plist where key.localizedCaseInsensitiveContains("SoftwareUpdate") || key.localizedCaseInsensitiveContains("MobileAssetServerURL") {
                    if let urlStr = value as? String {
                        let lower = urlStr.lowercased()
                        if lower.contains("127.0.0.1") || lower.contains("0.0.0.0") || lower.contains("localhost") || (!lower.contains("apple.com") && !lower.isEmpty) {
                            redirectedURLs.append("\(key)=\(urlStr)")
                        }
                    }
                }
            }
        }

        let otaDirImmutable = SystemBridge.isImmutableFlagSet(atPath: "/private/var/MobileSoftwareUpdate")?.boolValue ?? false

        // Scan ConfigurationProfiles directory for tvOS / Beta OTA-blocking profiles (e.g., tvOS 26 Beta Profile)
        var matchedProfiles: [OTAProfileMatch] = []
        let profileDirs = [
            "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles",
            "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles/Payload"
        ]
        let fm = FileManager.default
        for dir in profileDirs {
            guard let files = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for file in files where file.hasSuffix(".stub") || file.hasSuffix(".plist") {
                let fullPath = (dir as NSString).appendingPathComponent(file)
                if let plist = readPlist(atPath: fullPath),
                   let match = ResetAndOTAAnalyzer.matchOTAProfile(plist: plist, sourceFile: file) {
                    if !matchedProfiles.contains(match) {
                        matchedProfiles.append(match)
                    }
                }
            }
        }

        return OTABlockSnapshot(
            disabledOTADaemons: disabledOTADaemons,
            hostsBlockedOTADomains: hostsBlockedOTA,
            mobileAssetRedirectedURLs: redirectedURLs,
            otaDirectoryImmutable: otaDirImmutable,
            detectedOTAProfiles: matchedProfiles
        )
    }

    // MARK: - 6. MDM / Supervision & Setup Assistant

    private static func inspectMDMAndSupervision() -> CheckResult {
        let cloudConfigPath = "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles/CloudConfigurationDetails.plist"
        guard let plist = readPlist(atPath: cloudConfigPath) else {
            return CheckResult(
                id: "mdm.supervision",
                category: .mdmAndSetup,
                titleKey: "check.mdm.title",
                summaryKey: "check.mdm.none",
                status: .pass,
                riskWeight: 0,
                evidence: ["cloud_config": "Not enrolled"]
            )
        }

        let isSupervised = (plist["IsSupervised"] as? Bool) ?? false
        let isMDMUnremovable = (plist["IsMDMUnremovable"] as? Bool) ?? false
        let orgName = (plist["OrganizationName"] as? String) ?? "Unknown"
        let configURL = (plist["ConfigurationURL"] as? String) ?? "None"

        let evidence: [String: String] = [
            "is_supervised": isSupervised ? "true" : "false",
            "is_mdm_unremovable": isMDMUnremovable ? "true" : "false",
            "organization": orgName,
            "configuration_url": configURL
        ]

        if isSupervised || isMDMUnremovable || configURL != "None" {
            return CheckResult(
                id: "mdm.supervision",
                category: .mdmAndSetup,
                titleKey: "check.mdm.title",
                summaryKey: "check.mdm.enrolled",
                status: .warning,
                riskWeight: 15,
                evidence: evidence
            )
        }

        return CheckResult(
            id: "mdm.supervision",
            category: .mdmAndSetup,
            titleKey: "check.mdm.title",
            summaryKey: "check.mdm.none",
            status: .pass,
            riskWeight: 0,
            evidence: evidence
        )
    }

    private static func inspectSetupAssistant() -> CheckResult {
        let path = "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist"
        guard let plist = readPlist(atPath: path) else {
            return CheckResult(
                id: "setup.purplebuddy",
                category: .mdmAndSetup,
                titleKey: "check.setup.title",
                summaryKey: "check.setup.unreadable",
                status: .info,
                riskWeight: 0,
                evidence: ["path": path]
            )
        }

        let setupDone = (plist["SetupDone"] as? Bool) ?? false
        let finishedAll = (plist["SetupFinishedAllSteps"] as? Bool) ?? false
        let version = plist["SetupVersion"].map { "\($0)" } ?? "Unknown"

        let evidence: [String: String] = [
            "setup_done": setupDone ? "true" : "false",
            "finished_all_steps": finishedAll ? "true" : "false",
            "setup_version": version
        ]

        if setupDone && !finishedAll {
            return CheckResult(
                id: "setup.purplebuddy",
                category: .mdmAndSetup,
                titleKey: "check.setup.title",
                summaryKey: "check.setup.skipped_steps",
                status: .warning,
                riskWeight: 15,
                evidence: evidence
            )
        }

        return CheckResult(
            id: "setup.purplebuddy",
            category: .mdmAndSetup,
            titleKey: "check.setup.title",
            summaryKey: "check.setup.normal",
            status: .pass,
            riskWeight: 0,
            evidence: evidence
        )
    }

    // MARK: - Helpers

    private static func readPlist(atPath path: String) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: path) else {
            return nil
        }
        return (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any]
    }

    private static func fileSize(atPath path: String) -> UInt64? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
              let size = attrs[.size] as? NSNumber else {
            return nil
        }
        return size.uint64Value
    }
}
