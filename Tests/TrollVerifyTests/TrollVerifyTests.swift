import XCTest
@testable import TrollVerify

final class TrollVerifyTests: XCTestCase {

    func testCleanDeviceDataArkAndHosts() {
        let device = DeviceIdentity(
            modelIdentifier: "iPhone14,2",
            iosVersion: "16.6.1",
            buildVersion: "20G81",
            serialNumber: "C02ABC123DEF",
            udid: "00008110-001234567890ABCD",
            imei: "351234567890123",
            isRunningAsRoot: true,
            effectiveUID: 0
        )

        let dataArk = DataArkSnapshot(
            path: "/private/var/containers/Data/System/TEST/Library/internal/data_ark.plist",
            rawPlist: ["1234-ActivationState": "Activated"]
        )

        let tokenString = """
        "SerialNumber" = "C02ABC123DEF";
        "UniqueDeviceID" = "00008110-001234567890ABCD";
        "ProductType" = "iPhone14,2";
        """
        let parsed = ActivationTicketAnalyzer.parseAccountToken(Data(tokenString.utf8))
        XCTAssertEqual(parsed["SerialNumber"], "C02ABC123DEF")
        XCTAssertEqual(parsed["ProductType"], "iPhone14,2")

        let hostsResult = HiddenICloudAnalyzer.analyzeHostsFile("127.0.0.1 localhost\n::1 localhost\n")
        XCTAssertEqual(hostsResult.status, .pass)

        let daemonsResult = HiddenICloudAnalyzer.analyzeDisabledDaemons(["com.apple.apsd": false])
        XCTAssertEqual(daemonsResult.status, .pass)

        let cleanICloud = HiddenICloudAnalyzer.analyzeICloudState(HiddenICloudSnapshot(
            accountsDBReadable: true,
            appleAccounts: [],
            fmipAccountsPlist: nil,
            fmfdPlist: nil
        ))
        XCTAssertEqual(cleanICloud.first?.status, .pass)

        let activationChecks = ActivationTicketAnalyzer.analyze(
            record: ActivationRecordSnapshot(path: nil, rawPlist: nil),
            dataArk: dataArk,
            device: device
        )
        // Missing activation_record as root should fail
        XCTAssertTrue(activationChecks.contains(where: { $0.id == "activation.record.presence" && $0.status == .fail }))
        // data_ark should pass
        XCTAssertTrue(activationChecks.contains(where: { $0.id == "activation.data_ark" && $0.status == .pass }))
    }

    func testWildcardBypassDetection() {
        let device = DeviceIdentity(
            modelIdentifier: "iPhone13,2",
            iosVersion: "16.5",
            buildVersion: "20F66",
            serialNumber: "SN_REAL_12345",
            isRunningAsRoot: true,
            effectiveUID: 0
        )

        let tokenPlist: [String: Any] = [
            "SerialNumber": "SN_SPOOFED_999",
            "ProductType": "iPhone13,2"
        ]
        let tokenData = try! PropertyListSerialization.data(fromPropertyList: tokenPlist, format: .xml, options: 0)

        let record = ActivationRecordSnapshot(
            path: "/test/activation_record.plist",
            rawPlist: [
                "WildcardTicket": Data([0x01, 0x02]),
                "AccountToken": tokenData
            ]
        )
        let dataArk = DataArkSnapshot(
            path: "/test/data_ark.plist",
            rawPlist: ["ActivationState": "WildcardActivated"]
        )

        let checks = ActivationTicketAnalyzer.analyze(record: record, dataArk: dataArk, device: device)
        let (score, verdict) = RiskScorer.evaluate(checks: checks)

        XCTAssertEqual(verdict, .bypassOrHiddenICloud)
        XCTAssertGreaterThanOrEqual(score, 70)
        XCTAssertTrue(checks.contains(where: { $0.id == "activation.hardware.match" && $0.status == .fail }))
    }

    func testHiddenICloudAndBlockedHostsDetection() {
        let icloudSnapshot = HiddenICloudSnapshot(
            accountsDBReadable: true,
            appleAccounts: [],
            fmipAccountsPlist: [
                "FMIPAccount": ["dsid": "1234567890", "username": "hidden@icloud.com"]
            ],
            fmfdPlist: nil
        )
        let icloudChecks = HiddenICloudAnalyzer.analyzeICloudState(icloudSnapshot)
        XCTAssertEqual(icloudChecks.first?.status, .fail)

        let hostsCheck = HiddenICloudAnalyzer.analyzeHostsFile("""
        127.0.0.1 localhost
        0.0.0.0 albert.apple.com
        127.0.0.1 fmipmobile.icloud.com
        """)
        XCTAssertEqual(hostsCheck.status, .fail)

        let daemonsCheck = HiddenICloudAnalyzer.analyzeDisabledDaemons([
            "com.apple.mobile.obliteration": true,
            "com.apple.icloud.findmydeviced": true
        ])
        XCTAssertEqual(daemonsCheck.status, .fail)

        let (score, verdict) = RiskScorer.evaluate(checks: icloudChecks + [hostsCheck, daemonsCheck])
        XCTAssertEqual(verdict, .bypassOrHiddenICloud)
        XCTAssertEqual(score, 100)
    }

    func testFactoryResetBlockAndOTADistinction() {
        // 1. Fake Reset / Factory Reset blocked -> .fail (+35)
        let resetBlocked = ResetAndOTAAnalyzer.analyzeFactoryReset(FactoryResetSnapshot(
            obliterationDaemonDisabled: true,
            eraseRestrictedInSettings: true,
            obliteratorTamperedPaths: [],
            fakeResetArtifacts: ["/var/jb/Library/MobileSubstrate/DynamicLibraries/FakeReset.dylib"]
        ))
        XCTAssertEqual(resetBlocked.status, .fail)
        XCTAssertEqual(resetBlocked.riskWeight, 35)

        // 2. Profile-only OTA block (e.g., tvOS 26 Beta Profile) on a clean device -> .info (+0 risk!)
        let profileMatch = ResetAndOTAAnalyzer.matchOTAProfile(
            plist: [
                "PayloadDisplayName": "tvOS 26 Beta Software Profile",
                "PayloadIdentifier": "com.apple.tvosbeta.profile"
            ],
            sourceFile: "tvos26.stub"
        )
        XCTAssertNotNil(profileMatch)

        let profileOnlyChecks = ResetAndOTAAnalyzer.analyzeOTABlocking(OTABlockSnapshot(
            disabledOTADaemons: [],
            hostsBlockedOTADomains: [],
            mobileAssetRedirectedURLs: [],
            otaDirectoryImmutable: false,
            detectedOTAProfiles: profileMatch.map { [$0] } ?? []
        ))
        let deepCheck = profileOnlyChecks.first(where: { $0.id == "integrity.ota_deep" })
        let profileCheck = profileOnlyChecks.first(where: { $0.id == "mdm.ota_profile" })
        XCTAssertEqual(deepCheck?.status, .pass)
        XCTAssertEqual(profileCheck?.status, .info)
        XCTAssertEqual(profileCheck?.riskWeight, 0)

        let (cleanScore, cleanVerdict) = RiskScorer.evaluate(checks: profileOnlyChecks)
        XCTAssertEqual(cleanScore, 0)
        XCTAssertEqual(cleanVerdict, .genuine)

        // 3. Deep / Daemon-level OTA block -> .warning (+20 risk)
        let deepChecks = ResetAndOTAAnalyzer.analyzeOTABlocking(OTABlockSnapshot(
            disabledOTADaemons: ["com.apple.mobile.softwareupdated"],
            hostsBlockedOTADomains: ["mesu.apple.com -> 0.0.0.0"],
            mobileAssetRedirectedURLs: ["MobileAssetServerURL-com.apple.MobileAsset.SoftwareUpdate=http://127.0.0.1"],
            otaDirectoryImmutable: false,
            detectedOTAProfiles: []
        ))
        let deepFail = deepChecks.first(where: { $0.id == "integrity.ota_deep" })
        XCTAssertEqual(deepFail?.status, .warning)
        XCTAssertEqual(deepFail?.riskWeight, 20)
    }
}
