import Foundation

public enum CheckStatus: String, Codable, CaseIterable {
    case pass
    case warning
    case fail
    case info
    case rootRequired
}

public enum CheckCategory: String, Codable, CaseIterable, Identifiable {
    case activationTicket
    case apsd
    case fairPlay
    case hiddenICloud
    case systemIntegrity
    case mdmAndSetup

    public var id: String { rawValue }
}

public enum VerdictLevel: String, Codable {
    case genuine
    case suspicious
    case bypassOrHiddenICloud
}

public struct CheckResult: Codable, Identifiable, Equatable {
    public let id: String
    public let category: CheckCategory
    public let titleKey: String
    public let summaryKey: String
    public let status: CheckStatus
    public let riskWeight: Int
    public let evidence: [String: String]

    public init(
        id: String,
        category: CheckCategory,
        titleKey: String,
        summaryKey: String,
        status: CheckStatus,
        riskWeight: Int = 0,
        evidence: [String: String] = [:]
    ) {
        self.id = id
        self.category = category
        self.titleKey = titleKey
        self.summaryKey = summaryKey
        self.status = status
        self.riskWeight = riskWeight
        self.evidence = evidence
    }
}

public struct DeviceIdentity: Codable, Equatable {
    public let modelIdentifier: String
    public let iosVersion: String
    public let buildVersion: String
    public let serialNumber: String?
    public let udid: String?
    public let imei: String?
    public let isRunningAsRoot: Bool
    public let effectiveUID: UInt32

    public init(
        modelIdentifier: String,
        iosVersion: String,
        buildVersion: String,
        serialNumber: String? = nil,
        udid: String? = nil,
        imei: String? = nil,
        isRunningAsRoot: Bool = false,
        effectiveUID: UInt32 = 501
    ) {
        self.modelIdentifier = modelIdentifier
        self.iosVersion = iosVersion
        self.buildVersion = buildVersion
        self.serialNumber = serialNumber
        self.udid = udid
        self.imei = imei
        self.isRunningAsRoot = isRunningAsRoot
        self.effectiveUID = effectiveUID
    }
}

public struct DiagnosticReport: Codable, Equatable {
    public let schemaVersion: Int
    public let timestamp: Date
    public let device: DeviceIdentity
    public let verdict: VerdictLevel
    public let riskScore: Int
    public let checks: [CheckResult]

    public init(
        schemaVersion: Int = 1,
        timestamp: Date = Date(),
        device: DeviceIdentity,
        verdict: VerdictLevel,
        riskScore: Int,
        checks: [CheckResult]
    ) {
        self.schemaVersion = schemaVersion
        self.timestamp = timestamp
        self.device = device
        self.verdict = verdict
        self.riskScore = riskScore
        self.checks = checks
    }
}
