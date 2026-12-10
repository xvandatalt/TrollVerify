import Foundation
import Security

public struct ActivationRecordSnapshot {
    public let path: String?
    public let rawPlist: [String: Any]?
    public let isImmutableFlagSet: Bool?

    public init(path: String?, rawPlist: [String: Any]?, isImmutableFlagSet: Bool? = nil) {
        self.path = path
        self.rawPlist = rawPlist
        self.isImmutableFlagSet = isImmutableFlagSet
    }
}

public struct DataArkSnapshot {
    public let path: String?
    public let rawPlist: [String: Any]?

    public init(path: String?, rawPlist: [String: Any]?) {
        self.path = path
        self.rawPlist = rawPlist
    }
}

public enum ActivationTicketAnalyzer {

    /// Analyzes activation_record.plist, AccountToken, X.509 certificate, signature,
    /// hardware identifier consistency, and data_ark.plist.
    public static func analyze(
        record: ActivationRecordSnapshot,
        dataArk: DataArkSnapshot,
        device: DeviceIdentity
    ) -> [CheckResult] {
        var results: [CheckResult] = []
        results.append(contentsOf: analyzeActivationRecord(record, device: device))
        results.append(analyzeDataArk(dataArk))
        return results
    }

    private static func analyzeActivationRecord(
        _ snapshot: ActivationRecordSnapshot,
        device: DeviceIdentity
    ) -> [CheckResult] {
        var results: [CheckResult] = []

        guard let plist = snapshot.rawPlist else {
            let status: CheckStatus = device.isRunningAsRoot ? .fail : .rootRequired
            let weight = device.isRunningAsRoot ? 40 : 0
            results.append(CheckResult(
                id: "activation.record.presence",
                category: .activationTicket,
                titleKey: "check.activation_record.title",
                summaryKey: device.isRunningAsRoot
                    ? "check.activation_record.missing"
                    : "check.root_required.summary",
                status: status,
                riskWeight: weight,
                evidence: [
                    "path": snapshot.path ?? "Not found",
                    "uid": "\(device.effectiveUID)"
                ]
            ))
            return results
        }

        var presenceEvidence: [String: String] = [
            "path": snapshot.path ?? "Unknown",
            "keys": plist.keys.sorted().joined(separator: ", ")
        ]
        if let uchg = snapshot.isImmutableFlagSet {
            presenceEvidence["immutable_uchg"] = uchg ? "true" : "false"
        }

        let hasWildcard = plist["WildcardTicket"] != nil
        let hasFairPlayKey = plist["FairPlayKeyData"] != nil
        let accountTokenData = plist["AccountToken"] as? Data
        let certData = plist["AccountTokenCertificate"] as? Data
        let sigData = plist["AccountTokenSignature"] as? Data

        presenceEvidence["has_account_token"] = accountTokenData != nil ? "true" : "false"
        presenceEvidence["has_certificate"] = certData != nil ? "true" : "false"
        presenceEvidence["has_signature"] = sigData != nil ? "true" : "false"
        presenceEvidence["has_fairplay_key"] = hasFairPlayKey ? "true" : "false"
        presenceEvidence["has_wildcard_ticket"] = hasWildcard ? "true" : "false"

        if hasWildcard {
            results.append(CheckResult(
                id: "activation.record.presence",
                category: .activationTicket,
                titleKey: "check.activation_record.title",
                summaryKey: "check.activation_record.wildcard_detected",
                status: .fail,
                riskWeight: 35,
                evidence: presenceEvidence
            ))
        } else if accountTokenData == nil || certData == nil || sigData == nil {
            results.append(CheckResult(
                id: "activation.record.presence",
                category: .activationTicket,
                titleKey: "check.activation_record.title",
                summaryKey: "check.activation_record.incomplete",
                status: .fail,
                riskWeight: 30,
                evidence: presenceEvidence
            ))
        } else if !hasFairPlayKey {
            results.append(CheckResult(
                id: "activation.record.presence",
                category: .activationTicket,
                titleKey: "check.activation_record.title",
                summaryKey: "check.activation_record.no_fairplay",
                status: .warning,
                riskWeight: 15,
                evidence: presenceEvidence
            ))
        } else {
            results.append(CheckResult(
                id: "activation.record.presence",
                category: .activationTicket,
                titleKey: "check.activation_record.title",
                summaryKey: "check.activation_record.present",
                status: .pass,
                riskWeight: 0,
                evidence: presenceEvidence
            ))
        }

        // Certificate & Cryptographic Signature Verification
        if let certData = certData {
            results.append(verifyCertificateAndSignature(
                certData: certData,
                accountTokenData: accountTokenData,
                signatureData: sigData
            ))
        }

        // Parse AccountToken and compare against hardware identifiers
        if let tokenData = accountTokenData {
            let parsedToken = parseAccountToken(tokenData)
            results.append(verifyTokenConsistency(parsedToken: parsedToken, device: device))
        }

        return results
    }

    public static func parseAccountToken(_ data: Data) -> [String: String] {
        var dict: [String: String] = [:]

        // AccountToken can be a property list (XML or binary), JSON, or key="value"; text
        if let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] {
            for (k, v) in plist {
                dict[k] = "\(v)"
            }
            return dict
        }

        if let json = try? JSONSerialization.jsonObject(with: data, options: []) as? [String: Any] {
            for (k, v) in json {
                dict[k] = "\(v)"
            }
            return dict
        }

        if let text = String(data: data, encoding: .utf8) {
            // OpenStep plist style: "Key" = "Value";
            let lines = text.components(separatedBy: .newlines)
            for line in lines {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                guard let eqRange = trimmed.range(of: "=") else { continue }
                let rawKey = String(trimmed[..<eqRange.lowerBound])
                    .trimmingCharacters(in: CharacterSet(charactersIn: " \""))
                let rawVal = String(trimmed[eqRange.upperBound...])
                    .trimmingCharacters(in: CharacterSet(charactersIn: " \";"))
                if !rawKey.isEmpty && !rawVal.isEmpty {
                    dict[rawKey] = rawVal
                }
            }
        }

        return dict
    }

    private static func verifyCertificateAndSignature(
        certData: Data,
        accountTokenData: Data?,
        signatureData: Data?
    ) -> CheckResult {
        let derData = extractDERCertificate(from: certData) ?? certData
        guard let cert = SecCertificateCreateWithData(nil, derData as CFData) else {
            return CheckResult(
                id: "activation.ticket.signature",
                category: .activationTicket,
                titleKey: "check.activation_cert.title",
                summaryKey: "check.activation_cert.invalid_format",
                status: .fail,
                riskWeight: 35,
                evidence: ["certificate_bytes": "\(certData.count)"]
            )
        }

        let subjectSummary = (SecCertificateCopySubjectSummary(cert) as String?) ?? "Unknown"
        let looksLikeApple = subjectSummary.localizedCaseInsensitiveContains("apple")
            || subjectSummary.localizedCaseInsensitiveContains("activation")
            || subjectSummary.localizedCaseInsensitiveContains("device")

        var evidence: [String: String] = [
            "certificate_subject": subjectSummary,
            "certificate_bytes": "\(derData.count)"
        ]

        var signatureVerified = false
        var signatureAlgorithmUsed = "none"

        if let tokenData = accountTokenData,
           let sigData = signatureData,
           let publicKey = SecCertificateCopyKey(cert) {
            let algorithms: [(SecKeyAlgorithm, String)] = [
                (.rsaSignatureMessagePKCS1v15SHA1, "RSA-PKCS1v15-SHA1"),
                (.rsaSignatureMessagePKCS1v15SHA256, "RSA-PKCS1v15-SHA256"),
                (.rsaSignatureMessagePKCS1v15SHA384, "RSA-PKCS1v15-SHA384"),
                (.ecdsaSignatureMessageX962SHA256, "ECDSA-SHA256"),
                (.ecdsaSignatureMessageX962SHA384, "ECDSA-SHA384")
            ]

            for (alg, name) in algorithms {
                if SecKeyIsAlgorithmSupported(publicKey, .verify, alg) {
                    var error: Unmanaged<CFError>?
                    if SecKeyVerifySignature(publicKey, alg, tokenData as CFData, sigData as CFData, &error) {
                        signatureVerified = true
                        signatureAlgorithmUsed = name
                        break
                    }
                }
            }
        }

        evidence["signature_verified"] = signatureVerified ? "true" : "false"
        evidence["signature_algorithm"] = signatureAlgorithmUsed

        if !looksLikeApple {
            return CheckResult(
                id: "activation.ticket.signature",
                category: .activationTicket,
                titleKey: "check.activation_cert.title",
                summaryKey: "check.activation_cert.non_apple",
                status: .fail,
                riskWeight: 35,
                evidence: evidence
            )
        }

        if signatureData != nil && !signatureVerified {
            return CheckResult(
                id: "activation.ticket.signature",
                category: .activationTicket,
                titleKey: "check.activation_cert.title",
                summaryKey: "check.activation_cert.sig_failed",
                status: .fail,
                riskWeight: 35,
                evidence: evidence
            )
        }

        return CheckResult(
            id: "activation.ticket.signature",
            category: .activationTicket,
            titleKey: "check.activation_cert.title",
            summaryKey: "check.activation_cert.valid",
            status: .pass,
            riskWeight: 0,
            evidence: evidence
        )
    }

    private static func verifyTokenConsistency(
        parsedToken: [String: String],
        device: DeviceIdentity
    ) -> CheckResult {
        var evidence: [String: String] = [:]
        var mismatches: [String] = []

        if let tokenSN = parsedToken["SerialNumber"] {
            evidence["ticket_serial"] = maskSensitive(tokenSN)
            if let hwSN = device.serialNumber, !hwSN.isEmpty {
                evidence["device_serial"] = maskSensitive(hwSN)
                if tokenSN.caseInsensitiveCompare(hwSN) != .orderedSame {
                    mismatches.append("SerialNumber")
                }
            }
        }

        if let tokenUDID = parsedToken["UniqueDeviceID"] {
            evidence["ticket_udid"] = maskSensitive(tokenUDID)
            if let hwUDID = device.udid, !hwUDID.isEmpty {
                evidence["device_udid"] = maskSensitive(hwUDID)
                if tokenUDID.caseInsensitiveCompare(hwUDID) != .orderedSame {
                    mismatches.append("UniqueDeviceID")
                }
            }
        }

        if let tokenIMEI = parsedToken["InternationalMobileEquipmentIdentity"] {
            evidence["ticket_imei"] = maskSensitive(tokenIMEI)
            if let hwIMEI = device.imei, !hwIMEI.isEmpty {
                evidence["device_imei"] = maskSensitive(hwIMEI)
                if tokenIMEI.caseInsensitiveCompare(hwIMEI) != .orderedSame {
                    mismatches.append("IMEI")
                }
            }
        }

        if let tokenProduct = parsedToken["ProductType"] {
            evidence["ticket_product"] = tokenProduct
            evidence["device_product"] = device.modelIdentifier
            if !device.modelIdentifier.isEmpty &&
                device.modelIdentifier != "Unknown" &&
                tokenProduct.caseInsensitiveCompare(device.modelIdentifier) != .orderedSame {
                mismatches.append("ProductType")
            }
        }

        if !mismatches.isEmpty {
            evidence["mismatched_fields"] = mismatches.joined(separator: ", ")
            return CheckResult(
                id: "activation.hardware.match",
                category: .activationTicket,
                titleKey: "check.hw_match.title",
                summaryKey: "check.hw_match.mismatch",
                status: .fail,
                riskWeight: 40,
                evidence: evidence
            )
        }

        if evidence.isEmpty {
            return CheckResult(
                id: "activation.hardware.match",
                category: .activationTicket,
                titleKey: "check.hw_match.title",
                summaryKey: "check.hw_match.unavailable",
                status: .info,
                riskWeight: 0,
                evidence: ["note": "No hardware fields parsed from AccountToken"]
            )
        }

        return CheckResult(
            id: "activation.hardware.match",
            category: .activationTicket,
            titleKey: "check.hw_match.title",
            summaryKey: "check.hw_match.matched",
            status: .pass,
            riskWeight: 0,
            evidence: evidence
        )
    }

    private static func analyzeDataArk(_ snapshot: DataArkSnapshot) -> CheckResult {
        guard let plist = snapshot.rawPlist else {
            return CheckResult(
                id: "activation.data_ark",
                category: .activationTicket,
                titleKey: "check.data_ark.title",
                summaryKey: "check.data_ark.missing",
                status: .warning,
                riskWeight: 15,
                evidence: ["path": snapshot.path ?? "Not found"]
            )
        }

        var activationState: String?
        var brickState: String?
        var lastActivated: String?

        // data_ark.plist keys are often prefixed with UUIDs, e.g. "<UUID>-ActivationState"
        for (key, value) in plist {
            if key == "ActivationState" || key.hasSuffix("-ActivationState") {
                activationState = "\(value)"
            } else if key == "BrickState" || key.hasSuffix("-BrickState") {
                brickState = "\(value)"
            } else if key == "LastActivated" || key.hasSuffix("-LastActivated") {
                lastActivated = "\(value)"
            }
        }

        var evidence: [String: String] = [
            "path": snapshot.path ?? "Unknown",
            "activation_state": activationState ?? "Unknown"
        ]
        if let brickState = brickState { evidence["brick_state"] = brickState }
        if let lastActivated = lastActivated { evidence["last_activated"] = lastActivated }

        let normalized = (activationState ?? "").lowercased()
        if normalized == "activated" {
            return CheckResult(
                id: "activation.data_ark",
                category: .activationTicket,
                titleKey: "check.data_ark.title",
                summaryKey: "check.data_ark.activated",
                status: .pass,
                riskWeight: 0,
                evidence: evidence
            )
        } else if normalized.contains("wildcard") || normalized.contains("factory") || normalized.contains("unactivated") {
            return CheckResult(
                id: "activation.data_ark",
                category: .activationTicket,
                titleKey: "check.data_ark.title",
                summaryKey: "check.data_ark.bypass_state",
                status: .fail,
                riskWeight: 35,
                evidence: evidence
            )
        } else {
            return CheckResult(
                id: "activation.data_ark",
                category: .activationTicket,
                titleKey: "check.data_ark.title",
                summaryKey: "check.data_ark.unknown_state",
                status: .warning,
                riskWeight: 15,
                evidence: evidence
            )
        }
    }

    public static func extractDERCertificate(from data: Data) -> Data? {
        guard let pem = String(data: data, encoding: .utf8),
              pem.contains("BEGIN CERTIFICATE") else {
            return nil
        }
        let lines = pem.components(separatedBy: .newlines).filter { line in
            !line.hasPrefix("-----BEGIN") && !line.hasPrefix("-----END")
        }
        let base64 = lines.joined()
        return Data(base64Encoded: base64, options: .ignoreUnknownCharacters)
    }

    public static func maskSensitive(_ value: String) -> String {
        guard value.count > 6 else { return value }
        let prefix = value.prefix(3)
        let suffix = value.suffix(3)
        return "\(prefix)***\(suffix)"
    }
}
