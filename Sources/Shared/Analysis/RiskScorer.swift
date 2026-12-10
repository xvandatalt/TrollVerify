import Foundation

public enum RiskScorer {

    /// Computes a capped 0-100 risk score and overall verdict from all check results.
    public static func evaluate(checks: [CheckResult]) -> (score: Int, verdict: VerdictLevel) {
        let rawScore = checks.reduce(0) { partial, check in
            switch check.status {
            case .fail, .warning:
                return partial + max(0, check.riskWeight)
            case .pass, .info, .rootRequired:
                return partial
            }
        }

        let cappedScore = min(100, rawScore)
        let hasAnyFail = checks.contains { $0.status == .fail }

        let verdict: VerdictLevel
        if cappedScore >= 35 || (hasAnyFail && cappedScore >= 25) {
            verdict = .bypassOrHiddenICloud
        } else if cappedScore >= 10 || checks.contains(where: { $0.status == .warning }) {
            verdict = .suspicious
        } else {
            verdict = .genuine
        }

        return (cappedScore, verdict)
    }
}
