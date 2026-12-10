import Foundation
import Combine

enum AppLanguage: String, CaseIterable, Identifiable {
    case english = "en"
    case vietnamese = "vi"

    var id: String { rawValue }

    var displayLabel: String {
        switch self {
        case .english: return "EN"
        case .vietnamese: return "VI"
        }
    }
}

final class LocalizationManager: ObservableObject {
    @Published var language: AppLanguage {
        didSet {
            UserDefaults.standard.set(language.rawValue, forKey: "TrollVerify.Language")
        }
    }

    init() {
        if let saved = UserDefaults.standard.string(forKey: "TrollVerify.Language"),
           let lang = AppLanguage(rawValue: saved) {
            self.language = lang
        } else {
            self.language = .english
        }
    }

    func localized(_ key: String) -> String {
        guard let path = Bundle.main.path(forResource: language.rawValue, ofType: "lproj"),
              let bundle = Bundle(path: path) else {
            return NSLocalizedString(key, comment: "")
        }
        return bundle.localizedString(forKey: key, value: key, table: nil)
    }
}
