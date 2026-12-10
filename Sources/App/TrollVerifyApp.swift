import SwiftUI

@main
struct TrollVerifyApp: App {
    @StateObject private var localization = LocalizationManager()
    @StateObject private var viewModel = ScanViewModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(localization)
                .environmentObject(viewModel)
        }
    }
}
