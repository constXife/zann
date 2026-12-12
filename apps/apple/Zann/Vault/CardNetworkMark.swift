import SwiftUI
import ZannCoreKit

/// A payment network's mark from `assets/card-networks`, unaltered on a light
/// plate so its colors keep contrast in dark mode.
struct CardNetworkMark: View {
    let network: CardNetworkFfi

    var body: some View {
        Image(asset)
            .resizable()
            .aspectRatio(contentMode: .fit)
            .frame(width: 39, height: 25)
            .background(RoundedRectangle(cornerRadius: 4, style: .continuous).fill(.white))
            .accessibilityLabel(name)
            .accessibilityIdentifier("cardNetwork")
    }

    private var asset: String {
        switch network {
        case .visa: return "card-network-visa"
        case .mastercard: return "card-network-mastercard"
        }
    }

    private var name: String {
        switch network {
        case .visa: return "Visa"
        case .mastercard: return "Mastercard"
        }
    }
}
