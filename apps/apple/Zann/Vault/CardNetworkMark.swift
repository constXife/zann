import SwiftUI
import ZannCoreKit

/// A payment network's mark from `assets/card-networks`, unaltered on a light
/// plate so its colors keep contrast in dark mode.
struct CardNetworkMark: View {
    let network: CardNetworkFfi
    var width: CGFloat = 39

    var body: some View {
        Image(Self.asset(network))
            .resizable()
            .aspectRatio(contentMode: .fit)
            .frame(width: width, height: width * 25 / 39)
            .background(RoundedRectangle(cornerRadius: width / 10, style: .continuous).fill(.white))
            .accessibilityLabel(cardNetworkName(network: network))
    }

    private static func asset(_ network: CardNetworkFfi) -> String {
        switch network {
        case .visa: return "card-network-visa"
        case .mastercard: return "card-network-mastercard"
        }
    }
}

/// Chooses a card's payment network: none, or one of the marks the core lists.
struct CardNetworkPicker: View {
    @Binding var value: String
    let strings: Strings

    var body: some View {
        HStack(spacing: 8) {
            option(id: "none", selected: chosen == nil, stored: "") {
                Text(strings("fields.card_network_none")).font(.callout)
            }
            ForEach(cardNetworks(), id: \.self) { network in
                option(id: cardNetworkValue(network: network), selected: chosen == network,
                       stored: cardNetworkValue(network: network)) {
                    CardNetworkMark(network: network, width: 34)
                }
            }
        }
        // The row's label and id stay on the group; each option keeps its own.
        .accessibilityElement(children: .contain)
    }

    private var chosen: CardNetworkFfi? { cardNetworkFromValue(value: value) }

    private func option(id: String, selected: Bool, stored: String,
                        @ViewBuilder label: () -> some View) -> some View {
        Button { value = stored } label: {
            label()
                .padding(.horizontal, 8)
                .frame(minHeight: 32)
                .appleTouchTarget()
                .overlay(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .strokeBorder(selected ? Color.accentColor : Color.zannSeparator,
                                      lineWidth: selected ? 2 : 1)
                )
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("editor.cardNetwork.\(id)")
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}
