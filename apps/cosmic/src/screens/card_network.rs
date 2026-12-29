//! Payment network marks from `assets/card-networks`, shown unaltered on a
//! light plate so their colors keep contrast in a dark theme.
use cosmic::iced::{Alignment, Background, Border, Color, Length};
use cosmic::{theme, widget, Element};
use zann_ui_core::field_format::CardNetwork;

use crate::i18n::t;

const VISA: &[u8] = include_bytes!("../../../../assets/card-networks/visa.svg");
const MASTERCARD: &[u8] = include_bytes!("../../../../assets/card-networks/mastercard.svg");

/// The network's mark, `width` wide at the marks' own 39:25 proportions.
pub fn mark<'a, M: 'a>(network: CardNetwork, width: f32) -> Element<'a, M> {
    let svg = match network {
        CardNetwork::Visa => VISA,
        CardNetwork::Mastercard => MASTERCARD,
    };
    widget::container(
        widget::svg(widget::svg::Handle::from_memory(svg))
            .width(Length::Fixed(width))
            .height(Length::Fixed(width * 25.0 / 39.0)),
    )
    .class(theme::Container::custom(move |_| {
        widget::container::Style {
            background: Some(Background::Color(Color::WHITE)),
            border: Border {
                radius: (width / 10.0).into(),
                ..Border::default()
            },
            ..widget::container::Style::default()
        }
    }))
    .into()
}

/// Chooses a card's network: none, or one of the networks the core lists.
/// `on_select` receives the value the field stores.
pub fn picker<'a, M: Clone + 'a>(
    value: &str,
    on_select: impl Fn(String) -> M + 'a,
) -> Element<'a, M> {
    let chosen = CardNetwork::from_stored(value);
    let option = |content: Element<'a, M>, selected: bool, stored: String| {
        widget::button::custom(content)
            .class(if selected {
                theme::Button::Suggested
            } else {
                theme::Button::Standard
            })
            .padding([4, 8])
            .on_press(on_select(stored))
    };
    let mut row = widget::row::with_capacity(CardNetwork::ALL.len() + 1)
        .push(option(
            widget::text::body(t("fields.card_network_none")).into(),
            chosen.is_none(),
            String::new(),
        ))
        .spacing(theme::spacing().space_xs)
        .align_y(Alignment::Center);
    for network in CardNetwork::ALL {
        row = row.push(option(
            mark(network, 34.0),
            chosen == Some(network),
            network.as_str().to_owned(),
        ));
    }
    row.into()
}

/// A stored network as its mark and name, or as "not set".
pub fn shown<'a, M: 'a>(value: &str) -> Element<'a, M> {
    match CardNetwork::from_stored(value) {
        Some(network) => widget::row::with_capacity(2)
            .push(mark(network, 39.0))
            .push(widget::text::body(network.name()))
            .spacing(theme::spacing().space_xs)
            .align_y(Alignment::Center)
            .into(),
        None => widget::text::body(t("fields.card_network_none")).into(),
    }
}
