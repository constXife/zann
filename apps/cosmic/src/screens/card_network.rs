//! Payment network marks from `assets/card-networks`, shown unaltered on a
//! light plate so their colors keep contrast in a dark theme.
use cosmic::iced::{Background, Border, Color, Length};
use cosmic::{theme, widget, Element};
use zann_ui_core::field_format::CardNetwork;

const VISA: &[u8] = include_bytes!("../../../../assets/card-networks/visa.svg");
const MASTERCARD: &[u8] = include_bytes!("../../../../assets/card-networks/mastercard.svg");

pub fn mark<'a, M: 'a>(network: CardNetwork) -> Element<'a, M> {
    let svg = match network {
        CardNetwork::Visa => VISA,
        CardNetwork::Mastercard => MASTERCARD,
    };
    widget::container(
        widget::svg(widget::svg::Handle::from_memory(svg))
            .width(Length::Fixed(39.0))
            .height(Length::Fixed(25.0)),
    )
    .class(theme::Container::custom(|_| widget::container::Style {
        background: Some(Background::Color(Color::WHITE)),
        border: Border {
            radius: 4.0.into(),
            ..Border::default()
        },
        ..widget::container::Style::default()
    }))
    .into()
}
