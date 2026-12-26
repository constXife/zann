//! Native Emerald roles from docs/ux/brand.md. COSMIC owns metrics and contrast mode.
use cosmic::cosmic_theme::{palette::Srgb, ThemeBuilder};
use cosmic::iced::{Alignment, Color, Length};
use cosmic::{theme, widget, Element, Theme};
use std::sync::Arc;

pub fn emerald(system: &cosmic::cosmic_theme::Theme) -> Theme {
    if system.is_high_contrast {
        return Theme::system(Arc::new(system.clone()));
    }
    let dark = system.is_dark;
    let mut builder = if dark {
        ThemeBuilder::dark()
    } else {
        ThemeBuilder::light()
    };
    let rgb = |night: u32, day: u32| {
        let [_, r, g, b] = if dark { night } else { day }.to_be_bytes();
        Srgb::new(r, g, b).into_format::<f32>()
    };
    builder.bg_color = Some(rgb(0x151e21, 0xffffff).into());
    builder.primary_container_bg = Some(rgb(0x10191c, 0xf5f8f6).into());
    builder.secondary_container_bg = Some(rgb(0x1e2a2e, 0xf3f6f5).into());
    builder.text_tint = Some(rgb(0xeef5f3, 0x172b2b));
    builder.accent = Some(rgb(0x65dcb6, 0x006e53));
    builder.warning = Some(rgb(0xf3ba60, 0x995300));
    builder.destructive = Some(rgb(0xff9993, 0xb63331));
    builder.success = builder.accent;
    let mut theme = builder.build();
    theme.spacing = system.spacing;
    theme.corner_radii = system.corner_radii;
    Theme::custom(Arc::new(theme))
}

pub fn mark(size: u16) -> widget::icon::Icon {
    let bytes: &'static [u8] = if theme::is_dark() {
        include_bytes!("../../../assets/icons/keyhole/dark.png")
    } else {
        include_bytes!("../../../assets/icons/keyhole/128x128.png")
    };
    widget::icon::from_raster_bytes(bytes).icon().size(size)
}

pub fn welcome_mark<'a, M: 'a>() -> Element<'a, M> {
    widget::container(mark(68))
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .into()
}

pub fn muted() -> Color {
    if theme::is_high_contrast() {
        theme::active().cosmic().on_bg_color().into()
    } else if theme::is_dark() {
        Color::from_rgb8(160, 178, 180)
    } else {
        Color::from_rgb8(80, 103, 104)
    }
}

pub fn accent() -> Color {
    theme::active().cosmic().accent_color().into()
}

pub fn surface(theme: &Theme) -> widget::container::Style {
    let ct = theme.cosmic();
    let panel = ct.secondary(theme.transparent);
    widget::container::Style {
        background: Some(cosmic::iced::Background::Color(panel.base.into())),
        border: cosmic::iced::Border {
            radius: ct.radius_m().into(),
            width: 1.0,
            color: panel.divider.into(),
        },
        ..Default::default()
    }
}

/// Quiet interactive rows share the same focus ring and selected outline.
pub fn row(selected: bool) -> theme::Button {
    theme::Button::Custom {
        active: Box::new(move |focused, theme| row_style(theme, selected, focused, 0.0)),
        hovered: Box::new(move |focused, theme| row_style(theme, selected, focused, 0.06)),
        pressed: Box::new(move |focused, theme| row_style(theme, selected, focused, 0.12)),
        disabled: Box::new(|theme| row_style(theme, false, false, 0.0)),
    }
}

fn row_style(theme: &Theme, selected: bool, focused: bool, hover: f32) -> widget::button::Style {
    let ct = theme.cosmic();
    let accent = Color::from(ct.accent_color());
    let alpha = |a| Color { a, ..accent };
    let ink = Color::from(ct.on_bg_color());
    widget::button::Style {
        background: Some(cosmic::iced::Background::Color(alpha(
            hover + if selected { 0.11 } else { 0.0 },
        ))),
        border_radius: ct.radius_m().into(),
        border_width: 1.0,
        border_color: if selected {
            alpha(if ct.is_high_contrast { 1.0 } else { 0.45 })
        } else {
            Color::TRANSPARENT
        },
        outline_width: if focused { 2.0 } else { 0.0 },
        outline_color: accent,
        icon_color: Some(if selected { accent } else { ink }),
        text_color: Some(ink),
        ..Default::default()
    }
}

pub fn card(theme: &Theme) -> widget::container::Style {
    widget::container::Style {
        background: Some(cosmic::iced::Background::Color(Color::from_rgb8(
            18, 63, 57,
        ))),
        text_color: Some(Color::WHITE),
        icon_color: Some(Color::WHITE),
        border: cosmic::iced::Border {
            radius: theme.cosmic().radius_m().into(),
            ..Default::default()
        },
        ..Default::default()
    }
}
