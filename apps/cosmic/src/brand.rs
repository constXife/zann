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
        include_bytes!("../../../assets/icons/keyhole/light.png")
    };
    widget::icon::from_raster_bytes(bytes).icon().size(size)
}

pub fn welcome_mark<'a, M: 'a>() -> Element<'a, M> {
    widget::container(mark(68))
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .into()
}

/// Keyhole mark with an optional small golden hardware-key indicator badge at
/// the bottom-right corner (Apple Passwords-inspired unlock state cue).
pub fn welcome_mark_with_key<'a, M: 'a>(show_key_badge: bool) -> Element<'a, M> {
    if !show_key_badge {
        return welcome_mark();
    }
    let badge = widget::container(widget::icon::icon(key_icon()).size(13).class(
        theme::Svg::custom(|_| widget::svg::Style {
            color: Some(Color::from_rgb8(21, 30, 33)),
        }),
    ))
    .width(24)
    .height(24)
    .align_x(Alignment::Center)
    .align_y(Alignment::Center)
    .class(theme::Container::custom(|theme| {
        let ct = theme.cosmic();
        widget::container::Style {
            background: Some(cosmic::iced::Background::Color(Color::from_rgb8(
                0xf3, 0xba, 0x60,
            ))),
            border: cosmic::iced::Border {
                radius: 12.0.into(),
                width: 2.0,
                color: ct.bg_color().into(),
            },
            ..Default::default()
        }
    }));

    let stacked = cosmic::iced::widget::stack![
        widget::container(mark(68))
            .width(76)
            .height(76)
            .align_x(Alignment::Center)
            .align_y(Alignment::Center),
        widget::container(badge)
            .width(76)
            .height(76)
            .align_x(Alignment::End)
            .align_y(Alignment::End),
    ];

    widget::container(stacked)
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .into()
}

/// Minimal 16×16 symbolic security-key icon for the unlock badge and switch link.
pub fn key_icon() -> widget::icon::Handle {
    const KEY_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16">
  <circle cx="5.5" cy="8" r="3" fill="none" stroke="#ffffff" stroke-width="1.6"/>
  <path d="M8.5 8h6M12.2 8v2.2M14.3 8v1.7" fill="none" stroke="#ffffff" stroke-width="1.6" stroke-linecap="round"/>
</svg>"##;
    widget::icon::from_svg_bytes(KEY_SVG).symbolic(true)
}

pub fn muted() -> Color {
    if theme::is_high_contrast() {
        theme::active().cosmic().on_bg_color().into()
    } else if theme::is_dark() {
        Color::from_rgb8(178, 196, 198)
    } else {
        Color::from_rgb8(80, 103, 104)
    }
}

/// Softer secondary ink for low-priority URL parts (`https://`, trailing `/`, path).
pub fn dim() -> Color {
    if theme::is_high_contrast() {
        theme::active().cosmic().on_bg_color().into()
    } else if theme::is_dark() {
        Color::from_rgb8(116, 136, 140)
    } else {
        Color::from_rgb8(120, 140, 142)
    }
}

/// Recessed label ink for form rows so editable values carry clearer contrast.
pub fn field_label() -> Color {
    if theme::is_high_contrast() {
        theme::active().cosmic().on_bg_color().into()
    } else if theme::is_dark() {
        Color::from_rgb8(146, 168, 172)
    } else {
        Color::from_rgb8(96, 118, 120)
    }
}

/// Applies an anti-aliased rounded-rect alpha mask to square RGBA icon pixels so
/// opaque website favicons never show sharp square corners.
pub fn rounded_raster(side: u32, mut rgba: Vec<u8>) -> widget::icon::Handle {
    let expected = (side as usize)
        .saturating_mul(side as usize)
        .saturating_mul(4);
    if side > 0 && rgba.len() == expected {
        let size = side as f32;
        let radius = (size * 0.22).max(2.0);
        let max_inner = size - radius;
        for y in 0..side {
            let py = y as f32 + 0.5;
            let cy = py.clamp(radius, max_inner);
            let dy = py - cy;
            for x in 0..side {
                let px = x as f32 + 0.5;
                let cx = px.clamp(radius, max_inner);
                let dx = px - cx;
                let dist = (dx * dx + dy * dy).sqrt();
                let coverage = (radius - dist + 0.5).clamp(0.0, 1.0);
                if coverage < 1.0 {
                    let idx = ((y * side + x) * 4 + 3) as usize;
                    rgba[idx] = (f32::from(rgba[idx]) * coverage).round() as u8;
                }
            }
        }
    }
    widget::icon::from_raster_pixels(side, side, rgba)
}

/// Renders an HTTP(S) URL with muted scheme/path, bright host (+ non-standard port),
/// and amber `http://` warning.
pub fn url_text<'a, M: 'a>(url: &str) -> Element<'a, M> {
    url_text_with_wrapping(url, cosmic::iced::widget::text::Wrapping::Word)
}

/// Single-line clipped variant of `url_text` for compact editor input wells so
/// long URLs stay neatly inside a 34px field box without wrapping.
pub fn url_text_single_line<'a, M: 'a>(url: &str) -> Element<'a, M> {
    widget::container(url_text_with_wrapping(
        url,
        cosmic::iced::widget::text::Wrapping::None,
    ))
    .width(Length::Fill)
    .clip(true)
    .into()
}

fn url_text_with_wrapping<'a, M: 'a>(
    url: &str,
    wrapping: cosmic::iced::widget::text::Wrapping,
) -> Element<'a, M> {
    let Some(parts) = zann_ui_core::field_format::split_url_parts(url) else {
        return widget::text::body(url.to_owned()).wrapping(wrapping).into();
    };
    let scheme_color: Color = if parts.is_http {
        theme::active().cosmic().warning_color().into()
    } else {
        dim()
    };
    let mut spans: Vec<cosmic::iced::advanced::text::Span<'_, ()>> = vec![
        cosmic::iced::widget::span(parts.scheme.to_owned()).color(scheme_color),
        cosmic::iced::widget::span(parts.host_and_port.to_owned()),
    ];
    if !parts.tail.is_empty() {
        spans.push(cosmic::iced::widget::span(parts.tail.to_owned()).color(dim()));
    }
    cosmic::iced::widget::rich_text(spans)
        .size(14)
        .wrapping(wrapping)
        .into()
}

/// Crisp 16×16 symbolic die icon for opening the password generator without
/// suggesting an immediate destructive overwrite.
pub fn dice_icon() -> widget::icon::Handle {
    const DICE_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16">
  <rect x="1.75" y="1.75" width="12.5" height="12.5" rx="2.75" ry="2.75" fill="none" stroke="#ffffff" stroke-width="1.5"/>
  <circle cx="5.25" cy="5.25" r="1.15" fill="#ffffff"/>
  <circle cx="10.75" cy="5.25" r="1.15" fill="#ffffff"/>
  <circle cx="8" cy="8" r="1.15" fill="#ffffff"/>
  <circle cx="5.25" cy="10.75" r="1.15" fill="#ffffff"/>
  <circle cx="10.75" cy="10.75" r="1.15" fill="#ffffff"/>
</svg>"##;
    widget::icon::from_svg_bytes(DICE_SVG).symbolic(true)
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

/// Destructive icon and text triggers: quiet red at rest with a soft red wash on hover.
pub fn danger() -> theme::Button {
    theme::Button::Custom {
        active: Box::new(|focused, theme| danger_style(theme, focused, 0.0, false)),
        hovered: Box::new(|focused, theme| danger_style(theme, focused, 0.14, false)),
        pressed: Box::new(|focused, theme| danger_style(theme, focused, 0.24, false)),
        disabled: Box::new(|theme| danger_style(theme, false, 0.0, true)),
    }
}

fn danger_style(
    theme: &Theme,
    focused: bool,
    bg_alpha: f32,
    disabled: bool,
) -> widget::button::Style {
    let ct = theme.cosmic();
    let red = Color::from(ct.destructive_color());
    let ink = if disabled {
        Color { a: 0.4, ..red }
    } else {
        red
    };
    widget::button::Style {
        background: (bg_alpha > 0.0).then_some(cosmic::iced::Background::Color(Color {
            a: bg_alpha,
            ..red
        })),
        border_radius: ct.radius_s().into(),
        outline_width: if focused { 2.0 } else { 0.0 },
        outline_color: red,
        icon_color: Some(ink),
        text_color: Some(ink),
        ..Default::default()
    }
}

/// Reversible in-form delete trigger: muted at rest, red on hover/press/focus.
pub fn quiet_danger() -> theme::Button {
    theme::Button::Custom {
        active: Box::new(|focused, theme| quiet_danger_style(theme, focused, 0.0, false)),
        hovered: Box::new(|focused, theme| danger_style(theme, focused, 0.14, false)),
        pressed: Box::new(|focused, theme| danger_style(theme, focused, 0.24, false)),
        disabled: Box::new(|theme| quiet_danger_style(theme, false, 0.0, true)),
    }
}

fn quiet_danger_style(
    theme: &Theme,
    focused: bool,
    bg_alpha: f32,
    disabled: bool,
) -> widget::button::Style {
    let ct = theme.cosmic();
    let red = Color::from(ct.destructive_color());
    let base = muted();
    let ink = if disabled {
        Color { a: 0.4, ..base }
    } else if focused {
        red
    } else {
        base
    };
    widget::button::Style {
        background: (bg_alpha > 0.0).then_some(cosmic::iced::Background::Color(Color {
            a: bg_alpha,
            ..red
        })),
        border_radius: ct.radius_s().into(),
        outline_width: if focused { 2.0 } else { 0.0 },
        outline_color: red,
        icon_color: Some(ink),
        text_color: Some(ink),
        ..Default::default()
    }
}

/// Amber status trigger for pending sync uploads (docs/ux/brand.md).
pub fn warning() -> theme::Button {
    theme::Button::Custom {
        active: Box::new(|focused, theme| warning_style(theme, focused, 0.0)),
        hovered: Box::new(|focused, theme| warning_style(theme, focused, 0.14)),
        pressed: Box::new(|focused, theme| warning_style(theme, focused, 0.24)),
        disabled: Box::new(|theme| warning_style(theme, false, 0.0)),
    }
}

fn warning_style(theme: &Theme, focused: bool, bg_alpha: f32) -> widget::button::Style {
    let ct = theme.cosmic();
    let amber = Color::from(ct.warning_color());
    widget::button::Style {
        background: (bg_alpha > 0.0).then_some(cosmic::iced::Background::Color(Color {
            a: bg_alpha,
            ..amber
        })),
        border_radius: ct.radius_s().into(),
        outline_width: if focused { 2.0 } else { 0.0 },
        outline_color: amber,
        icon_color: Some(amber),
        text_color: Some(amber),
        ..Default::default()
    }
}

/// Standardized inline confirmation row for destructive actions.
pub fn confirm_danger_row<'a, M: Clone + 'static>(
    cancel_label: String,
    confirm_label: String,
    on_cancel: Option<M>,
    on_confirm: Option<M>,
) -> Element<'a, M> {
    widget::row::with_capacity(2)
        .spacing(8)
        .align_y(Alignment::Center)
        .push(widget::button::standard(cancel_label).on_press_maybe(on_cancel))
        .push(widget::button::destructive(confirm_label).on_press_maybe(on_confirm))
        .into()
}

/// Framed confirmation card for destructive or data-loss decisions in the detail column.
pub fn confirm_danger_card<'a, M: Clone + 'static>(
    title: String,
    body: String,
    cancel_label: String,
    confirm_label: String,
    on_cancel: M,
    on_confirm: M,
) -> Element<'a, M> {
    let header = widget::row::with_capacity(2)
        .spacing(10)
        .align_y(Alignment::Center)
        .push(
            widget::icon::from_name("dialog-warning-symbolic")
                .size(20)
                .icon(),
        )
        .push(widget::text::title4(title));
    let actions = widget::row::with_capacity(2)
        .push(widget::Space::new().width(Length::Fill))
        .push(confirm_danger_row(
            cancel_label,
            confirm_label,
            Some(on_cancel),
            Some(on_confirm),
        ))
        .align_y(Alignment::Center);
    let content = widget::column::with_capacity(3)
        .spacing(16)
        .push(header)
        .push(widget::text::body(body).class(muted()))
        .push(actions)
        .width(Length::Fill);
    widget::container(content)
        .padding(24)
        .width(Length::Fill)
        .max_width(420.0)
        .class(theme::Container::custom(surface))
        .into()
}

/// Consistent tooltip anchored below compact controls and labels.
pub fn tooltip<'a, M: 'a>(content: impl Into<Element<'a, M>>, label: String) -> Element<'a, M> {
    widget::tooltip(
        content,
        widget::text::caption(label),
        widget::tooltip::Position::Bottom,
    )
    .gap(6)
    .into()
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

/// Subtle editable input sitting on a shared `surface` card: gentle recessed
/// well at rest, clear accent highlight on hover, and a crisp focus ring.
pub fn inline_input() -> theme::TextInput {
    theme::TextInput::Custom {
        active: Box::new(|theme| inline_input_appearance(theme, false, false, false, false)),
        error: Box::new(|theme| inline_input_appearance(theme, false, false, true, false)),
        hovered: Box::new(|theme| inline_input_appearance(theme, true, false, false, false)),
        focused: Box::new(|theme| inline_input_appearance(theme, false, true, false, false)),
        disabled: Box::new(|theme| inline_input_appearance(theme, false, false, false, false)),
    }
}

/// Editable title input placed directly on the window background (header row).
pub fn title_input() -> theme::TextInput {
    theme::TextInput::Custom {
        active: Box::new(|theme| inline_input_appearance(theme, false, false, false, true)),
        error: Box::new(|theme| inline_input_appearance(theme, false, false, true, true)),
        hovered: Box::new(|theme| inline_input_appearance(theme, true, false, false, true)),
        focused: Box::new(|theme| inline_input_appearance(theme, false, true, false, true)),
        disabled: Box::new(|theme| inline_input_appearance(theme, false, false, false, true)),
    }
}

fn inline_input_well(
    theme: &Theme,
    hovered: bool,
    focused: bool,
    on_bg: bool,
) -> (Color, f32, Color) {
    let ct = theme.cosmic();
    let panel = ct.secondary(theme.transparent);
    let accent: Color = ct.accent_color().into();
    let divider: Color = panel.divider.into();
    let base: Color = if on_bg {
        let surface: Color = panel.base.into();
        Color { a: 0.55, ..surface }
    } else if ct.is_dark {
        let bg: Color = ct.bg_color().into();
        Color { a: 0.45, ..bg }
    } else {
        let bg: Color = ct.bg_color().into();
        Color { a: 0.72, ..bg }
    };
    if focused {
        (Color { a: 0.12, ..accent }, 2.0, accent)
    } else if hovered {
        (
            Color { a: 0.08, ..accent },
            1.0,
            Color { a: 0.55, ..accent },
        )
    } else {
        (
            base,
            1.0,
            Color {
                a: if ct.is_high_contrast { 0.85 } else { 0.32 },
                ..divider
            },
        )
    }
}

fn inline_input_appearance(
    theme: &Theme,
    hovered: bool,
    focused: bool,
    error: bool,
    on_bg: bool,
) -> widget::text_input::Appearance {
    let ct = theme.cosmic();
    let accent: Color = ct.accent_color().into();
    let (bg, mut border_width, mut border_color) =
        inline_input_well(theme, hovered, focused, on_bg);
    if error {
        border_width = 2.0;
        border_color = ct.destructive_color().into();
    }
    widget::text_input::Appearance {
        background: bg.into(),
        border_radius: ct.radius_s().into(),
        border_width,
        border_offset: None,
        border_color,
        icon_color: None,
        text_color: Some(ct.on_bg_color().into()),
        placeholder_color: dim(),
        selected_text_color: ct.on_accent_color().into(),
        selected_fill: accent,
        label_color: field_label(),
    }
}

/// Interactive well for unfocused formatted URLs so they match `inline_input`
/// visually and clearly read as editable fields.
pub fn url_well() -> theme::Button {
    theme::Button::Custom {
        active: Box::new(|focused, theme| url_well_style(theme, false, focused)),
        hovered: Box::new(|focused, theme| url_well_style(theme, true, focused)),
        pressed: Box::new(|_, theme| url_well_style(theme, false, true)),
        disabled: Box::new(|theme| url_well_style(theme, false, false)),
    }
}

fn url_well_style(theme: &Theme, hovered: bool, focused: bool) -> widget::button::Style {
    let ct = theme.cosmic();
    let (bg, border_width, border_color) = inline_input_well(theme, hovered, focused, false);
    widget::button::Style {
        background: Some(cosmic::iced::Background::Color(bg)),
        border_radius: ct.radius_s().into(),
        border_width,
        border_color,
        text_color: Some(ct.on_bg_color().into()),
        ..Default::default()
    }
}

/// Container style matching `inline_input` for composite rows (e.g. URL + inline
/// autofill rule picker sharing one unified field box).
pub fn field_well(focused: bool) -> impl Fn(&Theme) -> widget::container::Style {
    move |theme| {
        let ct = theme.cosmic();
        let (bg, border_width, border_color) = inline_input_well(theme, false, focused, false);
        widget::container::Style {
            background: Some(cosmic::iced::Background::Color(bg)),
            border: cosmic::iced::Border {
                radius: ct.radius_s().into(),
                width: border_width,
                color: border_color,
            },
            ..Default::default()
        }
    }
}

/// Container style matching `title_input` (placed on the window background) for
/// the centered unlock password well with inline keyboard/visibility controls.
pub fn bg_field_well(focused: bool) -> impl Fn(&Theme) -> widget::container::Style {
    move |theme| {
        let ct = theme.cosmic();
        let (bg, border_width, border_color) = inline_input_well(theme, false, focused, true);
        widget::container::Style {
            background: Some(cosmic::iced::Background::Color(bg)),
            border: cosmic::iced::Border {
                radius: ct.radius_m().into(),
                width: border_width,
                color: border_color,
            },
            ..Default::default()
        }
    }
}

/// Borderless, transparent text input for embedding inside `field_well`.
pub fn frameless_input() -> theme::TextInput {
    let style = |theme: &Theme| {
        let ct = theme.cosmic();
        let accent: Color = ct.accent_color().into();
        widget::text_input::Appearance {
            background: Color::TRANSPARENT.into(),
            border_radius: ct.radius_0().into(),
            border_width: 0.0,
            border_offset: None,
            border_color: Color::TRANSPARENT,
            icon_color: None,
            text_color: Some(ct.on_bg_color().into()),
            placeholder_color: dim(),
            selected_text_color: ct.on_accent_color().into(),
            selected_fill: accent,
            label_color: field_label(),
        }
    };
    theme::TextInput::Custom {
        active: Box::new(style),
        error: Box::new(style),
        hovered: Box::new(style),
        focused: Box::new(style),
        disabled: Box::new(style),
    }
}
