//! Native field controls keep the value on its own full-width row.
use super::*;
use zann_core::FieldSection;
use zann_ui_core::field_format::{validate_field, FieldFormat};

pub(super) fn field_row<'a>(
    index: usize,
    type_id: &str,
    field: &'a DraftField,
    revealed: bool,
    multiline: Option<&'a widget::text_editor::Content>,
    now_year_month: (i32, u32),
) -> Element<'a, Message> {
    let spacing = theme::spacing();
    let schema_def = zann_core::item_types()
        .field(type_id, &field.key)
        .filter(|def| def.section != FieldSection::Internal);
    let schema_label = schema_def.and_then(|def| def.label.as_deref()).map(t);
    let is_main_field = schema_def.is_some_and(|def| def.section == FieldSection::Main);
    let format = field.format_for(type_id);

    let placeholder = field
        .placeholder_key_for(type_id)
        .map(t)
        .unwrap_or_else(|| t("create.fieldValuePlaceholder"));

    let value: Element<'_, Message> =
        if format == FieldFormat::CardNetwork && !field.masked_for(type_id) {
            crate::screens::card_network::picker(&field.value.value, move |value| {
                Message::FieldValue(index, value)
            })
        } else if field.masked_for(type_id) {
            widget::text_input::secure_input(
                placeholder,
                &field.value.value,
                Some(Message::ToggleReveal(index)),
                !revealed,
            )
            .on_input(move |value| Message::FieldValue(index, value))
            .width(Length::Fill)
            .into()
        } else if let Some(content) = multiline {
            widget::text_editor(content)
                .on_action(move |action| Message::Multiline(index, action))
                .height(Length::Fixed(120.0))
                .into()
        } else {
            widget::text_input::text_input(placeholder, &field.value.value)
                .on_input(move |value| Message::FieldValue(index, value))
                .width(Length::Fill)
                .into()
        };

    let header: Element<'_, Message> = if let Some(label) = schema_label {
        let mut row = widget::row::with_capacity(3)
            .push(widget::container(widget::text::caption(label)).width(Length::Fill))
            .spacing(spacing.space_xs)
            .align_y(Alignment::Center);
        if !is_main_field {
            row = row.push(
                widget::button::icon(widget::icon::from_name("edit-delete-symbolic"))
                    .on_press(Message::RemoveField(index)),
            );
        }
        row.into()
    } else {
        let selected_kind = FIELD_KINDS
            .iter()
            .position(|kind| *kind == field.value.kind);
        let kind_labels: Vec<String> = FIELD_KINDS.iter().map(|kind| kind_label(*kind)).collect();
        let key = widget::text_input::text_input(t("create.fieldKeyPlaceholder"), &field.key)
            .on_input(move |value| Message::FieldKey(index, value))
            .width(Length::Fill);
        widget::row::with_capacity(3)
            .push(key)
            .push(
                widget::dropdown(kind_labels, selected_kind, move |kind| {
                    Message::FieldKind(index, FIELD_KINDS[kind])
                })
                .width(Length::Fixed(130.0)),
            )
            .push(
                widget::button::icon(widget::icon::from_name("edit-delete-symbolic"))
                    .on_press(Message::RemoveField(index)),
            )
            .spacing(spacing.space_xs)
            .align_y(Alignment::Center)
            .into()
    };

    let mut row = widget::row::with_capacity(2).push(value);
    if field.can_generate_for(type_id) {
        row = row.push(
            widget::button::icon(widget::icon::from_name("view-refresh-symbolic"))
                .tooltip(t("create.generateSecret"))
                .on_press(Message::OpenGenerator(index)),
        );
    }

    let mut column = widget::column::with_capacity(3)
        .push(header)
        .push(row.spacing(spacing.space_xs).align_y(Alignment::Center))
        .spacing(spacing.space_xxs)
        .width(Length::Fill);

    if let Some(warning) = validate_field(
        field.format_for(type_id),
        &field.value.value,
        now_year_month,
    ) {
        column = column.push(widget::text::caption(t(warning.translation_key())));
    }

    column.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosmic::iced::{
        advanced::{layout, renderer::Headless, widget::Tree},
        futures::executor::block_on,
        Font, Pixels, Renderer, Size,
    };

    fn layout(mut view: Element<'_, Message>, width: f32) -> layout::Node {
        let renderer = block_on(Renderer::new(
            Font::default(),
            Pixels(14.0),
            Some("tiny-skia"),
        ))
        .expect("headless renderer");
        let mut tree = Tree::new(view.as_widget());
        view.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(Size::ZERO, Size::new(width, 4000.0)),
        )
    }

    #[test]
    fn password_input_keeps_usable_width_in_the_narrow_detail_panel() {
        let editor = State::create("login").unwrap();
        let password = &editor.draft.fields[1];
        assert_eq!(password.value.kind, FieldKind::Password);
        // 1200-wide window, native sidebar + list + splitter + panel padding.
        for width in [380.0, 480.0, 560.0] {
            let node = layout(
                field_row(1, "login", password, false, None, (2026, 12)),
                width,
            );
            let value_row = &node.children()[1];
            let input = &value_row.children()[0];
            assert!(input.size().width >= 280.0, "input collapsed at {width}");
            assert!(input.size().height > 0.0);
        }
        assert!(!editor.revealed[1]);
    }

    #[test]
    fn editor_does_not_stretch_across_a_maximized_display() {
        let editor = State::create("login").unwrap();
        for width in [480.0, 1830.0, 2300.0] {
            let node = layout(editor.view(), width);
            assert!(node.size().width <= width.min(crate::screens::DETAIL_CONTENT_MAX));
        }
    }

    #[test]
    fn card_secrets_never_open_the_password_generator() {
        let mut editor = State::create("card").unwrap();
        // index 0 = number (revealed on create), index 2 = cvv (masked)
        assert!(editor.revealed[0]);
        assert!(!editor.revealed[2]);
        editor.update(Message::OpenGenerator(0));
        assert!(editor.generator_field.is_none());
        editor.update(Message::OpenGenerator(2));
        assert!(editor.generator_field.is_none());
    }
}
