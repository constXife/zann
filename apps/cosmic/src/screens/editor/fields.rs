//! Native field controls laid out as horizontal rows on a shared surface.
use super::*;
use cosmic::widget::menu::{self, Tree};
use zann_core::FieldSection;
use zann_ui_core::field_format::{validate_field, FieldFormat};

pub(super) const LABEL_WIDTH: f32 = 104.0;
pub(super) const TRAILING_WIDTH: f32 = 32.0;
pub(super) const FIELD_HEIGHT: f32 = 34.0;

/// Compact masked input that matches the exact height and text baseline of plain
/// `inline_input` fields (no double vertical padding or shifting lock icon).
pub(super) fn password_input<'a>(
    placeholder: String,
    value: &'a str,
    revealed: bool,
    on_toggle: Message,
    on_input: impl Fn(String) -> Message + 'a,
) -> Element<'a, Message> {
    let mut input = widget::text_input::text_input(placeholder, value)
        .style(crate::brand::inline_input())
        .padding([5, 8])
        .on_input(on_input)
        .width(Length::Fill)
        .trailing_icon(
            widget::button::custom(
                widget::icon::from_name(if revealed {
                    "image-red-eye-symbolic"
                } else {
                    "document-properties-symbolic"
                })
                .size(16)
                .icon(),
            )
            .class(theme::Button::Icon)
            .padding(4)
            .on_press(on_toggle)
            .into(),
        );
    if !revealed {
        input = input.password();
    }
    input.into()
}

pub(super) fn menu_entry(label: String, message: Message) -> Tree<Message> {
    let button: Element<'static, Message> =
        menu::menu_button(vec![widget::text::body(label).into()])
            .on_press(message)
            .into();
    Tree::new(button)
}

pub(super) fn menu_check_entry(label: String, checked: bool, message: Message) -> Tree<Message> {
    let mark: Element<'static, Message> = if checked {
        widget::icon::from_name("object-select-symbolic")
            .size(14)
            .icon()
            .into()
    } else {
        widget::Space::new().width(14).height(14).into()
    };
    let button: Element<'static, Message> =
        menu::menu_button(vec![mark, widget::text::body(label).into()])
            .on_press(message)
            .into();
    Tree::new(button)
}

pub(super) fn menu_danger_entry(label: String, message: Message) -> Tree<Message> {
    let button: Element<'static, Message> =
        menu::menu_button(vec![widget::text::body(label).into()])
            .class(crate::brand::danger())
            .on_press(message)
            .into();
    Tree::new(button)
}

pub(super) fn menu_divider() -> Tree<Message> {
    Tree::new(Element::from(widget::divider::horizontal::default()))
}

pub(super) fn menu_trigger_label<'a>(label: String) -> Element<'a, Message> {
    widget::button::custom(
        widget::row::with_capacity(2)
            .push(widget::text::body(label))
            .push(widget::icon::from_name("pan-down-symbolic").size(12).icon())
            .spacing(6)
            .align_y(Alignment::Center),
    )
    .class(crate::brand::row(false))
    .padding([6, 10])
    .into()
}

fn generate_button(index: usize) -> Element<'static, Message> {
    widget::button::icon(crate::brand::dice_icon())
        .class(crate::brand::row(false))
        .tooltip(t("create.generateSecret"))
        .on_press(Message::OpenGenerator(index))
        .into()
}

fn custom_field_menu(
    index: usize,
    kind: FieldKind,
    can_generate: bool,
) -> Element<'static, Message> {
    let mut items = Vec::with_capacity(5);
    items.push(menu_entry(
        t("create.renameField"),
        Message::EditCustomField(Some(index)),
    ));

    let kind_items = FIELD_KINDS
        .iter()
        .map(|&option| {
            menu_check_entry(
                kind_label(option),
                option == kind,
                Message::FieldKind(index, option),
            )
        })
        .collect();
    let kind_root: Element<'static, Message> = menu::menu_button(vec![
        widget::text::body(t("create.fieldType"))
            .width(Length::Fill)
            .into(),
        widget::icon::from_name("go-next-symbolic")
            .size(14)
            .icon()
            .into(),
    ])
    .into();
    items.push(Tree::with_children(kind_root, kind_items));

    if can_generate {
        items.push(menu_entry(
            t("create.generateSecret"),
            Message::OpenGenerator(index),
        ));
    }
    items.push(menu_divider());
    items.push(menu_danger_entry(
        t("common.delete"),
        Message::RemoveField(index),
    ));

    let root: Element<'static, Message> =
        widget::button::icon(widget::icon::from_name("view-more-horizontal-symbolic"))
            .class(crate::brand::row(false))
            .into();
    menu::bar(vec![Tree::with_children(root, items)])
        .item_width(menu::ItemWidth::Uniform(210))
        .item_height(menu::ItemHeight::Dynamic(34))
        .into()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn field_row<'a>(
    index: usize,
    type_id: &str,
    field: &'a DraftField,
    revealed: bool,
    multiline: Option<&'a widget::text_editor::Content>,
    now_year_month: (i32, u32),
    can_undo: bool,
    wide: bool,
    editing_custom: bool,
    custom_key_focus_id: &cosmic::iced::widget::Id,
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
        .unwrap_or_else(|| {
            if field.value.kind == FieldKind::Url {
                "https://example.com".to_owned()
            } else {
                String::new()
            }
        });

    let is_multiline = multiline.is_some() && !field.masked_for(type_id);
    let value: Element<'_, Message> =
        if format == FieldFormat::CardNetwork && !field.masked_for(type_id) {
            crate::screens::card_network::picker(&field.value.value, move |value| {
                Message::FieldValue(index, value)
            })
        } else if field.masked_for(type_id) {
            password_input(
                placeholder,
                &field.value.value,
                revealed,
                Message::ToggleReveal(index),
                move |value| Message::FieldValue(index, value),
            )
        } else if let Some(content) = multiline {
            widget::text_editor(content)
                .on_action(move |action| Message::Multiline(index, action))
                .height(Length::Fixed(120.0))
                .into()
        } else {
            widget::text_input::text_input(placeholder, &field.value.value)
                .style(crate::brand::inline_input())
                .padding([7, 8])
                .on_input(move |value| Message::FieldValue(index, value))
                .width(Length::Fill)
                .into()
        };

    let warning = validate_field(
        field.format_for(type_id),
        &field.value.value,
        now_year_month,
    );

    if let Some(label) = schema_label {
        let mut actions = widget::row::with_capacity(3)
            .spacing(spacing.space_xxs)
            .align_y(Alignment::Center);
        let mut has_actions = false;
        if can_undo {
            has_actions = true;
            actions = actions.push(
                widget::button::custom(widget::text::caption(t("common.undo")))
                    .class(crate::brand::row(false))
                    .padding([4, 6])
                    .on_press(Message::UndoGenerated(index)),
            );
        }
        if field.can_generate_for(type_id) {
            has_actions = true;
            actions = actions.push(generate_button(index));
        }
        if !is_main_field {
            has_actions = true;
            actions = actions.push(
                widget::button::icon(widget::icon::from_name("edit-delete-symbolic"))
                    .class(crate::brand::quiet_danger())
                    .on_press(Message::RemoveField(index)),
            );
        }

        return horizontal_or_stacked_row(
            label,
            value,
            has_actions.then_some(actions.into()),
            warning,
            wide && !is_multiline,
        );
    }

    // Custom field: match the same horizontal rhythm as standard fields unless
    // newly added or explicitly opened for renaming/retyping.
    let expanded = editing_custom || field.key.trim().is_empty();
    if !expanded {
        let mut actions = widget::row::with_capacity(2)
            .spacing(spacing.space_xxs)
            .align_y(Alignment::Center);
        if can_undo {
            actions = actions.push(
                widget::button::custom(widget::text::caption(t("common.undo")))
                    .class(crate::brand::row(false))
                    .padding([4, 6])
                    .on_press(Message::UndoGenerated(index)),
            );
        }
        actions = actions.push(custom_field_menu(
            index,
            field.value.kind,
            field.can_generate_for(type_id),
        ));
        return horizontal_or_stacked_row(
            field.key.clone(),
            value,
            Some(actions.into()),
            warning,
            wide && !is_multiline,
        );
    }

    let selected_kind = FIELD_KINDS
        .iter()
        .position(|kind| *kind == field.value.kind);
    let kind_labels: Vec<String> = FIELD_KINDS.iter().map(|kind| kind_label(*kind)).collect();
    let mut key = widget::text_input::text_input(t("create.fieldKeyPlaceholder"), &field.key)
        .style(crate::brand::inline_input())
        .padding([6, 8])
        .on_input(move |value| Message::FieldKey(index, value))
        .width(Length::Fill);
    if editing_custom {
        key = key.id(custom_key_focus_id.clone());
    }
    if !field.key.trim().is_empty() {
        key = key.on_submit(|_| Message::EditCustomField(None));
    }

    let mut header = widget::row::with_capacity(6)
        .push(key)
        .push(
            widget::dropdown(kind_labels, selected_kind, move |kind| {
                Message::FieldKind(index, FIELD_KINDS[kind])
            })
            .width(Length::Fixed(130.0)),
        )
        .spacing(spacing.space_xs)
        .align_y(Alignment::Center);
    if can_undo {
        header = header.push(
            widget::button::custom(widget::text::caption(t("common.undo")))
                .class(crate::brand::row(false))
                .padding([4, 6])
                .on_press(Message::UndoGenerated(index)),
        );
    }
    if field.can_generate_for(type_id) {
        header = header.push(generate_button(index));
    }
    if !field.key.trim().is_empty() {
        header = header.push(
            widget::button::text(t("common.done"))
                .class(crate::brand::row(false))
                .on_press(Message::EditCustomField(None)),
        );
    }
    header = header.push(
        widget::button::icon(widget::icon::from_name("edit-delete-symbolic"))
            .class(crate::brand::quiet_danger())
            .on_press(Message::RemoveField(index)),
    );

    let mut column = widget::column::with_capacity(3)
        .push(header)
        .push(value)
        .spacing(spacing.space_xxs)
        .width(Length::Fill);
    if let Some(warning) = warning {
        column = column.push(widget::text::caption(t(warning.translation_key())));
    }
    widget::container(column)
        .padding([10, 16])
        .width(Length::Fill)
        .into()
}

fn horizontal_or_stacked_row<'a>(
    label: String,
    value: Element<'a, Message>,
    actions: Option<Element<'a, Message>>,
    warning: Option<zann_ui_core::field_format::FieldWarning>,
    horizontal: bool,
) -> Element<'a, Message> {
    let spacing = theme::spacing();
    if horizontal {
        let trailing: Element<'a, Message> = actions.unwrap_or_else(|| {
            widget::Space::new()
                .width(Length::Fixed(TRAILING_WIDTH))
                .into()
        });
        let main_row = widget::row::with_capacity(3)
            .push(
                widget::text::caption(label)
                    .class(crate::brand::field_label())
                    .width(Length::Fixed(LABEL_WIDTH)),
            )
            .push(value)
            .push(trailing)
            .spacing(spacing.space_xs)
            .align_y(Alignment::Center)
            .width(Length::Fill);
        let mut col = widget::column::with_capacity(2)
            .push(main_row)
            .spacing(spacing.space_xxs)
            .width(Length::Fill);
        if let Some(warning) = warning {
            col = col.push(
                widget::container(widget::text::caption(t(warning.translation_key())))
                    .padding(cosmic::iced::Padding::ZERO.left(LABEL_WIDTH + 8.0)),
            );
        }
        widget::container(col)
            .padding([8, 16])
            .width(Length::Fill)
            .into()
    } else {
        let mut header = widget::row::with_capacity(2)
            .push(
                widget::container(widget::text::caption(label).class(crate::brand::field_label()))
                    .width(Length::Fill),
            )
            .spacing(spacing.space_xs)
            .align_y(Alignment::Center);
        if let Some(actions) = actions {
            header = header.push(actions);
        }
        let mut column = widget::column::with_capacity(3)
            .push(header)
            .push(value)
            .spacing(spacing.space_xxs)
            .width(Length::Fill);
        if let Some(warning) = warning {
            column = column.push(widget::text::caption(t(warning.translation_key())));
        }
        widget::container(column)
            .padding([10, 16])
            .width(Length::Fill)
            .into()
    }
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
        let focus_id = cosmic::iced::widget::Id::unique();
        // Narrow pane stacks label above input; wide pane lays them out horizontally.
        for width in [380.0, 480.0, 560.0] {
            let wide = width >= 420.0;
            let node = layout(
                field_row(
                    1,
                    "login",
                    password,
                    false,
                    None,
                    (2026, 12),
                    false,
                    wide,
                    false,
                    &focus_id,
                ),
                width,
            );
            let inner = &node.children()[0];
            let input = if wide {
                &inner.children()[0].children()[1]
            } else {
                &inner.children()[1]
            };
            let min_width = if wide { 220.0 } else { 280.0 };
            assert!(
                input.size().width >= min_width,
                "input collapsed at {width}: got {}",
                input.size().width
            );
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

    #[test]
    fn custom_field_opens_expanded_on_add_and_collapses_into_horizontal_row() {
        let mut editor = State::create("login").unwrap();
        editor.update(Message::Name("Gcore".into()));
        editor.update(Message::FieldValue(2, "https://gcore.com/".into()));
        editor.update(Message::AddWebsite(MatchMode::Host));
        let second_url = editor.draft.login_websites().unwrap()[1].url_index;
        editor.update(Message::FieldValue(
            second_url,
            "https://keycloak.p.gc.onl/".into(),
        ));
        editor.update(Message::AddField);
        let custom_idx = editor.draft.fields.len() - 1;
        assert_eq!(editor.editing_custom_field, Some(custom_idx));
        editor.update(Message::FieldKey(custom_idx, "api_token".into()));
        editor.update(Message::FieldKind(custom_idx, FieldKind::Password));
        editor.update(Message::EditCustomField(None));
        assert_eq!(editor.editing_custom_field, None);

        for width in [380.0, 560.0] {
            let node = layout(editor.view_wide(width >= 420.0), width);
            assert!(node.size().width <= width.min(crate::screens::DETAIL_CONTENT_MAX));
            assert!(node.size().height > 0.0);
        }
    }

    #[test]
    fn login_field_boxes_share_matching_width_and_height() {
        let mut editor = State::create("login").unwrap();
        editor.update(Message::FieldValue(0, "alice@example.com".into()));
        editor.update(Message::FieldValue(1, "secret".into()));
        editor.update(Message::FieldValue(2, "https://ibank.bog.ge/".into()));
        let focus_id = cosmic::iced::widget::Id::unique();
        let width = 560.0;

        let user_node = layout(
            field_row(
                0,
                "login",
                &editor.draft.fields[0],
                false,
                None,
                (2026, 12),
                false,
                true,
                false,
                &focus_id,
            ),
            width,
        );
        let pass_node = layout(
            field_row(
                1,
                "login",
                &editor.draft.fields[1],
                false,
                None,
                (2026, 12),
                false,
                true,
                false,
                &focus_id,
            ),
            width,
        );
        let sites = editor.draft.login_websites().unwrap();
        let site_node = layout(editor.websites_section(sites, true), width);

        let user_box = user_node.children()[0].children()[0].children()[1].size();
        let pass_box = pass_node.children()[0].children()[0].children()[1].size();
        // site_node: container -> column(block) -> column(site_col) -> row -> [label, field_box, overflow]
        let site_box = site_node.children()[0].children()[0].children()[0].children()[1].size();

        assert!(
            (user_box.width - pass_box.width).abs() <= 1.0,
            "user width {} != pass width {}",
            user_box.width,
            pass_box.width
        );
        assert!(
            (user_box.width - site_box.width).abs() <= 1.0,
            "user width {} != site width {}",
            user_box.width,
            site_box.width
        );
        assert!(
            (user_box.height - pass_box.height).abs() <= 1.5,
            "user height {} != pass height {}",
            user_box.height,
            pass_box.height
        );
        assert!(
            (user_box.height - site_box.height).abs() <= 1.5,
            "user height {} != site height {}",
            user_box.height,
            site_box.height
        );
    }

    #[test]
    fn editor_scales_with_long_urls_multiple_sites_secrets_generator_and_narrow_pane() {
        let mut editor = State::create("login")
            .unwrap()
            .with_folders(vec!["work".into(), "personal".into()]);
        editor.update(Message::Name("Enterprise SSO".into()));
        editor.update(Message::FieldValue(
            0,
            "alice.longname@enterprise.example.com".into(),
        ));
        editor.update(Message::FieldValue(
            1,
            "correct-horse-battery-staple".into(),
        ));
        editor.update(Message::FieldValue(
            2,
            "https://sso.internal.enterprise.example.com/auth/realms/production/protocol/openid-connect/auth?client_id=grafana".into(),
        ));
        editor.update(Message::AddWebsite(MatchMode::Sso));
        let second_url = editor.draft.login_websites().unwrap()[1].url_index;
        editor.update(Message::FieldValue(
            second_url,
            "http://legacy.internal.local:8080/login".into(),
        ));
        editor.update(Message::AddWebsite(MatchMode::Regex));
        let third_url = editor.draft.login_websites().unwrap()[2].url_index;
        editor.update(Message::FieldValue(
            third_url,
            "https://grafana.p.gc.onl/".into(),
        ));
        editor.update(Message::AddField);
        let token_idx = editor.draft.fields.len() - 1;
        editor.update(Message::FieldKey(token_idx, "api_token".into()));
        editor.update(Message::FieldKind(token_idx, FieldKind::Password));
        editor.update(Message::FieldValue(token_idx, "tok_live_123456".into()));
        editor.update(Message::EditCustomField(None));
        editor.update(Message::OpenGenerator(1));

        let sites = editor.draft.login_websites().unwrap();
        let long_url_section = layout(editor.websites_section(sites, true), 560.0);
        let first_site_box =
            long_url_section.children()[0].children()[0].children()[0].children()[1].size();
        assert!(
            (first_site_box.height - FIELD_HEIGHT).abs() <= 1.0,
            "long URL wrapped out of 34px box: height={}",
            first_site_box.height
        );

        for width in [360.0, 480.0, 640.0] {
            let node = layout(editor.view_wide(width >= 420.0), width);
            assert!(node.size().width <= width.min(crate::screens::DETAIL_CONTENT_MAX));
            assert!(node.size().height > 0.0);
        }
    }
}
