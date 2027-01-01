//! Native create/edit form for decrypted item payloads.
//!
//! The form owns presentation state only. Persistence stays behind the shared
//! facade and the draft is converted to its JSON wire record only on submit.

pub mod generator;
#[cfg(test)]
mod generator_tests;

use std::fmt;

use cosmic::iced::{Alignment, Length};
use cosmic::{theme, widget, Element};
#[cfg(test)]
use serde_json::Value;
use zann_client::app::local::{ItemCreate, ItemUpdate};
use zann_ui_core::field_format::{format_live_input, FieldFormat};
use zann_ui_core::item_editor::{
    editable_field_schemas, field_schemas, DraftField, FieldKind, ItemDraft,
};

use super::detail::Detail;
use crate::i18n::{has, t};

mod autofill;
mod fields;
pub mod icons;
use fields::{
    field_row, menu_check_entry, menu_divider, menu_entry, menu_trigger_label, FIELD_HEIGHT,
    LABEL_WIDTH, TRAILING_WIDTH,
};
use zann_ui_core::item_editor::{MatchMode, MatchRules};

const FIELD_KINDS: &[FieldKind] = &[
    FieldKind::Text,
    FieldKind::Password,
    FieldKind::Url,
    FieldKind::Otp,
    FieldKind::Note,
];

const EDITOR_CONTENT_MAX: f32 = 640.0;

#[derive(Clone)]
enum Mode {
    Create,
    Edit(String),
}

pub struct State {
    mode: Mode,
    name: String,
    folder: String,
    name_id: cosmic::iced::widget::Id,
    dirty: bool,
    confirming: bool,
    draft: ItemDraft,
    revealed: Vec<bool>,
    multiline: Vec<Option<widget::text_editor::Content>>,
    busy: bool,
    error: Option<String>,
    icons: icons::Picker,
    generator: generator::State,
    generator_field: Option<usize>,
    previous_generated: Option<(usize, String)>,
    existing_folders: Vec<String>,
    folder_focused: bool,
    focused_website: Option<usize>,
    website_focus_id: cosmic::iced::widget::Id,
    editing_custom_field: Option<usize>,
    custom_key_focus_id: cosmic::iced::widget::Id,
}

#[derive(Clone)]
pub enum Message {
    Icon(icons::Action),
    Name(String),
    Folder(String),
    FocusFolder(bool),
    SetRules(usize, MatchRules),
    AddWebsite(MatchMode),
    RemoveWebsite(usize),
    FocusWebsite(Option<usize>),
    Type(String),
    FieldKey(usize, String),
    FieldValue(usize, String),
    Multiline(usize, widget::text_editor::Action),
    FieldKind(usize, FieldKind),
    EditCustomField(Option<usize>),
    ToggleReveal(usize),
    OpenGenerator(usize),
    UndoGenerated(usize),
    Generator(generator::Message),
    AddField,
    AddSchemaField(String, FieldKind),
    RemoveField(usize),
    Discard,
    Cancel,
    Submit,
}

// Text input messages contain decrypted values. libcosmic requires Debug on
// the application message, so redact those values instead of deriving it.
impl fmt::Debug for Message {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Icon(_) => formatter.write_str("Icon(<redacted>)"),
            Self::Name(_) => formatter.write_str("Name(<redacted>)"),
            Self::Folder(_) => formatter.write_str("Folder(<redacted>)"),
            Self::FocusFolder(focused) => {
                formatter.debug_tuple("FocusFolder").field(focused).finish()
            }
            Self::SetRules(_, rules) => formatter.debug_tuple("SetRules").field(rules).finish(),
            Self::AddWebsite(_) => formatter.write_str("AddWebsite"),
            Self::RemoveWebsite(_) => formatter.write_str("RemoveWebsite"),
            Self::FocusWebsite(slot) => formatter.debug_tuple("FocusWebsite").field(slot).finish(),
            Self::Type(value) => formatter.debug_tuple("Type").field(value).finish(),
            Self::FieldKey(index, _) => formatter
                .debug_tuple("FieldKey")
                .field(index)
                .field(&"<redacted>")
                .finish(),
            Self::Multiline(index, _) => formatter
                .debug_tuple("Multiline")
                .field(index)
                .field(&"<redacted>")
                .finish(),
            Self::FieldValue(index, _) => formatter
                .debug_tuple("FieldValue")
                .field(index)
                .field(&"<redacted>")
                .finish(),
            Self::FieldKind(index, kind) => formatter
                .debug_tuple("FieldKind")
                .field(index)
                .field(kind)
                .finish(),
            Self::EditCustomField(slot) => formatter
                .debug_tuple("EditCustomField")
                .field(slot)
                .finish(),
            Self::ToggleReveal(index) => {
                formatter.debug_tuple("ToggleReveal").field(index).finish()
            }
            Self::OpenGenerator(index) => {
                formatter.debug_tuple("OpenGenerator").field(index).finish()
            }
            Self::UndoGenerated(index) => {
                formatter.debug_tuple("UndoGenerated").field(index).finish()
            }
            Self::Generator(message) => formatter.debug_tuple("Generator").field(message).finish(),
            Self::AddField => formatter.write_str("AddField"),
            Self::AddSchemaField(key, kind) => formatter
                .debug_tuple("AddSchemaField")
                .field(key)
                .field(kind)
                .finish(),
            Self::RemoveField(index) => formatter.debug_tuple("RemoveField").field(index).finish(),
            Self::Discard => formatter.write_str("Discard"),
            Self::Cancel => formatter.write_str("Cancel"),
            Self::Submit => formatter.write_str("Submit"),
        }
    }
}

pub enum Outcome {
    None,
    Cancel,
    IconTask(cosmic::iced::Task<Message>),
    Submit(SaveRequest),
}

pub enum SaveRequest {
    Create(ItemCreate),
    Update { id: String, item: ItemUpdate },
}

impl State {
    pub fn create(type_id: impl Into<String>) -> Result<Self, String> {
        let draft = ItemDraft::create(&type_id.into()).map_err(|error| error.to_string())?;
        Ok(Self::from_draft(Mode::Create, draft))
    }

    pub fn edit(detail: &Detail) -> Result<Self, String> {
        let draft = ItemDraft::edit(detail.path.clone(), detail.payload_json())
            .map_err(|error| error.to_string())?;
        Ok(Self::from_draft(Mode::Edit(detail.id.clone()), draft))
    }

    fn from_draft(mode: Mode, draft: ItemDraft) -> Self {
        let name = draft.name().to_string();
        let folder = draft.folder().unwrap_or_default().to_string();
        let revealed = initial_reveals(&mode, &draft);
        let multiline = draft
            .fields
            .iter()
            .map(|field| multiline_content(&draft.type_id, field))
            .collect();
        Self {
            mode,
            name,
            folder,
            name_id: cosmic::iced::widget::Id::unique(),
            dirty: false,
            confirming: false,
            draft,
            revealed,
            multiline,
            busy: false,
            error: None,
            icons: icons::Picker::default(),
            generator: generator::State::default(),
            generator_field: None,
            previous_generated: None,
            existing_folders: Vec::new(),
            folder_focused: false,
            focused_website: None,
            website_focus_id: cosmic::iced::widget::Id::unique(),
            editing_custom_field: None,
            custom_key_focus_id: cosmic::iced::widget::Id::unique(),
        }
    }

    pub fn with_folders(mut self, folders: Vec<String>) -> Self {
        self.existing_folders = folders;
        self
    }

    pub fn hide_revealed(&mut self) {
        self.revealed.fill(false);
        self.generator_field = None;
    }

    pub(super) fn focus_name(&self) -> cosmic::iced::Task<Message> {
        widget::text_input::focus(self.name_id.clone())
    }

    pub(super) fn can_submit(&self) -> bool {
        !self.busy
            && !self.confirming
            && self.generator_field.is_none()
            && !self.icons.open
            && (matches!(self.mode, Mode::Create) || self.dirty)
    }

    pub fn is_busy(&self) -> bool {
        self.busy
    }

    pub fn set_busy(&mut self, busy: bool) {
        self.busy = busy;
        if busy {
            self.error = None;
        }
    }

    pub fn set_error(&mut self, error: String) {
        self.busy = false;
        self.error = Some(error);
    }

    pub fn update(&mut self, message: Message) -> Outcome {
        if self.busy {
            return Outcome::None;
        }
        if self.confirming {
            return match message {
                Message::Discard => Outcome::Cancel,
                Message::Cancel => {
                    self.confirming = false;
                    Outcome::None
                }
                _ => Outcome::None,
            };
        }
        if self.icons.open && matches!(message, Message::Cancel) {
            self.icons = Default::default();
            return Outcome::None;
        }
        if self.icons.open && !matches!(message, Message::Icon(_)) {
            return Outcome::None;
        }
        self.dirty |= match &message {
            Message::Name(value) => value != &self.name,
            Message::Folder(value) => value != &self.folder,
            Message::FieldKey(index, value) => self
                .draft
                .fields
                .get(*index)
                .is_some_and(|field| &field.key != value),
            Message::FieldValue(index, value) => self
                .draft
                .fields
                .get(*index)
                .is_some_and(|field| &field.value.value != value),
            Message::Multiline(_, action) => action.is_edit(),
            Message::FieldKind(index, kind) => self
                .draft
                .fields
                .get(*index)
                .is_some_and(|field| field.value.kind != *kind),
            Message::SetRules(..)
            | Message::AddWebsite(_)
            | Message::RemoveWebsite(_)
            | Message::AddField
            | Message::AddSchemaField(..)
            | Message::RemoveField(_) => true,
            _ => false,
        };
        match message {
            Message::Icon(action) => return self.update_icon(action),
            Message::Name(value) => self.name = value,
            Message::Folder(value) => self.folder = value,
            Message::FocusFolder(focused) => self.folder_focused = focused,
            Message::SetRules(slot, rules) => {
                let result = self.draft.set_login_match_rules(slot, rules);
                self.website_edit(result);
            }
            Message::AddWebsite(mode) => {
                let result = self.draft.add_website(mode);
                self.website_edit(result);
            }
            Message::RemoveWebsite(slot) => {
                self.focused_website = None;
                let result = self.draft.remove_website(slot);
                self.website_edit(result);
            }
            Message::FocusWebsite(slot) => {
                self.focused_website = slot;
                if slot.is_some() {
                    return Outcome::IconTask(widget::text_input::focus(
                        self.website_focus_id.clone(),
                    ));
                }
            }
            Message::Type(value) => match self.draft.set_type(value) {
                Ok(true) => {
                    self.dirty = true;
                    self.generator_field = None;
                    self.editing_custom_field = None;
                    self.revealed = initial_reveals(&self.mode, &self.draft);
                    self.multiline = self
                        .draft
                        .fields
                        .iter()
                        .map(|field| multiline_content(&self.draft.type_id, field))
                        .collect();
                }
                Ok(false) => {}
                Err(error) => self.error = Some(t(error.translation_key())),
            },
            Message::FieldKey(index, value) => {
                if let Some(field) = self.draft.fields.get_mut(index) {
                    field.key = value;
                }
            }
            Message::FieldValue(index, value) => {
                if self
                    .previous_generated
                    .as_ref()
                    .is_some_and(|(idx, _)| *idx == index)
                {
                    self.previous_generated = None;
                }
                if let Some(field) = self.draft.fields.get(index) {
                    let format = field.format_for(&self.draft.type_id);
                    let value = format_live_input(format, &field.value.value, &value);
                    self.draft.set_field_value(index, value);
                }
            }
            Message::Multiline(index, action) => {
                if let (Some(field), Some(Some(content))) = (
                    self.draft.fields.get_mut(index),
                    self.multiline.get_mut(index),
                ) {
                    content.perform(action);
                    field.value.value = content.text();
                }
            }
            Message::FieldKind(index, kind) => {
                self.generator_field = None;
                let type_id = self.draft.type_id.clone();
                if let Some(field) = self.draft.fields.get_mut(index) {
                    field.value.kind = kind;
                    self.revealed[index] = false;
                    self.multiline[index] = multiline_content(&type_id, field);
                }
            }
            Message::EditCustomField(slot) => {
                self.editing_custom_field = slot;
                if slot.is_some() {
                    return Outcome::IconTask(widget::text_input::focus(
                        self.custom_key_focus_id.clone(),
                    ));
                }
            }
            Message::ToggleReveal(index) => {
                if let Some(revealed) = self.revealed.get_mut(index) {
                    *revealed = !*revealed;
                }
            }
            Message::OpenGenerator(index) => {
                if self
                    .draft
                    .fields
                    .get(index)
                    .is_some_and(|field| field.can_generate_for(&self.draft.type_id))
                {
                    self.generator_field = if self.generator_field == Some(index) {
                        None
                    } else {
                        Some(index)
                    };
                }
            }
            Message::UndoGenerated(index) => {
                if let Some((saved_index, previous)) = self.previous_generated.take() {
                    if saved_index == index {
                        self.draft.set_field_value(index, previous);
                        self.revealed[index] = false;
                    }
                }
            }
            Message::Generator(generator::Message::Generate) => {
                if let Some(index) = self.generator_field {
                    let type_id = self.draft.type_id.clone();
                    if let Some(field) = self
                        .draft
                        .fields
                        .get_mut(index)
                        .filter(|field| field.can_generate_for(&type_id))
                    {
                        match self.generator.generate() {
                            Ok(value) => {
                                if !field.value.value.is_empty() {
                                    self.previous_generated =
                                        Some((index, std::mem::take(&mut field.value.value)));
                                }
                                field.value.value = value.into_string();
                                self.dirty = true;
                                self.revealed[index] = false;
                                self.error = None;
                                self.generator_field = None;
                            }
                            Err(error) => {
                                self.error = Some(match error.translation_key() {
                                    Some(key) => t(key),
                                    None => error.to_string(),
                                })
                            }
                        }
                    }
                }
            }
            Message::Generator(message) => self.generator.update(message),
            Message::AddField => {
                let new_index = self.draft.fields.len();
                self.draft.fields.push(DraftField::blank());
                self.revealed.push(false);
                self.multiline.push(None);
                self.editing_custom_field = Some(new_index);
                return Outcome::IconTask(widget::text_input::focus(
                    self.custom_key_focus_id.clone(),
                ));
            }
            Message::AddSchemaField(key, kind) => {
                if !self.draft.fields.iter().any(|field| field.key == key) {
                    let field = DraftField {
                        key,
                        value: zann_core::secrets::FieldValue {
                            kind,
                            value: String::new(),
                            meta: None,
                        },
                    };
                    let content = multiline_content(&self.draft.type_id, &field);
                    self.draft.fields.push(field);
                    self.revealed.push(false);
                    self.multiline.push(content);
                }
            }
            Message::RemoveField(index) => {
                self.generator_field = None;
                self.previous_generated = None;
                self.editing_custom_field = match self.editing_custom_field {
                    Some(slot) if slot == index => None,
                    Some(slot) if slot > index => Some(slot - 1),
                    other => other,
                };
                if index < self.draft.fields.len() {
                    self.draft.fields.remove(index);
                    self.revealed.remove(index);
                    self.multiline.remove(index);
                }
            }
            Message::Cancel => {
                if self.generator_field.is_some() {
                    self.generator_field = None;
                } else if self.dirty {
                    self.confirming = true;
                } else {
                    return Outcome::Cancel;
                }
            }
            Message::Discard => return Outcome::Cancel,
            Message::Submit => match self.save_request() {
                Ok(request) => {
                    self.set_busy(true);
                    return Outcome::Submit(request);
                }
                Err(error) => self.error = Some(error),
            },
        }
        Outcome::None
    }

    fn save_request(&mut self) -> Result<SaveRequest, String> {
        self.draft
            .set_location(&self.name, &self.folder)
            .map_err(|error| t(error.translation_key()))?;
        let save = self
            .draft
            .save()
            .map_err(|error| t(error.translation_key()))?;

        Ok(match &self.mode {
            Mode::Create => SaveRequest::Create(ItemCreate {
                title: save.title,
                path: save.path,
                type_id: save.type_id,
                payload_json: save.payload_json,
            }),
            Mode::Edit(id) => SaveRequest::Update {
                id: id.clone(),
                item: ItemUpdate {
                    title: save.title,
                    path: save.path,
                    type_id: save.type_id,
                    payload_json: save.payload_json,
                },
            },
        })
    }

    pub fn view(&self) -> Element<'_, Message> {
        self.view_wide(true)
    }

    pub fn view_wide(&self, wide: bool) -> Element<'_, Message> {
        let spacing = theme::spacing();
        if self.confirming {
            return super::centered(crate::brand::confirm_danger_card(
                t("create.discardTitle"),
                t("items.discardChanges"),
                t("items.keepEditing"),
                t("items.discard"),
                Message::Cancel,
                Message::Discard,
            ));
        }
        if self.icons.open {
            return self.icons_view();
        }
        let type_ids: Vec<_> = editable_field_schemas()
            .map(|(type_id, _)| type_id.as_str())
            .collect();
        let type_labels: Vec<String> = type_ids.iter().map(|type_id| type_label(type_id)).collect();
        let selected_type = type_ids
            .iter()
            .position(|type_id| *type_id == self.draft.type_id);

        let mut save = widget::button::suggested(if self.busy {
            t("common.loading")
        } else {
            t("common.save")
        });
        if self.can_submit() {
            save = save.on_press(Message::Submit);
        }
        let mut cancel = widget::button::text(t("common.cancel")).class(crate::brand::row(false));
        if !self.busy {
            cancel = cancel.on_press(Message::Cancel);
        }

        let name_placeholder = if self.draft.type_id == "card" && has("placeholders.card_name") {
            t("placeholders.card_name")
        } else {
            t("create.itemTitlePlaceholder")
        };
        let title_input = widget::text_input::text_input(name_placeholder, &self.name)
            .id(self.name_id.clone())
            .on_input(Message::Name)
            .size(20)
            .padding([5, 8])
            .style(crate::brand::title_input())
            .width(Length::Fill);
        let subtitle: Element<'_, Message> = match self.mode {
            Mode::Create => {
                widget::container(widget::dropdown(type_labels, selected_type, move |index| {
                    Message::Type(type_ids[index].to_string())
                }))
                .padding([0, 8])
                .into()
            }
            Mode::Edit(_) => widget::container(
                widget::text::caption(type_label(&self.draft.type_id))
                    .class(crate::brand::field_label()),
            )
            .padding([0, 8])
            .into(),
        };
        let title_block = widget::column::with_capacity(2)
            .push(title_input)
            .push(subtitle)
            .spacing(2)
            .width(Length::Fill);

        let header_row = widget::row::with_capacity(4)
            .push(self.icon_button())
            .push(title_block)
            .push(cancel)
            .push(save)
            .spacing(spacing.space_xs)
            .align_y(Alignment::Center);

        let websites = (self.draft.type_id == "login").then(|| self.draft.login_websites());
        let mut managed_website_fields = vec![false; self.draft.fields.len()];
        if let Some(Ok(sites)) = &websites {
            for site in sites {
                managed_website_fields[site.url_index] = true;
                if let Some(index) = site.rules_index {
                    managed_website_fields[index] = true;
                }
            }
        }
        let today = jiff::Zoned::now();
        let now_year_month = (
            i32::from(today.year()),
            u32::try_from(today.month()).expect("positive calendar month"),
        );

        fn push_row<'a>(
            col: widget::Column<'a, Message, cosmic::Theme, cosmic::Renderer>,
            has_rows: &mut bool,
            row: Element<'a, Message>,
        ) -> widget::Column<'a, Message, cosmic::Theme, cosmic::Renderer> {
            let col = if *has_rows {
                col.push(widget::divider::horizontal::default())
            } else {
                col
            };
            *has_rows = true;
            col.push(row)
        }

        let mut fields_card =
            widget::column::with_capacity(self.draft.fields.len() * 2 + 4).width(Length::Fill);
        let mut has_card_rows = false;

        let mut index = 0;
        while index < self.draft.fields.len() {
            let field = &self.draft.fields[index];
            if managed_website_fields[index] {
                index += 1;
                continue;
            }
            // Pair Expiry + CVV side-by-side when adjacent on a card form.
            if self.draft.type_id == "card"
                && field.key == "expiry"
                && self
                    .draft
                    .fields
                    .get(index + 1)
                    .is_some_and(|next| next.key == "cvv")
            {
                let next_field = &self.draft.fields[index + 1];
                let paired = widget::row::with_capacity(2)
                    .push(
                        widget::container(field_row(
                            index,
                            &self.draft.type_id,
                            field,
                            self.revealed[index],
                            self.multiline[index].as_ref(),
                            now_year_month,
                            self.previous_generated
                                .as_ref()
                                .is_some_and(|(idx, _)| *idx == index),
                            false,
                            self.editing_custom_field == Some(index),
                            &self.custom_key_focus_id,
                        ))
                        .width(Length::FillPortion(1)),
                    )
                    .push(
                        widget::container(field_row(
                            index + 1,
                            &self.draft.type_id,
                            next_field,
                            self.revealed[index + 1],
                            self.multiline[index + 1].as_ref(),
                            now_year_month,
                            self.previous_generated
                                .as_ref()
                                .is_some_and(|(idx, _)| *idx == index + 1),
                            false,
                            self.editing_custom_field == Some(index + 1),
                            &self.custom_key_focus_id,
                        ))
                        .width(Length::FillPortion(1)),
                    )
                    .spacing(spacing.space_xs);
                fields_card = push_row(fields_card, &mut has_card_rows, paired.into());
                index += 2;
                continue;
            }
            fields_card = push_row(
                fields_card,
                &mut has_card_rows,
                field_row(
                    index,
                    &self.draft.type_id,
                    field,
                    self.revealed[index],
                    self.multiline[index].as_ref(),
                    now_year_month,
                    self.previous_generated
                        .as_ref()
                        .is_some_and(|(idx, _)| *idx == index),
                    wide,
                    self.editing_custom_field == Some(index),
                    &self.custom_key_focus_id,
                ),
            );
            if self.generator_field == Some(index) {
                fields_card = fields_card.push(
                    widget::container(self.generator.view().map(Message::Generator))
                        .padding([8, 16])
                        .width(Length::Fill),
                );
            }
            index += 1;
        }

        let has_websites = websites.is_some();
        if let Some(result) = websites {
            match result {
                Ok(sites) if !sites.is_empty() => {
                    fields_card = push_row(
                        fields_card,
                        &mut has_card_rows,
                        self.websites_section(sites, wide),
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    fields_card = push_row(
                        fields_card,
                        &mut has_card_rows,
                        widget::container(widget::text::caption(t(error.translation_key())))
                            .padding([8, 16])
                            .width(Length::Fill)
                            .into(),
                    );
                }
            }
        }

        let mut field_menu_items = Vec::with_capacity(6);
        if let Some(schema) = field_schemas().get(&self.draft.type_id) {
            for def in schema.main.iter().chain(schema.advanced.iter()) {
                if (has_websites && matches!(def.key.as_str(), "url" | "match_rules"))
                    || self.draft.fields.iter().any(|field| field.key == def.key)
                {
                    continue;
                }
                field_menu_items.push(menu_entry(
                    t(&def.label),
                    Message::AddSchemaField(def.key.clone(), def.kind),
                ));
            }
        }
        if !field_menu_items.is_empty() {
            field_menu_items.push(menu_divider());
        }
        field_menu_items.push(menu_entry(t("create.addField"), Message::AddField));
        let add_field_menu: Element<'_, Message> =
            widget::menu::bar(vec![widget::menu::Tree::with_children(
                menu_trigger_label(format!("+ {}", t("create.addFieldMenu"))),
                field_menu_items,
            )])
            .item_width(widget::menu::ItemWidth::Uniform(210))
            .item_height(widget::menu::ItemHeight::Dynamic(34))
            .into();

        let mut add_bar = widget::row::with_capacity(2)
            .spacing(spacing.space_s)
            .align_y(Alignment::Center);
        if has_websites {
            add_bar = add_bar.push(self.website_add_menu());
        }
        add_bar = add_bar.push(add_field_menu);

        let folder_label = widget::row::with_capacity(2)
            .push(widget::icon::from_name("folder-symbolic").size(15).icon())
            .push(widget::text::caption(t("create.itemFolder")).class(crate::brand::field_label()))
            .spacing(6)
            .align_y(Alignment::Center);
        let folder_field: Element<'_, Message> = if !self.existing_folders.is_empty() {
            let trimmed = self.folder.trim();
            let mut items = Vec::with_capacity(self.existing_folders.len() + 1);
            items.push(menu_check_entry(
                t("nav.noFolder"),
                trimmed.is_empty(),
                Message::Folder(String::new()),
            ));
            for path in &self.existing_folders {
                items.push(menu_check_entry(
                    path.clone(),
                    trimmed == path,
                    Message::Folder(path.clone()),
                ));
            }
            let picker_root: Element<'_, Message> = widget::button::custom(
                widget::icon::from_name("pan-down-symbolic").size(12).icon(),
            )
            .class(crate::brand::row(false))
            .padding([5, 7])
            .into();
            let picker: Element<'_, Message> =
                widget::menu::bar(vec![widget::menu::Tree::with_children(picker_root, items)])
                    .item_width(widget::menu::ItemWidth::Uniform(220))
                    .item_height(widget::menu::ItemHeight::Dynamic(34))
                    .into();
            let input = widget::text_input::text_input(t("nav.noFolder"), &self.folder)
                .style(crate::brand::frameless_input())
                .padding([4, 6])
                .on_input(Message::Folder)
                .on_focus(Message::FocusFolder(true))
                .on_unfocus(Message::FocusFolder(false))
                .width(Length::Fill);
            widget::container(
                widget::row::with_capacity(2)
                    .push(input)
                    .push(picker)
                    .spacing(spacing.space_xxs)
                    .align_y(Alignment::Center)
                    .width(Length::Fill),
            )
            .padding([0, 2])
            .height(Length::Fixed(FIELD_HEIGHT))
            .align_y(Alignment::Center)
            .width(Length::Fill)
            .class(theme::Container::custom(crate::brand::field_well(
                self.folder_focused,
            )))
            .into()
        } else {
            widget::text_input::text_input(t("create.itemFolderPlaceholder"), &self.folder)
                .style(crate::brand::inline_input())
                .padding([7, 8])
                .on_input(Message::Folder)
                .width(Length::Fill)
                .into()
        };
        let organization_section: Element<'_, Message> = if wide {
            let row = widget::row::with_capacity(3)
                .push(folder_label.width(Length::Fixed(LABEL_WIDTH)))
                .push(folder_field)
                .push(widget::Space::new().width(Length::Fixed(TRAILING_WIDTH)))
                .spacing(spacing.space_xs)
                .align_y(Alignment::Center)
                .width(Length::Fill);
            widget::container(row)
                .padding([8, 16])
                .width(Length::Fill)
                .into()
        } else {
            widget::container(
                widget::column::with_capacity(2)
                    .push(folder_label)
                    .push(folder_field)
                    .spacing(spacing.space_xxs)
                    .width(Length::Fill),
            )
            .padding([10, 16])
            .width(Length::Fill)
            .into()
        };

        fn panel<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
            widget::container(content)
                .padding(1)
                .width(Length::Fill)
                .class(theme::Container::custom(crate::brand::surface))
                .into()
        }

        let form = widget::column::with_capacity(3)
            .push(panel(fields_card))
            .push(add_bar)
            .push(panel(organization_section))
            .spacing(spacing.space_s)
            .width(Length::Fill)
            .max_width(EDITOR_CONTENT_MAX);

        let mut layout = widget::column::with_capacity(4)
            .push(widget::container(header_row).padding(cosmic::iced::Padding::ZERO.right(12)))
            .spacing(spacing.space_s)
            .width(Length::Fill)
            .max_width(EDITOR_CONTENT_MAX);
        if let Some(error) = self.error.as_ref() {
            layout = layout.push(
                widget::container(widget::text::caption(error.clone()))
                    .padding(cosmic::iced::Padding::ZERO.right(12)),
            );
        }

        layout
            .push(
                widget::scrollable(
                    widget::container(form).padding(cosmic::iced::Padding::ZERO.right(12)),
                )
                .height(Length::Fill),
            )
            .into()
    }
}

/// Reveals `CardNumber` by default only while creating a brand-new card, so
/// the user can see and verify grouped digits without blind typing. Existing
/// cards (edit/detail) and CVV/PIN remain masked by default.
fn initial_reveals(mode: &Mode, draft: &ItemDraft) -> Vec<bool> {
    draft
        .fields
        .iter()
        .map(|field| {
            matches!(mode, Mode::Create)
                && field.format_for(&draft.type_id) == FieldFormat::CardNumber
        })
        .collect()
}

fn multiline_content(type_id: &str, field: &DraftField) -> Option<widget::text_editor::Content> {
    (field.multiline() && !field.masked_for(type_id))
        .then(|| widget::text_editor::Content::with_text(&field.value.value))
}

fn type_label(type_id: &str) -> String {
    let key = format!("types.{type_id}");
    if has(&key) {
        t(&key)
    } else {
        type_id.to_string()
    }
}

fn kind_label(kind: FieldKind) -> String {
    t(match kind {
        FieldKind::Text => "create.kindText",
        FieldKind::Password => "create.kindPassword",
        FieldKind::Url => "create.kindUrl",
        FieldKind::Otp => "create.kindOtp",
        FieldKind::Note => "create.kindNote",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zann_client::app::local::ItemDetail;

    #[test]
    fn create_request_contains_typed_payload() {
        let mut editor = State::create("login").expect("known template");
        editor.update(Message::Name("mail".to_string()));
        editor.update(Message::Folder("personal".to_string()));
        editor.update(Message::FieldValue(0, "alice@example.com".to_string()));
        editor.update(Message::FieldValue(1, "secret".to_string()));

        let Outcome::Submit(SaveRequest::Create(request)) = editor.update(Message::Submit) else {
            panic!("valid form should submit");
        };
        assert_eq!(request.title, "mail");
        assert_eq!(request.path, "personal/mail");
        assert_eq!(request.type_id, "login");
        let payload: Value = serde_json::from_str(&request.payload_json).expect("payload JSON");
        assert_eq!(payload["typeId"], "login");
        assert_eq!(payload["fields"]["password"]["kind"], "password");
        assert_eq!(payload["fields"]["password"]["value"], "secret");
    }

    #[test]
    fn duplicate_keys_do_not_submit() {
        let mut editor = State::create("note").expect("known template");
        editor.update(Message::Name("one".to_string()));
        editor.update(Message::AddField);
        editor.update(Message::FieldKey(1, "text".to_string()));
        assert!(matches!(editor.update(Message::Submit), Outcome::None));
        assert!(!editor.is_busy());
    }

    #[test]
    fn editing_preserves_field_metadata_and_payload_extras() {
        let detail = Detail::parse(ItemDetail {
            id: "item-id".to_string(),
            title: "mail".to_string(),
            path: "personal/mail".to_string(),
            type_id: "login".to_string(),
            payload_json: r#"{"v":1,"typeId":"login","fields":{"password":{"kind":"password","value":"old","meta":{"masked":true,"placeholder":"generated"}}},"extra":{"issuer":"Zann"}}"#
                .to_string(),
        })
        .expect("detail");
        let mut editor = State::edit(&detail).expect("valid payload");
        editor.update(Message::FieldValue(0, "new".to_string()));

        let Outcome::Submit(SaveRequest::Update { id, item }) = editor.update(Message::Submit)
        else {
            panic!("valid edit should submit");
        };
        assert_eq!(id, "item-id");
        let payload: Value = serde_json::from_str(&item.payload_json).expect("payload JSON");
        assert_eq!(payload["fields"]["password"]["value"], "new");
        assert_eq!(
            payload["fields"]["password"]["meta"]["placeholder"],
            "generated"
        );
        assert_eq!(payload["extra"]["issuer"], "Zann");
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use zann_client::app::local::ItemDetail;
    #[test]
    fn explicit_reveals_are_reset_without_changing_the_draft() {
        let detail = Detail::parse(ItemDetail { id:"id".into(), title:"t".into(), path:"item".into(), type_id:"note".into(), payload_json:r#"{"v":1,"typeId":"note","fields":{"text":{"kind":"text","value":"private","meta":{"masked":true}}}}"#.into() }).unwrap();
        let mut editor = State::edit(&detail).unwrap();
        assert!(editor.draft.fields[0].masked_for(&editor.draft.type_id));
        editor.update(Message::ToggleReveal(0));
        assert!(editor.revealed[0]);
        editor.hide_revealed();
        assert!(!editor.revealed[0]);
        assert_eq!(editor.draft.fields[0].value.value, "private");
    }
}
