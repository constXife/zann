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
use fields::field_row;
use zann_ui_core::item_editor::{MatchMode, MatchRules};

const FIELD_KINDS: &[FieldKind] = &[
    FieldKind::Text,
    FieldKind::Password,
    FieldKind::Url,
    FieldKind::Otp,
    FieldKind::Note,
];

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
}

#[derive(Clone)]
pub enum Message {
    Icon(icons::Action),
    Name(String),
    Folder(String),
    SetRules(usize, MatchRules),
    AddWebsite(MatchMode),
    RemoveWebsite(usize),
    Type(String),
    FieldKey(usize, String),
    FieldValue(usize, String),
    Multiline(usize, widget::text_editor::Action),
    FieldKind(usize, FieldKind),
    ToggleReveal(usize),
    OpenGenerator(usize),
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
            Self::SetRules(_, rules) => formatter.debug_tuple("SetRules").field(rules).finish(),
            Self::AddWebsite(_) => formatter.write_str("AddWebsite"),
            Self::RemoveWebsite(_) => formatter.write_str("RemoveWebsite"),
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
            Self::ToggleReveal(index) => {
                formatter.debug_tuple("ToggleReveal").field(index).finish()
            }
            Self::OpenGenerator(index) => {
                formatter.debug_tuple("OpenGenerator").field(index).finish()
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
        }
    }

    pub fn hide_revealed(&mut self) {
        self.revealed.fill(false);
        self.generator_field = None;
    }

    pub(super) fn focus_name(&self) -> cosmic::iced::Task<Message> {
        widget::text_input::focus(self.name_id.clone())
    }

    pub(super) fn can_submit(&self) -> bool {
        !self.busy && !self.confirming && self.generator_field.is_none() && !self.icons.open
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
            Message::SetRules(..)
            | Message::AddWebsite(_)
            | Message::RemoveWebsite(_)
            | Message::FieldKey(..)
            | Message::FieldValue(..)
            | Message::Multiline(..)
            | Message::FieldKind(..)
            | Message::AddField
            | Message::AddSchemaField(..)
            | Message::RemoveField(_) => true,
            _ => false,
        };
        match message {
            Message::Icon(action) => return self.update_icon(action),
            Message::Name(value) => self.name = value,
            Message::Folder(value) => self.folder = value,
            Message::SetRules(slot, rules) => {
                let result = self.draft.set_login_match_rules(slot, rules);
                self.website_edit(result);
            }
            Message::AddWebsite(mode) => {
                let result = self.draft.add_website(mode);
                self.website_edit(result);
            }
            Message::RemoveWebsite(slot) => {
                let result = self.draft.remove_website(slot);
                self.website_edit(result);
            }
            Message::Type(value) => match self.draft.set_type(value) {
                Ok(true) => {
                    self.dirty = true;
                    self.generator_field = None;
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
                self.draft.fields.push(DraftField::blank());
                self.revealed.push(false);
                self.multiline.push(None);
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
        let spacing = theme::spacing();
        if self.confirming {
            return super::centered(
                widget::column::with_capacity(3)
                    .push(widget::text::title4(t("create.discardTitle")))
                    .push(widget::text::body(t("items.discardChanges")))
                    .push(
                        widget::row::with_capacity(2)
                            .push(
                                widget::button::suggested(t("items.keepEditing"))
                                    .on_press(Message::Cancel),
                            )
                            .push(
                                widget::button::destructive(t("items.discard"))
                                    .on_press(Message::Discard),
                            )
                            .spacing(spacing.space_s),
                    )
                    .spacing(spacing.space_s)
                    .width(Length::Shrink),
            );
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

        let heading = match self.mode {
            Mode::Create => {
                let action_key = format!("create.actions.{}", self.draft.type_id);
                if has(&action_key) {
                    t(&action_key)
                } else {
                    t("create.itemHeader")
                }
            }
            Mode::Edit(_) => t("create.itemEditHeader"),
        };
        let header_row = widget::row::with_capacity(3)
            .push(self.icon_button())
            .push(widget::container(widget::text::title4(heading)).width(Length::Fill))
            .push(widget::dropdown(type_labels, selected_type, move |index| {
                Message::Type(type_ids[index].to_string())
            }))
            .spacing(spacing.space_s)
            .align_y(Alignment::Center);

        let name_placeholder = if self.draft.type_id == "card" && has("placeholders.card_name") {
            t("placeholders.card_name")
        } else {
            t("create.itemTitlePlaceholder")
        };
        let name_block = widget::column::with_capacity(2)
            .push(widget::text::caption(t("create.itemTitle")))
            .push(
                widget::text_input::text_input(name_placeholder, &self.name)
                    .id(self.name_id.clone())
                    .on_input(Message::Name)
                    .width(Length::Fill),
            )
            .spacing(spacing.space_xxs)
            .width(Length::Fill);

        let mut form = widget::column::with_capacity(self.draft.fields.len() + 10)
            .push(header_row)
            .push(name_block)
            .spacing(spacing.space_s)
            .width(Length::Fill)
            .max_width(super::DETAIL_CONTENT_MAX);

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
                        ))
                        .width(Length::FillPortion(1)),
                    )
                    .spacing(spacing.space_s);
                form = form.push(paired);
                index += 2;
                continue;
            }
            form = form.push(field_row(
                index,
                &self.draft.type_id,
                field,
                self.revealed[index],
                self.multiline[index].as_ref(),
                now_year_month,
            ));
            if self.generator_field == Some(index) {
                form = form.push(self.generator.view().map(Message::Generator));
            }
            index += 1;
        }

        let mut add_controls = widget::row::with_capacity(4)
            .spacing(spacing.space_xs)
            .align_y(Alignment::Center);
        if let Some(schema) = field_schemas().get(&self.draft.type_id) {
            for def in schema.main.iter().chain(schema.advanced.iter()) {
                if (websites.is_some() && matches!(def.key.as_str(), "url" | "match_rules"))
                    || self.draft.fields.iter().any(|field| field.key == def.key)
                {
                    continue;
                }
                add_controls = add_controls.push(
                    widget::button::standard(format!("+ {}", t(&def.label)))
                        .on_press(Message::AddSchemaField(def.key.clone(), def.kind)),
                );
            }
        }
        add_controls = add_controls
            .push(widget::button::standard(t("create.addField")).on_press(Message::AddField));

        let organization_section = widget::column::with_capacity(2)
            .push(widget::text::caption(t("create.itemFolder")))
            .push(
                widget::text_input::text_input(t("create.itemFolderPlaceholder"), &self.folder)
                    .on_input(Message::Folder)
                    .width(Length::Fill),
            )
            .spacing(spacing.space_xxs)
            .width(Length::Fill);

        form = form
            .push(add_controls)
            .push(widget::divider::horizontal::default())
            .push(organization_section)
            .push(widget::divider::horizontal::default());
        if let Some(result) = websites {
            match result {
                Ok(sites) => form = form.push(self.websites_view(sites)),
                Err(error) => form = form.push(widget::text::caption(t(error.translation_key()))),
            }
        }

        let mut layout = widget::column::with_capacity(4)
            .push(
                widget::scrollable(
                    widget::container(form).padding(cosmic::iced::Padding::ZERO.right(12)),
                )
                .height(Length::Fill),
            )
            .push(widget::divider::horizontal::default())
            .spacing(spacing.space_s)
            .width(Length::Fill)
            .max_width(super::DETAIL_CONTENT_MAX);
        if let Some(error) = self.error.as_ref() {
            layout = layout.push(widget::text::caption(error.clone()));
        }

        let mut save = widget::button::suggested(if self.busy {
            t("common.loading")
        } else {
            t("common.save")
        });
        if self.can_submit() {
            save = save.on_press(Message::Submit);
        }
        let mut cancel = widget::button::standard(t("common.cancel"));
        if !self.busy {
            cancel = cancel.on_press(Message::Cancel);
        }

        layout
            .push(
                widget::container(
                    widget::row::with_capacity(2)
                        .push(cancel)
                        .push(save)
                        .spacing(spacing.space_s)
                        .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .align_x(Alignment::End),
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
