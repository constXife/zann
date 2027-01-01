//! Native icon picker. Only Use and Remove mutate the current item draft.
mod file;
use super::*;
use cosmic::dialog::file_chooser;
use std::time::{Duration, Instant};
use zann_client::app::local::{
    download_website_icons, IconError, SessionCancellationHandle, SessionOperation, WebsiteIcon,
};
use zann_core::ItemIcon;

#[derive(Clone)]
pub enum Action {
    Open,
    File,
    Address(String),
    Find,
    Pick(usize),
    Use,
    Remove,
    Finished(u64, Result<Vec<Choice>, String>),
}

#[derive(Clone)]
pub struct Choice {
    icon: ItemIcon,
    preview: widget::icon::Handle,
    size: String,
}

fn handle(icon: ItemIcon) -> widget::icon::Handle {
    crate::brand::rounded_raster(ItemIcon::SIDE, icon.into_rgba())
}
impl From<WebsiteIcon> for Choice {
    fn from(image: WebsiteIcon) -> Self {
        Self {
            preview: handle(image.icon.clone()),
            icon: image.icon,
            size: format!("{} × {}", image.width, image.height),
        }
    }
}
#[derive(Default)]
pub(super) struct Picker {
    pub open: bool,
    address: String,
    choices: Vec<Choice>,
    selected: usize,
    pending: Option<u64>,
    cancellation: Option<SessionCancellationHandle>,
    error: Option<String>,
}
impl Drop for Picker {
    fn drop(&mut self) {
        if let Some(handle) = self.cancellation.take() {
            handle.cancel()
        }
    }
}

async fn choose_file() -> Result<Vec<Choice>, String> {
    match file_chooser::open::Dialog::new()
        .title(t("create.iconFile"))
        .filter(
            file_chooser::FileFilter::new("PNG, JPEG, HEIC")
                .glob("*.[pP][nN][gG]")
                .glob("*.[jJ][pP][gG]")
                .glob("*.[jJ][pP][eE][gG]")
                .glob("*.[hH][eE][iI][cC]"),
        )
        .open_file()
        .await
    {
        Ok(response) => {
            let path = response
                .url()
                .to_file_path()
                .map_err(|_| t("create.iconReadFailed"))?;
            crate::backend::off_thread(move || file::read(&path).map(|i| vec![i.into()])).await
        }
        Err(file_chooser::Error::Cancelled) => Ok(vec![]),
        Err(e) => Err(e.to_string()),
    }
}
fn failure(e: IconError) -> String {
    t(match e {
        IconError::Address => "create.iconInvalid",
        IconError::Empty => "create.iconMissing",
        IconError::Timeout => "create.iconTimeout",
        _ => "create.iconUnavailable",
    })
}

impl State {
    pub(super) fn update_icon(&mut self, action: Action) -> Outcome {
        let picker = &mut self.icons;
        match action {
            Action::Open if !picker.open => {
                picker.open = true;
                picker.address = self.draft.icon_website().unwrap_or_default();
            }
            Action::Finished(id, result) if picker.pending == Some(id) => {
                picker.pending = None;
                picker.cancellation = None;
                match result {
                    Ok(icons) => {
                        picker.choices = icons;
                        picker.selected = 0;
                    }
                    Err(error) => picker.error = Some(error),
                }
            }
            _ if !picker.open || picker.pending.is_some() => {}
            Action::Address(address) => {
                picker.address = address;
                picker.error = None;
                picker.choices.clear();
            }
            Action::Find | Action::File => {
                let id = crate::backend::next_view_request();
                picker.pending = Some(id);
                picker.error = None;
                picker.choices.clear();
                let operation = if matches!(action, Action::Find) {
                    let (op, cancel) =
                        SessionOperation::new(Instant::now() + Duration::from_secs(15));
                    picker.cancellation = Some(cancel);
                    Some((picker.address.clone(), op))
                } else {
                    None
                };
                return Outcome::IconTask(cosmic::task::future(async move {
                    let result = match operation {
                        Some((address, op)) => download_website_icons(&address, op)
                            .await
                            .map(|icons| icons.into_iter().map(Choice::from).collect())
                            .map_err(failure),
                        None => choose_file().await,
                    };
                    Message::Icon(Action::Finished(id, result))
                }));
            }
            Action::Pick(i) if i < picker.choices.len() => picker.selected = i,
            Action::Remove | Action::Use => {
                let icon = if matches!(action, Action::Use) {
                    let Some(choice) = picker.choices.get(picker.selected) else {
                        return Outcome::None;
                    };
                    Some(choice.icon.clone())
                } else {
                    None
                };
                if icon != self.draft.custom_icon() {
                    self.draft.set_custom_icon(icon);
                    self.dirty = true;
                }
                self.icons = Picker::default();
            }
            _ => {}
        }
        Outcome::None
    }

    pub(super) fn icon_button(&self) -> Element<'_, Message> {
        let trimmed = self.name.trim();
        let letter_initial = (self.draft.type_id == "login" && trimmed.chars().count() > 1)
            .then(|| trimmed.chars().next().filter(|ch| ch.is_alphabetic()))
            .flatten()
            .map(|ch| ch.to_uppercase().collect::<String>());
        let preview: Element<'_, Message> = if let Some(custom) = self.draft.custom_icon() {
            handle(custom).icon().size(40).into()
        } else if let Some(initial) = letter_initial {
            widget::container(widget::text::title4(initial))
                .width(40)
                .height(40)
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .class(theme::Container::custom(crate::brand::surface))
                .into()
        } else {
            let name = match self.draft.type_id.as_str() {
                "login" => "dialog-password-symbolic",
                "note" => "text-x-generic-symbolic",
                "card" => "payment-card-symbolic",
                "identity" => "contact-new-symbolic",
                "api" => "network-server-symbolic",
                _ => "view-list-symbolic",
            };
            widget::container(widget::icon::from_name(name).size(22).icon())
                .width(40)
                .height(40)
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .class(theme::Container::custom(crate::brand::surface))
                .into()
        };
        let button = widget::button::custom(preview)
            .class(crate::brand::row(false))
            .padding(2)
            .on_press_maybe((!self.busy).then_some(Message::Icon(Action::Open)));
        crate::brand::tooltip(button, t("create.chooseIcon"))
    }

    pub(super) fn icons_view(&self) -> Element<'_, Message> {
        let p = &self.icons;
        let ready = p.pending.is_none();
        let action = |a| ready.then_some(Message::Icon(a));
        let mut body = widget::column::with_capacity(10)
            .spacing(12)
            .width(Length::Fill)
            .push(widget::text::title4(t("create.chooseIcon")))
            .push(
                widget::button::standard(t("create.iconFile")).on_press_maybe(action(Action::File)),
            )
            .push(widget::text::caption(t("create.iconLimits")));
        if self.draft.custom_icon().is_some() {
            body = body.push(
                widget::button::text(t("create.removeIcon"))
                    .class(crate::brand::danger())
                    .on_press_maybe(action(Action::Remove)),
            );
        }
        body = body
            .push(widget::divider::horizontal::default())
            .push(widget::text::heading(t("create.iconWebsite")))
            .push(widget::text::caption(t("create.iconPrivacy")))
            .push(
                widget::text_input::text_input(t("create.iconAddress"), &p.address)
                    .on_input(|v| Message::Icon(Action::Address(v))),
            )
            .push(
                widget::button::standard(t("create.iconFind")).on_press_maybe(action(Action::Find)),
            );
        if !ready {
            body = body.push(widget::progress_bar::indeterminate_circular().size(24.));
        }
        if let Some(err) = &p.error {
            body = body.push(widget::text::body(err.clone()));
        }
        for (i, c) in p.choices.iter().enumerate() {
            body = body.push(
                widget::button::custom(
                    widget::row::with_capacity(2)
                        .spacing(12)
                        .align_y(Alignment::Center)
                        .push(c.preview.clone().icon().size(48))
                        .push(widget::text::body(c.size.clone())),
                )
                .class(crate::brand::row(p.selected == i))
                .padding(8)
                .width(Length::Fill)
                .on_press(Message::Icon(Action::Pick(i))),
            );
        }
        widget::column::with_capacity(2)
            .spacing(12)
            .push(widget::scrollable(body).height(Length::Fill))
            .push(
                widget::row::with_capacity(2)
                    .spacing(12)
                    .push(widget::button::standard(t("common.cancel")).on_press(Message::Cancel))
                    .push(
                        widget::button::suggested(t("create.iconUse")).on_press_maybe(
                            (!p.choices.is_empty()).then_some(Message::Icon(Action::Use)),
                        ),
                    ),
            )
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selection_needs_explicit_use_and_a_late_result_cannot_edit_a_new_picker() {
        let mut editor = State::create("login").unwrap();
        editor.update(Message::Icon(Action::Open));
        assert!(!editor.can_submit());
        let _ = editor.view();
        let candidate = zann_client::app::local::item_icon_thumbnail(image::RgbaImage::from_pixel(
            32,
            32,
            image::Rgba([10, 20, 30, 255]),
        ))
        .unwrap();
        let preview = Choice::from(candidate);
        let Outcome::IconTask(task) = editor.update(Message::Icon(Action::Find)) else {
            panic!("expected icon task")
        };
        let old = editor.icons.pending.unwrap();
        editor.update(Message::Cancel);
        drop(task);
        editor.update(Message::Icon(Action::Open));
        editor.update(Message::Icon(Action::Finished(
            old,
            Ok(vec![preview.clone()]),
        )));
        assert!(editor.icons.choices.is_empty());
        editor.icons.pending = Some(17);
        editor.update(Message::Icon(Action::Finished(
            17,
            Ok(vec![preview.clone()]),
        )));
        assert!(editor.draft.custom_icon().is_none());
        assert!(!editor.dirty);
        editor.update(Message::Icon(Action::Use));
        assert_eq!(editor.draft.custom_icon(), Some(preview.icon));
        assert!(editor.dirty);
        editor.update(Message::Icon(Action::Open));
        editor.update(Message::Icon(Action::Remove));
        assert!(editor.draft.custom_icon().is_none());
    }
}
