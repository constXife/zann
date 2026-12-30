//! Only the visible vault subscribes to navigation keys. Text input owns Enter.
use super::*;

impl State {
    pub fn reset_input(&mut self) {
        self.held = false;
        if let Some(detail) = &mut self.detail {
            detail.hide_revealed();
        }
        if let Some(history) = &mut self.history {
            history.hide_revealed();
        }
        self.modifiers = keyboard::Modifiers::empty();
    }

    pub(super) fn open_website(&self, card: Option<&Detail>, index: usize) -> Outcome {
        let Some(url) = card
            .and_then(|d| d.fields.get(index))
            .and_then(|f| f.website_url.clone())
        else {
            return Outcome::None;
        };
        let id = self.selection.request;
        Outcome::Task(cosmic::task::future(async move {
            // Keep the URL out of child process arguments and diagnostics.
            let Ok(uri) = url::Url::parse(&url) else {
                return Message::WebsiteFailed(id);
            };
            match ashpd::desktop::open_uri::OpenFileRequest::default()
                .send_uri(&uri)
                .await
                .and_then(|r| r.response())
            {
                Ok(()) | Err(ashpd::Error::Response(ashpd::desktop::ResponseError::Cancelled)) => {
                    Message::Tick
                }
                Err(_) => Message::WebsiteFailed(id),
            }
        }))
    }

    pub(super) fn input_subscription(&self) -> Subscription<Message> {
        event::listen_with(|event, _, _| {
            use keyboard::key::Named;
            match &event {
                Event::Keyboard(keyboard::Event::KeyPressed {
                    physical_key,
                    modifiers,
                    repeat: false,
                    ..
                }) if modifiers.command()
                    && !modifiers.shift()
                    && !modifiers.alt()
                    && matches!(
                        physical_key,
                        keyboard::key::Physical::Code(keyboard::key::Code::KeyA)
                    ) =>
                {
                    return Some(Message::SelectAllShortcut)
                }
                Event::Keyboard(keyboard::Event::KeyPressed {
                    key: keyboard::Key::Named(Named::Delete),
                    modifiers,
                    repeat: false,
                    ..
                }) if !modifiers.command()
                    && !modifiers.shift()
                    && !modifiers.alt()
                    && !modifiers.logo() =>
                {
                    return Some(Message::MoveShortcut)
                }
                Event::Keyboard(keyboard::Event::ModifiersChanged(m)) => {
                    return Some(Message::Modifiers(*m))
                }
                Event::Keyboard(keyboard::Event::KeyReleased {
                    key: keyboard::Key::Named(Named::F8),
                    ..
                }) => return Some(Message::RevealHeld(false)),
                _ => {}
            }
            let Event::Keyboard(keyboard::Event::KeyPressed {
                key: keyboard::Key::Named(key),
                modifiers,
                repeat,
                ..
            }) = event
            else {
                return None;
            };
            if modifiers.control() || modifiers.alt() || modifiers.shift() || modifiers.logo() {
                return None;
            }
            match key {
                Named::F8 if !repeat => Some(Message::RevealHeld(true)),
                Named::Escape if !repeat => Some(Message::Escape),
                Named::ArrowUp => Some(Message::MoveResult(false)),
                Named::ArrowDown => Some(Message::MoveResult(true)),
                _ => None,
            }
        })
    }
}
