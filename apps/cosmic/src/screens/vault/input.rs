//! Only the visible vault subscribes to navigation keys. Text input owns Enter.
use super::*;

impl State {
    pub(super) fn input_subscription(&self) -> Subscription<Message> {
        event::listen_with(|event, _, _| {
            use keyboard::key::Named;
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
                Named::Escape if !repeat => Some(Message::Escape),
                Named::ArrowUp => Some(Message::MoveResult(false)),
                Named::ArrowDown => Some(Message::MoveResult(true)),
                _ => None,
            }
        })
    }
}
