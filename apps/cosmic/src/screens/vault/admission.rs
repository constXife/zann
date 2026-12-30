//! Admission shared by native workspace controls.
use super::*;
impl State {
    pub fn can_focus_search(&self) -> bool {
        !self.trash.active()
            && !self.switching_context
            && self.editor.is_none()
            && self.history.is_none()
    }
    pub fn can_create(&self) -> bool {
        self.can_focus_search()
            && self.selected_vault_id.is_some()
            && !self.busy
            && !self.searching
            && !self.in_trash()
    }
    pub fn can_save(&self) -> bool {
        self.editor.as_ref().is_some_and(editor::State::can_submit)
    }

    pub fn can_copy_field(&self, target: detail::CopyTarget) -> bool {
        self.can_focus_search()
            && !self.searching
            && self.results.cursor.is_none()
            && self.detail_ready()
            && self
                .detail
                .as_ref()
                .is_some_and(|card| card.has_target(target))
    }

    pub fn can_edit(&self) -> bool {
        self.can_focus_search()
            && !self.in_trash()
            && !self.busy
            && !self.searching
            && self.detail_ready()
    }
}
