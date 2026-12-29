//! Ceremony-managed credentials cannot be created or edited as ordinary drafts.
use zann_core::item_policy::ceremony_managed;

pub(crate) fn ensure_editable(type_id: &str) -> Result<(), crate::item_editor::DraftError> {
    if ceremony_managed(type_id) {
        return Err(crate::item_editor::DraftError::CeremonyManaged);
    }
    Ok(())
}
