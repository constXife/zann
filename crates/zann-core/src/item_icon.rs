//! A user-selected icon belongs to the encrypted item and its revisions.
//! Only fixed, unassociated sRGB RGBA8 pixels cross the vault boundary.
use crate::EncryptedPayload;
use data_encoding::BASE64;
use zeroize::{Zeroize, ZeroizeOnDrop};

const KEY: &str = "zann.itemIcon.rgba96";

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ItemIcon(Vec<u8>);

impl std::fmt::Debug for ItemIcon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemIcon(<redacted>)")
    }
}

impl ItemIcon {
    pub const SIDE: u32 = 96;
    const BYTES: usize = (Self::SIDE * Self::SIDE * 4) as usize;

    pub fn from_rgba(pixels: Vec<u8>) -> Option<Self> {
        (pixels.len() == Self::BYTES).then_some(Self(pixels))
    }

    pub fn into_rgba(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }

    pub fn from_payload(payload: &EncryptedPayload) -> Option<Self> {
        let value = payload.extra.as_ref()?.get(KEY)?;
        if value.len() != BASE64.encode_len(Self::BYTES) {
            return None;
        }
        Self::from_rgba(BASE64.decode(value.as_bytes()).ok()?)
    }

    pub fn replace(payload: &mut EncryptedPayload, icon: Option<Self>) {
        if let Some(icon) = icon {
            let extra = payload.extra.get_or_insert_with(Default::default);
            extra
                .insert(KEY.to_owned(), BASE64.encode(&icon.0))
                .zeroize();
        } else if let Some(extra) = &mut payload.extra {
            extra.remove(KEY).zeroize();
            if extra.is_empty() {
                payload.extra = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacing_and_removing_preserves_other_encrypted_metadata() {
        let mut payload = EncryptedPayload::new("login");
        payload.extra = Some([("other".into(), "keep".into())].into());
        let original = payload.clone();
        for fill in [12, 211] {
            let icon = ItemIcon::from_rgba(vec![fill; ItemIcon::BYTES]).expect("valid icon");
            ItemIcon::replace(&mut payload, Some(icon.clone()));
            assert_eq!(ItemIcon::from_payload(&payload), Some(icon));
        }
        ItemIcon::replace(&mut payload, None);
        assert_eq!(payload, original);
    }

    #[test]
    fn invalid_pixels_are_never_projected() {
        assert!(ItemIcon::from_rgba(vec![0; ItemIcon::BYTES - 1]).is_none());
        let mut payload = EncryptedPayload::new("login");
        for value in [
            BASE64.encode(&vec![0; ItemIcon::BYTES + 1]),
            BASE64.encode(&vec![0; ItemIcon::BYTES - 1]),
            "?".repeat(BASE64.encode_len(ItemIcon::BYTES)),
        ] {
            payload.extra = Some([(KEY.into(), value)].into());
            assert!(ItemIcon::from_payload(&payload).is_none());
        }
    }
}
