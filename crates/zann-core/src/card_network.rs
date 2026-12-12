//! The payment network a card's owner chooses for it. It is stored as a
//! plain field in the encrypted payload, so lists can show its mark without
//! reading the card number.

use crate::{EncryptedPayload, FieldFormat};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardNetwork {
    Visa,
    Mastercard,
}

impl CardNetwork {
    /// Every network a card can be marked with, in the order pickers list them.
    pub const ALL: [Self; 2] = [Self::Visa, Self::Mastercard];

    /// The value stored in the payload field.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Visa => "visa",
            Self::Mastercard => "mastercard",
        }
    }

    /// The network's own name, the same in every language.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Visa => "Visa",
            Self::Mastercard => "Mastercard",
        }
    }

    /// The network a stored value names; `None` for an empty or unknown value.
    #[must_use]
    pub fn from_stored(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|network| network.as_str() == value.trim())
    }
}

/// The network chosen for an item of `type_id`: the value of its
/// `card_network` field, when the registry gives the type one.
#[must_use]
pub fn item_card_network(type_id: &str, payload: &EncryptedPayload) -> Option<CardNetwork> {
    let definition = crate::item_types().get(type_id)?;
    let field = definition
        .fields
        .iter()
        .find(|field| field.format == Some(FieldFormat::CardNetwork))?;
    payload
        .fields
        .get(field.key.as_str())
        .and_then(|value| CardNetwork::from_stored(&value.value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FieldKind, FieldValue};

    fn card(network: &str) -> EncryptedPayload {
        let mut payload = EncryptedPayload::new("card");
        payload.fields.insert(
            "network".into(),
            FieldValue {
                kind: FieldKind::Text,
                value: network.into(),
                meta: None,
            },
        );
        payload
    }

    #[test]
    fn stored_values_round_trip() {
        for network in CardNetwork::ALL {
            assert_eq!(CardNetwork::from_stored(network.as_str()), Some(network));
        }
        assert_eq!(CardNetwork::from_stored(""), None);
        assert_eq!(CardNetwork::from_stored("amex"), None);
    }

    #[test]
    fn a_card_shows_the_network_its_owner_chose() {
        assert_eq!(
            item_card_network("card", &card("mastercard")),
            Some(CardNetwork::Mastercard)
        );
        assert_eq!(item_card_network("card", &card("")), None);
        assert_eq!(item_card_network("login", &card("visa")), None);
    }
}
