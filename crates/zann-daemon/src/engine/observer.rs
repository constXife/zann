//! Reserve at least half the daemon slots for ordinary bounded RPCs.
use crate::{channel::Channel, Result};
use std::sync::{Arc, Weak};
use zann_client::app::local::LoginInvalidation;

#[derive(Default)]
pub(crate) struct Observers(Vec<(String, Weak<LoginInvalidation>)>);

impl Observers {
    pub fn subscribe(
        &mut self,
        key: &str,
        stream: &Channel<'_>,
    ) -> Result<Option<Arc<LoginInvalidation>>> {
        self.0.retain(|(_, observer)| observer.strong_count() != 0);
        if self.0.len() >= crate::server::CONNECTION_LIMIT / 2 {
            return Ok(None);
        }
        let observer = stream.invalidator()?;
        self.0.push((key.into(), Arc::downgrade(&observer)));
        Ok(Some(observer))
    }

    pub fn revoke(&mut self, key: &str) {
        self.0.retain(|(owner, weak)| {
            let Some(observer) = weak.upgrade() else {
                return false;
            };
            if owner == key {
                observer();
                return false;
            }
            true
        });
    }
}
