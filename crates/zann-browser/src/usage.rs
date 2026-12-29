//! Thin browser-local storage projection of shared ranking/retention policy.
use wasm_bindgen::prelude::*;
use zann_client::browser_ipc::{BrowserScope, BrowserUsage};

#[wasm_bindgen]
pub struct NativeBrowserUsage(pub(crate) BrowserUsage);
#[wasm_bindgen]
impl NativeBrowserUsage {
    #[wasm_bindgen(constructor)]
    pub fn new(snapshot: &str) -> Result<Self, JsError> {
        Ok(Self(BrowserUsage::from_json(snapshot)?))
    }
    pub fn record_success(&mut self, server: &str, scope: &str, item: &str) -> Result<(), JsError> {
        let scope: BrowserScope = serde_json::from_str(scope)?;
        Ok(self.0.record_success(server, &scope, item)?)
    }
    pub fn snapshot(&self) -> Result<String, JsError> {
        Ok(self.0.to_json()?)
    }
}
