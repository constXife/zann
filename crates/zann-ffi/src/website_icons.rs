//! Single-call projection. Only normalized pixels and dimensions reach the picker.
use crate::SessionOperationFfi;
use std::sync::Arc;
use zann_client::app::website_icons::{download, IconError};

#[derive(uniffi::Record)]
pub struct WebsiteIconFfi {
    pub pixels: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum WebsiteIconError {
    #[error("invalid website address")]
    InvalidAddress,
    #[error("no usable image")]
    NoIcon,
    #[error("website unavailable")]
    Unavailable,
    #[error("website icon timeout")]
    Timeout,
    #[error("cancelled")]
    Cancelled,
}

#[uniffi::export]
pub fn download_website_icons(
    address: String,
    operation: Arc<SessionOperationFfi>,
) -> Result<Vec<WebsiteIconFfi>, WebsiteIconError> {
    let op = operation.take().map_err(|_| WebsiteIconError::Cancelled)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| WebsiteIconError::Unavailable)?;
    let result = runtime.block_on(download(&address, op));
    // A cancelled system resolver call must not keep the picker waiting.
    runtime.shutdown_background();
    result
        .map(|icons| {
            icons
                .into_iter()
                .map(|item| WebsiteIconFfi {
                    pixels: item.icon.into_rgba(),
                    width: item.width,
                    height: item.height,
                })
                .collect()
        })
        .map_err(|cause| match cause {
            IconError::Address => WebsiteIconError::InvalidAddress,
            IconError::Empty => WebsiteIconError::NoIcon,
            IconError::Timeout => WebsiteIconError::Timeout,
            IconError::Cancelled => WebsiteIconError::Cancelled,
            _ => WebsiteIconError::Unavailable,
        })
}
