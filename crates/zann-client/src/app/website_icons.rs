//! Explicit, unauthenticated icon import. No vault, session credentials or
//! browser profile are available to this operation.
mod discovery;
mod raster;
pub use raster::thumbnail;
mod transport;

use super::SessionOperation;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use zann_core::ItemIcon;

pub struct WebsiteIcon {
    pub icon: ItemIcon,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum IconError {
    #[error("expected a public HTTPS origin")]
    Address,
    #[error("website name resolution failed")]
    Dns(#[source] std::io::Error),
    #[error("website request failed")]
    Request(#[source] reqwest::Error),
    #[error("website returned HTTP {0}")]
    Status(reqwest::StatusCode),
    #[error("resource too large")]
    TooLarge,
    #[error("no usable icons")]
    Empty,
    #[error("website icon deadline exceeded")]
    Timeout,
    #[error("website icon lookup cancelled")]
    Cancelled,
    #[error("website icon task failed")]
    Task(#[source] tokio::task::JoinError),
}

impl IconError {
    fn http(error: reqwest::Error) -> Self {
        Self::Request(error.without_url())
    }
}

pub async fn download(
    input: &str,
    operation: SessionOperation,
) -> Result<Vec<WebsiteIcon>, IconError> {
    let deadline = operation
        .deadline()
        .min(Instant::now() + Duration::from_secs(15));
    tokio::select! {
        biased;
        _ = operation.cancelled() => Err(IconError::Cancelled),
        _ = tokio::time::sleep_until(deadline.into()) => Err(IconError::Timeout),
        result = lookup(input) => result,
    }
}

async fn lookup(input: &str) -> Result<Vec<WebsiteIcon>, IconError> {
    let root = transport::root(input)?;
    let client = transport::client(&root).await?;
    let (page, html) = transport::get(&client, root.clone(), 512 * 1024, true).await?;
    let mut links = discovery::Links::page(&page, &html);
    if let Some(manifest) = links.manifest.take() {
        if let Ok((base, bytes)) = transport::get(&client, manifest, 128 * 1024, false).await {
            links.include_manifest(&base, &bytes);
        }
    }
    let mut requests = JoinSet::new();
    for (index, url) in links.candidates(&root).into_iter().enumerate() {
        let client = client.clone();
        requests.spawn(async move {
            (
                index,
                transport::get(&client, url, 1024 * 1024, false).await,
            )
        });
    }
    let mut icons = Vec::new();
    while let Some(result) = requests.join_next().await {
        let (index, response) = result.map_err(IconError::Task)?;
        // Independent candidates may be broken, mislabeled or unsupported.
        let Ok((_, bytes)) = response else { continue };
        // Decode one at a time off the runtime thread so other downloads,
        // the deadline and cancellation keep making progress.
        let decoded = tokio::task::spawn_blocking(move || raster::decode(&bytes))
            .await
            .map_err(IconError::Task)?;
        if let Some(icon) = decoded {
            icons.push((index, icon));
        }
    }
    let ranked = raster::rank(icons);
    if ranked.is_empty() {
        return Err(IconError::Empty);
    }
    Ok(ranked)
}

#[cfg(test)]
mod tests;
