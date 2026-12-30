//! Isolated, origin-pinned HTTPS for a single explicit icon lookup.
use super::IconError;
use reqwest::{redirect, Client};
use std::{net::IpAddr, time::Duration};
use url::Url;
use zann_autofill::SiteUrl;

pub(super) fn root(input: &str) -> Result<Url, IconError> {
    let site = SiteUrl::parse(input.trim()).map_err(|_| IconError::Address)?;
    let url = Url::parse(&site.origin_url()).map_err(|_| IconError::Address)?;
    let host = url.domain().ok_or(IconError::Address)?;
    if url.scheme() != "https"
        || url.port().is_some()
        || site.registrable_domain().is_none()
        || ["localhost", "local", "internal", "home.arpa", "onion"]
            .iter()
            .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
    {
        return Err(IconError::Address);
    }
    Ok(url)
}

pub(super) fn resource(base: &Url, reference: &str) -> Option<Url> {
    let reference = reference.trim();
    if reference.is_empty() || reference.len() > 4096 || reference.starts_with('#') {
        return None;
    }
    let mut url = base.join(reference).ok()?;
    url.set_fragment(None);
    allowed(base, &url).then_some(url)
}

fn allowed(base: &Url, url: &Url) -> bool {
    url.scheme() == "https"
        && url.origin() == base.origin()
        && url.username().is_empty()
        && url.password().is_none()
        && url.as_str().len() <= 4096
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !matches!(
            v4.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            matches!(a, 0x2000..=0x3fff)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}

pub(super) async fn client(root: &Url) -> Result<Client, IconError> {
    let host = root.domain().ok_or(IconError::Address)?;
    // Absolute DNS name avoids the machine's search domains. Pin the entire
    // transfer to validated addresses, keeping the original name for TLS.
    let addresses: Vec<_> = tokio::net::lookup_host((format!("{host}.").as_str(), 443))
        .await
        .map_err(IconError::Dns)?
        .take(16)
        .collect();
    if addresses.is_empty() || addresses.iter().any(|a| !public(a.ip())) {
        return Err(IconError::Address);
    }
    let origin = root.clone();
    crate::http::client_builder()
        .https_only(true)
        .no_proxy()
        .referer(false)
        .no_gzip()
        .no_deflate()
        .no_brotli()
        .no_zstd()
        .resolve_to_addrs(host, &addresses)
        .redirect(redirect::Policy::custom(move |next| {
            if next.previous().len() <= 2 && allowed(&origin, next.url()) {
                next.follow()
            } else {
                next.stop()
            }
        }))
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(IconError::http)
}

pub(super) async fn get(
    client: &Client,
    url: Url,
    limit: usize,
    head: bool,
) -> Result<(Url, Vec<u8>), IconError> {
    let mut response = client.get(url).send().await.map_err(IconError::http)?;
    if !response.status().is_success() {
        return Err(IconError::Status(response.status()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(IconError::http)? {
        let remaining = limit - bytes.len();
        if !head && chunk.len() > remaining {
            return Err(IconError::TooLarge);
        }
        bytes.extend_from_slice(&chunk[..remaining.min(chunk.len())]);
        if head && bytes.len() == limit {
            break;
        }
    }
    Ok((response.url().clone(), bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_only_and_same_origin_resources() {
        let base = root("https://example.com/private?q=hidden#token").unwrap();
        assert_eq!(base.as_str(), "https://example.com/");
        for input in [
            "file:///a",
            "http://example.com",
            "https://example.com:444",
            "https://name@example.com",
            "https://127.1",
            "https://abc.local",
            "https://localhost",
        ] {
            assert!(root(input).is_err());
        }
        for link in [
            "//other.example.org/a",
            "http://example.com/a",
            "data:,abc",
            "blob:https://example.com/id",
            "https://user:pass@example.com/",
            "https://example.com:444/a",
            "file:///tmp/a",
        ] {
            assert!(resource(&base, link).is_none());
        }
    }

    #[test]
    fn rejects_private_special_and_embedded_addresses() {
        for value in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "10.0.2.2",
            "172.16.1.2",
            "192.168.1.1",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "2002:7f00:1::",
        ] {
            assert!(!public(value.parse().unwrap()));
        }
        assert!(public("1.1.1.1".parse().unwrap()));
        assert!(public("2606:4700:4700::1111".parse().unwrap()));
    }
}
