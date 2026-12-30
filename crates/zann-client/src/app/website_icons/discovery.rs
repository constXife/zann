use super::transport::resource;
use html5gum::{DefaultEmitter, Token, Tokenizer};
use url::Url;

const MAX_LINKS: usize = 64;
const DOWNLOADS: usize = 8;

#[derive(Default)]
pub(super) struct Links {
    pub manifest: Option<Url>,
    icons: Vec<(u32, Url)>,
}

impl Links {
    pub fn page(page: &Url, html: &[u8]) -> Self {
        let mut links = Self::default();
        let mut base = None;
        let mut emitter = DefaultEmitter::default();
        emitter.naively_switch_states(true);
        for token in Tokenizer::new_with_emitter(html, emitter).flatten() {
            let tag = match token {
                Token::StartTag(tag) if tag.name.as_slice() == b"body" => break,
                Token::EndTag(tag) if tag.name.as_slice() == b"head" => break,
                Token::StartTag(tag) => tag,
                _ => continue,
            };
            let attr = |name: &[u8]| {
                tag.attributes
                    .get(name)
                    .and_then(|v| std::str::from_utf8(v.as_slice()).ok())
            };
            let Some(href) = attr(b"href") else { continue };
            if tag.name.as_slice() == b"base" && base.is_none() {
                base = resource(page, href);
                continue;
            }
            if tag.name.as_slice() != b"link" {
                continue;
            }
            let Some(rel) = attr(b"rel") else { continue };
            let Some(url) = resource(base.as_ref().unwrap_or(page), href) else {
                continue;
            };
            for name in rel.split_ascii_whitespace() {
                match name.to_ascii_lowercase().as_str() {
                    "manifest" if links.manifest.is_none() => links.manifest = Some(url),
                    "icon" | "apple-touch-icon" | "apple-touch-icon-precomposed" => {
                        links.add(url, attr(b"sizes"))
                    }
                    _ => continue,
                }
                break;
            }
        }
        links
    }

    pub fn include_manifest(&mut self, base: &Url, body: &[u8]) {
        let Ok(data) = serde_json::from_slice::<serde_json::Value>(body) else {
            return;
        };
        let Some(icons) = data.get("icons").and_then(|v| v.as_array()) else {
            return;
        };
        for icon in icons.iter().take(MAX_LINKS) {
            let Some(src) = icon.get("src").and_then(|v| v.as_str()) else {
                continue;
            };
            if let Some(url) = resource(base, src) {
                self.add(url, icon.get("sizes").and_then(|v| v.as_str()));
            }
        }
    }

    fn add(&mut self, url: Url, sizes: Option<&str>) {
        // Hints determine request priority only. Ranking uses decoded dimensions.
        let size = sizes
            .into_iter()
            .flat_map(str::split_ascii_whitespace)
            .filter_map(|s| {
                let (w, h) = s.split_once(['x', 'X'])?;
                Some(w.parse::<u32>().ok()?.min(h.parse().ok()?))
            })
            .max()
            .unwrap_or(0);
        if let Some((hint, _)) = self.icons.iter_mut().find(|(_, u)| *u == url) {
            *hint = size.max(*hint);
        } else if self.icons.len() < MAX_LINKS {
            self.icons.push((size, url));
        }
    }

    pub fn candidates(mut self, root: &Url) -> Vec<Url> {
        self.add(root.join("/favicon.ico").expect("HTTPS base"), None);
        self.icons.sort_by_key(|(size, _)| std::cmp::Reverse(*size));
        // Reserve space for unsized artwork even on sites listing every mobile size.
        let mut urls = Vec::new();
        for (_, url) in self.icons.iter().filter(|(size, _)| *size == 0).take(2) {
            urls.push(url.clone());
        }
        for (_, url) in self.icons {
            if urls.len() == DOWNLOADS {
                break;
            }
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
        urls
    }
}
