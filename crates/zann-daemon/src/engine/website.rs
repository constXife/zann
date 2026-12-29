//! Exactly one review per Noise channel. The next signed request consumes it.
use std::time::{Duration, Instant};
use zann_client::app::local::{BrowserContext, BrowserScope, LinkTarget, LinkTargets};
use zann_client::browser_ipc::{LinkChoice, Reply};

pub(crate) struct WebsiteReview {
    public: String,
    context: BrowserContext,
    scope: BrowserScope,
    choices: Vec<(String, LinkTarget)>,
    expires: Instant,
}

impl WebsiteReview {
    pub(super) fn new(
        public: &str,
        context: BrowserContext,
        targets: LinkTargets,
    ) -> (Self, Reply) {
        let mut choices = Vec::new();
        let mut rows = Vec::new();
        for target in targets.choices {
            let ticket = hex::encode(zann_crypto::ipc_signatures::random_nonce());
            rows.push(LinkChoice {
                path: target.path.clone(),
                ticket: ticket.clone(),
            });
            choices.push((ticket, target));
        }
        (
            Self {
                public: public.into(),
                context,
                scope: targets.scope,
                choices,
                expires: Instant::now() + Duration::from_secs(30),
            },
            Reply::LinkChoices {
                origin: targets.origin,
                choices: rows,
                more: targets.more,
            },
        )
    }

    pub(super) fn select(
        self,
        public: &str,
        context: &BrowserContext,
        ticket: &str,
    ) -> Option<(BrowserScope, LinkTarget)> {
        if self.public != public || &self.context != context || self.expires <= Instant::now() {
            return None;
        }
        self.choices
            .into_iter()
            .find(|(value, _)| value == ticket)
            .map(|(_, target)| (self.scope, target))
    }
}
