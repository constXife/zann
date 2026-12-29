//! Pure origin matching and fill admission. No network, storage, session or UI.
//! Callers must supply URLs obtained from the browser/OS, never page messages.
mod data;
mod error;
mod matcher;
mod origin;
mod policy;
mod rp_id;
mod rules;
mod websites;

pub use error::AutofillError;
pub use matcher::{LoginIndex, LoginMatcher, LoginSites, MatchQuality};
pub use origin::SiteUrl;
pub use policy::{
    authorize_credential_context, authorize_fill, validate_frame_context, FillContext, FillDenied,
    UserGesture,
};
pub use rp_id::{CrossOriginPermission, RpId};
pub use rules::{check_regex_budget, MatchMode, MatchRules};
pub use websites::{link_origin, login_websites, Website};
pub use zann_core::item_policy::{website_field, website_keys, WebsiteField, MATCH_RULES_KEY};
