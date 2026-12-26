use axum::Router;

macro_rules! query {
    ($sql:expr $(, $arg:expr)* $(,)?) => {{
        #[allow(unused_mut)]
        let mut q = sqlx_core::query::query::<sqlx_postgres::Postgres>($sql);
        $(q = q.bind($arg);)*
        q
    }};
}

macro_rules! query_as {
    ($ty:ty, $sql:expr $(, $arg:expr)* $(,)?) => {{
        #[allow(unused_mut)]
        let mut q = sqlx_core::query::query::<sqlx_postgres::Postgres>($sql);
        $(q = q.bind($arg);)*
        q.try_map(|row| <$ty as zann_db::domain_row::FromDbRow<_>>::from_db_row(&row))
    }};
}

pub(crate) mod handlers;
pub(crate) mod helpers;
mod site_icons;
pub(crate) mod types;

#[cfg(test)]
mod tests;

const ITEM_HISTORY_LIMIT: i64 = 5;

pub fn router() -> Router<crate::app::AppState> {
    Router::new()
        .route("/v1/sync/pull", axum::routing::post(handlers::sync_pull))
        .route("/v1/sync/push", axum::routing::post(handlers::sync_push))
        .route(
            "/v1/sync/shared/pull",
            axum::routing::post(handlers::sync_shared_pull),
        )
        .route(
            "/v1/sync/shared/push",
            axum::routing::post(handlers::sync_shared_push),
        )
        .merge(
            Router::new()
                .route(
                    "/v1/sync/site-icons",
                    axum::routing::post(site_icons::exchange),
                )
                .layer(axum::extract::DefaultBodyLimit::max(
                    zann_core::api::site_icons::MAX_BODY_BYTES,
                )),
        )
}
