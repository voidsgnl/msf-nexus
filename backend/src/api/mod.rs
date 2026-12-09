//! HTTP API composition.

mod auth;
mod engine;
mod health;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{get, post},
};
use tower_http::trace::TraceLayer;

use crate::state::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health::health))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/session", get(auth::session))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/engine/status", get(engine::status))
        .route("/api/v1/engine/reconnect", post(engine::reconnect))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}
