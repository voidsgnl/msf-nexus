//! HTTP API composition.

mod engine;
mod health;

use axum::{Router, routing::get};
use tower_http::trace::TraceLayer;

use crate::state::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health::health))
        .route("/api/v1/engine/status", get(engine::status))
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}
