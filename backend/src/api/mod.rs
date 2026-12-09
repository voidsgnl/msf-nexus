//! HTTP API composition.

mod health;

use axum::{Router, routing::get};
use tower_http::trace::TraceLayer;

pub fn router() -> Router {
    Router::new()
        .route("/healthz", get(health::health))
        .layer(TraceLayer::new_for_http())
}
