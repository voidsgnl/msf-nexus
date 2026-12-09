//! MSF Nexus application backend.
//!
//! The backend is the only application-facing boundary to the RPC crate.
//! Framework credentials and RPC tokens must remain server-side.

pub mod api;
pub mod config;

use axum::Router;

pub fn router() -> Router {
    api::router()
}
