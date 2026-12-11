//! HTTP API composition.

mod auth;
mod console;
mod copilot;
mod domain;
mod engine;
mod health;
mod listeners;
mod loot;
mod modules;
mod operations;
mod pivots;
mod recon;
mod safe_mode;
pub mod tasks;
mod workspaces;

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderValue, header},
    middleware::{self, Next},
    response::Response,
    routing::{delete, get, post},
};
use tower_http::trace::TraceLayer;

use crate::state::AppState;

async fn prevent_auth_response_caching(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
    );
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

pub fn router(state: AppState) -> Router {
    let auth_routes = Router::new()
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/session", get(auth::session))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/sessions/revoke", post(auth::revoke_sessions))
        .route("/api/v1/auth/session/rotate", post(auth::rotate_session))
        .layer(middleware::from_fn(prevent_auth_response_caching));

    Router::new()
        .route("/healthz", get(health::health))
        .route("/ws/console", get(console::socket))
        .route("/ws/tasks/stream", get(tasks::stream))
        .route("/metrics", get(health::metrics))
        .route("/api/v1/copilot/status", get(copilot::status))
        .route("/api/v1/copilot/analyze", post(copilot::analyze))
        .route("/api/v1/modules/{module_type}", get(modules::catalog))
        .route("/api/v1/modules/info", post(modules::info))
        .route("/api/v1/modules/options", post(modules::options))
        .route("/api/v1/modules/check", post(modules::check))
        .route("/api/v1/modules/execute", post(modules::execute))
        .route("/api/v1/modules/results", post(modules::results))
        .route("/api/v1/modules/ack", post(modules::ack))
        .route(
            "/api/v1/modules/compatible-payloads",
            post(modules::compatible_payloads),
        )
        .route("/api/v1/engine/status", get(engine::status))
        .route("/api/v1/engine/service", get(engine::service_status))
        .route("/api/v1/engine/service/start", post(engine::service_start))
        .route("/api/v1/engine/service/stop", post(engine::service_stop))
        .route("/api/v1/engine/connection", get(engine::connection_info))
        .route("/api/v1/engine/test", post(engine::test_connection))
        .route("/api/v1/engine/connect", post(engine::connect))
        .route("/api/v1/engine/disconnect", post(engine::disconnect))
        .route("/api/v1/recon/validate-scope", post(recon::validate))
        .route("/api/v1/recon/preview", post(recon::preview))
        .route("/api/v1/recon/execute", post(recon::execute))
        .route(
            "/api/v1/workspaces/{workspace_id}/recon/tasks",
            get(recon::tasks),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/recon/hosts",
            get(recon::hosts),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/recon/match-modules",
            get(recon::match_modules),
        )
        .route(
            "/api/v1/safemode",
            get(safe_mode::get).post(safe_mode::update),
        )
        .route("/api/v1/engine/reconnect", post(engine::reconnect))
        .route("/api/v1/engine/sessions", get(engine::sessions))
        .route("/api/v1/engine/credentials", get(engine::credentials))
        .route("/api/v1/engine/loot", get(engine::loot))
        .route(
            "/api/v1/engine/sessions/{session_id}/read",
            get(engine::session_read),
        )
        .route(
            "/api/v1/engine/sessions/{session_id}/write",
            post(engine::session_write),
        )
        .route("/api/v1/engine/jobs", get(engine::jobs))
        .route("/api/v1/engine/jobs/{job_id}", get(engine::job_info))
        .route(
            "/api/v1/workspaces/{workspace_id}/engine/jobs/{job_id}/stop",
            post(engine::stop_job),
        )
        .route("/api/v1/workspaces/{workspace_id}/tasks", get(tasks::list))
        .route(
            "/api/v1/workspaces/{workspace_id}/tasks/schedule",
            post(tasks::schedule),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/tasks/controls",
            post(tasks::controls),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/tasks/settings",
            get(tasks::settings_get).post(tasks::settings_save),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/tasks/{task_id}/action",
            post(tasks::action),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/tasks/triggers",
            get(tasks::triggers_get).post(tasks::triggers_save),
        )
        .route("/api/v1/engine/hosts", get(engine::hosts))
        .route("/api/v1/engine/inventory", get(engine::inventory))
        .route(
            "/api/v1/workspaces/{workspace_id}/sessions/{session_id}/stop",
            post(engine::stop_session),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/operations",
            get(operations::list).post(operations::create),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/operations/{operation_id}",
            get(operations::get),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/operations/{operation_id}/dispatch",
            post(operations::dispatch),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/operations/{operation_id}/cancel",
            post(operations::cancel),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/operations/reconcile",
            post(operations::reconcile),
        )
        .route(
            "/api/v1/workspaces",
            get(workspaces::list).post(workspaces::create),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/select",
            post(workspaces::select),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}",
            delete(workspaces::delete),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/loot",
            get(loot::list).post(loot::create),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/loot/upload",
            post(loot::upload),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/loot/{loot_id}",
            get(loot::download),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/listeners",
            get(listeners::list).post(listeners::create),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/listeners/{listener_id}/start",
            post(listeners::start),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/listeners/{listener_id}/stop",
            post(listeners::stop),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/payloads/generate",
            post(listeners::generate),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/pivots",
            get(pivots::list).post(pivots::create),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/pivots/flush",
            post(pivots::flush),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/pivots/{pivot_id}",
            delete(pivots::remove),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/pivots/{pivot_id}/activate",
            post(pivots::activate),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/pivots/{pivot_id}/test",
            post(pivots::test_route),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/findings",
            get(domain::list_findings),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/findings/{finding_id}",
            post(domain::update_finding),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/notifications",
            get(domain::list_notifications),
        )
        .route(
            "/api/v1/workspaces/{workspace_id}/notifications/read",
            post(domain::mark_notifications_read),
        )
        .route(
            "/api/v1/preferences",
            get(domain::preferences).post(domain::update_preferences),
        )
        .merge(auth_routes)
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}
