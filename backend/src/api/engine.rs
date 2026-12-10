//! Framework engine status and explicit RPC session recovery endpoints.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    auth::session_cookie,
    state::{AppState, EngineMode},
};

#[derive(Debug, Serialize)]
pub struct EngineStatusResponse {
    service: &'static str,
    status: &'static str,
    version: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct EngineInventoryResponse {
    inventory: &'static str,
    items: Value,
}

fn status_response(status: &'static str, version: Option<Value>) -> EngineStatusResponse {
    EngineStatusResponse {
        service: "metasploit-framework",
        status,
        version,
    }
}

fn operator_session(
    state: &AppState,
    headers: &HeaderMap,
    require_csrf: bool,
) -> Result<(), StatusCode> {
    let auth = state
        .operator_auth
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());
    let session_id = session_cookie(cookie);

    if require_csrf {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok());
        auth.validate_csrf(session_id.as_deref(), csrf)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
    } else {
        auth.validate(session_id.as_deref())
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
    }

    Ok(())
}

pub async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineStatusResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;

    let response = match state.engine.mode {
        EngineMode::NotConfigured => status_response("not_configured", None),
        EngineMode::UnsupportedProtocol => status_response("unsupported_protocol", None),
        EngineMode::Configured => match &state.engine.session {
            None => status_response("unauthenticated", None),
            Some(session) => {
                if !session.is_authenticated().await {
                    status_response("unauthenticated", None)
                } else {
                    match session.version().await {
                        Ok(version) => status_response("connected", Some(version)),
                        Err(_) => {
                            // Do not serialize raw RPC errors: they may contain
                            // endpoint or remote-service details.
                            tracing::warn!("Framework RPC version check failed");
                            status_response("unavailable", None)
                        }
                    }
                }
            }
        },
    };

    Ok(Json(response))
}

/// Explicitly obtain a fresh Framework RPC token and verify the connection.
/// The endpoint never starts, stops, or manages the Framework process.
pub async fn reconnect(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineStatusResponse>, StatusCode> {
    operator_session(&state, &headers, true)?;

    if state.engine.mode != EngineMode::Configured {
        let status = match state.engine.mode {
            EngineMode::NotConfigured => "not_configured",
            EngineMode::UnsupportedProtocol => "unsupported_protocol",
            EngineMode::Configured => unreachable!(),
        };
        return Ok(Json(status_response(status, None)));
    }

    if state.engine.reconnect().await.is_err() {
        tracing::warn!("Framework RPC session recovery failed");
        return Ok(Json(status_response("unavailable", None)));
    }

    let Some(session) = state.engine.session.as_ref() else {
        return Ok(Json(status_response("unavailable", None)));
    };

    match session.version().await {
        Ok(version) => Ok(Json(status_response("connected", Some(version)))),
        Err(_) => {
            tracing::warn!("Framework RPC verification after recovery failed");
            Ok(Json(status_response("unavailable", None)))
        }
    }
}

pub async fn sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;

    let Some(session) = state.engine.session.as_ref() else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if !session.is_authenticated().await {
        return Err(StatusCode::UNAUTHORIZED);
    }

    match session.sessions().await {
        Ok(items) => Ok(Json(EngineInventoryResponse {
            inventory: "sessions",
            items,
        })),
        Err(_) => {
            tracing::warn!("Framework session inventory request failed");
            Err(StatusCode::BAD_GATEWAY)
        }
    }
}

pub async fn jobs(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;

    let Some(session) = state.engine.session.as_ref() else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if !session.is_authenticated().await {
        return Err(StatusCode::UNAUTHORIZED);
    }

    match session.jobs().await {
        Ok(items) => Ok(Json(EngineInventoryResponse {
            inventory: "jobs",
            items,
        })),
        Err(_) => {
            tracing::warn!("Framework job inventory request failed");
            Err(StatusCode::BAD_GATEWAY)
        }
    }
}

/// Load the live inventory for the Framework workspace currently selected by the operator.
pub async fn inventory(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(status) = operator_session(&state, &headers, false) {
        return status.into_response();
    }

    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !session.is_authenticated().await {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    match session.workspace_inventory().await {
        Ok(items) => Json(EngineInventoryResponse {
            inventory: "workspace",
            items,
        })
        .into_response(),
        Err(error) => {
            tracing::warn!(error = %error, "Framework workspace inventory request failed");
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": "Framework workspace inventory could not be loaded.",
                    "detail": error.to_string()
                })),
            )
                .into_response()
        }
    }
}

pub async fn hosts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;

    let Some(session) = state.engine.session.as_ref() else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if !session.is_authenticated().await {
        return Err(StatusCode::UNAUTHORIZED);
    }

    match session.db_host_inventory().await {
        Ok(items) => Ok(Json(EngineInventoryResponse {
            inventory: "hosts_and_services",
            items,
        })),
        Err(_) => {
            tracing::warn!("Framework host and service inventory request failed");
            Err(StatusCode::BAD_GATEWAY)
        }
    }
}

/// Retrieve credential records from the active Framework database workspace.
pub async fn credentials(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;
    let session = state
        .engine
        .session
        .as_ref()
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !session.is_authenticated().await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let items = session.db_creds().await.map_err(|error| {
        tracing::warn!(error = %error, "Framework credential inventory request failed");
        StatusCode::BAD_GATEWAY
    })?;
    Ok(Json(EngineInventoryResponse {
        inventory: "credentials",
        items,
    }))
}

/// Retrieve loot metadata from the active Framework database workspace.
pub async fn loot(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;
    let session = state
        .engine
        .session
        .as_ref()
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !session.is_authenticated().await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let items = session.db_loots().await.map_err(|error| {
        tracing::warn!(error = %error, "Framework loot inventory request failed");
        StatusCode::BAD_GATEWAY
    })?;
    Ok(Json(EngineInventoryResponse {
        inventory: "loot",
        items,
    }))
}

pub async fn stop_session(
    State(state): State<AppState>,
    axum::extract::Path((_workspace_id, session_id)): axum::extract::Path<(String, u32)>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, true)?;

    let session = state
        .engine
        .session
        .as_ref()
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let inventory = session
        .sessions()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let session_key = session_id.to_string();
    if inventory.get(&session_key).is_none() {
        return Err(StatusCode::NOT_FOUND);
    }

    let result = session
        .stop_session(session_id)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(EngineInventoryResponse {
        inventory: "session_stop",
        items: result,
    }))
}

#[derive(Debug, Deserialize)]
pub struct SessionInput {
    data: String,
}

/// Read pending output from an active interactive Framework session.
pub async fn session_read(
    State(state): State<AppState>,
    axum::extract::Path(session_id): axum::extract::Path<u32>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;
    let session = state
        .engine
        .session
        .as_ref()
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let result = session
        .session_interactive_read(session_id)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(EngineInventoryResponse {
        inventory: "session_output",
        items: result,
    }))
}

/// Send input to an active interactive Framework session.
pub async fn session_write(
    State(state): State<AppState>,
    axum::extract::Path(session_id): axum::extract::Path<u32>,
    headers: HeaderMap,
    Json(input): Json<SessionInput>,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, true)?;
    if input.data.is_empty() || input.data.chars().count() > 10_000 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let session = state
        .engine
        .session
        .as_ref()
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let inventory = session
        .sessions()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if inventory.get(session_id.to_string()).is_none() {
        return Err(StatusCode::NOT_FOUND);
    }
    let result = session
        .session_interactive_write(session_id, &input.data)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(EngineInventoryResponse {
        inventory: "session_input",
        items: result,
    }))
}

/// Read metadata for a live Metasploit job through job.info.
pub async fn job_info(
    State(state): State<AppState>,
    axum::extract::Path(job_id): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;
    if job_id.is_empty() || !job_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let session = state
        .engine
        .session
        .as_ref()
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let result = session
        .job_info(&job_id)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(EngineInventoryResponse {
        inventory: "job_info",
        items: result,
    }))
}

/// Stop a verified live Framework job. This is an explicit, CSRF-protected action.
pub async fn stop_job(
    State(state): State<AppState>,
    axum::extract::Path((workspace_id, job_id)): axum::extract::Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, true)?;
    if job_id.is_empty() || !job_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let workspaces = state
        .workspaces
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let workspace = workspaces
        .get(&workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    if !workspaces
        .list()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .iter()
        .any(|item| item.id == workspace.id && item.status == "active")
    {
        return Err(StatusCode::CONFLICT);
    }
    let session = state
        .engine
        .session
        .as_ref()
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let jobs = session.jobs().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    if jobs.get(job_id.as_str()).is_none() && jobs.get(format!("job_{job_id}").as_str()).is_none() {
        return Err(StatusCode::NOT_FOUND);
    }
    let result = session
        .stop_job(&job_id)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let confirmation = session.jobs().await.unwrap_or_else(|_| json!({}));
    Ok(Json(EngineInventoryResponse {
        inventory: "job_stop",
        items: json!({"result": result, "jobs": confirmation}),
    }))
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    use crate::{
        router,
        state::{AppState, EngineRuntime},
    };

    #[tokio::test]
    async fn engine_status_rejects_requests_without_operator_session() {
        let response = router(AppState::new(EngineRuntime::not_configured()))
            .oneshot(
                Request::builder()
                    .uri("/api/v1/engine/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn reconnect_rejects_requests_without_operator_session() {
        let response = router(AppState::new(EngineRuntime::not_configured()))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/engine/reconnect")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
