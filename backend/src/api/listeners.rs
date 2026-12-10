use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::{
    auth::session_cookie,
    state::{AppState, ListenerRecord},
};

#[derive(Deserialize)]
pub struct CreateListenerRequest {
    name: String,
    payload: String,
    lhost: String,
    lport: u16,
    protocol: String,
}

#[derive(Serialize)]
pub struct ListenerListResponse {
    listeners: Vec<ListenerRecord>,
}

fn authenticated(state: &AppState, headers: &HeaderMap, csrf: bool) -> Result<(), StatusCode> {
    let auth = state
        .operator_auth
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());
    let session_id = session_cookie(cookie);
    if csrf {
        let supplied = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok());
        auth.validate_csrf(session_id.as_deref(), supplied)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
    } else {
        auth.validate(session_id.as_deref())
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
    }
    Ok(())
}

fn validate_workspace(state: &AppState, workspace_id: &str) -> Result<(), StatusCode> {
    let workspaces = state
        .workspaces
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if workspaces
        .get(workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .is_none()
    {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(())
}

pub async fn list(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ListenerListResponse>, StatusCode> {
    authenticated(&state, &headers, false)?;
    validate_workspace(&state, &workspace_id)?;
    let listeners = state
        .listeners
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .list(&workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(ListenerListResponse { listeners }))
}

pub async fn create(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateListenerRequest>,
) -> Response {
    if let Err(status) = authenticated(&state, &headers, true) {
        return status.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let name = body.name.trim();
    let payload = body.payload.trim();
    let lhost = body.lhost.trim();
    if name.is_empty()
        || name.len() > 128
        || payload.is_empty()
        || payload.len() > 512
        || lhost.parse::<std::net::IpAddr>().is_err()
        || body.lport == 0
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "Invalid listener configuration."})),
        )
            .into_response();
    }
    let protocol = match body.protocol.to_uppercase().as_str() {
        "HTTP" => "HTTP",
        "HTTPS" => "HTTPS",
        "TCP" => "TCP",
        "DNS" => "DNS",
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "Unsupported listener protocol."})),
            )
                .into_response();
        }
    };
    match state
        .listeners
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
        .and_then(|store| {
            store
                .create(&workspace_id, name, payload, lhost, body.lport, protocol)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
        }) {
        Ok(record) => {
            if let Some(audit) = state.audit.as_ref() {
                let _ = audit.record(
                    Some(&workspace_id),
                    "listener.configuration.create",
                    "success",
                    Some(&record.id),
                );
            }
            (StatusCode::CREATED, Json(record)).into_response()
        }
        Err(status) => status.into_response(),
    }
}

pub async fn start(
    State(state): State<AppState>,
    Path((workspace_id, listener_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = authenticated(&state, &headers, true) {
        return status.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let listener = match state.listeners.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let record = match listener.get(&workspace_id, &listener_id) {
        Ok(Some(record)) => record,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let session = match state.engine.session.as_ref() {
        Some(session) => session,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    match session
        .start_handler(&record.payload, &record.lhost, record.lport)
        .await
    {
        Ok(result) => {
            let job_id = result
                .get("job_id")
                .and_then(|value| value.as_i64())
                .map(|value| value.to_string())
                .or_else(|| {
                    result
                        .get("job_id")
                        .and_then(|value| value.as_str())
                        .map(str::to_owned)
                });
            match listener.set_status(&workspace_id, &listener_id, "Listening", job_id.as_deref()) {
                Ok(Some(record)) => {
                    if let Some(audit) = state.audit.as_ref() {
                        let _ = audit.record(
                            Some(&workspace_id),
                            "listener.start",
                            "success",
                            Some(&listener_id),
                        );
                    }
                    Json(record).into_response()
                }
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        Err(_) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "Framework rejected the listener start request."})),
        )
            .into_response(),
    }
}

pub async fn stop(
    State(state): State<AppState>,
    Path((workspace_id, listener_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = authenticated(&state, &headers, true) {
        return status.into_response();
    }
    let listener = match state.listeners.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let record = match listener.get(&workspace_id, &listener_id) {
        Ok(Some(record)) => record,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if let Some(job_id) = record.framework_job_id.as_deref() {
        let session = match state.engine.session.as_ref() {
            Some(session) => session,
            None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        };
        if session.stop_job(job_id).await.is_err() {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error": "Framework rejected the listener stop request."})),
            )
                .into_response();
        }
    }
    match listener.set_status(&workspace_id, &listener_id, "Paused", None) {
        Ok(Some(record)) => {
            if let Some(audit) = state.audit.as_ref() {
                let _ = audit.record(
                    Some(&workspace_id),
                    "listener.stop",
                    "success",
                    Some(&listener_id),
                );
            }
            Json(record).into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
