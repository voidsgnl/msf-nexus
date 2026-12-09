use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::{
    auth::session_cookie,
    state::{AppState, LootRecord},
};

#[derive(Deserialize)]
pub struct CreateLootRequest {
    filename: String,
    size_bytes: u64,
    source_host: Option<String>,
    storage_ref: String,
}

#[derive(Serialize)]
pub struct LootListResponse {
    loot: Vec<LootRecord>,
}

fn operator_session(state: &AppState, headers: &HeaderMap) -> Result<(), StatusCode> {
    let auth = state
        .operator_auth
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());
    let session_id = session_cookie(cookie);
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    auth.validate_csrf(session_id.as_deref(), csrf)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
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
) -> Result<Json<LootListResponse>, StatusCode> {
    let auth = state
        .operator_auth
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());
    let session_id = session_cookie(cookie);
    auth.validate(session_id.as_deref())
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    validate_workspace(&state, &workspace_id)?;
    let loot = state
        .loot
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .list(&workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(LootListResponse { loot }))
}

pub async fn create(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateLootRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers) {
        return status.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let filename = body.filename.trim();
    let storage_ref = body.storage_ref.trim();
    if filename.is_empty()
        || filename.len() > 255
        || storage_ref.is_empty()
        || storage_ref.len() > 1024
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "Invalid loot metadata."})),
        )
            .into_response();
    }
    if body.size_bytes > 5 * 1024 * 1024 * 1024 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "Loot size exceeds the metadata limit."})),
        )
            .into_response();
    }
    let source_host = body
        .source_host
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    match state
        .loot
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
        .and_then(|store| {
            store
                .create(
                    &workspace_id,
                    filename,
                    body.size_bytes,
                    source_host,
                    storage_ref,
                )
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
        }) {
        Ok(record) => {
            if let Some(audit) = state.audit.as_ref() {
                let _ = audit.record(
                    Some(&workspace_id),
                    "loot.metadata.create",
                    "success",
                    Some(&record.id),
                );
            }
            (StatusCode::CREATED, Json(record)).into_response()
        }
        Err(status) => status.into_response(),
    }
}
