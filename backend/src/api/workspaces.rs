//! Workspace registry endpoints.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::{
    auth::session_cookie,
    state::{AppState, WorkspaceRecord},
};

#[derive(Deserialize)]
pub struct CreateWorkspaceRequest {
    slug: String,
    cidr: String,
    description: Option<String>,
}

#[derive(Serialize)]
pub struct WorkspaceListResponse {
    workspaces: Vec<WorkspaceRecord>,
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

fn valid_cidr(value: &str) -> bool {
    let (address, prefix) = match value.split_once('/') {
        Some(parts) => parts,
        None => return false,
    };
    let address = match address.parse::<std::net::Ipv4Addr>() {
        Ok(address) => address,
        Err(_) => return false,
    };
    let prefix = match prefix.parse::<u8>() {
        Ok(prefix) if prefix <= 32 => prefix,
        _ => return false,
    };
    let address = u32::from(address);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    address & mask == address
}

fn normalize_slug(value: &str) -> Option<String> {
    let slug: String = value
        .trim()
        .to_lowercase()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let slug = slug.trim_matches('_');
    (!slug.is_empty()).then(|| slug.to_owned())
}

pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceListResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;
    let store = state
        .workspaces
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let workspaces = store
        .list()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(WorkspaceListResponse { workspaces }))
}

pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateWorkspaceRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    let Some(store) = state.workspaces.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(slug) = normalize_slug(&body.slug) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "A valid workspace slug is required."})),
        )
            .into_response();
    };
    if !valid_cidr(body.cidr.trim()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "A valid IPv4 CIDR range is required."})),
        )
            .into_response();
    }
    let description = body
        .description
        .unwrap_or_else(|| "Server-persisted workspace scope.".to_owned())
        .trim()
        .chars()
        .take(500)
        .collect::<String>();

    match store.create(&slug, body.cidr.trim(), &description) {
        Ok(workspace) => (StatusCode::CREATED, Json(workspace)).into_response(),
        Err(rusqlite::Error::SqliteFailure(error, _))
            if error.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": "A workspace with this slug already exists."})),
            )
                .into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
