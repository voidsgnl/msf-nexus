use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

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

#[derive(Deserialize)]
pub struct UploadLootRequest {
    filename: String,
    source_host: Option<String>,
    content_base64: String,
}

fn loot_dir() -> PathBuf {
    std::env::var("NEXUS_LOOT_DIR")
        .unwrap_or_else(|_| ".nexus/loot".to_owned())
        .into()
}

pub async fn upload(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<UploadLootRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers) {
        return status.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let filename = body.filename.trim();
    if filename.is_empty() || filename.len() > 255 || filename.contains(['/', '\\']) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "Invalid loot filename."})),
        )
            .into_response();
    }
    let content = match STANDARD.decode(body.content_base64.as_bytes()) {
        Ok(content) => content,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "Loot content must be valid base64."})),
            )
                .into_response();
        }
    };
    if content.len() > 16 * 1024 * 1024 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({"error": "Loot content exceeds 16 MiB."})),
        )
            .into_response();
    }
    let loot_store = match state.loot.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let provisional = match loot_store.create(
        &workspace_id,
        filename,
        content.len() as u64,
        body.source_host.as_deref(),
        "protected://pending",
    ) {
        Ok(record) => record,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let directory = loot_dir();
    if let Err(error) = std::fs::create_dir_all(&directory) {
        tracing::error!(error = %error, "Could not create protected loot directory");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let path = directory.join(format!("{}.loot", provisional.id));
    if let Err(error) = std::fs::write(&path, content) {
        tracing::error!(error = %error, "Could not write protected loot content");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let storage_ref = format!("protected://{}", path.display());
    if loot_store
        .set_storage_ref(&workspace_id, &provisional.id, &storage_ref)
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": provisional.id,
            "filename": provisional.filename,
            "workspace_id": provisional.workspace_id,
            "size_bytes": provisional.size_bytes,
            "storage_ref": storage_ref
        })),
    )
        .into_response()
}

pub async fn download(
    State(state): State<AppState>,
    Path((workspace_id, loot_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let auth = match state.operator_auth.as_ref() {
        Some(auth) => auth,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());
    let session_id = session_cookie(cookie);
    if auth.validate(session_id.as_deref()).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if validate_workspace(&state, &workspace_id).is_err() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let loot_store = match state.loot.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let record = match loot_store.get(&workspace_id, &loot_id) {
        Ok(Some(record)) => record,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if let Some(path) = record.storage_ref.strip_prefix("protected://") {
        match std::fs::read(std::path::Path::new(path)) {
            Ok(content) => {
                let mut response = content.into_response();
                response.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                );
                response.headers_mut().insert(
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_str(&format!(
                        "attachment; filename=\"{}\"",
                        record.filename.replace('"', "")
                    ))
                    .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
                );
                response
            }
            Err(_) => StatusCode::NOT_FOUND.into_response(),
        }
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}
