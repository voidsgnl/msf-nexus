//! Live Metasploit Framework module discovery and execution API.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{auth::session_cookie, state::AppState};

#[derive(Deserialize)]
pub struct ModuleRequest {
    module_type: String,
    name: String,
    #[serde(default)]
    datastore: Map<String, Value>,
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

fn valid_module_type(value: &str) -> bool {
    matches!(
        value,
        "auxiliary" | "exploit" | "post" | "payload" | "encoder" | "nop" | "evasion"
    )
}

fn valid_module_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.starts_with('/')
        && !value.contains("..")
        && value.split('/').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
        })
}

fn validate_request(body: &ModuleRequest) -> Result<(), (StatusCode, &'static str)> {
    if !valid_module_type(&body.module_type) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Unsupported Framework module type.",
        ));
    }
    if !valid_module_name(&body.name) {
        return Err((StatusCode::BAD_REQUEST, "Invalid Framework module path."));
    }
    Ok(())
}

fn rpc_error(error: impl std::fmt::Display) -> Response {
    tracing::warn!(%error, "Framework module RPC request failed");
    (
        StatusCode::BAD_GATEWAY,
        Json(serde_json::json!({
            "error": "Metasploit Framework rejected or could not complete the module request.",
            "detail": error.to_string()
        })),
    )
        .into_response()
}

pub async fn catalog(
    State(state): State<AppState>,
    Path(module_type): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, false) {
        return status.into_response();
    }
    if !valid_module_type(&module_type) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "Unsupported Framework module type."})),
        )
            .into_response();
    }
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match session.module_list(&module_type).await {
        Ok(items) => {
            Json(serde_json::json!({"module_type": module_type, "modules": items})).into_response()
        }
        Err(error) => rpc_error(error),
    }
}

pub async fn info(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ModuleRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    if let Err((status, message)) = validate_request(&body) {
        return (status, Json(serde_json::json!({"error": message}))).into_response();
    }
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match session.module_info(&body.module_type, &body.name).await {
        Ok(info) => Json(info).into_response(),
        Err(error) => rpc_error(error),
    }
}

pub async fn options(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ModuleRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    if let Err((status, message)) = validate_request(&body) {
        return (status, Json(serde_json::json!({"error": message}))).into_response();
    }
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match session.module_options(&body.module_type, &body.name).await {
        Ok(options) => Json(options).into_response(),
        Err(error) => rpc_error(error),
    }
}

pub async fn check(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ModuleRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    if body.module_type != "exploit" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Framework module checks are available for exploit modules."
            })),
        )
            .into_response();
    }
    if let Err((status, message)) = validate_request(&body) {
        return (status, Json(serde_json::json!({"error": message}))).into_response();
    }
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match session
        .module_check(&body.module_type, &body.name, body.datastore)
        .await
    {
        Ok(result) => Json(result).into_response(),
        Err(error) => rpc_error(error),
    }
}

pub async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ModuleRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    if !["exploit", "auxiliary", "post", "payload"].contains(&body.module_type.as_str()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Framework module.execute supports exploit, auxiliary, post and payload modules."
            })),
        )
            .into_response();
    }
    if let Err((status, message)) = validate_request(&body) {
        return (status, Json(serde_json::json!({"error": message}))).into_response();
    }
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match session
        .module_execute(&body.module_type, &body.name, body.datastore)
        .await
    {
        Ok(result) => Json(result).into_response(),
        Err(error) => rpc_error(error),
    }
}

#[derive(Deserialize)]
pub struct ModuleRunRequest {
    uuid: String,
}

fn valid_run_uuid(value: &str) -> bool {
    value.len() == 24 && value.chars().all(|ch| ch.is_ascii_alphanumeric())
}

/// Retrieve the current state or completed output for a Framework module run.
#[derive(Deserialize)]
pub struct CompatiblePayloadRequest {
    name: String,
    target: Option<i64>,
}

/// Discover payloads compatible with an exploit, optionally for a specific target.
pub async fn compatible_payloads(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CompatiblePayloadRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    if !valid_module_path(&body.name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "A valid Framework module path is required."})),
        )
            .into_response();
    }
    if body.target.is_some_and(|target| target < 0) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "Target index cannot be negative."})),
        )
            .into_response();
    }
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let result = match body.target {
        Some(target) => {
            session
                .module_target_compatible_payloads(&body.name, target)
                .await
        }
        None => session.module_compatible_payloads(&body.name).await,
    };
    match result {
        Ok(payloads) => Json(payloads).into_response(),
        Err(error) => rpc_error(error),
    }
}

pub async fn results(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ModuleRunRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    if !valid_run_uuid(&body.uuid) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "A valid 24-character Framework module run UUID is required."
            })),
        )
            .into_response();
    }
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match session.module_results(&body.uuid).await {
        Ok(result) => Json(result).into_response(),
        Err(error) => rpc_error(error),
    }
}

/// Acknowledge a completed module run so Framework can release its result buffer.
pub async fn ack(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ModuleRunRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    if !valid_run_uuid(&body.uuid) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "A valid 24-character Framework module run UUID is required."
            })),
        )
            .into_response();
    }
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match session.module_ack(&body.uuid).await {
        Ok(result) => Json(result).into_response(),
        Err(error) => rpc_error(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_paths_accept_framework_paths_and_reject_path_traversal() {
        assert!(valid_module_name("scanner/smb/smb_version"));
        assert!(valid_module_name("multi/handler"));
        assert!(!valid_module_name("../admin"));
        assert!(!valid_module_name("scanner//smb"));
        assert!(!valid_module_name("/scanner/smb"));
        assert!(!valid_module_name("scanner/smb;quit"));
    }

    #[test]
    fn module_types_cover_framework_catalog_groups() {
        for value in [
            "auxiliary",
            "exploit",
            "post",
            "payload",
            "encoder",
            "nop",
            "evasion",
        ] {
            assert!(valid_module_type(value));
        }
        assert!(!valid_module_type("console"));
    }

    #[test]
    fn module_run_uuid_requires_twenty_four_alphanumeric_characters() {
        assert!(valid_run_uuid("0123456789abcdefghijklmn"));
        assert!(!valid_run_uuid("short"));
        assert!(!valid_run_uuid("0123456789abcdefghijklm!"));
    }
}
