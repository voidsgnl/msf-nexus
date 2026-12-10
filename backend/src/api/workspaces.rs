//! Workspace registry endpoints.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    auth::session_cookie,
    state::{AppState, WorkspaceRecord},
};

#[derive(Deserialize)]
pub struct CreateWorkspaceRequest {
    slug: String,
    cidr: Option<String>,
    description: Option<String>,
}

#[derive(Serialize)]
pub struct WorkspaceListResponse {
    workspaces: Vec<WorkspaceRecord>,
    framework_workspaces: Vec<Value>,
    framework_current_workspace: Option<String>,
    active_workspace_id: Option<String>,
    database_connected: bool,
    database_driver: Option<String>,
    database_error: Option<String>,
}

fn operator_session(
    state: &AppState,
    headers: &HeaderMap,
    require_csrf: bool,
) -> Result<String, StatusCode> {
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
            .map(|session| session.role)
            .map_err(|_| StatusCode::UNAUTHORIZED)
    } else {
        auth.validate(session_id.as_deref())
            .map(|session| session.role)
            .map_err(|_| StatusCode::UNAUTHORIZED)
    }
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
    let _role = operator_session(&state, &headers, false)?;
    let store = state
        .workspaces
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let mut workspaces = store
        .list()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut framework_workspaces = Vec::new();
    let mut framework_current_workspace = None;
    let mut database_connected = false;
    let mut database_driver = None;
    let mut database_error = None;

    if let Some(session) = state.engine.session.as_ref() {
        match session.db_status().await {
            Ok(status)
                if status
                    .get("db")
                    .and_then(Value::as_str)
                    .is_some_and(|name| !name.is_empty()) =>
            {
                match session.db_workspaces().await {
                    Ok(payload) => {
                        if let Some(items) = payload.get("workspaces").and_then(Value::as_array) {
                            framework_workspaces = items.clone();
                            database_connected = true;
                            database_driver = status
                                .get("driver")
                                .and_then(Value::as_str)
                                .map(str::to_owned);
                            match session.db_current_workspace().await {
                                Ok(current) => {
                                    framework_current_workspace = current
                                        .get("workspace")
                                        .and_then(Value::as_str)
                                        .map(str::to_owned);
                                    if framework_current_workspace.is_none() {
                                        database_error = Some(
                                            "Framework database is connected, but the active workspace response was invalid."
                                                .to_owned(),
                                        );
                                    }
                                }
                                Err(_) => {
                                    database_error = Some(
                                        "Framework database is connected, but its active workspace could not be read."
                                            .to_owned(),
                                    );
                                }
                            }
                        } else {
                            database_error = Some(
                                "Framework database status succeeded, but its workspace inventory response was invalid."
                                    .to_owned(),
                            );
                        }
                    }
                    Err(_) => {
                        database_error = Some(
                            "Framework database status succeeded, but workspace inventory is unavailable."
                                .to_owned(),
                        );
                    }
                }
            }
            Ok(_) => {
                database_error = Some(
                    "Metasploit Framework is connected, but its database is not connected."
                        .to_owned(),
                );
            }
            Err(_) => {
                database_error = Some(
                    "Metasploit database status is unavailable. Check the Framework database service."
                        .to_owned(),
                );
            }
        }
    } else {
        database_error = Some("Framework RPC session is unavailable.".to_owned());
    }

    // Mirror native Framework workspaces into Nexus's lightweight metadata
    // registry so the dashboard can switch between existing Framework workspaces.
    // This does not create or modify any Metasploit workspace.
    for framework_workspace in &framework_workspaces {
        let Some(name) = framework_workspace
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        // Keep the exact native workspace name: Framework selection is name-based.
        if !workspaces.iter().any(|workspace| workspace.slug == name) {
            let _ = store.create(name, "", "Imported from Metasploit Framework.");
        }
    }
    workspaces = store
        .list()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let active_workspace_id = framework_current_workspace.as_ref().and_then(|current| {
        workspaces
            .iter()
            .find(|workspace| workspace.slug == *current)
            .map(|workspace| workspace.id.clone())
    });
    if let Some(active_id) = active_workspace_id.as_deref() {
        if let Some(active) = store
            .set_active(active_id)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        {
            for workspace in &mut workspaces {
                workspace.status = if workspace.id == active.id {
                    "active".to_owned()
                } else {
                    "standby".to_owned()
                };
            }
        }
    } else {
        for workspace in &mut workspaces {
            workspace.status = "standby".to_owned();
        }
    }

    Ok(Json(WorkspaceListResponse {
        workspaces,
        framework_workspaces,
        framework_current_workspace,
        active_workspace_id,
        database_connected,
        database_driver,
        database_error,
    }))
}

pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateWorkspaceRequest>,
) -> Response {
    let role = match operator_session(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }
    let _safety_guard = state.safety_gate.lock().await;
    let recon_pending = state.recon_tasks.read().await.iter().any(|task| {
        matches!(
            task.get("status").and_then(Value::as_str),
            Some("QUEUED" | "RUNNING")
        )
    });
    if recon_pending {
        return StatusCode::CONFLICT.into_response();
    }
    let Some(store) = state.workspaces.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(session) = state.engine.session.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "Framework RPC is not connected; workspace creation requires a live Framework database."})),
        )
            .into_response();
    };
    let Some(slug) = normalize_slug(&body.slug) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "A valid workspace slug is required."})),
        )
            .into_response();
    };
    let cidr = body.cidr.as_deref().unwrap_or_default().trim();
    if !cidr.is_empty() && !valid_cidr(cidr) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "If provided, the workspace CIDR must be a valid IPv4 network."})),
        )
            .into_response();
    }
    let description = body
        .description
        .unwrap_or_default()
        .trim()
        .chars()
        .take(500)
        .collect::<String>();

    match store.list() {
        Ok(existing) if existing.iter().any(|workspace| workspace.slug == slug) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": "A workspace with this slug already exists in Nexus."})),
            )
                .into_response();
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        _ => {}
    }

    if session.ensure_workspace_selected(&slug).await.is_err() {
        return (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "Metasploit Framework could not create or select the workspace. Check that its database is connected."})),
        )
            .into_response();
    }

    match store.create(&slug, cidr, &description) {
        Ok(workspace) => {
            let active = store
                .set_active(&workspace.id)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR);
            match active {
                Ok(Some(active)) => (StatusCode::CREATED, Json(active)).into_response(),
                _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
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

pub async fn select(
    State(state): State<AppState>,
    axum::extract::Path(workspace_id): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    let role = match operator_session(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }
    let _safety_guard = state.safety_gate.lock().await;
    let recon_pending = state.recon_tasks.read().await.iter().any(|task| {
        matches!(
            task.get("status").and_then(Value::as_str),
            Some("QUEUED" | "RUNNING")
        )
    });
    if recon_pending {
        return StatusCode::CONFLICT.into_response();
    }
    let Some(store) = state.workspaces.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let workspace = match store.get(&workspace_id) {
        Ok(Some(workspace)) => workspace,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let status = match session.db_status().await {
        Ok(status)
            if status
                .get("db")
                .and_then(Value::as_str)
                .is_some_and(|name| !name.is_empty()) =>
        {
            status
        }
        _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let _ = status;
    let available = match session.db_workspaces().await {
        Ok(payload) => payload
            .get("workspaces")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.iter().any(|item| {
                    item.get("name").and_then(Value::as_str) == Some(workspace.slug.as_str())
                })
            }),
        Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
    };
    if !available {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "This Nexus workspace does not exist in the connected Framework database."})),
        )
            .into_response();
    }
    if session.db_set_workspace(&workspace.slug).await.is_err() {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    match store.set_active(&workspace_id) {
        Ok(Some(active)) => Json(active).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn delete(
    State(state): State<AppState>,
    axum::extract::Path(workspace_id): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    let role = match operator_session(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }
    let _safety_guard = state.safety_gate.lock().await;
    let recon_pending = state.recon_tasks.read().await.iter().any(|task| {
        matches!(
            task.get("status").and_then(Value::as_str),
            Some("QUEUED" | "RUNNING")
        )
    });
    if recon_pending {
        return StatusCode::CONFLICT.into_response();
    }
    let Some(store) = state.workspaces.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let workspace = match store.get(&workspace_id) {
        Ok(Some(workspace)) => workspace,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if workspace.slug == "default" {
        return (
            StatusCode::CONFLICT,
            Json(
                serde_json::json!({"error": "The Framework default workspace cannot be deleted."}),
            ),
        )
            .into_response();
    }
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };

    let next_framework_workspace = match session.delete_workspace_safely(&workspace.slug).await {
        Ok(next) => next,
        Err(_) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error": "Metasploit Framework could not safely delete the workspace."})),
            )
                .into_response();
        }
    };
    match store.delete(&workspace_id) {
        Ok(Some(_)) => {
            if let Some(next_name) = next_framework_workspace.as_deref() {
                if let Ok(local_workspaces) = store.list() {
                    if let Some(next) = local_workspaces.iter().find(|item| item.slug == next_name) {
                        let _ = store.set_active(&next.id);
                    }
                }
            }
            Json(serde_json::json!({
                "deleted": true,
                "framework_current_workspace": next_framework_workspace,
            }))
            .into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Framework workspace was deleted, but Nexus could not clean up its local records."})),
        )
            .into_response(),
    }
}
