use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
};
use serde::{Deserialize, Serialize};

use crate::auth::session_cookie;
use crate::state::AppState;

fn validate_session(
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

#[derive(Serialize)]
pub struct FindingsResponse {
    findings: Vec<crate::domain::FindingRecord>,
}

pub async fn list_findings(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<FindingsResponse>, StatusCode> {
    validate_session(&state, &headers, false)?;
    validate_workspace(&state, &workspace_id)?;
    let findings = state
        .findings
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .list(&workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(FindingsResponse { findings }))
}

#[derive(Deserialize)]
pub struct FindingStatusRequest {
    status: String,
}

pub async fn update_finding(
    State(state): State<AppState>,
    Path((workspace_id, finding_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<FindingStatusRequest>,
) -> Result<Json<crate::domain::FindingRecord>, StatusCode> {
    validate_session(&state, &headers, true)?;
    validate_workspace(&state, &workspace_id)?;
    let finding = state
        .findings
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .update_status(&workspace_id, &finding_id, &body.status)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    if let Some(audit) = state.audit.as_ref() {
        let _ = audit.record(
            Some(&workspace_id),
            "finding.status.update",
            "success",
            Some(&finding_id),
        );
    }
    Ok(Json(finding))
}

#[derive(Serialize)]
pub struct NotificationsResponse {
    notifications: Vec<crate::domain::NotificationRecord>,
}

pub async fn list_notifications(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<NotificationsResponse>, StatusCode> {
    validate_session(&state, &headers, false)?;
    validate_workspace(&state, &workspace_id)?;
    let notifications = state
        .notifications
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .list(&workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(NotificationsResponse { notifications }))
}

pub async fn mark_notifications_read(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    validate_session(&state, &headers, true)?;
    validate_workspace(&state, &workspace_id)?;
    state
        .notifications
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .mark_read(&workspace_id, None)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct PreferenceRequest {
    alias: String,
    role: String,
    console_density: String,
}

#[derive(Serialize)]
pub struct PreferenceResponse {
    alias: String,
    role: String,
    console_density: String,
}

pub async fn preferences(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<PreferenceResponse>, StatusCode> {
    validate_session(&state, &headers, false)?;
    let preferences = state
        .preferences
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .get()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let (alias, role, console_density) = preferences.unwrap_or_else(|| {
        (
            "Operator".to_owned(),
            "Operator".to_owned(),
            "compact".to_owned(),
        )
    });
    Ok(Json(PreferenceResponse {
        alias,
        role,
        console_density,
    }))
}

pub async fn update_preferences(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PreferenceRequest>,
) -> Result<Json<PreferenceResponse>, StatusCode> {
    validate_session(&state, &headers, true)?;
    if body.alias.trim().is_empty()
        || body.alias.len() > 64
        || body.role.trim().is_empty()
        || body.role.len() > 64
        || !matches!(body.console_density.as_str(), "compact" | "comfortable")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    state
        .preferences
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .set(body.alias.trim(), body.role.trim(), &body.console_density)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(PreferenceResponse {
        alias: body.alias.trim().to_owned(),
        role: body.role.trim().to_owned(),
        console_density: body.console_density,
    }))
}

#[derive(Serialize)]
pub struct AuditResponse {
    events: Vec<crate::state::AuditRecord>,
}

pub async fn list_audit(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<AuditResponse>, StatusCode> {
    validate_session(&state, &headers, false)?;
    validate_workspace(&state, &workspace_id)?;
    let events = state
        .audit
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .list(&workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(AuditResponse { events }))
}
