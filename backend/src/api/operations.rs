//! Workspace-scoped controlled operation routes.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::{
    auth::session_cookie,
    state::{AppState, OperationRecord},
};

#[derive(Deserialize)]
pub struct CreateOperationRequest {
    target: String,
    port: u16,
    threads: u32,
}

#[derive(Serialize)]
pub struct OperationListResponse {
    operations: Vec<OperationRecord>,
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

fn cidr_contains(parent_cidr: &str, target: &str) -> bool {
    fn parse(value: &str) -> Option<(u32, u32)> {
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (address, prefix.parse::<u32>().ok()?),
            None => (value, 32),
        };
        let address = u32::from(address.parse::<std::net::Ipv4Addr>().ok()?);
        if prefix > 32 {
            return None;
        }
        Some((address, prefix))
    }

    let Some((parent_network, parent_prefix)) = parse(parent_cidr) else {
        return false;
    };
    let Some((target_network, target_prefix)) = parse(target) else {
        return false;
    };
    if target_prefix < parent_prefix {
        return false;
    }
    let mask = if parent_prefix == 0 {
        0
    } else {
        u32::MAX << (32 - parent_prefix)
    };
    parent_network & mask == target_network & mask
}

fn validate_scope(
    state: &AppState,
    workspace_id: &str,
    target: &str,
) -> Result<(), (StatusCode, &'static str)> {
    let workspaces = state.workspaces.as_ref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "Workspace persistence unavailable.",
    ))?;
    let workspace = workspaces
        .get(workspace_id)
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Workspace lookup failed.",
            )
        })?
        .ok_or((StatusCode::NOT_FOUND, "Workspace not found."))?;
    let is_valid_ipv4_or_cidr = target.parse::<std::net::Ipv4Addr>().is_ok()
        || target.split_once('/').is_some_and(|(network, prefix)| {
            network.parse::<std::net::Ipv4Addr>().is_ok()
                && prefix.parse::<u32>().is_ok_and(|value| value <= 32)
        });
    if !is_valid_ipv4_or_cidr {
        return Err((
            StatusCode::BAD_REQUEST,
            "A single IPv4 target or IPv4 CIDR is required.",
        ));
    }
    if !cidr_contains(&workspace.cidr, target) {
        return Err((
            StatusCode::FORBIDDEN,
            "Target is outside the workspace scope or exceeds the workspace CIDR.",
        ));
    }
    Ok(())
}

fn safe_mode_allows_threads(safe_mode: bool, threads: u32) -> bool {
    let ceiling = if safe_mode { 3 } else { 64 };
    (1..=ceiling).contains(&threads)
}

fn body_error(status: StatusCode, message: &'static str) -> Response {
    (status, Json(serde_json::json!({"error": message}))).into_response()
}

pub async fn list(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<OperationListResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;
    let store = state
        .operations
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let workspaces = state
        .workspaces
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if workspaces
        .get(&workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .is_none()
    {
        return Err(StatusCode::NOT_FOUND);
    }
    let operations = store
        .list(&workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(OperationListResponse { operations }))
}

pub async fn create(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateOperationRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    let target = body.target.trim();
    if let Err((status, message)) = validate_scope(&state, &workspace_id, target) {
        return body_error(status, message);
    }
    if !(1..=65535).contains(&body.port) {
        return body_error(StatusCode::BAD_REQUEST, "Port must be between 1 and 65535.");
    }
    if !(1..=64).contains(&body.threads) {
        return body_error(StatusCode::BAD_REQUEST, "Threads must be between 1 and 64.");
    }
    // Serialize policy reads and operation admission with Safe Mode updates.
    let _safety_guard = state.safety_gate.lock().await;
    let recon_pending = state.recon_tasks.read().await.iter().any(|task| {
        matches!(
            task.get("status").and_then(serde_json::Value::as_str),
            Some("QUEUED" | "RUNNING")
        )
    });
    if recon_pending {
        return body_error(
            StatusCode::CONFLICT,
            "Wait for queued reconnaissance jobs to finish before dispatching another Framework operation.",
        );
    }
    let safe_mode = match state
        .safe_mode
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
        .and_then(|store| store.get().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR))
    {
        Ok(enabled) => enabled,
        Err(status) => return status.into_response(),
    };
    if !safe_mode_allows_threads(safe_mode, body.threads) {
        return body_error(
            StatusCode::FORBIDDEN,
            "Safe Mode limits scan concurrency to 3 threads.",
        );
    }
    let store = match state.operations.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    match store.create(
        &workspace_id,
        "auxiliary/scanner/portscan/tcp",
        target,
        body.port,
        body.threads,
        safe_mode,
    ) {
        Ok(operation) => (StatusCode::CREATED, Json(operation)).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn get(
    State(state): State<AppState>,
    Path((workspace_id, operation_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<OperationRecord>, StatusCode> {
    operator_session(&state, &headers, false)?;
    let store = state
        .operations
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let operation = store
        .get(&operation_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    if operation.workspace_id != workspace_id {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(operation))
}

pub async fn approve(
    State(state): State<AppState>,
    Path((workspace_id, operation_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    let store = match state.operations.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    match store.get(&operation_id) {
        Ok(Some(operation)) if operation.workspace_id == workspace_id => {}
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    match store.approve(&operation_id) {
        Ok(Some(operation)) => Json(operation).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn dispatch(
    State(state): State<AppState>,
    Path((workspace_id, operation_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    let operations = match state.operations.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let operation = match operations.get(&operation_id) {
        Ok(Some(operation)) if operation.workspace_id == workspace_id => operation,
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if !operation.approved || operation.status != "approved" {
        return body_error(
            StatusCode::CONFLICT,
            "Operation must be approved before dispatch.",
        );
    }
    if operation.action != "auxiliary/scanner/portscan/tcp" {
        return body_error(
            StatusCode::FORBIDDEN,
            "This operation type is not enabled for dispatch.",
        );
    }
    if let Err((status, message)) = validate_scope(&state, &workspace_id, &operation.target) {
        return body_error(status, message);
    }
    // Keep the policy stable until the Framework dispatch completes. A concurrent
    // attempt to disable Safe Mode must wait for this operation to finish.
    let _safety_guard = state.safety_gate.lock().await;
    let safe_mode = match state
        .safe_mode
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
        .and_then(|store| store.get().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR))
    {
        Ok(enabled) => enabled,
        Err(status) => return status.into_response(),
    };
    if !safe_mode_allows_threads(safe_mode, operation.threads) {
        return body_error(
            StatusCode::FORBIDDEN,
            "Safe Mode blocks this operation because it exceeds the 3-thread ceiling.",
        );
    }
    let session = match state.engine.session.as_ref() {
        Some(session) => session,
        None => {
            return body_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Framework session unavailable.",
            );
        }
    };
    let workspace = match state
        .workspaces
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
        .and_then(|store| {
            store
                .get(&workspace_id)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
        }) {
        Ok(Some(workspace)) => workspace,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(status) => return status.into_response(),
    };
    if let Some(store) = state.workspaces.as_ref() {
        if store.set_active(&workspace_id).is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    match operations.transition(
        &operation_id,
        "dispatching",
        None,
        None,
        None,
        "dispatch started",
    ) {
        Ok(_) => {}
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    match session
        .execute_portscan_in_workspace(
            &workspace.slug,
            &operation.target,
            operation.port,
            operation.threads,
        )
        .await
    {
        Ok(result) => {
            let framework_job_id = result
                .get("job_id")
                .and_then(|value| value.as_i64())
                .map(|id| id.to_string())
                .or_else(|| {
                    result
                        .get("job_id")
                        .and_then(|value| value.as_str())
                        .map(str::to_owned)
                });
            let status = if framework_job_id.is_some() {
                "running"
            } else {
                "completed"
            };
            match operations.transition(
                &operation_id,
                status,
                framework_job_id.as_deref(),
                Some(&result),
                None,
                "Framework dispatch result received",
            ) {
                Ok(Some(operation)) => Json(operation).into_response(),
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        Err(error) => {
            tracing::warn!(%error, "Framework module dispatch failed");
            match operations.transition(
                &operation_id,
                "failed",
                None,
                None,
                Some("Framework module dispatch failed."),
                "dispatch failed",
            ) {
                Ok(Some(operation)) => (StatusCode::BAD_GATEWAY, Json(operation)).into_response(),
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
    }
}

pub async fn reconcile(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, false) {
        return status.into_response();
    }
    let operations = match state.operations.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let session = match state.engine.session.as_ref() {
        Some(session) => session,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let active = operations.list(&workspace_id).unwrap_or_default();
    let live_jobs = match session.jobs().await {
        Ok(jobs) => jobs,
        Err(_) => {
            return body_error(
                StatusCode::BAD_GATEWAY,
                "Framework job inventory unavailable.",
            );
        }
    };
    for operation in active {
        if !matches!(operation.status.as_str(), "running" | "dispatching") {
            continue;
        }
        if let Some(job_id) = operation.framework_job_id.as_deref() {
            let present = live_jobs
                .get(job_id)
                .or_else(|| live_jobs.get(format!("job_{job_id}")))
                .is_some();
            if !present {
                let _ = operations.transition(
                    &operation.id,
                    "completed",
                    None,
                    None,
                    None,
                    "job absent from reconciled Framework job inventory",
                );
            }
        }
    }
    match operations.list(&workspace_id) {
        Ok(operations) => Json(OperationListResponse { operations }).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn cancel(
    State(state): State<AppState>,
    Path((workspace_id, operation_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, true) {
        return status.into_response();
    }
    let operations = match state.operations.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let operation = match operations.get(&operation_id) {
        Ok(Some(operation)) if operation.workspace_id == workspace_id => operation,
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if !matches!(
        operation.status.as_str(),
        "awaiting_approval" | "approved" | "running"
    ) {
        return body_error(
            StatusCode::CONFLICT,
            "Only an approved or running operation can be cancelled.",
        );
    }
    if operation.status == "running" {
        let Some(job_id) = operation.framework_job_id.as_deref() else {
            return body_error(
                StatusCode::CONFLICT,
                "The running operation has no Framework job identifier.",
            );
        };
        let Some(session) = state.engine.session.as_ref() else {
            return body_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Framework session unavailable.",
            );
        };
        if session.stop_job(job_id).await.is_err() {
            return body_error(
                StatusCode::BAD_GATEWAY,
                "Framework rejected the job cancellation request.",
            );
        }
    }
    match operations.transition(
        &operation_id,
        "cancel_requested",
        None,
        None,
        None,
        "operation cancellation requested",
    ) {
        Ok(Some(operation)) => Json(operation).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_mode_enforces_three_thread_ceiling() {
        assert!(safe_mode_allows_threads(true, 1));
        assert!(safe_mode_allows_threads(true, 3));
        assert!(!safe_mode_allows_threads(true, 4));
        assert!(!safe_mode_allows_threads(true, 0));
    }

    #[test]
    fn disabling_safe_mode_restores_configured_thread_ceiling() {
        assert!(safe_mode_allows_threads(false, 3));
        assert!(safe_mode_allows_threads(false, 64));
        assert!(!safe_mode_allows_threads(false, 65));
        assert!(!safe_mode_allows_threads(false, 0));
    }

    #[test]
    fn cidr_scope_rejects_addresses_outside_allowlist() {
        assert!(cidr_contains("10.20.0.0/24", "10.20.0.10"));
        assert!(cidr_contains("10.20.0.0/24", "10.20.0.0/25"));
        assert!(!cidr_contains("10.20.0.0/24", "10.20.0.0/16"));
        assert!(!cidr_contains("10.20.0.0/24", "10.20.1.10"));
        assert!(!cidr_contains("invalid", "10.20.0.10"));
    }
}
