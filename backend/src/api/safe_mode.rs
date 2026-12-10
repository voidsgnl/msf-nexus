//! Server-enforced global Safe Mode policy.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};

use crate::{auth::session_cookie, state::AppState};

#[derive(Serialize)]
pub struct SafeModeResponse {
    safe_mode: bool,
    max_threads: u32,
}

#[derive(Deserialize)]
pub struct SafeModeRequest {
    safe_mode: bool,
}

fn validate_session(
    state: &AppState,
    headers: &HeaderMap,
    csrf: bool,
) -> Result<String, StatusCode> {
    let auth = state
        .operator_auth
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let cookie = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok());
    let session_id = session_cookie(cookie);
    if csrf {
        let token = headers.get("x-csrf-token").and_then(|v| v.to_str().ok());
        auth.validate_csrf(session_id.as_deref(), token)
            .map(|session| session.role)
            .map_err(|_| StatusCode::UNAUTHORIZED)
    } else {
        auth.validate(session_id.as_deref())
            .map(|session| session.role)
            .map_err(|_| StatusCode::UNAUTHORIZED)
    }
}

pub async fn get(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SafeModeResponse>, StatusCode> {
    let _role = validate_session(&state, &headers, false)?;
    let enabled = state
        .safe_mode
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .get()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(SafeModeResponse {
        safe_mode: enabled,
        max_threads: if enabled { 3 } else { 64 },
    }))
}

pub async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SafeModeRequest>,
) -> Result<Json<SafeModeResponse>, StatusCode> {
    let role = validate_session(&state, &headers, true)?;
    if role != "operator" {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = state
        .safe_mode
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    // Do not let a policy change race an operation's final dispatch check.
    let _safety_guard = state.safety_gate.lock().await;
    let current = store
        .get()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if current != body.safe_mode {
        let active_recon = state
            .recon_tasks
            .read()
            .await
            .iter()
            .any(|task| {
                matches!(
                    task.get("status").and_then(serde_json::Value::as_str),
                    Some("QUEUED" | "RUNNING")
                )
            });
        if active_recon {
            return Err(StatusCode::CONFLICT);
        }
    }
    store
        .set(body.safe_mode)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if let Some(audit) = state.audit.as_ref() {
        let _ = audit.record(
            None,
            "safe_mode.updated",
            "success",
            Some(if body.safe_mode {
                "Safe Mode enabled"
            } else {
                "Safe Mode disabled"
            }),
        );
    }
    Ok(Json(SafeModeResponse {
        safe_mode: body.safe_mode,
        max_threads: if body.safe_mode { 3 } else { 64 },
    }))
}

#[cfg(test)]
mod tests {
    use crate::state::SafeModeStore;
    use uuid::Uuid;

    #[test]
    fn safe_mode_defaults_on_and_persists_changes() {
        let path = std::env::temp_dir().join(format!("msf-nexus-safety-{}.db", Uuid::new_v4()));
        let store = SafeModeStore::open(&path).unwrap();
        assert!(store.get().unwrap());
        store.set(false).unwrap();
        let reopened = SafeModeStore::open(&path).unwrap();
        assert!(!reopened.get().unwrap());
        let _ = std::fs::remove_file(path);
    }
}
