//! Framework engine status and explicit RPC session recovery endpoints.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
};
use serde::Serialize;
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

pub async fn inventory(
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

    match session.workspace_inventory().await {
        Ok(items) => Ok(Json(EngineInventoryResponse {
            inventory: "workspace",
            items,
        })),
        Err(_) => {
            tracing::warn!("Framework workspace inventory request failed");
            Err(StatusCode::BAD_GATEWAY)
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

pub async fn stop_session(
    State(state): State<AppState>,
    axum::extract::Path((workspace_id, session_id)): axum::extract::Path<(String, u32)>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, true)?;

    let workspaces = state
        .workspaces
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let workspace = workspaces
        .get(&workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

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
    let details = inventory.get(&session_key).ok_or(StatusCode::NOT_FOUND)?;

    let host = details
        .get("session_host")
        .and_then(Value::as_str)
        .or_else(|| {
            details
                .get("tunnel_local")
                .and_then(Value::as_str)
                .and_then(|value| value.split(':').next())
        })
        .and_then(|value| value.parse::<std::net::Ipv4Addr>().ok());
    if let Some(host) = host
        && !cidr_contains(&workspace.cidr, &host.to_string())
    {
        return Err(StatusCode::FORBIDDEN);
    }

    let result = session
        .stop_session(session_id)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if let Some(audit) = state.audit.as_ref() {
        let _ = audit.record(
            Some(&workspace_id),
            "session.stop",
            "success",
            Some(&session_id.to_string()),
        );
    }
    Ok(Json(EngineInventoryResponse {
        inventory: "session_stop",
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
    if let Some(audit) = state.audit.as_ref() {
        let _ = audit.record(Some(&workspace_id), "job.stop", "success", Some(&job_id));
    }
    let confirmation = session.jobs().await.unwrap_or_else(|_| json!({}));
    Ok(Json(EngineInventoryResponse {
        inventory: "job_stop",
        items: json!({"result": result, "jobs": confirmation}),
    }))
}

fn cidr_contains(cidr: &str, address: &str) -> bool {
    let (network, prefix) = match cidr.split_once('/') {
        Some(parts) => parts,
        None => return false,
    };
    let network = match network.parse::<std::net::Ipv4Addr>() {
        Ok(value) => u32::from(value),
        Err(_) => return false,
    };
    let address = match address.parse::<std::net::Ipv4Addr>() {
        Ok(value) => u32::from(value),
        Err(_) => return false,
    };
    let prefix = match prefix.parse::<u32>() {
        Ok(value) if value <= 32 => value,
        _ => return false,
    };
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    network & mask == address & mask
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
