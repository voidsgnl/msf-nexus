//! Read-only engine status endpoint backed by the configured Framework RPC service.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
};
use serde::Serialize;
use serde_json::Value;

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

pub async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineStatusResponse>, StatusCode> {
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

    let response = match state.engine.mode {
        EngineMode::NotConfigured => EngineStatusResponse {
            service: "metasploit-framework",
            status: "not_configured",
            version: None,
        },
        EngineMode::UnsupportedProtocol => EngineStatusResponse {
            service: "metasploit-framework",
            status: "unsupported_protocol",
            version: None,
        },
        EngineMode::Configured => match &state.engine.session {
            None => EngineStatusResponse {
                service: "metasploit-framework",
                status: "unauthenticated",
                version: None,
            },
            Some(session) => match session.version().await {
                Ok(version) => EngineStatusResponse {
                    service: "metasploit-framework",
                    status: "connected",
                    version: Some(version),
                },
                Err(_) => {
                    // Do not serialize raw RPC errors: they may contain
                    // endpoint or remote-service details.
                    tracing::warn!("Framework RPC version check failed");
                    EngineStatusResponse {
                        service: "metasploit-framework",
                        status: "unavailable",
                        version: None,
                    }
                }
            },
        },
    };

    Ok(Json(response))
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
}
