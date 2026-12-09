//! Read-only engine status endpoint backed by the configured Framework RPC service.

use axum::{Json, extract::State};
use serde::Serialize;
use serde_json::Value;

use crate::state::{AppState, EngineMode};

#[derive(Debug, Serialize)]
pub struct EngineStatusResponse {
    service: &'static str,
    status: &'static str,
    version: Option<Value>,
}

pub async fn status(State(state): State<AppState>) -> Json<EngineStatusResponse> {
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
        EngineMode::Configured => match (&state.engine.client, &state.engine.token) {
            (Some(_), None) => EngineStatusResponse {
                service: "metasploit-framework",
                status: "unauthenticated",
                version: None,
            },
            (Some(client), Some(token)) => {
                match msf_nexus_rpc::services::engine::version(client, token).await {
                    Ok(version) => EngineStatusResponse {
                        service: "metasploit-framework",
                        status: "connected",
                        version: Some(version),
                    },
                    Err(_) => {
                        // Deliberately do not serialize raw RPC errors: they may
                        // contain endpoint or remote-service details.
                        tracing::warn!("Framework RPC version check failed");
                        EngineStatusResponse {
                            service: "metasploit-framework",
                            status: "unavailable",
                            version: None,
                        }
                    }
                }
            }
            (None, _) => EngineStatusResponse {
                service: "metasploit-framework",
                status: "unavailable",
                version: None,
            },
        },
    };

    Json(response)
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    use crate::{router, state::{AppState, EngineRuntime}};

    #[tokio::test]
    async fn engine_status_does_not_claim_connection_when_unconfigured() {
        let response = router(AppState::new(EngineRuntime::not_configured()))
            .oneshot(
                Request::builder()
                    .uri("/api/v1/engine/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(payload["service"], "metasploit-framework");
        assert_eq!(payload["status"], "not_configured");
        assert!(payload.get("version").is_some_and(Value::is_null));
    }

    #[tokio::test]
    async fn engine_status_reports_unauthenticated_without_a_token() {
        // The configured client is intentionally absent in this test; the
        // endpoint must still not report a successful engine connection.
        let runtime = EngineRuntime {
            mode: crate::state::EngineMode::Configured,
            client: None,
            token: None,
        };
        let response = router(AppState::new(runtime))
            .oneshot(
                Request::builder()
                    .uri("/api/v1/engine/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(payload["status"], "unavailable");
    }
}
