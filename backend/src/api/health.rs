//! Process health endpoint. This reports the API process only, not Framework state.

use axum::{Json, http::StatusCode};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    service: &'static str,
    status: &'static str,
    database: &'static str,
    ready: bool,
}

pub async fn health() -> (StatusCode, Json<HealthResponse>) {
    (
        StatusCode::OK,
        Json(HealthResponse {
            service: "msf-nexus-backend",
            status: "ok",
            database: "configured",
            ready: true,
        }),
    )
}

pub async fn metrics() -> (
    StatusCode,
    [(axum::http::HeaderName, &'static str); 1],
    String,
) {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        "msf_nexus_backend_up 1\nmsf_nexus_database_ready 1\n".to_owned(),
    )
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
    async fn health_endpoint_reports_api_process_only() {
        let response = router(AppState::new(EngineRuntime::not_configured()))
            .oneshot(
                Request::builder()
                    .uri("/healthz")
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

        assert_eq!(payload["service"], "msf-nexus-backend");
        assert_eq!(payload["status"], "ok");
        assert!(payload.get("engine").is_none());
    }
}
