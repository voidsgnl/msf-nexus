//! Process and Nexus database health. This does not imply Framework connectivity.

use axum::{Json, extract::State, http::StatusCode};
use serde::Serialize;

use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    service: &'static str,
    status: &'static str,
    database: &'static str,
    ready: bool,
}

pub async fn health(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let database_ready = state
        .workspaces
        .as_ref()
        .is_some_and(|store| store.health_check().is_ok());
    let status = if database_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        status,
        Json(HealthResponse {
            service: "msf-nexus-backend",
            status: if database_ready { "ok" } else { "degraded" },
            database: if database_ready {
                "sqlite"
            } else {
                "unavailable"
            },
            ready: database_ready,
        }),
    )
}

pub async fn metrics(
    State(state): State<AppState>,
) -> (
    StatusCode,
    [(axum::http::HeaderName, &'static str); 1],
    String,
) {
    let database_ready = state
        .workspaces
        .as_ref()
        .is_some_and(|store| store.health_check().is_ok());
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        format!(
            "msf_nexus_backend_up 1\nmsf_nexus_database_ready {}\n",
            u8::from(database_ready)
        ),
    )
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    use uuid::Uuid;

    use crate::{
        router,
        state::{AppState, EngineRuntime, WorkspaceStore},
    };

    #[tokio::test]
    async fn health_endpoint_reports_database_unavailable_when_not_configured() {
        let response = router(AppState::new(EngineRuntime::not_configured()))
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(payload["service"], "msf-nexus-backend");
        assert_eq!(payload["status"], "degraded");
        assert_eq!(payload["database"], "unavailable");
        assert_eq!(payload["ready"], false);
        assert!(payload.get("engine").is_none());
    }

    #[tokio::test]
    async fn health_endpoint_checks_the_nexus_sqlite_database() {
        let path = std::env::temp_dir().join(format!("msf-nexus-health-{}.db", Uuid::new_v4()));
        let workspaces = WorkspaceStore::open(&path).unwrap();
        let state =
            AppState::new(EngineRuntime::not_configured()).with_workspaces(Some(workspaces));
        let response = router(state)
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
        assert_eq!(payload["database"], "sqlite");
        assert_eq!(payload["ready"], true);
        let _ = std::fs::remove_file(path);
    }
}
