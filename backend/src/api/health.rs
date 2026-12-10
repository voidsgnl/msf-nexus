//! Process and Nexus database health. This does not imply Framework connectivity.

use axum::{Json, extract::State, http::StatusCode};
use serde::Serialize;
use std::sync::{Mutex, OnceLock};

use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    service: &'static str,
    status: &'static str,
    database: &'static str,
    ready: bool,
    process_cpu_percent: Option<f64>,
    process_memory_mb: Option<f64>,
}

fn process_ticks() -> Option<(u64, u64)> {
    let process_stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let after_command = process_stat.rsplit_once(')')?.1;
    let fields = after_command.split_whitespace().collect::<Vec<_>>();
    let user_ticks = fields.get(11)?.parse::<u64>().ok()?;
    let system_ticks = fields.get(12)?.parse::<u64>().ok()?;
    let process = user_ticks.saturating_add(system_ticks);

    let system_stat = std::fs::read_to_string("/proc/stat").ok()?;
    let cpu_line = system_stat.lines().find(|line| line.starts_with("cpu "))?;
    let total = cpu_line
        .split_whitespace()
        .skip(1)
        .filter_map(|value| value.parse::<u64>().ok())
        .sum::<u64>();
    Some((process, total))
}

fn process_memory_mb() -> Option<f64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let resident_kb = status
        .lines()
        .find(|line| line.starts_with("VmRSS:"))?
        .split_whitespace()
        .nth(1)?
        .parse::<f64>()
        .ok()?;
    Some(resident_kb / 1024.0)
}

fn process_cpu_percent() -> Option<f64> {
    static LAST_TICKS: OnceLock<Mutex<Option<(u64, u64)>>> = OnceLock::new();
    let current = process_ticks()?;
    let previous = LAST_TICKS.get_or_init(|| Mutex::new(None));
    let mut previous = previous.lock().ok()?;
    let result = previous.and_then(|(old_process, old_total)| {
        let process_delta = current.0.saturating_sub(old_process) as f64;
        let total_delta = current.1.saturating_sub(old_total) as f64;
        if total_delta == 0.0 {
            return None;
        }
        let cores = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1) as f64;
        Some((process_delta / total_delta * cores * 100.0).min(cores * 100.0))
    });
    *previous = Some(current);
    result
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
            process_cpu_percent: process_cpu_percent(),
            process_memory_mb: process_memory_mb(),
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
            "msf_nexus_backend_up 1\nmsf_nexus_database_ready {}\nmsf_nexus_process_cpu_percent {}\nmsf_nexus_process_memory_mb {}\n",
            u8::from(database_ready),
            process_cpu_percent()
                .map(|value| value.to_string())
                .unwrap_or_else(|| "NaN".to_owned()),
            process_memory_mb()
                .map(|value| value.to_string())
                .unwrap_or_else(|| "NaN".to_owned())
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
