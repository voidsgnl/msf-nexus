use std::{net::SocketAddr, path::Path, str::FromStr};

use tokio::net::TcpListener;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use msf_nexus_backend::{config::ServerConfig, router, state_from_env};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if Path::new(".env").exists() {
        dotenvy::dotenv()?;
    }

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                "msf_nexus_backend=info,msf_nexus_rpc=debug,tower_http=info".into()
            }),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = ServerConfig::from_env()?;
    let state = state_from_env().await?;
    let worker_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            interval.tick().await;
            msf_nexus_backend::api::tasks::scheduler_tick(worker_state.clone()).await;
            let Some(operations) = worker_state.operations.as_ref() else {
                continue;
            };
            let active = operations.list_active().unwrap_or_default();
            if active.is_empty() {
                continue;
            }
            let Some(session) = worker_state.engine.session.as_ref() else {
                continue;
            };
            let live_jobs = match session.jobs().await {
                Ok(jobs) => jobs,
                Err(_) => continue,
            };
            for operation in active {
                let Some(job_id) = operation.framework_job_id.as_deref() else {
                    continue;
                };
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
                        "worker reconciled missing Framework job",
                    );
                    if let Some(notifications) = worker_state.notifications.as_ref() {
                        let _ = notifications.create(
                            &operation.workspace_id,
                            "scan",
                            "SUCCESS",
                            "Framework job reconciled",
                            &format!("Operation {} completed", operation.id),
                        );
                    }
                    if let Some(audit) = worker_state.audit.as_ref() {
                        let _ = audit.record(
                            Some(&operation.workspace_id),
                            "operation.reconcile",
                            "success",
                            Some(&operation.id),
                        );
                    }
                }
            }
        }
    });
    let address = SocketAddr::from_str(&config.bind_address)?;
    let listener = TcpListener::bind(address).await.map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "Could not bind the MSF Nexus backend to {address}: {error}. Check whether another process is listening on that address."
            ),
        )
    })?;

    tracing::info!(%address, "MSF Nexus backend listening");

    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("Shutdown signal received");
}
