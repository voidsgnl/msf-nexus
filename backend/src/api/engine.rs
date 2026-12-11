//! Framework engine status and explicit RPC session recovery endpoints.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use msf_nexus_rpc::{
    RpcConfig, RpcError, RpcProtocol, auth::session::FrameworkSession, client::RpcClient,
    transport::msgpack::MessagePackTransport,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    auth::session_cookie,
    state::{AppState, EngineMode, RpcConnectionProfile},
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcConnectRequest {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default = "default_service_path")]
    pub service_path: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub token: String,
    #[serde(default = "default_connection_mode")]
    pub connection_mode: String,
    #[serde(default = "default_true")]
    pub auto_reconnect: bool,
    #[serde(default = "default_retry_interval")]
    pub retry_interval_sec: u32,
}

fn default_transport() -> String {
    "https".to_owned()
}
fn default_service_path() -> String {
    "/api/".to_owned()
}
fn default_protocol() -> String {
    "msgpack".to_owned()
}
fn default_timeout_ms() -> u64 {
    15_000
}
fn default_connection_mode() -> String {
    "websocket".to_owned()
}
fn default_true() -> bool {
    true
}
fn default_retry_interval() -> u32 {
    5
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineConnectionResponse {
    pub service: &'static str,
    pub status: &'static str,
    pub version: Option<Value>,
    pub can_reconnect: bool,
    pub profile: Option<RpcConnectionProfile>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineTestResponse {
    pub ok: bool,
    pub status: &'static str,
    pub latency_ms: u64,
    pub version: Option<Value>,
    pub message: String,
}

fn status_response(status: &'static str, version: Option<Value>) -> EngineStatusResponse {
    EngineStatusResponse {
        service: "metasploit-framework",
        status,
        version,
    }
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn operator_session(
    state: &AppState,
    headers: &HeaderMap,
    require_csrf: bool,
) -> Result<String, StatusCode> {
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
            .map(|session| session.role)
            .map_err(|_| StatusCode::UNAUTHORIZED)
    } else {
        auth.validate(session_id.as_deref())
            .map(|session| session.role)
            .map_err(|_| StatusCode::UNAUTHORIZED)
    }
}

/// Service-manager access is operator-authenticated when Nexus auth is configured.
/// For a default single-user local install without operator credentials, allow only
/// requests proxied from a loopback-origin web UI. The Next.js proxy validates the
/// browser Origin before forwarding this header.
fn service_operator_session(
    state: &AppState,
    headers: &HeaderMap,
    require_csrf: bool,
) -> Result<String, StatusCode> {
    if state.operator_auth.is_some() {
        return operator_session(state, headers, require_csrf);
    }
    if std::env::var("NEXUS_REQUIRE_AUTH").is_ok_and(|value| value.eq_ignore_ascii_case("true")) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .ok_or(StatusCode::FORBIDDEN)?;
    let configured_origin = std::env::var("NEXUS_WEB_ORIGIN").ok();
    let allowed = if let Some(configured) = configured_origin {
        origin == configured
    } else {
        origin.starts_with("http://localhost:")
            || origin.starts_with("https://localhost:")
            || origin.starts_with("http://127.0.0.1:")
            || origin.starts_with("https://127.0.0.1:")
    };
    if !allowed {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok("operator".to_owned())
}

fn build_candidate_config(
    request: &RpcConnectRequest,
    max_timeout_ms: u64,
) -> Result<(RpcConfig, String, String), String> {
    let protocol_str = request.protocol.trim().to_ascii_lowercase();
    if protocol_str != "msgpack" {
        return Err(
            "Only the MessagePack RPC protocol (msgpack) is supported for live connections."
                .to_owned(),
        );
    }

    let clamped_timeout = request.timeout_ms.clamp(1_000, max_timeout_ms);
    let config = RpcConfig::from_parts(
        &request.transport,
        &request.host,
        request.port,
        &request.service_path,
        RpcProtocol::MessagePack,
        Duration::from_millis(clamped_timeout),
    )
    .map_err(|error| match error {
        RpcError::Configuration(msg) => msg,
        _ => "Invalid RPC endpoint configuration.".to_owned(),
    })?;

    let connection_mode = match request.connection_mode.trim().to_ascii_lowercase().as_str() {
        "polling" => "polling".to_owned(),
        _ => "websocket".to_owned(),
    };
    let normalized_path = config.endpoint.path().to_owned();
    Ok((config, normalized_path, connection_mode))
}

fn classify_rpc_error(error: &RpcError) -> (&'static str, &'static str) {
    match error {
        RpcError::Authentication => (
            "unauthenticated",
            "Framework RPC authentication failed. Verify the username/password or auth token.",
        ),
        RpcError::Timeout => (
            "unavailable",
            "Framework RPC endpoint timed out. Verify host, port, and firewall reachability.",
        ),
        RpcError::Configuration(_) => ("invalid_config", "Invalid RPC endpoint configuration."),
        RpcError::Protocol(_) | RpcError::Decode(_) => (
            "unavailable",
            "Endpoint responded but did not speak Metasploit MessagePack RPC.",
        ),
        RpcError::Transport(_) | RpcError::Framework(_) => (
            "unavailable",
            "Could not reach the configured Framework RPC endpoint.",
        ),
    }
}

async fn probe_engine_status(state: &AppState) -> (&'static str, Option<Value>) {
    match state.engine.mode() {
        EngineMode::NotConfigured => ("not_configured", None),
        EngineMode::UnsupportedProtocol => ("unsupported_protocol", None),
        EngineMode::Configured => match state.engine.session() {
            None => ("unauthenticated", None),
            Some(session) => {
                if !session.is_authenticated().await {
                    ("unauthenticated", None)
                } else {
                    match session.version().await {
                        Ok(version) => ("connected", Some(version)),
                        Err(_) => {
                            // Do not serialize raw RPC errors: they may contain
                            // endpoint or remote-service details.
                            tracing::warn!("Framework RPC version check failed");
                            ("unavailable", None)
                        }
                    }
                }
            }
        },
    }
}

pub async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineStatusResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;
    let (status, version) = probe_engine_status(&state).await;
    Ok(Json(status_response(status, version)))
}

/// Inspect active runtime RPC connection status and non-secret profile metadata.
pub async fn connection_info(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineConnectionResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;
    let (status, version) = probe_engine_status(&state).await;
    let profile = state.engine.profile().or_else(|| {
        state
            .engine_connections
            .as_ref()
            .and_then(|store| store.get().ok().flatten())
            .map(|mut saved| {
                saved.source = "saved".to_owned();
                saved
            })
    });

    Ok(Json(EngineConnectionResponse {
        service: "metasploit-framework",
        status,
        version,
        can_reconnect: state.engine.has_credentials(),
        profile,
    }))
}

/// Test a candidate Framework RPC endpoint without altering the active runtime connection.
pub async fn test_connection(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RpcConnectRequest>,
) -> Response {
    let role = match operator_session(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }

    let started = Instant::now();
    let (config, _path, _mode) = match build_candidate_config(&body, 15_000) {
        Ok(parsed) => parsed,
        Err(message) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(EngineTestResponse {
                    ok: false,
                    status: "invalid_config",
                    latency_ms: started.elapsed().as_millis() as u64,
                    version: None,
                    message,
                }),
            )
                .into_response();
        }
    };

    let username = body.username.trim();
    let password = body.password.as_str();
    let token = body.token.trim();

    if token.is_empty() && (username.is_empty() || password.is_empty()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(EngineTestResponse {
                ok: false,
                status: "invalid_config",
                latency_ms: started.elapsed().as_millis() as u64,
                version: None,
                message: "Provide either an RPC username and password, or an RPC auth token."
                    .to_owned(),
            }),
        )
            .into_response();
    }

    let transport = match MessagePackTransport::new(config) {
        Ok(t) => t,
        Err(error) => {
            let (status, message) = classify_rpc_error(&error);
            return (
                StatusCode::BAD_REQUEST,
                Json(EngineTestResponse {
                    ok: false,
                    status,
                    latency_ms: started.elapsed().as_millis() as u64,
                    version: None,
                    message: message.to_owned(),
                }),
            )
                .into_response();
        }
    };

    let client = Arc::new(RpcClient::new(Arc::new(transport)));
    let session = if !token.is_empty() {
        FrameworkSession::with_existing_token(client, SecretString::new(token.to_owned().into()))
    } else {
        let candidate = FrameworkSession::new(client);
        if let Err(error) = candidate
            .login(username.to_owned(), password.to_owned())
            .await
        {
            let (status, message) = classify_rpc_error(&error);
            return (
                StatusCode::OK,
                Json(EngineTestResponse {
                    ok: false,
                    status,
                    latency_ms: started.elapsed().as_millis() as u64,
                    version: None,
                    message: message.to_owned(),
                }),
            )
                .into_response();
        }
        candidate
    };

    let version_result = session.version().await;
    if token.is_empty() {
        // Release ephemeral login token created exclusively for this test probe.
        let _ = session.logout().await;
    }

    match version_result {
        Ok(version) => Json(EngineTestResponse {
            ok: true,
            status: "connected",
            latency_ms: started.elapsed().as_millis() as u64,
            version: Some(version),
            message: "Verified Framework RPC handshake and core.version response.".to_owned(),
        })
        .into_response(),
        Err(error) => {
            let (status, message) = classify_rpc_error(&error);
            Json(EngineTestResponse {
                ok: false,
                status,
                latency_ms: started.elapsed().as_millis() as u64,
                version: None,
                message: message.to_owned(),
            })
            .into_response()
        }
    }
}

/// Validate, authenticate, and hot-swap the active server-side Framework RPC connection.
pub async fn connect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RpcConnectRequest>,
) -> Response {
    let role = match operator_session(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }

    let (config, normalized_path, connection_mode) = match build_candidate_config(&body, 120_000) {
        Ok(parsed) => parsed,
        Err(message) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response();
        }
    };

    let username = body.username.trim().to_owned();
    let password = body.password.clone();
    let token = body.token.trim().to_owned();

    if token.is_empty() && (username.is_empty() || password.is_empty()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "Provide either an RPC username and password, or an RPC auth token."
            })),
        )
            .into_response();
    }

    let endpoint_host = config
        .endpoint
        .host_str()
        .unwrap_or(body.host.trim())
        .to_owned();
    let endpoint_port = config.endpoint.port_or_known_default().unwrap_or(body.port);
    let endpoint_transport = config.endpoint.scheme().to_owned();
    let timeout_ms = config.timeout.as_millis() as u64;

    let transport = match MessagePackTransport::new(config) {
        Ok(t) => t,
        Err(error) => {
            let (_status, message) = classify_rpc_error(&error);
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response();
        }
    };

    let client = Arc::new(RpcClient::new(Arc::new(transport)));
    let (session, stored_credentials, auth_mode) = if !token.is_empty() {
        (
            Arc::new(FrameworkSession::with_existing_token(
                client,
                SecretString::new(token.into()),
            )),
            None,
            "token",
        )
    } else {
        let candidate = Arc::new(FrameworkSession::new(client));
        if let Err(error) = candidate.login(username.clone(), password.clone()).await {
            let (status, message) = classify_rpc_error(&error);
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": message, "status": status })),
            )
                .into_response();
        }
        (
            candidate,
            Some((username.clone(), SecretString::new(password.into()))),
            "credentials",
        )
    };

    let version = match session.version().await {
        Ok(version) => version,
        Err(error) => {
            if auth_mode == "credentials" {
                let _ = session.logout().await;
            }
            let (status, message) = classify_rpc_error(&error);
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": message, "status": status })),
            )
                .into_response();
        }
    };

    let now = now_epoch_secs();
    let profile = RpcConnectionProfile {
        host: endpoint_host,
        port: endpoint_port,
        transport: endpoint_transport,
        service_path: normalized_path,
        protocol: "msgpack".to_owned(),
        timeout_ms,
        username,
        connection_mode,
        auto_reconnect: body.auto_reconnect,
        retry_interval_sec: body.retry_interval_sec.clamp(2, 300),
        auth_mode: auth_mode.to_owned(),
        source: "runtime".to_owned(),
        connected_at: Some(now),
        updated_at: now,
    };

    if let Some(store) = state.engine_connections.as_ref()
        && let Err(error) = store.save(&profile)
    {
        tracing::warn!(error = %error, "Could not persist non-secret RPC profile metadata");
    }

    let previous = state
        .engine
        .swap_connection(session, stored_credentials, profile.clone());
    if let Some(old_session) = previous {
        let _ = old_session.logout().await;
    }

    tracing::info!("Active Framework RPC connection updated at runtime");
    Json(EngineConnectionResponse {
        service: "metasploit-framework",
        status: "connected",
        version: Some(version),
        can_reconnect: state.engine.has_credentials(),
        profile: Some(profile),
    })
    .into_response()
}

/// Gracefully disconnect the active Framework RPC session and clear server-side credentials.
pub async fn disconnect(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineConnectionResponse>, StatusCode> {
    let role = operator_session(&state, &headers, true)?;
    if role != "operator" {
        return Err(StatusCode::FORBIDDEN);
    }

    if let Some(previous) = state.engine.disconnect() {
        let _ = previous.logout().await;
    }

    tracing::info!("Active Framework RPC session disconnected by operator");
    Ok(Json(EngineConnectionResponse {
        service: "metasploit-framework",
        status: "not_configured",
        version: None,
        can_reconnect: false,
        profile: state.engine.profile(),
    }))
}

/// Explicitly obtain a fresh Framework RPC token and verify the connection.
/// The endpoint never starts, stops, or manages the Framework process.
pub async fn reconnect(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineStatusResponse>, StatusCode> {
    let role = operator_session(&state, &headers, true)?;
    if role != "operator" {
        return Err(StatusCode::FORBIDDEN);
    }

    let mode = state.engine.mode();
    if mode != EngineMode::Configured {
        let status = match mode {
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

    let Some(session) = state.engine.session() else {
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

    let Some(session) = state.engine.session() else {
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

    let Some(session) = state.engine.session() else {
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

/// Load the live inventory for the Framework workspace currently selected by the operator.
pub async fn inventory(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(status) = operator_session(&state, &headers, false) {
        return status.into_response();
    }

    let Some(session) = state.engine.session() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !session.is_authenticated().await {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    match session.workspace_inventory().await {
        Ok(items) => Json(EngineInventoryResponse {
            inventory: "workspace",
            items,
        })
        .into_response(),
        Err(error) => {
            tracing::warn!(error = %error, "Framework workspace inventory request failed");
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": "Framework workspace inventory could not be loaded.",
                    "detail": error.to_string()
                })),
            )
                .into_response()
        }
    }
}

pub async fn hosts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;

    let Some(session) = state.engine.session() else {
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

/// Retrieve credential records from the active Framework database workspace.
pub async fn credentials(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;
    let session = state.engine.session().ok_or(StatusCode::UNAUTHORIZED)?;
    if !session.is_authenticated().await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let items = session.db_creds().await.map_err(|error| {
        tracing::warn!(error = %error, "Framework credential inventory request failed");
        StatusCode::BAD_GATEWAY
    })?;
    Ok(Json(EngineInventoryResponse {
        inventory: "credentials",
        items,
    }))
}

/// Retrieve loot metadata from the active Framework database workspace.
pub async fn loot(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;
    let session = state.engine.session().ok_or(StatusCode::UNAUTHORIZED)?;
    if !session.is_authenticated().await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let items = session.db_loots().await.map_err(|error| {
        tracing::warn!(error = %error, "Framework loot inventory request failed");
        StatusCode::BAD_GATEWAY
    })?;
    Ok(Json(EngineInventoryResponse {
        inventory: "loot",
        items,
    }))
}

pub async fn stop_session(
    State(state): State<AppState>,
    axum::extract::Path((_workspace_id, session_id)): axum::extract::Path<(String, u32)>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, true)?;

    let session = state.engine.session().ok_or(StatusCode::UNAUTHORIZED)?;
    let inventory = session
        .sessions()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let session_key = session_id.to_string();
    if inventory.get(&session_key).is_none() {
        return Err(StatusCode::NOT_FOUND);
    }

    let result = session
        .stop_session(session_id)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(EngineInventoryResponse {
        inventory: "session_stop",
        items: result,
    }))
}

#[derive(Debug, Deserialize)]
pub struct SessionInput {
    data: String,
}

/// Read pending output from an active interactive Framework session.
pub async fn session_read(
    State(state): State<AppState>,
    axum::extract::Path(session_id): axum::extract::Path<u32>,
    headers: HeaderMap,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, false)?;
    let session = state.engine.session().ok_or(StatusCode::UNAUTHORIZED)?;
    let result = session
        .session_interactive_read(session_id)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(EngineInventoryResponse {
        inventory: "session_output",
        items: result,
    }))
}

/// Send input to an active interactive Framework session.
pub async fn session_write(
    State(state): State<AppState>,
    axum::extract::Path(session_id): axum::extract::Path<u32>,
    headers: HeaderMap,
    Json(input): Json<SessionInput>,
) -> Result<Json<EngineInventoryResponse>, StatusCode> {
    operator_session(&state, &headers, true)?;
    if input.data.is_empty() || input.data.chars().count() > 10_000 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let session = state.engine.session().ok_or(StatusCode::UNAUTHORIZED)?;
    let inventory = session
        .sessions()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if inventory.get(session_id.to_string()).is_none() {
        return Err(StatusCode::NOT_FOUND);
    }
    let result = session
        .session_interactive_write(session_id, &input.data)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(EngineInventoryResponse {
        inventory: "session_input",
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
    let session = state.engine.session().ok_or(StatusCode::UNAUTHORIZED)?;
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
    let session = state.engine.session().ok_or(StatusCode::UNAUTHORIZED)?;
    let jobs = session.jobs().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    if jobs.get(job_id.as_str()).is_none() && jobs.get(format!("job_{job_id}").as_str()).is_none() {
        return Err(StatusCode::NOT_FOUND);
    }
    let result = session
        .stop_job(&job_id)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let confirmation = session.jobs().await.unwrap_or_else(|_| json!({}));
    Ok(Json(EngineInventoryResponse {
        inventory: "job_stop",
        items: json!({"result": result, "jobs": confirmation}),
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkServiceStartRequest {
    pub port: u16,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkServicePortQuery {
    #[serde(default = "default_rpc_port")]
    pub port: u16,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkServiceStopRequest {
    #[serde(default = "default_rpc_port")]
    pub port: u16,
}

fn default_rpc_port() -> u16 {
    55_553
}

/// Inspect local msfrpcd availability, listener state, and Nexus process ownership.
pub async fn service_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<FrameworkServicePortQuery>,
) -> Result<Json<crate::framework_service::FrameworkServiceStatus>, StatusCode> {
    service_operator_session(&state, &headers, false)?;
    if query.port == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Json(state.framework_service.status(query.port).await))
}

/// Start a local Framework RPC daemon, or report an already-running external daemon.
pub async fn service_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<FrameworkServiceStartRequest>,
) -> Response {
    let role = match service_operator_session(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }

    let password = SecretString::new(body.password.into());
    match state
        .framework_service
        .start(body.port, &body.username, &password)
        .await
    {
        Ok(status) => Json(status).into_response(),
        Err(error) => {
            let status = match &error {
                crate::framework_service::FrameworkServiceError::InvalidCredentials
                | crate::framework_service::FrameworkServiceError::InvalidPort
                | crate::framework_service::FrameworkServiceError::AlreadyManaged => {
                    StatusCode::BAD_REQUEST
                }
                crate::framework_service::FrameworkServiceError::NotInstalled => {
                    StatusCode::NOT_FOUND
                }
                crate::framework_service::FrameworkServiceError::Spawn(_)
                | crate::framework_service::FrameworkServiceError::Exited
                | crate::framework_service::FrameworkServiceError::ReadinessTimeout
                | crate::framework_service::FrameworkServiceError::Stop(_) => {
                    StatusCode::BAD_GATEWAY
                }
            };
            (status, Json(json!({ "error": error.to_string() }))).into_response()
        }
    }
}

/// Stop only the local msfrpcd child process started by this Nexus backend.
pub async fn service_stop(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<FrameworkServiceStopRequest>,
) -> Response {
    let role = match service_operator_session(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }

    let current = state.framework_service.status(body.port).await;
    if current.ownership == "nexus" {
        if let Some(previous) = state.engine.disconnect() {
            let _ = previous.logout().await;
        }
    }
    match state.framework_service.stop(body.port).await {
        Ok(status) => Json(status).into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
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

    #[tokio::test]
    async fn connect_and_disconnect_reject_requests_without_operator_session() {
        let connect_res = router(AppState::new(EngineRuntime::not_configured()))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/engine/connect")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(connect_res.status(), StatusCode::SERVICE_UNAVAILABLE);

        let disconnect_res = router(AppState::new(EngineRuntime::not_configured()))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/engine/disconnect")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disconnect_res.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
