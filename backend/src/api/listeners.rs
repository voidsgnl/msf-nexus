use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use crate::{
    auth::session_cookie,
    state::{AppState, ListenerRecord},
};

#[derive(Deserialize)]
pub struct CreateListenerRequest {
    name: String,
    payload: String,
    lhost: String,
    lport: u16,
    protocol: String,
}

#[derive(Deserialize)]
pub struct GeneratePayloadRequest {
    payload: String,
    lhost: String,
    lport: u16,
    #[serde(default)]
    format: Option<String>,
}

#[derive(Serialize)]
pub struct ListenerListResponse {
    listeners: Vec<ListenerRecord>,
}

fn valid_payload_name(payload: &str) -> bool {
    !payload.is_empty()
        && payload.len() <= 512
        && payload
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '_' | '-' | '.'))
}

fn authenticated(state: &AppState, headers: &HeaderMap, csrf: bool) -> Result<(), StatusCode> {
    let auth = state
        .operator_auth
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());
    let session_id = session_cookie(cookie);
    if csrf {
        let supplied = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok());
        auth.validate_csrf(session_id.as_deref(), supplied)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
    } else {
        auth.validate(session_id.as_deref())
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
    }
    Ok(())
}

fn validate_workspace(state: &AppState, workspace_id: &str) -> Result<(), StatusCode> {
    let workspaces = state
        .workspaces
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if workspaces
        .get(workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .is_none()
    {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(())
}

pub async fn list(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ListenerListResponse>, StatusCode> {
    authenticated(&state, &headers, false)?;
    validate_workspace(&state, &workspace_id)?;
    let listeners = state
        .listeners
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .list(&workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(ListenerListResponse { listeners }))
}

pub async fn create(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateListenerRequest>,
) -> Response {
    if let Err(status) = authenticated(&state, &headers, true) {
        return status.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let name = body.name.trim();
    let payload = body.payload.trim();
    let lhost = body.lhost.trim();
    if name.is_empty()
        || name.len() > 128
        || payload.is_empty()
        || payload.len() > 512
        || lhost.parse::<std::net::IpAddr>().is_err()
        || body.lport == 0
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "Invalid listener configuration."})),
        )
            .into_response();
    }
    let protocol = match body.protocol.to_uppercase().as_str() {
        "HTTP" => "HTTP",
        "HTTPS" => "HTTPS",
        "TCP" => "TCP",
        "DNS" => "DNS",
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "Unsupported listener protocol."})),
            )
                .into_response();
        }
    };
    match state
        .listeners
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
        .and_then(|store| {
            store
                .create(&workspace_id, name, payload, lhost, body.lport, protocol)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
        }) {
        Ok(record) => (StatusCode::CREATED, Json(record)).into_response(),
        Err(status) => status.into_response(),
    }
}

pub async fn start(
    State(state): State<AppState>,
    Path((workspace_id, listener_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = authenticated(&state, &headers, true) {
        return status.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let listener = match state.listeners.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let record = match listener.get(&workspace_id, &listener_id) {
        Ok(Some(record)) => record,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let session = match state.engine.session() {
        Some(session) => session,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    match session
        .start_handler(&record.payload, &record.lhost, record.lport)
        .await
    {
        Ok(result) => {
            let job_id = result
                .get("job_id")
                .and_then(|value| value.as_i64())
                .map(|value| value.to_string())
                .or_else(|| {
                    result
                        .get("job_id")
                        .and_then(|value| value.as_str())
                        .map(str::to_owned)
                });
            match listener.set_status(&workspace_id, &listener_id, "Listening", job_id.as_deref()) {
                Ok(Some(record)) => Json(record).into_response(),
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        Err(_) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "Framework rejected the listener start request."})),
        )
            .into_response(),
    }
}

pub async fn stop(
    State(state): State<AppState>,
    Path((workspace_id, listener_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = authenticated(&state, &headers, true) {
        return status.into_response();
    }
    let listener = match state.listeners.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let record = match listener.get(&workspace_id, &listener_id) {
        Ok(Some(record)) => record,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if let Some(job_id) = record.framework_job_id.as_deref() {
        let session = match state.engine.session() {
            Some(session) => session,
            None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        };
        if session.stop_job(job_id).await.is_err() {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error": "Framework rejected the listener stop request."})),
            )
                .into_response();
        }
    }
    match listener.set_status(&workspace_id, &listener_id, "Paused", None) {
        Ok(Some(record)) => Json(record).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Generate a payload artifact through the Framework's native
/// `module.generate_payload` RPC call. The response carries the base64-encoded
/// artifact plus metadata; no bytes are synthesized locally.
pub async fn generate(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<GeneratePayloadRequest>,
) -> Response {
    if let Err(status) = authenticated(&state, &headers, true) {
        return status.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let payload = body.payload.trim();
    let lhost = body.lhost.trim();
    if !valid_payload_name(payload) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "Invalid payload module name."})),
        )
            .into_response();
    }
    if lhost.parse::<std::net::IpAddr>().is_err() || body.lport == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "A valid LHOST and LPORT are required."})),
        )
            .into_response();
    }
    let format = match body
        .format
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) if value.len() <= 32 && value.chars().all(|ch| ch.is_ascii_alphanumeric()) => {
            value.to_owned()
        }
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "Unsupported payload format."})),
            )
                .into_response();
        }
        None => "elf".to_owned(),
    };
    let session = match state.engine.session() {
        Some(session) => session,
        None => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": "Framework session unavailable."})),
            )
                .into_response();
        }
    };
    let mut datastore = serde_json::Map::new();
    datastore.insert("LHOST".to_owned(), serde_json::json!(lhost));
    datastore.insert("LPORT".to_owned(), serde_json::json!(body.lport.to_string()));
    match session.generate_payload(payload, datastore).await {
        Ok(result) => {
            // The Framework returns the raw artifact under different keys
            // depending on version (`payload`, `raw` or an encoded string).
            let artifact = result
                .get("payload")
                .or_else(|| result.get("raw"))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let encoded = match &artifact {
                serde_json::Value::String(text) => {
                    base64_encode(text.as_bytes())
                }
                serde_json::Value::Array(bytes) => {
                    let packed: Vec<u8> = bytes
                        .iter()
                        .filter_map(|value| value.as_u64().and_then(|num| u8::try_from(num).ok()))
                        .collect();
                    base64_encode(&packed)
                }
                _ => String::new(),
            };
            if encoded.is_empty() {
                tracing::warn!("Framework generate_payload returned no usable artifact");
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({
                        "error": "The Framework did not return a payload artifact."
                    })),
                )
                    .into_response();
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "workspace_id": workspace_id,
                    "payload": payload,
                    "lhost": lhost,
                    "lport": body.lport,
                    "format": format,
                    "source": "module.generate_payload",
                    "artifact_base64": encoded,
                    "bytes": (encoded.len() as f64 * 3.0 / 4.0).round() as u64,
                })),
            )
                .into_response()
        }
        Err(error) => {
            tracing::warn!(%error, "Framework payload generation failed");
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({
                    "error": "The Framework rejected the payload generation request."
                })),
            )
                .into_response()
        }
    }
}

fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triplet = (b0 << 16) | (b1 << 8) | b2;
        let indices = [
            (triplet >> 18) & 0x3F,
            (triplet >> 12) & 0x3F,
            (triplet >> 6) & 0x3F,
            triplet & 0x3F,
        ];
        for (position, index) in indices.iter().enumerate() {
            let padding = match chunk.len() {
                1 => position >= 2,
                2 => position == 3,
                _ => false,
            };
            if padding {
                output.push('=');
            } else {
                output.push(ALPHABET[*index as usize] as char);
            }
        }
    }
    output
}
