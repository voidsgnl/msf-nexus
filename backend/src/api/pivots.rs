//! Workspace-scoped Pivots & Routing API with SQLite persistence and Metasploit RPC dispatch.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    time::Instant,
};

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    auth::session_cookie,
    state::{AppState, PivotRecord},
};

const MAX_SAFE_HOP_LAYERS: usize = 3;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePivotRequest {
    pub kind: String,
    #[serde(default)]
    pub subnet: String,
    #[serde(default)]
    pub netmask: String,
    #[serde(default)]
    pub gateway_session_id: String,
    #[serde(default)]
    pub gateway_label: String,
    #[serde(default)]
    pub gateway_ip: Option<String>,
    #[serde(default)]
    pub local_bind_host: String,
    #[serde(default)]
    pub local_port: Option<u16>,
    #[serde(default)]
    pub remote_host: String,
    #[serde(default)]
    pub remote_port: Option<u16>,
    #[serde(default = "default_true")]
    pub auto_register: bool,
    #[serde(default = "default_true")]
    pub enforce_hop_limit: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PivotListResponse {
    pub engine_connected: bool,
    pub pivots: Vec<PivotRecord>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PivotMutationResponse {
    pub engine_connected: bool,
    pub dispatched: bool,
    pub command_preview: String,
    pub message: String,
    pub pivot: PivotRecord,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PivotTestResponse {
    pub ok: bool,
    pub engine_connected: bool,
    pub latency_ms: Option<u64>,
    pub message: String,
    pub pivot: PivotRecord,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PivotFlushResponse {
    pub removed: usize,
    pub engine_connected: bool,
    pub message: String,
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn authenticated(state: &AppState, headers: &HeaderMap, csrf: bool) -> Result<String, StatusCode> {
    if let Some(auth) = state.operator_auth.as_ref() {
        let cookie = headers
            .get(header::COOKIE)
            .and_then(|value| value.to_str().ok());
        let session_id = session_cookie(cookie);
        if csrf {
            let supplied = headers
                .get("x-csrf-token")
                .and_then(|value| value.to_str().ok());
            return auth
                .validate_csrf(session_id.as_deref(), supplied)
                .map(|session| session.role)
                .map_err(|_| StatusCode::UNAUTHORIZED);
        }
        return auth
            .validate(session_id.as_deref())
            .map(|session| session.role)
            .map_err(|_| StatusCode::UNAUTHORIZED);
    }

    if std::env::var("NEXUS_REQUIRE_AUTH").is_ok_and(|value| value.eq_ignore_ascii_case("true")) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .ok_or(StatusCode::FORBIDDEN)?;
    let allowed = if let Ok(configured) = std::env::var("NEXUS_WEB_ORIGIN") {
        origin == configured
    } else {
        origin.starts_with("http://localhost:")
            || origin.starts_with("https://localhost:")
            || origin.starts_with("http://127.0.0.1:")
            || origin.starts_with("https://127.0.0.1:")
    };
    if allowed {
        Ok("operator".to_owned())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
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

fn prefix_to_netmask(prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        return Ipv4Addr::new(0, 0, 0, 0);
    }
    let mask = !0u32 << (32 - prefix);
    Ipv4Addr::from(mask)
}

fn netmask_to_prefix(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones() as u8;
    if ones + (bits.trailing_zeros() as u8) == 32 {
        Some(ones)
    } else {
        None
    }
}

fn parse_netmask_spec(raw: &str) -> Option<(Ipv4Addr, u8)> {
    let token = raw.split_whitespace().next().unwrap_or("").trim();
    if token.is_empty() {
        return Some((Ipv4Addr::new(255, 255, 255, 0), 24));
    }
    let addr = token.parse::<Ipv4Addr>().ok()?;
    let prefix = netmask_to_prefix(addr)?;
    Some((addr, prefix))
}

fn parse_ipv4_subnet(
    raw_subnet: &str,
    raw_netmask: &str,
) -> Result<(String, String, String), String> {
    let trimmed = raw_subnet.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err(
            "Target subnet must be a valid IPv4 address or CIDR (for example 192.168.50.0/24)."
                .to_owned(),
        );
    }

    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let addr = ip_part
            .parse::<Ipv4Addr>()
            .map_err(|_| "Subnet IP must be a valid IPv4 address.".to_owned())?;
        let prefix = prefix_part
            .parse::<u8>()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or_else(|| "CIDR prefix length must be between 0 and 32.".to_owned())?;
        let mask = prefix_to_netmask(prefix);
        let cidr = format!("{addr}/{prefix}");
        let mask_label = format!("{mask} (/{prefix})");
        Ok((cidr, addr.to_string(), mask_label))
    } else {
        let addr = trimmed
            .parse::<Ipv4Addr>()
            .map_err(|_| "Target subnet must be a valid IPv4 address or CIDR.".to_owned())?;
        let (mask, prefix) = parse_netmask_spec(raw_netmask).ok_or_else(|| {
            "Netmask must be a valid IPv4 subnet mask (for example 255.255.255.0).".to_owned()
        })?;
        let cidr = format!("{addr}/{prefix}");
        let mask_label = format!("{mask} (/{prefix})");
        Ok((cidr, addr.to_string(), mask_label))
    }
}

fn is_valid_hostname_or_ip(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn parse_gateway_session_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unassigned") {
        return Ok("unassigned".to_owned());
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Gateway session ID must be a positive integer.".to_owned());
    }
    let parsed = trimmed
        .parse::<u32>()
        .map_err(|_| "Gateway session ID is out of range.".to_owned())?;
    if parsed == 0 {
        return Err("Gateway session ID must be greater than zero.".to_owned());
    }
    Ok(parsed.to_string())
}

fn parse_local_bind_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "127.0.0.1" {
        return Ok("127.0.0.1".to_owned());
    }
    if trimmed == "0.0.0.0" {
        return Ok("0.0.0.0".to_owned());
    }
    Err("Local bind address must be 127.0.0.1 or 0.0.0.0.".to_owned())
}

fn sanitize_label(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn command_preview_for(record: &PivotRecord) -> String {
    match record.kind.as_str() {
        "Autoroute" => {
            let subnet_ip = record
                .destination
                .split('/')
                .next()
                .unwrap_or(&record.destination);
            let mask_dotted = record
                .netmask
                .as_deref()
                .and_then(|m| m.split_whitespace().next())
                .unwrap_or("255.255.255.0");
            format!(
                "msf6 > route add {subnet_ip} {mask_dotted} {}",
                record.gateway_session_id
            )
        }
        "SOCKS5" | "SOCKS4a" => {
            let port = record.local_port.unwrap_or(1080);
            let version = if record.kind == "SOCKS5" { "5" } else { "4a" };
            format!(
                "msf6 > use auxiliary/server/socks_proxy; set SRVPORT {port}; set VERSION {version}; run -j"
            )
        }
        "PortForward" => {
            let lport = record.local_port.unwrap_or(8443);
            let rport = record.remote_port.unwrap_or(443);
            let rhost = record.remote_host.as_deref().unwrap_or("127.0.0.1");
            format!("meterpreter > portfwd add -l {lport} -p {rport} -r {rhost}")
        }
        _ => String::new(),
    }
}

fn extract_job_id(value: &Value) -> Option<String> {
    value.get("job_id").and_then(|v| {
        v.as_i64()
            .map(|n| n.to_string())
            .or_else(|| v.as_str().map(str::to_owned))
    })
}

fn session_exists(sessions: &Value, session_id: &str) -> bool {
    let map = sessions.get("sessions").unwrap_or(sessions);
    map.get(session_id).is_some()
}

fn job_exists(jobs: &Value, job_id: &str) -> bool {
    let map = jobs.get("jobs").unwrap_or(jobs);
    map.get(job_id).is_some() || map.get(format!("job_{job_id}")).is_some()
}

async fn dispatch_pivot_to_engine(
    state: &AppState,
    record: &PivotRecord,
) -> Result<(Option<String>, u64, String), String> {
    let started = Instant::now();
    let session = state
        .engine
        .session()
        .ok_or_else(|| "Framework RPC is not connected.".to_owned())?;
    if !session.is_authenticated().await {
        return Err("Framework RPC session is not authenticated.".to_owned());
    }

    match record.kind.as_str() {
        "Autoroute" => {
            let sid: u32 = record.gateway_session_id.parse().map_err(|_| {
                "Select an active numeric gateway session before activating an Autoroute."
                    .to_owned()
            })?;
            let live_sessions = session
                .sessions()
                .await
                .map_err(|_| "Could not query live Framework sessions.".to_owned())?;
            if !session_exists(&live_sessions, &record.gateway_session_id) {
                return Err(format!(
                    "Gateway Session #{} is not active on the connected Framework instance.",
                    record.gateway_session_id
                ));
            }
            let subnet_ip = record
                .destination
                .split('/')
                .next()
                .unwrap_or(&record.destination);
            let mask_dotted = record
                .netmask
                .as_deref()
                .and_then(|m| m.split_whitespace().next())
                .unwrap_or("255.255.255.0");

            let mut datastore = Map::new();
            datastore.insert("SESSION".to_owned(), Value::from(sid));
            datastore.insert("SUBNET".to_owned(), Value::from(subnet_ip));
            datastore.insert("NETMASK".to_owned(), Value::from(mask_dotted));
            datastore.insert("CMD".to_owned(), Value::from("add"));

            let result = session
                .module_execute("post", "multi/manage/autoroute", datastore)
                .await
                .map_err(|_| {
                    "Framework rejected post/multi/manage/autoroute execution.".to_owned()
                })?;
            let job_id = extract_job_id(&result);
            let latency_ms = started.elapsed().as_millis().max(1) as u64;
            Ok((
                job_id,
                latency_ms,
                format!(
                    "Registered autoroute {} via Session #{} on Metasploit Framework.",
                    record.destination, sid
                ),
            ))
        }
        "SOCKS5" | "SOCKS4a" => {
            let bind_host = record
                .local_bind
                .split(':')
                .next()
                .filter(|h| *h == "127.0.0.1" || *h == "0.0.0.0")
                .unwrap_or("127.0.0.1");
            let port = record
                .local_port
                .ok_or_else(|| "SOCKS proxy rule is missing a local bind port.".to_owned())?;
            let version = if record.kind == "SOCKS5" { "5" } else { "4a" };

            let mut datastore = Map::new();
            datastore.insert("SRVHOST".to_owned(), Value::from(bind_host));
            datastore.insert("SRVPORT".to_owned(), Value::from(port));
            datastore.insert("VERSION".to_owned(), Value::from(version));

            let result = session
                .module_execute("auxiliary", "server/socks_proxy", datastore)
                .await
                .map_err(|_| {
                    "Framework rejected auxiliary/server/socks_proxy execution.".to_owned()
                })?;
            let job_id = extract_job_id(&result);
            let latency_ms = started.elapsed().as_millis().max(1) as u64;
            Ok((
                job_id,
                latency_ms,
                format!(
                    "Started {} proxy on {}:{} via Metasploit Framework.",
                    record.kind, bind_host, port
                ),
            ))
        }
        "PortForward" => {
            let sid: u32 = record.gateway_session_id.parse().map_err(|_| {
                "Select an active numeric gateway session before activating a Port Forward."
                    .to_owned()
            })?;
            let live_sessions = session
                .sessions()
                .await
                .map_err(|_| "Could not query live Framework sessions.".to_owned())?;
            if !session_exists(&live_sessions, &record.gateway_session_id) {
                return Err(format!(
                    "Gateway Session #{} is not active on the connected Framework instance.",
                    record.gateway_session_id
                ));
            }
            let lport = record
                .local_port
                .ok_or_else(|| "Port forward rule is missing a local port.".to_owned())?;
            let rport = record
                .remote_port
                .ok_or_else(|| "Port forward rule is missing a remote port.".to_owned())?;
            let rhost = record
                .remote_host
                .as_deref()
                .filter(|h| is_valid_hostname_or_ip(h))
                .ok_or_else(|| "Port forward rule has an invalid remote host.".to_owned())?;

            let cmd = format!("portfwd add -l {lport} -p {rport} -r {rhost}\n");
            session
                .session_interactive_write(sid, &cmd)
                .await
                .map_err(|_| "Framework rejected portfwd command on gateway session.".to_owned())?;
            let latency_ms = started.elapsed().as_millis().max(1) as u64;
            Ok((
                None,
                latency_ms,
                format!(
                    "Dispatched port forward 127.0.0.1:{lport} -> {rhost}:{rport} on Session #{sid}."
                ),
            ))
        }
        _ => Err("Unsupported pivot rule type.".to_owned()),
    }
}

/// List workspace pivot rules and reconcile active statuses against live Framework jobs/sessions.
pub async fn list(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PivotListResponse>, StatusCode> {
    authenticated(&state, &headers, false)?;
    validate_workspace(&state, &workspace_id)?;
    let store = state
        .pivots
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let mut pivots = store
        .list(&workspace_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut engine_connected = false;
    if let Some(session) = state.engine.session()
        && session.is_authenticated().await
        && session.version().await.is_ok()
    {
        engine_connected = true;
        let live_jobs = session.jobs().await.ok();
        let live_sessions = session.sessions().await.ok();

        for item in &mut pivots {
            if item.status != "ACTIVE" {
                continue;
            }
            let should_pause_reason = match item.kind.as_str() {
                "SOCKS5" | "SOCKS4a" => {
                    match (item.framework_job_id.as_deref(), live_jobs.as_ref()) {
                        (Some(jid), Some(jobs)) if !job_exists(jobs, jid) => {
                            Some("Framework SOCKS proxy job is no longer running.")
                        }
                        _ => None,
                    }
                }
                "Autoroute" | "PortForward" => match live_sessions.as_ref() {
                    Some(sessions)
                        if item.gateway_session_id != "unassigned"
                            && !session_exists(sessions, &item.gateway_session_id) =>
                    {
                        Some("Gateway session is no longer active on Metasploit Framework.")
                    }
                    _ => None,
                },
                _ => None,
            };

            if let Some(reason) = should_pause_reason
                && let Ok(Some(updated)) = store.update_runtime(
                    &workspace_id,
                    &item.id,
                    "PAUSED",
                    None,
                    item.last_verified_at,
                    item.last_latency_ms,
                    Some(reason),
                )
            {
                *item = updated;
            }
        }
    }

    Ok(Json(PivotListResponse {
        engine_connected,
        pivots,
    }))
}

/// Create a validated workspace pivot rule and optionally dispatch it to a connected Framework RPC instance.
pub async fn create(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreatePivotRequest>,
) -> Response {
    let role = match authenticated(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let store = match state.pivots.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };

    let kind = match body.kind.trim() {
        "Autoroute" | "autoroute" => "Autoroute",
        "SOCKS5" | "socks5" => "SOCKS5",
        "SOCKS4a" | "socks4a" => "SOCKS4a",
        "PortForward" | "portfwd" => "PortForward",
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Unsupported pivot rule type. Expected Autoroute, SOCKS5, SOCKS4a, or PortForward." })),
            )
                .into_response();
        }
    };

    let gateway_session_id = match parse_gateway_session_id(&body.gateway_session_id) {
        Ok(id) => id,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };
    let gateway_ip = body
        .gateway_ip
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.parse::<IpAddr>().is_ok())
        .map(str::to_owned);
    let gateway_label = {
        let custom = sanitize_label(&body.gateway_label, 128);
        if !custom.is_empty() {
            custom
        } else if gateway_session_id == "unassigned" {
            "Unassigned session".to_owned()
        } else if let Some(ip) = gateway_ip.as_deref() {
            format!("Session #{gateway_session_id} ({ip})")
        } else {
            format!("Session #{gateway_session_id}")
        }
    };

    let existing = match store.list(&workspace_id) {
        Ok(list) => list,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let safe_mode_enabled = state
        .safe_mode
        .as_ref()
        .and_then(|sm| sm.get().ok())
        .unwrap_or(false);
    let enforce_limit = safe_mode_enabled || body.enforce_hop_limit;

    let mut distinct_gateways: HashSet<&str> = existing
        .iter()
        .map(|r| r.gateway_session_id.as_str())
        .filter(|id| *id != "unassigned")
        .collect();
    if gateway_session_id != "unassigned" {
        distinct_gateways.insert(&gateway_session_id);
    }
    if enforce_limit && distinct_gateways.len() > MAX_SAFE_HOP_LAYERS {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": format!(
                    "Safe Mode hop limit reached: at most {MAX_SAFE_HOP_LAYERS} distinct pivot gateway hops are allowed per workspace."
                )
            })),
        )
            .into_response();
    }

    let (destination, netmask, local_bind, local_port, remote_host, remote_port, layer) = match kind
    {
        "Autoroute" => {
            let (cidr, _ip, mask_label) = match parse_ipv4_subnet(&body.subnet, &body.netmask) {
                Ok(parsed) => parsed,
                Err(msg) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg })))
                        .into_response();
                }
            };
            if existing.iter().any(|r| {
                r.kind == "Autoroute"
                    && r.destination == cidr
                    && r.gateway_session_id == gateway_session_id
            }) {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": format!("Autoroute {cidr} via {gateway_label} already exists.") })),
                )
                    .into_response();
            }
            let hop_layer = distinct_gateways.len().clamp(1, MAX_SAFE_HOP_LAYERS) as u32;
            (
                cidr,
                Some(mask_label),
                "—".to_owned(),
                None,
                None,
                None,
                hop_layer,
            )
        }
        "SOCKS5" | "SOCKS4a" => {
            let bind_host = match parse_local_bind_host(&body.local_bind_host) {
                Ok(h) => h,
                Err(msg) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg })))
                        .into_response();
                }
            };
            let port = match body.local_port {
                Some(p) if p > 0 => p,
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "error": "SOCKS local port must be between 1 and 65535." })),
                    )
                        .into_response();
                }
            };
            let bind = format!("{bind_host}:{port}");
            if existing.iter().any(|r| r.local_bind == bind) {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": format!("Local bind {bind} is already assigned to another pivot rule.") })),
                )
                    .into_response();
            }
            let hop_layer = existing.iter().map(|r| r.layer).max().unwrap_or(1);
            (
                format!("{kind} Proxy"),
                None,
                bind,
                Some(port),
                None,
                None,
                hop_layer,
            )
        }
        "PortForward" => {
            let bind_host = match parse_local_bind_host(&body.local_bind_host) {
                Ok(h) => h,
                Err(msg) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg })))
                        .into_response();
                }
            };
            let lport = match body.local_port {
                Some(p) if p > 0 => p,
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "error": "Local port must be between 1 and 65535." })),
                    )
                        .into_response();
                }
            };
            let rport = match body.remote_port {
                Some(p) if p > 0 => p,
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "error": "Remote port must be between 1 and 65535." })),
                    )
                        .into_response();
                }
            };
            let rhost = body.remote_host.trim();
            if !is_valid_hostname_or_ip(rhost) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "Remote host must be a valid IP address or hostname." })),
                )
                    .into_response();
            }
            let bind = format!("{bind_host}:{lport}");
            if existing.iter().any(|r| r.local_bind == bind) {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": format!("Local bind {bind} is already assigned to another pivot rule.") })),
                )
                    .into_response();
            }
            let hop_layer = existing.iter().map(|r| r.layer).max().unwrap_or(1);
            (
                format!("{rhost}:{rport} (PortFwd)"),
                None,
                bind,
                Some(lport),
                Some(rhost.to_owned()),
                Some(rport),
                hop_layer,
            )
        }
        _ => unreachable!(),
    };

    let draft = PivotRecord {
        id: format!("piv-{}", uuid::Uuid::new_v4()),
        workspace_id: workspace_id.clone(),
        kind: kind.to_owned(),
        destination,
        netmask,
        gateway_session_id,
        gateway_label,
        gateway_ip,
        local_bind,
        local_port,
        remote_host,
        remote_port,
        status: "STAGED".to_owned(),
        layer,
        auto_register: body.auto_register,
        enforce_hop_limit: enforce_limit,
        framework_job_id: None,
        last_verified_at: None,
        last_latency_ms: None,
        last_error: None,
        created_at: 0,
        updated_at: 0,
    };

    let mut saved = match store.create(draft) {
        Ok(record) => record,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let command_preview = command_preview_for(&saved);
    let mut engine_connected = false;
    let mut dispatched = false;
    let mut message = format!(
        "Saved {} rule ({}) as STAGED. Connect a live Framework RPC session to activate.",
        saved.kind, saved.destination
    );

    if saved.auto_register
        && let Some(session) = state.engine.session()
        && session.is_authenticated().await
    {
        engine_connected = true;
        match dispatch_pivot_to_engine(&state, &saved).await {
            Ok((job_id, latency_ms, ok_msg)) => {
                dispatched = true;
                message = ok_msg;
                if let Ok(Some(updated)) = store.update_runtime(
                    &workspace_id,
                    &saved.id,
                    "ACTIVE",
                    job_id.as_deref(),
                    Some(now_epoch_secs()),
                    Some(latency_ms),
                    None,
                ) {
                    saved = updated;
                }
            }
            Err(err_msg) => {
                message = format!("Saved rule as STAGED ({err_msg})");
                if let Ok(Some(updated)) = store.update_runtime(
                    &workspace_id,
                    &saved.id,
                    "STAGED",
                    None,
                    None,
                    None,
                    Some(&err_msg),
                ) {
                    saved = updated;
                }
            }
        }
    }

    (
        StatusCode::CREATED,
        Json(PivotMutationResponse {
            engine_connected,
            dispatched,
            command_preview,
            message,
            pivot: saved,
        }),
    )
        .into_response()
}

/// Explicitly activate a persisted STAGED or PAUSED pivot rule on the connected Metasploit Framework.
pub async fn activate(
    State(state): State<AppState>,
    Path((workspace_id, pivot_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let role = match authenticated(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let store = match state.pivots.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let record = match store.get(&workspace_id, &pivot_id) {
        Ok(Some(record)) => record,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let command_preview = command_preview_for(&record);
    match dispatch_pivot_to_engine(&state, &record).await {
        Ok((job_id, latency_ms, message)) => {
            let updated = match store.update_runtime(
                &workspace_id,
                &pivot_id,
                "ACTIVE",
                job_id.as_deref(),
                Some(now_epoch_secs()),
                Some(latency_ms),
                None,
            ) {
                Ok(Some(r)) => r,
                _ => record,
            };
            Json(PivotMutationResponse {
                engine_connected: true,
                dispatched: true,
                command_preview,
                message,
                pivot: updated,
            })
            .into_response()
        }
        Err(err_msg) => {
            let _ = store.update_runtime(
                &workspace_id,
                &pivot_id,
                &record.status,
                record.framework_job_id.as_deref(),
                record.last_verified_at,
                record.last_latency_ms,
                Some(&err_msg),
            );
            (StatusCode::BAD_GATEWAY, Json(json!({ "error": err_msg }))).into_response()
        }
    }
}

/// Verify a pivot rule against the live Framework RPC engine and record truthful round-trip latency.
pub async fn test_route(
    State(state): State<AppState>,
    Path((workspace_id, pivot_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let role = match authenticated(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let store = match state.pivots.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let record = match store.get(&workspace_id, &pivot_id) {
        Ok(Some(record)) => record,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let Some(session) = state.engine.session() else {
        return Json(PivotTestResponse {
            ok: false,
            engine_connected: false,
            latency_ms: None,
            message: "Framework RPC is not connected. Connect an active msfrpcd endpoint to verify live tunnel health.".to_owned(),
            pivot: record,
        })
        .into_response();
    };
    if !session.is_authenticated().await {
        return Json(PivotTestResponse {
            ok: false,
            engine_connected: false,
            latency_ms: None,
            message: "Framework RPC session is unauthenticated. Reconnect in Settings & RPC."
                .to_owned(),
            pivot: record,
        })
        .into_response();
    }

    let started = Instant::now();
    let (ok, next_status, next_job_id, message) = match record.kind.as_str() {
        "SOCKS5" | "SOCKS4a" => match session.jobs().await {
            Ok(jobs) => match record.framework_job_id.as_deref() {
                Some(jid) if job_exists(&jobs, jid) => (
                    true,
                    "ACTIVE",
                    Some(jid.to_owned()),
                    format!(
                        "Verified {} proxy job #{jid} running on {}.",
                        record.kind, record.local_bind
                    ),
                ),
                Some(jid) => (
                    false,
                    "PAUSED",
                    None,
                    format!("SOCKS proxy job #{jid} is no longer running on Framework."),
                ),
                None => (
                    false,
                    "STAGED",
                    None,
                    "Rule is staged locally and has not been started on Framework yet.".to_owned(),
                ),
            },
            Err(_) => (
                false,
                record.status.as_str(),
                record.framework_job_id.clone(),
                "Could not query Framework job list to verify SOCKS proxy.".to_owned(),
            ),
        },
        "Autoroute" | "PortForward" => match session.sessions().await {
            Ok(sessions) => {
                if record.gateway_session_id == "unassigned" {
                    (
                        false,
                        "STAGED",
                        None,
                        "No gateway session assigned to this pivot rule.".to_owned(),
                    )
                } else if session_exists(&sessions, &record.gateway_session_id) {
                    if record.status == "ACTIVE" {
                        (
                            true,
                            "ACTIVE",
                            record.framework_job_id.clone(),
                            format!(
                                "Verified gateway Session #{} is active for {}.",
                                record.gateway_session_id, record.destination
                            ),
                        )
                    } else {
                        (
                            false,
                            "STAGED",
                            None,
                            format!(
                                "Gateway Session #{} is online; click Activate to push {} to Framework.",
                                record.gateway_session_id, record.destination
                            ),
                        )
                    }
                } else {
                    (
                        false,
                        "PAUSED",
                        None,
                        format!(
                            "Gateway Session #{} is no longer active on Framework.",
                            record.gateway_session_id
                        ),
                    )
                }
            }
            Err(_) => (
                false,
                record.status.as_str(),
                record.framework_job_id.clone(),
                "Could not query Framework sessions to verify gateway hop.".to_owned(),
            ),
        },
        _ => (
            false,
            "STAGED",
            None,
            "Unsupported pivot rule type.".to_owned(),
        ),
    };

    let latency_ms = started.elapsed().as_millis().max(1) as u64;
    let updated = store
        .update_runtime(
            &workspace_id,
            &pivot_id,
            next_status,
            next_job_id.as_deref(),
            Some(now_epoch_secs()),
            Some(latency_ms),
            if ok { None } else { Some(&message) },
        )
        .ok()
        .flatten()
        .unwrap_or(record);

    Json(PivotTestResponse {
        ok,
        engine_connected: true,
        latency_ms: Some(latency_ms),
        message,
        pivot: updated,
    })
    .into_response()
}

/// Stop an active pivot job/tunnel on Framework (if connected) and remove the rule from SQLite.
pub async fn remove(
    State(state): State<AppState>,
    Path((workspace_id, pivot_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let role = match authenticated(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let store = match state.pivots.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let record = match store.get(&workspace_id, &pivot_id) {
        Ok(Some(record)) => record,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let mut engine_connected = false;
    if record.status == "ACTIVE"
        && let Some(session) = state.engine.session()
        && session.is_authenticated().await
    {
        engine_connected = true;
        if let Some(job_id) = record.framework_job_id.as_deref() {
            let _ = session.stop_job(job_id).await;
        } else if record.kind == "PortForward"
            && let (Ok(sid), Some(lport), Some(rport), Some(rhost)) = (
                record.gateway_session_id.parse::<u32>(),
                record.local_port,
                record.remote_port,
                record.remote_host.as_deref(),
            )
            && is_valid_hostname_or_ip(rhost)
        {
            let cmd = format!("portfwd delete -l {lport} -p {rport} -r {rhost}\n");
            let _ = session.session_interactive_write(sid, &cmd).await;
        } else if record.kind == "Autoroute"
            && let Ok(sid) = record.gateway_session_id.parse::<u32>()
        {
            let subnet_ip = record
                .destination
                .split('/')
                .next()
                .unwrap_or(&record.destination);
            let mask_dotted = record
                .netmask
                .as_deref()
                .and_then(|m| m.split_whitespace().next())
                .unwrap_or("255.255.255.0");
            let mut datastore = Map::new();
            datastore.insert("SESSION".to_owned(), Value::from(sid));
            datastore.insert("SUBNET".to_owned(), Value::from(subnet_ip));
            datastore.insert("NETMASK".to_owned(), Value::from(mask_dotted));
            datastore.insert("CMD".to_owned(), Value::from("delete"));
            let _ = session
                .module_execute("post", "multi/manage/autoroute", datastore)
                .await;
        }
    }

    match store.delete(&workspace_id, &pivot_id) {
        Ok(Some(deleted)) => Json(json!({
            "removed": true,
            "engineConnected": engine_connected,
            "pivot": deleted,
        }))
        .into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Stop active workspace pivot jobs, flush Framework routes when connected, and clear workspace pivot rules.
pub async fn flush(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let role = match authenticated(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err(status) = validate_workspace(&state, &workspace_id) {
        return status.into_response();
    }
    let store = match state.pivots.as_ref() {
        Some(store) => store,
        None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };

    let removed_records = match store.flush(&workspace_id) {
        Ok(records) => records,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let mut engine_connected = false;
    if let Some(session) = state.engine.session()
        && session.is_authenticated().await
    {
        engine_connected = true;
        for record in &removed_records {
            if let Some(job_id) = record.framework_job_id.as_deref() {
                let _ = session.stop_job(job_id).await;
            }
        }
        if removed_records.iter().any(|r| r.kind == "Autoroute")
            && let Ok(created) = session.console_create().await
            && let Some(cid) = created.get("id").and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
            })
        {
            let _ = session.console_write(&cid, "route flush\n").await;
            let _ = session.console_destroy(&cid).await;
        }
    }

    let count = removed_records.len();
    Json(PivotFlushResponse {
        removed: count,
        engine_connected,
        message: if engine_connected {
            format!("Flushed {count} workspace pivot rule(s) and stopped active Framework jobs.")
        } else {
            format!("Cleared {count} persisted workspace pivot rule(s).")
        },
    })
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ipv4_subnets_and_rejects_injection() {
        let ok = parse_ipv4_subnet("192.168.50.0/24", "");
        assert!(ok.is_ok());
        assert!(parse_ipv4_subnet("192.168.50.0/24; id", "").is_err());
        assert!(parse_ipv4_subnet("192.168.50.0/33", "").is_err());
        assert!(parse_ipv4_subnet("not-an-ip", "255.255.255.0").is_err());
    }

    #[test]
    fn validates_gateway_session_ids() {
        assert_eq!(parse_gateway_session_id("").unwrap(), "unassigned");
        assert_eq!(parse_gateway_session_id("4").unwrap(), "4");
        assert!(parse_gateway_session_id("4; route flush").is_err());
        assert!(parse_gateway_session_id("0").is_err());
    }
}
