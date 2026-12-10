//! Scope-enforced reconnaissance preview, dispatch and inventory routes.

use std::{
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::sleep;
use uuid::Uuid;

use crate::{auth::session_cookie, state::AppState};

type FrameworkSession = msf_nexus_rpc::auth::session::FrameworkSession<
    msf_nexus_rpc::transport::msgpack::MessagePackTransport,
>;

struct ReconTaskMetrics {
    progress: Option<u64>,
    hosts_alive: u64,
    packets_sent: Option<u64>,
    packet_rate: Option<f64>,
    output: String,
}

#[derive(Clone)]
struct ReconQueueContext {
    session: Arc<FrameworkSession>,
    tasks: Arc<tokio::sync::RwLock<Vec<Value>>>,
    events: tokio::sync::broadcast::Sender<String>,
    queue_gate: Arc<tokio::sync::Mutex<()>>,
    safety_gate: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Debug, Clone, Copy)]
struct IpSpan {
    first: u32,
    last: u32,
}

#[derive(Debug, Deserialize)]
pub struct ReconRequest {
    workspace_id: String,
    scope: String,
    preset: String,
    ports: Option<String>,
    custom_ports: Option<String>,
    timing: Option<u8>,
}

#[derive(Debug, Serialize)]
struct ScopeValidation {
    valid: bool,
    scope: String,
    total_ips: u64,
    blocks: usize,
    safe_mode: bool,
    max_rate: Option<u32>,
    timing_ceiling: u8,
    errors: Vec<String>,
}

fn operator_session(
    state: &AppState,
    headers: &HeaderMap,
    csrf: bool,
) -> Result<String, StatusCode> {
    let auth = state
        .operator_auth
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());
    let session_id = session_cookie(cookie);
    if csrf {
        let token = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok());
        auth.validate_csrf(session_id.as_deref(), token)
            .map(|session| session.role)
            .map_err(|_| StatusCode::UNAUTHORIZED)
    } else {
        auth.validate(session_id.as_deref())
            .map(|session| session.role)
            .map_err(|_| StatusCode::UNAUTHORIZED)
    }
}

fn parse_span(value: &str) -> Result<IpSpan, String> {
    let value = value.trim();
    if let Some((start, end)) = value.split_once('-') {
        let first = u32::from(
            start
                .trim()
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("Invalid IPv4 range start: {start}"))?,
        );
        let last = u32::from(
            end.trim()
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("Invalid IPv4 range end: {end}"))?,
        );
        if first > last {
            return Err(format!("IP range is reversed: {value}"));
        }
        return Ok(IpSpan { first, last });
    }
    if let Some((address, prefix)) = value.split_once('/') {
        let ip = u32::from(
            address
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("Invalid CIDR address: {address}"))?,
        );
        let prefix = prefix
            .parse::<u8>()
            .map_err(|_| format!("Invalid CIDR prefix: {prefix}"))?;
        if prefix > 32 {
            return Err(format!("CIDR prefix is outside 0–32: {value}"));
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let first = ip & mask;
        let last = first | !mask;
        return Ok(IpSpan { first, last });
    }
    let ip = u32::from(
        value
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("Invalid IPv4 target: {value}"))?,
    );
    Ok(IpSpan {
        first: ip,
        last: ip,
    })
}

fn span_within(child: IpSpan, parent: IpSpan) -> bool {
    child.first >= parent.first && child.last <= parent.last
}

fn validate_scope(
    state: &AppState,
    workspace_id: &str,
    scope: &str,
) -> Result<(u64, usize), Vec<String>> {
    let workspaces = state
        .workspaces
        .as_ref()
        .ok_or_else(|| vec!["Workspace persistence is unavailable.".to_owned()])?;
    let workspace = workspaces
        .get(workspace_id)
        .map_err(|_| vec!["Workspace lookup failed.".to_owned()])?
        .ok_or_else(|| vec!["Workspace not found.".to_owned()])?;
    let parent = parse_span(&workspace.cidr).map_err(|_| {
        vec!["The active workspace has no valid IPv4 CIDR boundary configured.".to_owned()]
    })?;
    let entries: Vec<&str> = scope.split(',').map(str::trim).collect();
    if entries.is_empty() || entries.iter().any(|entry| entry.is_empty()) {
        return Err(vec![
            "Enter at least one IP, CIDR subnet or IP range.".to_owned(),
        ]);
    }
    if entries.len() > 128 {
        return Err(vec![
            "A maximum of 128 scope entries is permitted.".to_owned(),
        ]);
    }
    let mut spans = Vec::new();
    let mut errors = Vec::new();
    for entry in &entries {
        match parse_span(entry) {
            Ok(span) if !span_within(span, parent) => errors.push(format!(
                "{entry} is outside the workspace boundary {}.",
                workspace.cidr
            )),
            Ok(span) => spans.push(span),
            Err(error) => errors.push(error),
        }
    }
    spans.sort_by_key(|span| span.first);
    let mut total = 0u64;
    let mut merged: Vec<IpSpan> = Vec::new();
    for span in spans {
        if let Some(last) = merged.last_mut()
            && span.first <= last.last.saturating_add(1)
        {
            last.last = last.last.max(span.last);
        } else {
            merged.push(span);
        }
    }
    for span in &merged {
        total = total.saturating_add(u64::from(span.last) - u64::from(span.first) + 1);
    }
    if total > 4096 {
        errors.push(
            "A single reconnaissance request is limited to 4,096 unique addresses.".to_owned(),
        );
    }
    if errors.is_empty() {
        Ok((total, entries.len()))
    } else {
        Err(errors)
    }
}

fn validate_ports(selector: &str, custom: Option<&str>) -> Result<String, String> {
    match selector {
        "top1000" => Ok("1-1000".to_owned()),
        "all" => Ok("1-65535".to_owned()),
        "custom" => {
            let value = custom.unwrap_or_default().trim();
            if value.is_empty() || value.len() > 256 {
                return Err("Enter custom ports (for example 22,80,443,8000-8100).".to_owned());
            }
            let normalized = value
                .split(',')
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(",");
            for item in normalized.split(',') {
                if let Some((start, end)) = item.split_once('-') {
                    let a = start
                        .parse::<u16>()
                        .ok()
                        .filter(|v| *v > 0)
                        .ok_or_else(|| format!("Invalid port range: {item}"))?;
                    let b = end
                        .parse::<u16>()
                        .ok()
                        .filter(|v| *v > 0)
                        .ok_or_else(|| format!("Invalid port range: {item}"))?;
                    if a > b {
                        return Err(format!("Reversed port range: {item}"));
                    }
                } else {
                    item.parse::<u16>()
                        .ok()
                        .filter(|v| *v > 0)
                        .ok_or_else(|| format!("Invalid port: {item}"))?;
                }
            }
            Ok(normalized)
        }
        _ => Err("Unknown port selector.".to_owned()),
    }
}

fn command_for(
    request: &ReconRequest,
    scope: &str,
    safe_mode: bool,
    rate: u32,
) -> Result<(String, Vec<String>), String> {
    let scope = scope
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(",");
    let port_selector = request.ports.as_deref().unwrap_or("top1000");
    let ports = validate_ports(port_selector, request.custom_ports.as_deref())?;
    let port_args = match port_selector {
        "top1000" => "--top-ports 1000".to_owned(),
        "all" | "custom" => format!("-p {ports}"),
        _ => return Err("Unknown port selector.".to_owned()),
    };
    let requested_timing = request.timing.unwrap_or(3);
    if !(1..=4).contains(&requested_timing) {
        return Err("Nmap timing must be between T1 and T4.".to_owned());
    }
    let timing = requested_timing.min(if safe_mode { 3 } else { 4 });
    let mut warnings = Vec::new();
    let packet_trace = if safe_mode { "--packet-trace" } else { "" };
    if safe_mode && requested_timing > 3 {
        warnings.push("Safe Mode reduced the requested timing template to T3.".to_owned());
    }
    let command = match request.preset.as_str() {
        "db_nmap" => format!(
            "db_nmap -sV -O {port_args} -T{timing} --stats-every 1s {} {} {}",
            if safe_mode {
                format!("--max-rate {rate}")
            } else {
                String::new()
            },
            packet_trace,
            scope
        )
        .replace("  ", " "),
        "syn" => format!(
            "db_nmap -sS -Pn {port_args} -T{timing} --stats-every 1s {} {} {}",
            if safe_mode {
                format!("--max-rate {rate}")
            } else {
                String::new()
            },
            packet_trace,
            scope
        )
        .replace("  ", " "),
        "udp" => {
            if request.ports.as_deref().unwrap_or("top1000") != "top1000" {
                warnings.push("UDP Fast Scan always uses the Nmap top 100 UDP ports.".to_owned());
            }
            format!(
                "db_nmap -sU --top-ports 100 -T{timing} --stats-every 1s {} {} {}",
                if safe_mode {
                    format!("--max-rate {rate}")
                } else {
                    String::new()
                },
                packet_trace,
                scope
            )
            .replace("  ", " ")
        }
        "smb_http" => {
            if safe_mode {
                warnings.push("SMB/HTTP auxiliary scanners have no universal packet-rate option. Safe Mode blocks this preset rather than claiming a guaranteed 100 pkt/s ceiling.".to_owned());
                return Err(warnings.join(" "));
            }
            warnings.push("Port and timing selectors apply to Nmap profiles only; this preset runs the two listed auxiliary scanner modules.".to_owned());
            format!(
                "use auxiliary/scanner/smb/smb_version\nset RHOSTS {scope}\nrun\nback\nuse auxiliary/scanner/http/http_version\nset RHOSTS {scope}\nrun\nback"
            )
        }
        "arp" => {
            if safe_mode {
                warnings.push("ARP sweep has no universal packet-rate option. Safe Mode blocks this preset rather than claiming a guaranteed 100 pkt/s ceiling.".to_owned());
                return Err(warnings.join(" "));
            }
            warnings.push("Port and timing selectors apply to Nmap profiles only; ARP discovery uses the auxiliary arp_sweep module.".to_owned());
            format!("use auxiliary/scanner/discovery/arp_sweep\nset RHOSTS {scope}\nrun\nback")
        }
        _ => return Err("Unknown reconnaissance preset.".to_owned()),
    };
    Ok((command, warnings))
}

fn safe_mode(state: &AppState) -> Result<bool, StatusCode> {
    state
        .safe_mode
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .get()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn build_validation(
    state: &AppState,
    request: &ReconRequest,
) -> Result<ScopeValidation, StatusCode> {
    let safe = safe_mode(state)?;
    let (total, blocks) = match validate_scope(state, &request.workspace_id, &request.scope) {
        Ok(result) => result,
        Err(errors) => {
            return Ok(ScopeValidation {
                valid: false,
                scope: request.scope.clone(),
                total_ips: 0,
                blocks: 0,
                safe_mode: safe,
                max_rate: if safe { Some(100) } else { None },
                timing_ceiling: if safe { 3 } else { 4 },
                errors,
            });
        }
    };
    let mut errors = Vec::new();
    if let Err(error) = command_for(request, &request.scope, safe, 100) {
        errors.push(error);
    }
    Ok(ScopeValidation {
        valid: errors.is_empty(),
        scope: request.scope.clone(),
        total_ips: total,
        blocks,
        safe_mode: safe,
        max_rate: if safe { Some(100) } else { None },
        timing_ceiling: if safe { 3 } else { 4 },
        errors,
    })
}

pub async fn validate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ReconRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, false) {
        return status.into_response();
    }
    match build_validation(&state, &request) {
        Ok(result) => Json(result).into_response(),
        Err(status) => status.into_response(),
    }
}

pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ReconRequest>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, false) {
        return status.into_response();
    }
    let validation = match build_validation(&state, &request) {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    if !validation.valid {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"valid":false,"errors":validation.errors})),
        )
            .into_response();
    }
    let safe = validation.safe_mode;
    match command_for(&request, &request.scope, safe, 100) {
        Ok((command, warnings)) => Json(json!({
            "valid": true, "command": command, "scope": request.scope,
            "total_ips": validation.total_ips, "safe_mode": safe,
            "max_rate": validation.max_rate, "timing_ceiling": validation.timing_ceiling,
            "warnings": warnings
        }))
        .into_response(),
        Err(error) => (
            StatusCode::FORBIDDEN,
            Json(json!({"valid":false,"errors":[error]})),
        )
            .into_response(),
    }
}

pub async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ReconRequest>,
) -> Response {
    let role = match operator_session(&state, &headers, true) {
        Ok(role) => role,
        Err(status) => return status.into_response(),
    };
    if role != "operator" {
        return StatusCode::FORBIDDEN.into_response();
    }
    let _safety_guard = state.safety_gate.lock().await;
    let validation = match build_validation(&state, &request) {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    if !validation.valid {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": validation.errors.join(" "),
                "errors": validation.errors
            })),
        )
            .into_response();
    }
    let (command, warnings) = match command_for(&request, &request.scope, validation.safe_mode, 100)
    {
        Ok(value) => value,
        Err(error) => {
            return (StatusCode::FORBIDDEN, Json(json!({"error": error}))).into_response();
        }
    };
    let Some(session) = state.engine.session.clone() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(workspace_store) = state.workspaces.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let workspace = match workspace_store.get(&request.workspace_id) {
        Ok(Some(value)) => value,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let active_workspace_id = match workspace_store.list() {
        Ok(items) => items
            .iter()
            .find(|item| item.status == "active")
            .map(|item| item.id.clone()),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if active_workspace_id.as_deref() != Some(request.workspace_id.as_str()) {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error":"Select this workspace before queuing reconnaissance."})),
        )
            .into_response();
    }
    let id = format!("recon-{}", Uuid::new_v4());
    let task = json!({
        "id": id,
        "workspace_id": request.workspace_id,
        "command": command,
        "scope": request.scope,
        "preset": request.preset,
        "status": "QUEUED",
        "progress": null,
        "packets_sent": null,
        "packet_rate": null,
        "hosts_alive": 0,
        "created_at": now(),
        "output": "",
        "warnings": warnings
    });
    {
        let mut tasks = state.recon_tasks.write().await;
        let queued = tasks
            .iter()
            .filter(|item| item.get("status").and_then(Value::as_str) == Some("QUEUED"))
            .count();
        if queued >= 10 {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"error":"Recon queue is full. Wait for queued tasks to start."})),
            )
                .into_response();
        }
        tasks.insert(0, task.clone());
        tasks.truncate(50);
    }
    let _ = state
        .recon_events
        .send(format!("[*] Recon task {id} queued."));

    let context = ReconQueueContext {
        session,
        tasks: state.recon_tasks.clone(),
        events: state.recon_events.clone(),
        queue_gate: state.recon_queue_gate.clone(),
        safety_gate: state.safety_gate.clone(),
    };
    let workspace_slug = workspace.slug;
    tokio::spawn(async move {
        run_queued_task(context, workspace_slug, command, id).await;
    });
    (StatusCode::ACCEPTED, Json(task)).into_response()
}

async fn run_queued_task(
    context: ReconQueueContext,
    workspace: String,
    command: String,
    task_id: String,
) {
    let ReconQueueContext {
        session,
        tasks,
        events,
        queue_gate,
        safety_gate,
    } = context;
    loop {
        let gate = queue_gate.lock().await;
        let (active, oldest_queued) = {
            let items = tasks.read().await;
            let active = items
                .iter()
                .filter(|item| item.get("status").and_then(Value::as_str) == Some("RUNNING"))
                .count();
            let oldest = items
                .iter()
                .rev()
                .find(|item| item.get("status").and_then(Value::as_str) == Some("QUEUED"))
                .and_then(|item| item.get("id").and_then(Value::as_str))
                .map(str::to_owned);
            (active, oldest)
        };
        if active == 0 && oldest_queued.as_deref() == Some(task_id.as_str()) {
            let _safety_guard = safety_gate.lock().await;
            let console = match session
                .execute_recon_in_workspace(&workspace, &command)
                .await
            {
                Ok(value) => value,
                Err(error) => {
                    tracing::warn!("Queued recon dispatch failed: {error}");
                    update_task_metrics(
                        &tasks,
                        &task_id,
                        "FAILED",
                        ReconTaskMetrics {
                            progress: None,
                            hosts_alive: 0,
                            packets_sent: None,
                            packet_rate: None,
                            output: String::new(),
                        },
                    )
                    .await;
                    let _ = events.send(format!("[!] Recon task {task_id} dispatch failed."));
                    return;
                }
            };
            let console_id = match console.get("console_id").and_then(Value::as_str) {
                Some(value) => value.to_owned(),
                None => {
                    update_task_metrics(
                        &tasks,
                        &task_id,
                        "FAILED",
                        ReconTaskMetrics {
                            progress: None,
                            hosts_alive: 0,
                            packets_sent: None,
                            packet_rate: None,
                            output: String::new(),
                        },
                    )
                    .await;
                    let _ = events.send(format!(
                        "[!] Recon task {task_id} received an invalid console identifier."
                    ));
                    return;
                }
            };
            update_task_metrics(
                &tasks,
                &task_id,
                "RUNNING",
                ReconTaskMetrics {
                    progress: None,
                    hosts_alive: 0,
                    packets_sent: None,
                    packet_rate: None,
                    output: String::new(),
                },
            )
            .await;
            drop(gate);
            let _ = events.send(format!("[*] Recon task {task_id} started.\n{command}"));
            let track_packets = command.contains("--packet-trace");
            run_task(session, console_id, task_id, tasks, events, track_packets).await;
            return;
        }
        drop(gate);
        sleep(Duration::from_millis(250)).await;
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn run_task(
    session: Arc<
        msf_nexus_rpc::auth::session::FrameworkSession<
            msf_nexus_rpc::transport::msgpack::MessagePackTransport,
        >,
    >,
    console_id: String,
    task_id: String,
    tasks: Arc<tokio::sync::RwLock<Vec<Value>>>,
    events: tokio::sync::broadcast::Sender<String>,
    track_packets: bool,
) {
    let mut output = String::new();
    let mut packets_sent = 0u64;
    let mut last_rate_packets = 0u64;
    let mut last_rate_at = Instant::now();
    let mut packet_rate = track_packets.then_some(0.0);
    let mut saw_busy = false;
    let mut idle_polls = 0u8;
    let mut finished = false;
    for _ in 0..3600 {
        sleep(Duration::from_millis(500)).await;
        let response = match session.console_read(&console_id).await {
            Ok(value) => value,
            Err(_) => {
                update_task(&tasks, &task_id, "FAILED", None, &output).await;
                let _ = events.send("[!] Recon console read failed.".to_owned());
                let _ = session.console_destroy(&console_id).await;
                finished = true;
                break;
            }
        };
        if let Some(data) = response
            .get("data")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            if track_packets {
                packets_sent = packets_sent.saturating_add(data.matches("SENT (").count() as u64);
            }
            let visible = if track_packets {
                data.lines()
                    .filter(|line| !line.contains("SENT (") && !line.contains("RCVD ("))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                data.to_owned()
            };
            output.push_str(&visible);
            if output.len() > 200_000 {
                let mut start = output.len() - 200_000;
                while !output.is_char_boundary(start) {
                    start += 1;
                }
                output = output[start..].to_owned();
            }
            if !visible.is_empty() {
                let _ = events.send(visible);
            }
        }
        let busy = response
            .get("busy")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        saw_busy |= busy;
        if busy {
            idle_polls = 0;
        } else {
            idle_polls = idle_polls.saturating_add(1);
        }
        if track_packets && last_rate_at.elapsed().as_secs_f64() >= 1.0 {
            let elapsed = last_rate_at.elapsed().as_secs_f64();
            packet_rate = Some((packets_sent.saturating_sub(last_rate_packets)) as f64 / elapsed);
            last_rate_packets = packets_sent;
            last_rate_at = Instant::now();
        }
        let hosts_alive = output.matches("Nmap scan report for").count() as u64;
        let completion_marker = output.contains("Nmap done")
            || output.contains("Auxiliary module execution completed")
            || output.contains("Auxiliary module execution finished");
        let complete = !busy && (saw_busy || completion_marker || idle_polls >= 4);
        let failed_marker = [
            "Database not connected",
            "No database connection",
            "Unknown command:",
            "No such module",
            "Failed to load module",
            "Module could not be loaded",
        ]
        .iter()
        .any(|marker| output.contains(marker));
        let status = if complete && failed_marker {
            "FAILED"
        } else if complete {
            "COMPLETED"
        } else {
            "RUNNING"
        };
        let progress = if complete {
            Some(100)
        } else {
            progress_from_output(&output)
        };
        update_task_metrics(
            &tasks,
            &task_id,
            status,
            ReconTaskMetrics {
                progress,
                hosts_alive,
                packets_sent: track_packets.then_some(packets_sent),
                packet_rate,
                output: output.clone(),
            },
        )
        .await;
        if complete {
            let _ = session.console_destroy(&console_id).await;
            let message = if failed_marker {
                format!("[!] Recon task {task_id} finished with a Framework error.")
            } else {
                format!("[+] Recon task {task_id} completed.")
            };
            let _ = events.send(message);
            finished = true;
            break;
        }
    }
    if !finished {
        update_task_metrics(
            &tasks,
            &task_id,
            "FAILED",
            ReconTaskMetrics {
                progress: None,
                hosts_alive: 0,
                packets_sent: track_packets.then_some(packets_sent),
                packet_rate,
                output: output.clone(),
            },
        )
        .await;
        let _ = session.console_destroy(&console_id).await;
        let _ = events.send(format!("[!] Recon task {task_id} timed out."));
    }
}

fn progress_from_output(output: &str) -> Option<u64> {
    output.lines().rev().find_map(|line| {
        let marker = line.find("% done")?;
        let value = line[..marker]
            .split_whitespace()
            .last()?
            .parse::<f64>()
            .ok()?;
        Some(value.clamp(0.0, 99.0).round() as u64)
    })
}

async fn update_task(
    tasks: &Arc<tokio::sync::RwLock<Vec<Value>>>,
    id: &str,
    status: &str,
    progress: Option<u64>,
    output: &str,
) {
    let mut items = tasks.write().await;
    if let Some(task) = items
        .iter_mut()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
    {
        task["status"] = json!(status);
        task["progress"] = progress.map_or(Value::Null, |value| json!(value));
        task["output"] = json!(output);
    }
}

async fn update_task_metrics(
    tasks: &Arc<tokio::sync::RwLock<Vec<Value>>>,
    id: &str,
    status: &str,
    metrics: ReconTaskMetrics,
) {
    let mut items = tasks.write().await;
    if let Some(task) = items
        .iter_mut()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
    {
        task["status"] = json!(status);
        task["progress"] = metrics.progress.map_or(Value::Null, |value| json!(value));
        task["hosts_alive"] = json!(metrics.hosts_alive);
        task["packets_sent"] = metrics
            .packets_sent
            .map_or(Value::Null, |value| json!(value));
        task["packet_rate"] = metrics
            .packet_rate
            .map_or(Value::Null, |value| json!(value));
        task["output"] = json!(metrics.output);
    }
}

pub async fn tasks(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, false) {
        return status.into_response();
    }
    let items = state
        .recon_tasks
        .read()
        .await
        .iter()
        .filter(|task| task.get("workspace_id").and_then(Value::as_str) == Some(&workspace_id))
        .cloned()
        .collect::<Vec<_>>();
    Json(json!({"tasks":items})).into_response()
}

pub async fn hosts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, false) {
        return status.into_response();
    }
    let Some(workspace) = state
        .workspaces
        .as_ref()
        .and_then(|store| store.get(&workspace_id).ok().flatten())
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let active_workspace = state
        .recon_tasks
        .read()
        .await
        .iter()
        .find(|task| task.get("status").and_then(Value::as_str) == Some("RUNNING"))
        .and_then(|task| task.get("workspace_id").and_then(Value::as_str))
        .map(str::to_owned);
    let inventory = if let Some(active_workspace) = active_workspace {
        if active_workspace != workspace_id {
            return StatusCode::CONFLICT.into_response();
        }
        session.workspace_inventory().await
    } else {
        let _safety_guard = state.safety_gate.lock().await;
        session
            .db_host_inventory_in_workspace(&workspace.slug)
            .await
    };
    match inventory {
        Ok(items) => Json(json!({"inventory":items})).into_response(),
        Err(_) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error":"Framework host/service inventory is unavailable."})),
        )
            .into_response(),
    }
}

pub async fn match_modules(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Response {
    if let Err(status) = operator_session(&state, &headers, false) {
        return status.into_response();
    }
    let Some(workspace) = state
        .workspaces
        .as_ref()
        .and_then(|store| store.get(&workspace_id).ok().flatten())
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(session) = state.engine.session.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let active_workspace = state
        .recon_tasks
        .read()
        .await
        .iter()
        .find(|task| task.get("status").and_then(Value::as_str) == Some("RUNNING"))
        .and_then(|task| task.get("workspace_id").and_then(Value::as_str))
        .map(str::to_owned);
    let inventory = if let Some(active_workspace) = active_workspace {
        if active_workspace != workspace_id {
            return StatusCode::CONFLICT.into_response();
        }
        session.workspace_inventory().await
    } else {
        let _safety_guard = state.safety_gate.lock().await;
        session
            .db_host_inventory_in_workspace(&workspace.slug)
            .await
    };
    let inventory = match inventory {
        Ok(value) => value,
        Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
    };
    let catalog = if let Some(cached) = state.recon_module_catalog.read().await.clone() {
        cached
    } else {
        match session.module_catalog().await {
            Ok(value) => {
                *state.recon_module_catalog.write().await = Some(value.clone());
                value
            }
            Err(_) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({"error":"Framework module metadata is unavailable."})),
                )
                    .into_response();
            }
        }
    };
    let hosts = inventory
        .get("hosts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let services = inventory
        .get("services")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let host_addresses: std::collections::HashMap<String, String> = hosts
        .iter()
        .filter_map(|host| {
            Some((
                host.get("id")?.to_string().trim_matches('"').to_owned(),
                host.get("address")?.as_str()?.to_owned(),
            ))
        })
        .collect();
    let auxiliary = catalog
        .get("auxiliary")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let exploits = catalog
        .get("exploits")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let module_names = |items: &[Value], prefix: &str| -> Vec<String> {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(|name| {
                if name.starts_with("auxiliary/") || name.starts_with("exploit/") {
                    name.to_owned()
                } else {
                    format!("{prefix}/{name}")
                }
            })
            .collect()
    };
    let auxiliary_names = module_names(&auxiliary, "auxiliary");
    let exploit_names = module_names(&exploits, "exploit");
    let mut matches = Vec::new();
    for service in services {
        let port = service.get("port").and_then(Value::as_u64).unwrap_or(0);
        let name = service
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_lowercase();
        let product = service
            .get("info")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_lowercase();
        let cpe = service
            .get("cpe")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_lowercase();
        let family = if port == 445 || name.contains("smb") || product.contains("samba") {
            Some("smb")
        } else if [80, 443, 8080, 8443].contains(&port) || name.contains("http") {
            Some("http")
        } else if port == 22 || name.contains("ssh") {
            Some("ssh")
        } else if port == 21 || name.contains("ftp") {
            Some("ftp")
        } else if port == 3389 || name.contains("rdp") {
            Some("rdp")
        } else {
            None
        };
        let mut candidates = Vec::new();
        if let Some(family) = family {
            for path in auxiliary_names
                .iter()
                .filter(|path| path.contains("scanner") && path.contains(family))
                .take(8)
            {
                candidates.push(json!({
                    "path":path,
                    "type":"auxiliary",
                    "reason":format!("Framework scanner metadata matches observed {family} service")
                }));
            }
            // Exploit candidates require a product/CPE fingerprint, not merely an open port.
            let fingerprint = if !cpe.is_empty() {
                cpe.split(':').rev().take(2).collect::<Vec<_>>().join("_")
            } else {
                String::new()
            };
            if !fingerprint.is_empty() {
                let tokens: Vec<&str> = fingerprint
                    .split(|character: char| !character.is_ascii_alphanumeric())
                    .filter(|token| token.len() > 3)
                    .collect();
                for path in exploit_names
                    .iter()
                    .filter(|path| {
                        let path = path.to_lowercase();
                        tokens.iter().any(|token| path.contains(token))
                    })
                    .take(5)
                {
                    candidates.push(json!({
                        "path":path,
                        "type":"exploit",
                        "reason":"Framework exploit metadata shares a CPE product fingerprint; manual verification required"
                    }));
                }
            }
        }
        if !candidates.is_empty() {
            let host_value = service.get("host");
            let host_id = service
                .get("host_id")
                .or_else(|| host_value.and_then(|host| host.get("id")))
                .map(|value| value.to_string().trim_matches('"').to_owned())
                .unwrap_or_default();
            let address = host_addresses
                .get(&host_id)
                .cloned()
                .or_else(|| host_value.and_then(Value::as_str).map(str::to_owned))
                .or_else(|| {
                    host_value
                        .and_then(|host| host.get("address"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_default();
            matches.push(json!({
                "host":address,
                "host_id":host_id,
                "port":port,
                "service":name,
                "banner":product,
                "cpe":cpe,
                "candidates":candidates
            }));
        }
    }
    Json(json!({
        "matches":matches,
        "source":"cached Framework module.auxiliary/module.exploits metadata matched against observed workspace service data",
        "automatic_execution":false
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{EngineRuntime, WorkspaceStore};

    fn request(preset: &str, timing: u8) -> ReconRequest {
        ReconRequest {
            workspace_id: "ws-test".to_owned(),
            scope: "10.20.0.10".to_owned(),
            preset: preset.to_owned(),
            ports: Some("top1000".to_owned()),
            custom_ports: None,
            timing: Some(timing),
        }
    }

    #[test]
    fn parses_single_ip_cidr_and_explicit_range() {
        let single = parse_span("10.20.0.10").unwrap();
        assert_eq!(single.last - single.first, 0);
        let cidr = parse_span("10.20.0.0/24").unwrap();
        assert_eq!(cidr.last - cidr.first + 1, 256);
        let range = parse_span("10.20.0.10-10.20.0.19").unwrap();
        assert_eq!(range.last - range.first + 1, 10);
    }

    #[test]
    fn rejects_malformed_and_reversed_targets() {
        assert!(parse_span("10.20.0.1/33").is_err());
        assert!(parse_span("10.20.0.20-10.20.0.10").is_err());
        assert!(parse_span("not-an-ip").is_err());
    }

    #[test]
    fn custom_port_lists_are_validated_and_normalized() {
        assert_eq!(
            validate_ports("custom", Some("22, 80,443,8000-8100")).unwrap(),
            "22,80,443,8000-8100"
        );
        assert!(validate_ports("custom", Some("22,70000")).is_err());
        assert!(validate_ports("custom", Some("443; exit")).is_err());
    }

    #[test]
    fn safe_mode_preview_enforces_rate_and_timing_ceiling() {
        let req = request("db_nmap", 3);
        let (command, _) = command_for(&req, &req.scope, true, 100).unwrap();
        assert!(command.contains("--max-rate 100"));
        assert!(command.contains("--packet-trace"));
        assert!(command.contains("--top-ports 1000"));
        assert!(command.contains("--stats-every 1s"));
        assert!(command.contains("-T3"));
        assert!(command.contains("db_nmap -sV -O"));
        let (unthrottled, _) =
            command_for(&request("db_nmap", 4), "10.20.0.10", false, 100).unwrap();
        assert!(unthrottled.contains("-T4"));
        assert!(!unthrottled.contains("--max-rate"));
        assert!(!unthrottled.contains("--packet-trace"));
        let (capped, warnings) =
            command_for(&request("db_nmap", 4), "10.20.0.10", true, 100).unwrap();
        assert!(capped.contains("-T3"));
        assert!(!capped.contains("-T4"));
        assert!(!warnings.is_empty());
    }

    #[test]
    fn safe_mode_does_not_claim_auxiliary_packet_rate_control() {
        assert!(command_for(&request("smb_http", 3), "10.20.0.10", true, 100).is_err());
        assert!(command_for(&request("arp", 3), "10.20.0.10", true, 100).is_err());
    }

    #[test]
    fn overlapping_scope_entries_are_counted_once_and_bound_to_workspace() {
        let path = std::env::temp_dir().join(format!("msf-nexus-recon-{}.db", Uuid::new_v4()));
        let store = WorkspaceStore::open(&path).unwrap();
        store
            .create("scope_test", "10.20.0.0/24", "Recon scope test")
            .unwrap();
        let workspace = store.list().unwrap().remove(0);
        let state = AppState::new(EngineRuntime::not_configured()).with_workspaces(Some(store));
        let (count, blocks) =
            validate_scope(&state, &workspace.id, "10.20.0.0/25,10.20.0.64/26").unwrap();
        assert_eq!(count, 128);
        assert_eq!(blocks, 2);
        assert!(validate_scope(&state, &workspace.id, "10.20.1.0/24").is_err());
        let _ = std::fs::remove_file(path);
    }
}
