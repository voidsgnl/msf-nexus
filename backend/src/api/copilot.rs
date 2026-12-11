//! Deterministic local rule-based AI Copilot endpoints.
//!
//! Operates completely offline with zero external LLM calls, grounding every
//! recommendation strictly in workspace telemetry and Safe Mode guardrails.

use std::time::Instant;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};

use crate::{auth::session_cookie, state::AppState};

const ENGINE_NAME: &str = "Nexus-Rules v1 (Local / Offline)";
const MAX_MESSAGE_LEN: usize = 4_000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CopilotHostContext {
    pub ip: String,
    pub hostname: Option<String>,
    pub os: Option<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub services: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CopilotSessionContext {
    pub id: String,
    pub ip: String,
    pub hostname: Option<String>,
    pub session_type: Option<String>,
    pub user: Option<String>,
}

impl CopilotSessionContext {
    /// Human-readable label used when a pivot playbook references a session.
    fn display_label(&self) -> String {
        let kind = self
            .session_type
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let user = self
            .user
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        match (kind, user) {
            (Some(kind), Some(user)) => format!("{} [{}] as {}", self.ip, kind, user),
            (Some(kind), None) => format!("{} ({})", self.ip, kind),
            (None, Some(user)) => format!("{} as {}", self.ip, user),
            (None, None) => self.ip.clone(),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CopilotInventorySummary {
    #[serde(default)]
    pub host_count: usize,
    #[serde(default)]
    pub open_port_count: usize,
    #[serde(default)]
    pub session_count: usize,
    #[serde(default)]
    pub vulnerability_count: usize,
    #[serde(default)]
    pub sessions: Vec<CopilotSessionContext>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CopilotAnalyzeRequest {
    pub message: String,
    pub workspace_name: Option<String>,
    #[serde(default)]
    pub safe_mode: bool,
    pub reasoning_depth: Option<String>,
    pub active_host: Option<CopilotHostContext>,
    #[serde(default)]
    pub inventory_summary: CopilotInventorySummary,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SuggestedModule {
    pub module_path: String,
    pub rank: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guardrail_note: Option<String>,
    pub action_label: String,
    pub command_draft: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickFollowUp {
    pub label: String,
    pub prompt: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CopilotStatusResponse {
    pub configured: bool,
    pub model: &'static str,
    pub engine_mode: &'static str,
    pub source: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CopilotContextCoverage {
    pub has_active_host: bool,
    pub open_port_count: usize,
    pub session_count: usize,
    pub vulnerability_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CopilotAnalyzeResponse {
    pub model: &'static str,
    pub engine_mode: &'static str,
    pub source: &'static str,
    pub latency_ms: u64,
    pub reply: String,
    pub console_draft: String,
    pub suggested_modules: Vec<SuggestedModule>,
    pub quick_follow_ups: Vec<QuickFollowUp>,
    pub matched_rules: Vec<String>,
    pub context_coverage: CopilotContextCoverage,
}

fn validate_session_if_enabled(state: &AppState, headers: &HeaderMap) -> Result<(), StatusCode> {
    let auth = state
        .operator_auth
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let cookie = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok());
    let session_id = session_cookie(cookie);
    auth.validate(session_id.as_deref())
        .map(|_| ())
        .map_err(|_| StatusCode::UNAUTHORIZED)
}

fn sanitize_target(raw: Option<&str>) -> String {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "<TARGET_IP>".to_owned();
    };
    let clean: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_'))
        .take(64)
        .collect();
    if clean.is_empty() {
        "<TARGET_IP>".to_owned()
    } else {
        clean
    }
}

fn sanitize_session_id(raw: Option<&str>) -> String {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "<SESSION_ID>".to_owned();
    };
    let clean: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    if clean.is_empty() {
        "<SESSION_ID>".to_owned()
    } else {
        clean
    }
}

fn build_scanner_draft(module_path: &str, target: &str, safe_mode: bool) -> String {
    let threads = if safe_mode { 5 } else { 10 };
    format!("use {module_path}\nset RHOSTS {target}\nset THREADS {threads}\nrun")
}

fn build_exploit_draft(module_path: &str, target: &str, safe_mode: bool) -> String {
    if safe_mode {
        format!("use {module_path}\nset RHOSTS {target}\ncheck")
    } else {
        format!(
            "use {module_path}\nset RHOSTS {target}\ncheck\n# Confirm patch status before running: run"
        )
    }
}

pub async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CopilotStatusResponse>, StatusCode> {
    validate_session_if_enabled(&state, &headers)?;
    Ok(Json(CopilotStatusResponse {
        configured: true,
        model: ENGINE_NAME,
        engine_mode: "rule-based",
        source: "rust-backend",
    }))
}

pub async fn analyze(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CopilotAnalyzeRequest>,
) -> Result<Json<CopilotAnalyzeResponse>, (StatusCode, Json<serde_json::Value>)> {
    if let Err(status) = validate_session_if_enabled(&state, &headers) {
        return Err((
            status,
            Json(serde_json::json!({ "error": "Authentication required." })),
        ));
    }

    let message = body.message.trim();
    if message.is_empty() || message.len() > MAX_MESSAGE_LEN {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Prompt must be between 1 and 4000 characters."
            })),
        ));
    }

    let started = Instant::now();
    let lower = message.to_lowercase();
    let server_safe_mode = state
        .safe_mode
        .as_ref()
        .and_then(|store| store.get().ok())
        .unwrap_or(false);
    let safe_mode = body.safe_mode || server_safe_mode;
    let depth = body.reasoning_depth.as_deref().unwrap_or("medium");
    let max_modules = match depth {
        "low" => 2,
        "high" => 6,
        _ => 4,
    };

    let workspace = body
        .workspace_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("No active workspace");
    let target = sanitize_target(body.active_host.as_ref().map(|h| h.ip.as_str()));
    let has_active_host = body.active_host.is_some();

    let mut corpus = lower.clone();
    if let Some(host) = body.active_host.as_ref() {
        corpus.push(' ');
        corpus.push_str(&host.ports.join(" ").to_lowercase());
        corpus.push(' ');
        corpus.push_str(&host.services.join(" ").to_lowercase());
        if let Some(os) = host.os.as_deref() {
            corpus.push(' ');
            corpus.push_str(&os.to_lowercase());
        }
    }

    let mut matched_rules: Vec<String> = Vec::new();
    let mut suggested: Vec<SuggestedModule> = Vec::new();
    let mut sections: Vec<String> = Vec::new();

    if lower.starts_with("/help") {
        matched_rules.push("command:help".to_owned());
        sections.push(
            "Supported deterministic rule commands:\n\
             - /analyze — Prioritize enumeration steps for the active target host\n\
             - /suggest — Map open ports or named services (SMB, SSH, HTTP, RDP, SQL, FTP, WinRM) to Metasploit modules\n\
             - /draft — Build a Safe Mode-aware msfconsole resource command sequence\n\
             - /triage — Diagnose pasted msfconsole or Rex connection/auth errors\n\
             - /pivot — Generate session-grounded autoroute, SOCKS5, and portfwd steps"
                .to_owned(),
        );
    } else if lower.starts_with("/pivot")
        || lower.contains("socks")
        || lower.contains("autoroute")
        || lower.contains("portfwd")
        || lower.contains("lateral")
    {
        matched_rules.push("playbook:pivot".to_owned());
        let first_session = body.inventory_summary.sessions.first();
        let sid = sanitize_session_id(first_session.map(|s| s.id.as_str()));
        suggested.push(SuggestedModule {
            module_path: "post/multi/manage/autoroute".to_owned(),
            rank: "Normal".to_owned(),
            guardrail_note: Some("Read-only route registration".to_owned()),
            action_label: "Stage Module".to_owned(),
            command_draft: format!("use post/multi/manage/autoroute\nset SESSION {sid}\nrun"),
        });
        suggested.push(SuggestedModule {
            module_path: "auxiliary/server/socks_proxy".to_owned(),
            rank: "Normal".to_owned(),
            guardrail_note: Some("Loopback 127.0.0.1 bind".to_owned()),
            action_label: "Stage Module".to_owned(),
            command_draft: "use auxiliary/server/socks_proxy\nset SRVHOST 127.0.0.1\nset SRVPORT 1080\nset VERSION 5\nrun -j".to_owned(),
        });
        if first_session.is_some() {
            let session_label = first_session
                .map(CopilotSessionContext::display_label)
                .unwrap_or_default();
            sections.push(format!(
                "Pivot playbook grounded in active Session #{sid} [{session_label}] ({workspace}):\n\
                 1. Register internal subnet routes with `post/multi/manage/autoroute` on Session #{sid}.\n\
                 2. Start a loopback-only SOCKS5 proxy via `auxiliary/server/socks_proxy` (127.0.0.1:1080).\n\
                 3. Verify with `route print` before scanning pivoted subnets."
            ));
        } else {
            sections.push(format!(
                "No active sessions are recorded in `{workspace}` yet.\n\
                 1. Establish a verified Meterpreter or shell session first.\n\
                 2. Stage the parameterized `post/multi/manage/autoroute` template and replace `<SESSION_ID>` once a session opens."
            ));
        }
    } else if lower.starts_with("/triage")
        || lower.contains("rex::")
        || lower.contains("connectionrefused")
        || lower.contains("logon_failure")
        || lower.contains("no session was created")
        || lower.contains("bind failed")
        || lower.contains("timeout")
    {
        matched_rules.push("triage:diagnostics".to_owned());
        let mut hints: Vec<&str> = Vec::new();
        if lower.contains("connectionrefused") || lower.contains("refused") {
            hints.push("- Connection Refused: Confirm target service port is open (`db_services`), verify host firewall rules, and check `RPORT`.");
        }
        if lower.contains("logon_failure") || lower.contains("auth") {
            hints.push("- Authentication Failure: Verify domain/username format (`SMBDomain`), lockout policy, and credential validity in Credentials Vault.");
        }
        if lower.contains("no session was created") {
            hints.push("- Exploit Completed Without Session: Check target patch level with `check`, verify `LHOST`/`LPORT` reachability from target, and test staged vs. stageless payload.");
        }
        if lower.contains("bind failed") {
            hints.push("- Handler Bind Failed: Another listener or process is bound to `LPORT`, or `LHOST` is not assigned to a local interface.");
        }
        if lower.contains("timeout") || lower.contains("unreachable") {
            hints.push("- Host Unreachable / Timeout: Verify route table (`route print`), VPN/tun0 interface state, and active pivot gateway.");
        }
        if hints.is_empty() {
            hints.push("- Paste a specific `msfconsole` error line (e.g., `Rex::ConnectionRefused`, `STATUS_LOGON_FAILURE`, `no session was created`, or `Bind failed`) for targeted diagnostics.");
        }
        sections.push(format!(
            "Rule-based log triage ({workspace}):\n{}",
            hints.join("\n")
        ));
    } else {
        let has_smb = corpus.contains("445") || corpus.contains("139") || corpus.contains("smb");
        let has_rdp = corpus.contains("3389") || corpus.contains("rdp");
        let has_http = corpus.contains("80")
            || corpus.contains("443")
            || corpus.contains("8080")
            || corpus.contains("http")
            || corpus.contains("iis")
            || corpus.contains("apache")
            || corpus.contains("nginx");
        let has_ssh = corpus.contains("22") || corpus.contains("ssh");
        let has_ftp = corpus.contains("21") || corpus.contains("ftp");
        let has_sql = corpus.contains("1433")
            || corpus.contains("3306")
            || corpus.contains("5432")
            || corpus.contains("mssql")
            || corpus.contains("mysql")
            || corpus.contains("postgres");

        let mut step = 1usize;
        if has_smb {
            matched_rules.push("service:smb".to_owned());
            sections.push(format!(
                "{step}. SMB Enumeration (Safe & Recommended):\n   - Fingerprint SMB signing/dialect with `auxiliary/scanner/smb/smb_version`.\n   - Enumerate accessible shares with `auxiliary/scanner/smb/smb_enumshares`."
            ));
            step += 1;
            suggested.push(SuggestedModule {
                module_path: "auxiliary/scanner/smb/smb_version".to_owned(),
                rank: "Normal".to_owned(),
                guardrail_note: Some("Read-only banner probe".to_owned()),
                action_label: "Stage Module".to_owned(),
                command_draft: build_scanner_draft(
                    "auxiliary/scanner/smb/smb_version",
                    &target,
                    safe_mode,
                ),
            });
            suggested.push(SuggestedModule {
                module_path: "auxiliary/scanner/smb/smb_enumshares".to_owned(),
                rank: "Normal".to_owned(),
                guardrail_note: Some("Safe enumeration".to_owned()),
                action_label: "Stage Module".to_owned(),
                command_draft: build_scanner_draft(
                    "auxiliary/scanner/smb/smb_enumshares",
                    &target,
                    safe_mode,
                ),
            });
            suggested.push(SuggestedModule {
                module_path: "exploit/windows/smb/ms17_010_eternalblue".to_owned(),
                rank: "Great".to_owned(),
                guardrail_note: Some(if safe_mode {
                    "Guardrail: CHECK ONLY".to_owned()
                } else {
                    "Confirm patch state via check first".to_owned()
                }),
                action_label: "Run Check".to_owned(),
                command_draft: build_exploit_draft(
                    "exploit/windows/smb/ms17_010_eternalblue",
                    &target,
                    safe_mode,
                ),
            });
        }
        if has_rdp {
            matched_rules.push("service:rdp".to_owned());
            sections.push(format!(
                "{step}. RDP Verification:\n   - Verify NLA requirement and encryption posture using `auxiliary/scanner/rdp/rdp_scanner`."
            ));
            suggested.push(SuggestedModule {
                module_path: "auxiliary/scanner/rdp/rdp_scanner".to_owned(),
                rank: "Normal".to_owned(),
                guardrail_note: Some("Read-only NLA check".to_owned()),
                action_label: "Stage Module".to_owned(),
                command_draft: build_scanner_draft(
                    "auxiliary/scanner/rdp/rdp_scanner",
                    &target,
                    safe_mode,
                ),
            });
            step += 1;
        }
        if has_http {
            matched_rules.push("service:http".to_owned());
            sections.push(format!(
                "{step}. HTTP / Web Surface Fingerprinting:\n   - Identify server banners and headers with `auxiliary/scanner/http/http_version`."
            ));
            suggested.push(SuggestedModule {
                module_path: "auxiliary/scanner/http/http_version".to_owned(),
                rank: "Normal".to_owned(),
                guardrail_note: Some("Low-impact HTTP probe".to_owned()),
                action_label: "Stage Module".to_owned(),
                command_draft: build_scanner_draft(
                    "auxiliary/scanner/http/http_version",
                    &target,
                    safe_mode,
                ),
            });
            step += 1;
        }
        if has_ssh {
            matched_rules.push("service:ssh".to_owned());
            sections.push(format!(
                "{step}. SSH Fingerprinting:\n   - Capture OpenSSH banner and supported algorithms with `auxiliary/scanner/ssh/ssh_version`."
            ));
            suggested.push(SuggestedModule {
                module_path: "auxiliary/scanner/ssh/ssh_version".to_owned(),
                rank: "Normal".to_owned(),
                guardrail_note: Some("Read-only banner probe".to_owned()),
                action_label: "Stage Module".to_owned(),
                command_draft: build_scanner_draft(
                    "auxiliary/scanner/ssh/ssh_version",
                    &target,
                    safe_mode,
                ),
            });
            step += 1;
        }
        if has_ftp {
            matched_rules.push("service:ftp".to_owned());
            suggested.push(SuggestedModule {
                module_path: "auxiliary/scanner/ftp/anonymous".to_owned(),
                rank: "Normal".to_owned(),
                guardrail_note: Some("Anonymous login check".to_owned()),
                action_label: "Stage Module".to_owned(),
                command_draft: build_scanner_draft(
                    "auxiliary/scanner/ftp/anonymous",
                    &target,
                    safe_mode,
                ),
            });
        }
        if has_sql {
            matched_rules.push("service:sql".to_owned());
            suggested.push(SuggestedModule {
                module_path: "auxiliary/scanner/postgres/postgres_version".to_owned(),
                rank: "Normal".to_owned(),
                guardrail_note: Some("Read-only version probe".to_owned()),
                action_label: "Stage Module".to_owned(),
                command_draft: build_scanner_draft(
                    "auxiliary/scanner/postgres/postgres_version",
                    &target,
                    safe_mode,
                ),
            });
        }

        if suggested.is_empty() {
            matched_rules.push("discovery:baseline".to_owned());
            suggested.push(SuggestedModule {
                module_path: "auxiliary/scanner/portscan/tcp".to_owned(),
                rank: "Normal".to_owned(),
                guardrail_note: Some(if safe_mode {
                    "Safe Mode: THREADS capped at 5".to_owned()
                } else {
                    "TCP port discovery".to_owned()
                }),
                action_label: "Stage Module".to_owned(),
                command_draft: format!(
                    "use auxiliary/scanner/portscan/tcp\nset RHOSTS {target}\nset PORTS 21,22,80,139,443,445,3389,5985\nset THREADS {}\nrun",
                    if safe_mode { 5 } else { 10 }
                ),
            });
            suggested.push(SuggestedModule {
                module_path: "auxiliary/scanner/discovery/arp_sweep".to_owned(),
                rank: "Normal".to_owned(),
                guardrail_note: Some("Local segment discovery".to_owned()),
                action_label: "Stage Module".to_owned(),
                command_draft: build_scanner_draft(
                    "auxiliary/scanner/discovery/arp_sweep",
                    &target,
                    safe_mode,
                ),
            });
            if !has_active_host && body.inventory_summary.host_count == 0 {
                sections.push(format!(
                    "No live hosts are recorded in `{workspace}` yet (0 hosts, 0 sessions).\n\
                     1. Run safe discovery via Scan & Recon or stage the parameterized TCP port scanner below (replace `<TARGET_IP>`).\n\
                     2. Once open ports are discovered—or mention a service like `smb`, `ssh`, `http`, or `rdp`—Nexus-Rules will map exact verification modules."
                ));
            } else {
                sections.push(format!(
                    "Target `{target}` in `{workspace}` has no service-specific ports matched yet.\n\
                     1. Run a bounded TCP port scan (`auxiliary/scanner/portscan/tcp`) to enumerate open services.\n\
                     2. Re-run `/analyze` after service banners populate."
                ));
            }
        }
    }

    suggested.truncate(max_modules);

    let header = if has_active_host {
        let hostname_suffix = body
            .active_host
            .as_ref()
            .and_then(|host| host.hostname.as_deref())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| format!(" ({value})"))
            .unwrap_or_default();
        format!(
            "Rule-based analysis for target `{target}`{hostname_suffix} in `{workspace}` (Safe Mode: {}):",
            if safe_mode { "ENFORCED" } else { "STANDARD" }
        )
    } else {
        format!(
            "Rule-based guidance for `{workspace}` (Safe Mode: {}):",
            if safe_mode { "ENFORCED" } else { "STANDARD" }
        )
    };

    let reply = format!("{header}\n\n{}", sections.join("\n\n"));
    let console_draft = suggested
        .first()
        .map(|m| m.command_draft.clone())
        .unwrap_or_else(|| format!("db_nmap -sV -T3 {target}"));

    let open_port_count = body.inventory_summary.open_port_count.max(
        body.active_host
            .as_ref()
            .map(|host| host.ports.len())
            .unwrap_or(0),
    );
    let session_count = body
        .inventory_summary
        .session_count
        .max(body.inventory_summary.sessions.len());

    let quick_follow_ups = vec![
        QuickFollowUp {
            label: "Draft Discovery Scan".to_owned(),
            prompt: "/draft tcp discovery scan for active workspace".to_owned(),
        },
        QuickFollowUp {
            label: "Pivot Playbook".to_owned(),
            prompt: "/pivot review autoroute and SOCKS5 setup".to_owned(),
        },
        QuickFollowUp {
            label: "Command Reference".to_owned(),
            prompt: "/help".to_owned(),
        },
    ];

    Ok(Json(CopilotAnalyzeResponse {
        model: ENGINE_NAME,
        engine_mode: "rule-based",
        source: "rust-backend",
        latency_ms: started.elapsed().as_millis() as u64,
        reply,
        console_draft,
        suggested_modules: suggested,
        quick_follow_ups,
        matched_rules,
        context_coverage: CopilotContextCoverage {
            has_active_host,
            open_port_count,
            session_count,
            vulnerability_count: body.inventory_summary.vulnerability_count,
        },
    }))
}
