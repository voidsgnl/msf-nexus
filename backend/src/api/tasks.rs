//! Workspace-scoped task scheduling and live Framework job monitoring.
//! Only allowlisted, non-destructive enumeration commands may be scheduled here.

use std::{
    collections::{HashMap, HashSet},
    sync::{Mutex, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    extract::{
        Path, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{auth::session_cookie, state::AppState};

static EVENTS: OnceLock<broadcast::Sender<String>> = OnceLock::new();
static ACTIVE_TASKS: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();

struct TaskPermit {
    workspace_id: String,
}

impl Drop for TaskPermit {
    fn drop(&mut self) {
        if let Some(active) = ACTIVE_TASKS.get() {
            if let Ok(mut active) = active.lock() {
                let remove = if let Some(count) = active.get_mut(&self.workspace_id) {
                    *count = count.saturating_sub(1);
                    *count == 0
                } else {
                    false
                };
                if remove {
                    active.remove(&self.workspace_id);
                }
            }
        }
    }
}

fn framework_job_ids(value: &Value) -> HashSet<String> {
    let jobs = match value.get("jobs") {
        Some(wrapped) => wrapped.as_object(),
        None => value.as_object(),
    };
    jobs.map(|jobs| {
        jobs.keys()
            .map(|id| id.trim_start_matches("job_").to_owned())
            .collect()
    })
    .unwrap_or_default()
}

fn parse_progress(output: &str) -> Option<f64> {
    output.lines().rev().find_map(|line| {
        if !line.to_ascii_lowercase().contains("% done") {
            return None;
        }
        line.split_whitespace().find_map(|token| {
            token
                .trim_end_matches('%')
                .parse::<f64>()
                .ok()
                .filter(|value| (0.0..=100.0).contains(value))
        })
    })
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn connection() -> Result<std::sync::MutexGuard<'static, Connection>, StatusCode> {
    static DB: OnceLock<Result<Mutex<Connection>, String>> = OnceLock::new();
    let db = DB.get_or_init(|| {
        let path = std::env::var("NEXUS_DATABASE_PATH").unwrap_or_else(|_| ".nexus/nexus.db".into());
        if let Some(parent) = std::path::Path::new(&path).parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS nexus_tasks (
                id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL,
                task_type TEXT NOT NULL, target_scope TEXT NOT NULL, command TEXT NOT NULL,
                priority TEXT NOT NULL, status TEXT NOT NULL, scheduled_at INTEGER,
                created_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER,
                framework_console_id TEXT, framework_job_id TEXT, output TEXT NOT NULL DEFAULT '',
                error TEXT, progress REAL NOT NULL DEFAULT -1, disabled INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_nexus_tasks_workspace ON nexus_tasks(workspace_id, created_at);
            CREATE TABLE IF NOT EXISTS nexus_task_triggers (
                workspace_id TEXT NOT NULL, trigger_key TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL,
                PRIMARY KEY(workspace_id, trigger_key)
            );
            CREATE TABLE IF NOT EXISTS nexus_task_settings (
                workspace_id TEXT PRIMARY KEY, concurrency_cap INTEGER NOT NULL DEFAULT 1,
                retry_limit INTEGER NOT NULL DEFAULT 0, worker_threads INTEGER NOT NULL DEFAULT 4,
                paused INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL
            );"
        ).map_err(|e| e.to_string())?;
        let _ = conn.execute("ALTER TABLE nexus_tasks ADD COLUMN progress REAL NOT NULL DEFAULT -1", []);
        Ok(Mutex::new(conn))
    });
    match db {
        Ok(db) => db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR),
        Err(_) => Err(StatusCode::SERVICE_UNAVAILABLE),
    }
}

fn events() -> &'static broadcast::Sender<String> {
    EVENTS.get_or_init(|| broadcast::channel(256).0)
}

fn emit(value: Value) {
    let _ = events().send(value.to_string());
}

fn operator(state: &AppState, headers: &HeaderMap, csrf: bool) -> Result<(), StatusCode> {
    let auth = state
        .operator_auth
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let id = session_cookie(cookie);
    if csrf {
        let token = headers.get("x-csrf-token").and_then(|v| v.to_str().ok());
        auth.validate_csrf(id.as_deref(), token)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
    } else {
        auth.validate(id.as_deref())
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
    }
    Ok(())
}

fn command_for(
    kind: &str,
    scope: &str,
    safe: bool,
    worker_threads: u32,
) -> Result<(String, String), StatusCode> {
    if scope.is_empty()
        || scope.len() > 256
        || scope
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || ".:/,-_ ".contains(c)))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let command = match kind {
        "db_nmap" => format!(
            "db_nmap -sV -O -p 1-1000 -T{} {} {}",
            if safe { 3 } else { 4 },
            if safe { "--max-rate 100" } else { "" },
            scope
        )
        .replace("  ", " "),
        "smb_version" => format!(
            "use auxiliary/scanner/smb/smb_version\nset RHOSTS {scope}\nset THREADS {}\nrun\nback",
            if safe { 1 } else { worker_threads.clamp(1, 64) }
        ),
        "http_version" => format!(
            "use auxiliary/scanner/http/http_version\nset RHOSTS {scope}\nset THREADS {}\nrun\nback",
            if safe { 1 } else { 4 }
        ),
        // The suggester is advisory only; no exploit module is executed.
        "local_exploit_suggester" => return Err(StatusCode::FORBIDDEN),
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    Ok((kind.replace('_', " "), command))
}

#[derive(Deserialize)]
pub struct ScheduleRequest {
    task_type: String,
    target_scope: String,
    priority: Option<String>,
    scheduled_at: Option<i64>,
}

fn load_task_rows(workspace_id: &str) -> Result<Vec<Value>, StatusCode> {
    let db = connection()?;
    let mut statement = db
        .prepare(
            "SELECT id, name, task_type, target_scope, command, priority, status, scheduled_at,
         created_at, started_at, finished_at, framework_job_id, output, error, progress
         FROM nexus_tasks WHERE workspace_id=?1 ORDER BY created_at DESC LIMIT 250",
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let rows = statement
        .query_map(params![workspace_id], |r| {
            Ok(json!({
                "id": r.get::<_,String>(0)?,
                "name": r.get::<_,String>(1)?,
                "task_type": r.get::<_,String>(2)?,
                "target_scope": r.get::<_,String>(3)?,
                "command": r.get::<_,String>(4)?,
                "priority": r.get::<_,String>(5)?,
                "status": r.get::<_,String>(6)?,
                "scheduled_at": r.get::<_,Option<i64>>(7)?,
                "created_at": r.get::<_,i64>(8)?,
                "started_at": r.get::<_,Option<i64>>(9)?,
                "finished_at": r.get::<_,Option<i64>>(10)?,
                "framework_job_id": r.get::<_,Option<String>>(11)?,
                "output": r.get::<_,String>(12)?,
                "error": r.get::<_,Option<String>>(13)?,
                "progress": r.get::<_,f64>(14)?
            }))
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

pub async fn list(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = operator(&state, &headers, false) {
        return status.into_response();
    }
    if let Some(workspaces) = state.workspaces.as_ref() {
        match workspaces.get(&workspace_id) {
            Ok(Some(_)) => {}
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    } else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    // Keep all rusqlite guards inside this synchronous helper. No database
    // guard or statement can survive into the RPC awaits below.
    let rows = match load_task_rows(&workspace_id) {
        Ok(rows) => rows,
        Err(status) => return status.into_response(),
    };
    let live_jobs = if let Some(session) = state.engine.session.clone() {
        if session.is_authenticated().await {
            session.jobs().await.unwrap_or_else(|_| json!({}))
        } else {
            json!({})
        }
    } else {
        json!({})
    };
    Json(json!({
        "workspace_id": workspace_id,
        "tasks": rows,
        "framework_jobs": live_jobs
    }))
    .into_response()
}

pub async fn schedule(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<ScheduleRequest>,
) -> Response {
    if let Err(status) = operator(&state, &headers, true) {
        return status.into_response();
    }
    let Some(workspaces) = state.workspaces.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let _workspace = match workspaces.get(&workspace_id) {
        Ok(Some(w)) => w,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let safe = state
        .safe_mode
        .as_ref()
        .and_then(|s| s.get().ok())
        .unwrap_or(true);
    let worker_threads = connection()
        .ok()
        .and_then(|db| {
            db.query_row(
                "SELECT worker_threads FROM nexus_task_settings WHERE workspace_id=?1",
                params![workspace_id],
                |row| row.get::<_, i64>(0),
            )
            .ok()
        })
        .unwrap_or(4)
        .clamp(1, 64) as u32;
    let (name, command) = match command_for(
        &request.task_type,
        &request.target_scope,
        safe,
        worker_threads,
    ) {
        Ok(v) => v,
        Err(s) => {
            return (
                s,
                Json(json!({"error":"Task type or target is not permitted."})),
            )
                .into_response();
        }
    };
    let priority = match request.priority.as_deref().unwrap_or("Normal") {
        "High" | "Normal" | "Low" => request.priority.unwrap_or_else(|| "Normal".into()),
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let scheduled_at = request.scheduled_at.unwrap_or_else(now);
    if scheduled_at < now() - 5 || scheduled_at > now() + 31_536_000 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let id = format!("task-{}", Uuid::new_v4());
    let status = if scheduled_at > now() {
        "scheduled"
    } else {
        "queued"
    };
    let db = match connection() {
        Ok(db) => db,
        Err(s) => return s.into_response(),
    };
    if db.execute(
        "INSERT INTO nexus_tasks (id,workspace_id,name,task_type,target_scope,command,priority,status,scheduled_at,created_at,output)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'')",
        params![id, &workspace_id, &name, &request.task_type, &request.target_scope, &command, &priority, status, scheduled_at, now()]
    ).is_err() { return StatusCode::INTERNAL_SERVER_ERROR.into_response(); }
    drop(db);
    emit(json!({"event":"task.created","workspace_id":workspace_id,"task_id":id,"status":status}));
    let response = json!({"id":id,"workspace_id":workspace_id,"name":name,"task_type":request.task_type,"target_scope":request.target_scope,"command":command,"priority":priority,"status":status,"scheduled_at":scheduled_at});
    // The durable scheduler claims this row on its next tick, including after restarts.
    (StatusCode::ACCEPTED, Json(response)).into_response()
}

async fn dispatch(state: AppState, workspace_id: String, task_id: String) {
    let Some(session) = state.engine.session.clone() else {
        return;
    };
    if !session.is_authenticated().await {
        return;
    }
    let workspace_slug = {
        let Some(workspaces) = state.workspaces.as_ref() else {
            return;
        };
        let Ok(Some(workspace)) = workspaces.get(&workspace_id) else {
            return;
        };
        workspace.slug.clone()
    };

    let (kind, scope, stored_command, configured_cap, worker_threads) = {
        let db = match connection() {
            Ok(db) => db,
            Err(_) => return,
        };
        let row: Result<(String, String, String), _> = db.query_row(
            "SELECT task_type,target_scope,command FROM nexus_tasks
             WHERE id=?1 AND workspace_id=?2 AND status IN ('queued','scheduled','dispatching')",
            params![task_id, workspace_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        );
        let Ok((kind, scope, command)) = row else {
            return;
        };
        let configured_cap: i64 = db
            .query_row(
                "SELECT concurrency_cap FROM nexus_task_settings WHERE workspace_id=?1",
                params![workspace_id],
                |row| row.get(0),
            )
            .unwrap_or(4);
        let worker_threads: i64 = db
            .query_row(
                "SELECT worker_threads FROM nexus_task_settings WHERE workspace_id=?1",
                params![workspace_id],
                |row| row.get(0),
            )
            .unwrap_or(4);
        (
            kind,
            scope,
            command,
            configured_cap.clamp(1, 32) as usize,
            worker_threads.clamp(1, 64) as u32,
        )
    };

    // Re-check Safe Mode while waiting. A mode change must constrain queued work
    // even when the task was originally created with less restrictive settings.
    let _permit = loop {
        let safe_now = state
            .safe_mode
            .as_ref()
            .and_then(|store| store.get().ok())
            .unwrap_or(true);
        let framework_jobs = session.jobs().await.unwrap_or_else(|_| json!({}));
        let framework_count = framework_jobs
            .as_object()
            .map(|jobs| jobs.len())
            .unwrap_or(0);
        let claimed = {
            let active = ACTIVE_TASKS.get_or_init(|| Mutex::new(HashMap::new()));
            if let Ok(mut active) = active.lock() {
                let workspace_count = active.get(&workspace_id).copied().unwrap_or(0);
                let global_count: usize = active.values().sum();
                let available = if safe_now {
                    global_count == 0 && framework_count == 0
                } else {
                    workspace_count < configured_cap && framework_count < configured_cap
                };
                if available {
                    active.insert(workspace_id.clone(), workspace_count + 1);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if claimed {
            let permit = TaskPermit {
                workspace_id: workspace_id.clone(),
            };
            let safe_after_claim = state
                .safe_mode
                .as_ref()
                .and_then(|store| store.get().ok())
                .unwrap_or(true);
            let global_count = ACTIVE_TASKS
                .get()
                .and_then(|active| active.lock().ok())
                .map(|active| active.values().sum::<usize>())
                .unwrap_or(1);
            if safe_after_claim && global_count > 1 {
                drop(permit);
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
            break permit;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    };

    let safe = state
        .safe_mode
        .as_ref()
        .and_then(|store| store.get().ok())
        .unwrap_or(true);
    if safe && kind == "local_exploit_suggester" {
        if let Ok(db) = connection() {
            let _ = db.execute(
                "UPDATE nexus_tasks SET status='failed',error='Blocked by Safe Mode',finished_at=?2 WHERE id=?1",
                params![task_id, now()],
            );
        }
        emit(json!({"event":"task.failed","workspace_id":workspace_id,"task_id":task_id}));
        return;
    }

    let command = if kind == "local_exploit_suggester" {
        stored_command
    } else {
        match command_for(&kind, &scope, safe, worker_threads) {
            Ok((_, command)) => command,
            Err(_) => {
                if let Ok(db) = connection() {
                    let _ = db.execute(
                        "UPDATE nexus_tasks SET status='failed',finished_at=?2,error='Task is no longer permitted' WHERE id=?1",
                        params![task_id, now()],
                    );
                }
                return;
            }
        }
    };

    {
        let db = match connection() {
            Ok(db) => db,
            Err(_) => return,
        };
        let changed = db
            .execute(
                "UPDATE nexus_tasks SET status='running',started_at=?2,command=?3
                 WHERE id=?1 AND status='dispatching'",
                params![task_id, now(), command],
            )
            .unwrap_or(0);
        if changed == 0 {
            return;
        }
    }

    let jobs_l = session.jobs().await.unwrap_or_else(|_| json!({}));
    let jobs_before = framework_job_ids(&jobs_l);
    emit(json!({
        "event": "task.started",
        "workspace_id": workspace_id,
        "task_id": task_id,
        "command": command,
        "jobs_l": jobs_l
    }));

    match session
        .execute_recon_in_workspace(&workspace_slug, &command)
        .await
    {
        Ok(created) => {
            let console_id = created
                .get("console_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if console_id.is_empty() {
                if let Ok(db) = connection() {
                    let _ = db.execute(
                        "UPDATE nexus_tasks SET status='failed',finished_at=?2,error='Framework did not return a console ID' WHERE id=?1",
                        params![task_id, now()],
                    );
                }
                emit(json!({"event":"task.failed","workspace_id":workspace_id,"task_id":task_id}));
                return;
            }
            if let Ok(db) = connection() {
                let _ = db.execute(
                    "UPDATE nexus_tasks SET framework_console_id=?2 WHERE id=?1",
                    params![task_id, console_id],
                );
            }

            let mut idle_polls = 0;
            let mut output = String::new();
            let mut attached_job = false;
            while idle_polls < 3 {
                tokio::time::sleep(Duration::from_millis(800)).await;
                // Associate a Framework background job only when this dispatch
                // introduced exactly one previously unseen job. This avoids
                // guessing when unrelated operator activity creates multiple jobs.
                let current_jobs = session.jobs().await.unwrap_or_else(|_| json!({}));
                let new_jobs: Vec<String> = framework_job_ids(&current_jobs)
                    .difference(&jobs_before)
                    .cloned()
                    .collect();
                if new_jobs.len() == 1 && !attached_job {
                    let job_id = &new_jobs[0];
                    attached_job = true;
                    if let Ok(db) = connection() {
                        let _ = db.execute(
                            "UPDATE nexus_tasks SET framework_job_id=?2 WHERE id=?1 AND framework_job_id IS NULL",
                            params![task_id, job_id],
                        );
                    }
                    emit(json!({
                        "event": "task.job_attached",
                        "workspace_id": workspace_id,
                        "task_id": task_id,
                        "framework_job_id": job_id
                    }));
                }
                match session.console_read(&console_id).await {
                    Ok(value) => {
                        if let Some(data) = value.get("data").and_then(Value::as_str) {
                            output.push_str(data);
                            if output.len() > 64_000 {
                                output.drain(..output.len() - 64_000);
                            }
                        }
                        if value.get("busy").and_then(Value::as_bool) == Some(false) {
                            idle_polls += 1;
                        } else {
                            idle_polls = 0;
                        }
                        if let Ok(db) = connection() {
                            let _ = db.execute(
                                "UPDATE nexus_tasks SET output=?2,progress=?3 WHERE id=?1",
                                params![task_id, output, parse_progress(&output).unwrap_or(-1.0)],
                            );
                        }
                        emit(json!({
                            "event": "task.output",
                            "workspace_id": workspace_id,
                            "task_id": task_id,
                            "data": value.get("data").cloned().unwrap_or(json!(""))
                        }));
                    }
                    Err(_) => {
                        idle_polls = 3;
                    }
                }
            }

            if let Ok(db) = connection() {
                let _ = db.execute(
                    "UPDATE nexus_tasks SET status='completed',finished_at=?2,output=?3,progress=100 WHERE id=?1",
                    params![task_id, now(), output],
                );
            }
            let _ = session.console_destroy(&console_id).await;
            if kind == "db_nmap" {
                enqueue_post_scan_followups(&workspace_id, &scope, &output, safe, &session).await;
            }
            emit(json!({"event":"task.completed","workspace_id":workspace_id,"task_id":task_id}));
        }
        Err(_) => {
            if let Ok(db) = connection() {
                let _ = db.execute(
                    "UPDATE nexus_tasks SET status='failed',finished_at=?2,error='Framework dispatch failed' WHERE id=?1",
                    params![task_id, now()],
                );
            }
            emit(json!({"event":"task.failed","workspace_id":workspace_id,"task_id":task_id}));
        }
    }
}

async fn enqueue_post_scan_followups(
    workspace_id: &str,
    scope: &str,
    output: &str,
    safe: bool,
    session: &msf_nexus_rpc::auth::session::FrameworkSession<
        msf_nexus_rpc::transport::msgpack::MessagePackTransport,
    >,
) {
    let (smb_enabled, http_enabled, suggester_enabled) = {
        let db = match connection() {
            Ok(db) => db,
            Err(_) => return,
        };
        let enabled = |key: &str| -> bool {
            db.query_row(
                "SELECT enabled FROM nexus_task_triggers WHERE workspace_id=?1 AND trigger_key=?2",
                params![workspace_id, key],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
                != 0
        };
        (
            enabled("smb_version_on_445"),
            enabled("http_version_on_80_443"),
            !safe && enabled("local_exploit_suggester_on_shell"),
        )
    };

    let mut followups: Vec<(&str, &str, String)> = Vec::new();
    if smb_enabled
        && output
            .lines()
            .any(|line| line.contains("445/tcp") && line.contains("open"))
    {
        followups.push((
            "smb_version",
            "SMB Version Enumeration",
            format!("use auxiliary/scanner/smb/smb_version\nset RHOSTS {scope}\nrun\nback"),
        ));
    }
    if http_enabled
        && output.lines().any(|line| {
            (line.contains("80/tcp") || line.contains("443/tcp")) && line.contains("open")
        })
    {
        followups.push((
            "http_version",
            "HTTP Version Enumeration",
            format!("use auxiliary/scanner/http/http_version\nset RHOSTS {scope}\nrun\nback"),
        ));
    }

    for (kind, name, command) in followups {
        let id = format!("task-{}", Uuid::new_v4());
        if let Ok(db) = connection() {
            let _ = db.execute(
                "INSERT INTO nexus_tasks
                 (id,workspace_id,name,task_type,target_scope,command,priority,status,scheduled_at,created_at,output)
                 VALUES (?1,?2,?3,?4,?5,?6,'Normal','queued',?7,?7,'')",
                params![id, workspace_id, name, kind, scope, command, now()],
            );
        }
        emit(json!({
            "event": "task.triggered",
            "workspace_id": workspace_id,
            "task_id": id,
            "task_type": kind
        }));
    }

    if suggester_enabled {
        if let Ok(sessions) = session.sessions().await {
            if let Some(items) = sessions.as_object() {
                for (session_id, details) in items {
                    let session_type = details.get("type").and_then(Value::as_str).unwrap_or("");
                    if !session_type.to_ascii_lowercase().contains("meterpreter") {
                        continue;
                    }
                    let id = format!("task-{}", Uuid::new_v4());
                    let command = format!(
                        "use post/multi/recon/local_exploit_suggester\nset SESSION {session_id}\nrun\nback"
                    );
                    if let Ok(db) = connection() {
                        let _ = db.execute(
                            "INSERT INTO nexus_tasks
                             (id,workspace_id,name,task_type,target_scope,command,priority,status,scheduled_at,created_at,output)
                             VALUES (?1,?2,'Local Exploit Suggester','local_exploit_suggester',?3,?4,'Low','queued',?5,?5,'')",
                            params![id, workspace_id, format!("Session #{session_id}"), command, now()],
                        );
                    }
                    emit(json!({
                        "event": "task.triggered",
                        "workspace_id": workspace_id,
                        "task_id": id,
                        "task_type": "local_exploit_suggester"
                    }));
                }
            }
        }
    }
}

#[derive(Deserialize)]
pub struct ActionRequest {
    action: String,
}

pub async fn action(
    State(state): State<AppState>,
    Path((workspace_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<ActionRequest>,
) -> Response {
    if let Err(status) = operator(&state, &headers, true) {
        return status.into_response();
    }

    let row = {
        let db = match connection() {
            Ok(db) => db,
            Err(status) => return status.into_response(),
        };
        db.query_row(
            "SELECT status,framework_job_id,framework_console_id
             FROM nexus_tasks WHERE id=?1 AND workspace_id=?2",
            params![task_id, workspace_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .ok()
    };
    let Some((status, job_id, console_id)) = row else {
        return StatusCode::NOT_FOUND.into_response();
    };

    match request.action.as_str() {
        "pause" if status == "queued" || status == "scheduled" => {
            let db = match connection() {
                Ok(db) => db,
                Err(status) => return status.into_response(),
            };
            let _ = db.execute(
                "UPDATE nexus_tasks SET status='paused' WHERE id=?1",
                params![task_id],
            );
        }
        "resume" if status == "paused" => {
            let db = match connection() {
                Ok(db) => db,
                Err(status) => return status.into_response(),
            };
            let _ = db.execute(
                "UPDATE nexus_tasks SET status='queued',scheduled_at=?2 WHERE id=?1",
                params![task_id, now()],
            );
        }
        "cancel" | "disable"
            if status == "queued" || status == "scheduled" || status == "paused" =>
        {
            let db = match connection() {
                Ok(db) => db,
                Err(status) => return status.into_response(),
            };
            let _ = db.execute(
                "UPDATE nexus_tasks SET status='cancelled',disabled=1,finished_at=?2 WHERE id=?1",
                params![task_id, now()],
            );
        }
        "stop" if status == "running" => {
            let Some(session) = state.engine.session.as_ref() else {
                return StatusCode::UNAUTHORIZED.into_response();
            };
            if let Some(id) = job_id.as_deref() {
                if session.stop_job(id).await.is_err() {
                    return StatusCode::BAD_GATEWAY.into_response();
                }
            } else if let Some(console) = console_id.as_deref() {
                if session.console_write(console, "\u{0003}").await.is_err() {
                    return StatusCode::BAD_GATEWAY.into_response();
                }
            } else {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({"error":"No live Framework job or console worker is associated with this task."})),
                )
                    .into_response();
            }
            let db = match connection() {
                Ok(db) => db,
                Err(status) => return status.into_response(),
            };
            let _ = db.execute(
                "UPDATE nexus_tasks SET status='terminated',finished_at=?2 WHERE id=?1",
                params![task_id, now()],
            );
        }
        "start_now" if status == "scheduled" || status == "queued" || status == "paused" => {
            let db = match connection() {
                Ok(db) => db,
                Err(status) => return status.into_response(),
            };
            let _ = db.execute(
                "UPDATE nexus_tasks SET status='dispatching',scheduled_at=?2 WHERE id=?1",
                params![task_id, now()],
            );
            drop(db);
            let worker = state.clone();
            let ws = workspace_id.clone();
            let id = task_id.clone();
            tokio::spawn(async move { dispatch(worker, ws, id).await });
            return Json(json!({"ok":true,"task_id":task_id,"status":"dispatching"}))
                .into_response();
        }
        "rerun" if status == "completed" || status == "failed" || status == "terminated" => {
            let db = match connection() {
                Ok(db) => db,
                Err(status) => return status.into_response(),
            };
            let _ = db.execute(
                "UPDATE nexus_tasks
                 SET status='dispatching',scheduled_at=?2,started_at=NULL,finished_at=NULL,error=NULL
                 WHERE id=?1",
                params![task_id, now()],
            );
            drop(db);
            let worker = state.clone();
            let ws = workspace_id.clone();
            let id = task_id.clone();
            tokio::spawn(async move { dispatch(worker, ws, id).await });
            return Json(json!({"ok":true,"task_id":task_id,"status":"dispatching"}))
                .into_response();
        }
        _ => {
            return (
                StatusCode::CONFLICT,
                Json(json!({"error":"Action is not valid for the current task state. Running Framework jobs cannot be paused or resumed through job.list/job.stop."})),
            )
                .into_response();
        }
    }

    let jobs_l = match state.engine.session.as_ref() {
        Some(session) => session.jobs().await.unwrap_or_else(|_| json!({})),
        None => json!({}),
    };
    emit(json!({
        "event": "task.action",
        "workspace_id": workspace_id,
        "task_id": task_id,
        "action": request.action,
        "jobs_l": jobs_l
    }));
    Json(json!({"ok":true,"task_id":task_id})).into_response()
}

#[derive(Deserialize)]
pub struct TriggerRequest {
    triggers: Vec<TriggerEntry>,
}
#[derive(Deserialize)]
pub struct TriggerEntry {
    key: String,
    enabled: bool,
}

const TRIGGER_KEYS: &[&str] = &[
    "smb_version_on_445",
    "http_version_on_80_443",
    "local_exploit_suggester_on_shell",
];
pub async fn triggers_get(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(s) = operator(&state, &headers, false) {
        return s.into_response();
    }
    let db = match connection() {
        Ok(db) => db,
        Err(s) => return s.into_response(),
    };
    let mut out = serde_json::Map::new();
    for key in TRIGGER_KEYS {
        let enabled: i64 = db
            .query_row(
                "SELECT enabled FROM nexus_task_triggers WHERE workspace_id=?1 AND trigger_key=?2",
                params![workspace_id, key],
                |r| r.get(0),
            )
            .unwrap_or(0);
        out.insert((*key).into(), json!(enabled != 0));
    }
    Json(json!({"workspace_id":workspace_id,"triggers":out})).into_response()
}
pub async fn triggers_save(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<TriggerRequest>,
) -> Response {
    if let Err(s) = operator(&state, &headers, true) {
        return s.into_response();
    }
    let safe = state
        .safe_mode
        .as_ref()
        .and_then(|s| s.get().ok())
        .unwrap_or(true);
    let db = match connection() {
        Ok(db) => db,
        Err(s) => return s.into_response(),
    };
    for item in request.triggers {
        if !TRIGGER_KEYS.contains(&item.key.as_str()) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        if safe && item.key == "local_exploit_suggester_on_shell" && item.enabled {
            // Store the preference but never dispatch a post/exploit workflow in Safe Mode.
            let _=db.execute("INSERT INTO nexus_task_triggers(workspace_id,trigger_key,enabled,updated_at) VALUES(?1,?2,0,?3) ON CONFLICT(workspace_id,trigger_key) DO UPDATE SET enabled=0,updated_at=excluded.updated_at",params![workspace_id,item.key,now()]);
            continue;
        }
        let _=db.execute("INSERT INTO nexus_task_triggers(workspace_id,trigger_key,enabled,updated_at) VALUES(?1,?2,?3,?4) ON CONFLICT(workspace_id,trigger_key) DO UPDATE SET enabled=excluded.enabled,updated_at=excluded.updated_at",params![workspace_id,item.key,item.enabled as i64,now()]);
    }
    emit(json!({"event":"task.triggers.updated","workspace_id":workspace_id}));
    Json(json!({"ok":true,"safe_mode":safe})).into_response()
}

#[derive(Deserialize)]
pub struct ControlsRequest {
    action: String,
}

fn apply_queue_control(workspace_id: &str, action: &str) -> Result<(), StatusCode> {
    let db = connection()?;
    db.execute(
        "INSERT OR IGNORE INTO nexus_task_settings(workspace_id,updated_at) VALUES(?1,?2)",
        params![workspace_id, now()],
    )
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    match action {
        "pause_all" => {
            db.execute(
                "UPDATE nexus_task_settings SET paused=1,updated_at=?2 WHERE workspace_id=?1",
                params![workspace_id, now()],
            )
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        }
        "resume_all" => {
            db.execute(
                "UPDATE nexus_task_settings SET paused=0,updated_at=?2 WHERE workspace_id=?1",
                params![workspace_id, now()],
            )
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        }
        "clear_completed" => {
            db.execute(
                "DELETE FROM nexus_tasks WHERE workspace_id=?1 AND status IN ('completed','failed','terminated','cancelled')",
                params![workspace_id],
            )
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    }
    Ok(())
}

pub async fn controls(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<ControlsRequest>,
) -> Response {
    if let Err(status) = operator(&state, &headers, true) {
        return status.into_response();
    }
    if let Err(status) = apply_queue_control(&workspace_id, &request.action) {
        return status.into_response();
    }
    // The synchronous database helper has returned before any RPC await.
    let jobs_l = if let Some(session) = state.engine.session.clone() {
        session.jobs().await.unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    emit(json!({
        "event": "task.queue.control",
        "workspace_id": workspace_id,
        "action": request.action,
        "jobs_l": jobs_l
    }));
    Json(json!({"ok":true,"action":request.action})).into_response()
}

#[derive(Deserialize)]
pub struct SettingsRequest {
    concurrency_cap: u32,
    retry_limit: u32,
    worker_threads: u32,
}
pub async fn settings_get(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(s) = operator(&state, &headers, false) {
        return s.into_response();
    }
    let db = match connection() {
        Ok(db) => db,
        Err(s) => return s.into_response(),
    };
    let _ = db.execute(
        "INSERT OR IGNORE INTO nexus_task_settings(workspace_id,updated_at) VALUES(?1,?2)",
        params![workspace_id, now()],
    );
    let row:Result<(i64,i64,i64,bool),_>=db.query_row("SELECT concurrency_cap,retry_limit,worker_threads,paused FROM nexus_task_settings WHERE workspace_id=?1",params![workspace_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get::<_,i64>(3)?!=0)));
    match row{Ok((cap,retries,threads,paused))=>Json(json!({"concurrency_cap":cap,"retry_limit":retries,"worker_threads":threads,"paused":paused})).into_response(),Err(_)=>StatusCode::INTERNAL_SERVER_ERROR.into_response()}
}
pub async fn settings_save(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<SettingsRequest>,
) -> Response {
    if let Err(s) = operator(&state, &headers, true) {
        return s.into_response();
    }
    if !(1..=32).contains(&request.concurrency_cap)
        || request.retry_limit > 5
        || !(1..=64).contains(&request.worker_threads)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let db = match connection() {
        Ok(db) => db,
        Err(s) => return s.into_response(),
    };
    let _=db.execute("INSERT INTO nexus_task_settings(workspace_id,concurrency_cap,retry_limit,worker_threads,paused,updated_at) VALUES(?1,?2,?3,?4,0,?5) ON CONFLICT(workspace_id) DO UPDATE SET concurrency_cap=excluded.concurrency_cap,retry_limit=excluded.retry_limit,worker_threads=excluded.worker_threads,updated_at=excluded.updated_at",params![workspace_id,request.concurrency_cap,request.retry_limit,request.worker_threads,now()]);
    Json(json!({"ok":true,"concurrency_cap":request.concurrency_cap,"retry_limit":request.retry_limit,"worker_threads":request.worker_threads})).into_response()
}

/// Poll durable due tasks. This runs after process restarts as well as for newly queued work.
pub async fn scheduler_tick(state: AppState) {
    static RECOVER_DISPATCHING: OnceLock<()> = OnceLock::new();
    let Some(workspaces) = state.workspaces.as_ref() else {
        return;
    };
    let db = match connection() {
        Ok(db) => db,
        Err(_) => return,
    };
    if RECOVER_DISPATCHING.set(()).is_ok() {
        let _ = db.execute(
            "UPDATE nexus_tasks SET status='queued' WHERE status='dispatching'",
            [],
        );
    }
    let candidate:Option<(String,String)>=db.query_row(
        "SELECT t.id,t.workspace_id FROM nexus_tasks t
         LEFT JOIN nexus_task_settings s ON s.workspace_id=t.workspace_id
         WHERE t.status IN ('queued','scheduled') AND COALESCE(t.scheduled_at,0)<=?1
         AND COALESCE(s.paused,0)=0
         ORDER BY CASE t.priority WHEN 'High' THEN 0 WHEN 'Normal' THEN 1 ELSE 2 END,t.created_at ASC LIMIT 1",
        params![now()],|r|Ok((r.get(0)?,r.get(1)?))
    ).ok();
    if let Some((task_id, workspace_id)) = candidate {
        let claimed=db.execute("UPDATE nexus_tasks SET status='dispatching' WHERE id=?1 AND status IN ('queued','scheduled')",params![task_id]).unwrap_or(0)>0;
        drop(db);
        if claimed && workspaces.get(&workspace_id).ok().flatten().is_some() {
            let worker = state.clone();
            tokio::spawn(async move {
                dispatch(worker, workspace_id, task_id).await;
            });
        }
    } else {
        drop(db);
    }
}

#[derive(Deserialize)]
pub struct StreamQuery {
    workspace_id: String,
}
pub async fn stream(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
) -> Response {
    if let Err(s) = operator(&state, &headers, false) {
        return s.into_response();
    }
    ws.on_upgrade(move |socket| stream_socket(socket, query.workspace_id))
}
async fn stream_socket(mut socket: WebSocket, workspace_id: String) {
    let mut rx = events().subscribe();
    let _ = socket
        .send(Message::Text(
            json!({"event":"connected","workspace_id":workspace_id})
                .to_string()
                .into(),
        ))
        .await;
    loop {
        tokio::select! {
            event=rx.recv()=>match event{
                Ok(raw)=>{let parsed:Value=serde_json::from_str(&raw).unwrap_or(json!({})); if parsed.get("workspace_id").and_then(Value::as_str)==Some(workspace_id.as_str()) && socket.send(Message::Text(raw.into())).await.is_err(){break;}},
                Err(broadcast::error::RecvError::Lagged(_))=>{let _=socket.send(Message::Text("{\"event\":\"resync_required\"}".into())).await;},
                Err(_)=>break,
            },
            incoming=socket.next()=>match incoming{Some(Ok(Message::Close(_)))|None=>break,Some(Err(_))=>break,_=>{}}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framework_job_ids_supports_native_and_wrapped_job_lists() {
        let native = json!({"7": "Payload Handler", "job_8": "Reverse TCP Handler"});
        let wrapped = json!({"jobs": {"9": "Auxiliary Scanner"}});
        assert_eq!(
            framework_job_ids(&native),
            HashSet::from(["7".to_owned(), "8".to_owned()])
        );
        assert_eq!(framework_job_ids(&wrapped), HashSet::from(["9".to_owned()]));
        assert!(framework_job_ids(&json!({"jobs": []})).is_empty());
        assert!(framework_job_ids(&json!({})).is_empty());
    }

    #[test]
    fn scheduler_accepts_operator_selected_hostnames_and_network_ranges() {
        assert!(command_for("db_nmap", "scan.example.test", false, 4).is_ok());
        assert!(command_for("db_nmap", "192.0.2.0/24", false, 4).is_ok());
        assert!(command_for("smb_version", "192.0.2.10", false, 4).is_ok());
    }

    #[test]
    fn safe_mode_builds_a_rate_limited_nmap_command() {
        let (_, command) = command_for("db_nmap", "10.20.0.0/24", true, 4).unwrap();
        assert!(command.contains("-T3"));
        assert!(command.contains("--max-rate 100"));
    }

    #[test]
    fn task_scheduler_rejects_unapproved_module_types() {
        assert!(command_for("exploit", "10.20.0.10", false, 4).is_err());
        assert!(command_for("local_exploit_suggester", "10.20.0.10", false, 4).is_err());
    }
}
