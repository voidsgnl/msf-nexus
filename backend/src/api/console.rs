//! Authenticated, read-only Framework console stream.

use axum::{
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt};
use msf_nexus_rpc::{auth::session::FrameworkSession, transport::msgpack::MessagePackTransport};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio::time::interval;

use crate::{auth::session_cookie, state::AppState};

fn is_read_only_command(input: &str) -> bool {
    if input.is_empty()
        || input.len() > 256
        || input
            .chars()
            .any(|ch| matches!(ch, ';' | '|' | '&' | '$' | '<' | '>'))
    {
        return false;
    }
    matches!(
        input.split_whitespace().collect::<Vec<_>>().as_slice(),
        ["help"]
            | ["version"]
            | ["workspace", "-v"]
            | ["db_status"]
            | ["hosts"]
            | ["services"]
            | ["vulns"]
            | ["creds"]
            | ["loot"]
            | ["sessions"]
            | ["jobs"]
    )
}

fn authenticated(state: &AppState, headers: &HeaderMap) -> bool {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok());
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    let same_host_origin = origin.zip(host).is_some_and(|(origin, host)| {
        let origin_host = origin
            .split_once("://")
            .map(|(_, authority)| authority.split(':').next().unwrap_or_default());
        let request_host = host.split(':').next().unwrap_or_default();
        origin_host
            .is_some_and(|origin_host| !origin_host.is_empty() && origin_host == request_host)
    });
    if !same_host_origin {
        return false;
    }
    let Some(auth) = state.operator_auth.as_ref() else {
        return false;
    };
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());
    let session_id = session_cookie(cookie);
    auth.validate(session_id.as_deref()).is_ok()
}

pub async fn socket(
    State(state): State<AppState>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    if !authenticated(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(session) = state.engine.session.clone() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !session.is_authenticated().await {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    upgrade
        .max_message_size(1024)
        .on_upgrade(move |socket| run_console(socket, session))
}

async fn run_console(socket: WebSocket, session: Arc<FrameworkSession<MessagePackTransport>>) {
    let created = match session.console_create().await {
        Ok(value) => value,
        Err(error) => {
            let (mut sender, _) = socket.split();
            let _ = sender
                .send(Message::Text(
                    format!("[!] Could not create Framework console: {error}").into(),
                ))
                .await;
            return;
        }
    };
    let console_id = created
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            created
                .get("id")
                .and_then(Value::as_i64)
                .map(|id| id.to_string())
        });
    let Some(console_id) = console_id else {
        let (mut sender, _) = socket.split();
        let _ = sender
            .send(Message::Text(
                "[!] Framework returned an invalid console identifier.".into(),
            ))
            .await;
        return;
    };

    let _ = session.console_write(&console_id, "workspace -v\n").await;
    let _ = session.console_write(&console_id, "db_status\n").await;

    let (mut sender, mut receiver) = socket.split();
    let mut poll = interval(Duration::from_millis(250));
    let mut running = true;
    while running {
        tokio::select! {
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let command = text.trim();
                        if is_read_only_command(command) {
                            if let Err(error) = session.console_write(&console_id, &format!("{command}\n")).await {
                                let _ = sender.send(Message::Text(format!("[!] Framework console write failed: {error}").into())).await;
                            }
                        } else {
                            let _ = sender.send(Message::Text(
                                "[!] Command blocked. This console permits read-only inventory and status commands only; operational actions must use the scoped approval workflow.".into()
                            )).await;
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if sender.send(Message::Pong(payload)).await.is_err() {
                            running = false;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => running = false,
                    Some(Ok(Message::Binary(_))) => {
                        let _ = sender.send(Message::Text("[!] Binary console input is not supported.".into())).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                }
            }
            _ = poll.tick() => {
                match session.console_read(&console_id).await {
                    Ok(output) => {
                        if let Some(data) = output.get("data").and_then(Value::as_str)
                            && !data.is_empty()
                            && sender.send(Message::Text(data.to_owned().into())).await.is_err()
                        {
                            running = false;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(Message::Text(format!("[!] Framework console read failed: {error}").into())).await;
                        running = false;
                    }
                }
            }
        }
    }
    let _ = session.console_destroy(&console_id).await;
}
 | '<' | '>'))
    {
        return false;
    }
    matches!(
        input.split_whitespace().collect::<Vec<_>>().as_slice(),
        ["help"]
            | ["version"]
            | ["workspace", "-v"]
            | ["db_status"]
            | ["hosts"]
            | ["services"]
            | ["vulns"]
            | ["creds"]
            | ["loot"]
            | ["sessions"]
            | ["jobs"]
    )
}

fn authenticated(state: &AppState, headers: &HeaderMap) -> bool {
    let origin = headers.get(header::ORIGIN).and_then(|value| value.to_str().ok());
    let host = headers.get(header::HOST).and_then(|value| value.to_str().ok());
    let same_host_origin = origin.zip(host).is_some_and(|(origin, host)| {
        let origin_host = origin
            .split_once("://")
            .map(|(_, authority)| authority.split(':').next().unwrap_or_default());
        let request_host = host.split(':').next().unwrap_or_default();
        origin_host.is_some_and(|origin_host| !origin_host.is_empty() && origin_host == request_host)
    });
    if !same_host_origin {
        return false;
    }
    let Some(auth) = state.operator_auth.as_ref() else {
        return false;
    };
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());
    let session_id = session_cookie(cookie);
    auth.validate(session_id.as_deref()).is_ok()
}

pub async fn socket(
    State(state): State<AppState>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    if !authenticated(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(session) = state.engine.session.clone() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !session.is_authenticated().await {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    upgrade
        .max_message_size(1024)
        .on_upgrade(move |socket| run_console(socket, session))
}

async fn run_console(
    socket: WebSocket,
    session: Arc<FrameworkSession<MessagePackTransport>>,
) {
    let created = match session.console_create().await {
        Ok(value) => value,
        Err(error) => {
            let (mut sender, _) = socket.split();
            let _ = sender
                .send(Message::Text(
                    format!("[!] Could not create Framework console: {error}").into(),
                ))
                .await;
            return;
        }
    };
    let console_id = created
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            created
                .get("id")
                .and_then(Value::as_i64)
                .map(|id| id.to_string())
        });
    let Some(console_id) = console_id else {
        let (mut sender, _) = socket.split();
        let _ = sender
            .send(Message::Text(
                "[!] Framework returned an invalid console identifier.".into(),
            ))
            .await;
        return;
    };

    let _ = session.console_write(&console_id, "workspace -v\n").await;
    let _ = session.console_write(&console_id, "db_status\n").await;

    let (mut sender, mut receiver) = socket.split();
    let mut poll = interval(Duration::from_millis(250));
    let mut running = true;
    while running {
        tokio::select! {
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let command = text.trim();
                        if is_read_only_command(command) {
                            if let Err(error) = session.console_write(&console_id, &format!("{command}\n")).await {
                                let _ = sender.send(Message::Text(format!("[!] Framework console write failed: {error}").into())).await;
                            }
                        } else {
                            let _ = sender.send(Message::Text(
                                "[!] Command blocked. This console permits read-only inventory and status commands only; operational actions must use the scoped approval workflow.".into()
                            )).await;
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if sender.send(Message::Pong(payload)).await.is_err() {
                            running = false;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => running = false,
                    Some(Ok(Message::Binary(_))) => {
                        let _ = sender.send(Message::Text("[!] Binary console input is not supported.".into())).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                }
            }
            _ = poll.tick() => {
                match session.console_read(&console_id).await {
                    Ok(output) => {
                        if let Some(data) = output.get("data").and_then(Value::as_str)
                            && !data.is_empty()
                            && sender.send(Message::Text(data.to_owned().into())).await.is_err()
                        {
                            running = false;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(Message::Text(format!("[!] Framework console read failed: {error}").into())).await;
                        running = false;
                    }
                }
            }
        }
    }
    let _ = session.console_destroy(&console_id).await;
}
