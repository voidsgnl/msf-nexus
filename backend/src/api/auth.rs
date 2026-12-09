//! Operator login, session inspection and logout endpoints.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    auth::{AuthError, clear_session_cookie, session_cookie, session_set_cookie},
    state::AppState,
};

#[derive(Deserialize)]
pub struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    authenticated: bool,
    csrf_token: String,
}

pub async fn login(State(state): State<AppState>, Json(body): Json<LoginRequest>) -> Response {
    if body.username.trim().is_empty()
        || body.password.is_empty()
        || body.username.len() > 128
        || body.password.len() > 1024
    {
        return no_store((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Invalid credentials."})),
        )
            .into_response());
    }

    let Some(auth) = state.operator_auth.as_ref() else {
        return no_store((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "Operator authentication is not configured."})),
        )
            .into_response());
    };

    let response = match auth.login(body.username.trim(), &body.password) {
        Ok((session_id, session)) => {
            let mut response = Json(LoginResponse {
                authenticated: true,
                csrf_token: session.csrf_token,
            })
            .into_response();

            let cookie = session_set_cookie(&session_id, auth.cookie_secure());
            match HeaderValue::from_str(&cookie) {
                Ok(value) => {
                    response.headers_mut().insert(header::SET_COOKIE, value);
                    response
                }
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        Err(error) => auth_error_response(error),
    };
    no_store(response)
}

pub async fn session(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(auth) = state.operator_auth.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "Operator authentication is not configured."})),
        )
            .into_response();
    };

    let response = match auth.validate(cookie_value(&headers).as_deref()) {
        Ok(session) => Json(LoginResponse {
            authenticated: true,
            csrf_token: session.csrf_token,
        })
        .into_response(),
        Err(error) => auth_error_response(error),
    };
    no_store(response)
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(auth) = state.operator_auth.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "Operator authentication is not configured."})),
        )
            .into_response();
    };

    let session_id = cookie_value(&headers);
    if let Err(error) = auth.validate_csrf(session_id.as_deref(), csrf_value(&headers)) {
        return no_store(auth_error_response(error));
    }

    if let Err(error) = auth.logout(session_id.as_deref()) {
        return no_store(auth_error_response(error));
    }

    let mut response = StatusCode::NO_CONTENT.into_response();
    let cookie = clear_session_cookie(auth.cookie_secure());
    match HeaderValue::from_str(&cookie) {
        Ok(value) => {
            response.headers_mut().insert(header::SET_COOKIE, value);
            no_store(response)
        }
        Err(_) => no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

fn cookie_value(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| session_cookie(Some(value)))
}

fn csrf_value(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
}

fn auth_error_response(error: AuthError) -> Response {
    let (status, message) = match error {
        AuthError::InvalidCredentials => {
            (StatusCode::UNAUTHORIZED, "Invalid username or password.")
        }
        AuthError::RateLimited => (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed login attempts. Try again shortly.",
        ),
        AuthError::InvalidSession => (StatusCode::UNAUTHORIZED, "Authentication required."),
        AuthError::InvalidCsrf => (StatusCode::FORBIDDEN, "CSRF validation failed."),
        AuthError::Internal => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Authentication operation failed.",
        ),
    };
    no_store((status, Json(json!({"error": message}))).into_response())
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
    );
    response.headers_mut().insert(
        header::PRAGMA,
        HeaderValue::from_static("no-cache"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_responses_are_not_cacheable() {
        let response = no_store(StatusCode::OK.into_response());
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store, no-cache, must-revalidate, private"
        );
        assert_eq!(
            response.headers().get(header::PRAGMA).unwrap(),
            "no-cache"
        );
    }
}
