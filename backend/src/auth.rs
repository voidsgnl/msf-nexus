//! Single-operator authentication and server-side browser sessions.
//!
//! Operator passwords are Argon2id-hashed at startup. Browser session identifiers
//! are random opaque values; only their SHA-256 digests are stored.

use std::{
    collections::HashMap,
    env,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use argon2::{
    Argon2, PasswordHasher,
    password_hash::{PasswordHash, PasswordVerifier, SaltString},
};
use rand_core::OsRng;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

const SESSION_TTL: Duration = Duration::from_secs(8 * 60 * 60);
const MAX_FAILED_LOGINS: u8 = 5;
const LOCKOUT_DURATION: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct OperatorAuth {
    username: Arc<String>,
    password_hash: Arc<String>,
    cookie_secure: bool,
    sessions: Arc<Mutex<HashMap<String, SessionRecord>>>,
    throttle: Arc<Mutex<LoginThrottle>>,
}

struct SessionRecord {
    csrf_token: String,
    expires_at: Instant,
}

#[derive(Default)]
struct LoginThrottle {
    failed_attempts: u8,
    blocked_until: Option<Instant>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedSession {
    pub csrf_token: String,
}

#[derive(Debug)]
pub enum AuthError {
    InvalidCredentials,
    RateLimited,
    InvalidSession,
    InvalidCsrf,
    Internal,
}

impl OperatorAuth {
    /// Return None when operator credentials have not been configured.
    pub fn from_env() -> Result<Option<Self>, Box<dyn std::error::Error + Send + Sync>> {
        if env::var_os("NEXUS_OPERATOR_PASSWORD_HASH").is_some() {
            return Err(
                "NEXUS_OPERATOR_PASSWORD_HASH is no longer supported; use NEXUS_OPERATOR_PASSWORD."
                    .into(),
            );
        }

        let username = env::var("NEXUS_OPERATOR_USERNAME").ok();
        let password = env::var("NEXUS_OPERATOR_PASSWORD")
            .ok()
            .map(|value| SecretString::new(value.into()));

        let (username, password) = match (username, password) {
            (Some(username), Some(password)) => (username, password),
            (None, None) => return Ok(None),
            _ => {
                return Err("NEXUS_OPERATOR_USERNAME and NEXUS_OPERATOR_PASSWORD must be configured together".into());
            }
        };

        let cookie_secure = match env::var("NEXUS_COOKIE_SECURE") {
            Ok(value) if value.eq_ignore_ascii_case("true") => true,
            Ok(value) if value.eq_ignore_ascii_case("false") => false,
            Ok(_) => return Err("NEXUS_COOKIE_SECURE must be true or false".into()),
            Err(_) => false,
        };

        Self::with_password(username, password, cookie_secure).map(Some)
    }

    fn with_password(
        username: String,
        password: SecretString,
        cookie_secure: bool,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if username.trim().is_empty() {
            return Err("NEXUS_OPERATOR_USERNAME must not be empty".into());
        }
        if !(12..=1024).contains(&password.expose_secret().len()) {
            return Err("NEXUS_OPERATOR_PASSWORD must be between 12 and 1024 bytes long.".into());
        }
        let salt = SaltString::generate(&mut OsRng);
        let password_hash = Argon2::default()
            .hash_password(password.expose_secret().as_bytes(), &salt)
            .map_err(|error| std::io::Error::other(error.to_string()))?
            .to_string();

        Ok(Self {
            username: Arc::new(username.trim().to_owned()),
            password_hash: Arc::new(password_hash),
            cookie_secure,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            throttle: Arc::new(Mutex::new(LoginThrottle::default())),
        })
    }

    pub fn login(
        &self,
        username: &str,
        password: &str,
    ) -> Result<(String, AuthenticatedSession), AuthError> {
        {
            let mut throttle = self.throttle.lock().map_err(|_| AuthError::Internal)?;
            if throttle
                .blocked_until
                .is_some_and(|until| Instant::now() < until)
            {
                return Err(AuthError::RateLimited);
            }
            if throttle.blocked_until.is_some() {
                throttle.blocked_until = None;
                throttle.failed_attempts = 0;
            }
        }

        let username_matches = username.len() == self.username.len()
            && bool::from(username.as_bytes().ct_eq(self.username.as_bytes()));
        let parsed_hash =
            PasswordHash::new(&self.password_hash).map_err(|_| AuthError::Internal)?;
        let password_matches = Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .is_ok();

        if !(username_matches && password_matches) {
            let mut throttle = self.throttle.lock().map_err(|_| AuthError::Internal)?;
            throttle.failed_attempts = throttle.failed_attempts.saturating_add(1);
            if throttle.failed_attempts >= MAX_FAILED_LOGINS {
                throttle.blocked_until = Some(Instant::now() + LOCKOUT_DURATION);
            }
            return Err(AuthError::InvalidCredentials);
        }

        let mut throttle = self.throttle.lock().map_err(|_| AuthError::Internal)?;
        throttle.failed_attempts = 0;
        throttle.blocked_until = None;
        drop(throttle);

        let session_id = Uuid::new_v4().to_string() + &Uuid::new_v4().simple().to_string();
        let csrf_token = Uuid::new_v4().to_string() + &Uuid::new_v4().simple().to_string();
        let key = digest(&session_id);
        let mut sessions = self.sessions.lock().map_err(|_| AuthError::Internal)?;
        prune_expired(&mut sessions);
        sessions.insert(
            key,
            SessionRecord {
                csrf_token: csrf_token.clone(),
                expires_at: Instant::now() + SESSION_TTL,
            },
        );

        Ok((session_id, AuthenticatedSession { csrf_token }))
    }

    pub fn validate(&self, session_id: Option<&str>) -> Result<AuthenticatedSession, AuthError> {
        let session_id = session_id.ok_or(AuthError::InvalidSession)?;
        let key = digest(session_id);
        let mut sessions = self.sessions.lock().map_err(|_| AuthError::Internal)?;
        prune_expired(&mut sessions);
        let session = sessions.get(&key).ok_or(AuthError::InvalidSession)?;
        Ok(AuthenticatedSession {
            csrf_token: session.csrf_token.clone(),
        })
    }

    pub fn validate_csrf(
        &self,
        session_id: Option<&str>,
        supplied_csrf: Option<&str>,
    ) -> Result<AuthenticatedSession, AuthError> {
        let session = self.validate(session_id)?;
        let supplied = supplied_csrf.ok_or(AuthError::InvalidCsrf)?;
        let expected = session.csrf_token.as_bytes();
        let supplied = supplied.as_bytes();
        if expected.len() != supplied.len() || !bool::from(expected.ct_eq(supplied)) {
            return Err(AuthError::InvalidCsrf);
        }
        Ok(session)
    }

    pub fn logout(&self, session_id: Option<&str>) -> Result<(), AuthError> {
        let session_id = session_id.ok_or(AuthError::InvalidSession)?;
        let key = digest(session_id);
        let mut sessions = self.sessions.lock().map_err(|_| AuthError::Internal)?;
        sessions.remove(&key).ok_or(AuthError::InvalidSession)?;
        Ok(())
    }

    pub fn cookie_secure(&self) -> bool {
        self.cookie_secure
    }
}

fn digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

fn prune_expired(sessions: &mut HashMap<String, SessionRecord>) {
    let now = Instant::now();
    sessions.retain(|_, session| session.expires_at > now);
}

/// Extract the opaque session cookie without logging or exposing its value.
pub fn session_cookie(cookie_header: Option<&str>) -> Option<String> {
    cookie_header?
        .split(';')
        .filter_map(|part| {
            let (name, value) = part.trim().split_once('=')?;
            (name == "nexus_session").then(|| value.to_owned())
        })
        .find(|value| !value.is_empty())
}

pub fn session_set_cookie(session_id: &str, secure: bool) -> String {
    format!(
        "nexus_session={session_id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        SESSION_TTL.as_secs()
    ) + if secure { "; Secure" } else { "" }
}

pub fn clear_session_cookie(secure: bool) -> String {
    "nexus_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_owned()
        + if secure { "; Secure" } else { "" }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_auth() -> OperatorAuth {
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(b"correct-test-password", &salt)
            .expect("test password hash should be generated")
            .to_string();

        OperatorAuth {
            username: Arc::new("operator".to_owned()),
            password_hash: Arc::new(hash),
            cookie_secure: false,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            throttle: Arc::new(Mutex::new(LoginThrottle::default())),
        }
    }

    #[test]
    fn operator_login_creates_csrf_protected_revocable_session() {
        let auth = test_auth();
        let (session_id, session) = auth
            .login("operator", "correct-test-password")
            .expect("valid operator credentials should authenticate");

        assert!(auth.validate(Some(&session_id)).is_ok());
        assert!(
            auth.validate_csrf(Some(&session_id), Some("wrong-csrf-token"))
                .is_err()
        );
        assert!(
            auth.validate_csrf(Some(&session_id), Some(&session.csrf_token))
                .is_ok()
        );

        auth.logout(Some(&session_id))
            .expect("active session should be revocable");
        assert!(auth.validate(Some(&session_id)).is_err());
    }

    #[test]
    fn invalid_operator_credentials_are_rejected() {
        let auth = test_auth();
        assert!(matches!(
            auth.login("operator", "incorrect-password"),
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[test]
    fn plain_password_is_argon2_hashed_before_authentication() {
        let auth = OperatorAuth::with_password(
            "operator".to_owned(),
            SecretString::new("correct-test-password".to_owned().into()),
            false,
        )
        .expect("valid operator password should configure authentication");

        assert!(auth.login("operator", "correct-test-password").is_ok());
        assert!(auth.login("operator", "incorrect-password").is_err());
    }

    #[test]
    fn operator_password_must_be_at_least_twelve_bytes() {
        let result = OperatorAuth::with_password(
            "operator".to_owned(),
            SecretString::new("short".to_owned().into()),
            false,
        );

        assert!(result.is_err());
    }

    #[test]
    fn cookie_parser_extracts_only_the_session_cookie() {
        assert_eq!(
            session_cookie(Some("theme=dark; nexus_session=abc123; other=value")),
            Some("abc123".to_owned())
        );
        assert_eq!(session_cookie(Some("theme=dark")), None);
    }

    #[test]
    fn cookie_attributes_are_http_only_and_same_site_strict() {
        let cookie = session_set_cookie("opaque", true);
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("Path=/"));
    }

    #[test]
    fn clear_cookie_expires_the_session() {
        let cookie = clear_session_cookie(false);
        assert!(cookie.contains("Max-Age=0"));
        assert!(cookie.contains("HttpOnly"));
    }
}
