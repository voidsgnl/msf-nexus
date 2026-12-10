//! Single-operator authentication and server-side browser sessions.
//!
//! Operator passwords are Argon2id-hashed at startup. Browser session identifiers
//! are random opaque values; only their SHA-256 digests are stored.

use std::{
    env,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use argon2::{
    Argon2, PasswordHasher,
    password_hash::{PasswordHash, PasswordVerifier, SaltString},
};
use rand_core::OsRng;
use rusqlite::{Connection, params};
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
    role: Arc<String>,
    cookie_secure: bool,
    sessions: Arc<Mutex<SessionStore>>,
    throttle: Arc<Mutex<LoginThrottle>>,
}

#[derive(Clone)]
struct SessionStore {
    connection: Arc<Mutex<Connection>>,
}

#[derive(Default)]
struct LoginThrottle {
    failed_attempts: u8,
    blocked_until: Option<Instant>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedSession {
    pub csrf_token: String,
    pub role: String,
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
        let role = env::var("NEXUS_OPERATOR_ROLE").unwrap_or_else(|_| "operator".to_owned());
        if !matches!(role.as_str(), "operator" | "viewer") {
            return Err("NEXUS_OPERATOR_ROLE must be operator or viewer".into());
        }

        let database_path =
            env::var("NEXUS_DATABASE_PATH").unwrap_or_else(|_| ".nexus/nexus.db".to_owned());
        let sessions = SessionStore::open(Path::new(&database_path))
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        Self::with_password(username, password, cookie_secure, role, sessions).map(Some)
    }

    fn with_password(
        username: String,
        password: SecretString,
        cookie_secure: bool,
        role: String,
        sessions: SessionStore,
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
            role: Arc::new(role),
            cookie_secure,
            sessions: Arc::new(Mutex::new(sessions)),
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
        let sessions = self.sessions.lock().map_err(|_| AuthError::Internal)?;
        sessions
            .insert(&key, &csrf_token, SESSION_TTL)
            .map_err(|_| AuthError::Internal)?;

        Ok((
            session_id,
            AuthenticatedSession {
                csrf_token,
                role: self.role.as_ref().clone(),
            },
        ))
    }

    pub fn validate(&self, session_id: Option<&str>) -> Result<AuthenticatedSession, AuthError> {
        let session_id = session_id.ok_or(AuthError::InvalidSession)?;
        let key = digest(session_id);
        let sessions = self.sessions.lock().map_err(|_| AuthError::Internal)?;
        let csrf_token = sessions
            .get(&key)
            .map_err(|_| AuthError::Internal)?
            .ok_or(AuthError::InvalidSession)?;
        Ok(AuthenticatedSession {
            csrf_token,
            role: self.role.as_ref().clone(),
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
        let sessions = self.sessions.lock().map_err(|_| AuthError::Internal)?;
        let removed = sessions.remove(&key).map_err(|_| AuthError::Internal)?;
        if !removed {
            return Err(AuthError::InvalidSession);
        }
        Ok(())
    }

    pub fn cookie_secure(&self) -> bool {
        self.cookie_secure
    }

    pub fn revoke_all(&self) -> Result<usize, AuthError> {
        let mut sessions = self.sessions.lock().map_err(|_| AuthError::Internal)?;
        sessions.revoke_all().map_err(|_| AuthError::Internal)
    }

    pub fn role(&self) -> &str {
        self.role.as_ref()
    }

    pub fn rotate_session(
        &self,
        session_id: Option<&str>,
    ) -> Result<(String, AuthenticatedSession), AuthError> {
        let session_id = session_id.ok_or(AuthError::InvalidSession)?;
        let old_key = digest(session_id);
        let sessions = self.sessions.lock().map_err(|_| AuthError::Internal)?;
        let _session = sessions
            .get(&old_key)
            .map_err(|_| AuthError::Internal)?
            .ok_or(AuthError::InvalidSession)?;
        let csrf_token = Uuid::new_v4().to_string() + &Uuid::new_v4().simple().to_string();
        let new_session_id = Uuid::new_v4().to_string() + &Uuid::new_v4().simple().to_string();
        let new_key = digest(&new_session_id);
        let ttl = SESSION_TTL;
        sessions.remove(&old_key).map_err(|_| AuthError::Internal)?;
        sessions
            .insert(&new_key, &csrf_token, ttl)
            .map_err(|_| AuthError::Internal)?;
        Ok((
            new_session_id,
            AuthenticatedSession {
                csrf_token,
                role: self.role.as_ref().clone(),
            },
        ))
    }
}

fn digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

impl SessionStore {
    fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS operator_sessions (
                session_digest TEXT PRIMARY KEY,
                csrf_token TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    #[cfg(test)]
    fn memory() -> rusqlite::Result<Self> {
        let connection = Connection::open_in_memory()?;
        connection.execute_batch(
            "CREATE TABLE operator_sessions (
                session_digest TEXT PRIMARY KEY,
                csrf_token TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    fn insert(
        &self,
        session_digest: &str,
        csrf_token: &str,
        ttl: Duration,
    ) -> rusqlite::Result<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let expires_at = now.saturating_add(ttl.as_secs());
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "session database lock poisoned",
            )))
        })?;
        connection.execute(
            "INSERT OR REPLACE INTO operator_sessions
             (session_digest, csrf_token, expires_at)
             VALUES (?1, ?2, ?3)",
            params![session_digest, csrf_token, expires_at],
        )?;
        let _ = connection.execute(
            "DELETE FROM operator_sessions WHERE expires_at <= ?1",
            params![now],
        );
        Ok(())
    }

    fn get(&self, session_digest: &str) -> rusqlite::Result<Option<String>> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "session database lock poisoned",
            )))
        })?;
        let result = connection.query_row(
            "SELECT csrf_token FROM operator_sessions
             WHERE session_digest = ?1 AND expires_at > ?2",
            params![session_digest, now],
            |row| row.get(0),
        );
        match result {
            Ok(csrf) => Ok(Some(csrf)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn remove(&self, session_digest: &str) -> rusqlite::Result<bool> {
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "session database lock poisoned",
            )))
        })?;
        Ok(connection.execute(
            "DELETE FROM operator_sessions WHERE session_digest = ?1",
            params![session_digest],
        )? > 0)
    }

    fn revoke_all(&mut self) -> rusqlite::Result<usize> {
        let connection = self.connection.lock().map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                "session database lock poisoned",
            )))
        })?;
        connection.execute("DELETE FROM operator_sessions", [])
    }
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
            role: Arc::new("operator".to_owned()),
            cookie_secure: false,
            sessions: Arc::new(Mutex::new(
                SessionStore::memory().expect("memory session store"),
            )),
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
            "operator".to_owned(),
            SessionStore::memory().expect("memory session store"),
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
            "operator".to_owned(),
            SessionStore::memory().expect("memory session store"),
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

    #[test]
    fn persisted_session_survives_store_reopen() {
        let path = std::env::temp_dir().join(format!("msf-nexus-session-{}.db", Uuid::new_v4()));
        let first = SessionStore::open(&path).expect("session store should open");
        first
            .insert("digest-one", "csrf-one", SESSION_TTL)
            .expect("session should persist");

        let reopened = SessionStore::open(&path).expect("session store should reopen");
        assert_eq!(
            reopened.get("digest-one").expect("session lookup"),
            Some("csrf-one".to_owned())
        );

        assert!(reopened.remove("digest-one").expect("session logout"));
        assert_eq!(reopened.get("digest-one").expect("session lookup"), None);
        let _ = std::fs::remove_file(path);
    }
}
