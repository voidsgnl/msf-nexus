//! Lifecycle manager for a locally managed Metasploit RPC daemon.
//!
//! The manager only stops the exact child process it spawned. A listener that
//! already exists on the configured port is treated as externally managed.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use secrecy::{ExposeSecret, SecretString};
use tokio::{
    net::TcpStream,
    process::{Child, Command},
    sync::Mutex,
};

#[derive(Clone)]
pub struct FrameworkServiceManager {
    child: Arc<Mutex<Option<ManagedChild>>>,
    restart: Arc<Mutex<Option<RestartConfig>>>,
}

#[derive(Clone)]
struct RestartConfig {
    port: u16,
    username: String,
    password: SecretString,
    retry_after: tokio::time::Instant,
}

struct ManagedChild {
    process: Child,
    port: u16,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkServiceStatus {
    pub executable: Option<String>,
    pub installed: bool,
    pub listening: bool,
    pub port: u16,
    pub ownership: &'static str,
    pub running: bool,
}

#[derive(Debug)]
pub enum FrameworkServiceError {
    InvalidCredentials,
    InvalidPort,
    AlreadyManaged,
    NotInstalled,
    Spawn(std::io::Error),
    Exited,
    ReadinessTimeout,
    Stop(std::io::Error),
}

impl std::fmt::Display for FrameworkServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCredentials => {
                write!(f, "A non-empty RPC username and password are required.")
            }
            Self::InvalidPort => write!(f, "The RPC port must be between 1 and 65535."),
            Self::AlreadyManaged => write!(
                f,
                "Nexus already manages a Framework service on a different port. Stop it before changing ports."
            ),
            Self::NotInstalled => {
                write!(f, "Metasploit's msfrpcd executable was not found in PATH.")
            }
            Self::Spawn(_) => write!(f, "Metasploit RPC service could not be started."),
            Self::Exited => write!(f, "Metasploit RPC service exited during startup."),
            Self::ReadinessTimeout => write!(
                f,
                "Metasploit RPC service did not become ready before the startup timeout."
            ),
            Self::Stop(_) => write!(
                f,
                "The Nexus-managed Metasploit RPC service could not be stopped."
            ),
        }
    }
}

impl FrameworkServiceManager {
    pub fn new() -> Self {
        Self {
            child: Arc::new(Mutex::new(None)),
            restart: Arc::new(Mutex::new(None)),
        }
    }

    fn find_executable() -> Option<PathBuf> {
        let paths = std::env::var_os("PATH")?;
        std::env::split_paths(&paths)
            .map(|dir| dir.join("msfrpcd"))
            .find(|path| path.is_file())
    }

    pub async fn status(&self, port: u16) -> FrameworkServiceStatus {
        let executable = Self::find_executable();
        let mut child_guard = self.child.lock().await;
        let child_running = match child_guard.as_mut() {
            Some(managed) => matches!(managed.process.try_wait(), Ok(None)),
            None => false,
        };
        if child_guard.is_some() && !child_running {
            child_guard.take();
        }
        let owned_running = child_running
            && child_guard
                .as_ref()
                .is_some_and(|managed| managed.port == port);
        drop(child_guard);

        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let listening = TcpStream::connect(address).await.is_ok();
        FrameworkServiceStatus {
            installed: executable.is_some(),
            executable: executable.map(|path| path.display().to_string()),
            listening,
            port,
            ownership: if owned_running {
                "nexus"
            } else if listening {
                "external"
            } else {
                "none"
            },
            running: listening,
        }
    }

    /// Start msfrpcd on loopback. If the port is already occupied, leave that
    /// process untouched and report it as externally managed.
    pub async fn start(
        &self,
        port: u16,
        username: &str,
        password: &SecretString,
    ) -> Result<FrameworkServiceStatus, FrameworkServiceError> {
        if port == 0 {
            return Err(FrameworkServiceError::InvalidPort);
        }
        if username.trim().is_empty() || password.expose_secret().is_empty() {
            return Err(FrameworkServiceError::InvalidCredentials);
        }

        let mut guard = self.child.lock().await;
        let managed_port = guard.as_ref().map(|managed| managed.port);
        let child_running = match guard.as_mut() {
            Some(managed) => matches!(managed.process.try_wait(), Ok(None)),
            None => false,
        };
        if child_running {
            if managed_port != Some(port) {
                return Err(FrameworkServiceError::AlreadyManaged);
            }
            drop(guard);
            return Ok(self.status(port).await);
        }
        if guard.is_some() {
            guard.take();
        }

        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        if TcpStream::connect(address).await.is_ok() {
            *self.restart.lock().await = None;
            return Ok(FrameworkServiceStatus {
                executable: Self::find_executable().map(|path| path.display().to_string()),
                installed: Self::find_executable().is_some(),
                listening: true,
                port,
                ownership: "external",
                running: true,
            });
        }

        let executable = Self::find_executable().ok_or(FrameworkServiceError::NotInstalled)?;
        let mut command = Command::new(executable);
        command
            .arg("-a")
            .arg("127.0.0.1")
            .arg("-p")
            .arg(port.to_string())
            .arg("-f")
            .arg("-S")
            .env("MSF_RPC_USER", username.trim())
            .env("MSF_RPC_PASS", password.expose_secret())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = command.spawn().map_err(FrameworkServiceError::Spawn)?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().map_err(FrameworkServiceError::Spawn)? {
                let _ = status;
                return Err(FrameworkServiceError::Exited);
            }
            if TcpStream::connect(address).await.is_ok() {
                *guard = Some(ManagedChild {
                    process: child,
                    port,
                });
                drop(guard);
                *self.restart.lock().await = Some(RestartConfig {
                    port,
                    username: username.trim().to_owned(),
                    password: SecretString::new(password.expose_secret().to_owned().into()),
                    retry_after: tokio::time::Instant::now() + Duration::from_secs(5),
                });
                return Ok(self.status(port).await);
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = child.kill().await;
                return Err(FrameworkServiceError::ReadinessTimeout);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Reconcile the managed daemon after an unexpected exit. Restart is
    /// attempted only for a child Nexus originally launched; external services
    /// are never adopted or restarted.
    pub async fn supervise(&self) {
        {
            let mut guard = self.child.lock().await;
            let exited = match guard.as_mut() {
                Some(managed) => !matches!(managed.process.try_wait(), Ok(None)),
                None => false,
            };
            if exited {
                guard.take();
            } else if guard.is_some() {
                return;
            }
        }

        let restart = {
            let mut config = self.restart.lock().await;
            match config.as_mut() {
                Some(config) if config.retry_after <= tokio::time::Instant::now() => {
                    config.retry_after = tokio::time::Instant::now() + Duration::from_secs(15);
                    Some((
                        config.port,
                        config.username.clone(),
                        SecretString::new(config.password.expose_secret().to_owned().into()),
                    ))
                }
                _ => None,
            }
        };

        if let Some((port, username, password)) = restart {
            if let Err(error) = self.start(port, &username, &password).await {
                tracing::warn!(error = %error, port, "Automatic Framework RPC service recovery failed");
            }
        }
    }

    /// Shut down the owned daemon during an orderly Nexus backend exit.
    pub async fn shutdown(&self) {
        let mut guard = self.child.lock().await;
        *self.restart.lock().await = None;
        if let Some(mut managed) = guard.take() {
            if let Err(error) = managed.process.kill().await {
                tracing::warn!(error = %error, "Could not stop managed Framework service during shutdown");
            }
            let _ = managed.process.wait().await;
        }
    }

    /// Stop only the child process owned by this manager. Never signal a PID
    /// discovered from the port or process table.
    pub async fn stop(&self, port: u16) -> Result<FrameworkServiceStatus, FrameworkServiceError> {
        let mut guard = self.child.lock().await;
        let owns_requested_port = guard.as_ref().is_some_and(|managed| managed.port == port);
        if owns_requested_port {
            *self.restart.lock().await = None;
            if let Some(mut managed) = guard.take() {
                managed
                    .process
                    .kill()
                    .await
                    .map_err(FrameworkServiceError::Stop)?;
                let _ = managed.process.wait().await;
            }
        }
        drop(guard);
        Ok(self.status(port).await)
    }
}

impl Default for FrameworkServiceManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn status_reports_missing_listener_without_claiming_ownership() {
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let manager = FrameworkServiceManager::new();
        let status = manager.status(port).await;
        assert_eq!(status.ownership, "none");
        assert!(!status.listening);
    }

    #[tokio::test]
    async fn stop_on_a_different_port_preserves_the_owned_process() {
        let child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .expect("sleep test process should start");
        let manager = FrameworkServiceManager {
            child: Arc::new(Mutex::new(Some(ManagedChild {
                process: child,
                port: 55_554,
            }))),
            restart: Arc::new(Mutex::new(None)),
        };

        let status = manager
            .stop(55_555)
            .await
            .expect("stopping a different port should be harmless");
        assert_eq!(status.ownership, "none");

        let owned_status = manager.status(55_554).await;
        assert_eq!(owned_status.ownership, "nexus");

        manager
            .stop(55_554)
            .await
            .expect("owned process should stop");
    }

    #[tokio::test]
    async fn stop_without_owned_child_does_not_kill_external_service() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let manager = FrameworkServiceManager::new();
        manager.supervise().await;
        let status = manager.stop(port).await.expect("stop should be idempotent");
        assert_eq!(status.ownership, "external");
        assert!(status.listening);
        assert!(listener.local_addr().is_ok());
    }
}
