//! Explicit, validated configuration for a Framework RPC endpoint.

use std::{path::PathBuf, time::Duration};

use url::{Host, Url};

use crate::errors::{RpcError, RpcResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcProtocol {
    /// Metasploit Framework's standard MessagePack RPC interface.
    MessagePack,
    /// A separately deployed JSON-RPC interface; not interchangeable with MessagePack.
    JsonRpc,
}

#[derive(Debug, Clone)]
pub struct RpcConfig {
    pub endpoint: Url,
    pub protocol: RpcProtocol,
    pub timeout: Duration,
    pub ca_cert_path: Option<PathBuf>,
}

impl RpcConfig {
    /// Load endpoint settings from the process environment.
    ///
    /// Required: `MSF_RPC_URL` and `MSF_RPC_PROTOCOL`.
    /// Optional: `MSF_RPC_TIMEOUT_MS` (defaults to 15000) and `MSF_RPC_CA_CERT`
    /// for a private HTTPS trust anchor.
    pub fn from_env() -> RpcResult<Self> {
        let raw_endpoint = std::env::var("MSF_RPC_URL")
            .map_err(|_| RpcError::Configuration("MSF_RPC_URL is required.".into()))?;
        let endpoint = Url::parse(&raw_endpoint)
            .map_err(|_| RpcError::Configuration("MSF_RPC_URL is not a valid URL.".into()))?;

        let protocol = match std::env::var("MSF_RPC_PROTOCOL").as_deref() {
            Ok("msgpack") => RpcProtocol::MessagePack,
            Ok("json") => RpcProtocol::JsonRpc,
            Ok(_) => {
                return Err(RpcError::Configuration(
                    "MSF_RPC_PROTOCOL must be explicitly set to msgpack or json.".into(),
                ));
            }
            Err(_) => {
                return Err(RpcError::Configuration(
                    "MSF_RPC_PROTOCOL is required.".into(),
                ));
            }
        };

        let timeout_ms = match std::env::var("MSF_RPC_TIMEOUT_MS") {
            Ok(value) => value.parse::<u64>().map_err(|_| {
                RpcError::Configuration(
                    "MSF_RPC_TIMEOUT_MS must be an integer between 1000 and 120000.".into(),
                )
            })?,
            Err(_) => 15_000,
        };

        let mut config = Self::new(endpoint, protocol, Duration::from_millis(timeout_ms))?;
        config.ca_cert_path = std::env::var_os("MSF_RPC_CA_CERT")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from);
        Ok(config)
    }

    /// Construct a validated RPC configuration from discrete runtime fields.
    pub fn from_parts(
        transport: &str,
        host: &str,
        port: u16,
        service_path: &str,
        protocol: RpcProtocol,
        timeout: Duration,
    ) -> RpcResult<Self> {
        let scheme = transport.trim().to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return Err(RpcError::Configuration(
                "RPC transport must be https or http.".into(),
            ));
        }

        let host_trimmed = host.trim();
        if host_trimmed.is_empty()
            || host_trimmed.len() > 253
            || host_trimmed.chars().any(|c| {
                c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@' | '?' | '#')
            })
        {
            return Err(RpcError::Configuration(
                "RPC host must be a valid hostname or IP address.".into(),
            ));
        }

        if port == 0 {
            return Err(RpcError::Configuration(
                "RPC port must be between 1 and 65535.".into(),
            ));
        }

        let path_trimmed = service_path.trim();
        let normalized_path = if path_trimmed.is_empty() {
            "/api/"
        } else {
            path_trimmed
        };
        if !normalized_path.starts_with('/')
            || normalized_path == "/"
            || normalized_path
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#'))
        {
            return Err(RpcError::Configuration(
                "RPC service path must begin with / (for example /api/).".into(),
            ));
        }

        let formatted_host =
            if host_trimmed.contains(':') && !host_trimmed.starts_with('[') {
                format!("[{host_trimmed}]")
            } else {
                host_trimmed.to_owned()
            };

        let raw_url = format!("{scheme}://{formatted_host}:{port}{normalized_path}");
        let endpoint = Url::parse(&raw_url)
            .map_err(|_| RpcError::Configuration("RPC endpoint parameters are invalid.".into()))?;

        Self::new(endpoint, protocol, timeout)
    }

    pub fn new(endpoint: Url, protocol: RpcProtocol, timeout: Duration) -> RpcResult<Self> {
        if is_blocked_metadata_or_unspecified(&endpoint) {
            return Err(RpcError::Configuration(
                "RPC endpoint cannot target unspecified or link-local metadata addresses.".into(),
            ));
        }

        match endpoint.scheme() {
            "https" => {}
            "http" if is_loopback(&endpoint) => {}
            "http" => {
                return Err(RpcError::Configuration(
                    "HTTP is permitted only for loopback development endpoints; use HTTPS remotely."
                        .into(),
                ));
            }
            _ => {
                return Err(RpcError::Configuration(
                    "RPC endpoint must use HTTPS, or HTTP on loopback.".into(),
                ));
            }
        }

        if !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(RpcError::Configuration(
                "RPC endpoint must not embed credentials, query parameters, or fragments.".into(),
            ));
        }

        if endpoint.path().is_empty() || endpoint.path() == "/" {
            return Err(RpcError::Configuration(
                "RPC endpoint must include its service path.".into(),
            ));
        }

        if !(Duration::from_secs(1)..=Duration::from_secs(120)).contains(&timeout) {
            return Err(RpcError::Configuration(
                "RPC timeout must be between 1 and 120 seconds.".into(),
            ));
        }

        Ok(Self {
            endpoint,
            protocol,
            timeout,
            ca_cert_path: None,
        })
    }
}

fn is_blocked_metadata_or_unspecified(endpoint: &Url) -> bool {
    match endpoint.host() {
        Some(Host::Ipv4(address)) => address.is_link_local() || address.is_unspecified(),
        Some(Host::Ipv6(address)) => {
            let segments = address.segments();
            address.is_unspecified()
                || (segments[0] & 0xffc0) == 0xfe80
                || segments == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
        }
        Some(Host::Domain(host)) => {
            let normalized = host.trim_end_matches('.').to_ascii_lowercase();
            normalized == "metadata.google.internal"
                || normalized == "metadata"
                || normalized.ends_with(".metadata.google.internal")
        }
        None => true,
    }
}

fn is_loopback(endpoint: &Url) -> bool {
    match endpoint.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: &str) -> Url {
        Url::parse(value).expect("test URL should parse")
    }

    #[test]
    fn accepts_https_endpoint_with_service_path() {
        let result = RpcConfig::new(
            parse("https://framework.example.test:55553/api/"),
            RpcProtocol::MessagePack,
            Duration::from_secs(10),
        );

        assert!(result.is_ok());
    }

    #[test]
    fn accepts_http_only_for_loopback() {
        let result = RpcConfig::new(
            parse("http://127.0.0.1:55553/api/"),
            RpcProtocol::MessagePack,
            Duration::from_secs(10),
        );

        assert!(result.is_ok());
    }

    #[test]
    fn accepts_ipv6_loopback_for_local_development() {
        let result = RpcConfig::new(
            parse("http://[::1]:55553/api/"),
            RpcProtocol::MessagePack,
            Duration::from_secs(10),
        );

        assert!(result.is_ok());
    }

    #[test]
    fn rejects_remote_http_endpoint() {
        let result = RpcConfig::new(
            parse("http://framework.example.test:55553/api/"),
            RpcProtocol::MessagePack,
            Duration::from_secs(10),
        );

        assert!(matches!(result, Err(RpcError::Configuration(_))));
    }

    #[test]
    fn rejects_credentials_in_endpoint() {
        let result = RpcConfig::new(
            parse("https://operator:secret@framework.example.test:55553/api/"),
            RpcProtocol::MessagePack,
            Duration::from_secs(10),
        );

        assert!(matches!(result, Err(RpcError::Configuration(_))));
    }

    #[test]
    fn rejects_endpoint_without_service_path() {
        let result = RpcConfig::new(
            parse("https://framework.example.test:55553/"),
            RpcProtocol::MessagePack,
            Duration::from_secs(10),
        );

        assert!(matches!(result, Err(RpcError::Configuration(_))));
    }

    #[test]
    fn rejects_zero_timeout() {
        let result = RpcConfig::new(
            parse("https://framework.example.test:55553/api/"),
            RpcProtocol::MessagePack,
            Duration::ZERO,
        );

        assert!(matches!(result, Err(RpcError::Configuration(_))));
    }

    #[test]
    fn rejects_timeouts_above_the_global_limit() {
        let result = RpcConfig::new(
            parse("https://framework.example.test:55553/api/"),
            RpcProtocol::MessagePack,
            Duration::from_secs(121),
        );

        assert!(matches!(result, Err(RpcError::Configuration(_))));
    }
}
