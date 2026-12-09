//! Explicit, validated configuration for a Framework RPC endpoint.

use std::time::Duration;
use url::Url;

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
}

impl RpcConfig {
    pub fn new(endpoint: Url, protocol: RpcProtocol, timeout: Duration) -> RpcResult<Self> {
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

        if timeout.is_zero() {
            return Err(RpcError::Configuration(
                "RPC timeout must be greater than zero.".into(),
            ));
        }

        Ok(Self { endpoint, protocol, timeout })
    }
}

fn is_loopback(endpoint: &Url) -> bool {
    endpoint
        .host_str()
        .is_some_and(|host| host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1")
}
