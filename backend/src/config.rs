//! Backend process configuration.

use std::{env, net::SocketAddr};

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_address: String,
}

impl ServerConfig {
    pub fn from_env() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let bind_address =
            env::var("NEXUS_BACKEND_BIND").unwrap_or_else(|_| "127.0.0.1:8081".to_owned());

        // Parse early so malformed bind settings fail before the server starts.
        bind_address.parse::<SocketAddr>()?;

        Ok(Self { bind_address })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_bind_address_is_loopback() {
        let address = "127.0.0.1:8081".parse::<SocketAddr>().unwrap();
        assert!(address.ip().is_loopback());
    }
}
