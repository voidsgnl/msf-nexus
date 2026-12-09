//! Backend process configuration.

use std::{env, io, net::SocketAddr};

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_address: String,
    pub database_path: String,
}

impl ServerConfig {
    pub fn from_env() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let bind_address =
            env::var("NEXUS_BACKEND_BIND").unwrap_or_else(|_| "127.0.0.1:8081".to_owned());

        // Keep the API loopback-only until network-facing authorization and
        // deployment hardening are complete.
        let address = bind_loopback_only(bind_address.parse::<SocketAddr>()?)?;
        let database_path =
            env::var("NEXUS_DATABASE_PATH").unwrap_or_else(|_| ".nexus/nexus.db".to_owned());
        if database_path.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NEXUS_DATABASE_PATH must not be empty.",
            )
            .into());
        }

        Ok(Self {
            bind_address: address.to_string(),
            database_path,
        })
    }
}

fn bind_loopback_only(address: SocketAddr) -> Result<SocketAddr, io::Error> {
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NEXUS_BACKEND_BIND must use a loopback address until network-facing authorization is enabled.",
        ));
    }

    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_loopback_bind_addresses() {
        let address = "127.0.0.1:8081".parse::<SocketAddr>().unwrap();
        assert!(bind_loopback_only(address).is_ok());
    }

    #[test]
    fn rejects_network_interface_bind_addresses_while_loopback_only() {
        let address = "0.0.0.0:8081".parse::<SocketAddr>().unwrap();
        assert!(bind_loopback_only(address).is_err());
    }
}
