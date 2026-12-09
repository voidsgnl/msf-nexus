//! Metasploit Framework RPC integration for MSF Nexus.
//!
//! This crate is server-side only. It must never be compiled into the browser
//! application or expose Framework credentials and session tokens to clients.

pub mod auth;
pub mod client;
pub mod config;
pub mod errors;
pub mod methods;
pub mod services;
pub mod transport;
pub mod types;

pub use config::{RpcConfig, RpcProtocol};
pub use errors::{RpcError, RpcResult};
