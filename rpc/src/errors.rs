//! Errors shared by the RPC client and protocol adapters.

use thiserror::Error;

pub type RpcResult<T> = Result<T, RpcError>;

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("RPC configuration error: {0}")]
    Configuration(String),

    #[error("RPC transport error: {0}")]
    Transport(String),

    #[error("RPC request timed out")]
    Timeout,

    #[error("RPC authentication failed")]
    Authentication,

    #[error("RPC protocol error: {0}")]
    Protocol(String),

    #[error("Framework returned an error: {0}")]
    Framework(String),

    #[error("RPC response could not be decoded: {0}")]
    Decode(String),
}
