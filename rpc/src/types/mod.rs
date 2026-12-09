//! Protocol-neutral request and response types.

use secrecy::SecretString;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct RpcRequest {
    pub method: String,
    pub token: Option<SecretString>,
    pub params: Vec<Value>,
}

impl RpcRequest {
    pub fn new(method: impl Into<String>, params: Vec<Value>) -> Self {
        Self {
            method: method.into(),
            token: None,
            params,
        }
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        let token: String = token.into();
        self.token = Some(SecretString::new(token.into()));
        self
    }
}

#[derive(Debug, Clone)]
pub struct RpcResponse {
    pub value: Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_debug_output_does_not_reveal_token() {
        let request = RpcRequest::new("core.version", Vec::new())
            .with_token("sensitive-framework-token");

        assert!(!format!("{request:?}").contains("sensitive-framework-token"));
    }
}
