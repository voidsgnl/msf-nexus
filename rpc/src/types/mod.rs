//! Protocol-neutral request and response types.

use serde_json::Value;

#[derive(Debug, Clone)]
pub struct RpcRequest {
    pub method: String,
    pub token: Option<String>,
    pub params: Vec<Value>,
}

impl RpcRequest {
    pub fn new(method: impl Into<String>, params: Vec<Value>) -> Self {
        Self { method: method.into(), token: None, params }
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }
}

#[derive(Debug, Clone)]
pub struct RpcResponse {
    pub value: Value,
}
