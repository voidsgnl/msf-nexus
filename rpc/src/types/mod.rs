//! Protocol-neutral request and response types.

use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;

#[derive(Debug, Clone)]
pub enum RpcParam {
    Value(Value),
    Secret(SecretString),
}

impl RpcParam {
    pub fn secret(value: impl Into<String>) -> Self {
        let value: String = value.into();
        Self::Secret(SecretString::new(value.into()))
    }

    pub(crate) fn into_value(self) -> Value {
        match self {
            Self::Value(value) => value,
            Self::Secret(value) => Value::String(value.expose_secret().into()),
        }
    }
}

impl From<Value> for RpcParam {
    fn from(value: Value) -> Self {
        Self::Value(value)
    }
}

#[derive(Debug, Clone)]
pub struct RpcRequest {
    pub method: String,
    pub token: Option<SecretString>,
    pub params: Vec<RpcParam>,
}

impl RpcRequest {
    pub fn new(method: impl Into<String>, params: Vec<RpcParam>) -> Self {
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
    fn request_debug_output_redacts_tokens_and_secret_parameters() {
        let request = RpcRequest::new(
            "auth.login",
            vec![
                Value::String("operator".into()).into(),
                RpcParam::secret("sensitive-password"),
            ],
        )
        .with_token("sensitive-framework-token");

        let debug = format!("{request:?}");
        assert!(!debug.contains("sensitive-password"));
        assert!(!debug.contains("sensitive-framework-token"));
        assert!(debug.contains("operator"));
    }
}
