//! HTTP transport for the standard Metasploit MessagePack RPC interface.

use secrecy::ExposeSecret;
use serde_json::Value;

use crate::{
    config::{RpcConfig, RpcProtocol},
    errors::{RpcError, RpcResult},
    transport::RpcTransport,
    types::{RpcParam, RpcRequest, RpcResponse},
};

const MESSAGEPACK_CONTENT_TYPE: &str = "binary/message-pack";
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// MessagePack transport for an already-running Metasploit Framework RPC service.
///
/// This adapter does not start or manage the Framework process. It sends only
/// protocol-shaped requests to the explicitly configured endpoint.
pub struct MessagePackTransport {
    config: RpcConfig,
    http: reqwest::Client,
}

impl MessagePackTransport {
    pub fn new(config: RpcConfig) -> RpcResult<Self> {
        if config.protocol != RpcProtocol::MessagePack {
            return Err(RpcError::Configuration(
                "MessagePack transport requires the MessagePack protocol setting.".into(),
            ));
        }

        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| RpcError::Configuration(error.to_string()))?;

        Ok(Self { config, http })
    }

    fn encode_request(request: RpcRequest) -> RpcResult<Vec<u8>> {
        if request.method.trim().is_empty() {
            return Err(RpcError::Protocol("RPC method cannot be empty.".into()));
        }

        let mut values = Vec::with_capacity(request.params.len() + 2);
        values.push(Value::String(request.method.clone().into()));

        match request.token {
            Some(token) => {
                values.push(Value::String(token.expose_secret().into()));
            }
            None if request.method == "auth.login" => {}
            None => {
                return Err(RpcError::Authentication);
            }
        }

        values.extend(request.params.into_iter().map(RpcParam::into_value));
        rmp_serde::to_vec(&values).map_err(|error| RpcError::Protocol(error.to_string()))
    }

    async fn decode_response(response: reqwest::Response) -> RpcResult<RpcResponse> {
        let status = response.status();

        if !status.is_success() {
            return Err(RpcError::Transport(format!(
                "Framework RPC returned HTTP status {status}."
            )));
        }

        if let Some(length) = response.content_length() {
            if length > MAX_RESPONSE_BYTES {
                return Err(RpcError::Protocol(format!(
                    "Framework RPC response exceeded the {} MiB limit.",
                    MAX_RESPONSE_BYTES / 1024 / 1024
                )));
            }
        }

        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();

        if !content_type
            .split(';')
            .next()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case(MESSAGEPACK_CONTENT_TYPE))
        {
            return Err(RpcError::Protocol(
                "Framework RPC response did not use the binary/message-pack content type.".into(),
            ));
        }

        let body = response
            .bytes()
            .await
            .map_err(|error| RpcError::Transport(error.to_string()))?;

        if body.len() as u64 > MAX_RESPONSE_BYTES {
            return Err(RpcError::Protocol(format!(
                "Framework RPC response exceeded the {} MiB limit.",
                MAX_RESPONSE_BYTES / 1024 / 1024
            )));
        }

        let value = rmp_serde::from_slice::<Value>(&body)
            .map_err(|error| RpcError::Decode(error.to_string()))?;

        Ok(RpcResponse { value })
    }
}

impl RpcTransport for MessagePackTransport {
    fn protocol(&self) -> RpcProtocol {
        RpcProtocol::MessagePack
    }

    async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse> {
        let body = Self::encode_request(request)?;

        let response = self
            .http
            .post(self.config.endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, MESSAGEPACK_CONTENT_TYPE)
            .header(reqwest::header::ACCEPT, MESSAGEPACK_CONTENT_TYPE)
            .body(body)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    RpcError::Timeout
                } else {
                    RpcError::Transport(error.to_string())
                }
            })?;

        Self::decode_response(response).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_login_as_method_username_password_array() {
        let request = RpcRequest::new(
            "auth.login",
            vec![
                Value::String("operator".into()).into(),
                RpcParam::secret("test-password"),
            ],
        );

        let encoded = MessagePackTransport::encode_request(request).unwrap();
        let decoded: Vec<Value> = rmp_serde::from_slice(&encoded).unwrap();

        assert_eq!(decoded[0], Value::String("auth.login".into()));
        assert_eq!(decoded[1], Value::String("operator".into()));
        assert_eq!(decoded[2], Value::String("test-password".into()));
    }

    #[test]
    fn encodes_authenticated_call_with_token_before_arguments() {
        let request = RpcRequest::new(
            "core.version",
            vec![Value::String("extra-argument".into()).into()],
        )
        .with_token("framework-token");

        let encoded = MessagePackTransport::encode_request(request).unwrap();
        let decoded: Vec<Value> = rmp_serde::from_slice(&encoded).unwrap();

        assert_eq!(decoded[0], Value::String("core.version".into()));
        assert_eq!(decoded[1], Value::String("framework-token".into()));
        assert_eq!(decoded[2], Value::String("extra-argument".into()));
    }

    #[test]
    fn refuses_unauthenticated_non_login_calls() {
        let request = RpcRequest::new("core.version", Vec::new());

        assert!(matches!(
            MessagePackTransport::encode_request(request),
            Err(RpcError::Authentication)
        ));
    }

    #[test]
    fn refuses_empty_method_names() {
        let request = RpcRequest::new("  ", Vec::new());

        assert!(matches!(
            MessagePackTransport::encode_request(request),
            Err(RpcError::Protocol(_))
        ));
    }
}
