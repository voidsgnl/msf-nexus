//! HTTP transport for the standard Metasploit MessagePack RPC interface.

use secrecy::ExposeSecret;
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Number, Value};

use crate::{
    config::{RpcConfig, RpcProtocol},
    errors::{RpcError, RpcResult},
    transport::RpcTransport,
    types::{RpcParam, RpcRequest, RpcResponse},
};

const MESSAGEPACK_CONTENT_TYPE: &str = "binary/message-pack";
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

struct MessagePackJsonValue(Value);

impl<'de> Deserialize<'de> for MessagePackJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(MessagePackJsonValueVisitor)
    }
}

struct MessagePackJsonValueVisitor;

impl<'de> Visitor<'de> for MessagePackJsonValueVisitor {
    type Value = MessagePackJsonValue;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a MessagePack value representable as JSON")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(MessagePackJsonValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(MessagePackJsonValue(Value::Number(value.into())))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(MessagePackJsonValue(Value::Number(value.into())))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .map(MessagePackJsonValue)
            .ok_or_else(|| E::custom("non-finite MessagePack number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(MessagePackJsonValue(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(MessagePackJsonValue(Value::String(value)))
    }

    fn visit_bytes<E>(self, value: &[u8]) -> Result<Self::Value, E> {
        Ok(MessagePackJsonValue(binary_to_json(value)))
    }

    fn visit_byte_buf<E>(self, value: Vec<u8>) -> Result<Self::Value, E> {
        Ok(MessagePackJsonValue(binary_to_json(&value)))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(MessagePackJsonValue(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(MessagePackJsonValue(Value::Null))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<MessagePackJsonValue>()? {
            values.push(value.0);
        }
        Ok(MessagePackJsonValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = Map::new();
        while let Some((key, value)) = map.next_entry::<String, MessagePackJsonValue>()? {
            values.insert(key, value.0);
        }
        Ok(MessagePackJsonValue(Value::Object(values)))
    }
}

fn binary_to_json(value: &[u8]) -> Value {
    match std::str::from_utf8(value) {
        Ok(value) => Value::String(value.to_owned()),
        Err(_) => Value::Array(
            value
                .iter()
                .map(|byte| Value::Number(Number::from(*byte)))
                .collect(),
        ),
    }
}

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

        let endpoint_is_loopback = matches!(
            config.endpoint.host(),
            Some(url::Host::Ipv4(address)) if address.is_loopback()
        ) || matches!(
            config.endpoint.host(),
            Some(url::Host::Ipv6(address)) if address.is_loopback()
        ) || matches!(
            config.endpoint.host(),
            Some(url::Host::Domain(host)) if host.eq_ignore_ascii_case("localhost")
        );

        let mut builder = reqwest::Client::builder()
            .timeout(config.timeout)
            .connect_timeout(config.timeout.min(std::time::Duration::from_secs(10)))
            .redirect(reqwest::redirect::Policy::none());

        // A loopback Framework endpoint must be reached directly. Inherited
        // HTTP_PROXY/HTTPS_PROXY settings can otherwise route local RPC traffic
        // through an unrelated proxy and cause auth.login to hang or fail.
        if endpoint_is_loopback {
            builder = builder.no_proxy();
        }

        if let Some(path) = &config.ca_cert_path {
            let pem = std::fs::read(path).map_err(|_| {
                RpcError::Configuration("Could not read the MSF_RPC_CA_CERT file.".into())
            })?;
            let certificate = reqwest::Certificate::from_pem(&pem).map_err(|_| {
                RpcError::Configuration(
                    "MSF_RPC_CA_CERT must point to a valid PEM certificate.".into(),
                )
            })?;
            builder = builder.add_root_certificate(certificate);
        }

        let http = builder.build().map_err(|_| {
            RpcError::Configuration("Could not initialize the RPC HTTP client.".into())
        })?;

        Ok(Self { config, http })
    }

    fn encode_request(request: RpcRequest) -> RpcResult<Vec<u8>> {
        if request.method.trim().is_empty() {
            return Err(RpcError::Protocol("RPC method cannot be empty.".into()));
        }

        if request.params.len() > 256 {
            return Err(RpcError::Protocol(
                "RPC request contains too many parameters.".into(),
            ));
        }

        let mut values = Vec::with_capacity(request.params.len() + 2);
        values.push(Value::String(request.method.clone()));

        match request.token {
            Some(token) => {
                values.push(Value::String(token.expose_secret().into()));
            }
            None if request.method == "auth.login" => {}
            None => return Err(RpcError::Authentication),
        }

        values.extend(request.params.into_iter().map(RpcParam::into_value));
        let encoded = rmp_serde::to_vec(&values)
            .map_err(|_| RpcError::Protocol("Could not encode RPC request.".into()))?;

        if encoded.len() > MAX_REQUEST_BYTES {
            return Err(RpcError::Protocol(
                "RPC request exceeded the 1 MiB limit.".into(),
            ));
        }

        Ok(encoded)
    }

    async fn decode_response(mut response: reqwest::Response) -> RpcResult<RpcResponse> {
        let status = response.status();

        if !status.is_success() {
            // Framework sends useful MessagePack error details for RPC failures,
            // including database-not-loaded and invalid-workspace diagnostics.
            // Preserve those details instead of collapsing every server error
            // into an opaque HTTP 500.
            let detail = match response.bytes().await {
                Ok(body) if body.len() <= MAX_RESPONSE_BYTES => {
                    rmp_serde::from_slice::<MessagePackJsonValue>(&body)
                        .ok()
                        .and_then(|decoded| {
                            decoded
                                .0
                                .get("error_message")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                                .or_else(|| {
                                    decoded
                                        .0
                                        .get("message")
                                        .and_then(Value::as_str)
                                        .map(str::to_owned)
                                })
                        })
                }
                _ => None,
            };
            let message = detail
                .map(|value| format!("Framework RPC returned HTTP status {status}: {value}"))
                .unwrap_or_else(|| format!("Framework RPC returned HTTP status {status}."));
            return Err(RpcError::Transport(message));
        }

        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Err(RpcError::Protocol(
                "Framework RPC response exceeded the 16 MiB limit.".into(),
            ));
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

        // Read incrementally so chunked responses cannot bypass the size limit.
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            if error.is_timeout() {
                tracing::warn!(
                    stage = "http.response_body",
                    bytes_received = body.len(),
                    "Framework RPC response body timed out"
                );
                RpcError::Timeout
            } else {
                tracing::warn!(
                    stage = "http.response_body",
                    bytes_received = body.len(),
                    "Failed while reading Framework RPC response body"
                );
                RpcError::Transport("Failed while reading Framework RPC response.".into())
            }
        })? {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(RpcError::Protocol(
                    "Framework RPC response exceeded the 16 MiB limit.".into(),
                ));
            }
            body.extend_from_slice(&chunk);
        }

        let value = rmp_serde::from_slice::<MessagePackJsonValue>(&body)
            .map_err(|_| {
                RpcError::Decode("Framework RPC returned invalid MessagePack data.".into())
            })?
            .0;

        Ok(RpcResponse { value })
    }
}

impl RpcTransport for MessagePackTransport {
    fn protocol(&self) -> RpcProtocol {
        RpcProtocol::MessagePack
    }

    async fn send(&self, request: RpcRequest) -> RpcResult<RpcResponse> {
        let body = Self::encode_request(request)?;

        let started = std::time::Instant::now();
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
                    tracing::warn!(
                        stage = "http.request",
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "Framework RPC request timed out before response headers"
                    );
                    RpcError::Timeout
                } else {
                    // reqwest errors may include the configured URL; do not
                    // propagate that detail into logs or API error responses.
                    tracing::warn!(
                        stage = "http.request",
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "Framework RPC HTTP request failed"
                    );
                    RpcError::Transport("Could not reach the Framework RPC endpoint.".into())
                }
            })?;

        tracing::debug!(
            stage = "http.response_headers",
            status = %response.status(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            "Framework RPC response headers received"
        );
        Self::decode_response(response).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_binary_encoded_utf8_tokens_as_strings() {
        let response = b"\x82\xa6result\xa7success\xa5token\xc4\x03abc";
        let decoded = rmp_serde::from_slice::<MessagePackJsonValue>(response)
            .unwrap()
            .0;

        assert_eq!(decoded["result"], "success");
        assert_eq!(decoded["token"], "abc");
    }

    #[test]
    fn rejects_unreadable_custom_ca_certificates() {
        let mut config = RpcConfig::new(
            url::Url::parse("https://127.0.0.1:55553/api/").unwrap(),
            RpcProtocol::MessagePack,
            std::time::Duration::from_secs(10),
        )
        .unwrap();
        config.ca_cert_path =
            Some(std::env::temp_dir().join(format!("missing-rpc-ca-{}.pem", std::process::id())));

        assert!(matches!(
            MessagePackTransport::new(config),
            Err(RpcError::Configuration(_))
        ));
    }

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

    #[test]
    fn refuses_oversized_request_payloads() {
        let request = RpcRequest::new(
            "auth.login",
            vec![RpcParam::secret("x".repeat(MAX_REQUEST_BYTES))],
        );

        assert!(matches!(
            MessagePackTransport::encode_request(request),
            Err(RpcError::Protocol(_))
        ));
    }

    #[test]
    fn refuses_requests_with_excessive_parameter_counts() {
        let request = RpcRequest::new("auth.login", (0..257).map(|_| Value::Null.into()).collect());

        assert!(matches!(
            MessagePackTransport::encode_request(request),
            Err(RpcError::Protocol(_))
        ));
    }
}
