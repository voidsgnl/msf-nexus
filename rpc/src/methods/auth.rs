//! Typed authentication methods for the standard MessagePack RPC API.

use secrecy::SecretString;
use serde_json::Value;

use crate::{
    client::RpcClient,
    errors::{RpcError, RpcResult},
    transport::RpcTransport,
    types::{RpcParam, RpcRequest},
};

/// Authenticate to Metasploit Framework and return the server-issued RPC token.
///
/// The password is carried as a redacted secret parameter. The returned token
/// is a secret value and must remain in server-side memory/storage.
pub async fn login<T: RpcTransport>(
    client: &RpcClient<T>,
    username: impl Into<String>,
    password: impl Into<String>,
) -> RpcResult<SecretString> {
    let request = RpcRequest::new(
        "auth.login",
        vec![
            Value::String(username.into()).into(),
            RpcParam::secret(password),
        ],
    );

    let response = client.call(request).await?;
    let payload = response
        .value
        .as_object()
        .ok_or_else(|| RpcError::Decode("auth.login returned a non-object response.".into()))?;

    if payload.get("result").and_then(Value::as_str) != Some("success") {
        return Err(RpcError::Authentication);
    }

    let token = payload
        .get("token")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(RpcError::Authentication)?;

    Ok(SecretString::new(token.to_owned().into()))
}

/// Invalidate the current Framework RPC token.
pub async fn logout<T: RpcTransport>(client: &RpcClient<T>, token: &SecretString) -> RpcResult<()> {
    use secrecy::ExposeSecret;

    let request = RpcRequest::new(
        "auth.logout",
        vec![RpcParam::secret(token.expose_secret().to_owned())],
    )
    .with_token(token.expose_secret().to_owned());

    let response = client.call(request).await?;
    if response.value.get("result").and_then(Value::as_str) == Some("success") {
        Ok(())
    } else {
        Err(RpcError::Authentication)
    }
}
