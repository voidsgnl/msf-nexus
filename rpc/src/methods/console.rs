//! Typed Metasploit console RPC methods.

use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;

use crate::{
    client::RpcClient,
    errors::{RpcError, RpcResult},
    transport::RpcTransport,
    types::{RpcParam, RpcRequest},
};

async fn console_call<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    method: &'static str,
    params: Vec<RpcParam>,
) -> RpcResult<Value> {
    let request = RpcRequest::new(method, params).with_token(token.expose_secret().to_owned());
    let response = client.call(request).await?;
    if response.value.get("error").and_then(Value::as_bool) == Some(true) {
        let message = response
            .value
            .get("error_message")
            .and_then(Value::as_str)
            .unwrap_or("Metasploit console RPC request failed.");
        return Err(RpcError::Framework(message.to_owned()));
    }
    if !response.value.is_object() {
        return Err(RpcError::Decode(format!(
            "{method} returned a non-object response."
        )));
    }
    Ok(response.value)
}

pub async fn create<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
) -> RpcResult<Value> {
    console_call(client, token, "console.create", Vec::new()).await
}

pub async fn read<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    console_id: &str,
) -> RpcResult<Value> {
    console_call(
        client,
        token,
        "console.read",
        vec![RpcParam::from(Value::String(console_id.to_owned()))],
    )
    .await
}

pub async fn write<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    console_id: &str,
    data: &str,
) -> RpcResult<Value> {
    console_call(
        client,
        token,
        "console.write",
        vec![
            RpcParam::from(Value::String(console_id.to_owned())),
            RpcParam::from(Value::String(data.to_owned())),
        ],
    )
    .await
}

pub async fn destroy<T: RpcTransport>(
    client: &RpcClient<T>,
    token: &SecretString,
    console_id: &str,
) -> RpcResult<Value> {
    console_call(
        client,
        token,
        "console.destroy",
        vec![RpcParam::from(Value::String(console_id.to_owned()))],
    )
    .await
}
