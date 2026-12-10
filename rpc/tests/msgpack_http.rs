use msf_nexus_rpc::{
    RpcConfig, RpcProtocol,
    transport::{RpcTransport, msgpack::MessagePackTransport},
    types::{RpcParam, RpcRequest},
};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::test]
async fn sends_native_msgpack_login_over_http_and_decodes_framework_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request_bytes = Vec::new();
        let mut buffer = [0_u8; 4096];
        let header_end;

        loop {
            let count = stream.read(&mut buffer).await.unwrap();
            assert!(count > 0, "client closed before sending HTTP headers");
            request_bytes.extend_from_slice(&buffer[..count]);
            if let Some(index) = request_bytes
                .windows(4)
                .position(|part| part == b"\r\n\r\n")
            {
                header_end = index + 4;
                break;
            }
            assert!(request_bytes.len() < 64 * 1024, "HTTP headers too large");
        }

        let headers = String::from_utf8_lossy(&request_bytes[..header_end]);
        assert!(headers.starts_with("POST /api/ HTTP/1.1"));
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("content-type: binary/message-pack")
        );
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("accept: binary/message-pack")
        );

        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .expect("Content-Length header is required");

        let already_read = request_bytes.len() - header_end;
        while request_bytes.len() - header_end < content_length {
            let count = stream.read(&mut buffer).await.unwrap();
            assert!(
                count > 0,
                "client closed before sending the MessagePack body"
            );
            request_bytes.extend_from_slice(&buffer[..count]);
        }

        let body = &request_bytes[header_end..header_end + content_length];
        let decoded: Vec<Value> = rmp_serde::from_slice(body).unwrap();
        assert_eq!(
            decoded,
            vec![
                json!("auth.login"),
                json!("nexus-test-user"),
                json!("nexus-test-password")
            ]
        );
        assert!(already_read <= content_length);

        let response_body = rmp_serde::to_vec(&json!({
            "result": "success",
            "token": "framework-test-token"
        }))
        .unwrap();

        let response_headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: binary/message-pack\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response_body.len()
        );
        stream.write_all(response_headers.as_bytes()).await.unwrap();
        stream.write_all(&response_body).await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let endpoint = url::Url::parse(&format!("http://{address}/api/")).unwrap();
    let config =
        RpcConfig::new(endpoint, RpcProtocol::MessagePack, Duration::from_secs(3)).unwrap();
    let transport = MessagePackTransport::new(config).unwrap();
    let request = RpcRequest::new(
        "auth.login",
        vec![
            Value::String("nexus-test-user".into()).into(),
            RpcParam::secret("nexus-test-password"),
        ],
    );

    let response = transport.send(request).await.unwrap();
    assert_eq!(response.value["result"], "success");
    assert_eq!(response.value["token"], "framework-test-token");
    server.await.unwrap();
}
