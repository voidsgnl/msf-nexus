//! Opt-in integration test against a dedicated, real Metasploit Framework RPC instance.
//!
//! Required environment:
//! - MSF_RPC_URL
//! - MSF_RPC_PROTOCOL=msgpack
//! - MSF_RPC_USERNAME
//! - MSF_RPC_PASSWORD
//!
//! Run explicitly with:
//! MSF_RPC_PROTOCOL=msgpack cargo test --manifest-path rpc/Cargo.toml --test framework_integration -- --ignored

use std::sync::Arc;

use msf_nexus_rpc::{
    RpcConfig, RpcProtocol, auth::session::FrameworkSession, client::RpcClient,
    transport::msgpack::MessagePackTransport,
};

#[tokio::test]
#[ignore = "requires a dedicated, running Metasploit Framework RPC instance"]
async fn authenticates_reads_version_and_logs_out() {
    let config = RpcConfig::from_env().expect("valid Framework RPC configuration is required");
    assert_eq!(config.protocol, RpcProtocol::MessagePack);

    let username = std::env::var("MSF_RPC_USERNAME").expect("MSF_RPC_USERNAME must be provided");
    let password = std::env::var("MSF_RPC_PASSWORD").expect("MSF_RPC_PASSWORD must be provided");

    let transport =
        MessagePackTransport::new(config).expect("MessagePack transport must initialize");
    let client = Arc::new(RpcClient::new(Arc::new(transport)));
    let session = FrameworkSession::new(client);

    session
        .login(username, password)
        .await
        .expect("Framework RPC authentication must succeed");

    assert!(session.is_authenticated().await);

    let version = session
        .version()
        .await
        .expect("Framework core.version must succeed");
    assert!(
        version.is_object(),
        "Framework core.version must return an object"
    );

    let sessions = session
        .sessions()
        .await
        .expect("Framework session.list must succeed");
    assert!(
        sessions.is_object(),
        "Framework session.list must return an object"
    );

    let jobs = session
        .jobs()
        .await
        .expect("Framework job.list must succeed");
    assert!(jobs.is_object(), "Framework job.list must return an object");

    // The integration instance should expose no state-changing test actions here.
    // This guard ensures inventory and lifecycle operations remain typed and bounded.

    session
        .logout()
        .await
        .expect("Framework RPC logout must succeed");
    assert!(!session.is_authenticated().await);
}
