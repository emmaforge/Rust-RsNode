use super::*;
use anyhow::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn wait_for_listener(port: u16) -> anyhow::Result<TcpStream> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match TcpStream::connect(("127.0.0.1", port)).await {
                Ok(stream) => return Ok(stream),
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    })
    .await
    .with_context(|| format!("wait for protocol listener on port {port}"))?
}

#[tokio::test]
async fn identical_config_replay_preserves_live_sudoku_connection() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let panel = MachinePanelClient::new(&crate::config::PanelConfig {
        panel_type: Default::default(),
        api: "http://127.0.0.1:1".into(),
        key: "unused-local-test-key".into(),
        machine_id: 1,
        allow_insecure_panel: true,
        ..Default::default()
    })?;
    let node = ManagedNode::new(
        1,
        ProtocolKind::Sudoku,
        Some(panel.node_client(1)),
        None,
        Some(BaseConfig {
            pull_interval: Some(serde_json::json!(13)),
            push_interval: Some(serde_json::json!(11)),
        }),
        crate::config::RoutingConfig {
            block_private: false,
            ..Default::default()
        },
        std::env::temp_dir().join("rsnode-runtime-test-geo"),
        Arc::new(WsState::default()),
        None,
        60,
        60,
        true,
    );
    let reservation = TcpListener::bind("127.0.0.1:0").await?;
    let port = reservation.local_addr()?.port();
    drop(reservation);
    let remote = NodeConfigResponse {
        protocol: "sudoku".into(),
        listen_ip: "127.0.0.1".into(),
        server_port: port,
        sudoku: Some(serde_json::json!({
            "aead":"aes-128-gcm", "padding_min":0, "padding_max":0
        })),
        base_config: Some(BaseConfig {
            pull_interval: Some(serde_json::json!(24)),
            push_interval: Some(serde_json::json!(22)),
        }),
        ..Default::default()
    };
    node.apply_remote_config(&remote).await?;
    node.replace_users(&[PanelUser {
        id: 1,
        uuid: "config-replay-user".into(),
        ..Default::default()
    }])
    .await?;
    drop(wait_for_listener(port).await?);
    let destination = TcpListener::bind("127.0.0.1:0").await?;
    let target = aerion::protocol::ProxyTarget::Ip(destination.local_addr()?);
    let echo = tokio::spawn(async move {
        let (mut stream, _) = destination.accept().await?;
        let (mut read, mut write) = stream.split();
        tokio::io::copy(&mut read, &mut write).await
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let socks_address = listener.local_addr()?;
    let client = tokio::spawn(aerion::run_sudoku_client_listener(
        listener,
        aerion::SudokuClientConfig {
            listen: socks_address,
            server_host: "127.0.0.1".into(),
            server_port: port,
            key: "config-replay-user".into(),
            options: aerion::SudokuOptions {
                aead: "aes-128-gcm".into(),
                padding_min: 0,
                padding_max: 0,
                ..Default::default()
            },
        },
    ));
    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = aerion::socks::connect_tcp(socks_address, &target)
            .await
            .context("connect initial Sudoku stream")?;
        for iteration in 0..4 {
            if iteration > 0 {
                let websocket = NodeConfigResponse {
                    base_config: None,
                    ..remote.clone()
                };
                node.apply_remote_config(&websocket).await?;
                assert_eq!(node.pull_interval(), 13);
                assert_eq!(node.push_interval(), 11);
                node.apply_remote_config(&remote).await?;
                assert_eq!(node.pull_interval(), 24);
                assert_eq!(node.push_interval(), 22);
                // Polling and websocket replay must share successful config state.
                let (left, right) = tokio::join!(
                    node.apply_remote_config(&remote),
                    node.apply_remote_config(&websocket)
                );
                left?;
                right?;
            }
            let payload = vec![iteration as u8; 32_769];
            stream.write_all(&payload).await?;
            let mut response = vec![0; payload.len()];
            stream
                .read_exact(&mut response)
                .await
                .with_context(|| format!("read echo after config replay iteration={iteration}"))?;
            assert!(response == payload, "config replay changed stream data");
        }
        let replacement = TcpListener::bind("127.0.0.1:0").await?;
        let new_port = replacement.local_addr()?.port();
        drop(replacement);
        let changed = NodeConfigResponse {
            server_port: new_port,
            ..remote.clone()
        };
        node.apply_remote_config(&changed).await?;
        let _new_listener = wait_for_listener(new_port).await?;
        assert_eq!(node.sync_state.lock().await.config.as_ref(), Some(&changed));
        let mut byte = [0];
        let closed = stream.read(&mut byte).await;
        assert!(matches!(closed, Ok(0) | Err(_)));
        Ok::<(), anyhow::Error>(())
    })
    .await;
    let _ = node.shutdown().await;
    client.abort();
    echo.abort();
    result??;
    Ok(())
}

#[test]
fn alive_hash_is_deterministic_and_empty_differs() {
    let empty: HashMap<i64, Vec<String>> = HashMap::new();
    let mut one: HashMap<i64, Vec<String>> = HashMap::new();
    one.insert(2, vec!["1.2.3.4".to_string(), "5.6.7.8".to_string()]);
    one.insert(1, vec!["9.9.9.9".to_string()]);
    let mut reordered: HashMap<i64, Vec<String>> = HashMap::new();
    reordered.insert(1, vec!["9.9.9.9".to_string()]);
    reordered.insert(2, vec!["5.6.7.8".to_string(), "1.2.3.4".to_string()]);
    assert_eq!(alive_snapshot_hash(&one), alive_snapshot_hash(&reordered));
    // Transition to empty changes the hash, so the clearing
    // snapshot is sent (hash-gated, not skipped).
    assert_ne!(alive_snapshot_hash(&one), alive_snapshot_hash(&empty));
}

#[test]
fn alive_snapshot_due_force_resends_stale_unchanged() {
    // Panel device rows expire after 300s without a refresh, so an
    // unchanged snapshot must be force-resent well inside that.
    assert!(ALIVE_FORCE_RESEND_INTERVAL < Duration::from_secs(300));
    let now = std::time::Instant::now();
    // Never sent / changed: always due.
    assert!(alive_snapshot_due("a", None, now));
    assert!(alive_snapshot_due("b", Some(("a", now)), now));
    // Unchanged and fresh: skipped.
    assert!(!alive_snapshot_due(
        "a",
        Some(("a", now - Duration::from_secs(1))),
        now
    ));
    assert!(!alive_snapshot_due(
        "a",
        Some((
            "a",
            now - ALIVE_FORCE_RESEND_INTERVAL + Duration::from_secs(1)
        )),
        now
    ));
    // Unchanged but stale: force-resent.
    assert!(alive_snapshot_due(
        "a",
        Some(("a", now - ALIVE_FORCE_RESEND_INTERVAL)),
        now
    ));
    assert!(alive_snapshot_due(
        "a",
        Some(("a", now - Duration::from_secs(600))),
        now
    ));
}

#[test]
fn adaptive_interval_selection() {
    // Normal: fixed push interval (default 60s), hint or not.
    assert_eq!(effective_push_interval_seconds(60, true, false), 60);
    assert_eq!(effective_push_interval_seconds(60, false, false), 60);
    // Near quota accelerates 60s -> 10s.
    assert_eq!(effective_push_interval_seconds(60, true, true), 10);
    // Toggle off: fixed interval even when near quota.
    assert_eq!(effective_push_interval_seconds(60, false, true), 60);
    // Only ever accelerates: a shorter panel/operator interval
    // is kept, a longer one still drops to 10s near quota.
    assert_eq!(effective_push_interval_seconds(8, true, true), 8);
    assert_eq!(effective_push_interval_seconds(300, true, true), 10);
    assert_eq!(effective_push_interval_seconds(300, true, false), 300);
    // 5s floor matches every other interval.
    assert_eq!(effective_push_interval_seconds(1, true, true), 5);
    assert_eq!(effective_push_interval_seconds(1, false, false), 5);
}
