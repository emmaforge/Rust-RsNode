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
            ..Default::default()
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
            ..Default::default()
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

#[test]
fn machine_etag_gate_requires_exact_node_set() {
    let desired: HashSet<i64> = [1, 2].into_iter().collect();
    // Exact match: 304 may skip reconcile.
    assert!(machine_etag_gate_allows(
        &desired,
        &[1, 2].into_iter().collect()
    ));
    // Extra running node (revived/removed): must not send the
    // ETag, or 304s would keep it alive indefinitely.
    assert!(!machine_etag_gate_allows(
        &desired,
        &[1, 2, 3].into_iter().collect()
    ));
    // Missing desired node (initialize failed): must not send
    // the ETag, or its retry would starve behind 304s.
    assert!(!machine_etag_gate_allows(
        &desired,
        &[1].into_iter().collect()
    ));
    assert!(machine_etag_gate_allows(&HashSet::new(), &HashSet::new()));
}

fn sync_test_node() -> ManagedNode {
    ManagedNode::new(
        1,
        ProtocolKind::Sudoku,
        None,
        None,
        None,
        crate::config::RoutingConfig {
            block_private: false,
            ..Default::default()
        },
        std::env::temp_dir().join("rsnode-runtime-sync-test-geo"),
        Arc::new(WsState::default()),
        None,
        60,
        60,
        false,
    )
}

fn sync_test_config(port: u16) -> NodeConfigResponse {
    NodeConfigResponse {
        protocol: "sudoku".into(),
        listen_ip: "127.0.0.1".into(),
        server_port: port,
        sudoku: Some(serde_json::json!({
            "aead":"aes-128-gcm", "padding_min":0, "padding_max":0
        })),
        ..Default::default()
    }
}

fn sync_test_user(id: i64) -> PanelUser {
    PanelUser {
        id,
        uuid: format!("sync-test-user-{id}"),
        ..Default::default()
    }
}

/// H2/M8: a stale poll generation must not roll back newer WS
/// state, and a tombstoned (removed) node must refuse applies
/// instead of resurrecting its listener.
#[tokio::test]
async fn stale_poll_generation_and_tombstone_refuse_apply() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let node = sync_test_node();
    let reservation = TcpListener::bind("127.0.0.1:0").await?;
    let port = reservation.local_addr()?.port();
    drop(reservation);
    let remote = sync_test_config(port);

    // Poll fetch starts (generation captured), then a WS apply
    // lands first and invalidates the fetch generation.
    let poll_config_gen = node.config_fetch_gen.fetch_add(1, Ordering::Relaxed) + 1;
    node.apply_remote_config(&remote).await?;
    let poll_users_gen = node.users_fetch_gen.fetch_add(1, Ordering::Relaxed) + 1;
    node.replace_users(&[sync_test_user(1)]).await?;
    assert!(node.controller.listener_running().await);

    // The stale poll results now arrive: both must be skipped
    // inside the apply lock, leaving WS state serving.
    let stale_config = NodeConfigResponse {
        server_port: port + 1,
        ..remote.clone()
    };
    assert!(
        !node
            .apply_remote_config_gen(&stale_config, Some(poll_config_gen))
            .await?,
        "stale poll config must be skipped"
    );
    assert_eq!(
        node.sync_state
            .lock()
            .await
            .config
            .as_ref()
            .map(|c| c.server_port),
        Some(port),
        "newer WS config must not roll back"
    );
    assert!(
        !node
            .replace_users_gen(&[sync_test_user(2)], Some(poll_users_gen))
            .await?,
        "stale poll users must be skipped"
    );
    assert_eq!(
        node.sync_state
            .lock()
            .await
            .users
            .as_ref()
            .map(|users| users.iter().map(|user| user.id).collect::<Vec<_>>()),
        Some(vec![1]),
        "removed user must not be resurrected by stale poll"
    );

    // Tombstone: reconcile removed this incarnation. Further
    // applies refuse instead of restarting the listener.
    node.mark_dead();
    assert!(node.replace_users(&[sync_test_user(1)]).await.is_err());
    assert!(node.apply_remote_config(&remote).await.is_err());
    node.shutdown().await?;
    assert!(!node.controller.listener_running().await);
    // Even after shutdown, a queued WS apply cannot revive it.
    assert!(node.replace_users(&[sync_test_user(1)]).await.is_err());
    assert!(!node.controller.listener_running().await);
    Ok(())
}

/// M18: node shutdown is bounded by its total budget even when
/// a graceful task never finishes.
#[tokio::test]
async fn node_shutdown_aborts_graceful_task_at_budget() -> anyhow::Result<()> {
    let node = sync_test_node();
    let aborted = Arc::new(AtomicBool::new(false));
    let flag = aborted.clone();
    node.register_task(
        tokio::spawn(async move {
            struct Guard(Arc<AtomicBool>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let _guard = Guard(flag);
            std::future::pending::<()>().await;
        }),
        true,
    );
    let started = std::time::Instant::now();
    node.shutdown_with_budget(Duration::from_millis(150))
        .await?;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "shutdown must respect its total budget"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        aborted.load(Ordering::SeqCst),
        "graceful task aborted at budget"
    );
    const _: () = assert!(MACHINE_SHUTDOWN_TIMEOUT.as_secs() > NODE_SHUTDOWN_TIMEOUT.as_secs());
    Ok(())
}

#[test]
fn users_same_ignores_near_quota_hint_churn() {
    let mut before = sync_test_user(1);
    before.remaining_bytes = Some(serde_json::json!(900));
    before.quota_bytes = Some(serde_json::json!(1000));
    let mut after = before.clone();
    after.remaining_bytes = Some(serde_json::json!(100));
    after.near_quota = Some(serde_json::json!(true));
    after.remaining_ratio = Some(serde_json::json!(0.1));
    after.remaining_percent = Some(serde_json::json!(10));
    assert!(users_equal_ignoring_hints(&[before.clone()], &[after]));
    // Any real field change still reads as different.
    let mut rotated = before.clone();
    rotated.uuid = "rotated".into();
    assert!(!users_equal_ignoring_hints(&[before.clone()], &[rotated]));
    let mut limited = before.clone();
    limited.speed_limit = 5;
    assert!(!users_equal_ignoring_hints(&[before], &[limited]));
    assert!(!users_equal_ignoring_hints(
        &[sync_test_user(1)],
        &[sync_test_user(1), sync_test_user(2)]
    ));
}

#[test]
fn unnote_drained_rolls_back_speed_counters_once() {
    let node = sync_test_node();
    let traffic: HashMap<i64, [u64; 2]> = [(1, [100, 200]), (2, [50, 70])].into();
    node.note_drained(&traffic);
    // Definite failure: restore + unnote, then the retry notes
    // the same bytes again — cumulative speed must count once.
    node.unnote_drained(&traffic);
    assert_eq!(node.drained_upload.load(Ordering::Relaxed), 0);
    assert_eq!(node.drained_download.load(Ordering::Relaxed), 0);
    node.note_drained(&traffic);
    assert_eq!(node.drained_upload.load(Ordering::Relaxed), 150);
    assert_eq!(node.drained_download.load(Ordering::Relaxed), 270);
    // Saturating: an over-rollback never wraps.
    node.unnote_drained(&[(9, [u64::MAX, u64::MAX])].into());
    assert_eq!(node.drained_upload.load(Ordering::Relaxed), 0);
    assert_eq!(node.drained_download.load(Ordering::Relaxed), 0);
}
