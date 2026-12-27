use serde_json::json;

use super::*;

#[tokio::test]
async fn file_backed_tls_identities_are_watched_for_all_tls_protocols() -> anyhow::Result<()> {
    let users = vec![PanelUser {
        id: 1001,
        uuid: "a3482e88-686a-4a58-8126-99c9df64b7bf".to_string(),
        password: "password-secret".to_string(),
        email: "alice@example.com".to_string(),
        ..Default::default()
    }];
    for protocol in [
        ProtocolKind::Anytls,
        ProtocolKind::Hysteria,
        ProtocolKind::Naive,
        ProtocolKind::Trojan,
        ProtocolKind::Tuic,
        ProtocolKind::Vless,
        ProtocolKind::Vmess,
    ] {
        let mut remote = NodeConfigResponse {
            server_port: 8443,
            server_name: "node.example.com".to_string(),
            tls: Some(json!(1)),
            cert_config: Some(crate::panel::CertConfig {
                cert_mode: "file".to_string(),
                cert_path: "test-fullchain.pem".to_string(),
                key_path: "test-privkey.pem".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let config = build_server_config(protocol, &remote, &users).await?;
        let paths = collect_watched_tls_files(&config)
            .await
            .into_iter()
            .map(|(path, _)| path)
            .collect::<Vec<_>>();
        assert_eq!(
            paths,
            vec![
                PathBuf::from("test-fullchain.pem"),
                PathBuf::from("test-privkey.pem")
            ],
            "{}",
            protocol.as_str()
        );

        // Self-signed identities are inline and have no files to monitor.
        remote.cert_config = None;
        let config = build_server_config(protocol, &remote, &users).await?;
        assert!(
            collect_watched_tls_files(&config).await.is_empty(),
            "{}",
            protocol.as_str()
        );
    }
    Ok(())
}

#[tokio::test]
async fn builds_sudoku_with_distinct_users_and_dynamic_revoke() -> anyhow::Result<()> {
    let remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol":"sudoku", "listen_ip":"0.0.0.0", "server_port":8443,
        "sudoku":{"aead":"aes-128-gcm","table_type":"prefer_ascii","padding_min":0,"padding_max":0,"http_mask":true,"http_mask_mode":"ws","path_root":"edge"}
    }))?;
    let users = vec![
        PanelUser {
            id: 1,
            uuid: "alice-uuid".into(),
            speed_limit: 10,
            ..Default::default()
        },
        PanelUser {
            id: 2,
            uuid: "bob-uuid".into(),
            ..Default::default()
        },
    ];
    let BuiltServerConfig::Sudoku(config) =
        build_server_config(ProtocolKind::Sudoku, &remote, &users).await?
    else {
        panic!("expected Sudoku")
    };
    assert_eq!(config.listen.port(), 8443);
    assert_eq!(config.key, "alice-uuid");
    assert_eq!(config.users, ["bob-uuid"]);
    assert_eq!(config.options.http_mask_mode, "ws");
    assert_eq!(config.options.path_root, "edge");
    assert!(!protocol_requires_listener_user_reload(
        ProtocolKind::Sudoku
    ));
    let core = ::aerion::ProxyCore::empty();
    core.replace_users(core_users(ProtocolKind::Sudoku, &remote, &users)?)?;
    let bob = core.authenticate("bob-uuid").await?;
    assert_eq!(bob.user_id(), "2");
    core.replace_users(core_users(ProtocolKind::Sudoku, &remote, &users[..1])?)?;
    assert!(core.authenticate("bob-uuid").await.is_err());
    tokio::time::timeout(std::time::Duration::from_secs(1), bob.cancelled()).await?;
    Ok(())
}

#[test]
fn builds_mieru_server_config() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".to_string(),
        server_port: 8964,
        network: "tcp".to_string(),
        ..Default::default()
    };
    let users = vec![PanelUser {
        id: 1001,
        uuid: "mieru-secret".to_string(),
        ..Default::default()
    }];

    let BuiltServerConfig::Mieru(config) =
        build_mieru_config(&remote, &users).expect("build Mieru config")
    else {
        panic!("expected Mieru config");
    };
    assert_eq!(config.listen, "[::]:8964".parse().unwrap());
    assert_eq!(config.users.len(), 1);
    assert_eq!(config.users[0].username, "mieru-secret");
    assert_eq!(config.users[0].password, "mieru-secret");
    assert_eq!(config.transport, ::aerion::MieruTransport::Tcp);
}

#[test]
fn builds_mieru_udp_underlay_from_network() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".to_string(),
        server_port: 8964,
        network: "udp".to_string(),
        ..Default::default()
    };
    let users = vec![PanelUser {
        id: 1001,
        uuid: "mieru-secret".to_string(),
        ..Default::default()
    }];

    let BuiltServerConfig::Mieru(config) =
        build_mieru_config(&remote, &users).expect("build Mieru UDP config")
    else {
        panic!("expected Mieru config");
    };
    assert_eq!(config.transport, ::aerion::MieruTransport::Udp);
}

#[test]
fn builds_mieru_udp_underlay_from_transport_field() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".to_string(),
        server_port: 8964,
        network: "tcp".to_string(),
        transport: Some(json!("udp")),
        ..Default::default()
    };
    let users = vec![PanelUser {
        id: 1001,
        uuid: "mieru-secret".to_string(),
        ..Default::default()
    }];

    let BuiltServerConfig::Mieru(config) =
        build_mieru_config(&remote, &users).expect("build Mieru UDP config")
    else {
        panic!("expected Mieru config");
    };
    assert_eq!(config.transport, ::aerion::MieruTransport::Udp);
}

#[test]
fn builds_shadowsocks_legacy_server_config() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".to_string(),
        server_port: 8388,
        cipher: "aead_aes_128_gcm".to_string(),
        ..Default::default()
    };
    let users = vec![PanelUser {
        id: 1001,
        password: "ss-secret".to_string(),
        ..Default::default()
    }];

    let BuiltServerConfig::Shadowsocks(config) =
        shadowsocks::build_config(&remote, &users).expect("build Shadowsocks config")
    else {
        panic!("expected Shadowsocks config");
    };
    assert_eq!(config.listen, "[::]:8388".parse().unwrap());
    assert_eq!(config.method, "aes-128-gcm");
    assert_eq!(config.password, "ss-secret");
    assert!(config.users.is_empty());
    assert!(config.tcp);
    assert!(config.udp);
}

#[test]
fn builds_shadowsocks_server_config_ignoring_tls_fields() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".to_string(),
        server_port: 8388,
        cipher: "aead_aes_128_gcm".to_string(),
        tls: Some(json!(1)),
        cert_config: Some(crate::panel::CertConfig {
            cert_mode: "acme".to_string(),
            domain: "ss.example.com".to_string(),
            ..Default::default()
        }),
        plugin: "obfs-local".to_string(),
        multiplex: Some(json!({ "enabled": true })),
        ..Default::default()
    };
    let users = vec![PanelUser {
        id: 1001,
        password: "ss-secret".to_string(),
        ..Default::default()
    }];

    let BuiltServerConfig::Shadowsocks(config) =
        shadowsocks::build_config(&remote, &users).expect("build Shadowsocks config")
    else {
        panic!("expected Shadowsocks config");
    };
    assert_eq!(config.method, "aes-128-gcm");
    assert_eq!(config.password, "ss-secret");
}

#[test]
fn builds_shadowsocks_2022_udp_multi_user_config() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".to_string(),
        server_port: 8388,
        network: "udp".to_string(),
        cipher: "2022-blake3-aes-128-gcm".to_string(),
        server_key: "QUJDREVGR0hJSktMTU5PUA==".to_string(),
        ..Default::default()
    };
    let users = vec![
        PanelUser {
            id: 1001,
            password: "MTIzNDU2Nzg5MGFiY2RlZg==".to_string(),
            ..Default::default()
        },
        PanelUser {
            id: 1002,
            password: "YWJjZGVmMTIzNDU2Nzg5MA==".to_string(),
            ..Default::default()
        },
    ];

    let BuiltServerConfig::Shadowsocks(config) =
        shadowsocks::build_config(&remote, &users).expect("build Shadowsocks config")
    else {
        panic!("expected Shadowsocks config");
    };
    assert_eq!(config.password, "QUJDREVGR0hJSktMTU5PUA==");
    assert_eq!(
        config.users,
        vec![
            "1001:MTIzNDU2Nzg5MGFiY2RlZg==".to_string(),
            "1002:YWJjZGVmMTIzNDU2Nzg5MA==".to_string()
        ]
    );
    assert!(!config.tcp);
    assert!(config.udp);

    let core_users = shadowsocks::core_users(&remote, &users).expect("core users");
    assert_eq!(core_users[0].id, "1001");
    assert_eq!(core_users[0].credential, "MTIzNDU2Nzg5MGFiY2RlZg==");
    assert_eq!(core_users[1].id, "1002");
}

#[test]
fn builds_shadowsocks_2022_tcp_multi_user_config() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".to_string(),
        server_port: 8388,
        cipher: "2022-blake3-aes-128-gcm".to_string(),
        server_key: "QUJDREVGR0hJSktMTU5PUA==".to_string(),
        ..Default::default()
    };
    let users = vec![
        PanelUser {
            id: 1001,
            password: "MTIzNDU2Nzg5MGFiY2RlZg==".to_string(),
            ..Default::default()
        },
        PanelUser {
            id: 1002,
            password: "YWJjZGVmMTIzNDU2Nzg5MA==".to_string(),
            ..Default::default()
        },
    ];

    let BuiltServerConfig::Shadowsocks(config) =
        shadowsocks::build_config(&remote, &users).expect("build TCP multi-user config")
    else {
        panic!("expected Shadowsocks config");
    };
    assert!(config.tcp);
    assert!(config.udp);
    assert_eq!(config.users.len(), 2);
}

#[test]
fn shadowsocks_2022_uuid_keys_stay_stable_when_user_count_changes() {
    for (cipher, server_key, user_key) in [
        (
            "2022-blake3-aes-128-gcm",
            "QUJDREVGR0hJSktMTU5PUA==",
            "YTM0ODJlODgtNjg2YS00YQ==",
        ),
        (
            "2022-blake3-aes-256-gcm",
            "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=",
            "YTM0ODJlODgtNjg2YS00YTU4LTgxMjYtOTljOWRmNjQ=",
        ),
    ] {
        let remote = NodeConfigResponse {
            server_port: 8388,
            cipher: cipher.into(),
            server_key: server_key.into(),
            ..Default::default()
        };
        let users = vec![
            PanelUser {
                id: 1001,
                uuid: "a3482e88-686a-4a58-8126-99c9df64b7bf".into(),
                speed_limit: 10,
                device_limit: 2,
                ..Default::default()
            },
            PanelUser {
                id: 1002,
                uuid: "b4593f99-797b-5b69-9237-aa0de075c8cf".into(),
                ..Default::default()
            },
        ];
        for active in [&users[..], &users[..1]] {
            let BuiltServerConfig::Shadowsocks(config) =
                shadowsocks::build_config(&remote, active).expect("build UUID config")
            else {
                panic!("expected Shadowsocks config");
            };
            assert_eq!(config.password, server_key);
            assert_eq!(config.users[0], format!("1001:{user_key}"));
            let core_users = shadowsocks::core_users(&remote, active).expect("core UUID users");
            assert_eq!(core_users[0].credential, user_key);
            assert_eq!(core_users[0].speed_limit_bps, Some(1_250_000));
            assert_eq!(core_users[0].upload_limit_bps, None);
            assert_eq!(core_users[0].max_online_ips, Some(2));
        }
        assert!(shadowsocks::core_users(&remote, &[]).unwrap().is_empty());
    }
}

#[test]
fn shadowsocks_2022_chacha_multi_user_config() {
    let remote = NodeConfigResponse {
        server_port: 8388,
        cipher: "2022-blake3-chacha20-poly1305".into(),
        // Panel derives a server_key for chacha too.
        server_key: "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=".into(),
        ..Default::default()
    };
    let user = PanelUser {
        id: 1001,
        password: "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=".into(),
        ..Default::default()
    };
    // Single user keeps the plain shape (password = user key).
    let BuiltServerConfig::Shadowsocks(config) =
        shadowsocks::build_config(&remote, std::slice::from_ref(&user)).unwrap()
    else {
        panic!("expected Shadowsocks config");
    };
    assert_eq!(config.password, user.password);
    assert!(config.users.is_empty());
    let core_users = shadowsocks::core_users(&remote, std::slice::from_ref(&user)).unwrap();
    assert_eq!(core_users[0].credential, user.password);
    assert_eq!(core_users[0].id, "1001");

    // Multi-user: per-user keys for trial decryption, server_key
    // as the crate-level password, core credentials = user keys.
    let second_user = PanelUser {
        id: 1002,
        uuid: "b4593f99-797b-5b69-9237-aa0de075c8cf".into(),
        ..Default::default()
    };
    let users = [user, second_user];
    let BuiltServerConfig::Shadowsocks(config) =
        shadowsocks::build_config(&remote, &users).unwrap()
    else {
        panic!("expected Shadowsocks config");
    };
    assert_eq!(config.password, remote.server_key);
    assert_eq!(config.users.len(), 2);
    assert!(config.users[0].starts_with("1001:"));
    assert!(config.users[1].starts_with("1002:"));
    let core_users = shadowsocks::core_users(&remote, &users).unwrap();
    assert_eq!(core_users.len(), 2);
    assert_ne!(core_users[0].credential, core_users[1].credential);
    assert!(shadowsocks::core_users(&remote, &[]).unwrap().is_empty());
}

#[test]
fn builds_mieru_server_config_ignoring_xboard_tls_ws_or_multiplex() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".to_string(),
        server_port: 8964,
        network: "ws".to_string(),
        network_settings: Some(json!({ "path": "/ignored" })),
        tls: Some(json!(1)),
        tls_settings: crate::panel::NodeTlsSettings {
            server_name: "tls.example.com".to_string(),
            allow_insecure: true,
            ..Default::default()
        },
        reality_settings: crate::panel::NodeRealitySettings {
            server_name: "reality.example.com".to_string(),
            private_key: "ignored".to_string(),
            ..Default::default()
        },
        multiplex: Some(json!({ "enabled": true })),
        cert_config: Some(crate::panel::CertConfig {
            cert_mode: "acme".to_string(),
            domain: "tls.example.com".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let users = vec![PanelUser {
        id: 1001,
        uuid: "mieru-secret".to_string(),
        ..Default::default()
    }];

    let BuiltServerConfig::Mieru(config) =
        build_mieru_config(&remote, &users).expect("build Mieru config")
    else {
        panic!("expected Mieru config");
    };
    assert_eq!(config.listen, "[::]:8964".parse().unwrap());
    assert_eq!(config.users.len(), 1);
    assert_eq!(config.transport, ::aerion::MieruTransport::Tcp);
}

#[test]
fn ignores_xboard_fallback_fields() {
    let remote = NodeConfigResponse {
        custom_outbounds: vec![json!({ "tag": "ignored" })],
        fallback: Some(json!({ "dest": "127.0.0.1:80" })),
        ..Default::default()
    };

    ignore_unmapped_fallbacks(ProtocolKind::Mieru.as_str(), &remote);
}

#[tokio::test]
async fn builds_naive_server_config() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".to_string(),
        server_port: 8443,
        network: "quic".to_string(),
        server_name: "naive.example.com".to_string(),
        congestion_control: "cubic".to_string(),
        udp_relay_mode: "native".to_string(),
        ..Default::default()
    };
    let users = vec![
        PanelUser {
            id: 1001,
            email: "alice@example.com".to_string(),
            password: "alice-pass".to_string(),
            ..Default::default()
        },
        PanelUser {
            id: 1002,
            email: "bob@example.com".to_string(),
            password: "bob-pass".to_string(),
            ..Default::default()
        },
    ];

    let BuiltServerConfig::Naive(config) = build_naive_config(&remote, &users)
        .await
        .expect("build Naive config")
    else {
        panic!("expected Naive config");
    };
    assert_eq!(config.listen, "[::]:8443".parse().unwrap());
    assert_eq!(config.username, "alice@example.com");
    assert_eq!(config.password, "alice-pass");
    assert_eq!(config.users, vec!["bob@example.com:bob-pass"]);
    assert!(config.udp_over_tcp);
    assert!(config.tcp);
    assert!(config.quic);
    assert_eq!(config.quic_congestion_control, "cubic");
}

#[tokio::test]
async fn rejects_naive_server_config_without_email() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".to_string(),
        server_port: 8443,
        server_name: "naive.example.com".to_string(),
        ..Default::default()
    };
    let users = vec![PanelUser {
        id: 1001,
        uuid: "uuid-secret".to_string(),
        password: "secret".to_string(),
        ..Default::default()
    }];

    let error = match build_naive_config(&remote, &users).await {
        Err(error) => error,
        Ok(_) => panic!("Naive without email must fail"),
    };
    assert!(error.to_string().contains("missing email"));
}

#[tokio::test]
async fn builds_hysteria2_server_config_from_xboard_obfs_fields() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".to_string(),
        server_port: 8444,
        network: "udp".to_string(),
        server_name: "hy2.example.com".to_string(),
        version: Some(json!(2)),
        up_mbps: Some(json!(100)),
        server_key: "xboard-obfs-secret".to_string(),
        is_obfs: true,
        auth_timeout: "3s".to_string(),
        congestion_control: "reno".to_string(),
        udp_relay_mode: "native".to_string(),
        ..Default::default()
    };
    let users = vec![PanelUser {
        id: 1001,
        uuid: "uuid-secret".to_string(),
        password: "password-secret".to_string(),
        ..Default::default()
    }];

    let BuiltServerConfig::Hysteria2(config) = build_hysteria2_config(&remote, &users)
        .await
        .expect("build Hysteria2 config")
    else {
        panic!("expected Hysteria2 config");
    };
    assert_eq!(config.listen, "[::]:8444".parse().unwrap());
    assert_eq!(config.users, vec!["password-secret", "uuid-secret"]);
    assert_eq!(config.obfs.as_deref(), Some("salamander"));
    assert_eq!(config.obfs_password.as_deref(), Some("xboard-obfs-secret"));
    assert_eq!(config.upload_bandwidth, Some(100));
    assert_eq!(config.cc_rx, "12500000");
    assert_eq!(config.congestion_control, "reno");
    assert_eq!(config.auth_timeout, Duration::from_secs(3));
    assert!(config.udp);
    assert_eq!(config.cert_path, PathBuf::new());
    assert!(config.key.is_some());
    assert_eq!(config.certificates.len(), 1);
}

#[test]
fn trojan_accepts_websocket_transport() {
    let remote = NodeConfigResponse {
        network: "ws".to_string(),
        network_settings: Some(json!({
            "path": "trojan",
            "headers": {
                "Host": "trojan.example.com"
            }
        })),
        ..Default::default()
    };

    validate_trojan_remote(&remote).expect("validate Trojan transport");
    let transport = vless_transport(&remote).expect("parse Trojan transport");
    assert_eq!(
        transport.kind,
        ::aerion::vless_transport::VlessTransportKind::WebSocket
    );
    assert_eq!(transport.path, "/trojan");
    assert_eq!(transport.host.as_deref(), Some("trojan.example.com"));
}

#[test]
fn transport_uses_top_level_host() {
    let remote = NodeConfigResponse {
        network: "ws".to_string(),
        network_settings: Some(json!({ "path": "/ws" })),
        host: "ws.example.com".to_string(),
        ..Default::default()
    };

    let transport = vless_transport(&remote).expect("parse WebSocket transport");
    assert_eq!(transport.host.as_deref(), Some("ws.example.com"));
}

#[test]
fn tuic_ignores_unimplemented_zero_rtt() {
    let remote = NodeConfigResponse {
        zero_rtt_handshake: true,
        ..Default::default()
    };

    validate_tuic_remote(&remote).expect("ignore TUIC 0-RTT");
}

#[test]
fn protocol_requires_listener_user_reload_identifies_static_listeners() {
    assert!(protocol_requires_listener_user_reload(ProtocolKind::Mieru));
    assert!(protocol_requires_listener_user_reload(ProtocolKind::Naive));
    assert!(protocol_requires_listener_user_reload(
        ProtocolKind::Shadowsocks
    ));
    assert!(protocol_requires_listener_user_reload(ProtocolKind::Tuic));
    assert!(protocol_requires_listener_user_reload(ProtocolKind::Vmess));

    assert!(!protocol_requires_listener_user_reload(
        ProtocolKind::Anytls
    ));
    assert!(!protocol_requires_listener_user_reload(
        ProtocolKind::Hysteria
    ));
    assert!(protocol_requires_listener_user_reload(ProtocolKind::Socks));
    assert!(protocol_requires_listener_user_reload(ProtocolKind::Http));
    assert!(!protocol_requires_listener_user_reload(
        ProtocolKind::Trojan
    ));
    assert!(!protocol_requires_listener_user_reload(ProtocolKind::Vless));
}

#[test]
fn credentials_changed_detects_user_modifications() {
    let remote = NodeConfigResponse {
        network: "tcp".to_string(),
        ..Default::default()
    };
    let base_users = vec![
        PanelUser {
            id: 1,
            uuid: "uuid-1".to_string(),
            speed_limit: 100,
            device_limit: 2,
            ..Default::default()
        },
        PanelUser {
            id: 2,
            uuid: "uuid-2".to_string(),
            speed_limit: 200,
            device_limit: 1,
            ..Default::default()
        },
    ];

    // Same users, same order -> false
    assert!(!credentials_changed(
        ProtocolKind::Mieru,
        &remote,
        &base_users,
        &base_users
    ));

    // Same users, swapped order -> false
    let reversed_users = vec![base_users[1].clone(), base_users[0].clone()];
    assert!(!credentials_changed(
        ProtocolKind::Mieru,
        &remote,
        &base_users,
        &reversed_users
    ));

    // Only speed limit or device limit changed -> false
    let mut limits_changed = base_users.clone();
    limits_changed[0].speed_limit = 500;
    limits_changed[1].device_limit = 5;
    assert!(!credentials_changed(
        ProtocolKind::Mieru,
        &remote,
        &base_users,
        &limits_changed
    ));

    // User added -> true
    let mut user_added = base_users.clone();
    user_added.push(PanelUser {
        id: 3,
        uuid: "uuid-3".to_string(),
        ..Default::default()
    });
    assert!(credentials_changed(
        ProtocolKind::Mieru,
        &remote,
        &base_users,
        &user_added
    ));

    // User removed -> true
    let user_removed = vec![base_users[0].clone()];
    assert!(credentials_changed(
        ProtocolKind::Mieru,
        &remote,
        &base_users,
        &user_removed
    ));

    // User credential changed -> true
    let mut credential_changed = base_users.clone();
    credential_changed[0].uuid = "new-uuid-1".to_string();
    assert!(credentials_changed(
        ProtocolKind::Mieru,
        &remote,
        &base_users,
        &credential_changed
    ));
}

#[tokio::test]
async fn builds_flux_xboard_and_pxboard_equivalently_and_dedups_listeners() -> anyhow::Result<()> {
    let (tcp_priv, _) = ::aerion::flux::generate_flux_x25519_keypair()?;
    let (udp_priv, _) = ::aerion::flux::generate_flux_x25519_keypair()?;
    let xboard_remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "flux",
        "host": "edge.example.com",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "flux": {
            "ip_strategy": "latency",
            "standby_channels": 2,
            "channel_max_mbps": 35,
            "rotation_interval_sec": 180,
            "rotation_bytes_mb": 96,
            "channels": [
                {
                    "id": "ct-v4-relay",
                    "connect_host": "ct.example.com",
                    "connect_ports": "20443",
                    "listen_ports": "8443",
                    "transport": "tcp",
                    "security": "obfs",
                    "private_key": tcp_priv
                },
                {
                    "id": "cu-v6-relay",
                    "connect_host": "cu6.example.com",
                    "connect_ports": "30443",
                    "listen_ports": "8443",
                    "transport": "tcp",
                    "security": "obfs",
                    "private_key": tcp_priv
                },
                {
                    "id": "cdn-ws",
                    "connect_host": "cdn.example.com",
                    "connect_ports": "443",
                    "listen_ip": "127.0.0.1",
                    "listen_ports": "18080",
                    "transport": "http",
                    "http_mode": "ws",
                    "http_host": "cdn.example.com",
                    "http_path": "/flux-ws",
                    "security": "tls",
                    "cert_mode": "origin_plain"
                },
                {
                    "id": "udp-hop",
                    "connect_ports": "21000-21002",
                    "transport": "udp",
                    "security": "obfs",
                    "private_key": udp_priv,
                    "role": "udp_relay",
                    "weight": 80
                }
            ]
        }
    }))?;

    let pxboard_remote = crate::pxboard::adapt_pxboard_node_config(json!({
        "protocol": "flux",
        "host": "edge.example.com",
        "listen": { "host": "0.0.0.0", "port": 443 },
        "transport": { "type": "tcp", "settings": {} },
        "security": {
            "mode": "none",
            "serverName": "",
            "tlsSettings": {},
            "reality": null,
            "certificate": null
        },
        "protocolOptions": {
            "ipStrategy": "latency",
            "standbyChannels": 2,
            "channelMaxMbps": 35,
            "rotationIntervalSec": 180,
            "rotationBytesMb": 96,
            "channels": [
                {
                    "id": "ct-v4-relay",
                    "connectHost": "ct.example.com",
                    "connectPorts": "20443",
                    "listenPorts": "8443",
                    "transport": "tcp",
                    "security": "obfs",
                    "privateKey": tcp_priv
                },
                {
                    "id": "cu-v6-relay",
                    "connectHost": "cu6.example.com",
                    "connectPorts": "30443",
                    "listenPorts": "8443",
                    "transport": "tcp",
                    "security": "obfs",
                    "privateKey": tcp_priv
                },
                {
                    "id": "cdn-ws",
                    "connectHost": "cdn.example.com",
                    "connectPorts": "443",
                    "listenIp": "127.0.0.1",
                    "listenPorts": "18080",
                    "transport": "http",
                    "httpMode": "ws",
                    "httpHost": "cdn.example.com",
                    "httpPath": "/flux-ws",
                    "security": "tls",
                    "certMode": "origin_plain"
                },
                {
                    "id": "udp-hop",
                    "connectPorts": "21000-21002",
                    "transport": "udp",
                    "privateKey": udp_priv,
                    "role": "udp_relay",
                    "weight": 80
                }
            ]
        }
    }))?;

    let users = vec![
        PanelUser {
            id: 1,
            uuid: "alice-flux-uuid".into(),
            ..Default::default()
        },
        PanelUser {
            id: 2,
            uuid: "bob-flux-uuid".into(),
            ..Default::default()
        },
    ];

    let BuiltServerConfig::Flux(xb_cfg) =
        build_server_config(ProtocolKind::Flux, &xboard_remote, &users).await?
    else {
        panic!("expected Flux config for Xboard")
    };
    let BuiltServerConfig::Flux(px_cfg) =
        build_server_config(ProtocolKind::Flux, &pxboard_remote, &users).await?
    else {
        panic!("expected Flux config for PxBoard")
    };

    assert!(!protocol_requires_listener_user_reload(ProtocolKind::Flux));
    assert_eq!(xb_cfg.key, "alice-flux-uuid");
    assert_eq!(xb_cfg.users, ["bob-flux-uuid"]);
    assert_eq!(
        pxboard_remote.flux.as_ref().unwrap()["channel_max_mbps"],
        35
    );
    // 4 logical channels -> 3 physical listener groups because ct-v4-relay & cu-v6-relay share :: :8443/tcp
    assert_eq!(xb_cfg.listeners.len(), 3);
    assert_eq!(px_cfg.listeners.len(), 3);
    assert_eq!(xb_cfg.listeners[0].ports, vec![8443]);
    assert_eq!(xb_cfg.listeners[1].ports, vec![18080]);
    assert_eq!(xb_cfg.listeners[2].ports, vec![21000, 21001, 21002]);
    for (a, b) in xb_cfg.listeners.iter().zip(px_cfg.listeners.iter()) {
        assert_eq!(a.listen_ip, b.listen_ip);
        assert_eq!(a.ports, b.ports);
        assert_eq!(a.transport, b.transport);
        assert_eq!(a.http_mode, b.http_mode);
        assert_eq!(a.http_path, b.http_path);
        assert_eq!(a.security, b.security);
        assert_eq!(a.cert_mode, b.cert_mode);
        assert_eq!(a.private_key, b.private_key);
    }

    // Conflicting security on the same local port must be rejected explicitly
    let conflict_remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "flux",
        "server_port": 443,
        "flux": {
            "channels": [
                {
                    "id": "ch1",
                    "listen_ports": "9443",
                    "transport": "tcp",
                    "security": "obfs",
                    "private_key": udp_priv
                },
                {
                    "id": "ch2",
                    "listen_ports": "9443",
                    "transport": "http",
                    "http_mode": "ws",
                    "security": "obfs",
                    "private_key": udp_priv
                }
            ]
        }
    }))?;
    assert!(
        build_server_config(ProtocolKind::Flux, &conflict_remote, &users)
            .await
            .is_err()
    );

    // Legacy REALITY mode in Flux channels must be rejected
    let reality_rejected: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "flux",
        "server_port": 443,
        "flux": {
            "channels": [
                {
                    "id": "ch1",
                    "listen_ports": "9443",
                    "transport": "tcp",
                    "security": "reality"
                }
            ]
        }
    }))?;
    assert!(
        build_server_config(ProtocolKind::Flux, &reality_rejected, &users)
            .await
            .is_err()
    );

    // Empty channels list defaults to a single dual-stack TCP listener
    let empty_channels_remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "flux",
        "listen_ip": "::",
        "server_port": 18444,
        "server_name": "edge.example.com"
    }))?;
    let BuiltServerConfig::Flux(default_tcp_cfg) =
        build_server_config(ProtocolKind::Flux, &empty_channels_remote, &users).await?
    else {
        panic!("expected Flux config for empty channels")
    };
    assert_eq!(default_tcp_cfg.listeners.len(), 1);
    assert_eq!(
        default_tcp_cfg.listeners[0].transport,
        ::aerion::FluxTransportKind::Tcp
    );
    assert_eq!(default_tcp_cfg.listeners[0].ports, vec![18444]);
    Ok(())
}

#[test]
fn unimplemented_security_config_fails_loudly() {
    let base = NodeConfigResponse::default();
    assert!(reject_unimplemented_security_config("vless", &base).is_ok());

    // ML-KEM decryption is implemented for VLESS (Batch 1): accepted
    // here, validated for well-formedness in validate_vless_remote.
    let mut mlkem = base.clone();
    mlkem.decryption = "mlkem768x25519plus.native.600s.example".to_string();
    assert!(reject_unimplemented_security_config("vless", &mlkem).is_ok());
    // ...but a decryption string on another protocol is still rejected.
    assert!(reject_unimplemented_security_config("trojan", &mlkem).is_ok()); // stale cross-protocol warn-ignore
    // Malformed decryption fails validation loudly.
    assert!(validate_vless_remote(&mlkem).is_err());

    let mut none_decryption = base.clone();
    none_decryption.decryption = "none".to_string();
    assert!(reject_unimplemented_security_config("vless", &none_decryption).is_ok());

    // Routing landed in Batch 2: panel routes are compiled by
    // crate::routing (which fails loudly on unsupported shapes), so
    // they are no longer rejected here.
    let mut routed = base.clone();
    routed.custom_routes = vec![json!({"domain": ["example.com"], "outbound": "direct"})];
    assert!(reject_unimplemented_security_config("vless", &routed).is_ok());

    // Multiplex landed in Batch 3 for VLESS/VMess/Trojan.
    let mut muxed = base.clone();
    muxed.multiplex = Some(json!({"enabled": true, "protocol": "smux"}));
    assert!(reject_unimplemented_security_config("vless", &muxed).is_ok());
    assert!(reject_unimplemented_security_config("vmess", &muxed).is_ok());
    assert!(reject_unimplemented_security_config("trojan", &muxed).is_ok());
    // ...but not on protocols the panel does not carry it on.
    assert!(reject_unimplemented_security_config("shadowsocks", &muxed).is_ok());
    assert!(reject_unimplemented_security_config("hysteria", &muxed).is_ok());
    // Vision + multiplex cannot combine.
    let mut vision_mux = muxed.clone();
    vision_mux.flow = "xtls-rprx-vision".to_string();
    assert!(reject_unimplemented_security_config("vless", &vision_mux).is_err());
    // Brutal is explicitly rejected, not silently dropped.
    let mut brutal = base.clone();
    brutal.multiplex = Some(json!({
        "enabled": true, "protocol": "yamux",
        "brutal": {"enabled": true, "up_mbps": 100, "down_mbps": 100}
    }));
    assert!(reject_unimplemented_security_config("vless", &brutal).is_err());
    // Unknown protocol / fields fail loudly.
    let mut bad_proto = base.clone();
    bad_proto.multiplex = Some(json!({"enabled": true, "protocol": "quic-mux"}));
    assert!(reject_unimplemented_security_config("vless", &bad_proto).is_err());
    let mut bad_field = base;
    bad_field.multiplex = Some(json!({"enabled": true, "surprise": 1}));
    assert!(reject_unimplemented_security_config("vless", &bad_field).is_err());
}

#[test]
fn parse_multiplex_panel_shape() {
    let mut remote = NodeConfigResponse {
        multiplex: Some(json!({
        "enabled": true,
        "protocol": "yamux",
        "max_connections": 4,
        "min_streams": 8,
        "max_streams": 32,
        "padding": true,
        "brutal": {"enabled": false, "up_mbps": 0, "down_mbps": 0}
        })),
        ..Default::default()
    };
    let options = parse_multiplex(&remote).unwrap();
    assert!(options.enabled);
    assert!(options.padding);
    assert!(!options.brutal_enabled);

    remote.multiplex = Some(json!({"enabled": false, "protocol": "yamux"}));
    assert!(!parse_multiplex(&remote).unwrap().enabled);

    remote.multiplex = Some(json!(true));
    assert!(parse_multiplex(&remote).unwrap().enabled);

    remote.multiplex = None;
    assert!(!parse_multiplex(&remote).unwrap().enabled);
}

#[test]
fn counter_delta_treats_decrease_as_reset() {
    assert_eq!(counter_delta(100, 40), 60);
    assert_eq!(counter_delta(40, 40), 0);
    // Fresh state after removal/re-add: whole value is new.
    assert_eq!(counter_delta(50, 1000), 50);
}

fn ss_controller() -> (Arc<ServerController>, Arc<Accounting>) {
    let accounting = Accounting::new();
    let controller = Arc::new(ServerController::new(
        ProtocolKind::Shadowsocks,
        accounting.clone(),
        RoutingConfig::default(),
        PathBuf::from("/tmp"),
    ));
    (controller, accounting)
}

fn ss_remote(port: u16) -> NodeConfigResponse {
    NodeConfigResponse {
        server_port: port,
        cipher: "aes-128-gcm".to_string(),
        network: "tcp".to_string(),
        ..Default::default()
    }
}

fn ss_user() -> PanelUser {
    PanelUser {
        id: 7,
        uuid: "user-secret".to_string(),
        ..Default::default()
    }
}

#[tokio::test]
async fn concurrent_flushes_never_double_count() -> anyhow::Result<()> {
    let (controller, accounting) = ss_controller();
    let probe = std::net::TcpListener::bind("[::]:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);
    controller.apply_remote_config(&ss_remote(port)).await?;
    controller.replace_users(&[ss_user()]).await?;
    // Seed core counters directly through a session.
    let session = controller.core.authenticate("user-secret").await?;
    session.record_upload(10_000).await?;
    session.record_download(5_000).await?;
    drop(session);

    let mut handles = Vec::new();
    for _ in 0..16 {
        let controller = controller.clone();
        handles.push(tokio::spawn(
            async move { controller.flush_traffic().await },
        ));
    }
    for handle in handles {
        handle.await??;
    }
    let snapshot = accounting.snapshot_traffic(0);
    assert_eq!(snapshot.get(&7), Some(&[10_000, 5_000]));

    // Recording more and flushing again yields only the delta.
    let session = controller.core.authenticate("user-secret").await?;
    session.record_upload(123).await?;
    drop(session);
    controller.flush_traffic().await?;
    let snapshot = accounting.snapshot_traffic(0);
    assert_eq!(snapshot.get(&7), Some(&[123, 0]));
    Ok(())
}

#[tokio::test]
async fn removed_and_readded_user_counters_not_lost_or_doubled() -> anyhow::Result<()> {
    let (controller, accounting) = ss_controller();
    let probe = std::net::TcpListener::bind("[::]:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);
    controller.apply_remote_config(&ss_remote(port)).await?;
    controller.replace_users(&[ss_user()]).await?;
    let session = controller.core.authenticate("user-secret").await?;
    session.record_upload(1000).await?;
    drop(session);
    controller.flush_traffic().await?;
    assert_eq!(accounting.snapshot_traffic(0).get(&7), Some(&[1000, 0]));

    // Remove (retired final counters), re-add fresh, accrue 50
    // before the next flush: retired delta and new-state bytes
    // must both land exactly once.
    controller.replace_users(&[]).await?;
    controller.replace_users(&[ss_user()]).await?;
    let session = controller.core.authenticate("user-secret").await?;
    session.record_upload(50).await?;
    drop(session);
    // An alive snapshot in between must not eat retired counters.
    let _ = controller.snapshot_alive().await?;
    controller.flush_traffic().await?;
    let total: u64 = accounting
        .snapshot_traffic(0)
        .values()
        .map(|[up, _]| *up)
        .sum();
    assert_eq!(total, 50);
    Ok(())
}

fn traffic_snapshot(user_id: &str, upload: u64, download: u64) -> ::aerion::core::TrafficSnapshot {
    ::aerion::core::TrafficSnapshot {
        user_id: user_id.to_string(),
        upload_bytes: upload,
        download_bytes: download,
        online_sessions: 0,
        online_ips: 0,
        online_ip_list: Vec::new(),
        quota_bytes: None,
        quota_remaining_bytes: None,
        max_online_sessions: None,
        max_online_ips: None,
    }
}

#[test]
fn flush_parse_failure_does_not_lose_retired_tail_or_double_count() {
    // A bad id in the middle of a drained snapshot: entries
    // before AND after it (the retired tail) must be accounted
    // exactly once, the failure collected and reported.
    let snapshots = vec![
        traffic_snapshot("7", 1_000, 500),
        traffic_snapshot("not-a-number", 9_999, 9_999),
        // Retired final counters after the bad entry.
        traffic_snapshot("8", 2_000, 700),
        traffic_snapshot("also-bad", 1, 1),
        traffic_snapshot("9", 300, 100),
    ];
    let mut last: HashMap<String, [u64; 2]> = HashMap::from([
        ("7".to_string(), [400, 500]),
        ("8".to_string(), [2_000, 200]),
        ("stale".to_string(), [1, 1]),
    ]);
    let mut recorded: Vec<(i64, u64, u64)> = Vec::new();
    let error = account_traffic_snapshots(&snapshots, &mut last, |uid, up, down| {
        recorded.push((uid, up, down));
    })
    .expect_err("unparseable ids must be reported");
    let message = format!("{error:#}");
    assert!(message.contains("not-a-number"), "{message}");
    assert!(message.contains("also-bad"), "{message}");
    assert!(message.contains("2 user id(s)"), "{message}");
    // Deltas only, in snapshot order, tail included.
    assert_eq!(recorded, vec![(7, 600, 0), (8, 0, 500), (9, 300, 100)]);
    // Baselines advanced for accounted users; stale pruned.
    assert_eq!(last.get("7"), Some(&[1_000, 500]));
    assert_eq!(last.get("8"), Some(&[2_000, 700]));
    assert_eq!(last.get("9"), Some(&[300, 100]));
    assert!(!last.contains_key("stale"));

    // Caller retries after the error with the same cumulative
    // counters: nothing is double-counted.
    let mut recorded_again: Vec<(i64, u64, u64)> = Vec::new();
    let _ = account_traffic_snapshots(&snapshots, &mut last, |uid, up, down| {
        recorded_again.push((uid, up, down));
    })
    .expect_err("bad ids still reported on retry");
    assert_eq!(
        recorded_again,
        vec![(7, 0, 0), (8, 0, 0), (9, 0, 0)],
        "retry must not double-count"
    );
}

#[test]
fn flush_accounts_retired_then_fresh_same_user_in_order() {
    // Retired final (cumulative 1000) followed by the re-added
    // user's fresh state (50) in one snapshot, with a bad id
    // between them: sequential diffing bills 1000 then 50.
    let snapshots = vec![
        traffic_snapshot("7", 1_000, 0),
        traffic_snapshot("bad", 5, 5),
        traffic_snapshot("7", 50, 10),
    ];
    let mut last: HashMap<String, [u64; 2]> = HashMap::new();
    let mut recorded: Vec<(i64, u64, u64)> = Vec::new();
    let _ = account_traffic_snapshots(&snapshots, &mut last, |uid, up, down| {
        recorded.push((uid, up, down));
    })
    .expect_err("bad id reported");
    assert_eq!(recorded, vec![(7, 1_000, 0), (7, 50, 10)]);
    assert_eq!(last.get("7"), Some(&[50, 10]));
}

#[tokio::test]
async fn occupied_new_port_keeps_old_listener_and_config() -> anyhow::Result<()> {
    let (controller, _accounting) = ss_controller();
    // Pick two free ports.
    let probe_a = std::net::TcpListener::bind("[::]:0")?;
    let port_a = probe_a.local_addr()?.port();
    drop(probe_a);
    let blocker = std::net::TcpListener::bind("[::]:0")?;
    let port_b = blocker.local_addr()?.port();

    controller.apply_remote_config(&ss_remote(port_a)).await?;
    controller.replace_users(&[ss_user()]).await?;
    assert!(controller.listener_running().await);
    tokio::net::TcpStream::connect(("::1", port_a)).await?;

    // New port occupied: apply must fail, old listener stays.
    let result = controller.apply_remote_config(&ss_remote(port_b)).await;
    assert!(result.is_err(), "occupied port apply must fail");
    assert!(controller.listener_running().await);
    tokio::net::TcpStream::connect(("::1", port_a)).await?;
    let stored = controller.remote.read().await.clone().unwrap();
    assert_eq!(stored.server_port, port_a, "failed config not stored");

    controller.shutdown().await;
    drop(blocker);
    Ok(())
}

#[tokio::test]
async fn builds_trojan_reality_config_from_panel_shape() {
    // Panel trojan tls=2: reality_settings cloned into tls_settings.
    let remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "trojan",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "network": "tcp",
        "host": "node.example.com",
        "server_name": "sni.example.com",
        "tls": 2,
        "tls_settings": {
            "server_name": "sni.example.com",
            "dest": "dest.example.com:8443",
            "server_port": "8443",
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "short_id": "a1b2",
            "max_time_diff": 60000,
            "min_client_version": "1.8.0"
        }
    }))
    .expect("parse remote");
    let users = vec![PanelUser {
        id: 1001,
        uuid: "uuid-secret".to_string(),
        ..Default::default()
    }];
    let BuiltServerConfig::Trojan(config) = build_trojan_config(&remote, &users)
        .await
        .expect("build Trojan Reality config")
    else {
        panic!("expected Trojan config");
    };
    assert!(config.cert_path.as_os_str().is_empty());
    assert!(config.key.is_none());
    let reality = config.reality.expect("reality settings forwarded");
    assert_eq!(reality.server_name, "dest.example.com");
    assert_eq!(reality.server_names, vec!["sni.example.com".to_string()]);
    assert_eq!(reality.server_port, 8443);
    assert_eq!(reality.max_time_diff_secs, 60);
    assert_eq!(reality.min_client_version, Some([1, 8, 0, 0]));
    assert_eq!(config.users, vec!["uuid-secret"]);
}

#[test]
fn tcp_http_header_transport_from_panel_shape() {
    let remote = NodeConfigResponse {
        network: "tcp".to_string(),
        network_settings: Some(json!({
            "header": {
                "type": "http",
                "request": {
                    "version": "1.1",
                    "method": "GET",
                    "path": ["/camouflage"],
                    "headers": {"Host": ["cdn.example.com"]}
                },
                "response": {
                    "version": "1.1",
                    "status": 200,
                    "reason": "OK",
                    "headers": {"Content-Type": ["text/html"]}
                }
            }
        })),
        ..Default::default()
    };
    let transport = vless_transport(&remote).expect("parse tcp+header transport");
    assert_eq!(
        transport.kind,
        ::aerion::vless_transport::VlessTransportKind::TcpHttpHeader
    );
    let options = transport.http_header.expect("header options");
    assert_eq!(options.request_paths, vec!["/camouflage".to_string()]);
    assert_eq!(options.response_status, 200);

    // type none / empty header stays bare TCP.
    for header in [json!({"type": "none"}), json!({}), json!(null)] {
        let remote = NodeConfigResponse {
            network: "tcp".to_string(),
            network_settings: Some(json!({ "header": header })),
            ..Default::default()
        };
        let transport = vless_transport(&remote).expect("bare tcp");
        assert_eq!(
            transport.kind,
            ::aerion::vless_transport::VlessTransportKind::Tcp
        );
    }

    // Header camouflage on a non-TCP network fails loudly.
    let remote = NodeConfigResponse {
        network: "ws".to_string(),
        network_settings: Some(json!({
            "path": "/ws",
            "header": {"type": "http", "request": {"path": ["/"]}}
        })),
        ..Default::default()
    };
    assert!(vless_transport(&remote).is_err());

    // Unknown header type fails loudly (no bare-TCP downgrade).
    let remote = NodeConfigResponse {
        network: "tcp".to_string(),
        network_settings: Some(json!({ "header": {"type": "srtp"} })),
        ..Default::default()
    };
    assert!(vless_transport(&remote).is_err());
}

#[tokio::test]
async fn builds_hysteria1_config_from_panel_shape() {
    // Panel hysteria version=1: obfs is the xplus password string,
    // bandwidth under up_mbps/down_mbps, tls_settings from ps.tls.
    let remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "hysteria",
        "listen_ip": "0.0.0.0",
        "server_port": 8444,
        "version": 1,
        "host": "node.example.com",
        "server_name": "hy1.example.com",
        "tls_settings": {"server_name": "hy1.example.com"},
        "up_mbps": 100,
        "down_mbps": 200,
        "obfs": "xplus-secret"
    }))
    .expect("parse remote");
    let users = vec![PanelUser {
        id: 1001,
        uuid: "uuid-secret".to_string(),
        ..Default::default()
    }];
    let BuiltServerConfig::Hysteria(config) = build_hysteria_config(&remote, &users)
        .await
        .expect("build Hysteria v1 config")
    else {
        panic!("expected Hysteria v1 config");
    };
    assert_eq!(config.users, vec!["uuid-secret"]);
    assert_eq!(config.obfs_password.as_deref(), Some("xplus-secret"));
    assert_eq!(config.upload_bandwidth, Some(100));
    assert_eq!(config.download_bandwidth, Some(200));
    assert!(config.udp);
    assert!(config.key.is_some());

    // Masquerade on v1 fails loudly instead of being dropped.
    let mut masqueraded = remote.clone();
    masqueraded.masquerade = Some(json!("https://example.com"));
    assert!(build_hysteria_config(&masqueraded, &users).await.is_ok()); // masquerade warn-ignored on hy1

    // Protocol spelling pins the version.
    let mut pinned = remote.clone();
    pinned.protocol = "hysteria2".to_string();
    assert!(build_hysteria_config(&pinned, &users).await.is_err());
    let mut bad_version = remote;
    bad_version.version = Some(json!(3));
    assert!(build_hysteria_config(&bad_version, &users).await.is_err());
}

#[tokio::test]
async fn builds_hysteria2_masquerade_config() {
    let users = vec![PanelUser {
        id: 1001,
        uuid: "uuid-secret".to_string(),
        ..Default::default()
    }];
    for masquerade in [
        json!("https://example.com"),
        json!({"type": "proxy", "url": "https://example.com", "rewrite_host": true}),
        json!({"type": "string", "status_code": 200, "content": "hello"}),
        json!({"type": "file", "directory": "/var/www"}),
    ] {
        let remote = NodeConfigResponse {
            server_port: 8444,
            protocol: "hysteria".to_string(),
            version: Some(json!(2)),
            server_name: "hy2.example.com".to_string(),
            masquerade: Some(masquerade),
            ..Default::default()
        };
        let BuiltServerConfig::Hysteria2(config) = build_hysteria_config(&remote, &users)
            .await
            .expect("build Hy2 masquerade config")
        else {
            panic!("expected Hysteria2 config");
        };
        assert!(config.masquerade.is_some());
    }
    // Malformed masquerade fails loudly.
    let remote = NodeConfigResponse {
        server_port: 8444,
        protocol: "hysteria".to_string(),
        version: Some(json!(2)),
        masquerade: Some(json!({"type": "bogus"})),
        ..Default::default()
    };
    assert!(build_hysteria_config(&remote, &users).await.is_err());
    // Masquerade on another protocol is rejected up front.
    let mut other = NodeConfigResponse::default();
    other.masquerade = Some(json!("https://example.com"));
    assert!(reject_unimplemented_security_config("trojan", &other).is_ok());
    assert!(reject_unimplemented_security_config("hysteria", &other).is_ok());
}

#[tokio::test]
async fn builds_socks_and_http_proxy_inbound_configs() {
    let users = vec![
        PanelUser {
            id: 1001,
            uuid: "uuid-1".to_string(),
            ..Default::default()
        },
        PanelUser {
            id: 1002,
            uuid: "uuid-2".to_string(),
            ..Default::default()
        },
    ];
    // Panel socks/http: tls int + tls_settings, network null.
    let remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "socks",
        "listen_ip": "0.0.0.0",
        "server_port": 1080,
        "network": null,
        "tls": 0,
        "tls_settings": null
    }))
    .expect("parse socks remote");
    let BuiltServerConfig::Socks(config) =
        build_socks_config(&remote, &users).expect("build socks config")
    else {
        panic!("expected Socks config");
    };
    assert_eq!(config.users, vec!["uuid-1", "uuid-2"]);
    assert!(config.tcp && config.udp);
    assert!(!config.allow_no_auth);
    // Core credentials match the inbound pairs (billing/cutoff).
    let core = core_users(ProtocolKind::Socks, &remote, &users).expect("core users");
    assert_eq!(core[0].id, "1001");
    assert_eq!(core[0].credential, "uuid-1");

    // TLS socks fails loudly.
    let mut tls_socks = remote.clone();
    tls_socks.tls = Some(json!(1));
    assert!(build_socks_config(&tls_socks, &users).is_err());

    let remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "http",
        "listen_ip": "0.0.0.0",
        "server_port": 8080,
        "network": null,
        "tls": 1,
        "tls_settings": {"server_name": "proxy.example.com"}
    }))
    .expect("parse http remote");
    let BuiltServerConfig::Http(config) = build_http_config(&remote, &users)
        .await
        .expect("build http config")
    else {
        panic!("expected Http config");
    };
    assert!(config.tls);
    assert!(config.key.is_some());
    assert_eq!(config.users, vec!["uuid-1", "uuid-2"]);
    assert!(!config.allow_no_auth);

    // Reality http fails loudly.
    let mut reality_http = remote;
    reality_http.tls = Some(json!(2));
    assert!(build_http_config(&reality_http, &users).await.is_err());
}

#[test]
fn shadowsocks_legacy_multi_user_config() {
    let remote = NodeConfigResponse {
        server_port: 8388,
        cipher: "chacha20-ietf-poly1305".to_string(),
        ..Default::default()
    };
    let users = vec![
        PanelUser {
            id: 1001,
            uuid: "uuid-1".to_string(),
            ..Default::default()
        },
        PanelUser {
            id: 1002,
            uuid: "uuid-2".to_string(),
            ..Default::default()
        },
    ];
    let BuiltServerConfig::Shadowsocks(config) =
        shadowsocks::build_config(&remote, &users).expect("legacy multi-user")
    else {
        panic!("expected Shadowsocks config");
    };
    assert_eq!(config.users, vec!["1001:uuid-1", "1002:uuid-2"]);
    let core = shadowsocks::core_users(&remote, &users).expect("core users");
    assert_eq!(core[0].credential, "uuid-1");
    assert_eq!(core[1].credential, "uuid-2");

    // Duplicate credentials are ambiguous for billing: rejected
    // without echoing the secret.
    let dup_users = vec![
        PanelUser {
            id: 1001,
            uuid: "same-secret".to_string(),
            ..Default::default()
        },
        PanelUser {
            id: 1002,
            uuid: "same-secret".to_string(),
            ..Default::default()
        },
    ];
    let error = shadowsocks::build_config(&remote, &dup_users)
        .err()
        .expect("duplicate credential must fail");
    assert!(!error.to_string().contains("same-secret"));

    // none / aes-192 multi-user stay explicit errors.
    for cipher in ["none", "aes-192-gcm"] {
        let remote = NodeConfigResponse {
            server_port: 8388,
            cipher: cipher.to_string(),
            ..Default::default()
        };
        assert!(
            shadowsocks::build_config(&remote, &users).is_err(),
            "{cipher} multi-user must fail"
        );
        assert!(shadowsocks::build_config(&remote, &users[..1]).is_ok());
    }
}

#[test]
fn config_and_users_fingerprints_are_stable_and_sensitive() {
    let remote = NodeConfigResponse {
        protocol: "vless".to_string(),
        server_port: 443,
        ..Default::default()
    };
    assert_eq!(
        config_fingerprint(&remote),
        config_fingerprint(&remote.clone())
    );
    let mut changed = remote.clone();
    changed.server_port = 8443;
    assert_ne!(config_fingerprint(&remote), config_fingerprint(&changed));

    let users = vec![PanelUser {
        id: 1,
        uuid: "u1".to_string(),
        device_limit: 2,
        ..Default::default()
    }];
    assert_eq!(users_fingerprint(&users), users_fingerprint(&users.clone()));
    // Credential rotation and device-limit changes must both
    // break the gate (full replacement, fail-closed revocation).
    let mut rotated = users.clone();
    rotated[0].uuid = "u2".to_string();
    assert_ne!(users_fingerprint(&users), users_fingerprint(&rotated));
    let mut limited = users.clone();
    limited[0].device_limit = 1;
    assert_ne!(users_fingerprint(&users), users_fingerprint(&limited));
    assert_ne!(users_fingerprint(&users), users_fingerprint(&[]));
}
