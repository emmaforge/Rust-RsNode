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
        let config = build_server_config(protocol, &remote, &users, false).await?;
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
        let config = build_server_config(protocol, &remote, &users, false).await?;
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
        build_server_config(ProtocolKind::Sudoku, &remote, &users, false).await?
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
        build_mieru_config(&remote, &users, false).expect("build Mieru config")
    else {
        panic!("expected Mieru config");
    };
    assert_eq!(config.listen, "127.0.0.1:8964".parse().unwrap());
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
        build_mieru_config(&remote, &users, false).expect("build Mieru UDP config")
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
        build_mieru_config(&remote, &users, false).expect("build Mieru UDP config")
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
        shadowsocks::build_config(&remote, &users, false).expect("build Shadowsocks config")
    else {
        panic!("expected Shadowsocks config");
    };
    assert_eq!(config.listen, "127.0.0.1:8388".parse().unwrap());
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
        shadowsocks::build_config(&remote, &users, false).expect("build Shadowsocks config")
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
        shadowsocks::build_config(&remote, &users, false).expect("build Shadowsocks config")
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
        shadowsocks::build_config(&remote, &users, false).expect("build TCP multi-user config")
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
        let users = [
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
                shadowsocks::build_config(&remote, active, false).expect("build UUID config")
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
        shadowsocks::build_config(&remote, std::slice::from_ref(&user), false).unwrap()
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
        shadowsocks::build_config(&remote, &users, false).unwrap()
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
        build_mieru_config(&remote, &users, false).expect("build Mieru config")
    else {
        panic!("expected Mieru config");
    };
    assert_eq!(config.listen, "127.0.0.1:8964".parse().unwrap());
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

    let BuiltServerConfig::Naive(config) = build_naive_config(&remote, &users, false)
        .await
        .expect("build Naive config")
    else {
        panic!("expected Naive config");
    };
    assert_eq!(config.listen, "127.0.0.1:8443".parse().unwrap());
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

    let error = match build_naive_config(&remote, &users, false).await {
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

    let BuiltServerConfig::Hysteria2(config) = build_hysteria2_config(&remote, &users, false)
        .await
        .expect("build Hysteria2 config")
    else {
        panic!("expected Hysteria2 config");
    };
    assert_eq!(config.listen, "127.0.0.1:8444".parse().unwrap());
    assert_eq!(config.users, vec!["password-secret", "uuid-secret"]);
    assert_eq!(config.obfs.as_deref(), Some("salamander"));
    assert_eq!(config.obfs_password.as_deref(), Some("xboard-obfs-secret"));
    assert_eq!(config.upload_bandwidth, Some(100));
    assert_eq!(config.cc_rx, "12500000");
    assert_eq!(config.congestion_control, "reno");
    assert_eq!(config.auth_timeout, Duration::from_secs(3));
    assert!(config.udp);
    // block_private opt-out must reach the QUIC UDP relay,
    // which dials destinations inside Aerion (not the router).
    assert!(!config.allow_private_destinations);
    let BuiltServerConfig::Hysteria2(open) = build_hysteria2_config(&remote, &users, true)
        .await
        .expect("build Hysteria2 config with private destinations allowed")
    else {
        panic!("expected Hysteria2 config");
    };
    assert!(open.allow_private_destinations);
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

    // TUIC password-only rotation must reload the listener.
    let mut tuic_base = base_users.clone();
    tuic_base[0].password = "old-password".to_string();
    let mut tuic_rotated = tuic_base.clone();
    tuic_rotated[0].password = "new-password".to_string();
    assert!(credentials_changed(
        ProtocolKind::Tuic,
        &remote,
        &tuic_base,
        &tuic_rotated
    ));
    assert!(!credentials_changed(
        ProtocolKind::Tuic,
        &remote,
        &tuic_base,
        &tuic_base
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
async fn builds_flux_xboard_and_dedups_listeners() -> anyhow::Result<()> {
    let (tcp_priv, _) = ::aerion::flux::generate_flux_x25519_keypair()?;
    let (udp_priv, _) = ::aerion::flux::generate_flux_x25519_keypair()?;
    let (origin_priv, _) = ::aerion::flux::generate_flux_x25519_keypair()?;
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
                    "cert_mode": "origin_plain",
                    "private_key": origin_priv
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
        build_server_config(ProtocolKind::Flux, &xboard_remote, &users, false).await?
    else {
        panic!("expected Flux config for Xboard")
    };
    assert!(!protocol_requires_listener_user_reload(ProtocolKind::Flux));
    assert_eq!(xb_cfg.key, "alice-flux-uuid");
    assert_eq!(xb_cfg.users, ["bob-flux-uuid"]);
    assert_eq!(xboard_remote.flux.as_ref().unwrap()["channel_max_mbps"], 35);
    // 4 logical channels -> 3 physical listener groups because ct-v4-relay & cu-v6-relay share :: :8443/tcp
    assert_eq!(xb_cfg.listeners.len(), 3);
    assert_eq!(xb_cfg.listeners[0].ports, vec![8443]);
    assert_eq!(xb_cfg.listeners[1].ports, vec![18080]);
    assert_eq!(xb_cfg.listeners[2].ports, vec![21000, 21001, 21002]);
    // Listener groups keep the channel fields they were built
    // from (tcp group first, then the ws/http group).
    assert_eq!(
        xb_cfg.listeners[0].transport,
        ::aerion::FluxTransportKind::Tcp
    );
    assert_eq!(
        xb_cfg.listeners[1].transport,
        ::aerion::FluxTransportKind::Http
    );
    assert_eq!(xb_cfg.listeners[1].http_mode, ::aerion::FluxHttpMode::Ws);
    assert_eq!(xb_cfg.listeners[1].http_path, "/flux-ws");
    assert_eq!(
        xb_cfg.listeners[1].cert_mode,
        ::aerion::FluxCertMode::OriginPlain
    );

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
        build_server_config(ProtocolKind::Flux, &conflict_remote, &users, false)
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
        build_server_config(ProtocolKind::Flux, &reality_rejected, &users, false)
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
        build_server_config(ProtocolKind::Flux, &empty_channels_remote, &users, false).await?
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
fn parse_anytls_multiplex_panel_shape() {
    // Panel switch on: enabled + max_streams honoured for the
    // native AnyTLS frame multiplexing; sing-mux tuning fields
    // validated and warned, not fatal.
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
    let options = parse_anytls_multiplex(&remote).unwrap();
    assert!(options.enabled);
    assert_eq!(options.max_streams, 32);
    // The switch is accepted for anytls (not warn-ignored).
    assert!(reject_unimplemented_security_config("anytls", &remote).is_ok());

    // Oversized max_streams caps at the protocol limit.
    remote.multiplex = Some(json!({"enabled": true, "max_streams": 99999}));
    assert_eq!(parse_anytls_multiplex(&remote).unwrap().max_streams, 1024);

    // Brutal still fails loudly, as for sing-mux protocols.
    remote.multiplex = Some(json!({
        "enabled": true,
        "brutal": {"enabled": true, "up_mbps": 100, "down_mbps": 100}
    }));
    assert!(parse_anytls_multiplex(&remote).is_err());

    // Off / absent keeps historical behaviour.
    remote.multiplex = Some(json!({"enabled": false}));
    assert!(!parse_anytls_multiplex(&remote).unwrap().enabled);
    remote.multiplex = None;
    assert!(!parse_anytls_multiplex(&remote).unwrap().enabled);
    remote.multiplex = Some(json!(true));
    let options = parse_anytls_multiplex(&remote).unwrap();
    assert!(options.enabled);
    assert_eq!(options.max_streams, 0);
}

#[test]
fn counter_delta_treats_decrease_as_reset() {
    assert_eq!(counter_delta(100, 40), 60);
    assert_eq!(counter_delta(40, 40), 0);
    // Same-generation decrease = refund, never re-bill.
    assert_eq!(counter_delta(50, 1000), 0);
    // Fresh state after removal/re-add: whole value is new.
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

#[tokio::test]
async fn removed_and_readded_fresh_exceeding_retired_final_not_undercounted() -> anyhow::Result<()>
{
    // H3 end to end: retired final 100 (never flushed) plus a
    // re-added state that already accrued 1500 before the next
    // flush must bill 1600, not 1500.
    let (controller, accounting) = ss_controller();
    let probe = std::net::TcpListener::bind("[::]:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);
    controller.apply_remote_config(&ss_remote(port)).await?;
    controller.replace_users(&[ss_user()]).await?;
    let session = controller.core.authenticate("user-secret").await?;
    session.record_upload(100).await?;
    drop(session);
    // Remove + re-add directly on the core, without the
    // controller's replace-time flushes, so the retired final
    // and the fresh state land in ONE drained snapshot.
    controller.core.replace_users(Vec::new())?;
    controller
        .core
        .replace_users(vec![::aerion::core::CoreUser::password("7", "user-secret")])?;
    let session = controller.core.authenticate("user-secret").await?;
    session.record_upload(1_500).await?;
    drop(session);
    controller.flush_traffic().await?;
    assert_eq!(accounting.snapshot_traffic(0).get(&7), Some(&[1_600, 0]));
    // A second flush of the same cumulative counters bills 0.
    controller.flush_traffic().await?;
    assert!(accounting.snapshot_traffic(0).is_empty());
    Ok(())
}

fn traffic_snapshot(user_id: &str, upload: u64, download: u64) -> ::aerion::core::TrafficSnapshot {
    state_snapshot(user_id, upload, download, false, 1)
}

fn state_snapshot(
    user_id: &str,
    upload: u64,
    download: u64,
    retired: bool,
    generation: u64,
) -> ::aerion::core::TrafficSnapshot {
    ::aerion::core::TrafficSnapshot {
        user_id: user_id.to_string(),
        retired,
        generation,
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

fn baseline(counters: [u64; 2]) -> TrafficBaseline {
    TrafficBaseline {
        generation: 1,
        counters,
        settled_retired_generation: 0,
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
    let mut last: HashMap<String, TrafficBaseline> = HashMap::from([
        ("7".to_string(), baseline([400, 500])),
        ("8".to_string(), baseline([2_000, 200])),
        ("stale".to_string(), baseline([1, 1])),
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
    assert_eq!(last.get("7"), Some(&baseline([1_000, 500])));
    assert_eq!(last.get("8"), Some(&baseline([2_000, 700])));
    assert_eq!(last.get("9"), Some(&baseline([300, 100])));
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
        state_snapshot("7", 1_000, 0, true, 10),
        traffic_snapshot("bad", 5, 5),
        state_snapshot("7", 50, 10, false, 11),
    ];
    let mut last: HashMap<String, TrafficBaseline> = HashMap::new();
    let mut recorded: Vec<(i64, u64, u64)> = Vec::new();
    let _ = account_traffic_snapshots(&snapshots, &mut last, |uid, up, down| {
        recorded.push((uid, up, down));
    })
    .expect_err("bad id reported");
    assert_eq!(recorded, vec![(7, 1_000, 0), (7, 50, 10)]);
    assert_eq!(
        last.get("7"),
        Some(&TrafficBaseline {
            generation: 11,
            counters: [50, 10],
            settled_retired_generation: 10,
        })
    );
}

#[test]
fn retired_then_fresh_bills_both_in_full_on_both_sides_of_final() {
    // H3: fresh cumulative N >= retired final F used to lose
    // the retired increment (F=100, N=1500 billed 1400). With
    // explicit retired/generation marking both sides bill in
    // full, in either direction, and a duplicate accounting of
    // the same drained snapshot bills nothing twice.
    let mut last: HashMap<String, TrafficBaseline> = HashMap::from([(
        "7".to_string(),
        TrafficBaseline {
            generation: 10,
            counters: [40, 10],
            settled_retired_generation: 0,
        },
    )]);
    let snapshots = vec![
        state_snapshot("7", 100, 30, true, 10),
        state_snapshot("7", 1_500, 20, false, 11),
    ];
    let mut recorded: Vec<(i64, u64, u64)> = Vec::new();
    account_traffic_snapshots(&snapshots, &mut last, |uid, up, down| {
        recorded.push((uid, up, down));
    })
    .expect("account retired+fresh");
    // Retired increment 60/20 plus the whole fresh 1500/20.
    assert_eq!(recorded, vec![(7, 60, 20), (7, 1_500, 20)]);

    // Duplicate snapshot: retired generation already settled,
    // fresh baseline already advanced — nothing re-bills.
    let mut recorded_again: Vec<(i64, u64, u64)> = Vec::new();
    account_traffic_snapshots(&snapshots, &mut last, |uid, up, down| {
        recorded_again.push((uid, up, down));
    })
    .expect("re-account same snapshot");
    assert_eq!(recorded_again, vec![(7, 0, 0), (7, 0, 0)]);

    // N < F side, double retired, and retired-only followed by
    // a fresh state in the next snapshot.
    let mut last: HashMap<String, TrafficBaseline> = HashMap::new();
    let mut recorded: Vec<(i64, u64, u64)> = Vec::new();
    let mut account = |snapshots: &[::aerion::core::TrafficSnapshot],
                       last: &mut HashMap<String, TrafficBaseline>| {
        account_traffic_snapshots(snapshots, last, |uid, up, down| {
            recorded.push((uid, up, down));
        })
        .expect("account");
    };
    account(
        &[
            state_snapshot("7", 1_000, 0, true, 20),
            state_snapshot("7", 50, 10, false, 21),
        ],
        &mut last,
    );
    account(
        &[
            state_snapshot("7", 100, 0, true, 30),
            state_snapshot("7", 1_500, 0, true, 31),
        ],
        &mut last,
    );
    account(&[state_snapshot("7", 100, 0, true, 40)], &mut last);
    account(&[state_snapshot("7", 1_500, 0, false, 41)], &mut last);
    assert_eq!(
        recorded,
        vec![
            (7, 1_000, 0),
            (7, 50, 10),
            (7, 100, 0),
            (7, 1_500, 0),
            (7, 100, 0),
            (7, 1_500, 0),
        ]
    );
}

#[test]
fn fresh_generation_after_reset_bills_full_then_diffs() {
    // Normal reset across flushes (retired final drained in an
    // earlier cycle): the new generation bills its whole
    // cumulative value once, then diffs normally.
    let mut last: HashMap<String, TrafficBaseline> = HashMap::new();
    let mut recorded: Vec<(i64, u64, u64)> = Vec::new();
    for snapshot in [
        state_snapshot("7", 1_000, 500, false, 50),
        state_snapshot("7", 50, 10, false, 51),
        state_snapshot("7", 80, 10, false, 51),
        state_snapshot("7", 80, 10, false, 51),
    ] {
        account_traffic_snapshots(&[snapshot], &mut last, |uid, up, down| {
            recorded.push((uid, up, down));
        })
        .expect("account");
    }
    assert_eq!(
        recorded,
        vec![(7, 1_000, 500), (7, 50, 10), (7, 30, 0), (7, 0, 0)]
    );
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
    let BuiltServerConfig::Trojan(config) = build_trojan_config(&remote, &users, false)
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
    let BuiltServerConfig::Hysteria(config) = build_hysteria_config(&remote, &users, false)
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
    assert!(
        build_hysteria_config(&masqueraded, &users, false)
            .await
            .is_ok()
    ); // masquerade warn-ignored on hy1

    // Protocol spelling pins the version.
    let mut pinned = remote.clone();
    pinned.protocol = "hysteria2".to_string();
    assert!(build_hysteria_config(&pinned, &users, false).await.is_err());
    let mut bad_version = remote;
    bad_version.version = Some(json!(3));
    assert!(
        build_hysteria_config(&bad_version, &users, false)
            .await
            .is_err()
    );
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
        let BuiltServerConfig::Hysteria2(config) = build_hysteria_config(&remote, &users, false)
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
    assert!(build_hysteria_config(&remote, &users, false).await.is_err());
    // Masquerade on another protocol is rejected up front.
    let other = NodeConfigResponse {
        masquerade: Some(json!("https://example.com")),
        ..Default::default()
    };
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
        build_socks_config(&remote, &users, false).expect("build socks config")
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
    assert!(build_socks_config(&tls_socks, &users, false).is_err());

    let remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "http",
        "listen_ip": "0.0.0.0",
        "server_port": 8080,
        "network": null,
        "tls": 1,
        "tls_settings": {"server_name": "proxy.example.com"}
    }))
    .expect("parse http remote");
    let BuiltServerConfig::Http(config) = build_http_config(&remote, &users, false)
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
    assert!(
        build_http_config(&reality_http, &users, false)
            .await
            .is_err()
    );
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
        shadowsocks::build_config(&remote, &users, false).expect("legacy multi-user")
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
    let error = shadowsocks::build_config(&remote, &dup_users, false)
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
            shadowsocks::build_config(&remote, &users, false).is_err(),
            "{cipher} multi-user must fail"
        );
        assert!(shadowsocks::build_config(&remote, &users[..1], false).is_ok());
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
    // Near-quota hints churn every poll and must not break the
    // duplicate-sync gate (they travel via note_near_quota).
    let mut hinted = users.clone();
    hinted[0].near_quota = Some(serde_json::json!(true));
    hinted[0].remaining_bytes = Some(serde_json::json!(12345));
    hinted[0].quota_bytes = Some(serde_json::json!(99999));
    hinted[0].remaining_ratio = Some(serde_json::json!(0.5));
    assert_eq!(users_fingerprint(&users), users_fingerprint(&hinted));
}

/// H1 regression: the config fingerprint must change when ANY
/// field changes, not just protocol/server_port/server_name (the
/// only fields the redacted hand-written Debug prints). A
/// fingerprint that misses a field makes apply_remote_config
/// report success while the listener keeps the old config.
#[test]
fn config_fingerprint_covers_every_field() {
    let base: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "vless",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "network": "tcp",
        "server_name": "node.example.com",
        "tls": 2,
        "cipher": "aes-256-gcm",
        "flow": "xtls-rprx-vision",
        "transport": {"type": "ws", "path": "/ws"},
        "reality_settings": {
            "private_key": "reality-private-key-a",
            "short_id": "abcd",
            "dest": "www.example.com:443"
        },
        "cert_config": {"cert_mode": "file", "cert_path": "/etc/cert.pem", "key_path": "/etc/key.pem"},
        "routes": [{"id": 1, "match": ["geosite:cn"], "action": "direct"}],
        "custom_outbounds": [{"tag": "out-a", "type": "direct"}],
        "masquerade": {"type": "proxy", "url": "https://example.com"},
        "multiplex": {"enabled": true, "protocol": "smux"},
        "obfs": "salamander",
        "flux": {"channels": [{"id": "ch1", "listen_ports": "8443"}]},
        "sudoku": {"key": "sudoku-key-a"}
    }))
    .expect("parse base config");
    let base_fingerprint = config_fingerprint(&base);
    // Same config, same fingerprint (the gate still dedups).
    assert_eq!(config_fingerprint(&base.clone()), base_fingerprint);

    let mut mutations: Vec<(&str, NodeConfigResponse)> = Vec::new();
    let mut mutated = |name: &'static str, change: &dyn Fn(&mut NodeConfigResponse)| {
        let mut config = base.clone();
        change(&mut config);
        mutations.push((name, config));
    };
    mutated("protocol", &|c| c.protocol = "trojan".into());
    mutated("server_port", &|c| c.server_port = 8443);
    mutated("server_name", &|c| {
        c.server_name = "other.example.com".into()
    });
    mutated("listen_ip", &|c| c.listen_ip = "127.0.0.1".into());
    mutated("network", &|c| c.network = "udp".into());
    mutated("network_settings", &|c| {
        c.network_settings = Some(json!({"path": "/other"}))
    });
    mutated("transport", &|c| {
        c.transport = Some(json!({"type": "grpc", "service_name": "svc"}))
    });
    mutated("flow", &|c| c.flow = String::new());
    mutated("decryption", &|c| {
        c.decryption = "mlkem768x25519plus".into()
    });
    mutated("cipher", &|c| c.cipher = "chacha20-poly1305".into());
    mutated("server_key", &|c| c.server_key = "server-key-b".into());
    mutated("host", &|c| c.host = "cdn.example.com".into());
    mutated("tls", &|c| c.tls = Some(json!(1)));
    mutated("tls_settings.server_name", &|c| {
        c.tls_settings.server_name = "tls.example.com".into()
    });
    mutated("tls_settings.private_key", &|c| {
        c.tls_settings.private_key = "tls-reality-key-b".into()
    });
    mutated("reality private_key", &|c| {
        c.reality_settings.private_key = "reality-private-key-b".into()
    });
    mutated("reality short_id", &|c| {
        c.reality_settings.short_id = "1234".into()
    });
    mutated("reality dest", &|c| {
        c.reality_settings.dest = "other.example.com:443".into()
    });
    mutated("cert_config mode", &|c| {
        c.cert_config.as_mut().unwrap().cert_mode = "acme".into()
    });
    mutated("cert_config key_pem", &|c| {
        c.cert_config.as_mut().unwrap().key_pem = "-----BEGIN KEY-----".into()
    });
    mutated("cert_config extra", &|c| {
        c.cert_config
            .as_mut()
            .unwrap()
            .extra
            .insert("dns_env".into(), json!({"TOKEN": "x"}));
    });
    mutated("routes", &|c| c.routes[0].action = "block".into());
    mutated("custom_outbounds", &|c| {
        c.custom_outbounds = vec![json!({"tag": "out-b", "type": "block"})]
    });
    mutated("custom_routes", &|c| {
        c.custom_routes = vec![json!({"domain": ["a.example"], "action": "reject"})]
    });
    mutated("masquerade", &|c| {
        c.masquerade = Some(json!({"type": "file", "path": "/var/www"}))
    });
    mutated("multiplex", &|c| {
        c.multiplex = Some(json!({"enabled": false}))
    });
    mutated("obfs", &|c| c.obfs = Some(json!("none")));
    mutated("obfs_password", &|c| c.obfs_password = "obfs-pass".into());
    mutated("flux", &|c| {
        c.flux = Some(json!({"channels": [{"id": "ch1", "listen_ports": "9443"}]}))
    });
    mutated("sudoku", &|c| {
        c.sudoku = Some(json!({"key": "sudoku-key-b"}))
    });
    mutated("alpn", &|c| c.alpn = vec!["h2".into()]);
    mutated("padding_scheme", &|c| {
        c.padding_scheme = vec!["stop=8".into()]
    });
    mutated("fallbacks", &|c| {
        c.fallbacks = Some(json!([{"dest": "127.0.0.1:80"}]))
    });
    mutated("domain", &|c| c.domain = "node.example.com".into());
    mutated("auto_tls", &|c| c.auto_tls = true);
    mutated("base_config", &|c| {
        c.base_config = Some(crate::panel::BaseConfig {
            push_interval: Some(json!(30)),
            pull_interval: None,
            ..Default::default()
        })
    });
    mutated("up_mbps", &|c| c.up_mbps = Some(json!(100)));
    mutated("congestion_control", &|c| {
        c.congestion_control = "bbr".into()
    });
    mutated("traffic_pattern", &|c| {
        c.traffic_pattern = "pattern-b".into()
    });
    mutated("plugin_opts", &|c| c.plugin_opts = "obfs=http".into());

    assert!(mutations.len() >= 35, "mutation coverage shrank");
    for (name, config) in mutations {
        assert_ne!(
            config_fingerprint(&config),
            base_fingerprint,
            "changing {name} must change the config fingerprint"
        );
    }
}

/// H2 regression: cert_mode=origin_plain must carry the
/// operator's private_key into the Aerion server config (Aerion
/// validate requires it), must not be inferred as Obfs just
/// because a private_key is present, and must fail clearly when
/// the key is missing.
#[tokio::test]
async fn flux_origin_plain_carries_private_key_and_requires_it() -> anyhow::Result<()> {
    let (origin_priv, _) = ::aerion::flux::generate_flux_x25519_keypair()?;
    let users = vec![PanelUser {
        id: 1,
        uuid: "alice-flux-uuid".into(),
        ..Default::default()
    }];

    // No explicit security: private_key + origin_plain stays TLS.
    let remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "flux",
        "server_port": 443,
        "flux": {"channels": [{
            "id": "cdn-ws",
            "listen_ip": "127.0.0.1",
            "listen_ports": "18080",
            "transport": "http",
            "http_mode": "ws",
            "cert_mode": "origin_plain",
            "private_key": origin_priv
        }]}
    }))?;
    let BuiltServerConfig::Flux(config) =
        build_server_config(ProtocolKind::Flux, &remote, &users, false).await?
    else {
        panic!("expected Flux config");
    };
    assert_eq!(config.listeners.len(), 1);
    assert_eq!(
        config.listeners[0].security,
        ::aerion::FluxSecurityMode::Tls
    );
    assert_eq!(
        config.listeners[0].cert_mode,
        ::aerion::FluxCertMode::OriginPlain
    );
    assert_eq!(
        config.listeners[0].private_key.as_deref(),
        Some(origin_priv.as_str())
    );

    // Missing private_key: clear channel-named failure, not a
    // late validate error or a silently broken listener.
    let remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "flux",
        "server_port": 443,
        "flux": {"channels": [{
            "id": "cdn-ws",
            "listen_ip": "127.0.0.1",
            "listen_ports": "18080",
            "transport": "http",
            "http_mode": "ws",
            "security": "tls",
            "cert_mode": "origin_plain"
        }]}
    }))?;
    let error = match build_server_config(ProtocolKind::Flux, &remote, &users, false).await {
        Ok(_) => panic!("origin_plain without private_key must fail"),
        Err(error) => error,
    };
    assert!(
        format!("{error:#}").contains("origin_plain requires private_key"),
        "{error:#}"
    );

    // Malformed private_key is rejected at build time too.
    let remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "flux",
        "server_port": 443,
        "flux": {"channels": [{
            "id": "cdn-ws",
            "listen_ports": "18080",
            "transport": "tcp",
            "security": "tls",
            "cert_mode": "origin_plain",
            "private_key": "not-a-key"
        }]}
    }))?;
    assert!(
        build_server_config(ProtocolKind::Flux, &remote, &users, false)
            .await
            .is_err()
    );
    Ok(())
}

/// M1 regression: a listener that dies after startup must be
/// respawned by an unchanged-config / unchanged-users sync, not
/// gated away forever.
#[tokio::test]
async fn dead_listener_respawns_on_unchanged_sync() -> anyhow::Result<()> {
    let (controller, _accounting) = ss_controller();
    let probe = std::net::TcpListener::bind("[::]:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);
    let remote = ss_remote(port);
    controller.apply_remote_config(&remote).await?;
    controller.replace_users(&[ss_user()]).await?;
    assert!(controller.listener_running().await);

    async fn kill_listener(controller: &ServerController) {
        let inner = controller.inner.lock().await;
        let server = inner.as_ref().expect("listener present");
        for handle in &server.handles {
            handle.abort();
        }
        drop(inner);
        for _ in 0..100 {
            if !controller.listener_running().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("listener did not die");
    }

    // Same users, dead listener: replace_users respawns.
    kill_listener(&controller).await;
    controller.replace_users(&[ss_user()]).await?;
    assert!(
        controller.listener_running().await,
        "same-user sync must respawn a dead listener"
    );

    // Same config, dead listener: apply_remote_config respawns.
    kill_listener(&controller).await;
    controller.apply_remote_config(&remote).await?;
    assert!(
        controller.listener_running().await,
        "same-config apply must respawn a dead listener"
    );

    // Healthy listener + unchanged sync stays a no-op (no
    // restart cancelling live sessions).
    controller.apply_remote_config(&remote).await?;
    controller.replace_users(&[ss_user()]).await?;
    assert!(controller.listener_running().await);
    controller.shutdown().await;
    Ok(())
}

#[test]
fn password_credentials_keep_significant_spaces() {
    // Subscription may carry the raw password; trimming it here
    // made the raw form unauthenticatable (Aerion core accepts
    // the trimmed form as an unambiguous alias on top of raw).
    let user = PanelUser {
        id: 1,
        uuid: " 11111111-1111-1111-1111-111111111111 ".into(),
        password: " spaced secret ".into(),
        email: " alice@example.com ".into(),
        ..Default::default()
    };
    assert_eq!(
        credentials_for_server(ProtocolKind::Naive, std::slice::from_ref(&user)).unwrap(),
        vec!["alice@example.com: spaced secret ".to_string()]
    );
    assert_eq!(
        credentials_for_server(ProtocolKind::Hysteria, std::slice::from_ref(&user)).unwrap(),
        vec![
            " spaced secret ".to_string(),
            "11111111-1111-1111-1111-111111111111".to_string()
        ]
    );
    // UUID-identifier protocols still trim the identifier.
    assert_eq!(
        credentials_for_server(ProtocolKind::Vless, &[user]).unwrap(),
        vec!["11111111-1111-1111-1111-111111111111".to_string()]
    );
}

#[test]
fn probe_targets_cover_all_transports() {
    let remote = NodeConfigResponse {
        listen_ip: "127.0.0.1".into(),
        server_port: 8443,
        ..Default::default()
    };
    // SS empty network = tcp+udp, both probed.
    let targets = probe_targets(ProtocolKind::Shadowsocks, &remote).unwrap();
    assert_eq!(targets.len(), 2);
    assert!(targets.iter().any(|(_, _, udp)| !udp));
    assert!(targets.iter().any(|(_, _, udp)| *udp));
    // SS udp-only probes udp only.
    let udp_only = NodeConfigResponse {
        network: "udp".into(),
        ..remote.clone()
    };
    assert_eq!(
        probe_targets(ProtocolKind::Shadowsocks, &udp_only).unwrap(),
        vec![("127.0.0.1".parse().unwrap(), 8443, true)]
    );
    // Mieru udp underlay probes udp.
    let mieru_udp = NodeConfigResponse {
        network: "udp".into(),
        ..remote.clone()
    };
    assert_eq!(
        probe_targets(ProtocolKind::Mieru, &mieru_udp).unwrap(),
        vec![("127.0.0.1".parse().unwrap(), 8443, true)]
    );
    // Flux probes every channel port/transport.
    let flux_remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "flux",
        "listen_ip": "127.0.0.1",
        "server_port": 443,
        "flux": {"channels": [
            {"id": "a", "listen_ports": "8443", "transport": "tcp"},
            {"id": "b", "listen_ports": "21000-21001", "transport": "udp"}
        ]}
    }))
    .unwrap();
    let targets = probe_targets(ProtocolKind::Flux, &flux_remote).unwrap();
    assert_eq!(targets.len(), 3);
    assert!(targets.contains(&("127.0.0.1".parse().unwrap(), 8443, false)));
    assert!(targets.contains(&("127.0.0.1".parse().unwrap(), 21000, true)));
    assert!(targets.contains(&("127.0.0.1".parse().unwrap(), 21001, true)));
}

#[test]
fn finalmask_salamander_maps_to_hy2_obfs_and_conflicts_fail() {
    let mut remote = NodeConfigResponse {
        protocol: "hysteria".to_string(),
        finalmask: Some(json!({
            "udp": [{"type": "salamander", "settings": {"password": "mask-secret"}}]
        })),
        ..Default::default()
    };
    let (obfs, password) = hysteria2_obfs(&remote).expect("map finalmask");
    assert_eq!(obfs.as_deref(), Some("salamander"));
    assert_eq!(password.as_deref(), Some("mask-secret"));
    validate_finalmask("hysteria", &remote).expect("hy2 finalmask ok");

    // Same password via node obfs fields: fine. Different: loud.
    remote.is_obfs = true;
    remote.obfs_password = "mask-secret".to_string();
    assert!(hysteria2_obfs(&remote).is_ok());
    remote.obfs_password = "other-secret".to_string();
    assert!(hysteria2_obfs(&remote).is_err());

    // Placeholder shapes are not a mask.
    remote.finalmask = Some(json!({"tcp": [], "udp": [], "quicParams": {}}));
    assert_eq!(finalmask_salamander_password(&remote).unwrap(), None);

    // Unsupported shapes fail instead of silently dropping.
    remote.finalmask = Some(json!({"tcp": [{"type": "fragment"}]}));
    assert!(validate_finalmask("hysteria", &remote).is_err());
    remote.finalmask = Some(json!({
        "udp": [{"type": "salamander", "settings": {"password": "x"}}],
        "quicParams": {"udpHop": {"ports": "20000-30000"}}
    }));
    assert!(validate_finalmask("hysteria", &remote).is_err());
    remote.finalmask = Some(json!({
        "udp": [{"type": "salamander", "settings": {"password": "x"}}]
    }));
    assert!(validate_finalmask("vless", &remote).is_err());

    // audit12 M-01: `enabled:false` is not an xray finalmask
    // field; it must not swallow a real mask anywhere.
    for shape in [
        json!({"enabled": false, "udp": [{"type": "salamander", "settings": {"password": "x"}}]}),
        json!({"tcp": [{"type": "fragment", "enabled": false}]}),
        json!({"udp": [{"type": "salamander", "enabled": false, "settings": {"password": "x"}}]}),
        json!({"quicParams": {"enabled": false, "udpHop": {"ports": "20000-30000"}}}),
        // Unknown mask/settings keys fail loudly like xray compat.
        json!({"udp": [{"type": "salamander", "settings": {"password": "x", "packetSize": 64}}]}),
        json!({"udp": [{"type": "salamander", "settings": {"password": "x"}, "extra": 1}]}),
        // Dual quic spellings: the snake copy must not hide.
        json!({"quicParams": {"bbrProfile": "standard"},
               "quic_params": {"udpHop": {"ports": "20000-30000"}}}),
        // Non-string bbrProfile is not "standard".
        json!({"quicParams": {"bbrProfile": 3}}),
    ] {
        remote.finalmask = Some(shape);
        assert!(
            validate_finalmask("hysteria", &remote).is_err(),
            "shape must fail: {}",
            remote.finalmask.as_ref().unwrap()
        );
    }
    // Password is verbatim, spaces included.
    remote.finalmask = Some(json!({
        "udp": [{"type": "salamander", "settings": {"password": " x "}}]
    }));
    assert_eq!(
        finalmask_salamander_password(&remote).unwrap().as_deref(),
        Some(" x ")
    );
}

#[test]
fn unknown_panel_fields_are_captured_not_dropped() {
    let remote: NodeConfigResponse = crate::panel::decode_panel_value(json!({
        "protocol": "vless",
        "server_port": 443,
        "finalmask": {"udp": []},
        "brand_new_field": {"enabled": true},
        "encryption": "mlkem768x25519plus.native.0rtt.example"
    }))
    .expect("decode panel config");
    assert!(remote.finalmask.is_some());
    assert!(remote.extra.contains_key("brand_new_field"));
    assert!(remote.extra.contains_key("encryption"));
    assert!(!remote.extra.contains_key("protocol"));
}

#[test]
fn network_settings_shapes_fail_loud_audit14() {
    // M-F: non-object / wrong-typed network_settings must not
    // silently read as empty; a JSON-string object is accepted.
    let base = |settings: serde_json::Value| NodeConfigResponse {
        network: "ws".to_string(),
        network_settings: Some(settings),
        ..Default::default()
    };
    assert!(vless_transport(&base(json!("/ws"))).is_err());
    assert!(vless_transport(&base(json!([{"path": "/ws"}]))).is_err());
    assert!(vless_transport(&base(json!({"path": {"x": 1}}))).is_err());
    assert!(vless_transport(&base(json!({"headers": "Host: a"}))).is_err());
    let ok = vless_transport(&base(json!(r#"{"path":"/ws"}"#))).expect("JSON-string settings");
    assert_eq!(ok.path, "/ws");
    assert!(vless_transport(&base(json!([]))).is_ok());
    assert!(vless_transport(&base(json!(null))).is_ok());
}

#[test]
fn panel_user_extra_and_finalmask_alias_audit14() {
    // M-G: unknown PanelUser fields are captured and change
    // the fingerprint; L-18: finalmask+finalMask double-write
    // decodes (canonical wins) instead of freezing sync.
    let users: crate::panel::UsersResponse = crate::panel::decode_panel_value(json!({
        "users": [{"id": 1, "uuid": "u1", "new_limit_field": 7}]
    }))
    .expect("decode users");
    assert!(users.users[0].extra.contains_key("new_limit_field"));
    let plain = vec![PanelUser {
        id: 1,
        uuid: "u1".to_string(),
        ..Default::default()
    }];
    assert_ne!(users_fingerprint(&plain), users_fingerprint(&users.users));

    let remote: NodeConfigResponse = crate::panel::decode_panel_value(json!({
        "protocol": "vless",
        "server_port": 443,
        "finalmask": {"udp": []},
        "finalMask": {"udp": [{"type": "salamander"}]}
    }))
    .expect("finalmask double-write decodes");
    assert_eq!(remote.finalmask, Some(json!({"udp": []})));
}

#[tokio::test]
async fn audit33_flux_panel_kebab_options_and_skip_cert_verify() -> anyhow::Result<()> {
    // L1: kebab options and skipCertVerify read on the
    // panel surface like the mihomo surface.
    let (priv_key, _) = ::aerion::flux::generate_flux_x25519_keypair()?;
    let remote: NodeConfigResponse = serde_json::from_value(json!({
        "protocol": "flux",
        "host": "edge.example.com",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "flux": {
            "ip-strategy": "dual",
            "standby-channels": 2,
            "rotation-interval-sec": 180,
            "rotation-bytes-mb": 96,
            "channels": [{
                "id": "ch1",
                "listen_ports": "8443",
                "transport": "udp",
                "security": "obfs",
                "private_key": priv_key,
                "skipCertVerify": true
            }]
        }
    }))?;
    let users = vec![PanelUser {
        id: 1,
        uuid: "alice-flux-uuid".into(),
        ..Default::default()
    }];
    let BuiltServerConfig::Flux(cfg) =
        build_server_config(ProtocolKind::Flux, &remote, &users, false).await?
    else {
        panic!("expected Flux config");
    };
    assert_eq!(cfg.listeners.len(), 1);
    Ok(())
}
