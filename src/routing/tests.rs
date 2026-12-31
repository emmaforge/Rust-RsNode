use super::*;
use crate::panel::RouteConfig;
use ::aerion::protocol::ProxyTarget;
use ::aerion::routing::RouteContext;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn temp_geo_dir() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "rsnode-routing-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp geo dir");
    dir
}

fn copy_fixture(dir: &Path, name: &str) {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/geosite-category-ads-all.srs");
    std::fs::copy(&fixture, dir.join(name)).expect("copy srs fixture");
}

fn decide(router: &ServerRouter, host: &str, port: u16) -> RouteDecision {
    router
        .decide(
            &ProxyTarget::Domain(host.to_string(), port),
            RouteNetwork::Tcp,
            &RouteContext::default(),
        )
        .expect("decide")
}

fn decide_ip(router: &ServerRouter, addr: &str) -> RouteDecision {
    router
        .decide(
            &ProxyTarget::Ip(addr.parse().expect("addr")),
            RouteNetwork::Tcp,
            &RouteContext::default(),
        )
        .expect("decide")
}

fn settings() -> RoutingConfig {
    RoutingConfig {
        block_private: false,
        ..RoutingConfig::default()
    }
}

#[tokio::test]
async fn panel_routes_compile_all_actions() {
    let dir = temp_geo_dir();
    copy_fixture(&dir, "geosite-cn.srs");
    let remote = NodeConfigResponse {
        routes: vec![
            RouteConfig {
                id: 1,
                match_value: Some(RouteMatch::Strings(vec![
                    "*.blocked.example".into(),
                    "10.0.0.0/8".into(),
                ])),
                action: "block".into(),
                action_value: String::new(),
                extra: Default::default(),
            },
            RouteConfig {
                id: 2,
                match_value: Some(RouteMatch::String("geosite:cn".into())),
                action: "proxy".into(),
                action_value: "direct".into(),
                extra: Default::default(),
            },
            RouteConfig {
                id: 3,
                match_value: Some(RouteMatch::String("dns.example".into())),
                action: "dns".into(),
                action_value: String::new(),
                extra: Default::default(),
            },
        ],
        custom_outbounds: vec![json!({"tag": "direct", "protocol": "freedom"})],
        ..Default::default()
    };
    let built = build_router(&remote, &settings(), &dir, false)
        .await
        .expect("build router");
    assert_eq!(
        decide(&built.router, "www.blocked.example", 443),
        RouteDecision::Block
    );
    assert_eq!(
        decide_ip(&built.router, "10.1.2.3:443"),
        RouteDecision::Block
    );
    // geosite fixture contains pangle.cn; routed via the custom
    // outbound tagged "direct" (shadow builtin -> Proxy decision).
    assert_eq!(
        decide(&built.router, "www.pangle.cn", 443),
        RouteDecision::Proxy("direct".into())
    );
    assert_eq!(
        decide(&built.router, "dns.example", 53),
        RouteDecision::Direct
    );
    assert_eq!(
        decide(&built.router, "unmatched.example", 443),
        RouteDecision::Direct
    );
    built.abort();
}

#[tokio::test]
async fn custom_routes_xray_and_singbox_styles() {
    let dir = temp_geo_dir();
    let remote = NodeConfigResponse {
        custom_outbounds: vec![
            json!({"tag": "direct", "protocol": "freedom"}),
            json!({
                "tag": "socks-out",
                "protocol": "socks",
                "settings": {"server": "127.0.0.1", "server_port": 1080}
            }),
        ],
        custom_routes: vec![
            json!({"type": "field", "domain": ["geosite:cn"], "outboundTag": "direct"}),
            json!({"domain_suffix": ["proxy.example"], "port": [8443], "outbound": "socks-out"}),
            json!({
                "type": "logical", "mode": "and", "outbound": "block",
                "rules": [
                    {"domain_keyword": ["tracker"]},
                    {"network": ["udp"]}
                ]
            }),
            json!({"protocol": ["bittorrent"], "action": "reject"}),
            json!({"domain_suffix": ["example.com"], "invert": true, "outbound": "block"}),
        ],
        ..Default::default()
    };
    copy_fixture(&dir, "geosite-cn.srs");
    let built = build_router(&remote, &settings(), &dir, false)
        .await
        .expect("build router");
    assert_eq!(
        decide(&built.router, "www.pangle.cn", 443),
        RouteDecision::Proxy("direct".into())
    );
    assert_eq!(
        decide(&built.router, "a.proxy.example", 8443),
        RouteDecision::Proxy("socks-out".into())
    );
    // Port condition not met -> falls through to invert rule.
    assert_eq!(
        decide(&built.router, "a.proxy.example", 443),
        RouteDecision::Block
    );
    // Invert: example.com itself is not blocked by that rule.
    assert_eq!(
        decide(&built.router, "www.example.com", 443),
        RouteDecision::Direct
    );
    built.abort();
}

#[tokio::test]
async fn unsupported_routing_fails_loudly() {
    let dir = temp_geo_dir();
    for (name, remote) in [
        (
            "unknown outbound tag",
            NodeConfigResponse {
                custom_routes: vec![json!({"domain": ["a.example"], "outbound": "nope"})],
                ..Default::default()
            },
        ),
        (
            "unknown singbox field",
            NodeConfigResponse {
                custom_routes: vec![json!({"process_name": ["curl"], "outbound": "direct"})],
                ..Default::default()
            },
        ),
        (
            "mrs rule set",
            NodeConfigResponse {
                custom_routes: vec![json!({"rule_set": ["geosite-cn.mrs"], "outbound": "direct"})],
                ..Default::default()
            },
        ),
        (
            "chaining to unknown outbound",
            NodeConfigResponse {
                custom_outbounds: vec![
                    json!({"tag": "a", "protocol": "socks", "proxy_tag": "missing",
                           "settings": {"server": "127.0.0.1", "server_port": 1080}}),
                ],
                ..Default::default()
            },
        ),
        (
            "invalid wireguard outbound",
            NodeConfigResponse {
                custom_outbounds: vec![json!({"tag": "wg", "protocol": "wireguard",
                    "settings": {"secret_key": "x", "peers": []}})],
                ..Default::default()
            },
        ),
        (
            "duplicate tag",
            NodeConfigResponse {
                custom_outbounds: vec![
                    json!({"tag": "x", "protocol": "freedom"}),
                    json!({"tag": "X", "protocol": "freedom"}),
                ],
                ..Default::default()
            },
        ),
        (
            "unsupported protocol sniff",
            NodeConfigResponse {
                custom_routes: vec![json!({"protocol": ["quic"], "outbound": "block"})],
                ..Default::default()
            },
        ),
        (
            "bad panel action",
            NodeConfigResponse {
                routes: vec![RouteConfig {
                    id: 9,
                    match_value: Some(RouteMatch::String("a.example".into())),
                    action: "teleport".into(),
                    action_value: String::new(),
                    extra: Default::default(),
                }],
                ..Default::default()
            },
        ),
    ] {
        let result = build_router(&remote, &settings(), &dir, false).await;
        assert!(result.is_err(), "{name} must fail loudly");
        if let Ok(built) = result {
            built.abort();
        }
    }
}

#[tokio::test]
async fn private_block_and_toggles_apply_before_panel_routes() {
    let dir = temp_geo_dir();
    for name in [
        "geosite-category-ads-all.srs",
        "hagezi-normal.srs",
        "chn-adrules.srs",
    ] {
        copy_fixture(&dir, name);
    }
    let remote = NodeConfigResponse {
        custom_routes: vec![
            json!({"ip_cidr": ["127.0.0.0/8"], "outbound": "direct"}),
            json!({"domain_suffix": ["pangle.cn"], "outbound": "direct"}),
        ],
        ..Default::default()
    };
    let settings = RoutingConfig {
        block_ads: true,
        block_smtp: true,
        block_private: true,
        ..RoutingConfig::default()
    };
    let built = build_router(&remote, &settings, &dir, false)
        .await
        .expect("build router");
    // Private block wins over the custom direct route.
    assert_eq!(
        decide_ip(&built.router, "127.0.0.1:80"),
        RouteDecision::Block
    );
    assert_eq!(decide_ip(&built.router, "[::1]:80"), RouteDecision::Block);
    // Ads toggle wins over the custom direct route.
    assert_eq!(
        decide(&built.router, "www.pangle.cn", 443),
        RouteDecision::Block
    );
    // SMTP toggle.
    assert_eq!(
        decide(&built.router, "mail.example", 25),
        RouteDecision::Block
    );
    assert_eq!(
        decide(&built.router, "mail.example", 587),
        RouteDecision::Direct
    );
    built.abort();

    // Toggles off + private off: custom routes apply.
    let built = build_router(&remote, &settings_off(), &dir, false)
        .await
        .expect("build router");
    assert_eq!(
        decide_ip(&built.router, "127.0.0.1:80"),
        RouteDecision::Direct
    );
    assert_eq!(
        decide(&built.router, "www.pangle.cn", 443),
        RouteDecision::Direct
    );
    built.abort();
}

fn settings_off() -> RoutingConfig {
    RoutingConfig {
        block_private: false,
        ..RoutingConfig::default()
    }
}

#[tokio::test]
async fn loopback_dial_allowed_and_blocked() {
    let dir = temp_geo_dir();
    let echo = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind echo");
    let echo_addr = echo.local_addr().expect("echo addr");
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = echo.accept().await {
            let mut buffer = [0u8; 64];
            if let Ok(read) = stream.read(&mut buffer).await {
                let _ = stream.write_all(&buffer[..read]).await;
            }
        }
    });
    let remote = NodeConfigResponse {
        routes: vec![RouteConfig {
            id: 1,
            match_value: Some(RouteMatch::String("blocked.example".into())),
            action: "block".into(),
            action_value: String::new(),
            extra: Default::default(),
        }],
        ..Default::default()
    };
    let built = build_router(&remote, &settings(), &dir, false)
        .await
        .expect("build router");
    // Allowed: direct dial to loopback echo.
    let mut stream = built
        .router
        .dial_tcp_no_sniff(&ProxyTarget::Ip(echo_addr), None)
        .await
        .expect("dial echo");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0u8; 4];
    stream.read_exact(&mut buffer).await.expect("read echo");
    assert_eq!(&buffer, b"ping");
    // Blocked: domain rule refuses before dialling.
    let blocked = built
        .router
        .dial_tcp_no_sniff(&ProxyTarget::Domain("blocked.example".into(), 443), None)
        .await;
    assert!(blocked.is_err());
    built.abort();
}

#[tokio::test]
async fn geo_download_failure_keeps_old_and_bad_data_rejected() {
    let dir = temp_geo_dir();
    copy_fixture(&dir, "geosite-cn.srs");
    let spec = GeoSpec {
        file_name: "geosite-cn.srs".into(),
        // Unroutable local endpoint: download fails fast.
        url: "https://127.0.0.1:9/geosite-cn.srs".into(),
    };
    let mut store = GeoStore::new(dir.clone(), true);
    let rules = store
        .load(&spec, true)
        .await
        .expect("keep old data")
        .expect("rules present");
    assert!(!rules.is_empty());
    assert!(!store.changed);

    // No old data + failed download + required = loud error.
    let missing = GeoSpec {
        file_name: "geosite-zz.srs".into(),
        url: "https://127.0.0.1:9/geosite-zz.srs".into(),
    };
    let mut store = GeoStore::new(dir.clone(), false);
    assert!(store.load(&missing, true).await.is_err());
    // Optional (block category) = omitted, not an error.
    let mut store = GeoStore::new(dir.clone(), false);
    assert!(
        store
            .load(&missing, false)
            .await
            .expect("optional")
            .is_none()
    );

    // Corrupt / oversize data is rejected by parse validation.
    assert!(parse_geo(b"garbage", &spec).is_err());
    let oversize = vec![0u8; MAX_GEO_BYTES + 1];
    assert!(parse_geo(&oversize, &spec).is_err());
}

#[test]
fn category_validation_blocks_path_traversal() {
    assert!(geosite_spec("cn").is_ok());
    assert!(geosite_spec("../etc/passwd").is_err());
    assert!(geosite_spec("a/b").is_err());
    assert!(geosite_spec("").is_err());
    assert!(rule_set_spec("geosite-cn").is_ok());
    assert!(rule_set_spec("hagezi-normal").is_ok());
    assert!(rule_set_spec("unknown-set").is_err());
    assert!(rule_set_spec("geosite-cn.mrs").is_err());
}

#[test]
fn xray_native_outbound_settings_convert() {
    let outbounds = compile_outbounds(&[
        json!({"tag": "v", "protocol": "vless", "settings": {
            "vnext": [{"address": "example.com", "port": 443,
                       "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]}],
            "streamSettings": {"network": "ws", "security": "tls",
                               "wsSettings": {"path": "/ws"},
                               "tlsSettings": {"serverName": "example.com"}}
        }}),
        json!({"tag": "s", "protocol": "socks", "settings": {
            "servers": [{"address": "127.0.0.1", "port": 1080,
                         "users": [{"user": "u", "pass": "p"}]}]
        }}),
    ])
    .expect("convert xray outbounds");
    assert_eq!(outbounds.len(), 2);
    // ML-KEM encryption client is not wired: fail loudly.
    let result = compile_outbounds(&[json!({"tag": "v", "protocol": "vless", "settings": {
        "vnext": [{"address": "example.com", "port": 443,
                   "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                              "encryption": "mlkem768x25519plus.native.0rtt.x"}]}]
    }})]);
    assert!(result.is_err());
}

#[tokio::test]
async fn ipv4_mapped_ipv6_cannot_bypass_private_block() {
    let dir = temp_geo_dir();
    let remote = NodeConfigResponse::default();
    let settings = RoutingConfig::default(); // block_private on
    let built = build_router(&remote, &settings, &dir, false)
        .await
        .expect("build router");
    assert_eq!(
        decide_ip(&built.router, "[::ffff:127.0.0.1]:80"),
        RouteDecision::Block
    );
    assert_eq!(
        decide_ip(&built.router, "[::ffff:10.0.0.1]:80"),
        RouteDecision::Block
    );
    assert_eq!(
        decide_ip(&built.router, "[::ffff:8.8.8.8]:80"),
        RouteDecision::Direct
    );
    built.abort();
}

#[tokio::test]
async fn xray_domain_and_ip_lists_are_anded() {
    let dir = temp_geo_dir();
    let remote = NodeConfigResponse {
        custom_routes: vec![json!({
            "type": "field",
            "domain": ["domain:example.com"],
            "ip": ["203.0.113.0/24"],
            "outboundTag": "block"
        })],
        ..Default::default()
    };
    let built = build_router(&remote, &settings(), &dir, false)
        .await
        .expect("build router");
    // Domain target has no IP: the ip condition cannot match.
    assert_eq!(
        decide(&built.router, "www.example.com", 443),
        RouteDecision::Direct
    );
    // IP target in range but no domain (no sniff context): no match.
    assert_eq!(
        decide_ip(&built.router, "203.0.113.9:443"),
        RouteDecision::Direct
    );
    built.abort();
}

#[tokio::test]
async fn custom_config_merges_outbounds_rules_and_final() {
    let dir = temp_geo_dir();
    let custom_path = dir.join("custom.json");
    std::fs::write(
        &custom_path,
        serde_json::to_string(&json!({
            "outbounds": [
                {"tag": "file-out", "type": "socks", "server": "127.0.0.1", "server_port": 1081}
            ],
            "route": {
                "rules": [
                    {"domain_suffix": ["file.example"], "outbound": "file-out"},
                    {"ip_cidr": ["127.0.0.0/8"], "outbound": "file-out"}
                ],
                "final": "file-out"
            }
        }))
        .expect("render"),
    )
    .expect("write custom config");
    let remote = NodeConfigResponse::default();
    let settings = RoutingConfig {
        block_private: true,
        custom_config: Some(custom_path.to_string_lossy().into_owned()),
        ..RoutingConfig::default()
    };
    let built = build_router(&remote, &settings, &dir, false)
        .await
        .expect("build router");
    assert_eq!(
        decide(&built.router, "a.file.example", 443),
        RouteDecision::Proxy("file-out".into())
    );
    // route.final becomes the default outbound.
    assert_eq!(
        decide(&built.router, "other.example", 443),
        RouteDecision::Proxy("file-out".into())
    );
    // Private-IP block still wins over custom rules.
    assert_eq!(
        decide_ip(&built.router, "127.0.0.1:80"),
        RouteDecision::Block
    );
    built.abort();
}

#[tokio::test]
async fn custom_config_yaml_missing_and_malformed() {
    let dir = temp_geo_dir();
    let remote = NodeConfigResponse::default();

    // Missing file: warn + skip (xbnode semantics), router builds.
    let settings = RoutingConfig {
        block_private: false,
        custom_config: Some(dir.join("absent.json").to_string_lossy().into_owned()),
        ..RoutingConfig::default()
    };
    let built = build_router(&remote, &settings, &dir, false)
        .await
        .expect("missing custom config skips");
    assert_eq!(
        decide(&built.router, "a.example", 443),
        RouteDecision::Direct
    );
    built.abort();

    // YAML custom config with xray routing section.
    let yaml_path = dir.join("custom.yaml");
    std::fs::write(
        &yaml_path,
        "outbounds:\n  - tag: yaml-out\n    protocol: socks\n    settings:\n      server: 127.0.0.1\n      server_port: 1082\nrouting:\n  domainStrategy: AsIs\n  rules:\n    - type: field\n      domain: [\"yaml.example\"]\n      outboundTag: yaml-out\n",
    )
    .expect("write yaml");
    let settings = RoutingConfig {
        block_private: false,
        custom_config: Some(yaml_path.to_string_lossy().into_owned()),
        ..RoutingConfig::default()
    };
    let built = build_router(&remote, &settings, &dir, false)
        .await
        .expect("yaml custom config");
    assert_eq!(
        decide(&built.router, "yaml.example", 443),
        RouteDecision::Proxy("yaml-out".into())
    );
    built.abort();

    // Malformed and unsupported sections fail loudly by name.
    for (name, body) in [
        ("broken.json", "{not json"),
        ("bad-section.json", r#"{"inbounds": []}"#),
        (
            "bad-dns.json",
            r#"{"dns": {"servers": [{"tag": "d", "type": "https", "server": "1.1.1.1"}]}}"#,
        ),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write");
        let settings = RoutingConfig {
            block_private: false,
            custom_config: Some(path.to_string_lossy().into_owned()),
            ..RoutingConfig::default()
        };
        assert!(
            build_router(&remote, &settings, &dir, false).await.is_err(),
            "{name} must fail"
        );
    }
}

#[tokio::test]
async fn custom_config_dns_hosts_rewrites_direct() {
    let dir = temp_geo_dir();
    let custom_path = dir.join("custom.json");
    std::fs::write(
        &custom_path,
        r#"{"dns": {"hosts": {"pinned.example": ["127.0.0.1"]}}}"#,
    )
    .expect("write");
    let remote = NodeConfigResponse::default();
    let settings = RoutingConfig {
        block_private: false,
        custom_config: Some(custom_path.to_string_lossy().into_owned()),
        ..RoutingConfig::default()
    };
    let built = build_router(&remote, &settings, &dir, false)
        .await
        .expect("build router");
    // Default Direct is rewritten to the internal DNS-direct
    // outbound so pinned hosts resolve through the override.
    assert_eq!(
        decide(&built.router, "pinned.example", 443),
        RouteDecision::Proxy(DNS_DIRECT_TAG.into())
    );
    built.abort();
}

#[test]
fn chain_validation_rejects_unknown_self_cycle_and_conflicts() {
    let socks = |tag: &str, extra: Value| {
        let mut object = json!({
            "tag": tag, "type": "socks",
            "server": "127.0.0.1", "server_port": 1080
        });
        object
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        object
    };
    // Unknown target.
    assert!(compile_outbounds(&[socks("a", json!({"proxy_tag": "missing"}))]).is_err());
    // Self reference.
    assert!(compile_outbounds(&[socks("a", json!({"detour": "a"}))]).is_err());
    // Cycle.
    assert!(
        compile_outbounds(&[
            socks("a", json!({"proxy_tag": "b"})),
            socks("b", json!({"proxySettings": {"tag": "a"}})),
        ])
        .is_err()
    );
    // Conflicting chain fields.
    assert!(
        compile_outbounds(&[
            socks("a", json!({"proxy_tag": "b", "detour": "direct"})),
            socks("b", json!({})),
        ])
        .is_err()
    );
    // Block outbound cannot chain.
    assert!(
        compile_outbounds(&[json!({
            "tag": "blk", "type": "block", "detour": "direct"
        })])
        .is_err()
    );
    // Valid: chain to builtin direct, builtin block, and a shadow.
    let compiled = compile_outbounds(&[
        socks("a", json!({"proxy_tag": "direct"})),
        socks("b", json!({"proxy_tag": "block"})),
        socks("c", json!({"detour": "a"})),
        json!({"tag": "direct", "type": "direct", "detour": "b"}),
    ])
    .expect("valid chains compile");
    assert_eq!(compiled.len(), 4);
    assert_eq!(compiled[2].chain.as_deref(), Some("a"));
}

#[test]
fn wireguard_outbound_shapes_compile() {
    let key = |byte: u8| {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode([byte; 32])
    };
    // Panel structured.
    let compiled = compile_outbounds(&[json!({
        "tag": "warp", "protocol": "wireguard", "proxy_tag": "direct",
        "settings": {
            "secret_key": key(1),
            "local_address": ["172.16.0.2/32"],
            "peers": [{
                "public_key": key(2),
                "endpoint": "162.159.195.1:2408",
                "reserved": [1, 2, 3]
            }]
        }
    })])
    .expect("panel wireguard compiles");
    assert!(matches!(
        compiled[0].client,
        Some(CompiledClient::WireGuard(_))
    ));
    assert_eq!(compiled[0].chain.as_deref(), Some("direct"));
    // Raw sing-box flat.
    assert!(
        compile_outbounds(&[json!({
            "tag": "wg", "type": "wireguard",
            "server": "1.2.3.4", "server_port": 51820,
            "local_address": ["10.0.0.2/32"],
            "private_key": key(3), "peer_public_key": key(4)
        })])
        .is_ok()
    );
    // Missing local address fails loudly.
    assert!(
        compile_outbounds(&[json!({
            "tag": "wg", "type": "wireguard",
            "server": "1.2.3.4", "server_port": 51820,
            "private_key": key(3), "peer_public_key": key(4)
        })])
        .is_err()
    );
}

/// Minimal SOCKS5 server recording CONNECT targets; relays to the
/// requested target (loopback only in tests).
async fn spawn_fake_socks() -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let targets = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = targets.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let recorded = recorded.clone();
            tokio::spawn(async move {
                let mut greeting = [0u8; 3];
                if stream.read_exact(&mut greeting).await.is_err() {
                    return;
                }
                if stream.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut head = [0u8; 4];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let target = match head[3] {
                    0x01 => {
                        let mut rest = [0u8; 6];
                        if stream.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                        format!(
                            "{}.{}.{}.{}:{}",
                            rest[0],
                            rest[1],
                            rest[2],
                            rest[3],
                            u16::from_be_bytes([rest[4], rest[5]])
                        )
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut rest = vec![0u8; len[0] as usize + 2];
                        if stream.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                        let host = String::from_utf8_lossy(&rest[..len[0] as usize]).into_owned();
                        let port =
                            u16::from_be_bytes([rest[len[0] as usize], rest[len[0] as usize + 1]]);
                        format!("{host}:{port}")
                    }
                    _ => return,
                };
                recorded.lock().unwrap().push(target.clone());
                let Ok(mut remote) = tokio::net::TcpStream::connect(&target).await else {
                    let _ = stream
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                if stream
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
            });
        }
    });
    (addr, targets)
}

#[tokio::test]
async fn chained_outbound_dials_server_through_chain() {
    let dir = temp_geo_dir();
    // Echo target.
    let echo = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = echo.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    // Inner SOCKS server (outbound A's server) and chain SOCKS
    // server (outbound B's server). A is chained via B, so B's
    // server must see a CONNECT to A's server address.
    let (inner_addr, inner_targets) = spawn_fake_socks().await;
    let (chain_server_addr, chain_targets) = spawn_fake_socks().await;
    let remote = NodeConfigResponse {
        custom_outbounds: vec![
            json!({
                "tag": "a", "type": "socks",
                "server": "127.0.0.1", "server_port": inner_addr.port(),
                "proxy_tag": "b"
            }),
            json!({
                "tag": "b", "type": "socks",
                "server": "127.0.0.1", "server_port": chain_server_addr.port()
            }),
        ],
        ..Default::default()
    };
    let built = build_router(&remote, &settings(), &dir, false)
        .await
        .expect("build router");
    let a_addr = built.router.outbound_addr("a").expect("a listener");
    let mut stream = ::aerion::socks::connect_tcp(a_addr, &ProxyTarget::Ip(echo_addr))
        .await
        .expect("connect through chained outbound");
    stream.write_all(b"ping-chain").await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping-chain");
    assert_eq!(
        chain_targets.lock().unwrap().clone(),
        vec![format!("127.0.0.1:{}", inner_addr.port())],
        "chain server must be asked to dial A's server"
    );
    assert_eq!(
        inner_targets.lock().unwrap().clone(),
        vec![echo_addr.to_string()],
        "inner server must be asked to dial the final target"
    );
    built.abort();
}

#[tokio::test]
async fn custom_config_wireguard_endpoint_becomes_outbound() {
    use base64::Engine as _;
    let key = |byte: u8| base64::engine::general_purpose::STANDARD.encode([byte; 32]);
    let dir = temp_geo_dir();
    let custom_path = dir.join("custom.json");
    std::fs::write(
        &custom_path,
        json!({
            "endpoints": [{
                "type": "wireguard", "tag": "warp",
                "local_address": ["172.16.0.2/32"],
                "private_key": key(1),
                "peers": [{
                    "address": "162.159.195.1", "port": 2408,
                    "public_key": key(2),
                    "allowed_ips": ["0.0.0.0/0"],
                    "reserved": [1, 2, 3]
                }]
            }],
            "route": {"final": "warp"}
        })
        .to_string(),
    )
    .expect("write");
    let remote = NodeConfigResponse::default();
    let settings = RoutingConfig {
        block_private: false,
        custom_config: Some(custom_path.to_string_lossy().into_owned()),
        ..RoutingConfig::default()
    };
    let built = build_router(&remote, &settings, &dir, false)
        .await
        .expect("build router with wireguard endpoint");
    assert_eq!(
        decide(&built.router, "example.com", 443),
        RouteDecision::Proxy("warp".into())
    );
    assert!(built.router.outbound_addr("warp").is_some());
    built.abort();
}

#[test]
fn xhttp_mux_encryption_outbound_shapes_compile() {
    use base64::Engine as _;
    let public = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
    // Xray native settings: packet-up XHTTP + ML-KEM encryption +
    // xray mux.
    let compiled = compile_outbounds(&[json!({
        "tag": "v", "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": "example.com", "port": 443,
                "users": [{
                    "id": "11111111-2222-4333-8444-555555555555",
                    "encryption": format!("mlkem768x25519plus.native.0rtt.{public}")
                }]
            }],
            "streamSettings": {
                "network": "xhttp", "security": "tls",
                "tlsSettings": {"serverName": "example.com"},
                "xhttpSettings": {
                    "path": "/xhttp", "host": "example.com",
                    "mode": "packet-up",
                    "extra": {"scMaxEachPostBytes": 100000}
                }
            },
            "mux": {"enabled": true, "concurrency": 8}
        }
    })])
    .expect("xray xhttp+encryption+mux compiles");
    assert_eq!(compiled.len(), 1);
    // Sing-box shape: stream-up + sing-mux multiplex + encryption.
    assert!(
        compile_outbounds(&[json!({
            "tag": "v2", "type": "vless",
            "server": "example.com", "server_port": 443,
            "uuid": "11111111-2222-4333-8444-555555555555",
            "encryption": format!("mlkem768x25519plus.native.0rtt.{public}"),
            "tls": {"enabled": true, "server_name": "example.com"},
            "transport": {"type": "xhttp", "path": "/xhttp", "mode": "stream-up"},
            "multiplex": {"enabled": true, "protocol": "yamux", "max_streams": 8, "padding": true}
        })])
        .is_ok()
    );
    // Brutal multiplex fails loudly.
    assert!(
        compile_outbounds(&[json!({
            "tag": "v3", "type": "vless",
            "server": "example.com", "server_port": 443,
            "uuid": "11111111-2222-4333-8444-555555555555",
            "multiplex": {"enabled": true, "brutal": {"enabled": true, "up_mbps": 100}}
        })])
        .is_err()
    );
    // Invalid encryption fails at compile, not first connection.
    assert!(
        compile_outbounds(&[json!({
            "tag": "v4", "type": "vless",
            "server": "example.com", "server_port": 443,
            "uuid": "11111111-2222-4333-8444-555555555555",
            "encryption": "mlkem768x25519plus.native.0rtt.not-a-key"
        })])
        .is_err()
    );
}

#[tokio::test]
async fn geo_refresh_gate_skips_unchanged_and_detects_change() {
    let dir = temp_geo_dir();
    copy_fixture(&dir, "geosite-cn.srs");
    let remote = NodeConfigResponse {
        routes: vec![RouteConfig {
            id: 1,
            match_value: Some(RouteMatch::String("geosite:cn".into())),
            action: "block".into(),
            action_value: String::new(),
            extra: Default::default(),
        }],
        ..Default::default()
    };
    let settings = settings();
    // No build recorded yet: refresh is due.
    assert!(geo_refresh_due(&remote, &settings, &dir).await);
    let built = build_router(&remote, &settings, &dir, false)
        .await
        .expect("build router");
    built.abort();
    // Unchanged and fresh: the hourly rebuild is skipped.
    assert!(!geo_refresh_due(&remote, &settings, &dir).await);
    // A changed geo file makes it due again.
    let path = dir.join("geosite-cn.srs");
    let mut bytes = std::fs::read(&path).expect("read fixture");
    bytes.push(0);
    std::fs::write(&path, &bytes).expect("rewrite geo file");
    assert!(geo_refresh_due(&remote, &settings, &dir).await);
    // A vanished geo file is due (rebuild re-downloads / errors).
    std::fs::remove_file(&path).expect("remove geo file");
    assert!(geo_refresh_due(&remote, &settings, &dir).await);
}

#[tokio::test]
async fn geo_refresh_gate_tracks_custom_config_and_local_rule_set() {
    let dir = temp_geo_dir();
    copy_fixture(&dir, "local-ads.srs");
    let custom_path = dir.join("custom.json");
    std::fs::write(
        &custom_path,
        json!({
            "route": {
                "rule_set": [
                    {"tag": "local-ads", "type": "local", "format": "binary", "path": "local-ads.srs"}
                ],
                "rules": [
                    {"rule_set": ["local-ads"], "outbound": "block"}
                ]
            }
        })
        .to_string(),
    )
    .expect("write custom config");
    let remote = NodeConfigResponse::default();
    let settings = RoutingConfig {
        block_private: false,
        custom_config: Some(custom_path.to_string_lossy().into_owned()),
        ..RoutingConfig::default()
    };
    let built = build_router(&remote, &settings, &dir, false)
        .await
        .expect("build router");
    built.abort();
    // Nothing changed: hourly rebuild is skipped.
    assert!(!geo_refresh_due(&remote, &settings, &dir).await);
    // Editing the local rule-set file alone must make the gate
    // due; previously only custom_config itself was tracked, so
    // this change never hot-swapped.
    let set_path = dir.join("local-ads.srs");
    let mut bytes = std::fs::read(&set_path).expect("read rule set");
    bytes.push(0);
    std::fs::write(&set_path, &bytes).expect("rewrite rule set");
    assert!(geo_refresh_due(&remote, &settings, &dir).await);
}

#[tokio::test]
async fn geo_refresh_gate_retries_failed_and_stale() {
    let dir = temp_geo_dir();
    copy_fixture(&dir, "geosite-cn.srs");
    let remote = NodeConfigResponse::default();
    let settings = settings();
    let path = dir.join("geosite-cn.srs");
    let fingerprint = file_fingerprint(&path).await.expect("fingerprint");
    let key = (dir.clone(), router_config_key(&remote, &settings));
    // Failed load last build: hourly retry is preserved.
    geo_registry().lock().expect("registry").insert(
        key.clone(),
        vec![(
            path.clone(),
            GeoFileState {
                fingerprint: Some(fingerprint),
                failed: true,
                stale_triggers: true,
                stale_after: None,
                content_hash: None,
            },
        )],
    );
    assert!(geo_refresh_due(&remote, &settings, &dir).await);
    // Fresh and clean: not due.
    geo_registry().lock().expect("registry").insert(
        key.clone(),
        vec![(
            path.clone(),
            GeoFileState {
                fingerprint: Some(fingerprint),
                failed: false,
                stale_triggers: true,
                stale_after: None,
                content_hash: None,
            },
        )],
    );
    assert!(!geo_refresh_due(&remote, &settings, &dir).await);
    // Same file aged past the weekly bound: due for re-download.
    let old = SystemTime::now() - GEO_STALE_AFTER - Duration::from_secs(60);
    let file = std::fs::File::options()
        .write(true)
        .open(&path)
        .expect("open geo file");
    file.set_modified(old).expect("age geo file");
    drop(file);
    let aged = file_fingerprint(&path).await.expect("aged fingerprint");
    geo_registry().lock().expect("registry").insert(
        key,
        vec![(
            path,
            GeoFileState {
                fingerprint: Some(aged),
                failed: false,
                stale_triggers: true,
                stale_after: None,
                content_hash: None,
            },
        )],
    );
    assert!(geo_refresh_due(&remote, &settings, &dir).await);
}

#[tokio::test]
async fn parsed_geo_cache_shares_across_builds() {
    let dir = temp_geo_dir();
    copy_fixture(&dir, "geosite-cn.srs");
    let spec = geosite_spec("cn").expect("spec");
    let mut first = GeoStore::new(dir.clone(), false);
    let rules = first.load(&spec, true).await.expect("load").expect("rules");
    // A second store (another node / rebuild) gets the same Arc
    // instead of re-reading and re-parsing the file.
    let mut second = GeoStore::new(dir, false);
    let shared = second
        .load(&spec, true)
        .await
        .expect("load")
        .expect("rules");
    assert!(Arc::ptr_eq(&rules, &shared));
}

#[test]
fn sidecar_body_is_capped_across_chunks() {
    let mut body = Vec::new();
    // Exactly at the cap across two chunks is admitted.
    push_sidecar_chunk(&mut body, &vec![b'a'; MAX_SIDECAR_BYTES - 1], "geo.srs")
        .expect("under cap");
    push_sidecar_chunk(&mut body, b"b", "geo.srs").expect("at cap");
    assert_eq!(body.len(), MAX_SIDECAR_BYTES);
    // One more byte is rejected and not appended.
    let error = push_sidecar_chunk(&mut body, b"c", "geo.srs").expect_err("over cap");
    assert!(error.to_string().contains("exceeds size limit"), "{error}");
    assert_eq!(body.len(), MAX_SIDECAR_BYTES);
    // A single oversize chunk is rejected whole.
    let mut body = Vec::new();
    assert!(push_sidecar_chunk(&mut body, &vec![b'a'; MAX_SIDECAR_BYTES + 1], "geo.srs").is_err());
    assert!(body.is_empty());
}

#[test]
fn sidecar_hash_token_parsing() {
    let hash = "a".repeat(64);
    assert_eq!(
        sidecar_expected_hash(format!("{hash}  geosite-cn.srs\n").as_bytes()),
        Some(hash.as_str())
    );
    assert_eq!(sidecar_expected_hash(hash.as_bytes()), Some(hash.as_str()));
    // No usable sidecar: empty, HTML error page, short/non-hex.
    assert_eq!(sidecar_expected_hash(b""), None);
    assert_eq!(sidecar_expected_hash(b"<html>not found</html>"), None);
    assert_eq!(sidecar_expected_hash(b"abc123"), None);
    assert_eq!(sidecar_expected_hash(&[0xff; 64]), None);
}

#[tokio::test]
async fn empty_domain_keyword_and_inverted_and_child_are_rejected() {
    let dir = temp_geo_dir();
    // Empty keyword substring-matches every domain (catch-all).
    let remote = NodeConfigResponse {
        custom_routes: vec![json!({"domain_keyword": [""], "action": "reject"})],
        ..Default::default()
    };
    let result = build_router(&remote, &settings(), &dir, false).await;
    let error = match result {
        Ok(built) => {
            built.abort();
            panic!("empty domain_keyword must be rejected");
        }
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("domain_keyword"), "{error:#}");

    // First logical-AND child inverted: previously overwritten
    // by the parent invert and silently dropped.
    let remote = NodeConfigResponse {
        custom_routes: vec![json!({
            "type": "logical", "mode": "and", "action": "reject",
            "rules": [
                {"domain_suffix": ["example.com"], "invert": true},
                {"network": ["udp"]}
            ]
        })],
        ..Default::default()
    };
    let result = build_router(&remote, &settings(), &dir, false).await;
    let error = match result {
        Ok(built) => {
            built.abort();
            panic!("inverted AND child must be rejected");
        }
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("inverted child"), "{error:#}");

    // Parent invert over plain children still compiles.
    let remote = NodeConfigResponse {
        custom_routes: vec![json!({
            "type": "logical", "mode": "and", "invert": true, "action": "reject",
            "rules": [
                {"domain_suffix": ["example.com"]},
                {"network": ["udp"]}
            ]
        })],
        ..Default::default()
    };
    let built = build_router(&remote, &settings(), &dir, false)
        .await
        .expect("parent invert compiles");
    built.abort();
}

#[test]
fn rule_set_update_interval_overflow_is_explicit_error() {
    // Normal forms still parse.
    assert_eq!(
        parse_rule_set_update_interval(None, "t").expect("default"),
        Duration::from_secs(24 * 3600)
    );
    assert_eq!(
        parse_rule_set_update_interval(Some(&json!("24h")), "t").expect("24h"),
        Duration::from_secs(24 * 3600)
    );
    assert_eq!(
        parse_rule_set_update_interval(Some(&json!(3600)), "t").expect("secs"),
        Duration::from_secs(3600)
    );
    // amount * unit overflowing u64: explicit error, no wrap/panic.
    for text in [
        format!("{}d", u64::MAX / 86400 + 1),
        format!("{}h", u64::MAX / 3600 + 1),
        format!("{}m", u64::MAX / 60 + 1),
    ] {
        let error = parse_rule_set_update_interval(Some(&json!(text)), "t")
            .expect_err("overflowing interval must error");
        assert!(error.to_string().contains("overflows"), "{error}");
    }
    // Largest non-overflowing day count still works; zero rejected.
    assert!(
        parse_rule_set_update_interval(Some(&json!(format!("{}d", u64::MAX / 86400))), "t").is_ok()
    );
    assert!(parse_rule_set_update_interval(Some(&json!("0h")), "t").is_err());
}

#[test]
fn geo_redirect_private_target_decision() {
    // Initial operator URL: private allowed (logged), state set.
    assert_eq!(geo_hop_private_allowed(true, true, false, true), Ok(true));
    assert_eq!(geo_hop_private_allowed(true, true, false, false), Ok(false));
    // Redirect to a different authority resolving private: blocked,
    // even when the initial target was operator-private.
    assert!(geo_hop_private_allowed(false, false, false, true).is_err());
    assert!(geo_hop_private_allowed(false, false, true, true).is_err());
    // Same-authority redirect rebinding a public initial host to
    // private: blocked.
    assert!(geo_hop_private_allowed(false, true, false, true).is_err());
    // Same host+port redirect from an operator-private initial
    // target inherits the allowance.
    assert_eq!(geo_hop_private_allowed(false, true, true, true), Ok(true));
    // Public redirect targets always pass.
    assert_eq!(
        geo_hop_private_allowed(false, false, false, false),
        Ok(false)
    );
    assert!(geo_host_is_localhost("localhost"));
    assert!(geo_host_is_localhost("foo.localhost."));
    assert!(!geo_host_is_localhost("localhost.example.com"));
}

#[tokio::test]
async fn geo_fetch_rejects_non_https_and_private_redirect_hop() {
    // Non-https initial URL fails before any connection.
    let error = match fetch_geo_url("http://127.0.0.1:9/x.srs", 1024, "x.srs").await {
        Ok(_) => panic!("http geo URL must fail"),
        Err(error) => error.into_anyhow(),
    };
    assert!(error.to_string().contains("non-https"), "{error}");
    // A redirect hop (not initial) to a private literal is
    // rejected by resolve_geo_hop before connecting.
    let url = reqwest::Url::parse("https://127.0.0.1:8443/x.srs").expect("url");
    let authority = ("example.com".to_string(), 443);
    let error = match resolve_geo_hop(&url, false, &authority, false).await {
        Ok(_) => panic!("private redirect hop must fail"),
        Err(error) => error.into_anyhow(),
    };
    assert!(error.to_string().contains("blocked"), "{error}");
    // The same target as the operator-chosen initial URL is
    // allowed and reports the private allowance state.
    let (_pin, allowed) = resolve_geo_hop(&url, true, &("127.0.0.1".to_string(), 8443), false)
        .await
        .expect("operator initial private URL allowed");
    assert!(allowed);
}

/// H1 regression: chain UDP replies arrive from the SOCKS UDP
/// association relay endpoint, whose port differs from the SOCKS
/// TCP listener (`chain_addr`). Validating replies against
/// `chain_addr` dropped every legitimate reply; a forged reply
/// from any other source must still be dropped.
#[tokio::test]
#[ignore = "sandbox blocks UDP send (EPERM); run on a real host"]
async fn chain_udp_relay_accepts_association_bind_source_and_drops_forged() {
    // Fake SOCKS server: TCP listener is `chain_addr`; the UDP
    // association relay socket binds a different ephemeral port.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind socks");
    let chain_addr = listener.local_addr().expect("chain addr");
    let relay_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind relay udp");
    let bind_addr = relay_udp.local_addr().expect("bind addr");
    assert_ne!(
        bind_addr.port(),
        chain_addr.port(),
        "test requires relay port != chain listener port"
    );
    let forged_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind forged udp");
    tokio::spawn(async move {
        let Ok((mut control, _)) = listener.accept().await else {
            return;
        };
        // Greeting: VER, NMETHODS, METHODS...
        let mut greeting = [0u8; 2];
        if control.read_exact(&mut greeting).await.is_err() {
            return;
        }
        let mut methods = vec![0u8; greeting[1] as usize];
        if control.read_exact(&mut methods).await.is_err() {
            return;
        }
        // Request: VER, CMD=UDP ASSOCIATE, RSV, ATYP, addr, port.
        let mut head = [0u8; 4];
        if control.read_exact(&mut head).await.is_err() || head[1] != 0x03 {
            return;
        }
        let addr_len = match head[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut len = [0u8; 1];
                if control.read_exact(&mut len).await.is_err() {
                    return;
                }
                len[0] as usize
            }
            _ => return,
        };
        let mut rest = vec![0u8; addr_len + 2];
        if control.read_exact(&mut rest).await.is_err() {
            return;
        }
        // Method selection first (the loopback client pipelines
        // greeting+request and reads [5,0] before the reply),
        // then the reply names the relay UDP endpoint
        // (different port).
        let mut reply = vec![5, 0, 5, 0, 0, 1];
        match bind_addr.ip() {
            std::net::IpAddr::V4(ip) => reply.extend_from_slice(&ip.octets()),
            _ => unreachable!(),
        }
        reply.extend_from_slice(&bind_addr.port().to_be_bytes());
        if control.write_all(&reply).await.is_err() {
            return;
        }
        let mut buffer = vec![0u8; 65535];
        if let Ok((read, peer)) = relay_udp.recv_from(&mut buffer).await
            && let Ok((target, payload)) = ::aerion::uot::parse_socks_udp_packet(&buffer[..read])
        {
            // Forged reply from a different source first: the
            // relay must drop it, not forward it to the client.
            if let Ok(forged) = ::aerion::uot::encode_socks_udp_packet(&target, b"forged") {
                let _ = forged_udp.send_to(&forged, peer).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Ok(echo) = ::aerion::uot::encode_socks_udp_packet(&target, payload) {
                let _ = relay_udp.send_to(&echo, peer).await;
            }
        }
        // Keep the control connection open until the test ends.
        let mut byte = [0u8; 1];
        let _ = control.read(&mut byte).await;
    });

    let tasks = crate::task_registry::TaskRegistry::new();
    let target = ProxyTarget::Ip("203.0.113.9:53".parse().expect("target"));
    let relay_port = spawn_chain_udp_relay(chain_addr, target, &tasks)
        .await
        .expect("spawn chain udp relay");
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    client
        .send_to(b"ping-chain", ("127.0.0.1", relay_port))
        .await
        .expect("send via chain relay");
    let mut buffer = vec![0u8; 65535];
    let (read, _from) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
        .await
        .expect("legitimate chain UDP reply must not be dropped")
        .expect("recv chain reply");
    assert_eq!(
        &buffer[..read],
        b"ping-chain",
        "first forwarded reply must be the legitimate echo, not the forged packet"
    );
    tasks.abort_all();
}

#[test]
fn chain_udp_reply_source_validation_uses_bind_not_chain_addr() {
    let bind: SocketAddr = "127.0.0.1:41000".parse().expect("bind");
    let chain_addr: SocketAddr = "127.0.0.1:1080".parse().expect("chain");
    assert!(chain_udp_reply_source_allowed(bind, bind));
    assert!(!chain_udp_reply_source_allowed(chain_addr, bind));
    assert!(!chain_udp_reply_source_allowed(
        "127.0.0.1:41001".parse().expect("forged"),
        bind
    ));
    // IPv4-mapped form of the same endpoint still matches.
    assert!(chain_udp_reply_source_allowed(
        "[::ffff:127.0.0.1]:41000".parse().expect("mapped"),
        bind
    ));
}

#[test]
fn audit15_raw_direct_block_extra_fields_rejected() {
    // M-C: dial fields on raw direct/freedom/blackhole must
    // fail loudly, placeholders exempt.
    for value in [
        json!({"tag": "d", "type": "direct", "domain_resolver": "x"}),
        json!({"tag": "d", "type": "freedom", "domainStrategy": "UseIPv4"}),
        json!({"tag": "d", "type": "freedom", "settings": {"domainStrategy": "UseIPv4"}}),
        json!({"tag": "d", "type": "blackhole", "routing_mark": 7}),
        json!({"tag": "d", "type": "block", "interface_name": "eth1"}),
    ] {
        assert!(compile_outbounds(&[value]).is_err());
    }
    assert!(
        compile_outbounds(&[json!({"tag": "d", "type": "direct", "domain_resolver": null})])
            .is_ok()
    );
    assert!(compile_outbounds(&[json!({"tag": "d", "type": "direct"})]).is_ok());
}

#[test]
fn audit15_xray_unknown_keys_rejected() {
    // M-D: ws/grpc sub-objects, server/user keys, mux.enabled
    // type, misplaced stream blocks.
    let base = |stream: Value| {
        json!({"tag": "v", "protocol": "vless", "settings": {
            "vnext": [{"address": "example.com", "port": 443,
                       "users": [{"id": "11111111-2222-3333-4444-555555555555"}]}],
            "streamSettings": stream
        }})
    };
    assert!(
        compile_outbounds(&[base(
            json!({"network": "ws", "wsSettings": {"path": "/", "maxEarlyData": 2048}})
        )])
        .is_err()
    );
    assert!(
        compile_outbounds(&[base(
            json!({"network": "grpc", "grpcSettings": {"serviceName": "s", "multiMode": true}})
        )])
        .is_err()
    );
    assert!(
        compile_outbounds(&[base(json!({"network": "tcp", "wsSettings": {"path": "/"}}))]).is_err()
    );
    assert!(
        compile_outbounds(&[base(
            json!({"network": "ws", "security": "none", "tlsSettings": {"serverName": "x"}})
        )])
        .is_err()
    );
    assert!(
        compile_outbounds(&[base(json!({"network": "ws", "wsSettings": {"path": "/"}}))]).is_ok()
    );
    let mut user_extra = base(json!({"network": "tcp"}));
    user_extra["settings"]["vnext"][0]["users"][0]["email"] = json!("a@b.c");
    assert!(compile_outbounds(&[user_extra]).is_err());
    let mut mux_string = base(json!({"network": "tcp"}));
    mux_string["settings"]["mux"] = json!({"enabled": "true"});
    assert!(compile_outbounds(&[mux_string]).is_err());
}

#[test]
fn audit16_wrong_typed_known_fields_rejected() {
    // M3: correct-position blocks / known fields with wrong
    // types must bail, not read as empty/absent.
    let base = |stream: Value| {
        json!({"tag": "v", "protocol": "vless", "settings": {
            "vnext": [{"address": "example.com", "port": 443,
                       "users": [{"id": "11111111-2222-3333-4444-555555555555"}]}],
            "streamSettings": stream
        }})
    };
    for value in [
        base(json!({"network": "ws", "wsSettings": "/path"})),
        base(json!({"network": "tcp", "security": "tls", "tlsSettings": "example.com"})),
        base(json!({"network": "xhttp", "xhttpSettings": "stream-up"})),
        base(json!({"network": "xhttp",
                    "xhttpSettings": {"path": "/a"},
                    "splithttpSettings": {"path": "/b"}})),
        json!({"tag": "f", "protocol": "freedom", "settings": "domainStrategy=UseIPv4"}),
        json!({"tag": "s", "protocol": "socks", "settings": {
            "servers": [{"address": "127.0.0.1", "port": 1080,
                         "users": {"user": "u", "pass": "p"}}]}}),
        json!({"tag": "d", "type": "direct", "port": 443, "server_port": null}),
        json!({"tag": "x", "type": "vless", "server": "example.com",
               "port": 443, "server_port": 8443,
               "uuid": "11111111-2222-3333-4444-555555555555"}),
    ] {
        assert!(compile_outbounds(&[value]).is_err());
    }
    let mut flow_object = base(json!({"network": "tcp"}));
    flow_object["settings"]["vnext"][0]["users"][0]["flow"] = json!({"x": 1});
    assert!(compile_outbounds(&[flow_object]).is_err());
    // Placeholders stay exempt; mux.concurrency:null included.
    let mut mux_null = base(json!({"network": "tcp"}));
    mux_null["settings"]["mux"] = json!({"enabled": false, "concurrency": null});
    assert!(compile_outbounds(&[mux_null]).is_ok());
}

#[tokio::test]
async fn audit16_route_wrong_typed_bools_rejected() {
    // M4: invert:"true" must not compile as non-inverted.
    let tags: BTreeSet<String> = BTreeSet::new();
    let dir = temp_geo_dir();
    let mut geo = GeoStore::new(dir.clone(), false);
    for value in [
        json!({"outbound": "direct", "domain": ["example.com"], "invert": "true"}),
        json!({"outbound": "direct", "ip_is_private": "true"}),
        json!({"action": 123, "outbound": "direct", "domain": ["example.com"]}),
        json!({"action": "direct", "outbound": 123, "domain": ["example.com"]}),
        json!({"type": 123, "outbound": "direct", "domain": ["example.com"]}),
        json!({"type": "field", "outboundTag": "direct",
               "domain": ["example.com"], "domainMatcher": "garbage"}),
    ] {
        assert!(
            compile_custom_routes(&[value], &tags, &mut geo)
                .await
                .is_err(),
            "wrong-typed route field must bail"
        );
    }
    assert!(
        compile_custom_routes(
            &[json!({"outbound": "direct", "domain": ["example.com"], "invert": true})],
            &tags,
            &mut geo,
        )
        .await
        .is_ok()
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn audit17_logical_parent_condition_rejected() {
    // audit17 M3: parent-level conditions on a logical rule
    // were silently dropped; they must fail loudly, while
    // placeholder parent fields stay accepted.
    let dir = temp_geo_dir();
    let remote = NodeConfigResponse {
        custom_routes: vec![json!({
            "type": "logical", "mode": "and", "outbound": "block",
            "domain_suffix": ["example.com"],
            "rules": [{"network": ["udp"]}]
        })],
        ..Default::default()
    };
    let error = build_router(&remote, &settings(), &dir, false)
        .await
        .err()
        .expect("logical parent condition must fail");
    assert!(
        format!("{error:#}").contains("parent condition"),
        "unexpected error: {error:#}"
    );
    // audit24 M1: a placeholder parent condition is written
    // intent the compiler cannot honour; it rejects like a
    // real one instead of silently widening to the children.
    // null stays absent.
    let remote = NodeConfigResponse {
        custom_routes: vec![json!({
            "type": "logical", "mode": "and", "outbound": "block",
            "domain_suffix": "",
            "rules": [{"network": ["udp"]}]
        })],
        ..Default::default()
    };
    assert!(
        build_router(&remote, &settings(), &dir, false)
            .await
            .is_err(),
        "placeholder parent condition must reject"
    );
    let remote = NodeConfigResponse {
        custom_routes: vec![json!({
            "type": "logical", "mode": "and", "outbound": "block",
            "domain_suffix": null,
            "rules": [{"network": ["udp"]}]
        })],
        ..Default::default()
    };
    let built = build_router(&remote, &settings(), &dir, false)
        .await
        .expect("null parent condition is absent");
    built.abort();
}

#[test]
fn audit19_duplicate_key_scanner_depth_capped() {
    // M1: a multi-MB run of open brackets must not grow the
    // scanner stack without bound; past the serde depth cap
    // the scanner abstains and serde rejects the input.
    let deep = "[".repeat(1_000_000);
    assert_eq!(find_duplicate_json_key(&deep), None);
    assert!(serde_json::from_str::<serde_json::Value>(&deep).is_err());
    // Escape-spelled duplicate still collides.
    assert_eq!(
        find_duplicate_json_key("{\"a\":1,\"\\u0061\":2}").as_deref(),
        Some("a")
    );
    // Sibling objects may reuse keys.
    assert_eq!(
        find_duplicate_json_key(r#"{"a":{"x":1},"b":{"x":2}}"#),
        None
    );
}

#[test]
fn audit23_long_duplicate_key_literal_vs_escape() {
    let key = "k".repeat(300);
    let escaped = format!("\\u{:04x}{}", 'k' as u32, "k".repeat(299));
    let text = format!("{{\"{key}\":1,\"{escaped}\":2}}");
    assert!(find_duplicate_json_key(&text).is_some());
}

#[tokio::test]
async fn audit28_invert_two_binary_sets_negates_union() {
    let dir = temp_geo_dir();
    copy_fixture(&dir, "geosite-cn.srs");
    copy_fixture(&dir, "geosite-ads.srs");
    let remote = NodeConfigResponse {
        custom_routes: vec![json!({
            "rule_set": ["geosite-cn", "geosite-ads"],
            "invert": true,
            "outbound": "block"
        })],
        ..Default::default()
    };
    let built = build_router(&remote, &settings(), &dir, false)
        .await
        .expect("build router");
    // In either set -> inverted rule does not fire.
    assert_eq!(
        decide(&built.router, "www.pangle.cn", 443),
        RouteDecision::Direct
    );
    // In neither -> fires.
    assert_eq!(
        decide(&built.router, "unmatched.example", 443),
        RouteDecision::Block
    );
    built.abort();
}
