use super::*;
use crate::config::PanelConfig;

#[test]
fn parses_base_config_numbers() {
    let cfg = BaseConfig {
        push_interval: Some(serde_json::json!(120)),
        pull_interval: Some(serde_json::json!("30")),
        ..Default::default()
    };
    assert_eq!(cfg.push_interval_seconds(), Some(120));
    assert_eq!(cfg.pull_interval_seconds(), Some(30));
}

#[test]
fn parses_route_match_from_string() {
    let route: RouteConfig = serde_json::from_value(serde_json::json!({
        "id": 1,
        "match": r" protocol:tcp , regexp:^example\.com$ ",
        "action": "block",
        "action_value": ""
    }))
    .expect("parse route");
    assert_eq!(
        route.match_value,
        Some(RouteMatch::String(
            r" protocol:tcp , regexp:^example\.com$ ".to_string()
        ))
    );
}

#[test]
fn parses_route_match_from_array() {
    let route: RouteConfig = serde_json::from_value(serde_json::json!({
        "id": 2,
        "match": [r"regexp:^example\.org$", "protocol:udp"],
        "action": "block",
        "action_value": ""
    }))
    .expect("parse route");
    assert_eq!(
        route.match_value,
        Some(RouteMatch::Strings(vec![
            r"regexp:^example\.org$".to_string(),
            "protocol:udp".to_string()
        ]))
    );
}

#[test]
fn accepts_nulls_in_node_config_response() {
    let config: NodeConfigResponse = serde_json::from_str(
        r#"{
            "protocol": "anytls",
            "listen_ip": "0.0.0.0",
            "server_port": 443,
            "network": null,
            "networkSettings": null,
            "server_name": "node.example.com",
            "tls": null,
            "tls_settings": {
                "server_name": "node.example.com",
                "allow_insecure": false,
                "ech": null
            },
            "multiplex": null,
            "host": null,
            "cipher": null,
            "plugin": null,
            "plugin_opts": null,
            "server_key": null,
            "flow": null,
            "decryption": null,
            "version": null,
            "up_mbps": null,
            "down_mbps": null,
            "obfs": null,
            "obfs-password": null,
            "congestion_control": null,
            "auth_timeout": null,
            "zero_rtt_handshake": null,
            "heartbeat": null,
            "transport": null,
            "traffic_pattern": null,
            "nonce_pattern": null,
            "alpn": null,
            "packet_encoding": null,
            "global_padding": null,
            "authenticated_length": null,
            "fallbacks": null,
            "fallback": null,
            "fallback_for_alpn": null,
            "ignoreClientBandwidth": null,
            "masquerade": null,
            "udpRelayMode": null,
            "udpOverStream": null,
            "padding_scheme": null,
            "routes": null,
            "custom_outbounds": null,
            "custom_routes": null,
            "cert_config": {
                "cert_mode": "file",
                "cert_path": "/etc/ssl/private/fullchain.pem",
                "key_path": "/etc/ssl/private/privkey.pem"
            },
            "base_config": {
                "push_interval": 60,
                "pull_interval": 60
            }
        }"#,
    )
    .expect("parse config");
    assert_eq!(config.listen_ip, "0.0.0.0");
    assert_eq!(config.server_name, "node.example.com");
    assert_eq!(config.network, "");
    assert!(config.network_settings.is_none());
    assert!(config.tls.is_none());
    assert!(config.multiplex.is_none());
    assert_eq!(config.host, "");
    assert_eq!(config.cipher, "");
    assert_eq!(config.plugin, "");
    assert_eq!(config.plugin_opts, "");
    assert_eq!(config.server_key, "");
    assert_eq!(config.flow, "");
    assert_eq!(config.decryption, "");
    assert!(config.version.is_none());
    assert!(config.up_mbps.is_none());
    assert!(config.down_mbps.is_none());
    assert!(config.obfs.is_none());
    assert_eq!(config.obfs_password, "");
    assert_eq!(config.congestion_control, "");
    assert_eq!(config.auth_timeout, "");
    assert!(!config.zero_rtt_handshake);
    assert_eq!(config.heartbeat, "");
    assert!(config.transport.is_none());
    assert_eq!(config.traffic_pattern, "");
    assert_eq!(config.nonce_pattern, "");
    assert!(config.alpn.is_empty());
    assert_eq!(config.packet_encoding, "");
    assert!(!config.global_padding);
    assert!(!config.authenticated_length);
    assert!(config.fallbacks.is_none());
    assert!(config.fallback.is_none());
    assert!(config.fallback_for_alpn.is_none());
    assert!(!config.ignore_client_bandwidth);
    assert!(config.masquerade.is_none());
    assert_eq!(config.udp_relay_mode, "");
    assert!(!config.udp_over_stream);
    assert!(config.padding_scheme.is_empty());
    assert!(config.routes.is_empty());
    assert!(config.custom_outbounds.is_empty());
    assert!(config.custom_routes.is_empty());
    assert_eq!(
        config
            .cert_config
            .as_ref()
            .expect("cert config")
            .cert_mode(),
        "file"
    );
}

#[test]
fn accepts_string_ports_in_node_config_response() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "listen_ip": "0.0.0.0",
        "server_port": "443",
        "tls_settings": {
            "serverPort": "8443"
        },
        "reality_settings": {
            "server_port": "7443"
        }
    }))
    .expect("parse config");

    assert_eq!(config.server_port, 443);
    assert_eq!(config.tls_settings.server_port, 8443);
    assert_eq!(config.reality_settings.server_port, 7443);
}

#[test]
fn ech_fields_mark_remote_config_as_ech_enabled() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "anytls",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "network": "tcp",
        "networkSettings": {
            "header": {
                "type": "none"
            }
        },
        "server_name": "node.example.com",
        "tls_settings": {
            "server_name": "node.example.com",
            "allow_insecure": false,
            "ech": {
                "enabled": false,
                "config_path": "/etc/anytls/ech.json"
            }
        },
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "mode": "file",
            "cert_path": "/etc/ssl/private/fullchain.pem",
            "key_path": "/etc/ssl/private/privkey.pem"
        }
    }))
    .expect("parse config");

    assert!(!config.tls_settings.ech.is_enabled());
}

#[test]
fn ech_only_tls_settings_are_not_treated_as_configured() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "tls_settings": {
            "ech": {
                "enabled": true
            }
        }
    }))
    .expect("parse config");

    assert!(config.tls_settings.ech.is_enabled());
    assert!(!config.tls_settings.is_configured());
}

#[test]
fn cert_config_accepts_inline_pem_aliases() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "anytls",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "server_name": "node.example.com",
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "inline",
            "certificate": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            "private_key": "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----"
        }
    }))
    .expect("parse config");

    let cert = config.cert_config.expect("cert config");
    assert_eq!(cert.cert_mode(), "inline");
    assert!(cert.cert_pem().contains("BEGIN CERTIFICATE"));
    assert!(cert.key_pem().contains("BEGIN PRIVATE KEY"));
}

#[test]
fn cert_config_accepts_acme_aliases_and_defaults() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "anytls",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "server_name": "node.example.com",
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "acme",
            "cert_path": "/var/lib/rsnode/anytls/node.example.com/fullchain.pem",
            "key_path": "/var/lib/rsnode/anytls/node.example.com/privkey.pem",
            "directory": "https://acme-staging-v02.api.letsencrypt.org/directory",
            "http01_listen": "127.0.0.1:8080",
            "acme_account_key_path": "/var/lib/rsnode/anytls/node.example.com/account.pem"
        }
    }))
    .expect("parse config");

    let cert = config.cert_config.expect("cert config");
    assert_eq!(cert.cert_mode(), "acme");
    assert_eq!(
        cert.directory_url(),
        "https://acme-staging-v02.api.letsencrypt.org/directory"
    );
    assert_eq!(cert.challenge_listen(), "127.0.0.1:8080");
    assert_eq!(
        cert.account_key_path(),
        "/var/lib/rsnode/anytls/node.example.com/account.pem"
    );
    assert_eq!(cert.renew_before_days(), 30);
}

#[test]
fn cert_config_preserves_extra_dns_fields_and_domains_aliases() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "anytls",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "server_name": "node.example.com",
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "mode": "dns",
            "domains": ["example.com", "*.example.com", "example.com"],
            "provider": "cloudflare",
            "zone_id": "zone-123",
            "env": {
                "CF_DNS_API_TOKEN": "token-abc"
            },
            "propagation_timeout": 240,
            "propagation_interval": 7
        }
    }))
    .expect("parse config");

    let cert = config.cert_config.expect("cert config");
    assert_eq!(cert.cert_mode(), "dns");
    assert_eq!(
        cert.domains(),
        vec!["example.com".to_string(), "*.example.com".to_string()]
    );
    assert_eq!(cert.dns_provider().as_deref(), Some("cloudflare"));
    assert_eq!(cert.dns_zone_id().as_deref(), Some("zone-123"));
    assert_eq!(
        cert.extra_string(&[&["env", "CF_DNS_API_TOKEN"]])
            .as_deref(),
        Some("token-abc")
    );
    assert_eq!(cert.dns_propagation_timeout_secs(), 240);
    assert_eq!(cert.dns_propagation_interval_secs(), 7);
}

#[test]
fn cert_config_resolves_dns_provider_credentials_and_challenge_aliases() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "anytls",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "server_name": "node.example.com",
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "acme",
            "challenge_type": "dns-01",
            "provider": "cloudflare",
            "env": {
                "CF_DNS_API_TOKEN": "token-abc",
                "ALICLOUD_ACCESS_KEY_ID": "ali-id",
                "ALICLOUD_ACCESS_KEY_SECRET": "ali-secret"
            },
            "cloudflare_api_key": "cf-key",
            "cloudflare_email": "dns@example.com"
        }
    }))
    .expect("parse config");

    let cert = config.cert_config.expect("cert config");
    assert_eq!(cert.acme_challenge().as_deref(), Some("dns-01"));
    assert_eq!(cert.cloudflare_api_token().as_deref(), Some("token-abc"));
    assert_eq!(cert.cloudflare_api_key().as_deref(), Some("cf-key"));
    assert_eq!(
        cert.cloudflare_api_email().as_deref(),
        Some("dns@example.com")
    );
    assert_eq!(cert.alidns_access_key_id().as_deref(), Some("ali-id"));
    assert_eq!(
        cert.alidns_access_key_secret().as_deref(),
        Some("ali-secret")
    );
}

#[test]
fn cert_config_resolves_dns_provider_credentials_from_env_text_block() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "anytls",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "server_name": "node.example.com",
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "dns",
            "provider": "cloudflare",
            "env": "CF_API_TOKEN=token-abc\nexport CF_API_EMAIL=dns@example.com\n# ignored\nALICLOUD_ACCESS_KEY_ID=ali-id\r\nALICLOUD_ACCESS_KEY_SECRET='ali-secret'"
        }
    }))
    .expect("parse config");

    let cert = config.cert_config.expect("cert config");
    assert_eq!(cert.cloudflare_api_token().as_deref(), Some("token-abc"));
    assert_eq!(
        cert.cloudflare_api_email().as_deref(),
        Some("dns@example.com")
    );
    assert_eq!(cert.alidns_access_key_id().as_deref(), Some("ali-id"));
    assert_eq!(
        cert.alidns_access_key_secret().as_deref(),
        Some("ali-secret")
    );
}

#[test]
fn cert_config_resolves_dns_provider_credentials_from_nested_env_block() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "anytls",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "server_name": "node.example.com",
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "dns",
            "provider": "cloudflare",
            "cloudflare": {
                "environment_variables": "CF_API_TOKEN=token-abc\nCF_API_EMAIL=dns@example.com"
            },
            "dns": {
                "credentials": {
                    "ALICLOUD_ACCESS_KEY_ID": "ali-id",
                    "ALICLOUD_ACCESS_KEY_SECRET": "ali-secret"
                }
            }
        }
    }))
    .expect("parse config");

    let cert = config.cert_config.expect("cert config");
    assert_eq!(cert.cloudflare_api_token().as_deref(), Some("token-abc"));
    assert_eq!(
        cert.cloudflare_api_email().as_deref(),
        Some("dns@example.com")
    );
    assert_eq!(cert.alidns_access_key_id().as_deref(), Some("ali-id"));
    assert_eq!(
        cert.alidns_access_key_secret().as_deref(),
        Some("ali-secret")
    );
}

#[test]
fn cert_config_resolves_extended_cert_material_aliases() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "anytls",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "server_name": "node.example.com",
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "dns",
            "certificate_path": "/etc/ssl/fullchain.pem",
            "private_key_path": "/etc/ssl/privkey.pem",
            "cert_content": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            "key_content": "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----"
        }
    }))
    .expect("parse config");

    let cert = config.cert_config.expect("cert config");
    assert_eq!(
        cert.resolved_cert_path().as_deref(),
        Some("/etc/ssl/fullchain.pem")
    );
    assert_eq!(
        cert.resolved_key_path().as_deref(),
        Some("/etc/ssl/privkey.pem")
    );
    assert!(
        cert.resolved_cert_pem()
            .expect("cert pem")
            .contains("BEGIN CERTIFICATE")
    );
    assert!(
        cert.resolved_key_pem()
            .expect("key pem")
            .contains("BEGIN PRIVATE KEY")
    );
}

#[test]
fn accepts_nulls_in_route_and_user_defaults() {
    let route: RouteConfig = serde_json::from_value(serde_json::json!({
        "id": 9,
        "match": null,
        "action": null,
        "action_value": null
    }))
    .expect("parse route");
    assert_eq!(route.action, "");
    assert_eq!(route.action_value, "");

    let user: PanelUser = serde_json::from_value(serde_json::json!({
        "id": 1,
        "uuid": null,
        "password": null,
        "alterId": null,
        "speed_limit": null,
        "device_limit": null
    }))
    .expect("parse user");
    assert_eq!(user.uuid, "");
    assert_eq!(user.password, "");
    assert_eq!(user.alter_id, 0);
    assert_eq!(user.speed_limit, 0);
    assert_eq!(user.device_limit, 0);
}

#[test]
fn accepts_vmess_field_aliases() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vmess",
        "listenIp": "0.0.0.0",
        "serverPort": 443,
        "serverName": "node.example.com",
        "security": "aes-128-gcm",
        "tlsSettings": {
            "serverName": "tls.example.com",
            "serverPort": "8443"
        },
        "globalPadding": true,
        "authenticatedLength": true,
        "packetEncoding": "xudp",
        "fallbackForAlpn": {
            "h2": {
                "server": "127.0.0.1",
                "server_port": 8443
            }
        },
        "customOutbounds": [{ "tag": "direct" }],
        "customRoutes": [{ "match": "domain:example.com", "outbound": "direct" }],
        "certConfig": {
            "certMode": "file",
            "certificatePath": "/tmp/fullchain.pem",
            "privateKeyPath": "/tmp/privkey.pem"
        },
        "baseConfig": {
            "pushInterval": "120",
            "pullInterval": 30
        },
        "padding_scheme": [],
        "routes": []
    }))
    .expect("parse config");

    assert_eq!(config.listen_ip, "0.0.0.0");
    assert_eq!(config.server_port, 443);
    assert_eq!(config.server_name, "node.example.com");
    assert_eq!(config.cipher, "aes-128-gcm");
    assert_eq!(config.tls_settings.server_name, "tls.example.com");
    assert_eq!(config.tls_settings.server_port, 8443);
    assert!(config.global_padding);
    assert!(config.authenticated_length);
    assert_eq!(config.packet_encoding, "xudp");
    assert!(config.fallback_for_alpn.is_some());
    assert_eq!(config.custom_outbounds.len(), 1);
    assert_eq!(config.custom_routes.len(), 1);
    assert_eq!(config.cert_config.as_ref().unwrap().cert_mode(), "file");
    let base_config = config.base_config.as_ref().expect("base config");
    assert_eq!(base_config.push_interval_seconds(), Some(120));
    assert_eq!(base_config.pull_interval_seconds(), Some(30));

    let user: PanelUser = serde_json::from_value(serde_json::json!({
        "id": 7,
        "uuid": "00000000-0000-0000-0000-000000000001",
        "alterId": 0,
        "speedLimit": 1024,
        "deviceLimit": 2
    }))
    .expect("parse user");
    assert_eq!(user.alter_id, 0);
    assert_eq!(user.speed_limit, 1024);
    assert_eq!(user.device_limit, 2);
}

#[test]
fn parses_protocol_extension_fields_and_aliases() {
    let config: NodeConfigResponse = serde_json::from_str(
        r#"{
            "protocol": "tuic",
            "listen_ip": "0.0.0.0",
            "server_port": 443,
            "network": "tcp",
            "networkSettings": {
                "ws": false
            },
            "server_name": "node.example.com",
            "tls": {
                "enabled": true
            },
            "tls_settings": {
                "server_name": "node.example.com",
                "allow_insecure": false
            },
            "multiplex": {
                "enabled": true
            },
            "host": "trojan.example.com",
            "cipher": "2022-blake3-aes-128-gcm",
            "pluginOpts": "obfs=http",
            "plugin": "obfs-local",
            "server_key": "secret",
            "flow": "xtls-rprx-vision",
            "decryption": "none",
            "version": 2,
            "upMbps": 100,
            "downMbps": "200",
            "obfs": {
                "type": "salamander"
            },
            "is_obfs": true,
            "obfs-password": "cry_me_a_r1ver",
            "congestion_control": "bbr",
            "auth_timeout": "3s",
            "zero_rtt_handshake": true,
            "heartbeat": "10s",
            "transport": {
                "type": "udp"
            },
            "trafficPattern": "h3",
            "alpn": ["h2", "http/1.1"],
            "packet_encoding": "xudp",
            "fallbacks": [{
                "dest": 80
            }],
            "fallback": {
                "server": "127.0.0.1",
                "server_port": 8080
            },
            "fallback_for_alpn": {
                "h2": {
                    "server": "127.0.0.1",
                    "server_port": 8443
                }
            },
            "ignoreClientBandwidth": true,
            "masquerade": {
                "type": "proxy",
                "url": "https://example.com"
            },
            "udpRelayMode": "native",
            "udpOverStream": true,
            "padding_scheme": [],
            "routes": []
        }"#,
    )
    .expect("parse protocol extensions");

    assert_eq!(config.protocol, "tuic");
    assert_eq!(config.host, "trojan.example.com");
    assert_eq!(config.cipher, "2022-blake3-aes-128-gcm");
    assert_eq!(config.plugin, "obfs-local");
    assert_eq!(config.plugin_opts, "obfs=http");
    assert_eq!(config.server_key, "secret");
    assert_eq!(config.flow, "xtls-rprx-vision");
    assert_eq!(config.decryption, "none");
    assert_eq!(config.version, Some(serde_json::json!(2)));
    assert_eq!(config.up_mbps, Some(serde_json::json!(100)));
    assert_eq!(config.down_mbps, Some(serde_json::json!("200")));
    assert_eq!(
        config.obfs,
        Some(serde_json::json!({ "type": "salamander" }))
    );
    assert!(config.is_obfs);
    assert_eq!(config.obfs_password, "cry_me_a_r1ver");
    assert_eq!(config.congestion_control, "bbr");
    assert_eq!(config.auth_timeout, "3s");
    assert!(config.zero_rtt_handshake);
    assert_eq!(config.heartbeat, "10s");
    assert_eq!(config.transport, Some(serde_json::json!({ "type": "udp" })));
    assert_eq!(config.traffic_pattern, "h3");
    assert_eq!(config.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
    assert_eq!(config.packet_encoding, "xudp");
    assert_eq!(config.fallbacks, Some(serde_json::json!([{ "dest": 80 }])));
    assert_eq!(
        config.fallback,
        Some(serde_json::json!({
            "server": "127.0.0.1",
            "server_port": 8080
        }))
    );
    assert_eq!(
        config.fallback_for_alpn,
        Some(serde_json::json!({
            "h2": {
                "server": "127.0.0.1",
                "server_port": 8443
            }
        }))
    );
    assert!(config.ignore_client_bandwidth);
    assert_eq!(
        config.masquerade,
        Some(serde_json::json!({
            "type": "proxy",
            "url": "https://example.com"
        }))
    );
    assert_eq!(config.udp_relay_mode, "native");
    assert!(config.udp_over_stream);
}

#[test]
fn interprets_tls_mode_and_disabled_multiplex_objects() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vmess",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "tls": 0,
        "multiplex": {
            "enabled": false,
            "protocol": "yamux"
        },
        "tls_settings": {
            "server_name": null,
            "allow_insecure": false
        }
    }))
    .expect("parse config");

    assert_eq!(config.tls_mode(), 0);
    assert!(!config.multiplex_enabled());
    assert!(!config.tls_settings.is_configured());

    let enabled: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "tls": {
            "enabled": true
        },
        "multiplex": true
    }))
    .expect("parse enabled config");

    assert_eq!(enabled.tls_mode(), 1);
    assert!(enabled.multiplex_enabled());

    let reality: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "tls": "reality"
    }))
    .expect("parse reality string tls mode");
    assert_eq!(reality.tls_mode(), 2);

    let object_reality: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "tls": {
            "type": "reality"
        }
    }))
    .expect("parse reality object tls mode");
    assert_eq!(object_reality.tls_mode(), 2);
}

#[test]
fn parses_bool_like_panel_values() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vmess",
        "server_port": 443,
        "globalPadding": 1,
        "authenticatedLength": "true",
        "ignoreClientBandwidth": "yes",
        "udpOverStream": "0",
        "tls_settings": {
            "allow_insecure": "true",
            "ech": {
                "enabled": 1
            }
        }
    }))
    .expect("parse bool-like values");

    assert!(config.global_padding);
    assert!(config.authenticated_length);
    assert!(config.ignore_client_bandwidth);
    assert!(!config.udp_over_stream);
    assert!(config.tls_settings.allow_insecure);
    assert!(config.tls_settings.ech.enabled);
}

#[test]
fn parses_alpn_from_string_lists() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "alpn": "h2, http/1.1\nh3"
    }))
    .expect("parse alpn list");

    assert_eq!(
        config.alpn,
        vec!["h2".to_string(), "http/1.1".to_string(), "h3".to_string()]
    );

    // Panel ALPN normally arrives nested in tls_settings.
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "hysteria",
        "server_port": 443,
        "tls_settings": { "alpn": ["h2", "http/1.1"] }
    }))
    .expect("parse tls_settings alpn");
    assert_eq!(
        config.tls_settings.alpn,
        vec!["h2".to_string(), "http/1.1".to_string()]
    );
}

#[test]
fn falls_back_to_tls_settings_for_reality_mode() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "tls": 2,
        "tls_settings": {
            "server_name": "reality.example.com",
            "allow_insecure": true,
            "server_port": 8443,
            "public_key": "pub",
            "private_key": "priv",
            "short_id": "abcd"
        }
    }))
    .expect("parse reality config");

    let reality = config.effective_reality_settings();
    assert_eq!(reality.server_name, "reality.example.com");
    assert_eq!(reality.server_port, 8443);
    assert_eq!(reality.public_key, "pub");
    assert_eq!(reality.private_key, "priv");
    assert_eq!(reality.short_id, "abcd");
    assert_eq!(reality.allow_insecure, Some(true));
    assert!(config.tls_settings.is_configured());
    assert!(!config.reality_settings.is_configured());
}

#[test]
fn prefers_explicit_reality_settings_when_present() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "tls": 2,
        "tls_settings": {
            "server_name": "tls.example.com",
            "public_key": "tls-pub"
        },
        "reality_settings": {
            "server_name": "reality.example.com",
            "server_port": 7443,
            "public_key": "reality-pub",
            "short_id": "beef"
        }
    }))
    .expect("parse explicit reality config");

    let reality = config.effective_reality_settings();
    assert_eq!(reality.server_name, "reality.example.com");
    assert_eq!(reality.server_port, 7443);
    assert_eq!(reality.public_key, "reality-pub");
    assert_eq!(reality.short_id, "beef");
}

#[test]
fn parses_reality_server_names_aliases() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "tls": 2,
        "tlsSettings": {
            "serverNames": "tls-a.example.com,tls-b.example.com",
            "publicKey": "tls-pub"
        },
        "realitySettings": {
            "serverNames": ["reality-a.example.com", "reality-b.example.com"],
            "publicKey": "reality-pub"
        }
    }))
    .expect("parse serverNames aliases");

    let reality = config.effective_reality_settings();
    assert_eq!(
        reality.server_names,
        vec![
            "reality-a.example.com".to_string(),
            "reality-b.example.com".to_string()
        ]
    );
    assert!(config.tls_settings.is_configured());
    assert!(reality.is_configured());
}

#[test]
fn merges_partial_reality_settings_with_tls_reality_fields() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "tls": 2,
        "tls_settings": {
            "server_name": "tls.example.com",
            "allow_insecure": true,
            "server_port": 8443,
            "public_key": "tls-pub",
            "private_key": "tls-priv",
            "short_id": "abcd"
        },
        "reality_settings": {
            "server_name": "reality.example.com",
            "public_key": "reality-pub"
        }
    }))
    .expect("parse partial reality config");

    let reality = config.effective_reality_settings();
    assert_eq!(reality.server_name, "reality.example.com");
    assert_eq!(reality.server_port, 8443);
    assert_eq!(reality.public_key, "reality-pub");
    assert_eq!(reality.private_key, "tls-priv");
    assert_eq!(reality.short_id, "abcd");
    assert_eq!(reality.allow_insecure, Some(true));
}

#[test]
fn accepts_lowercase_shortid_alias_in_reality_fields() {
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "tls": 2,
        "tls_settings": {
            "server_name": "tls.example.com",
            "public_key": "tls-pub",
            "private_key": "tls-priv",
            "shortid": "abcd"
        },
        "reality_settings": {
            "server_name": "reality.example.com",
            "public_key": "reality-pub",
            "private_key": "reality-priv",
            "shortid": "beef"
        }
    }))
    .expect("parse shortid alias config");

    let reality = config.effective_reality_settings();
    assert_eq!(reality.short_id, "beef");
}

#[test]
fn parses_machine_nodes_response() {
    let response: MachineNodesResponse = serde_json::from_value(serde_json::json!({
        "nodes": [
            {
                "id": 1,
                "type": "anytls",
                "name": "alpha"
            }
        ],
        "base_config": {
            "push_interval": 60,
            "pull_interval": 30
        }
    }))
    .expect("parse machine nodes");

    assert_eq!(response.nodes.len(), 1);
    assert_eq!(response.nodes[0].node_type, "anytls");
    assert_eq!(
        response.base_config.unwrap().pull_interval_seconds(),
        Some(30)
    );
    // Missing `nodes` must fail decode, never read as an empty
    // desired set that reconcile would apply by removing
    // every running node; explicit [] is the empty machine.
    assert!(serde_json::from_value::<MachineNodesResponse>(serde_json::json!({})).is_err());
    let empty: MachineNodesResponse =
        serde_json::from_value(serde_json::json!({"nodes": []})).expect("explicit empty");
    assert!(empty.nodes.is_empty());
}

#[test]
fn websocket_url_uses_machine_credentials() {
    let panel = MachinePanelClient::new(&PanelConfig {
        panel_type: Default::default(),
        api: "https://example.com".to_string(),
        key: "replace-me".to_string(),
        machine_id: 9,
        allow_insecure_panel: false,
        ..Default::default()
    })
    .expect("panel client");

    let ws_url = panel
        .websocket_url("wss://panel.example.com:8076")
        .expect("websocket url");

    assert!(ws_url.contains("machine_id=9"));
    assert!(ws_url.contains("token=replace-me"));
}

#[test]
fn websocket_url_accepts_http_scheme_from_panel() {
    let panel = MachinePanelClient::new(&PanelConfig {
        panel_type: Default::default(),
        api: "https://example.com".to_string(),
        key: "replace-me".to_string(),
        machine_id: 9,
        allow_insecure_panel: false,
        ..Default::default()
    })
    .expect("panel client");

    let ws_url = panel
        .websocket_url("https://panel.example.com/ws")
        .expect("websocket url");

    assert!(ws_url.starts_with("wss://panel.example.com/ws"));
    assert!(ws_url.contains("machine_id=9"));
    assert!(ws_url.contains("token=replace-me"));
}

#[test]
fn websocket_url_rejects_plaintext_and_foreign_host() {
    let panel = MachinePanelClient::new(&PanelConfig {
        panel_type: Default::default(),
        api: "https://xboard.example.com".to_string(),
        key: "replace-me".to_string(),
        machine_id: 9,
        allow_insecure_panel: false,
        ..Default::default()
    })
    .expect("panel client");
    assert!(panel.websocket_url("ws://xboard.example.com/ws").is_err());
    assert!(panel.websocket_url("http://xboard.example.com/ws").is_err());
    assert!(panel.websocket_url("wss://evil.example.net/ws").is_err());
    // Sibling subdomain: refused (token must not cross tenants
    // under an unknown private suffix).
    assert!(panel.websocket_url("wss://panel.example.com/ws").is_err());
    assert!(panel.websocket_url("wss://xboard.example.com/ws").is_ok());
}

#[test]
fn classifies_traffic_status_by_certainty() {
    assert!(classify_traffic_status(StatusCode::OK).is_ok());
    assert!(matches!(
        classify_traffic_status(StatusCode::BAD_REQUEST),
        Err(TrafficReportError::Permanent(_))
    ));
    assert!(matches!(
        classify_traffic_status(StatusCode::INTERNAL_SERVER_ERROR),
        Err(TrafficReportError::Uncertain(_))
    ));
}

#[test]
fn websocket_host_validation_is_exact_or_parent_child() {
    // Same host and parent/child: allowed.
    assert!(hosts_related("panel.example.com", "panel.example.com"));
    assert!(hosts_related("example.com", "ws.example.com"));
    assert!(hosts_related("ws.example.com", "example.com"));
    assert!(hosts_related("example.co.uk", "ws.example.co.uk"));
    assert!(hosts_related("alice.de5.net", "ws.alice.de5.net"));
    // Sibling subdomains: refused, even under one registrable
    // domain — an incomplete public-suffix list cannot tell a
    // same-operator sibling from another tenant under an
    // unknown private suffix, and the token must not cross.
    assert!(!hosts_related("xboard.example.com", "panel.example.com"));
    assert!(!hosts_related("ws.example.co.uk", "panel.example.co.uk"));
    assert!(!hosts_related("ws.alice.de5.net", "panel.alice.de5.net"));
    assert!(!hosts_related("alice.github.io", "bob.github.io"));
    assert!(!hosts_related("alice.de5.net", "bob.de5.net"));
    // Foreign domains and IP mismatches: refused.
    assert!(!hosts_related("xboard.example.com", "evil.example.net"));
    assert!(!hosts_related("1.2.3.4", "5.6.7.8"));
    assert!(hosts_related("1.2.3.4", "1.2.3.4"));
    // Case and trailing dots normalize.
    assert!(hosts_related("Example.COM.", "panel.example.com"));
    // A bare TLD is not a plausible panel host.
    assert!(!hosts_related("com", "example.com"));
}

#[test]
fn traffic_status_classification_permanent_vs_retryable() {
    assert!(matches!(
        classify_traffic_status(StatusCode::UNPROCESSABLE_ENTITY),
        Err(TrafficReportError::Permanent(_))
    ));
    assert!(matches!(
        classify_traffic_status(StatusCode::NOT_FOUND),
        Err(TrafficReportError::Permanent(_))
    ));
    assert!(matches!(
        classify_traffic_status(StatusCode::UNAUTHORIZED),
        Err(TrafficReportError::Definite(_))
    ));
    assert!(matches!(
        classify_traffic_status(StatusCode::TOO_MANY_REQUESTS),
        Err(TrafficReportError::Definite(_))
    ));
}

#[tokio::test]
async fn node_mode_uses_uniproxy_endpoints_and_node_auth() -> anyhow::Result<()> {
    use std::sync::{Arc as StdArc, Mutex as StdMutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let requests = StdArc::new(StdMutex::new(Vec::<String>::new()));
    let captured = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let captured = captured.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 8192];
                let read = stream.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                let first_line = request.lines().next().unwrap_or_default().to_string();
                captured.lock().expect("lock").push(first_line.clone());
                let body = if first_line.contains("/handshake") {
                    r#"{"websocket":{"enabled":false,"ws_url":""},"settings":{"push_interval":30,"pull_interval":45}}"#
                } else if first_line.contains("/UniProxy/config") {
                    r#"{"protocol":"vless","listen_ip":"0.0.0.0","server_port":8443}"#
                } else if first_line.contains("/UniProxy/user") {
                    r#"{"users":[{"id":1,"uuid":"11111111-1111-1111-1111-111111111111"}]}"#
                } else {
                    "{}"
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });

    let panel = MachinePanelClient::new(&PanelConfig {
        panel_type: Default::default(),
        api: format!("http://{addr}"),
        key: "server-token-value".to_string(),
        node_id: Some(7),
        node_type: "vless".to_string(),
        allow_insecure_panel: true,
        ..Default::default()
    })?;
    assert_eq!(panel.mode(), BindingMode::Node);
    assert_eq!(panel.bound_node_id(), Some(7));
    assert_eq!(panel.describe(), "node_id=7");

    let handshake = panel.fetch_handshake().await?;
    assert_eq!(
        handshake.settings.and_then(|s| s.push_interval_seconds()),
        Some(30)
    );
    let node = panel.node_client(7);
    match node.fetch_node_config(None).await? {
        FetchState::Modified(remote, _) => assert_eq!(remote.protocol, "vless"),
        FetchState::NotModified => panic!("unexpected 304"),
    }
    match node.fetch_users(None).await? {
        FetchState::Modified(users, _) => assert_eq!(users.users.len(), 1),
        FetchState::NotModified => panic!("unexpected 304"),
    }
    // Machine-only operations refuse node mode instead of guessing.
    assert!(panel.fetch_machine_nodes(None).await.is_err());
    assert!(panel.managed_configuration().await?.is_none());

    let requests = requests.lock().expect("lock").clone();
    assert_eq!(requests.len(), 3, "{requests:?}");
    assert!(
        requests[0].contains("POST /api/v2/server/handshake?"),
        "{requests:?}"
    );
    assert!(
        requests[1].contains("GET /api/v1/server/UniProxy/config?"),
        "{requests:?}"
    );
    assert!(
        requests[2].contains("GET /api/v1/server/UniProxy/user?"),
        "{requests:?}"
    );
    for request in &requests {
        assert!(request.contains("node_id=7"), "{request}");
        assert!(request.contains("node_type=vless"), "{request}");
        assert!(!request.contains("machine_id"), "{request}");
    }

    // WS auth carries node_id, never machine_id.
    let ws_panel = MachinePanelClient::new(&PanelConfig {
        panel_type: Default::default(),
        api: "https://xboard.example.com".to_string(),
        key: "server-token-value".to_string(),
        node_id: Some(7),
        ..Default::default()
    })?;
    let ws_url = ws_panel.websocket_url("wss://xboard.example.com/ws")?;
    assert!(ws_url.contains("node_id=7"), "{ws_url}");
    assert!(!ws_url.contains("machine_id"), "{ws_url}");
    Ok(())
}

#[test]
fn near_quota_hint_parsing_is_defensive() {
    let user = |value: serde_json::Value| -> PanelUser {
        serde_json::from_value(value).expect("user payload must parse")
    };
    // Old panel: no hint fields at all.
    assert!(!user(serde_json::json!({"id": 1, "uuid": "u"})).is_near_quota());
    // Explicit bool, both spellings and loose types.
    assert!(user(serde_json::json!({"id": 1, "near_quota": true})).is_near_quota());
    assert!(user(serde_json::json!({"id": 1, "nearQuota": "true"})).is_near_quota());
    assert!(user(serde_json::json!({"id": 1, "near_quota": 1})).is_near_quota());
    assert!(!user(serde_json::json!({"id": 1, "near_quota": false})).is_near_quota());
    assert!(!user(serde_json::json!({"id": 1, "near_quota": null})).is_near_quota());
    // Explicit false wins over stale byte fields.
    assert!(
        !user(serde_json::json!({
            "id": 1, "near_quota": false,
            "remaining_bytes": 1, "quota_bytes": 1000
        }))
        .is_near_quota()
    );
    // Remaining/total bytes: strictly below 5% is near.
    assert!(
        user(serde_json::json!({
            "id": 1, "remaining_bytes": 49, "quota_bytes": 1000
        }))
        .is_near_quota()
    );
    assert!(
        !user(serde_json::json!({
            "id": 1, "remaining_bytes": 50, "quota_bytes": 1000
        }))
        .is_near_quota()
    );
    assert!(
        user(serde_json::json!({
            "id": 1, "remainingBytes": "0", "transfer_enable": "1000"
        }))
        .is_near_quota()
    );
    assert!(
        user(serde_json::json!({
            "id": 1, "remaining_bytes": -5, "quota_bytes": 1000
        }))
        .is_near_quota()
    );
    // Remaining without a total cannot be judged: not near.
    assert!(!user(serde_json::json!({"id": 1, "remaining_bytes": 1})).is_near_quota());
    assert!(
        !user(serde_json::json!({
            "id": 1, "remaining_bytes": 1, "quota_bytes": 0
        }))
        .is_near_quota()
    );
    // Ratio / percent forms.
    assert!(user(serde_json::json!({"id": 1, "remaining_ratio": 0.049})).is_near_quota());
    assert!(!user(serde_json::json!({"id": 1, "remaining_ratio": 0.05})).is_near_quota());
    assert!(user(serde_json::json!({"id": 1, "remaining_percent": 4.9})).is_near_quota());
    assert!(!user(serde_json::json!({"id": 1, "remaining_percent": 50})).is_near_quota());
    // Garbage hints never fail the sync and read as not near.
    for garbage in [
        serde_json::json!({"id": 1, "near_quota": "banana"}),
        serde_json::json!({"id": 1, "near_quota": {"enabled": true}}),
        serde_json::json!({"id": 1, "near_quota": [true]}),
        serde_json::json!({"id": 1, "remaining_bytes": "lots", "quota_bytes": 1000}),
        serde_json::json!({"id": 1, "remaining_bytes": 1.5, "quota_bytes": 1000}),
        serde_json::json!({"id": 1, "remaining_ratio": "soon"}),
    ] {
        assert!(!user(garbage).is_near_quota());
    }
    // Huge quotas do not overflow the 5% comparison.
    assert!(
        user(serde_json::json!({
            "id": 1,
            "remaining_bytes": 461168601842738790u64,
            "quota_bytes": 18446744073709551615u64
        }))
        .is_near_quota()
    );
}

#[test]
fn duplicate_alias_spellings_do_not_freeze_sync() {
    // Canonical + alias double-written during a panel format
    // migration: canonical wins, no duplicate-field error.
    let config: NodeConfigResponse = decode_panel_value(serde_json::json!({
        "protocol": "shadowsocks",
        "server_port": 443,
        "serverPort": 8443,
        "cipher": "aes-128-gcm",
        "security": "aes-256-gcm",
        "cert_config": {
            "cert_mode": "file",
            "mode": "acme",
            "renew_before_days": "30",
            "http_port": "8080"
        },
        "tls_settings": {
            "private_key": "reality-key",
            "privateKey": "other-key",
            "ech": {"enabled": true, "key": "ech-inline-key"}
        }
    }))
    .expect("double-written aliases must parse");
    assert_eq!(config.server_port, 443);
    assert_eq!(config.cipher, "aes-128-gcm");
    let cert = config.cert_config.expect("cert config");
    assert_eq!(cert.cert_mode_raw(), "file");
    assert_eq!(cert.renew_before_days(), 30);
    assert_eq!(cert.http_port(), Some(8080));
    // Shape-aware dedupe must not rename canonical fields of
    // nested shapes (reality private_key, ECH key).
    assert_eq!(config.tls_settings.private_key, "reality-key");
    assert_eq!(config.tls_settings.ech.key, "ech-inline-key");

    // Alias-only spellings still promote to canonical.
    let config: NodeConfigResponse = decode_panel_value(serde_json::json!({
        "protocol": "shadowsocks",
        "serverPort": 443,
        "security": "aes-128-gcm"
    }))
    .expect("alias-only config parses");
    assert_eq!(config.cipher, "aes-128-gcm");
}

#[test]
fn malformed_user_limits_fail_closed_instead_of_unlimited() {
    // String/float encodings of non-negative integers and
    // absent/null (no limit configured) still parse.
    let users: UsersResponse = decode_panel_value(serde_json::json!({
        "users": [
            {"id": 1, "speed_limit": "100", "deviceLimit": 2.0},
            {"id": 2, "speed_limit": 100.0, "device_limit": "3"},
            {"id": 3, "speed_limit": null, "device_limit": null}
        ]
    }))
    .expect("well-formed limits parse");
    assert_eq!(users.users[0].speed_limit, 100);
    assert_eq!(users.users[0].device_limit, 2);
    assert_eq!(users.users[1].speed_limit, 100);
    assert_eq!(users.users[1].device_limit, 3);
    assert_eq!(users.users[2].speed_limit, 0);
    // Garbage/negative/fractional limits must NOT read as 0
    // (= unlimited downstream): the whole sync is refused so
    // the previous user set and its limits stay in force.
    for bad in [
        serde_json::json!({"users": [{"id": 1, "speed_limit": {"bad": true}}]}),
        serde_json::json!({"users": [{"id": 1, "speed_limit": "fast"}]}),
        serde_json::json!({"users": [{"id": 1, "device_limit": -1}]}),
        serde_json::json!({"users": [{"id": 1, "device_limit": 1.5}]}),
        serde_json::json!({"users": [{"id": 1, "connection_limit": true}]}),
        serde_json::json!({"users": [{"id": 1, "speed_limit": ""}]}),
    ] {
        assert!(
            decode_panel_value::<UsersResponse>(bad.clone()).is_err(),
            "malformed limit must fail closed: {bad}"
        );
    }
}

#[test]
fn traffic_status_408_409_uncertain_413_permanent() {
    for status in [StatusCode::REQUEST_TIMEOUT, StatusCode::CONFLICT] {
        assert!(
            matches!(
                classify_traffic_status(status),
                Err(TrafficReportError::Uncertain(_))
            ),
            "{status} must be Uncertain"
        );
    }
    assert!(matches!(
        classify_traffic_status(StatusCode::PAYLOAD_TOO_LARGE),
        Err(TrafficReportError::Permanent(_))
    ));
    assert!(matches!(
        classify_traffic_status(StatusCode::MOVED_PERMANENTLY),
        Err(TrafficReportError::Definite(_))
    ));
    assert!(matches!(
        classify_traffic_status(StatusCode::FORBIDDEN),
        Err(TrafficReportError::Definite(_))
    ));
}

#[test]
fn near_quota_huge_string_hint_does_not_overflow() {
    let user: PanelUser = serde_json::from_value(serde_json::json!({
        "id": 1,
        "remaining_bytes": "170141183460469231731687303715884105727",
        "quota_bytes": "170141183460469231731687303715884105727"
    }))
    .expect("user parses");
    assert!(!user.is_near_quota());
    let exhausted: PanelUser = serde_json::from_value(serde_json::json!({
        "id": 1,
        "remaining_ratio": -0.5
    }))
    .expect("user parses");
    assert!(exhausted.is_near_quota());
}

#[test]
fn generic_token_is_not_a_cloudflare_credential_without_provider() {
    let config: NodeConfigResponse = decode_panel_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "cert_config": {"cert_mode": "dns", "token": "unrelated-token"}
    }))
    .expect("config parses");
    let cert = config.cert_config.expect("cert config");
    assert_eq!(cert.cloudflare_api_token(), None);

    let config: NodeConfigResponse = decode_panel_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "cert_config": {
            "cert_mode": "dns",
            "provider": "cloudflare",
            "token": "cf-token"
        }
    }))
    .expect("config parses");
    let cert = config.cert_config.expect("cert config");
    assert_eq!(cert.cloudflare_api_token().as_deref(), Some("cf-token"));
}

#[test]
fn cert_domains_union_and_numeric_caps() {
    let config: NodeConfigResponse = decode_panel_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "cert_config": {
            "cert_mode": "dns",
            "domain": "example.com",
            "domains": ["*.example.com", "example.com"],
            "renew_before_days": 100000,
            "propagation_timeout": 0,
            "propagation_interval": 86400
        }
    }))
    .expect("config parses");
    let cert = config.cert_config.expect("cert config");
    assert_eq!(
        cert.domains(),
        vec!["example.com".to_string(), "*.example.com".to_string()]
    );
    assert_eq!(cert.renew_before_days(), 365);
    assert_eq!(cert.dns_propagation_timeout_secs(), 180);
    assert_eq!(cert.dns_propagation_interval_secs(), 300);
}

#[test]
fn panel_intervals_are_capped() {
    let cfg = BaseConfig {
        push_interval: Some(serde_json::json!(86400)),
        pull_interval: Some(serde_json::json!(" 45.0 ")),
        ..Default::default()
    };
    assert_eq!(cfg.push_interval_seconds(), Some(3600));
    assert_eq!(cfg.pull_interval_seconds(), Some(45));
}

#[test]
fn websocket_url_errors_never_carry_the_handshake_token() {
    let panel = MachinePanelClient::new(&PanelConfig {
        panel_type: Default::default(),
        api: "https://xboard.example.com".to_string(),
        key: "replace-me".to_string(),
        machine_id: 9,
        allow_insecure_panel: false,
        ..Default::default()
    })
    .expect("panel client");
    for bad in [
        "ftp://xboard.example.com/ws?token=handshake-secret",
        "not a url ?token=handshake-secret",
        "wss://user:handshake-secret@evil.example.net/ws?token=handshake-secret",
    ] {
        let error = panel.websocket_url(bad).expect_err("must reject");
        let rendered = format!("{error:#}");
        assert!(
            !rendered.contains("handshake-secret"),
            "error leaked handshake token: {rendered}"
        );
    }
    assert_eq!(
        redact_url_for_log("wss://user:pw@panel.example.com/ws?token=abc#frag"),
        "wss://panel.example.com/ws"
    );
    assert_eq!(
        scrub_secrets_for_log("connect wss://h/ws?token=abc123&machine_id=9 failed"),
        "connect wss://h/ws?token=<redacted>&machine_id=9 failed"
    );
    // Case/tab/URL-encoded/JSON/Bearer forms scrub; a key name
    // inside a longer word does not.
    assert_eq!(
        scrub_secrets_for_log("TOKEN\t=\tabc123 next"),
        "TOKEN\t=\t<redacted> next"
    );
    assert_eq!(
        scrub_secrets_for_log("token%3Dabc123&x=1"),
        "token=<redacted>&x=1"
    );
    assert_eq!(
        scrub_secrets_for_log(r#"{"Password": "abc123", "ok": 1}"#),
        r#"{"Password": "<redacted>", "ok": 1}"#
    );
    assert_eq!(
        scrub_secrets_for_log("Authorization: Bearer abc123 done"),
        "Authorization: <redacted> done"
    );
    assert_eq!(
        scrub_secrets_for_log("monkey=banana tokenizer=abc"),
        "monkey=banana tokenizer=abc"
    );
    // audit23 L13: server_key/server_token/node_key/uuid and
    // camelCase forms scrub; foo_key suffix scrubs.
    for (input, want) in [
        ("server_key=abc123 x", "server_key=<redacted> x"),
        ("server_token=abc123 x", "server_token=<redacted> x"),
        ("node_key=abc123 x", "node_key=<redacted> x"),
        ("uuid=abc123 x", "uuid=<redacted> x"),
        ("serverKey=abc123 x", "serverKey=<redacted> x"),
        ("accessToken=abc123 x", "accessToken=<redacted> x"),
        ("foo_key=abc123 x", "foo_key=<redacted> x"),
        ("password_hint=abc123 x", "password_hint=abc123 x"),
    ] {
        assert_eq!(scrub_secrets_for_log(input), want, "{input}");
    }
}

#[test]
fn report_body_error_json_is_not_success() {
    // Historical success shapes stay success.
    for body in [
        &b""[..],
        b"ok",
        br#"{"data":true}"#,
        br#"{"status":true}"#,
        br#"{"success":true,"message":"done"}"#,
        br#"{"error":""}"#,
    ] {
        assert!(classify_report_body(body).is_ok(), "{body:?}");
    }
    // Explicit error shapes on HTTP 200 are failures, classified
    // Uncertain so the batch retries verbatim under its
    // report_id instead of being dropped or double-counted.
    for body in [
        &br#"{"status":false,"message":"invalid node"}"#[..],
        br#"{"success":false}"#,
        br#"{"error":"traffic rejected"}"#,
        br#"{"error":{"code":422}}"#,
    ] {
        assert!(
            matches!(
                classify_report_body(body),
                Err(TrafficReportError::Uncertain(_))
            ),
            "{body:?}"
        );
    }
}

#[test]
fn canonical_null_does_not_swallow_alias_value() {
    // Panel migration double-write: canonical null + alias truth.
    // The null must be treated as absent so limits/port survive.
    let users: UsersResponse = decode_panel_value(serde_json::json!({
        "users": [{
            "id": 1,
            "speed_limit": null, "speedLimit": 100,
            "device_limit": null, "deviceLimit": 2,
            "connection_limit": null, "connectionLimit": 3
        }]
    }))
    .expect("canonical-null users parse");
    assert_eq!(users.users[0].speed_limit, 100);
    assert_eq!(users.users[0].device_limit, 2);
    assert_eq!(users.users[0].connection_limit, 3);

    let config: NodeConfigResponse = decode_panel_value(serde_json::json!({
        "protocol": "shadowsocks",
        "server_port": null, "serverPort": 443,
        "cipher": null, "security": "aes-128-gcm"
    }))
    .expect("canonical-null config parses");
    assert_eq!(config.server_port, 443);
    assert_eq!(config.cipher, "aes-128-gcm");

    // Non-null canonical still wins over the alias, and an
    // all-null double-write stays null/default.
    let users: UsersResponse = decode_panel_value(serde_json::json!({
        "users": [
            {"id": 1, "speed_limit": 50, "speedLimit": 100},
            {"id": 2, "speed_limit": null, "speedLimit": null}
        ]
    }))
    .expect("canonical-wins users parse");
    assert_eq!(users.users[0].speed_limit, 50);
    assert_eq!(users.users[1].speed_limit, 0);
}

#[test]
fn nested_unknown_fields_are_captured_not_dropped() {
    // audit13 M-G: unknown fields inside nested panel objects
    // used to vanish silently and never reach the fingerprint.
    let config: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "anytls",
        "server_port": 443,
        "tls_settings": { "server_name": "node.example.com", "future_tls_knob": 7 },
        "base_config": { "push_interval": 60, "future_base_knob": true },
        "routes": [{ "id": 1, "action": "block", "future_route_knob": "x" }]
    }))
    .expect("parse config");
    let tls = &config.tls_settings;
    assert_eq!(
        tls.extra.get("future_tls_knob"),
        Some(&serde_json::json!(7))
    );
    let base = config.base_config.as_ref().expect("base config");
    assert_eq!(
        base.extra.get("future_base_knob"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        config.routes[0].extra.get("future_route_knob"),
        Some(&serde_json::json!("x"))
    );
    // Captured extras serialize back out, so the config
    // fingerprint (hash of the serialized form) sees them.
    let serialized = serde_json::to_string(&config).expect("serialize");
    assert!(serialized.contains("future_tls_knob"), "{serialized}");
    assert!(serialized.contains("future_base_knob"), "{serialized}");
    assert!(serialized.contains("future_route_knob"), "{serialized}");
}

#[test]
fn audit17_dual_placeholder_alias_keeps_canonical() {
    // audit17 L01: canonical placeholder + alias placeholder
    // must not let the alias type poison the canonical field.
    let users: UsersResponse = decode_panel_value(serde_json::json!({
        "users": [{"id": 1, "speed_limit": 0, "speedLimit": ""}]
    }))
    .expect("dual placeholder parses");
    assert_eq!(users.users[0].speed_limit, 0);
    // Canonical real value wins over a different alias value.
    let users: UsersResponse = decode_panel_value(serde_json::json!({
        "users": [{"id": 1, "speed_limit": 100, "speedLimit": 200}]
    }))
    .expect("canonical wins");
    assert_eq!(users.users[0].speed_limit, 100);
    // audit17 L19: fractional numbers are not truncated to
    // 80; the port reads as 0 (warn + downstream validation
    // rejects the config, per the flexible-decoder design),
    // while an integral float is accepted.
    let config: NodeConfigResponse = decode_panel_value(serde_json::json!({
        "protocol": "shadowsocks",
        "server_port": 80.9
    }))
    .expect("fractional port degrades to 0, not 80");
    assert_eq!(config.server_port, 0);
    let config: NodeConfigResponse = decode_panel_value(serde_json::json!({
        "protocol": "shadowsocks",
        "server_port": 443.0
    }))
    .expect("integral float port parses");
    assert_eq!(config.server_port, 443);
}

#[test]
fn audit18_panel_numeric_saturation_and_bool() {
    use serde_json::json;
    // Out-of-range floats read as absent, never saturate.
    assert_eq!(value_to_u64(Some(&json!(1e30))), None);
    assert_eq!(value_to_u64(Some(&json!("1e30"))), None);
    assert_eq!(value_to_i64(Some(&json!(-1e30))), None);
    assert_eq!(value_to_i64(Some(&json!(1e30))), None);
    // Bool is not a number.
    assert_eq!(value_to_i64(Some(&json!(true))), None);
    assert_eq!(value_to_u64(Some(&json!(true))), None);
    // In-range integral floats still work.
    assert_eq!(value_to_u64(Some(&json!(443.0))), Some(443));
    assert_eq!(value_to_i64(Some(&json!(-5.0))), Some(-5));
}

#[test]
fn audit24_scrub_encoded_and_new_key_forms() {
    // L05: percent/unicode-escaped key names, camelCase,
    // Cookie/psk, => separator, quoted values with spaces.
    for (input, secret) in [
        ("tok%65n=abc123&x=1", "abc123"),
        (r#"{"tok\u0065n":"abc123"}"#, "abc123"),
        ("apiToken=abc123 next", "abc123"),
        ("Cookie: session=abc123; theme=dark", "abc123"),
        ("psk => abc123 next", "abc123"),
        (r#"token="abc 123 def" next"#, "abc 123 def"),
    ] {
        let out = scrub_secrets_for_log(input);
        assert!(!out.contains(secret), "{input} leaked via {out}");
    }
    // audit25 L03: encoded _/-/:, double encoding, escaped
    // quote tail, cookie later pairs, Bearer newline, Basic.
    for (input, secret) in [
        ("machine%5fkey=abc123 x", "abc123"),
        (r"machine\u005fkey=abc123 x", "abc123"),
        ("token%3aabc123 x", "abc123"),
        ("tok%2565n=abc123 x", "abc123"),
        (r#"token="a\"secret-tail" x"#, "secret-tail"),
        ("Cookie: session=abc; other=secret99", "secret99"),
        ("Bearer\nabc123 x", "abc123"),
        ("Basic dXNlcjpwYXNz x", "dXNlcjpwYXNz"),
        ("token=`abc123` x", "abc123"),
    ] {
        let out = scrub_secrets_for_log(input);
        assert!(!out.contains(secret), "{input} leaked via {out}");
    }
    // monkey= is not a key boundary.
    assert!(scrub_secrets_for_log("monkey=banana").contains("banana"));
}
