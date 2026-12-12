use super::*;
use crate::panel::{CertConfig, NodeConfigResponse, NodeEchSettings, NodeTlsSettings};
use crate::protocols::shared::tls;

const REALITY_KEY_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn base_remote() -> NodeConfigResponse {
    NodeConfigResponse {
        protocol: "vless".to_string(),
        listen_ip: "0.0.0.0".to_string(),
        server_port: 443,
        server_name: "node.example.com".to_string(),
        cert_config: Some(CertConfig {
            cert_mode: "file".to_string(),
            cert_path: "/etc/ssl/private/fullchain.pem".to_string(),
            key_path: "/etc/ssl/private/privkey.pem".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn self_signed_tls_includes_server_names_array() {
    let remote = NodeConfigResponse {
        cert_config: Some(CertConfig {
            cert_mode: "self_signed".to_string(),
            ..Default::default()
        }),
        tls_settings: NodeTlsSettings {
            server_name: "tls.example.com".to_string(),
            server_names: vec!["cdn.example.com".to_string(), "TLS.EXAMPLE.COM".to_string()],
            ..Default::default()
        },
        ..base_remote()
    };

    let effective = EffectiveTlsConfig::from_remote(&remote).expect("tls config");
    match effective.source {
        tls::TlsMaterialSource::SelfSigned {
            subject_alt_names, ..
        } => {
            assert_eq!(
                subject_alt_names,
                vec![
                    "node.example.com".to_string(),
                    "tls.example.com".to_string(),
                    "cdn.example.com".to_string()
                ]
            );
        }
        _ => unreachable!("expected self-signed TLS source"),
    }
}

#[test]
fn acme_tls_includes_server_names_array_when_domains_are_empty() {
    let remote = NodeConfigResponse {
        cert_config: Some(CertConfig {
            cert_mode: "acme".to_string(),
            ..Default::default()
        }),
        tls_settings: NodeTlsSettings {
            server_names: vec!["cdn.example.com".to_string()],
            ..Default::default()
        },
        ..base_remote()
    };

    let effective = EffectiveTlsConfig::from_remote(&remote).expect("tls config");
    match effective.source {
        tls::TlsMaterialSource::Acme { config, .. } => {
            assert_eq!(
                config.domains,
                vec![
                    "node.example.com".to_string(),
                    "cdn.example.com".to_string()
                ]
            );
        }
        _ => unreachable!("expected ACME TLS source"),
    }
}

#[test]
fn tls_config_maps_xboard_ech_settings() {
    let remote = NodeConfigResponse {
        tls_settings: NodeTlsSettings {
            ech: NodeEchSettings {
                enabled: true,
                key_path: "/etc/anytls/ech.bin".to_string(),
                ..Default::default()
            },
            ..Default::default()
        },
        ..base_remote()
    };

    let effective = EffectiveTlsConfig::from_remote(&remote).expect("tls config");
    assert!(effective.ech.is_some());
}

#[test]
fn rejects_reality_tls_mode_without_private_key() {
    let remote = NodeConfigResponse {
        tls: Some(serde_json::json!(2)),
        reality_settings: crate::panel::NodeRealitySettings {
            server_name: "reality.example.com".to_string(),
            public_key: REALITY_KEY_B64.to_string(),
            ..Default::default()
        },
        ..base_remote()
    };

    let error = effective_reality_config(&remote).expect_err("reality settings");
    assert!(error.to_string().contains("reality_settings.private_key"));
}

#[test]
fn rejects_reality_tls_mode_without_any_server_name() {
    let remote = NodeConfigResponse {
        tls: Some(serde_json::json!(2)),
        server_name: String::new(),
        reality_settings: crate::panel::NodeRealitySettings {
            public_key: REALITY_KEY_B64.to_string(),
            private_key: REALITY_KEY_B64.to_string(),
            ..Default::default()
        },
        ..base_remote()
    };

    let error = effective_reality_config(&remote).expect_err("reality server name");
    assert!(
        error
            .to_string()
            .contains("reality_settings.server_name, server_names or dest")
    );
}

#[test]
fn parses_reality_config_from_tls_mode_two() {
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "server_name": "node.example.com",
        "tls": 2,
        "tls_settings": {
            "server_name": "reality.example.com",
            "server_port": 8443,
            "allow_insecure": true,
            "public_key": REALITY_KEY_B64,
            "private_key": REALITY_KEY_B64,
            "short_id": "a1b2"
        },
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "file",
            "cert_path": "/etc/ssl/private/fullchain.pem",
            "key_path": "/etc/ssl/private/privkey.pem"
        }
    }))
    .expect("parse remote");

    let reality = effective_reality_config(&remote)
        .expect("reality config")
        .expect("reality config present");
    assert_eq!(reality.server_name, "reality.example.com");
    assert_eq!(
        reality.server_names,
        vec!["reality.example.com".to_string()]
    );
    assert_eq!(reality.server_port, 8443);
    assert!(reality.allow_insecure);
    assert_eq!(reality.private_key, [0u8; 32]);
    assert_eq!(reality.short_ids, vec![[0xa1, 0xb2, 0, 0, 0, 0, 0, 0]]);
}

#[test]
fn reality_config_defaults_port_and_accepts_camel_case_fields() {
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "listen_ip": "0.0.0.0",
        "server_port": 2443,
        "server_name": "node.example.com",
        "tls": 2,
        "realitySettings": {
            "server_name": "reality.example.com",
            "publicKey": REALITY_KEY_B64,
            "privateKey": REALITY_KEY_B64,
            "shortId": "a1b2"
        },
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "file",
            "cert_path": "/etc/ssl/private/fullchain.pem",
            "key_path": "/etc/ssl/private/privkey.pem"
        }
    }))
    .expect("parse remote");

    let reality = effective_reality_config(&remote)
        .expect("reality config")
        .expect("reality config present");
    assert_eq!(reality.server_port, 2443);
    assert_eq!(reality.short_ids, vec![[0xa1, 0xb2, 0, 0, 0, 0, 0, 0]]);
}

#[test]
fn reality_config_accepts_server_names_array() {
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "listen_ip": "0.0.0.0",
        "server_port": 2443,
        "tls": 2,
        "realitySettings": {
            "serverName": "cas-bridge.xethub.hf.co",
            "serverNames": ["oracle-osa-01.telecom.moe", "cdn.example.com"],
            "publicKey": REALITY_KEY_B64,
            "privateKey": REALITY_KEY_B64,
            "shortIds": ["a1b2"]
        },
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "file",
            "cert_path": "/etc/ssl/private/fullchain.pem",
            "key_path": "/etc/ssl/private/privkey.pem"
        }
    }))
    .expect("parse remote");

    let reality = effective_reality_config(&remote)
        .expect("reality config")
        .expect("reality config present");
    assert_eq!(
        reality.server_names,
        vec![
            "cas-bridge.xethub.hf.co".to_string(),
            "oracle-osa-01.telecom.moe".to_string(),
            "cdn.example.com".to_string()
        ]
    );
}

#[test]
fn reality_config_accepts_missing_public_key_for_server_side() {
    let remote = NodeConfigResponse {
        tls: Some(serde_json::json!(2)),
        reality_settings: crate::panel::NodeRealitySettings {
            server_name: "reality.example.com".to_string(),
            private_key: REALITY_KEY_B64.to_string(),
            short_id: "a1b2".to_string(),
            ..Default::default()
        },
        ..base_remote()
    };

    let reality = effective_reality_config(&remote)
        .expect("reality config")
        .expect("reality config present");
    assert_eq!(reality.server_name, "reality.example.com");
    assert_eq!(reality.private_key, [0u8; 32]);
}

#[test]
fn parses_reality_short_ids_array() {
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "listen_ip": "0.0.0.0",
        "server_port": 2443,
        "server_name": "node.example.com",
        "tls": 2,
        "realitySettings": {
            "serverName": "reality.example.com",
            "publicKey": REALITY_KEY_B64,
            "privateKey": REALITY_KEY_B64,
            "shortIds": ["a1b2", "c3d4"]
        },
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "file",
            "cert_path": "/etc/ssl/private/fullchain.pem",
            "key_path": "/etc/ssl/private/privkey.pem"
        }
    }))
    .expect("parse remote");

    let reality = effective_reality_config(&remote)
        .expect("reality config")
        .expect("reality config present");
    assert_eq!(
        reality.short_ids,
        vec![
            [0xa1, 0xb2, 0, 0, 0, 0, 0, 0],
            [0xc3, 0xd4, 0, 0, 0, 0, 0, 0]
        ]
    );
}

#[test]
fn rejects_invalid_reality_settings() {
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "server_name": "node.example.com",
        "tls": 2,
        "tls_settings": {
            "server_name": "reality.example.com",
            "public_key": REALITY_KEY_B64,
            "private_key": REALITY_KEY_B64,
            "short_id": "not-hex"
        },
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "file",
            "cert_path": "/etc/ssl/private/fullchain.pem",
            "key_path": "/etc/ssl/private/privkey.pem"
        }
    }))
    .expect("parse remote");

    let error = effective_reality_config(&remote).expect_err("invalid short id");
    assert!(error.to_string().contains("short_id"));

    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "server_name": "node.example.com",
        "tls": 2,
        "tls_settings": {
            "server_name": "reality.example.com",
            "public_key": REALITY_KEY_B64
        },
        "padding_scheme": [],
        "routes": [],
        "cert_config": {
            "cert_mode": "file",
            "cert_path": "/etc/ssl/private/fullchain.pem",
            "key_path": "/etc/ssl/private/privkey.pem"
        }
    }))
    .expect("parse remote");

    let error = effective_reality_config(&remote).expect_err("missing private key");
    assert!(error.to_string().contains("private_key"));
}

fn cert_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("rsnode-config-test-{}", std::process::id()))
}

#[test]
fn empty_cert_mode_inference_chain() {
    // auto_tls -> http
    let remote = NodeConfigResponse {
        auto_tls: true,
        domain: "node.example.com".to_string(),
        cert_config: Some(CertConfig::default()),
        ..base_remote()
    };
    let effective =
        EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir()).expect("tls");
    match effective.source {
        tls::TlsMaterialSource::Acme { config, .. } => {
            assert!(matches!(
                config.challenge,
                acme::AcmeChallengeConfig::Http01 { .. }
            ));
        }
        _ => unreachable!("expected ACME http"),
    }

    // content -> content
    let remote = NodeConfigResponse {
        cert_config: Some(CertConfig {
            cert_pem: "CERT".to_string(),
            key_pem: "KEY".to_string(),
            ..Default::default()
        }),
        ..base_remote()
    };
    let effective =
        EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir()).expect("tls");
    assert!(matches!(
        effective.source,
        tls::TlsMaterialSource::Inline { .. }
    ));

    // files -> file (xbnode cert_file/key_file names)
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "server_name": "node.example.com",
        "cert_config": {
            "cert_file": "/etc/ssl/fullchain.pem",
            "key_file": "/etc/ssl/privkey.pem"
        }
    }))
    .expect("parse");
    let effective =
        EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir()).expect("tls");
    assert!(matches!(
        effective.source,
        tls::TlsMaterialSource::Files { .. }
    ));

    // nothing -> none -> persisted self-signed fallback
    let remote = NodeConfigResponse {
        cert_config: None,
        ..base_remote()
    };
    let effective =
        EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir()).expect("tls");
    match effective.source {
        tls::TlsMaterialSource::SelfSigned { persist_dir, .. } => {
            assert!(persist_dir.starts_with(cert_dir()));
        }
        _ => unreachable!("expected self-signed"),
    }

    // explicit xbnode "self" mode
    let remote = NodeConfigResponse {
        cert_config: Some(CertConfig {
            cert_mode: "self".to_string(),
            domain: "self.example.com".to_string(),
            ..Default::default()
        }),
        ..base_remote()
    };
    let effective =
        EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir()).expect("tls");
    match effective.source {
        tls::TlsMaterialSource::SelfSigned {
            subject_alt_names, ..
        } => assert_eq!(subject_alt_names[0], "self.example.com"),
        _ => unreachable!("expected self-signed"),
    }
}

#[test]
fn acme_paths_confined_to_cert_dir() {
    let dir = cert_dir();
    // Absolute path outside the state dir is refused.
    let remote = NodeConfigResponse {
        cert_config: Some(CertConfig {
            cert_mode: "dns".to_string(),
            domain: "example.com".to_string(),
            cert_path: "/etc/cron.d/evil".to_string(),
            ..Default::default()
        }),
        ..base_remote()
    };
    let error = EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &dir)
        .expect_err("outside path must be refused");
    assert!(error.to_string().contains("outside"), "{error}");

    // Traversal out of the state dir is refused.
    let remote = NodeConfigResponse {
        cert_config: Some(CertConfig {
            cert_mode: "dns".to_string(),
            domain: "example.com".to_string(),
            cert_path: "../config.toml".to_string(),
            ..Default::default()
        }),
        ..base_remote()
    };
    assert!(EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &dir).is_err());

    // Relative path resolves inside the state dir.
    let remote = NodeConfigResponse {
        cert_config: Some(CertConfig {
            cert_mode: "dns".to_string(),
            domain: "example.com".to_string(),
            cert_path: "example.com/fullchain.pem".to_string(),
            ..Default::default()
        }),
        ..base_remote()
    };
    // dns mode without provider credentials fails later; use http.
    let remote = NodeConfigResponse {
        cert_config: Some(CertConfig {
            cert_mode: "http".to_string(),
            ..remote.cert_config.clone().unwrap()
        }),
        ..remote
    };
    let effective = EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &dir).expect("tls");
    match effective.source {
        tls::TlsMaterialSource::Acme { cert_path, .. } => {
            assert_eq!(cert_path, dir.join("example.com/fullchain.pem"));
        }
        _ => unreachable!("expected ACME"),
    }
}

#[test]
fn acme_directory_url_must_be_https() {
    let remote = NodeConfigResponse {
        cert_config: Some(CertConfig {
            cert_mode: "http".to_string(),
            domain: "example.com".to_string(),
            directory_url: "http://acme.example.com/directory".to_string(),
            ..Default::default()
        }),
        ..base_remote()
    };
    let error = EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir())
        .expect_err("http directory must be refused");
    assert!(error.to_string().contains("https"), "{error}");

    // Loopback http (Pebble) is accepted.
    let remote = NodeConfigResponse {
        cert_config: Some(CertConfig {
            cert_mode: "http".to_string(),
            domain: "example.com".to_string(),
            directory_url: "http://127.0.0.1:14000/dir".to_string(),
            ..Default::default()
        }),
        ..base_remote()
    };
    assert!(EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir()).is_ok());
}

#[test]
fn acme_challenge_listen_validated_and_http_port_honored() {
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "server_name": "node.example.com",
        "cert_config": {
            "cert_mode": "http",
            "domain": "example.com",
            "http_port": 8080
        }
    }))
    .expect("parse");
    let effective =
        EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir()).expect("tls");
    match effective.source {
        tls::TlsMaterialSource::Acme { config, .. } => match config.challenge {
            acme::AcmeChallengeConfig::Http01 { listen } => {
                assert_eq!(listen, "0.0.0.0:8080");
            }
            _ => unreachable!("expected http-01"),
        },
        _ => unreachable!("expected ACME"),
    }

    let remote = NodeConfigResponse {
        cert_config: Some(CertConfig {
            cert_mode: "http".to_string(),
            domain: "example.com".to_string(),
            challenge_listen: "not-an-address".to_string(),
            ..Default::default()
        }),
        ..base_remote()
    };
    assert!(EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir()).is_err());
}

#[test]
fn dns_provider_from_dns_env_registry() {
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "server_name": "node.example.com",
        "cert_config": {
            "cert_mode": "dns",
            "domain": "example.com",
            "dns_provider": "tencent",
            "dns_env": {
                "TENCENTCLOUD_SECRET_ID": "AKIDEXAMPLE",
                "TENCENTCLOUD_SECRET_KEY": "secret"
            }
        }
    }))
    .expect("parse");
    let effective =
        EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir()).expect("tls");
    match effective.source {
        tls::TlsMaterialSource::Acme { config, .. } => match config.challenge {
            acme::AcmeChallengeConfig::Dns01(dns) => match dns.provider {
                acme::DnsProviderConfig::Registry { name, env, .. } => {
                    assert_eq!(name, "tencentcloud");
                    assert_eq!(env.len(), 2);
                }
                other => unreachable!("expected registry provider, got {other:?}"),
            },
            _ => unreachable!("expected dns-01"),
        },
        _ => unreachable!("expected ACME"),
    }

    // Missing dns_env fails at config-apply time.
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "server_name": "node.example.com",
        "cert_config": {
            "cert_mode": "dns",
            "domain": "example.com",
            "dns_provider": "hetzner",
            "dns_env": {}
        }
    }))
    .expect("parse");
    let error = EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir())
        .expect_err("missing env must fail");
    assert!(error.to_string().contains("HETZNER_API_TOKEN"), "{error}");

    // Unknown provider names the supported set.
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "server_name": "node.example.com",
        "cert_config": {
            "cert_mode": "dns",
            "domain": "example.com",
            "dns_provider": "route54",
            "dns_env": {}
        }
    }))
    .expect("parse");
    let error = EffectiveTlsConfig::from_remote_with_cert_dir(&remote, &cert_dir())
        .expect_err("unknown provider must fail");
    assert!(error.to_string().contains("route53"), "{error}");
}

#[test]
fn acme_storage_name_cannot_escape_cert_dir() {
    for domain in ["..", ".", "...", "*."] {
        let name = acme_storage_name(&[domain.to_string()]);
        assert!(
            !name.is_empty() && name != "." && name != ".." && !name.contains('/'),
            "{domain} -> {name}"
        );
    }
    assert_eq!(
        acme_storage_name(&["*.example.com".to_string()]),
        "example.com"
    );
    assert_eq!(
        acme_storage_name(&["node-1.example.com".to_string()]),
        "node-1.example.com"
    );
}

#[test]
fn reality_limits_and_dest_forward_from_panel_shape() {
    // Panel shape: reality_settings cloned into tls_settings, with
    // dest + snake_case limit fields riding along verbatim.
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "trojan",
        "listen_ip": "0.0.0.0",
        "server_port": 443,
        "tls": 2,
        "tls_settings": {
            "server_name": "sni.example.com",
            "dest": "dest.example.com:8443",
            "server_port": "8443",
            "private_key": REALITY_KEY_B64,
            "short_id": "a1b2",
            "max_time_diff": 60000,
            "min_client_version": "1.8.0",
            "max_client_version": "25.1.1"
        }
    }))
    .expect("parse remote");
    let reality = effective_reality_config(&remote)
        .expect("reality config")
        .expect("reality config present");
    // dest host is the fallback target; SNI allowlist stays sni.*.
    assert_eq!(reality.server_name, "dest.example.com");
    assert_eq!(reality.server_names, vec!["sni.example.com".to_string()]);
    assert_eq!(reality.server_port, 8443);
    // max_time_diff is milliseconds (Xray semantics).
    assert_eq!(reality.max_time_diff_secs, 60);
    assert_eq!(reality.min_client_version, Some([1, 8, 0, 0]));
    assert_eq!(reality.max_client_version, Some([25, 1, 1, 0]));
}

#[test]
fn reality_limit_spellings_and_precedence() {
    let parse = |tls_settings: serde_json::Value, reality_settings: serde_json::Value| {
        let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
            "protocol": "vless",
            "server_port": 443,
            "tls": 2,
            "tls_settings": tls_settings,
            "reality_settings": reality_settings
        }))
        .expect("parse remote");
        effective_reality_config(&remote)
    };
    let base = serde_json::json!({
        "server_name": "reality.example.com",
        "private_key": REALITY_KEY_B64,
        "short_id": "a1b2"
    });
    // Xray camelCase milliseconds, rounded up.
    let mut settings = base.clone();
    settings["maxTimeDiff"] = serde_json::json!(1500);
    settings["minClientVer"] = serde_json::json!("1.8.0");
    let reality = parse(settings, serde_json::json!(null))
        .expect("config")
        .expect("present");
    assert_eq!(reality.max_time_diff_secs, 2);
    assert_eq!(reality.min_client_version, Some([1, 8, 0, 0]));
    assert_eq!(reality.max_client_version, None);

    // sing-box duration string.
    let mut settings = base.clone();
    settings["max_time_difference"] = serde_json::json!("1m30s");
    let reality = parse(settings, serde_json::json!(null))
        .expect("config")
        .expect("present");
    assert_eq!(reality.max_time_diff_secs, 90);

    // Explicit reality_settings wins over the tls_settings copy,
    // including an explicit 0 disabling the check.
    let mut settings = base.clone();
    settings["max_time_diff"] = serde_json::json!(60000);
    let reality = parse(
        settings,
        serde_json::json!({ "max_time_diff": 0, "max_client_ver": "2.0.0" }),
    )
    .expect("config")
    .expect("present");
    assert_eq!(reality.max_time_diff_secs, 0);
    assert_eq!(reality.max_client_version, Some([2, 0, 0, 0]));

    // Disagreeing spellings in one object fail loudly.
    let mut settings = base.clone();
    settings["max_time_diff"] = serde_json::json!(60000);
    settings["max_time_diff_secs"] = serde_json::json!(30);
    assert!(parse(settings, serde_json::json!(null)).is_err());

    // Malformed values fail loudly, without echoing key material.
    let mut settings = base.clone();
    settings["min_client_version"] = serde_json::json!("1.8");
    assert!(parse(settings, serde_json::json!(null)).is_err());
    let mut settings = base;
    settings["max_time_diff"] = serde_json::json!(-5);
    assert!(parse(settings, serde_json::json!(null)).is_err());
}

#[test]
fn reality_dest_only_and_ipv6_dest() {
    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "tls": 2,
        "tls_settings": {
            "dest": "[2001:db8::1]:8443",
            "private_key": REALITY_KEY_B64,
            "short_id": "a1b2"
        }
    }))
    .expect("parse remote");
    let reality = effective_reality_config(&remote)
        .expect("reality config")
        .expect("reality config present");
    assert_eq!(reality.server_name, "2001:db8::1");
    assert_eq!(reality.server_names, vec!["2001:db8::1".to_string()]);
    assert_eq!(reality.server_port, 8443);

    let remote: NodeConfigResponse = serde_json::from_value(serde_json::json!({
        "protocol": "vless",
        "server_port": 443,
        "tls": 2,
        "tls_settings": {
            "dest": "dest.example.com:notaport",
            "private_key": REALITY_KEY_B64,
            "short_id": "a1b2"
        }
    }))
    .expect("parse remote");
    assert!(effective_reality_config(&remote).is_err());
}
