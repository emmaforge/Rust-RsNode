use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::panel::{NodeConfigResponse, PanelUser};
use crate::protocols::ProtocolKind;
use crate::protocols::shared::{EffectiveTlsConfig, aerion_ech_keys, effective_listen_ip};

use super::users::{credentials_for_server, split_primary};
use super::{AerionTlsIdentity, BuiltServerConfig, aerion_tls_identity};

/// audit18 L12: warn-once per (kind, channel) for irrelevant
/// Flux fields -- config apply runs on every sync and the
/// same warning flooded the log. Capped set.
fn flux_warn_once(kind: &str, channel: &str) -> bool {
    static WARNED: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<(String, String)>>,
    > = std::sync::OnceLock::new();
    let warned = WARNED.get_or_init(|| std::sync::Mutex::new(Default::default()));
    let mut warned = warned.lock().unwrap_or_else(|e| e.into_inner());
    if warned.len() >= 512 {
        return false;
    }
    // audit19 L08: bound what the set pins -- a panel channel
    // id is an arbitrary-length string.
    let bounded: String = channel.chars().take(64).collect();
    // audit22 L07: hash too -- same prefix+length must not
    // suppress a different channel's warning.
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    channel.hash(&mut hasher);
    warned.insert((
        kind.to_string(),
        format!("{bounded}#{}#{:016x}", channel.len(), hasher.finish()),
    ))
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FluxNodeSettings {
    // audit33 L1: kebab spellings read on the mihomo
    // surface must read on the panel surface too.
    #[serde(default, alias = "ipStrategy", alias = "ip-strategy")]
    ip_strategy: Option<::aerion::FluxIpStrategy>,
    #[serde(default, alias = "standbyChannels", alias = "standby-channels")]
    standby_channels: Option<usize>,
    #[serde(default, alias = "channelMaxMbps", alias = "channel-max-mbps")]
    channel_max_mbps: Option<u64>,
    #[serde(
        default,
        alias = "rotationIntervalSec",
        alias = "rotation-interval-sec",
        alias = "rotation-interval"
    )]
    rotation_interval_sec: Option<u64>,
    #[serde(
        default,
        alias = "rotationBytesMb",
        alias = "rotation-bytes-mb",
        alias = "rotation-bytes"
    )]
    rotation_bytes_mb: Option<u64>,
    #[serde(default)]
    udp: Option<bool>,
    #[serde(default)]
    channels: Vec<FluxChannelInput>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FluxChannelInput {
    #[serde(default)]
    id: String,
    #[serde(
        default = "default_true",
        alias = "Enabled",
        alias = "ENABLED",
        alias = "enable",
        deserialize_with = "deserialize_bool_true"
    )]
    enabled: bool,
    #[serde(
        default,
        alias = "connectHost",
        alias = "connect-host",
        alias = "server",
        alias = "host"
    )]
    connect_host: String,
    #[serde(
        default,
        alias = "connectPorts",
        alias = "connect-ports",
        alias = "ports",
        alias = "port"
    )]
    connect_ports: ::aerion::PortSpecInput,
    #[serde(default, alias = "ipVersion", alias = "ip-version")]
    ip_version: String,
    #[serde(default, alias = "listenIp", alias = "listen-ip")]
    listen_ip: String,
    #[serde(default, alias = "listenPorts", alias = "listen-ports")]
    listen_ports: ::aerion::PortSpecInput,
    #[serde(default)]
    role: Option<::aerion::FluxChannelRole>,
    #[serde(default = "default_weight")]
    weight: u8,
    #[serde(default, alias = "network")]
    transport: Option<String>,
    #[serde(default, alias = "httpMode", alias = "http-mode")]
    http_mode: Option<::aerion::FluxHttpMode>,
    #[serde(default, alias = "httpHost", alias = "http-host")]
    http_host: Option<String>,
    #[serde(default, alias = "httpPath", alias = "http-path", alias = "path")]
    http_path: Option<String>,
    #[serde(
        default,
        alias = "httpHeaders",
        alias = "http-headers",
        alias = "headers"
    )]
    http_headers: BTreeMap<String, String>,
    #[serde(default)]
    security: Option<::aerion::FluxSecurityMode>,
    #[serde(
        default,
        alias = "server_name",
        alias = "serverName",
        alias = "servername",
        alias = "server-name"
    )]
    sni: Option<String>,
    #[serde(default, alias = "certMode", alias = "cert-mode")]
    cert_mode: Option<::aerion::FluxCertMode>,
    #[serde(default, alias = "certPath", alias = "cert-path")]
    cert_path: Option<String>,
    #[serde(default, alias = "keyPath", alias = "key-path")]
    key_path: Option<String>,
    #[serde(default, alias = "privateKey", alias = "private-key")]
    private_key: Option<String>,
    // audit29 M14: client-side fields on the shared panel
    // channel object must not reject the whole node on the
    // server surface (mihomo accepts them). Parsed and
    // ignored with a warn-once below.
    #[serde(default)]
    alpn: Option<serde_json::Value>,
    #[serde(default, alias = "publicKey", alias = "public-key")]
    public_key: Option<serde_json::Value>,
    #[serde(
        default,
        alias = "client-fingerprint",
        alias = "client_fingerprint",
        alias = "clientFingerprint"
    )]
    fingerprint: Option<serde_json::Value>,
    #[serde(
        default,
        alias = "skip-cert-verify",
        alias = "skip_cert_verify",
        alias = "skipCertVerify",
        alias = "allow_insecure",
        alias = "allowInsecure"
    )]
    insecure: Option<serde_json::Value>,
    #[serde(default, alias = "resolved-v4", alias = "resolvedV4")]
    resolved_v4: Option<serde_json::Value>,
    #[serde(default, alias = "resolved-v6", alias = "resolvedV6")]
    resolved_v6: Option<serde_json::Value>,
    #[serde(default, alias = "tls-binding", alias = "tlsBinding")]
    tls_binding: Option<serde_json::Value>,
}
impl std::fmt::Debug for FluxChannelInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("FluxChannelInput").finish_non_exhaustive()
    }
}

impl Default for FluxChannelInput {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            connect_host: String::new(),
            connect_ports: ::aerion::PortSpecInput::default(),
            ip_version: String::new(),
            listen_ip: String::new(),
            listen_ports: ::aerion::PortSpecInput::default(),
            role: None,
            weight: 100,
            transport: None,
            http_mode: None,
            http_host: None,
            http_path: None,
            http_headers: BTreeMap::new(),
            security: None,
            sni: None,
            cert_mode: None,
            cert_path: None,
            key_path: None,
            private_key: None,
            alpn: None,
            public_key: None,
            fingerprint: None,
            insecure: None,
            resolved_v4: None,
            resolved_v6: None,
            tls_binding: None,
        }
    }
}

type TlsFingerprint = (
    Option<PathBuf>,
    Option<PathBuf>,
    Vec<String>,
    Option<String>,
    Vec<Vec<u8>>,
);

#[derive(Clone, PartialEq, Eq)]
struct ListenerSignature {
    transport: ::aerion::FluxTransportKind,
    http_mode: ::aerion::FluxHttpMode,
    http_host: Option<String>,
    http_path: String,
    http_headers: BTreeMap<String, String>,
    security: ::aerion::FluxSecurityMode,
    cert_mode: ::aerion::FluxCertMode,
    tls_fingerprint: Option<TlsFingerprint>,
    private_key: Option<String>,
}
impl std::fmt::Debug for ListenerSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("ListenerSignature").finish_non_exhaustive()
    }
}

fn parse_settings(remote: &NodeConfigResponse) -> anyhow::Result<FluxNodeSettings> {
    match remote.flux.as_ref() {
        Some(value) if !value.is_null() => {
            // audit21 L06: panel Flux settings get the same
            // placeholder cleaning as the mihomo surface
            // (channels/id/weight null or "" = absent).
            let mut value = value.clone();
            // audit23 M5: explicit channels: [] / [null] / [{}]
            // is a placeholder container, not absent channels;
            // it must not synthesize the default TLS channel.
            if let Some(channels) = value.get("channels") {
                // audit24 L13: a channel carrying only
                // default-spelling fields (weight:100,
                // http_path:"/", transport:"tcp",
                // security:"tls", ip_version:"auto") is
                // still a placeholder element.
                fn channel_is_placeholder(item: &Value) -> bool {
                    let Some(object) = item.as_object() else {
                        return !crate::routing::value_has_data_pub(item);
                    };
                    object.iter().all(|(key, value)| {
                        let norm: String = key
                            .chars()
                            .filter(|c| *c != '-' && *c != '_')
                            .flat_map(|c| c.to_lowercase())
                            .collect();
                        if !crate::routing::value_has_data_pub(value) {
                            return true;
                        }
                        match norm.as_str() {
                            "weight" => {
                                value.as_f64() == Some(100.0)
                                    || value.as_str().is_some_and(|v| {
                                        v.trim().parse::<f64>().is_ok_and(|w| w == 100.0)
                                    })
                            }
                            // audit26 L02: default cert_mode spelling.
                            "certmode" => value.as_str().is_some_and(|v| {
                                matches!(
                                    v.trim().to_ascii_lowercase().as_str(),
                                    "" | "inherit" | "default"
                                )
                            }),
                            "ports" | "connectports" | "listenports" | "port" => {
                                value.as_u64() == Some(0)
                                    || value.as_str().is_some_and(|v| {
                                        v.split(',').all(|p| matches!(p.trim(), "" | "0"))
                                    })
                                    || value.as_array().is_some_and(|items| {
                                        items.iter().all(|i| {
                                            i.as_u64() == Some(0)
                                                || i.as_str()
                                                    .is_some_and(|v| matches!(v.trim(), "" | "0"))
                                        })
                                    })
                            }
                            "insecure" | "skipcertverify" => {
                                value.as_bool() == Some(false)
                                    || value.as_u64() == Some(0)
                                    || value.as_str().is_some_and(|v| {
                                        matches!(
                                            v.trim().to_ascii_lowercase().as_str(),
                                            "false" | "no" | "off" | "0"
                                        )
                                    })
                            }
                            "httppath" | "path" => {
                                value.as_str().is_some_and(|v| matches!(v.trim(), "" | "/"))
                            }
                            "ipversion" => value.as_str().is_some_and(|v| {
                                matches!(
                                    v.trim().to_ascii_lowercase().as_str(),
                                    "" | "auto" | "dual" | "both" | "dual-stack" | "dual_stack"
                                )
                            }),
                            "transport" | "network" => value.as_str().is_some_and(|v| {
                                matches!(v.trim().to_ascii_lowercase().as_str(), "" | "tcp" | "raw")
                            }),
                            "security" => value
                                .as_str()
                                .is_some_and(|v| v.trim().eq_ignore_ascii_case("tls")),
                            "enabled" | "tlsbinding" => {
                                value.as_bool() == Some(true)
                                    || value.as_u64() == Some(1)
                                    || value.as_str().is_some_and(|v| {
                                        matches!(
                                            v.trim().to_ascii_lowercase().as_str(),
                                            "true" | "yes" | "on" | "1"
                                        )
                                    })
                            }
                            "role" => value.as_str().is_some_and(|v| {
                                matches!(
                                    v.trim().to_ascii_lowercase().as_str(),
                                    "" | "primary" | "equal" | "normal"
                                )
                            }),
                            "httpmode" => value.as_str().is_some_and(|v| {
                                matches!(
                                    v.trim().to_ascii_lowercase().as_str(),
                                    "" | "ws" | "websocket"
                                )
                            }),
                            _ => false,
                        }
                    })
                }
                let explicit_empty = match channels.as_array() {
                    Some(items) => items.is_empty() || items.iter().any(channel_is_placeholder),
                    // audit25 L13: channels:null is absent.
                    None => !channels.is_null() && !crate::routing::value_has_data_pub(channels),
                };
                ensure!(
                    !explicit_empty,
                    "Flux channels is an explicit empty placeholder container; remove channels or list a channel"
                );
            }
            ::aerion::config::clean_json_placeholders(&mut value);
            // audit22 L06: alias double-write coalescing +
            // scalar shapes (ip_version: 4, http_headers
            // numbers/null, weight placeholder container)
            // align with the mihomo surface instead of
            // duplicate-field / type rejecting the node.
            if let Some(object) = value.as_object_mut() {
                crate::routing::coalesce_json_aliases(
                    object,
                    &[
                        ("ip_strategy", &["ip_strategy", "ipStrategy", "ip-strategy"]),
                        (
                            "standby_channels",
                            &["standby_channels", "standbyChannels", "standby-channels"],
                        ),
                        (
                            "channel_max_mbps",
                            &["channel_max_mbps", "channelMaxMbps", "channel-max-mbps"],
                        ),
                        (
                            "rotation_interval_sec",
                            &[
                                "rotation_interval_sec",
                                "rotationIntervalSec",
                                "rotation-interval-sec",
                                "rotation-interval",
                            ],
                        ),
                        (
                            "rotation_bytes_mb",
                            &[
                                "rotation_bytes_mb",
                                "rotationBytesMb",
                                "rotation-bytes-mb",
                                "rotation-bytes",
                            ],
                        ),
                    ],
                )?;
                if let Some(channels) = object.get_mut("channels").and_then(Value::as_array_mut) {
                    for channel in channels.iter_mut() {
                        // audit29 M14: disabled channel garbage
                        // must not reject the node; collapse it
                        // to a minimal disabled entry (keeps
                        // all-disabled loud downstream).
                        // audit30 M30-4-7 + audit31 M31-C5/a4-L3:
                        // enabled/enable/Enabled/ENABLED and the
                        // inverse disabled spelling share one
                        // bool table with the wire surface.
                        // ""/null/[]/{} is a placeholder
                        // (= default true), never disabled;
                        // conflicting enabled+disabled is loud
                        // via the coalesce/typed layer below
                        // (the disabled key is left in place).
                        fn bool_spelling(v: &Value) -> Option<bool> {
                            match v {
                                Value::Bool(b) => Some(*b),
                                Value::Number(n) => {
                                    n.as_f64().filter(|f| f.is_finite()).map(|f| f != 0.0)
                                }
                                Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                                    "true" | "yes" | "on" | "1" | "enabled" => Some(true),
                                    "false" | "no" | "off" | "0" | "none" | "disabled" => {
                                        Some(false)
                                    }
                                    _ => None,
                                },
                                _ => None,
                            }
                        }
                        let (mut state, mut conflict) = (None::<bool>, false);
                        if let Some(object) = channel.as_object() {
                            for key in ["enabled", "Enabled", "ENABLED", "enable"] {
                                if let Some(b) = object.get(key).and_then(bool_spelling) {
                                    conflict |= state.is_some_and(|s| s != b);
                                    state = Some(b);
                                }
                            }
                            for key in ["disabled", "Disabled", "DISABLED"] {
                                if let Some(b) = object.get(key).and_then(bool_spelling) {
                                    conflict |= state.is_some_and(|s| s == b);
                                    state = Some(!b);
                                }
                            }
                        }
                        if state == Some(false) && !conflict {
                            *channel = serde_json::json!({"enabled": false});
                            continue;
                        }
                        ensure!(
                            !conflict,
                            "Flux channel sets conflicting enabled/disabled values"
                        );
                        let Some(channel) = channel.as_object_mut() else {
                            continue;
                        };
                        // Drop recognised disabled/placeholder
                        // spellings; unrecognised values stay
                        // and fail loud at the typed layer.
                        for key in ["disabled", "Disabled", "DISABLED"] {
                            if channel.get(key).is_some_and(|v| {
                                bool_spelling(v).is_some()
                                    || v.is_null()
                                    || v.as_str().is_some_and(|s| s.trim().is_empty())
                                    || v.as_array().is_some_and(|a| a.is_empty())
                                    || v.as_object().is_some_and(|o| o.is_empty())
                            }) {
                                channel.remove(key);
                            }
                        }
                        for key in ["enabled", "Enabled", "ENABLED", "enable"] {
                            if channel.get(key).is_some_and(|v| {
                                v.as_array().is_some_and(|a| a.is_empty())
                                    || v.as_object().is_some_and(|o| o.is_empty())
                            }) {
                                channel.remove(key);
                            }
                        }
                        crate::routing::coalesce_json_aliases(
                            channel,
                            &[
                                (
                                    "connect_host",
                                    &[
                                        "connect_host",
                                        "connectHost",
                                        "connect-host",
                                        "server",
                                        "host",
                                    ],
                                ),
                                (
                                    "connect_ports",
                                    &[
                                        "connect_ports",
                                        "connectPorts",
                                        "connect-ports",
                                        "ports",
                                        "port",
                                    ],
                                ),
                                ("ip_version", &["ip_version", "ipVersion", "ip-version"]),
                                ("listen_ip", &["listen_ip", "listenIp", "listen-ip"]),
                                (
                                    "listen_ports",
                                    &["listen_ports", "listenPorts", "listen-ports"],
                                ),
                                ("transport", &["transport", "network"]),
                                ("http_mode", &["http_mode", "httpMode", "http-mode"]),
                                ("http_host", &["http_host", "httpHost", "http-host"]),
                                ("http_path", &["http_path", "httpPath", "http-path", "path"]),
                                (
                                    "http_headers",
                                    &["http_headers", "httpHeaders", "http-headers", "headers"],
                                ),
                                (
                                    "sni",
                                    &[
                                        "sni",
                                        "server_name",
                                        "serverName",
                                        "servername",
                                        "server-name",
                                    ],
                                ),
                                ("cert_mode", &["cert_mode", "certMode", "cert-mode"]),
                                ("cert_path", &["cert_path", "certPath", "cert-path"]),
                                ("key_path", &["key_path", "keyPath", "key-path"]),
                                ("private_key", &["private_key", "privateKey", "private-key"]),
                                ("enabled", &["enabled", "Enabled", "ENABLED", "enable"]),
                                ("public_key", &["public_key", "publicKey", "public-key"]),
                                (
                                    "fingerprint",
                                    &[
                                        "fingerprint",
                                        "client-fingerprint",
                                        "client_fingerprint",
                                        "clientFingerprint",
                                    ],
                                ),
                                (
                                    "insecure",
                                    &[
                                        "insecure",
                                        "skip-cert-verify",
                                        "skip_cert_verify",
                                        "skipCertVerify",
                                        "allow_insecure",
                                        "allowInsecure",
                                    ],
                                ),
                                ("resolved_v4", &["resolved_v4", "resolved-v4", "resolvedV4"]),
                                ("resolved_v6", &["resolved_v6", "resolved-v6", "resolvedV6"]),
                                ("tls_binding", &["tls_binding", "tls-binding", "tlsBinding"]),
                            ],
                        )?;
                        if let Some(ip_version) = channel.get_mut("ip_version") {
                            match ip_version {
                                Value::Number(n) => *ip_version = Value::String(n.to_string()),
                                Value::Bool(b) => *ip_version = Value::String(b.to_string()),
                                _ => {}
                            }
                        }
                        if channel
                            .get("weight")
                            .is_some_and(|v| !crate::routing::value_has_data_pub(v))
                        {
                            channel.remove("weight");
                        }
                        if let Some(headers) = channel
                            .get_mut("http_headers")
                            .and_then(Value::as_object_mut)
                        {
                            // audit23 L06: empty-string header is
                            // real data (keep); null drops;
                            // number/bool/array-of-scalars read
                            // as strings like http-opts headers.
                            headers.retain(|_, v| {
                                // audit29 M14: empty header value
                                // drops like the mihomo surface.
                                !v.as_str().is_some_and(|s| s.trim().is_empty())
                                    && !v.is_null()
                                    && !v.as_array().is_some_and(|items| {
                                        items.iter().all(|i| {
                                            !matches!(
                                                i,
                                                Value::String(_)
                                                    | Value::Number(_)
                                                    | Value::Bool(_)
                                            )
                                        })
                                    })
                            });
                            for (_, header) in headers.iter_mut() {
                                match header {
                                    Value::Number(n) => *header = Value::String(n.to_string()),
                                    Value::Bool(b) => *header = Value::String(b.to_string()),
                                    Value::Array(items) => {
                                        let parts: Vec<String> = items
                                            .iter()
                                            .filter_map(|item| match item {
                                                Value::String(t) => Some(t.clone()),
                                                Value::Number(n) => Some(n.to_string()),
                                                Value::Bool(b) => Some(b.to_string()),
                                                _ => None,
                                            })
                                            .collect();
                                        *header = Value::String(parts.join(", "));
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            serde_json::from_value::<FluxNodeSettings>(value).context("parse Flux node settings")
        }
        _ => Ok(FluxNodeSettings::default()),
    }
}

/// Every (ip, port, is_udp) the built Flux server will bind,
/// for the pre-restart bind probe: an occupied new channel port
/// must fail the apply before the old listener is stopped, not
/// after. Mirrors build_config's channel/port resolution.
pub(super) fn probe_targets(
    remote: &NodeConfigResponse,
) -> anyhow::Result<Vec<(IpAddr, u16, bool)>> {
    let settings = parse_settings(remote)?;
    let default_listen_ip = effective_listen_ip(remote)
        .parse::<IpAddr>()
        .with_context(|| {
            format!(
                "parse default Flux listen_ip {}",
                effective_listen_ip(remote)
            )
        })?;
    let mut targets = Vec::new();
    if settings.channels.is_empty() {
        ensure!(
            remote.server_port > 0,
            "Flux node requires server_port when channels list is empty"
        );
        targets.push((default_listen_ip, remote.server_port, false));
        return Ok(targets);
    }
    for ch in settings.channels.iter().filter(|ch| ch.enabled) {
        let listen_ip = if ch.listen_ip.trim().is_empty() {
            default_listen_ip
        } else {
            ch.listen_ip
                .trim()
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .with_context(|| format!("parse Flux channel listen_ip {}", ch.listen_ip))?
        };
        let listen_spec = {
            let explicit = ch.listen_ports.to_spec_string();
            if !explicit.is_empty() && explicit != "0" {
                explicit
            } else {
                ch.connect_ports.to_spec_string()
            }
        };
        let ports = if listen_spec.is_empty() || listen_spec == "0" {
            ensure!(
                remote.server_port > 0,
                "Flux channel requires listen_ports, connect_ports, or server_port"
            );
            vec![remote.server_port]
        } else {
            ::aerion::parse_port_spec(&listen_spec, ::aerion::MAX_FLUX_EXPANDED_PORTS)
                .with_context(|| format!("parse Flux channel ports {listen_spec}"))?
        };
        let (transport, _) = ::aerion::flux::parse_transport_and_mode(ch.transport.as_deref())
            .context("parse Flux channel transport")?;
        let is_udp = matches!(transport, ::aerion::FluxTransportKind::Udp);
        for port in ports {
            let target = (listen_ip, port, is_udp);
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
    }
    Ok(targets)
}

pub(super) async fn build_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    let (key, extra_users) = split_primary(credentials_for_server(ProtocolKind::Flux, users)?)?;
    let settings = parse_settings(remote)?;

    let options = ::aerion::FluxOptions {
        ip_strategy: settings.ip_strategy.unwrap_or_default(),
        standby_channels: settings
            .standby_channels
            .unwrap_or(::aerion::flux::DEFAULT_STANDBY_CHANNELS),
        channel_max_mbps: settings
            .channel_max_mbps
            .unwrap_or(::aerion::flux::DEFAULT_CHANNEL_MAX_MBPS),
        rotation_interval_sec: settings
            .rotation_interval_sec
            .unwrap_or(::aerion::flux::DEFAULT_ROTATION_INTERVAL_SEC),
        rotation_bytes_mb: settings
            .rotation_bytes_mb
            .unwrap_or(::aerion::flux::DEFAULT_ROTATION_BYTES_MB),
    };
    options.validate()?;
    // FluxOptions are client-side scheduling knobs with no
    // server-config field in Aerion; warn instead of silently
    // dropping a non-default operator setting.
    if (settings.ip_strategy.is_some()
        || settings.standby_channels.is_some()
        || settings.channel_max_mbps.is_some()
        || settings.rotation_interval_sec.is_some()
        || settings.rotation_bytes_mb.is_some())
        && flux_warn_once("client-options", "")
    {
        tracing::warn!(
            "Flux ip_strategy/standby/channel_max/rotation options are client-side and not applied by the server"
        );
    }
    ensure!(
        settings.channels.len() <= 256,
        "Flux node has too many channels ({})",
        settings.channels.len()
    );

    let raw_channels = if settings.channels.is_empty() {
        ensure!(
            remote.server_port > 0,
            "Flux node requires server_port when channels list is empty"
        );
        vec![FluxChannelInput {
            id: "default-tcp".to_string(),
            transport: Some("tcp".to_string()),
            security: Some(::aerion::FluxSecurityMode::Tls),
            ..Default::default()
        }]
    } else {
        let enabled = settings
            .channels
            .iter()
            .filter(|ch| ch.enabled)
            .cloned()
            .collect::<Vec<_>>();
        ensure!(!enabled.is_empty(), "Flux node has no enabled channels");
        enabled
    };

    let default_listen_ip = effective_listen_ip(remote)
        .parse::<IpAddr>()
        .with_context(|| {
            format!(
                "parse default Flux listen_ip {}",
                effective_listen_ip(remote)
            )
        })?;

    // Inherited TLS is per-SNI: channels with different SNI /
    // connect hosts must not share the first channel's cert.
    let mut inherited_tls: HashMap<String, (EffectiveTlsConfig, AerionTlsIdentity)> =
        HashMap::new();
    let mut seen_channel_ids = std::collections::HashSet::new();
    let mut seen_bindings: HashMap<(IpAddr, u16, bool), ListenerSignature> = HashMap::new();
    let mut listeners: Vec<(ListenerSignature, ::aerion::FluxChannelServerConfig)> = Vec::new();
    let mut distinct_ports = 0usize;

    for (idx, ch) in raw_channels.iter().enumerate() {
        let id = if ch.id.trim().is_empty() {
            format!("ch-{}", idx + 1)
        } else {
            ch.id.trim().to_string()
        };
        ensure!(
            seen_channel_ids.insert(id.clone()),
            "Flux channel id {id:?} is duplicated"
        );
        // role/weight/ip_version are client-side channel
        // scheduling knobs: FluxChannelServerConfig has no field
        // for them, so the server cannot apply them. Warn by name
        // when the operator set a non-default value instead of
        // silently dropping it (the panel channel object is shared
        // with client subscriptions, so this is not an error).
        if (ch
            .role
            .is_some_and(|role| role != ::aerion::FluxChannelRole::Primary)
            || ch.weight != 100
            || !ch.ip_version.trim().is_empty()
            || ch.alpn.is_some()
            || ch.public_key.is_some()
            || ch.fingerprint.is_some()
            || ch.insecure.is_some()
            || ch.resolved_v4.is_some()
            || ch.resolved_v6.is_some()
            || ch.tls_binding.is_some())
            && flux_warn_once("role-weight", &id)
        {
            tracing::warn!(
                channel = ?id.chars().take(64).collect::<String>(),
                role = ?ch.role,
                weight = ch.weight,
                ip_version = ?ch.ip_version.chars().take(32).collect::<String>(),
                "Flux channel role/weight/ip_version/alpn/public_key/fingerprint/insecure/resolved/tls_binding are client-side settings and are not applied by the server"
            );
        }
        ensure!(
            !ch.http_path
                .as_deref()
                .is_some_and(|p| p.contains(['\r', '\n']))
                && !ch
                    .http_host
                    .as_deref()
                    .is_some_and(|h| h.contains(['\r', '\n']))
                && ch
                    .http_headers
                    .iter()
                    .all(|(k, v)| !k.contains(['\r', '\n', ':']) && !v.contains(['\r', '\n'])),
            "Flux channel {id} http host/path/headers contain CR/LF"
        );
        ensure!(
            (1..=100).contains(&ch.weight),
            "Flux channel {id} weight must be within 1..=100"
        );
        if !ch.ip_version.trim().is_empty() {
            let _ = ::aerion::flux::normalize_ip_version(&ch.ip_version)?;
        }

        let listen_ip = if ch.listen_ip.trim().is_empty() {
            default_listen_ip
        } else {
            ch.listen_ip
                .trim()
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .with_context(|| format!("parse Flux channel {id} listen_ip {}", ch.listen_ip))?
        };

        let listen_spec = {
            let explicit = ch.listen_ports.to_spec_string();
            if !explicit.is_empty() && explicit != "0" {
                explicit
            } else {
                ch.connect_ports.to_spec_string()
            }
        };
        let ports = if listen_spec.is_empty() || listen_spec == "0" {
            ensure!(
                remote.server_port > 0,
                "Flux channel {id} requires listen_ports, connect_ports, or server_port"
            );
            vec![remote.server_port]
        } else {
            ::aerion::parse_port_spec(&listen_spec, ::aerion::MAX_FLUX_EXPANDED_PORTS)
                .with_context(|| format!("parse Flux channel {id} ports {listen_spec}"))?
        };

        let (transport, inferred_mode) =
            ::aerion::flux::parse_transport_and_mode(ch.transport.as_deref())
                .with_context(|| format!("parse Flux channel {id} transport"))?;
        let http_mode = ch.http_mode.or(inferred_mode).unwrap_or_default();
        let http_host = ch
            .http_host
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string);
        let http_path = normalize_http_path(ch.http_path.as_deref());
        let security = ch.security.unwrap_or_else(|| {
            // cert_mode=origin_plain carries a private_key for the
            // credential mask (security stays tls, tls_binding
            // off); its presence must not flip the channel to Obfs.
            if ch.cert_mode == Some(::aerion::FluxCertMode::OriginPlain) {
                ::aerion::FluxSecurityMode::Tls
            } else if first_non_empty([ch.private_key.as_deref()]).is_some() {
                ::aerion::FluxSecurityMode::Obfs
            } else {
                ::aerion::FluxSecurityMode::Tls
            }
        });
        let is_udp = matches!(transport, ::aerion::FluxTransportKind::Udp);

        let mut candidate = ::aerion::FluxChannelServerConfig {
            id: id.clone(),
            listen_ip,
            ports: Vec::new(),
            transport,
            http_mode,
            http_host: http_host.clone(),
            http_path: http_path.clone(),
            http_headers: ch.http_headers.clone(),
            security,
            cert_mode: ch.cert_mode.unwrap_or(::aerion::FluxCertMode::Inherit),
            tls_material: None,
            private_key: None,
        };

        // audit17 L17: fields for another cert_mode/security
        // must not silently do nothing.
        if candidate.cert_mode != ::aerion::FluxCertMode::File
            && (first_non_empty([ch.cert_path.as_deref()]).is_some()
                || first_non_empty([ch.key_path.as_deref()]).is_some())
            && flux_warn_once("cert-path", &id)
        {
            tracing::warn!(channel = ?id.chars().take(64).collect::<String>(), "Flux channel cert_path/key_path set but cert_mode is not file; ignoring");
        }
        if security == ::aerion::FluxSecurityMode::Tls
            && candidate.cert_mode != ::aerion::FluxCertMode::OriginPlain
            && first_non_empty([ch.private_key.as_deref()]).is_some()
            && flux_warn_once("private-key", &id)
        {
            tracing::warn!(channel = ?id.chars().take(64).collect::<String>(), "Flux channel private_key set but security=tls and cert_mode is not origin_plain; ignoring");
        }
        if candidate.cert_mode != ::aerion::FluxCertMode::Inherit
            && (first_non_empty([ch.sni.as_deref()]).is_some()
                || !ch.connect_host.trim().is_empty())
            && flux_warn_once("sni", &id)
        {
            tracing::warn!(channel = ?id.chars().take(64).collect::<String>(), "Flux channel sni/connect_host set but cert_mode is not inherit; ignoring");
        }

        let alpn = if is_udp {
            vec![b"h3".to_vec()]
        } else {
            candidate.to_vless_transport().alpn_protocols()
        };

        match security {
            ::aerion::FluxSecurityMode::Tls => match candidate.cert_mode {
                ::aerion::FluxCertMode::OriginPlain => {
                    ensure!(
                        !is_udp,
                        "Flux UDP channel {id} cannot use cert_mode origin_plain"
                    );
                    // The origin leg is plaintext with no TLS
                    // exporter to mask the credential, so Aerion
                    // requires the server X25519 private_key here
                    // (clients pin the matching public_key). Pass
                    // the operator's key through and validate it
                    // now, with the channel named, instead of
                    // failing later inside server_config.validate.
                    let private_key =
                        first_non_empty([ch.private_key.as_deref()]).with_context(|| {
                            format!("Flux channel {id} cert_mode=origin_plain requires private_key")
                        })?;
                    let _ = ::aerion::flux::parse_flux_x25519_key(private_key)
                        .with_context(|| format!("Flux channel {id} private_key"))?;
                    candidate.private_key = Some(private_key.to_string());
                }
                ::aerion::FluxCertMode::File => {
                    let cert_path = ch
                        .cert_path
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .with_context(|| {
                            format!("Flux channel {id} cert_mode=file requires cert_path")
                        })?;
                    let key_path = ch
                        .key_path
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .with_context(|| {
                            format!("Flux channel {id} cert_mode=file requires key_path")
                        })?;
                    let material = ::aerion::tls::ServerTlsMaterial {
                        cert_path: Some(PathBuf::from(cert_path)),
                        key_path: Some(PathBuf::from(key_path)),
                        certificates: Vec::new(),
                        key: None,
                        label: format!("Flux/{id}"),
                        alpn_protocols: alpn.clone(),
                        early_data: false,
                        ech: None,
                    };
                    material.ensure_supported()?;
                    candidate.tls_material = Some(material);
                }
                ::aerion::FluxCertMode::Inherit => {
                    let sni_key = first_non_empty([
                        ch.sni.as_deref(),
                        Some(ch.connect_host.as_str()),
                        Some(remote.server_name.as_str()),
                        Some(remote.host.as_str()),
                    ])
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                    if !inherited_tls.contains_key(&sni_key) {
                        let mut tls_remote = remote.clone();
                        if !sni_key.is_empty() {
                            tls_remote.server_name = sni_key.clone();
                        }
                        let eff = EffectiveTlsConfig::from_remote(&tls_remote)?;
                        let ident = aerion_tls_identity(&eff, "Flux").await?;
                        inherited_tls.insert(sni_key.clone(), (eff, ident));
                    }
                    let (eff, ident) = inherited_tls
                        .get(&sni_key)
                        .expect("inherited TLS initialized");
                    let ech = if is_udp {
                        None
                    } else {
                        aerion_ech_keys(eff, false)?
                    };
                    let material = ::aerion::tls::ServerTlsMaterial {
                        cert_path: (!ident.cert_path.as_os_str().is_empty())
                            .then(|| ident.cert_path.clone()),
                        key_path: (!ident.key_path.as_os_str().is_empty())
                            .then(|| ident.key_path.clone()),
                        certificates: ident.certificates.clone(),
                        key: ident.key.clone(),
                        label: format!("Flux/{id}"),
                        alpn_protocols: alpn.clone(),
                        early_data: false,
                        ech,
                    };
                    material.ensure_supported()?;
                    candidate.tls_material = Some(material);
                }
            },
            ::aerion::FluxSecurityMode::Obfs => {
                let private_key =
                    first_non_empty([ch.private_key.as_deref()]).with_context(|| {
                        format!("Flux channel {id} security=obfs requires private_key")
                    })?;
                let _ = ::aerion::flux::parse_flux_x25519_key(private_key)
                    .with_context(|| format!("Flux channel {id} private_key"))?;
                candidate.private_key = Some(private_key.to_string());
            }
        }

        let sig = ListenerSignature {
            transport: candidate.transport,
            http_mode: candidate.http_mode,
            http_host: candidate.http_host.clone(),
            http_path: candidate.http_path.clone(),
            http_headers: candidate.http_headers.clone(),
            security: candidate.security,
            cert_mode: candidate.cert_mode,
            tls_fingerprint: candidate.tls_material.as_ref().map(|m| {
                (
                    m.cert_path.clone(),
                    m.key_path.clone(),
                    m.certificates.clone(),
                    m.key.clone(),
                    m.alpn_protocols.clone(),
                )
            }),
            private_key: candidate.private_key.clone(),
        };

        let mut new_ports_for_listener = Vec::new();
        for port in ports {
            for (other_ip, other_port, other_udp) in seen_bindings.keys() {
                if *other_port == port
                    && *other_udp == is_udp
                    && *other_ip != listen_ip
                    && (listen_ip.is_unspecified() || other_ip.is_unspecified())
                {
                    bail!(
                        "overlapping Flux listener bind on port {port}/{} between {other_ip} and {listen_ip}",
                        if is_udp { "udp" } else { "tcp" }
                    );
                }
            }
            let key_tuple = (listen_ip, port, is_udp);
            if let Some(existing_sig) = seen_bindings.get(&key_tuple) {
                ensure!(
                    existing_sig == &sig,
                    "conflicting Flux listener configuration on {}:{}/{}",
                    listen_ip,
                    port,
                    if is_udp { "udp" } else { "tcp" }
                );
                continue;
            }
            distinct_ports += 1;
            ensure!(
                distinct_ports <= ::aerion::MAX_FLUX_EXPANDED_PORTS,
                "Flux server expanded ports exceed limit of {}",
                ::aerion::MAX_FLUX_EXPANDED_PORTS
            );
            seen_bindings.insert(key_tuple, sig.clone());
            new_ports_for_listener.push(port);
        }

        if new_ports_for_listener.is_empty() {
            continue;
        }
        if let Some((_, existing_listener)) = listeners
            .iter_mut()
            .find(|(s, l)| l.listen_ip == listen_ip && *s == sig)
        {
            for port in new_ports_for_listener {
                if !existing_listener.ports.contains(&port) {
                    existing_listener.ports.push(port);
                }
            }
        } else {
            candidate.ports = new_ports_for_listener;
            listeners.push((sig, candidate));
        }
    }

    let udp_enabled = settings.udp.unwrap_or_else(|| {
        !matches!(
            remote.udp_relay_mode.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no" | "none" | "disabled"
        )
    });

    let server_config = ::aerion::FluxServerConfig {
        allow_private_destinations: allow_private,
        key,
        users: extra_users,
        udp: udp_enabled,
        listeners: listeners.into_iter().map(|(_, l)| l).collect(),
    };
    server_config.validate()?;
    Ok(BuiltServerConfig::Flux(server_config))
}

fn normalize_http_path(path: Option<&str>) -> String {
    match path.map(str::trim).filter(|p| !p.is_empty()) {
        None => "/".to_string(),
        Some(p) if p.starts_with('/') => p.to_string(),
        Some(p) => format!("/{p}"),
    }
}

fn first_non_empty<'a>(values: impl IntoIterator<Item = Option<&'a str>>) -> Option<&'a str> {
    values
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|v| !v.is_empty())
}

fn default_true() -> bool {
    true
}

fn default_weight() -> u8 {
    100
}

fn deserialize_bool_true<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => Ok(true),
        Some(val) => crate::panel::value_to_bool(&val)
            .ok_or_else(|| serde::de::Error::custom(format!("expected bool, got {val}"))),
    }
}
