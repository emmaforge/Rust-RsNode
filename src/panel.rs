use anyhow::{Context, bail};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::config::{BindingMode, PanelConfig};

mod cert;
mod recovery;

pub use cert::CertConfig;

const DEFAULT_PANEL_TIMEOUT_SECONDS: u64 = 15;

/// Read an HTTP response body with a hard byte cap (Content-Length
/// pre-check plus streaming enforcement), so a fast hostile/broken
/// endpoint cannot allocate unbounded memory inside the timeout.
pub(crate) async fn read_body_capped(
    mut response: reqwest::Response,
    limit: usize,
) -> anyhow::Result<Vec<u8>> {
    if let Some(len) = response.content_length()
        && len > limit as u64
    {
        bail!("response body {len} bytes exceeds {limit} byte cap");
    }
    // Reserve once from Content-Length so growth does not
    // transiently double the allocation near the cap.
    let mut body = Vec::with_capacity(
        response
            .content_length()
            .map(|len| (len as usize).min(limit))
            .unwrap_or(0),
    );
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > limit {
            bail!("response body exceeds {limit} byte cap");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub(crate) async fn read_text_capped(
    response: reqwest::Response,
    limit: usize,
) -> anyhow::Result<String> {
    let body = read_body_capped(response, limit).await?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// audit19 L08: duplicate-key warn shared by REST, WS frames
/// and embedded JSON strings. Warn-once per (source, key) so a
/// panel that double-writes forever does not spam every poll, and
/// the key is truncated + Debug-escaped: a raw panel string
/// must never land in the log unescaped or unbounded.
pub(crate) fn warn_duplicate_json_key(text: &str, source: &'static str) {
    let Some(key) = crate::routing::find_duplicate_json_key(text) else {
        return;
    };
    static WARNED: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<(&'static str, String)>>,
    > = std::sync::OnceLock::new();
    let warned = WARNED.get_or_init(|| std::sync::Mutex::new(Default::default()));
    // audit22 L07: the scanner already returns a bounded
    // identity (prefix+len+hash for long keys); truncating it
    // to 64 chars cut the len/hash suffix and made distinct
    // long keys suppress each other. Set key is the identity,
    // log display is truncated.
    let bounded: String = key.chars().take(64).collect();
    {
        let mut warned = warned.lock().unwrap_or_else(|e| e.into_inner());
        if warned.len() >= 256 || !warned.insert((source, key.clone())) {
            return;
        }
    }
    tracing::warn!(
        source,
        key = ?bounded,
        identity = ?key,
        "duplicate JSON key; last value wins"
    );
}

pub(crate) async fn read_json_capped<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    limit: usize,
) -> anyhow::Result<T> {
    let body = read_body_capped(response, limit).await?;
    // audit18 L22: duplicate keys in a panel response keep
    // last-wins (refusing would freeze sync) but are no
    // longer silent.
    if let Ok(text) = std::str::from_utf8(&body) {
        warn_duplicate_json_key(text, "panel response");
    }
    let value: Value = serde_json::from_slice(&body)?;
    Ok(decode_panel_value(value)?)
}

/// Decode a panel JSON payload after alias deduplication (see
/// [`dedupe_panel_aliases`]). Every panel-shaped decode path
/// (REST fetch and websocket sync) goes through
/// here so a panel that double-writes canonical + alias keys
/// during a format migration cannot freeze synchronization
/// with a serde duplicate-field error.
pub(crate) fn decode_panel_value<T: serde::de::DeserializeOwned>(
    mut value: Value,
) -> Result<T, serde_json::Error> {
    dedupe_panel_aliases(&mut value);
    serde_json::from_value(value)
}

/// Decode a standalone tls/reality/cert object written
/// directly (not nested in a node shape): apply that shape's
/// alias groups to the object itself (audit15 L-17).
pub(crate) fn decode_panel_object<T: serde::de::DeserializeOwned>(
    mut value: Value,
    kind: &str,
) -> Result<T, serde_json::Error> {
    if let Value::Object(object) = &mut value {
        match kind {
            "tls" => {
                apply_alias_groups(object, TLS_ALIAS_GROUPS);
                if let Some(Value::Object(ech)) = object.get_mut("ech") {
                    apply_alias_groups(ech, ECH_ALIAS_GROUPS);
                }
            }
            "cert" => apply_alias_groups(object, CERT_ALIAS_GROUPS),
            _ => {}
        }
    }
    serde_json::from_value(value)
}

/// Warn once per (scope, field) about unknown panel fields
/// captured in an `extra` map (audit14 M-G/L-17): new panel
/// fields must be visible in logs, but not re-warned on every
/// poll/sync. Placeholder values (null/empty) stay silent;
/// false/0 are data and warn.
pub fn warn_unknown_panel_fields(scope: &'static str, extra: &serde_json::Map<String, Value>) {
    use std::collections::HashSet;
    use std::sync::Mutex;
    static WARNED: Mutex<Option<HashSet<(&'static str, String)>>> = Mutex::new(None);
    for (field, value) in extra {
        // audit16 L03: recursive placeholder ([null],
        // {"a":null} carry no data); false/0 are data.
        fn has_data(value: &Value) -> bool {
            match value {
                Value::Null => false,
                Value::String(text) => !text.trim().is_empty(),
                Value::Array(items) => items.iter().any(has_data),
                Value::Object(object) => object.values().any(has_data),
                _ => true,
            }
        }
        let placeholder = !has_data(value);
        if placeholder {
            continue;
        }
        // audit20 L08: bounded field identity (prefix+len+hash).
        let field_id = if field.len() > 128 {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            field.hash(&mut hasher);
            format!(
                "{}…(len {}, hash {:016x})",
                field.chars().take(64).collect::<String>(),
                field.len(),
                hasher.finish()
            )
        } else {
            field.clone()
        };
        let field = &field_id;
        // audit21 L07: decide under the lock, warn after
        // dropping it (a slow log sink must not stall syncs).
        let action = {
            let mut warned = WARNED.lock().unwrap_or_else(|e| e.into_inner());
            let set = warned.get_or_insert_with(HashSet::new);
            // audit22 L07: reserve one slot for the cap
            // sentinel so the set never exceeds 1024.
            if set.len() >= 1023 && !set.contains(&(scope, field.clone())) {
                if set.insert(("__cap__", "__cap__".to_string())) {
                    1
                } else {
                    0
                }
            } else if set.insert((scope, field.clone())) {
                2
            } else {
                0
            }
        };
        match action {
            1 => tracing::warn!(
                "unknown panel field warn dedupe cap reached; further distinct fields suppressed"
            ),
            2 => tracing::warn!(
                scope,
                field,
                "ignoring unknown panel field (node may need an upgrade to honour it)"
            ),
            _ => {}
        }
    }
}

/// Canonical field name -> alias spellings accepted by the
/// panel-shaped structs in this module and `panel::cert`.
/// When several spellings of one field appear in the same
/// object, the canonical spelling wins, then aliases in listed
/// order; the rest are dropped before serde sees them.
///
/// Deduplication is shape-aware, not a blind recursive rename:
/// several alias spellings are canonical field names in other
/// shapes (`key` is the ECH inline key but a `key_pem` alias in
/// cert_config; `private_key` is canonical in reality settings
/// but a `key_pem` alias in cert_config; `mode`/`security`
/// live inside the free-form `tls` value). Groups are therefore
/// only applied to objects recognized as the corresponding
/// panel shape, at that object's top level.
const NODE_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    ("listen_ip", &["listenIp"]),
    ("server_port", &["serverPort"]),
    ("network_settings", &["networkSettings"]),
    ("server_name", &["serverName"]),
    ("tls_settings", &["tlsSettings"]),
    ("reality_settings", &["realitySettings"]),
    ("cipher", &["security"]),
    ("plugin_opts", &["pluginOpts"]),
    ("server_key", &["serverKey"]),
    ("up_mbps", &["upMbps"]),
    ("down_mbps", &["downMbps"]),
    ("is_obfs", &["isObfs"]),
    ("obfs_password", &["obfs-password"]),
    ("congestion_control", &["congestionControl"]),
    ("auth_timeout", &["authTimeout"]),
    ("zero_rtt_handshake", &["zeroRttHandshake"]),
    ("traffic_pattern", &["trafficPattern"]),
    ("nonce_pattern", &["noncePattern"]),
    ("alpn", &["alpnProtocols", "alpn_protocols"]),
    ("packet_encoding", &["packetEncoding"]),
    ("global_padding", &["globalPadding"]),
    ("authenticated_length", &["authenticatedLength"]),
    ("fallback_for_alpn", &["fallbackForAlpn"]),
    ("ignore_client_bandwidth", &["ignoreClientBandwidth"]),
    ("udp_relay_mode", &["udpRelayMode"]),
    ("udp_over_stream", &["udpOverStream"]),
    ("padding_scheme", &["paddingScheme"]),
    ("custom_outbounds", &["customOutbounds"]),
    ("custom_routes", &["customRoutes"]),
    ("cert_config", &["certConfig"]),
    ("auto_tls", &["autoTls"]),
    ("base_config", &["baseConfig"]),
    // audit14 L-18: finalmask/finalMask double-write froze
    // sync with a serde duplicate-field error.
    ("finalmask", &["finalMask"]),
];

const TLS_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    ("server_name", &["serverName"]),
    ("server_names", &["serverNames"]),
    ("allow_insecure", &["allowInsecure"]),
    ("alpn", &["alpnProtocols", "alpn_protocols"]),
    ("server_port", &["serverPort"]),
    ("public_key", &["publicKey"]),
    ("private_key", &["privateKey"]),
    ("short_id", &["shortId", "shortid"]),
    ("short_ids", &["shortIds", "shortids"]),
    ("max_time_diff", &["maxTimeDiff"]),
    ("max_time_difference", &["maxTimeDifference"]),
    ("max_time_diff_secs", &["maxTimeDiffSecs"]),
    (
        "min_client_version",
        &["minClientVer", "min_client_ver", "minClientVersion"],
    ),
    (
        "max_client_version",
        &["maxClientVer", "max_client_ver", "maxClientVersion"],
    ),
];

const ECH_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    ("query_server_name", &["queryServerName"]),
    ("key_path", &["keyPath"]),
    ("config_path", &["configPath"]),
];

const ROUTE_ALIAS_GROUPS: &[(&str, &[&str])] = &[("action_value", &["actionValue"])];

const BASE_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    ("push_interval", &["pushInterval"]),
    ("pull_interval", &["pullInterval"]),
];

const USER_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    ("alter_id", &["alterId"]),
    ("speed_limit", &["speedLimit"]),
    ("device_limit", &["deviceLimit"]),
    (
        "connection_limit",
        &[
            "connectionLimit",
            "sessionLimit",
            "session_limit",
            "maxOnlineSessions",
            "max_online_sessions",
        ],
    ),
    ("near_quota", &["nearQuota"]),
    (
        "remaining_bytes",
        &[
            "remainingBytes",
            "quota_remaining",
            "quotaRemaining",
            "remaining",
        ],
    ),
    (
        "quota_bytes",
        &[
            "totalBytes",
            "quota_total",
            "quotaTotal",
            "transfer_enable",
            "transferEnable",
        ],
    ),
    ("remaining_ratio", &["remainingRatio"]),
    ("remaining_percent", &["remainingPercent"]),
];

const CERT_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    ("cert_mode", &["mode", "certMode"]),
    (
        "cert_path",
        &[
            "certificate_path",
            "certificatePath",
            "fullchain_path",
            "fullchainPath",
            "fullchain",
            "cert_file",
            "certFile",
        ],
    ),
    (
        "key_path",
        &[
            "private_key_path",
            "privateKeyPath",
            "privkey_path",
            "privkeyPath",
            "privkey",
            "key_file",
            "keyFile",
            "keyPath",
        ],
    ),
    (
        "cert_pem",
        &[
            "cert",
            "certificate",
            "cert_content",
            "certContent",
            "certificate_pem",
            "certificatePem",
        ],
    ),
    (
        "key_pem",
        &[
            "key",
            "private_key",
            "key_content",
            "keyContent",
            "private_key_pem",
            "privateKeyPem",
        ],
    ),
    (
        "directory_url",
        &[
            "directory",
            "acme_directory_url",
            "directoryUrl",
            "acmeDirectoryUrl",
        ],
    ),
    (
        "challenge_listen",
        &[
            "http01_listen",
            "http01Listen",
            "acme_challenge_listen",
            "acmeChallengeListen",
        ],
    ),
    ("renew_before_days", &["renewBeforeDays"]),
    (
        "account_key_path",
        &[
            "acme_account_key_path",
            "acmeAccountKeyPath",
            "accountKeyPath",
        ],
    ),
    ("http_port", &["httpPort"]),
];

const FLUX_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    ("ip_strategy", &["ipStrategy"]),
    ("standby_channels", &["standbyChannels"]),
    ("channel_max_mbps", &["channelMaxMbps", "channel-max-mbps"]),
    ("rotation_interval_sec", &["rotationIntervalSec"]),
    ("rotation_bytes_mb", &["rotationBytesMb"]),
];

const FLUX_CHANNEL_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    ("connect_host", &["connectHost", "server", "host"]),
    ("connect_ports", &["connectPorts", "ports", "port"]),
    ("ip_version", &["ipVersion"]),
    ("listen_ip", &["listenIp"]),
    ("listen_ports", &["listenPorts"]),
    ("transport", &["network"]),
    ("http_mode", &["httpMode"]),
    ("http_host", &["httpHost"]),
    ("http_path", &["httpPath", "path"]),
    ("http_headers", &["httpHeaders", "headers"]),
    ("sni", &["server_name", "serverName"]),
    ("cert_mode", &["certMode"]),
    ("cert_path", &["certPath"]),
    ("key_path", &["keyPath"]),
    ("private_key", &["privateKey"]),
];

const SUDOKU_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    ("aead", &["aead-method"]),
    ("table_type", &["table-type", "ascii"]),
    ("padding_min", &["padding-min"]),
    ("padding_max", &["padding-max"]),
    ("enable_pure_downlink", &["enable-pure-downlink"]),
    ("custom_table", &["custom-table"]),
    ("custom_tables", &["custom-tables"]),
    ("multiplex", &["http-mask-multiplex"]),
    ("http_mask", &["http-mask"]),
    ("http_mask_mode", &["http-mask-mode"]),
    ("http_mask_tls", &["http-mask-tls"]),
    ("http_mask_host", &["http-mask-host"]),
    ("path_root", &["path-root"]),
];

fn apply_alias_groups(object: &mut serde_json::Map<String, Value>, groups: &[(&str, &[&str])]) {
    for (canonical, aliases) in groups {
        // A canonical JSON null is absent, not a value: a panel
        // in migration double-writes `speed_limit:null` next to
        // `speedLimit:100`, and treating the null as present
        // deleted the alias truth, reading limits as 0/unlimited
        // (or rejecting the config on a null port). Promote the
        // highest-priority non-null alias over a null/absent
        // canonical; a non-null canonical still wins outright.
        // audit16 L03: canonical placeholder (""/0/false/[]/{}
        // as well as null) must not delete an alias carrying
        // real data during panel migration double-writes.
        fn is_placeholder(value: &Value) -> bool {
            // Top-level scalar/empty placeholders only; a
            // nested {"udp": []} is an intentional clear and
            // stays canonical truth (audit14), while
            // [null]/{"a": null} carry no data at all.
            fn all_null(value: &Value) -> bool {
                // audit22 L06: {"a": ""} is placeholder too;
                // nested false/0 stay intentional data.
                match value {
                    Value::Null => true,
                    Value::String(text) => text.trim().is_empty(),
                    // Empty array is an explicit clear, data.
                    Value::Array(items) => !items.is_empty() && items.iter().all(all_null),
                    Value::Object(object) => object.values().all(all_null),
                    _ => false,
                }
            }
            match value {
                Value::Null => true,
                Value::Bool(flag) => !*flag,
                Value::Number(number) => number.as_f64() == Some(0.0),
                Value::String(text) => text.trim().is_empty(),
                Value::Array(items) => items.is_empty() || all_null(value),
                Value::Object(object) => object.is_empty() || all_null(value),
            }
        }
        // audit17 L01: warn once per field per process, not per
        // user per poll.
        fn warn_once(field: &str, message: &str) {
            static WARNED: std::sync::OnceLock<
                std::sync::Mutex<std::collections::HashSet<String>>,
            > = std::sync::OnceLock::new();
            let warned = WARNED.get_or_init(|| std::sync::Mutex::new(Default::default()));
            // audit22 L05: decide under lock, warn outside it.
            let first = warned
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(format!("{field}:{message}"));
            if first {
                tracing::warn!(field, "{message}");
            }
        }
        let canonical_is_value = object
            .get(*canonical)
            .is_some_and(|value| !is_placeholder(value));
        if canonical_is_value {
            for alias in *aliases {
                if let Some(alias_value) = object.remove(*alias)
                    && !is_placeholder(&alias_value)
                    && object.get(*canonical) != Some(&alias_value)
                {
                    warn_once(
                        canonical,
                        "panel alias value differs from canonical; canonical wins",
                    );
                }
            }
            continue;
        }
        // audit17 L01: double placeholder keeps canonical (its
        // type is the decodable one: speed_limit:0 must not be
        // replaced by speedLimit:""). Only promote a real alias
        // value, or an alias placeholder when canonical is
        // absent/null.
        let promoted = aliases
            .iter()
            .find(|alias| {
                object
                    .get(**alias)
                    .is_some_and(|value| !is_placeholder(value))
            })
            .or_else(|| {
                if object.get(*canonical).is_none_or(Value::is_null) {
                    aliases.iter().find(|alias| object.contains_key(**alias))
                } else {
                    None
                }
            });
        if promoted.is_some() && object.get(*canonical).is_some_and(|value| !value.is_null()) {
            warn_once(
                canonical,
                "panel canonical placeholder overridden by alias value",
            );
        }
        if let Some(alias) = promoted
            && let Some(value) = object.remove(*alias)
        {
            object.insert((*canonical).to_string(), value);
        }
        for alias in *aliases {
            object.remove(*alias);
        }
    }
}

fn is_node_config_shape(object: &serde_json::Map<String, Value>) -> bool {
    object.contains_key("protocol")
        && [
            "server_port",
            "serverPort",
            "listen_ip",
            "listenIp",
            "cert_config",
            "certConfig",
            "tls_settings",
            "tlsSettings",
        ]
        .iter()
        .any(|key| object.contains_key(*key))
}

fn dedupe_panel_aliases(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if is_node_config_shape(object) {
                apply_alias_groups(object, NODE_ALIAS_GROUPS);
                for key in ["tls_settings", "reality_settings"] {
                    if let Some(Value::Object(settings)) = object.get_mut(key) {
                        apply_alias_groups(settings, TLS_ALIAS_GROUPS);
                        if let Some(Value::Object(ech)) = settings.get_mut("ech") {
                            apply_alias_groups(ech, ECH_ALIAS_GROUPS);
                        }
                    }
                }
                if let Some(Value::Object(cert)) = object.get_mut("cert_config") {
                    apply_alias_groups(cert, CERT_ALIAS_GROUPS);
                }
                // audit15 L-17: nested flux/sudoku Value shapes
                // double-writing canonical+alias froze sync.
                if let Some(Value::Object(flux)) = object.get_mut("flux") {
                    apply_alias_groups(flux, FLUX_ALIAS_GROUPS);
                    if let Some(Value::Array(channels)) = flux.get_mut("channels") {
                        for channel in channels {
                            if let Value::Object(channel) = channel {
                                apply_alias_groups(channel, FLUX_CHANNEL_ALIAS_GROUPS);
                            }
                        }
                    }
                }
                if let Some(Value::Object(sudoku)) = object.get_mut("sudoku") {
                    apply_alias_groups(sudoku, SUDOKU_ALIAS_GROUPS);
                }
                if let Some(Value::Object(base)) = object.get_mut("base_config") {
                    apply_alias_groups(base, BASE_ALIAS_GROUPS);
                }
                if let Some(Value::Array(routes)) = object.get_mut("routes") {
                    for route in routes {
                        if let Value::Object(route) = route {
                            apply_alias_groups(route, ROUTE_ALIAS_GROUPS);
                        }
                    }
                }
                return;
            }
            // UsersResponse / websocket sync.users: panel users
            // carry `id`.
            if let Some(Value::Array(users)) = object.get_mut("users") {
                for user in users {
                    if let Value::Object(user) = user {
                        // audit17 L01: id-less users double-write
                        // aliases too.
                        apply_alias_groups(user, USER_ALIAS_GROUPS);
                    }
                }
            }
            for key in ["base_config", "baseConfig", "settings"] {
                if let Some(Value::Object(base)) = object.get_mut(key) {
                    apply_alias_groups(base, BASE_ALIAS_GROUPS);
                }
            }
            // Envelope / sync wrappers: look for recognized
            // shapes one or more levels down, but never rename
            // inside unrecognized objects (free-form
            // tls/network settings, managed config).
            for child in object.values_mut() {
                dedupe_panel_aliases(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                dedupe_panel_aliases(item);
            }
        }
        _ => {}
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchState<T> {
    Modified(T, Option<String>),
    NotModified,
}

#[derive(Clone)]
pub struct MachinePanelClient {
    client: Client,
    base_url: String,
    allow_insecure_panel: bool,
    token: String,
    /// Binding mode: machine discovery vs single node
    /// (node_id + server_token, xbnode dual mode).
    mode: BindingMode,
    machine_id: i64,
    /// Bound node in node mode; `None` in machine mode.
    bound_node_id: Option<i64>,
    node_type: String,
    /// Panel API success/failure counters for metrics `api` field
    /// (xbnode parity). Shared across clones.
    api_success: Arc<AtomicU64>,
    api_failure: Arc<AtomicU64>,
}

#[derive(Clone)]
pub struct NodePanelClient {
    machine: MachinePanelClient,
    node_id: i64,
    /// Serializes traffic reports for this node and retains the
    /// report_id of a definitely-undelivered batch for its retry.
    report_state: Arc<tokio::sync::Mutex<recovery::ReportState>>,
}

/// `Serialize` exists ONLY so `config_fingerprint` can hash every
/// field structurally (see protocols::aerion). The serialized form
/// contains the REALITY private key and inline cert key material:
/// never log it, never send it anywhere. Debug stays hand-written
/// and redacted for the same reason.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct NodeConfigResponse {
    pub protocol: String,
    #[serde(default)]
    pub sudoku: Option<Value>,
    #[serde(default)]
    pub flux: Option<Value>,
    #[serde(
        default,
        alias = "listenIp",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub listen_ip: String,
    #[serde(
        alias = "serverPort",
        deserialize_with = "deserialize_u16_from_number_or_string"
    )]
    pub server_port: u16,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub network: String,
    #[serde(default, alias = "networkSettings")]
    pub network_settings: Option<Value>,
    #[serde(
        default,
        alias = "serverName",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub server_name: String,
    #[serde(default)]
    pub tls: Option<Value>,
    #[serde(
        default,
        alias = "tlsSettings",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub tls_settings: NodeTlsSettings,
    #[serde(
        default,
        alias = "realitySettings",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub reality_settings: NodeRealitySettings,
    #[serde(default)]
    pub multiplex: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub host: String,
    #[serde(
        default,
        alias = "security",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub cipher: String,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub plugin: String,
    #[serde(
        default,
        alias = "pluginOpts",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub plugin_opts: String,
    #[serde(
        default,
        alias = "serverKey",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub server_key: String,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub flow: String,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub decryption: String,
    #[serde(default)]
    pub version: Option<Value>,
    #[serde(default, alias = "upMbps")]
    pub up_mbps: Option<Value>,
    #[serde(default, alias = "downMbps")]
    pub down_mbps: Option<Value>,
    #[serde(default)]
    pub obfs: Option<Value>,
    #[serde(
        default,
        alias = "isObfs",
        deserialize_with = "deserialize_bool_from_any_on_null"
    )]
    pub is_obfs: bool,
    #[serde(
        default,
        alias = "obfs-password",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub obfs_password: String,
    #[serde(
        default,
        alias = "congestionControl",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub congestion_control: String,
    #[serde(
        default,
        alias = "authTimeout",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub auth_timeout: String,
    #[serde(
        default,
        alias = "zeroRttHandshake",
        deserialize_with = "deserialize_bool_from_any_on_null"
    )]
    pub zero_rtt_handshake: bool,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub heartbeat: String,
    #[serde(default)]
    pub transport: Option<Value>,
    #[serde(
        default,
        alias = "trafficPattern",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub traffic_pattern: String,
    #[serde(
        default,
        alias = "noncePattern",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub nonce_pattern: String,
    #[serde(
        default,
        alias = "alpnProtocols",
        alias = "alpn_protocols",
        deserialize_with = "deserialize_string_list_on_null"
    )]
    pub alpn: Vec<String>,
    #[serde(
        default,
        alias = "packetEncoding",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub packet_encoding: String,
    #[serde(
        default,
        alias = "globalPadding",
        deserialize_with = "deserialize_bool_from_any_on_null"
    )]
    pub global_padding: bool,
    #[serde(
        default,
        alias = "authenticatedLength",
        deserialize_with = "deserialize_bool_from_any_on_null"
    )]
    pub authenticated_length: bool,
    #[serde(default)]
    pub fallbacks: Option<Value>,
    #[serde(default)]
    pub fallback: Option<Value>,
    #[serde(default, alias = "fallbackForAlpn")]
    pub fallback_for_alpn: Option<Value>,
    #[serde(
        default,
        alias = "ignoreClientBandwidth",
        deserialize_with = "deserialize_bool_from_any_on_null"
    )]
    pub ignore_client_bandwidth: bool,
    #[serde(default)]
    pub masquerade: Option<Value>,
    #[serde(
        default,
        alias = "udpRelayMode",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub udp_relay_mode: String,
    #[serde(
        default,
        alias = "udpOverStream",
        deserialize_with = "deserialize_bool_from_any_on_null"
    )]
    pub udp_over_stream: bool,
    #[serde(
        default,
        alias = "paddingScheme",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub padding_scheme: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub routes: Vec<RouteConfig>,
    #[serde(
        default,
        alias = "customOutbounds",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub custom_outbounds: Vec<Value>,
    #[serde(
        default,
        alias = "customRoutes",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub custom_routes: Vec<Value>,
    #[serde(default, alias = "certConfig")]
    pub cert_config: Option<CertConfig>,
    /// xbnode deprecated node-level flags: `auto_tls: true` with an
    /// empty cert_mode means ACME HTTP-01 for `domain`.
    #[serde(
        default,
        alias = "autoTls",
        deserialize_with = "deserialize_bool_from_any_on_null"
    )]
    pub auto_tls: bool,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub domain: String,
    #[serde(default, alias = "baseConfig")]
    pub base_config: Option<BaseConfig>,
    /// Xray-style finalmask object the panel forwards from
    /// protocol_settings. Consumed in protocols::aerion
    /// (salamander UDP mask maps to Hy2 obfs; anything else
    /// fails loudly instead of silently dropping the mask
    /// clients will dial with).
    #[serde(default, alias = "finalMask")]
    pub finalmask: Option<Value>,
    /// Unknown top-level panel fields, captured so they warn by
    /// name instead of vanishing in serde. Also feeds the
    /// config fingerprint, so a new panel field changing value
    /// is visible rather than silently ignored forever.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

/// Manual Debug: the derived form would print REALITY private
/// keys and inline cert key material (`cert_config`) into any
/// `{:?}` log line.
impl std::fmt::Debug for NodeConfigResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeConfigResponse")
            .field("protocol", &self.protocol)
            .field("server_port", &self.server_port)
            .field("server_name", &self.server_name)
            .field("credentials", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl NodeConfigResponse {
    pub fn tls_mode(&self) -> i64 {
        self.tls.as_ref().and_then(tls_mode_from_value).unwrap_or(0)
    }

    // Retained for panel-shape tests; runtime parsing is
    // `parse_multiplex` in protocols::aerion, which validates the
    // full object instead of only the enabled flag.
    #[allow(dead_code)]
    pub fn multiplex_enabled(&self) -> bool {
        json_value_enabled(self.multiplex.as_ref())
    }

    pub fn effective_reality_settings(&self) -> NodeRealitySettings {
        if self.tls_mode() != 2 {
            return NodeRealitySettings::default();
        }

        let mut settings = self.tls_settings.reality_settings();
        let reality = &self.reality_settings;

        if let Some(allow_insecure) = reality.allow_insecure {
            settings.allow_insecure = Some(allow_insecure);
        }
        if !reality.server_name.trim().is_empty() {
            settings.server_name = reality.server_name.clone();
        }
        if !reality.server_names.is_empty() {
            settings.server_names = reality.server_names.clone();
        }
        if reality.server_port != 0 {
            settings.server_port = reality.server_port;
        }
        if !reality.public_key.trim().is_empty() {
            settings.public_key = reality.public_key.clone();
        }
        if !reality.private_key.trim().is_empty() {
            settings.private_key = reality.private_key.clone();
        }
        if !reality.short_id.trim().is_empty() {
            settings.short_id = reality.short_id.clone();
        }
        if !reality.short_ids.is_empty() {
            settings.short_ids = reality.short_ids.clone();
        }
        if !reality.dest.trim().is_empty() {
            settings.dest = reality.dest.clone();
        }
        // The explicit reality_settings object wins over the copy
        // the panel clones into tls_settings, field by field.
        for (slot, value) in [
            (&mut settings.max_time_diff, &reality.max_time_diff),
            (
                &mut settings.max_time_difference,
                &reality.max_time_difference,
            ),
            (
                &mut settings.max_time_diff_secs,
                &reality.max_time_diff_secs,
            ),
            (
                &mut settings.min_client_version,
                &reality.min_client_version,
            ),
            (
                &mut settings.max_client_version,
                &reality.max_client_version,
            ),
        ] {
            if value_is_configured(value) {
                *slot = value.clone();
            }
        }

        settings
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct NodeTlsSettings {
    #[serde(
        default,
        alias = "serverName",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub server_name: String,
    #[serde(
        default,
        alias = "serverNames",
        deserialize_with = "deserialize_string_list_on_null"
    )]
    pub server_names: Vec<String>,
    #[serde(
        default,
        alias = "allowInsecure",
        deserialize_with = "deserialize_bool_from_any_on_null"
    )]
    pub allow_insecure: bool,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub ech: NodeEchSettings,
    /// Panel ALPN lives here (`tls_settings.alpn`, xbnode reads
    /// `TLSSettings["alpn"]`), not at the top level; subscriptions
    /// carry it into clients, so QUIC inbounds must accept it.
    #[serde(
        default,
        alias = "alpnProtocols",
        alias = "alpn_protocols",
        deserialize_with = "deserialize_string_list_on_null"
    )]
    pub alpn: Vec<String>,
    #[serde(
        default,
        alias = "serverPort",
        deserialize_with = "deserialize_default_u16_from_number_or_string"
    )]
    pub server_port: u16,
    #[serde(
        default,
        alias = "publicKey",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub public_key: String,
    #[serde(
        default,
        alias = "privateKey",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub private_key: String,
    #[serde(
        default,
        alias = "shortId",
        alias = "shortid",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub short_id: String,
    #[serde(
        default,
        alias = "shortIds",
        alias = "shortids",
        deserialize_with = "deserialize_string_list_on_null"
    )]
    pub short_ids: Vec<String>,

    /// REALITY fallback dest (`host` or `host:port`); the panel
    /// clones the whole `reality_settings` object into
    /// `tls_settings` for tls mode 2, so this arrives here too.
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub dest: String,
    /// Xray `maxTimeDiff` / panel `max_time_diff`: maximum client
    /// clock skew, in **milliseconds** (Xray JSON semantics).
    #[serde(default, alias = "maxTimeDiff")]
    pub max_time_diff: Option<Value>,
    /// sing-box `max_time_difference`: duration string (`"60s"`,
    /// `"1m30s"`) or whole seconds.
    #[serde(default, alias = "maxTimeDifference")]
    pub max_time_difference: Option<Value>,
    /// Explicit-seconds spelling of the same limit.
    #[serde(default, alias = "maxTimeDiffSecs")]
    pub max_time_diff_secs: Option<Value>,
    /// Xray `minClientVer` / panel `min_client_version`, "x.y.z".
    #[serde(
        default,
        alias = "minClientVer",
        alias = "min_client_ver",
        alias = "minClientVersion"
    )]
    pub min_client_version: Option<Value>,
    /// Xray `maxClientVer` / panel `max_client_version`, "x.y.z".
    #[serde(
        default,
        alias = "maxClientVer",
        alias = "max_client_ver",
        alias = "maxClientVersion"
    )]
    pub max_client_version: Option<Value>,
    /// Unknown nested panel fields (audit13 M-G): captured
    /// instead of silently dropped, warned by name at apply
    /// time, and serialized so they feed the config
    /// fingerprint (a panel-side change retriggers apply).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct NodeRealitySettings {
    /// `None` when the panel did not send the field in this
    /// object, so an explicit `false` here can clear a `true`
    /// cloned into `tls_settings` during the merge in
    /// `effective_reality_settings` (a plain bool cannot
    /// distinguish absent from false).
    #[serde(
        default,
        alias = "allowInsecure",
        deserialize_with = "deserialize_option_bool_from_any_on_null"
    )]
    pub allow_insecure: Option<bool>,
    #[serde(
        default,
        alias = "serverName",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub server_name: String,
    #[serde(
        default,
        alias = "serverNames",
        deserialize_with = "deserialize_string_list_on_null"
    )]
    pub server_names: Vec<String>,
    #[serde(
        default,
        alias = "serverPort",
        deserialize_with = "deserialize_default_u16_from_number_or_string"
    )]
    pub server_port: u16,
    #[serde(
        default,
        alias = "publicKey",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub public_key: String,
    #[serde(
        default,
        alias = "privateKey",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub private_key: String,
    #[serde(
        default,
        alias = "shortId",
        alias = "shortid",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub short_id: String,
    #[serde(
        default,
        alias = "shortIds",
        alias = "shortids",
        deserialize_with = "deserialize_string_list_on_null"
    )]
    pub short_ids: Vec<String>,

    /// REALITY fallback dest (`host` or `host:port`); the panel
    /// clones the whole `reality_settings` object into
    /// `tls_settings` for tls mode 2, so this arrives here too.
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub dest: String,
    /// Xray `maxTimeDiff` / panel `max_time_diff`: maximum client
    /// clock skew, in **milliseconds** (Xray JSON semantics).
    #[serde(default, alias = "maxTimeDiff")]
    pub max_time_diff: Option<Value>,
    /// sing-box `max_time_difference`: duration string (`"60s"`,
    /// `"1m30s"`) or whole seconds.
    #[serde(default, alias = "maxTimeDifference")]
    pub max_time_difference: Option<Value>,
    /// Explicit-seconds spelling of the same limit.
    #[serde(default, alias = "maxTimeDiffSecs")]
    pub max_time_diff_secs: Option<Value>,
    /// Xray `minClientVer` / panel `min_client_version`, "x.y.z".
    #[serde(
        default,
        alias = "minClientVer",
        alias = "min_client_ver",
        alias = "minClientVersion"
    )]
    pub min_client_version: Option<Value>,
    /// Xray `maxClientVer` / panel `max_client_version`, "x.y.z".
    #[serde(
        default,
        alias = "maxClientVer",
        alias = "max_client_ver",
        alias = "maxClientVersion"
    )]
    pub max_client_version: Option<Value>,
    /// Unknown nested panel fields (audit13 M-G): captured
    /// instead of silently dropped, warned by name at apply
    /// time, and serialized so they feed the config
    /// fingerprint (a panel-side change retriggers apply).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct NodeEchSettings {
    #[serde(default, deserialize_with = "deserialize_bool_from_any_on_null")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub config: String,
    #[serde(
        default,
        alias = "queryServerName",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub query_server_name: String,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub key: String,
    #[serde(
        default,
        alias = "keyPath",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub key_path: String,
    #[serde(
        default,
        alias = "configPath",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub config_path: String,
    /// Unknown nested panel fields (audit13 M-G): captured
    /// instead of silently dropped, warned by name at apply
    /// time, and serialized so they feed the config
    /// fingerprint (a panel-side change retriggers apply).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

impl std::fmt::Debug for NodeTlsSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeTlsSettings")
            .field("server_name", &self.server_name)
            .field("allow_insecure", &self.allow_insecure)
            .field("private_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for NodeRealitySettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeRealitySettings")
            .field("server_name", &self.server_name)
            .field("allow_insecure", &self.allow_insecure)
            .field("private_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for NodeEchSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeEchSettings")
            .field("enabled", &self.enabled)
            .field("key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl NodeEchSettings {
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }
}

impl NodeTlsSettings {
    pub fn is_configured(&self) -> bool {
        !self.server_name.trim().is_empty() || !self.server_names.is_empty() || self.allow_insecure
    }

    pub fn has_reality_key_material(&self) -> bool {
        self.server_port != 0
            || !self.public_key.trim().is_empty()
            || !self.private_key.trim().is_empty()
            || !self.short_id.trim().is_empty()
            || !self.short_ids.is_empty()
            || !self.dest.trim().is_empty()
            || self.reality_limits_configured()
    }

    fn reality_limits_configured(&self) -> bool {
        value_is_configured(&self.max_time_diff)
            || value_is_configured(&self.max_time_difference)
            || value_is_configured(&self.max_time_diff_secs)
            || value_is_configured(&self.min_client_version)
            || value_is_configured(&self.max_client_version)
    }

    pub fn reality_settings(&self) -> NodeRealitySettings {
        NodeRealitySettings {
            allow_insecure: Some(self.allow_insecure),
            server_name: self.server_name.clone(),
            server_names: self.server_names.clone(),
            server_port: self.server_port,
            public_key: self.public_key.clone(),
            private_key: self.private_key.clone(),
            short_id: self.short_id.clone(),
            short_ids: self.short_ids.clone(),
            dest: self.dest.clone(),
            max_time_diff: self.max_time_diff.clone(),
            max_time_difference: self.max_time_difference.clone(),
            max_time_diff_secs: self.max_time_diff_secs.clone(),
            min_client_version: self.min_client_version.clone(),
            max_client_version: self.max_client_version.clone(),
            extra: Default::default(),
        }
    }
}

impl NodeRealitySettings {
    pub fn is_configured(&self) -> bool {
        self.allow_insecure == Some(true)
            || !self.server_name.trim().is_empty()
            || !self.server_names.is_empty()
            || self.server_port != 0
            || !self.public_key.trim().is_empty()
            || !self.private_key.trim().is_empty()
            || !self.short_id.trim().is_empty()
            || !self.short_ids.is_empty()
            || !self.dest.trim().is_empty()
            || value_is_configured(&self.max_time_diff)
            || value_is_configured(&self.max_time_difference)
            || value_is_configured(&self.max_time_diff_secs)
            || value_is_configured(&self.min_client_version)
            || value_is_configured(&self.max_client_version)
    }
}

/// A panel JSON field counts as configured when it is present and
/// not null / empty-string. Zero is configured (an explicit
/// `max_time_diff: 0` disables the check and must override a
/// nonzero copy in the other settings object).
pub(crate) fn value_is_configured(value: &Option<Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::String(text)) => !text.trim().is_empty(),
        Some(_) => true,
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum RouteMatch {
    String(String),
    Strings(Vec<String>),
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct RouteConfig {
    pub id: i64,
    #[serde(default, rename = "match")]
    pub match_value: Option<RouteMatch>,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub action: String,
    #[serde(
        default,
        alias = "actionValue",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub action_value: String,
    /// Unknown nested panel fields (audit13 M-G): captured
    /// instead of silently dropped, warned by name at apply
    /// time, and serialized so they feed the config
    /// fingerprint (a panel-side change retriggers apply).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct BaseConfig {
    #[serde(default, alias = "pushInterval")]
    pub push_interval: Option<serde_json::Value>,
    #[serde(default, alias = "pullInterval")]
    pub pull_interval: Option<serde_json::Value>,
    /// Unknown nested panel fields (audit13 M-G): captured
    /// instead of silently dropped, warned by name at apply
    /// time, and serialized so they feed the config
    /// fingerprint (a panel-side change retriggers apply).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

/// Upper bound for panel-supplied push/pull intervals. Without
/// it a panel (or a units bug sending milliseconds) can set an
/// interval of years, silently stopping traffic reporting and
/// config sync. One hour is already far beyond any sane push
/// cadence; the runtime enforces the lower bound.
const MAX_PANEL_INTERVAL_SECONDS: u64 = 3600;

impl BaseConfig {
    pub fn push_interval_seconds(&self) -> Option<u64> {
        value_to_u64(self.push_interval.as_ref())
            .map(|seconds| seconds.min(MAX_PANEL_INTERVAL_SECONDS))
    }

    pub fn pull_interval_seconds(&self) -> Option<u64> {
        value_to_u64(self.pull_interval.as_ref())
            .map(|seconds| seconds.min(MAX_PANEL_INTERVAL_SECONDS))
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct MachineNodesResponse {
    // Required, not defaulted: a payload missing `nodes`
    // (renamed/truncated/new shape) must fail the sync and keep
    // the running nodes, never decode as an empty desired set
    // that reconcile would apply by removing every node. A
    // legitimately empty machine sends explicit `"nodes": []`.
    pub nodes: Vec<MachineNodeSummary>,
    #[serde(default, alias = "baseConfig")]
    pub base_config: Option<BaseConfig>,
    /// Unknown fields (audit14 M-G): warn, never silently drop.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct MachineNodeSummary {
    pub id: i64,
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub name: String,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct UsersResponse {
    pub users: Vec<PanelUser>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}
impl std::fmt::Debug for UsersResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("UsersResponse").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq, Default)]
pub struct PanelUser {
    pub id: i64,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub uuid: String,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub password: String,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub email: String,
    #[serde(
        default,
        alias = "alterId",
        deserialize_with = "deserialize_i64_flexible_on_null"
    )]
    pub alter_id: i64,
    #[serde(
        default,
        alias = "speedLimit",
        deserialize_with = "deserialize_limit_i64_on_null"
    )]
    pub speed_limit: i64,
    #[serde(
        default,
        alias = "deviceLimit",
        deserialize_with = "deserialize_limit_i64_on_null"
    )]
    pub device_limit: i64,
    /// Connection/session limit. The rust-xboard panel user payload
    /// currently carries only `speed_limit`/`device_limit` (verified
    /// in `NodeAvailableUser`), so this stays 0 in production; it is
    /// parsed and wired to Aerion `max_online_sessions` so a panel
    /// that starts sending it takes effect without a node upgrade.
    #[serde(
        default,
        alias = "connectionLimit",
        alias = "connection_limit",
        alias = "sessionLimit",
        alias = "session_limit",
        alias = "maxOnlineSessions",
        alias = "max_online_sessions",
        deserialize_with = "deserialize_limit_i64_on_null"
    )]
    pub connection_limit: i64,
    /// Near-quota hint for adaptive traffic reporting. Raw values,
    /// parsed defensively by [`PanelUser::is_near_quota`]: a
    /// malformed hint must never fail the whole user sync (that
    /// would also block quota cutoff), it just reads as "not near
    /// quota" and reporting stays at the normal push interval.
    /// Old panels send none of these fields.
    #[serde(default, alias = "nearQuota")]
    pub near_quota: Option<Value>,
    #[serde(
        default,
        alias = "remainingBytes",
        alias = "quota_remaining",
        alias = "quotaRemaining",
        alias = "remaining"
    )]
    pub remaining_bytes: Option<Value>,
    #[serde(
        default,
        alias = "totalBytes",
        alias = "quota_total",
        alias = "quotaTotal",
        alias = "transfer_enable",
        alias = "transferEnable"
    )]
    pub quota_bytes: Option<Value>,
    #[serde(default, alias = "remainingRatio")]
    pub remaining_ratio: Option<Value>,
    #[serde(default, alias = "remainingPercent")]
    pub remaining_percent: Option<Value>,
    /// Unknown user fields (audit14 M-G): captured, warned by
    /// name, and included in the users fingerprint so a new
    /// panel limit field triggers re-apply instead of being
    /// silently ignored forever.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

/// Manual Debug: uuid/password are credentials.
impl std::fmt::Debug for PanelUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PanelUser")
            .field("id", &self.id)
            .field("credentials", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl PanelUser {
    /// Whether the panel hint marks this user near quota (<5%
    /// remaining). Any unparseable/absent hint is `false`.
    /// Precedence: explicit `near_quota` bool, then
    /// remaining/quota bytes, then ratio/percent. An explicit
    /// `near_quota: false` wins over stale byte fields.
    pub fn is_near_quota(&self) -> bool {
        if let Some(value) = &self.near_quota
            && let Some(flag) = strict_bool(value)
        {
            return flag;
        }
        if let (Some(remaining), Some(total)) = (
            self.remaining_bytes.as_ref().and_then(strict_i128),
            self.quota_bytes.as_ref().and_then(strict_i128),
        ) && total > 0
        {
            // remaining/total < 5%; remaining <= 0 (exhausted/
            // over quota) is near by definition. checked_mul:
            // remaining can be i128::MAX from a string hint, and
            // an overflowing product means remaining is far
            // above 5% of any representable total.
            return remaining <= 0
                || remaining
                    .checked_mul(20)
                    .is_some_and(|scaled| scaled < total);
        }
        if let Some(ratio) = self.remaining_ratio.as_ref().and_then(strict_f64) {
            // Negative reads as exhausted, like the byte path.
            return ratio < 0.05;
        }
        if let Some(percent) = self.remaining_percent.as_ref().and_then(strict_f64) {
            return percent < 5.0;
        }
        false
    }
}

/// Bool hint: only bool / 0-1 number / known string spellings.
/// Objects/arrays/garbage read as absent, not as truthy.
fn strict_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        Value::Number(number) => number.as_i64().map(|n| n != 0),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" | "" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Byte-count hint: integer number or decimal string only.
/// Floats, negatives-as-text beyond i128, and garbage are absent.
fn strict_i128(value: &Value) -> Option<i128> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from))
            .or_else(|| {
                // Integral float byte counts (JSON encoders that
                // emit 1.0e9) still count; fractional do not.
                let float = number.as_f64()?;
                (float.is_finite() && float.fract() == 0.0 && float.abs() < 1.7e38)
                    .then_some(float as i128)
            }),
        Value::String(text) => text.trim().parse::<i128>().ok(),
        _ => None,
    }
}

fn strict_f64(value: &Value) -> Option<f64> {
    let parsed = match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.trim().parse::<f64>().ok(),
        _ => None,
    }?;
    parsed.is_finite().then_some(parsed)
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
pub struct HandshakeResponse {
    #[serde(default)]
    pub websocket: HandshakeWebSocket,
    /// Panel-defined push/pull intervals (xbnode handshake
    /// settings); used when no base_config rides the node payload.
    #[serde(default)]
    pub settings: Option<BaseConfig>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
pub struct HandshakeWebSocket {
    #[serde(default, deserialize_with = "deserialize_bool_from_any_on_null")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub ws_url: String,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct StatusPayload {
    pub cpu: f64,
    pub mem: MemoryStat,
    pub swap: MemoryStat,
    pub disk: MemoryStat,
    /// Network throughput (bytes/sec), machine-status schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net: Option<NetSpeedStat>,
    /// Node-status schema: whether the protocol listener is running.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_status: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct NetSpeedStat {
    pub in_speed: f64,
    pub out_speed: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct MemoryStat {
    pub total: u64,
    pub used: u64,
}

/// One merged node report, field-compatible with xbnode's
/// `Client.Report`: `report_id` identifies the flushed traffic
/// batch for deduping panels; `batch_id` carries the same UUID
/// because the rust-xboard panel dedupes transactionally on
/// `batch_id` (or the Idempotency-Key header) and ignores
/// `report_id`. Sending both makes retry-after-lost-response safe
/// on either panel.
#[derive(Debug, Serialize)]
struct ReportPayload<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    report_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    batch_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    traffic: Option<&'a HashMap<i64, [u64; 2]>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alive: Option<&'a HashMap<i64, Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    online: Option<&'a HashMap<i64, u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'a StatusPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metrics: Option<&'a serde_json::Map<String, Value>>,
}

/// Non-traffic fields riding one merged report (xbnode parity:
/// alive snapshot, per-user online session counts, node status,
/// metrics). `alive: Some(empty)` is meaningful: it clears stale
/// offline state, so it is serialized, not skipped.
#[derive(Default)]
pub struct ReportExtras<'a> {
    pub alive: Option<&'a HashMap<i64, Vec<String>>>,
    pub online: Option<&'a HashMap<i64, u64>>,
    pub status: Option<&'a StatusPayload>,
    pub metrics: Option<&'a serde_json::Map<String, Value>>,
}

impl ReportExtras<'_> {
    pub fn is_empty(&self) -> bool {
        self.alive.is_none()
            && self.online.is_none()
            && self.status.is_none()
            && self.metrics.is_none()
    }
}

#[derive(Debug)]
pub enum TrafficReportError {
    /// The batch definitely did not land (connect failure or a
    /// retryable 4xx): caller restores the deltas to local counters
    /// and the retained report_id is reused for the merged retry.
    Definite(anyhow::Error),
    /// Delivery is ambiguous (timeout/5xx after send): the batch is
    /// persisted with its report_id and retried verbatim; caller
    /// must NOT restore the deltas (that would double-count).
    Uncertain(anyhow::Error),
    /// The panel definitively rejected the batch (permanent 4xx):
    /// it was dropped with a log line so a poisoned batch cannot
    /// regrow forever. Caller must NOT restore the deltas.
    Permanent(anyhow::Error),
}

impl MachinePanelClient {
    pub fn new(config: &PanelConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let client = Client::builder()
            .timeout(Duration::from_secs(DEFAULT_PANEL_TIMEOUT_SECONDS))
            // Never follow redirects: the token rides in the
            // query, and a redirect (https->http downgrade or to
            // another host) must not turn its target's response
            // into trusted panel data. A panel that moved must
            // be fixed in the configured base URL.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("build panel HTTP client")?;
        Ok(Self {
            client,
            base_url: config.api.trim_end_matches('/').to_string(),
            allow_insecure_panel: config.allow_insecure_panel,
            token: config.key.clone(),
            mode: config.mode(),
            machine_id: config.machine_id,
            bound_node_id: config.node_id.filter(|id| *id > 0),
            node_type: config.node_type.trim().to_string(),
            api_success: Arc::new(AtomicU64::new(0)),
            api_failure: Arc::new(AtomicU64::new(0)),
        })
    }

    #[cfg(test)]
    pub fn mode(&self) -> BindingMode {
        self.mode
    }

    pub fn bound_node_id(&self) -> Option<i64> {
        self.bound_node_id
    }

    /// Secret-free binding label (`machine_id=3` / `node_id=7`).
    pub fn describe(&self) -> String {
        match self.mode {
            BindingMode::Machine => format!("machine_id={}", self.machine_id),
            BindingMode::Node => {
                format!("node_id={}", self.bound_node_id.unwrap_or_default())
            }
        }
    }

    pub fn api_counters(&self) -> (u64, u64) {
        (
            self.api_success.load(Ordering::Relaxed),
            self.api_failure.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn record_api_result(&self, ok: bool) {
        if ok {
            self.api_success.fetch_add(1, Ordering::Relaxed);
        } else {
            self.api_failure.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn node_client(&self, node_id: i64) -> NodePanelClient {
        NodePanelClient {
            machine: self.clone(),
            node_id,
            report_state: Arc::new(tokio::sync::Mutex::new(recovery::ReportState::default())),
        }
    }

    pub fn websocket_url(&self, ws_url: &str) -> anyhow::Result<String> {
        let mut url = reqwest::Url::parse(ws_url)
            .with_context(|| format!("parse websocket url {}", redact_url_for_log(ws_url)))?;
        // The machine token is appended below, so the push channel
        // must be encrypted and must belong to the configured panel
        // host (or a sibling subdomain of it) — a compromised or
        // spoofed handshake must not redirect the token elsewhere.
        match url.scheme() {
            "wss" => {}
            "ws" if self.allow_insecure_panel => {}
            "https" => {
                url.set_scheme("wss").map_err(|_| {
                    anyhow::anyhow!(
                        "convert websocket scheme to wss failed for {}",
                        redact_url_for_log(ws_url)
                    )
                })?;
            }
            "http" if self.allow_insecure_panel => {
                url.set_scheme("ws").map_err(|_| {
                    anyhow::anyhow!(
                        "convert websocket scheme to ws failed for {}",
                        redact_url_for_log(ws_url)
                    )
                })?;
            }
            "ws" | "http" => bail!(
                "panel websocket must use wss:// (set allow_insecure_panel = true only for local testing)"
            ),
            other => bail!(
                "unsupported websocket scheme {other} in {}",
                redact_url_for_log(ws_url)
            ),
        }
        // Host check is skipped only for a plain-http panel
        // (local testing); an https panel with allow_insecure
        // hand-set must not leak the token to arbitrary wss hosts.
        if !(self.allow_insecure_panel && self.base_url.starts_with("http://")) {
            let panel_host = reqwest::Url::parse(&self.base_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string));
            let ws_host = url.host_str().unwrap_or_default();
            // Same host or parent/child domain only (see
            // `hosts_related`): sibling subdomains are refused
            // because an incomplete public-suffix list cannot
            // distinguish a same-operator sibling from another
            // tenant under an unknown private suffix.
            let related = panel_host
                .as_deref()
                .is_some_and(|panel| hosts_related(panel, ws_host));
            if !related {
                bail!(
                    "panel websocket host {ws_host} does not match configured panel host; refusing to send machine token"
                );
            }
        }
        // Drop any credentials the handshake URL already carries
        // (a stale token would make auth ambiguous: which one
        // the panel reads is implementation-defined) plus
        // userinfo/fragment, then append exactly our own.
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url.set_fragment(None);
        let kept: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(key, _)| !matches!(key.as_ref(), "token" | "machine_id" | "node_id"))
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        url.set_query(None);
        {
            let mut query = url.query_pairs_mut();
            for (key, value) in &kept {
                query.append_pair(key, value);
            }
            query.append_pair("token", &self.token);
            match self.mode {
                BindingMode::Machine => {
                    query.append_pair("machine_id", &self.machine_id.to_string());
                }
                BindingMode::Node => {
                    // xbnode node-mode WS auth: token + node_id.
                    query.append_pair(
                        "node_id",
                        &self.bound_node_id.unwrap_or_default().to_string(),
                    );
                }
            }
        }
        Ok(url.to_string())
    }

    pub async fn fetch_handshake(&self) -> anyhow::Result<HandshakeResponse> {
        let response = self
            .client
            .post(self.url("/api/v2/server/handshake"))
            .query(&self.auth_query())
            .send()
            .await
            .context("request Xboard handshake")?;
        let status = response.status();
        self.record_api_result(status.is_success());
        ensure_success(status, "fetch handshake")?;
        read_json_capped(response, 4 * 1024 * 1024)
            .await
            .context("decode Xboard handshake")
    }

    /// Machine node discovery poll, ETag-gated like the per-node
    /// config/user fetches: the caller passes the last ETag and a
    /// 304 returns `NotModified` so an unchanged node list skips
    /// the reconcile pass entirely. Panels that never send an
    /// ETag (or ignore `If-None-Match`) simply return the full
    /// list every poll, exactly as before.
    pub async fn fetch_machine_nodes(
        &self,
        etag: Option<&str>,
    ) -> anyhow::Result<FetchState<MachineNodesResponse>> {
        self.ensure_machine_mode("machine node discovery")?;
        let mut request = self
            .client
            .post(self.url("/api/v2/server/machine/nodes"))
            .query(&self.auth_query());
        if let Some(etag) = etag {
            request = request.header("If-None-Match", etag);
        }
        let response = match request.send().await {
            Ok(response) => response,
            Err(error) => {
                self.record_api_result(false);
                return Err(error).context("request Xboard machine nodes");
            }
        };
        let status = response.status();
        self.record_api_result(status.is_success() || status == StatusCode::NOT_MODIFIED);
        if status == StatusCode::NOT_MODIFIED {
            return Ok(FetchState::NotModified);
        }
        ensure_success(status, "fetch machine nodes")?;
        let new_etag = response
            .headers()
            .get("ETag")
            .and_then(|value| value.to_str().ok())
            .map(ToString::to_string);
        let decoded = read_json_capped(response, 16 * 1024 * 1024)
            .await
            .context("decode machine nodes")?;
        Ok(FetchState::Modified(decoded, new_etag))
    }

    pub async fn report_machine_status(&self, payload: &StatusPayload) -> anyhow::Result<()> {
        self.ensure_machine_mode("machine status report")?;
        let response = self
            .client
            .post(self.url("/api/v2/server/machine/status"))
            .query(&self.auth_query())
            .json(payload)
            .send()
            .await
            .context("report machine status")?;
        {
            let status = response.status();
            self.record_api_result(status.is_success());
            ensure_success(status, "report machine status")
        }
    }

    pub async fn managed_configuration(
        &self,
    ) -> anyhow::Result<Option<crate::management::ManagedConfiguration>> {
        if self.mode == BindingMode::Node {
            // Managed configuration is a machine-mode panel feature;
            // node-mode instances keep their local binding.
            return Ok(None);
        }
        let response = self
            .client
            .post(self.url("/api/v2/server/machine/nodes"))
            .query(&self.auth_query())
            .send()
            .await?;
        ensure_success(response.status(), "fetch managed configuration")?;
        let body: Value = read_json_capped(response, 16 * 1024 * 1024).await?;
        serde_json::from_value(body["agent_config"]["managed_configuration"].clone())
            .context("decode managed machine configuration")
    }

    pub async fn configuration_status(
        &self,
        revision: u64,
        status: &str,
        message: &str,
    ) -> anyhow::Result<()> {
        if self.mode == BindingMode::Node {
            return Ok(());
        }
        let response = self
            .client
            .post(self.url("/api/v2/server/machine/configuration/status"))
            .query(&self.auth_query())
            .json(&serde_json::json!({"revision":revision,"status":status,"message":message}))
            .send()
            .await?;
        ensure_success(response.status(), "report managed configuration result")
    }

    /// Auth query for panel-level calls: machine mode sends
    /// token+machine_id; node mode sends token+node_id(+node_type),
    /// exactly xbnode's `authQuery`.
    fn auth_query(&self) -> Vec<(&str, String)> {
        let mut query = vec![("token", self.token.clone())];
        match self.mode {
            BindingMode::Machine => {
                query.push(("machine_id", self.machine_id.to_string()));
            }
            BindingMode::Node => {
                query.push((
                    "node_id",
                    self.bound_node_id.unwrap_or_default().to_string(),
                ));
                if !self.node_type.is_empty() {
                    query.push(("node_type", self.node_type.clone()));
                }
            }
        }
        query
    }

    fn ensure_machine_mode(&self, what: &str) -> anyhow::Result<()> {
        if self.mode == BindingMode::Node {
            bail!(
                "{what} is only available in machine mode (this instance is bound to a single node)"
            );
        }
        Ok(())
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }
}

impl NodePanelClient {
    pub fn api_counters(&self) -> (u64, u64) {
        self.machine.api_counters()
    }

    pub async fn fetch_node_config(
        &self,
        etag: Option<&str>,
    ) -> anyhow::Result<FetchState<NodeConfigResponse>> {
        // xbnode: machine mode uses the v2 endpoints, node mode
        // the legacy v1 UniProxy endpoints (same payload shape).
        let path = match self.machine.mode {
            BindingMode::Machine => "/api/v2/server/config",
            BindingMode::Node => "/api/v1/server/UniProxy/config",
        };
        self.fetch_etag(path, etag).await
    }

    pub async fn fetch_users(
        &self,
        etag: Option<&str>,
    ) -> anyhow::Result<FetchState<UsersResponse>> {
        let path = match self.machine.mode {
            BindingMode::Machine => "/api/v2/server/user",
            BindingMode::Node => "/api/v1/server/UniProxy/user",
        };
        let state: FetchState<UsersResponse> = self.fetch_etag(path, etag).await?;
        // audit15 L-02: UsersResponse.extra was captured but
        // never warned at any consumer.
        if let FetchState::Modified(response, _) = &state {
            warn_unknown_panel_fields("users response", &response.extra);
        }
        Ok(state)
    }

    /// One merged xbnode-style report. Traffic batch handling
    /// (report_id, persistence, retry) lives in `recovery`.
    pub(super) async fn send_xboard_report(
        &self,
        report_id: Option<&str>,
        traffic: &HashMap<i64, [u64; 2]>,
        extras: &ReportExtras<'_>,
    ) -> Result<(), TrafficReportError> {
        let payload = ReportPayload {
            report_id,
            batch_id: report_id,
            traffic: (!traffic.is_empty()).then_some(traffic),
            alive: extras.alive,
            online: extras.online,
            status: extras.status,
            metrics: extras.metrics,
        };
        let mut request = self
            .machine
            .client
            .post(self.machine.url("/api/v2/server/report"))
            .query(&self.query())
            .json(&payload);
        if let Some(report_id) = report_id {
            request = request.header("Idempotency-Key", report_id);
        }
        let response = request.send().await.map_err(|error| {
            self.machine.record_api_result(false);
            classify_send_error(error)
        })?;
        let status = response.status();
        let result = if status.is_success() {
            // HTTP 200 is not always success: some panel builds
            // answer 200 with an error JSON body. Read the body
            // (capped) and judge it; a plain/empty/non-JSON body
            // keeps the historical success meaning.
            match read_body_capped(response, 64 * 1024).await {
                Ok(body) => classify_report_body(&body),
                Err(error) => Err(TrafficReportError::Uncertain(
                    error.context("read Xboard report response body"),
                )),
            }
        } else {
            classify_traffic_status(status)
        };
        self.machine.record_api_result(result.is_ok());
        result
    }

    async fn fetch_etag<T>(&self, path: &str, etag: Option<&str>) -> anyhow::Result<FetchState<T>>
    where
        T: for<'de> Deserialize<'de>,
    {
        let mut request = self
            .machine
            .client
            .get(self.machine.url(path))
            .query(&self.query());
        if let Some(etag) = etag {
            request = request.header("If-None-Match", etag);
        }
        let response = match request.send().await {
            Ok(response) => response,
            Err(error) => {
                self.machine.record_api_result(false);
                return Err(error).with_context(|| format!("request {path}"));
            }
        };
        self.machine.record_api_result(
            response.status().is_success() || response.status() == StatusCode::NOT_MODIFIED,
        );
        if response.status() == StatusCode::NOT_MODIFIED {
            return Ok(FetchState::NotModified);
        }
        ensure_success(response.status(), path)?;
        let new_etag = response
            .headers()
            .get("ETag")
            .and_then(|value| value.to_str().ok())
            .map(ToString::to_string);
        let decoded = read_json_capped::<T>(response, 32 * 1024 * 1024)
            .await
            .with_context(|| format!("decode {path} response"))?;
        Ok(FetchState::Modified(decoded, new_etag))
    }

    fn query(&self) -> Vec<(&str, String)> {
        let mut query = vec![("token", self.machine.token.clone())];
        match self.machine.mode {
            BindingMode::Machine => {
                query.push(("machine_id", self.machine.machine_id.to_string()));
                query.push(("node_id", self.node_id.to_string()));
            }
            BindingMode::Node => {
                query.push(("node_id", self.node_id.to_string()));
                if !self.machine.node_type.is_empty() {
                    query.push(("node_type", self.machine.node_type.clone()));
                }
            }
        }
        query
    }
}

/// Whether two hosts may share the machine token: identical, or
/// one is a subdomain of the other (parent/child). Sibling
/// subdomains are refused: without a complete public-suffix list
/// a sibling rule cannot tell `ws.example.com` (same operator)
/// from `bob.<unknown-private-suffix>` (another tenant), and the
/// token must never cross to a tenant the panel host does not
/// control. Panels serving the push channel from a sibling host
/// must point the panel API at the parent domain (or the same
/// host) so the WS host is a child of it. IP literals only match
/// exactly.
fn hosts_related(panel_host: &str, ws_host: &str) -> bool {
    let panel = normalize_host(panel_host);
    let ws = normalize_host(ws_host);
    if panel.is_empty() || ws.is_empty() {
        return false;
    }
    if panel == ws {
        return true;
    }
    if panel.parse::<std::net::IpAddr>().is_ok() || ws.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    // Both sides must be plausible DNS names (at least two
    // non-empty labels): a bare TLD as the panel host would
    // otherwise make every host under it a "child".
    let plausible = |host: &str| {
        host.split('.').count() >= 2
            && host
                .split('.')
                .all(|label| !label.is_empty() && label.len() <= 63)
    };
    if !plausible(&panel) || !plausible(&ws) {
        return false;
    }
    // The parent side must not be a public suffix: panel
    // foo.github.io must not send the token to github.io, nor
    // example.co.uk to co.uk. Minimal suffix recognition
    // (known private suffixes + second-level ccTLD patterns);
    // exact-host match above is unaffected.
    let is_public_suffix = |host: &str| {
        const KNOWN: &[&str] = &[
            "github.io",
            "gitlab.io",
            "herokuapp.com",
            "appspot.com",
            "s3.amazonaws.com",
            "cloudfront.net",
            "azurewebsites.net",
            "vercel.app",
            "netlify.app",
            "pages.dev",
            "workers.dev",
            "blogspot.com",
            "wordpress.com",
        ];
        if KNOWN.contains(&host) {
            return true;
        }
        let labels: Vec<&str> = host.split('.').collect();
        labels.len() == 2
            && labels[1].len() == 2
            && matches!(
                labels[0],
                "co" | "com" | "org" | "net" | "ac" | "gov" | "edu" | "ne" | "or" | "go" | "gob"
            )
    };
    if ws.ends_with(&format!(".{panel}")) {
        !is_public_suffix(&panel)
    } else if panel.ends_with(&format!(".{ws}")) {
        !is_public_suffix(&ws)
    } else {
        false
    }
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn ensure_success(status: StatusCode, action: &str) -> anyhow::Result<()> {
    if status.is_success() {
        Ok(())
    } else {
        bail!("Xboard {action} failed with status {status}")
    }
}

fn value_to_u64(value: Option<&serde_json::Value>) -> Option<u64> {
    // audit17 L19: integral floats (443.0) are fine; fractional
    // values must not silently truncate (80.9 -> 80).
    fn integral_u64(float: f64) -> Option<u64> {
        // audit18 L06: out-of-range floats read as absent,
        // never saturate to u64::MAX.
        (float.is_finite()
            && (0.0..18_446_744_073_709_551_616.0).contains(&float)
            && float.fract() == 0.0)
            .then_some(float as u64)
    }
    match value? {
        serde_json::Value::Number(number) => {
            number.as_u64().or_else(|| integral_u64(number.as_f64()?))
        }
        serde_json::Value::String(text) => text
            .trim()
            .parse()
            .ok()
            .or_else(|| text.trim().parse::<f64>().ok().and_then(integral_u64)),
        _ => None,
    }
}

fn value_to_u16(value: &serde_json::Value) -> Option<u16> {
    // audit17 L19: integral floats (443.0) are fine; fractional
    // values read as absent (caller warns and uses 0, which
    // downstream validation rejects) instead of truncating.
    value_to_u64(Some(value)).and_then(|value| u16::try_from(value).ok())
}

fn value_to_i64(value: Option<&serde_json::Value>) -> Option<i64> {
    // audit18 L06: bool is not a number here (tls_mode /
    // value_to_bool handle bool explicitly before calling);
    // out-of-range floats read as absent, never saturate.
    fn integral_i64(float: f64) -> Option<i64> {
        (float.is_finite()
            && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&float)
            && float.fract() == 0.0)
            .then_some(float as i64)
    }
    match value? {
        serde_json::Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|value| i64::try_from(value).ok()))
            .or_else(|| number.as_f64().and_then(integral_i64)),
        serde_json::Value::String(text) => text
            .trim()
            .parse()
            .ok()
            .or_else(|| text.trim().parse::<f64>().ok().and_then(integral_i64)),
        _ => None,
    }
}

fn tls_mode_from_value(value: &serde_json::Value) -> Option<i64> {
    match value {
        serde_json::Value::Null => Some(0),
        serde_json::Value::Bool(value) => Some(i64::from(*value)),
        serde_json::Value::Number(_) => value_to_i64(Some(value)),
        serde_json::Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "" | "0" | "false" | "off" | "no" | "none" | "disabled" => Some(0),
            "1" | "true" | "on" | "yes" | "tls" | "xtls" | "enabled" => Some(1),
            "2" | "reality" => Some(2),
            _ => text.trim().parse().ok(),
        },
        serde_json::Value::Array(items) => Some(i64::from(items.iter().any(json_value_is_enabled))),
        serde_json::Value::Object(object) => {
            if object
                .get("enabled")
                .is_some_and(|value| !json_value_is_enabled(value))
            {
                return Some(0);
            }
            for key in ["mode", "type", "security", "tls"] {
                if let Some(mode) = object.get(key).and_then(tls_mode_from_value) {
                    return Some(mode);
                }
            }
            Some(i64::from(json_value_is_enabled(value)))
        }
    }
}

pub(crate) fn value_to_bool(value: &serde_json::Value) -> Option<bool> {
    match value {
        serde_json::Value::Null => Some(false),
        serde_json::Value::Bool(value) => Some(*value),
        // audit19 L12: a number past i64 is still nonzero;
        // value_to_i64 read it as absent while
        // json_value_is_enabled read it as true.
        serde_json::Value::Number(_) => Some(json_value_is_enabled(value)),
        serde_json::Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "" | "0" | "false" | "off" | "no" | "none" | "disabled" => Some(false),
            "1" | "true" | "on" | "yes" | "enabled" => Some(true),
            _ => None,
        },
        serde_json::Value::Array(items) => Some(items.iter().any(json_value_is_enabled)),
        serde_json::Value::Object(_) => Some(json_value_is_enabled(value)),
    }
}

pub(crate) fn json_value_is_enabled(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => false,
        serde_json::Value::Bool(value) => *value,
        serde_json::Value::Number(number) => {
            number.as_i64().is_some_and(|value| value != 0)
                || number.as_u64().is_some_and(|value| value != 0)
                || number.as_f64().is_some_and(|value| value != 0.0)
        }
        serde_json::Value::String(text) => {
            let normalized = text.trim().to_ascii_lowercase();
            !matches!(
                normalized.as_str(),
                "" | "0" | "false" | "off" | "no" | "none" | "disabled"
            )
        }
        serde_json::Value::Array(items) => items.iter().any(json_value_is_enabled),
        serde_json::Value::Object(object) => {
            if object.is_empty() {
                return false;
            }
            if let Some(enabled) = object.get("enabled") {
                return json_value_is_enabled(enabled);
            }
            object.values().any(json_value_is_enabled)
        }
    }
}

fn json_value_enabled(value: Option<&serde_json::Value>) -> bool {
    value.is_some_and(json_value_is_enabled)
}

pub(crate) fn deserialize_bool_from_any_on_null<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<Value>::deserialize(deserializer)? {
        // One malformed bool field must not freeze the whole
        // config sync; it reads as false with a warning, like
        // the near-quota hint fields.
        Some(value) => Ok(value_to_bool(&value).unwrap_or_else(|| {
            tracing::warn!(
                kind = value_kind(&value),
                "panel bool field not bool-like; reading as false"
            );
            false
        })),
        None => Ok(false),
    }
}

pub(crate) fn deserialize_option_bool_from_any_on_null<'de, D>(
    deserializer: D,
) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<Value>::deserialize(deserializer)? {
        Some(value) => Ok(value_to_bool(&value).or_else(|| {
            tracing::warn!(
                kind = value_kind(&value),
                "panel bool field not bool-like; reading as absent"
            );
            None
        })),
        None => Ok(None),
    }
}

/// Integer limit field that tolerates string/float encodings
/// (`"100"`, `100.0`) and reads garbage as 0 with a warning:
/// one user's malformed limit must not freeze the whole user
/// sync (which would also block quota cutoff for everyone).
pub(crate) fn deserialize_i64_flexible_on_null<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<Value>::deserialize(deserializer)? {
        Some(value) => Ok(value_to_i64(Some(&value)).unwrap_or_else(|| {
            tracing::warn!(
                kind = value_kind(&value),
                "panel integer field not numeric; reading as 0"
            );
            0
        })),
        None => Ok(0),
    }
}

/// JSON shape name for log lines: the raw panel value is never
/// logged (a malformed field may carry a secret-shaped string).
fn value_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Speed/device/connection limit: absent/null reads as 0 (no
/// limit configured), string/float encodings of a non-negative
/// integer are accepted, and anything else — garbage, negative,
/// fractional, bool, object — is a decode ERROR, not 0. Downstream
/// 0 means "unlimited", so reading a malformed limit as 0 silently
/// lifted speed/device/session limits for that user; failing the
/// whole user sync keeps the previous user set (with its limits)
/// serving until the panel shape is fixed. The raw value is never
/// included in the error or logs.
pub(crate) fn deserialize_limit_i64_on_null<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(value) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(0);
    };
    parse_limit_i64(&value).ok_or_else(|| {
        serde::de::Error::custom(
            "panel limit field is malformed (expected a non-negative integer);              refusing the user sync so existing limits stay in force",
        )
    })
}

fn parse_limit_i64(value: &Value) -> Option<i64> {
    fn integral(float: f64) -> Option<i64> {
        (float.is_finite()
            && float >= 0.0
            && float.fract() == 0.0
            && float < 9_223_372_036_854_775_808.0)
            .then_some(float as i64)
    }
    match value {
        Value::Number(number) => number
            .as_i64()
            .filter(|limit| *limit >= 0)
            .or_else(|| number.as_u64().and_then(|limit| i64::try_from(limit).ok()))
            .or_else(|| number.as_f64().and_then(integral)),
        Value::String(text) => {
            let text = text.trim();
            text.parse::<i64>()
                .ok()
                .filter(|limit| *limit >= 0)
                .or_else(|| text.parse::<f64>().ok().and_then(integral))
        }
        _ => None,
    }
}

/// Optional u64 that tolerates string/float encodings and reads
/// garbage as absent (cert renew/http-port fields).
pub(crate) fn deserialize_option_u64_flexible<'de, D>(
    deserializer: D,
) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<Value>::deserialize(deserializer)? {
        Some(value) => Ok(value_to_u64(Some(&value)).or_else(|| {
            tracing::warn!(
                kind = value_kind(&value),
                "panel u64 field not numeric; reading as absent"
            );
            None
        })),
        None => Ok(None),
    }
}

fn deserialize_default_on_null<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned + Default,
{
    // Decode through Value so one malformed field degrades to
    // its default (with a warning) instead of failing the whole
    // config/user payload and freezing synchronization until
    // the panel shape is fixed. Numbers/bools sent for string
    // fields are coerced to their text form.
    let Some(value) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(T::default());
    };
    match T::deserialize(value.clone()) {
        Ok(decoded) => Ok(decoded),
        Err(error) => {
            if matches!(value, Value::Number(_) | Value::Bool(_))
                && let Ok(decoded) = T::deserialize(Value::String(value.to_string()))
            {
                return Ok(decoded);
            }
            tracing::warn!(
                %error,
                "panel field has unexpected shape; using default for that field"
            );
            Ok(T::default())
        }
    }
}

pub(crate) fn deserialize_u16_from_number_or_string<'de, D>(
    deserializer: D,
) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    // Garbage reads as 0 (downstream validation rejects the
    // config and the old one stays) rather than freezing sync
    // at decode time.
    Ok(value_to_u16(&value).unwrap_or_else(|| {
        tracing::warn!(
            kind = value_kind(&value),
            "panel port field not a u16; reading as 0"
        );
        0
    }))
}

fn deserialize_default_u16_from_number_or_string<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<Value>::deserialize(deserializer)? {
        Some(value) => Ok(value_to_u16(&value).unwrap_or_else(|| {
            tracing::warn!(
                kind = value_kind(&value),
                "panel port field not a u16; reading as 0"
            );
            0
        })),
        None => Ok(0),
    }
}

fn deserialize_string_list_on_null<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match Option::<Value>::deserialize(deserializer)? {
        Some(value) => cert::value_to_split_strings(&value),
        None => Vec::new(),
    })
}

/// URL form safe for logs/errors: scheme + host + path only.
/// Handshake websocket URLs can carry a token in the query (and
/// userinfo/fragment); those must never reach a log line.
pub(crate) fn redact_url_for_log(raw: &str) -> String {
    match reqwest::Url::parse(raw) {
        Ok(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        // Unparseable input may still contain a token anywhere;
        // do not echo any of it.
        Err(_) => "<unparseable url>".to_string(),
    }
}

/// Scrub secret assignments out of an error string before
/// logging (websocket connect errors can embed the full URL).
///
/// Recognizes `key=value`, `key: value`, `"key": "value"`,
/// `key%3Dvalue` (URL-encoded `=`), tab/space around the
/// separator, and `Bearer <token>`, case-insensitively, for the
/// usual secret-bearing key names. A key name embedded in a
/// longer word (`monkey=`, `tokenizer=`) is not a match: the
/// preceding character must not be alphanumeric/underscore.
/// The value runs to the next delimiter (whitespace incl. tab,
/// `&`, quotes, brackets, `;`, `,`, `<`, `>`).
fn decode_scrub_key_escapes(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < bytes.len() {
        // audit26 L03: HTML entities (&#116; &#x74; &equals;).
        if bytes[index] == b'&'
            && let Some(semi) = text[index..].find(';').filter(|o| *o <= 10)
        {
            let entity = &text[index + 1..index + semi];
            let decoded = if let Some(num) = entity.strip_prefix('#') {
                let value = if let Some(hex) = num.strip_prefix(['x', 'X']) {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    num.parse::<u32>().ok()
                };
                value.and_then(char::from_u32)
            } else {
                match entity {
                    "equals" => Some('='),
                    "colon" => Some(':'),
                    "lowbar" => Some('_'),
                    "hyphen" | "dash" => Some('-'),
                    "percnt" => Some('%'),
                    _ => None,
                }
            };
            if let Some(ch) = decoded
                && (ch.is_ascii_alphabetic() || matches!(ch, '_' | '-' | ':' | '=' | '%'))
            {
                out.push(ch);
                index += semi + 1;
                continue;
            }
        }
        // audit26 L03: \x74oken= form.
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && bytes[index + 1] == b'x'
            && let Ok(value) = u8::from_str_radix(&text[index + 2..index + 4], 16)
            && (value.is_ascii_alphabetic() || matches!(value, b'_' | b'-' | b':' | b'='))
        {
            out.push(value as char);
            index += 4;
            continue;
        }
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let Ok(value) = u8::from_str_radix(&text[index + 1..index + 3], 16)
            && (value.is_ascii_alphabetic() || matches!(value, b'_' | b'-' | b':' | b'=' | b'%'))
        {
            out.push(value as char);
            index += 3;
            continue;
        }
        if bytes[index] == b'\\'
            && index + 5 < bytes.len()
            && bytes[index + 1] == b'u'
            && let Ok(value) = u16::from_str_radix(&text[index + 2..index + 6], 16)
            && value < 128
            && ((value as u8).is_ascii_alphabetic()
                || matches!(value as u8, b'_' | b'-' | b':' | b'='))
        {
            out.push(value as u8 as char);
            index += 6;
            continue;
        }
        let ch_len = text[index..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&text[index..index + ch_len]);
        index += ch_len;
    }
    out
}

pub(crate) fn scrub_secrets_for_log(text: &str) -> String {
    // audit24 L05: URL-encoded / JSON-unicode-escaped letters
    // in key names (tok%65n=, "tok\u0065n":) decode first so
    // the key matcher sees them. Only ASCII letters decode;
    // separators like %3D keep their spelling.
    // audit25 L03: bounded repeat decodes double-encoded keys.
    let mut decoded = decode_scrub_key_escapes(text);
    // audit26 L03: up to 6 rounds (four+-encoded keys), bounded.
    for _ in 0..5 {
        let next = decode_scrub_key_escapes(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let text = decoded.as_str();
    const KEYS: &[&str] = &[
        "machine_key",
        "secret_key",
        "private_key",
        "panel_key",
        "machine-key",
        "secret-key",
        "private-key",
        "panel-key",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "auth_token",
        "token",
        "password",
        "passwd",
        "secret",
        "authorization",
        "key",
        // audit23 L13: panel field names + camelCase forms
        // (text is lowercased before matching).
        "server_key",
        "server_token",
        "node_key",
        "uuid",
        "serverkey",
        "servertoken",
        "nodekey",
        "machinekey",
        "secretkey",
        "privatekey",
        "panelkey",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        // audit24 L05: session/cookie/psk/signature forms.
        "apitoken",
        "machinetoken",
        "paneltoken",
        "psk",
        "cookie",
        "set-cookie",
        "session",
        "session_id",
        "sessionid",
        "auth",
        "credentials",
        "credential",
        "signature",
        "response",
    ];
    let bytes = text.as_bytes();
    let lower = text.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < bytes.len() {
        // Bearer scheme: redact the credential that follows.
        let scheme_len = if lower_bytes[index..].starts_with(b"bearer") {
            Some(6)
        } else if lower_bytes[index..].starts_with(b"basic") {
            Some(5)
        } else {
            None
        };
        if let Some(scheme_len) = scheme_len
            && (index == 0 || !is_key_char(bytes[index - 1]))
            && !is_key_char(*bytes.get(index + scheme_len).unwrap_or(&b' '))
        {
            let mut cursor = index + scheme_len;
            if cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'\n' | b'\r' | b':')
            {
                while cursor < bytes.len()
                    && matches!(bytes[cursor], b' ' | b'\t' | b'\n' | b'\r' | b':')
                {
                    cursor += 1;
                }
                let value_end = scan_scrub_value(bytes, cursor);
                if value_end > cursor {
                    out.push_str(&text[index..cursor]);
                    out.push_str("<redacted>");
                    index = value_end;
                    continue;
                }
            }
        }
        let mut matched = false;
        // audit23 L13: foo_key=/foo-token= suffix forms match
        // (key-end check still rejects tokenizer/password_hint;
        // monkey= has an alphanumeric before "key").
        // audit24 L05: camelCase suffix boundary (apiToken=)
        // counts like _/-; monkey= (lowercase k) does not.
        let camel_boundary =
            index > 0 && bytes[index].is_ascii_uppercase() && bytes[index - 1].is_ascii_lowercase();
        if index == 0
            || !is_key_char(bytes[index - 1])
            || matches!(bytes[index - 1], b'_' | b'-')
            || camel_boundary
        {
            for key in KEYS {
                if !lower_bytes[index..].starts_with(key.as_bytes()) {
                    continue;
                }
                let mut cursor = index + key.len();
                // The key must end here (not `tokenizer=`).
                if cursor < bytes.len() && is_key_char(bytes[cursor]) {
                    continue;
                }
                // Optional closing quote of a JSON key, then
                // whitespace, then the separator.
                if cursor < bytes.len() && matches!(bytes[cursor], b'"' | b'\'') {
                    cursor += 1;
                }
                while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'\n' | b'\r')
                {
                    cursor += 1;
                }
                // audit26 L03: natural-language "token is <value>".
                let is_separator = lower_bytes[cursor..].starts_with(b"is ")
                    || lower_bytes[cursor..].starts_with(b"is\t")
                    || lower_bytes[cursor..].starts_with(b"is\n");
                let separator_len = if is_separator || lower_bytes[cursor..].starts_with(b"=>") {
                    2
                } else if cursor < bytes.len() && matches!(bytes[cursor], b'=' | b':') {
                    1
                } else if lower_bytes[cursor..].starts_with(b"%3d")
                    || lower_bytes[cursor..].starts_with(b"%3a")
                {
                    3
                } else {
                    continue;
                };
                cursor += separator_len;
                // audit24 L05: value may sit on the next line
                // (token:\n  <value>).
                while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'\n' | b'\r')
                {
                    cursor += 1;
                }
                // Optional opening quote of a JSON/string value:
                // keep it, redact inside it.
                let mut value_start = cursor;
                let mut quoted = None;
                if value_start < bytes.len() && matches!(bytes[value_start], b'"' | b'\'' | b'`') {
                    quoted = Some(bytes[value_start]);
                    value_start += 1;
                }
                // audit24 L05: quoted values may contain spaces;
                // scan to the closing quote, not whitespace.
                let mut value_end = match quoted {
                    Some(quote) => {
                        let mut end = value_start;
                        while end < bytes.len() && bytes[end] != b'\n' {
                            if bytes[end] == b'\\' && end + 1 < bytes.len() {
                                end += 2;
                                continue;
                            }
                            if bytes[end] == quote {
                                break;
                            }
                            end += 1;
                        }
                        end
                    }
                    None if matches!(*key, "cookie" | "set-cookie") => {
                        // Whole header value: later cookie pairs
                        // after ';' may carry unknown secret names.
                        let mut end = value_start;
                        while end < bytes.len() && bytes[end] != b'\n' && bytes[end] != b'\r' {
                            end += 1;
                        }
                        end
                    }
                    None => scan_scrub_value(bytes, value_start),
                };
                if value_end == value_start {
                    continue;
                }
                // `Authorization: Bearer <token>`: the scheme
                // word is not the secret; redact through the
                // credential that follows it.
                if lower_bytes[value_start..value_end] == *b"bearer"
                    || lower_bytes[value_start..value_end] == *b"basic"
                {
                    let mut cursor = value_end;
                    while cursor < bytes.len()
                        && matches!(bytes[cursor], b' ' | b'\t' | b'\n' | b'\r' | b':')
                    {
                        cursor += 1;
                    }
                    let credential_end = scan_scrub_value(bytes, cursor);
                    if credential_end > cursor {
                        value_end = credential_end;
                    }
                }
                out.push_str(&text[index..value_start]);
                out.push_str("<redacted>");
                index = value_end;
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        // Copy one UTF-8 char verbatim.
        let ch_len = text[index..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&text[index..index + ch_len]);
        index += ch_len;
    }
    out
}

fn is_key_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn scan_scrub_value(bytes: &[u8], start: usize) -> usize {
    let mut cursor = start;
    while cursor < bytes.len()
        && !matches!(
            bytes[cursor],
            b' ' | b'\t' | b'\n' | b'\r' | b'&' | b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b'}'
        )
    {
        cursor += 1;
    }
    cursor
}

/// Judge a 2xx report response body. Only an explicit error
/// shape (`{"status": false}`, `{"success": false}`, or a
/// non-empty `error` field) counts as failure; empty, plain
/// text, and success-shaped JSON keep the historical meaning.
/// Failure is `Uncertain`: the batch may or may not have been
/// processed, so it is retried verbatim under the same
/// report_id (panel dedup), never merged or dropped.
fn classify_report_body(body: &[u8]) -> Result<(), TrafficReportError> {
    let trimmed = body.trim_ascii();
    if trimmed.is_empty() {
        return Ok(());
    }
    // audit19 L08: duplicate keys here too (status true/false
    // double-write would otherwise resolve silently).
    if let Ok(text) = std::str::from_utf8(trimmed) {
        warn_duplicate_json_key(text, "panel report response");
    }
    let Ok(value) = serde_json::from_slice::<Value>(trimmed) else {
        return Ok(());
    };
    let Some(object) = value.as_object() else {
        return Ok(());
    };
    let explicit_failure = object.get("status") == Some(&Value::Bool(false))
        || object.get("success") == Some(&Value::Bool(false))
        || matches!(object.get("error"), Some(Value::String(text)) if !text.trim().is_empty())
        || matches!(object.get("error"), Some(Value::Object(_)));
    if explicit_failure {
        let message = object
            .get("message")
            .and_then(Value::as_str)
            .or_else(|| object.get("error").and_then(Value::as_str))
            .unwrap_or("panel returned an error body with HTTP success");
        let message: String = scrub_secrets_for_log(message).chars().take(300).collect();
        return Err(TrafficReportError::Uncertain(anyhow::anyhow!(
            "Xboard report rejected in response body: {message}"
        )));
    }
    Ok(())
}

fn classify_send_error(error: reqwest::Error) -> TrafficReportError {
    let error = anyhow::Error::new(error).context("report traffic");
    if error
        .chain()
        .find_map(|cause| cause.downcast_ref::<reqwest::Error>())
        .is_some_and(|reqwest| reqwest.is_connect())
    {
        TrafficReportError::Definite(error)
    } else {
        TrafficReportError::Uncertain(error)
    }
}

fn classify_traffic_status(status: StatusCode) -> Result<(), TrafficReportError> {
    if status.is_success() {
        Ok(())
    } else if matches!(
        status,
        StatusCode::BAD_REQUEST
            | StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::GONE
            | StatusCode::UNPROCESSABLE_ENTITY
            // Payload too large: restoring and merging with new
            // traffic only makes the next batch bigger, and a
            // persisted record would block every later batch
            // forever. Drop it (logged by the caller) so later
            // traffic flows.
            | StatusCode::PAYLOAD_TOO_LARGE
    ) {
        // The panel definitively refused this payload (validation,
        // unknown node/route). Retrying it verbatim can never
        // succeed and would block every later batch.
        Err(TrafficReportError::Permanent(anyhow::anyhow!(
            "Xboard report traffic permanently rejected with status {status}"
        )))
    } else if matches!(
        status,
        // 408: the server timed out waiting — it may or may not
        // have processed the batch. 409: conflict, the typical
        // dedup response to an already-seen batch_id. Neither
        // proves "not processed", so the batch must be retried
        // verbatim under the same ID, never merged into a bigger
        // batch reusing that ID (the panel would dedup-drop the
        // new deltas).
        StatusCode::REQUEST_TIMEOUT | StatusCode::CONFLICT
    ) || status.is_server_error()
    {
        Err(TrafficReportError::Uncertain(anyhow::anyhow!(
            "Xboard report traffic failed with status {status}"
        )))
    } else {
        // Remaining 4xx (auth 401/403, rate limit 429, ...) and
        // 3xx (redirects are not followed; the panel did not
        // process this request at the configured URL): provably
        // not processed, a later merged retry may land.
        Err(TrafficReportError::Definite(anyhow::anyhow!(
            "Xboard report traffic failed with status {status}"
        )))
    }
}

#[cfg(test)]
mod tests;
