use anyhow::{Context, bail};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::config::{BindingMode, PanelConfig, PanelType};
use crate::pxboard::PxBoardClient;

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
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > limit {
            bail!("response body exceeds {limit} byte cap");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub(crate) async fn read_json_capped<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    limit: usize,
) -> anyhow::Result<T> {
    let body = read_body_capped(response, limit).await?;
    Ok(serde_json::from_slice(&body)?)
}

pub(crate) async fn read_text_capped(
    response: reqwest::Response,
    limit: usize,
) -> anyhow::Result<String> {
    let body = read_body_capped(response, limit).await?;
    Ok(String::from_utf8_lossy(&body).into_owned())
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
    pxboard: Option<PxBoardClient>,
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

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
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

        if reality.allow_insecure {
            settings.allow_insecure = true;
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

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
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
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
pub struct NodeRealitySettings {
    #[serde(
        default,
        alias = "allowInsecure",
        deserialize_with = "deserialize_bool_from_any_on_null"
    )]
    pub allow_insecure: bool,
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
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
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
            allow_insecure: self.allow_insecure,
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
        }
    }
}

impl NodeRealitySettings {
    pub fn is_configured(&self) -> bool {
        self.allow_insecure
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

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum RouteMatch {
    String(String),
    Strings(Vec<String>),
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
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
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct BaseConfig {
    #[serde(default, alias = "pushInterval")]
    pub push_interval: Option<serde_json::Value>,
    #[serde(default, alias = "pullInterval")]
    pub pull_interval: Option<serde_json::Value>,
}

impl BaseConfig {
    pub fn push_interval_seconds(&self) -> Option<u64> {
        value_to_u64(self.push_interval.as_ref())
    }

    pub fn pull_interval_seconds(&self) -> Option<u64> {
        value_to_u64(self.pull_interval.as_ref())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct MachineNodesResponse {
    #[serde(default)]
    pub nodes: Vec<MachineNodeSummary>,
    #[serde(default, alias = "baseConfig")]
    pub base_config: Option<BaseConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct MachineNodeSummary {
    pub id: i64,
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct UsersResponse {
    pub users: Vec<PanelUser>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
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
        deserialize_with = "deserialize_default_on_null"
    )]
    pub alter_id: i64,
    #[serde(
        default,
        alias = "speedLimit",
        deserialize_with = "deserialize_default_on_null"
    )]
    pub speed_limit: i64,
    #[serde(
        default,
        alias = "deviceLimit",
        deserialize_with = "deserialize_default_on_null"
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
        deserialize_with = "deserialize_default_on_null"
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
            // remaining/total < 5%, overflow-free; remaining <= 0
            // (exhausted/over quota) is near by definition.
            return remaining <= 0 || remaining * 20 < total;
        }
        if let Some(ratio) = self.remaining_ratio.as_ref().and_then(strict_f64) {
            return (0.0..0.05).contains(&ratio);
        }
        if let Some(percent) = self.remaining_percent.as_ref().and_then(strict_f64) {
            return (0.0..5.0).contains(&percent);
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
            .or_else(|| number.as_u64().map(i128::from)),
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
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
pub struct HandshakeWebSocket {
    #[serde(default, deserialize_with = "deserialize_bool_from_any_on_null")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    pub ws_url: String,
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
            pxboard: if config.panel_type == PanelType::Pxboard {
                Some(PxBoardClient::new(config)?)
            } else {
                None
            },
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
        let mut url =
            reqwest::Url::parse(ws_url).with_context(|| format!("parse websocket url {ws_url}"))?;
        // The machine token is appended below, so the push channel
        // must be encrypted and must belong to the configured panel
        // host (or a sibling subdomain of it) — a compromised or
        // spoofed handshake must not redirect the token elsewhere.
        match url.scheme() {
            "wss" => {}
            "ws" if self.allow_insecure_panel => {}
            "https" => {
                url.set_scheme("wss").map_err(|_| {
                    anyhow::anyhow!("convert websocket scheme to wss failed for {ws_url}")
                })?;
            }
            "http" if self.allow_insecure_panel => {
                url.set_scheme("ws").map_err(|_| {
                    anyhow::anyhow!("convert websocket scheme to ws failed for {ws_url}")
                })?;
            }
            "ws" | "http" => bail!(
                "panel websocket must use wss:// (set allow_insecure_panel = true only for local testing)"
            ),
            other => bail!("unsupported websocket scheme {other} in {ws_url}"),
        }
        if !self.allow_insecure_panel {
            let panel_host = reqwest::Url::parse(&self.base_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string));
            let ws_host = url.host_str().unwrap_or_default();
            // Same host, sub/parent domain, or sibling subdomain of
            // the same registrable domain (panels commonly serve the
            // push channel from a sibling host, e.g. ws.example.com
            // for panel.example.com). Registrable-domain comparison
            // is public-suffix aware: a naive last-two-labels rule
            // would treat every tenant of e.g. co.uk or github.io
            // as siblings and leak the machine token across tenants.
            let related = panel_host
                .as_deref()
                .is_some_and(|panel| hosts_related(panel, ws_host));
            if !related {
                bail!(
                    "panel websocket host {ws_host} does not match configured panel host; refusing to send machine token"
                );
            }
        }
        {
            let mut query = url.query_pairs_mut();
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
        if let Some(panel) = &self.pxboard {
            panel.handshake().await?;
            return Ok(HandshakeResponse::default());
        }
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
        if let Some(panel) = &self.pxboard {
            return panel.nodes(etag).await;
        }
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
        if let Some(panel) = &self.pxboard {
            return panel.status(None, payload).await;
        }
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
        if let Some(panel) = &self.pxboard {
            return panel.managed_configuration().await;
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
        if let Some(panel) = &self.pxboard {
            return panel.configuration_status(revision, status, message).await;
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

    pub fn is_pxboard(&self) -> bool {
        self.machine.pxboard.is_some()
    }

    pub async fn fetch_node_config(
        &self,
        etag: Option<&str>,
    ) -> anyhow::Result<FetchState<NodeConfigResponse>> {
        if let Some(panel) = &self.machine.pxboard {
            return panel.config(self.node_id, etag).await;
        }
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
        if let Some(panel) = &self.machine.pxboard {
            return panel.users(self.node_id, etag).await;
        }
        let path = match self.machine.mode {
            BindingMode::Machine => "/api/v2/server/user",
            BindingMode::Node => "/api/v1/server/UniProxy/user",
        };
        self.fetch_etag(path, etag).await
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
        let result = classify_traffic_status(response.status());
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
        let decoded = read_json_capped::<T>(response, 64 * 1024 * 1024)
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

/// Whether two hosts may share the machine token: identical,
/// parent/subdomain of each other, or siblings under one
/// registrable domain. IP literals only match exactly.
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
    // A bare public suffix (co.uk, github.io) is not a registrable
    // host; nothing is its subdomain for token-sharing purposes.
    if registrable_domain(&panel).is_none() || registrable_domain(&ws).is_none() {
        return false;
    }
    if ws.ends_with(&format!(".{panel}")) || panel.ends_with(&format!(".{ws}")) {
        return true;
    }
    match (registrable_domain(&panel), registrable_domain(&ws)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

/// Registrable domain (public suffix + one label), or `None` when
/// the host is itself a public suffix / has no registrable part.
fn registrable_domain(host: &str) -> Option<String> {
    let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let suffix_len = public_suffix_len(&labels);
    if labels.len() <= suffix_len {
        return None;
    }
    Some(labels[labels.len() - suffix_len - 1..].join("."))
}

/// Length (in labels) of the public suffix of a host, following the
/// PSL algorithm with an embedded rule set: exact multi-label
/// suffixes (ICANN second-level registrations and major private
/// suffixes), plus the common `co/com/org/...` + ccTLD pattern.
/// Unknown TLDs fall back to the PSL default rule (last label).
fn public_suffix_len(labels: &[&str]) -> usize {
    // Private suffixes where tenants get subdomains: siblings under
    // these are different tenants, never the same registrable domain.
    const PRIVATE_SUFFIXES: &[&str] = &[
        "github.io",
        "gitlab.io",
        "herokuapp.com",
        "appspot.com",
        "firebaseapp.com",
        "web.app",
        "netlify.app",
        "vercel.app",
        "pages.dev",
        "workers.dev",
        "r2.dev",
        "s3.amazonaws.com",
        "azurewebsites.net",
        "cloudfront.net",
        "blogspot.com",
        "wordpress.com",
        "tumblr.com",
        "ngrok.io",
        "trycloudflare.com",
        "duckdns.org",
        "ddns.net",
        "no-ip.org",
        "dynu.com",
        "de5.net",
        "dpdns.org",
    ];
    // Multi-label ICANN suffixes not covered by the pattern below.
    const EXACT_SUFFIXES: &[&str] = &[
        "k12.ca.us",
        "k12.ak.us",
        "k12.al.us",
        "k12.ar.us",
        "k12.az.us",
        "k12.co.us",
        "k12.ct.us",
        "k12.de.us",
        "k12.fl.us",
        "k12.ga.us",
        "k12.hi.us",
        "k12.ia.us",
        "k12.id.us",
        "k12.il.us",
        "k12.in.us",
        "k12.ks.us",
        "k12.ky.us",
        "k12.la.us",
        "k12.ma.us",
        "k12.md.us",
        "k12.me.us",
        "k12.mi.us",
        "k12.mn.us",
        "k12.mo.us",
        "k12.ms.us",
        "k12.mt.us",
        "k12.nc.us",
        "k12.nd.us",
        "k12.ne.us",
        "k12.nh.us",
        "k12.nj.us",
        "k12.nm.us",
        "k12.nv.us",
        "k12.ny.us",
        "k12.oh.us",
        "k12.ok.us",
        "k12.or.us",
        "k12.pa.us",
        "k12.ri.us",
        "k12.sc.us",
        "k12.sd.us",
        "k12.tn.us",
        "k12.tx.us",
        "k12.ut.us",
        "k12.va.us",
        "k12.vt.us",
        "k12.wa.us",
        "k12.wi.us",
        "k12.wv.us",
        "k12.wy.us",
        "sch.uk",
        "nhs.uk",
        "police.uk",
        "mod.uk",
        "gov.uk",
        "ac.uk",
        "co.uk",
        "org.uk",
        "me.uk",
        "net.uk",
        "plc.uk",
        "ltd.uk",
        "sch.ae",
        "gov.au",
        "edu.au",
        "com.au",
        "net.au",
        "org.au",
        "asn.au",
        "id.au",
        "gov.br",
        "com.br",
        "net.br",
        "org.br",
        "edu.br",
        "gov.cn",
        "com.cn",
        "net.cn",
        "org.cn",
        "edu.cn",
        "ac.cn",
        "gov.hk",
        "com.hk",
        "net.hk",
        "org.hk",
        "edu.hk",
        "gov.tw",
        "com.tw",
        "net.tw",
        "org.tw",
        "edu.tw",
        "gov.sg",
        "com.sg",
        "net.sg",
        "org.sg",
        "edu.sg",
        "co.jp",
        "ne.jp",
        "or.jp",
        "ac.jp",
        "go.jp",
        "co.kr",
        "ne.kr",
        "or.kr",
        "ac.kr",
        "go.kr",
        "co.nz",
        "net.nz",
        "org.nz",
        "ac.nz",
        "govt.nz",
        "co.za",
        "net.za",
        "org.za",
        "gov.za",
        "com.mx",
        "net.mx",
        "org.mx",
        "gob.mx",
        "com.ar",
        "net.ar",
        "org.ar",
        "gob.ar",
        "com.co",
        "net.co",
        "org.co",
        "gov.co",
        "com.pl",
        "net.pl",
        "org.pl",
        "gov.pl",
        "com.tr",
        "net.tr",
        "org.tr",
        "gov.tr",
        "edu.tr",
        "com.ru",
        "net.ru",
        "org.ru",
        "com.ua",
        "net.ua",
        "org.ua",
        "edu.ua",
        "gov.ua",
        "co.in",
        "net.in",
        "org.in",
        "ac.in",
        "gov.in",
        "firm.in",
        "com.pk",
        "net.pk",
        "org.pk",
        "gov.pk",
        "com.bd",
        "net.bd",
        "org.bd",
        "gov.bd",
        "com.vn",
        "net.vn",
        "org.vn",
        "edu.vn",
        "gov.vn",
        "com.ph",
        "net.ph",
        "org.ph",
        "gov.ph",
        "com.my",
        "net.my",
        "org.my",
        "edu.my",
        "gov.my",
        "co.id",
        "net.id",
        "or.id",
        "ac.id",
        "go.id",
        "co.th",
        "net.th",
        "or.th",
        "ac.th",
        "go.th",
        "com.eg",
        "net.eg",
        "org.eg",
        "gov.eg",
        "edu.eg",
        "com.sa",
        "net.sa",
        "org.sa",
        "gov.sa",
        "edu.sa",
        "com.ng",
        "net.ng",
        "org.ng",
        "gov.ng",
        "com.ke",
        "net.ke",
        "org.ke",
        "go.ke",
        "ac.ke",
    ];
    for len in (2..=labels.len().min(3)).rev() {
        let candidate = labels[labels.len() - len..].join(".");
        if PRIVATE_SUFFIXES.contains(&candidate.as_str())
            || EXACT_SUFFIXES.contains(&candidate.as_str())
        {
            return len;
        }
    }
    // Common second-level registration pattern under a ccTLD:
    // co.uk-style labels that are public suffixes in most ccTLDs.
    let tld = labels[labels.len() - 1];
    let second = labels[labels.len() - 2];
    if tld.len() == 2
        && matches!(
            second,
            "co" | "com"
                | "org"
                | "net"
                | "ac"
                | "gov"
                | "edu"
                | "ne"
                | "or"
                | "go"
                | "sch"
                | "gob"
                | "mil"
                | "int"
                | "info"
                | "biz"
                | "name"
                | "pro"
                | "firm"
                | "ind"
                | "gen"
                | "res"
                | "agr"
                | "art"
                | "etc"
                | "esp"
                | "far"
                | "imb"
                | "ind.br"
        )
    {
        return 2;
    }
    1
}

fn ensure_success(status: StatusCode, action: &str) -> anyhow::Result<()> {
    if status.is_success() {
        Ok(())
    } else {
        bail!("Xboard {action} failed with status {status}")
    }
}

fn value_to_u64(value: Option<&serde_json::Value>) -> Option<u64> {
    match value? {
        serde_json::Value::Number(number) => number.as_u64(),
        serde_json::Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

fn value_to_u16(value: &serde_json::Value) -> Option<u16> {
    match value {
        serde_json::Value::Number(number) => {
            number.as_u64().and_then(|value| u16::try_from(value).ok())
        }
        serde_json::Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

fn value_to_i64(value: Option<&serde_json::Value>) -> Option<i64> {
    match value? {
        serde_json::Value::Bool(value) => Some(i64::from(*value)),
        serde_json::Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|value| i64::try_from(value).ok())),
        serde_json::Value::String(text) => text.trim().parse().ok(),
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
        serde_json::Value::Number(_) => value_to_i64(Some(value)).map(|value| value != 0),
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
        Some(value) => value_to_bool(&value).ok_or_else(|| {
            serde::de::Error::custom(format!("expected bool-like value, got {value}"))
        }),
        None => Ok(false),
    }
}

fn deserialize_default_on_null<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

pub(crate) fn deserialize_u16_from_number_or_string<'de, D>(
    deserializer: D,
) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    value_to_u16(&value).ok_or_else(|| {
        serde::de::Error::custom(format!(
            "expected u16 number or decimal string, got {value}"
        ))
    })
}

fn deserialize_default_u16_from_number_or_string<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<Value>::deserialize(deserializer)? {
        Some(value) => value_to_u16(&value).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "expected u16 number or decimal string, got {value}"
            ))
        }),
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
    ) {
        // The panel definitively refused this payload (validation,
        // unknown node/route). Retrying it verbatim can never
        // succeed and would block every later batch.
        Err(TrafficReportError::Permanent(anyhow::anyhow!(
            "Xboard report traffic permanently rejected with status {status}"
        )))
    } else if status.is_client_error() {
        // Auth (401/403), timeout (408), conflict (409), rate
        // limit (429): not processed, but a later retry may land.
        Err(TrafficReportError::Definite(anyhow::anyhow!(
            "Xboard report traffic failed with status {status}"
        )))
    } else {
        Err(TrafficReportError::Uncertain(anyhow::anyhow!(
            "Xboard report traffic failed with status {status}"
        )))
    }
}

#[cfg(test)]
mod tests;
