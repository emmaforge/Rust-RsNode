use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

/// Default local health-check port (xbnode parity). `0` disables the
/// `/healthz` listener entirely.
pub const DEFAULT_HEALTH_PORT: u16 = 65530;
/// Hard ceiling for push/pull intervals (local or panel-sent).
/// Anything larger is a units mistake (ms as s) or corruption;
/// unbounded values overflowed `Instant + Duration` and killed
/// the report task, silently stopping billing reports.
pub const MAX_INTERVAL_SECONDS: u64 = 3600;
pub const MIN_INTERVAL_SECONDS: u64 = 5;
pub fn clamp_interval_seconds(value: u64) -> u64 {
    value.clamp(MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS)
}

fn default_health_port() -> u16 {
    DEFAULT_HEALTH_PORT
}

fn health_port_is_default(port: &u16) -> bool {
    *port == DEFAULT_HEALTH_PORT
}

fn adaptive_reporting_is_default(enabled: &bool) -> bool {
    *enabled
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    /// Local `GET /healthz` listener port, bound on 127.0.0.1 only.
    /// Defaults to [`DEFAULT_HEALTH_PORT`]; `0` disables it. Each
    /// instance process serves its own port, so multi-instance
    /// installs assign distinct ports at install time.
    #[serde(
        default = "default_health_port",
        skip_serializing_if = "health_port_is_default"
    )]
    pub health_port: u16,
    /// Panel binding (machine mode or node mode). Absent/empty only
    /// in standalone local mode.
    #[serde(default, skip_serializing_if = "PanelConfig::is_unconfigured")]
    pub panel: PanelConfig,
    /// Local routing/block-rule settings. These are operator-owned:
    /// panel config never overwrites them (xbnode parity). Every
    /// block rule defaults off; the private-IP SSRF block defaults on.
    #[serde(default)]
    pub routing: RoutingConfig,
    /// Standalone local mode (xbnode parity): one locally defined
    /// node + users, never contacts a panel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone: Option<StandaloneConfig>,
    /// Operator-local certificate settings (xbnode top-level
    /// `cert:`). Used when the panel node config carries no
    /// `cert_config`, and for standalone nodes. Panel-issued
    /// cert_config always wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cert: Option<serde_json::Value>,
    /// Local push/pull interval overrides in seconds (xbnode
    /// `node.push_interval` / `node.pull_interval`). Panel
    /// base_config values override these when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_interval: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_interval: Option<u64>,
    /// Adaptive traffic reporting: when the panel user-sync marks
    /// any user on a node near quota (<5% remaining), that node's
    /// merged traffic report accelerates from the push interval
    /// (default 60s) to 10s so quota cutoff lands sooner. Default
    /// enabled; set `false` for the fixed push interval. Panels
    /// that send no near-quota hint behave exactly as before.
    #[serde(
        default = "default_true",
        skip_serializing_if = "adaptive_reporting_is_default"
    )]
    pub adaptive_traffic_reporting: bool,
}

/// `[routing]` section of the instance config, toggled by
/// `rsnode block-ads` / `rsnode block-rules`.
#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    #[serde(default)]
    pub block_ads: bool,
    #[serde(default)]
    pub block_bt_proto: bool,
    #[serde(default)]
    pub block_pt_tracker: bool,
    #[serde(default)]
    pub block_smtp: bool,
    #[serde(default)]
    pub block_antivirus: bool,
    #[serde(default)]
    pub block_competitor: bool,
    #[serde(default)]
    pub block_abuse: bool,
    /// Private-IP SSRF block. No menu toggle (xbnode parity: always
    /// on); config-only opt-out for local testing.
    #[serde(default = "default_true")]
    pub block_private: bool,
    /// Directory for downloaded `.srs` geo data. Defaults to
    /// `<config-stem>.geo/` next to the instance config file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo_data_dir: Option<String>,
    /// Path to an operator custom config file (JSON or YAML),
    /// deep-merged into routing compilation (xbnode
    /// `kernel.custom_config`): `dns` replaces, `outbounds` append,
    /// `route.rules` / `routing.rules` merge after the private-IP
    /// block and block toggles, before panel rules. Relative paths
    /// resolve against the instance config file's directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_config: Option<String>,
    /// Operator raw custom outbounds (xbnode
    /// `kernel.custom_outbound`), appended after panel
    /// custom_outbounds. Same shapes as panel entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_outbounds: Vec<serde_json::Value>,
    /// Operator raw custom routes (xbnode `kernel.custom_route`),
    /// compiled before panel custom_routes (still after the
    /// private-IP block and block toggles).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_routes: Vec<serde_json::Value>,
}
impl std::fmt::Debug for RoutingConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("RoutingConfig").finish_non_exhaustive()
    }
}

fn default_true() -> bool {
    true
}

impl std::fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppConfig")
            .field("health_port", &self.health_port)
            .field("panel", &self.panel)
            .field("routing", &self.routing)
            .field("standalone", &self.standalone)
            .field("local_cert", &"<redacted>")
            .field("push_interval", &self.push_interval)
            .field("pull_interval", &self.pull_interval)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for StandaloneConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandaloneConfig")
            .field("enabled", &self.enabled)
            .field("node", &self.node)
            .field("users", &self.users)
            .field("cert", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for StandaloneNodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandaloneNodeConfig")
            .field("protocol", &self.protocol)
            .field("listen_ip", &self.listen_ip)
            .field("server_port", &self.server_port)
            .field("server_key", &"<redacted>")
            .field("obfs_password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for StandaloneUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandaloneUser")
            .field("id", &self.id)
            .field("uuid", &"<redacted>")
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            block_ads: false,
            block_bt_proto: false,
            block_pt_tracker: false,
            block_smtp: false,
            block_antivirus: false,
            block_competitor: false,
            block_abuse: false,
            block_private: true,
            geo_data_dir: None,
            custom_config: None,
            custom_outbounds: Vec::new(),
            custom_routes: Vec::new(),
        }
    }
}

impl RoutingConfig {
    pub fn toggles(&self) -> ::aerion::server_routing::BlockToggles {
        ::aerion::server_routing::BlockToggles {
            ads: self.block_ads,
            bt_proto: self.block_bt_proto,
            pt_tracker: self.block_pt_tracker,
            smtp: self.block_smtp,
            antivirus: self.block_antivirus,
            competitor: self.block_competitor,
            abuse: self.block_abuse,
        }
    }
}

impl AppConfig {
    pub async fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = crate::file_read::read_to_string_capped(path, crate::file_read::MAX_CONFIG_BYTES)
            .await?;
        Self::parse(path, &raw)
    }

    /// Parse config text. `.yaml` / `.yml` files use the xbnode
    /// config.yml shape (`panel.url/token/node_id`, `machine:`,
    /// `standalone:`, `kernel.custom_config`, ...); everything else
    /// is the native TOML shape. The error context strings are
    /// stable: the CLI sanitizer keys on them to withhold parse
    /// details that could echo the panel key line.
    pub fn parse(path: &Path, raw: &str) -> anyhow::Result<Self> {
        // audit19 L09: BOM tolerated like custom_config.
        let raw = raw.trim_start_matches('\u{feff}');
        let is_yaml = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"));
        let mut config: Self = if is_yaml {
            crate::yaml_config::parse_yaml_config(raw).context("parse YAML config")?
        } else {
            toml::from_str(raw).context("parse TOML config")?
        };
        config.panel.api = config.panel.api.trim().trim_end_matches('/').to_string();
        config.panel.node_type = config.panel.node_type.trim().to_string();
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        for (name, interval) in [
            ("push_interval", self.push_interval),
            ("pull_interval", self.pull_interval),
        ] {
            if let Some(interval) = interval
                && !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&interval)
            {
                anyhow::bail!(
                    "{name} must be between {MIN_INTERVAL_SECONDS} and {MAX_INTERVAL_SECONDS} seconds, got {interval}"
                );
            }
        }
        if let Some(custom) = &self.routing.custom_config
            && custom.trim().is_empty()
        {
            anyhow::bail!("routing.custom_config must not be empty when set");
        }
        if self.is_standalone() {
            // Ambiguity is a footgun: a standalone instance must
            // never also carry a panel binding it could report to
            // (xbnode silently prefers standalone; we fail loud so
            // the operator removes one of the two).
            if !self.panel.is_unconfigured() {
                anyhow::bail!(
                    "standalone mode is enabled but a panel binding is also configured; \
                     remove the [panel] section (standalone never contacts a panel)"
                );
            }
            return self
                .standalone
                .as_ref()
                .expect("standalone checked")
                .validate();
        }
        self.panel.validate()
    }

    pub fn is_standalone(&self) -> bool {
        self.standalone.as_ref().is_some_and(|s| s.enabled)
    }
}

/// How this instance binds to a panel (xbnode dual mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingMode {
    /// `machine_id` + machine key: panel discovers every node
    /// bound to the machine.
    Machine,
    /// `node_id` + global server_token (`key`): exactly one node.
    Node,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PanelConfig {
    #[serde(default, rename = "type")]
    pub panel_type: PanelType,
    #[serde(default, alias = "url")]
    pub api: String,
    /// Machine key in machine mode; the panel's global
    /// `server_token` in node mode (xbnode `panel.token`).
    #[serde(default, alias = "token")]
    pub key: String,
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub machine_id: i64,
    /// Node mode binding (xbnode `panel.node_id`). Exactly one of
    /// `machine_id` / `node_id` must be positive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<i64>,
    /// Optional node type hint sent as `node_type` in node mode
    /// (xbnode `panel.node_type`); empty lets the panel resolve the
    /// type from `node_id`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node_type: String,
    /// Explicit opt-out for local testing only: allows plaintext
    /// http:// panel URLs and ws:// push channels. Default false —
    /// the machine key and every user credential travel over this
    /// connection, so plaintext must be a deliberate choice.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_insecure_panel: bool,
}

fn i64_is_zero(value: &i64) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Default for PanelConfig {
    fn default() -> Self {
        Self {
            panel_type: PanelType::Xboard,
            api: String::new(),
            key: String::new(),
            machine_id: 0,
            node_id: None,
            node_type: String::new(),
            allow_insecure_panel: false,
        }
    }
}

/// The key must never reach logs via `{:?}` (config structs are
/// debug-printed in diagnostics and receipts).
impl std::fmt::Debug for PanelConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PanelConfig")
            .field("panel_type", &self.panel_type)
            .field("api", &self.api)
            .field("key", &"<redacted>")
            .field("machine_id", &self.machine_id)
            .field("node_id", &self.node_id)
            .field("node_type", &self.node_type)
            .field("allow_insecure_panel", &self.allow_insecure_panel)
            .finish()
    }
}

impl PanelConfig {
    pub fn mode(&self) -> BindingMode {
        if self.node_id.is_some_and(|id| id > 0) && self.machine_id <= 0 {
            BindingMode::Node
        } else {
            BindingMode::Machine
        }
    }

    pub fn is_unconfigured(&self) -> bool {
        self.api.trim().is_empty()
            && self.key.is_empty()
            && self.machine_id <= 0
            && self.node_id.is_none_or(|id| id <= 0)
    }

    /// Short secret-free binding label for logs and CLI output,
    /// e.g. `machine_id=3` or `node_id=7`.
    pub fn describe(&self) -> String {
        match self.mode() {
            BindingMode::Machine => format!("machine_id={}", self.machine_id),
            BindingMode::Node => format!("node_id={}", self.node_id.unwrap_or_default()),
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        // The key itself is used verbatim (never trimmed), but a
        // whitespace-only key is a configuration error, not a
        // credential.
        if self.key.trim().is_empty() {
            anyhow::bail!("panel key must not be empty");
        }
        let machine = self.machine_id > 0;
        let node = self.node_id.is_some_and(|id| id > 0);
        if machine == node {
            anyhow::bail!(
                "panel binding needs exactly one of machine_id (machine mode) or \
                 node_id (node mode), got machine_id={} node_id={}",
                self.machine_id,
                self.node_id.unwrap_or_default()
            );
        }
        let node_type = self.node_type.trim();
        if !node_type.is_empty()
            && (node_type.len() > 32
                || !node_type
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        {
            anyhow::bail!(
                "panel node_type must be a short protocol name (letters, digits, - or _)"
            );
        }
        let url = reqwest::Url::parse(self.api.trim())
            .map_err(|e| anyhow::anyhow!("panel api is not a valid URL: {e}"))?;
        if url.host_str().is_none_or(|host| host.is_empty()) {
            anyhow::bail!("panel api must include a host");
        }
        // The machine key travels as a query parameter appended by the
        // client; a configured address carrying its own credentials,
        // query or fragment would corrupt that and risks leaking the
        // embedded secret into logs.
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            anyhow::bail!(
                "panel api must be a plain address without credentials, query or fragment"
            );
        }
        match url.scheme() {
            "https" => Ok(()),
            "http" if self.allow_insecure_panel => Ok(()),
            "http" => anyhow::bail!(
                "panel api must use https:// (machine key and user credentials are sent over it); \
                 set allow_insecure_panel = true only for local testing"
            ),
            other => anyhow::bail!("panel api scheme {other} is not supported; use https://"),
        }
    }
}

/// Panel family this instance binds to. RsNode supports
/// rust-xboard (Xboard) only: PxBoard compatibility was removed
/// (2026-12-28), so `type = "pxboard"` in a config is now a
/// parse error instead of a silently tolerated binding. The
/// field itself stays so existing `type = "xboard"` configs
/// keep parsing.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PanelType {
    #[default]
    Xboard,
}

// ---------------------------------------------------------------------
// Standalone local mode (xbnode `standalone:` parity)
// ---------------------------------------------------------------------

/// Locally managed node that runs without panel handshake, polling,
/// reporting, or WebSocket sync (xbnode `StandaloneConfig`).
#[derive(Clone, Deserialize, Serialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct StandaloneConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub node: StandaloneNodeConfig,
    #[serde(default)]
    pub users: Vec<StandaloneUser>,
    /// Local certificate settings (xbnode top-level `cert:` in YAML,
    /// `[standalone.cert]` in TOML). Mapped onto the node config's
    /// `cert_config` at conversion time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<serde_json::Value>,
}

/// The subset of panel node config needed for a working local
/// inbound (xbnode `StandaloneNodeConfig`, field for field).
#[derive(Clone, Deserialize, Serialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct StandaloneNodeConfig {
    #[serde(default)]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub listen_ip: String,
    #[serde(default)]
    pub server_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_settings: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<StandaloneRouteRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_route_rules: Vec<StandaloneCustomRouteRule>,
    /// Raw panel-style custom routes / outbounds, for operators who
    /// already have them (xbnode carries these via custom_config;
    /// accepting them here too is a strict superset).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_routes: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_outbounds: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cipher: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_opts: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_key: String,
    /// 0 = off, 1 = TLS, 2 = Reality (xbnode/panel semantics).
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub tls: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub flow: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub decryption: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_settings: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_settings: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub version: i64,
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub up_mbps: i64,
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub down_mbps: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs_password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub congestion_control: String,
    /// Hysteria2 masquerade (panel/sing-box shape: URL string or
    /// `{type: file|proxy|string, ...}` object).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masquerade: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub padding_scheme: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub traffic_pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<StandaloneMultiplexConfig>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub accept_proxy_protocol: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct StandaloneRouteRule {
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub id: i64,
    #[serde(default, rename = "match", skip_serializing_if = "Vec::is_empty")]
    pub match_value: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action_value: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct StandaloneCustomRouteRule {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
    #[serde(default, rename = "match")]
    pub match_value: StandaloneRouteMatch,
    #[serde(default)]
    pub action: StandaloneRouteAction,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct StandaloneRouteMatch {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_suffixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_ports: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct StandaloneRouteAction {
    #[serde(default, rename = "type", skip_serializing_if = "String::is_empty")]
    pub action_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct StandaloneMultiplexConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub max_connections: i64,
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub min_streams: i64,
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub max_streams: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub padding: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brutal: Option<StandaloneBrutalConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct StandaloneBrutalConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub up_mbps: i64,
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub down_mbps: i64,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct StandaloneUser {
    pub id: i64,
    #[serde(default)]
    pub uuid: String,
    /// Optional password credential (Trojan/SS/AnyTLS panels carry
    /// it separately from uuid; xbnode standalone has no field, so
    /// this is a superset — empty means "use uuid").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// Naive username. Required for standalone Naive nodes (the
    /// credential is `email:password`); ignored by other
    /// protocols. Absent in older configs (serde default).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub speed_limit: i64,
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub device_limit: i64,
    /// Max concurrent sessions (panel `connection_limit`
    /// semantics; 0 = unlimited). Absent in older configs.
    #[serde(default, skip_serializing_if = "i64_is_zero")]
    pub connection_limit: i64,
}

impl StandaloneConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        let node = &self.node;
        if node.protocol.trim().is_empty() {
            anyhow::bail!("standalone.node.protocol is required");
        }
        if crate::protocols::ProtocolKind::parse(&node.protocol).is_none() {
            anyhow::bail!(
                "standalone.node.protocol {:?} is not a supported protocol",
                node.protocol
            );
        }
        if node.server_port == 0 {
            anyhow::bail!("standalone.node.server_port must be between 1 and 65535");
        }
        if !(0..=2).contains(&node.tls) {
            anyhow::bail!("standalone.node.tls must be 0 (off), 1 (tls), or 2 (reality)");
        }
        if self.users.is_empty() {
            anyhow::bail!("standalone.users must not be empty");
        }
        if self.users.len() > 10_000 {
            anyhow::bail!(
                "standalone.users has too many entries ({})",
                self.users.len()
            );
        }
        if node.up_mbps < 0 || node.down_mbps < 0 || node.version < 0 {
            anyhow::bail!("standalone.node up_mbps/down_mbps/version must not be negative");
        }
        if let Some(mux) = &node.multiplex {
            if mux.max_connections < 0
                || mux.min_streams < 0
                || mux.max_streams < 0
                || mux
                    .brutal
                    .as_ref()
                    .is_some_and(|b| b.up_mbps < 0 || b.down_mbps < 0)
            {
                anyhow::bail!("standalone.node.multiplex values must not be negative");
            }
            if mux.max_connections > 1024 || mux.max_streams > 1024 || mux.min_streams > 1024 {
                anyhow::bail!(
                    "standalone.node.multiplex max_connections/min_streams/max_streams must not exceed 1024"
                );
            }
            let protocol = mux.protocol.as_str();
            if !protocol.trim().is_empty()
                && !matches!(
                    protocol.trim().to_ascii_lowercase().as_str(),
                    "smux" | "yamux" | "h2mux"
                )
            {
                anyhow::bail!("standalone.node.multiplex.protocol {protocol:?} is not supported");
            }
        }
        if !node.listen_ip.trim().is_empty()
            && node.listen_ip.trim().parse::<std::net::IpAddr>().is_err()
        {
            anyhow::bail!(
                "standalone.node.listen_ip {:?} is not an IP address",
                node.listen_ip
            );
        }
        let mut ids = HashSet::new();
        let mut uuids = HashSet::new();
        let mut passwords = HashSet::new();
        let mut emails = HashSet::new();
        for (index, user) in self.users.iter().enumerate() {
            if user.id <= 0 {
                anyhow::bail!("standalone.users[{index}].id must be positive");
            }
            if user.uuid.trim().is_empty() {
                anyhow::bail!("standalone.users[{index}].uuid is required");
            }
            if user.speed_limit < 0 || user.device_limit < 0 || user.connection_limit < 0 {
                anyhow::bail!(
                    "standalone.users[{index}] speed_limit/device_limit/connection_limit must not be negative"
                );
            }
            if !ids.insert(user.id) {
                anyhow::bail!("standalone.users[{index}].id duplicates {}", user.id);
            }
            if !uuids.insert(user.uuid.trim().to_string()) {
                anyhow::bail!("standalone.users[{index}].uuid duplicates another user");
            }
            // Naive keys billing attribution on the email
            // username; two users sharing one would be ambiguous.
            let email = user.email.trim().to_ascii_lowercase();
            if !email.is_empty() && !emails.insert(email) {
                anyhow::bail!(
                    "standalone.users[{index}].email duplicates another user; Naive username attribution would be ambiguous"
                );
            }
            // Password-auth protocols (Trojan/SS/AnyTLS/TUIC) key
            // billing attribution on the password alone.
            let password = user.password.as_str();
            if !password.is_empty() && !passwords.insert(password.to_string()) {
                anyhow::bail!(
                    "standalone.users[{index}].password duplicates another user; billing attribution would be ambiguous"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_machine_panel_config() {
        #[derive(Deserialize)]
        struct Wrapper {
            panel: PanelConfig,
        }

        let parsed: Wrapper = toml::from_str(
            r#"
                [panel]
                api = "https://xboard.example.com"
                key = "replace-me"
                machine_id = 9
            "#,
        )
        .expect("parse panel config");

        assert_eq!(parsed.panel.machine_id, 9);
        assert_eq!(parsed.panel.api, "https://xboard.example.com");
        assert_eq!(parsed.panel.key, "replace-me");
    }

    #[test]
    fn accepts_panel_field_aliases() {
        #[derive(Deserialize)]
        struct Wrapper {
            panel: PanelConfig,
        }

        let parsed: Wrapper = toml::from_str(
            r#"
                [panel]
                url = "https://xboard.example.com"
                token = "replace-me"
                machine_id = 9
            "#,
        )
        .expect("parse aliased panel config");

        assert_eq!(parsed.panel.api, "https://xboard.example.com");
        assert_eq!(parsed.panel.key, "replace-me");
    }

    #[test]
    fn routing_defaults_and_toggles_round_trip() {
        let parsed: AppConfig = toml::from_str(
            r#"
                [panel]
                api = "https://xboard.example.com"
                key = "k"
                machine_id = 1
            "#,
        )
        .expect("parse without routing section");
        assert_eq!(parsed.routing, RoutingConfig::default());
        assert!(parsed.routing.block_private);
        assert!(!parsed.routing.toggles().any());

        let parsed: AppConfig = toml::from_str(
            r#"
                [panel]
                api = "https://xboard.example.com"
                key = "k"
                machine_id = 1
                [routing]
                block_ads = true
                block_smtp = true
            "#,
        )
        .expect("parse with routing section");
        assert!(parsed.routing.block_ads && parsed.routing.block_smtp);
        assert!(parsed.routing.block_private);
        let rendered = toml::to_string_pretty(&parsed).expect("serialize");
        let reparsed: AppConfig = toml::from_str(&rendered).expect("reparse");
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn adaptive_traffic_reporting_defaults_on_and_round_trips_off() {
        let parsed: AppConfig = toml::from_str(
            r#"
                [panel]
                api = "https://xboard.example.com"
                key = "k"
                machine_id = 1
            "#,
        )
        .expect("parse without toggle");
        assert!(parsed.adaptive_traffic_reporting);

        let parsed: AppConfig = toml::from_str(
            r#"
                adaptive_traffic_reporting = false
                [panel]
                api = "https://xboard.example.com"
                key = "k"
                machine_id = 1
            "#,
        )
        .expect("parse with toggle off");
        assert!(!parsed.adaptive_traffic_reporting);
        let rendered = toml::to_string_pretty(&parsed).expect("serialize");
        assert!(rendered.contains("adaptive_traffic_reporting = false"));
        let reparsed: AppConfig = toml::from_str(&rendered).expect("reparse");
        assert_eq!(reparsed, parsed);
    }

    fn panel(api: &str, allow_insecure_panel: bool) -> PanelConfig {
        PanelConfig {
            panel_type: PanelType::Xboard,
            api: api.to_string(),
            key: "k".to_string(),
            machine_id: 1,
            allow_insecure_panel,
            ..PanelConfig::default()
        }
    }

    #[test]
    fn health_port_defaults_and_round_trips() {
        let parsed: AppConfig = toml::from_str(
            r#"
                [panel]
                api = "https://xboard.example.com"
                key = "k"
                machine_id = 1
            "#,
        )
        .expect("parse without health_port");
        assert_eq!(parsed.health_port, DEFAULT_HEALTH_PORT);

        for (raw, expected) in [("health_port = 0\n", 0), ("health_port = 65531\n", 65531)] {
            let parsed: AppConfig = toml::from_str(&format!(
                "{raw}[panel]\napi = \"https://xboard.example.com\"\nkey = \"k\"\nmachine_id = 1\n"
            ))
            .expect("parse with health_port");
            assert_eq!(parsed.health_port, expected);
            let rendered = toml::to_string_pretty(&parsed).expect("serialize");
            let reparsed: AppConfig = toml::from_str(&rendered).expect("reparse");
            assert_eq!(reparsed.health_port, expected);
        }

        // Out-of-range ports fail at parse time, never wrap.
        assert!(
            toml::from_str::<AppConfig>(
                "health_port = 65536\n[panel]\napi = \"https://xboard.example.com\"\nkey = \"k\"\nmachine_id = 1\n"
            )
            .is_err()
        );
    }

    #[test]
    fn panel_validate_rejects_empty_key_bad_id_and_embedded_secrets() {
        let mut config = panel("https://panel.example.com", false);
        config.key = "  ".to_string();
        assert!(config.validate().is_err());
        let mut config = panel("https://panel.example.com", false);
        config.machine_id = 0;
        assert!(config.validate().is_err());
        assert!(
            panel("https://user:pass@panel.example.com", false)
                .validate()
                .is_err()
        );
        assert!(
            panel("https://panel.example.com/?token=x", false)
                .validate()
                .is_err()
        );
        assert!(
            panel("https://panel.example.com/path", false)
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn panel_url_requires_https_by_default() {
        assert!(panel("https://panel.example.com", false).validate().is_ok());
        assert!(panel("http://panel.example.com", false).validate().is_err());
        assert!(panel("http://127.0.0.1:8080", true).validate().is_ok());
        assert!(panel("ftp://panel.example.com", true).validate().is_err());
        assert!(panel("not a url", true).validate().is_err());
    }

    #[test]
    fn node_mode_binding_parses_validates_and_round_trips() {
        let parsed: AppConfig = toml::from_str(
            r#"
                [panel]
                api = "https://xboard.example.com"
                key = "server-token"
                node_id = 7
                node_type = "vless"
            "#,
        )
        .expect("parse node mode");
        assert_eq!(parsed.panel.mode(), BindingMode::Node);
        assert_eq!(parsed.panel.describe(), "node_id=7");
        parsed.validate().expect("node mode validates");
        let rendered = toml::to_string_pretty(&parsed).expect("serialize");
        assert!(!rendered.contains("machine_id"), "{rendered}");
        let reparsed: AppConfig = toml::from_str(&rendered).expect("reparse");
        assert_eq!(reparsed, parsed);
        // Debug never carries the key.
        assert!(!format!("{:?}", parsed.panel).contains("server-token"));
    }

    #[test]
    fn binding_requires_exactly_one_id() {
        // PxBoard compatibility was removed: a pxboard binding
        // must fail loudly at parse time, never bind as xboard.
        assert!(
            toml::from_str::<AppConfig>(
                "[panel]\ntype = \"pxboard\"\napi = \"https://p.example.com\"\nkey = \"k\"\nmachine_id = 2\n"
            )
            .is_err()
        );
        // The surviving explicit spelling still parses.
        assert!(
            toml::from_str::<AppConfig>(
                "[panel]\ntype = \"xboard\"\napi = \"https://p.example.com\"\nkey = \"k\"\nmachine_id = 2\n"
            )
            .is_ok()
        );
        for raw in [
            // neither
            "[panel]\napi = \"https://p.example.com\"\nkey = \"k\"\n",
            // both
            "[panel]\napi = \"https://p.example.com\"\nkey = \"k\"\nmachine_id = 1\nnode_id = 2\n",
            // negative node id
            "[panel]\napi = \"https://p.example.com\"\nkey = \"k\"\nnode_id = -3\n",
            // bad node_type
            "[panel]\napi = \"https://p.example.com\"\nkey = \"k\"\nnode_id = 2\nnode_type = \"a b\"\n",
        ] {
            let parsed: AppConfig = toml::from_str(raw).expect("parse");
            assert!(parsed.validate().is_err(), "{raw}");
        }
    }

    #[test]
    fn standalone_toml_parses_and_validates() {
        let parsed: AppConfig = toml::from_str(
            r#"
                [standalone]
                enabled = true
                [standalone.node]
                protocol = "vless"
                server_port = 8443
                network = "ws"
                tls = 1
                [standalone.node.network_settings]
                path = "/ws"
                [[standalone.users]]
                id = 1
                uuid = "11111111-1111-1111-1111-111111111111"
                speed_limit = 100
            "#,
        )
        .expect("parse standalone");
        assert!(parsed.is_standalone());
        parsed.validate().expect("standalone validates");
        assert_eq!(
            parsed.standalone.as_ref().unwrap().users[0].speed_limit,
            100
        );

        // Standalone + panel binding is ambiguous: fail loud.
        let both: AppConfig = toml::from_str(
            r#"
                [panel]
                api = "https://p.example.com"
                key = "k"
                machine_id = 1
                [standalone]
                enabled = true
                [standalone.node]
                protocol = "vless"
                server_port = 8443
                [[standalone.users]]
                id = 1
                uuid = "u1"
            "#,
        )
        .expect("parse both");
        assert!(both.validate().is_err());

        // xbnode validation matrix: no users / dup id / dup uuid /
        // bad port / bad tls.
        for raw in [
            "[standalone]\nenabled = true\n[standalone.node]\nprotocol = \"vless\"\nserver_port = 8443\n",
            "[standalone]\nenabled = true\n[standalone.node]\nprotocol = \"vless\"\nserver_port = 0\n[[standalone.users]]\nid = 1\nuuid = \"u\"\n",
            "[standalone]\nenabled = true\n[standalone.node]\nprotocol = \"vless\"\nserver_port = 8443\ntls = 3\n[[standalone.users]]\nid = 1\nuuid = \"u\"\n",
            "[standalone]\nenabled = true\n[standalone.node]\nprotocol = \"vless\"\nserver_port = 8443\n[[standalone.users]]\nid = 1\nuuid = \"u\"\n[[standalone.users]]\nid = 1\nuuid = \"v\"\n",
            "[standalone]\nenabled = true\n[standalone.node]\nprotocol = \"vless\"\nserver_port = 8443\n[[standalone.users]]\nid = 1\nuuid = \"u\"\n[[standalone.users]]\nid = 2\nuuid = \"u\"\n",
        ] {
            let parsed: AppConfig = toml::from_str(raw).expect("parse");
            assert!(parsed.validate().is_err(), "{raw}");
        }
    }
    #[test]
    fn unknown_fields_and_huge_intervals_fail_loud() {
        // Typo'd security toggle must not silently stay off.
        assert!(AppConfig::parse(
            Path::new("config.toml"),
            "[panel]\napi = \"https://p.example.com\"\nkey = \"k\"\nmachine_id = 1\n[routing]\nblock_smtpp = true\n"
        )
        .is_err());
        assert!(AppConfig::parse(
            Path::new("config.toml"),
            "push_interval = 18446744073709551615\n[panel]\napi = \"https://p.example.com\"\nkey = \"k\"\nmachine_id = 1\n"
        )
        .is_err());
        assert_eq!(clamp_interval_seconds(u64::MAX), MAX_INTERVAL_SECONDS);
        assert_eq!(clamp_interval_seconds(0), MIN_INTERVAL_SECONDS);
    }
}
