//! xbnode-shaped YAML config (`config.yml`) loader.
//!
//! NodeRS instances natively use TOML, but xbnode operators carry a
//! `config.yml` with `panel.url/token/node_id`, an optional
//! `machine:` section, `standalone:`, `kernel.custom_config` and
//! friends. This loader maps that shape onto [`AppConfig`] so the
//! same file drives NodeRS: node mode, machine mode and standalone
//! local mode all work from YAML. Anything NodeRS cannot honor
//! (multi-instance `instances:`/`nodes:`, Go runtime tuning, WS
//! tuning away from the built-in defaults) fails loudly by name
//! instead of being silently ignored.

use anyhow::{Context, bail, ensure};
use serde_json::{Map, Value};

use crate::config::{AppConfig, PanelConfig, PanelType, RoutingConfig, StandaloneConfig};

/// Convert a YAML value to JSON with depth/size bounds. YAML keys
/// must be strings (JSON object keys); non-string keys are an error,
/// never stringified silently. Used for config sections and for
/// operator `custom_config` files.
pub(crate) fn yaml_to_json(value: serde_yaml::Value) -> anyhow::Result<Value> {
    fn convert(value: serde_yaml::Value, depth: usize) -> anyhow::Result<Value> {
        ensure!(depth <= 64, "YAML nesting is too deep");
        Ok(match value {
            serde_yaml::Value::Null => Value::Null,
            serde_yaml::Value::Bool(b) => Value::Bool(b),
            serde_yaml::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Value::from(i)
                } else if let Some(u) = n.as_u64() {
                    Value::from(u)
                } else if let Some(f) = n.as_f64() {
                    serde_json::Number::from_f64(f)
                        .map(Value::Number)
                        .unwrap_or(Value::Null)
                } else {
                    Value::Null
                }
            }
            serde_yaml::Value::String(s) => Value::String(s),
            serde_yaml::Value::Sequence(items) => {
                ensure!(items.len() <= 100_000, "YAML sequence is too large");
                Value::Array(
                    items
                        .into_iter()
                        .map(|item| convert(item, depth + 1))
                        .collect::<anyhow::Result<Vec<_>>>()?,
                )
            }
            serde_yaml::Value::Mapping(mapping) => {
                ensure!(mapping.len() <= 100_000, "YAML mapping is too large");
                let mut object = Map::new();
                for (key, item) in mapping {
                    let key = key
                        .as_str()
                        .context("YAML mapping keys must be strings")?
                        .to_string();
                    object.insert(key, convert(item, depth + 1)?);
                }
                Value::Object(object)
            }
            serde_yaml::Value::Tagged(tagged) => convert(tagged.value, depth + 1)?,
        })
    }
    convert(value, 0)
}

fn as_object<'a>(value: &'a Value, what: &str) -> anyhow::Result<&'a Map<String, Value>> {
    value
        .as_object()
        .with_context(|| format!("{what} must be a mapping"))
}

fn string_field(object: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| object.get(*key))
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn i64_field(object: &Map<String, Value>, key: &str) -> Option<i64> {
    object.get(key).and_then(|value| match value {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    })
}

fn bool_field(object: &Map<String, Value>, key: &str) -> Option<bool> {
    object.get(key).and_then(Value::as_bool)
}

fn reject_unknown(object: &Map<String, Value>, known: &[&str], what: &str) -> anyhow::Result<()> {
    for key in object.keys() {
        ensure!(
            known.contains(&key.as_str()),
            "{what} field {key:?} is not supported in NodeRS YAML config"
        );
    }
    Ok(())
}

/// Resolve a `token_env` indirection (xbnode credentials.env shape):
/// the secret comes from the process environment, never the file.
fn env_token(object: &Map<String, Value>, what: &str) -> anyhow::Result<Option<String>> {
    let Some(name) = string_field(object, &["token_env"]) else {
        return Ok(None);
    };
    ensure!(
        name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !name.is_empty(),
        "{what}.token_env is not a valid environment variable name"
    );
    match std::env::var(&name) {
        Ok(value) if !value.trim().is_empty() => Ok(Some(value)),
        _ => bail!("{what}.token_env names environment variable {name}, which is unset or empty"),
    }
}

pub(crate) fn parse_yaml_config(raw: &str) -> anyhow::Result<AppConfig> {
    ensure!(raw.len() <= 4 * 1024 * 1024, "YAML config is too large");
    let yaml: serde_yaml::Value = serde_yaml::from_str(raw).context("invalid YAML syntax")?;
    let root = yaml_to_json(yaml)?;
    let root = as_object(&root, "config root")?.clone();
    reject_unknown(
        &root,
        &[
            "health_port",
            "panel",
            "machine",
            "standalone",
            "kernel",
            "cert",
            "log",
            "node",
            "ws",
            "runtime",
            "routing",
            "allow_insecure_panel",
            "push_interval",
            "pull_interval",
            "adaptive_traffic_reporting",
            "instances",
            "nodes",
        ],
        "config",
    )?;
    if root.contains_key("instances") || root.contains_key("nodes") {
        bail!(
            "YAML instances:/nodes: multi-binding configs are not supported in one NodeRS \
             process; bind each machine/node as its own instance (rsnode bind add-machine / \
             add-node) or split the file"
        );
    }
    if let Some(runtime) = root.get("runtime") {
        let runtime = as_object(runtime, "runtime")?;
        if runtime.values().any(|v| !v.is_null()) {
            bail!("runtime.gomemlimit/gogc are Go runtime tuning and have no NodeRS equivalent");
        }
    }
    if let Some(ws) = root.get("ws") {
        // Built-in WS behaviour matches xbnode defaults (ping 10s,
        // handshake 15s, backoff 1s..60s); only deviations error.
        let ws = as_object(ws, "ws")?;
        reject_unknown(
            ws,
            &[
                "status_interval",
                "handshake_timeout",
                "backoff_initial",
                "backoff_max",
                "discovery_interval",
            ],
            "ws",
        )?;
        for (key, default) in [
            ("status_interval", 10),
            ("handshake_timeout", 15),
            ("backoff_initial", 1),
            ("backoff_max", 60),
        ] {
            if let Some(value) = i64_field(ws, key)
                && value != 0
                && value != default
            {
                bail!(
                    "ws.{key}={value} is not supported; NodeRS uses the xbnode default {default}"
                );
            }
        }
    }

    let mut config = AppConfig {
        health_port: match i64_field(&root, "health_port") {
            Some(port) => u16::try_from(port).context("health_port must be between 0 and 65535")?,
            None => crate::config::DEFAULT_HEALTH_PORT,
        },
        panel: PanelConfig::default(),
        routing: RoutingConfig::default(),
        standalone: None,
        local_cert: None,
        push_interval: None,
        pull_interval: None,
        adaptive_traffic_reporting: true,
    };

    if let Some(routing) = root.get("routing") {
        config.routing =
            serde_json::from_value(routing.clone()).context("parse routing section")?;
    }

    if let Some(kernel) = root.get("kernel") {
        let kernel = as_object(kernel, "kernel")?;
        reject_unknown(
            kernel,
            &[
                "type",
                "config_dir",
                "log_level",
                "geo_data_dir",
                "custom_config",
                "custom_outbound",
                "custom_route",
                "block_ads",
                "block_bt_proto",
                "block_pt_tracker",
                "block_smtp",
                "block_antivirus",
                "block_competitor",
                "block_abuse",
            ],
            "kernel",
        )?;
        if let Some(kind) = string_field(kernel, &["type"]) {
            ensure!(
                matches!(
                    kind.to_ascii_lowercase().as_str(),
                    "singbox" | "xray" | "aerion"
                ),
                "kernel.type {kind:?} is not supported (NodeRS is a single Aerion kernel)"
            );
        }
        if let Some(custom) = string_field(kernel, &["custom_config"]) {
            config.routing.custom_config = Some(custom);
        }
        if let Some(dir) = string_field(kernel, &["geo_data_dir"]) {
            config.routing.geo_data_dir = Some(dir);
        }
        for (key, slot) in [
            ("block_ads", &mut config.routing.block_ads),
            ("block_bt_proto", &mut config.routing.block_bt_proto),
            ("block_pt_tracker", &mut config.routing.block_pt_tracker),
            ("block_smtp", &mut config.routing.block_smtp),
            ("block_antivirus", &mut config.routing.block_antivirus),
            ("block_competitor", &mut config.routing.block_competitor),
            ("block_abuse", &mut config.routing.block_abuse),
        ] {
            if let Some(value) = bool_field(kernel, key) {
                *slot = value;
            }
        }
        if let Some(outbounds) = kernel.get("custom_outbound") {
            config.routing.custom_outbounds = outbounds
                .as_array()
                .context("kernel.custom_outbound must be a list")?
                .clone();
        }
        if let Some(routes) = kernel.get("custom_route") {
            config.routing.custom_routes = routes
                .as_array()
                .context("kernel.custom_route must be a list")?
                .clone();
        }
    }

    if let Some(enabled) = bool_field(&root, "adaptive_traffic_reporting") {
        config.adaptive_traffic_reporting = enabled;
    }
    if let Some(node) = root.get("node") {
        let node = as_object(node, "node")?;
        reject_unknown(
            node,
            &[
                "push_interval",
                "pull_interval",
                "adaptive_traffic_reporting",
                "track_interval",
                "device_report_interval",
            ],
            "node",
        )?;
        config.push_interval = positive_interval(node, "push_interval")?;
        config.pull_interval = positive_interval(node, "pull_interval")?;
        if let Some(enabled) = bool_field(node, "adaptive_traffic_reporting") {
            config.adaptive_traffic_reporting = enabled;
        }
        // Track (10s) and device report (30s) cadences are built
        // in at the xbnode defaults; deviations fail loud.
        for (key, default) in [("track_interval", 10), ("device_report_interval", 30)] {
            if let Some(value) = i64_field(node, key)
                && value != 0
                && value != default
            {
                bail!(
                    "node.{key}={value} is not supported; NodeRS uses the xbnode default {default}"
                );
            }
        }
    }
    if config.push_interval.is_none() {
        config.push_interval = positive_interval(&root, "push_interval")?;
    }
    if config.pull_interval.is_none() {
        config.pull_interval = positive_interval(&root, "pull_interval")?;
    }

    if let Some(cert) = root.get("cert") {
        ensure!(cert.is_object(), "cert must be a mapping");
        config.local_cert = Some(cert.clone());
    }

    if let Some(standalone) = root.get("standalone") {
        let standalone: StandaloneConfig =
            serde_json::from_value(standalone.clone()).context("parse standalone section")?;
        config.standalone = Some(standalone);
    }

    let mut panel = PanelConfig::default();
    if let Some(panel_value) = root.get("panel") {
        let object = as_object(panel_value, "panel")?;
        reject_unknown(
            object,
            &[
                "url",
                "api",
                "token",
                "key",
                "token_env",
                "node_id",
                "node_type",
                "machine_id",
                "type",
                "allow_insecure_panel",
            ],
            "panel",
        )?;
        panel.api = string_field(object, &["url", "api"]).unwrap_or_default();
        panel.key = match env_token(object, "panel")? {
            Some(token) => token,
            None => string_field(object, &["token", "key"]).unwrap_or_default(),
        };
        panel.node_id = i64_field(object, "node_id").filter(|id| *id != 0);
        panel.machine_id = i64_field(object, "machine_id").unwrap_or(0);
        panel.node_type = string_field(object, &["node_type"]).unwrap_or_default();
        if let Some(kind) = string_field(object, &["type"]) {
            panel.panel_type = match kind.to_ascii_lowercase().as_str() {
                "xboard" => PanelType::Xboard,
                "pxboard" => PanelType::Pxboard,
                other => bail!("panel.type {other:?} is not supported (xboard or pxboard)"),
            };
        }
        panel.allow_insecure_panel = bool_field(object, "allow_insecure_panel").unwrap_or(false);
    }
    if let Some(machine_value) = root.get("machine") {
        let object = as_object(machine_value, "machine")?;
        reject_unknown(object, &["machine_id", "token", "token_env"], "machine")?;
        // xbnode machine mode: panel.node_id and panel.token are
        // ignored; the machine token authenticates.
        panel.machine_id = i64_field(object, "machine_id").unwrap_or(0);
        panel.node_id = None;
        panel.node_type.clear();
        if let Some(token) = env_token(object, "machine")? {
            panel.key = token;
        } else if let Some(token) = string_field(object, &["token"]) {
            panel.key = token;
        }
    }
    if let Some(allow) = bool_field(&root, "allow_insecure_panel") {
        panel.allow_insecure_panel = allow;
    }
    config.panel = panel;
    Ok(config)
}

fn positive_interval(object: &Map<String, Value>, key: &str) -> anyhow::Result<Option<u64>> {
    match i64_field(object, key) {
        None | Some(0) => Ok(None),
        Some(value) if value > 0 => Ok(Some(value as u64)),
        Some(_) => bail!("{key} must be a positive number of seconds"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BindingMode;

    #[test]
    fn yaml_node_mode_shape() {
        let config = parse_yaml_config(
            "panel:\n  url: \"https://panel.example.com\"\n  token: \"server-token\"\n  node_id: 5\n  node_type: vless\nkernel:\n  type: singbox\n",
        )
        .expect("parse");
        assert_eq!(config.panel.mode(), BindingMode::Node);
        assert_eq!(config.panel.node_id, Some(5));
        assert_eq!(config.panel.node_type, "vless");
        config.validate().expect("validates");
    }

    #[test]
    fn yaml_machine_mode_shape_ignores_panel_token_and_node() {
        let config = parse_yaml_config(
            "panel:\n  url: \"https://panel.example.com\"\n  token: \"ignored\"\n  node_id: 5\nmachine:\n  machine_id: 2\n  token: \"machine-token\"\n",
        )
        .expect("parse");
        assert_eq!(config.panel.mode(), BindingMode::Machine);
        assert_eq!(config.panel.machine_id, 2);
        assert_eq!(config.panel.key, "machine-token");
        config.validate().expect("validates");
    }

    #[test]
    fn yaml_standalone_shape() {
        let config = parse_yaml_config(
            "standalone:\n  enabled: true\n  node:\n    protocol: \"vless\"\n    server_port: 8443\n    network: \"ws\"\n    tls: 1\n    network_settings:\n      path: \"/ws\"\n  users:\n    - id: 1\n      uuid: \"11111111-1111-1111-1111-111111111111\"\nkernel:\n  type: xray\ncert:\n  cert_mode: none\n",
        )
        .expect("parse");
        assert!(config.is_standalone());
        config.validate().expect("validates");
        assert_eq!(config.standalone.as_ref().unwrap().node.protocol, "vless");
        assert!(config.local_cert.is_some());
    }

    #[test]
    fn yaml_kernel_custom_config_and_toggles() {
        let config = parse_yaml_config(
            "panel:\n  url: \"https://panel.example.com\"\n  token: \"t\"\n  node_id: 1\nkernel:\n  custom_config: \"/etc/xboard-node/custom.json\"\n  block_ads: true\n  block_smtp: true\nhealth_port: 65531\n",
        )
        .expect("parse");
        assert_eq!(
            config.routing.custom_config.as_deref(),
            Some("/etc/xboard-node/custom.json")
        );
        assert!(config.routing.block_ads && config.routing.block_smtp);
        assert_eq!(config.health_port, 65531);
    }

    #[test]
    fn yaml_unsupported_shapes_fail_loud() {
        for raw in [
            "instances:\n  - panel:\n      url: \"https://p.example.com\"\n",
            "nodes:\n  - node_id: 1\n",
            "runtime:\n  gomemlimit: \"30MiB\"\n",
            "panel:\n  url: \"https://p.example.com\"\n  token: \"t\"\n  node_id: 1\n  bogus: 1\n",
            "bogus_top: 1\n",
        ] {
            assert!(parse_yaml_config(raw).is_err(), "{raw}");
        }
    }
}
