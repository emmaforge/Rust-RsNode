//! Standalone local mode conversion (xbnode parity): turn the
//! operator's local node + users into the same
//! [`NodeConfigResponse`] / [`PanelUser`] shapes the panel path
//! produces, so protocol, routing, cert and limiter code is shared
//! verbatim. No panel is ever contacted in this mode.

use anyhow::{Context, bail, ensure};
use serde_json::{Map, Value, json};

use crate::config::{StandaloneConfig, StandaloneCustomRouteRule};
use crate::panel::{CertConfig, NodeConfigResponse, PanelUser, RouteConfig, RouteMatch};

pub(crate) fn node_config(
    standalone: &StandaloneConfig,
    local_cert: Option<&Value>,
) -> anyhow::Result<NodeConfigResponse> {
    let node = &standalone.node;
    // Standalone has no sudoku/flux settings surface; accepting
    // the protocol here only failed later with a misleading
    // "missing settings" that no config could satisfy.
    ensure!(
        !matches!(
            node.protocol.trim().to_ascii_lowercase().as_str(),
            "sudoku" | "flux"
        ),
        "standalone mode does not support protocol {} (no sudoku/flux settings surface); use panel mode for it",
        node.protocol.trim()
    );
    ensure!(
        !node.accept_proxy_protocol,
        "standalone.node.accept_proxy_protocol is not supported by this build yet"
    );
    let mut config = NodeConfigResponse {
        protocol: node.protocol.trim().to_string(),
        listen_ip: node.listen_ip.clone(),
        server_port: node.server_port,
        network: node.network.clone(),
        network_settings: node.network_settings.clone(),
        server_name: node.server_name.clone(),
        tls: Some(json!(node.tls)),
        host: node.host.clone(),
        cipher: node.cipher.clone(),
        plugin: node.plugin.clone(),
        plugin_opts: node.plugin_opts.clone(),
        server_key: node.server_key.clone(),
        flow: node.flow.clone(),
        decryption: node.decryption.clone(),
        version: (node.version != 0).then(|| json!(node.version)),
        up_mbps: (node.up_mbps != 0).then(|| json!(node.up_mbps)),
        down_mbps: (node.down_mbps != 0).then(|| json!(node.down_mbps)),
        congestion_control: node.congestion_control.clone(),
        masquerade: node.masquerade.clone(),
        traffic_pattern: node.traffic_pattern.clone(),
        ..NodeConfigResponse::default()
    };
    if let Some(settings) = &node.tls_settings {
        config.tls_settings = crate::panel::decode_panel_object(settings.clone(), "tls")
            .context("standalone.node.tls_settings is not a valid TLS settings object")?;
    }
    if let Some(settings) = &node.reality_settings {
        config.reality_settings = crate::panel::decode_panel_object(settings.clone(), "tls")
            .context("standalone.node.reality_settings is not a valid Reality settings object")?;
    }
    if !node.obfs.trim().is_empty() {
        config.obfs = Some(json!(node.obfs.trim()));
        config.is_obfs = true;
    }
    config.obfs_password = node.obfs_password.clone();
    if !node.transport.trim().is_empty() {
        config.transport = Some(json!(node.transport.trim()));
    }
    if !node.padding_scheme.trim().is_empty() {
        config.padding_scheme = node
            .padding_scheme
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect();
    }
    config.routes = node
        .routes
        .iter()
        .map(|route| RouteConfig {
            id: route.id,
            match_value: Some(RouteMatch::Strings(route.match_value.clone())),
            action: route.action.clone(),
            action_value: route.action_value.clone(),
            extra: Default::default(),
        })
        .collect();
    // Structured custom_route_rules compile through the same
    // sing-box-style custom route compiler as panel custom_routes,
    // ahead of any raw custom_routes (xbnode order: structured
    // first).
    let mut custom_routes = Vec::new();
    for rule in &node.custom_route_rules {
        if rule.disabled {
            continue;
        }
        custom_routes.push(structured_rule_to_custom_route(rule)?);
    }
    custom_routes.extend(node.custom_routes.iter().cloned());
    config.custom_routes = custom_routes;
    config.custom_outbounds = node.custom_outbounds.clone();
    if let Some(multiplex) = &node.multiplex {
        config.multiplex = Some(serde_json::to_value(multiplex)?);
    }
    let cert = standalone.cert.as_ref().or(local_cert);
    if let Some(cert) = cert {
        config.cert_config = Some(
            crate::panel::decode_panel_object::<CertConfig>(cert.clone(), "cert")
                .context("standalone cert section is not a valid cert config")?,
        );
    }
    Ok(config)
}

pub(crate) fn users(standalone: &StandaloneConfig) -> Vec<PanelUser> {
    standalone
        .users
        .iter()
        .map(|user| PanelUser {
            id: user.id,
            uuid: user.uuid.trim().to_string(),
            password: user.password.clone(),
            email: user.email.trim().to_string(),
            speed_limit: user.speed_limit,
            device_limit: user.device_limit,
            connection_limit: user.connection_limit,
            ..PanelUser::default()
        })
        .collect()
}

/// Translate one structured rule (xbnode `custom_route_rules`) to a
/// sing-box-style custom route object for the shared compiler.
fn structured_rule_to_custom_route(rule: &StandaloneCustomRouteRule) -> anyhow::Result<Value> {
    let mut object = Map::new();
    let m = &rule.match_value;
    let mut put_list = |key: &str, values: &[String]| {
        if !values.is_empty() {
            object.insert(
                key.to_string(),
                Value::Array(values.iter().cloned().map(Value::String).collect()),
            );
        }
    };
    put_list("domain", &m.domains);
    put_list("domain_suffix", &m.domain_suffixes);
    put_list("ip_cidr", &m.ip_cidrs);
    put_list("port", &m.ports);
    put_list("network", &m.networks);
    put_list("source_ip_cidr", &m.source_cidrs);
    put_list("source_port", &m.source_ports);
    // An empty match compiles to an unconditional (catch-all)
    // rule: a typo'd match key would block/route ALL traffic.
    // Fail loud instead (unknown keys are also rejected at
    // parse time via deny_unknown_fields).
    ensure!(
        !object.is_empty(),
        "custom_route_rules entry {:?} has an empty match; refusing to compile a catch-all rule (check match keys: domains, domain_suffixes, ip_cidrs, ports, networks, source_cidrs, source_ports)",
        rule.name.trim()
    );
    let action = rule.action.action_type.trim().to_ascii_lowercase();
    let label = if rule.name.trim().is_empty() {
        "custom_route_rules entry".to_string()
    } else {
        format!("custom_route_rules entry {:?}", rule.name.trim())
    };
    match action.as_str() {
        "direct" => {
            object.insert("action".into(), json!("direct"));
        }
        "block" | "reject" => {
            object.insert("action".into(), json!("reject"));
        }
        "route" | "proxy" => {
            let target = rule.action.target.trim();
            ensure!(
                !target.is_empty(),
                "{label} action route needs a target outbound tag"
            );
            object.insert("outbound".into(), json!(target));
        }
        "" => bail!("{label} is missing action.type (direct, block or route)"),
        other => bail!("{label} has unsupported action.type {other:?}"),
    }
    Ok(Value::Object(object))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use std::path::Path;

    fn standalone_from_toml(raw: &str) -> AppConfig {
        AppConfig::parse(Path::new("config.toml"), raw).expect("parse config")
    }

    #[test]
    fn converts_node_users_routes_and_multiplex() {
        let config = standalone_from_toml(
            r#"
                [standalone]
                enabled = true
                [standalone.node]
                protocol = "vless"
                server_port = 8443
                network = "ws"
                tls = 1
                server_name = "example.com"
                [standalone.node.network_settings]
                path = "/ws"
                [standalone.node.multiplex]
                enabled = true
                protocol = "smux"
                padding = true
                [[standalone.node.routes]]
                id = 1
                match = ["geosite:cn"]
                action = "direct"
                [[standalone.node.custom_route_rules]]
                name = "block-ads"
                [standalone.node.custom_route_rules.match]
                domain_suffixes = ["ads.example.com"]
                ports = ["443"]
                [standalone.node.custom_route_rules.action]
                type = "block"
                [[standalone.node.custom_route_rules]]
                name = "off"
                disabled = true
                [standalone.node.custom_route_rules.match]
                domains = ["x.example.com"]
                [standalone.node.custom_route_rules.action]
                type = "direct"
                [[standalone.users]]
                id = 1
                uuid = "11111111-1111-1111-1111-111111111111"
                speed_limit = 50
                device_limit = 2
            "#,
        );
        let standalone = config.standalone.as_ref().unwrap();
        let node = node_config(standalone, None).expect("convert");
        assert_eq!(node.protocol, "vless");
        assert_eq!(node.server_port, 8443);
        assert_eq!(node.tls_mode(), 1);
        assert_eq!(node.routes.len(), 1);
        // Disabled structured rule dropped, enabled one translated.
        assert_eq!(node.custom_routes.len(), 1);
        assert_eq!(node.custom_routes[0]["action"], json!("reject"));
        assert_eq!(
            node.custom_routes[0]["domain_suffix"],
            json!(["ads.example.com"])
        );
        assert_eq!(node.multiplex.as_ref().unwrap()["enabled"], json!(true));
        let users = users(standalone);
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].speed_limit, 50);
        assert_eq!(users[0].device_limit, 2);
    }

    #[test]
    fn structured_rule_route_needs_target_and_known_action() {
        let config = standalone_from_toml(
            r#"
                [standalone]
                enabled = true
                [standalone.node]
                protocol = "trojan"
                server_port = 443
                [[standalone.node.custom_route_rules]]
                [standalone.node.custom_route_rules.match]
                domains = ["a.example.com"]
                [standalone.node.custom_route_rules.action]
                type = "route"
                [[standalone.users]]
                id = 1
                uuid = "u1"
            "#,
        );
        assert!(node_config(config.standalone.as_ref().unwrap(), None).is_err());
    }
    #[test]
    fn standalone_naive_user_fields_convert_and_old_configs_still_parse() {
        // M6: email (Naive username) and connection_limit must
        // reach the PanelUser shape; configs written before the
        // fields existed keep parsing with defaults.
        let config = standalone_from_toml(
            r#"
                [standalone]
                enabled = true
                [standalone.node]
                protocol = "naive"
                server_port = 443
                tls = 1
                server_name = "example.com"
                [[standalone.users]]
                id = 1
                uuid = "11111111-1111-1111-1111-111111111111"
                password = "naive-secret"
                email = "alice@example.com"
                connection_limit = 8
                [[standalone.users]]
                id = 2
                uuid = "22222222-2222-2222-2222-222222222222"
            "#,
        );
        let standalone = config.standalone.as_ref().unwrap();
        standalone.validate().expect("validate standalone");
        let users = users(standalone);
        assert_eq!(users[0].email, "alice@example.com");
        assert_eq!(users[0].connection_limit, 8);
        // Old-shape user: defaults, not a parse error.
        assert_eq!(users[1].email, "");
        assert_eq!(users[1].connection_limit, 0);
    }
}
