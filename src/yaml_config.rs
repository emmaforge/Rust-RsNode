//! xbnode-shaped YAML config (`config.yml`) loader.
//!
//! RsNode instances natively use TOML, but xbnode operators carry a
//! `config.yml` with `panel.url/token/node_id`, an optional
//! `machine:` section, `standalone:`, `kernel.custom_config` and
//! friends. This loader maps that shape onto [`AppConfig`] so the
//! same file drives RsNode: node mode, machine mode and standalone
//! local mode all work from YAML. Anything RsNode cannot honor
//! (multi-instance `instances:`/`nodes:`, Go runtime tuning, WS
//! tuning away from the built-in defaults) fails loudly by name
//! instead of being silently ignored.

use anyhow::{Context, bail, ensure};
use serde::de::DeserializeSeed as _;
use serde_json::{Map, Value};

use crate::config::{AppConfig, PanelConfig, PanelType, RoutingConfig, StandaloneConfig};

/// Total expanded-node budget for one YAML document. Anchors/
/// aliases replay their target on every use, so a small file
/// can expand to billions of nodes (billion-laughs); per-
/// sequence/mapping caps alone do not bound that. Counting
/// during deserialization aborts the expansion as soon as the
/// budget is crossed, before the tree is materialised.
const MAX_YAML_NODES: usize = 200_000;
const MAX_YAML_DEPTH: usize = 64;
const MAX_YAML_CONTAINER: usize = 100_000;
const MAX_YAML_STRING_BYTES: usize = 16 * 1024 * 1024;

#[derive(Default)]
struct YamlBudget {
    nodes: std::cell::Cell<usize>,
    string_bytes: std::cell::Cell<usize>,
}

impl YamlBudget {
    fn charge_node<E: serde::de::Error>(&self) -> Result<(), E> {
        let nodes = self.nodes.get() + 1;
        if nodes > MAX_YAML_NODES {
            return Err(E::custom(
                "YAML document expands beyond the total node budget (alias amplification?)",
            ));
        }
        self.nodes.set(nodes);
        Ok(())
    }
    fn charge_string<E: serde::de::Error>(&self, len: usize) -> Result<(), E> {
        let total = self.string_bytes.get().saturating_add(len);
        if total > MAX_YAML_STRING_BYTES {
            return Err(E::custom("YAML document string data is too large"));
        }
        self.string_bytes.set(total);
        Ok(())
    }
}

struct BudgetedValue<'a> {
    budget: &'a YamlBudget,
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for BudgetedValue<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_YAML_DEPTH {
            return Err(serde::de::Error::custom("YAML nesting is too deep"));
        }
        self.budget.charge_node::<D::Error>()?;
        deserializer.deserialize_any(BudgetedVisitor {
            budget: self.budget,
            depth: self.depth,
        })
    }
}

struct BudgetedVisitor<'a> {
    budget: &'a YamlBudget,
    depth: usize,
}

impl<'de> serde::de::Visitor<'de> for BudgetedVisitor<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any YAML value")
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("YAML non-finite numbers (.inf/.nan) are not supported"))
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Value, E> {
        self.budget.charge_string::<E>(value.len())?;
        Ok(Value::String(value.to_string()))
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Value, E> {
        self.budget.charge_string::<E>(value.len())?;
        Ok(Value::String(value))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Option layer does not add a node of its own.
        BudgetedValue {
            budget: self.budget,
            depth: self.depth,
        }
        .deserialize(deserializer)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(BudgetedValue {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            items.push(item);
            if items.len() > MAX_YAML_CONTAINER {
                return Err(serde::de::Error::custom("YAML sequence is too large"));
            }
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key_seed(BudgetedKey {
            budget: self.budget,
        })? {
            // audit31 M31-C5: merge keys expand after the
            // budgeted parse (explicit keys win); explicit
            // duplicates still collide here.
            if object.contains_key(&key) {
                // audit20 L01: bounded key in the error/log.
                let bounded: String = key.chars().take(64).collect();
                return Err(serde::de::Error::custom(format!(
                    "YAML mapping has duplicate key {bounded:?} (len {})",
                    key.len()
                )));
            }
            let item = map.next_value_seed(BudgetedValue {
                budget: self.budget,
                depth: self.depth + 1,
            })?;
            object.insert(key, item);
            if object.len() > MAX_YAML_CONTAINER {
                return Err(serde::de::Error::custom("YAML mapping is too large"));
            }
        }
        Ok(Value::Object(object))
    }

    fn visit_enum<A: serde::de::EnumAccess<'de>>(self, _data: A) -> Result<Value, A::Error> {
        Err(serde::de::Error::custom(
            "YAML tagged values are not supported",
        ))
    }
}

struct BudgetedKey<'a> {
    budget: &'a YamlBudget,
}

impl<'de> serde::de::DeserializeSeed<'de> for BudgetedKey<'_> {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<String, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        self.budget.charge_node::<D::Error>()?;
        deserializer.deserialize_any(BudgetedKeyVisitor {
            budget: self.budget,
        })
    }
}

struct BudgetedKeyVisitor<'a> {
    budget: &'a YamlBudget,
}

impl<'de> serde::de::Visitor<'de> for BudgetedKeyVisitor<'_> {
    type Value = String;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a YAML string mapping key")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<String, E> {
        self.budget.charge_string::<E>(value.len())?;
        Ok(value.to_string())
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<String, E> {
        self.budget.charge_string::<E>(value.len())?;
        Ok(value)
    }
}

// Parse YAML straight to JSON under the total expanded-node
// budget (see MAX_YAML_NODES). Mapping keys must be strings
// and duplicates are an error, never stringified or
// overwritten silently. Used for config files and operator
// custom_config files.

pub(crate) fn parse_yaml_to_json_budgeted(raw: &str) -> anyhow::Result<Value> {
    // audit31 M31-C5: YAML merge keys (`<<: *anchor`) expand
    // like xbnode/Go yaml (explicit keys win, sequence
    // first-wins) instead of rejecting the whole config;
    // expansion is after the budgeted parse, so alias replay
    // is charged per expanded node first.
    let budget = YamlBudget::default();
    let mut documents = serde_yaml::Deserializer::from_str(raw);
    let document = documents.next().context("YAML document is empty")?;
    let mut value = BudgetedValue {
        budget: &budget,
        depth: 0,
    }
    .deserialize(document)
    .map_err(|error: serde_yaml::Error| anyhow::anyhow!("{error}"))?;
    ensure!(
        documents.next().is_none(),
        "YAML document has trailing content after the first value"
    );
    apply_json_merge(&mut value, false)?;
    Ok(value)
}

/// audit32 M7: alias spellings of one Flux channel field
/// (mirror of Aerion flux::config groups; the panel
/// coalesce accepts the canonical names chosen here).
const FLUX_CHANNEL_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    (
        "server",
        &[
            "server",
            "connect_host",
            "connect-host",
            "connectHost",
            "host",
        ],
    ),
    (
        "ports",
        &[
            "ports",
            "connect_ports",
            "connect-ports",
            "connectPorts",
            "port",
        ],
    ),
    ("ip_version", &["ip_version", "ip-version", "ipVersion"]),
    ("resolved_v4", &["resolved_v4", "resolved-v4", "resolvedV4"]),
    ("resolved_v6", &["resolved_v6", "resolved-v6", "resolvedV6"]),
    ("transport", &["transport", "network"]),
    ("http_mode", &["http_mode", "http-mode", "httpMode"]),
    ("http_host", &["http_host", "http-host", "httpHost"]),
    ("http_path", &["http_path", "http-path", "httpPath", "path"]),
    (
        "http_headers",
        &["http_headers", "http-headers", "httpHeaders", "headers"],
    ),
    (
        "sni",
        &[
            "sni",
            "servername",
            "server_name",
            "server-name",
            "serverName",
        ],
    ),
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
    ("public_key", &["public_key", "public-key", "publicKey"]),
    ("tls_binding", &["tls_binding", "tls-binding", "tlsBinding"]),
    ("listen_ip", &["listen_ip", "listenIp", "listen-ip"]),
    (
        "listen_ports",
        &["listen_ports", "listenPorts", "listen-ports"],
    ),
    ("cert_mode", &["cert_mode", "certMode", "cert-mode"]),
    ("cert_path", &["cert_path", "certPath", "cert-path"]),
    ("key_path", &["key_path", "keyPath", "key-path"]),
    ("private_key", &["private_key", "privateKey", "private-key"]),
];

const FLUX_ENABLED_KEYS: &[&str] = &["enabled", "Enabled", "ENABLED", "enable"];
const FLUX_DISABLED_KEYS: &[&str] = &["disabled", "Disabled", "DISABLED"];

fn flux_bool_spelling(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()).map(|f| f != 0.0),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" | "enabled" => Some(true),
            "false" | "no" | "off" | "0" | "none" | "disabled" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn flux_is_placeholder(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

fn flux_explicit_state(map: &Map<String, Value>) -> (Option<bool>, bool) {
    let mut state: Option<bool> = None;
    let mut conflict = false;
    for key in FLUX_ENABLED_KEYS {
        if let Some(b) = map.get(*key).and_then(flux_bool_spelling) {
            conflict |= state.is_some_and(|s| s != b);
            state = Some(b);
        }
    }
    for key in FLUX_DISABLED_KEYS {
        if let Some(b) = map.get(*key).and_then(flux_bool_spelling) {
            conflict |= state.is_some_and(|s| s == b);
            state = Some(!b);
        }
    }
    (state, conflict)
}

/// audit33 M6: effective disabled state after merge
/// expansion (mirror of Aerion flux::config). Explicit
/// placeholder/unrecognised state never short-circuits
/// on a merged disabled; explicit recognised state
/// decides; otherwise the post-merge state decides.
fn flux_effective_disabled(
    map: &Map<String, Value>,
    explicit: &std::collections::HashSet<String>,
) -> bool {
    let mut state: Option<bool> = None;
    let mut conflict = false;
    for (keys, invert) in [(FLUX_ENABLED_KEYS, false), (FLUX_DISABLED_KEYS, true)] {
        for key in keys {
            if !explicit.contains(*key) {
                continue;
            }
            if let Some(v) = map.get(*key) {
                match flux_bool_spelling(v) {
                    Some(b) => {
                        let b = b ^ invert;
                        conflict |= state.is_some_and(|s| s != b);
                        state = Some(b);
                    }
                    None => return false,
                }
            }
        }
    }
    if conflict {
        return false;
    }
    if let Some(b) = state {
        return !b;
    }
    let (merged_state, merged_conflict) = flux_explicit_state(map);
    merged_state == Some(false) && !merged_conflict
}

/// audit32 M7: coalesce alias spellings after merge
/// expansion in a `channels:` item -- explicit spelling
/// wins over merged, sequence merges first-wins per
/// field, enabled/disabled inverse spellings follow the
/// same rule. Conflicting explicit spellings fail loud.
fn coalesce_flux_channel_aliases(
    map: &mut Map<String, Value>,
    explicit: &std::collections::HashSet<String>,
    merged_order: &[String],
) -> anyhow::Result<()> {
    let (explicit_state, unrecognised_explicit, placeholder_explicit) = {
        let mut state: Option<bool> = None;
        let mut conflict = false;
        let mut unrecognised = false;
        let mut placeholder = false;
        for (keys, invert) in [(FLUX_ENABLED_KEYS, false), (FLUX_DISABLED_KEYS, true)] {
            for key in keys {
                if !explicit.contains(*key) {
                    continue;
                }
                if let Some(v) = map.get(*key) {
                    match flux_bool_spelling(v) {
                        Some(b) => {
                            let b = b ^ invert;
                            conflict |= state.is_some_and(|s| s != b);
                            state = Some(b);
                        }
                        None if !flux_is_placeholder(v) => unrecognised = true,
                        // audit33 M6: explicit placeholder
                        // state is default true, stated.
                        None => placeholder = true,
                    }
                }
            }
        }
        if conflict {
            bail!("Flux channel sets conflicting enabled/disabled values");
        }
        (state, unrecognised, placeholder)
    };
    let any_state_key = FLUX_ENABLED_KEYS
        .iter()
        .chain(FLUX_DISABLED_KEYS)
        .any(|k| map.contains_key(*k));
    if any_state_key && !unrecognised_explicit {
        let chosen = match explicit_state {
            Some(b) => Some(b),
            None if placeholder_explicit => Some(true),
            None => {
                let mut state: Option<bool> = None;
                for name in merged_order {
                    let invert = FLUX_DISABLED_KEYS.contains(&name.as_str());
                    if !invert && !FLUX_ENABLED_KEYS.contains(&name.as_str()) {
                        continue;
                    }
                    if let Some(b) = map.get(name).and_then(flux_bool_spelling) {
                        state = Some(b ^ invert);
                        break;
                    }
                }
                if state.is_none() && merged_order.is_empty() {
                    let (merged_state, conflict) = flux_explicit_state(map);
                    if !conflict {
                        state = merged_state;
                    }
                }
                state
            }
        };
        if let Some(b) = chosen {
            for key in FLUX_ENABLED_KEYS.iter().chain(FLUX_DISABLED_KEYS) {
                map.remove(*key);
            }
            map.insert("enabled".to_string(), Value::Bool(b));
        }
    }
    for (canonical, spellings) in FLUX_CHANNEL_ALIAS_GROUPS {
        let present: Vec<&str> = spellings
            .iter()
            .copied()
            .filter(|name| map.contains_key(*name))
            .collect();
        if present.len() <= 1 {
            continue;
        }
        let explicit_present: Vec<&str> = present
            .iter()
            .copied()
            .filter(|name| explicit.contains(*name))
            .collect();
        // audit33 M6: placeholder spelling is absent, not
        // a conflicting value (server: "" + connect-host:
        // b reads b; merged beats explicit placeholder).
        let is_placeholder = |name: &str| map.get(name).is_some_and(flux_is_placeholder);
        let explicit_data: Vec<&str> = explicit_present
            .iter()
            .copied()
            .filter(|name| !is_placeholder(name))
            .collect();
        let chosen_name: &str = if !explicit_data.is_empty() {
            let first = map.get(explicit_data[0]).cloned();
            if explicit_data[1..]
                .iter()
                .any(|name| map.get(*name).cloned() != first)
            {
                bail!(
                    "Flux channel sets conflicting values for {canonical} aliases {present:?}; keep one"
                );
            }
            explicit_data[0]
        } else if let Some(name) = merged_order
            .iter()
            .find(|name| present.contains(&name.as_str()) && !explicit.contains(name.as_str()))
        {
            spellings
                .iter()
                .copied()
                .find(|s| *s == name.as_str())
                .unwrap_or(present[0])
        } else if !explicit_present.is_empty() {
            explicit_present[0]
        } else {
            let data: Vec<&str> = present
                .iter()
                .copied()
                .filter(|name| !is_placeholder(name))
                .collect();
            if data.is_empty() {
                present[0]
            } else {
                let first = map.get(data[0]).cloned();
                if data[1..]
                    .iter()
                    .any(|name| map.get(*name).cloned() != first)
                {
                    bail!(
                        "Flux channel sets conflicting values for {canonical} aliases {present:?}; keep one"
                    );
                }
                data[0]
            }
        };
        let chosen = map.get(chosen_name).cloned().unwrap_or(Value::Null);
        for name in &present {
            map.remove(*name);
        }
        map.insert((*canonical).to_string(), chosen);
    }
    Ok(())
}

/// Expand `<<` merge keys in a JSON tree (serde_yaml Value
/// apply_merge semantics): merged mapping entries fill only
/// absent keys; a sequence of mappings is first-wins.
/// audit32 M7: nested merges inside the merge source
/// expand first (anchor-of-anchor no longer loses keys
/// and leaves a stray `<<`); an explicitly disabled
/// mapping drops its merge value unvalidated; `channels:`
/// items coalesce alias spellings explicit-over-merged.
fn apply_json_merge(value: &mut Value, in_channels: bool) -> anyhow::Result<()> {
    match value {
        Value::Object(object) => {
            if let Some(merged) = object.remove("<<") {
                let (state, conflict) = flux_explicit_state(object);
                if state == Some(false) && !conflict {
                    // Explicitly disabled: garbage merge
                    // value must not reject the whole config.
                } else {
                    let explicit: std::collections::HashSet<String> =
                        object.keys().cloned().collect();
                    let mut merged = merged;
                    apply_json_merge(&mut merged, false)?;
                    let mut merged_order: Vec<String> = Vec::new();
                    match merged {
                        Value::Object(merge) => {
                            for (k, v) in merge {
                                if !object.contains_key(&k) {
                                    merged_order.push(k.clone());
                                    object.insert(k, v);
                                }
                            }
                        }
                        Value::Array(sequence) => {
                            for entry in sequence {
                                match entry {
                                    Value::Object(merge) => {
                                        for (k, v) in merge {
                                            if !object.contains_key(&k) {
                                                merged_order.push(k.clone());
                                                object.insert(k, v);
                                            }
                                        }
                                    }
                                    _ => bail!("YAML merge sequence element must be a mapping"),
                                }
                            }
                        }
                        _ => bail!("YAML merge value must be a mapping or sequence of mappings"),
                    }
                    // audit33 M6: merged-disabled skips
                    // coalesce -- alias garbage in a
                    // disabled channel must not reject the
                    // whole config before the panel layer
                    // collapses it to a disabled entry.
                    if in_channels && !flux_effective_disabled(object, &explicit) {
                        coalesce_flux_channel_aliases(object, &explicit, &merged_order)?;
                    }
                }
            }
            for (key, child) in object.iter_mut() {
                if key == "channels"
                    && let Value::Array(items) = child
                {
                    for item in items {
                        apply_json_merge(item, true)?;
                    }
                    continue;
                }
                apply_json_merge(child, false)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                apply_json_merge(item, in_channels)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn as_object<'a>(value: &'a Value, what: &str) -> anyhow::Result<&'a Map<String, Value>> {
    value
        .as_object()
        .with_context(|| format!("{what} must be a mapping"))
}

/// Strict variants: a present-but-wrong-typed value is an error,
/// never a silent default (a quoted `"true"` block toggle once
/// parsed as off with no complaint).
fn bool_field_strict(
    object: &Map<String, Value>,
    key: &str,
    what: &str,
) -> anyhow::Result<Option<bool>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        // audit21 L06: Go yaml (xbnode) reads unquoted yes/on
        // as bools; serde_yaml 1.2 leaves them strings.
        Some(Value::String(text)) => match text.trim().to_ascii_lowercase().as_str() {
            // audit22 L06: quoted true/false/1/0 align with
            // the Aerion bool helper.
            "yes" | "on" | "true" | "1" => Ok(Some(true)),
            "no" | "off" | "false" | "0" => Ok(Some(false)),
            "" => Ok(None),
            _ => bail!("{what}.{key} must be a boolean"),
        },
        Some(_) => bail!("{what}.{key} must be a boolean"),
    }
}

fn i64_field_strict(
    object: &Map<String, Value>,
    key: &str,
    what: &str,
) -> anyhow::Result<Option<i64>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_i64()
            .map(Some)
            .with_context(|| format!("{what}.{key} must be an integer")),
        Some(Value::String(text)) => text
            .trim()
            .parse::<i64>()
            .map(Some)
            .with_context(|| format!("{what}.{key} must be an integer")),
        Some(_) => bail!("{what}.{key} must be an integer"),
    }
}

fn string_field_strict(
    object: &Map<String, Value>,
    keys: &[&str],
    what: &str,
) -> anyhow::Result<Option<String>> {
    let mut found: Option<(&str, String)> = None;
    for key in keys {
        match object.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(text)) if !text.trim().is_empty() => {
                let value = text.trim().to_string();
                match &found {
                    None => found = Some((key, value)),
                    // audit15 L-22: double spelling with
                    // different values silently first-won.
                    // Warn naming keys only (values may be
                    // tokens).
                    Some((first_key, first_value)) if *first_value != value => {
                        tracing::warn!(
                            "{what} sets both {first_key} and {key} with different values; {first_key} wins"
                        );
                    }
                    _ => {}
                }
            }
            Some(Value::String(_)) => continue,
            // audit21 L06: numeric/bool token reads as its
            // literal (Go yaml), not a type error.
            Some(Value::Number(number)) => {
                let value = number.to_string();
                match &found {
                    None => found = Some((key, value)),
                    Some((first_key, first_value)) if *first_value != value => {
                        tracing::warn!(
                            "{what} sets both {first_key} and {key} with different values; {first_key} wins"
                        );
                    }
                    _ => {}
                }
            }
            Some(Value::Bool(value)) => {
                let value = value.to_string();
                match &found {
                    None => found = Some((key, value)),
                    // audit22 L06: bool-token conflict warns
                    // like string/number conflicts.
                    Some((first_key, first_value)) if *first_value != value => {
                        tracing::warn!(
                            "{what} sets both {first_key} and {key} with different values; {first_key} wins"
                        );
                    }
                    _ => {}
                }
            }
            Some(_) => bail!("{what}.{key} must be a string"),
        }
    }
    Ok(found.map(|(_, value)| value))
}

fn reject_unknown(object: &Map<String, Value>, known: &[&str], what: &str) -> anyhow::Result<()> {
    for (key, value) in object {
        // audit21 L06/L07: placeholder-valued unknown keys are
        // absent; key in error is bounded.
        // audit22 L06: recursive placeholder containers
        // ({}, {"a": null}, [null]) are absent too.
        fn has_data(value: &Value) -> bool {
            match value {
                Value::Null => false,
                Value::Bool(_) | Value::Number(_) => true,
                Value::String(t) => !t.trim().is_empty(),
                Value::Array(items) => items.iter().any(has_data),
                Value::Object(object) => object.values().any(has_data),
            }
        }
        if !has_data(value) {
            continue;
        }
        ensure!(
            known.contains(&key.as_str()),
            "{what} field {:?} (len {}) is not supported in RsNode YAML config",
            key.chars().take(64).collect::<String>(),
            key.len()
        );
    }
    Ok(())
}

/// Resolve a `token_env` indirection (xbnode credentials.env shape):
/// the secret comes from the process environment, never the file.
fn env_token(object: &Map<String, Value>, what: &str) -> anyhow::Result<Option<String>> {
    // audit16 L20: token_env:"" is absent, not "wins".
    if object
        .get("token_env")
        .is_some_and(|v| matches!(v, Value::String(text) if !text.trim().is_empty()))
        && ["token", "key"].iter().any(
            |key| matches!(object.get(*key), Some(Value::String(text)) if !text.trim().is_empty()),
        )
    {
        tracing::warn!("{what} sets both token_env and token/key; token_env wins");
    }
    let Some(name) = string_field_strict(object, &["token_env"], what)? else {
        return Ok(None);
    };
    ensure!(
        name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !name.is_empty(),
        "{what}.token_env is not a valid environment variable name"
    );
    match std::env::var(&name) {
        Ok(value) if !value.trim().is_empty() => Ok(Some(value.trim().to_string())),
        _ => bail!("{what}.token_env names environment variable {name}, which is unset or empty"),
    }
}

pub(crate) fn parse_yaml_config(raw: &str) -> anyhow::Result<AppConfig> {
    ensure!(raw.len() <= 4 * 1024 * 1024, "YAML config is too large");
    let root = parse_yaml_to_json_budgeted(raw).context("invalid YAML syntax")?;
    let mut root = as_object(&root, "config root")?.clone();
    // audit17 L18: null sections are absent sections.
    root.retain(|_, value| !value.is_null());
    // audit21 L06: placeholder cleaning for nested sections
    // (routing/standalone custom_outbounds/users nulls).
    {
        let mut wrapped = Value::Object(std::mem::take(&mut root));
        ::aerion::config::clean_json_placeholders(&mut wrapped);
        if let Value::Object(cleaned) = wrapped {
            root = cleaned;
        }
    }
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
            "YAML instances:/nodes: multi-binding configs are not supported in one RsNode \
             process; bind each machine/node as its own instance (rsnode bind add-machine / \
             add-node) or split the file"
        );
    }
    if let Some(log) = root.get("log")
        && !log
            .as_object()
            .is_some_and(|items| items.values().all(|v| v.is_null()))
        && !log.is_null()
    {
        bail!("log: section is not supported; set the level via RUST_LOG");
    }
    if let Some(runtime) = root.get("runtime") {
        let runtime = as_object(runtime, "runtime")?;
        if runtime.values().any(|v| !v.is_null()) {
            bail!("runtime.gomemlimit/gogc are Go runtime tuning and have no RsNode equivalent");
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
        if ws.get("discovery_interval").is_some_and(|v| !v.is_null()) {
            bail!("ws.discovery_interval is not supported");
        }
        for (key, default) in [
            ("status_interval", 10),
            ("handshake_timeout", 15),
            ("backoff_initial", 1),
            ("backoff_max", 60),
        ] {
            if let Some(value) = i64_field_strict(ws, key, "ws")?
                && value != 0
                && value != default
            {
                bail!(
                    "ws.{key}={value} is not supported; RsNode uses the xbnode default {default}"
                );
            }
        }
    }

    let mut config = AppConfig {
        health_port: match i64_field_strict(&root, "health_port", "config")? {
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

    let routing_keys: Vec<String> = match root.get("routing") {
        Some(routing) => {
            config.routing =
                serde_json::from_value(routing.clone()).context("parse routing section")?;
            routing
                .as_object()
                .map(|object| {
                    object
                        .iter()
                        .filter(|(_, value)| !value.is_null())
                        .map(|(key, _)| key.clone())
                        .collect()
                })
                .unwrap_or_default()
        }
        None => Vec::new(),
    };
    // kernel.* overrides routing.* for the shared fields below;
    // warn on double-writes instead of silently picking one.
    let warn_kernel_override = |key: &str| {
        if routing_keys.iter().any(|existing| existing == key) {
            tracing::warn!(
                field = key,
                "YAML config sets both routing.{key} and kernel.{key}; kernel value wins"
            );
        }
    };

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
        for key in ["config_dir", "log_level"] {
            if kernel.get(key).is_some_and(|v| !v.is_null()) {
                bail!("kernel.{key} is not supported in RsNode YAML config");
            }
        }
        if let Some(kind) = string_field_strict(kernel, &["type"], "kernel")? {
            ensure!(
                matches!(
                    kind.to_ascii_lowercase().as_str(),
                    "singbox" | "xray" | "aerion"
                ),
                "kernel.type {kind:?} is not supported (RsNode is a single Aerion kernel)"
            );
        }
        if let Some(custom) = string_field_strict(kernel, &["custom_config"], "kernel")? {
            warn_kernel_override("custom_config");
            config.routing.custom_config = Some(custom);
        }
        if let Some(dir) = string_field_strict(kernel, &["geo_data_dir"], "kernel")? {
            warn_kernel_override("geo_data_dir");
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
            if let Some(value) = bool_field_strict(kernel, key, "kernel")? {
                warn_kernel_override(key);
                *slot = value;
            }
        }
        if let Some(outbounds) = kernel.get("custom_outbound") {
            warn_kernel_override("custom_outbounds");
            config.routing.custom_outbounds = outbounds
                .as_array()
                .context("kernel.custom_outbound must be a list")?
                .clone();
        }
        if let Some(routes) = kernel.get("custom_route") {
            warn_kernel_override("custom_routes");
            config.routing.custom_routes = routes
                .as_array()
                .context("kernel.custom_route must be a list")?
                .clone();
        }
    }

    let root_adaptive = bool_field_strict(&root, "adaptive_traffic_reporting", "config")?;
    if let Some(enabled) = root_adaptive {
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
        // audit16 L20: root/node double-writes warn (node wins).
        for (key, node_value) in [
            ("push_interval", config.push_interval),
            ("pull_interval", config.pull_interval),
        ] {
            if let (Some(root_value), Some(node_value)) =
                (positive_interval(&root, key)?, node_value)
                && root_value != node_value
            {
                tracing::warn!(
                    "YAML config sets {key} at root and in node section; node value wins"
                );
            }
        }
        if let Some(enabled) = bool_field_strict(node, "adaptive_traffic_reporting", "node")? {
            if root_adaptive.is_some_and(|root| root != enabled) {
                tracing::warn!(
                    "YAML config sets adaptive_traffic_reporting at root and in node section; node value wins"
                );
            }
            config.adaptive_traffic_reporting = enabled;
        }
        // Track (10s) and device report (30s) cadences are built
        // in at the xbnode defaults; deviations fail loud.
        for (key, default) in [("track_interval", 10), ("device_report_interval", 30)] {
            if let Some(value) = i64_field_strict(node, key, "node")?
                && value != 0
                && value != default
            {
                bail!(
                    "node.{key}={value} is not supported; RsNode uses the xbnode default {default}"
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
    let mut panel_allow_insecure_set = false;
    let mut panel_machine_id_set: Option<i64> = None;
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
        panel.api = string_field_strict(object, &["url", "api"], "panel")?.unwrap_or_default();
        panel.key = match env_token(object, "panel")? {
            Some(token) => token,
            None => string_field_strict(object, &["token", "key"], "panel")?.unwrap_or_default(),
        };
        panel.node_id = i64_field_strict(object, "node_id", "panel")?.filter(|id| *id != 0);
        panel_machine_id_set =
            i64_field_strict(object, "machine_id", "panel")?.filter(|id| *id != 0);
        panel.machine_id = panel_machine_id_set.unwrap_or(0);
        panel.node_type = string_field_strict(object, &["node_type"], "panel")?.unwrap_or_default();
        if let Some(kind) = string_field_strict(object, &["type"], "panel")? {
            panel.panel_type = match kind.to_ascii_lowercase().as_str() {
                "xboard" => PanelType::Xboard,
                // PxBoard compatibility was removed (2026-12-28);
                // name it explicitly so a legacy config gets a
                // migration message, not a generic typo error.
                "pxboard" => bail!(
                    "panel.type \"pxboard\" is no longer supported; RsNode supports rust-xboard (xboard) only"
                ),
                other => bail!("panel.type {other:?} is not supported (xboard only)"),
            };
        }
        panel_allow_insecure_set =
            bool_field_strict(object, "allow_insecure_panel", "panel")?.is_some();
        panel.allow_insecure_panel =
            bool_field_strict(object, "allow_insecure_panel", "panel")?.unwrap_or(false);
    }
    if let Some(machine_value) = root.get("machine") {
        let object = as_object(machine_value, "machine")?;
        reject_unknown(object, &["machine_id", "token", "token_env"], "machine")?;
        // xbnode machine mode: panel.node_id and panel.token are
        // ignored; the machine token authenticates.
        let machine_id = i64_field_strict(object, "machine_id", "machine")?.unwrap_or(0);
        if panel_machine_id_set.is_some_and(|panel_id| panel_id != machine_id) {
            tracing::warn!(
                "YAML config sets machine_id in panel and machine sections; machine value wins"
            );
        }
        panel.machine_id = machine_id;
        panel.node_id = None;
        panel.node_type.clear();
        // No fallback to panel.token: a machine section without
        // its own token is a config error, not a silent reuse.
        panel.key = match env_token(object, "machine")? {
            Some(token) => token,
            None => string_field_strict(object, &["token"], "machine")?.unwrap_or_default(),
        };
    }
    if let Some(allow) = bool_field_strict(&root, "allow_insecure_panel", "config")? {
        // audit16 L20: only warn "both set" when panel set it.
        if panel_allow_insecure_set && panel.allow_insecure_panel != allow {
            tracing::warn!(
                "YAML config sets allow_insecure_panel both at root and in panel section; root value wins"
            );
        }
        panel.allow_insecure_panel = allow;
    }
    config.panel = panel;
    Ok(config)
}

fn positive_interval(object: &Map<String, Value>, key: &str) -> anyhow::Result<Option<u64>> {
    match i64_field_strict(object, key, "config")? {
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
    fn yaml_alias_expansion_is_budgeted() {
        // Normal alias use still works.
        let value = parse_yaml_to_json_budgeted("base: &base\n  x: 1\ncopy: *base\n")
            .expect("small alias parses");
        assert_eq!(value["copy"]["x"], 1);
        // Billion-laughs: each level multiplies the previous.
        let mut raw =
            String::from("a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\n");
        let mut prev = "a".to_string();
        for level in 1..=8 {
            let name = format!("l{level}");
            raw.push_str(&format!(
                "{name}: &{name} [{}\n",
                vec![format!("*{prev}"); 10].join(",") + "]"
            ));
            prev = name;
        }
        assert!(
            parse_yaml_to_json_budgeted(&raw).is_err(),
            "alias amplification must hit the total node budget"
        );
        // Duplicate and non-string keys still fail loud.
        assert!(parse_yaml_to_json_budgeted("a: 1\na: 2\n").is_err());
        assert!(parse_yaml_to_json_budgeted("1: one\n").is_err());
        // audit31 M31-C5: merge keys expand, explicit wins,
        // scalar merge values fail loud.
        let merged = parse_yaml_to_json_budgeted("base: &b {x: 1, y: 2}\nfoo:\n  <<: *b\n  y: 3\n")
            .expect("merge parses");
        assert_eq!(merged["foo"]["x"], 1);
        assert_eq!(merged["foo"]["y"], 3);
        assert!(parse_yaml_to_json_budgeted("foo: {<<: 1}\n").is_err());
        // audit32 M7: nested merge expands (no lost keys,
        // no stray `<<`), sequence form included; disabled
        // channel garbage merge drops; alias spelling
        // explicit wins over merged base.
        let nested = parse_yaml_to_json_budgeted("foo: {<<: {<<: {x: 1}, y: 2}, z: 3}\n")
            .expect("nested merge parses");
        assert_eq!(nested["foo"]["x"], 1);
        assert_eq!(nested["foo"]["y"], 2);
        assert_eq!(nested["foo"]["z"], 3);
        assert!(nested["foo"].get("<<").is_none());
        let nested_seq = parse_yaml_to_json_budgeted("foo: {<<: [{<<: {x: 1}, y: 2}], z: 3}\n")
            .expect("nested sequence merge parses");
        assert_eq!(nested_seq["foo"]["x"], 1);
        let disabled = parse_yaml_to_json_budgeted(
            "channels:\n  - {enabled: false, <<: 5}\n  - {disabled: true, <<: [5]}\n",
        )
        .expect("disabled garbage merge parses");
        assert_eq!(disabled["channels"][0]["enabled"], false);
        let alias = parse_yaml_to_json_budgeted(
            "channels:\n  - <<: {server: base.example, disabled: true}\n    connect-host: explicit.example\n    enabled: true\n",
        )
        .expect("alias merge parses");
        assert_eq!(alias["channels"][0]["server"], "explicit.example");
        assert_eq!(alias["channels"][0]["enabled"], true);
        assert!(alias["channels"][0].get("connect-host").is_none());
        assert!(alias["channels"][0].get("disabled").is_none());
        // audit33 M6: merged-disabled alias conflict does
        // not reject the file; explicit placeholder
        // enabled beats merged disabled; placeholder
        // server beside connect-host reads the data
        // spelling; sequence merge first-wins per field.
        let merged_off = parse_yaml_to_json_budgeted(
            "channels:\n  - <<: {disabled: true, server: base.example}\n    server: a.example\n    connect-host: b.example\n",
        )
        .expect("merged-disabled alias conflict parses");
        assert_eq!(merged_off["channels"][0]["disabled"], true);
        let placeholder_on = parse_yaml_to_json_budgeted(
            "channels:\n  - <<: {disabled: true, server: base.example}\n    enabled: \"\"\n",
        )
        .expect("placeholder enabled parses");
        assert_eq!(placeholder_on["channels"][0]["enabled"], true);
        assert!(placeholder_on["channels"][0].get("disabled").is_none());
        let placeholder_server = parse_yaml_to_json_budgeted(
            "channels:\n  - <<: {ports: \"443\"}\n    server: \"\"\n    connect-host: explicit.example\n",
        )
        .expect("placeholder server parses");
        assert_eq!(
            placeholder_server["channels"][0]["server"],
            "explicit.example"
        );
        let seq = parse_yaml_to_json_budgeted(
            "channels:\n  - <<: [{server: first.example}, {connect-host: second.example}]\n",
        )
        .expect("sequence merge parses");
        assert_eq!(seq["channels"][0]["server"], "first.example");
        assert!(seq["channels"][0].get("connect-host").is_none());
    }

    #[test]
    fn yaml_wrong_types_fail_loud() {
        // audit22 L06: quoted "true" is an accepted bool
        // spelling now, not a wrong type.
        assert!(parse_yaml_config(
            "panel:\n  url: \"https://p.example.com\"\n  token: \"t\"\n  node_id: 1\nkernel:\n  block_smtp: \"true\"\n"
        )
        .is_ok());
        for raw in [
            "health_port: 65531.0\npanel:\n  url: \"https://p.example.com\"\n  token: \"t\"\n  node_id: 1\n",
            "panel:\n  url: \"https://p.example.com\"\n  token: \"t\"\n  node_id: 1.9\n",
            "log:\n  level: debug\npanel:\n  url: \"https://p.example.com\"\n  token: \"t\"\n  node_id: 1\n",
        ] {
            assert!(parse_yaml_config(raw).is_err(), "{raw}");
        }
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
