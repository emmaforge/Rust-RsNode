//! Operator DNS override from `custom_config` `dns` section
//! (xbnode deep-merge: custom dns replaces the generated one).
//!
//! Aerion's router resolves direct destinations with the system
//! resolver and exposes no DNS hook, so RsNode implements the
//! override itself: when a custom DNS section is present, routing
//! compilation rewrites `Direct` decisions to an internal loopback
//! SOCKS outbound served here, which resolves names through the
//! configured servers (plain UDP DNS), `hosts` pins and per-domain
//! `dns.rules` server selection, then dials the resolved address.
//! The private-IP block is re-checked against resolved addresses,
//! mirroring Aerion's direct path.
//!
//! Supported shapes: sing-box (`servers[]` with `type: udp|local`,
//! `rules[]`, `final`, `strategy`) and xray (`servers[]` strings or
//! `{address, port}`, `hosts`, `queryStrategy`). DoH/DoT/DoQ
//! servers fail loudly instead of being silently ignored. Both
//! TCP direct dials and UDP packets routed direct honor the
//! override (UDP via SOCKS UDP ASSOCIATE on this outbound).

use anyhow::{Context, bail, ensure};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::warn;

#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsServer {
    tag: String,
    /// `None` = local/system resolver.
    addr: Option<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsRule {
    /// Exact-match domains as a set: rule lists can carry
    /// thousands of entries and every resolve used to linear-scan
    /// them (`Vec::contains`) per rule.
    domains: HashSet<String>,
    /// Suffix-match domains as a set, probed by walking the
    /// host's label-boundary suffixes (host, parent, grandparent,
    /// ...) — O(labels) instead of O(suffixes) per rule.
    domain_suffixes: HashSet<String>,
    server_tag: String,
}

#[derive(Debug)]
pub(crate) struct DnsOverride {
    servers: Vec<DnsServer>,
    /// Tag -> address index so rule/final server selection does
    /// not linear-scan `servers` on every resolve. First server
    /// wins on a duplicate tag, matching the old `iter().find`.
    servers_by_tag: HashMap<String, Option<SocketAddr>>,
    final_tag: Option<String>,
    hosts: HashMap<String, Vec<IpAddr>>,
    rules: Vec<DnsRule>,
    strategy: Strategy,
    /// Short-TTL answer cache. Without it every connection
    /// through the dns-direct outbound paid a fresh DNS round
    /// trip (two, A and AAAA) before dialing; sing-box caches
    /// by default for the same reason. Answers are cached
    /// pre-ordering, successful non-empty results only, for
    /// `DNS_CACHE_TTL` — well under typical CDN TTLs — and the
    /// map is bounded so a hostile name stream cannot grow it.
    cache: DnsCache,
    cache_enabled: bool,
}

type DnsCache = Mutex<HashMap<String, (Instant, Duration, Vec<IpAddr>)>>;

const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const DNS_CACHE_MAX_ENTRIES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Strategy {
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

fn normalize_host(host: &str) -> String {
    // audit21 L08: ONE leading/trailing dot is a spelling;
    // "..example.com.." stays visibly wrong and config
    // validation rejects it instead of silently never matching.
    let host = host.trim();
    let host = host.strip_prefix('.').unwrap_or(host);
    let host = host.strip_suffix('.').unwrap_or(host);
    host.to_ascii_lowercase()
}

/// audit21 L08: recursive placeholder ([null], {"a":null}).
fn value_is_placeholder(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.trim().is_empty(),
        Value::Array(items) => items.iter().all(value_is_placeholder),
        Value::Object(map) => map.values().all(value_is_placeholder),
        _ => false,
    }
}

/// audit18 L07: scheme spelling is case-insensitive.
fn strip_udp_scheme(raw: &str) -> &str {
    // audit19 L14: byte-index slicing panicked when byte 6 fell
    // inside a multi-byte character.
    match raw.get(..6) {
        Some(prefix) if prefix.eq_ignore_ascii_case("udp://") => &raw[6..],
        _ => raw,
    }
}

fn parse_server_address(raw: &str, port: u16) -> anyhow::Result<Option<SocketAddr>> {
    // audit20 L09: strip udp:// in a loop (repeated prefixes
    // recursed ~700k deep on a 4MiB config and aborted), and
    // handle ONE trailing dot on the host part (localhost.:5353,
    // [::1]., 127.0.0.1.) -- multiple trailing dots are garbage,
    // not a spelling.
    let mut raw = raw.trim();
    let mut scheme_strips = 0usize;
    loop {
        let stripped = strip_udp_scheme(raw);
        if stripped.len() == raw.len() {
            break;
        }
        scheme_strips += 1;
        // audit23 L08: udp://udp://host is garbage, not a spelling.
        ensure!(
            scheme_strips == 1,
            "custom_config dns server {raw:?} must be an IP address (optionally host:port)"
        );
        // audit21 L08: "udp:// 8.8.8.8" is garbage, not a
        // spelling -- no whitespace after the scheme.
        ensure!(
            !stripped.starts_with(|c: char| c.is_whitespace()),
            "custom_config dns server {raw:?} must be an IP address (optionally host:port)"
        );
        raw = stripped;
    }
    // audit21 L08: one trailing dot after the port too
    // (localhost:5353., [::1]:5353.).
    if raw.ends_with('.') && !raw.ends_with("..") {
        raw = &raw[..raw.len() - 1];
    }
    // Split an embedded port first so the dot is at the host end.
    let (host_part, embedded_port) = if let Ok(addr) = raw.parse::<SocketAddr>() {
        // audit23 L08: embedded port 0 is not a spelling.
        ensure!(
            addr.port() != 0,
            "custom_config dns server {raw:?} port must not be 0"
        );
        return Ok(Some(addr));
    } else if let Some(rest) = raw.strip_prefix('[') {
        match rest.split_once(']') {
            Some((host, tail)) => {
                // [::1].:5353 -- ONE dot between bracket and
                // port. audit22 L08: [::1].. is garbage, not a
                // spelling (double dot slipped through before).
                if tail.is_empty() || tail == "." {
                    (host, None)
                } else if let Some(p) = tail.strip_prefix(':').or_else(|| tail.strip_prefix(".:")) {
                    (host, Some(p))
                } else {
                    (raw, None)
                }
            }
            None => (raw, None),
        }
    } else if let Some((host, p)) = raw.rsplit_once(':')
        && !host.contains(':')
        && p.trim().parse::<u16>().is_ok()
    {
        (host, Some(p))
    } else {
        (raw, None)
    };
    let host = host_part.strip_suffix('.').unwrap_or(host_part);
    ensure!(
        !host.ends_with('.'),
        "custom_config dns server {raw:?} must be an IP address (optionally host:port)"
    );
    let effective_port = match embedded_port {
        Some(p) => p
            .trim()
            .parse::<u16>()
            .with_context(|| format!("custom_config dns server {raw:?} has an invalid port"))?,
        None => port,
    };
    // audit24 L02: port 0 in any spelling (00/000/+0, bracket
    // dot form) is rejected on the parsed value, not the string.
    ensure!(
        effective_port != 0,
        "custom_config dns server {raw:?} port must not be 0"
    );
    if host.eq_ignore_ascii_case("local") {
        // audit22 L08: name the actual problem.
        ensure!(
            embedded_port.is_none(),
            "custom_config dns server {raw:?}: local resolver does not accept a port"
        );
        return Ok(None);
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            effective_port,
        )));
    }
    let raw = host;
    let port = effective_port;
    for scheme in ["https://", "tls://", "quic://", "h3://", "tcp://"] {
        ensure!(
            !raw.to_ascii_lowercase().starts_with(scheme),
            "custom_config dns server {raw:?} uses {scheme} transport, which this build does not support (plain UDP DNS only)"
        );
    }
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(Some(addr));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(Some(SocketAddr::new(ip, port)));
    }
    // Bare hostname DNS server: resolve once at compile time via
    // the system resolver is a bootstrap hazard; require an IP.
    bail!("custom_config dns server {raw:?} must be an IP address (optionally host:port)")
}

/// Parse a custom_config `dns` section. Returns `None` when the
/// section is absent/empty or selects only the local resolver with
/// no hosts/rules (i.e. no override needed).
pub(crate) fn parse_dns_section(value: &Value) -> anyhow::Result<Option<DnsOverride>> {
    let object = value
        .as_object()
        .context("custom_config dns must be an object")?;
    if object.is_empty() {
        return Ok(None);
    }
    // audit28: fakeip:false alone is not data.
    let section_has_data = object
        .values()
        .any(|v| !value_is_placeholder(v) && v.as_bool() != Some(false));
    for (key, value) in object {
        if value_is_placeholder(value) {
            // audit28 L16: generator templates emit empty
            // hosts/rules/final beside real servers; warn-ignore
            // instead of rejecting the whole section.
            if section_has_data && !value.is_null() {
                warn!(key, "custom_config dns placeholder field ignored");
            }
            continue;
        }
        ensure!(
            matches!(
                key.as_str(),
                "servers"
                    | "rules"
                    | "final"
                    | "strategy"
                    | "hosts"
                    | "queryStrategy"
                    | "disable_cache"
                    | "disable_expire"
                    | "independent_cache"
                    | "reverse_mapping"
                    | "fakeip"
                    | "tag"
                    | "client_subnet"
                    | "skipFallback"
                    | "disableCache"
                    | "disableFallback"
                    | "disableFallbackIfMatch"
            ),
            "custom_config dns field {key:?} is not supported"
        );
    }
    ensure!(
        object
            .get("fakeip")
            .is_none_or(|v| value_is_placeholder(v) || v.as_bool() == Some(false)),
        "custom_config dns.fakeip is not supported"
    );
    // Fields we cannot honor must fail loud when actually set,
    // not silently do nothing (privacy expectations).
    for key in [
        "client_subnet",
        "reverse_mapping",
        "independent_cache",
        "skipFallback",
        "disable_expire",
        "disableFallback",
        "disableFallbackIfMatch",
    ] {
        ensure!(
            object
                .get(key)
                .is_none_or(|v| { value_is_placeholder(v) || v.as_bool() == Some(false) }),
            "custom_config dns field {key:?} is not supported"
        );
    }
    for key in ["disable_cache", "disableCache"] {
        if let Some(value) = object.get(key) {
            ensure!(
                value.is_boolean() || value_is_placeholder(value),
                "custom_config dns field {key:?} must be a boolean"
            );
        }
    }
    // audit16 L18: conflicting double-writes bail, not OR-win.
    if let (Some(a), Some(b)) = (
        object.get("disable_cache").and_then(Value::as_bool),
        object.get("disableCache").and_then(Value::as_bool),
    ) {
        ensure!(
            a == b,
            "custom_config dns disable_cache and disableCache conflict"
        );
    }
    if let Some(tag) = object.get("tag") {
        ensure!(
            tag.is_string() || value_is_placeholder(tag),
            "custom_config dns.tag must be a string"
        );
    }
    let cache_enabled = !["disable_cache", "disableCache"]
        .iter()
        .any(|key| object.get(*key).is_some_and(|v| v.as_bool() == Some(true)));

    let mut servers = Vec::new();
    if let Some(list) = object.get("servers").filter(|v| !v.is_null()) {
        let list = list
            .as_array()
            .context("custom_config dns.servers must be a list")?;
        ensure!(list.len() <= 32, "custom_config dns has too many servers");
        if list.is_empty() {
            warn!("custom_config dns.servers is an explicit empty list; ignoring it");
        }
        for (index, entry) in list.iter().enumerate() {
            if value_is_placeholder(entry) {
                warn!(index, "custom_config dns.servers placeholder entry ignored");
                continue;
            }
            servers.push(parse_dns_server(index, entry)?);
        }
    }

    let mut hosts: HashMap<String, Vec<IpAddr>> = HashMap::new();
    if let Some(hosts_value) = object.get("hosts").filter(|v| !v.is_null()) {
        let hosts_object = hosts_value
            .as_object()
            .context("custom_config dns.hosts must be an object")?;
        ensure!(
            hosts_object.len() <= 10_000,
            "custom_config dns.hosts is too large"
        );
        for (host, target) in hosts_object {
            // audit19 L10 + audit20 L09: null / "" / [] / [null]
            // are placeholder pins, not errors.
            fn placeholder(v: &Value) -> bool {
                match v {
                    Value::Null => true,
                    Value::String(t) => t.trim().is_empty(),
                    Value::Array(items) => items.iter().all(placeholder),
                    Value::Object(map) => map.values().all(placeholder),
                    _ => false,
                }
            }
            if placeholder(target) {
                continue;
            }
            let mut ips = Vec::new();
            let targets: Vec<&Value> = match target {
                Value::Array(items) => items.iter().collect(),
                other => vec![other],
            };
            for target in targets {
                if placeholder(target) {
                    continue;
                }
                let text = target
                    .as_str()
                    .context("custom_config dns.hosts values must be IP strings")?;
                ips.push(
                    text.trim().parse::<IpAddr>().with_context(|| {
                        format!("custom_config dns.hosts[{host:?}] is not an IP")
                    })?,
                );
            }
            ensure!(
                !ips.is_empty() && ips.len() <= 64,
                "custom_config dns.hosts[{host:?}] must have 1..=64 addresses"
            );
            let normalized = normalize_host(host);
            ensure!(
                !normalized.is_empty()
                    && !normalized.starts_with('.')
                    && !normalized.ends_with('.')
                    && !normalized.contains('*'),
                "custom_config dns.hosts key {host:?} is empty or a wildcard after normalization"
            );
            // Order-insensitive collision compare (audit17 L18).
            let mut sorted = ips.clone();
            sorted.sort();
            sorted.dedup();
            if let Some(existing) = hosts.get(&normalized) {
                let mut existing_sorted = existing.clone();
                existing_sorted.sort();
                existing_sorted.dedup();
                ensure!(
                    existing_sorted == sorted,
                    "custom_config dns.hosts[{host:?}] collides after normalization with different addresses"
                );
            } else {
                hosts.insert(normalized, ips);
            }
        }
    }

    let mut rules = Vec::new();
    if let Some(list) = object.get("rules").filter(|v| !v.is_null()) {
        let list = list
            .as_array()
            .context("custom_config dns.rules must be a list")?;
        ensure!(list.len() <= 1000, "custom_config dns has too many rules");
        for (index, entry) in list.iter().enumerate() {
            if value_is_placeholder(entry) {
                warn!(index, "custom_config dns.rules placeholder entry ignored");
                continue;
            }
            let rule = entry
                .as_object()
                .with_context(|| format!("custom_config dns.rules[{index}] must be an object"))?;
            // audit19 L10: a placeholder server/outbound does
            // not count as double-written.
            let has_data = |key: &str| rule.get(key).is_some_and(|v| !value_is_placeholder(v));
            ensure!(
                !(has_data("server") && has_data("outbound")),
                "custom_config dns.rules[{index}] has both server and outbound; split it into two rules"
            );
            let Some(server) = rule
                .get("server")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                ensure!(
                    !has_data("server"),
                    "custom_config dns.rules[{index}].server must be a string"
                );
                // Rules without a server select an outbound; those
                // are compiled as route rules by the caller.
                // audit16 L18: neither server nor outbound (e.g.
                // sing-box action:"reject") must not vanish.
                ensure!(
                    has_data("outbound"),
                    "custom_config dns.rules[{index}] has neither server nor outbound; unsupported dns rule shape"
                );
                for (key, value) in rule {
                    if !value.is_null() && value_is_placeholder(value) {
                        warn!(
                            index,
                            key, "custom_config dns.rules placeholder field ignored"
                        );
                    }
                }
                continue;
            };
            for (key, value) in rule {
                // audit27: a written placeholder field beside
                // a real server selection is loud (null =
                // absent), not silently skipped.
                if !value.is_null() && value_is_placeholder(value) {
                    warn!(
                        index,
                        key, "custom_config dns.rules placeholder field ignored"
                    );
                }
                if value_is_placeholder(value) {
                    continue;
                }
                ensure!(
                    matches!(
                        key.as_str(),
                        "domain" | "domain_suffix" | "server" | "outbound"
                    ),
                    "custom_config dns.rules[{index}] field {key:?} is not supported (only domain/domain_suffix server selection)"
                );
            }
            rules.push(DnsRule {
                domains: string_list(rule, "domain")?.into_iter().collect(),
                domain_suffixes: string_list(rule, "domain_suffix")?
                    .into_iter()
                    // sing-box suffixes are bare ("cn"); tolerate a
                    // leading dot (".cn") instead of never matching.
                    .map(|suffix| suffix.strip_prefix('.').unwrap_or(&suffix).to_string())
                    .filter(|suffix| !suffix.is_empty())
                    .collect(),
                server_tag: server.trim().to_string(),
            });
            let rule = rules.last().expect("just pushed");
            ensure!(
                !rule.domains.is_empty() || !rule.domain_suffixes.is_empty(),
                "custom_config dns.rules[{index}] has no domain/domain_suffix match"
            );
        }
    }

    ensure!(
        object
            .get("final")
            .is_none_or(|v| v.is_string() || value_is_placeholder(v)),
        "custom_config dns.final must be a string"
    );
    for key in ["strategy", "queryStrategy"] {
        ensure!(
            object
                .get(key)
                .is_none_or(|v| v.is_string() || value_is_placeholder(v)),
            "custom_config dns {key} must be a string"
        );
    }
    if let (Some(a), Some(b)) = (
        object
            .get("strategy")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty()),
        object
            .get("queryStrategy")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty()),
    ) {
        // audit17 L06: equivalent spellings (prefer_ipv4 vs
        // UseIP) are not a conflict.
        ensure!(
            parse_strategy(Some(a))? == parse_strategy(Some(b))?,
            "custom_config dns strategy and queryStrategy conflict"
        );
    }
    let final_tag = object
        .get("final")
        .and_then(Value::as_str)
        .map(|tag| tag.trim().to_string())
        .filter(|tag| !tag.is_empty());
    let strategy = parse_strategy(
        object
            .get("strategy")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| object.get("queryStrategy").and_then(Value::as_str)),
    )?;

    let mut servers_by_tag: HashMap<String, Option<SocketAddr>> = HashMap::new();
    for server in &servers {
        // audit16 L18: duplicate tags with different addresses
        // bail instead of first-wins silently.
        if let Some(existing) = servers_by_tag.get(&server.tag) {
            ensure!(
                *existing == server.addr,
                "custom_config dns duplicate server tag {:?} with different addresses",
                server.tag
            );
        } else {
            servers_by_tag.insert(server.tag.clone(), server.addr);
        }
    }
    let dns = DnsOverride {
        servers,
        servers_by_tag,
        final_tag,
        hosts,
        rules,
        strategy,
        cache: Mutex::new(HashMap::new()),
        cache_enabled,
    };
    // Validate server references up front so a typo fails config
    // apply, not the first connection.
    if let Some(tag) = &dns.final_tag {
        ensure!(
            dns.servers_by_tag.contains_key(tag),
            "custom_config dns.final references unknown server {tag:?}"
        );
    }
    for rule in &dns.rules {
        ensure!(
            dns.servers_by_tag.contains_key(&rule.server_tag),
            "custom_config dns rule references unknown server {:?}",
            rule.server_tag
        );
    }
    if dns.servers.iter().all(|server| server.addr.is_none())
        && dns.hosts.is_empty()
        && dns.rules.is_empty()
    {
        // audit17 L18: strategy/cache-only intent must not
        // vanish silently.
        if dns.strategy != Strategy::PreferIpv4 || !dns.cache_enabled || dns.final_tag.is_some() {
            tracing::warn!(
                "custom_config dns sets strategy/cache/final but no servers/hosts/rules; ignoring the section"
            );
        }
        return Ok(None);
    }
    Ok(Some(dns))
}

fn parse_dns_server(index: usize, entry: &Value) -> anyhow::Result<DnsServer> {
    match entry {
        Value::String(text) => Ok(DnsServer {
            tag: format!("server-{index}"),
            addr: parse_server_address(text, 53)?,
        }),
        Value::Object(object) => {
            for key in ["type", "tag", "server", "address"] {
                ensure!(
                    object
                        .get(key)
                        .is_none_or(|v| v.is_string() || value_is_placeholder(v)),
                    "custom_config dns.servers[{index}].{key} must be a string"
                );
            }
            if let (Some(a), Some(b)) = (
                object
                    .get("server")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty()),
                object
                    .get("address")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty()),
            ) {
                // audit21 L08: equivalence through the parser
                // itself ([::1] == ::1, 8.8.8.8:53 == 8.8.8.8,
                // trailing-dot and udp:// spellings).
                // audit22 L08: a bare side takes the explicit
                // server_port, so 8.8.8.8:5353 vs 8.8.8.8 +
                // server_port 5353 is equivalent; the
                // embedded-vs-explicit check below still
                // catches a mismatched explicit port.
                fn embedded(text: &str) -> Option<Option<SocketAddr>> {
                    match (parse_server_address(text, 1), parse_server_address(text, 2)) {
                        (Ok(x), Ok(y)) => Some(if x == y {
                            x
                        } else {
                            x.map(|addr| SocketAddr::new(addr.ip(), 0))
                        }),
                        _ => None,
                    }
                }
                let equivalent = match (embedded(a), embedded(b)) {
                    (Some(Some(x)), Some(Some(y))) => {
                        x.ip() == y.ip() && (x.port() == y.port() || x.port() == 0 || y.port() == 0)
                    }
                    (Some(None), Some(None)) => true,
                    (Some(_), Some(_)) => false,
                    _ => a.trim().eq_ignore_ascii_case(b.trim()),
                };
                ensure!(
                    equivalent,
                    "custom_config dns.servers[{index}] server and address conflict"
                );
            }
            let kind = object
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let tag = object
                .get("tag")
                .and_then(Value::as_str)
                .map(|tag| tag.trim().to_string())
                .filter(|tag| !tag.is_empty())
                .unwrap_or_else(|| format!("server-{index}"));
            if kind == "local" {
                // Validate before the early return: a detour (or
                // a server address) on a local server was
                // silently ignored, leaking queries direct.
                ensure!(
                    object.get("detour").is_none_or(value_is_placeholder),
                    "custom_config dns.servers[{index}].detour is not supported (would leak queries direct)"
                );
                for (key, value) in object {
                    if value_is_placeholder(value) {
                        continue;
                    }
                    ensure!(
                        matches!(key.as_str(), "type" | "tag" | "detour"),
                        "custom_config dns.servers[{index}] field {key:?} is not supported on a local server"
                    );
                }
                return Ok(DnsServer { tag, addr: None });
            }
            ensure!(
                matches!(kind.as_str(), "" | "udp"),
                "custom_config dns server type {kind:?} is not supported (plain UDP DNS only)"
            );
            // audit23 L08: when server/address are equivalent
            // but only one carries an embedded port, choose
            // that side -- picking the bare server silently
            // dropped address's port (5353 -> 53).
            fn has_embedded_port(text: &str) -> bool {
                matches!(
                    (parse_server_address(text, 1), parse_server_address(text, 2)),
                    (Ok(Some(a)), Ok(Some(b))) if a.port() == b.port()
                )
            }
            let server_text = object
                .get("server")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            let address_text = object
                .get("address")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            let address = match (server_text, address_text) {
                (Some(a), Some(b)) if has_embedded_port(b) && !has_embedded_port(a) => b,
                (Some(a), _) => a,
                (None, Some(b)) => b,
                (None, None) => {
                    bail!("custom_config dns.servers[{index}] is missing server/address")
                }
            };
            ensure!(
                object.get("detour").is_none_or(value_is_placeholder),
                "custom_config dns.servers[{index}].detour is not supported (would leak queries direct)"
            );
            for (key, value) in object {
                if value_is_placeholder(value) {
                    continue;
                }
                ensure!(
                    matches!(
                        key.as_str(),
                        "type" | "tag" | "server" | "address" | "server_port" | "port" | "detour"
                    ),
                    "custom_config dns.servers[{index}] field {key:?} is not supported"
                );
            }
            let port_value = |key: &str| -> anyhow::Result<Option<u64>> {
                match object.get(key) {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::String(text)) if text.trim().is_empty() => Ok(None),
                    Some(Value::Number(number)) => number.as_u64().map(Some).with_context(|| {
                        format!("custom_config dns.servers[{index}] port is out of range")
                    }),
                    Some(Value::String(text)) => {
                        text.trim().parse::<u64>().map(Some).with_context(|| {
                            format!("custom_config dns.servers[{index}] port is not a number")
                        })
                    }
                    Some(_) => {
                        bail!("custom_config dns.servers[{index}] port must be a number")
                    }
                }
            };
            let explicit_port = match (port_value("server_port")?, port_value("port")?) {
                (Some(a), Some(b)) => {
                    ensure!(
                        a == b,
                        "custom_config dns.servers[{index}] server_port and port conflict"
                    );
                    Some(a)
                }
                (a, b) => a.or(b),
            };
            let port = explicit_port.unwrap_or(53);
            ensure!(
                port != 0,
                "custom_config dns.servers[{index}] port must not be 0"
            );
            let port = u16::try_from(port).with_context(|| {
                format!("custom_config dns.servers[{index}] port is out of range")
            })?;
            // audit17 L15: embedded port vs explicit port, and
            // local + explicit port, must not silently ignore
            // one of them.
            if let Some(explicit) = explicit_port {
                // audit21 L08: embedded-port detection through
                // the parser's own normalization (udp://,
                // trailing dot, [::1].:5353, localhost:5353):
                // parse with a sentinel default port; a
                // different result port means one was embedded.
                // local (None) with an explicit port conflicts.
                match (
                    parse_server_address(address, 1),
                    parse_server_address(address, 2),
                ) {
                    (Ok(None), _) => {
                        bail!("custom_config dns.servers[{index}] local server must not set a port")
                    }
                    (Ok(Some(a)), Ok(Some(b))) if a.port() == b.port() => {
                        ensure!(
                            u64::from(a.port()) == explicit,
                            "custom_config dns.servers[{index}] embedded port and explicit port conflict"
                        );
                    }
                    _ => {}
                }
            }
            Ok(DnsServer {
                tag,
                addr: parse_server_address(address, port)?,
            })
        }
        _ => bail!("custom_config dns.servers[{index}] must be a string or object"),
    }
}

fn string_list(object: &Map<String, Value>, key: &str) -> anyhow::Result<Vec<String>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(text)) if text.trim().is_empty() => Ok(Vec::new()),
        Some(Value::String(text)) => {
            ensure!(
                !text.contains('*'),
                "custom_config dns rule wildcard {text:?} is not supported; use domain_suffix"
            );
            let host = normalize_host(text);
            ensure!(
                !host.is_empty() && !host.starts_with('.') && !host.ends_with('.'),
                "custom_config dns rule entry must not be empty"
            );
            Ok(vec![host])
        }
        Some(Value::Array(items)) => {
            let has_placeholder = items
                .iter()
                .any(|item| item.is_null() || item.as_str().is_some_and(|t| t.trim().is_empty()));
            let has_data = items
                .iter()
                .any(|item| !item.is_null() && item.as_str().is_none_or(|t| !t.trim().is_empty()));
            ensure!(
                !(has_placeholder && has_data),
                "custom_config dns rule {key} has an empty placeholder entry beside real entries"
            );
            items
                .iter()
                .filter(|item| {
                    !item.is_null() && item.as_str().is_none_or(|t| !t.trim().is_empty())
                })
                .map(|item| {
                    item.as_str()
                    .map(normalize_host)
                    .context("custom_config dns rule match entries must be strings")
                    .and_then(|host| {
                        ensure!(
                            !host.is_empty() && !host.starts_with('.') && !host.ends_with('.'),
                            "custom_config dns rule entry must not be empty"
                        );
                        ensure!(
                            !host.contains('*'),
                            "custom_config dns rule wildcard is not supported; use domain_suffix"
                        );
                        Ok(host)
                    })
                })
                .collect()
        }
        Some(_) => bail!("custom_config dns rule field {key} must be a string or list"),
    }
}

fn parse_strategy(raw: Option<&str>) -> anyhow::Result<Strategy> {
    match raw
        .map(|s| s.trim().to_ascii_lowercase().replace('-', "_"))
        .as_deref()
    {
        None | Some("") | Some("prefer_ipv4") | Some("useip") => Ok(Strategy::PreferIpv4),
        Some("prefer_ipv6") => Ok(Strategy::PreferIpv6),
        Some("ipv4_only") | Some("useipv4") => Ok(Strategy::Ipv4Only),
        Some("ipv6_only") | Some("useipv6") => Ok(Strategy::Ipv6Only),
        Some(other) => bail!("custom_config dns strategy {other:?} is not supported"),
    }
}

/// sing-box `dns.rules` entries carrying an `outbound` are routing
/// rules in disguise; surface them for the route compiler.
pub(crate) fn dns_outbound_routes(value: &Value) -> Vec<Value> {
    let mut routes = Vec::new();
    let Some(rules) = value
        .as_object()
        .and_then(|object| object.get("rules"))
        .and_then(Value::as_array)
    else {
        return routes;
    };
    for rule in rules {
        let Some(object) = rule.as_object() else {
            continue;
        };
        // audit20 L09: placeholder outbound (null/""/[]) is
        // absent -- same has_data rule as parse_dns_section;
        // copying it as a route rule reported missing outbound.
        let outbound_has_data = object
            .get("outbound")
            .is_some_and(|v| !value_is_placeholder(v));
        if !outbound_has_data {
            continue;
        }
        let mut route = Map::new();
        // Keep every condition key: dropping port/network/etc.
        // would silently widen the route's scope.
        for key in object.keys().map(String::as_str) {
            if key == "server" {
                continue;
            }
            if let Some(field) = object.get(key) {
                route.insert(key.to_string(), field.clone());
            }
        }
        // audit16 L18: a catch-all outbound-only rule surfaces
        // too; the route compiler rejects it loudly instead of
        // it vanishing here.
        if !route.is_empty() {
            routes.push(Value::Object(route));
        }
    }
    routes
}

/// Exact domain in the rule's set, or any label-boundary suffix
/// of `host` (the host itself, then each parent domain) in the
/// suffix set. Equivalent to the old
/// `host == suffix || host.ends_with(".{suffix}")` scan.
fn rule_matches(rule: &DnsRule, host: &str) -> bool {
    if rule.domains.contains(host) {
        return true;
    }
    if rule.domain_suffixes.is_empty() {
        return false;
    }
    let mut candidate = host;
    loop {
        if rule.domain_suffixes.contains(candidate) {
            return true;
        }
        match candidate.split_once('.') {
            Some((_, parent)) if !parent.is_empty() => candidate = parent,
            _ => return false,
        }
    }
}

impl DnsOverride {
    fn server_candidates(&self, host: &str) -> Vec<Option<SocketAddr>> {
        let host = normalize_host(host);
        for rule in &self.rules {
            if rule_matches(rule, &host)
                && let Some(addr) = self.servers_by_tag.get(&rule.server_tag)
            {
                return vec![*addr];
            }
        }
        if let Some(tag) = &self.final_tag
            && let Some(addr) = self.servers_by_tag.get(tag)
        {
            return vec![*addr];
        }
        // xray shape: try servers in listed order.
        self.servers.iter().map(|server| server.addr).collect()
    }

    pub(crate) async fn resolve(&self, host: &str) -> anyhow::Result<Vec<IpAddr>> {
        // Total deadline across all candidates/CNAME rounds:
        // serial candidate probing otherwise blocks a UDP
        // association (or TCP negotiate) for minutes (M-16).
        tokio::time::timeout(Duration::from_secs(10), self.resolve_inner(host))
            .await
            .map_err(|_| anyhow::anyhow!("dns resolve timed out for {host}"))?
    }

    async fn resolve_inner(&self, host: &str) -> anyhow::Result<Vec<IpAddr>> {
        let normalized = normalize_host(host);
        if let Some(ips) = self.hosts.get(&normalized) {
            return Ok(order_ips(ips.clone(), self.strategy));
        }
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if self.cache_enabled
            && let Some(ips) = self.cached(&normalized)
        {
            let ordered = order_ips(ips, self.strategy);
            if !ordered.is_empty() {
                return Ok(ordered);
            }
        }
        let candidates = self.server_candidates(host);
        ensure!(
            !candidates.is_empty(),
            "custom_config dns has no server for {host}"
        );
        let mut last_error = None;
        for candidate in candidates {
            let result = match candidate {
                None => {
                    tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, 0)))
                        .await
                        .map_err(|_| anyhow::anyhow!("local dns lookup timed out"))?
                        .map(|addrs| (addrs.map(|addr| addr.ip()).collect::<Vec<_>>(), None))
                        .map_err(anyhow::Error::from)
                }
                Some(server) => query_dns(server, host, self.strategy).await,
            };
            match result {
                Ok((ips, ttl)) if !ips.is_empty() => {
                    let ordered = order_ips(ips.clone(), self.strategy);
                    if ordered.is_empty() {
                        // Strategy filtered everything out: try
                        // the next candidate instead of caching
                        // an empty success.
                        last_error = Some(anyhow::anyhow!("dns returned no usable addresses"));
                        continue;
                    }
                    if self.cache_enabled {
                        self.store_cache_ttl(&normalized, &ips, ttl);
                    }
                    return Ok(ordered);
                }
                Ok(_) => {
                    last_error = Some(anyhow::anyhow!("dns returned no addresses"));
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.expect("at least one candidate tried"))
    }

    fn cached(&self, host: &str) -> Option<Vec<IpAddr>> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .get(host)
            .filter(|(at, ttl, _)| at.elapsed() < *ttl)
            .map(|(_, _, ips)| ips.clone())
    }

    #[cfg(test)]
    fn store_cache(&self, host: &str, ips: &[IpAddr]) {
        self.store_cache_ttl(host, ips, None);
    }

    fn store_cache_ttl(&self, host: &str, ips: &[IpAddr], ttl: Option<Duration>) {
        // Honor the answer TTL, capped at DNS_CACHE_TTL; a zero
        // TTL answer is never cached.
        let ttl = ttl.map_or(DNS_CACHE_TTL, |ttl| ttl.min(DNS_CACHE_TTL));
        if ttl.is_zero() {
            return;
        }
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= DNS_CACHE_MAX_ENTRIES && !cache.contains_key(host) {
            cache.retain(|_, (at, ttl, _)| at.elapsed() < *ttl);
            if cache.len() >= DNS_CACHE_MAX_ENTRIES {
                return;
            }
        }
        cache.insert(host.to_string(), (Instant::now(), ttl, ips.to_vec()));
    }
}

fn order_ips(mut ips: Vec<IpAddr>, strategy: Strategy) -> Vec<IpAddr> {
    ips.retain(|ip| match strategy {
        Strategy::Ipv4Only => ip.is_ipv4(),
        Strategy::Ipv6Only => ip.is_ipv6(),
        _ => true,
    });
    ips.sort_by_key(|ip| match strategy {
        Strategy::PreferIpv6 => ip.is_ipv4(),
        _ => ip.is_ipv6(),
    });
    // dedup() only removes adjacent duplicates; same-family
    // duplicates can be separated after the stable sort.
    let mut seen = std::collections::HashSet::new();
    ips.retain(|ip| seen.insert(*ip));
    ips
}

async fn query_dns(
    server: SocketAddr,
    host: &str,
    strategy: Strategy,
) -> anyhow::Result<(Vec<IpAddr>, Option<Duration>)> {
    let mut name = host.trim_end_matches('.').to_string();
    for _ in 0..4 {
        let mut ips = Vec::new();
        let mut cname = None;
        // A and AAAA in parallel: sequentially they cost two DNS
        // round trips on the connection-setup path.
        let (a, aaaa) = match strategy {
            Strategy::Ipv4Only => (
                query_once(server, &name, 1).await?,
                (Vec::new(), None, None),
            ),
            Strategy::Ipv6Only => (
                (Vec::new(), None, None),
                query_once(server, &name, 28).await?,
            ),
            _ => {
                let (a, aaaa) =
                    tokio::join!(query_once(server, &name, 1), query_once(server, &name, 28));
                // One family's failure must not discard the other's
                // success; only both failing is an error.
                match (a, aaaa) {
                    (Ok(a), Ok(aaaa)) => (a, aaaa),
                    (Ok(a), Err(_)) => (a, (Vec::new(), None, None)),
                    (Err(_), Ok(aaaa)) => ((Vec::new(), None, None), aaaa),
                    (Err(error), Err(_)) => return Err(error),
                }
            }
        };
        let mut min_ttl: Option<Duration> = None;
        for (answers, next, ttl) in [a, aaaa] {
            ips.extend(answers);
            if cname.is_none() {
                cname = next;
            }
            if let Some(ttl) = ttl {
                min_ttl = Some(min_ttl.map_or(ttl, |current: Duration| current.min(ttl)));
            }
        }
        if !ips.is_empty() {
            return Ok((ips, min_ttl));
        }
        match cname {
            Some(next) => name = next,
            None => return Ok((Vec::new(), None)),
        }
    }
    bail!("dns CNAME chain for {host} is too long")
}

fn random_dns_id(name: &str, qtype: u16) -> u16 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    // RandomState is keyed from OS randomness per process; mix
    // in time/counter/name so ids are not predictable off-path
    // (the old pid ^ subsec_nanos had almost no entropy).
    let mut hasher = RandomState::new().build_hasher();
    hasher.write(name.as_bytes());
    hasher.write_u16(qtype);
    hasher.write_u64(COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    (hasher.finish() >> 16) as u16
}

fn build_dns_query(id: u16, name: &str, qtype: u16) -> anyhow::Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "invalid dns name {name:?}"
        );
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(packet)
}

async fn query_once(
    server: SocketAddr,
    name: &str,
    qtype: u16,
) -> anyhow::Result<(Vec<IpAddr>, Option<String>, Option<Duration>)> {
    let id = random_dns_id(name, qtype);
    let packet = build_dns_query(id, name, qtype)?;
    let bind: SocketAddr = if server.is_ipv6() {
        "[::]:0".parse().expect("bind addr")
    } else {
        "0.0.0.0:0".parse().expect("bind addr")
    };
    let socket = UdpSocket::bind(bind).await.context("bind dns socket")?;
    socket.connect(server).await.context("connect dns server")?;
    socket.send(&packet).await.context("send dns query")?;
    // Keep receiving until the deadline: one forged/mismatched
    // datagram must not kill the query (cheap DoS), it is
    // ignored while waiting for the genuine response.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut buffer = [0u8; 4096];
    loop {
        let read = tokio::time::timeout_at(deadline, socket.recv(&mut buffer))
            .await
            .context("dns query timed out")?
            .context("read dns response")?;
        match parse_dns_response(&buffer[..read], id, name, qtype) {
            Ok(result) => return Ok(result),
            Err(error) if error.to_string().contains("dns query failed with rcode") => {
                // NXDOMAIN/SERVFAIL/REFUSED from the queried
                // server (id + question already validated):
                // definitive, return now.
                return Err(error);
            }
            Err(error) if error.to_string().contains("TC set") => {
                // Truncated UDP answer: retry over TCP instead
                // of making the name unreachable.
                return query_tcp(server, &packet, id, name, qtype).await;
            }
            Err(_) => continue,
        }
    }
}

async fn query_tcp(
    server: SocketAddr,
    packet: &[u8],
    id: u16,
    name: &str,
    qtype: u16,
) -> anyhow::Result<(Vec<IpAddr>, Option<String>, Option<Duration>)> {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(server))
        .await
        .context("dns tcp connect timed out")?
        .context("connect dns server over tcp")?;
    let len = u16::try_from(packet.len()).context("dns query too large")?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(packet).await?;
    let mut len_bytes = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len_bytes))
        .await
        .context("dns tcp response timed out")??;
    let len = u16::from_be_bytes(len_bytes) as usize;
    ensure!(
        (12..=65535).contains(&len),
        "dns tcp response length invalid"
    );
    let mut buffer = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buffer))
        .await
        .context("dns tcp response timed out")??;
    parse_dns_response(&buffer, id, name, qtype)
}

/// Validate a DNS response against the query that produced it:
/// QR bit, opcode, id, question name/qtype/qclass, and every
/// answer owner must be the queried name or a CNAME target in
/// the chain. Without this an off-path/on-path forged answer
/// was accepted and cached for every user (cache poisoning).
fn parse_dns_response(
    packet: &[u8],
    expected_id: u16,
    expected_name: &str,
    expected_qtype: u16,
) -> anyhow::Result<(Vec<IpAddr>, Option<String>, Option<Duration>)> {
    ensure!(packet.len() >= 12, "dns response is truncated");
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    ensure!(id == expected_id, "dns response id mismatch");
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    ensure!(
        flags & 0x8000 != 0,
        "dns packet is not a response (QR clear)"
    );
    ensure!(flags & 0x7800 == 0, "dns response opcode is not QUERY");
    ensure!(flags & 0x0200 == 0, "dns response is truncated (TC set)");
    let rcode = flags & 0x000f;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    ensure!(qdcount == 1, "dns response must echo exactly one question");
    ensure!(ancount <= 256, "dns response has too many answers");
    let expected = normalize_host(expected_name);
    let mut offset = 12;
    let question = read_name(packet, offset)?;
    ensure!(
        normalize_host(&question) == expected,
        "dns response question does not match query"
    );
    offset = skip_name(packet, offset)?;
    ensure!(offset + 4 <= packet.len(), "dns question is truncated");
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    ensure!(
        qtype == expected_qtype && qclass == 1,
        "dns response question qtype/qclass does not match query"
    );
    offset += 4;
    // Rcode judged only after id + question validate, so a
    // forged NXDOMAIN/SERVFAIL cannot kill the query; a genuine
    // one is definitive and query_once returns it immediately
    // instead of waiting out the full 5s deadline.
    ensure!(rcode == 0, "dns query failed with rcode {rcode}");
    let mut ips = Vec::new();
    let mut cname = None;
    let mut min_ttl: Option<Duration> = None;
    // Owners allowed to carry answers: the queried name plus
    // each CNAME target as the chain is walked.
    let mut allowed_owners: HashSet<String> = HashSet::from([expected]);
    for _ in 0..ancount {
        let owner = normalize_host(&read_name(packet, offset)?);
        offset = skip_name(packet, offset)?;
        ensure!(offset + 10 <= packet.len(), "dns answer is truncated");
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let ttl = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        ensure!(offset + rdlen <= packet.len(), "dns rdata is truncated");
        let rdata = &packet[offset..offset + rdlen];
        if rclass == 1 && allowed_owners.contains(&owner) {
            match rtype {
                1 if rdlen == 4 && expected_qtype == 1 => {
                    ips.push(IpAddr::V4(Ipv4Addr::new(
                        rdata[0], rdata[1], rdata[2], rdata[3],
                    )));
                    min_ttl = Some(
                        min_ttl.map_or(Duration::from_secs(u64::from(ttl)), |current| {
                            current.min(Duration::from_secs(u64::from(ttl)))
                        }),
                    );
                }
                28 if rdlen == 16 && expected_qtype == 28 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(rdata);
                    ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                    min_ttl = Some(
                        min_ttl.map_or(Duration::from_secs(u64::from(ttl)), |current| {
                            current.min(Duration::from_secs(u64::from(ttl)))
                        }),
                    );
                }
                5 => {
                    if let Ok(target) = read_name(packet, offset) {
                        let target = normalize_host(&target);
                        allowed_owners.insert(target.clone());
                        if cname.is_none() {
                            cname = Some(target);
                        }
                    }
                }
                _ => {}
            }
        }
        offset += rdlen;
    }
    Ok((ips, cname, min_ttl))
}

fn skip_name(packet: &[u8], mut offset: usize) -> anyhow::Result<usize> {
    loop {
        ensure!(offset < packet.len(), "dns name is truncated");
        let len = packet[offset] as usize;
        if len == 0 {
            return Ok(offset + 1);
        }
        if len & 0xc0 == 0xc0 {
            ensure!(offset + 2 <= packet.len(), "dns name pointer is truncated");
            return Ok(offset + 2);
        }
        ensure!(len <= 63, "dns label is too long");
        offset += 1 + len;
    }
}

fn read_name(packet: &[u8], mut offset: usize) -> anyhow::Result<String> {
    let mut labels = Vec::new();
    for _ in 0..32 {
        ensure!(offset < packet.len(), "dns name is truncated");
        let len = packet[offset] as usize;
        if len == 0 {
            return Ok(labels.join("."));
        }
        if len & 0xc0 == 0xc0 {
            ensure!(offset + 2 <= packet.len(), "dns name pointer is truncated");
            offset = ((len & 0x3f) << 8) | packet[offset + 1] as usize;
            continue;
        }
        ensure!(
            len <= 63 && offset + 1 + len <= packet.len(),
            "dns label is truncated"
        );
        labels.push(String::from_utf8_lossy(&packet[offset + 1..offset + 1 + len]).into_owned());
        offset += 1 + len;
    }
    bail!("dns name has too many labels")
}

/// Whether a resolved destination falls in the private block
/// ranges. This is the DNS-override path's SSRF guard and must
/// agree with Aerion's direct path, so it consumes Aerion's own
/// `PRIVATE_BLOCK_CIDRS` (which includes `192.0.0.0/24` and the
/// `198.18.0.0/15` benchmarking range the old predicate missed)
/// instead of re-deriving a near-copy from `Ipv4Addr` helpers.
/// The address is canonicalised first so IPv4-mapped forms —
/// including Shadowrocket's nonstandard `::ffff:0:a.b.c.d` —
/// cannot smuggle a blocked IPv4 address past the IPv4 CIDRs
/// (`IpCidr::contains` canonicalises too; doing it here keeps
/// the guarantee local to this guard).
pub(crate) fn ip_blocked_pub(ip: IpAddr) -> bool {
    ip_blocked(ip)
}

fn ip_blocked(ip: IpAddr) -> bool {
    use ::aerion::routing::{IpCidr, PRIVATE_BLOCK_CIDRS};
    // Parsed once: this runs per connection / UDP packet.
    static PARSED: std::sync::OnceLock<Vec<IpCidr>> = std::sync::OnceLock::new();
    let cidrs = PARSED.get_or_init(|| {
        PRIVATE_BLOCK_CIDRS
            .iter()
            .map(|cidr| {
                IpCidr::parse(cidr)
                    .unwrap_or_else(|error| panic!("invalid block CIDR {cidr}: {error}"))
            })
            .collect()
    });
    let ip = ::aerion::protocol::canonical_ip(ip);
    if cidrs.iter().any(|cidr| cidr.contains(ip)) {
        return true;
    }
    // IPv4 embedded in NAT64/6to4/Teredo translation prefixes
    // is judged against the same ranges: a translator would
    // deliver to the embedded private address.
    if let IpAddr::V6(v6) = ip {
        return ::aerion::routing::embedded_ipv4s(v6)
            .into_iter()
            .any(|embedded| cidrs.iter().any(|cidr| cidr.contains(IpAddr::V4(embedded))));
    }
    false
}

/// Concurrent dns-direct connections (TCP relays + UDP
/// associations). Each holds socket buffers (a UDP association
/// allocates two ~64KiB datagram buffers), so an unbounded spawn
/// per accept let a connection flood grow memory without limit;
/// excess connections are dropped at accept, like the chain
/// relay's 1024 cap.
const DNS_DIRECT_MAX_CONNECTIONS: usize = 512;
/// Budget for the SOCKS greeting + request + resolve + connect
/// phase. Established relays/associations are not timed out
/// (long-lived proxy connections are legitimate); only a client
/// that never finishes negotiating is cut.
const DNS_DIRECT_NEGOTIATE_TIMEOUT: Duration = Duration::from_secs(15);

/// Serve the internal DNS-direct SOCKS5 outbound on `listener`.
/// Per-connection failures log at debug (like the chain relays):
/// at warn, a scan or a dead upstream floods the journal with one
/// line per connection attempt. Connection tasks register in
/// `tasks` so replacing the router cancels in-flight children,
/// not just this listener.
pub(crate) async fn serve_dns_direct(
    listener: TcpListener,
    dns: Arc<DnsOverride>,
    block_private: bool,
    tasks: Arc<crate::task_registry::TaskRegistry>,
) {
    let conn_limit = Arc::new(tokio::sync::Semaphore::new(DNS_DIRECT_MAX_CONNECTIONS));
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    tracing::debug!("dns-direct connection limit reached; dropping connection");
                    continue;
                };
                let dns = dns.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_socks(stream, dns, block_private).await {
                        tracing::debug!(%error, "dns-direct outbound connection failed");
                    }
                });
            }
            Err(error) => {
                warn!(%error, "dns-direct listener accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

enum Negotiated {
    Connect(TcpStream, TcpStream),
    UdpAssociate(TcpStream),
}

async fn handle_socks(
    stream: TcpStream,
    dns: Arc<DnsOverride>,
    block_private: bool,
) -> anyhow::Result<()> {
    let negotiated = tokio::time::timeout(
        DNS_DIRECT_NEGOTIATE_TIMEOUT,
        negotiate_socks(stream, &dns, block_private),
    )
    .await
    .map_err(|_| anyhow::anyhow!("dns-direct SOCKS negotiation timed out"))??;
    match negotiated {
        Negotiated::Connect(mut local, mut remote) => {
            tokio::io::copy_bidirectional(&mut local, &mut remote).await?;
            Ok(())
        }
        Negotiated::UdpAssociate(control) => {
            handle_udp_associate(control, dns, block_private).await
        }
    }
}

async fn negotiate_socks(
    mut stream: TcpStream,
    dns: &Arc<DnsOverride>,
    block_private: bool,
) -> anyhow::Result<Negotiated> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    ensure!(greeting[0] == 5, "dns-direct expects SOCKS5");
    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    ensure!(
        methods.contains(&0),
        "dns-direct SOCKS client does not offer no-auth"
    );
    stream.write_all(&[5, 0]).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    ensure!(head[0] == 5 && head[2] == 0, "dns-direct expects SOCKS5");
    if head[1] == 3 {
        // UDP ASSOCIATE: consume the requested bind address, then
        // relay datagrams, resolving names through the override.
        let addr_len = match head[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                len[0] as usize
            }
            other => bail!("dns-direct unsupported SOCKS address type {other}"),
        };
        let mut rest = vec![0u8; addr_len + 2];
        stream.read_exact(&mut rest).await?;
        return Ok(Negotiated::UdpAssociate(stream));
    }
    ensure!(
        head[1] == 1,
        "dns-direct only supports CONNECT and UDP ASSOCIATE"
    );
    let (host, ip) = match head[3] {
        1 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            (None, Some(IpAddr::V4(Ipv4Addr::from(octets))))
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            (Some(String::from_utf8_lossy(&name).into_owned()), None)
        }
        4 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            (None, Some(IpAddr::V6(Ipv6Addr::from(octets))))
        }
        other => bail!("dns-direct unsupported SOCKS address type {other}"),
    };
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    let ips = match (host, ip) {
        (Some(host), _) => dns.resolve(&host).await?,
        (None, Some(ip)) => vec![ip],
        (None, None) => bail!("dns-direct request has no destination"),
    };
    let allowed: Vec<IpAddr> = ips
        .into_iter()
        .filter(|ip| !block_private || !ip_blocked(*ip))
        .collect();
    if allowed.is_empty() {
        stream.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("dns-direct destination resolves to a blocked private address");
    }
    let mut last_error = None;
    let mut remote = None;
    for ip in allowed {
        match tokio::time::timeout(
            Duration::from_secs(10),
            TcpStream::connect(SocketAddr::new(ip, port)),
        )
        .await
        {
            Ok(Ok(stream)) => {
                remote = Some(stream);
                break;
            }
            Ok(Err(error)) => last_error = Some(anyhow::Error::from(error)),
            Err(_) => last_error = Some(anyhow::anyhow!("connect timed out")),
        }
    }
    let remote = match remote {
        Some(remote) => remote,
        None => {
            stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(last_error.expect("at least one address tried"));
        }
    };
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    Ok(Negotiated::Connect(stream, remote))
}

/// SOCKS UDP ASSOCIATE relay for the dns-direct outbound: client
/// datagrams carry SOCKS UDP headers; domain targets resolve
/// through the DNS override, resolved private addresses are
/// dropped when the private block is on, and replies are encoded
/// back with their source address.
async fn handle_udp_associate(
    mut control: TcpStream,
    dns: Arc<DnsOverride>,
    block_private: bool,
) -> anyhow::Result<()> {
    let local = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .context("bind dns-direct UDP associate socket")?,
    );
    let outbound = Arc::new(match UdpSocket::bind("[::]:0").await {
        Ok(socket) => socket,
        // No IPv6 on the host: fall back to IPv4 instead of
        // failing every UDP association.
        Err(_) => UdpSocket::bind("0.0.0.0:0")
            .await
            .context("bind dns-direct UDP outbound socket")?,
    });
    let bind = local.local_addr()?;
    let mut reply = vec![5, 0, 0, 1];
    match bind.ip() {
        IpAddr::V4(ip) => reply.extend_from_slice(&ip.octets()),
        IpAddr::V6(_) => bail!("dns-direct UDP bind is not IPv4"),
    }
    reply.extend_from_slice(&bind.port().to_be_bytes());
    control.write_all(&reply).await?;

    let client = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
    // Destinations this association actually sent to: replies
    // from any other source are dropped (injection guard).
    // Ordered set with FIFO eviction at the cap: a full set
    // must evict the oldest destination instead of sending to
    // a new one whose replies the filter would black-hole.
    let destinations = Arc::new(Mutex::new(std::collections::VecDeque::<SocketAddr>::new()));
    // 300s IDLE timeout (not total lifetime): an association
    // carrying traffic stays up; only silence ends it.
    let last_activity = Arc::new(Mutex::new(Instant::now()));
    let uplink = {
        let local = local.clone();
        let outbound = outbound.clone();
        let client = client.clone();
        let destinations = destinations.clone();
        let last_activity = last_activity.clone();
        async move {
            let mut buffer = vec![0u8; u16::MAX as usize + 512];
            loop {
                let (read, from) = local
                    .recv_from(&mut buffer)
                    .await
                    .context("receive dns-direct UDP packet")?;
                if !from.ip().is_loopback() {
                    continue;
                }
                let packet = &buffer[..read];
                if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
                    continue;
                }
                let (host, ip, offset) = match packet[3] {
                    1 if packet.len() >= 10 => (
                        None,
                        Some(IpAddr::V4(Ipv4Addr::new(
                            packet[4], packet[5], packet[6], packet[7],
                        ))),
                        8,
                    ),
                    3 if packet.len() >= 5 => {
                        let len = packet[4] as usize;
                        if packet.len() < 5 + len + 2 {
                            continue;
                        }
                        (
                            Some(String::from_utf8_lossy(&packet[5..5 + len]).into_owned()),
                            None,
                            5 + len,
                        )
                    }
                    4 if packet.len() >= 22 => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&packet[4..20]);
                        (None, Some(IpAddr::V6(Ipv6Addr::from(octets))), 20)
                    }
                    _ => continue,
                };
                if packet.len() < offset + 2 {
                    continue;
                }
                let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
                if port == 0 {
                    continue;
                }
                // Lock the reply client only on a parsed packet:
                // a malformed loopback datagram must not claim
                // the association or refresh its idle timer.
                {
                    let mut locked = client.lock().await;
                    match *locked {
                        None => *locked = Some(from),
                        Some(addr) if addr != from => continue,
                        _ => {}
                    }
                }
                let payload = &packet[offset + 2..];
                let ips = match (host, ip) {
                    (Some(host), _) => match dns.resolve(&host).await {
                        Ok(ips) => ips,
                        Err(error) => {
                            tracing::debug!(%error, "dns-direct UDP resolve failed");
                            continue;
                        }
                    },
                    (None, Some(ip)) => vec![ip],
                    (None, None) => continue,
                };
                let Some(ip) = ips
                    .into_iter()
                    .find(|ip| !block_private || !ip_blocked(*ip))
                else {
                    continue;
                };
                let dest = SocketAddr::new(ip, port);
                let dest = match (outbound.local_addr().map(|a| a.ip()), dest) {
                    (Ok(IpAddr::V6(_)), SocketAddr::V4(v4)) => {
                        SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port()))
                    }
                    _ => dest,
                };
                // Insert before send (reply race) but refresh
                // FIFO position on resend, and roll back a fresh
                // entry if the send fails so a failed destination
                // is not authorized as a reply source.
                let mut inserted = Vec::new();
                {
                    let mut set = destinations.lock().unwrap_or_else(|e| e.into_inner());
                    let push = |set: &mut std::collections::VecDeque<SocketAddr>,
                                addr,
                                inserted: &mut Vec<SocketAddr>| {
                        if let Some(pos) = set.iter().position(|item| *item == addr) {
                            set.remove(pos);
                        } else {
                            while set.len() >= 1024 {
                                set.pop_front();
                            }
                            inserted.push(addr);
                        }
                        set.push_back(addr);
                    };
                    push(&mut set, dest, &mut inserted);
                    if let IpAddr::V6(ip) = dest.ip()
                        && let Some(v4) = ip.to_ipv4_mapped()
                    {
                        push(
                            &mut set,
                            SocketAddr::new(IpAddr::V4(v4), dest.port()),
                            &mut inserted,
                        );
                    }
                }
                match outbound.send_to(payload, dest).await {
                    Ok(_) => {
                        *last_activity.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                    }
                    Err(error) => {
                        tracing::debug!(%dest, %error, "dns-direct UDP send failed");
                        if !inserted.is_empty() {
                            let mut set = destinations.lock().unwrap_or_else(|e| e.into_inner());
                            set.retain(|addr| !inserted.contains(addr));
                        }
                    }
                }
            }
            #[allow(unreachable_code)]
            anyhow::Ok(())
        }
    };
    let downlink = {
        let local = local.clone();
        let outbound = outbound.clone();
        let client = client.clone();
        let destinations = destinations.clone();
        let last_activity = last_activity.clone();
        async move {
            let mut buffer = vec![0u8; u16::MAX as usize];
            loop {
                let (read, source) = outbound
                    .recv_from(&mut buffer)
                    .await
                    .context("receive dns-direct UDP response")?;
                if !destinations
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&source)
                {
                    continue;
                }
                let Some(client) = *client.lock().await else {
                    continue;
                };
                let source = match source.ip() {
                    IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                        Some(v4) => SocketAddr::new(IpAddr::V4(v4), source.port()),
                        None => source,
                    },
                    IpAddr::V4(_) => source,
                };
                let mut packet = vec![0, 0, 0];
                match source.ip() {
                    IpAddr::V4(ip) => {
                        packet.push(1);
                        packet.extend_from_slice(&ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        packet.push(4);
                        packet.extend_from_slice(&ip.octets());
                    }
                }
                packet.extend_from_slice(&source.port().to_be_bytes());
                packet.extend_from_slice(&buffer[..read]);
                match local.send_to(&packet, client).await {
                    Ok(_) => {
                        *last_activity.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                    }
                    Err(error) => {
                        tracing::debug!(%error, "dns-direct UDP response send failed; dropping");
                    }
                }
            }
            #[allow(unreachable_code)]
            anyhow::Ok(())
        }
    };
    let control_closed = async {
        let mut byte = [0u8; 1];
        loop {
            match control.read(&mut byte).await {
                Ok(0) | Err(_) => return anyhow::Ok(()),
                Ok(_) => continue,
            }
        }
    };
    // Idle associations must not hold a permit forever: end
    // after 300s without a packet in either direction. Active
    // associations are not cut at 300s total.
    let mut uplink = Box::pin(uplink);
    let mut downlink = Box::pin(downlink);
    let mut control_closed = Box::pin(control_closed);
    loop {
        let result = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::select! {
                result = &mut uplink => result,
                result = &mut downlink => result,
                result = &mut control_closed => result,
            }
        })
        .await;
        match result {
            Ok(result) => return result,
            Err(_) => {
                let idle = last_activity
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .elapsed();
                if idle >= Duration::from_secs(300) {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_singbox_and_xray_shapes() {
        let dns = parse_dns_section(&json!({
            "servers": [
                {"tag": "remote", "type": "udp", "server": "8.8.8.8"},
                {"tag": "local", "type": "local"}
            ],
            "rules": [{"domain_suffix": ["cn"], "server": "local"}],
            "final": "remote",
            "strategy": "prefer_ipv6"
        }))
        .expect("parse")
        .expect("override");
        assert_eq!(dns.final_tag.as_deref(), Some("remote"));
        assert_eq!(dns.server_candidates("example.cn"), vec![None]);
        assert_eq!(
            dns.server_candidates("example.com"),
            vec![Some("8.8.8.8:53".parse().unwrap())]
        );

        let dns = parse_dns_section(&json!({
            "servers": ["1.1.1.1", {"address": "8.8.4.4", "port": 5353}],
            "hosts": {"pinned.example": "203.0.113.7"},
            "queryStrategy": "UseIPv4"
        }))
        .expect("parse xray")
        .expect("override");
        assert_eq!(
            dns.hosts["pinned.example"],
            vec!["203.0.113.7".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(dns.strategy, Strategy::Ipv4Only);
    }

    #[test]
    fn suffix_rules_match_label_boundaries_only() {
        let dns = parse_dns_section(&json!({
            "servers": [
                {"tag": "remote", "type": "udp", "server": "8.8.8.8"},
                {"tag": "local", "type": "local"}
            ],
            "rules": [
                {"domain": ["exact.example"], "domain_suffix": [".cn", "example.org"], "server": "local"}
            ],
            "final": "remote"
        }))
        .expect("parse")
        .expect("override");
        // Suffix set probed via host label suffixes.
        assert_eq!(dns.server_candidates("a.b.cn"), vec![None]);
        assert_eq!(dns.server_candidates("cn"), vec![None]);
        assert_eq!(dns.server_candidates("www.example.org"), vec![None]);
        assert_eq!(dns.server_candidates("exact.example"), vec![None]);
        // No partial-label matches.
        assert_eq!(
            dns.server_candidates("evilcn"),
            vec![Some("8.8.8.8:53".parse().unwrap())]
        );
        assert_eq!(
            dns.server_candidates("notexample.org.evil.com"),
            vec![Some("8.8.8.8:53".parse().unwrap())]
        );
        assert_eq!(
            dns.server_candidates("sub.exact.example"),
            vec![Some("8.8.8.8:53".parse().unwrap())]
        );
    }

    #[test]
    fn rejects_doh_and_unknown_refs() {
        assert!(parse_dns_section(&json!({"servers": ["https://dns.example/dns-query"]})).is_err());
        assert!(
            parse_dns_section(&json!({
                "servers": [{"tag": "a", "server": "8.8.8.8"}],
                "final": "missing"
            }))
            .is_err()
        );
        assert!(
            parse_dns_section(&json!({"servers": [{"type": "local"}]}))
                .expect("parse")
                .is_none()
        );
    }

    #[tokio::test]
    async fn hosts_pin_resolves_without_network() {
        let dns = parse_dns_section(&json!({
            "servers": ["8.8.8.8"],
            "hosts": {"pinned.example": ["203.0.113.7", "2001:db8::1"]}
        }))
        .expect("parse")
        .expect("override");
        let ips = dns.resolve("PINNED.example.").await.expect("resolve");
        assert_eq!(ips.len(), 2);
        assert!(ips[0].is_ipv4());
    }

    #[test]
    fn dns_cache_hits_and_stays_bounded() {
        let dns = parse_dns_section(&json!({
            "servers": ["8.8.8.8"]
        }))
        .expect("parse")
        .expect("override");
        let ips = vec!["203.0.113.7".parse::<IpAddr>().unwrap()];
        assert!(dns.cached("example.com").is_none());
        dns.store_cache("example.com", &ips);
        assert_eq!(dns.cached("example.com"), Some(ips));
        for index in 0..(DNS_CACHE_MAX_ENTRIES + 10) {
            dns.store_cache(
                &format!("host-{index}.example"),
                &["203.0.113.8".parse::<IpAddr>().unwrap()],
            );
        }
        assert!(
            dns.cache.lock().expect("cache").len() <= DNS_CACHE_MAX_ENTRIES,
            "cache must stay bounded under a hostile name stream"
        );
    }

    #[test]
    fn dns_response_parser_reads_a_and_cname() {
        // Hand-built response: one question, CNAME + A answers.
        let mut packet = Vec::new();
        packet.extend_from_slice(&0x1234u16.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&2u16.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]);
        packet.extend_from_slice(&[3]);
        packet.extend_from_slice(b"www");
        packet.extend_from_slice(&[7]);
        packet.extend_from_slice(b"example");
        packet.extend_from_slice(&[3]);
        packet.extend_from_slice(b"com");
        packet.push(0);
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        // Answer 1: pointer to question, CNAME example.com
        packet.extend_from_slice(&[0xc0, 0x0c]);
        packet.extend_from_slice(&5u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&60u32.to_be_bytes());
        packet.extend_from_slice(&2u16.to_be_bytes());
        packet.extend_from_slice(&[0xc0, 0x10]); // "example.com" at offset 16
        // Answer 2: A 203.0.113.9
        packet.extend_from_slice(&[0xc0, 0x10]);
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&60u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[203, 0, 113, 9]);
        let (ips, cname, ttl) =
            parse_dns_response(&packet, 0x1234, "www.example.com", 1).expect("parse");
        assert_eq!(ttl, Some(Duration::from_secs(60)));
        assert_eq!(ips, vec!["203.0.113.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(cname.as_deref(), Some("example.com"));
    }

    #[test]
    fn dns_response_parser_rejects_poisoned_packets() {
        // Minimal valid A response for www.example.com.
        let mut packet = Vec::new();
        packet.extend_from_slice(&0x1234u16.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]);
        for label in ["www", "example", "com"] {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&[0xc0, 0x0c]);
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&60u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[203, 0, 113, 9]);
        assert!(parse_dns_response(&packet, 0x1234, "www.example.com", 1).is_ok());
        // QR=0 (a query, not a response).
        let mut query = packet.clone();
        query[2] = 0x01;
        query[3] = 0x00;
        assert!(parse_dns_response(&query, 0x1234, "www.example.com", 1).is_err());
        // Wrong transaction id.
        assert!(parse_dns_response(&packet, 0x9999, "www.example.com", 1).is_err());
        // Answer for a different question name.
        assert!(parse_dns_response(&packet, 0x1234, "evil.example.com", 1).is_err());
        // Wrong qtype.
        assert!(parse_dns_response(&packet, 0x1234, "www.example.com", 28).is_err());
    }

    #[test]
    fn ip_blocked_aligns_with_aerion_private_block_cidrs() {
        // Every Aerion PRIVATE_BLOCK_CIDRS range, incl. the
        // 192.0.0.0/24 and 198.18.0.0/15 ranges the old
        // hand-rolled predicate let through.
        for ip in [
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.0.254",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "::1",
            // Extra non-unicast / reserved ranges.
            "0.0.0.0",
            "0.1.2.3",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.254",
            "255.255.255.255",
            "::",
            "2001:db8::1",
            "ff02::1",
            // IPv4-mapped and Shadowrocket nonstandard mapped
            // forms of blocked addresses.
            "::ffff:127.0.0.1",
            "::ffff:192.0.0.1",
            "::ffff:198.18.0.1",
            "::ffff:0:127.0.0.1",
            "::ffff:0:192.168.1.1",
            "::ffff:0:0.0.0.0",
            "::ffff:0:224.0.0.1",
            "::ffff:0:240.0.0.1",
        ] {
            assert!(ip_blocked(ip.parse().unwrap()), "{ip} must be blocked");
        }
        // Public addresses, incl. just outside each blocked
        // range's boundary, stay dialable.
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "100.128.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "198.20.0.1",
            "198.17.255.254",
            "223.255.255.254",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
            "::ffff:0:8.8.8.8",
        ] {
            assert!(!ip_blocked(ip.parse().unwrap()), "{ip} must be allowed");
        }
    }

    #[test]
    fn audit17_equivalent_dual_writes_and_null_sections() {
        // audit17 L15/L06: equivalent spellings are not conflicts.
        let dns = parse_dns_section(&json!({
            "servers": [{
                "tag": "remote", "type": "udp",
                "server": "udp://8.8.8.8", "address": "8.8.8.8",
                "server_port": 53, "port": "53"
            }],
            "final": "remote",
            "strategy": "prefer_ipv4",
            "queryStrategy": "UseIP"
        }))
        .expect("equivalent dual writes parse")
        .expect("override");
        assert_eq!(dns.final_tag.as_deref(), Some("remote"));
        // Embedded port conflicting with explicit port fails.
        assert!(
            parse_dns_section(&json!({
                "servers": [{"tag": "r", "server": "8.8.8.8:5353", "port": 53}],
                "final": "r"
            }))
            .is_err()
        );
        // Null sections are absent, not errors.
        assert!(
            parse_dns_section(&json!({
                "servers": null, "rules": null, "hosts": null, "final": null
            }))
            .expect("null sections parse")
            .is_none()
        );
    }

    #[test]
    fn audit18_dns_case_equivalent_spellings() {
        // UDP:// scheme and LOCALHOST are equivalent spellings.
        let dns = parse_dns_section(&json!({
            "servers": [{"tag": "a", "type": "udp",
                         "server": "UDP://LOCALHOST", "address": "localhost"}],
            "final": "a"
        }))
        .expect("parse")
        .expect("override");
        assert_eq!(dns.final_tag.as_deref(), Some("a"));
        assert!(parse_server_address("UDP://8.8.8.8", 53).is_ok());
    }

    #[test]
    fn audit20_dns_nested_scheme_and_trailing_dot() {
        // Nested udp:// must not recurse (stack overflow);
        // audit23 L08: a doubled scheme rejects outright.
        let nested = format!("{}8.8.8.8", "udp://".repeat(100_000));
        assert!(parse_server_address(&nested, 53).is_err());
        // One trailing dot, with and without embedded port.
        assert_eq!(
            parse_server_address("localhost.:5353", 53).unwrap(),
            Some("127.0.0.1:5353".parse().unwrap())
        );
        assert!(parse_server_address("127.0.0.1.", 53).is_ok());
        assert!(parse_server_address("[::1].", 53).is_ok());
        assert!(parse_server_address("localhost..", 53).is_err());
    }

    #[test]
    fn audit23_dns_port_and_scheme_guards() {
        // L08: embedded port survives server/address agreement.
        let dns = parse_dns_section(&json!({
            "servers": [{"tag": "a", "server": "8.8.8.8:5353", "address": "8.8.8.8"}],
            "final": "a"
        }))
        .expect("parse")
        .expect("override");
        assert_eq!(
            dns.server_candidates("example.com"),
            vec![Some("8.8.8.8:5353".parse().unwrap())]
        );
        // audit24 L02: zero-port spellings 00/+0 too.
        for bad in [
            "8.8.8.8:0",
            "localhost:0",
            "localhost:00",
            "localhost:+0",
            "[::1]:0",
            "[::1]:00",
            "udp://udp://8.8.8.8",
        ] {
            assert!(
                parse_dns_section(&json!({"servers": [bad]})).is_err(),
                "{bad} must reject"
            );
        }
    }
}
