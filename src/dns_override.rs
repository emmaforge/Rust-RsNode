//! Operator DNS override from `custom_config` `dns` section
//! (xbnode deep-merge: custom dns replaces the generated one).
//!
//! Aerion's router resolves direct destinations with the system
//! resolver and exposes no DNS hook, so NodeRS implements the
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
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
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
    domains: Vec<String>,
    domain_suffixes: Vec<String>,
    server_tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DnsOverride {
    servers: Vec<DnsServer>,
    final_tag: Option<String>,
    hosts: HashMap<String, Vec<IpAddr>>,
    rules: Vec<DnsRule>,
    strategy: Strategy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Strategy {
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn parse_server_address(raw: &str, port: u16) -> anyhow::Result<Option<SocketAddr>> {
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case("local") || raw.eq_ignore_ascii_case("localhost") {
        return Ok(None);
    }
    if let Some(rest) = raw.strip_prefix("udp://") {
        return parse_server_address(rest, port);
    }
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
    for key in object.keys() {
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
        object.get("fakeip").is_none_or(|v| v.is_null()),
        "custom_config dns.fakeip is not supported"
    );

    let mut servers = Vec::new();
    if let Some(list) = object.get("servers") {
        let list = list
            .as_array()
            .context("custom_config dns.servers must be a list")?;
        ensure!(list.len() <= 32, "custom_config dns has too many servers");
        for (index, entry) in list.iter().enumerate() {
            servers.push(parse_dns_server(index, entry)?);
        }
    }

    let mut hosts: HashMap<String, Vec<IpAddr>> = HashMap::new();
    if let Some(hosts_value) = object.get("hosts") {
        let hosts_object = hosts_value
            .as_object()
            .context("custom_config dns.hosts must be an object")?;
        ensure!(
            hosts_object.len() <= 10_000,
            "custom_config dns.hosts is too large"
        );
        for (host, target) in hosts_object {
            let mut ips = Vec::new();
            let targets: Vec<&Value> = match target {
                Value::Array(items) => items.iter().collect(),
                other => vec![other],
            };
            for target in targets {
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
                !ips.is_empty(),
                "custom_config dns.hosts[{host:?}] is empty"
            );
            hosts.insert(normalize_host(host), ips);
        }
    }

    let mut rules = Vec::new();
    if let Some(list) = object.get("rules") {
        let list = list
            .as_array()
            .context("custom_config dns.rules must be a list")?;
        ensure!(list.len() <= 1000, "custom_config dns has too many rules");
        for (index, entry) in list.iter().enumerate() {
            let rule = entry
                .as_object()
                .with_context(|| format!("custom_config dns.rules[{index}] must be an object"))?;
            let Some(server) = rule.get("server").and_then(Value::as_str) else {
                // Rules without a server select an outbound; those
                // are compiled as route rules by the caller.
                continue;
            };
            rules.push(DnsRule {
                domains: string_list(rule, "domain")?,
                domain_suffixes: string_list(rule, "domain_suffix")?,
                server_tag: server.trim().to_string(),
            });
        }
    }

    let final_tag = object
        .get("final")
        .and_then(Value::as_str)
        .map(|tag| tag.trim().to_string())
        .filter(|tag| !tag.is_empty());
    let strategy = parse_strategy(
        object
            .get("strategy")
            .or_else(|| object.get("queryStrategy"))
            .and_then(Value::as_str),
    )?;

    let dns = DnsOverride {
        servers,
        final_tag,
        hosts,
        rules,
        strategy,
    };
    // Validate server references up front so a typo fails config
    // apply, not the first connection.
    if let Some(tag) = &dns.final_tag {
        ensure!(
            dns.servers.iter().any(|server| &server.tag == tag),
            "custom_config dns.final references unknown server {tag:?}"
        );
    }
    for rule in &dns.rules {
        ensure!(
            dns.servers
                .iter()
                .any(|server| server.tag == rule.server_tag),
            "custom_config dns rule references unknown server {:?}",
            rule.server_tag
        );
    }
    if dns.servers.iter().all(|server| server.addr.is_none())
        && dns.hosts.is_empty()
        && dns.rules.is_empty()
    {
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
                return Ok(DnsServer { tag, addr: None });
            }
            ensure!(
                matches!(kind.as_str(), "" | "udp"),
                "custom_config dns server type {kind:?} is not supported (plain UDP DNS only)"
            );
            let address = object
                .get("server")
                .or_else(|| object.get("address"))
                .and_then(Value::as_str)
                .with_context(|| {
                    format!("custom_config dns.servers[{index}] is missing server/address")
                })?;
            let port = object
                .get("server_port")
                .or_else(|| object.get("port"))
                .and_then(Value::as_u64)
                .unwrap_or(53);
            let port = u16::try_from(port).with_context(|| {
                format!("custom_config dns.servers[{index}] port is out of range")
            })?;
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
        None => Ok(Vec::new()),
        Some(Value::String(text)) => Ok(vec![normalize_host(text)]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(normalize_host)
                    .context("custom_config dns rule match entries must be strings")
            })
            .collect(),
        Some(_) => bail!("custom_config dns rule field {key} must be a string or list"),
    }
}

fn parse_strategy(raw: Option<&str>) -> anyhow::Result<Strategy> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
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
        if !object.contains_key("outbound") {
            continue;
        }
        let mut route = Map::new();
        for key in [
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "geosite",
            "geoip",
            "ip_cidr",
            "outbound",
        ] {
            if let Some(field) = object.get(key) {
                route.insert(key.to_string(), field.clone());
            }
        }
        if route.len() > 1 {
            routes.push(Value::Object(route));
        }
    }
    routes
}

impl DnsOverride {
    fn server_candidates(&self, host: &str) -> Vec<Option<SocketAddr>> {
        let host = normalize_host(host);
        for rule in &self.rules {
            let matched = rule.domains.iter().any(|domain| *domain == host)
                || rule
                    .domain_suffixes
                    .iter()
                    .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")));
            if matched && let Some(server) = self.servers.iter().find(|s| s.tag == rule.server_tag)
            {
                return vec![server.addr];
            }
        }
        if let Some(tag) = &self.final_tag {
            if let Some(server) = self.servers.iter().find(|s| &s.tag == tag) {
                return vec![server.addr];
            }
        }
        // xray shape: try servers in listed order.
        self.servers.iter().map(|server| server.addr).collect()
    }

    pub(crate) async fn resolve(&self, host: &str) -> anyhow::Result<Vec<IpAddr>> {
        let normalized = normalize_host(host);
        if let Some(ips) = self.hosts.get(&normalized) {
            return Ok(order_ips(ips.clone(), self.strategy));
        }
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let candidates = self.server_candidates(host);
        ensure!(
            !candidates.is_empty(),
            "custom_config dns has no server for {host}"
        );
        let mut last_error = None;
        for candidate in candidates {
            let result = match candidate {
                None => tokio::net::lookup_host((host, 0))
                    .await
                    .map(|addrs| addrs.map(|addr| addr.ip()).collect::<Vec<_>>())
                    .map_err(anyhow::Error::from),
                Some(server) => query_dns(server, host, self.strategy).await,
            };
            match result {
                Ok(ips) if !ips.is_empty() => return Ok(order_ips(ips, self.strategy)),
                Ok(_) => {
                    last_error = Some(anyhow::anyhow!("dns returned no addresses for {host}"));
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.expect("at least one candidate tried"))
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
    ips.dedup();
    ips
}

async fn query_dns(
    server: SocketAddr,
    host: &str,
    strategy: Strategy,
) -> anyhow::Result<Vec<IpAddr>> {
    let mut name = host.trim_end_matches('.').to_string();
    for _ in 0..4 {
        let mut ips = Vec::new();
        let mut cname = None;
        let types: &[u16] = match strategy {
            Strategy::Ipv4Only => &[1],
            Strategy::Ipv6Only => &[28],
            _ => &[1, 28],
        };
        for qtype in types {
            let (answers, next) = query_once(server, &name, *qtype).await?;
            ips.extend(answers);
            if cname.is_none() {
                cname = next;
            }
        }
        if !ips.is_empty() {
            return Ok(ips);
        }
        match cname {
            Some(next) => name = next,
            None => return Ok(Vec::new()),
        }
    }
    bail!("dns CNAME chain for {host} is too long")
}

async fn query_once(
    server: SocketAddr,
    name: &str,
    qtype: u16,
) -> anyhow::Result<(Vec<IpAddr>, Option<String>)> {
    let id = (std::process::id() as u16)
        ^ (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u16)
            .unwrap_or(0));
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

    let bind: SocketAddr = if server.is_ipv6() {
        "[::]:0".parse().expect("bind addr")
    } else {
        "0.0.0.0:0".parse().expect("bind addr")
    };
    let socket = UdpSocket::bind(bind).await.context("bind dns socket")?;
    socket.connect(server).await.context("connect dns server")?;
    socket.send(&packet).await.context("send dns query")?;
    let mut buffer = [0u8; 4096];
    let read = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buffer))
        .await
        .context("dns query timed out")?
        .context("read dns response")?;
    parse_dns_response(&buffer[..read], id)
}

fn parse_dns_response(
    packet: &[u8],
    expected_id: u16,
) -> anyhow::Result<(Vec<IpAddr>, Option<String>)> {
    ensure!(packet.len() >= 12, "dns response is truncated");
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    ensure!(id == expected_id, "dns response id mismatch");
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    ensure!(flags & 0x0200 == 0, "dns response is truncated (TC set)");
    let rcode = flags & 0x000f;
    ensure!(rcode == 0, "dns query failed with rcode {rcode}");
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qdcount {
        offset = skip_name(packet, offset)?;
        ensure!(offset + 4 <= packet.len(), "dns question is truncated");
        offset += 4;
    }
    let mut ips = Vec::new();
    let mut cname = None;
    for _ in 0..ancount {
        offset = skip_name(packet, offset)?;
        ensure!(offset + 10 <= packet.len(), "dns answer is truncated");
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        ensure!(offset + rdlen <= packet.len(), "dns rdata is truncated");
        let rdata = &packet[offset..offset + rdlen];
        match rtype {
            1 if rdlen == 4 => ips.push(IpAddr::V4(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            ))),
            28 if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            5 => {
                if cname.is_none() {
                    cname = read_name(packet, offset).ok();
                }
            }
            _ => {}
        }
        offset += rdlen;
    }
    Ok((ips, cname))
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

fn ip_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_documentation()
                || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
                || ip.octets()[0] == 0
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|v4| ip_blocked(IpAddr::V4(v4)))
        }
    }
}

/// Serve the internal DNS-direct SOCKS5 outbound on `listener`.
pub(crate) async fn serve_dns_direct(
    listener: TcpListener,
    dns: Arc<DnsOverride>,
    block_private: bool,
) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let dns = dns.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_socks(stream, dns, block_private).await {
                        warn!(%error, "dns-direct outbound connection failed");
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

async fn handle_socks(
    mut stream: TcpStream,
    dns: Arc<DnsOverride>,
    block_private: bool,
) -> anyhow::Result<()> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    ensure!(greeting[0] == 5, "dns-direct expects SOCKS5");
    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[5, 0]).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    ensure!(head[0] == 5, "dns-direct expects SOCKS5");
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
        return handle_udp_associate(stream, dns, block_private).await;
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
    let mut remote = match remote {
        Some(remote) => remote,
        None => {
            stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(last_error.expect("at least one address tried"));
        }
    };
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
    Ok(())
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
    let outbound = Arc::new(
        UdpSocket::bind("[::]:0")
            .await
            .context("bind dns-direct UDP outbound socket")?,
    );
    let bind = local.local_addr()?;
    let mut reply = vec![5, 0, 0, 1];
    match bind.ip() {
        IpAddr::V4(ip) => reply.extend_from_slice(&ip.octets()),
        IpAddr::V6(_) => bail!("dns-direct UDP bind is not IPv4"),
    }
    reply.extend_from_slice(&bind.port().to_be_bytes());
    control.write_all(&reply).await?;

    let client = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
    let uplink = {
        let local = local.clone();
        let outbound = outbound.clone();
        let client = client.clone();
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
                {
                    let mut locked = client.lock().await;
                    match *locked {
                        None => *locked = Some(from),
                        Some(addr) if addr != from => continue,
                        _ => {}
                    }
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
                let payload = &packet[offset + 2..];
                let ips = match (host, ip) {
                    (Some(host), _) => match dns.resolve(&host).await {
                        Ok(ips) => ips,
                        Err(error) => {
                            warn!(%host, %error, "dns-direct UDP resolve failed");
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
                if let Err(error) = outbound.send_to(payload, dest).await {
                    warn!(%dest, %error, "dns-direct UDP send failed");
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
        async move {
            let mut buffer = vec![0u8; u16::MAX as usize];
            loop {
                let (read, source) = outbound
                    .recv_from(&mut buffer)
                    .await
                    .context("receive dns-direct UDP response")?;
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
                local
                    .send_to(&packet, client)
                    .await
                    .context("send dns-direct UDP response")?;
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
    tokio::select! {
        result = uplink => result,
        result = downlink => result,
        result = control_closed => result,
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
        let (ips, cname) = parse_dns_response(&packet, 0x1234).expect("parse");
        assert_eq!(ips, vec!["203.0.113.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(cname.as_deref(), Some("example.com"));
    }
}
