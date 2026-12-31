use anyhow::{Context, anyhow, bail, ensure};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;
use tokio::net::{UdpSocket, lookup_host};
use tokio::time::timeout;

const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(3);
static NEXT_DNS_QUERY_ID: AtomicU16 = AtomicU16::new(1);
pub(super) async fn lookup_txt_records(
    name: &str,
    nameserver: &str,
) -> anyhow::Result<Vec<String>> {
    let servers = resolve_nameserver_endpoints(nameserver).await?;
    let mut last_error = None;
    for server in servers {
        match query_txt_server(server, name).await {
            Ok(records) if !records.is_empty() => return Ok(records),
            Ok(_) => {}
            Err(error) => last_error = Some(error),
        }
    }
    if let Some(error) = last_error {
        return Err(error);
    }
    Ok(Vec::new())
}

async fn resolve_nameserver_endpoints(spec: &str) -> anyhow::Result<Vec<std::net::SocketAddr>> {
    let (host, port) = parse_nameserver_spec(spec)?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }
    let resolved = lookup_host((host.as_str(), port))
        .await
        .with_context(|| format!("resolve nameserver {spec}"))?
        .collect::<Vec<_>>();
    if resolved.is_empty() {
        bail!("no addresses resolved for nameserver {spec}")
    }
    Ok(resolved)
}

fn parse_nameserver_spec(spec: &str) -> anyhow::Result<(String, u16)> {
    let spec = spec.trim().trim_end_matches('/');
    ensure!(!spec.is_empty(), "empty nameserver specification");

    let spec = if let Some(rest) = spec.strip_prefix("udp://") {
        rest
    } else if let Some(rest) = spec.strip_prefix("dns://") {
        rest
    } else if spec.contains("://") {
        bail!("unsupported DNS scheme in {spec}")
    } else {
        spec
    };

    if let Ok(ip) = spec.parse::<std::net::IpAddr>() {
        return Ok((ip.to_string(), 53));
    }

    if let Ok(addr) = spec.parse::<std::net::SocketAddr>() {
        return Ok((addr.ip().to_string(), addr.port()));
    }

    if let Some(host) = spec.strip_prefix('[') {
        let (host, port) = host
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid bracketed nameserver {spec}"))?;
        if port.is_empty() {
            return Ok((host.to_string(), 53));
        }
        let port = port
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("invalid bracketed nameserver {spec}"))?
            .parse::<u16>()?;
        return Ok((host.to_string(), port));
    }

    if let Some((host, port)) = spec.rsplit_once(':')
        && !host.contains(':')
    {
        return Ok((host.to_string(), port.parse::<u16>()?));
    }

    Ok((spec.to_string(), 53))
}

fn random_query_id() -> u16 {
    // Unpredictable-ish transaction ID from OS randomness where
    // available; a plain counter makes spoofed responses easy
    // to precompute for an on-path attacker.
    use std::io::Read;
    let mut bytes = [0u8; 2];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok()
    {
        return u16::from_be_bytes(bytes);
    }
    let counter = NEXT_DNS_QUERY_ID.fetch_add(0x9e37, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos())
        .unwrap_or(0);
    counter ^ (nanos as u16) ^ ((nanos >> 16) as u16) ^ (std::process::id() as u16)
}

async fn query_txt_server(server: std::net::SocketAddr, name: &str) -> anyhow::Result<Vec<String>> {
    let bind_addr = if server.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_addr)
        .await
        .with_context(|| format!("bind UDP socket for DNS TXT query to {server}"))?;
    // Connected UDP: the kernel filters datagrams from other
    // sources, and we additionally verify source port, ID,
    // question and answer owner below.
    socket
        .connect(server)
        .await
        .with_context(|| format!("connect UDP socket for DNS TXT query to {server}"))?;
    let id = random_query_id();
    let query = build_dns_query(name, 16, id)?;
    socket
        .send(&query)
        .await
        .with_context(|| format!("send DNS TXT query to {server}"))?;

    // Keep receiving until the deadline: a mismatched packet
    // (spoof attempt, stray response) must not fail the check
    // before the genuine answer arrives.
    let deadline = tokio::time::Instant::now() + DNS_QUERY_TIMEOUT;
    let mut response = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        ensure!(!remaining.is_zero(), "DNS TXT query timed out");
        let received = timeout(remaining, socket.recv(&mut response))
            .await
            .context("DNS TXT query timed out")?
            .with_context(|| format!("read DNS TXT response from {server}"))?;
        match parse_txt_response(&response[..received], id, name) {
            Ok(records) => return Ok(records),
            Err(error) if is_truncated_response(&response[..received], id) => {
                // TC bit: retry over TCP, which has no size cap.
                let _ = error;
                return query_txt_server_tcp(server, name, id).await;
            }
            Err(_) => continue,
        }
    }
}

async fn query_txt_server_tcp(
    server: std::net::SocketAddr,
    name: &str,
    id: u16,
) -> anyhow::Result<Vec<String>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let query = build_dns_query(name, 16, id)?;
    let mut stream = timeout(DNS_QUERY_TIMEOUT, tokio::net::TcpStream::connect(server))
        .await
        .context("DNS TCP connect timed out")?
        .with_context(|| format!("connect DNS TCP to {server}"))?;
    let length = u16::try_from(query.len()).context("DNS query too large")?;
    timeout(DNS_QUERY_TIMEOUT, async {
        stream.write_all(&length.to_be_bytes()).await?;
        stream.write_all(&query).await?;
        let mut length_bytes = [0u8; 2];
        stream.read_exact(&mut length_bytes).await?;
        let response_len = u16::from_be_bytes(length_bytes) as usize;
        ensure!(response_len <= 65535, "DNS TCP response too large");
        let mut response = vec![0u8; response_len];
        stream.read_exact(&mut response).await?;
        Ok::<_, anyhow::Error>(response)
    })
    .await
    .context("DNS TCP query timed out")?
    .and_then(|response| parse_txt_response(&response, id, name))
}

fn is_truncated_response(packet: &[u8], id: u16) -> bool {
    packet.len() >= 4
        && read_dns_u16(packet, 0).is_ok_and(|value| value == id)
        && read_dns_u16(packet, 2).is_ok_and(|flags| flags & 0x0200 != 0)
}

fn build_dns_query(name: &str, record_type: u16, id: u16) -> anyhow::Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(512);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    // One additional record: EDNS0 OPT advertising a 1232-byte
    // UDP payload, so large TXT sets are not truncated at 512.
    packet.extend_from_slice(&1u16.to_be_bytes());
    encode_dns_name(name, &mut packet)?;
    packet.extend_from_slice(&record_type.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.push(0); // OPT root name
    packet.extend_from_slice(&41u16.to_be_bytes()); // type OPT
    packet.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
    packet.extend_from_slice(&0u32.to_be_bytes()); // extended rcode/version/flags
    packet.extend_from_slice(&0u16.to_be_bytes()); // rdlen
    Ok(packet)
}

fn encode_dns_name(name: &str, packet: &mut Vec<u8>) -> anyhow::Result<()> {
    let normalized = name.trim().trim_end_matches('.');
    ensure!(!normalized.is_empty(), "DNS host must not be empty");
    ensure!(normalized.len() <= 253, "DNS name too long in {name}");
    for label in normalized.split('.') {
        ensure!(!label.is_empty(), "DNS label must not be empty");
        ensure!(label.len() <= 63, "DNS label too long in {name}");
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    Ok(())
}

/// Decode a (possibly compressed) DNS name at `offset`,
/// returning the dotted name and the offset just past the name
/// in the original packet. Pointer loops are bounded.
fn decode_dns_name(packet: &[u8], offset: usize) -> anyhow::Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut cursor = offset;
    let mut next_offset = None;
    for _ in 0..128 {
        ensure!(cursor < packet.len(), "DNS name out of bounds");
        let len = packet[cursor];
        if len & 0b1100_0000 == 0b1100_0000 {
            ensure!(cursor + 1 < packet.len(), "DNS pointer truncated");
            let pointer = (((len & 0x3f) as usize) << 8) | packet[cursor + 1] as usize;
            if next_offset.is_none() {
                next_offset = Some(cursor + 2);
            }
            cursor = pointer;
            continue;
        }
        if len == 0 {
            return Ok((labels.join("."), next_offset.unwrap_or(cursor + 1)));
        }
        ensure!(len & 0b1100_0000 == 0, "invalid DNS label type");
        let start = cursor + 1;
        let end = start + len as usize;
        ensure!(end <= packet.len(), "DNS label truncated");
        labels.push(String::from_utf8_lossy(&packet[start..end]).into_owned());
        cursor = end;
    }
    bail!("DNS name has too many labels/pointers")
}

fn parse_txt_response(packet: &[u8], id: u16, name: &str) -> anyhow::Result<Vec<String>> {
    ensure!(packet.len() >= 12, "DNS response too short");
    ensure!(
        read_dns_u16(packet, 0)? == id,
        "DNS transaction ID mismatch"
    );
    let flags = read_dns_u16(packet, 2)?;
    ensure!(flags & 0x8000 != 0, "DNS response missing QR bit");
    ensure!(flags & 0x0200 == 0, "DNS response truncated (TC bit)");
    let rcode = flags & 0x000f;
    ensure!(rcode == 0, "DNS server returned rcode {rcode}");

    let questions = read_dns_u16(packet, 4)? as usize;
    ensure!(
        questions == 1,
        "DNS response must carry exactly one question"
    );
    let answers = read_dns_u16(packet, 6)? as usize;
    let mut offset = 12usize;
    let expected_name = name.trim().trim_end_matches('.').to_ascii_lowercase();

    for _ in 0..questions {
        let (question_name, next) = decode_dns_name(packet, offset)?;
        offset = next;
        ensure!(offset + 4 <= packet.len(), "DNS question truncated");
        let question_type = read_dns_u16(packet, offset)?;
        let question_class = read_dns_u16(packet, offset + 2)?;
        ensure!(
            question_name.to_ascii_lowercase() == expected_name
                && question_type == 16
                && question_class == 1,
            "DNS question does not match the query"
        );
        offset += 4;
    }

    // Collect answers first: a CNAME delegation
    // (_acme-challenge.example.com -> target elsewhere, the
    // standard dns-01 delegation setup) puts the TXT record
    // under the target name, and the CA follows the chain. The
    // propagation check must accept TXT owned by any name in
    // the CNAME chain starting at the queried name — but only
    // that chain, never an unrelated owner in the same packet.
    struct Answer {
        owner: String,
        rr_type: u16,
        rr_class: u16,
        rdata_offset: usize,
        rd_len: usize,
    }
    let mut parsed_answers = Vec::new();
    for _ in 0..answers {
        let (owner, next) = decode_dns_name(packet, offset)?;
        offset = next;
        ensure!(offset + 10 <= packet.len(), "DNS answer header truncated");
        let rr_type = read_dns_u16(packet, offset)?;
        let rr_class = read_dns_u16(packet, offset + 2)?;
        let rd_len = read_dns_u16(packet, offset + 8)? as usize;
        offset += 10;
        ensure!(
            offset + rd_len <= packet.len(),
            "DNS answer payload truncated"
        );
        parsed_answers.push(Answer {
            owner: owner.to_ascii_lowercase(),
            rr_type,
            rr_class,
            rdata_offset: offset,
            rd_len,
        });
        offset += rd_len;
    }

    // Walk the CNAME chain from the queried name (bounded,
    // loop-safe): every name reached may own the TXT record.
    let mut chain: Vec<String> = vec![expected_name];
    for _ in 0..8 {
        let current = chain.last().expect("chain seeded").clone();
        let Some(target) = parsed_answers
            .iter()
            .filter(|answer| answer.rr_class == 1 && answer.rr_type == 5)
            .find(|answer| answer.owner == current)
            .and_then(|answer| decode_dns_name(packet, answer.rdata_offset).ok())
            .map(|(target, _)| target.to_ascii_lowercase())
        else {
            break;
        };
        if chain.contains(&target) {
            break;
        }
        chain.push(target);
    }

    let mut records = Vec::new();
    for answer in &parsed_answers {
        if answer.rr_class == 1 && answer.rr_type == 16 && chain.contains(&answer.owner) {
            records.push(parse_txt_rdata(
                &packet[answer.rdata_offset..answer.rdata_offset + answer.rd_len],
            )?);
        }
    }

    Ok(records)
}

fn parse_txt_rdata(rdata: &[u8]) -> anyhow::Result<String> {
    let mut offset = 0usize;
    let mut text = String::new();
    while offset < rdata.len() {
        let len = *rdata
            .get(offset)
            .ok_or_else(|| anyhow!("truncated DNS TXT record"))? as usize;
        offset += 1;
        ensure!(offset + len <= rdata.len(), "truncated DNS TXT chunk");
        text.push_str(
            std::str::from_utf8(&rdata[offset..offset + len]).context("decode DNS TXT chunk")?,
        );
        offset += len;
    }
    Ok(text)
}

fn read_dns_u16(packet: &[u8], offset: usize) -> anyhow::Result<u16> {
    ensure!(offset + 2 <= packet.len(), "read_dns_u16 out of bounds");
    Ok(u16::from_be_bytes([packet[offset], packet[offset + 1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_txt_response() {
        let response = [
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x10, 0x00,
            0x01, 0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x05, 0x04,
            b't', b'e', b's', b't',
        ];
        let parsed =
            parse_txt_response(&response, 0x1234, "example.com").expect("parse TXT response");
        assert_eq!(parsed, vec!["test".to_string()]);
        // Wrong question/owner or ID is rejected, not trusted.
        assert!(parse_txt_response(&response, 0x1234, "other.example").is_err());
        assert!(parse_txt_response(&response, 0x9999, "example.com").is_err());
    }

    #[test]
    fn query_carries_edns0_opt() {
        let query = build_dns_query("_acme-challenge.example.com", 16, 7).unwrap();
        assert_eq!(read_dns_u16(&query, 10).unwrap(), 1);
        assert!(query.ends_with(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]));
    }
    #[test]
    fn txt_lookup_follows_cname_delegation() {
        // _acme-challenge.example.com CNAME target.example.net,
        // TXT under the target (standard dns-01 delegation), plus
        // an unrelated TXT that must not count.
        fn answer(packet: &mut Vec<u8>, owner: &str, rr_type: u16, rdata: &[u8]) {
            encode_dns_name(owner, packet).unwrap();
            packet.extend_from_slice(&rr_type.to_be_bytes());
            packet.extend_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&60u32.to_be_bytes());
            packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            packet.extend_from_slice(rdata);
        }
        let mut packet = Vec::new();
        packet.extend_from_slice(&0x1234u16.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes()); // questions
        packet.extend_from_slice(&3u16.to_be_bytes()); // answers
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        encode_dns_name("_acme-challenge.example.com", &mut packet).unwrap();
        packet.extend_from_slice(&16u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());

        let mut cname_rdata = Vec::new();
        encode_dns_name("target.example.net", &mut cname_rdata).unwrap();
        answer(&mut packet, "_acme-challenge.example.com", 5, &cname_rdata);
        answer(
            &mut packet,
            "target.example.net",
            16,
            &[5, b't', b'o', b'k', b'e', b'n'],
        );
        answer(
            &mut packet,
            "unrelated.example.org",
            16,
            &[4, b'e', b'v', b'i', b'l'],
        );

        let parsed = parse_txt_response(&packet, 0x1234, "_acme-challenge.example.com")
            .expect("parse delegated TXT response");
        assert_eq!(parsed, vec!["token".to_string()]);
    }
}
