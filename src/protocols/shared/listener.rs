use std::net::IpAddr;

use crate::panel::NodeConfigResponse;

const DEFAULT_LISTEN_IP: &str = "::";

/// Honor an explicitly configured listen address. Empty and the
/// unspecified addresses (`0.0.0.0` / `::`, the panel default)
/// mean dual-stack wildcard `::` — binding `0.0.0.0` literally
/// would silently drop IPv6. A specific address (e.g.
/// `127.0.0.1` behind a reverse proxy) is bound exactly; an
/// unparsable value is passed through so the bind fails loud
/// instead of silently widening to all interfaces.
pub(crate) fn effective_listen_ip(remote: &NodeConfigResponse) -> String {
    let raw = remote.listen_ip.trim();
    if raw.is_empty() {
        return DEFAULT_LISTEN_IP.to_string();
    }
    match raw.parse::<IpAddr>() {
        Ok(ip) if ip.is_unspecified() => DEFAULT_LISTEN_IP.to_string(),
        Ok(ip) => ip.to_string(),
        Err(_) => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn remote(listen_ip: &str) -> NodeConfigResponse {
        NodeConfigResponse {
            listen_ip: listen_ip.to_string(),
            ..NodeConfigResponse::default()
        }
    }

    #[test]
    fn specific_listen_ip_is_honored() {
        assert_eq!(effective_listen_ip(&remote("127.0.0.1")), "127.0.0.1");
        assert_eq!(effective_listen_ip(&remote(" ::1 ")), "::1");
        assert_eq!(effective_listen_ip(&remote("192.168.1.5")), "192.168.1.5");
    }

    #[test]
    fn unspecified_listen_ip_is_dual_stack_wildcard() {
        assert_eq!(effective_listen_ip(&remote("")), "::");
        assert_eq!(effective_listen_ip(&remote("0.0.0.0")), "::");
        assert_eq!(effective_listen_ip(&remote("::")), "::");
    }

    #[test]
    fn invalid_listen_ip_fails_loud_not_wildcard() {
        assert_eq!(effective_listen_ip(&remote("not-an-ip")), "not-an-ip");
    }
}
