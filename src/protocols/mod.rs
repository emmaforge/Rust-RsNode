pub mod aerion;
pub(crate) mod shared;

use std::collections::HashMap;
use std::sync::Arc;

use crate::accounting::Accounting;
use crate::config::RoutingConfig;
use crate::panel::{NodeConfigResponse, PanelUser};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolKind {
    Anytls,
    Flux,
    /// Hysteria family: the panel protocol is `hysteria` and the
    /// node config `version` selects v1 vs v2 (xbnode/panel shape);
    /// `hysteria2`/`hy2` spellings pin v2, `hysteria1`/`hy1` pin v1.
    Hysteria,
    Mieru,
    Sudoku,
    Naive,
    Shadowsocks,
    /// SOCKS5 proxy inbound (panel protocol `socks`).
    Socks,
    /// HTTP(S) proxy inbound (panel protocol `http`).
    Http,
    Trojan,
    Tuic,
    Vless,
    Vmess,
}

impl ProtocolKind {
    pub fn parse(name: &str) -> Option<Self> {
        let name = name.trim();
        // Only letters/digits/-/_ are legitimate spellings:
        // "v.l.e.s.s" must not silently become vless.
        if name.is_empty()
            || !name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        {
            return None;
        }
        let normalized = name
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric())
            .map(|ch| ch.to_ascii_lowercase())
            .collect::<String>();

        if normalized == "anytls" {
            Some(Self::Anytls)
        } else if normalized == "flux" {
            Some(Self::Flux)
        } else if matches!(
            normalized.as_str(),
            "hysteria2" | "hy2" | "hysteria" | "hysteria1" | "hy1"
        ) {
            Some(Self::Hysteria)
        } else if normalized == "sudoku" {
            Some(Self::Sudoku)
        } else if normalized == "mieru" {
            Some(Self::Mieru)
        } else if matches!(normalized.as_str(), "naive" | "naiveproxy" | "naivehttps") {
            Some(Self::Naive)
        } else if matches!(
            normalized.as_str(),
            "shadowsocks" | "ss" | "shadowsocks2022" | "ss2022"
        ) {
            Some(Self::Shadowsocks)
        } else if matches!(normalized.as_str(), "socks" | "socks5") {
            Some(Self::Socks)
        } else if normalized == "http" {
            Some(Self::Http)
        } else if normalized == "trojan" {
            Some(Self::Trojan)
        } else if normalized == "tuic" {
            Some(Self::Tuic)
        } else if normalized == "vless" {
            Some(Self::Vless)
        } else if normalized == "vmess" {
            Some(Self::Vmess)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anytls => "anytls",
            Self::Flux => "flux",
            Self::Hysteria => "hysteria",
            Self::Mieru => "mieru",
            Self::Sudoku => "sudoku",
            Self::Naive => "naive",
            Self::Shadowsocks => "shadowsocks",
            Self::Socks => "socks",
            Self::Http => "http",
            Self::Trojan => "trojan",
            Self::Tuic => "tuic",
            Self::Vless => "vless",
            Self::Vmess => "vmess",
        }
    }
}

pub enum ProtocolController {
    Aerion(Arc<aerion::ServerController>),
}

impl ProtocolController {
    pub fn new(
        protocol: ProtocolKind,
        accounting: Arc<Accounting>,
        routing: RoutingConfig,
        geo_dir: PathBuf,
    ) -> Self {
        Self::Aerion(Arc::new(aerion::ServerController::new(
            protocol, accounting, routing, geo_dir,
        )))
    }

    pub fn kind(&self) -> ProtocolKind {
        match self {
            Self::Aerion(server) => server.protocol(),
        }
    }

    pub async fn apply_remote_config(&self, remote: &NodeConfigResponse) -> anyhow::Result<()> {
        match self {
            Self::Aerion(server) => server.apply_remote_config(remote).await,
        }
    }

    pub async fn refresh_runtime_assets(&self) -> anyhow::Result<()> {
        match self {
            Self::Aerion(server) => server.refresh_runtime_assets().await,
        }
    }

    pub async fn replace_users(&self, users: &[PanelUser]) -> anyhow::Result<()> {
        match self {
            Self::Aerion(server) => server.replace_users(users).await,
        }
    }

    /// Prompt quota cutoff ahead of `replace_users` (see
    /// `ServerController::revoke_cutoff`): does not wait behind
    /// a config apply's geo/ACME work.
    pub async fn revoke_cutoff(&self, previous_users: &[PanelUser], users: &[PanelUser]) {
        match self {
            Self::Aerion(server) => server.revoke_cutoff(previous_users, users).await,
        }
    }

    pub async fn flush_traffic(&self) -> anyhow::Result<()> {
        match self {
            Self::Aerion(server) => server.flush_traffic().await,
        }
    }

    pub async fn snapshot_alive(&self) -> anyhow::Result<HashMap<i64, Vec<String>>> {
        match self {
            Self::Aerion(server) => server.snapshot_alive().await,
        }
    }

    pub async fn shutdown(&self) {
        match self {
            Self::Aerion(server) => server.shutdown().await,
        }
    }

    pub async fn ensure_running(&self) -> anyhow::Result<()> {
        match self {
            Self::Aerion(server) => server.ensure_running().await,
        }
    }

    pub fn update_global_devices(&self, users: std::collections::HashMap<String, Vec<String>>) {
        match self {
            Self::Aerion(server) => server.update_global_devices(users),
        }
    }

    pub fn clear_global_devices(&self) {
        match self {
            Self::Aerion(server) => server.clear_global_devices(),
        }
    }

    pub async fn core_snapshot(&self) -> Vec<::aerion::core::TrafficSnapshot> {
        match self {
            Self::Aerion(server) => server.core_snapshot().await,
        }
    }

    pub fn total_sessions(&self) -> u64 {
        match self {
            Self::Aerion(server) => server.total_sessions(),
        }
    }

    pub fn device_limit_events(&self) -> u64 {
        match self {
            Self::Aerion(server) => server.device_limit_events(),
        }
    }

    pub async fn listener_running(&self) -> bool {
        match self {
            Self::Aerion(server) => server.listener_running().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProtocolKind;

    #[test]
    fn parses_common_protocol_aliases() {
        assert_eq!(ProtocolKind::parse("flux"), Some(ProtocolKind::Flux));
        assert_eq!(ProtocolKind::parse(" Flux "), Some(ProtocolKind::Flux));
        assert_eq!(ProtocolKind::parse("mieru"), Some(ProtocolKind::Mieru));
        assert_eq!(ProtocolKind::parse(" Sudoku "), Some(ProtocolKind::Sudoku));
        assert_eq!(ProtocolKind::parse("naive"), Some(ProtocolKind::Naive));
        assert_eq!(ProtocolKind::parse("hy2"), Some(ProtocolKind::Hysteria));
        assert_eq!(
            ProtocolKind::parse("hysteria"),
            Some(ProtocolKind::Hysteria)
        );
        assert_eq!(ProtocolKind::parse("hy1"), Some(ProtocolKind::Hysteria));
        assert_eq!(ProtocolKind::parse("socks"), Some(ProtocolKind::Socks));
        assert_eq!(ProtocolKind::parse("socks5"), Some(ProtocolKind::Socks));
        assert_eq!(ProtocolKind::parse("http"), Some(ProtocolKind::Http));
        assert_eq!(ProtocolKind::parse("ss"), Some(ProtocolKind::Shadowsocks));
        assert_eq!(ProtocolKind::parse("tuic"), Some(ProtocolKind::Tuic));
        assert_eq!(
            ProtocolKind::parse("shadowsocks-2022"),
            Some(ProtocolKind::Shadowsocks)
        );
        assert_eq!(
            ProtocolKind::parse("ss2022"),
            Some(ProtocolKind::Shadowsocks)
        );
    }
}
