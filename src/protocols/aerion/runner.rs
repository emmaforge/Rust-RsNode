use std::future::Future;
use tokio::task::JoinHandle;
use tracing::error;

use crate::protocols::ProtocolKind;

use super::BuiltServerConfig;

pub(super) struct RunningServer {
    pub(super) stop: Option<::aerion::ListenerStopToken>,
    pub(super) handles: Vec<JoinHandle<anyhow::Result<()>>>,
}

/// Dropping a RunningServer must never leave an orphan listener
/// holding the port: a bare JoinHandle drop detaches the task.
/// Every error path that drops the server (failed replace_users,
/// failed verify, rollback) now aborts the listener tasks.
impl Drop for RunningServer {
    fn drop(&mut self) {
        if let Some(stop) = &self.stop {
            stop.stop();
        }
        for handle in &self.handles {
            handle.abort();
        }
    }
}

pub(super) fn spawn_running_server(
    protocol: ProtocolKind,
    config: BuiltServerConfig,
    core: ::aerion::core::ProxyCore,
    flux_state: Option<::aerion::FluxServerState>,
) -> anyhow::Result<RunningServer> {
    let mut stop = None;
    let handles = match config {
        BuiltServerConfig::Anytls(config) => {
            vec![spawn_aerion_task(protocol, async move {
                ::aerion::run_server_with_core(config, core).await
            })]
        }
        BuiltServerConfig::Flux(config) => {
            let Some(flux_state) = flux_state else {
                anyhow::bail!("Flux controller state not configured");
            };
            let stop_token = ::aerion::ListenerStopToken::new();
            let task_stop = stop_token.clone();
            stop = Some(stop_token);
            vec![spawn_aerion_task(protocol, async move {
                ::aerion::start_flux_server_with_state(config, &flux_state, task_stop)?
                    .wait()
                    .await
            })]
        }
        BuiltServerConfig::Hysteria(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_hysteria_server_with_core(config, core).await
        })],
        BuiltServerConfig::Hysteria2(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_hysteria2_server_with_core(config, core).await
        })],
        BuiltServerConfig::Socks(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_socks_server_with_core(config, core).await
        })],
        BuiltServerConfig::Http(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_http_server_with_core(config, core).await
        })],
        BuiltServerConfig::Sudoku(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_sudoku_server_with_core(config, core).await
        })],
        BuiltServerConfig::Mieru(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_mieru_server_with_core(config, core).await
        })],
        BuiltServerConfig::Naive(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_naive_server_with_core(config, core).await
        })],
        BuiltServerConfig::Shadowsocks(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_shadowsocks_server_with_core(config, core).await
        })],
        BuiltServerConfig::Trojan(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_trojan_server_with_core(config, core).await
        })],
        BuiltServerConfig::Tuic(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_tuic_server_with_core(config, core).await
        })],
        BuiltServerConfig::Vless(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_vless_server_with_core(config, core).await
        })],
        BuiltServerConfig::Vmess(config) => vec![spawn_aerion_task(protocol, async move {
            ::aerion::run_vmess_server_with_core(config, core).await
        })],
    };
    Ok(RunningServer { stop, handles })
}

fn spawn_aerion_task<F>(protocol: ProtocolKind, future: F) -> JoinHandle<anyhow::Result<()>>
where
    F: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    // The result is propagated (not just logged) so config apply
    // can detect a listener that failed to start and roll back.
    tokio::spawn(async move {
        let result = future.await;
        if let Err(error) = &result {
            error!(protocol = protocol.as_str(), %error, "Aerion server exited");
        }
        result
    })
}
