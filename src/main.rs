#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod accounting;
mod acme;
mod config;
mod config_init;
mod dns_override;
mod file_read;
mod logging;
mod management;
mod panel;
mod protocols;
mod routing;
mod runtime;
mod standalone;
mod status;
mod task_registry;
mod ws;
mod yaml_config;

use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const USAGE: &str = "\
RsNode — Rust node agent

Usage:
  rsnode [config.toml]            Run the agent (default config: config.toml)
  rsnode config-check [config]    Validate a config file and exit (0 = valid)
  rsnode config check [config]    Same as config-check
  rsnode config health-port [config]
                                  Print the configured health-check port
  rsnode config init --mode node|machine|standalone [flags]
                                  Generate an instance config (see --help there)
  rsnode panel-check [config]     Check panel reachability and binding key, then exit
  rsnode health [--port <port>] [config]
                                  Probe the local /healthz endpoint and exit
                                  (0 = ok or disabled, 1 = down)
  rsnode --version                Show RsNode and Aerion kernel versions
  rsnode --help                   Show this help

The agent serves GET /healthz -> {\"status\":\"ok\"} on 127.0.0.1:<health_port>
(config field health_port, default 65530; 0 disables it).";

/// glibc keeps freed connection buffers in per-thread arenas, so RSS
/// only grows to the connection peak and never falls back. Cap the
/// arena count, lower the trim threshold, and periodically return
/// free top-of-heap pages to the OS. No-op off Linux/glibc.
#[cfg(all(target_os = "linux", target_env = "gnu", not(feature = "mimalloc")))]
fn tune_allocator() {
    // SAFETY: mallopt/malloc_trim are thread-safe glibc calls with
    // plain integer arguments; results are advisory and ignored.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 64 * 1024);
    }
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            interval.tick().await;
            // SAFETY: see above.
            unsafe { libc::malloc_trim(0) };
        }
    });
}

#[cfg(not(all(target_os = "linux", target_env = "gnu", not(feature = "mimalloc"))))]
fn tune_allocator() {}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tune_allocator();
    // args_os + lossy: a non-UTF-8 argument must not panic.
    let mut arguments: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    // `--` forces the next argument to be treated as a config
    // path even when it is named like a subcommand (health...).
    let forced_path = if arguments.first().is_some_and(|arg| arg == "--") {
        arguments.remove(0);
        true
    } else {
        false
    };
    let argument = if forced_path {
        None
    } else {
        arguments.first().map(String::as_str)
    };
    match argument {
        Some("--supported-panels") => {
            println!("xboard");
            return Ok(());
        }
        Some("--version" | "-V" | "version") => {
            println!("rsnode {}", env!("CARGO_PKG_VERSION"));
            println!("aerion {}", aerion::VERSION);
            return Ok(());
        }
        Some("--help" | "-h" | "help") => {
            println!("{USAGE}");
            return Ok(());
        }
        Some("config-check") => {
            return config_check(config_path_arg(&arguments[1..])?).await;
        }
        Some("config") => {
            return match arguments.get(1).map(String::as_str) {
                Some("check") => config_check(config_path_arg(&arguments[2..])?).await,
                Some("init") => {
                    if arguments
                        .get(2)
                        .is_some_and(|arg| arg == "--help" || arg == "-h")
                    {
                        println!(
                            "rsnode config init --mode node|machine|standalone --panel-url URL --token TOKEN [--node-id ID | --machine-id ID] [--output PATH] [--force]"
                        );
                        return Ok(());
                    }
                    config_init::run_config_init(&arguments[2..]).await
                }
                Some("health-port") => {
                    let path = config_path_arg(&arguments[2..])?;
                    let config = load_config_sanitized(&path)
                        .await
                        .map_err(anyhow::Error::msg)?;
                    println!("{}", config.health_port);
                    Ok(())
                }
                _ => {
                    eprintln!("usage: rsnode config <check|health-port|init> [config.toml]");
                    std::process::exit(2);
                }
            };
        }
        Some("panel-check") => {
            return panel_check(config_path_arg(&arguments[1..])?).await;
        }
        Some("health") => {
            return health_command(&arguments[1..]).await;
        }
        _ => {}
    }

    let _ = rustls::crypto::ring::default_provider().install_default();
    let _log_guard = logging::init();

    if argument == Some("--migrate-panel") {
        anyhow::ensure!(
            arguments.len() == 3,
            "usage: rsnode --migrate-panel <existing-config.toml> <target-config.toml>"
        );
        return management::migrate_file(Path::new(&arguments[1]), Path::new(&arguments[2])).await;
    }

    if let Some(unknown) = argument.filter(|value| value.starts_with('-')) {
        eprintln!("unknown option: {unknown}\n\n{USAGE}");
        std::process::exit(2);
    }
    if arguments.len() > 1 {
        eprintln!("unexpected extra arguments\n\n{USAGE}");
        std::process::exit(2);
    }

    let config_path = arguments
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config.toml"));

    // The config file holds the panel machine key; tighten installs
    // that predate the 0600 install fix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Only a regular file, never a directory and never
        // through a symlink to some other file.
        if std::fs::symlink_metadata(&config_path).is_ok_and(|meta| meta.file_type().is_file()) {
            let _ = std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600));
        }
    }
    let config = match load_config_sanitized(&config_path).await {
        Ok(config) => config,
        Err(message) => {
            eprintln!(
                "failed to load config from {}: {message}",
                config_path.display()
            );
            std::process::exit(1);
        }
    };

    // Health endpoint (xbnode parity): a bind failure must never take
    // the node down — traffic still flows, and the installer's health
    // wait surfaces the problem. The supervisor re-reads the config
    // file so a health_port change rebinds without a restart.
    tokio::spawn(health_supervisor(config_path.clone(), config.health_port));

    management::run(&config_path, config).await
}

fn config_path_arg(arguments: &[String]) -> anyhow::Result<PathBuf> {
    match arguments {
        [] => Ok(PathBuf::from("config.toml")),
        [flag, path] if flag == "--config" => Ok(PathBuf::from(path)),
        [path] => Ok(PathBuf::from(
            path.strip_prefix("--config=").unwrap_or(path),
        )),
        _ => {
            eprintln!("unexpected extra arguments\n\n{USAGE}");
            std::process::exit(2);
        }
    }
}

/// Load a config, returning an error message that can never contain
/// the machine key. TOML parse errors echo the offending line — which
/// may be the `key = "..."` line itself — so parse details are
/// withheld; validation and I/O messages carry no secret.
async fn load_config_sanitized(path: &Path) -> Result<config::AppConfig, String> {
    config::AppConfig::load(path)
        .await
        .map_err(|error| sanitize_config_error(&error))
}

fn sanitize_config_error(error: &anyhow::Error) -> String {
    for cause in error.chain() {
        let text = cause.to_string();
        if text == "parse TOML config" || text == "parse YAML config" {
            let format = if text.contains("YAML") {
                "YAML"
            } else {
                "TOML"
            };
            return format!(
                "invalid {format} config syntax (details withheld because the file contains \
                 the panel key; check the file structure)"
            );
        }
    }
    error
        .chain()
        .map(|cause| cause.to_string())
        .collect::<Vec<_>>()
        .join(": ")
}

async fn config_check(path: PathBuf) -> anyhow::Result<()> {
    match load_config_sanitized(&path).await {
        Ok(config) => {
            // Validate the operator custom_config file too, so a
            // broken merge fails here instead of at first sync.
            if let Some(custom) = &config.routing.custom_config {
                let custom_path = {
                    let candidate = Path::new(custom);
                    if candidate.is_relative() {
                        path.parent()
                            .map(|parent| parent.join(candidate))
                            .unwrap_or_else(|| candidate.to_path_buf())
                    } else {
                        candidate.to_path_buf()
                    }
                };
                match routing::load_custom_config(&custom_path).await {
                    Ok(_) => {}
                    Err(_error) => {
                        // Details withheld: dns errors can echo a
                        // server string carrying credentials.
                        eprintln!(
                            "config invalid: {}: custom_config {} is invalid (details withheld; check dns/outbounds/route sections)",
                            path.display(),
                            custom_path.display()
                        );
                        std::process::exit(1);
                    }
                }
            }
            if config.is_standalone() {
                let standalone = config.standalone.as_ref().expect("standalone");
                println!(
                    "config ok: {} (standalone {}, port {}, {} user(s), health_port {})",
                    path.display(),
                    standalone.node.protocol,
                    standalone.node.server_port,
                    standalone.users.len(),
                    config.health_port
                );
            } else {
                println!(
                    "config ok: {} (panel {}, {}, health_port {})",
                    path.display(),
                    config.panel.api,
                    config.panel.describe(),
                    config.health_port
                );
            }
            Ok(())
        }
        Err(message) => {
            eprintln!("config invalid: {}: {message}", path.display());
            std::process::exit(1);
        }
    }
}

/// Install-time binding validation: prove the panel is reachable and
/// the machine key/id are accepted before any service is started, so
/// a typo fails the install instead of crash-looping the node. The
/// underlying error chain is never printed: reqwest errors embed the
/// request URL, whose query carries the machine token.
async fn panel_check(path: PathBuf) -> anyhow::Result<()> {
    let config = match load_config_sanitized(&path).await {
        Ok(config) => config,
        Err(message) => {
            eprintln!(
                "panel check failed: config {} is invalid: {message}",
                path.display()
            );
            std::process::exit(1);
        }
    };
    if config.is_standalone() {
        println!(
            "panel check skipped: {} is standalone local mode (no panel)",
            path.display()
        );
        return Ok(());
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let result = async {
        let client = panel::MachinePanelClient::new(&config.panel)?;
        client.fetch_handshake().await?;
        match config.panel.mode() {
            config::BindingMode::Machine => {
                let nodes = match client.fetch_machine_nodes(None).await? {
                    panel::FetchState::Modified(nodes, _) => nodes,
                    panel::FetchState::NotModified => {
                        anyhow::bail!("panel returned 304 for the initial machine node fetch")
                    }
                };
                Ok::<String, anyhow::Error>(format!("{} node(s) bound", nodes.nodes.len()))
            }
            config::BindingMode::Node => {
                let node_id = config.panel.node_id.unwrap_or_default();
                let node_client = client.node_client(node_id);
                let remote = match node_client.fetch_node_config(None).await? {
                    panel::FetchState::Modified(remote, _) => remote,
                    panel::FetchState::NotModified => {
                        anyhow::bail!("panel returned 304 for the initial node config fetch")
                    }
                };
                node_client.fetch_users(None).await?;
                Ok(format!(
                    "node protocol {}",
                    remote
                        .protocol
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                        .take(32)
                        .collect::<String>()
                ))
            }
        }
    }
    .await;
    match result {
        Ok(detail) => {
            println!(
                "panel ok: {} ({}, {})",
                config.panel.api,
                config.panel.describe(),
                detail
            );
            Ok(())
        }
        Err(error) => {
            eprintln!(
                "panel check failed for {} ({}): {}",
                config.panel.api,
                config.panel.describe(),
                classify_panel_error(&error)
            );
            eprintln!(
                "check the panel address, binding key and id, and that this host can reach the panel"
            );
            std::process::exit(1);
        }
    }
}

fn classify_panel_error(error: &anyhow::Error) -> &'static str {
    let chain = error
        .chain()
        .map(|cause| cause.to_string())
        .collect::<Vec<_>>()
        .join(": ")
        .to_lowercase();
    let has_status = |code: &str| {
        chain.match_indices(code).any(|(index, _)| {
            let before = chain[..index].chars().next_back();
            let after = chain[index + code.len()..].chars().next();
            !before.is_some_and(|c| c.is_ascii_digit())
                && !after.is_some_and(|c| c.is_ascii_digit())
        })
    };
    if has_status("401") || has_status("403") {
        "the panel rejected the machine key or machine id (authentication failed)"
    } else if has_status("404") {
        "the panel address answered 404 (wrong panel address or panel type)"
    } else if chain.contains("decode") || chain.contains("json") {
        "the panel answered with an unexpected response (wrong panel address or panel type)"
    } else {
        "the panel could not be reached or did not answer in time"
    }
}

async fn health_command(arguments: &[String]) -> anyhow::Result<()> {
    let mut port: Option<u16> = None;
    let mut path: Option<PathBuf> = None;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--port" => {
                let Some(value) = arguments.get(index + 1) else {
                    eprintln!("--port requires a value\n\n{USAGE}");
                    std::process::exit(2);
                };
                port = Some(parse_health_port(value));
                index += 2;
            }
            value if value.starts_with("--port=") => {
                port = Some(parse_health_port(&value["--port=".len()..]));
                index += 1;
            }
            value if value.starts_with('-') => {
                eprintln!("unknown option: {value}\n\n{USAGE}");
                std::process::exit(2);
            }
            value => {
                if path.is_some() {
                    eprintln!("unexpected extra arguments\n\n{USAGE}");
                    std::process::exit(2);
                }
                path = Some(PathBuf::from(value));
                index += 1;
            }
        }
    }
    let port = match port {
        Some(port) => port,
        None => {
            let path = path.unwrap_or_else(|| PathBuf::from("config.toml"));
            match load_config_sanitized(&path).await {
                Ok(config) => config.health_port,
                Err(message) => {
                    eprintln!(
                        "health check failed: config {} is invalid: {message}",
                        path.display()
                    );
                    std::process::exit(1);
                }
            }
        }
    };
    if port == 0 {
        println!("disabled");
        return Ok(());
    }
    if probe_health(port).await {
        println!("ok");
        Ok(())
    } else {
        println!("down");
        std::process::exit(1);
    }
}

fn parse_health_port(value: &str) -> u16 {
    match value.parse::<u16>() {
        Ok(port) => port,
        Err(_) => {
            eprintln!("invalid health port: {value} (expected 0-65535)");
            std::process::exit(2);
        }
    }
}

/// Probe `GET /healthz` on loopback; true only on a 200 carrying the
/// expected status body, so an unrelated service squatting on the
/// port does not count as healthy.
async fn probe_health(port: u16) -> bool {
    // One overall deadline for connect + write + read: a peer
    // that accepts but never reads must not hang the probe
    // (and the watchdog/monitor driving it) on write_all.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let connect = TcpStream::connect(("127.0.0.1", port));
    let Ok(Ok(mut stream)) = tokio::time::timeout_at(deadline, connect).await else {
        return false;
    };
    let request =
        format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    match tokio::time::timeout_at(deadline, stream.write_all(request.as_bytes())).await {
        Ok(Ok(())) => {}
        _ => return false,
    }
    let mut response = Vec::with_capacity(512);
    let mut buffer = [0u8; 512];
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buffer)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => {
                response.extend_from_slice(&buffer[..read]);
                if response.len() >= 8192 {
                    break;
                }
            }
            _ => return false,
        }
    }
    health_response_ok(&response)
}

fn health_response_ok(response: &[u8]) -> bool {
    let text = String::from_utf8_lossy(response);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    head.lines()
        .next()
        .is_some_and(|status| status.contains(" 200"))
        && body.contains("\"status\":\"ok\"")
}

/// Concurrent /healthz connections served at once. The endpoint
/// is loopback-only and a probe is a single short request, so a
/// small cap is plenty; it exists so a local process flooding
/// idle connections cannot spawn unbounded 5-second tasks (each
/// holding an 8 KiB request buffer). Excess connections are
/// dropped immediately, never queued.
const HEALTH_MAX_CONCURRENT: usize = 32;

/// Re-read the configured health port, or `None` to keep the
/// current one. The config is read through the same 4 MiB cap
/// as the startup load: the supervisor re-reads every 5 seconds
/// for the process lifetime, so an oversize file planted at the
/// config path must not be allocated whole on every tick.
async fn read_health_port(config_path: &Path) -> Option<u16> {
    let raw = file_read::read_to_string_capped(config_path, file_read::MAX_CONFIG_BYTES)
        .await
        .ok()?;
    config::AppConfig::parse(config_path, &raw)
        .ok()
        .map(|config| config.health_port)
}

/// Owns the /healthz listener for the process lifetime. Re-reads the
/// config file periodically: a changed health_port binds the new
/// listener before dropping the old one (xbnode semantics), a failed
/// bind keeps the previous listener, and port 0 disables serving.
async fn health_supervisor(config_path: PathBuf, initial_port: u16) {
    let mut serving_port = 0u16;
    let mut server: Option<tokio::task::JoinHandle<()>> = None;
    let mut desired_port = initial_port;
    let mut last_failed_port: Option<u16> = None;

    let mut last_config_stamp: Option<(u64, std::time::SystemTime)> = None;
    loop {
        if server.as_ref().is_some_and(|handle| handle.is_finished()) {
            // Listener task died: rebind on this tick instead of
            // reporting healthy forever with nothing serving.
            server = None;
            serving_port = 0;
        }
        if desired_port != serving_port {
            if desired_port == 0 {
                if let Some(handle) = server.take() {
                    handle.abort();
                }
                serving_port = 0;
                tracing::info!("health check endpoint disabled (health_port = 0)");
            } else {
                match TcpListener::bind(("127.0.0.1", desired_port)).await {
                    Ok(listener) => {
                        if let Some(handle) = server.take() {
                            handle.abort();
                        }
                        serving_port = desired_port;
                        last_failed_port = None;
                        tracing::info!(
                            port = serving_port,
                            "health check listening on 127.0.0.1:{serving_port}"
                        );
                        server = Some(tokio::spawn(serve_health(listener)));
                    }
                    Err(error) => {
                        // Non-fatal by design; retry on the next tick
                        // in case the port frees up, but log once per
                        // distinct failing port.
                        if last_failed_port != Some(desired_port) {
                            tracing::warn!(
                                port = desired_port,
                                %error,
                                "failed to bind health check listener; node keeps running without it"
                            );
                            last_failed_port = Some(desired_port);
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        // Only re-parse when the file changed (avoids a full
        // parse + token_env env read every 5s for life).
        let stamp = std::fs::metadata(&config_path)
            .ok()
            .and_then(|meta| Some((meta.len(), meta.modified().ok()?)));
        if stamp != last_config_stamp {
            last_config_stamp = stamp;
            if let Some(port) = read_health_port(&config_path).await {
                desired_port = port;
            }
        }
    }
}

async fn serve_health(listener: TcpListener) {
    let conn_limit = std::sync::Arc::new(tokio::sync::Semaphore::new(HEALTH_MAX_CONCURRENT));
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    tracing::debug!("health check connection limit reached; dropping connection");
                    continue;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_health_connection(stream).await;
                });
            }
            Err(error) => {
                tracing::warn!(%error, "health check accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle_health_connection(mut stream: TcpStream) {
    let mut request = Vec::with_capacity(1024);
    let mut buffer = [0u8; 1024];
    // Read only the request head, bounded in size and time: this
    // endpoint must not become a slow-loris amplifier.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while request.len() < 8192 && !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match tokio::time::timeout_at(deadline, stream.read(&mut buffer)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => request.extend_from_slice(&buffer[..read]),
            _ => return,
        }
    }
    let response = health_response_for_request(&request);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;
    })
    .await;
}

fn health_response_for_request(request: &[u8]) -> String {
    let text = String::from_utf8_lossy(request);
    let mut parts = text.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let path = path.split('?').next().unwrap_or_default();
    let (status, body) = if path != "/healthz" {
        ("404 Not Found", "{\"status\":\"not found\"}")
    } else if method != "GET" {
        (
            "405 Method Not Allowed",
            "{\"status\":\"method not allowed\"}",
        )
    } else {
        ("200 OK", "{\"status\":\"ok\"}")
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthz_response_shape() {
        let ok = health_response_for_request(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok}");
        assert!(ok.ends_with("{\"status\":\"ok\"}"), "{ok}");
        assert!(health_response_ok(ok.as_bytes()));

        let query = health_response_for_request(b"GET /healthz?probe=1 HTTP/1.1\r\n\r\n");
        assert!(query.starts_with("HTTP/1.1 200 OK"), "{query}");

        let missing = health_response_for_request(b"GET /metrics HTTP/1.1\r\n\r\n");
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
        assert!(!health_response_ok(missing.as_bytes()));

        let post = health_response_for_request(b"POST /healthz HTTP/1.1\r\n\r\n");
        assert!(post.starts_with("HTTP/1.1 405"), "{post}");

        // A squatter returning 200 with another body is not healthy.
        assert!(!health_response_ok(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
        ));
        assert!(!health_response_ok(b"garbage"));
    }

    #[tokio::test]
    async fn health_server_serves_and_probe_agrees() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(serve_health(listener));
        assert!(probe_health(port).await);
        server.abort();
        // After the listener is gone the probe reports down. The
        // abort may take a moment to drop the socket, so poll briefly.
        let mut down = false;
        for _ in 0..50 {
            if !probe_health(port).await {
                down = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(down, "probe still ok after server stopped");
    }

    #[tokio::test]
    async fn health_concurrency_limit_drops_excess_and_recovers() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(serve_health(listener));
        assert!(probe_health(port).await);

        // Saturate every permit with idle connections (request
        // never completed), plus a margin so the accept loop has
        // certainly taken them all.
        let mut idle = Vec::new();
        for _ in 0..HEALTH_MAX_CONCURRENT + 8 {
            idle.push(
                TcpStream::connect(("127.0.0.1", port))
                    .await
                    .expect("connect"),
            );
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !probe_health(port).await,
            "excess connection must be dropped at the cap"
        );

        drop(idle);
        let mut recovered = false;
        for _ in 0..50 {
            if probe_health(port).await {
                recovered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        server.abort();
        assert!(recovered, "probe must recover once permits return");
    }

    #[tokio::test]
    async fn health_port_reread_is_capped() {
        let dir = std::env::temp_dir().join(format!(
            "rsnode-health-reread-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        tokio::fs::create_dir_all(&dir).await.expect("mkdir");
        let path = dir.join("config.toml");
        tokio::fs::write(
            &path,
            "health_port = 65531\n[panel]\napi = \"https://xboard.example.com\"\nkey = \"k\"\nmachine_id = 1\n",
        )
        .await
        .expect("write config");
        assert_eq!(read_health_port(&path).await, Some(65531));

        // Oversize: refused by the 4 MiB cap, so the supervisor
        // keeps its current port instead of allocating the file
        // whole every tick.
        tokio::fs::write(&path, vec![b'x'; file_read::MAX_CONFIG_BYTES + 1])
            .await
            .expect("write oversize");
        assert_eq!(read_health_port(&path).await, None);
        assert_eq!(read_health_port(&dir.join("missing.toml")).await, None);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn probe_of_closed_port_is_down() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        assert!(!probe_health(port).await);
    }

    #[test]
    fn config_error_sanitizer_withholds_parse_details() {
        let secret = "super-secret-machine-key";
        let error =
            anyhow::anyhow!("key = \"{secret}\" is not valid TOML").context("parse TOML config");
        let message = sanitize_config_error(&error);
        assert!(!message.contains(secret), "{message}");
        assert!(message.contains("invalid TOML"), "{message}");

        let error = anyhow::anyhow!("panel api must use https://");
        assert_eq!(sanitize_config_error(&error), "panel api must use https://");
    }

    #[test]
    fn panel_error_classifier_never_echoes_chain() {
        let secret = "super-secret-machine-key";
        let error = anyhow::anyhow!(
            "error sending request for url (https://panel.example.com/api?token={secret})"
        )
        .context("request Xboard handshake");
        let message = classify_panel_error(&error);
        assert!(!message.contains(secret), "{message}");

        let error = anyhow::anyhow!("Xboard fetch handshake failed with status 401 Unauthorized");
        assert!(classify_panel_error(&error).contains("rejected"));
    }
}
