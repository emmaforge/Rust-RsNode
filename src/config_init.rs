//! `rsnode config init` (xbnode parity): generate an instance
//! config file for node mode, machine mode or standalone local
//! mode. The token is written to the file (0600) and never echoed.
//! Re-running against the same binding preserves operator sections
//! ([routing], health_port); a different binding at the same path
//! requires `--force`.

use anyhow::{Context, bail, ensure};
use std::path::{Path, PathBuf};

use crate::config::{
    AppConfig, BindingMode, PanelConfig, PanelType, RoutingConfig, StandaloneConfig,
    StandaloneNodeConfig, StandaloneUser,
};

const INIT_USAGE: &str = "\
usage: rsnode config init --mode node|machine|standalone [flags]
  --panel-url URL        Panel address (https://; node/machine modes)
  --token TOKEN          Machine key / server_token (or --token-env NAME)
  --token-env NAME       Read the token from environment variable NAME
  --node-id ID           Node mode: bound node id
  --node-type TYPE       Node mode: optional node type hint
  --machine-id ID        Machine mode: bound machine id
  --panel-type TYPE      xboard only (default; pxboard was removed)
  --protocol NAME        Standalone: node protocol (e.g. vless)
  --server-port PORT     Standalone: listen port
  --uuid UUID            Standalone: first user uuid (repeatable)
  --tls 0|1|2            Standalone: 0 off, 1 tls, 2 reality
  --health-port PORT     Health-check port (default 65530, 0 disables)
  --allow-insecure-panel Allow http:// panel (local testing only)
  --output PATH          Config file to write (default config.toml)
  --force                Replace a different existing binding";

struct InitArgs {
    mode: String,
    panel_url: String,
    token: String,
    node_id: Option<i64>,
    node_type: String,
    machine_id: Option<i64>,
    panel_type: PanelType,
    protocol: String,
    server_port: Option<u16>,
    uuids: Vec<String>,
    tls: i64,
    health_port: Option<u16>,
    allow_insecure_panel: bool,
    output: PathBuf,
    force: bool,
}

fn parse_args(arguments: &[String]) -> anyhow::Result<InitArgs> {
    let mut args = InitArgs {
        mode: String::new(),
        panel_url: String::new(),
        token: String::new(),
        node_id: None,
        node_type: String::new(),
        machine_id: None,
        panel_type: PanelType::Xboard,
        protocol: String::new(),
        server_port: None,
        uuids: Vec::new(),
        tls: 0,
        health_port: None,
        allow_insecure_panel: false,
        output: PathBuf::from("config.toml"),
        force: false,
    };
    let mut index = 0;
    let value = |index: &mut usize, flag: &str| -> anyhow::Result<String> {
        *index += 1;
        arguments
            .get(*index)
            .cloned()
            .with_context(|| format!("missing value for {flag}\n{INIT_USAGE}"))
    };
    while index < arguments.len() {
        let flag = arguments[index].as_str();
        // Support --flag=value as well as --flag value.
        let (flag, inline) = match flag.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
            _ => (flag, None),
        };
        let take = |index: &mut usize| -> anyhow::Result<String> {
            match &inline {
                Some(value) => Ok(value.clone()),
                None => value(index, flag),
            }
        };
        match flag {
            "--mode" => args.mode = take(&mut index)?.to_ascii_lowercase(),
            "--panel-url" | "--api" | "--panel" => args.panel_url = take(&mut index)?,
            "--token" | "--key" => args.token = take(&mut index)?,
            "--token-env" => {
                let name = take(&mut index)?;
                args.token = std::env::var(&name)
                    .ok()
                    .filter(|value| !value.trim().is_empty())
                    .with_context(|| {
                        format!(
                            "--token-env names environment variable {name}, which is unset or empty"
                        )
                    })?;
            }
            "--node-id" => {
                args.node_id = Some(parse_positive_id(&take(&mut index)?, "--node-id")?);
            }
            "--node-type" => args.node_type = take(&mut index)?,
            "--machine-id" => {
                args.machine_id = Some(parse_positive_id(&take(&mut index)?, "--machine-id")?);
            }
            "--panel-type" => {
                args.panel_type = match take(&mut index)?.to_ascii_lowercase().as_str() {
                    "xboard" => PanelType::Xboard,
                    // PxBoard compatibility was removed
                    // (2026-12-28): fail loud, never bind a
                    // PxBoard machine as xboard.
                    "pxboard" => bail!(
                        "--panel-type pxboard is no longer supported; RsNode supports rust-xboard (xboard) only"
                    ),
                    other => bail!("--panel-type must be xboard, got {other:?}"),
                };
            }
            "--protocol" => args.protocol = take(&mut index)?,
            "--server-port" => {
                let raw = take(&mut index)?;
                args.server_port = Some(
                    raw.parse::<u16>()
                        .ok()
                        .filter(|port| *port > 0)
                        .with_context(|| format!("--server-port must be 1-65535, got {raw:?}"))?,
                );
            }
            "--uuid" => args.uuids.push(take(&mut index)?),
            "--tls" => {
                let raw = take(&mut index)?;
                args.tls = raw
                    .parse::<i64>()
                    .ok()
                    .filter(|tls| (0..=2).contains(tls))
                    .with_context(|| format!("--tls must be 0, 1 or 2, got {raw:?}"))?;
            }
            "--health-port" => {
                let raw = take(&mut index)?;
                args.health_port = Some(
                    raw.parse::<u16>()
                        .with_context(|| format!("--health-port must be 0-65535, got {raw:?}"))?,
                );
            }
            "--allow-insecure-panel" => {
                args.allow_insecure_panel = parse_bool_flag(flag, inline.as_deref())?
            }
            "--output" | "--config" => args.output = PathBuf::from(take(&mut index)?),
            "--force" => args.force = parse_bool_flag(flag, inline.as_deref())?,
            "--kernel" => {
                // RsNode is a single Aerion kernel: naming
                // another kernel is an operator error, not a
                // choice to silently ignore.
                let kernel = take(&mut index)?;
                ensure!(
                    kernel.eq_ignore_ascii_case("aerion"),
                    "--kernel {kernel} is not supported: RsNode runs the Aerion kernel only"
                );
            }
            other => bail!("unknown config init flag: {other}\n{INIT_USAGE}"),
        }
        index += 1;
    }
    Ok(args)
}

fn parse_bool_flag(flag: &str, inline: Option<&str>) -> anyhow::Result<bool> {
    // `--force=false` must mean false: scripted deployments pass
    // explicit values and silently treating them as true once
    // downgraded a panel connection to plaintext http.
    match inline {
        None => Ok(true),
        Some(value) => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            other => bail!("{flag} must be true or false, got {other:?}"),
        },
    }
}

fn parse_positive_id(raw: &str, flag: &str) -> anyhow::Result<i64> {
    raw.trim()
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .with_context(|| format!("{flag} must be a positive integer"))
}

fn build_config(args: &InitArgs) -> anyhow::Result<AppConfig> {
    let mut config = AppConfig {
        health_port: args
            .health_port
            .unwrap_or(crate::config::DEFAULT_HEALTH_PORT),
        panel: PanelConfig::default(),
        routing: RoutingConfig::default(),
        standalone: None,
        local_cert: None,
        push_interval: None,
        pull_interval: None,
        adaptive_traffic_reporting: true,
    };
    match args.mode.as_str() {
        "node" | "machine" => {
            ensure!(!args.panel_url.trim().is_empty(), "--panel-url is required");
            ensure!(
                !args.token.is_empty(),
                "--token is required (panel/machine key must not be empty)"
            );
            let mut panel = PanelConfig {
                panel_type: args.panel_type,
                api: {
                    let url = args.panel_url.trim().trim_end_matches('/');
                    match url.split_once("://") {
                        Some((scheme, rest)) => {
                            format!("{}://{}", scheme.to_ascii_lowercase(), rest)
                        }
                        None => url.to_string(),
                    }
                },
                key: args.token.clone(),
                allow_insecure_panel: args.allow_insecure_panel
                    && args
                        .panel_url
                        .trim()
                        .to_ascii_lowercase()
                        .starts_with("http://"),
                ..PanelConfig::default()
            };
            if args.mode == "node" {
                panel.node_id = Some(
                    args.node_id
                        .context("--node-id is required for node mode")?,
                );
                panel.node_type = args.node_type.trim().to_string();
            } else {
                panel.machine_id = args
                    .machine_id
                    .context("--machine-id is required for machine mode")?;
            }
            config.panel = panel;
        }
        "standalone" => {
            ensure!(
                !args.protocol.trim().is_empty(),
                "--protocol is required for standalone mode"
            );
            let server_port = args
                .server_port
                .context("--server-port is required for standalone mode")?;
            ensure!(
                !args.uuids.is_empty(),
                "at least one --uuid is required for standalone mode"
            );
            config.standalone = Some(StandaloneConfig {
                enabled: true,
                node: StandaloneNodeConfig {
                    protocol: args.protocol.trim().to_string(),
                    server_port,
                    tls: args.tls,
                    ..StandaloneNodeConfig::default()
                },
                users: args
                    .uuids
                    .iter()
                    .enumerate()
                    .map(|(index, uuid)| StandaloneUser {
                        id: index as i64 + 1,
                        uuid: uuid.trim().to_string(),
                        ..StandaloneUser::default()
                    })
                    .collect(),
                cert: None,
            });
        }
        "" => bail!("--mode is required (node, machine or standalone)\n{INIT_USAGE}"),
        other => bail!("invalid --mode {other:?} (want node, machine or standalone)"),
    }
    config.validate()?;
    Ok(config)
}

fn same_binding(existing: &AppConfig, candidate: &AppConfig) -> bool {
    if existing.is_standalone() || candidate.is_standalone() {
        return existing.is_standalone() && candidate.is_standalone();
    }
    let (a, b) = (&existing.panel, &candidate.panel);
    a.panel_type == b.panel_type
        && a.api.trim_end_matches('/') == b.api.trim_end_matches('/')
        && a.mode() == b.mode()
        && a.machine_id == b.machine_id
        && a.node_id == b.node_id
}

pub(crate) async fn run_config_init(arguments: &[String]) -> anyhow::Result<()> {
    let args = parse_args(arguments)?;
    let mut config = build_config(&args)?;
    let output = &args.output;
    let is_yaml = output
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"));
    ensure!(
        !is_yaml,
        "config init writes TOML; choose a .toml --output path (YAML configs are read, not generated)"
    );

    // Existing config is read through the same 4 MiB cap as the
    // startup load. Only a genuinely absent file means "create
    // fresh": an existing file that cannot be read (oversize,
    // non-regular, non-UTF-8, unreadable) must not fall through
    // to a silent overwrite that bypasses the different-binding
    // protection below — that takes an explicit --force.
    let existing_raw = match crate::file_read::read_to_string_capped(
        output,
        crate::file_read::MAX_CONFIG_BYTES,
    )
    .await
    {
        Ok(raw) => Some(raw),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) if !args.force => {
            bail!(
                "{} exists but could not be read ({error}); refusing to overwrite without --force",
                output.display()
            );
        }
        Err(_) => None,
    };
    if let Some(raw) = existing_raw {
        match AppConfig::parse(output, &raw) {
            Ok(existing) if same_binding(&existing, &config) => {
                let was_standalone = existing.is_standalone();
                // Rebind of the same instance: keep operator
                // sections, refresh the credential.
                config.routing = existing.routing;
                config.local_cert = existing.local_cert;
                config.push_interval = existing.push_interval;
                config.pull_interval = existing.pull_interval;
                config.adaptive_traffic_reporting = existing.adaptive_traffic_reporting;
                if args.health_port.is_none() {
                    config.health_port = existing.health_port;
                }
                if was_standalone && config.is_standalone() && !args.force {
                    // Identical re-init is a no-op; differing
                    // parameters must not silently no-op (scripts
                    // would believe they took effect) nor wipe the
                    // fuller existing definition.
                    let same = existing.standalone.as_ref().is_some_and(|old| {
                        let new = config.standalone.as_ref().expect("standalone");
                        old.node.protocol == new.node.protocol
                            && old.node.server_port == new.node.server_port
                            && old.node.tls == new.node.tls
                            && old.users.len() == new.users.len()
                            && old
                                .users
                                .iter()
                                .zip(&new.users)
                                .all(|(a, b)| a.uuid.trim() == b.uuid.trim())
                    });
                    if same {
                        println!(
                            "standalone config already exists at {}; keeping it (use --force to replace)",
                            output.display()
                        );
                        return Ok(());
                    }
                    bail!(
                        "{} already holds a standalone config with different parameters; refusing to overwrite without --force",
                        output.display()
                    );
                }
            }
            Ok(_) if !args.force => {
                bail!(
                    "{} already holds a different binding; refusing to overwrite without --force",
                    output.display()
                );
            }
            Ok(existing) => {
                // --force rebind: operator sections survive
                // (routing/block rules silently resetting to
                // defaults was a fail-open surprise).
                config.routing = existing.routing;
                config.local_cert = existing.local_cert;
                config.push_interval = existing.push_interval;
                config.pull_interval = existing.pull_interval;
                config.adaptive_traffic_reporting = existing.adaptive_traffic_reporting;
                if args.health_port.is_none() {
                    config.health_port = existing.health_port;
                }
            }
            Err(_) if !args.force => {
                bail!(
                    "{} exists but is not a valid RsNode config; refusing to overwrite without --force",
                    output.display()
                );
            }
            Err(_) => {}
        }
    }

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        let existed = tokio::fs::metadata(parent).await.is_ok();
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("create config directory {}", parent.display()))?;
        #[cfg(unix)]
        if !existed {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                tokio::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).await;
        }
    }
    let rendered = toml::to_string_pretty(&config).context("render config")?;
    write_private_atomic(output, rendered.as_bytes()).await?;

    match config.panel.mode() {
        _ if config.is_standalone() => {
            let standalone = config.standalone.as_ref().expect("standalone");
            println!(
                "standalone config written: {} (protocol {}, port {}, {} user(s))",
                output.display(),
                standalone.node.protocol,
                standalone.node.server_port,
                standalone.users.len()
            );
        }
        BindingMode::Node => println!(
            "node config written: {} (panel {}, {})",
            output.display(),
            config.panel.api,
            config.panel.describe()
        ),
        BindingMode::Machine => println!(
            "machine config written: {} (panel {}, {})",
            output.display(),
            config.panel.api,
            config.panel.describe()
        ),
    }
    Ok(())
}

async fn write_private_atomic(path: &Path, raw: &[u8]) -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut temporary = path.as_os_str().to_os_string();
    temporary.push(format!(".tmp-{}-{unique}-{nonce}", std::process::id()));
    let temporary = PathBuf::from(temporary);
    let mut options = tokio::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(&temporary)
        .await
        .with_context(|| format!("create {}", temporary.display()))?;
    let write_result = async {
        file.write_all(raw).await?;
        file.sync_all().await
    }
    .await;
    drop(file);
    if let Err(error) = write_result {
        // Never leave a token-bearing temp file behind.
        let _ = tokio::fs::remove_file(&temporary).await;
        return Err(error.into());
    }
    if let Err(error) = tokio::fs::rename(&temporary, path).await {
        let _ = tokio::fs::remove_file(&temporary).await;
        return Err(error).with_context(|| format!("replace {}", path.display()));
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(directory) = std::fs::File::open(parent)
    {
        let _ = directory.sync_all();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn builds_node_machine_and_standalone_configs() {
        let config = build_config(
            &parse_args(&args(&[
                "--mode",
                "node",
                "--panel-url",
                "https://panel.example.com/",
                "--token",
                "server-token",
                "--node-id",
                "7",
                "--node-type",
                "vless",
            ]))
            .expect("parse"),
        )
        .expect("build");
        assert_eq!(config.panel.mode(), BindingMode::Node);
        assert_eq!(config.panel.api, "https://panel.example.com");
        let rendered = toml::to_string_pretty(&config).expect("render");
        assert!(rendered.contains("node_id = 7"), "{rendered}");
        assert!(!rendered.contains("machine_id"), "{rendered}");

        let config = build_config(
            &parse_args(&args(&[
                "--mode=machine",
                "--panel-url=https://panel.example.com",
                "--token=machine-key",
                "--machine-id=3",
            ]))
            .expect("parse"),
        )
        .expect("build");
        assert_eq!(config.panel.machine_id, 3);

        let config = build_config(
            &parse_args(&args(&[
                "--mode",
                "standalone",
                "--protocol",
                "vless",
                "--server-port",
                "8443",
                "--uuid",
                "11111111-1111-1111-1111-111111111111",
                "--uuid",
                "22222222-2222-2222-2222-222222222222",
            ]))
            .expect("parse"),
        )
        .expect("build");
        assert!(config.is_standalone());
        assert_eq!(config.standalone.as_ref().unwrap().users.len(), 2);
    }

    #[tokio::test]
    async fn oversize_existing_config_is_not_silently_overwritten() {
        let dir = std::env::temp_dir().join(format!(
            "rsnode-config-init-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        tokio::fs::create_dir_all(&dir).await.expect("mkdir");
        let output = dir.join("config.toml");
        let oversize = vec![b'x'; crate::file_read::MAX_CONFIG_BYTES + 1];
        tokio::fs::write(&output, &oversize)
            .await
            .expect("seed oversize");

        let base = [
            "--mode",
            "node",
            "--panel-url",
            "https://panel.example.com",
            "--token",
            "server-token",
            "--node-id",
            "7",
            "--output",
        ];
        let mut arguments = args(&base);
        arguments.push(output.to_string_lossy().into_owned());
        let error = run_config_init(&arguments)
            .await
            .expect_err("oversize existing config must refuse without --force");
        assert!(
            format!("{error:#}").contains("without --force"),
            "{error:#}"
        );
        assert_eq!(
            tokio::fs::read(&output).await.expect("read back"),
            oversize,
            "oversize file preserved byte for byte"
        );

        // With --force the operator explicitly replaces it.
        arguments.push("--force".to_string());
        run_config_init(&arguments).await.expect("force init");
        let written = tokio::fs::read_to_string(&output)
            .await
            .expect("read written");
        assert!(written.contains("node_id = 7"), "{written}");
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn boolean_flags_honor_explicit_false() {
        let parsed = parse_args(&args(&[
            "--mode",
            "node",
            "--panel-url",
            "http://127.0.0.1:9999",
            "--token",
            "t",
            "--node-id",
            "7",
            "--allow-insecure-panel=false",
            "--force=false",
        ]))
        .expect("parse");
        assert!(!parsed.allow_insecure_panel);
        assert!(!parsed.force);
        // http panel without the flag must then fail validation.
        assert!(build_config(&parsed).is_err());
        assert!(parse_args(&args(&["--force=maybe"])).is_err());
    }

    #[test]
    fn rejects_missing_and_unknown_flags() {
        for raw in [
            vec![
                "--mode",
                "node",
                "--panel-url",
                "https://p.example.com",
                "--token",
                "t",
            ],
            vec![
                "--mode",
                "machine",
                "--panel-url",
                "https://p.example.com",
                "--machine-id",
                "1",
            ],
            vec!["--mode", "bogus"],
            vec!["--mode", "node", "--bogus", "x"],
            vec!["--panel-url", "https://p.example.com"],
        ] {
            let parsed = parse_args(&args(&raw));
            let built = parsed.and_then(|parsed| build_config(&parsed));
            assert!(built.is_err(), "{raw:?}");
        }
    }
}
