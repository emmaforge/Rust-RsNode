use anyhow::{Context, ensure};
use base64::engine::{Engine as _, general_purpose::URL_SAFE_NO_PAD};
use std::path::{Component, Path, PathBuf};

use super::tls;
use crate::acme;
use crate::panel::{CertConfig, NodeConfigResponse};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct EffectiveTlsConfig {
    pub source: tls::TlsMaterialSource,
    pub ech: Option<tls::EchConfigSource>,
    pub reality: Option<RealityConfig>,
    pub alpn: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RealityConfig {
    /// REALITY dest host (unauthenticated fallback target). This is
    /// `reality_settings.dest`'s host when set, else the first SNI
    /// name — the two differ on panels that borrow a dest whose
    /// name is not in the SNI allowlist.
    pub server_name: String,
    /// Allowed ClientHello SNI names.
    pub server_names: Vec<String>,
    pub server_port: u16,
    pub allow_insecure: bool,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    /// Max |server_time - client_time| in seconds; 0 = no check.
    pub max_time_diff_secs: u64,
    pub min_client_version: Option<[u8; 4]>,
    pub max_client_version: Option<[u8; 4]>,
}

impl std::fmt::Debug for EffectiveTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectiveTlsConfig")
            .field("source", &self.source)
            .field("ech", &self.ech)
            .field("reality", &self.reality)
            .field("alpn", &self.alpn)
            .finish()
    }
}

impl std::fmt::Debug for RealityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // private_key must never reach logs via {:?}.
        f.debug_struct("RealityConfig")
            .field("server_name", &self.server_name)
            .field("server_names", &self.server_names)
            .field("server_port", &self.server_port)
            .field("private_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl EffectiveTlsConfig {
    pub(crate) fn from_remote(remote: &NodeConfigResponse) -> anyhow::Result<Self> {
        Self::from_remote_with_cert_dir(remote, &acme::cert_state_dir())
    }

    pub(crate) fn from_remote_with_cert_dir(
        remote: &NodeConfigResponse,
        cert_dir: &Path,
    ) -> anyhow::Result<Self> {
        let normalized_cert_mode = resolve_cert_mode(remote);
        match normalized_cert_mode.as_str() {
            "file" | "path" => {
                let cert_config = remote
                    .cert_config
                    .as_ref()
                    .context("Xboard cert_config is required for file certificate mode")?;
                let cert_path = cert_config
                    .resolved_cert_path()
                    .context("Xboard cert_config must include cert_path and key_path")?;
                let key_path = cert_config
                    .resolved_key_path()
                    .context("Xboard cert_config must include cert_path and key_path")?;
                ensure!(
                    cert_path != key_path,
                    "Xboard cert_config cert_path and key_path must differ"
                );
                Ok(Self {
                    source: tls::TlsMaterialSource::Files {
                        cert_path: cert_path.into(),
                        key_path: key_path.into(),
                    },
                    ech: effective_ech_config(remote)?,
                    reality: effective_reality_config(remote)?,
                    alpn: effective_alpn(remote),
                })
            }
            "inline" | "pem" | "content" => {
                let cert_config = remote
                    .cert_config
                    .as_ref()
                    .context("Xboard cert_config is required for inline certificate mode")?;
                let cert_pem = cert_config.resolved_cert_pem().context(
                    "Xboard cert_config inline mode must include certificate PEM and private key PEM",
                )?;
                let key_pem = cert_config.resolved_key_pem().context(
                    "Xboard cert_config inline mode must include certificate PEM and private key PEM",
                )?;
                Ok(Self {
                    source: tls::TlsMaterialSource::Inline {
                        cert_pem: cert_pem.into_bytes(),
                        key_pem: key_pem.into_bytes(),
                    },
                    ech: effective_ech_config(remote)?,
                    reality: effective_reality_config(remote)?,
                    alpn: effective_alpn(remote),
                })
            }
            "acme" | "letsencrypt" | "http" | "dns" => {
                let cert_config = remote
                    .cert_config
                    .as_ref()
                    .context("Xboard cert_config is required for ACME certificate mode")?;
                let mut domains = effective_acme_domains(remote, cert_config);
                if domains.is_empty() && !remote.domain.trim().is_empty() {
                    domains.push(remote.domain.trim().trim_end_matches('.').to_string());
                }
                if domains.is_empty() {
                    anyhow::bail!(
                        "Xboard cert_config acme mode must include domain, domains, or server_name"
                    );
                }
                acme::validate_directory_url(cert_config.directory_url())?;
                let storage_name = acme_storage_name(&domains);
                // Default layout mirrors xbnode's cert_dir storage.
                // A pre-existing legacy `acme/<name>/` pair (cwd
                // relative, pre-cert-state-dir) is kept in use so
                // upgrades do not re-issue.
                let default_cert = cert_dir.join(&storage_name).join("fullchain.pem");
                let legacy_cert = PathBuf::from(format!("acme/{storage_name}/fullchain.pem"));
                let default_cert = if !default_cert.exists() && legacy_cert.exists() {
                    legacy_cert
                } else {
                    default_cert
                };
                let cert_path = confine_acme_path(
                    cert_config.resolved_cert_path().as_deref(),
                    default_cert,
                    cert_dir,
                    "cert_path",
                )?;
                let default_key = cert_path.parent().unwrap_or(cert_dir).join("privkey.pem");
                let key_path = confine_acme_path(
                    cert_config.resolved_key_path().as_deref(),
                    default_key,
                    cert_dir,
                    "key_path",
                )?;
                ensure!(
                    cert_path != key_path,
                    "Xboard cert_config cert_path and key_path must differ"
                );
                ensure!(
                    domains.len() <= 100 && domains.iter().all(|d| !d.is_empty() && d.len() <= 253),
                    "Xboard cert_config ACME domains are invalid or too many"
                );
                let account_key_path = if cert_config.account_key_path().is_empty() {
                    cert_path.with_extension("account.pem")
                } else {
                    confine_acme_path(
                        Some(cert_config.account_key_path()),
                        cert_path.with_extension("account.pem"),
                        cert_dir,
                        "account_key_path",
                    )?
                };
                Ok(Self {
                    source: tls::TlsMaterialSource::Acme {
                        cert_path,
                        key_path,
                        config: Box::new(acme::AcmeConfig {
                            directory_url: cert_config.directory_url().to_string(),
                            email: cert_config.email().to_string(),
                            domains,
                            renew_before_days: cert_config.renew_before_days(),
                            account_key_path,
                            challenge: effective_acme_challenge(
                                normalized_cert_mode.as_str(),
                                cert_config,
                            )?,
                        }),
                    },
                    ech: effective_ech_config(remote)?,
                    reality: effective_reality_config(remote)?,
                    alpn: effective_alpn(remote),
                })
            }
            "none" | "self" | "self_signed" | "self-signed" => {
                // xbnode "none" means no certificate at all; this
                // config is only built when a protocol requires TLS
                // material, so none falls back to a persisted
                // self-signed pair instead of failing the node
                // (documented deviation; panels often send no
                // cert_config for TLS nodes).
                let mut subject_alt_names = Vec::new();
                if let Some(cert_config) = &remote.cert_config {
                    push_unique_domain(&mut subject_alt_names, cert_config.domain());
                }
                push_unique_domain(&mut subject_alt_names, remote.domain.trim());
                push_unique_domain(&mut subject_alt_names, remote.server_name.trim());
                push_unique_domain(
                    &mut subject_alt_names,
                    remote.tls_settings.server_name.trim(),
                );
                for name in &remote.tls_settings.server_names {
                    push_unique_domain(&mut subject_alt_names, name.trim());
                }
                if subject_alt_names.is_empty() {
                    subject_alt_names.push("localhost".to_string());
                }
                let persist_dir = cert_dir.join("self-signed").join(format!(
                    "{}-{}",
                    acme_storage_name(&subject_alt_names),
                    short_name_hash(&subject_alt_names)
                ));
                Ok(Self {
                    source: tls::TlsMaterialSource::SelfSigned {
                        subject_alt_names,
                        persist_dir,
                    },
                    ech: effective_ech_config(remote)?,
                    reality: effective_reality_config(remote)?,
                    alpn: effective_alpn(remote),
                })
            }
            other => anyhow::bail!(
                "unsupported Xboard cert_config.cert_mode {other} (supported: http, dns, self, file, content, none)"
            ),
        }
    }
}

/// xbnode empty-mode inference chain: explicit mode wins, then
/// `auto_tls` → http, inline content → content, file paths → file,
/// otherwise none.
fn resolve_cert_mode(remote: &NodeConfigResponse) -> String {
    let cert_config = remote.cert_config.as_ref();
    let explicit = cert_config
        .map(|config| config.cert_mode_raw().to_ascii_lowercase())
        .unwrap_or_default();
    if !explicit.is_empty() {
        return explicit;
    }
    if remote.auto_tls || cert_config.is_some_and(|config| config.auto_tls()) {
        return "http".to_string();
    }
    if let Some(cert_config) = cert_config {
        if cert_config.resolved_cert_pem().is_some() && cert_config.resolved_key_pem().is_some() {
            return "content".to_string();
        }
        if cert_config.resolved_cert_path().is_some() && cert_config.resolved_key_path().is_some() {
            return "file".to_string();
        }
    }
    "none".to_string()
}

/// Confine a panel-supplied ACME output path to the cert state
/// dir. xbnode has no panel ACME paths at all (certmagic storage
/// is always under cert_dir); accepting arbitrary paths here
/// would let a compromised panel overwrite any file the service
/// user can write, so this is deliberately stricter. Relative
/// paths resolve inside the cert state dir; absolute paths must
/// already be inside it (symlinks in existing components are
/// resolved before the check).
fn confine_acme_path(
    panel_path: Option<&str>,
    default_path: PathBuf,
    cert_dir: &Path,
    what: &str,
) -> anyhow::Result<PathBuf> {
    let Some(panel_path) = panel_path.map(str::trim).filter(|path| !path.is_empty()) else {
        return Ok(default_path);
    };
    let candidate = Path::new(panel_path);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        cert_dir.join(candidate)
    };
    let normalized = normalize_path(&joined);
    let root = normalize_path(&absolute_path(cert_dir));
    let normalized_absolute = absolute_path(&normalized);
    ensure!(
        normalized_absolute.starts_with(&root) && normalized_absolute != root,
        "Xboard cert_config {what} {panel_path:?} is outside the certificate          state directory {}; ACME outputs are confined there",
        cert_dir.display()
    );
    // Resolve symlinks in the existing prefix so a planted link
    // inside the state dir cannot escape it. The state dir itself
    // may not exist yet, so resolve both sides the same way:
    // canonicalize the longest existing prefix and re-append the
    // remainder.
    let resolved = resolve_existing_prefix(&normalized_absolute);
    let root_resolved = resolve_existing_prefix(&root);
    ensure!(
        resolved.starts_with(&root_resolved) && resolved != root_resolved,
        "Xboard cert_config {what} {panel_path:?} resolves outside the          certificate state directory {}",
        cert_dir.display()
    );
    Ok(normalized)
}

fn resolve_existing_prefix(path: &Path) -> PathBuf {
    let mut current = Some(path);
    while let Some(candidate) = current {
        if let Ok(metadata) = candidate.symlink_metadata() {
            if let Ok(canonical) = candidate.canonicalize() {
                let remainder = path.strip_prefix(candidate).unwrap_or(Path::new(""));
                return canonical.join(remainder);
            }
            // Dangling symlink: canonicalize fails, but writes
            // would still follow the link. Resolve the target
            // manually so confinement sees where bytes land.
            if metadata.file_type().is_symlink()
                && let Ok(target) = std::fs::read_link(candidate)
            {
                let resolved_target = if target.is_absolute() {
                    target
                } else {
                    candidate
                        .parent()
                        .map(|parent| parent.join(&target))
                        .unwrap_or(target)
                };
                let remainder = path.strip_prefix(candidate).unwrap_or(Path::new(""));
                return resolve_existing_prefix(&normalize_path(&resolved_target.join(remainder)));
            }
            return path.to_path_buf();
        }
        current = candidate.parent();
    }
    path.to_path_buf()
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        normalize_path(path)
    } else {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        normalize_path(&cwd.join(path))
    }
}

/// Lexical normalization: collapse `.` and `..` without touching
/// the filesystem (`..` at the root is dropped, matching POSIX
/// resolution for absolute paths).
fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn short_name_hash(names: &[String]) -> String {
    use sha2::{Digest, Sha256};
    let mut sorted: Vec<String> = names.iter().map(|name| name.to_ascii_lowercase()).collect();
    sorted.sort();
    hex::encode(&Sha256::digest(sorted.join(",").as_bytes())[..6])
}

fn effective_alpn(remote: &NodeConfigResponse) -> Vec<String> {
    // Panel ALPN arrives in tls_settings.alpn (xbnode reads
    // TLSSettings["alpn"]); top-level alpn is the other spelling.
    // Merge both so QUIC inbounds accept what subscriptions tell
    // clients to offer.
    let mut alpn: Vec<String> = Vec::new();
    let mut dropped = 0usize;
    for value in remote.alpn.iter().chain(remote.tls_settings.alpn.iter()) {
        // audit28 L17: panel may join ids with commas; split
        // and rescue. ALPN ids are case-sensitive: dedup exact.
        for value in value.split(',') {
            let value = value.trim();
            let invalid =
                value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control());
            if !invalid && value.len() <= 64 && alpn.len() < 32 && !alpn.iter().any(|v| v == value)
            {
                alpn.push(value.to_string());
            } else if invalid || !alpn.iter().any(|v| v == value) {
                dropped += 1;
            }
        }
    }
    // audit25 L16: union/truncation/filtering is not silent.
    if dropped > 0 {
        tracing::warn!(
            dropped,
            "panel alpn entries dropped or case-duplicated (empty/invalid/overlong/over 32)"
        );
    }
    if !remote.alpn.is_empty()
        && !remote.tls_settings.alpn.is_empty()
        && remote.alpn != remote.tls_settings.alpn
    {
        tracing::warn!("panel alpn and tls_settings.alpn differ; using their union");
    }
    alpn
}

fn effective_acme_domains(remote: &NodeConfigResponse, cert_config: &CertConfig) -> Vec<String> {
    let mut domains = cert_config.domains();
    if domains.is_empty() {
        push_unique_domain(&mut domains, remote.server_name.trim());
        push_unique_domain(&mut domains, remote.tls_settings.server_name.trim());
        for name in &remote.tls_settings.server_names {
            push_unique_domain(&mut domains, name.trim());
        }
    }
    domains
}

fn push_unique_domain(domains: &mut Vec<String>, value: &str) {
    if value.is_empty() {
        return;
    }
    if !domains
        .iter()
        .any(|domain| domain.eq_ignore_ascii_case(value))
    {
        domains.push(value.to_string());
    }
}

fn acme_storage_name(domains: &[String]) -> String {
    let candidate = domains
        .iter()
        .find(|domain| !domain.trim().starts_with("*."))
        .or_else(|| domains.first())
        .map(|domain| domain.trim().trim_start_matches("*."))
        .unwrap_or_default();
    let storage_name: String = candidate
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    // A domain of "." or ".." must not become a path component that
    // escapes the certificate state directory.
    let storage_name = storage_name.trim_matches('.');
    if storage_name.is_empty() {
        "default".to_string()
    } else if storage_name != candidate.trim_matches('.') {
        // Sanitization collapsed distinct domains (a/b.com vs
        // a_b.com) onto one directory; disambiguate with a hash.
        format!(
            "{storage_name}-{}",
            short_name_hash(&[candidate.to_string()])
        )
    } else {
        storage_name.to_string()
    }
}

fn effective_acme_challenge(
    cert_mode: &str,
    cert_config: &CertConfig,
) -> anyhow::Result<acme::AcmeChallengeConfig> {
    let challenge_name = match cert_mode {
        "dns" => "dns",
        "http" => "http",
        _ => match cert_config.acme_challenge().as_deref() {
            Some(name) if normalize_acme_challenge_name(name).is_none() => {
                anyhow::bail!("unsupported Xboard cert_config ACME challenge {name:?}")
            }
            _ => match cert_config
                .acme_challenge()
                .as_deref()
                .and_then(normalize_acme_challenge_name)
            {
                Some(challenge) => challenge,
                None if cert_config.dns_provider().is_some()
                    || infer_dns_provider(cert_config).is_some() =>
                {
                    "dns"
                }
                None => "http",
            },
        },
    };

    match challenge_name {
        "http" => {
            // Explicit challenge_listen wins; xbnode's http_port
            // is the fallback; default 0.0.0.0:80.
            let listen = if !cert_config.challenge_listen.trim().is_empty() {
                cert_config.challenge_listen().to_string()
            } else if let Some(port) = cert_config.http_port() {
                format!("0.0.0.0:{port}")
            } else {
                cert_config.challenge_listen().to_string()
            };
            let addr = acme::validate_challenge_listen(&listen)?;
            Ok(acme::AcmeChallengeConfig::Http01 {
                listen: addr.to_string(),
            })
        }
        "dns" => Ok(acme::AcmeChallengeConfig::Dns01(acme::Dns01Config {
            provider: build_dns_provider_config(cert_config)?,
            propagation_timeout_secs: cert_config.dns_propagation_timeout_secs(),
            propagation_interval_secs: cert_config.dns_propagation_interval_secs(),
        })),
        other => anyhow::bail!("unsupported Xboard cert_config ACME challenge {other}"),
    }
}

fn normalize_acme_challenge_name(challenge: &str) -> Option<&'static str> {
    match challenge.trim().to_ascii_lowercase().as_str() {
        "http" | "http01" | "http-01" => Some("http"),
        "dns" | "dns01" | "dns-01" => Some("dns"),
        _ => None,
    }
}

fn infer_dns_provider(cert_config: &CertConfig) -> Option<&'static str> {
    if cert_config.cloudflare_api_token().is_some()
        || cert_config.cloudflare_api_key().is_some()
        || cert_config.cloudflare_api_email().is_some()
        || cert_config.dns_zone_id().is_some()
    {
        Some("cloudflare")
    } else if cert_config.alidns_access_key_id().is_some()
        || cert_config.alidns_access_key_secret().is_some()
    {
        Some("alidns")
    } else {
        None
    }
}

fn build_dns_provider_config(cert_config: &CertConfig) -> anyhow::Result<acme::DnsProviderConfig> {
    let provider_name = cert_config
        .dns_provider()
        .or_else(|| infer_dns_provider(cert_config).map(ToString::to_string))
        .context("Xboard cert_config dns mode requires dns_provider or provider credentials")?;
    let spec = acme::dns_providers::lookup_provider(&provider_name).with_context(|| {
        format!(
            "unsupported Xboard cert_config dns_provider {provider_name:?} (supported: {})",
            acme::dns_providers::canonical_names().join(", ")
        )
    })?;
    let env = cert_config.dns_env();
    let env_value = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| cert_config.dns_env_value(&env, key))
    };
    let config = match spec.canonical {
        "cloudflare" => {
            let api_token = cert_config
                .cloudflare_api_token()
                .or_else(|| env_value(spec.env_keys));
            let api_key = cert_config.cloudflare_api_key();
            let api_email = cert_config.cloudflare_api_email();
            if api_token.is_none() && !(api_key.is_some() && api_email.is_some()) {
                anyhow::bail!(
                    "Xboard cert_config cloudflare dns mode requires api_token or api_key + api_email"
                );
            }
            acme::DnsProviderConfig::Cloudflare {
                api_token,
                api_key,
                api_email,
                zone_id: cert_config.dns_zone_id(),
                zone_name: cert_config.dns_zone_name(),
                ttl: cert_config.dns_ttl(),
            }
        }
        "alidns" => {
            let access_key_id = cert_config
                .alidns_access_key_id()
                .or_else(|| {
                    env_value(&[
                        "ALICLOUD_ACCESS_KEY_ID",
                        "ALI_ACCESS_KEY_ID",
                        "ALIYUN_ACCESS_KEY_ID",
                    ])
                })
                .context("Xboard cert_config alidns dns mode requires access_key_id")?;
            let access_key_secret = cert_config
                .alidns_access_key_secret()
                .or_else(|| {
                    env_value(&[
                        "ALICLOUD_ACCESS_KEY_SECRET",
                        "ALI_ACCESS_KEY_SECRET",
                        "ALIYUN_ACCESS_KEY_SECRET",
                    ])
                })
                .context("Xboard cert_config alidns dns mode requires access_key_secret")?;
            acme::DnsProviderConfig::AliDns {
                access_key_id,
                access_key_secret,
                zone_name: cert_config.dns_zone_name(),
                ttl: cert_config.dns_ttl(),
            }
        }
        canonical => {
            // Gather exactly the variables this provider may
            // consume (xbnode registry), from dns_env or the
            // legacy nested env shapes.
            let mut provider_env = std::collections::BTreeMap::new();
            for key in spec.env_keys {
                if let Some(value) = cert_config.dns_env_value(&env, key) {
                    provider_env.insert((*key).to_string(), value);
                }
            }
            acme::DnsProviderConfig::Registry {
                name: canonical.to_string(),
                env: provider_env,
                zone_name: cert_config.dns_zone_name(),
                ttl: cert_config.dns_ttl(),
            }
        }
    };
    acme::validate_dns_provider_config(&config)?;
    Ok(config)
}

fn effective_ech_config(
    remote: &NodeConfigResponse,
) -> anyhow::Result<Option<tls::EchConfigSource>> {
    let ech = &remote.tls_settings.ech;
    // Parsed but not consumed on the server side (client ECH
    // config / DNS query name / config file): warn by name so
    // a config_path-only setup is not misread as missing key.
    for (field, value) in [
        ("ech.config", &ech.config),
        ("ech.query_server_name", &ech.query_server_name),
        ("ech.config_path", &ech.config_path),
    ] {
        if !value.trim().is_empty() {
            tracing::warn!(field, "ignoring unsupported panel ECH field");
        }
    }
    if !ech.is_enabled() {
        return Ok(None);
    }
    if !ech.key_path.trim().is_empty() && !ech.key.trim().is_empty() {
        tracing::warn!("panel ECH sets both key_path and key; key_path wins");
    }
    if !ech.key_path.trim().is_empty() {
        return Ok(Some(tls::EchConfigSource::Files {
            key_path: ech.key_path.trim().into(),
        }));
    }
    if !ech.key.trim().is_empty() {
        return Ok(Some(tls::EchConfigSource::Inline {
            key: ech.key.trim().as_bytes().to_vec(),
        }));
    }
    anyhow::bail!("Xboard ECH is enabled but ech.key / ech.key_path is missing")
}

pub(crate) fn aerion_ech_keys(
    tls: &EffectiveTlsConfig,
    reality: bool,
) -> anyhow::Result<Option<::aerion::TlsEchServerKeys>> {
    if reality {
        ensure!(
            tls.ech.is_none(),
            "ECH cannot be combined with REALITY on Aerion-backed nodes"
        );
        return Ok(None);
    }
    let Some(source) = tls.ech.as_ref() else {
        return Ok(None);
    };
    Ok(Some(match source {
        tls::EchConfigSource::Files { key_path } => {
            tls::ensure_regular_file(key_path, "ECH key")?;
            acme::tighten_key_file_sync(key_path);
            ::aerion::tls_ech::tls_ech_from_path(key_path)
        }
        tls::EchConfigSource::Inline { key } => {
            let inline = String::from_utf8(key.clone())
                .context("Xboard inline ECH key material must be UTF-8")?;
            ::aerion::tls_ech::tls_ech_from_compat_reference(inline.trim())
        }
    }))
}

pub(crate) fn effective_reality_config(
    remote: &NodeConfigResponse,
) -> anyhow::Result<Option<RealityConfig>> {
    if remote.tls_mode() != 2 {
        return Ok(None);
    }

    let settings = remote.effective_reality_settings();
    let (dest_host, dest_port) = parse_reality_dest(&settings.dest)?;
    ensure!(
        dest_port != Some(0),
        "reality_settings.dest port must not be 0"
    );
    let mut server_names = effective_reality_server_names(&settings);
    if server_names.is_empty()
        && let Some(host) = &dest_host
    {
        server_names.push(host.clone());
    }
    ensure!(
        !server_names.is_empty(),
        "Xboard reality_settings.server_name, server_names or dest is required for tls mode 2"
    );
    let private_key = settings.private_key.trim();
    ensure!(
        !private_key.is_empty(),
        "Xboard reality_settings.private_key is required for tls mode 2"
    );

    let short_ids =
        decode_reality_short_ids(&settings).context("decode Xboard reality_settings.short_id")?;
    let min_client_version =
        reality_client_version(settings.min_client_version.as_ref(), "min_client_version")?;
    let max_client_version =
        reality_client_version(settings.max_client_version.as_ref(), "max_client_version")?;
    if let (Some(min), Some(max)) = (min_client_version, max_client_version) {
        ensure!(
            min <= max,
            "reality_settings.min_client_version must not exceed max_client_version"
        );
    }

    Ok(Some(RealityConfig {
        server_name: dest_host.unwrap_or_else(|| server_names[0].clone()),
        server_names,
        // Precedence mirrors xbnode: an explicit port embedded in
        // `dest` wins, then `server_port`, then the node port. The
        // panel already resolves a dest port into `server_port`, so
        // the two agree on panel payloads.
        server_port: {
            let port = dest_port.unwrap_or(if settings.server_port == 0 {
                remote.server_port
            } else {
                settings.server_port
            });
            ensure!(port != 0, "REALITY dest/server_port must not be 0");
            port
        },
        allow_insecure: settings.allow_insecure.unwrap_or(false),
        private_key: decode_reality_key(private_key)
            .context("decode Xboard reality_settings.private_key")?,
        short_ids,
        max_time_diff_secs: reality_max_time_diff_secs(&settings)?,
        min_client_version,
        max_client_version,
    }))
}

fn effective_reality_server_names(settings: &crate::panel::NodeRealitySettings) -> Vec<String> {
    let mut names = Vec::new();
    push_reality_server_name(&mut names, settings.server_name.trim());
    for name in &settings.server_names {
        push_reality_server_name(&mut names, name.trim());
    }
    names
}

fn push_reality_server_name(names: &mut Vec<String>, value: &str) {
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() || value.len() > 253 || names.len() >= 100 {
        return;
    }
    if !names.contains(&value) {
        names.push(value);
    }
}

fn decode_reality_key(encoded: &str) -> anyhow::Result<[u8; 32]> {
    // Never echo the key material into the error/log.
    let trimmed = encoded.trim().trim_end_matches('=');
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .context("invalid base64url REALITY private key")?;
    ensure!(decoded.len() == 32, "REALITY key must decode to 32 bytes");
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

fn decode_reality_short_ids(
    settings: &crate::panel::NodeRealitySettings,
) -> anyhow::Result<Vec<[u8; 8]>> {
    let mut values = settings
        .short_ids
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    if !settings.short_id.trim().is_empty() {
        values.insert(0, settings.short_id.as_str());
    }
    ensure!(!values.is_empty(), "REALITY shortIds must not be empty");

    let mut short_ids = Vec::with_capacity(values.len());
    for value in values {
        let short_id = decode_reality_short_id(value.trim())?;
        if !short_ids.contains(&short_id) {
            short_ids.push(short_id);
        }
    }
    Ok(short_ids)
}

fn decode_reality_short_id(hex: &str) -> anyhow::Result<[u8; 8]> {
    ensure!(
        hex.len() <= 16,
        "REALITY short_id must be at most 16 hex characters"
    );
    ensure!(
        hex.len().is_multiple_of(2),
        "REALITY short_id must contain an even number of hex characters"
    );
    let mut short_id = [0u8; 8];
    let decoded_len = hex.len() / 2;
    hex::decode_to_slice(hex.as_bytes(), &mut short_id[..decoded_len])
        .with_context(|| format!("invalid REALITY short_id {hex}"))?;
    Ok(short_id)
}

/// Split a REALITY `dest` (`host`, `host:port`, `[ipv6]:port`)
/// into host and optional port. An unparseable port is an error,
/// never a silent fallback to 443.
fn parse_reality_dest(dest: &str) -> anyhow::Result<(Option<String>, Option<u16>)> {
    let dest = dest.trim();
    if dest.is_empty() {
        return Ok((None, None));
    }
    ensure!(
        !dest.contains("://"),
        "REALITY dest {dest:?} must be host or host:port, not a URL"
    );
    if let Some(rest) = dest.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .with_context(|| format!("REALITY dest {dest:?} has an unterminated IPv6 literal"))?;
        ensure!(!host.is_empty(), "REALITY dest {dest:?} has an empty host");
        let port = match tail.strip_prefix(':') {
            Some(port) => Some(
                port.trim()
                    .parse::<u16>()
                    .with_context(|| format!("REALITY dest {dest:?} has an invalid port"))?,
            ),
            None if tail.is_empty() => None,
            None => anyhow::bail!("REALITY dest {dest:?} is not host or host:port"),
        };
        return Ok((Some(host.to_string()), port));
    }
    // A bare IPv6 literal has several colons and no port.
    if dest.matches(':').count() > 1 {
        return Ok((Some(dest.to_string()), None));
    }
    match dest.split_once(':') {
        Some((host, port)) => {
            ensure!(
                !host.trim().is_empty(),
                "REALITY dest {dest:?} has an empty host"
            );
            let port = port
                .trim()
                .parse::<u16>()
                .with_context(|| format!("REALITY dest {dest:?} has an invalid port"))?;
            Ok((Some(host.trim().to_string()), Some(port)))
        }
        None => Ok((Some(dest.to_string()), None)),
    }
}

/// Resolve the REALITY client clock-skew limit to seconds from
/// whichever spelling the panel sent. `max_time_diff` /
/// `maxTimeDiff` are milliseconds (Xray JSON semantics, rounded up
/// to the wire's one-second granularity); `max_time_difference` is
/// a sing-box duration string or whole seconds;
/// `max_time_diff_secs` is whole seconds. When several spellings
/// are present they must agree — picking one silently would hide a
/// panel misconfiguration.
fn reality_max_time_diff_secs(settings: &crate::panel::NodeRealitySettings) -> anyhow::Result<u64> {
    let mut resolved: Option<u64> = None;
    let mut consider = |field: &str, secs: u64| -> anyhow::Result<()> {
        if let Some(previous) = resolved {
            ensure!(
                previous == secs,
                "reality_settings {field} disagrees with another max-time-diff field ({secs}s vs {previous}s)"
            );
        }
        resolved = Some(secs);
        Ok(())
    };
    if let Some(value) = configured_json(&settings.max_time_diff) {
        let ms = json_non_negative_int(value, "max_time_diff")?;
        consider("max_time_diff", ms.div_ceil(1000))?;
    }
    if let Some(value) = configured_json(&settings.max_time_diff_secs) {
        let secs = json_non_negative_int(value, "max_time_diff_secs")?;
        consider("max_time_diff_secs", secs)?;
    }
    if let Some(value) = configured_json(&settings.max_time_difference) {
        let secs = parse_duration_secs(value, "max_time_difference")?;
        consider("max_time_difference", secs)?;
    }
    Ok(resolved.unwrap_or(0))
}

fn configured_json(value: &Option<serde_json::Value>) -> Option<&serde_json::Value> {
    value.as_ref().filter(|value| match value {
        serde_json::Value::Null => false,
        serde_json::Value::String(text) => !text.trim().is_empty(),
        _ => true,
    })
}

fn json_non_negative_int(value: &serde_json::Value, field: &str) -> anyhow::Result<u64> {
    match value {
        serde_json::Value::Number(number) => number
            .as_u64()
            .with_context(|| format!("reality_settings.{field} must be a non-negative integer")),
        serde_json::Value::String(text) => text
            .trim()
            .parse::<u64>()
            .with_context(|| format!("reality_settings.{field} must be a non-negative integer")),
        _ => anyhow::bail!("reality_settings.{field} must be a non-negative integer"),
    }
}

/// sing-box duration: whole seconds as a number/bare integer, or a
/// Go-style compound duration (`"60s"`, `"1m30s"`, `"500ms"`).
/// Sub-second totals round up (one-second wire granularity).
fn parse_duration_secs(value: &serde_json::Value, field: &str) -> anyhow::Result<u64> {
    let invalid = || {
        anyhow::anyhow!(
            "reality_settings.{field} must be whole seconds or a duration like \"60s\" / \"1m30s\""
        )
    };
    match value {
        serde_json::Value::Number(_) => json_non_negative_int(value, field),
        serde_json::Value::String(text) => {
            let text = text.trim();
            if let Ok(seconds) = text.parse::<u64>() {
                return Ok(seconds);
            }
            let mut rest = text;
            let mut total_nanos: u128 = 0;
            while !rest.is_empty() {
                let digit_len = rest
                    .bytes()
                    .take_while(|byte| byte.is_ascii_digit() || *byte == b'.')
                    .count();
                ensure!(digit_len > 0, "{}", invalid());
                let (amount, tail) = rest.split_at(digit_len);
                let (unit_nanos, tail): (u128, &str) = if let Some(tail) = tail.strip_prefix("ns") {
                    (1, tail)
                } else if let Some(tail) = tail.strip_prefix("us").or(tail.strip_prefix("µs")) {
                    (1_000, tail)
                } else if let Some(tail) = tail.strip_prefix("ms") {
                    (1_000_000, tail)
                } else if let Some(tail) = tail.strip_prefix('s') {
                    (1_000_000_000, tail)
                } else if let Some(tail) = tail.strip_prefix('m') {
                    (60_000_000_000, tail)
                } else if let Some(tail) = tail.strip_prefix('h') {
                    (3_600_000_000_000, tail)
                } else {
                    return Err(invalid());
                };
                let amount: f64 = amount.parse().map_err(|_| invalid())?;
                ensure!(amount.is_finite() && amount >= 0.0, "{}", invalid());
                total_nanos = total_nanos
                    .checked_add((amount * unit_nanos as f64) as u128)
                    .ok_or_else(invalid)?;
                rest = tail;
            }
            u64::try_from(total_nanos.div_ceil(1_000_000_000))
                .with_context(|| format!("reality_settings.{field} overflows"))
        }
        _ => Err(invalid()),
    }
}

fn reality_client_version(
    value: Option<&serde_json::Value>,
    field: &str,
) -> anyhow::Result<Option<[u8; 4]>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let text = match value {
        serde_json::Value::Null => return Ok(None),
        serde_json::Value::String(text) => text.trim(),
        _ => anyhow::bail!("reality_settings.{field} must be an \"x.y.z\" string"),
    };
    if text.is_empty() {
        return Ok(None);
    }
    ::aerion::parse_reality_client_version(text)
        .with_context(|| format!("reality_settings.{field}"))
}

#[cfg(test)]
mod tests;
