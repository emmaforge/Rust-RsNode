use anyhow::{Context, anyhow, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use boring::nid::Nid;
use boring::x509::X509;
use futures_util::future::select_ok;
use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer;
use p256::elliptic_curve::rand_core::OsRng;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use reqwest::Client;
use reqwest::header::{CONTENT_TYPE, LOCATION, RETRY_AFTER};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tracing::warn;
mod dns;
mod dns_provider;
pub(crate) mod dns_providers;
use dns::lookup_txt_records;
use dns_provider::{DnsProvider, DnsRecordHandle};
#[cfg(test)]
use dns_provider::{relative_record_name, zone_candidates_from_name};
const ACME_CONTENT_TYPE: &str = "application/jose+json";
const ACME_JWS_ALGORITHM: &str = "ES256";
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
const MAX_POLL_ATTEMPTS: usize = 90;
const HTTP_BUFFER_SIZE: usize = 8192;
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Concurrent HTTP-01 connections served at once. The challenge
/// listener is typically internet-facing on port 80 while an
/// order is pending, and each connection holds a task plus an
/// 8 KiB buffer for up to `HTTP_REQUEST_TIMEOUT` — without a cap
/// a slow-loris flood spawns unbounded tasks. Legitimate
/// validation is a handful of parallel fetches (multi-perspective
/// validation included), so 64 is generous; excess connections
/// are dropped immediately rather than queued, since a queued
/// validator would just time out behind the flood.
const HTTP01_MAX_CONCURRENT: usize = 64;
/// Body caps for ACME JSON responses. Directory/order/
/// authorization documents are a few KiB in practice (an order
/// with many identifiers is the largest); without a cap a
/// compromised or broken ACME endpoint could make reqwest
/// allocate an unbounded body inside the request timeout
/// before JSON decoding even starts. Certificate download
/// (1 MiB) and error bodies (64 KiB) are capped at their call
/// sites; DNS-provider responses are capped in dns_provider(s).
const MAX_ACME_DIRECTORY_BYTES: usize = 256 * 1024;
const MAX_ACME_ORDER_BYTES: usize = 1024 * 1024;
const MAX_ACME_AUTHORIZATION_BYTES: usize = 256 * 1024;
const DNS_PROPAGATION_RESOLVERS: &[&str] = &[
    "1.1.1.1:53",
    "[2606:4700:4700::1111]:53",
    "8.8.8.8:53",
    "[2001:4860:4860::8888]:53",
];
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeConfig {
    pub directory_url: String,
    pub email: String,
    pub domains: Vec<String>,
    pub renew_before_days: u64,
    pub account_key_path: PathBuf,
    pub challenge: AcmeChallengeConfig,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeChallengeConfig {
    Http01 { listen: String },
    Dns01(Dns01Config),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns01Config {
    pub provider: DnsProviderConfig,
    pub propagation_timeout_secs: u64,
    pub propagation_interval_secs: u64,
}
#[derive(Clone, PartialEq, Eq)]
pub enum DnsProviderConfig {
    Cloudflare {
        api_token: Option<String>,
        api_key: Option<String>,
        api_email: Option<String>,
        zone_id: Option<String>,
        zone_name: Option<String>,
        ttl: Option<u64>,
    },
    AliDns {
        access_key_id: String,
        access_key_secret: String,
        zone_name: Option<String>,
        ttl: Option<u64>,
    },
    /// Any other xbnode-registry provider, built from the panel
    /// `dns_env` map (see `dns_providers::PROVIDERS`).
    Registry {
        name: String,
        env: BTreeMap<String, String>,
        zone_name: Option<String>,
        ttl: Option<u64>,
    },
}

/// Credentials must never reach logs via `{:?}` of the config.
impl std::fmt::Debug for DnsProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cloudflare { zone_name, ttl, .. } => f
                .debug_struct("Cloudflare")
                .field("credentials", &"<redacted>")
                .field("zone_name", zone_name)
                .field("ttl", ttl)
                .finish(),
            Self::AliDns { zone_name, ttl, .. } => f
                .debug_struct("AliDns")
                .field("credentials", &"<redacted>")
                .field("zone_name", zone_name)
                .field("ttl", ttl)
                .finish(),
            Self::Registry {
                name,
                env,
                zone_name,
                ttl,
            } => f
                .debug_struct("Registry")
                .field("name", name)
                .field("env_keys", &env.keys().collect::<Vec<_>>())
                .field("zone_name", zone_name)
                .field("ttl", ttl)
                .finish(),
        }
    }
}

/// Fail fast at config-apply time when a registry provider's
/// `dns_env` is incomplete, instead of at first ACME issuance.
pub(crate) fn validate_dns_provider_config(config: &DnsProviderConfig) -> anyhow::Result<()> {
    if let DnsProviderConfig::Registry {
        name,
        env,
        zone_name,
        ttl,
    } = config
    {
        let spec = dns_providers::lookup_provider(name).with_context(|| {
            format!(
                "unsupported dns_provider: {name:?} (supported: {})",
                dns_providers::canonical_names().join(", ")
            )
        })?;
        dns_providers::RegistryProvider::build(
            Client::new(),
            spec.canonical,
            &dns_providers::ProviderEnv(env.clone()),
            zone_name.clone(),
            *ttl,
        )?;
    }
    Ok(())
}

/// ACME directory URLs must be https (the directory controls every
/// subsequent endpoint; plaintext would let a network attacker
/// redirect account/order traffic). Plain http is accepted only
/// for loopback test CAs (e.g. Pebble).
pub(crate) fn validate_directory_url(directory_url: &str) -> anyhow::Result<()> {
    let url = reqwest::Url::parse(directory_url.trim()).map_err(|error| {
        anyhow!(
            "invalid ACME directory_url {}: {error}",
            crate::panel::redact_url_for_log(directory_url.trim())
        )
    })?;
    validate_acme_endpoint_url(&url, "directory_url")
}

fn validate_acme_endpoint_url(url: &reqwest::Url, what: &str) -> anyhow::Result<()> {
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "ACME {what} must not contain credentials"
    );
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(url.host_str()) => Ok(()),
        "http" => bail!(
            "ACME {what} must use https:// (got http://{}); plaintext ACME              endpoints are only accepted on loopback for local testing",
            url.host_str().unwrap_or_default()
        ),
        other => bail!("ACME {what} scheme {other:?} is not supported; use https://"),
    }
}

fn is_loopback_host(host: Option<&str>) -> bool {
    match host {
        Some("localhost") => true,
        Some(host) => host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}
/// Certificate state directory for this instance process
/// (`<config-stem>.certs/` next to the instance config, mirroring
/// the geo-data dir). Set once by management before the runtime
/// starts; ACME outputs and persisted self-signed material live
/// under it, and panel-supplied ACME paths are confined to it.
static CERT_STATE_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub(crate) fn set_cert_state_dir(dir: PathBuf) {
    let _ = CERT_STATE_DIR.set(dir);
}

pub(crate) fn cert_state_dir() -> PathBuf {
    CERT_STATE_DIR.get().cloned().unwrap_or_else(|| {
        // Tests must not write private keys into the source tree.
        #[cfg(test)]
        {
            std::env::temp_dir().join(format!("rsnode-test-certs-{}", std::process::id()))
        }
        #[cfg(not(test))]
        {
            PathBuf::from("certs")
        }
    })
}

pub(crate) fn default_cert_dir(config_path: &Path) -> PathBuf {
    let parent = config_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = config_path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("rsnode");
    parent.join(format!("{stem}.certs"))
}

/// Process-wide issuance locks keyed by file path. The asset
/// refresh tick (60s per node), config apply and multiple nodes
/// sharing one certificate could all enter `ensure_certificate`
/// concurrently: duplicate orders burn CA rate limits, and
/// `load_or_create_account_key`'s check-then-write race could
/// leave the account registered under a key that was then
/// overwritten. Issuance for one cert/account pair is therefore
/// serialized; unrelated certificates still issue in parallel.
/// Weak refs keep the map from pinning every path ever seen.
/// Canonical lock key for a cert/key path: relative, `./`,
/// `../` and absolute spellings of one file must share a lock
/// (legacy relative paths and cert-state absolute paths can
/// point at the same file). Existing files canonicalize
/// directly; for not-yet-created files the parent directory is
/// canonicalized when possible and `.`/`..` are resolved
/// lexically against the current directory.
fn normalize_lock_path(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    if let (Some(parent), Some(file_name)) = (absolute.parent(), absolute.file_name())
        && let Ok(parent) = std::fs::canonicalize(parent)
    {
        return parent.join(file_name);
    }
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn issuance_lock(path: &Path) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let key = normalize_lock_path(path);
    let mut locks = LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
        return lock;
    }
    // Opportunistically drop dead entries so the map stays
    // proportional to in-flight issuances.
    locks.retain(|_, weak| weak.strong_count() > 0);
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key, Arc::downgrade(&lock));
    lock
}

pub async fn ensure_certificate(
    config: &AcmeConfig,
    cert_path: &Path,
    key_path: &Path,
) -> anyhow::Result<bool> {
    // Lock the certificate, the domain key and the account key
    // (sorted, so issuances sharing any of them cannot
    // deadlock). The domain key is included because
    // `load_or_generate_domain_key` is check-then-write too: two
    // nodes sharing a domain key under different cert/account
    // paths could otherwise race it. The renewal check runs
    // inside the lock: a waiter whose peer just renewed sees
    // the fresh certificate and returns without placing a
    // second order.
    // Sort by normalized key so two issuances sharing files
    // under different spellings take locks in the same order.
    let mut lock_paths = vec![
        normalize_lock_path(cert_path),
        normalize_lock_path(key_path),
        normalize_lock_path(&config.account_key_path),
    ];
    lock_paths.sort();
    lock_paths.dedup();
    let locks: Vec<_> = lock_paths.iter().map(|path| issuance_lock(path)).collect();
    let mut _guards = Vec::with_capacity(locks.len());
    for lock in &locks {
        _guards.push(lock.lock().await);
    }
    validate_directory_url(&config.directory_url)?;
    if let AcmeChallengeConfig::Http01 { listen } = &config.challenge {
        validate_challenge_listen(listen)?;
    }
    let domains = normalize_domains(&config.domains);
    ensure!(
        !domains.is_empty(),
        "ACME domains must not be empty when ACME mode is used"
    );
    validate_acme_domains(&domains)?;
    if !needs_renewal(cert_path, key_path, &domains, config.renew_before_days).await? {
        return Ok(false);
    }
    // Total issuance deadline (M-11): DNS propagation + polls
    // + provider pagination each had local caps but summed to
    // hours holding the issuance locks.
    let issuance = tokio::time::timeout(
        Duration::from_secs(30 * 60),
        issue_certificate(config, &domains, cert_path, key_path),
    )
    .await
    .map_err(|_| anyhow::anyhow!("ACME issuance exceeded total deadline of 30 minutes"))
    .and_then(|result| result);
    match issuance {
        Ok(()) => Ok(true),
        Err(error) => {
            if !needs_renewal(cert_path, key_path, &domains, 0)
                .await
                .unwrap_or(true)
            {
                warn!(
                    %error,
                    cert_path = %cert_path.display(),
                    "ACME certificate renewal failed; continuing with existing unexpired certificate"
                );
                Ok(false)
            } else {
                Err(error)
            }
        }
    }
}
async fn issue_certificate(
    config: &AcmeConfig,
    domains: &[String],
    cert_path: &Path,
    key_path: &Path,
) -> anyhow::Result<()> {
    // Load (or create) both keys and build the CSR before any
    // order exists: a corrupt domain key must fail fast here,
    // not after a full authorization round that burns CA rate
    // limits and DNS record churn on every refresh tick.
    let account_key = load_or_create_account_key(&config.account_key_path).await?;
    let domain_key = load_or_generate_domain_key(key_path).await?;
    let csr_der = build_certificate_signing_request(&domain_key, domains)?;
    let client = Client::builder()
        .user_agent(format!("RsNode/{} ACME", env!("CARGO_PKG_VERSION")))
        // Bound every ACME/DNS-provider request: a hung provider API
        // must fail issuance (keeping the old cert), not stall it.
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        // Never follow redirects: ACME signed POSTs and DNS
        // provider custom auth headers (X-Auth-Key, AccessKey,
        // X-Ovh-*, ...) are not stripped by reqwest on cross-host
        // redirects and would leak to the redirect target.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("build ACME HTTP client")?;
    let directory = fetch_directory(&client, &config.directory_url).await?;
    let acme = AcmeClient::new(client, directory, account_key)?;
    let account = acme.ensure_account(&config.email).await?;
    let mut order = acme.new_order(&account.kid, domains).await?;
    authorize_order(
        &acme,
        &account.kid,
        &config.challenge,
        domains,
        &order.authorizations,
    )
    .await?;
    order = acme
        .finalize_order(&account.kid, &order.url, &order.finalize, &csr_der)
        .await?;
    if order.status != "valid" {
        order = acme.poll_order_valid(&account.kid, &order.url).await?;
    }
    let certificate_url = order
        .certificate
        .context("ACME order became valid without a certificate URL")?;
    let certificate_pem = acme
        .download_certificate(&account.kid, &certificate_url)
        .await?;
    // Validate the downloaded chain before touching disk: a
    // 200 error page / truncated chain / wrong certificate
    // must not destroy a working key+cert pair.
    anyhow::ensure!(
        certificate_matches_domains(certificate_pem.as_bytes(), domains)?,
        "downloaded ACME certificate does not cover the requested domains; keeping existing pair"
    );
    anyhow::ensure!(
        key_matches_certificate(
            certificate_pem.as_bytes(),
            domain_key.serialize_pem().as_bytes()
        )?,
        "downloaded ACME certificate does not match the domain key; keeping existing pair"
    );
    let (not_before, not_after) = first_certificate_validity(certificate_pem.as_bytes())?;
    anyhow::ensure!(
        unix_now() >= not_before && unix_now() < not_after,
        "downloaded ACME certificate is not currently valid; keeping existing pair"
    );
    write_domain_key(key_path, &domain_key).await?;
    write_atomic(cert_path, certificate_pem.as_bytes()).await?;
    Ok(())
}
async fn needs_renewal(
    cert_path: &Path,
    key_path: &Path,
    domains: &[String],
    renew_before_days: u64,
) -> anyhow::Result<bool> {
    if tokio::fs::metadata(cert_path).await.is_err() || tokio::fs::metadata(key_path).await.is_err()
    {
        return Ok(true);
    }
    let cert_pem = crate::file_read::read_capped(cert_path, crate::file_read::MAX_CERT_BYTES)
        .await
        .with_context(|| format!("read certificate {}", cert_path.display()))?;
    // A corrupt certificate is re-issuable (unlike a corrupt
    // key, which stays fail-closed): treat parse failure as
    // "renew" instead of erroring every tick forever.
    match certificate_matches_domains(&cert_pem, domains) {
        Ok(true) => {}
        Ok(false) | Err(_) => return Ok(true),
    }
    // Key/cert pairing: a swapped or mismatched key otherwise
    // passes the expiry check while every TLS handshake fails
    // until the renewal window arrives.
    let key_pem = crate::file_read::read_capped(key_path, crate::file_read::MAX_KEY_BYTES)
        .await
        .with_context(|| format!("read domain key {}", key_path.display()))?;
    match key_matches_certificate(&cert_pem, &key_pem) {
        Ok(true) => {}
        Ok(false) => return Ok(true),
        Err(error) => {
            // Unparseable key material: fail closed with the
            // root cause, do not burn orders against it.
            return Err(error).with_context(|| {
                format!(
                    "existing ACME domain key {} is corrupt or unparseable; refusing to overwrite it (move it aside manually to generate a fresh domain key)",
                    key_path.display()
                )
            });
        }
    }
    let (not_before, not_after) = match first_certificate_validity(&cert_pem) {
        Ok(validity) => validity,
        Err(_) => return Ok(true),
    };
    if unix_now() < not_before {
        return Ok(true);
    }
    let renew_after = not_after.saturating_sub(renew_before_days.saturating_mul(24 * 60 * 60));
    Ok(unix_now() >= renew_after)
}
/// Reuse check for a persisted self-signed pair (xbnode
/// semantics, strengthened): the key must match the certificate,
/// the certificate must cover every configured name (SAN DNS, SAN
/// IP, or legacy CN) and must not be expired.
pub(crate) fn validate_persisted_self_signed(
    cert_pem: &[u8],
    key_pem: &[u8],
    names: &[String],
) -> anyhow::Result<bool> {
    let certificate = X509::stack_from_pem(cert_pem)
        .context("parse persisted certificate PEM")?
        .into_iter()
        .next()
        .context("persisted certificate PEM did not include any certificates")?;
    // Key pair must match, or TLS handshakes fail at runtime.
    if !key_matches_certificate(cert_pem, key_pem)? {
        return Ok(false);
    }
    let (not_before, not_after) = first_certificate_validity(cert_pem)?;
    if unix_now() < not_before || unix_now() >= not_after {
        return Ok(false);
    }
    let mut dns_names: HashSet<String> = HashSet::new();
    let mut ip_names: HashSet<IpAddr> = HashSet::new();
    if let Some(subject_alt_names) = certificate.subject_alt_names() {
        for name in subject_alt_names {
            if let Some(dns_name) = name.dnsname() {
                dns_names.insert(dns_name.trim().trim_end_matches('.').to_ascii_lowercase());
            }
            if let Some(bytes) = name.ipaddress() {
                match bytes.len() {
                    4 => {
                        ip_names.insert(IpAddr::from(<[u8; 4]>::try_from(bytes).unwrap()));
                    }
                    16 => {
                        ip_names.insert(IpAddr::from(<[u8; 16]>::try_from(bytes).unwrap()));
                    }
                    _ => {}
                }
            }
        }
    }
    if dns_names.is_empty() && ip_names.is_empty() {
        for entry in certificate.subject_name().entries_by_nid(Nid::COMMONNAME) {
            if let Ok(common_name) = entry.data().as_utf8() {
                dns_names.insert(
                    common_name
                        .to_string()
                        .trim()
                        .trim_end_matches('.')
                        .to_ascii_lowercase(),
                );
            }
        }
    }
    Ok(names.iter().all(|name| {
        let name = name.trim().trim_end_matches('.');
        if let Ok(ip) = name.parse::<IpAddr>() {
            ip_names.contains(&ip)
        } else {
            dns_name_covered(&dns_names, &name.to_ascii_lowercase())
        }
    }))
}

/// Whether the private key's public part equals the first
/// certificate's public key.
fn key_matches_certificate(cert_pem: &[u8], key_pem: &[u8]) -> anyhow::Result<bool> {
    let certificate = X509::stack_from_pem(cert_pem)
        .context("parse certificate PEM")?
        .into_iter()
        .next()
        .context("certificate PEM did not include any certificates")?;
    let cert_public = certificate
        .public_key()
        .context("read certificate public key")?
        .public_key_to_der()
        .context("encode certificate public key")?;
    let private =
        boring::pkey::PKey::private_key_from_pem(key_pem).context("parse private key PEM")?;
    let key_public = private
        .public_key_to_der()
        .context("encode private key public part")?;
    Ok(cert_public == key_public)
}

/// Whether SAN set `actual` covers requested `name`: exact, or
/// a wildcard SAN `*.example.com` covering exactly one label
/// (`www.example.com`, not the apex, not `a.b.example.com`).
/// A requested wildcard is covered only by the identical
/// wildcard SAN.
fn dns_name_covered(actual: &HashSet<String>, name: &str) -> bool {
    if actual.contains(name) {
        return true;
    }
    if name.starts_with("*.") {
        return false;
    }
    match name.split_once('.') {
        Some((label, parent)) if !label.is_empty() && !parent.is_empty() => {
            actual.contains(&format!("*.{parent}"))
        }
        _ => false,
    }
}

fn certificate_matches_domains(cert_pem: &[u8], domains: &[String]) -> anyhow::Result<bool> {
    let certificate = X509::stack_from_pem(cert_pem)
        .context("parse certificate PEM")?
        .into_iter()
        .next()
        .context("certificate PEM did not include any certificates")?;
    let mut actual = HashSet::new();
    if let Some(subject_alt_names) = certificate.subject_alt_names() {
        for name in subject_alt_names {
            if let Some(dns_name) = name.dnsname() {
                actual.insert(dns_name.trim().trim_end_matches('.').to_ascii_lowercase());
            }
        }
    }
    if actual.is_empty() {
        for entry in certificate.subject_name().entries_by_nid(Nid::COMMONNAME) {
            if let Ok(common_name) = entry.data().as_utf8() {
                actual.insert(
                    common_name
                        .to_string()
                        .trim()
                        .trim_end_matches('.')
                        .to_ascii_lowercase(),
                );
            }
        }
    }
    Ok(domains.iter().all(|domain| {
        dns_name_covered(
            &actual,
            &domain.trim().trim_end_matches('.').to_ascii_lowercase(),
        )
    }))
}
/// Read and decode an ACME JSON response under a hard byte cap
/// (Content-Length pre-check plus streaming enforcement via
/// `panel::read_body_capped`). Deliberately not
/// `panel::read_json_capped`: that runs panel alias
/// deduplication, which must not rewrite ACME documents.
async fn read_acme_json_capped<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    limit: usize,
    what: &str,
) -> anyhow::Result<T> {
    let body = crate::panel::read_body_capped(response, limit)
        .await
        .with_context(|| format!("read ACME {what}"))?;
    serde_json::from_slice(&body).with_context(|| format!("decode ACME {what}"))
}

async fn fetch_directory(client: &Client, directory_url: &str) -> anyhow::Result<AcmeDirectory> {
    validate_directory_url(directory_url)?;
    let response = client
        .get(directory_url)
        .send()
        .await
        .map_err(|error| {
            anyhow!(
                "request ACME directory {}: {}",
                crate::panel::redact_url_for_log(directory_url),
                error.without_url()
            )
        })?
        .error_for_status()
        .context("ACME directory request failed")?;
    let directory: AcmeDirectory =
        read_acme_json_capped(response, MAX_ACME_DIRECTORY_BYTES, "directory").await?;
    // A compromised or spoofed directory must not downgrade the
    // account/order endpoints to plaintext.
    for (what, endpoint) in [
        ("newNonce URL", &directory.new_nonce),
        ("newAccount URL", &directory.new_account),
        ("newOrder URL", &directory.new_order),
    ] {
        let url = reqwest::Url::parse(endpoint).map_err(|error| {
            anyhow!(
                "invalid ACME {what} {}: {error}",
                crate::panel::redact_url_for_log(endpoint)
            )
        })?;
        validate_acme_endpoint_url(&url, what)?;
    }
    Ok(directory)
}

/// Validate an HTTP-01 challenge listen address: `host:port`,
/// `:port`, `[ipv6]:port` or a bare port number.
pub(crate) fn validate_challenge_listen(listen: &str) -> anyhow::Result<SocketAddr> {
    let listen = listen.trim();
    ensure!(
        !listen.is_empty(),
        "ACME challenge_listen must not be empty"
    );
    let addr: SocketAddr = if let Ok(port) = listen.parse::<u16>() {
        SocketAddr::from(([0, 0, 0, 0], port))
    } else if let Some(port) = listen.strip_prefix(':') {
        let port: u16 = port
            .parse()
            .with_context(|| format!("invalid ACME challenge_listen {listen:?}"))?;
        SocketAddr::from(([0, 0, 0, 0], port))
    } else if let Some(port) = listen.strip_prefix("localhost:") {
        let port: u16 = port
            .parse()
            .with_context(|| format!("invalid ACME challenge_listen {listen:?}"))?;
        SocketAddr::from(([127, 0, 0, 1], port))
    } else {
        listen
            .parse()
            .with_context(|| format!("invalid ACME challenge_listen {listen:?}"))?
    };
    ensure!(addr.port() != 0, "ACME challenge_listen port must not be 0");
    Ok(addr)
}
async fn authorize_order(
    acme: &AcmeClient,
    kid: &str,
    challenge: &AcmeChallengeConfig,
    domains: &[String],
    authorization_urls: &[String],
) -> anyhow::Result<()> {
    ensure!(
        authorization_urls.len() <= domains.len().max(1),
        "ACME order returned {} authorizations for {} domains",
        authorization_urls.len(),
        domains.len()
    );
    let mut authorizations = Vec::with_capacity(authorization_urls.len());
    for authorization_url in authorization_urls {
        let authorization = acme.fetch_authorization(kid, authorization_url).await?;
        // Never answer a challenge for an identifier we did not
        // order: a compromised/spoofed CA response could
        // otherwise make us publish DNS TXT / HTTP tokens for a
        // foreign domain (validating it for someone else).
        validate_authorization_identifier(domains, &authorization)?;
        authorizations.push((authorization_url.clone(), authorization));
    }
    match challenge {
        AcmeChallengeConfig::Http01 { listen } => {
            authorize_http01(acme, kid, listen, &authorizations).await
        }
        AcmeChallengeConfig::Dns01(config) => {
            authorize_dns01(acme, kid, config, &authorizations).await
        }
    }
}
fn normalize_dns_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The authorization's identifier must be one of the ordered
/// domains. Wildcard orders (`*.example.com`) are authorized
/// as identifier `example.com` with `wildcard: true` (or the
/// literal `*.example.com`); an apex order never matches a
/// wildcard authorization.
fn validate_authorization_identifier(
    domains: &[String],
    authorization: &AuthorizationBody,
) -> anyhow::Result<()> {
    ensure!(
        authorization.identifier.kind.is_empty()
            || authorization.identifier.kind.eq_ignore_ascii_case("dns"),
        "ACME authorization identifier type {:?} is not dns; refusing to answer its challenge",
        authorization.identifier.kind
    );
    let identifier = normalize_dns_name(&authorization.identifier.value);
    let matched = domains.iter().any(|domain| {
        let domain = normalize_dns_name(domain);
        if authorization.wildcard {
            domain == format!("*.{identifier}") || domain == identifier && domain.starts_with("*.")
        } else {
            domain == identifier
        }
    });
    ensure!(
        matched,
        "ACME authorization is for {identifier}, which was not in the order; refusing to answer its challenge"
    );
    Ok(())
}

fn ensure_authorization_pending(authorization: &AuthorizationBody) -> anyhow::Result<()> {
    ensure!(
        matches!(authorization.status.as_str(), "pending" | "processing"),
        "ACME authorization for {} is {} and cannot be challenged",
        authorization.identifier.value,
        authorization.status
    );
    Ok(())
}

async fn authorize_http01(
    acme: &AcmeClient,
    kid: &str,
    listen: &str,
    authorizations: &[(String, AuthorizationBody)],
) -> anyhow::Result<()> {
    let mut responses = HashMap::new();
    let mut pending = Vec::new();
    for (authorization_url, authorization) in authorizations {
        if authorization.status == "valid" {
            continue;
        }
        ensure_authorization_pending(authorization)?;
        let challenge = authorization
            .challenges
            .iter()
            .find(|challenge| challenge.kind == "http-01")
            .cloned()
            .with_context(|| {
                format!(
                    "ACME authorization for {} did not expose an http-01 challenge",
                    authorization.identifier.value
                )
            })?;
        responses.insert(
            challenge.token.clone(),
            build_key_authorization(&challenge.token, acme.jwk_thumbprint()),
        );
        pending.push(Http01PendingChallenge {
            authorization_url: authorization_url.clone(),
            challenge_url: challenge.url,
            challenge_status: challenge.status,
        });
    }
    if pending.is_empty() {
        return Ok(());
    }
    let server = Http01ChallengeServer::start(listen, responses).await?;
    let challenge_result = async {
        for pending_challenge in &pending {
            if pending_challenge.challenge_status != "valid" {
                acme.trigger_challenge(kid, &pending_challenge.challenge_url)
                    .await?;
            }
        }
        for pending_challenge in &pending {
            acme.poll_authorization_valid(kid, &pending_challenge.authorization_url)
                .await?;
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    server.stop();
    challenge_result
}
async fn authorize_dns01(
    acme: &AcmeClient,
    kid: &str,
    config: &Dns01Config,
    authorizations: &[(String, AuthorizationBody)],
) -> anyhow::Result<()> {
    let provider = DnsProvider::new(acme.client.clone(), config.provider.clone())?;
    let mut pending = Vec::new();
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    for (authorization_url, authorization) in authorizations {
        if authorization.status == "valid" {
            continue;
        }
        ensure_authorization_pending(authorization)?;
        let challenge = authorization
            .challenges
            .iter()
            .find(|challenge| challenge.kind == "dns-01")
            .cloned()
            .with_context(|| {
                format!(
                    "ACME authorization for {} did not expose a dns-01 challenge",
                    authorization.identifier.value
                )
            })?;
        let record = DnsChallengeRecord {
            fqdn: build_dns01_record_name(&authorization.identifier.value),
            value: build_dns01_txt_value(&challenge.token, acme.jwk_thumbprint()),
        };
        if seen.insert((record.fqdn.to_ascii_lowercase(), record.value.clone())) {
            records.push(record.clone());
        }
        pending.push(Dns01PendingChallenge {
            authorization_url: authorization_url.clone(),
            challenge_url: challenge.url,
            challenge_status: challenge.status,
        });
    }
    if pending.is_empty() {
        return Ok(());
    }
    let mut handles = Vec::with_capacity(records.len());
    for record in &records {
        match provider.create_txt_record(record).await {
            Ok(handle) => handles.push(handle),
            Err(error) => {
                // Do not leak already-created challenge records.
                if let Err(cleanup_error) = cleanup_dns_records(&provider, handles).await {
                    warn!(%cleanup_error, "cleanup ACME dns-01 records failed");
                }
                return Err(error);
            }
        }
    }
    let challenge_result = async {
        wait_for_dns_propagation(
            &records,
            config.propagation_timeout_secs,
            config.propagation_interval_secs,
        )
        .await?;
        for pending_challenge in &pending {
            if pending_challenge.challenge_status != "valid" {
                acme.trigger_challenge(kid, &pending_challenge.challenge_url)
                    .await?;
            }
        }
        for pending_challenge in &pending {
            acme.poll_authorization_valid(kid, &pending_challenge.authorization_url)
                .await?;
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let cleanup_result = cleanup_dns_records(&provider, handles).await;
    match challenge_result {
        // Cleanup failure must not veto a successful
        // authorization: the leftover TXT is harmless, while
        // failing the order burns a fresh one next tick.
        Ok(()) => {
            if let Err(cleanup_error) = cleanup_result {
                warn!(%cleanup_error, "cleanup ACME dns-01 records failed after successful authorization");
            }
            Ok(())
        }
        Err(error) => {
            if let Err(cleanup_error) = cleanup_result {
                warn!(%cleanup_error, "cleanup ACME dns-01 records failed");
            }
            Err(error)
        }
    }
}

/// Delete every record best-effort: one failure must not leak
/// the remaining records. Errors are aggregated.
async fn cleanup_dns_records(
    provider: &DnsProvider,
    handles: Vec<DnsRecordHandle>,
) -> anyhow::Result<()> {
    let mut failures = Vec::new();
    for handle in handles {
        if let Err(error) = provider.delete_record(handle).await {
            failures.push(format!("{error:#}"));
        }
    }
    ensure!(
        failures.is_empty(),
        "failed to delete {} ACME dns-01 record(s): {}",
        failures.len(),
        failures.join("; ")
    );
    Ok(())
}
async fn wait_for_dns_propagation(
    records: &[DnsChallengeRecord],
    timeout_secs: u64,
    interval_secs: u64,
) -> anyhow::Result<()> {
    // Caps: panel-supplied values must not hold the per-cert
    // issuance lock (and every cert sharing the account key)
    // for unbounded time, and one sleep must not overshoot the
    // timeout by up to a whole interval.
    let timeout = Duration::from_secs(timeout_secs.clamp(1, 3600));
    let interval = Duration::from_secs(interval_secs.clamp(1, 60));
    let started_at = tokio::time::Instant::now();
    loop {
        let mut missing = Vec::new();
        for record in records {
            if !txt_record_visible(record).await {
                missing.push(format!("{}={}", record.fqdn, record.value));
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let elapsed = started_at.elapsed();
        if elapsed >= timeout {
            bail!(
                "timed out waiting for DNS propagation for {}",
                missing.join(", ")
            );
        }
        tokio::time::sleep(interval.min(timeout - elapsed)).await;
    }
}
async fn txt_record_visible(record: &DnsChallengeRecord) -> bool {
    let resolvers = propagation_resolvers().await;
    if resolvers.is_empty() {
        return false;
    }
    let checks = resolvers.into_iter().map(|resolver| {
        Box::pin(async move {
            match lookup_txt_records(&record.fqdn, &resolver).await {
                Ok(values) if values.iter().any(|value| value == &record.value) => Ok(()),
                _ => Err(()),
            }
        })
    });
    select_ok(checks).await.is_ok()
}
async fn propagation_resolvers() -> Vec<String> {
    let mut resolvers = Vec::with_capacity(DNS_PROPAGATION_RESOLVERS.len() + 4);
    let mut seen = HashSet::new();
    for &resolver in DNS_PROPAGATION_RESOLVERS {
        if seen.insert(resolver.to_string()) {
            resolvers.push(resolver.to_string());
        }
    }
    if let Ok(contents) = tokio::fs::read_to_string("/etc/resolv.conf").await {
        for spec in parse_resolv_conf_nameservers(&contents) {
            if seen.insert(spec.clone()) {
                resolvers.push(spec);
            }
        }
    }
    resolvers
}
fn parse_resolv_conf_nameservers(contents: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if !matches!(parts.next(), Some("nameserver")) {
            continue;
        }
        let Some(raw_ip) = parts.next() else {
            continue;
        };
        if raw_ip.contains('%') {
            continue;
        }
        let Ok(ip) = raw_ip.parse::<IpAddr>() else {
            continue;
        };
        if let IpAddr::V6(v6) = ip
            && v6.is_unicast_link_local()
        {
            continue;
        }
        out.push(SocketAddr::new(ip, 53).to_string());
    }
    out
}
struct AcmeClient {
    client: Client,
    directory: AcmeDirectory,
    account_key: SigningKey,
    jwk_header: Value,
    jwk_thumbprint: String,
}
#[derive(Debug, Deserialize, Clone)]
struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}
#[derive(Debug, Deserialize)]
struct OrderBody {
    status: String,
    authorizations: Vec<String>,
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
}
#[derive(Debug)]
struct OrderState {
    url: String,
    status: String,
    authorizations: Vec<String>,
    finalize: String,
    certificate: Option<String>,
}
#[derive(Debug, Deserialize, Clone)]
struct AuthorizationBody {
    status: String,
    identifier: AuthorizationIdentifier,
    #[serde(default)]
    wildcard: bool,
    challenges: Vec<AuthorizationChallenge>,
}
#[derive(Debug, Deserialize, Clone)]
struct AuthorizationIdentifier {
    #[serde(rename = "type", default)]
    kind: String,
    value: String,
}
#[derive(Deserialize, Clone)]
struct AuthorizationChallenge {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    token: String,
    #[serde(default)]
    status: String,
}
impl std::fmt::Debug for AuthorizationChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("AuthorizationChallenge")
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct AccountHandle {
    kid: String,
}
impl AcmeClient {
    fn new(
        client: Client,
        directory: AcmeDirectory,
        account_key: SigningKey,
    ) -> anyhow::Result<Self> {
        let jwk_header = build_jwk(&account_key);
        let jwk_thumbprint = jwk_thumbprint(&account_key)?;
        Ok(Self {
            client,
            directory,
            account_key,
            jwk_header,
            jwk_thumbprint,
        })
    }
    fn jwk_thumbprint(&self) -> &str {
        &self.jwk_thumbprint
    }
    async fn ensure_account(&self, email: &str) -> anyhow::Result<AccountHandle> {
        let email = email.trim();
        let payload = if email.is_empty() {
            json!({                "termsOfServiceAgreed": true,            })
        } else {
            json!({                "termsOfServiceAgreed": true,                "contact": [format!("mailto:{email}")],            })
        };
        let response = self
            .signed_request(&self.directory.new_account, None, Some(&payload))
            .await?;
        let location = header_value(response.headers(), LOCATION)
            .context("ACME account response did not include Location header")?;
        Ok(AccountHandle { kid: location })
    }
    async fn new_order(&self, kid: &str, domains: &[String]) -> anyhow::Result<OrderState> {
        let identifiers = domains            .iter()            .map(|domain| {                json!({                    "type": "dns",                    "value": domain,                })            })            .collect::<Vec<_>>();
        let payload = json!({            "identifiers": identifiers,        });
        let response = self
            .signed_request(&self.directory.new_order, Some(kid), Some(&payload))
            .await?;
        let location = header_value(response.headers(), LOCATION)
            .context("ACME order response did not include Location header")?;
        let body: OrderBody =
            read_acme_json_capped(response, MAX_ACME_ORDER_BYTES, "order").await?;
        Ok(OrderState::from_body(location, body))
    }
    async fn fetch_authorization(
        &self,
        kid: &str,
        authorization_url: &str,
    ) -> anyhow::Result<AuthorizationBody> {
        let response = self
            .signed_request(authorization_url, Some(kid), None)
            .await?;
        read_acme_json_capped(response, MAX_ACME_AUTHORIZATION_BYTES, "authorization").await
    }
    async fn trigger_challenge(&self, kid: &str, challenge_url: &str) -> anyhow::Result<()> {
        let payload = json!({});
        self.signed_request(challenge_url, Some(kid), Some(&payload))
            .await?
            .error_for_status_ref()
            .context("submit ACME challenge response")?;
        Ok(())
    }
    async fn poll_authorization_valid(
        &self,
        kid: &str,
        authorization_url: &str,
    ) -> anyhow::Result<AuthorizationBody> {
        for _ in 0..MAX_POLL_ATTEMPTS {
            let response = self
                .signed_request(authorization_url, Some(kid), None)
                .await?;
            let delay = retry_after(response.headers());
            let authorization: AuthorizationBody =
                read_acme_json_capped(response, MAX_ACME_AUTHORIZATION_BYTES, "authorization poll")
                    .await?;
            match authorization.status.as_str() {
                "valid" => return Ok(authorization),
                "pending" | "processing" => tokio::time::sleep(delay).await,
                "invalid" => {
                    bail!(
                        "ACME authorization became invalid for {}",
                        authorization.identifier.value
                    )
                }
                status => bail!("unexpected ACME authorization status {status}"),
            }
        }
        bail!("timed out while polling ACME authorization")
    }
    async fn finalize_order(
        &self,
        kid: &str,
        order_url: &str,
        finalize_url: &str,
        csr_der: &[u8],
    ) -> anyhow::Result<OrderState> {
        let payload = json!({            "csr": base64url(csr_der),        });
        self.signed_request(finalize_url, Some(kid), Some(&payload))
            .await?
            .error_for_status_ref()
            .context("submit ACME finalize request")?;
        self.poll_order_valid(kid, order_url).await
    }
    async fn poll_order_valid(&self, kid: &str, order_url: &str) -> anyhow::Result<OrderState> {
        for _ in 0..MAX_POLL_ATTEMPTS {
            let response = self.signed_request(order_url, Some(kid), None).await?;
            let delay = retry_after(response.headers());
            let body: OrderBody =
                read_acme_json_capped(response, MAX_ACME_ORDER_BYTES, "order poll").await?;
            let order = OrderState::from_body(order_url.to_string(), body);
            match order.status.as_str() {
                "valid" => return Ok(order),
                "pending" | "processing" | "ready" => tokio::time::sleep(delay).await,
                "invalid" => bail!(
                    "ACME order became invalid for {}",
                    crate::panel::redact_url_for_log(&order.url)
                ),
                status => bail!("unexpected ACME order status {status}"),
            }
        }
        bail!("timed out while polling ACME order")
    }
    async fn download_certificate(
        &self,
        kid: &str,
        certificate_url: &str,
    ) -> anyhow::Result<String> {
        let response = self
            .signed_request(certificate_url, Some(kid), None)
            .await?;
        response
            .error_for_status_ref()
            .context("request ACME certificate chain")?;
        crate::panel::read_text_capped(response, 1024 * 1024)
            .await
            .context("read ACME certificate chain")
    }
    async fn signed_request(
        &self,
        url: &str,
        kid: Option<&str>,
        payload: Option<&Value>,
    ) -> anyhow::Result<reqwest::Response> {
        let parsed = reqwest::Url::parse(url).map_err(|error| {
            anyhow!(
                "invalid ACME endpoint URL {}: {error}",
                crate::panel::redact_url_for_log(url)
            )
        })?;
        validate_acme_endpoint_url(&parsed, "endpoint URL")?;
        let mut nonce_override: Option<String> = None;
        for _ in 0..2 {
            // Reuse the Replay-Nonce from a badNonce error
            // response instead of an extra HEAD round trip.
            let nonce = match nonce_override.take() {
                Some(nonce) => nonce,
                None => self.fetch_nonce().await?,
            };
            let body = self.signed_payload(url, &nonce, kid, payload)?;
            let response = self
                .client
                .post(url)
                .header(CONTENT_TYPE, ACME_CONTENT_TYPE)
                .body(body)
                .send()
                .await
                .with_context(|| {
                    format!(
                        "send ACME POST to {}",
                        crate::panel::redact_url_for_log(url)
                    )
                })?;
            if response.status().is_success() {
                return Ok(response);
            }
            let status = response.status();
            nonce_override = header_value(response.headers(), "Replay-Nonce");
            let body = crate::panel::read_text_capped(response, 64 * 1024)
                .await
                .unwrap_or_default();
            if body.contains("badNonce") {
                continue;
            }
            bail!(
                "ACME request to {} failed with {status}: {}",
                crate::panel::redact_url_for_log(url),
                summarize_problem(&body)
            );
        }
        bail!(
            "ACME request to {} kept failing with badNonce",
            crate::panel::redact_url_for_log(url)
        )
    }
    async fn fetch_nonce(&self) -> anyhow::Result<String> {
        let response = self
            .client
            .head(&self.directory.new_nonce)
            .send()
            .await
            .with_context(|| {
                format!(
                    "request ACME nonce {}",
                    crate::panel::redact_url_for_log(&self.directory.new_nonce)
                )
            })?
            .error_for_status()
            .context("ACME nonce request failed")?;
        header_value(response.headers(), "Replay-Nonce")
            .context("ACME nonce response did not include Replay-Nonce header")
    }
    fn signed_payload(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: Option<&Value>,
    ) -> anyhow::Result<Vec<u8>> {
        let protected = if let Some(kid) = kid {
            json!({                "alg": ACME_JWS_ALGORITHM,                "kid": kid,                "nonce": nonce,                "url": url,            })
        } else {
            json!({                "alg": ACME_JWS_ALGORITHM,                "jwk": self.jwk_header,                "nonce": nonce,                "url": url,            })
        };
        let protected_b64 =
            base64url(&serde_json::to_vec(&protected).context("encode ACME protected header")?);
        let payload_b64 = match payload {
            Some(payload) => {
                base64url(&serde_json::to_vec(payload).context("encode ACME payload")?)
            }
            None => String::new(),
        };
        let signature_input = format!("{protected_b64}.{payload_b64}");
        let signature_b64 = sign_base64url(&self.account_key, signature_input.as_bytes())?;
        serde_json::to_vec(&json!({            "protected": protected_b64,            "payload": payload_b64,            "signature": signature_b64,        }))        .context("encode ACME JWS body")
    }
}
impl OrderState {
    fn from_body(url: String, body: OrderBody) -> Self {
        Self {
            url,
            status: body.status,
            authorizations: body.authorizations,
            finalize: body.finalize,
            certificate: body.certificate,
        }
    }
}
#[derive(Debug)]
struct Http01PendingChallenge {
    authorization_url: String,
    challenge_url: String,
    challenge_status: String,
}
#[derive(Debug, Clone)]
struct DnsChallengeRecord {
    fqdn: String,
    value: String,
}
#[derive(Debug)]
struct Dns01PendingChallenge {
    authorization_url: String,
    challenge_url: String,
    challenge_status: String,
}
fn build_dns01_record_name(identifier: &str) -> String {
    let domain = identifier
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("*.");
    format!("_acme-challenge.{domain}")
}
fn build_dns01_txt_value(token: &str, thumbprint: &str) -> String {
    let key_authorization = build_key_authorization(token, thumbprint);
    base64url(Sha256::digest(key_authorization.as_bytes()))
}
struct Http01ChallengeServer {
    handle: JoinHandle<()>,
}
impl Http01ChallengeServer {
    async fn start(listen: &str, responses: HashMap<String, String>) -> anyhow::Result<Self> {
        let addr = validate_challenge_listen(listen)?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind ACME http-01 listener on {addr}"))?;
        let responses = Arc::new(
            responses
                .into_iter()
                .map(|(token, body)| (format!("/.well-known/acme-challenge/{token}"), body))
                .collect::<HashMap<_, _>>(),
        );
        let conn_limit = Arc::new(tokio::sync::Semaphore::new(HTTP01_MAX_CONCURRENT));
        let handle = tokio::spawn(async move {
            // Connection tasks live in a JoinSet owned by the
            // listener task: aborting the listener (stop) drops
            // the set and aborts in-flight connections instead
            // of leaving them detached serving tokens.
            let mut connections = tokio::task::JoinSet::new();
            loop {
                while connections.try_join_next().is_some() {}
                let stream = match listener.accept().await {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        // Transient accept errors (EMFILE under a
                        // connection flood) must not kill the
                        // challenge server for the rest of the
                        // order; back off briefly and keep serving.
                        tracing::debug!(%error, "ACME http-01 accept failed; retrying");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    // At the concurrency cap: drop immediately
                    // (closing the socket) instead of queueing.
                    tracing::debug!("ACME http-01 connection limit reached; dropping connection");
                    continue;
                };
                let responses = responses.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = serve_http_request(stream, responses).await {
                        tracing::debug!(%error, "serve ACME http-01 request failed");
                    }
                });
            }
        });
        Ok(Self { handle })
    }
    fn stop(self) {
        self.handle.abort();
    }
}
async fn serve_http_request(
    mut stream: tokio::net::TcpStream,
    responses: Arc<HashMap<String, String>>,
) -> anyhow::Result<()> {
    let request = tokio::time::timeout(HTTP_REQUEST_TIMEOUT, async {
        let mut buffer = Vec::with_capacity(1024);
        loop {
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).await.context("read HTTP request")?;
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
            if buffer.windows(4).any(|window| window == b"\r\n\r\n")
                || buffer.len() >= HTTP_BUFFER_SIZE
            {
                break;
            }
        }
        Ok::<_, anyhow::Error>(String::from_utf8_lossy(&buffer).into_owned())
    })
    .await
    .context("ACME HTTP-01 request timed out")??;
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .map(|path| path.split('?').next().unwrap_or(path));
    let (status_line, body) = match path.and_then(|path| responses.get(path)) {
        Some(body) => ("HTTP/1.1 200 OK", body.as_str()),
        None => ("HTTP/1.1 404 Not Found", "not found"),
    };
    let response = format!(
        "{status_line}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // A slow-reading client must not hold its concurrency
    // permit indefinitely on the write side either.
    tokio::time::timeout(HTTP_REQUEST_TIMEOUT, async {
        stream
            .write_all(response.as_bytes())
            .await
            .context("write HTTP challenge response")?;
        stream
            .flush()
            .await
            .context("flush HTTP challenge response")?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("ACME HTTP-01 response write timed out")??;
    Ok(())
}
/// Read an existing key file for `load_or_create_*`.
///
/// Only a genuinely absent file (`NotFound`) means "create a
/// new key". An existing file that cannot be read — corrupt,
/// oversize (the P2 size cap), non-UTF-8, non-regular,
/// unreadable — is an error, never a reason to silently
/// generate a replacement and overwrite it: overwriting a
/// corrupt-but-recoverable account key orphans the registered
/// ACME account, and overwriting a domain key breaks the
/// existing certificate pairing. The file is preserved byte
/// for byte; the operator moves it aside explicitly if a fresh
/// key is really wanted. (A dangling symlink reads as
/// `NotFound` here, but `write_atomic` refuses to write
/// through it, so it is preserved too.)
async fn read_existing_key(path: &Path, kind: &str) -> anyhow::Result<Option<String>> {
    match crate::file_read::read_to_string_capped(path, crate::file_read::MAX_KEY_BYTES).await {
        Ok(existing) => Ok(Some(existing)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| {
            format!(
                "existing ACME {kind} key {} could not be read; refusing to overwrite it (move it aside manually to generate a fresh key)",
                path.display()
            )
        }),
    }
}

async fn load_or_create_account_key(path: &Path) -> anyhow::Result<SigningKey> {
    if let Some(existing) = read_existing_key(path, "account").await? {
        let key = parse_account_key(existing).await.with_context(|| {
            format!(
                "existing ACME account key {} is corrupt or not a P-256 PKCS#8 key; refusing to overwrite it (move it aside manually to register a fresh account key)",
                path.display()
            )
        })?;
        tighten_key_file(path).await;
        return Ok(key);
    }
    let key = tokio::task::spawn_blocking(|| SigningKey::random(&mut OsRng))
        .await
        .context("join P-256 account key generation")?;
    write_account_key(path, &key).await?;
    Ok(key)
}
async fn parse_account_key(pem: String) -> anyhow::Result<SigningKey> {
    tokio::task::spawn_blocking(move || {
        SigningKey::from_pkcs8_pem(&pem).context("parse PKCS#8 P-256 account key")
    })
    .await
    .context("join P-256 account key parser")?
}
async fn write_account_key(path: &Path, key: &SigningKey) -> anyhow::Result<()> {
    let key = key.clone();
    let pem = tokio::task::spawn_blocking(move || {
        key.to_pkcs8_pem(LineEnding::LF)
            .map(|pem| pem.to_string())
            .context("encode PKCS#8 account key")
    })
    .await
    .context("join account key encoder")??;
    write_atomic(path, pem.as_bytes()).await
}
/// Load the existing domain key, or generate a fresh one in
/// memory WITHOUT persisting it: issuance writes the key only
/// after the certificate downloads, so a failed order never
/// leaves a new key paired with the old certificate on disk.
async fn load_or_generate_domain_key(path: &Path) -> anyhow::Result<KeyPair> {
    if let Some(existing) = read_existing_key(path, "domain").await? {
        let key = parse_domain_key(existing).await.with_context(|| {
            format!(
                "existing ACME domain key {} is corrupt or unparseable; refusing to overwrite it (move it aside manually to generate a fresh domain key)",
                path.display()
            )
        })?;
        tighten_key_file(path).await;
        return Ok(key);
    }
    let key = tokio::task::spawn_blocking(|| {
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).context("generate P-256 domain key")
    })
    .await
    .context("join P-256 domain key generation")??;
    Ok(key)
}
async fn parse_domain_key(pem: String) -> anyhow::Result<KeyPair> {
    tokio::task::spawn_blocking(move || KeyPair::from_pem(&pem).context("parse P-256 domain key"))
        .await
        .context("join P-256 domain key parser")?
}
async fn write_domain_key(path: &Path, key: &KeyPair) -> anyhow::Result<()> {
    let pem = key.serialize_pem();
    write_atomic(path, pem.as_bytes()).await
}
/// Writes a file that may contain private key material with 0600
/// permissions from creation (no world-readable window), refusing
/// to follow a pre-planted symlink at the temp path.
async fn write_private_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .await;
    }
    file.write_all(bytes).await?;
    // fsync before rename: directory sync alone does not make
    // the file contents durable; a power loss could otherwise
    // leave a zero-length key/cert after the rename.
    file.sync_all().await?;
    Ok(())
}

/// Tightens an existing key file to 0600 (installs predating the
/// permission fix may have 0644 key material on disk).
async fn tighten_key_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Never chmod through a symlink onto its target.
        if tokio::fs::symlink_metadata(path)
            .await
            .is_ok_and(|metadata| metadata.file_type().is_symlink() || !metadata.is_file())
        {
            return;
        }
        let _ = tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await;
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Synchronous key-file tightening for read paths (file-mode key,
/// ECH key, service-account key): if the file is world-accessible,
/// chmod 0600; warn when group/world can still read it afterwards.
/// Group-readable files are left alone (certbot-style shared keys)
/// but warned about. xbnode does no checking at all; this is a
/// deliberate hardening deviation.
pub(crate) fn tighten_key_file_sync(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(metadata) = std::fs::symlink_metadata(path) else {
            return;
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return;
        }
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o007 != 0 {
            match std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
                Ok(()) => warn!(
                    path = %path.display(),
                    mode = format!("{mode:o}"),
                    "tightened world-accessible key file to 0600"
                ),
                Err(error) => warn!(
                    path = %path.display(),
                    mode = format!("{mode:o}"),
                    %error,
                    "key file is world-accessible and could not be tightened to 0600"
                ),
            }
            return;
        }
        if mode & 0o040 != 0 {
            warn!(
                path = %path.display(),
                mode = format!("{mode:o}"),
                "key file is group-readable"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub(crate) async fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let existed = tokio::fs::metadata(parent).await.is_ok();
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("create directory {}", parent.display()))?;
        // A newly created cert/key directory starts private;
        // an existing (possibly shared) directory is left as
        // the operator set it.
        #[cfg(unix)]
        if !existed {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                tokio::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).await;
        }
    }
    // Never write through a symlink: a planted link inside the
    // cert state dir must not redirect key material (or the cert
    // overwrite) onto an arbitrary file.
    if let Ok(metadata) = tokio::fs::symlink_metadata(path).await {
        ensure!(
            !metadata.file_type().is_symlink(),
            "refusing to write ACME material through symlink {}",
            path.display()
        );
        ensure!(
            metadata.is_file(),
            "refusing to overwrite non-regular file {}",
            path.display()
        );
    }
    // Unique temp name per attempt; create_new refuses planted
    // symlinks at the temp path.
    let mut temp_path = None;
    for attempt in 0..16 {
        let candidate = temp_path_for(path, attempt);
        match write_private_file(&candidate, bytes).await {
            Ok(()) => {
                temp_path = Some(candidate);
                break;
            }
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists) =>
            {
                continue;
            }
            Err(error) => {
                let _ = tokio::fs::remove_file(&candidate).await;
                return Err(error)
                    .with_context(|| format!("write temporary file {}", candidate.display()));
            }
        }
    }
    let temp_path = temp_path.context("could not allocate a temporary file name")?;
    // Rename directly over the target (atomic on POSIX): deleting
    // first left a window with no cert/key and lost the old file
    // if rename then failed. On failure remove the temp file
    // (it may contain key material) instead of accumulating it.
    if let Err(error) = tokio::fs::rename(&temp_path, path).await {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(error)
            .with_context(|| format!("move {} to {}", temp_path.display(), path.display()));
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(directory) = std::fs::File::open(parent)
    {
        let _ = directory.sync_all();
    }
    Ok(())
}

fn temp_path_for(path: &Path, attempt: u32) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let suffix = format!("tmp-{}-{unique}-{attempt}", std::process::id());
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(extension) if !extension.is_empty() => {
            path.with_extension(format!("{extension}.{suffix}"))
        }
        _ => path.with_extension(suffix),
    }
}

fn build_key_authorization(token: &str, thumbprint: &str) -> String {
    format!("{token}.{thumbprint}")
}
fn build_jwk(key: &SigningKey) -> Value {
    let public_key = key.verifying_key().to_encoded_point(false);
    let x = public_key.x().expect("uncompressed P-256 point has x");
    let y = public_key.y().expect("uncompressed P-256 point has y");
    json!({        "crv": "P-256",        "kty": "EC",        "x": base64url(x),        "y": base64url(y),    })
}
fn jwk_thumbprint(key: &SigningKey) -> anyhow::Result<String> {
    let public_key = key.verifying_key().to_encoded_point(false);
    let x = public_key.x().expect("uncompressed P-256 point has x");
    let y = public_key.y().expect("uncompressed P-256 point has y");
    let jwk = format!(
        "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
        base64url(x),
        base64url(y),
    );
    Ok(base64url(Sha256::digest(jwk.as_bytes())))
}
fn sign_base64url(key: &SigningKey, message: &[u8]) -> anyhow::Result<String> {
    let signature: p256::ecdsa::Signature = key.sign(message);
    Ok(base64url(signature.to_bytes()))
}
fn build_certificate_signing_request(
    private_key: &KeyPair,
    domains: &[String],
) -> anyhow::Result<Vec<u8>> {
    let domains = normalize_domains(domains);
    ensure!(!domains.is_empty(), "ACME CSR domains must not be empty");
    let mut params =
        CertificateParams::new(domains.clone()).context("build ACME certificate parameters")?;
    // CN is limited to 64 chars and ignored by modern CAs (SAN
    // carries the names); omit it for long first domains rather
    // than failing CSR serialization.
    if domains[0].len() <= 64 {
        let mut distinguished_name = DistinguishedName::new();
        distinguished_name.push(DnType::CommonName, &domains[0]);
        params.distinguished_name = distinguished_name;
    }
    let csr = params
        .serialize_request(private_key)
        .context("serialize P-256 certificate signing request")?;
    Ok(csr.der().as_ref().to_vec())
}
/// Validate ACME identifiers before ordering: LDH labels with
/// an optional `*.` wildcard prefix. Non-ASCII names must be
/// supplied in punycode (no IDNA conversion here), so the
/// error says so instead of failing obscurely at the CA.
fn validate_acme_domains(domains: &[String]) -> anyhow::Result<()> {
    ensure!(
        domains.len() <= 100,
        "ACME domains exceed 100-name limit ({})",
        domains.len()
    );
    for domain in domains {
        let name = domain.strip_prefix("*.").unwrap_or(domain);
        ensure!(
            !name.is_empty() && name.len() <= 253,
            "invalid ACME domain {domain:?}"
        );
        ensure!(
            name.is_ascii(),
            "ACME domain {domain:?} is not ASCII; supply it in punycode (xn--...) form"
        );
        for label in name.split('.') {
            ensure!(
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
                "invalid ACME domain {domain:?}"
            );
        }
        ensure!(
            name.contains('.'),
            "ACME domain {domain:?} must be a fully qualified domain name"
        );
    }
    Ok(())
}

fn normalize_domains(domains: &[String]) -> Vec<String> {
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();
    for domain in domains {
        let domain = domain.trim().trim_end_matches('.');
        if domain.is_empty() {
            continue;
        }
        let key = domain.to_ascii_lowercase();
        if seen.insert(key) {
            normalized.push(domain.to_string());
        }
    }
    normalized
}
fn first_certificate_validity(cert_pem: &[u8]) -> anyhow::Result<(u64, u64)> {
    let certificate = CertificateDer::pem_slice_iter(cert_pem)
        .next()
        .transpose()
        .context("parse certificate PEM")?
        .context("certificate PEM did not include any certificates")?;
    parse_certificate_validity(certificate.as_ref())
}
fn parse_certificate_validity(certificate_der: &[u8]) -> anyhow::Result<(u64, u64)> {
    let mut certificate = DerReader::new(certificate_der);
    let cert_sequence = certificate.read_tag(0x30)?;
    ensure!(certificate.is_empty(), "trailing bytes after certificate");
    let mut cert_fields = DerReader::new(cert_sequence);
    let tbs_certificate = cert_fields.read_tag(0x30)?;
    let mut tbs = DerReader::new(tbs_certificate);
    if tbs.peek_tag() == Some(0xa0) {
        let _ = tbs.read_tag(0xa0)?;
    }
    let _ = tbs.read_tag(0x02)?;
    let _ = tbs.read_tag(0x30)?;
    let _ = tbs.read_tag(0x30)?;
    let validity = tbs.read_tag(0x30)?;
    let mut validity_fields = DerReader::new(validity);
    let not_before = validity_fields.read_any()?;
    let not_after = validity_fields.read_any()?;
    Ok((
        parse_der_time(not_before.tag, not_before.content)?,
        parse_der_time(not_after.tag, not_after.content)?,
    ))
}
fn parse_der_time(tag: u8, bytes: &[u8]) -> anyhow::Result<u64> {
    let text = std::str::from_utf8(bytes).context("decode certificate time")?;
    match tag {
        0x17 => parse_time_string(text, false),
        0x18 => parse_time_string(text, true),
        _ => bail!("unsupported certificate time tag {tag:#x}"),
    }
}
fn parse_time_string(text: &str, generalized: bool) -> anyhow::Result<u64> {
    ensure!(text.ends_with('Z'), "certificate time must end with Z");
    let body = &text[..text.len() - 1];
    ensure!(
        body.bytes().all(|b| b.is_ascii_digit()),
        "certificate time must be ASCII digits"
    );
    let (year, rest) = if generalized {
        ensure!(body.len() == 14, "invalid GeneralizedTime length");
        (body[0..4].parse::<i32>()?, &body[4..])
    } else {
        ensure!(body.len() == 12, "invalid UTCTime length");
        let short_year = body[0..2].parse::<i32>()?;
        let full_year = if short_year >= 50 {
            1900 + short_year
        } else {
            2000 + short_year
        };
        (full_year, &body[2..])
    };
    let month = rest[0..2].parse::<u32>()?;
    let day = rest[2..4].parse::<u32>()?;
    let hour = rest[4..6].parse::<u32>()?;
    let minute = rest[6..8].parse::<u32>()?;
    let second = rest[8..10].parse::<u32>()?;
    unix_timestamp(year, month, day, hour, minute, second)
}
fn unix_timestamp(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> anyhow::Result<u64> {
    ensure!((1..=12).contains(&month), "invalid month {month}");
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if leap => 29,
        _ => 28,
    };
    ensure!(
        (1..=days_in_month).contains(&day),
        "invalid day {day} for {year}-{month:02}"
    );
    ensure!(hour < 24, "invalid hour {hour}");
    ensure!(minute < 60, "invalid minute {minute}");
    // Leap second 60 is legal in GeneralizedTime; clamp it.
    ensure!(second <= 60, "invalid second {second}");
    let second = second.min(59);
    let days = days_from_civil(year, month as i32, day as i32);
    let epoch_days = days_from_civil(1970, 1, 1);
    let seconds = (days - epoch_days) * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second);
    ensure!(seconds >= 0, "certificate time predates UNIX epoch");
    Ok(seconds as u64)
}
fn days_from_civil(year: i32, month: i32, day: i32) -> i64 {
    let year = year - if month <= 2 { 1 } else { 0 };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let month = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * month + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    i64::from(era * 146097 + doe)
}
fn header_value(
    headers: &reqwest::header::HeaderMap,
    name: impl reqwest::header::AsHeaderName,
) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}
fn retry_after(headers: &reqwest::header::HeaderMap) -> Duration {
    // Seconds form only (HTTP-date falls back to the default
    // poll interval); clamp to [1, 60] so a `Retry-After: 0`
    // cannot busy-poll through all attempts instantly.
    headers
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|secs| Duration::from_secs(secs.clamp(1, 60)))
        .unwrap_or(DEFAULT_POLL_INTERVAL)
}
fn summarize_problem(body: &str) -> String {
    #[derive(Deserialize)]
    struct ProblemBody {
        #[serde(rename = "type")]
        typ: Option<String>,
        detail: Option<String>,
    }
    let summary = serde_json::from_str::<ProblemBody>(body)
        .ok()
        .map(|problem| match (problem.typ, problem.detail) {
            (Some(typ), Some(detail)) => format!("{typ}: {detail}"),
            (Some(typ), None) => typ,
            (None, Some(detail)) => detail,
            (None, None) => body.to_string(),
        })
        .unwrap_or_else(|| body.to_string());
    // The body cap is 64 KiB; an error/log line must not carry
    // all of it.
    if summary.chars().count() > 500 {
        let truncated: String = summary.chars().take(500).collect();
        format!("{truncated}...")
    } else {
        summary
    }
}
fn base64url(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
struct DerReader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> DerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    fn is_empty(&self) -> bool {
        self.position >= self.bytes.len()
    }
    fn peek_tag(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }
    fn read_tag(&mut self, expected_tag: u8) -> anyhow::Result<&'a [u8]> {
        let element = self.read_any()?;
        ensure!(
            element.tag == expected_tag,
            "expected DER tag {expected_tag:#x}, got {:#x}",
            element.tag
        );
        Ok(element.content)
    }
    fn read_any(&mut self) -> anyhow::Result<DerElement<'a>> {
        let tag = *self
            .bytes
            .get(self.position)
            .ok_or_else(|| anyhow!("unexpected end of DER input"))?;
        self.position += 1;
        let length = self.read_length()?;
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| anyhow!("DER length overflow"))?;
        ensure!(end <= self.bytes.len(), "DER length exceeds input");
        let content = &self.bytes[self.position..end];
        self.position = end;
        Ok(DerElement { tag, content })
    }
    fn read_length(&mut self) -> anyhow::Result<usize> {
        let first = *self
            .bytes
            .get(self.position)
            .ok_or_else(|| anyhow!("unexpected end of DER length"))?;
        self.position += 1;
        if first & 0x80 == 0 {
            return Ok(first as usize);
        }
        let count = (first & 0x7f) as usize;
        ensure!(
            count > 0 && count <= 8,
            "unsupported DER length size {count}"
        );
        ensure!(
            self.position + count <= self.bytes.len(),
            "truncated DER length"
        );
        let mut length = 0usize;
        for byte in &self.bytes[self.position..self.position + count] {
            length = (length << 8) | (*byte as usize);
        }
        self.position += count;
        Ok(length)
    }
}
struct DerElement<'a> {
    tag: u8,
    content: &'a [u8],
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_paths_normalize_spellings() {
        let absolute = normalize_lock_path(Path::new("/srv/certs/example/fullchain.pem"));
        assert_eq!(
            absolute,
            normalize_lock_path(Path::new("/srv/certs/example/../example/fullchain.pem"))
        );
        assert_eq!(
            absolute,
            normalize_lock_path(Path::new("/srv/certs/./example/fullchain.pem"))
        );
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            normalize_lock_path(&cwd.join("certs/example/fullchain.pem")),
            normalize_lock_path(Path::new("certs/example/fullchain.pem"))
        );
    }

    #[test]
    fn acme_domain_validation() {
        assert!(validate_acme_domains(&["example.com".into(), "*.example.com".into()]).is_ok());
        assert!(validate_acme_domains(&["xn--nxasmq6b.example".into()]).is_ok());
        for bad in [
            "localhost",
            "-bad.example.com",
            "bad_label.example.com",
            "exa mple.com",
            "*.",
        ] {
            assert!(
                validate_acme_domains(&[bad.to_string()]).is_err(),
                "{bad} must be rejected"
            );
        }
        assert!(validate_acme_domains(&["bücher.example".into()]).is_err());
    }

    #[test]
    fn der_time_validates_calendar_dates() {
        assert!(parse_time_string("260231120000Z", false).is_err());
        assert!(parse_time_string("20260231120000Z", true).is_err());
        assert!(parse_time_string("20240229120000Z", true).is_ok());
        assert!(parse_time_string("20230229120000Z", true).is_err());
        // Leap second clamps instead of erroring.
        assert!(parse_time_string("20261231235960Z", true).is_ok());
    }

    use serde_json::Value;
    use tokio::net::{TcpListener, TcpStream};
    #[tokio::test]
    async fn issuance_lock_serializes_same_path_only() {
        let cert = Path::new("test-issuance-lock-cert.pem");
        let other = Path::new("test-issuance-lock-other.pem");
        let first = issuance_lock(cert);
        let same = issuance_lock(cert);
        assert!(Arc::ptr_eq(&first, &same), "same path shares one lock");
        let guard = first.lock().await;
        assert!(
            same.try_lock().is_err(),
            "concurrent issuance for one cert must wait"
        );
        assert!(
            issuance_lock(other).try_lock().is_ok(),
            "unrelated certs issue in parallel"
        );
        drop(guard);
        assert!(same.try_lock().is_ok());
    }
    fn acme_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rsnode-acme-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create acme test dir");
        dir
    }

    #[tokio::test]
    async fn corrupt_existing_keys_fail_closed_and_are_preserved() {
        let dir = acme_test_dir("corrupt");
        for (name, contents) in [
            ("account.key", b"not a pem at all".as_slice()),
            (
                "domain.key",
                b"-----BEGIN PRIVATE KEY-----\ngarbage\n".as_slice(),
            ),
            ("empty.key", b"".as_slice()),
        ] {
            let path = dir.join(name);
            tokio::fs::write(&path, contents).await.expect("seed key");
            let account_error = load_or_create_account_key(&path)
                .await
                .expect_err("corrupt account key must fail, not be replaced");
            assert!(
                format!("{account_error:#}").contains("refusing to overwrite"),
                "{account_error:#}"
            );
            let domain_error = load_or_generate_domain_key(&path)
                .await
                .expect_err("corrupt domain key must fail, not be replaced");
            assert!(
                format!("{domain_error:#}").contains("refusing to overwrite"),
                "{domain_error:#}"
            );
            assert_eq!(
                tokio::fs::read(&path).await.expect("read back"),
                contents,
                "existing key file must be preserved byte for byte"
            );
        }
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn oversize_existing_key_fails_closed_and_is_preserved() {
        // The P2 size cap refuses the read; that refusal must not
        // become a silent overwrite either.
        let dir = acme_test_dir("oversize");
        let path = dir.join("account.key");
        let contents = vec![b'x'; crate::file_read::MAX_KEY_BYTES + 1];
        tokio::fs::write(&path, &contents).await.expect("seed key");
        let error = load_or_create_account_key(&path)
            .await
            .expect_err("oversize key must fail");
        assert!(
            format!("{error:#}").contains("refusing to overwrite"),
            "{error:#}"
        );
        assert_eq!(tokio::fs::read(&path).await.expect("read back"), contents);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn missing_keys_are_created_and_reloaded_unchanged() {
        let dir = acme_test_dir("create");
        let account_path = dir.join("account.key");
        let created = load_or_create_account_key(&account_path)
            .await
            .expect("create account key");
        let reloaded = load_or_create_account_key(&account_path)
            .await
            .expect("reload account key");
        assert_eq!(created.verifying_key(), reloaded.verifying_key());

        let domain_path = dir.join("domain.key");
        let created = load_or_generate_domain_key(&domain_path)
            .await
            .expect("generate domain key");
        // Not persisted until issuance succeeds.
        assert!(!domain_path.exists());
        write_domain_key(&domain_path, &created)
            .await
            .expect("persist domain key");
        let reloaded = load_or_generate_domain_key(&domain_path)
            .await
            .expect("reload domain key");
        assert_eq!(created.serialize_pem(), reloaded.serialize_pem());
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn builds_key_authorization() {
        assert_eq!(build_key_authorization("token", "thumb"), "token.thumb");
    }
    #[test]
    fn builds_dns01_record_name_and_value() {
        assert_eq!(
            build_dns01_record_name("*.example.com"),
            "_acme-challenge.example.com"
        );
        assert!(!build_dns01_txt_value("token", "thumb").is_empty());
    }
    #[test]
    fn authorization_identifier_must_match_order() {
        let auth = |value: &str, wildcard: bool| AuthorizationBody {
            status: "pending".to_string(),
            identifier: AuthorizationIdentifier {
                kind: "dns".to_string(),
                value: value.to_string(),
            },
            wildcard,
            challenges: Vec::new(),
        };
        let domains = vec!["example.com".to_string(), "*.example.com".to_string()];
        assert!(validate_authorization_identifier(&domains, &auth("example.com", false)).is_ok());
        assert!(validate_authorization_identifier(&domains, &auth("example.com", true)).is_ok());
        assert!(validate_authorization_identifier(&domains, &auth("*.example.com", false)).is_ok());
        // Foreign identifier: never answer its challenge.
        assert!(
            validate_authorization_identifier(&domains, &auth("evil.example.net", false)).is_err()
        );
        // Apex-only order must not match a wildcard authorization.
        let apex = vec!["example.com".to_string()];
        assert!(validate_authorization_identifier(&apex, &auth("example.com", true)).is_err());
    }

    #[test]
    fn wildcard_san_covers_one_label() {
        let actual: HashSet<String> = ["*.example.com".to_string()].into_iter().collect();
        assert!(dns_name_covered(&actual, "www.example.com"));
        assert!(!dns_name_covered(&actual, "example.com"));
        assert!(!dns_name_covered(&actual, "a.b.example.com"));
        assert!(dns_name_covered(&actual, "*.example.com"));
    }

    #[test]
    fn parses_utc_time() {
        assert_eq!(parse_der_time(0x17, b"260308000000Z").unwrap(), 1772928000);
    }
    #[test]
    fn parses_generalized_time() {
        assert_eq!(
            parse_der_time(0x18, b"20260308000000Z").unwrap(),
            1772928000
        );
    }
    #[test]
    fn zone_candidates_skip_acme_label() {
        assert_eq!(
            zone_candidates_from_name("_acme-challenge.foo.example.com"),
            vec!["foo.example.com".to_string(), "example.com".to_string()]
        );
    }
    #[test]
    fn relative_record_name_strips_zone() {
        assert_eq!(
            relative_record_name("_acme-challenge.example.com", "example.com").unwrap(),
            "_acme-challenge"
        );
    }
    #[test]
    fn acme_jws_header_uses_es256_for_p256_account_keys() {
        let account_key = SigningKey::random(&mut OsRng);
        let client = AcmeClient::new(
            Client::new(),
            AcmeDirectory {
                new_nonce: "https://example.invalid/new-nonce".to_string(),
                new_account: "https://example.invalid/new-account".to_string(),
                new_order: "https://example.invalid/new-order".to_string(),
            },
            account_key,
        )
        .unwrap();
        let signed = client
            .signed_payload(
                "https://example.invalid/new-account",
                "nonce-1",
                None,
                Some(&json!({ "termsOfServiceAgreed": true })),
            )
            .unwrap();
        let envelope: Value = serde_json::from_slice(&signed).unwrap();
        let protected = envelope["protected"].as_str().unwrap();
        let decoded = URL_SAFE_NO_PAD.decode(protected).unwrap();
        let header: Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(header["alg"], ACME_JWS_ALGORITHM);
        assert_eq!(header["nonce"], "nonce-1");
        assert_eq!(header["url"], "https://example.invalid/new-account");
        assert!(header.get("jwk").is_some());
    }
    #[tokio::test]
    async fn acme_json_body_cap_rejects_oversize_and_accepts_small() {
        // One-shot HTTP server: /small serves a valid directory
        // document, /big serves the same document padded past
        // the test cap (declared via Content-Length).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 1024];
                let read = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..read]);
                let mut body = br#"{"newNonce":"https://example.invalid/n","newAccount":"https://example.invalid/a","newOrder":"https://example.invalid/o"}"#
                    .to_vec();
                if request.contains("/big") {
                    body.extend(std::iter::repeat_n(b' ', 4096));
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
        });
        let client = Client::new();
        let small = client
            .get(format!("http://{address}/small"))
            .send()
            .await
            .unwrap();
        let directory: AcmeDirectory = read_acme_json_capped(small, 1024, "directory")
            .await
            .unwrap();
        assert_eq!(directory.new_order, "https://example.invalid/o");
        let big = client
            .get(format!("http://{address}/big"))
            .send()
            .await
            .unwrap();
        let error = read_acme_json_capped::<AcmeDirectory>(big, 1024, "directory")
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("exceeds 1024 byte cap"),
            "{error:#}"
        );
        server.await.unwrap();
    }
    #[tokio::test]
    async fn serves_http01_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let server = Http01ChallengeServer::start(
            &address.to_string(),
            HashMap::from([("abc".to_string(), "abc.thumb".to_string())]),
        )
        .await
        .unwrap();
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET /.well-known/acme-challenge/abc HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        server.stop();
        assert!(response.contains("HTTP/1.1 200 OK"));
        assert!(response.ends_with("abc.thumb"));
    }
    #[tokio::test]
    async fn http01_concurrency_limit_drops_excess_and_recovers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let server = Http01ChallengeServer::start(
            &address.to_string(),
            HashMap::from([("abc".to_string(), "abc.thumb".to_string())]),
        )
        .await
        .unwrap();

        async fn fetch_token(address: std::net::SocketAddr) -> String {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream
                .write_all(
                    b"GET /.well-known/acme-challenge/abc HTTP/1.1\r\nHost: localhost\r\n\r\n",
                )
                .await
                .unwrap();
            let mut response = String::new();
            // A dropped excess connection closes at once (empty
            // response); the timeout only guards against a hang.
            let _ =
                tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut response))
                    .await;
            response
        }

        // Saturate every permit with idle slow-loris connections
        // (connected, request never completed), plus a margin so
        // the accept loop has certainly taken them all.
        let mut idle = Vec::new();
        for _ in 0..HTTP01_MAX_CONCURRENT + 16 {
            idle.push(TcpStream::connect(address).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let dropped = fetch_token(address).await;
        assert!(
            !dropped.contains("200 OK"),
            "excess connection must be dropped at the cap, got: {dropped:?}"
        );

        // Once the idle connections go away the permits return
        // and validation fetches succeed again.
        drop(idle);
        let mut recovered = String::new();
        for _ in 0..50 {
            recovered = fetch_token(address).await;
            if recovered.contains("200 OK") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        server.stop();
        assert!(recovered.ends_with("abc.thumb"), "{recovered:?}");
    }
}
