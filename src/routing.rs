//! Panel routing compiler: turns the panel-issued `routes`,
//! `custom_routes` and `custom_outbounds` plus the operator's local
//! block-rule toggles into an Aerion `ServerRouter`.
//!
//! Table order (stricter, xray-like; see Aerion `server_routing`):
//! private-IP block, block toggles (ads/BT/PT/SMTP/antivirus/
//! competitor/abuse), panel custom routes, panel routes, default
//! direct. A custom route therefore cannot bypass the private-IP
//! block or an enabled block toggle.
//!
//! Fail-loud policy: anything this build cannot honor exactly
//! (unknown rule fields, unsupported protocols, `.mrs` rule-sets,
//! outbound chaining, panel geo data that cannot be fetched) fails
//! config apply with a named error instead of being silently
//! dropped. Outbound chaining (`proxy_tag`/`detour`/
//! `proxySettings.tag`) and WireGuard outbounds are implemented
//! (see `spawn_chain_relays` and Aerion's `wireguard` module).
//! The one deliberate exception mirrors xbnode's iron
//! rule: a category block rule whose `.srs` data cannot be
//! downloaded is omitted with a warning so a geo outage never takes
//! the node down.

use anyhow::{Context, bail, ensure};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{error, info, warn};

use crate::config::RoutingConfig;
use crate::panel::{NodeConfigResponse, RouteMatch};

use ::aerion::routing::{
    DomainMatcher, HeadlessRule, IpCidr, PortRange, RouteDecision, RouteNetwork, RouteRule,
    RouteTable,
};
use ::aerion::server_routing::{
    BlockRuleSets, ServerRouter, block_rules, private_block_rule, validate_outbounds,
};

const MAX_GEO_BYTES: usize = 64 * 1024 * 1024;
/// sha256 sidecar cap: 64 hex chars plus an optional filename.
/// Anything larger is not a checksum file.
const MAX_SIDECAR_BYTES: usize = 4 * 1024;
const GEO_STALE_AFTER: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_RULES: usize = 10_000;
const MAX_MATCH_ENTRIES: usize = 10_000;
const SUPPORTED_PROTOCOLS: &[&str] = &["tls", "http", "bittorrent", "ssh", "dns"];

/// A compiled router plus every task it spawned (outbound
/// listeners, chain relays, dns-direct) in one registry.
/// Aborting cancels the whole tree — including per-connection
/// children, which bare listener `JoinHandle`s never reached:
/// a replaced router's dns-direct/chain connections used to keep
/// serving the old configuration until they idled out.
pub struct BuiltRouter {
    pub router: Arc<ServerRouter>,
    pub tasks: Arc<crate::task_registry::TaskRegistry>,
    /// True when geo data content changed during this build (used by
    /// the weekly refresh to decide whether to hot-swap).
    pub geo_changed: bool,
    /// audit18 L19: dropping a built router without installing
    /// it aborts its task tree; install disarms first.
    armed: bool,
}

impl BuiltRouter {
    pub fn abort(self) {
        self.tasks.abort_all();
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for BuiltRouter {
    fn drop(&mut self) {
        if self.armed {
            self.tasks.abort_all();
        }
    }
}

/// (len, mtime) identity of a data file on disk.
type FileFingerprint = (u64, SystemTime);

fn fingerprint_of(meta: &std::fs::Metadata) -> Option<FileFingerprint> {
    Some((meta.len(), meta.modified().ok()?))
}

async fn file_fingerprint(path: &Path) -> Option<FileFingerprint> {
    fingerprint_of(&tokio::fs::metadata(path).await.ok()?)
}

/// Process-wide cache of parsed `.srs` rule sets, keyed by file
/// path and validated by (len, mtime). Geo files are megabytes of
/// compiled domain/IP rules; without this every router build
/// (config apply per node, hourly refresh check) re-read and
/// re-parsed every set, and nodes sharing one geo dir each kept
/// their own copy. The `Arc` is shared into every route table
/// that references the set, so one parse serves all nodes.
struct CachedGeo {
    fingerprint: FileFingerprint,
    rules: Arc<Vec<HeadlessRule>>,
}

fn geo_parse_cache() -> &'static Mutex<HashMap<PathBuf, CachedGeo>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedGeo>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached_geo(path: &Path, fingerprint: FileFingerprint) -> Option<Arc<Vec<HeadlessRule>>> {
    let cache = geo_parse_cache().lock().unwrap_or_else(|e| e.into_inner());
    cache
        .get(path)
        .filter(|entry| entry.fingerprint == fingerprint)
        .map(|entry| entry.rules.clone())
}

fn store_geo_cache(path: &Path, fingerprint: FileFingerprint, rules: &Arc<Vec<HeadlessRule>>) {
    let mut cache = geo_parse_cache().lock().unwrap_or_else(|e| e.into_inner());
    // Bound the cache: panel-driven category churn must not pin
    // every set ever loaded. Clearing only drops the cache's own
    // Arc; live route tables keep their sets alive.
    if cache.len() >= 128 && !cache.contains_key(path) {
        cache.clear();
    }
    cache.insert(
        path.to_path_buf(),
        CachedGeo {
            fingerprint,
            rules: rules.clone(),
        },
    );
}

/// What the last successful router build for one (geo dir, routing
/// input) pair observed on disk. The hourly geo refresh compares
/// against this registry and skips the full recompile (rule
/// compilation plus spawning and aborting every outbound client
/// listener) when nothing it would load has changed, gone stale,
/// or previously failed. A failed load stays `failed` so the
/// hourly retry of an unavailable set is preserved exactly.
#[derive(Clone)]
struct GeoFileState {
    fingerprint: Option<FileFingerprint>,
    failed: bool,
    /// Geo data files trigger a rebuild once older than
    /// `GEO_STALE_AFTER` (the weekly re-download); the operator
    /// custom_config file only triggers on change.
    stale_triggers: bool,
    /// Per-file staleness bound (remote rule_set update_interval);
    /// `None` uses GEO_STALE_AFTER.
    stale_after: Option<Duration>,
    /// Content hash for small operator files (custom_config):
    /// (len, mtime) alone misses same-length same-mtime edits.
    content_hash: Option<String>,
}

type GeoRegistry = HashMap<(PathBuf, String), Vec<(PathBuf, GeoFileState)>>;

fn geo_registry() -> &'static Mutex<GeoRegistry> {
    static REGISTRY: OnceLock<Mutex<GeoRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Identity of the routing inputs that decide which geo files a
/// build loads: panel routes/custom routes/custom outbounds plus
/// the local routing settings (toggles, custom_config path, raw
/// custom routes/outbounds). The custom_config *contents* are
/// tracked separately by file fingerprint in the registry.
fn router_config_key(remote: &NodeConfigResponse, settings: &RoutingConfig) -> String {
    use sha2::{Digest, Sha256};
    // Stream Debug output into the hasher instead of building one
    // large intermediate String for big custom routing inputs.
    struct HashWriter<'a>(&'a mut Sha256);
    impl std::fmt::Write for HashWriter<'_> {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0.update(s.as_bytes());
            Ok(())
        }
    }
    use std::fmt::Write as _;
    let mut hasher = Sha256::new();
    let _ = write!(
        HashWriter(&mut hasher),
        "{:?}|{:?}|{:?}|{:?}",
        remote.routes,
        remote.custom_routes,
        remote.custom_outbounds,
        settings
    );
    format!("{:x}", hasher.finalize())
}

/// Whether the hourly geo refresh needs a full router rebuild:
/// no build recorded for this routing input yet, a geo file that
/// failed to load last time (retry), a file whose fingerprint
/// changed or vanished, or a geo file past the weekly staleness
/// bound (re-download). Everything else would recompile to the
/// identical table and be aborted, so it is skipped.
pub async fn geo_refresh_due(
    remote: &NodeConfigResponse,
    settings: &RoutingConfig,
    geo_dir: &Path,
) -> bool {
    let key = (geo_dir.to_path_buf(), router_config_key(remote, settings));
    let entries = {
        let registry = geo_registry().lock().unwrap_or_else(|e| e.into_inner());
        match registry.get(&key) {
            Some(entries) => entries.clone(),
            None => return true,
        }
    };
    for (path, state) in &entries {
        if state.failed {
            return true;
        }
        let current = file_fingerprint(path).await;
        if current != state.fingerprint {
            return true;
        }
        if let Some(expected) = &state.content_hash {
            match crate::file_read::read_capped(path, crate::file_read::MAX_CONFIG_BYTES).await {
                Ok(bytes) => {
                    use sha2::{Digest, Sha256};
                    if format!("{:x}", Sha256::digest(&bytes)) != *expected {
                        return true;
                    }
                }
                Err(_) => return true,
            }
        }
        if state.stale_triggers {
            match current {
                Some((_, modified)) => {
                    let stale = SystemTime::now()
                        .duration_since(modified)
                        .map_or(true, |age| {
                            age > state.stale_after.unwrap_or(GEO_STALE_AFTER)
                        });
                    if stale {
                        return true;
                    }
                }
                None => return true,
            }
        }
    }
    false
}

/// One downloadable `.srs` data file from a fixed upstream URL.
/// URLs are never taken from panel config (SSRF guard): panel input
/// only selects a category name, which is validated to a safe
/// charset before it is interpolated into the fixed URL shape.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct GeoSpec {
    file_name: String,
    url: String,
}

fn geosite_spec(category: &str) -> anyhow::Result<GeoSpec> {
    let category = validate_category(category)?;
    Ok(GeoSpec {
        file_name: format!("geosite-{category}.srs"),
        url: format!(
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-{category}.srs"
        ),
    })
}

fn geoip_spec(category: &str) -> anyhow::Result<GeoSpec> {
    let category = validate_category(category)?;
    Ok(GeoSpec {
        file_name: format!("geoip-{category}.srs"),
        url: format!(
            "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-{category}.srs"
        ),
    })
}

fn validate_category(category: &str) -> anyhow::Result<String> {
    let category = category.trim().to_ascii_lowercase();
    ensure!(
        !category.is_empty()
            && category.len() <= 64
            && category
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "invalid geo category {category:?}"
    );
    Ok(category)
}

/// Fixed category data files for the block toggles (xbnode
/// `geodata.go` URLs, verbatim).
fn ads_specs() -> Vec<GeoSpec> {
    vec![
        GeoSpec {
            file_name: "geosite-category-ads-all.srs".into(),
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs".into(),
        },
        GeoSpec {
            file_name: "hagezi-normal.srs".into(),
            url: "https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/hagezi-normal.srs".into(),
        },
        GeoSpec {
            file_name: "chn-adrules.srs".into(),
            url: "https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/chn-adrules.srs".into(),
        },
    ]
}

fn category_spec(file_name: &str) -> GeoSpec {
    GeoSpec {
        file_name: file_name.into(),
        url: format!(
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{file_name}"
        ),
    }
}

fn pt_tracker_specs() -> Vec<GeoSpec> {
    vec![
        category_spec("geosite-category-public-tracker.srs"),
        category_spec("geosite-category-pt.srs"),
        category_spec("geosite-category-ipfs.srs"),
    ]
}

/// Resolve a `rule_set` tag referenced from a custom route to a
/// downloadable spec. Tags are file stems (`geosite-cn`,
/// `geoip-cn`, `geosite-category-ads-all`, `hagezi-normal`, ...).
/// Anything else has no definition the panel issued, so it fails
/// loudly instead of matching nothing.
fn rule_set_spec(tag: &str) -> anyhow::Result<GeoSpec> {
    let tag = tag.trim();
    ensure!(
        !tag.to_ascii_lowercase().ends_with(".mrs"),
        "rule_set {tag} is a mihomo .mrs set, which this build does not support"
    );
    let stem = tag.strip_suffix(".srs").unwrap_or(tag);
    // audit28 L06: tag prefixes are case-insensitive.
    let lower = stem.to_ascii_lowercase();
    if let Some(category) = lower.strip_prefix("geosite-") {
        return geosite_spec(category);
    }
    if let Some(category) = lower.strip_prefix("geoip-") {
        return geoip_spec(category);
    }
    for spec in ads_specs() {
        if spec.file_name.strip_suffix(".srs") == Some(stem) {
            return Ok(spec);
        }
    }
    bail!("rule_set {tag} has no downloadable definition this build knows")
}

struct GeoStore {
    dir: PathBuf,
    force_refresh: bool,
    changed: bool,
    cache: HashMap<String, Option<Arc<Vec<HeadlessRule>>>>,
    /// Operator rule-sets from custom_config `route.rule_set`
    /// (local .srs files / remote https), keyed by tag.
    local_sets: HashMap<String, Arc<Vec<HeadlessRule>>>,
    /// Every geo file this build loaded (or tried to), with the
    /// fingerprint observed afterwards; recorded into the geo
    /// registry on a successful build for the hourly gate.
    loaded: Vec<(PathBuf, GeoFileState)>,
}

impl GeoStore {
    fn new(dir: PathBuf, force_refresh: bool) -> Self {
        Self {
            dir,
            force_refresh,
            changed: false,
            cache: HashMap::new(),
            local_sets: HashMap::new(),
            loaded: Vec::new(),
        }
    }

    /// Load a set, downloading when missing/stale/forced.
    /// `required` sets (panel-issued geo rules) error when no usable
    /// data exists; optional sets (block categories) return `None`
    /// with a warning (xbnode iron rule). A failed download always
    /// keeps the previous file.
    async fn load(
        &mut self,
        spec: &GeoSpec,
        required: bool,
    ) -> anyhow::Result<Option<Arc<Vec<HeadlessRule>>>> {
        if let Some(cached) = self.cache.get(&spec.file_name) {
            return match cached {
                Some(rules) => Ok(Some(rules.clone())),
                None if required => {
                    bail!("geo data {} is unavailable", spec.file_name)
                }
                None => Ok(None),
            };
        }
        let result = self.load_uncached(spec).await;
        let path = self.dir.join(&spec.file_name);
        self.loaded.push((
            path.clone(),
            GeoFileState {
                fingerprint: file_fingerprint(&path).await,
                failed: result.is_err(),
                stale_triggers: true,
                stale_after: None,
                content_hash: None,
            },
        ));
        match result {
            Ok(rules) => {
                self.cache
                    .insert(spec.file_name.clone(), Some(rules.clone()));
                Ok(Some(rules))
            }
            Err(error) => {
                self.cache.insert(spec.file_name.clone(), None);
                if required {
                    Err(error.context(format!(
                        "panel geo rule needs {} but it could not be loaded",
                        spec.file_name
                    )))
                } else {
                    warn!(
                        file = %spec.file_name,
                        %error,
                        "block-rule geo data unavailable; omitting that list (node keeps running)"
                    );
                    Ok(None)
                }
            }
        }
    }

    async fn load_uncached(&mut self, spec: &GeoSpec) -> anyhow::Result<Arc<Vec<HeadlessRule>>> {
        tokio::fs::create_dir_all(&self.dir)
            .await
            .with_context(|| format!("create geo data dir {}", self.dir.display()))?;
        let path = self.dir.join(&spec.file_name);
        let meta = tokio::fs::metadata(&path).await.ok();
        let fingerprint = meta.as_ref().and_then(fingerprint_of);
        let stale = match &meta {
            Some(meta) => meta
                .modified()
                .ok()
                .and_then(|modified| SystemTime::now().duration_since(modified).ok())
                .is_none_or(|age| age > GEO_STALE_AFTER),
            None => true,
        };
        if !stale && !self.force_refresh {
            // Fresh file: serve the shared parsed set when another
            // build (or node) already parsed this exact file.
            if let Some(fingerprint) = fingerprint
                && let Some(rules) = cached_geo(&path, fingerprint)
            {
                return Ok(rules);
            }
            if let Ok(bytes) = crate::file_read::read_capped(&path, MAX_GEO_BYTES).await {
                match parse_geo(&bytes, spec) {
                    Ok(rules) => {
                        if let Some(fingerprint) = fingerprint {
                            store_geo_cache(&path, fingerprint, &rules);
                        }
                        return Ok(rules);
                    }
                    Err(error) => {
                        warn!(file = %spec.file_name, %error, "cached geo data is corrupt; re-downloading");
                    }
                }
            }
        }
        let existing = crate::file_read::read_capped(&path, MAX_GEO_BYTES)
            .await
            .ok();
        match download_geo(spec).await {
            Ok(bytes) => {
                let rules = parse_geo(&bytes, spec)?;
                if existing.as_deref() != Some(bytes.as_slice()) {
                    write_atomic(&path, &bytes).await?;
                    self.changed = true;
                } else {
                    // Refresh mtime so the weekly check does not
                    // re-download identical content every hour.
                    let _ = write_atomic(&path, &bytes).await;
                }
                if let Some(fingerprint) = file_fingerprint(&path).await {
                    store_geo_cache(&path, fingerprint, &rules);
                }
                Ok(rules)
            }
            Err(error) => match &existing {
                Some(bytes) => {
                    warn!(
                        file = %spec.file_name,
                        %error,
                        "geo download failed; keeping previous data"
                    );
                    parse_geo(bytes, spec)
                }
                None => Err(error),
            },
        }
    }
}

fn parse_geo(bytes: &[u8], spec: &GeoSpec) -> anyhow::Result<Arc<Vec<HeadlessRule>>> {
    ensure!(
        bytes.len() <= MAX_GEO_BYTES,
        "geo data {} is too large ({} bytes)",
        spec.file_name,
        bytes.len()
    );
    let rules = ::aerion::srs::parse_srs(bytes)
        .with_context(|| format!("parse geo data {}", spec.file_name))?;
    ensure!(
        !rules.is_empty(),
        "geo data {} contains no rules",
        spec.file_name
    );
    Ok(Arc::new(rules))
}

/// A geo fetch failure. Both variants are fatal to the refresh
/// (previous data is kept); the distinction is diagnostic only.
/// The sole downgrade is a sidecar 404 (no sidecar published),
/// handled by the caller — retained semantics, see audit7
/// merged.md.
#[derive(Debug)]
enum GeoFetchError {
    Fatal(anyhow::Error),
    Transient(anyhow::Error),
}

impl GeoFetchError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Fatal(error) | Self::Transient(error) => error,
        }
    }
}

struct GeoFetch {
    status: reqwest::StatusCode,
    body: Vec<u8>,
    read_complete: bool,
}

/// Whether a hop's resolved addresses may include blocked
/// (private/loopback/reserved) IPs, and the resulting
/// operator-allowance state.
///
/// Semantics: the initial URL is operator-configured, so a
/// private initial target (intranet mirror) is allowed but
/// logged by the caller. A redirect is upstream-controlled:
/// landing on a different host or port must resolve entirely to
/// public addresses, and even a same-authority redirect must
/// not rebind a public initial host to a private address. Only
/// a same host+port redirect from an initially-private target
/// inherits the operator's allowance.
fn geo_hop_private_allowed(
    is_initial: bool,
    same_authority_as_initial: bool,
    initial_private_allowed: bool,
    any_blocked: bool,
) -> Result<bool, &'static str> {
    if is_initial {
        return Ok(any_blocked);
    }
    if any_blocked && !(same_authority_as_initial && initial_private_allowed) {
        return Err("redirected to a blocked private/loopback address");
    }
    Ok(initial_private_allowed)
}

fn geo_host_is_localhost(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost")
}

/// Resolve one hop's host, validate it, and return the addresses
/// to pin the connection to. Pinning the validated addresses
/// (instead of letting reqwest re-resolve) closes the DNS
/// rebinding TOCTOU between check and connect. IP literals need
/// no pin (`None`): reqwest dials the literal itself.
async fn resolve_geo_hop(
    url: &reqwest::Url,
    is_initial: bool,
    initial_authority: &(String, u16),
    initial_private_allowed: bool,
) -> Result<(Option<Vec<SocketAddr>>, bool), GeoFetchError> {
    let host = url.host_str().ok_or_else(|| {
        GeoFetchError::Fatal(anyhow::anyhow!("geo download URL {url} has no host"))
    })?;
    let port = url.port_or_known_default().unwrap_or(443);
    let literal = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .ok();
    let (addrs, pin) = match literal {
        Some(ip) => (vec![SocketAddr::new(ip, port)], None),
        None => {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
                .await
                .map_err(|error| {
                    GeoFetchError::Transient(
                        anyhow::Error::from(error)
                            .context(format!("resolve geo download host {host}")),
                    )
                })?
                .collect();
            if resolved.is_empty() {
                return Err(GeoFetchError::Transient(anyhow::anyhow!(
                    "geo download host {host} resolved to no addresses"
                )));
            }
            (resolved.clone(), Some(resolved))
        }
    };
    let any_blocked = geo_host_is_localhost(host)
        || addrs
            .iter()
            .any(|addr| crate::dns_override::ip_blocked_pub(addr.ip()));
    // audit15 L-10: initial hop with MIXED public+private
    // answers must pin only the public ones; private allowance
    // is for an all-private operator intranet mirror, not a
    // rebinding answer smuggled alongside a public one.
    let (pin, any_blocked) = if is_initial && any_blocked && pin.is_some() {
        let public: Vec<SocketAddr> = addrs
            .iter()
            .copied()
            .filter(|addr| !crate::dns_override::ip_blocked_pub(addr.ip()))
            .collect();
        if public.is_empty() || geo_host_is_localhost(host) {
            (pin, any_blocked)
        } else {
            warn!(
                host,
                "geo download initial URL resolves to mixed public/private addresses; pinning public only"
            );
            (Some(public), false)
        }
    } else {
        (pin, any_blocked)
    };
    let same_authority =
        host.eq_ignore_ascii_case(&initial_authority.0) && port == initial_authority.1;
    let private_allowed = geo_hop_private_allowed(
        is_initial,
        same_authority,
        initial_private_allowed,
        any_blocked,
    )
    .map_err(|reason| {
        GeoFetchError::Fatal(anyhow::anyhow!("geo download {url} {reason} (host {host})"))
    })?;
    if is_initial && any_blocked {
        // Operator-chosen initial URL: allowed, but never silent.
        warn!(
            host,
            "geo download initial URL resolves to a private/loopback address; \
             allowing it as operator-configured (redirects away from it are still blocked)"
        );
    }
    Ok((pin, private_allowed))
}

#[cfg(test)]
thread_local! {
    static TEST_ALLOW_LOOPBACK_HTTP: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn test_allow_loopback_http() -> bool {
    TEST_ALLOW_LOOPBACK_HTTP.with(|flag| flag.get())
}

#[cfg(not(test))]
fn test_allow_loopback_http() -> bool {
    false
}

/// Fetch `initial_url` with manual redirect handling: every hop
/// is scheme/host/address validated *before* connecting (the
/// old code let reqwest follow redirects and only inspected the
/// final URL, after the request had already hit a possibly
/// private target, and never checked what the hostname
/// resolved to). At most 5 redirects, https only, body capped
/// at `cap` bytes, one 120s deadline across all hops.
async fn fetch_geo_url(
    initial_url: &str,
    cap: usize,
    label: &str,
) -> Result<GeoFetch, GeoFetchError> {
    let mut url = reqwest::Url::parse(initial_url).map_err(|error| {
        GeoFetchError::Fatal(
            anyhow::Error::from(error).context(format!("parse geo download URL {initial_url}")),
        )
    })?;
    let initial_host = url.host_str().unwrap_or_default().to_string();
    let initial_authority = (
        initial_host.clone(),
        url.port_or_known_default().unwrap_or(443),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let mut initial_private_allowed = false;
    for hop in 0..=5usize {
        // Test-only escape hatch, opt-in per test thread: the
        // fetch tests serve a real >4KiB body from a loopback
        // mock, which cannot present a publicly trusted TLS
        // certificate. Compiled out of every non-test build and
        // off unless a test explicitly enables it, so the
        // non-https rejection test still sees production rules.
        let test_loopback_http = test_allow_loopback_http()
            && url.scheme() == "http"
            && url
                .host_str()
                .is_some_and(|host| matches!(host, "127.0.0.1" | "::1" | "[::1]"));
        if url.scheme() != "https" && !test_loopback_http {
            return Err(GeoFetchError::Fatal(anyhow::anyhow!(
                "geo download {initial_url} {} to a non-https URL {url}",
                if hop == 0 { "uses" } else { "redirected" }
            )));
        }
        // Fixed geo specs stay on their original host (a
        // compromised/misconfigured upstream must not bounce the
        // node elsewhere); operator rule_set URLs may redirect
        // to another public host (CDNs do this legitimately).
        if initial_host.eq_ignore_ascii_case("raw.githubusercontent.com")
            && !url
                .host_str()
                .is_some_and(|host| host.eq_ignore_ascii_case("raw.githubusercontent.com"))
        {
            return Err(GeoFetchError::Fatal(anyhow::anyhow!(
                "geo download {initial_url} redirected to unexpected host {}",
                url.host_str().unwrap_or("<none>")
            )));
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(GeoFetchError::Transient(anyhow::anyhow!(
                "download {initial_url} timed out"
            )));
        }
        // DNS resolution shares the fetch deadline (reqwest's
        // timeout used to cover it when it resolved itself).
        let (pin, private_allowed) = tokio::time::timeout(
            remaining,
            resolve_geo_hop(&url, hop == 0, &initial_authority, initial_private_allowed),
        )
        .await
        .map_err(|_| {
            GeoFetchError::Transient(anyhow::anyhow!(
                "resolve geo download host for {initial_url} timed out"
            ))
        })??;
        if hop == 0 {
            initial_private_allowed = private_allowed;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(GeoFetchError::Transient(anyhow::anyhow!(
                "download {initial_url} timed out"
            )));
        }
        let mut builder = reqwest::Client::builder()
            .timeout(remaining)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("rsnode-geo/1");
        if let Some(addrs) = &pin {
            // Connect only to the validated addresses; TLS SNI
            // and certificate checks still use the hostname.
            builder = builder.resolve_to_addrs(url.host_str().unwrap_or_default(), addrs);
        }
        let client = builder.build().map_err(|error| {
            GeoFetchError::Transient(
                anyhow::Error::from(error).context("build geo download client"),
            )
        })?;
        let mut response = client.get(url.clone()).send().await.map_err(|error| {
            GeoFetchError::Transient(
                anyhow::Error::from(error).context(format!("download {initial_url}")),
            )
        })?;
        let status = response.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
            && let Some(location) = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
        {
            if hop == 5 {
                return Err(GeoFetchError::Fatal(anyhow::anyhow!(
                    "geo download {initial_url} exceeded 5 redirects"
                )));
            }
            url = url.join(location).map_err(|error| {
                GeoFetchError::Fatal(anyhow::Error::from(error).context(format!(
                    "geo download {initial_url} bad redirect {location:?}"
                )))
            })?;
            continue;
        }
        if !status.is_success() {
            return Ok(GeoFetch {
                status,
                body: Vec::new(),
                read_complete: true,
            });
        }
        if let Some(length) = response.content_length()
            && length > cap as u64
        {
            return Err(GeoFetchError::Fatal(anyhow::anyhow!(
                "geo data {label} is too large ({length} bytes)"
            )));
        }
        let mut body = Vec::new();
        let mut read_complete = true;
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    push_capped_chunk(&mut body, &chunk, cap, label)
                        .map_err(GeoFetchError::Fatal)?;
                }
                Ok(None) => break,
                Err(_) => {
                    read_complete = false;
                    break;
                }
            }
        }
        return Ok(GeoFetch {
            status,
            body,
            read_complete,
        });
    }
    unreachable!("redirect loop returns within 6 hops")
}

async fn download_geo(spec: &GeoSpec) -> anyhow::Result<Vec<u8>> {
    let fetch = fetch_geo_url(&spec.url, MAX_GEO_BYTES, &spec.file_name)
        .await
        .map_err(GeoFetchError::into_anyhow)?;
    ensure!(
        fetch.status.is_success(),
        "geo download {} returned {}",
        spec.url,
        fetch.status
    );
    ensure!(
        fetch.read_complete,
        "read geo download {} failed mid-body",
        spec.url
    );
    let bytes = fetch.body;
    // Verify the published sha256 sidecar when the upstream provides
    // one. Absence (404 — verified live: the SagerNet geosite
    // sidecar 404s) is not fatal, but a sidecar that answers
    // yet is unusable — success with no valid hash, incomplete
    // read, non-404 error status, transient fetch failure — is
    // fatal to the download and the caller keeps the previous
    // geo data: treating those as "no sidecar" let a hostile or
    // broken upstream downgrade away checksum verification by
    // corrupting only the sidecar response.
    // The sidecar body is streamed under a 4 KiB cap instead of
    // `text()`: a hostile or broken upstream answering the sidecar
    // URL with an unbounded body must not be allocated whole.
    // Oversize is fatal to the download (the caller keeps the
    // previous geo data), not treated as "no sidecar" — otherwise
    // padding the sidecar would silently downgrade away checksum
    // verification of the payload. A blocked/non-https sidecar
    // redirect is fatal for the same reason; only transient
    // fetch failures keep the sidecar-optional behaviour.
    let sidecar_label = format!("{} sha256 sidecar", spec.file_name);
    match fetch_geo_url(
        &format!("{}.sha256", spec.url),
        MAX_SIDECAR_BYTES,
        &sidecar_label,
    )
    .await
    {
        Ok(sidecar) if sidecar.status == reqwest::StatusCode::NOT_FOUND => {
            // No sidecar published for this file.
        }
        Ok(sidecar) if sidecar.status.is_success() && sidecar.read_complete => {
            let expected = sidecar_expected_hash(&sidecar.body).with_context(|| {
                format!(
                    "geo data {} sha256 sidecar is present but contains no valid hash; keeping previous data",
                    spec.file_name
                )
            })?;
            use sha2::Digest;
            let actual = hex::encode(sha2::Sha256::digest(&bytes));
            ensure!(
                actual.eq_ignore_ascii_case(expected),
                "geo data {} sha256 mismatch",
                spec.file_name
            );
        }
        Ok(sidecar) => {
            bail!(
                "geo data {} sha256 sidecar fetch returned {} (complete={}); keeping previous data",
                spec.file_name,
                sidecar.status,
                sidecar.read_complete
            );
        }
        Err(error) => return Err(error.into_anyhow()),
    }
    Ok(bytes)
}

/// Append one streamed chunk, rejecting (without appending) any
/// chunk that would cross `cap`, so a chunked or
/// lying-Content-Length body is bounded exactly like a
/// declared-oversize one. The cap is the caller's: the geo
/// payload streams under `MAX_GEO_BYTES`, its sha256 sidecar
/// under `MAX_SIDECAR_BYTES`. (This once hardcoded the sidecar
/// cap for both, which killed every real geo download >4KiB.)
fn push_capped_chunk(
    body: &mut Vec<u8>,
    chunk: &[u8],
    cap: usize,
    label: &str,
) -> anyhow::Result<()> {
    ensure!(
        body.len()
            .checked_add(chunk.len())
            .is_some_and(|total| total <= cap),
        "geo data {label} exceeds size limit ({cap} bytes)"
    );
    body.extend_from_slice(chunk);
    Ok(())
}

/// Sidecar-cap specialization kept for the chunk-cap unit test.
#[cfg(test)]
fn push_sidecar_chunk(body: &mut Vec<u8>, chunk: &[u8], file_name: &str) -> anyhow::Result<()> {
    push_capped_chunk(body, chunk, MAX_SIDECAR_BYTES, file_name)
}

/// First whitespace-separated token of a sidecar body, when it is
/// exactly a 64-char hex sha256. Anything else (HTML error page,
/// empty body) is an invalid sidecar and fails the download.
fn sidecar_expected_hash(body: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(body).ok()?;
    let expected = text.split_whitespace().next()?;
    (expected.len() == 64 && expected.chars().all(|c| c.is_ascii_hexdigit())).then_some(expected)
}

async fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nonce = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("srs.tmp-{}-{unique}-{nonce}", std::process::id()));
    // create_new: never follow a pre-planted symlink at the tmp
    // path.
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .await
        .with_context(|| format!("write {}", tmp.display()))?;
    use tokio::io::AsyncWriteExt;
    // On any failure after the tmp file exists, remove it:
    // repeated failed geo writes must not accumulate tmp
    // residue in the geo directory. (A create_new failure
    // above returns before this point and never deletes a
    // file this call did not create.)
    let result = async {
        file.write_all(bytes).await?;
        // Geo data is public and read by the service user, who
        // may differ from the writer: explicit 0644 instead of
        // whatever the process umask left.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o644))
                .await?;
        }
        file.sync_all().await?;
        drop(file);
        tokio::fs::rename(&tmp, path)
            .await
            .with_context(|| format!("rename {} to {}", tmp.display(), path.display()))?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    result
}

// ---------------------------------------------------------------------
// Outbounds
// ---------------------------------------------------------------------

enum CompiledClient {
    /// Sing-box-shaped outbound JSON (kept unparsed so chaining can
    /// rewrite the server address to the chain relay).
    SingBox(Value),
    /// WireGuard outbound JSON in any accepted shape.
    WireGuard(Value),
}

struct CompiledOutbound {
    tag: String,
    /// `None` for direct/block builtins (route listener only).
    client: Option<CompiledClient>,
    /// Builtin decision when `client` is `None`.
    builtin: Option<RouteDecision>,
    /// Chain target tag (`proxy_tag`/`detour`/`proxySettings.tag`):
    /// this outbound's server connection is dialed through that
    /// outbound, xbnode chaining semantics.
    chain: Option<String>,
}

/// Extract the chain target from any of the shapes xbnode accepts.
/// Conflicting or malformed chain fields fail loudly.
fn extract_chain(
    index: usize,
    tag: &str,
    object: &Map<String, Value>,
) -> anyhow::Result<Option<String>> {
    let mut chain: Option<String> = None;
    let mut set_chain = |value: &str| -> anyhow::Result<()> {
        let value = value.trim().to_string();
        ensure!(
            !value.is_empty(),
            "custom_outbounds[{index}] ({tag}) chain tag is empty"
        );
        if let Some(existing) = &chain {
            ensure!(
                existing.eq_ignore_ascii_case(&value),
                "custom_outbounds[{index}] ({tag}) has conflicting chain tags {existing:?} and {value:?}"
            );
        } else {
            chain = Some(value);
        }
        Ok(())
    };
    for field in ["proxy_tag", "proxyTag", "detour"] {
        match object.get(field) {
            None | Some(Value::Null) => {}
            Some(Value::String(value)) if value.trim().is_empty() => {}
            Some(Value::String(value)) => set_chain(value)?,
            Some(other) => {
                bail!("custom_outbounds[{index}] ({tag}) {field} must be a string, got {other}")
            }
        }
    }
    match object.get("proxySettings") {
        None | Some(Value::Null) => {}
        Some(Value::String(text)) if text.trim().is_empty() => {}
        Some(Value::Array(items)) if items.iter().all(|v| !value_has_data(v)) => {}
        Some(Value::Object(settings)) => {
            for key in settings.keys() {
                ensure!(
                    key == "tag",
                    "custom_outbounds[{index}] ({tag}) proxySettings.{key} is not supported"
                );
            }
            match settings.get("tag") {
                None | Some(Value::Null) => {}
                Some(Value::String(value)) if value.trim().is_empty() => {}
                Some(Value::String(value)) => set_chain(value)?,
                Some(other) => bail!(
                    "custom_outbounds[{index}] ({tag}) proxySettings.tag must be a string, got {other}"
                ),
            }
        }
        Some(other) => {
            bail!("custom_outbounds[{index}] ({tag}) proxySettings must be an object, got {other}")
        }
    }
    Ok(chain)
}

/// Validate chain targets: known tag or builtin direct/block, no
/// self-reference, no cycles (xbnode does not check cycles; a cycle
/// here would loop dials forever, so it fails apply loudly).
fn validate_chains(outbounds: &[CompiledOutbound]) -> anyhow::Result<()> {
    let by_tag: BTreeMap<String, &CompiledOutbound> = outbounds
        .iter()
        .map(|outbound| (outbound.tag.to_ascii_lowercase(), outbound))
        .collect();
    for outbound in outbounds {
        let Some(chain) = &outbound.chain else {
            continue;
        };
        ensure!(
            !chain.eq_ignore_ascii_case(&outbound.tag),
            "custom outbound {:?} chains to itself",
            outbound.tag
        );
        if matches!(outbound.builtin, Some(RouteDecision::Block)) {
            bail!(
                "custom outbound {:?} is a block outbound and cannot be chained",
                outbound.tag
            );
        }
        // Walk the chain; builtin direct/block terminates it.
        let mut seen = BTreeSet::new();
        seen.insert(outbound.tag.to_ascii_lowercase());
        let mut current = chain.clone();
        loop {
            let key = current.to_ascii_lowercase();
            if !seen.insert(key.clone()) {
                bail!(
                    "custom outbound {:?} chain cycles through {:?}",
                    outbound.tag,
                    current
                );
            }
            match by_tag.get(&key) {
                Some(target) => match &target.chain {
                    Some(next) => current = next.clone(),
                    None => break,
                },
                None => {
                    ensure!(
                        matches!(
                            key.as_str(),
                            "direct" | "freedom" | "block" | "reject" | "blackhole"
                        ),
                        "custom outbound {:?} chains to unknown outbound {:?}",
                        outbound.tag,
                        current
                    );
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Placeholder test matching Aerion common::value_has_data:
/// null / empty string / recursively empty containers carry no
/// setting; explicit false/0 do.
pub(crate) fn value_has_data_pub(value: &Value) -> bool {
    value_has_data(value)
}

/// audit22 L06: panel alias double-write coalescing (Flux /
/// Sudoku settings). Placeholder twins drop, equal values
/// merge, conflicting values fail loud -- instead of serde
/// duplicate-field rejecting the whole node.
pub(crate) fn coalesce_json_aliases(
    object: &mut Map<String, Value>,
    groups: &[(&str, &[&str])],
) -> anyhow::Result<()> {
    fn agree(canonical: &str, a: &Value, b: &Value) -> bool {
        if a == b {
            return true;
        }
        // audit24 L04: single-element array vs scalar agrees
        // even for strict fields (inner value still exact).
        match (a, b) {
            (Value::Array(items), other) | (other, Value::Array(items)) if items.len() == 1 => {
                return agree(canonical, &items[0], other);
            }
            _ => {}
        }
        // audit23 L06: credential/path/host canonicals compare
        // exactly -- trim/yes-equivalence must not swallow
        // whitespace in a private key or path.
        const STRICT: &[&str] = &[
            "private_key",
            "http_path",
            "path",
            "custom_table",
            "connect_host",
            "sni",
            "cert_path",
            "key_path",
            "listen_ip",
            "http_host",
            "server",
            "host",
            "key",
            "password",
            "uuid",
            "token",
            "secret",
            // audit24 L04: Sudoku path/host/table fields exact.
            "path_root",
            "http_mask_host",
            "custom_tables",
        ];
        if STRICT.contains(&canonical) {
            return false;
        }
        // Single-element array vs scalar (connect_ports: [443]
        // vs port: 443) agrees like the mihomo surface.
        match (a, b) {
            (Value::Object(x), Value::Object(y)) => {
                if canonical == "http_headers" {
                    // audit25 L02: header names agree across
                    // case/-/_ spellings.
                    fn norm(m: &Map<String, Value>) -> std::collections::BTreeMap<String, &Value> {
                        m.iter()
                            .map(|(k, v)| (k.to_ascii_lowercase().replace('_', "-"), v))
                            .collect::<std::collections::BTreeMap<_, _>>()
                    }
                    // audit26 L02: same-map header name collision
                    // ("X-A"/"x_a") must not silently drop a value.
                    if norm(x).len() != x.len() || norm(y).len() != y.len() {
                        return false;
                    }
                    let (x, y) = (norm(x), norm(y));
                    return x.len() == y.len()
                        && x.iter()
                            .all(|(k, v)| y.get(k).is_some_and(|w| agree(canonical, v, w)));
                }
                return x.len() == y.len()
                    && x.iter()
                        .all(|(k, v)| y.get(k).is_some_and(|w| agree(canonical, v, w)));
            }
            (Value::Array(x), Value::Array(y)) => {
                return x.len() == y.len() && x.iter().zip(y).all(|(v, w)| agree(canonical, v, w));
            }
            _ => {}
        }
        const BOOL_CANONICALS: &[&str] = &[
            "enabled",
            "insecure",
            "skip_cert_verify",
            "tls_binding",
            "udp",
            "allow_insecure_panel",
            // audit24 L04: Sudoku bool canonicals.
            "enable_pure_downlink",
            "http_mask",
            "http_mask_tls",
            "multiplex",
        ];
        match (a, b) {
            // audit24 L04: non-strict string spellings agree
            // modulo surrounding whitespace (single-write
            // parsers trim them: transport/ip_version).
            (Value::String(x), Value::String(y)) => {
                let (x, y) = (x.trim(), y.trim());
                if x == y {
                    return true;
                }
                const ENUM_CANONICALS: &[&str] = &[
                    "transport",
                    "network",
                    "ip_version",
                    "ip_strategy",
                    "http_mode",
                    "cert_mode",
                    "aead",
                    "table_type",
                    "http_mask_mode",
                    "mode",
                    "type",
                ];
                if ENUM_CANONICALS.contains(&canonical) && x.eq_ignore_ascii_case(y) {
                    return true;
                }
                if BOOL_CANONICALS.contains(&canonical) {
                    let polarity = |s: &str| match s.to_ascii_lowercase().as_str() {
                        "true" | "yes" | "on" | "1" => Some(true),
                        "false" | "no" | "off" | "0" => Some(false),
                        _ => None,
                    };
                    if let (Some(px), Some(py)) = (polarity(x), polarity(y)) {
                        return px == py;
                    }
                }
                // Float spellings: "1e2" vs "100.0" -- numeric
                // canonicals only (audit26 L02: transport/network
                // string fields must not float-agree).
                const NUMERIC_CANONICALS: &[&str] = &[
                    "weight",
                    "port",
                    "connect_port",
                    "connect_ports",
                    "mtu",
                    "interval",
                    "timeout",
                    "speed_limit",
                    "device_limit",
                ];
                NUMERIC_CANONICALS.contains(&canonical)
                    && (x.contains(['.', 'e', 'E']) || y.contains(['.', 'e', 'E']))
                    && x.parse::<f64>()
                        .is_ok_and(|v| v.is_finite() && y.parse::<f64>().is_ok_and(|w| v == w))
            }
            // String vs number: canonical numeric spelling only
            // (surrounding whitespace trimmed like single-write).
            (Value::String(t), Value::Number(n)) | (Value::Number(n), Value::String(t)) => {
                let t = t.trim();
                t.parse::<i64>().is_ok_and(|v| v.to_string() == t)
                    && n.as_i64() == t.parse::<i64>().ok()
                    || (matches!(
                        canonical,
                        "weight"
                            | "port"
                            | "connect_port"
                            | "connect_ports"
                            | "mtu"
                            | "interval"
                            | "timeout"
                    ) && t.contains(['.', 'e', 'E'])
                        && t.parse::<f64>()
                            .is_ok_and(|v| v.is_finite() && n.as_f64().is_some_and(|m| v == m)))
            }
            (Value::String(t), Value::Bool(flag)) | (Value::Bool(flag), Value::String(t)) => {
                // audit24 L04: http_headers values stringify
                // bool/number on single-write, so agree likewise.
                (canonical == "http_headers" && t.trim() == flag.to_string())
                    || BOOL_CANONICALS.contains(&canonical)
                        && matches!(
                            (t.trim().to_ascii_lowercase().as_str(), flag),
                            ("true" | "yes" | "on" | "1", true)
                                | ("false" | "no" | "off" | "0", false)
                        )
            }
            (Value::Number(n), Value::Bool(flag)) | (Value::Bool(flag), Value::Number(n)) => {
                BOOL_CANONICALS.contains(&canonical) && n.as_i64() == Some(i64::from(*flag))
            }
            _ => false,
        }
    }
    for (canonical, keys) in groups {
        let mut chosen: Option<Value> = None;
        for key in *keys {
            if let Some(value) = object.remove(*key)
                && value_has_data(&value)
            {
                if let Some(existing) = &chosen {
                    ensure!(
                        agree(canonical, existing, &value),
                        "conflicting values for {canonical} aliases {keys:?}; keep one"
                    );
                    if matches!(existing, Value::Array(items) if items.len() == 1)
                        && !matches!(value, Value::Array(_))
                    {
                        chosen = Some(value);
                    }
                } else {
                    chosen = Some(value);
                }
            }
        }
        if let Some(value) = chosen {
            object.insert((*canonical).to_string(), value);
        }
    }
    Ok(())
}

fn value_has_data(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(_) | Value::Number(_) => true,
        Value::String(text) => !text.trim().is_empty(),
        Value::Array(items) => items.iter().any(value_has_data),
        Value::Object(object) => object.values().any(value_has_data),
    }
}

/// Reject keys outside `allowed` that carry data (audit15
/// M-D); placeholders are exempt like everywhere else.
fn ensure_only_keys(
    index: usize,
    owner: &str,
    object: &Map<String, Value>,
    allowed: &[&str],
) -> anyhow::Result<()> {
    for (key, value) in object {
        if !allowed.contains(&key.as_str()) {
            // audit26 M8: explicit empty `users` container is not
            // a placeholder twin; it must not vanish beside a
            // credential (trojan/ss).
            ensure!(
                !(key == "users" && !value.is_null()),
                "custom_outbounds[{index}] {owner}.users is not supported for this protocol; remove it"
            );
            ensure!(
                !value_has_data(value),
                "custom_outbounds[{index}] {owner}.{key} is not supported"
            );
        }
    }
    Ok(())
}

/// audit26 M6: written placeholder condition beside real ones
/// must fail loud (null/absent only counts as absent).
fn reject_placeholder_conditions(
    owner: &str,
    object: &Map<String, Value>,
    keys: &[&str],
) -> anyhow::Result<()> {
    for key in keys {
        if let Some(value) = object.get(*key).filter(|v| !v.is_null()) {
            // audit27: regex/keyword values legitimately
            // contain ",," -- the comma-placeholder shape
            // only applies to comma-list fields/entries.
            let comma_placeholder = |text: &str| {
                !matches!(*key, "domain_regex" | "domain_keyword")
                    && !text.starts_with("regexp:")
                    && !text.starts_with("keyword:")
                    && text.contains(',')
                    && text.split(',').any(|s| s.trim().is_empty())
            };
            let placeholder = !value_has_data(value)
                || matches!(value, Value::Array(items) if items.iter().any(|i| !value_has_data(i)))
                || matches!(value, Value::String(text) if comma_placeholder(text))
                || matches!(value, Value::Array(items) if items.iter().any(|i| matches!(i, Value::String(text) if comma_placeholder(text))));
            ensure!(
                !placeholder,
                "{owner} {key} is written as a placeholder; remove it or give it a value"
            );
        }
    }
    Ok(())
}

/// audit26 M6: bool field written as placeholder (""/[]/{})
/// is loud, not false. Null/absent = None.
fn strict_bool_field_loud_placeholder(
    owner: &str,
    object: &Map<String, Value>,
    key: &str,
) -> anyhow::Result<Option<bool>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => bail!("{owner}.{key} must be a boolean"),
    }
}

/// audit16 M3/M4: a known field present with data must have
/// the right type; placeholders (null/empty) stay exempt.
/// Previously string_field/as_bool silently read wrong types
/// as absent/default, so e.g. invert:"true" read as false and
/// wsSettings:"/path" read as an empty block.
fn strict_string_field(
    owner: &str,
    object: &Map<String, Value>,
    key: &str,
) -> anyhow::Result<Option<String>> {
    match object.get(key) {
        None => Ok(None),
        Some(value) if !value_has_data(value) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.trim().to_string())),
        Some(_) => bail!("{owner}.{key} must be a string"),
    }
}

fn strict_bool_field(
    owner: &str,
    object: &Map<String, Value>,
    key: &str,
) -> anyhow::Result<Option<bool>> {
    match object.get(key) {
        None => Ok(None),
        Some(value) if !value_has_data(value) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => bail!("{owner}.{key} must be a boolean"),
    }
}

fn strict_object_block(
    owner: &str,
    object: &Map<String, Value>,
    key: &str,
) -> anyhow::Result<Map<String, Value>> {
    match object.get(key) {
        None => Ok(Map::new()),
        Some(value) if !value_has_data(value) => Ok(Map::new()),
        Some(Value::Object(block)) => Ok(block.clone()),
        Some(_) => bail!("{owner}.{key} must be an object"),
    }
}

fn compile_outbounds(values: &[Value]) -> anyhow::Result<Vec<CompiledOutbound>> {
    ensure!(
        values.len() <= 256,
        "too many custom_outbounds ({})",
        values.len()
    );
    let mut outbounds = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, value) in values.iter().enumerate() {
        let outbound = compile_outbound(index, value)?;
        ensure!(
            seen.insert(outbound.tag.to_ascii_lowercase()),
            "custom_outbounds[{index}].tag duplicates {:?}",
            outbound.tag
        );
        outbounds.push(outbound);
    }
    validate_chains(&outbounds)?;
    Ok(outbounds)
}

fn compile_outbound(index: usize, value: &Value) -> anyhow::Result<CompiledOutbound> {
    // audit21 L06: panel custom_outbounds get the same
    // placeholder cleaning as a sing-box file outbound.
    let mut cleaned = value.clone();
    ::aerion::config::clean_json_placeholders(&mut cleaned);
    let value = &cleaned;
    let object = value
        .as_object()
        .with_context(|| format!("custom_outbounds[{index}] must be an object"))?;
    let owner = format!("custom_outbounds[{index}]");
    let tag = strict_string_field(&owner, object, "tag")?
        .with_context(|| format!("custom_outbounds[{index}].tag is required"))?;
    // Wrong-typed type/protocol must not silently pick a shape.
    let _ = strict_string_field(&owner, object, "type")?;
    let _ = strict_string_field(&owner, object, "protocol")?;
    ensure!(!tag.is_empty(), "custom_outbounds[{index}].tag is empty");
    let chain = extract_chain(index, &tag, object)?;
    let kind_hint = string_field(object, "type")
        .or_else(|| string_field(object, "protocol"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    if kind_hint == "wireguard" {
        // Chain fields are consumed above (chain relay rewrites
        // the endpoint at spawn); strip them so Aerion does not
        // see an unsupported detour it would have to refuse.
        let mut object = object.clone();
        object.remove("proxy_tag");
        object.remove("proxyTag");
        object.remove("detour");
        object.remove("proxySettings");
        let value = Value::Object(object);
        // Validate now so a bad outbound fails apply, not the
        // first connection. The real listen address is assigned
        // at spawn.
        ::aerion::WireGuardClientConfig::from_json(
            &value,
            "127.0.0.1:9".parse().expect("static addr"),
        )
        .with_context(|| format!("custom_outbounds[{index}] ({tag})"))?;
        return Ok(CompiledOutbound {
            tag,
            client: Some(CompiledClient::WireGuard(value)),
            builtin: None,
            chain,
        });
    }
    let singbox = if let Some(kind) = string_field(object, "type") {
        // Raw sing-box outbound: pass through, minus chain fields.
        let mut object = object.clone();
        object.remove("proxy_tag");
        object.remove("proxyTag");
        object.remove("detour");
        object.remove("proxySettings");
        normalize_singbox_outbound(&kind, &mut object, index)?;
        Value::Object(object)
    } else if let Some(protocol) = string_field(object, "protocol") {
        structured_to_singbox(index, &tag, &protocol, object)?
    } else {
        bail!("custom_outbounds[{index}] ({tag}) has neither type nor protocol");
    };
    let kind = singbox
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if kind == "direct" || kind == "block" {
        // audit15 M-C: raw direct/block/freedom/blackhole used
        // to bypass all field validation; dial fields
        // (domain_resolver/interface_name/routing_mark/
        // domainStrategy/settings/...) were silently dropped
        // and traffic went out the default interface/resolver.
        // Placeholder values (null/empty) are exempt, matching
        // Aerion's ensure_no_extra_fields.
        if let Some(object) = singbox.as_object() {
            for (key, value) in object {
                if matches!(key.as_str(), "type" | "tag") {
                    continue;
                }
                ensure!(
                    !value_has_data(value),
                    "custom_outbounds[{index}] ({tag}) {kind} outbound has unsupported field {key}"
                );
            }
        }
        return Ok(CompiledOutbound {
            tag,
            client: None,
            builtin: Some(if kind == "block" {
                RouteDecision::Block
            } else {
                RouteDecision::Direct
            }),
            chain,
        });
    }
    // Validate conversion now so a bad outbound fails apply, not
    // the first connection.
    let outbound: ::aerion::SingBoxOutbound = serde_json::from_value(singbox.clone())
        .with_context(|| format!("custom_outbounds[{index}] ({tag}) is not a valid outbound"))?;
    outbound
        .to_client_config("127.0.0.1:9".parse().expect("static addr"))
        .with_context(|| format!("custom_outbounds[{index}] ({tag})"))?;
    Ok(CompiledOutbound {
        tag,
        client: Some(CompiledClient::SingBox(singbox)),
        builtin: None,
        chain,
    })
}

fn normalize_singbox_outbound(
    kind: &str,
    object: &mut Map<String, Value>,
    index: usize,
) -> anyhow::Result<()> {
    match kind.to_ascii_lowercase().as_str() {
        "freedom" => {
            object.insert("type".into(), json!("direct"));
        }
        "blackhole" => {
            object.insert("type".into(), json!("block"));
        }
        "wireguard" => {
            bail!("custom_outbounds[{index}] wireguard outbound must be top-level")
        }
        _ => {}
    }
    // audit16 M3: port/serverPort/server_port double-writes
    // with differing data bail instead of silently dropping
    // one; a placeholder server_port no longer shields a real
    // port from the direct/block extra-field check.
    let mut ports: Vec<Value> = Vec::new();
    for key in ["port", "serverPort", "server_port"] {
        if let Some(value) = object.remove(key)
            && value_has_data(&value)
        {
            ensure!(
                value.is_number(),
                "custom_outbounds[{index}].{key} must be a number"
            );
            if !ports.contains(&value) {
                ports.push(value);
            }
        }
    }
    ensure!(
        ports.len() <= 1,
        "custom_outbounds[{index}] has conflicting port/server_port values"
    );
    if let Some(port) = ports.pop() {
        object.insert("server_port".into(), port);
    }
    Ok(())
}

fn structured_to_singbox(
    index: usize,
    tag: &str,
    protocol: &str,
    object: &Map<String, Value>,
) -> anyhow::Result<Value> {
    for key in object.keys() {
        ensure!(
            matches!(
                key.as_str(),
                "tag"
                    | "protocol"
                    | "settings"
                    | "proxy_tag"
                    | "proxyTag"
                    | "detour"
                    | "proxySettings"
            ),
            "custom_outbounds[{index}] has unsupported field {key}"
        );
    }
    let protocol = protocol.trim().to_ascii_lowercase();
    // audit16 M3: settings:"..." must not read as empty and
    // bypass the freedom/blackhole no-settings check.
    let settings = strict_object_block(&format!("custom_outbounds[{index}]"), object, "settings")?;
    for reserved in [
        "tag",
        "protocol",
        "proxy_tag",
        "proxyTag",
        "type",
        "detour",
        "proxySettings",
    ] {
        ensure!(
            settings.get(reserved).is_none_or(|v| !value_has_data(v)),
            "custom_outbounds[{index}].settings.{reserved} is reserved"
        );
    }
    let settings_has_data = settings.values().any(value_has_data);
    match protocol.as_str() {
        "freedom" | "direct" => {
            ensure!(
                !settings_has_data,
                "custom_outbounds[{index}] freedom outbound takes no settings"
            );
            return Ok(json!({"type": "direct", "tag": tag}));
        }
        "blackhole" | "block" => {
            ensure!(
                !settings_has_data,
                "custom_outbounds[{index}] blackhole outbound takes no settings"
            );
            return Ok(json!({"type": "block", "tag": tag}));
        }
        "wireguard" => {
            bail!("custom_outbounds[{index}] wireguard outbound must be top-level")
        }
        "vmess" | "vless" | "trojan" | "shadowsocks" | "socks" | "http" | "tuic" | "hysteria2"
        | "hy2" | "anytls" | "naive" | "mieru" => {}
        other => bail!("custom_outbounds[{index}] protocol {other} is not supported"),
    }
    if is_native_xray_settings(&protocol, &settings) {
        return xray_settings_to_singbox(index, tag, &protocol, &settings);
    }
    ensure!(
        !settings.is_empty(),
        "custom_outbounds[{index}].settings is required"
    );
    let mut object = settings;
    object.insert("type".into(), json!(protocol));
    object.insert("tag".into(), json!(tag));
    normalize_singbox_outbound(&protocol, &mut object, index)?;
    Ok(Value::Object(object))
}

fn is_native_xray_settings(protocol: &str, settings: &Map<String, Value>) -> bool {
    match protocol {
        "vmess" | "vless" => settings.contains_key("vnext"),
        "trojan" | "shadowsocks" | "socks" | "http" => settings.contains_key("servers"),
        _ => false,
    }
}

/// Convert native xray outbound settings (`vnext`/`servers` shapes)
/// to the flat sing-box shape Aerion's client configs consume.
/// Only the fields with an exact equivalent are mapped; anything
/// else fails loudly.
fn xray_settings_to_singbox(
    index: usize,
    tag: &str,
    protocol: &str,
    settings: &Map<String, Value>,
) -> anyhow::Result<Value> {
    for key in settings.keys() {
        ensure!(
            matches!(key.as_str(), "vnext" | "servers" | "streamSettings" | "mux"),
            "custom_outbounds[{index}].settings.{key} is not supported"
        );
    }
    if let Some(mux_value) = settings.get("mux")
        && value_has_data(mux_value)
    {
        let mux = mux_value
            .as_object()
            .with_context(|| format!("custom_outbounds[{index}].mux must be an object"))?;
        for key in mux.keys() {
            ensure!(
                matches!(key.as_str(), "enabled" | "concurrency"),
                "custom_outbounds[{index}].mux.{key} is not supported"
            );
        }
        // Xray mux.concurrency caps substreams per mux connection;
        // Aerion's VLESS mux client uses one substream per
        // connection, within any positive cap. Non-positive values
        // carry xray-specific meanings and fail loudly.
        if let Some(concurrency) = mux.get("concurrency")
            && value_has_data(concurrency)
        {
            let concurrency = concurrency.as_i64().with_context(|| {
                format!("custom_outbounds[{index}].mux.concurrency must be an integer")
            })?;
            ensure!(
                concurrency >= 1,
                "custom_outbounds[{index}].mux.concurrency {concurrency} is not supported; use a positive cap or omit it"
            );
        }
    }
    let xray_mux = match settings.get("mux").and_then(|mux| mux.get("enabled")) {
        None => false,
        Some(Value::Bool(enabled)) => *enabled,
        Some(other) if !value_has_data(other) => false,
        Some(_) => {
            bail!("custom_outbounds[{index}].mux.enabled must be a boolean")
        }
    };
    if xray_mux {
        ensure!(
            protocol == "vless",
            "custom_outbounds[{index}] enables xray mux for {protocol}; only VLESS mux.cool is implemented"
        );
    }
    let mut object = Map::new();
    object.insert("type".into(), json!(protocol));
    object.insert("tag".into(), json!(tag));
    if xray_mux {
        object.insert("mux".into(), json!(true));
    }
    let server = match protocol {
        "vmess" | "vless" => first_entry(settings, "vnext", index)?,
        _ => first_entry(settings, "servers", index)?,
    };
    // audit15 M-D: server/user unknown keys (level/email/ota)
    // were silently dropped.
    ensure_only_keys(
        index,
        "server",
        server,
        match protocol {
            "vmess" | "vless" | "socks" | "http" => &["address", "port", "users"][..],
            "trojan" => &["address", "port", "password"][..],
            _ => &["address", "port", "method", "password"][..],
        },
    )?;
    let address = strict_string_field(
        &format!("custom_outbounds[{index}].server"),
        server,
        "address",
    )?
    .with_context(|| format!("custom_outbounds[{index}] server address is required"))?;
    object.insert("server".into(), json!(address));
    let port = server
        .get("port")
        .cloned()
        .with_context(|| format!("custom_outbounds[{index}] server port is required"))?;
    ensure!(
        port.is_number(),
        "custom_outbounds[{index}] server port must be a number"
    );
    object.insert("server_port".into(), port);
    match protocol {
        "vmess" | "vless" => {
            ensure!(
                server.get("users").is_none_or(|users| {
                    !value_has_data(users) || users.as_array().is_some_and(|users| users.len() == 1)
                }),
                "custom_outbounds[{index}] users must be a list with exactly one user"
            );
            let user = server
                .get("users")
                .and_then(Value::as_array)
                .and_then(|users| users.first())
                .and_then(Value::as_object)
                .with_context(|| format!("custom_outbounds[{index}] user is required"))?;
            ensure_only_keys(
                index,
                "user",
                user,
                &["id", "flow", "encryption", "security", "alterId"],
            )?;
            let user_owner = format!("custom_outbounds[{index}].user");
            let id = strict_string_field(&user_owner, user, "id")?
                .with_context(|| format!("custom_outbounds[{index}] user id is required"))?;
            object.insert("uuid".into(), json!(id));
            if let Some(flow) =
                strict_string_field(&user_owner, user, "flow")?.filter(|f| !f.is_empty())
            {
                object.insert("flow".into(), json!(flow));
            }
            if let Some(encryption) = strict_string_field(&user_owner, user, "encryption")?
                && !encryption.eq_ignore_ascii_case("none")
            {
                object.insert("encryption".into(), json!(encryption));
            }
            if let Some(security) = strict_string_field(&user_owner, user, "security")? {
                object.insert("security".into(), json!(security));
            }
            if let Some(alter_id) = user.get("alterId")
                && value_has_data(alter_id)
            {
                ensure!(
                    alter_id.is_number(),
                    "custom_outbounds[{index}].user.alterId must be a number"
                );
                object.insert("alter_id".into(), alter_id.clone());
            }
        }
        "trojan" => {
            let password = strict_string_field(
                &format!("custom_outbounds[{index}].server"),
                server,
                "password",
            )?
            .with_context(|| format!("custom_outbounds[{index}] password is required"))?;
            object.insert("password".into(), json!(password));
        }
        "shadowsocks" => {
            let server_owner = format!("custom_outbounds[{index}].server");
            let method = strict_string_field(&server_owner, server, "method")?
                .with_context(|| format!("custom_outbounds[{index}] method is required"))?;
            let password = strict_string_field(&server_owner, server, "password")?
                .with_context(|| format!("custom_outbounds[{index}] password is required"))?;
            object.insert("method".into(), json!(method));
            object.insert("password".into(), json!(password));
        }
        "socks" | "http" => {
            // audit16 M3 + audit26 M8: explicit empty users
            // ([]/[null]/[{}]/empty user+pass) must not become
            // a silent unauthenticated outbound; null/absent is
            // the only no-auth spelling.
            if let Some(users) = server.get("users").filter(|v| !v.is_null()) {
                let list = users.as_array().with_context(|| {
                    format!("custom_outbounds[{index}] users must be a list with exactly one user")
                })?;
                ensure!(
                    list.len() == 1 && value_has_data(&list[0]),
                    "custom_outbounds[{index}] users is an explicit empty placeholder; remove it for no-auth or give one user"
                );
                if let Some(user) = list[0].as_object() {
                    let has_cred = ["user", "pass"]
                        .iter()
                        .any(|k| user.get(*k).is_some_and(value_has_data));
                    ensure!(
                        has_cred,
                        "custom_outbounds[{index}] users[0] has empty user/pass; remove users for no-auth"
                    );
                }
            }
            if let Some(user_value) = server
                .get("users")
                .and_then(Value::as_array)
                .and_then(|users| users.first())
            {
                let user = user_value
                    .as_object()
                    .with_context(|| format!("custom_outbounds[{index}] user must be an object"))?;
                ensure_only_keys(index, "user", user, &["user", "pass"])?;
                let user_owner = format!("custom_outbounds[{index}].user");
                if let Some(name) = strict_string_field(&user_owner, user, "user")? {
                    object.insert("username".into(), json!(name));
                }
                if let Some(password) = strict_string_field(&user_owner, user, "pass")? {
                    object.insert("password".into(), json!(password));
                }
            }
        }
        _ => unreachable!("native xray shapes only for listed protocols"),
    }
    if let Some(stream_value) = settings.get("streamSettings")
        && value_has_data(stream_value)
    {
        let stream = stream_value.as_object().with_context(|| {
            format!("custom_outbounds[{index}].streamSettings must be an object")
        })?;
        apply_xray_stream_settings(index, stream, &mut object)?;
    }
    Ok(Value::Object(object))
}

fn first_entry<'a>(
    settings: &'a Map<String, Value>,
    key: &str,
    index: usize,
) -> anyhow::Result<&'a Map<String, Value>> {
    let entries = settings
        .get(key)
        .and_then(Value::as_array)
        .with_context(|| format!("custom_outbounds[{index}].settings.{key} must be a list"))?;
    ensure!(
        entries.len() == 1,
        "custom_outbounds[{index}].settings.{key} must contain exactly one server"
    );
    entries[0]
        .as_object()
        .with_context(|| format!("custom_outbounds[{index}].settings.{key}[0] must be an object"))
}

fn apply_xray_stream_settings(
    index: usize,
    stream: &Map<String, Value>,
    object: &mut Map<String, Value>,
) -> anyhow::Result<()> {
    for key in stream.keys() {
        ensure!(
            matches!(
                key.as_str(),
                "network"
                    | "security"
                    | "tlsSettings"
                    | "realitySettings"
                    | "wsSettings"
                    | "grpcSettings"
                    | "xhttpSettings"
                    | "splithttpSettings"
            ),
            "custom_outbounds[{index}] streamSettings.{key} is not supported"
        );
    }
    let stream_owner = format!("custom_outbounds[{index}].streamSettings");
    let _ = strict_string_field(&stream_owner, stream, "network")?;
    let _ = strict_string_field(&stream_owner, stream, "security")?;
    let network = string_field(stream, "network")
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    let security = string_field(stream, "security")
        .unwrap_or_else(|| "none".into())
        .to_ascii_lowercase();
    // audit15 M-D: option blocks attached to the wrong
    // network/security were silently ignored.
    let block_has_data = |key: &str| stream.get(key).is_some_and(value_has_data);
    match security.as_str() {
        "none" => {
            ensure!(
                !block_has_data("tlsSettings") && !block_has_data("realitySettings"),
                "custom_outbounds[{index}] streamSettings tls/reality settings with security none are not supported"
            );
        }
        "tls" => {
            ensure!(
                !block_has_data("realitySettings"),
                "custom_outbounds[{index}] streamSettings.realitySettings with security tls is not supported"
            );
            let tls = strict_object_block(&stream_owner, stream, "tlsSettings")?;
            for key in tls.keys() {
                ensure!(
                    matches!(key.as_str(), "serverName" | "allowInsecure" | "alpn"),
                    "custom_outbounds[{index}] tlsSettings.{key} is not supported (certificates/fingerprint pinning cannot be honored)"
                );
            }
            let mut tls_object = Map::new();
            tls_object.insert("enabled".into(), json!(true));
            let tls_owner = format!("custom_outbounds[{index}].tlsSettings");
            if let Some(server_name) = strict_string_field(&tls_owner, &tls, "serverName")? {
                tls_object.insert("server_name".into(), json!(server_name));
            }
            if let Some(insecure) = strict_bool_field(&tls_owner, &tls, "allowInsecure")? {
                tls_object.insert("insecure".into(), json!(insecure));
            }
            if let Some(alpn) = tls.get("alpn").filter(|v| !v.is_null()) {
                ensure!(
                    value_has_data(alpn),
                    "custom_outbounds[{index}].tlsSettings.alpn is an explicit empty placeholder"
                );
                ensure!(
                    alpn.is_string()
                        || alpn
                            .as_array()
                            .is_some_and(|items| items.iter().all(Value::is_string)),
                    "custom_outbounds[{index}].tlsSettings.alpn must be a string or list of strings"
                );
                // audit26 L09: mixed empty alpn element loud.
                ensure!(
                    !matches!(alpn, Value::Array(items) if items.iter().any(|i| !value_has_data(i))),
                    "custom_outbounds[{index}].tlsSettings.alpn has an empty placeholder element"
                );
                tls_object.insert("alpn".into(), alpn.clone());
            }
            object.insert("tls".into(), Value::Object(tls_object));
        }
        "reality" => {
            ensure!(
                !block_has_data("tlsSettings"),
                "custom_outbounds[{index}] streamSettings.tlsSettings with security reality is not supported"
            );
            let reality = strict_object_block(&stream_owner, stream, "realitySettings")?;
            for key in reality.keys() {
                ensure!(
                    matches!(
                        key.as_str(),
                        "serverName" | "publicKey" | "shortId" | "fingerprint"
                    ),
                    "custom_outbounds[{index}] realitySettings.{key} is not supported"
                );
            }
            let mut tls_object = Map::new();
            tls_object.insert("enabled".into(), json!(true));
            let reality_owner = format!("custom_outbounds[{index}].realitySettings");
            if let Some(server_name) = strict_string_field(&reality_owner, &reality, "serverName")?
            {
                tls_object.insert("server_name".into(), json!(server_name));
            }
            let mut reality_object = Map::new();
            reality_object.insert("enabled".into(), json!(true));
            if let Some(public_key) = strict_string_field(&reality_owner, &reality, "publicKey")? {
                reality_object.insert("public_key".into(), json!(public_key));
            }
            if let Some(short_id) = strict_string_field(&reality_owner, &reality, "shortId")? {
                reality_object.insert("short_id".into(), json!(short_id));
            }
            tls_object.insert("reality".into(), Value::Object(reality_object));
            if let Some(fingerprint) = strict_string_field(&reality_owner, &reality, "fingerprint")?
            {
                tls_object.insert(
                    "utls".into(),
                    json!({"enabled": true, "fingerprint": fingerprint}),
                );
            }
            object.insert("tls".into(), Value::Object(tls_object));
        }
        other => {
            bail!("custom_outbounds[{index}] streamSettings security {other} is not supported")
        }
    }
    match network.as_str() {
        "tcp" | "raw" => {
            ensure!(
                !block_has_data("wsSettings")
                    && !block_has_data("grpcSettings")
                    && !block_has_data("xhttpSettings")
                    && !block_has_data("splithttpSettings"),
                "custom_outbounds[{index}] streamSettings transport settings with network {network} are not supported"
            );
        }
        "ws" | "websocket" => {
            ensure!(
                !block_has_data("grpcSettings")
                    && !block_has_data("xhttpSettings")
                    && !block_has_data("splithttpSettings"),
                "custom_outbounds[{index}] streamSettings grpc/xhttp settings with network ws are not supported"
            );
            let ws = strict_object_block(&stream_owner, stream, "wsSettings")?;
            ensure_only_keys(index, "wsSettings", &ws, &["path", "headers"])?;
            let mut transport = Map::new();
            transport.insert("type".into(), json!("ws"));
            if let Some(path) = strict_string_field(
                &format!("custom_outbounds[{index}].wsSettings"),
                &ws,
                "path",
            )? {
                transport.insert("path".into(), json!(path));
            }
            if let Some(headers) = ws.get("headers")
                && value_has_data(headers)
            {
                ensure!(
                    headers.is_object(),
                    "custom_outbounds[{index}].wsSettings.headers must be an object"
                );
                transport.insert("headers".into(), headers.clone());
            }
            object.insert("transport".into(), Value::Object(transport));
        }
        "grpc" => {
            ensure!(
                !block_has_data("wsSettings")
                    && !block_has_data("xhttpSettings")
                    && !block_has_data("splithttpSettings"),
                "custom_outbounds[{index}] streamSettings ws/xhttp settings with network grpc are not supported"
            );
            let grpc = strict_object_block(&stream_owner, stream, "grpcSettings")?;
            ensure_only_keys(index, "grpcSettings", &grpc, &["serviceName"])?;
            let mut transport = Map::new();
            transport.insert("type".into(), json!("grpc"));
            if let Some(service_name) = strict_string_field(
                &format!("custom_outbounds[{index}].grpcSettings"),
                &grpc,
                "serviceName",
            )? {
                transport.insert("service_name".into(), json!(service_name));
            }
            object.insert("transport".into(), Value::Object(transport));
        }
        "xhttp" | "splithttp" => {
            ensure!(
                !block_has_data("wsSettings") && !block_has_data("grpcSettings"),
                "custom_outbounds[{index}] streamSettings ws/grpc settings with network xhttp are not supported"
            );
            ensure!(
                !(block_has_data("xhttpSettings") && block_has_data("splithttpSettings")),
                "custom_outbounds[{index}] streamSettings has both xhttpSettings and splithttpSettings"
            );
            let xhttp = if block_has_data("xhttpSettings") {
                strict_object_block(&stream_owner, stream, "xhttpSettings")?
            } else {
                strict_object_block(&stream_owner, stream, "splithttpSettings")?
            };
            let xhttp_owner = format!("custom_outbounds[{index}].xhttpSettings");
            let mut transport = Map::new();
            transport.insert("type".into(), json!("xhttp"));
            for (from, to) in [("path", "path"), ("host", "host"), ("mode", "mode")] {
                if let Some(value) = strict_string_field(&xhttp_owner, &xhttp, from)? {
                    transport.insert(to.into(), json!(value));
                }
            }
            if let Some(headers) = xhttp.get("headers")
                && value_has_data(headers)
            {
                ensure!(
                    headers.is_object(),
                    "custom_outbounds[{index}].xhttpSettings.headers must be an object"
                );
                transport.insert("headers".into(), headers.clone());
            }
            if let Some(extra) = xhttp.get("extra")
                && value_has_data(extra)
            {
                ensure!(
                    extra.is_object(),
                    "custom_outbounds[{index}].xhttpSettings.extra must be an object"
                );
                transport.insert("extra".into(), extra.clone());
            }
            for key in xhttp.keys() {
                ensure!(
                    matches!(
                        key.as_str(),
                        "path" | "host" | "mode" | "headers" | "extra" | "noGRPCHeader"
                    ),
                    "custom_outbounds[{index}] xhttpSettings.{key} is not supported"
                );
            }
            if let Some(no_grpc) = strict_bool_field(&xhttp_owner, &xhttp, "noGRPCHeader")? {
                // Fold into extra so the Aerion client honors
                // it; a conflicting extra value bails instead
                // of silently winning (audit16 M3).
                let mut extra = transport
                    .get("extra")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                if let Some(existing) = extra.get("noGRPCHeader") {
                    ensure!(
                        existing.as_bool() == Some(no_grpc),
                        "custom_outbounds[{index}].xhttpSettings.noGRPCHeader conflicts with extra.noGRPCHeader"
                    );
                } else {
                    extra.insert("noGRPCHeader".to_string(), json!(no_grpc));
                }
                transport.insert("extra".into(), Value::Object(extra));
            }
            object.insert("transport".into(), Value::Object(transport));
        }
        other => {
            bail!("custom_outbounds[{index}] streamSettings network {other} is not supported")
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------

fn decision_for_tag(tag: &str, outbound_tags: &BTreeSet<String>) -> anyhow::Result<RouteDecision> {
    let tag = tag.trim();
    ensure!(!tag.is_empty(), "route outbound tag is empty");
    if tag.eq_ignore_ascii_case("direct") || tag.eq_ignore_ascii_case("freedom") {
        // A custom outbound literally tagged "direct" shadows the
        // builtin (xbnode behaviour); RouteDecision::Direct dials
        // direct either way unless the custom one is a proxy.
        if outbound_tags.contains(&tag.to_ascii_lowercase()) {
            return Ok(RouteDecision::Proxy(tag.to_string()));
        }
        return Ok(RouteDecision::Direct);
    }
    if tag.eq_ignore_ascii_case("block")
        || tag.eq_ignore_ascii_case("reject")
        || tag.eq_ignore_ascii_case("blackhole")
    {
        if outbound_tags.contains(&tag.to_ascii_lowercase()) {
            return Ok(RouteDecision::Proxy(tag.to_string()));
        }
        return Ok(RouteDecision::Block);
    }
    ensure!(
        outbound_tags.contains(&tag.to_ascii_lowercase()),
        "route references unknown outbound {tag:?}"
    );
    Ok(RouteDecision::Proxy(tag.to_string()))
}

/// Compile panel `routes` entries. Match entries are ORed by kind:
/// domain suffixes in one rule, CIDRs in another, geo sets in
/// another (xbnode `compilePanelRouteRule` shape), because the
/// matcher ANDs different condition kinds within a rule.
async fn compile_panel_routes(
    remote: &NodeConfigResponse,
    outbound_tags: &BTreeSet<String>,
    geo: &mut GeoStore,
) -> anyhow::Result<Vec<RouteRule>> {
    ensure!(
        remote.routes.len() <= MAX_RULES,
        "too many panel routes ({})",
        remote.routes.len()
    );
    let mut rules = Vec::new();
    for route in &remote.routes {
        let matches: Vec<String> = match &route.match_value {
            None => Vec::new(),
            Some(RouteMatch::String(value)) => vec![value.clone()],
            Some(RouteMatch::Strings(values)) => values.clone(),
        };
        ensure!(
            matches.len() <= MAX_MATCH_ENTRIES,
            "panel route {} has too many match entries",
            route.id
        );
        let decision = match route.action.trim().to_ascii_lowercase().as_str() {
            "block" | "reject" => RouteDecision::Block,
            "direct" => RouteDecision::Direct,
            "proxy" => {
                ensure!(
                    !route.action_value.trim().is_empty(),
                    "panel route {} action proxy needs an outbound tag",
                    route.id
                );
                decision_for_tag(&route.action_value, outbound_tags)?
            }
            "dns" => {
                if route.action_value.trim().is_empty() {
                    warn!(
                        route_id = route.id,
                        "panel dns route without a target; routing direct"
                    );
                    RouteDecision::Direct
                } else {
                    decision_for_tag(&route.action_value, outbound_tags)?
                }
            }
            other => bail!("panel route {} has unsupported action {other:?}", route.id),
        };
        let mut domains = Vec::new();
        let mut cidrs = Vec::new();
        let mut geo_sets: Vec<Arc<Vec<HeadlessRule>>> = Vec::new();
        // audit24 L12: geoip:private pushes its rule directly;
        // count it so the route is not misreported as ignored.
        let mut private_rules = 0usize;
        for item in &matches {
            let item = item.trim();
            if item.is_empty() {
                warn!(
                    route_id = route.id,
                    "panel route match entry is empty; entry ignored"
                );
                continue;
            }
            // audit25 L14: prefixes are case-insensitive and
            // full:/domain:/keyword:/regexp: are real matchers,
            // not dead suffix literals.
            let lower = item.to_ascii_lowercase();
            if let Some(category) = lower.strip_prefix("geoip:") {
                if category == "private" {
                    let mut rule = RouteRule::new(decision.clone());
                    rule.ip_is_private = true;
                    rules.push(rule);
                    private_rules += 1;
                    continue;
                }
                let spec = geoip_spec(&item[6..])?;
                match geo.load(&spec, true).await? {
                    Some(set) => geo_sets.push(set),
                    None => warn!(
                        route_id = route.id,
                        "panel route geoip set unavailable; entry ignored"
                    ),
                }
                continue;
            }
            if lower.starts_with("geosite:") {
                let spec = geosite_spec(&item[8..])?;
                match geo.load(&spec, true).await? {
                    Some(set) => geo_sets.push(set),
                    None => warn!(
                        route_id = route.id,
                        "panel route geosite set unavailable; entry ignored"
                    ),
                }
                continue;
            }
            if lower.starts_with("full:")
                || lower.starts_with("domain:")
                || lower.starts_with("suffix:")
                || lower.starts_with("keyword:")
                || lower.starts_with("dotless:")
                || lower.starts_with("regexp:")
                || lower.starts_with("regex:")
                || item.starts_with("*.")
                || item.starts_with("+.")
            {
                if let Some(domain) = item.strip_prefix("+.") {
                    // audit27 M3: +.* / +.. are dead suffixes.
                    let matcher = DomainMatcher::suffix(domain);
                    if matcher.is_dead() {
                        warn!(
                            route_id = route.id,
                            "panel route match entry is an empty domain matcher; entry ignored"
                        );
                    } else {
                        domains.push(matcher);
                    }
                    continue;
                }
                match DomainMatcher::from_prefixed(item)? {
                    Some(matcher) => domains.push(matcher),
                    None => warn!(
                        route_id = route.id,
                        "panel route match entry is an empty domain matcher; entry ignored"
                    ),
                }
                continue;
            }
            if item.contains('/') || item.parse::<std::net::IpAddr>().is_ok() {
                cidrs.push(
                    IpCidr::parse(item)
                        .with_context(|| format!("panel route {} match {item:?}", route.id))?,
                );
            } else {
                // audit26 M3/L10: "."/".example.com"/"+.." dead
                // suffix must warn and not count as generated;
                // leading-dot spelling normalizes in suffix().
                let matcher = DomainMatcher::suffix(item);
                if matcher.is_dead() {
                    warn!(
                        route_id = route.id,
                        "panel route match entry is an empty domain matcher; entry ignored"
                    );
                } else {
                    domains.push(matcher);
                }
            }
        }
        let generated = domains.len() + cidrs.len() + geo_sets.len() + private_rules;
        if !domains.is_empty() {
            let mut rule = RouteRule::new(decision.clone());
            rule.domains = domains;
            rules.push(rule);
        }
        if !cidrs.is_empty() {
            let mut rule = RouteRule::new(decision.clone());
            rule.ip_cidrs = cidrs;
            rules.push(rule);
        }
        for set in geo_sets {
            let mut rule = RouteRule::new(decision.clone());
            rule.rule_sets = vec![set];
            rules.push(rule);
        }
        if generated == 0 {
            // audit23 L06: a panel route whose match is empty/
            // all-blank (or whose geo set failed to load) must
            // not vanish silently -- a block rule disappearing
            // is fail-open.
            warn!(
                route_id = route.id,
                action = %route.action,
                "panel route has no effective match entries; route ignored"
            );
        }
    }
    Ok(rules)
}

async fn compile_custom_routes(
    values: &[Value],
    outbound_tags: &BTreeSet<String>,
    geo: &mut GeoStore,
) -> anyhow::Result<Vec<RouteRule>> {
    ensure!(
        values.len() <= MAX_RULES,
        "too many custom_routes ({})",
        values.len()
    );
    let mut rules = Vec::new();
    for (index, value) in values.iter().enumerate() {
        let compiled = compile_custom_route(index, value, outbound_tags, geo, None, 0)
            .await
            .with_context(|| format!("custom_routes[{index}]"))?;
        // audit29 L05: flat domain+IP AND warn on the custom
        // (xray/sing-box style) entrance too, rule_set
        // mediated shapes included.
        for rule in &compiled {
            rule.warn_if_domain_and_ip("custom route");
        }
        rules.extend(compiled);
        ensure!(
            rules.len() <= MAX_RULES,
            "custom_routes expand to too many compiled rules ({})",
            rules.len()
        );
    }
    Ok(rules)
}

/// Compile one raw custom route. Xray field style is detected by
/// `outboundTag`/`balancerTag`/`type:"field"`; otherwise sing-box
/// style. `inherited` carries the action for logical children.
async fn compile_custom_route(
    index: usize,
    value: &Value,
    outbound_tags: &BTreeSet<String>,
    geo: &mut GeoStore,
    inherited: Option<&RouteDecision>,
    depth: usize,
) -> anyhow::Result<Vec<RouteRule>> {
    ensure!(depth <= 8, "custom route nesting is too deep");
    let object = value
        .as_object()
        .with_context(|| format!("custom_routes[{index}] must be an object"))?;
    let is_xray = object.contains_key("outboundTag")
        || object.contains_key("balancerTag")
        || object
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|kind| kind.eq_ignore_ascii_case("field"));
    if is_xray {
        ensure!(
            inherited.is_none(),
            "xray custom route cannot be a logical child"
        );
        return compile_xray_route(object, outbound_tags, geo).await;
    }
    compile_singbox_route(index, object, outbound_tags, geo, inherited, depth).await
}

async fn compile_xray_route(
    object: &Map<String, Value>,
    outbound_tags: &BTreeSet<String>,
    geo: &mut GeoStore,
) -> anyhow::Result<Vec<RouteRule>> {
    const ALLOWED: &[&str] = &[
        "type",
        "outboundTag",
        "balancerTag",
        "domain",
        "ip",
        "port",
        "sourcePort",
        "network",
        "source",
        "protocol",
        "domainMatcher",
    ];
    for key in object.keys() {
        ensure!(
            ALLOWED.contains(&key.as_str()),
            "xray custom route field {key} is not supported"
        );
    }
    ensure!(
        !object.contains_key("balancerTag"),
        "xray custom route balancerTag is not supported"
    );
    // audit16 M4: domainMatcher was allowed but never checked.
    if let Some(matcher) = strict_string_field("xray custom route", object, "domainMatcher")? {
        ensure!(
            matcher.eq_ignore_ascii_case("linear")
                || matcher.eq_ignore_ascii_case("hybrid")
                || matcher.eq_ignore_ascii_case("mph"),
            "xray custom route domainMatcher {matcher:?} is not supported"
        );
    }
    let _ = strict_string_field("xray custom route", object, "type")?;
    let _ = strict_string_field("xray custom route", object, "balancerTag")?;
    reject_placeholder_conditions(
        "xray custom route",
        object,
        &[
            "domain",
            "ip",
            "port",
            "sourcePort",
            "network",
            "source",
            "protocol",
        ],
    )?;
    let tag = strict_string_field("xray custom route", object, "outboundTag")?
        .context("xray custom route is missing outboundTag")?;
    let decision = decision_for_tag(&tag, outbound_tags)?;
    let mut base = RouteRule::new(decision.clone());
    apply_networks(&mut base, object.get("network"))?;
    apply_ports(&mut base, object.get("port"), false)?;
    apply_ports(&mut base, object.get("sourcePort"), true)?;
    apply_protocols(&mut base, object.get("protocol"))?;
    for source in value_strings(object.get("source"))? {
        base.source_cidrs.push(IpCidr::parse_source(&source)?);
    }
    let domains = value_strings(object.get("domain"))?;
    let ips = value_strings(object.get("ip"))?;
    // Xray field rules AND the domain and ip lists when both are
    // present (OR within each list). One compiled rule expresses
    // that directly: matcher kinds are ANDed, entries within a kind
    // are ORed. (Domain matchers plus a geosite set in the same
    // list would AND instead of OR; that mixed shape is rejected
    // below rather than silently mis-matched.)
    ensure!(
        domains.len() + ips.len() <= MAX_MATCH_ENTRIES,
        "xray custom route has too many match entries"
    );
    let mut rule = base;
    let mut has_domain_matchers = false;
    // audit27 M7: geosite entries form one OR group and geoip
    // entries another; the two groups AND with each other
    // (domain list AND ip list), never one shared OR vector.
    let mut geosite_group = Vec::new();
    for domain in &domains {
        if let Some(category) = domain
            .get(..8)
            .filter(|head| head.eq_ignore_ascii_case("geosite:"))
            .map(|_| &domain[8..])
        {
            let spec = geosite_spec(category)?;
            // audit25 M6: a written geosite condition whose set
            // cannot load must not silently widen the rule.
            let set = geo
                .load(&spec, true)
                .await?
                .context("xray custom route geosite set is unavailable")?;
            geosite_group.push(set);
        } else if let Some(matcher) = DomainMatcher::xray(domain)? {
            has_domain_matchers = true;
            rule.domains.push(matcher);
        } else {
            bail!("xray custom route domain {domain:?} is an empty placeholder");
        }
    }
    ensure!(
        !(has_domain_matchers && !geosite_group.is_empty()),
        "xray custom route mixing geosite: with plain domain entries is not supported"
    );
    if !geosite_group.is_empty() {
        rule.rule_set_groups.push(geosite_group);
    }
    let mut geoip_group = Vec::new();
    let mut has_plain_ip = false;
    let mut has_private_ip = false;
    for ip in &ips {
        if ip.eq_ignore_ascii_case("geoip:private") {
            has_private_ip = true;
            rule.ip_is_private = true;
        } else if let Some(category) = ip
            .get(..6)
            .filter(|head| head.eq_ignore_ascii_case("geoip:"))
            .map(|_| &ip[6..])
        {
            let spec = geoip_spec(category)?;
            let set = geo
                .load(&spec, true)
                .await?
                .context("xray custom route geoip set is unavailable")?;
            geoip_group.push(set);
        } else {
            has_plain_ip = true;
            rule.ip_cidrs.push(IpCidr::parse(ip)?);
        }
    }
    // Entries within the ip list OR together; a flat rule
    // cannot OR a CIDR/private flag with a geoip set, and
    // silently ANDing them would narrow the rule.
    ensure!(
        geoip_group.is_empty() || (!has_plain_ip && !has_private_ip),
        "xray custom route mixing geoip: with plain ip entries is not supported"
    );
    ensure!(
        !has_private_ip || !has_plain_ip,
        "xray custom route mixing geoip:private with plain ip entries is not supported"
    );
    if !geoip_group.is_empty() {
        rule.rule_set_groups.push(geoip_group);
    }
    // audit24 M1: guard on compiled conditions, not the raw
    // string lists -- domain:[""] / ["keyword:"] produce no
    // matcher and must not compile to a catch-all.
    ensure!(
        rule.has_conditions(),
        "xray custom route has no match conditions; refusing to compile a catch-all rule"
    );
    Ok(vec![rule])
}

async fn compile_singbox_route(
    index: usize,
    object: &Map<String, Value>,
    outbound_tags: &BTreeSet<String>,
    geo: &mut GeoStore,
    inherited: Option<&RouteDecision>,
    depth: usize,
) -> anyhow::Result<Vec<RouteRule>> {
    const ALLOWED: &[&str] = &[
        "type",
        "outbound",
        "action",
        "mode",
        "invert",
        "rules",
        "network",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "geosite",
        "geoip",
        "ip_cidr",
        "ip_is_private",
        "source_ip_cidr",
        "source_geoip",
        "port",
        "port_range",
        "source_port",
        "source_port_range",
        "protocol",
        "rule_set",
        "rule_set_ip_cidr_match_source",
    ];
    for key in object.keys() {
        ensure!(
            ALLOWED.contains(&key.as_str()),
            "sing-box custom route field {key} is not supported"
        );
    }
    // audit16 M4: wrong-typed bools/strings bail by name
    // instead of reading as false/default (invert:"true" used
    // to compile as a non-inverted rule).
    ensure!(
        strict_bool_field_loud_placeholder(
            "custom route",
            object,
            "rule_set_ip_cidr_match_source"
        )? != Some(true),
        "rule_set_ip_cidr_match_source is not supported"
    );
    let kind = strict_string_field("custom route", object, "type")?
        .unwrap_or_else(|| "default".into())
        .to_ascii_lowercase();
    // audit26 M6: placeholder condition/bool beside real ones loud.
    reject_placeholder_conditions(
        "custom route",
        object,
        &[
            "network",
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "geosite",
            "geoip",
            "ip_cidr",
            "source_ip_cidr",
            "source_geoip",
            "port",
            "port_range",
            "source_port",
            "source_port_range",
            "protocol",
            "rule_set",
        ],
    )?;
    let invert =
        strict_bool_field_loud_placeholder("custom route", object, "invert")?.unwrap_or(false);
    let _ = strict_bool_field_loud_placeholder("custom route", object, "ip_is_private")?;
    if kind == "logical" {
        // audit17 M3: parent-level match conditions were in the
        // ALLOWED list but never consumed by the logical branch,
        // silently widening the rule to just its children.
        // Reject data-bearing condition fields (placeholders
        // exempt; ip_is_private:false is a no-op) like Aerion's
        // sing-box compat layer does.
        for key in [
            "network",
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "geosite",
            "geoip",
            "ip_cidr",
            "source_ip_cidr",
            "source_geoip",
            "port",
            "port_range",
            "source_port",
            "source_port_range",
            "protocol",
            "rule_set",
        ] {
            if let Some(value) = object.get(key) {
                // audit24 M1: written placeholder parent
                // conditions count too (null stays absent).
                ensure!(
                    value.is_null(),
                    "logical custom route parent condition {key} is not supported; move it into a child rule"
                );
            }
        }
        ensure!(
            object.get("ip_is_private").is_none_or(Value::is_null),
            "logical custom route parent condition ip_is_private is not supported; move it into a child rule"
        );
        let mode = strict_string_field("custom route", object, "mode")?
            .context("logical custom route is missing mode")?
            .to_ascii_lowercase();
        let children = object
            .get("rules")
            .and_then(Value::as_array)
            .context("logical custom route is missing rules")?;
        ensure!(!children.is_empty(), "logical custom route has no rules");
        ensure!(
            children.len() <= 1000,
            "logical custom route has too many children ({})",
            children.len()
        );
        let decision = match inherited {
            Some(decision) => {
                ensure!(
                    object.get("outbound").is_none_or(Value::is_null)
                        && object.get("action").is_none_or(Value::is_null),
                    "logical child sets its own action"
                );
                decision.clone()
            }
            None => singbox_decision(object, outbound_tags)?,
        };
        match mode.as_str() {
            "or" => {
                ensure!(!invert, "logical or invert is not supported");
                let mut rules = Vec::new();
                for child in children {
                    rules.extend(
                        Box::pin(compile_custom_route(
                            index,
                            child,
                            outbound_tags,
                            geo,
                            Some(&decision),
                            depth + 1,
                        ))
                        .await?,
                    );
                }
                Ok(rules)
            }
            "and" => {
                let mut merged: Option<RouteRule> = None;
                for child in children {
                    let branches = Box::pin(compile_custom_route(
                        index,
                        child,
                        outbound_tags,
                        geo,
                        Some(&decision),
                        depth + 1,
                    ))
                    .await?;
                    ensure!(
                        branches.len() == 1,
                        "logical and child expands to multiple branches"
                    );
                    let branch = branches.into_iter().next().expect("one branch");
                    match &mut merged {
                        None => merged = Some(branch),
                        Some(target) => merge_and_rule(target, branch)?,
                    }
                }
                let mut rule = merged.expect("children non-empty");
                // merge_and_rule rejects inverted children from
                // the second on; the FIRST child's invert landed
                // in `merged` and was silently overwritten by the
                // parent invert here. A flat merged rule cannot
                // represent an inverted child: reject it like the
                // others instead of dropping it.
                ensure!(!rule.invert, "logical and combines an inverted child");
                rule.invert = invert;
                Ok(vec![rule])
            }
            other => bail!("unsupported logical mode {other}"),
        }
    } else {
        ensure!(
            kind == "default",
            "unsupported sing-box custom route type {kind}"
        );
        ensure!(
            object.get("mode").is_none_or(Value::is_null)
                && object.get("rules").is_none_or(Value::is_null),
            "default custom route sets logical fields"
        );
        let decision = match inherited {
            Some(decision) => {
                ensure!(
                    object.get("outbound").is_none_or(Value::is_null)
                        && object.get("action").is_none_or(Value::is_null),
                    "logical child sets its own action"
                );
                decision.clone()
            }
            None => singbox_decision(object, outbound_tags)?,
        };
        let mut rule = RouteRule::new(decision);
        rule.invert = invert;
        apply_networks(&mut rule, object.get("network"))?;
        for domain in value_strings(object.get("domain"))? {
            ensure!(
                !domain.trim().is_empty(),
                "custom route domain must not be empty"
            );
            let matcher = DomainMatcher::exact(&domain);
            ensure!(
                !matcher.is_dead(),
                "custom route domain {domain:?} is an empty placeholder"
            );
            rule.domains.push(matcher);
        }
        for domain in value_strings(object.get("domain_suffix"))? {
            ensure!(
                !domain.trim().is_empty(),
                "custom route domain_suffix must not be empty"
            );
            let matcher = DomainMatcher::suffix(&domain);
            ensure!(
                !matcher.is_dead(),
                "custom route domain_suffix {domain:?} is an empty placeholder"
            );
            rule.domains.push(matcher);
        }
        for domain in value_strings(object.get("domain_keyword"))? {
            // An empty keyword substring-matches every domain:
            // refuse it instead of compiling a catch-all.
            ensure!(
                !domain.trim().is_empty(),
                "custom route domain_keyword must not be empty"
            );
            let matcher = DomainMatcher::keyword(&domain);
            ensure!(
                !matcher.is_dead(),
                "custom route domain_keyword {domain:?} is an empty placeholder"
            );
            rule.domains.push(matcher);
        }
        for domain in value_strings(object.get("domain_regex"))? {
            rule.domains.push(DomainMatcher::regex(&domain)?);
        }
        // audit27 M7: geosite / geoip / rule_set are separate
        // fields and AND together; each field's entries OR
        // within their own group.
        let mut geosite_group = Vec::new();
        for category in value_strings(object.get("geosite"))? {
            let spec = geosite_spec(&category)?;
            let set = geo
                .load(&spec, true)
                .await?
                .context("custom route geosite set is unavailable")?;
            geosite_group.push(set);
        }
        if !geosite_group.is_empty() {
            rule.rule_set_groups.push(geosite_group);
        }
        let mut geoip_group = Vec::new();
        let mut geoip_private = false;
        for category in value_strings(object.get("geoip"))? {
            if category.eq_ignore_ascii_case("private") {
                geoip_private = true;
                rule.ip_is_private = true;
                continue;
            }
            let spec = geoip_spec(&category)?;
            let set = geo
                .load(&spec, true)
                .await?
                .context("custom route geoip set is unavailable")?;
            geoip_group.push(set);
        }
        // Entries within geoip OR together; private as a flag
        // would AND with the group and narrow the rule.
        ensure!(
            !geoip_private || geoip_group.is_empty(),
            "custom route mixing geoip private with other geoip entries is not supported"
        );
        if !geoip_group.is_empty() {
            rule.rule_set_groups.push(geoip_group);
        }
        for cidr in value_strings(object.get("ip_cidr"))? {
            rule.ip_cidrs.push(IpCidr::parse(&cidr)?);
        }
        if strict_bool_field_loud_placeholder("custom route", object, "ip_is_private")?
            .unwrap_or(false)
        {
            rule.ip_is_private = true;
        }
        for cidr in value_strings(object.get("source_ip_cidr"))? {
            rule.source_cidrs.push(IpCidr::parse_source(&cidr)?);
        }
        if let Some(category) = value_strings(object.get("source_geoip"))?.first() {
            bail!("source_geoip {category} is not supported");
        }
        apply_ports(&mut rule, object.get("port"), false)?;
        apply_ports(&mut rule, object.get("port_range"), false)?;
        apply_ports(&mut rule, object.get("source_port"), true)?;
        apply_ports(&mut rule, object.get("source_port_range"), true)?;
        apply_protocols(&mut rule, object.get("protocol"))?;
        // audit28 M16: rule_set tags are one OR group on a
        // single rule, so invert negates base AND (a OR b).
        let tags = value_strings(object.get("rule_set"))?;
        ensure!(
            !tags.is_empty() || rule.has_conditions(),
            "custom route has no match conditions; refusing to compile a catch-all rule (use route.final for the default)"
        );
        for tag in &tags {
            let set = match geo.local_sets.get(tag).or_else(|| {
                geo.local_sets
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(tag))
                    .map(|(_, set)| set)
            }) {
                Some(set) => set.clone(),
                None => {
                    let spec = rule_set_spec(tag)?;
                    geo.load(&spec, true)
                        .await?
                        .context("required geo set missing")?
                }
            };
            rule.rule_sets.push(set);
        }
        Ok(vec![rule])
    }
}

fn singbox_decision(
    object: &Map<String, Value>,
    outbound_tags: &BTreeSet<String>,
) -> anyhow::Result<RouteDecision> {
    let outbound = strict_string_field("custom route", object, "outbound")?;
    let action =
        strict_string_field("custom route", object, "action")?.map(|a| a.to_ascii_lowercase());
    match action.as_deref() {
        None | Some("route") => {
            let tag = outbound.context("custom route is missing outbound")?;
            decision_for_tag(&tag, outbound_tags)
        }
        Some("direct") => {
            ensure!(outbound.is_none(), "direct action must not set outbound");
            Ok(RouteDecision::Direct)
        }
        Some("reject") | Some("block") => {
            ensure!(outbound.is_none(), "reject action must not set outbound");
            Ok(RouteDecision::Block)
        }
        Some(other) => bail!("unsupported custom route action {other}"),
    }
}

fn merge_and_rule(target: &mut RouteRule, rule: RouteRule) -> anyhow::Result<()> {
    ensure!(!rule.invert, "logical and combines an inverted child");
    ensure!(
        target.networks.is_empty() || rule.networks.is_empty(),
        "logical and combines multiple network matchers"
    );
    ensure!(
        target.domains.is_empty() || rule.domains.is_empty(),
        "logical and combines multiple domain matchers"
    );
    ensure!(
        target.ip_cidrs.is_empty() || rule.ip_cidrs.is_empty(),
        "logical and combines multiple IP CIDR matchers"
    );
    ensure!(
        target.ports.is_empty() || rule.ports.is_empty(),
        "logical and combines multiple port matchers"
    );
    ensure!(
        target.protocols.is_empty() || rule.protocols.is_empty(),
        "logical and combines multiple protocol matchers"
    );
    ensure!(
        target.source_cidrs.is_empty() || rule.source_cidrs.is_empty(),
        "logical and combines multiple source CIDR matchers"
    );
    ensure!(
        target.source_ports.is_empty() || rule.source_ports.is_empty(),
        "logical and combines multiple source port matchers"
    );
    // audit27 M7: rule-set groups AND across children.
    ensure!(
        target.geoip_sets.is_empty() || rule.geoip_sets.is_empty(),
        "logical and combines multiple geoip matchers"
    );
    ensure!(
        target.geosite_sets.is_empty() || rule.geosite_sets.is_empty(),
        "logical and combines multiple geosite matchers"
    );
    ensure!(
        !target.ip_is_private || rule.ip_cidrs.is_empty() && rule.geoip_sets.is_empty(),
        "logical and combines ip_is_private with IP matchers"
    );
    ensure!(
        !rule.ip_is_private || target.ip_cidrs.is_empty() && target.geoip_sets.is_empty(),
        "logical and combines ip_is_private with IP matchers"
    );
    // audit32 L32-2-1: no domain+IP warn at merge time.
    // The flat any() check here duplicated the final
    // rule's structural `warn_if_domain_and_ip` in
    // compile_custom_routes (two warns per logical AND,
    // more for AND inside OR), missed rule_set-mediated
    // shapes, and fired even for merges later rejected
    // (inverted first child). The final compiled rule
    // warns exactly once, same as the Aerion side.
    target.networks.extend(rule.networks);
    target.domains.extend(rule.domains);
    target.ip_cidrs.extend(rule.ip_cidrs);
    target.geoip_sets.extend(rule.geoip_sets);
    target.geosite_sets.extend(rule.geosite_sets);
    target.ip_is_private |= rule.ip_is_private;
    target.ports.extend(rule.ports);
    target.protocols.extend(rule.protocols);
    target.source_cidrs.extend(rule.source_cidrs);
    target.source_ports.extend(rule.source_ports);
    target.merge_rule_set_groups(rule.rule_sets, rule.rule_set_groups);
    Ok(())
}

fn apply_networks(rule: &mut RouteRule, value: Option<&Value>) -> anyhow::Result<()> {
    for network in value_strings(value)? {
        for part in network.split(',') {
            let part = part.trim();
            // audit26 M6: empty segment is a placeholder, not skip.
            ensure!(
                !part.is_empty(),
                "custom route network has an empty placeholder segment"
            );
            ensure!(
                !part.eq_ignore_ascii_case("icmp"),
                "network icmp is not supported"
            );
            rule.networks.push(RouteNetwork::parse(part)?);
        }
    }
    Ok(())
}

fn apply_ports(rule: &mut RouteRule, value: Option<&Value>, source: bool) -> anyhow::Result<()> {
    for port in value_strings(value)? {
        for part in port.split(',') {
            let part = part.trim();
            ensure!(
                !part.is_empty(),
                "custom route port has an empty placeholder segment"
            );
            let range = PortRange::parse(part)?;
            if source {
                rule.source_ports.push(range);
            } else {
                rule.ports.push(range);
            }
        }
    }
    Ok(())
}

fn apply_protocols(rule: &mut RouteRule, value: Option<&Value>) -> anyhow::Result<()> {
    for protocol in value_strings(value)? {
        let protocol = protocol.trim().to_ascii_lowercase();
        ensure!(
            SUPPORTED_PROTOCOLS.contains(&protocol.as_str()),
            "protocol {protocol} is not sniffable by this build"
        );
        rule.protocols.push(protocol);
    }
    Ok(())
}

/// Accept a string, a number, or a list of strings/numbers (sing-box
/// listable fields and xray port fields both appear in the wild).
fn value_strings(value: Option<&Value>) -> anyhow::Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    match value {
        Value::Null => Ok(Vec::new()),
        Value::String(text) => Ok(vec![text.clone()]),
        Value::Number(number) => Ok(vec![number.to_string()]),
        Value::Array(items) => {
            ensure!(
                items.len() <= MAX_MATCH_ENTRIES,
                "route match list is too large"
            );
            items
                .iter()
                .map(|item| match item {
                    Value::String(text) => Ok(text.clone()),
                    Value::Number(number) => Ok(number.to_string()),
                    other => bail!("route match entry must be a string, got {other}"),
                })
                .collect()
        }
        other => bail!("route match field must be a string or list, got {other}"),
    }
}

fn string_field(object: &Map<String, Value>, key: &str) -> Option<String> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

// ---------------------------------------------------------------------
// Build + spawn
// ---------------------------------------------------------------------

/// Internal outbound tag for the custom DNS override direct path.
const DNS_DIRECT_TAG: &str = "rsnode-dns-direct";

#[derive(Default)]
struct CustomSections {
    outbounds: Vec<Value>,
    rules: Vec<Value>,
    rule_sets: Vec<(String, Arc<Vec<HeadlessRule>>)>,
    final_outbound: Option<String>,
    dns: Option<Arc<crate::dns_override::DnsOverride>>,
    /// Local files this build read (operator rule_set `.srs`
    /// files), with the fingerprint observed *before* reading.
    /// Recorded into the geo registry so editing one triggers the
    /// hourly rebuild gate exactly like editing custom_config
    /// itself; previously only the custom_config file was tracked,
    /// so a changed local rule-set silently never hot-swapped.
    tracked_files: Vec<(PathBuf, Option<FileFingerprint>, Option<Duration>)>,
}

/// audit21 L06: YAML scalar shapes on the custom_config
/// surface (numeric password, yes/on bools) read like the
/// mihomo file surface. JSON values already typed are untouched
/// except string-key numeric/bool conversion, mirroring
/// clean_yaml_placeholders' key lists.
fn clean_custom_config_scalars(value: &mut Value) {
    clean_custom_config_scalars_inner(value, false);
}

fn clean_custom_config_scalars_inner(value: &mut Value, free_form: bool) {
    fn norm_key(k: &str) -> String {
        k.chars()
            .filter(|c| *c != '-' && *c != '_')
            .flat_map(|c| c.to_lowercase())
            .collect()
    }
    const STRING_KEYS: &[&str] = &[
        "name",
        "password",
        "username",
        "type",
        "server",
        "uuid",
        "id",
        "cipher",
        "sni",
        "servername",
        "host",
        "path",
        "key",
        "token",
        "secret",
        "shortid",
        "publickey",
        "obfspassword",
        // audit22 L06: aligned with Aerion clean_yaml list.
        "flow",
        "transport",
        "mode",
        "filter",
        "grpcservicename",
        "fingerprint",
        "clientfingerprint",
        "security",
        "network",
        "congestioncontrol",
        "udprelaymode",
        "role",
        "httpmode",
        "certmode",
        "paddingmin",
        "paddingmax",
    ];
    const BOOL_KEYS: &[&str] = &[
        "allowlan",
        "ipv6",
        "udp",
        "skipcertverify",
        "insecure",
        "disableudp",
        "includeall",
        "includeallproxies",
        "includeallproviders",
        "enable",
        "enabled",
        "autoroute",
        "fastopen",
        "reducertt",
        "disablesni",
        "quic",
        "blockads",
        "allowinsecurepanel",
    ];
    const FREE_FORM_KEYS: &[&str] = &[
        "headers",
        "extraheaders",
        "httpheaders",
        "pluginopts",
        "metadata",
        // audit26 L11: align with Aerion free-form list.
        "masquerade",
        "httpheader",
        "header",
    ];
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let norm = norm_key(k);
                // audit22 L06: free-form header values keep
                // literal strings; number/bool become strings.
                if FREE_FORM_KEYS.contains(&norm.as_str()) {
                    // audit23 L06: recurse into array values and
                    // nested maps, not just direct scalars.
                    fn stringify_free_form(v: &mut Value) {
                        match v {
                            Value::Number(n) => *v = Value::String(n.to_string()),
                            Value::Bool(b) => *v = Value::String(b.to_string()),
                            Value::Array(items) => items.iter_mut().for_each(stringify_free_form),
                            Value::Object(inner) => {
                                inner.values_mut().for_each(stringify_free_form)
                            }
                            _ => {}
                        }
                    }
                    stringify_free_form(v);
                }
                if !free_form && STRING_KEYS.contains(&norm.as_str()) {
                    match v {
                        Value::Number(n) => *v = Value::String(n.to_string()),
                        Value::Bool(b) => *v = Value::String(b.to_string()),
                        _ => {}
                    }
                }
                if !free_form
                    && BOOL_KEYS.contains(&norm.as_str())
                    && let Value::String(text) = v
                {
                    match text.trim().to_ascii_lowercase().as_str() {
                        "yes" | "on" | "true" | "1" => *v = Value::Bool(true),
                        "no" | "off" | "false" | "0" => *v = Value::Bool(false),
                        _ => {}
                    }
                }
                let child_free = free_form || FREE_FORM_KEYS.contains(&norm.as_str());
                clean_custom_config_scalars_inner(v, child_free);
            }
        }
        Value::Array(items) => {
            for item in items {
                clean_custom_config_scalars_inner(item, free_form);
            }
        }
        _ => {}
    }
}

/// Load an operator custom config file (JSON or YAML). Missing or
/// empty file is a warning + `None` (xbnode semantics); a present
/// but unparseable file fails config apply loudly.
pub(crate) async fn load_custom_config(path: &Path) -> anyhow::Result<Option<Value>> {
    // Size pre-check inside read_capped: an oversize custom
    // config is refused from its metadata, not after a full read.
    let raw = match crate::file_read::read_capped(path, crate::file_read::MAX_CONFIG_BYTES).await {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            error!(path = %path.display(), "custom config file not found, skipping (routing/DNS overrides absent)");
            return Ok(None);
        }
        Err(error) => {
            return Err(error).with_context(|| format!("read custom config {}", path.display()));
        }
    };
    let text = String::from_utf8(raw)
        .with_context(|| format!("custom config {} is not valid UTF-8", path.display()))?;
    // audit18 L26: BOM tolerated like Aerion's loader.
    let text = text.trim_start_matches('\u{feff}').to_string();
    if text.trim().is_empty() {
        warn!(path = %path.display(), "custom config file is empty, skipping");
        return Ok(None);
    }
    // audit19 L09: sniff after stripping JSONC comments, so a
    // comment-first file (`// route\n{...}`) is not misread as
    // YAML.
    let uncommented = strip_json_comments(&text);
    let value: Value = if uncommented.trim_start().starts_with('{') {
        // audit18 L26: JSONC comments/trailing commas like
        // Aerion; audit18 L22: duplicate keys fail loudly
        // instead of last-wins shadowing.
        let stripped = strip_json_trailing_commas(&uncommented);
        // audit20 L13 + audit21 L12: YAML flow mapping also
        // starts with `{`. Parse JSON first; the duplicate-key
        // scanner only judges text that IS JSON (a flow mapping
        // with duplicate keys gets the YAML parser's verdict,
        // and single-quoted braces are not JSON structure).
        match serde_json::from_str(&stripped) {
            Ok(value) => {
                if let Some(key) = find_duplicate_json_key(&stripped) {
                    anyhow::bail!(
                        "custom config {} has duplicate JSON key {key:?}",
                        path.display()
                    );
                }
                value
            }
            Err(json_error) => crate::yaml_config::parse_yaml_to_json_budgeted(&text)
                .with_context(|| {
                    format!(
                        "parse custom config {} as JSON ({json_error}) or YAML",
                        path.display()
                    )
                })?,
        }
    } else {
        crate::yaml_config::parse_yaml_to_json_budgeted(&text)
            .with_context(|| format!("parse custom config {} as YAML", path.display()))?
    };
    ensure!(
        value.is_object(),
        "custom config {} must be a JSON/YAML object",
        path.display()
    );
    // audit21 L06: same placeholder/scalar cleaning as the
    // Aerion file surface (custom_outbounds included).
    let mut value = value;
    clean_custom_config_scalars(&mut value);
    // Unsupported top-level sections must still fail by name
    // even when empty ("inbounds": []), so cleaning must not
    // erase them; supported placeholder sections may vanish.
    let unsupported: Vec<(String, Value)> = value
        .as_object()
        .map(|object| {
            object
                .iter()
                .filter(|(key, _)| {
                    !matches!(
                        key.as_str(),
                        "dns" | "outbounds" | "route" | "routing" | "endpoints" | "experimental"
                    )
                })
                .map(|(key, section)| (key.clone(), section.clone()))
                .collect()
        })
        .unwrap_or_default();
    ::aerion::config::clean_json_placeholders(&mut value);
    if let Some(object) = value.as_object_mut() {
        for (key, section) in unsupported {
            object.entry(key).or_insert(section);
        }
    }
    info!(path = %path.display(), "loaded custom config");
    Ok(Some(value))
}

/// audit18 L22: first duplicate object key in a JSON text, if
/// any. serde_json Value keeps only the last duplicate, so a
/// double-written key silently shadows the earlier value.
/// String escapes are decoded so "a" and "\u0061" collide.
pub(crate) fn find_duplicate_json_key(text: &str) -> Option<String> {
    // audit19 M1: depth-capped (serde_json's own 128 limit) and
    // byte-based: a hostile/broken panel response of `[[[[...`
    // must not grow an unbounded frame stack or a Vec<char> copy
    // before serde gets to reject it. Past the cap we stop
    // scanning; serde rejects such input anyway.
    const MAX_DEPTH: usize = 128;
    enum Frame {
        Object {
            keys: std::collections::HashSet<String>,
            expecting_key: bool,
        },
        Array,
    }
    let bytes = text.as_bytes();
    let mut stack: Vec<Frame> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                // audit20 L01: only object keys are decoded;
                // value strings are skipped byte-wise so a huge
                // string value costs no allocation here.
                let is_key = matches!(
                    stack.last(),
                    Some(Frame::Object {
                        expecting_key: true,
                        ..
                    })
                );
                if !is_key {
                    i += 1;
                    while i < bytes.len() {
                        match bytes[i] {
                            b'\\' => i += 2,
                            b'"' => {
                                i += 1;
                                break;
                            }
                            _ => i += 1,
                        }
                    }
                    continue;
                }
                // audit22 L07: bounded key decoding -- keep a
                // 256-byte prefix + full length + rolling hash,
                // never materialise a panel-sized key. Lone
                // surrogates hash their code unit so they do
                // not collide with a literal replacement char.
                struct KeyAcc {
                    prefix: String,
                    len: usize,
                    hasher: std::collections::hash_map::DefaultHasher,
                }
                impl KeyAcc {
                    fn push(&mut self, ch: char) {
                        use std::hash::Hash;
                        // audit23 L07: same hash for literal and
                        // \u-escaped forms of a long key.
                        0u8.hash(&mut self.hasher);
                        (ch as u32).hash(&mut self.hasher);
                        self.len += ch.len_utf8();
                        if self.prefix.len() < 256 {
                            self.prefix.push(ch);
                        }
                    }
                    fn push_code(&mut self, code: u32) {
                        use std::hash::Hash;
                        if let Some(ch) = char::from_u32(code) {
                            self.push(ch);
                            return;
                        }
                        1u8.hash(&mut self.hasher);
                        code.hash(&mut self.hasher);
                        let ch = '\u{fffd}';
                        self.len += ch.len_utf8();
                        if self.prefix.len() < 256 {
                            self.prefix.push(ch);
                        }
                    }
                }
                let mut decoded = KeyAcc {
                    prefix: String::new(),
                    len: 0,
                    hasher: std::collections::hash_map::DefaultHasher::new(),
                };
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => {
                            i += 1;
                            match bytes.get(i) {
                                Some(b'n') => decoded.push('\n'),
                                Some(b't') => decoded.push('\t'),
                                Some(b'r') => decoded.push('\r'),
                                Some(b'b') => decoded.push('\u{8}'),
                                Some(b'f') => decoded.push('\u{c}'),
                                Some(b'u') => {
                                    let hex = |from: usize| -> Option<u32> {
                                        let slice = bytes.get(from..from + 4)?;
                                        std::str::from_utf8(slice)
                                            .ok()
                                            .and_then(|h| u32::from_str_radix(h, 16).ok())
                                    };
                                    let mut code = hex(i + 1).unwrap_or(0xfffd);
                                    i += 4;
                                    if (0xd800..0xdc00).contains(&code)
                                        && bytes.get(i + 1) == Some(&b'\\')
                                        && bytes.get(i + 2) == Some(&b'u')
                                        && let Some(low) = hex(i + 3)
                                        && (0xdc00..0xe000).contains(&low)
                                    {
                                        code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                        i += 6;
                                    }
                                    decoded.push_code(code);
                                }
                                Some(other) => decoded.push(*other as char),
                                None => {}
                            }
                            i += 1;
                        }
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => {
                            // Copy one UTF-8 sequence verbatim so a
                            // literal key collides with its \u form.
                            let rest = &text[i..];
                            let ch = rest.chars().next().unwrap_or('\u{fffd}');
                            decoded.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                }
                if let Some(Frame::Object {
                    keys,
                    expecting_key,
                }) = stack.last_mut()
                    && *expecting_key
                {
                    // audit20 L01: store a bounded identity
                    // (prefix + length + hash) for long keys so
                    // the set cannot pin panel-sized strings;
                    // the returned name is likewise bounded.
                    let identity = if decoded.len > 256 {
                        use std::hash::Hasher;
                        format!(
                            "{}…(len {}, hash {:016x})",
                            decoded.prefix.chars().take(64).collect::<String>(),
                            decoded.len,
                            decoded.hasher.finish()
                        )
                    } else {
                        decoded.prefix.clone()
                    };
                    if !keys.insert(identity.clone()) {
                        return Some(identity);
                    }
                    *expecting_key = false;
                }
            }
            b'{' => {
                if stack.len() >= MAX_DEPTH {
                    return None;
                }
                stack.push(Frame::Object {
                    keys: std::collections::HashSet::new(),
                    expecting_key: true,
                });
                i += 1;
            }
            b'[' => {
                if stack.len() >= MAX_DEPTH {
                    return None;
                }
                stack.push(Frame::Array);
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                i += 1;
            }
            b',' => {
                if let Some(Frame::Object { expecting_key, .. }) = stack.last_mut() {
                    *expecting_key = true;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn strip_json_trailing_commas(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut output = String::with_capacity(text.len());
    let mut in_string = false;
    let mut escaped = false;
    for (index, ch) in chars.iter().enumerate() {
        if in_string {
            output.push(*ch);
            if escaped {
                escaped = false;
            } else if *ch == '\\' {
                escaped = true;
            } else if *ch == '"' {
                in_string = false;
            }
            continue;
        }
        if *ch == '"' {
            in_string = true;
            output.push(*ch);
            continue;
        }
        if *ch == ','
            && chars[index + 1..]
                .iter()
                .find(|next| !next.is_whitespace())
                .is_some_and(|next| *next == '}' || *next == ']')
        {
            continue;
        }
        output.push(*ch);
    }
    output
}

fn strip_json_comments(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;
    while let Some(ch) = chars.next() {
        if in_string {
            output.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            output.push(ch);
            continue;
        }
        if ch == '/' {
            match chars.peek().copied() {
                Some('/') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if next == '\n' {
                            output.push('\n');
                            break;
                        }
                    }
                }
                Some('*') => {
                    chars.next();
                    output.push(' ');
                    let mut prev = '\0';
                    for next in chars.by_ref() {
                        if next == '\n' {
                            output.push('\n');
                        }
                        if prev == '*' && next == '/' {
                            break;
                        }
                        prev = next;
                    }
                }
                _ => output.push(ch),
            }
        } else {
            output.push(ch);
        }
    }
    output
}

/// Split a custom config document into the sections RsNode merges.
/// Unknown/unsupported sections fail by name (xbnode silently
/// drops several; failing loud is the fork's documented policy).
async fn parse_custom_sections(
    value: &Value,
    base_dir: &Path,
    geo_dir: &Path,
) -> anyhow::Result<CustomSections> {
    let object = value.as_object().expect("checked object");
    let mut sections = CustomSections::default();
    for (key, section) in object {
        // audit19 L10: a placeholder section (`"dns": null`,
        // `"outbounds": []`) is absent, like the inner fields.
        // Unsupported sections still fail by name even when
        // empty: silently skipping `"inbounds": []` would hide
        // a section this build cannot honor.
        if !value_has_data(section)
            && matches!(
                key.as_str(),
                "dns" | "outbounds" | "route" | "routing" | "endpoints" | "experimental"
            )
        {
            continue;
        }
        match key.as_str() {
            "dns" => {
                sections
                    .rules
                    .extend(crate::dns_override::dns_outbound_routes(section));
                sections.dns = crate::dns_override::parse_dns_section(section)?.map(Arc::new);
            }
            "outbounds" => {
                sections.outbounds = section
                    .as_array()
                    .context("custom_config outbounds must be a list")?
                    .clone();
            }
            "route" => {
                parse_custom_route_section(section, base_dir, geo_dir, &mut sections).await?;
            }
            "routing" => {
                parse_custom_routing_section(section, &mut sections)?;
            }
            "endpoints" => {
                // Sing-box WireGuard endpoints are outbounds in
                // this build (userspace stack, SOCKS listener).
                let endpoints = section
                    .as_array()
                    .context("custom_config endpoints must be a list")?;
                for endpoint in endpoints {
                    let kind = endpoint
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    ensure!(
                        kind == "wireguard",
                        "custom_config endpoint type {kind:?} is not supported (wireguard only)"
                    );
                    sections.outbounds.push(endpoint.clone());
                }
            }
            "experimental" => {
                ensure!(
                    section.is_null()
                        || section
                            .as_object()
                            .is_some_and(|items| { items.values().all(|v| !value_has_data(v)) }),
                    "custom_config experimental section is not supported by this build"
                );
            }
            "inbounds" | "log" | "stats" | "policy" | "api" | "transport" => {
                bail!(
                    "custom_config {key} section is panel/kernel-managed and cannot be overridden"
                );
            }
            other => {
                bail!("custom_config section {other:?} is not supported");
            }
        }
    }
    Ok(sections)
}

/// sing-box `route` section: rules merge, rule_set definitions
/// register, final overrides the default outbound.
async fn parse_custom_route_section(
    section: &Value,
    base_dir: &Path,
    geo_dir: &Path,
    sections: &mut CustomSections,
) -> anyhow::Result<()> {
    let object = section
        .as_object()
        .context("custom_config route must be an object")?;
    for (key, field) in object {
        if !value_has_data(field) {
            continue;
        }
        match key.as_str() {
            "rules" => {
                sections.rules.extend(
                    field
                        .as_array()
                        .context("custom_config route.rules must be a list")?
                        .iter()
                        .cloned(),
                );
            }
            "rule_set" => {
                let definitions = field
                    .as_array()
                    .context("custom_config route.rule_set must be a list")?;
                ensure!(
                    definitions.len() <= 256,
                    "custom_config route.rule_set has too many entries"
                );
                for definition in definitions {
                    let (tag, rules, tracked) =
                        load_rule_set_definition(definition, base_dir, geo_dir).await?;
                    sections.rule_sets.push((tag, rules));
                    if let Some(tracked) = tracked {
                        sections.tracked_files.push(tracked);
                    }
                }
            }
            "final" => {
                sections.final_outbound = field
                    .as_str()
                    .map(|tag| tag.trim().to_string())
                    .filter(|tag| !tag.is_empty());
                ensure!(
                    sections.final_outbound.is_some(),
                    "custom_config route.final must be an outbound tag"
                );
            }
            other => {
                bail!("custom_config route field {other:?} is not supported");
            }
        }
    }
    Ok(())
}

/// xray `routing` section: rules merge (prepend semantics relative
/// to panel rules, still behind private/block), domainStrategy
/// AsIs only, balancers unsupported.
fn parse_custom_routing_section(
    section: &Value,
    sections: &mut CustomSections,
) -> anyhow::Result<()> {
    let object = section
        .as_object()
        .context("custom_config routing must be an object")?;
    for (key, field) in object {
        if !value_has_data(field) {
            continue;
        }
        match key.as_str() {
            "rules" => {
                sections.rules.extend(
                    field
                        .as_array()
                        .context("custom_config routing.rules must be a list")?
                        .iter()
                        .cloned(),
                );
            }
            "domainStrategy" => {
                if !value_has_data(field) {
                    continue;
                }
                let strategy = field.as_str().unwrap_or_default();
                ensure!(
                    strategy.eq_ignore_ascii_case("AsIs"),
                    "custom_config routing.domainStrategy {strategy:?} is not supported (AsIs only)"
                );
            }
            "balancers" => {
                ensure!(
                    field.is_null()
                        || field
                            .as_array()
                            .is_some_and(|items| items.iter().all(|v| !value_has_data(v))),
                    "custom_config routing.balancers are not supported by this build"
                );
            }
            other => {
                bail!("custom_config routing field {other:?} is not supported");
            }
        }
    }
    Ok(())
}

/// One sing-box rule_set definition: local binary .srs file
/// (relative to the custom config file) or remote https .srs.
async fn load_rule_set_definition(
    definition: &Value,
    base_dir: &Path,
    geo_dir: &Path,
) -> anyhow::Result<(
    String,
    Arc<Vec<HeadlessRule>>,
    Option<(PathBuf, Option<FileFingerprint>, Option<Duration>)>,
)> {
    let object = definition
        .as_object()
        .context("custom_config route.rule_set entries must be objects")?;
    let tag = strict_string_field("custom_config rule_set", object, "tag")?
        .context("custom_config rule_set entry is missing tag")?;
    let kind = strict_string_field("custom_config rule_set", object, "type")?
        .unwrap_or_else(|| "local".into())
        .to_ascii_lowercase();
    let format = strict_string_field("custom_config rule_set", object, "format")?
        .unwrap_or_else(|| "binary".into())
        .to_ascii_lowercase();
    ensure!(
        format == "binary",
        "custom_config rule_set {tag:?} format {format:?} is not supported (binary .srs only)"
    );
    let spec = GeoSpec {
        file_name: format!("custom-{}.srs", validate_category(&tag)?),
        url: String::new(),
    };
    match kind.as_str() {
        "local" => {
            // audit16 L19: local shape gets the same unknown-key
            // whitelist the remote branch always had.
            for key in object.keys() {
                ensure!(
                    matches!(key.as_str(), "tag" | "type" | "format" | "path"),
                    "custom_config rule_set {tag:?} field {key:?} is not supported"
                );
            }
            let path = strict_string_field("custom_config rule_set", object, "path")?
                .with_context(|| format!("custom_config rule_set {tag:?} is missing path"))?;
            let path = if Path::new(&path).is_relative() {
                base_dir.join(&path)
            } else {
                PathBuf::from(&path)
            };
            // Shared parsed cache, same as downloaded geo sets:
            // unchanged operator files are not re-parsed per build.
            // Fingerprint before reading: if the file changes
            // mid-build, the registry records the older identity
            // and the refresh gate stays due, instead of recording
            // the new identity for a table built from old content.
            let fingerprint = file_fingerprint(&path).await;
            if let Some(fingerprint) = fingerprint
                && let Some(rules) = cached_geo(&path, fingerprint)
            {
                return Ok((tag, rules, Some((path, Some(fingerprint), None))));
            }
            let bytes = crate::file_read::read_capped(&path, MAX_GEO_BYTES)
                .await
                .with_context(|| {
                    format!("read custom_config rule_set {tag:?} at {}", path.display())
                })?;
            let rules = parse_geo(&bytes, &spec)?;
            if let Some(fingerprint) = fingerprint {
                store_geo_cache(&path, fingerprint, &rules);
            }
            Ok((tag, rules, Some((path, fingerprint, None))))
        }
        "remote" => {
            let url = strict_string_field("custom_config rule_set", object, "url")?
                .with_context(|| format!("custom_config rule_set {tag:?} is missing url"))?;
            ensure!(
                url.starts_with("https://"),
                "custom_config rule_set {tag:?} url must use https://"
            );
            for key in object.keys() {
                ensure!(
                    matches!(
                        key.as_str(),
                        "tag" | "type" | "format" | "url" | "update_interval" | "download_detour"
                    ),
                    "custom_config rule_set {tag:?} field {key:?} is not supported"
                );
            }
            ensure!(
                object
                    .get("download_detour")
                    .is_none_or(|v| !value_has_data(v)),
                "custom_config rule_set {tag:?} download_detour is not supported"
            );
            let update_interval =
                parse_rule_set_update_interval(object.get("update_interval"), &tag)?;
            // Cache in the geo dir; refresh only when the cache
            // is older than update_interval, tracked by the geo
            // registry so the hourly gate rebuilds when due.
            // Parse BEFORE writing the cache: bad bytes must not
            // poison the last good copy.
            // Cache key includes the URL: changing the URL for
            // the same tag must not serve the old source until
            // update_interval, and tags differing only by case
            // must not share one file.
            let cache_path = geo_dir.join(format!("custom-{}-{}.srs", validate_category(&tag)?, {
                use sha2::{Digest, Sha256};
                let digest = Sha256::digest(format!("{tag}\0{url}").as_bytes());
                hex::encode(&digest[..8])
            }));
            let cache_fresh = tokio::fs::metadata(&cache_path)
                .await
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(|modified| SystemTime::now().duration_since(modified).ok())
                .is_some_and(|age| age < update_interval);
            if cache_fresh
                && let Ok(bytes) = crate::file_read::read_capped(&cache_path, MAX_GEO_BYTES).await
                && let Ok(rules) = parse_geo(&bytes, &spec)
            {
                return Ok((
                    tag,
                    rules,
                    Some((
                        cache_path.clone(),
                        file_fingerprint(&cache_path).await,
                        Some(update_interval),
                    )),
                ));
            }
            let download_spec = GeoSpec {
                file_name: spec.file_name.clone(),
                url,
            };
            match download_geo(&download_spec).await {
                Ok(bytes) => {
                    let rules = parse_geo(&bytes, &spec)?;
                    let _ = tokio::fs::create_dir_all(geo_dir).await;
                    if let Err(error) = write_atomic(&cache_path, &bytes).await {
                        warn!(tag = %tag, %error, "rule_set cache write failed");
                    }
                    return Ok((
                        tag,
                        rules,
                        Some((
                            cache_path.clone(),
                            file_fingerprint(&cache_path).await,
                            Some(update_interval),
                        )),
                    ));
                }
                Err(error) => match crate::file_read::read_capped(&cache_path, MAX_GEO_BYTES).await
                {
                    Ok(bytes) => {
                        warn!(tag = %tag, %error, "rule_set download failed; keeping cached copy");
                        let rules = parse_geo(&bytes, &spec)?;
                        return Ok((
                            tag,
                            rules,
                            Some((
                                cache_path.clone(),
                                file_fingerprint(&cache_path).await,
                                Some(update_interval),
                            )),
                        ));
                    }
                    Err(_) => Err(error),
                },
            }
        }
        other => bail!("custom_config rule_set {tag:?} type {other:?} is not supported"),
    }
}

/// Parse a remote rule_set `update_interval`: seconds number or
/// "24h"/"1d" style; default daily (sing-box default). The unit
/// multiplication is checked — an amount like
/// `999999999999999999d` must error explicitly instead of
/// wrapping (release) or panicking (debug) into a bogus
/// interval.
fn parse_rule_set_update_interval(value: Option<&Value>, tag: &str) -> anyhow::Result<Duration> {
    let secs = match value {
        None | Some(Value::Null) => 24 * 3600,
        Some(Value::String(text)) if text.trim().is_empty() => 24 * 3600,
        Some(Value::Number(number)) => number
            .as_u64()
            .filter(|secs| *secs > 0)
            .with_context(|| format!("custom_config rule_set {tag:?} update_interval invalid"))?,
        Some(Value::String(text)) => {
            let text = text.trim().to_ascii_lowercase();
            let (amount, unit) = text.split_at(
                text.find(|c: char| c.is_ascii_alphabetic())
                    .unwrap_or(text.len()),
            );
            let amount: u64 = amount.parse().with_context(|| {
                format!("custom_config rule_set {tag:?} update_interval invalid")
            })?;
            let multiplier: u64 = match unit {
                "" | "s" => 1,
                "m" => 60,
                "h" => 3600,
                "d" => 86400,
                _ => bail!(
                    "custom_config rule_set {tag:?} update_interval unit {unit:?} unsupported"
                ),
            };
            amount.checked_mul(multiplier).with_context(|| {
                format!("custom_config rule_set {tag:?} update_interval {text:?} overflows")
            })?
        }
        Some(_) => bail!("custom_config rule_set {tag:?} update_interval invalid"),
    };
    ensure!(
        secs > 0,
        "custom_config rule_set {tag:?} update_interval must be positive"
    );
    Ok(Duration::from_secs(secs))
}

/// Compile the full router for one node and spawn its proxy
/// outbound clients on loopback SOCKS listeners.
pub async fn build_router(
    remote: &NodeConfigResponse,
    settings: &RoutingConfig,
    geo_dir: &Path,
    force_geo_refresh: bool,
) -> anyhow::Result<BuiltRouter> {
    // Reject .mrs rule-set references (only in rule_set/path/url
    // positions — a password or domain containing ".mrs" is not
    // a rule-set and must not reject the whole table).
    fn contains_mrs(value: &Value) -> bool {
        match value {
            Value::Array(items) => items.iter().any(contains_mrs),
            Value::Object(object) => object.iter().any(|(key, value)| {
                (matches!(key.as_str(), "rule_set" | "path" | "url")
                    && match value {
                        Value::String(text) => text.trim().to_ascii_lowercase().ends_with(".mrs"),
                        Value::Array(items) => items.iter().any(|item| {
                            item.as_str()
                                .is_some_and(|t| t.trim().to_ascii_lowercase().ends_with(".mrs"))
                        }),
                        _ => false,
                    })
                    || contains_mrs(value)
            }),
            _ => false,
        }
    }
    // Resource caps BEFORE any geo download/compilation.
    ensure!(
        remote.routes.len() <= MAX_RULES
            && remote.custom_routes.len() <= MAX_RULES
            && remote.custom_outbounds.len() <= 256
            && settings.custom_routes.len() <= MAX_RULES
            && settings.custom_outbounds.len() <= 256,
        "routing input exceeds size limits (routes/custom_routes <= {MAX_RULES}, outbounds <= 256)"
    );
    ensure!(
        !remote.custom_routes.iter().any(contains_mrs)
            && !remote.custom_outbounds.iter().any(contains_mrs)
            && !settings.custom_routes.iter().any(contains_mrs)
            && !settings.custom_outbounds.iter().any(contains_mrs),
        "routing input references a mihomo .mrs rule-set, which this build does not support"
    );

    // Operator custom_config file (xbnode kernel.custom_config
    // deep merge): dns replaces, outbounds append, route rules
    // merge after the private-IP block and block toggles, before
    // panel rules. Loaded on every build so edits apply on the
    // next config sync / geo refresh.
    // Fingerprint before loading, for the same reason as local
    // rule-sets above: an edit landing during this build must
    // leave the refresh gate due, not be recorded as already
    // applied to a table compiled from the previous contents.
    let custom_fingerprint = match &settings.custom_config {
        Some(path) => file_fingerprint(Path::new(path)).await,
        None => None,
    };
    let custom = match &settings.custom_config {
        Some(path) => load_custom_config(Path::new(path)).await?,
        None => None,
    };
    let custom_content_hash = match &settings.custom_config {
        Some(path) => {
            crate::file_read::read_capped(Path::new(path), crate::file_read::MAX_CONFIG_BYTES)
                .await
                .ok()
                .map(|bytes| {
                    use sha2::{Digest, Sha256};
                    format!("{:x}", Sha256::digest(&bytes))
                })
        }
        None => None,
    };
    let custom_sections = match (&custom, &settings.custom_config) {
        (Some(value), Some(path)) => {
            let base_dir = Path::new(path)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            parse_custom_sections(value, &base_dir, geo_dir).await?
        }
        _ => CustomSections::default(),
    };

    let mut outbound_values = remote.custom_outbounds.clone();
    outbound_values.extend(settings.custom_outbounds.iter().cloned());
    outbound_values.extend(custom_sections.outbounds.iter().cloned());
    let outbounds = compile_outbounds(&outbound_values)?;
    let outbound_tags: BTreeSet<String> = outbounds
        .iter()
        .map(|outbound| outbound.tag.to_ascii_lowercase())
        .collect();

    let mut geo = GeoStore::new(geo_dir.to_path_buf(), force_geo_refresh);
    for (tag, set) in &custom_sections.rule_sets {
        // audit17 L14: duplicate tag must not silently overwrite.
        ensure!(
            geo.local_sets.insert(tag.clone(), set.clone()).is_none(),
            "custom_config rule-set tag {tag:?} is defined more than once"
        );
    }
    let toggles = settings.toggles();
    let mut sets = BlockRuleSets::default();
    if toggles.ads {
        for spec in ads_specs() {
            if let Some(set) = geo.load(&spec, false).await? {
                sets.ads.push(set);
            }
        }
    }
    if toggles.pt_tracker {
        for spec in pt_tracker_specs() {
            if let Some(set) = geo.load(&spec, false).await? {
                sets.pt_tracker.push(set);
            }
        }
    }
    if toggles.antivirus
        && let Some(set) = geo
            .load(&category_spec("geosite-category-antivirus.srs"), false)
            .await?
    {
        sets.antivirus.push(set);
    }
    if toggles.competitor
        && let Some(set) = geo
            .load(&category_spec("geosite-category-vpnservices.srs"), false)
            .await?
    {
        sets.competitor.push(set);
    }

    let mut table = RouteTable {
        rules: Vec::new(),
        default: RouteDecision::Direct,
        ..RouteTable::default()
    };
    if settings.block_private {
        table.rules.push(private_block_rule());
    }
    table.rules.extend(block_rules(&toggles, &sets)?);
    // Operator rules (custom_config file, then kernel.custom_route)
    // precede panel custom routes; none can bypass the private-IP
    // block or block toggles above (stricter than xbnode xray,
    // matching xbnode sing-box).
    table
        .rules
        .extend(compile_custom_routes(&custom_sections.rules, &outbound_tags, &mut geo).await?);
    table
        .rules
        .extend(compile_custom_routes(&settings.custom_routes, &outbound_tags, &mut geo).await?);
    table
        .rules
        .extend(compile_custom_routes(&remote.custom_routes, &outbound_tags, &mut geo).await?);
    table
        .rules
        .extend(compile_panel_routes(remote, &outbound_tags, &mut geo).await?);
    if let Some(final_tag) = &custom_sections.final_outbound {
        table.default = decision_for_tag(final_tag, &outbound_tags)?;
    }
    // Custom DNS override: direct dials resolve through the
    // operator's DNS servers via an internal loopback outbound.
    let dns_override = custom_sections.dns.clone();
    if dns_override.is_some() {
        ensure!(
            !outbound_tags.contains(DNS_DIRECT_TAG),
            "custom outbound tag {DNS_DIRECT_TAG:?} is reserved for the dns override"
        );
        for rule in &mut table.rules {
            if rule.action == RouteDecision::Direct {
                rule.action = RouteDecision::Proxy(DNS_DIRECT_TAG.to_string());
            }
        }
        if table.default == RouteDecision::Direct {
            table.default = RouteDecision::Proxy(DNS_DIRECT_TAG.to_string());
        }
    }
    ensure!(
        table.rules.len() <= MAX_RULES,
        "too many compiled route rules ({})",
        table.rules.len()
    );

    // Spawn proxy outbound clients; direct/block builtins need no
    // client task but still get a loopback route listener when a
    // custom outbound shadows the builtin tag, so Proxy(tag)
    // decisions resolve uniformly. Two passes: bind every listener
    // first so chained outbounds can dial their chain target
    // regardless of declaration order.
    let mut upstream_addrs: BTreeMap<String, SocketAddr> = BTreeMap::new();
    let tasks = crate::task_registry::TaskRegistry::new();
    let spawn_result = async {
        let mut listeners = Vec::new();
        for outbound in &outbounds {
            let listener = TcpListener::bind(("127.0.0.1", 0))
                .await
                .with_context(|| format!("bind outbound {} listener", outbound.tag))?;
            let addr = listener.local_addr()?;
            upstream_addrs.insert(outbound.tag.clone(), addr);
            listeners.push((listener, addr));
        }
        // Chain targets that are bare builtins get an on-demand
        // route listener (direct dials, block rejects explicitly).
        let mut builtin_chain_addrs: BTreeMap<String, SocketAddr> = BTreeMap::new();
        for outbound in &outbounds {
            let Some(chain) = &outbound.chain else {
                continue;
            };
            let key = chain.to_ascii_lowercase();
            if upstream_addrs
                .keys()
                .any(|tag| tag.eq_ignore_ascii_case(chain))
                || builtin_chain_addrs.contains_key(&key)
            {
                continue;
            }
            let decision = match key.as_str() {
                "direct" | "freedom" => RouteDecision::Direct,
                "block" | "reject" | "blackhole" => RouteDecision::Block,
                _ => continue, // validate_chains already rejected
            };
            let listener = TcpListener::bind(("127.0.0.1", 0))
                .await
                .context("bind builtin chain target listener")?;
            let addr = listener.local_addr()?;
            builtin_chain_addrs.insert(key, addr);
            spawn_outbound_client(
                format!("chain:{chain}"),
                listener,
                ::aerion::SingBoxClientConfig::Route(::aerion::router::RouteClientConfig {
                    listen: addr,
                    default: decision,
                    // audit14 M-B: shadow direct listener is the
                    // egress; it must enforce block_private itself.
                    private_block: settings.block_private,
                }),
                &tasks,
            );
        }
        let chain_addr = |chain: &str,
                          upstream_addrs: &BTreeMap<String, SocketAddr>,
                          builtin_chain_addrs: &BTreeMap<String, SocketAddr>|
         -> anyhow::Result<SocketAddr> {
            upstream_addrs
                .iter()
                .find(|(tag, _)| tag.eq_ignore_ascii_case(chain))
                .map(|(_, addr)| *addr)
                .or_else(|| {
                    builtin_chain_addrs
                        .get(&chain.to_ascii_lowercase())
                        .copied()
                })
                .with_context(|| format!("chain target {chain:?} has no listener"))
        };
        for (outbound, (listener, addr)) in outbounds.iter().zip(listeners) {
            match &outbound.client {
                Some(CompiledClient::WireGuard(json)) => {
                    let mut config = ::aerion::WireGuardClientConfig::from_json(json, addr)
                        .with_context(|| format!("outbound {}", outbound.tag))?;
                    if let Some(chain) = &outbound.chain {
                        let target_addr = chain_addr(chain, &upstream_addrs, &builtin_chain_addrs)?;
                        // Each peer endpoint is reached through a
                        // UDP relay that forwards via the chain
                        // outbound's SOCKS UDP association.
                        for peer in &mut config.peers {
                            let original = ::aerion::protocol::ProxyTarget::from_host_port(
                                &peer.endpoint_host,
                                peer.endpoint_port,
                            );
                            let relay_port =
                                spawn_chain_udp_relay(target_addr, original, &tasks).await?;
                            peer.endpoint_host = "127.0.0.1".into();
                            peer.endpoint_port = relay_port;
                        }
                    }
                    let tag = outbound.tag.clone();
                    let spawner = tasks.client_spawner();
                    tasks.spawn_listener(async move {
                        // Scoped: peer loops, outbound forwarding
                        // and per-connection tasks register in
                        // the router tree, so drain/abort reaches
                        // them instead of leaving the old
                        // WireGuard outbound running detached.
                        let result = ::aerion::client_tasks::scoped(spawner, async move {
                            ::aerion::run_wireguard_client_listener(listener, config).await
                        })
                        .await;
                        if let Err(error) = result {
                            warn!(outbound = %tag, %error, "wireguard outbound client exited");
                        }
                    });
                }
                Some(CompiledClient::SingBox(json)) => {
                    let mut json = json.clone();
                    if let Some(chain) = &outbound.chain {
                        let target_addr = chain_addr(chain, &upstream_addrs, &builtin_chain_addrs)?;
                        let _relay_port =
                            spawn_chain_relays(target_addr, &mut json, &outbound.tag, &tasks)
                                .await?;
                    }
                    let parsed: ::aerion::SingBoxOutbound = serde_json::from_value(json)
                        .with_context(|| {
                            format!("outbound {} is not a valid outbound", outbound.tag)
                        })?;
                    let config = parsed.to_client_config(addr)?;
                    spawn_outbound_client(outbound.tag.clone(), listener, config, &tasks);
                }
                None => {
                    let decision = outbound.builtin.clone().unwrap_or(RouteDecision::Direct);
                    if let (Some(chain), RouteDecision::Direct) = (&outbound.chain, &decision) {
                        // Chained direct: relay everything through
                        // the chain outbound (sing-box direct+detour).
                        let target_addr = chain_addr(chain, &upstream_addrs, &builtin_chain_addrs)?;
                        let config = ::aerion::SingBoxClientConfig::SocksProxy(
                            ::aerion::SocksProxyClientConfig {
                                listen: addr,
                                server_host: target_addr.ip().to_string(),
                                server_port: target_addr.port(),
                                username: String::new(),
                                password: String::new(),
                                udp: true,
                            },
                        );
                        spawn_outbound_client(outbound.tag.clone(), listener, config, &tasks);
                    } else {
                        let config = ::aerion::SingBoxClientConfig::Route(
                            ::aerion::router::RouteClientConfig {
                                listen: addr,
                                default: decision,
                                private_block: settings.block_private,
                            },
                        );
                        spawn_outbound_client(outbound.tag.clone(), listener, config, &tasks);
                    }
                }
            }
        }
        anyhow::Ok(())
    }
    .await;
    if let Err(error) = spawn_result {
        tasks.abort_all();
        return Err(error);
    }

    if let Some(dns) = dns_override {
        let listener = match TcpListener::bind(("127.0.0.1", 0)).await {
            Ok(listener) => listener,
            Err(error) => {
                // Already-spawned outbound/chain tasks must not
                // leak serving the old config.
                tasks.abort_all();
                return Err(error).context("bind dns-direct outbound listener");
            }
        };
        let addr = listener.local_addr()?;
        upstream_addrs.insert(DNS_DIRECT_TAG.to_string(), addr);
        tasks.spawn_listener(crate::dns_override::serve_dns_direct(
            listener,
            dns,
            settings.block_private,
            tasks.clone(),
        ));
    }

    if let Err(error) = validate_outbounds(&table, &upstream_addrs) {
        tasks.abort_all();
        return Err(error);
    }
    // Record what this build observed on disk so the hourly geo
    // refresh can skip recompiling an unchanged table. Only a
    // successful build records: a failed build leaves the gate
    // due so the refresh retries.
    {
        let mut entries = geo.loaded.clone();
        if let Some(path) = &settings.custom_config {
            entries.push((
                PathBuf::from(path),
                GeoFileState {
                    fingerprint: custom_fingerprint,
                    // Missing custom_config: keep gate due so a
                    // file created later is picked up hourly.
                    failed: custom_fingerprint.is_none(),
                    stale_triggers: false,
                    stale_after: None,
                    content_hash: custom_content_hash.clone(),
                },
            ));
        }
        for (path, fingerprint, stale_after) in &custom_sections.tracked_files {
            entries.push((
                path.clone(),
                GeoFileState {
                    fingerprint: *fingerprint,
                    failed: false,
                    stale_triggers: stale_after.is_some(),
                    stale_after: *stale_after,
                    content_hash: None,
                },
            ));
        }
        let mut registry = geo_registry().lock().unwrap_or_else(|e| e.into_inner());
        let key = (geo_dir.to_path_buf(), router_config_key(remote, settings));
        // Bound panel-driven routing churn; clearing only forces
        // one rebuild, geo gating semantics are preserved.
        if registry.len() >= 128 && !registry.contains_key(&key) {
            registry.clear();
        }
        registry.insert(key, entries);
    }
    info!(
        rules = table.rules.len(),
        outbounds = upstream_addrs.len(),
        custom_config = settings.custom_config.is_some(),
        block_ads = toggles.ads,
        block_bt_proto = toggles.bt_proto,
        "routing table compiled"
    );
    Ok(BuiltRouter {
        router: Arc::new(
            ServerRouter::new(table, upstream_addrs).with_private_block(settings.block_private),
        ),
        tasks,
        geo_changed: geo.changed,
        armed: true,
    })
}

// ---------------------------------------------------------------------
// Outbound chaining relays
// ---------------------------------------------------------------------

/// Rewrite a chained sing-box outbound's server to a local relay
/// and spawn TCP+UDP relays that dial the original server through
/// the chain outbound's SOCKS listener. Both transports are always
/// relayed: stream protocols use TCP, while Shadowsocks/SOCKS UDP,
/// Hysteria2/TUIC and QUIC-based clients send UDP to the server
/// address directly. TLS SNI and transport Host are pinned to the
/// original server name so the wire behavior matches an unchained
/// dial (the domain target itself stays unresolved until the
/// chain exit).
async fn spawn_chain_relays(
    chain_addr: SocketAddr,
    json: &mut Value,
    tag: &str,
    tasks: &Arc<crate::task_registry::TaskRegistry>,
) -> anyhow::Result<u16> {
    let object = json
        .as_object_mut()
        .with_context(|| format!("outbound {tag} is not an object"))?;
    let server = object
        .get("server")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .with_context(|| format!("chained outbound {tag} has no server to relay to"))?;
    let server_port = object
        .get("server_port")
        .and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
        })
        .filter(|port| (1..=65535).contains(port))
        .with_context(|| {
            format!("chained outbound {tag} needs an explicit server_port to relay to")
        })? as u16;
    let target = ::aerion::protocol::ProxyTarget::from_host_port(&server, server_port);
    let server_is_domain = matches!(target, ::aerion::protocol::ProxyTarget::Domain(..));
    if server_is_domain {
        if let Some(tls) = object.get_mut("tls").and_then(Value::as_object_mut)
            && tls.get("enabled").and_then(Value::as_bool) != Some(false)
            && !tls.contains_key("server_name")
        {
            tls.insert("server_name".into(), json!(server));
        }
        if let Some(transport) = object.get_mut("transport").and_then(Value::as_object_mut) {
            let transport_type = transport
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_ascii_lowercase();
            if matches!(
                transport_type.as_str(),
                "ws" | "websocket" | "grpc" | "http" | "xhttp"
            ) && !transport.contains_key("host")
            {
                transport.insert("host".into(), json!(server));
            }
        }
    }
    // Bind TCP and UDP relays on the same loopback port: clients
    // use one server address for both transports.
    let mut attempt = 0;
    let (tcp_listener, udp_socket, relay_port) = loop {
        attempt += 1;
        ensure!(attempt <= 16, "bind chain relay for outbound {tag}");
        let tcp_listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .with_context(|| format!("bind chain relay for outbound {tag}"))?;
        let relay_port = tcp_listener.local_addr()?.port();
        match UdpSocket::bind(("127.0.0.1", relay_port)).await {
            Ok(udp_socket) => break (tcp_listener, udp_socket, relay_port),
            Err(_) => continue,
        }
    };
    object.insert("server".into(), json!("127.0.0.1"));
    object.insert("server_port".into(), json!(relay_port));

    {
        let target = target.clone();
        let conn_limit = Arc::new(tokio::sync::Semaphore::new(1024));
        let child_tasks = tasks.clone();
        tasks.spawn_listener(async move {
            loop {
                let (mut local, _peer) = match tcp_listener.accept().await {
                    Ok(pair) => pair,
                    Err(error) => {
                        // Transient accept errors (EMFILE) must not
                        // kill the relay permanently.
                        warn!(%error, "chain relay accept failed; retrying");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    continue;
                };
                let target = target.clone();
                child_tasks.spawn(async move {
                    let _permit = permit;
                    match tokio::time::timeout(
                        Duration::from_secs(15),
                        ::aerion::socks::connect_tcp(chain_addr, &target),
                    )
                    .await
                    {
                        Ok(Ok(mut remote)) => {
                            let _ =
                                tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                        }
                        Ok(Err(error)) => {
                            tracing::debug!(%error, "chain relay dial through chain outbound failed");
                        }
                        Err(_) => {
                            tracing::debug!("chain relay dial timed out");
                        }
                    }
                });
            }
        });
    }
    spawn_chain_udp_relay_task(chain_addr, target, udp_socket, tasks);
    Ok(relay_port)
}

/// UDP-only chain relay (WireGuard peer endpoints): bind a
/// loopback UDP socket and forward datagrams to `target` through
/// the chain outbound's SOCKS UDP association.
async fn spawn_chain_udp_relay(
    chain_addr: SocketAddr,
    target: ::aerion::protocol::ProxyTarget,
    tasks: &Arc<crate::task_registry::TaskRegistry>,
) -> anyhow::Result<u16> {
    let udp_socket = UdpSocket::bind(("127.0.0.1", 0))
        .await
        .context("bind wireguard chain UDP relay")?;
    let relay_port = udp_socket.local_addr()?.port();
    spawn_chain_udp_relay_task(chain_addr, target, udp_socket, tasks);
    Ok(relay_port)
}

fn spawn_chain_udp_relay_task(
    chain_addr: SocketAddr,
    target: ::aerion::protocol::ProxyTarget,
    udp_socket: UdpSocket,
    tasks: &Arc<crate::task_registry::TaskRegistry>,
) {
    let child_tasks = tasks.clone();
    tasks.spawn_listener(async move {
        let udp_socket = Arc::new(udp_socket);
        // One SOCKS UDP association per local peer (the chained
        // client), created lazily and dropped on idle/close so a
        // restarted chain outbound is re-associated.
        let mut peers: HashMap<SocketAddr, tokio::sync::mpsc::Sender<Vec<u8>>> = HashMap::new();
        // Global queued-bytes budget across all peers (channel
        // depth alone allowed 256 peers x 256 x 64KiB).
        let queued_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        const CHAIN_UDP_QUEUE_BUDGET: usize = 8 * 1024 * 1024;
        let mut buffer = vec![0u8; 65535];
        loop {
            let (read, peer) = match udp_socket.recv_from(&mut buffer).await {
                Ok(pair) => pair,
                Err(error) => {
                    warn!(%error, "chain UDP relay receive failed; retrying");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            if !peer.ip().is_loopback() {
                continue;
            }
            let payload = buffer[..read].to_vec();
            let sender = match peers.get(&peer) {
                Some(sender) if !sender.is_closed() => sender.clone(),
                _ => {
                    if peers.len() >= 256 {
                        peers.retain(|_, sender| !sender.is_closed());
                        if peers.len() >= 256 {
                            continue;
                        }
                    }
                    let (sender, receiver) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                    peers.insert(peer, sender.clone());
                    child_tasks.spawn(chain_udp_peer_task(
                        chain_addr,
                        target.clone(),
                        udp_socket.clone(),
                        peer,
                        receiver,
                        queued_bytes.clone(),
                    ));
                    sender
                }
            };
            // Reserve against the global budget; full queue or
            // budget drops this datagram (UDP semantics) without
            // tearing down the association.
            let len = payload.len();
            let reserved = queued_bytes
                .try_update(
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Acquire,
                    |cur| (cur + len <= CHAIN_UDP_QUEUE_BUDGET).then_some(cur + len),
                )
                .is_ok();
            if !reserved || sender.try_send(payload).is_err() {
                if reserved {
                    queued_bytes.fetch_sub(len, std::sync::atomic::Ordering::AcqRel);
                }
                if sender.is_closed() {
                    peers.remove(&peer);
                }
            }
        }
    });
}

/// Whether a chain UDP reply source is the association relay
/// endpoint packets were sent to. Canonicalized so an
/// IPv4-mapped IPv6 form of the same endpoint still matches.
fn chain_udp_reply_source_allowed(from: SocketAddr, bind: SocketAddr) -> bool {
    ::aerion::protocol::canonicalize_socket_addr(from)
        == ::aerion::protocol::canonicalize_socket_addr(bind)
}

async fn chain_udp_peer_task(
    chain_addr: SocketAddr,
    target: ::aerion::protocol::ProxyTarget,
    relay_socket: Arc<UdpSocket>,
    peer: SocketAddr,
    mut receiver: tokio::sync::mpsc::Receiver<Vec<u8>>,
    queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
) {
    let association = match ::aerion::socks::udp_associate(chain_addr).await {
        Ok(association) => association,
        Err(error) => {
            tracing::debug!(%error, "chain UDP relay association failed; backing off");
            // Negative-cache: hold the peer slot briefly so a dead
            // chain outbound is not re-associated per datagram.
            // Drain (releasing budget) while backing off.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while let Ok(Some(payload)) = tokio::time::timeout_at(deadline, receiver.recv()).await {
                queued_bytes.fetch_sub(payload.len(), std::sync::atomic::Ordering::AcqRel);
            }
            return;
        }
    };
    let mut control = association.control;
    let mut buffer = vec![0u8; 65535];
    let mut control_byte = [0u8; 1];
    'outer: loop {
        tokio::select! {
            payload = receiver.recv() => {
                let Some(payload) = payload else { break 'outer };
                queued_bytes.fetch_sub(payload.len(), std::sync::atomic::Ordering::AcqRel);
                let Ok(packet) = ::aerion::uot::encode_socks_udp_packet(&target, &payload)
                else {
                    continue;
                };
                if association.udp.send_to(&packet, association.bind).await.is_err() {
                    break 'outer;
                }
            }
            received = association.udp.recv_from(&mut buffer) => {
                let Ok((read, from)) = received else { break 'outer };
                // Replies come from the UDP association's relay
                // endpoint (`association.bind`, where packets are
                // sent), NOT from the SOCKS TCP listener
                // (`chain_addr`): the relay port is normally a
                // different ephemeral port, so validating against
                // `chain_addr` dropped every legitimate reply.
                if !chain_udp_reply_source_allowed(from, association.bind) {
                    continue;
                }
                if let Ok((_source, payload)) =
                    ::aerion::uot::parse_socks_udp_packet(&buffer[..read])
                {
                    let _ = relay_socket.send_to(payload, peer).await;
                }
            }
            read = tokio::io::AsyncReadExt::read(&mut control, &mut control_byte) => {
                // Control connection closed: association is dead.
                if matches!(read, Ok(0) | Err(_)) {
                    break 'outer;
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(180)) => {
                // Idle association cleanup.
                break 'outer;
            }
        }
    }
    // Release budget for still-queued datagrams on exit.
    receiver.close();
    while let Ok(payload) = receiver.try_recv() {
        queued_bytes.fetch_sub(payload.len(), std::sync::atomic::Ordering::AcqRel);
    }
}

fn spawn_outbound_client(
    tag: String,
    listener: TcpListener,
    config: ::aerion::SingBoxClientConfig,
    tasks: &Arc<crate::task_registry::TaskRegistry>,
) {
    let spawner = tasks.client_spawner();
    tasks.spawn_listener(async move {
        use ::aerion::SingBoxClientConfig as Config;
        // Scoped: per-connection and session background tasks
        // register in the router tree (drain grace, then abort)
        // instead of detaching from the listener and serving
        // the replaced outbound configuration indefinitely.
        let result = ::aerion::client_tasks::scoped(spawner, async move {
            match config {
                Config::Route(config) => {
                    ::aerion::run_route_client_listener(listener, config).await
                }
                Config::Shadowsocks(config) => {
                    ::aerion::run_shadowsocks_client_listener(listener, config).await
                }
                Config::SocksProxy(config) => {
                    ::aerion::run_socks_proxy_client_listener(listener, config).await
                }
                Config::HttpProxy(config) => {
                    ::aerion::run_http_proxy_client_listener(listener, config).await
                }
                Config::Vless(config) => {
                    ::aerion::run_vless_client_listener(listener, config, None).await
                }
                Config::Vmess(config) => {
                    ::aerion::run_vmess_client_listener(listener, config).await
                }
                Config::Trojan(config) => {
                    ::aerion::run_trojan_client_listener(listener, config, None).await
                }
                Config::Hysteria2(config) => {
                    ::aerion::run_hysteria2_client_listener(listener, config).await
                }
                Config::Mieru(config) => {
                    ::aerion::run_mieru_client_listener(listener, config).await
                }
                Config::AnyTls(config) => {
                    ::aerion::run_client_listener(listener, config, None).await
                }
                Config::Naive(config) => {
                    ::aerion::run_naive_client_listener(listener, config).await
                }
                Config::Tuic(config) => ::aerion::run_tuic_client_listener(listener, config).await,
            }
        })
        .await;
        if let Err(error) = result {
            warn!(outbound = %tag, %error, "proxy outbound client exited");
        }
    });
}

/// Default geo data directory for an instance config path:
/// `<parent>/<stem>.geo/`.
pub fn default_geo_dir(config_path: &Path) -> PathBuf {
    let parent = config_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = config_path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("rsnode");
    parent.join(format!("{stem}.geo"))
}

#[cfg(test)]
mod geo_fetch_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Loopback mock HTTP server: `/big.srs` serves a 1MiB body
    /// (real geo magnitude, chunked so the streaming cap path —
    /// not the Content-Length pre-check — is what bounds it),
    /// `/geosite-cn.srs` serves the on-disk .srs fixture, its
    /// `.sha256` sidecar 404s (sidecar-optional path).
    async fn spawn_geo_mock() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    let text = String::from_utf8_lossy(&request);
                    let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let body: Option<Vec<u8>> = match path.as_str() {
                        "/big.srs" => Some((0..1024 * 1024u32).map(|i| (i % 251) as u8).collect()),
                        "/geosite-cn.srs" => std::fs::read(
                            Path::new(env!("CARGO_MANIFEST_DIR"))
                                .join("tests/fixtures/geosite-category-ads-all.srs"),
                        )
                        .ok(),
                        _ => None,
                    };
                    match body {
                        Some(body) => {
                            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            if socket.write_all(head.as_bytes()).await.is_err() {
                                return;
                            }
                            for chunk in body.chunks(32 * 1024) {
                                let frame = format!("{:x}\r\n", chunk.len());
                                if socket.write_all(frame.as_bytes()).await.is_err()
                                    || socket.write_all(chunk).await.is_err()
                                    || socket.write_all(b"\r\n").await.is_err()
                                {
                                    return;
                                }
                            }
                            let _ = socket.write_all(b"0\r\n\r\n").await;
                        }
                        None => {
                            let _ = socket
                                .write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        }
                    }
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn geo_fetch_streams_body_far_above_sidecar_cap() {
        TEST_ALLOW_LOOPBACK_HTTP.with(|flag| flag.set(true));
        let base = spawn_geo_mock().await;
        // Payload cap: a 1MiB body must stream through whole.
        // Regression: the chunk sink hardcoded the 4KiB sidecar
        // cap, so every real geo/rule_set download died here.
        let fetch = fetch_geo_url(&format!("{base}/big.srs"), MAX_GEO_BYTES, "big.srs")
            .await
            .expect("fetch 1MiB geo body");
        assert!(fetch.status.is_success());
        assert!(fetch.read_complete);
        assert_eq!(fetch.body.len(), 1024 * 1024);
        assert_eq!(fetch.body[123_457], (123_457u32 % 251) as u8);
        // The same body under the sidecar cap is still rejected
        // mid-stream (chunked: no Content-Length to pre-check).
        let capped = fetch_geo_url(
            &format!("{base}/big.srs"),
            MAX_SIDECAR_BYTES,
            "big.srs sha256 sidecar",
        )
        .await;
        assert!(
            matches!(capped, Err(GeoFetchError::Fatal(_))),
            "sidecar cap must still bound the streamed body"
        );
    }

    #[tokio::test]
    async fn geo_load_without_cache_downloads_and_persists() {
        // New-node path: empty geo dir, required set. Before the
        // cap fix this failed for any payload over 4KiB (the
        // fixture is ~8KiB) and config apply died with it; an
        // old cache used to mask the failure.
        TEST_ALLOW_LOOPBACK_HTTP.with(|flag| flag.set(true));
        let base = spawn_geo_mock().await;
        let dir = std::env::temp_dir().join(format!(
            "rsnode-geo-nocache-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let spec = GeoSpec {
            file_name: "geosite-cn.srs".into(),
            url: format!("{base}/geosite-cn.srs"),
        };
        let mut store = GeoStore::new(dir.clone(), false);
        let rules = store
            .load(&spec, true)
            .await
            .expect("no-cache required geo load")
            .expect("rules present");
        assert!(!rules.is_empty());
        let persisted = std::fs::metadata(dir.join("geosite-cn.srs"))
            .expect("downloaded geo file persisted")
            .len();
        assert!(
            persisted > MAX_SIDECAR_BYTES as u64,
            "persisted payload {persisted} must exceed the old 4KiB kill line"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests;
