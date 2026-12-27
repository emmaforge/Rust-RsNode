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
use tracing::{info, warn};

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
}

impl BuiltRouter {
    pub fn abort(self) {
        self.tasks.abort_all();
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
    let cache = geo_parse_cache().lock().expect("geo parse cache poisoned");
    cache
        .get(path)
        .filter(|entry| entry.fingerprint == fingerprint)
        .map(|entry| entry.rules.clone())
}

fn store_geo_cache(path: &Path, fingerprint: FileFingerprint, rules: &Arc<Vec<HeadlessRule>>) {
    let mut cache = geo_parse_cache().lock().expect("geo parse cache poisoned");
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
        let registry = geo_registry().lock().expect("geo registry poisoned");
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
        if state.stale_triggers {
            match current {
                Some((_, modified)) => {
                    let stale = SystemTime::now()
                        .duration_since(modified)
                        .map_or(true, |age| age > GEO_STALE_AFTER);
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
    if let Some(category) = stem.strip_prefix("geosite-") {
        return geosite_spec(category);
    }
    if let Some(category) = stem.strip_prefix("geoip-") {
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

async fn download_geo(spec: &GeoSpec) -> anyhow::Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("rsnode-geo/1")
        .build()
        .context("build geo download client")?;
    let mut response = client
        .get(&spec.url)
        .send()
        .await
        .with_context(|| format!("download {}", spec.url))?;
    ensure!(
        response.url().scheme() == "https",
        "geo download {} redirected to a non-https URL",
        spec.url
    );
    ensure!(
        response.status().is_success(),
        "geo download {} returned {}",
        spec.url,
        response.status()
    );
    if let Some(length) = response.content_length() {
        ensure!(
            length <= MAX_GEO_BYTES as u64,
            "geo data {} is too large ({length} bytes)",
            spec.file_name
        );
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("read geo download {}", spec.url))?
    {
        ensure!(
            bytes.len() + chunk.len() <= MAX_GEO_BYTES,
            "geo data {} exceeds size limit",
            spec.file_name
        );
        bytes.extend_from_slice(&chunk);
    }
    // Verify the published sha256 sidecar when the upstream provides
    // one; absence is not fatal (xbnode behaviour), mismatch is.
    // The sidecar body is streamed under a 4 KiB cap instead of
    // `text()`: a hostile or broken upstream answering the sidecar
    // URL with an unbounded body must not be allocated whole.
    // Oversize is fatal to the download (the caller keeps the
    // previous geo data), not treated as "no sidecar" — otherwise
    // padding the sidecar would silently downgrade away checksum
    // verification of the payload.
    if let Ok(mut sidecar) = client.get(format!("{}.sha256", spec.url)).send().await
        && sidecar.status().is_success()
    {
        ensure!(
            sidecar.url().scheme() == "https",
            "geo sidecar {}.sha256 redirected to a non-https URL",
            spec.url
        );
        if let Some(length) = sidecar.content_length() {
            ensure!(
                length <= MAX_SIDECAR_BYTES as u64,
                "geo data {} sha256 sidecar is too large ({length} bytes)",
                spec.file_name
            );
        }
        let mut body = Vec::new();
        // A mid-body read error keeps the old `text()` behaviour
        // (sidecar unusable, verification skipped); only oversize
        // and non-https are fatal, per above.
        let mut read_complete = true;
        loop {
            match sidecar.chunk().await {
                Ok(Some(chunk)) => push_sidecar_chunk(&mut body, &chunk, &spec.file_name)?,
                Ok(None) => break,
                Err(_) => {
                    read_complete = false;
                    break;
                }
            }
        }
        if read_complete && let Some(expected) = sidecar_expected_hash(&body) {
            use sha2::Digest;
            let actual = hex::encode(sha2::Sha256::digest(&bytes));
            ensure!(
                actual.eq_ignore_ascii_case(expected),
                "geo data {} sha256 mismatch",
                spec.file_name
            );
        }
    }
    Ok(bytes)
}

/// Append one streamed sidecar chunk, rejecting (without
/// appending) any chunk that would cross the cap, so a chunked
/// or lying-Content-Length body is bounded exactly like a
/// declared-oversize one.
fn push_sidecar_chunk(body: &mut Vec<u8>, chunk: &[u8], file_name: &str) -> anyhow::Result<()> {
    ensure!(
        body.len() + chunk.len() <= MAX_SIDECAR_BYTES,
        "geo data {file_name} sha256 sidecar exceeds size limit"
    );
    body.extend_from_slice(chunk);
    Ok(())
}

/// First whitespace-separated token of a sidecar body, when it is
/// exactly a 64-char hex sha256. Anything else (HTML error page,
/// empty body) means "no usable sidecar", as before.
fn sidecar_expected_hash(body: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(body).ok()?;
    let expected = text.split_whitespace().next()?;
    (expected.len() == 64 && expected.chars().all(|c| c.is_ascii_hexdigit())).then_some(expected)
}

async fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("srs.tmp-{}-{unique}", std::process::id()));
    tokio::fs::write(&tmp, bytes)
        .await
        .with_context(|| format!("write {}", tmp.display()))?;
    tokio::fs::rename(&tmp, path)
        .await
        .with_context(|| format!("rename {} to {}", tmp.display(), path.display()))?;
    Ok(())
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
    let object = value
        .as_object()
        .with_context(|| format!("custom_outbounds[{index}] must be an object"))?;
    let tag = string_field(object, "tag")
        .with_context(|| format!("custom_outbounds[{index}].tag is required"))?;
    ensure!(!tag.is_empty(), "custom_outbounds[{index}].tag is empty");
    let chain = extract_chain(index, &tag, object)?;
    let kind_hint = string_field(object, "type")
        .or_else(|| string_field(object, "protocol"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    if kind_hint == "wireguard" {
        // Validate now so a bad outbound fails apply, not the
        // first connection. The real listen address is assigned
        // at spawn.
        ::aerion::WireGuardClientConfig::from_json(
            value,
            "127.0.0.1:9".parse().expect("static addr"),
        )
        .with_context(|| format!("custom_outbounds[{index}] ({tag})"))?;
        return Ok(CompiledOutbound {
            tag,
            client: Some(CompiledClient::WireGuard(value.clone())),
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
    if let Some(port) = object.remove("port") {
        object.entry("server_port").or_insert(port);
    }
    if let Some(port) = object.remove("serverPort") {
        object.entry("server_port").or_insert(port);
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
    let settings = object
        .get("settings")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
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
            !settings.contains_key(reserved),
            "custom_outbounds[{index}].settings.{reserved} is reserved"
        );
    }
    match protocol.as_str() {
        "freedom" | "direct" => {
            ensure!(
                settings.is_empty(),
                "custom_outbounds[{index}] freedom outbound takes no settings"
            );
            return Ok(json!({"type": "direct", "tag": tag}));
        }
        "blackhole" | "block" => {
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
    let xray_mux = settings
        .get("mux")
        .and_then(|mux| mux.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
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
    let address = string_field(server, "address")
        .with_context(|| format!("custom_outbounds[{index}] server address is required"))?;
    object.insert("server".into(), json!(address));
    let port = server
        .get("port")
        .cloned()
        .with_context(|| format!("custom_outbounds[{index}] server port is required"))?;
    object.insert("server_port".into(), port);
    match protocol {
        "vmess" | "vless" => {
            let user = server
                .get("users")
                .and_then(Value::as_array)
                .and_then(|users| users.first())
                .and_then(Value::as_object)
                .with_context(|| format!("custom_outbounds[{index}] user is required"))?;
            let id = string_field(user, "id")
                .with_context(|| format!("custom_outbounds[{index}] user id is required"))?;
            object.insert("uuid".into(), json!(id));
            if let Some(flow) = string_field(user, "flow").filter(|f| !f.is_empty()) {
                object.insert("flow".into(), json!(flow));
            }
            if let Some(encryption) = string_field(user, "encryption")
                && !encryption.eq_ignore_ascii_case("none")
            {
                object.insert("encryption".into(), json!(encryption));
            }
            if let Some(security) = string_field(user, "security") {
                object.insert("security".into(), json!(security));
            }
            if let Some(alter_id) = user.get("alterId") {
                object.insert("alter_id".into(), alter_id.clone());
            }
        }
        "trojan" => {
            let password = string_field(server, "password")
                .with_context(|| format!("custom_outbounds[{index}] password is required"))?;
            object.insert("password".into(), json!(password));
        }
        "shadowsocks" => {
            let method = string_field(server, "method")
                .with_context(|| format!("custom_outbounds[{index}] method is required"))?;
            let password = string_field(server, "password")
                .with_context(|| format!("custom_outbounds[{index}] password is required"))?;
            object.insert("method".into(), json!(method));
            object.insert("password".into(), json!(password));
        }
        "socks" | "http" => {
            if let Some(user) = server
                .get("users")
                .and_then(Value::as_array)
                .and_then(|users| users.first())
                .and_then(Value::as_object)
            {
                if let Some(name) = string_field(user, "user") {
                    object.insert("username".into(), json!(name));
                }
                if let Some(password) = string_field(user, "pass") {
                    object.insert("password".into(), json!(password));
                }
            }
        }
        _ => unreachable!("native xray shapes only for listed protocols"),
    }
    if let Some(stream) = settings.get("streamSettings").and_then(Value::as_object) {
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
    let network = string_field(stream, "network")
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    let security = string_field(stream, "security")
        .unwrap_or_else(|| "none".into())
        .to_ascii_lowercase();
    match security.as_str() {
        "none" => {}
        "tls" => {
            let tls = stream
                .get("tlsSettings")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let mut tls_object = Map::new();
            tls_object.insert("enabled".into(), json!(true));
            if let Some(server_name) = string_field(&tls, "serverName") {
                tls_object.insert("server_name".into(), json!(server_name));
            }
            if let Some(insecure) = tls.get("allowInsecure") {
                tls_object.insert("insecure".into(), insecure.clone());
            }
            if let Some(alpn) = tls.get("alpn") {
                tls_object.insert("alpn".into(), alpn.clone());
            }
            object.insert("tls".into(), Value::Object(tls_object));
        }
        "reality" => {
            let reality = stream
                .get("realitySettings")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let mut tls_object = Map::new();
            tls_object.insert("enabled".into(), json!(true));
            if let Some(server_name) = string_field(&reality, "serverName") {
                tls_object.insert("server_name".into(), json!(server_name));
            }
            let mut reality_object = Map::new();
            reality_object.insert("enabled".into(), json!(true));
            if let Some(public_key) = string_field(&reality, "publicKey") {
                reality_object.insert("public_key".into(), json!(public_key));
            }
            if let Some(short_id) = string_field(&reality, "shortId") {
                reality_object.insert("short_id".into(), json!(short_id));
            }
            tls_object.insert("reality".into(), Value::Object(reality_object));
            if let Some(fingerprint) = string_field(&reality, "fingerprint") {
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
        "tcp" | "raw" => {}
        "ws" | "websocket" => {
            let ws = stream
                .get("wsSettings")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let mut transport = Map::new();
            transport.insert("type".into(), json!("ws"));
            if let Some(path) = string_field(&ws, "path") {
                transport.insert("path".into(), json!(path));
            }
            if let Some(headers) = ws.get("headers") {
                transport.insert("headers".into(), headers.clone());
            }
            object.insert("transport".into(), Value::Object(transport));
        }
        "grpc" => {
            let grpc = stream
                .get("grpcSettings")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let mut transport = Map::new();
            transport.insert("type".into(), json!("grpc"));
            if let Some(service_name) = string_field(&grpc, "serviceName") {
                transport.insert("service_name".into(), json!(service_name));
            }
            object.insert("transport".into(), Value::Object(transport));
        }
        "xhttp" | "splithttp" => {
            let xhttp = stream
                .get("xhttpSettings")
                .or_else(|| stream.get("splithttpSettings"))
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let mut transport = Map::new();
            transport.insert("type".into(), json!("xhttp"));
            for (from, to) in [("path", "path"), ("host", "host"), ("mode", "mode")] {
                if let Some(value) = string_field(&xhttp, from) {
                    transport.insert(to.into(), json!(value));
                }
            }
            if let Some(headers) = xhttp.get("headers") {
                transport.insert("headers".into(), headers.clone());
            }
            if let Some(extra) = xhttp.get("extra") {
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
            if let Some(no_grpc) = xhttp.get("noGRPCHeader").and_then(Value::as_bool)
                && no_grpc
            {
                // Fold into extra so the Aerion client honors it.
                let mut extra = transport
                    .get("extra")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                extra
                    .entry("noGRPCHeader".to_string())
                    .or_insert(json!(true));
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
        for item in &matches {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if let Some(category) = item.strip_prefix("geoip:") {
                if category.eq_ignore_ascii_case("private") {
                    let mut rule = RouteRule::new(decision.clone());
                    rule.ip_is_private = true;
                    rules.push(rule);
                    continue;
                }
                let spec = geoip_spec(category)?;
                if let Some(set) = geo.load(&spec, true).await? {
                    geo_sets.push(set);
                }
                continue;
            }
            if let Some(category) = item.strip_prefix("geosite:") {
                let spec = geosite_spec(category)?;
                if let Some(set) = geo.load(&spec, true).await? {
                    geo_sets.push(set);
                }
                continue;
            }
            let item = item.strip_prefix("*.").unwrap_or(item);
            if item.contains('/') || item.parse::<std::net::IpAddr>().is_ok() {
                cidrs.push(
                    IpCidr::parse(item)
                        .with_context(|| format!("panel route {} match {item:?}", route.id))?,
                );
            } else {
                domains.push(DomainMatcher::suffix(item));
            }
        }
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
        rules.extend(
            compile_custom_route(index, value, outbound_tags, geo, None, 0)
                .await
                .with_context(|| format!("custom_routes[{index}]"))?,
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
    let tag =
        string_field(object, "outboundTag").context("xray custom route is missing outboundTag")?;
    let decision = decision_for_tag(&tag, outbound_tags)?;
    let mut base = RouteRule::new(decision.clone());
    apply_networks(&mut base, object.get("network"))?;
    apply_ports(&mut base, object.get("port"), false)?;
    apply_ports(&mut base, object.get("sourcePort"), true)?;
    apply_protocols(&mut base, object.get("protocol"))?;
    for source in value_strings(object.get("source"))? {
        base.source_cidrs.push(IpCidr::parse(&source)?);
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
    let mut has_domain_sets = false;
    for domain in &domains {
        if let Some(category) = domain.strip_prefix("geosite:") {
            has_domain_sets = true;
            let spec = geosite_spec(category)?;
            if let Some(set) = geo.load(&spec, true).await? {
                rule.rule_sets.push(set);
            }
        } else if let Some(matcher) = DomainMatcher::xray(domain)? {
            has_domain_matchers = true;
            rule.domains.push(matcher);
        }
    }
    ensure!(
        !(has_domain_matchers && has_domain_sets),
        "xray custom route mixing geosite: with plain domain entries is not supported"
    );
    for ip in &ips {
        if ip.eq_ignore_ascii_case("geoip:private") {
            rule.ip_is_private = true;
        } else if let Some(category) = ip.strip_prefix("geoip:") {
            let spec = geoip_spec(category)?;
            if let Some(set) = geo.load(&spec, true).await? {
                rule.rule_sets.push(set);
            }
        } else {
            rule.ip_cidrs.push(IpCidr::parse(ip)?);
        }
    }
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
    ensure!(
        object
            .get("rule_set_ip_cidr_match_source")
            .and_then(Value::as_bool)
            != Some(true),
        "rule_set_ip_cidr_match_source is not supported"
    );
    let kind = string_field(object, "type")
        .unwrap_or_else(|| "default".into())
        .to_ascii_lowercase();
    let invert = object
        .get("invert")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if kind == "logical" {
        let mode = string_field(object, "mode")
            .context("logical custom route is missing mode")?
            .to_ascii_lowercase();
        let children = object
            .get("rules")
            .and_then(Value::as_array)
            .context("logical custom route is missing rules")?;
        ensure!(!children.is_empty(), "logical custom route has no rules");
        let decision = match inherited {
            Some(decision) => {
                ensure!(
                    !object.contains_key("outbound") && !object.contains_key("action"),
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
            !object.contains_key("mode") && !object.contains_key("rules"),
            "default custom route sets logical fields"
        );
        let decision = match inherited {
            Some(decision) => {
                ensure!(
                    !object.contains_key("outbound") && !object.contains_key("action"),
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
            rule.domains.push(DomainMatcher::exact(&domain));
        }
        for domain in value_strings(object.get("domain_suffix"))? {
            rule.domains.push(DomainMatcher::suffix(&domain));
        }
        for domain in value_strings(object.get("domain_keyword"))? {
            rule.domains.push(DomainMatcher::keyword(&domain));
        }
        for domain in value_strings(object.get("domain_regex"))? {
            rule.domains.push(DomainMatcher::regex(&domain)?);
        }
        for category in value_strings(object.get("geosite"))? {
            let spec = geosite_spec(&category)?;
            if let Some(set) = geo.load(&spec, true).await? {
                rule.rule_sets.push(set);
            }
        }
        for category in value_strings(object.get("geoip"))? {
            if category.eq_ignore_ascii_case("private") {
                rule.ip_is_private = true;
                continue;
            }
            let spec = geoip_spec(&category)?;
            if let Some(set) = geo.load(&spec, true).await? {
                rule.rule_sets.push(set);
            }
        }
        for cidr in value_strings(object.get("ip_cidr"))? {
            rule.ip_cidrs.push(IpCidr::parse(&cidr)?);
        }
        if object
            .get("ip_is_private")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            rule.ip_is_private = true;
        }
        for cidr in value_strings(object.get("source_ip_cidr"))? {
            rule.source_cidrs.push(IpCidr::parse(&cidr)?);
        }
        if let Some(category) = value_strings(object.get("source_geoip"))?.first() {
            bail!("source_geoip {category} is not supported");
        }
        apply_ports(&mut rule, object.get("port"), false)?;
        apply_ports(&mut rule, object.get("port_range"), false)?;
        apply_ports(&mut rule, object.get("source_port"), true)?;
        apply_ports(&mut rule, object.get("source_port_range"), true)?;
        apply_protocols(&mut rule, object.get("protocol"))?;
        // rule_set tags are ORed: one branch per tag, each carrying
        // the rule's own conditions.
        let tags = value_strings(object.get("rule_set"))?;
        if tags.is_empty() {
            return Ok(vec![rule]);
        }
        let mut rules = Vec::new();
        for tag in &tags {
            let set = match geo.local_sets.get(tag) {
                Some(set) => set.clone(),
                None => {
                    let spec = rule_set_spec(tag)?;
                    geo.load(&spec, true)
                        .await?
                        .context("required geo set missing")?
                }
            };
            let mut branch = rule.clone();
            branch.rule_sets.push(set);
            rules.push(branch);
        }
        Ok(rules)
    }
}

fn singbox_decision(
    object: &Map<String, Value>,
    outbound_tags: &BTreeSet<String>,
) -> anyhow::Result<RouteDecision> {
    let outbound = string_field(object, "outbound");
    let action = string_field(object, "action").map(|action| action.to_ascii_lowercase());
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
    target.rule_sets.extend(rule.rule_sets);
    Ok(())
}

fn apply_networks(rule: &mut RouteRule, value: Option<&Value>) -> anyhow::Result<()> {
    for network in value_strings(value)? {
        for part in network.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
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
            if part.is_empty() {
                continue;
            }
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
    tracked_files: Vec<(PathBuf, Option<FileFingerprint>)>,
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
            warn!(path = %path.display(), "custom config file not found, skipping");
            return Ok(None);
        }
        Err(error) => {
            return Err(error).with_context(|| format!("read custom config {}", path.display()));
        }
    };
    let text = String::from_utf8(raw)
        .with_context(|| format!("custom config {} is not valid UTF-8", path.display()))?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    let value: Value = if text.trim_start().starts_with('{') {
        serde_json::from_str(&text)
            .with_context(|| format!("parse custom config {} as JSON", path.display()))?
    } else {
        let yaml: serde_yaml::Value = serde_yaml::from_str(&text)
            .with_context(|| format!("parse custom config {} as YAML", path.display()))?;
        crate::yaml_config::yaml_to_json(yaml)
            .with_context(|| format!("convert custom config {} YAML", path.display()))?
    };
    ensure!(
        value.is_object(),
        "custom config {} must be a JSON/YAML object",
        path.display()
    );
    info!(path = %path.display(), "loaded custom config");
    Ok(Some(value))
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
                    section.as_object().is_some_and(|items| items.is_empty()),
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
                let strategy = field.as_str().unwrap_or_default();
                ensure!(
                    strategy.eq_ignore_ascii_case("AsIs"),
                    "custom_config routing.domainStrategy {strategy:?} is not supported (AsIs only)"
                );
            }
            "balancers" => {
                ensure!(
                    field.as_array().is_some_and(|items| items.is_empty()),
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
    Option<(PathBuf, Option<FileFingerprint>)>,
)> {
    let object = definition
        .as_object()
        .context("custom_config route.rule_set entries must be objects")?;
    let tag = string_field(object, "tag").context("custom_config rule_set entry is missing tag")?;
    let kind = string_field(object, "type")
        .unwrap_or_else(|| "local".into())
        .to_ascii_lowercase();
    let format = string_field(object, "format")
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
    let bytes = match kind.as_str() {
        "local" => {
            let path = string_field(object, "path")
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
                return Ok((tag, rules, Some((path, Some(fingerprint)))));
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
            return Ok((tag, rules, Some((path, fingerprint))));
        }
        "remote" => {
            let url = string_field(object, "url")
                .with_context(|| format!("custom_config rule_set {tag:?} is missing url"))?;
            ensure!(
                url.starts_with("https://"),
                "custom_config rule_set {tag:?} url must use https://"
            );
            // Cache in the geo dir like downloaded sets; a failed
            // download keeps the previous copy.
            let cache_path = geo_dir.join(&spec.file_name);
            let download_spec = GeoSpec {
                file_name: spec.file_name.clone(),
                url,
            };
            match download_geo(&download_spec).await {
                Ok(bytes) => {
                    let _ = tokio::fs::create_dir_all(geo_dir).await;
                    let _ = write_atomic(&cache_path, &bytes).await;
                    bytes
                }
                Err(error) => match crate::file_read::read_capped(&cache_path, MAX_GEO_BYTES).await
                {
                    Ok(bytes) => {
                        warn!(tag = %tag, %error, "rule_set download failed; keeping cached copy");
                        bytes
                    }
                    Err(_) => return Err(error),
                },
            }
        }
        other => bail!("custom_config rule_set {tag:?} type {other:?} is not supported"),
    };
    let rules = parse_geo(&bytes, &spec)?;
    // Remote sets are re-downloaded on every build; the refresh
    // gate tracks the custom_config file that names them, not the
    // cache copy.
    Ok((tag, rules, None))
}

/// Compile the full router for one node and spawn its proxy
/// outbound clients on loopback SOCKS listeners.
pub async fn build_router(
    remote: &NodeConfigResponse,
    settings: &RoutingConfig,
    geo_dir: &Path,
    force_geo_refresh: bool,
) -> anyhow::Result<BuiltRouter> {
    // Reject .mrs references anywhere in panel routing input.
    fn contains_mrs(value: &Value) -> bool {
        match value {
            Value::String(text) => text.to_ascii_lowercase().contains(".mrs"),
            Value::Array(items) => items.iter().any(contains_mrs),
            Value::Object(object) => object.values().any(contains_mrs),
            _ => false,
        }
    }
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
        geo.local_sets.insert(tag.clone(), set.clone());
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
                    tasks.spawn(async move {
                        if let Err(error) =
                            ::aerion::run_wireguard_client_listener(listener, config).await
                        {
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
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .context("bind dns-direct outbound listener")?;
        let addr = listener.local_addr()?;
        upstream_addrs.insert(DNS_DIRECT_TAG.to_string(), addr);
        tasks.spawn(crate::dns_override::serve_dns_direct(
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
                    failed: false,
                    stale_triggers: false,
                },
            ));
        }
        for (path, fingerprint) in &custom_sections.tracked_files {
            entries.push((
                path.clone(),
                GeoFileState {
                    fingerprint: *fingerprint,
                    failed: false,
                    stale_triggers: false,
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
        tasks.spawn(async move {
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
    tasks.spawn(async move {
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
                let Ok((read, _from)) = received else { break 'outer };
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
    tasks.spawn(async move {
        use ::aerion::SingBoxClientConfig as Config;
        let result = match config {
            Config::Route(config) => ::aerion::run_route_client_listener(listener, config).await,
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
            Config::Vmess(config) => ::aerion::run_vmess_client_listener(listener, config).await,
            Config::Trojan(config) => {
                ::aerion::run_trojan_client_listener(listener, config, None).await
            }
            Config::Hysteria2(config) => {
                ::aerion::run_hysteria2_client_listener(listener, config).await
            }
            Config::Mieru(config) => ::aerion::run_mieru_client_listener(listener, config).await,
            Config::AnyTls(config) => ::aerion::run_client_listener(listener, config, None).await,
            Config::Naive(config) => ::aerion::run_naive_client_listener(listener, config).await,
            Config::Tuic(config) => ::aerion::run_tuic_client_listener(listener, config).await,
        };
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
mod tests;
