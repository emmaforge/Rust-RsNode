//! ACME DNS-01 providers matching the xbnode provider registry
//! (names, aliases and `dns_env` variables) exactly. xbnode wraps
//! the libdns ecosystem; this module implements the same provider
//! APIs directly. Deliberate deviations (improvements) are noted
//! per provider: no ambient credential chains (explicit keys only,
//! so a compromised panel config cannot silently ride instance
//! metadata), secrets never appear in error messages, and
//! existing TXT values at the challenge name are always preserved
//! (apex + wildcard orders share one name). A few provider APIs
//! (NameSilo, DuckDNS, AliDNS) only accept credentials in the
//! query string; those URLs are never logged here, but provider
//! or intermediary logs may still see them. Hetzner uses the
//! Hetzner Cloud API (the standalone DNS Console API was shut
//! down 2026-05-27): HETZNER_API_TOKEN must be a Cloud project
//! API token, an old DNS Console token will not work.

use anyhow::{Context, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::Mutex;

use super::dns_provider::{relative_record_name, zone_candidates_from_name};
use super::{DnsChallengeRecord, unix_now};

type HmacSha256 = Hmac<Sha256>;

const UNRESERVED: AsciiSet = NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// One registry entry: canonical name, aliases and every `dns_env`
/// variable the provider may consume, in xbnode lookup order.
pub(crate) struct ProviderSpec {
    pub canonical: &'static str,
    pub aliases: &'static [&'static str],
    pub env_keys: &'static [&'static str],
}

/// The full xbnode registry (21 providers). Cloudflare and AliDNS
/// keep their pre-existing implementations in `dns_provider.rs`;
/// the other 19 are implemented in this module.
pub(crate) const PROVIDERS: &[ProviderSpec] = &[
    ProviderSpec {
        canonical: "cloudflare",
        aliases: &["cf"],
        env_keys: &[
            "CLOUDFLARE_DNS_API_TOKEN",
            "CF_API_TOKEN",
            "CLOUDFLARE_API_TOKEN",
        ],
    },
    ProviderSpec {
        canonical: "alidns",
        aliases: &["aliyun"],
        env_keys: &[
            "ALICLOUD_ACCESS_KEY_ID",
            "ALI_ACCESS_KEY_ID",
            "ALIYUN_ACCESS_KEY_ID",
            "ALICLOUD_ACCESS_KEY_SECRET",
            "ALI_ACCESS_KEY_SECRET",
            "ALIYUN_ACCESS_KEY_SECRET",
        ],
    },
    ProviderSpec {
        canonical: "tencentcloud",
        aliases: &["tencent"],
        env_keys: &[
            "TENCENTCLOUD_SECRET_ID",
            "TENCENT_SECRET_ID",
            "TENCENTCLOUD_SECRET_KEY",
            "TENCENT_SECRET_KEY",
            "TENCENTCLOUD_REGION",
        ],
    },
    ProviderSpec {
        canonical: "route53",
        aliases: &["aws"],
        env_keys: &[
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_REGION",
            "AWS_DEFAULT_REGION",
            "AWS_PROFILE",
            "AWS_HOSTED_ZONE_ID",
        ],
    },
    ProviderSpec {
        canonical: "godaddy",
        aliases: &[],
        env_keys: &["GODADDY_API_TOKEN", "GODADDY_API_KEY", "GODADDY_API_SECRET"],
    },
    ProviderSpec {
        canonical: "namecheap",
        aliases: &[],
        env_keys: &[
            "NAMECHEAP_API_KEY",
            "NAMECHEAP_API_USER",
            "NAMECHEAP_USER",
            "NAMECHEAP_API_ENDPOINT",
            "NAMECHEAP_CLIENT_IP",
        ],
    },
    ProviderSpec {
        canonical: "namesilo",
        aliases: &[],
        env_keys: &["NAMESILO_API_TOKEN"],
    },
    ProviderSpec {
        canonical: "digitalocean",
        aliases: &["do"],
        env_keys: &[
            "DO_AUTH_TOKEN",
            "DIGITALOCEAN_TOKEN",
            "DIGITALOCEAN_API_TOKEN",
        ],
    },
    ProviderSpec {
        canonical: "linode",
        aliases: &[],
        env_keys: &["LINODE_TOKEN", "LINODE_API_TOKEN"],
    },
    ProviderSpec {
        canonical: "hetzner",
        aliases: &[],
        env_keys: &[
            "HETZNER_CLOUD_API_TOKEN",
            "HETZNER_API_TOKEN",
            "HETZNER_DNS_API_TOKEN",
        ],
    },
    ProviderSpec {
        canonical: "gandi",
        aliases: &[],
        env_keys: &[
            "GANDI_BEARER_TOKEN",
            "GANDI_API_TOKEN",
            "GANDI_PERSONAL_ACCESS_TOKEN",
        ],
    },
    ProviderSpec {
        canonical: "porkbun",
        aliases: &[],
        env_keys: &[
            "PORKBUN_API_KEY",
            "PORKBUN_API_SECRET_KEY",
            "PORKBUN_SECRET_API_KEY",
        ],
    },
    ProviderSpec {
        canonical: "netlify",
        aliases: &[],
        env_keys: &[
            "NETLIFY_PERSONAL_ACCESS_TOKEN",
            "NETLIFY_AUTH_TOKEN",
            "NETLIFY_API_TOKEN",
        ],
    },
    ProviderSpec {
        canonical: "azure",
        aliases: &[],
        env_keys: &[
            "AZURE_SUBSCRIPTION_ID",
            "AZURE_RESOURCE_GROUP_NAME",
            "AZURE_RESOURCE_GROUP",
            "AZURE_TENANT_ID",
            "AZURE_CLIENT_ID",
            "AZURE_CLIENT_SECRET",
        ],
    },
    ProviderSpec {
        canonical: "googleclouddns",
        aliases: &["gcp", "gcloud"],
        env_keys: &[
            "GCE_PROJECT",
            "GOOGLE_PROJECT_ID",
            "GCP_PROJECT",
            "GCE_SERVICE_ACCOUNT_FILE",
            "GOOGLE_APPLICATION_CREDENTIALS",
        ],
    },
    ProviderSpec {
        canonical: "huaweicloud",
        aliases: &["huawei"],
        env_keys: &[
            "HUAWEICLOUD_ACCESS_KEY_ID",
            "HUAWEI_ACCESS_KEY_ID",
            "HUAWEICLOUD_SECRET_ACCESS_KEY",
            "HUAWEI_SECRET_ACCESS_KEY",
            "HUAWEICLOUD_REGION_ID",
            "HUAWEI_REGION",
        ],
    },
    ProviderSpec {
        canonical: "bunny",
        aliases: &[],
        env_keys: &["BUNNY_ACCESS_KEY", "BUNNY_API_KEY"],
    },
    ProviderSpec {
        canonical: "duckdns",
        aliases: &[],
        env_keys: &[
            "DUCKDNS_TOKEN",
            "DUCKDNS_API_TOKEN",
            "DUCKDNS_OVERRIDE_DOMAIN",
        ],
    },
    ProviderSpec {
        canonical: "ovh",
        aliases: &[],
        env_keys: &[
            "OVH_APPLICATION_KEY",
            "OVH_APPLICATION_SECRET",
            "OVH_CONSUMER_KEY",
            "OVH_ENDPOINT",
        ],
    },
    ProviderSpec {
        canonical: "vultr",
        aliases: &[],
        env_keys: &["VULTR_API_TOKEN", "VULTR_API_KEY"],
    },
    ProviderSpec {
        canonical: "desec",
        aliases: &[],
        env_keys: &["DESEC_TOKEN", "DESEC_API_TOKEN"],
    },
];

pub(crate) fn lookup_provider(name: &str) -> Option<&'static ProviderSpec> {
    let name = name.trim().to_ascii_lowercase();
    PROVIDERS
        .iter()
        .find(|spec| spec.canonical == name || spec.aliases.iter().any(|alias| *alias == name))
}

pub(crate) fn canonical_names() -> Vec<&'static str> {
    let mut names: Vec<_> = PROVIDERS.iter().map(|spec| spec.canonical).collect();
    names.sort_unstable();
    names
}

/// `dns_env` values for one provider, mirroring xbnode's `firstOf`.
#[derive(Clone, Default)]
pub(crate) struct ProviderEnv(pub BTreeMap<String, String>);

impl ProviderEnv {
    fn first_of(&self, keys: &[&str]) -> Option<String> {
        keys.iter().find_map(|key| {
            self.0
                .get(*key)
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
    }

    fn require(&self, provider: &str, keys: &[&str]) -> anyhow::Result<String> {
        self.first_of(keys).ok_or_else(|| {
            anyhow::anyhow!(
                "dns provider {provider:?} requires one of {} in dns_env",
                keys.join(", ")
            )
        })
    }
}

/// What a provider needs to remove the record it created.
#[derive(Debug, Clone)]
pub(super) struct TxtHandle {
    zone: String,
    record_id: Option<String>,
    fqdn: String,
    value: String,
    /// The value already existed before this issuance created
    /// anything; cleanup must leave it in place.
    adopted: bool,
}

impl TxtHandle {
    fn new(zone: String, record_id: Option<String>, record: &DnsChallengeRecord) -> Self {
        Self {
            zone,
            record_id,
            fqdn: record.fqdn.clone(),
            value: record.value.clone(),
            adopted: false,
        }
    }

    fn adopted(zone: String, record_id: Option<String>, record: &DnsChallengeRecord) -> Self {
        Self {
            adopted: true,
            ..Self::new(zone, record_id, record)
        }
    }
}

fn normalize_zone_name(zone: &str) -> String {
    zone.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn zone_contains(zone: &str, fqdn: &str) -> bool {
    let zone = normalize_zone_name(zone);
    let fqdn = normalize_zone_name(fqdn);
    fqdn == zone || fqdn.ends_with(&format!(".{zone}"))
}

/// Zone candidates to probe, longest first. An operator-supplied
/// zone name is tried first but does not suppress probing: a panel
/// zone hint that does not contain the record must not wedge ACME.
fn zone_candidates(fqdn: &str, zone_name: Option<&str>) -> Vec<String> {
    let mut candidates = Vec::new();
    if let Some(zone) = zone_name.map(str::trim).filter(|zone| !zone.is_empty()) {
        candidates.push(zone.trim_end_matches('.').to_ascii_lowercase());
    }
    for candidate in zone_candidates_from_name(fqdn) {
        let candidate = candidate.to_ascii_lowercase();
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    candidates
}

/// Longest listed zone that is a suffix of `fqdn` (zone names may
/// carry a trailing dot).
fn pick_zone<'a>(fqdn: &str, zones: impl Iterator<Item = &'a str>) -> Option<String> {
    let fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    zones
        .map(|zone| zone.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|zone| fqdn == *zone || fqdn.ends_with(&format!(".{zone}")))
        .max_by_key(|zone| zone.len())
}

/// Like `pick_zone`, but a configured zone_name hint wins when it
/// names a listed zone containing `fqdn` (panel operators set it
/// when the account holds several suffix-matching zones). A hint
/// that is unlisted or does not contain the record is ignored
/// rather than wedging issuance: hint semantics are the same for
/// every provider.
fn pick_zone_hinted<'a>(
    fqdn: &str,
    hint: Option<&str>,
    zones: impl Iterator<Item = &'a str>,
) -> Option<String> {
    let zones: Vec<&str> = zones.collect();
    if let Some(hint) = hint.map(str::trim).filter(|hint| !hint.is_empty()) {
        let hint = normalize_zone_name(hint);
        if zone_contains(&hint, fqdn) && zones.iter().any(|zone| normalize_zone_name(zone) == hint)
        {
            return Some(hint);
        }
    }
    pick_zone(fqdn, zones.into_iter())
}

/// Relative record name; `@` at the apex.
fn relative_name(fqdn: &str, zone: &str) -> anyhow::Result<String> {
    relative_record_name(fqdn, zone)
}

/// Relative name with empty string at the apex (several APIs).
fn relative_name_empty_apex(fqdn: &str, zone: &str) -> anyhow::Result<String> {
    let relative = relative_name(fqdn, zone)?;
    Ok(if relative == "@" {
        String::new()
    } else {
        relative
    })
}

fn clamp_ttl(ttl: u64, min: u64, max: u64) -> u64 {
    ttl.clamp(min, max)
}

/// Quote a TXT value as one or more DNS character-strings.
/// Values longer than a single 255-byte string are split into
/// quoted chunks (\"part1\" \"part2\") on char boundaries; the
/// chunk budget leaves room for backslash escapes.
fn quote_txt(value: &str) -> String {
    let mut chunks = Vec::new();
    let mut current = String::new();
    for ch in value.chars() {
        let escaped = match ch {
            '\\' => "\\\\".to_string(),
            '"' => "\\\"".to_string(),
            _ => ch.to_string(),
        };
        if current.len() + escaped.len() > 200 && !current.is_empty() {
            chunks.push(format!("\"{current}\""));
            current = String::new();
        }
        current.push_str(&escaped);
    }
    chunks.push(format!("\"{current}\""));
    chunks.join(" ")
}

/// Inverse of `quote_txt`: parse every quoted character-string
/// and concatenate the unescaped contents, so a multi-string
/// value round-trips instead of keeping its inner quotes.
/// Unquoted values pass through unchanged.
fn unquote_txt(value: &str) -> String {
    let value = value.trim();
    if !value.starts_with('"') {
        return value.to_string();
    }
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                // Inside one character-string until its close.
                while let Some(inner) = chars.next() {
                    match inner {
                        '\\' => {
                            if let Some(escaped) = chars.next() {
                                out.push(escaped);
                            }
                        }
                        '"' => break,
                        _ => out.push(inner),
                    }
                }
            }
            ' ' | '\t' => {}
            // Trailing garbage after the quoted strings: keep the
            // original rather than silently dropping data.
            _ => return value.to_string(),
        }
    }
    out
}

/// Split a TXT value into <=255-byte fragments for APIs that
/// take an array of character-strings (Azure).
fn txt_fragments(value: &str) -> Vec<String> {
    let mut fragments = Vec::new();
    let mut current = String::new();
    for ch in value.chars() {
        if current.len() + ch.len_utf8() > 255 && !current.is_empty() {
            fragments.push(std::mem::take(&mut current));
        }
        current.push(ch);
    }
    if !current.is_empty() || fragments.is_empty() {
        fragments.push(current);
    }
    fragments
}

/// Merge `value` into existing TXT values (unquoted comparison).
/// Strict whole-set TXT parse: the field must be present, an
/// array, and every entry a string. Whole-set replace providers
/// rewrite the full set from what this returns, so a malformed
/// entry silently dropped here would be DELETED at the provider
/// on the next replace — parse failure must abort instead.
fn parse_txt_values_strict(
    provider: &str,
    value: &Value,
    field: &str,
) -> anyhow::Result<Vec<String>> {
    let items = value
        .get(field)
        .and_then(Value::as_array)
        .with_context(|| {
            format!(
                "{provider} TXT response is missing the {field} array; refusing whole-set replace"
            )
        })?;
    items
        .iter()
        .map(|item| {
            item.as_str().map(unquote_txt).with_context(|| {
                format!(
                    "{provider} TXT {field} contains a non-string entry; refusing whole-set replace"
                )
            })
        })
        .collect()
}

fn merge_txt_values(existing: &[String], value: &str) -> Vec<String> {
    let mut merged: Vec<String> = existing.iter().map(|item| unquote_txt(item)).collect();
    if !merged.iter().any(|item| item == value) {
        merged.push(value.to_string());
    }
    merged
}

fn remove_txt_value(existing: &[String], value: &str) -> Vec<String> {
    existing
        .iter()
        .map(|item| unquote_txt(item))
        .filter(|item| item != value)
        .collect()
}

/// application/x-www-form-urlencoded body (reqwest's `form`
/// feature is not enabled in this crate).
fn form_body(params: &[(&str, &str)]) -> String {
    params
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                utf8_percent_encode(key, &UNRESERVED),
                utf8_percent_encode(value, &UNRESERVED)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn encode_segment(segment: &str) -> String {
    utf8_percent_encode(segment, &UNRESERVED).to_string()
}

/// Send a request and decode a JSON body. Errors never carry the
/// request URL (several provider APIs put credentials in the query
/// string) and response bodies are truncated.
async fn send_json(
    provider: &str,
    action: &str,
    request: reqwest::RequestBuilder,
) -> anyhow::Result<(StatusCode, Value)> {
    let response = request.send().await.map_err(|error| {
        anyhow::anyhow!(
            "{provider} {action} request failed: {}",
            error.without_url()
        )
    })?;
    let status = response.status();
    let body = crate::panel::read_text_capped(response, 4 * 1024 * 1024)
        .await
        .map_err(|error| anyhow::anyhow!("read {provider} {action} response: {error:#}"))?;
    if body.trim().is_empty() {
        return Ok((status, Value::Null));
    }
    let value = serde_json::from_str(&body)
        .with_context(|| format!("decode {provider} {action} response (HTTP {status})"))?;
    Ok((status, value))
}

async fn send_text(
    provider: &str,
    action: &str,
    request: reqwest::RequestBuilder,
) -> anyhow::Result<(StatusCode, String)> {
    let response = request.send().await.map_err(|error| {
        anyhow::anyhow!(
            "{provider} {action} request failed: {}",
            error.without_url()
        )
    })?;
    let status = response.status();
    let body = crate::panel::read_text_capped(response, 4 * 1024 * 1024)
        .await
        .map_err(|error| anyhow::anyhow!("read {provider} {action} response: {error:#}"))?;
    Ok((status, body))
}

fn ensure_success(
    provider: &str,
    action: &str,
    status: StatusCode,
    body: &Value,
) -> anyhow::Result<()> {
    if status.is_success() {
        return Ok(());
    }
    bail!(
        "{provider} {action} failed with HTTP {status}: {}",
        summarize_error_body(body)
    )
}

fn summarize_error_body(body: &Value) -> String {
    let text = match body {
        Value::Null => return "empty response".to_string(),
        Value::String(text) => text.clone(),
        other => {
            // Prefer the usual message fields; fall back to raw JSON.
            let message = ["message", "error", "detail", "error_description"]
                .iter()
                .find_map(|key| other.get(key).and_then(Value::as_str))
                .or_else(|| {
                    other
                        .get("error")
                        .and_then(|error| error.get("message"))
                        .and_then(Value::as_str)
                });
            match message {
                Some(message) => message.to_string(),
                None => other.to_string(),
            }
        }
    };
    truncate(&text, 300)
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

fn json_id(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

// ─── time / signing primitives ─────────────────────────────────────

/// (YYYYMMDD, HHMMSS) in UTC for a unix timestamp.
fn utc_date_time(unix: u64) -> (String, String) {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let (year, month, day) = civil_from_days(days);
    (
        format!("{year:04}{month:02}{day:02}"),
        format!(
            "{:02}{:02}{:02}",
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        ),
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days.
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Tencent Cloud TC3-HMAC-SHA256 Authorization header value.
fn tencent_tc3_authorization(
    secret_id: &str,
    secret_key: &str,
    service: &str,
    host: &str,
    timestamp: u64,
    payload: &[u8],
) -> String {
    // TC3 credential scope date is YYYY-MM-DD.
    let (compact_date, _) = utc_date_time(timestamp);
    let date = format!(
        "{}-{}-{}",
        &compact_date[0..4],
        &compact_date[4..6],
        &compact_date[6..8]
    );
    let canonical_request = format!(
        "POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:{host}\n\ncontent-type;host\n{}",
        sha256_hex(payload)
    );
    let scope = format!("{date}/{service}/tc3_request");
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let secret_date = hmac_sha256(format!("TC3{secret_key}").as_bytes(), date.as_bytes());
    let secret_service = hmac_sha256(&secret_date, service.as_bytes());
    let secret_signing = hmac_sha256(&secret_service, b"tc3_request");
    let signature = hex::encode(hmac_sha256(&secret_signing, string_to_sign.as_bytes()));
    format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{scope}, SignedHeaders=content-type;host, Signature={signature}"
    )
}

/// AWS Signature Version 4 Authorization header value.
#[allow(clippy::too_many_arguments)]
fn aws_sigv4_authorization(
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    payload: &[u8],
    timestamp: u64,
) -> String {
    let (date, time) = utc_date_time(timestamp);
    let amz_date = format!("{date}T{time}Z");
    let mut sorted: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    sorted.sort();
    let canonical_headers: String = sorted
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();
    let signed_headers: Vec<&str> = sorted.iter().map(|(name, _)| name.as_str()).collect();
    let canonical_request = format!(
        "{method}\n{path}\n{query}\n{canonical_headers}\n{}\n{}",
        signed_headers.join(";"),
        sha256_hex(payload)
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={}, Signature={signature}",
        signed_headers.join(";")
    )
}

/// Huawei Cloud SDK-HMAC-SHA256 Authorization header value.
/// `canonical_uri` must end with `/` (Huawei requirement).
#[allow(clippy::too_many_arguments)]
fn huawei_authorization(
    access_key: &str,
    secret_key: &str,
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    sdk_date: &str,
    payload: &[u8],
) -> String {
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\nhost:{host}\nx-sdk-date:{sdk_date}\n\nhost;x-sdk-date\n{}",
        sha256_hex(payload)
    );
    let string_to_sign = format!(
        "SDK-HMAC-SHA256\n{sdk_date}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signature = hex::encode(hmac_sha256(
        secret_key.as_bytes(),
        string_to_sign.as_bytes(),
    ));
    format!(
        "SDK-HMAC-SHA256 Access={access_key}, SignedHeaders=host;x-sdk-date, Signature={signature}"
    )
}

/// OVH `$1$` SHA-1 signature.
fn ovh_signature(
    application_secret: &str,
    consumer_key: &str,
    method: &str,
    url: &str,
    body: &str,
    timestamp: u64,
) -> String {
    let input = format!("{application_secret}+{consumer_key}+{method}+{url}+{body}+{timestamp}");
    format!("$1${}", hex::encode(Sha1::digest(input.as_bytes())))
}

/// Canonical query string: sorted `key=value`, both percent-encoded
/// with the unreserved set (AWS/Huawei style).
fn canonical_query(params: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(key, value)| (encode_segment(key), encode_segment(value)))
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

// ─── XML helpers (Namecheap / NameSilo / Route53) ──────────────────

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// Text content of the first `<tag>…</tag>` (namespace prefixes on
/// the tag name are matched literally; callers pass local names and
/// documents here use a default namespace).
fn xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml_unescape(xml[start..end].trim()))
}

/// All `<tag>…</tag>` blocks (non-nested same-tag assumption holds
/// for the record lists parsed here).
fn xml_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut blocks = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(&close) else {
            break;
        };
        blocks.push(&after[..end]);
        rest = &after[end + close.len()..];
    }
    blocks
}

/// Attribute value from a single XML element's opening tag text.
/// The attribute name must match exactly: it has to start the text
/// or follow whitespace, so looking up `Name` never reads the tail
/// of `FriendlyName`.
fn xml_attr(element: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let mut rest = element;
    loop {
        let found = rest.find(&needle)?;
        let boundary_ok = found == 0
            || rest[..found]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_whitespace());
        if boundary_ok {
            let start = found + needle.len();
            let end = rest[start..].find('"')? + start;
            return Some(xml_unescape(&rest[start..end]));
        }
        rest = &rest[found + needle.len()..];
    }
}

// ─── Tencent Cloud DNSPod (TC3-HMAC-SHA256) ────────────────────────

pub(super) struct TencentProvider {
    client: Client,
    secret_id: String,
    secret_key: String,
    region: Option<String>,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl TencentProvider {
    async fn call(&self, action: &str, payload: Value) -> anyhow::Result<Value> {
        let body = serde_json::to_vec(&payload).context("encode tencentcloud request")?;
        let host = self
            .base
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string();
        let timestamp = unix_now();
        let authorization = tencent_tc3_authorization(
            &self.secret_id,
            &self.secret_key,
            "dnspod",
            &host,
            timestamp,
            &body,
        );
        let mut request = self
            .client
            .post(format!("{}/", self.base.trim_end_matches('/')))
            .header("Authorization", authorization)
            .header("Content-Type", "application/json; charset=utf-8")
            .header("X-TC-Action", action)
            .header("X-TC-Version", "2021-03-23")
            .header("X-TC-Timestamp", timestamp.to_string())
            .body(body);
        if let Some(region) = &self.region {
            request = request.header("X-TC-Region", region);
        }
        let (status, value) = send_json("tencentcloud", action, request).await?;
        let response = value.get("Response").cloned().unwrap_or(Value::Null);
        if let Some(error) = response.get("Error") {
            let code = error
                .get("Code")
                .and_then(Value::as_str)
                .unwrap_or("Unknown");
            let message = error
                .get("Message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            bail!(
                "tencentcloud {action} failed with {code}: {}",
                truncate(message, 300)
            );
        }
        ensure_success("tencentcloud", action, status, &value)?;
        Ok(response)
    }

    async fn resolve_zone(&self, fqdn: &str) -> anyhow::Result<String> {
        let mut domains = Vec::new();
        let mut offset = 0u64;
        let mut _pages = 0u32;
        // A permission-scoped credential may be denied the domain
        // list yet allowed record operations on its own zone; a
        // list failure therefore falls through to probing below
        // instead of failing the order outright.
        let mut list_error = None;
        loop {
            _pages += 1;
            anyhow::ensure!(_pages <= 100, "dns provider pagination exceeded 100 pages");
            let response = match self
                .call(
                    "DescribeDomainList",
                    json!({ "Offset": offset, "Limit": 100 }),
                )
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    list_error = Some(error);
                    break;
                }
            };
            let list = response
                .get("DomainList")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let count = list.len() as u64;
            for domain in &list {
                if let Some(name) = domain.get("Name").and_then(Value::as_str) {
                    domains.push(name.to_string());
                }
            }
            let total = response
                .get("DomainCountInfo")
                .and_then(|info| info.get("DomainTotal"))
                .and_then(Value::as_u64);
            offset += count;
            // Without a reported total, a full page means there
            // may be more; only a short page ends the list.
            if count < 100 || total.is_some_and(|total| offset >= total) {
                break;
            }
        }
        if list_error.is_none()
            && let Some(zone) = pick_zone_hinted(
                fqdn,
                self.zone_name.as_deref(),
                domains.iter().map(String::as_str),
            )
        {
            return Ok(zone);
        }
        // Fall back to probing each candidate (domain list may be
        // permission-scoped or empty): DescribeDomain succeeds
        // only for a zone this account actually holds, so
        // _acme-challenge.sub.example.com with only example.com in
        // the account resolves to example.com instead of blindly
        // taking the first candidate. A hint that does not contain
        // the record is skipped.
        let mut last_error = list_error;
        for zone in zone_candidates(fqdn, self.zone_name.as_deref()) {
            if !zone_contains(&zone, fqdn) {
                continue;
            }
            match self.call("DescribeDomain", json!({ "Domain": zone })).await {
                Ok(_) => return Ok(zone),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| anyhow::anyhow!("no tencentcloud zone candidate contains {fqdn}")))
        .with_context(|| format!("unable to resolve tencentcloud zone for {fqdn}"))
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let zone = self.resolve_zone(&record.fqdn).await?;
        let relative = relative_name(&record.fqdn, &zone)?;
        let response = self
            .call(
                "CreateRecord",
                json!({
                    "Domain": zone,
                    "SubDomain": relative,
                    "RecordType": "TXT",
                    "RecordLine": "默认",
                    "Value": record.value,
                    "TTL": clamp_ttl(self.ttl, 60, 604_800),
                }),
            )
            .await?;
        let record_id = response
            .get("RecordId")
            .and_then(json_id)
            .context("tencentcloud CreateRecord response did not include RecordId")?;
        Ok(TxtHandle::new(zone, Some(record_id), record))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let record_id = handle
            .record_id
            .as_deref()
            .context("tencentcloud handle is missing the record id")?;
        let record_id: u64 = record_id
            .parse()
            .with_context(|| format!("invalid tencentcloud record id {record_id}"))?;
        self.call(
            "DeleteRecord",
            json!({ "Domain": handle.zone, "RecordId": record_id }),
        )
        .await?;
        Ok(())
    }
}

// ─── AWS Route53 (SigV4) ───────────────────────────────────────────

pub(super) struct Route53Provider {
    client: Client,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    hosted_zone_id: Option<String>,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl Route53Provider {
    async fn call(
        &self,
        action: &str,
        method: Method,
        path: &str,
        query_params: &[(String, String)],
        body: Option<String>,
    ) -> anyhow::Result<(StatusCode, String)> {
        let host = self
            .base
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string();
        let query = canonical_query(query_params);
        let timestamp = unix_now();
        let (date, time) = utc_date_time(timestamp);
        let amz_date = format!("{date}T{time}Z");
        let payload = body.clone().unwrap_or_default();
        let mut headers = vec![
            ("host".to_string(), host.clone()),
            ("x-amz-date".to_string(), amz_date.clone()),
        ];
        if let Some(token) = &self.session_token {
            headers.push(("x-amz-security-token".to_string(), token.clone()));
        }
        if body.is_some() {
            headers.push(("content-type".to_string(), "application/xml".to_string()));
        }
        let authorization = aws_sigv4_authorization(
            &self.access_key,
            &self.secret_key,
            "us-east-1",
            "route53",
            method.as_str(),
            path,
            &query,
            &headers,
            payload.as_bytes(),
            timestamp,
        );
        let url = if query.is_empty() {
            format!("{}{path}", self.base.trim_end_matches('/'))
        } else {
            format!("{}{path}?{query}", self.base.trim_end_matches('/'))
        };
        let mut request = self
            .client
            .request(method, url)
            .header("Authorization", authorization)
            .header("X-Amz-Date", amz_date);
        if let Some(token) = &self.session_token {
            request = request.header("X-Amz-Security-Token", token);
        }
        if let Some(body) = body {
            request = request.header("Content-Type", "application/xml").body(body);
        }
        send_text("route53", action, request).await
    }

    fn ensure_ok(&self, action: &str, status: StatusCode, body: &str) -> anyhow::Result<()> {
        if status.is_success() {
            return Ok(());
        }
        let code = xml_tag_text(body, "Code").unwrap_or_else(|| "Unknown".to_string());
        let message = xml_tag_text(body, "Message").unwrap_or_else(|| truncate(body, 300));
        bail!("route53 {action} failed with HTTP {status} {code}: {message}")
    }

    async fn resolve_zone_id(&self, fqdn: &str) -> anyhow::Result<String> {
        let explicit_id = self.hosted_zone_id.as_ref().map(|zone_id| {
            zone_id
                .trim()
                .trim_start_matches("/hostedzone/")
                .to_string()
        });
        // (id, name, is_private). A private hosted zone with the
        // same name must never shadow the public zone: the CA
        // resolves publicly, so a TXT written to the private zone
        // is invisible to it.
        let mut zones: Vec<(String, String, bool)> = Vec::new();
        let list_result = async {
            let mut marker: Option<String> = None;
            let mut _pages = 0u32;
            loop {
                _pages += 1;
                anyhow::ensure!(_pages <= 100, "dns provider pagination exceeded 100 pages");
                let mut params = vec![("maxitems".to_string(), "100".to_string())];
                if let Some(marker) = &marker {
                    params.push(("marker".to_string(), marker.clone()));
                }
                let (status, body) = self
                    .call(
                        "ListHostedZones",
                        Method::GET,
                        "/2013-04-01/hostedzone",
                        &params,
                        None,
                    )
                    .await?;
                self.ensure_ok("ListHostedZones", status, &body)?;
                for block in xml_blocks(&body, "HostedZone") {
                    if let (Some(id), Some(name)) =
                        (xml_tag_text(block, "Id"), xml_tag_text(block, "Name"))
                    {
                        let is_private = xml_tag_text(block, "PrivateZone")
                            .is_some_and(|value| value.eq_ignore_ascii_case("true"));
                        zones.push((
                            id.trim_start_matches("/hostedzone/").to_string(),
                            name,
                            is_private,
                        ));
                    }
                }
                let truncated = xml_tag_text(&body, "IsTruncated")
                    .is_some_and(|value| value.eq_ignore_ascii_case("true"));
                marker = xml_tag_text(&body, "NextMarker");
                if !truncated || marker.is_none() {
                    break;
                }
            }
            anyhow::Ok(())
        }
        .await;
        if let Err(error) = list_result {
            // An explicitly configured zone id is still respected
            // when listing is not permitted; without one there is
            // nothing to resolve against.
            if let Some(id) = explicit_id {
                return Ok(id);
            }
            return Err(error);
        }
        if let Some(id) = &explicit_id {
            if let Some((_, name, is_private)) = zones.iter().find(|(zone_id, _, _)| zone_id == id)
            {
                anyhow::ensure!(
                    !is_private,
                    "route53 hosted zone {id} is private; the CA cannot see its records"
                );
                anyhow::ensure!(
                    zone_contains(name.trim_end_matches('.'), fqdn),
                    "route53 hosted zone {id} ({name}) does not contain {fqdn}"
                );
            }
            return Ok(id.clone());
        }
        let public: Vec<&(String, String, bool)> = zones
            .iter()
            .filter(|(_, _, is_private)| !is_private)
            .collect();
        let Some(zone_name) = pick_zone_hinted(
            fqdn,
            self.zone_name.as_deref(),
            public.iter().map(|(_, name, _)| name.as_str()),
        ) else {
            if zones.iter().any(|(_, name, is_private)| {
                *is_private && zone_contains(name.trim_end_matches('.'), fqdn)
            }) {
                bail!(
                    "route53 zone for {fqdn} exists only as a private hosted zone; \
                     the CA cannot see its records"
                );
            }
            bail!("unable to resolve route53 hosted zone for {fqdn}");
        };
        public
            .iter()
            .find(|(_, name, _)| name.trim_end_matches('.').eq_ignore_ascii_case(&zone_name))
            .map(|(id, _, _)| id.clone())
            .with_context(|| format!("unable to resolve route53 hosted zone for {fqdn}"))
    }

    async fn existing_values(
        &self,
        zone_id: &str,
        fqdn: &str,
    ) -> anyhow::Result<(Vec<String>, Option<u64>)> {
        let name = format!("{}.", fqdn.trim_end_matches('.'));
        let (status, body) = self
            .call(
                "ListResourceRecordSets",
                Method::GET,
                &format!("/2013-04-01/hostedzone/{}/rrset", encode_segment(zone_id)),
                &[
                    ("maxitems".to_string(), "1".to_string()),
                    ("name".to_string(), name.clone()),
                    ("type".to_string(), "TXT".to_string()),
                ],
                None,
            )
            .await?;
        self.ensure_ok("ListResourceRecordSets", status, &body)?;
        for block in xml_blocks(&body, "ResourceRecordSet") {
            let set_name = xml_tag_text(block, "Name").unwrap_or_default();
            let set_type = xml_tag_text(block, "Type").unwrap_or_default();
            if set_name.eq_ignore_ascii_case(&name) && set_type == "TXT" {
                // Whole-set replace: a record without Value, a
                // missing/unparseable TTL, or an alias set must
                // abort, never be dropped/reset/overwritten.
                ensure!(
                    !block.contains("<AliasTarget"),
                    "route53 TXT set for {fqdn} is an alias; refusing whole-set replace"
                );
                let ttl = xml_tag_text(block, "TTL")
                    .and_then(|ttl| ttl.parse::<u64>().ok())
                    .with_context(|| {
                        format!(
                            "route53 TXT set for {fqdn} has no parseable TTL; refusing whole-set replace"
                        )
                    })?;
                let records = xml_blocks(block, "ResourceRecord");
                ensure!(
                    !records.is_empty(),
                    "route53 TXT set for {fqdn} has no records; refusing whole-set replace"
                );
                let mut values = Vec::with_capacity(records.len());
                for record in &records {
                    let value = xml_tag_text(record, "Value").with_context(|| {
                        format!(
                            "route53 TXT record for {fqdn} has no Value; refusing whole-set replace"
                        )
                    })?;
                    values.push(unquote_txt(&value));
                }
                return Ok((values, Some(ttl)));
            }
        }
        Ok((Vec::new(), None))
    }

    async fn change(
        &self,
        zone_id: &str,
        action: &str,
        fqdn: &str,
        values: &[String],
        ttl: Option<u64>,
    ) -> anyhow::Result<()> {
        let records: String = values
            .iter()
            .map(|value| {
                format!(
                    "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                    xml_escape(&quote_txt(value))
                )
            })
            .collect();
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\">\
             <ChangeBatch><Changes><Change><Action>{action}</Action>\
             <ResourceRecordSet><Name>{}.</Name><Type>TXT</Type><TTL>{}</TTL>\
             <ResourceRecords>{records}</ResourceRecords></ResourceRecordSet>\
             </Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
            xml_escape(fqdn.trim_end_matches('.')),
            // DELETE must echo the existing set's TTL exactly.
            ttl.unwrap_or_else(|| clamp_ttl(self.ttl, 60, 86_400)),
        );
        let (status, response) = self
            .call(
                "ChangeResourceRecordSets",
                Method::POST,
                &format!("/2013-04-01/hostedzone/{}/rrset", encode_segment(zone_id)),
                &[],
                Some(body),
            )
            .await?;
        self.ensure_ok("ChangeResourceRecordSets", status, &response)
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let zone_id = self.resolve_zone_id(&record.fqdn).await?;
        let (existing, existing_ttl) = self.existing_values(&zone_id, &record.fqdn).await?;
        if existing.iter().any(|value| value == &record.value) {
            return Ok(TxtHandle::adopted(zone_id, None, record));
        }
        let values = merge_txt_values(&existing, &record.value);
        // UPSERT replaces the whole set: keep the existing set's
        // TTL instead of resetting an operator-set TTL to the
        // provider default on every renewal.
        self.change(&zone_id, "UPSERT", &record.fqdn, &values, existing_ttl)
            .await?;
        Ok(TxtHandle::new(zone_id, None, record))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let (existing, existing_ttl) = self.existing_values(&handle.zone, &handle.fqdn).await?;
        let remaining = remove_txt_value(&existing, &handle.value);
        if remaining.is_empty() {
            if !existing.is_empty() {
                self.change(
                    &handle.zone,
                    "DELETE",
                    &handle.fqdn,
                    &existing,
                    existing_ttl,
                )
                .await?;
            }
        } else {
            // Same TTL preservation as create: removing our value
            // must not reset the remaining set's TTL.
            self.change(
                &handle.zone,
                "UPSERT",
                &handle.fqdn,
                &remaining,
                existing_ttl,
            )
            .await?;
        }
        Ok(())
    }
}

// ─── GoDaddy ───────────────────────────────────────────────────────

pub(super) struct GodaddyProvider {
    client: Client,
    api_token: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl GodaddyProvider {
    /// Existing TXT records as raw JSON objects. Replace writes
    /// the whole rrset back, so records are carried verbatim:
    /// an entry with a missing/non-string `data`, a missing
    /// `ttl`, or extra fields must survive the rewrite instead
    /// of being silently dropped or having its TTL reset.
    async fn existing(&self, zone: &str, relative: &str) -> anyhow::Result<Option<Vec<Value>>> {
        let (status, value) = send_json(
            "godaddy",
            "list TXT records",
            self.client
                .get(format!(
                    "{}/v1/domains/{}/records/TXT/{}",
                    self.base.trim_end_matches('/'),
                    encode_segment(zone),
                    encode_segment(relative),
                ))
                .header("Authorization", format!("sso-key {}", self.api_token)),
        )
        .await?;
        if status == StatusCode::NOT_FOUND {
            // No TXT rrset yet is also a 404; only a missing domain
            // means this candidate zone is wrong. Without the domain
            // check the first-ever TXT creation could never proceed.
            let (domain_status, domain_value) = send_json(
                "godaddy",
                "get domain",
                self.client
                    .get(format!(
                        "{}/v1/domains/{}",
                        self.base.trim_end_matches('/'),
                        encode_segment(zone),
                    ))
                    .header("Authorization", format!("sso-key {}", self.api_token)),
            )
            .await?;
            if domain_status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            ensure_success("godaddy", "get domain", domain_status, &domain_value)?;
            return Ok(Some(Vec::new()));
        }
        ensure_success("godaddy", "list TXT records", status, &value)?;
        // A non-array success body is a shape we cannot round-trip;
        // fail instead of treating it as "no records" and letting
        // the whole-set replace delete whatever is really there.
        let records = value.as_array().cloned().with_context(|| {
            format!("godaddy list TXT records for {relative}.{zone} returned an unexpected shape")
        })?;
        Ok(Some(records))
    }

    async fn replace(&self, zone: &str, relative: &str, records: &[Value]) -> anyhow::Result<()> {
        // Well-formed entries go back in the PUT shape ({data,
        // ttl}; the GET response's name/type are addressed by the
        // path). Abnormal entries (missing/non-string data,
        // missing/non-integer ttl) go back verbatim: if the API
        // rejects them the error surfaces instead of the record
        // being silently deleted or its TTL rewritten.
        let body: Vec<Value> = records
            .iter()
            .map(|item| {
                match (
                    item.get("data").and_then(Value::as_str),
                    item.get("ttl").and_then(Value::as_u64),
                ) {
                    (Some(data), Some(ttl)) => json!({ "data": data, "ttl": ttl }),
                    _ => item.clone(),
                }
            })
            .collect();
        let (status, value) = send_json(
            "godaddy",
            "replace TXT records",
            self.client
                .put(format!(
                    "{}/v1/domains/{}/records/TXT/{}",
                    self.base.trim_end_matches('/'),
                    encode_segment(zone),
                    encode_segment(relative),
                ))
                .header("Authorization", format!("sso-key {}", self.api_token))
                .json(&body),
        )
        .await?;
        ensure_success("godaddy", "replace TXT records", status, &value)
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        for zone in zone_candidates(&record.fqdn, self.zone_name.as_deref()) {
            let Ok(relative) = relative_name(&record.fqdn, &zone) else {
                continue;
            };
            let Some(existing) = self.existing(&zone, &relative).await? else {
                continue;
            };
            if existing
                .iter()
                .any(|item| item.get("data").and_then(Value::as_str) == Some(&record.value))
            {
                return Ok(TxtHandle::adopted(zone, None, record));
            }
            let mut records = existing;
            records.push(json!({
                "data": record.value,
                "ttl": clamp_ttl(self.ttl, 600, 604_800),
            }));
            self.replace(&zone, &relative, &records).await?;
            return Ok(TxtHandle::new(zone, None, record));
        }
        bail!("unable to resolve godaddy zone for {}", record.fqdn)
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let relative = relative_name(&handle.fqdn, &handle.zone)?;
        let Some(existing) = self.existing(&handle.zone, &relative).await? else {
            return Ok(());
        };
        // Only our exact value is removed; entries without a
        // string `data` are not ours and stay in the write-back.
        let remaining: Vec<_> = existing
            .into_iter()
            .filter(|item| item.get("data").and_then(Value::as_str) != Some(&handle.value))
            .collect();
        if remaining.is_empty() {
            let (status, value) = send_json(
                "godaddy",
                "delete TXT records",
                self.client
                    .delete(format!(
                        "{}/v1/domains/{}/records/TXT/{}",
                        self.base.trim_end_matches('/'),
                        encode_segment(&handle.zone),
                        encode_segment(&relative),
                    ))
                    .header("Authorization", format!("sso-key {}", self.api_token)),
            )
            .await?;
            if status != StatusCode::NOT_FOUND {
                ensure_success("godaddy", "delete TXT records", status, &value)?;
            }
            Ok(())
        } else {
            self.replace(&handle.zone, &relative, &remaining).await
        }
    }
}

// ─── Namecheap (XML, setHosts replaces the whole zone) ─────────────

#[derive(Debug, Clone, PartialEq, Eq)]
struct NamecheapHost {
    name: String,
    record_type: String,
    address: String,
    ttl: u64,
    mx_pref: Option<String>,
    /// Attributes beyond the modeled fields (IsActive, FriendlyName,
    /// ...) preserved verbatim so a whole-zone rewrite does not
    /// silently reactivate disabled records or drop metadata.
    extra_attrs: Vec<(String, String)>,
}

pub(super) struct NamecheapProvider {
    client: Client,
    api_key: String,
    api_user: String,
    client_ip: Option<String>,
    detected_client_ip: Mutex<Option<String>>,
    endpoint: String,
    zone_name: Option<String>,
    ttl: u64,
}

/// Per-zone lock serializing Namecheap's whole-zone read-modify-write
/// within this process: two concurrent challenges for one zone (apex
/// and wildcard, or two orders) must not clobber each other's TXT when
/// setHosts replaces the entire zone. Cross-process / cross-node
/// writers cannot be locked (the API has no compare-and-swap); the
/// verify-after-write retry in create/delete narrows that window and
/// propagation checks catch the rest.
fn namecheap_zone_lock(zone: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    static LOCKS: std::sync::OnceLock<
        Mutex<std::collections::HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>,
    > = std::sync::OnceLock::new();
    let key = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut locks = LOCKS
        .get_or_init(|| Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(lock) = locks.get(&key).and_then(std::sync::Weak::upgrade) {
        return lock;
    }
    let lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key, std::sync::Arc::downgrade(&lock));
    lock
}

impl NamecheapProvider {
    async fn client_ip(&self) -> anyhow::Result<String> {
        if let Some(ip) = &self.client_ip {
            return Ok(ip.clone());
        }
        if let Some(ip) = self
            .detected_client_ip
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        {
            return Ok(ip);
        }
        // Namecheap requires the whitelisted caller IPv4 on every
        // call; auto-detect when the panel did not supply it.
        let (status, body) = send_text(
            "namecheap",
            "detect client IP",
            self.client.get("https://api.ipify.org"),
        )
        .await?;
        ensure!(
            status.is_success(),
            "namecheap client IP detection failed with HTTP {status}; set NAMECHEAP_CLIENT_IP in dns_env"
        );
        let ip = body.trim().to_string();
        ensure!(
            ip.parse::<std::net::Ipv4Addr>().is_ok(),
            "namecheap client IP detection returned a non-IPv4 address; set NAMECHEAP_CLIENT_IP in dns_env"
        );
        *self
            .detected_client_ip
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(ip.clone());
        Ok(ip)
    }

    async fn call(&self, command: &str, params: &[(String, String)]) -> anyhow::Result<String> {
        let client_ip = self.client_ip().await?;
        // POST form body: the API key stays out of the URL (and out
        // of any intermediary logs), unlike Namecheap's GET examples.
        let mut form: Vec<(String, String)> = vec![
            ("ApiUser".to_string(), self.api_user.clone()),
            ("ApiKey".to_string(), self.api_key.clone()),
            ("UserName".to_string(), self.api_user.clone()),
            ("ClientIp".to_string(), client_ip),
            ("Command".to_string(), command.to_string()),
        ];
        form.extend(params.iter().cloned());
        let (status, body) = send_text(
            "namecheap",
            command,
            self.client
                .post(&self.endpoint)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(form_body(
                    &form
                        .iter()
                        .map(|(key, value)| (key.as_str(), value.as_str()))
                        .collect::<Vec<_>>(),
                )),
        )
        .await?;
        ensure!(
            status.is_success(),
            "namecheap {command} failed with HTTP {status}: {}",
            truncate(&body, 300)
        );
        if body.contains("Status=\"ERROR\"") {
            let number = xml_attr(&body, "Number").unwrap_or_default();
            let message = xml_blocks(&body, "Error")
                .first()
                .map(|text| xml_unescape(text.trim()))
                .unwrap_or_else(|| "unknown error".to_string());
            bail!("namecheap {command} failed with error {number}: {message}");
        }
        Ok(body)
    }

    fn split_zone(zone: &str) -> anyhow::Result<(String, String)> {
        // Namecheap's API addresses a zone by SLD + TLD of the
        // registrable domain only; a delegated subdomain zone
        // (sub.example.com) cannot be managed through it. Reject
        // it explicitly instead of splitting it into the wrong
        // SLD/TLD (sub + example.com) and failing obscurely at
        // the API — the create loop then falls through to the
        // registrable parent candidate. A three-label zone under
        // a two-letter ccTLD is taken as a registrable domain
        // with a multi-part suffix (example.co.uk, example.com.cn).
        let zone = zone.trim().trim_end_matches('.');
        let labels: Vec<&str> = zone.split('.').collect();
        let registrable = labels.iter().all(|label| !label.is_empty())
            && (labels.len() == 2 || (labels.len() == 3 && labels[2].len() == 2));
        anyhow::ensure!(
            registrable,
            "namecheap zone {zone} is not a registrable domain; \
             Namecheap only supports the registrable domain (SLD/TLD), \
             not a delegated subdomain zone — configure the registrable \
             domain as the zone name"
        );
        let (sld, tld) = zone.split_once('.').expect("registrable zone has a dot");
        Ok((sld.to_string(), tld.to_string()))
    }

    async fn get_hosts(&self, zone: &str) -> anyhow::Result<(Vec<NamecheapHost>, Option<String>)> {
        let (sld, tld) = Self::split_zone(zone)?;
        let body = self
            .call(
                "namecheap.domains.dns.getHosts",
                &[("SLD".to_string(), sld), ("TLD".to_string(), tld)],
            )
            .await?;
        Ok((
            parse_namecheap_hosts(&body)?,
            parse_namecheap_email_type(&body),
        ))
    }

    async fn set_hosts(
        &self,
        zone: &str,
        hosts: &[NamecheapHost],
        email_type: Option<&str>,
    ) -> anyhow::Result<()> {
        let (sld, tld) = Self::split_zone(zone)?;
        let mut params = vec![("SLD".to_string(), sld), ("TLD".to_string(), tld)];
        // Round-trip the zone's mail mode exactly: dropping EmailType
        // (or forcing MX) switches forwarding/MXE zones on rewrite.
        // Fall back to MX only when MX records exist and the mode was
        // not reported.
        let email_type = email_type.map(str::to_string).or_else(|| {
            hosts
                .iter()
                .any(|host| host.record_type == "MX")
                .then(|| "MX".to_string())
        });
        if let Some(email_type) = email_type {
            params.push(("EmailType".to_string(), email_type));
        }
        for (index, host) in hosts.iter().enumerate() {
            let n = index + 1;
            params.push((format!("HostName{n}"), host.name.clone()));
            params.push((format!("RecordType{n}"), host.record_type.clone()));
            params.push((format!("Address{n}"), host.address.clone()));
            params.push((format!("TTL{n}"), host.ttl.to_string()));
            if let Some(mx_pref) = &host.mx_pref {
                params.push((format!("MXPref{n}"), mx_pref.clone()));
            }
            for (attr, value) in &host.extra_attrs {
                params.push((format!("{attr}{n}"), value.clone()));
            }
        }
        self.call("namecheap.domains.dns.setHosts", &params).await?;
        Ok(())
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let mut last_error = None;
        for zone in zone_candidates(&record.fqdn, self.zone_name.as_deref()) {
            let Ok(relative) = relative_name(&record.fqdn, &zone) else {
                continue;
            };
            // Serialize the whole-zone read-modify-write per zone
            // within this process.
            let zone_lock = namecheap_zone_lock(&zone);
            let _guard = zone_lock.lock().await;
            let mut attempted_set = false;
            // Bounded verify-after-write: if a writer outside this
            // process replaced the zone between our get and set, the
            // record is missing on re-read and we re-apply on top of
            // the newest zone contents instead of silently losing it.
            for _attempt in 0..3 {
                match self.get_hosts(&zone).await {
                    Ok((mut hosts, email_type)) => {
                        if hosts.iter().any(|host| {
                            host.name.eq_ignore_ascii_case(&relative)
                                && host.record_type == "TXT"
                                && host.address == record.value
                        }) {
                            return Ok(if attempted_set {
                                TxtHandle::new(zone, None, record)
                            } else {
                                TxtHandle::adopted(zone, None, record)
                            });
                        }
                        hosts.push(NamecheapHost {
                            name: relative.clone(),
                            record_type: "TXT".to_string(),
                            address: record.value.clone(),
                            ttl: clamp_ttl(self.ttl, 60, 86_400),
                            mx_pref: None,
                            extra_attrs: Vec::new(),
                        });
                        match self.set_hosts(&zone, &hosts, email_type.as_deref()).await {
                            Ok(()) => attempted_set = true,
                            Err(error) => {
                                last_error = Some(error);
                                break;
                            }
                        }
                    }
                    Err(error) => {
                        last_error = Some(error);
                        break;
                    }
                }
            }
            if attempted_set {
                // Written but never confirmed (zone kept changing
                // under us): hand back a normal handle so cleanup
                // still runs; propagation checks / the CA decide.
                return Ok(TxtHandle::new(zone, None, record));
            }
        }
        Err(last_error.unwrap_or_else(|| {
            anyhow::anyhow!("unable to resolve namecheap zone for {}", record.fqdn)
        }))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let relative = relative_name(&handle.fqdn, &handle.zone)?;
        let zone_lock = namecheap_zone_lock(&handle.zone);
        let _guard = zone_lock.lock().await;
        for _attempt in 0..3 {
            let (hosts, email_type) = self.get_hosts(&handle.zone).await?;
            if !hosts.iter().any(|host| {
                host.name.eq_ignore_ascii_case(&relative)
                    && host.record_type == "TXT"
                    && host.address == handle.value
            }) {
                return Ok(());
            }
            let remaining: Vec<_> = hosts
                .into_iter()
                .filter(|host| {
                    !(host.name.eq_ignore_ascii_case(&relative)
                        && host.record_type == "TXT"
                        && host.address == handle.value)
                })
                .collect();
            self.set_hosts(&handle.zone, &remaining, email_type.as_deref())
                .await?;
        }
        Ok(())
    }
}

fn parse_namecheap_hosts(xml: &str) -> anyhow::Result<Vec<NamecheapHost>> {
    let mut hosts = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<host ") {
        let element = &rest[start..];
        // Find the self-closing `/>` outside attribute values: a
        // value may itself contain `/>` (legal unescaped in XML),
        // and cutting there would truncate the record and lose
        // every host after it in the whole-zone rewrite.
        let mut in_quotes = false;
        let mut end = None;
        let bytes = element.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'"' => in_quotes = !in_quotes,
                b'/' if !in_quotes && bytes.get(index + 1) == Some(&b'>') => {
                    end = Some(index);
                    break;
                }
                _ => {}
            }
            index += 1;
        }
        let Some(end) = end else {
            // Unterminated host element: the whole-zone rewrite
            // must abort rather than drop this and every
            // following host.
            bail!(
                "namecheap hosts response has an unterminated <host> element; refusing whole-zone rewrite"
            );
        };
        let tag = &element[..end];
        let (Some(name), Some(record_type), Some(address)) = (
            xml_attr(tag, "Name"),
            xml_attr(tag, "Type"),
            xml_attr(tag, "Address"),
        ) else {
            bail!(
                "namecheap host element is missing Name/Type/Address; refusing whole-zone rewrite"
            );
        };
        {
            let extra_attrs = parse_xml_attrs(tag)
                .into_iter()
                .filter(|(attr, _)| {
                    !matches!(
                        attr.as_str(),
                        "HostId" | "Name" | "Type" | "Address" | "TTL" | "MXPref"
                    )
                })
                .collect();
            let ttl = match xml_attr(tag, "TTL") {
                Some(ttl) => ttl.parse().with_context(
                    || "namecheap host TTL is not a number; refusing whole-zone rewrite",
                )?,
                None => 1800,
            };
            hosts.push(NamecheapHost {
                name,
                record_type,
                address,
                ttl,
                mx_pref: xml_attr(tag, "MXPref"),
                extra_attrs,
            });
        }
        rest = &element[end + 2..];
    }
    Ok(hosts)
}

fn parse_namecheap_email_type(xml: &str) -> Option<String> {
    let start = xml.find("<DomainDNSGetHostsResult")?;
    let tag = &xml[start..];
    let end = tag.find('>')?;
    xml_attr(&tag[..end], "EmailType")
}

/// All `key="value"` attributes in an XML opening tag.
fn parse_xml_attrs(tag: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let mut rest = tag;
    while let Some(eq) = rest.find("=\"") {
        let key: String = rest[..eq]
            .chars()
            .rev()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        let after = &rest[eq + 2..];
        let Some(end) = after.find('"') else {
            break;
        };
        if !key.is_empty() {
            attrs.push((key, xml_unescape(&after[..end])));
        }
        rest = &after[end + 1..];
    }
    attrs
}

// ─── NameSilo (XML) ────────────────────────────────────────────────

pub(super) struct NamesiloProvider {
    client: Client,
    api_token: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl NamesiloProvider {
    async fn call(&self, operation: &str, params: &[(String, String)]) -> anyhow::Result<String> {
        let mut query: Vec<(String, String)> = vec![
            ("version".to_string(), "1".to_string()),
            ("type".to_string(), "xml".to_string()),
            ("key".to_string(), self.api_token.clone()),
        ];
        query.extend(params.iter().cloned());
        let (status, body) = send_text(
            "namesilo",
            operation,
            self.client
                .get(format!("{}/{operation}", self.base.trim_end_matches('/')))
                .query(&query),
        )
        .await?;
        ensure!(
            status.is_success(),
            "namesilo {operation} failed with HTTP {status}"
        );
        let code = xml_tag_text(&body, "code").unwrap_or_default();
        if code != "300" {
            let detail =
                xml_tag_text(&body, "detail").unwrap_or_else(|| "unknown error".to_string());
            bail!("namesilo {operation} failed with code {code}: {detail}");
        }
        Ok(body)
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let mut last_error = None;
        for zone in zone_candidates(&record.fqdn, self.zone_name.as_deref()) {
            let Ok(relative) = relative_name_empty_apex(&record.fqdn, &zone) else {
                continue;
            };
            match self
                .call("dnsListRecords", &[("domain".to_string(), zone.clone())])
                .await
            {
                Ok(_) => {
                    let body = self
                        .call(
                            "dnsAddRecord",
                            &[
                                ("domain".to_string(), zone.clone()),
                                ("rrtype".to_string(), "TXT".to_string()),
                                ("rrhost".to_string(), relative),
                                ("rrvalue".to_string(), record.value.clone()),
                                (
                                    "rrttl".to_string(),
                                    clamp_ttl(self.ttl, 3600, 2_592_000).to_string(),
                                ),
                            ],
                        )
                        .await?;
                    let record_id = xml_tag_text(&body, "record_id")
                        .context("namesilo dnsAddRecord response did not include record_id")?;
                    return Ok(TxtHandle::new(zone, Some(record_id), record));
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            anyhow::anyhow!("unable to resolve namesilo zone for {}", record.fqdn)
        }))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let record_id = handle
            .record_id
            .as_deref()
            .context("namesilo handle is missing the record id")?;
        self.call(
            "dnsDeleteRecord",
            &[
                ("domain".to_string(), handle.zone.clone()),
                ("rrid".to_string(), record_id.to_string()),
            ],
        )
        .await?;
        Ok(())
    }
}

// ─── DigitalOcean ──────────────────────────────────────────────────

pub(super) struct DigitalOceanProvider {
    client: Client,
    api_token: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl DigitalOceanProvider {
    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let mut domains = Vec::new();
        let mut url = format!(
            "{}/v2/domains?per_page=200",
            self.base.trim_end_matches('/')
        );
        let mut _pages = 0u32;
        loop {
            _pages += 1;
            anyhow::ensure!(_pages <= 100, "dns provider pagination exceeded 100 pages");
            let (status, value) = send_json(
                "digitalocean",
                "list domains",
                self.client.get(&url).bearer_auth(&self.api_token),
            )
            .await?;
            ensure_success("digitalocean", "list domains", status, &value)?;
            if let Some(items) = value.get("domains").and_then(Value::as_array) {
                for item in items {
                    if let Some(name) = item.get("name").and_then(Value::as_str) {
                        domains.push(name.to_string());
                    }
                }
            }
            match value.pointer("/links/pages/next").and_then(Value::as_str) {
                // The bearer token rides on this request: only
                // follow pagination links back to the configured
                // API origin, never to an arbitrary https host.
                Some(next) if !next.is_empty() => {
                    let origin = self.base.trim_end_matches('/');
                    ensure!(
                        next == origin || next.starts_with(&format!("{origin}/")),
                        "digitalocean pagination link left the API origin; refusing to follow it with credentials"
                    );
                    url = next.to_string();
                }
                _ => break,
            }
        }
        let zone = pick_zone_hinted(
            &record.fqdn,
            self.zone_name.as_deref(),
            domains.iter().map(String::as_str),
        )
        .or_else(|| {
            self.zone_name
                .as_deref()
                .map(normalize_zone_name)
                .filter(|zone| zone_contains(zone, &record.fqdn))
        })
        .with_context(|| format!("unable to resolve digitalocean zone for {}", record.fqdn))?;
        let relative = relative_name(&record.fqdn, &zone)?;
        let (status, value) = send_json(
            "digitalocean",
            "create TXT record",
            self.client
                .post(format!(
                    "{}/v2/domains/{}/records",
                    self.base.trim_end_matches('/'),
                    encode_segment(&zone),
                ))
                .bearer_auth(&self.api_token)
                .json(&json!({
                    "type": "TXT",
                    "name": relative,
                    "data": record.value,
                    "ttl": clamp_ttl(self.ttl, 30, 604_800),
                })),
        )
        .await?;
        ensure_success("digitalocean", "create TXT record", status, &value)?;
        let record_id = value
            .pointer("/domain_record/id")
            .and_then(json_id)
            .context("digitalocean create response did not include a record id")?;
        Ok(TxtHandle::new(zone, Some(record_id), record))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let record_id = handle
            .record_id
            .as_deref()
            .context("digitalocean handle is missing the record id")?;
        let (status, value) = send_json(
            "digitalocean",
            "delete TXT record",
            self.client
                .delete(format!(
                    "{}/v2/domains/{}/records/{}",
                    self.base.trim_end_matches('/'),
                    encode_segment(&handle.zone),
                    encode_segment(record_id),
                ))
                .bearer_auth(&self.api_token),
        )
        .await?;
        if status != StatusCode::NOT_FOUND {
            ensure_success("digitalocean", "delete TXT record", status, &value)?;
        }
        Ok(())
    }
}

// ─── Linode ────────────────────────────────────────────────────────

pub(super) struct LinodeProvider {
    client: Client,
    api_token: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl LinodeProvider {
    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let mut zones: Vec<(String, String)> = Vec::new();
        let mut page = 1u64;
        let mut _pages = 0u32;
        loop {
            _pages += 1;
            anyhow::ensure!(_pages <= 100, "dns provider pagination exceeded 100 pages");
            let (status, value) = send_json(
                "linode",
                "list domains",
                self.client
                    .get(format!(
                        "{}/domains?page={page}&page_size=500",
                        self.base.trim_end_matches('/')
                    ))
                    .bearer_auth(&self.api_token),
            )
            .await?;
            ensure_success("linode", "list domains", status, &value)?;
            if let Some(items) = value.get("data").and_then(Value::as_array) {
                for item in items {
                    if let (Some(id), Some(domain)) = (
                        item.get("id").and_then(json_id),
                        item.get("domain").and_then(Value::as_str),
                    ) {
                        zones.push((id, domain.to_string()));
                    }
                }
            }
            let pages = value.get("pages").and_then(Value::as_u64).unwrap_or(1);
            if page >= pages {
                break;
            }
            page += 1;
        }
        let zone_name = pick_zone_hinted(
            &record.fqdn,
            self.zone_name.as_deref(),
            zones.iter().map(|(_, name)| name.as_str()),
        )
        .with_context(|| format!("unable to resolve linode zone for {}", record.fqdn))?;
        let zone_id = zones
            .iter()
            .find(|(_, name)| name.eq_ignore_ascii_case(&zone_name))
            .map(|(id, _)| id.clone())
            .context("linode zone disappeared during lookup")?;
        let relative = relative_name_empty_apex(&record.fqdn, &zone_name)?;
        let (status, value) = send_json(
            "linode",
            "create TXT record",
            self.client
                .post(format!(
                    "{}/domains/{}/records",
                    self.base.trim_end_matches('/'),
                    encode_segment(&zone_id),
                ))
                .bearer_auth(&self.api_token)
                .json(&json!({
                    "type": "TXT",
                    "name": relative,
                    "target": record.value,
                    "ttl_sec": clamp_ttl(self.ttl, 30, 2_592_000),
                })),
        )
        .await?;
        ensure_success("linode", "create TXT record", status, &value)?;
        let record_id = value
            .get("id")
            .and_then(json_id)
            .context("linode create response did not include a record id")?;
        // Handle zone carries "zone_id:zone_name" for delete.
        Ok(TxtHandle::new(
            format!("{zone_id}:{zone_name}"),
            Some(record_id),
            record,
        ))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let record_id = handle
            .record_id
            .as_deref()
            .context("linode handle is missing the record id")?;
        let zone_id = handle.zone.split(':').next().unwrap_or_default();
        let (status, value) = send_json(
            "linode",
            "delete TXT record",
            self.client
                .delete(format!(
                    "{}/domains/{}/records/{}",
                    self.base.trim_end_matches('/'),
                    encode_segment(zone_id),
                    encode_segment(record_id),
                ))
                .bearer_auth(&self.api_token),
        )
        .await?;
        if status != StatusCode::NOT_FOUND {
            ensure_success("linode", "delete TXT record", status, &value)?;
        }
        Ok(())
    }
}

// ─── Hetzner Cloud DNS ─────────────────────────────────────────────

pub(super) struct HetznerProvider {
    client: Client,
    api_token: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl HetznerProvider {
    // Hetzner Cloud API (api.hetzner.cloud/v1). The standalone
    // DNS Console API (dns.hetzner.com) was shut down 2026-05-27;
    // the token must be a Cloud project API token sent as a
    // bearer credential, TXT values are quoted character-strings,
    // and RRSet names are relative ("@" at the apex).
    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let mut zones: Vec<(String, String)> = Vec::new();
        let mut page = 1u64;
        let mut _pages = 0u32;
        loop {
            _pages += 1;
            anyhow::ensure!(_pages <= 100, "dns provider pagination exceeded 100 pages");
            let (status, value) = send_json(
                "hetzner",
                "list zones",
                self.client
                    .get(format!(
                        "{}/zones?page={page}&per_page=50",
                        self.base.trim_end_matches('/')
                    ))
                    .bearer_auth(&self.api_token),
            )
            .await?;
            ensure_success("hetzner", "list zones", status, &value)?;
            if let Some(items) = value.get("zones").and_then(Value::as_array) {
                for item in items {
                    if let (Some(id), Some(name)) = (
                        item.get("id").and_then(json_id),
                        item.get("name").and_then(Value::as_str),
                    ) {
                        zones.push((id, name.to_string()));
                    }
                }
            }
            let last_page = value
                .pointer("/meta/pagination/last_page")
                .and_then(Value::as_u64)
                .unwrap_or(page);
            if page >= last_page {
                break;
            }
            page += 1;
        }
        let zone_name = pick_zone_hinted(
            &record.fqdn,
            self.zone_name.as_deref(),
            zones.iter().map(|(_, name)| name.as_str()),
        )
        .with_context(|| format!("unable to resolve hetzner zone for {}", record.fqdn))?;
        let zone_id = zones
            .iter()
            .find(|(_, name)| normalize_zone_name(name) == zone_name)
            .map(|(id, _)| id.clone())
            .context("hetzner zone disappeared during lookup")?;
        let relative = relative_name(&record.fqdn, &zone_name)?;
        let handle_zone = format!("{zone_id}:{zone_name}");
        // Existing RRSet? Adopt a pre-existing identical value;
        // append to an existing set; create a fresh set otherwise.
        let (status, value) = send_json(
            "hetzner",
            "get TXT rrset",
            self.client
                .get(format!(
                    "{}/zones/{}/rrsets?name={}&type=TXT",
                    self.base.trim_end_matches('/'),
                    encode_segment(&zone_id),
                    encode_segment(&relative),
                ))
                .bearer_auth(&self.api_token),
        )
        .await?;
        ensure_success("hetzner", "get TXT rrset", status, &value)?;
        let existing_rrset = value
            .get("rrsets")
            .and_then(Value::as_array)
            .and_then(|sets| {
                sets.iter().find(|set| {
                    set.get("name").and_then(Value::as_str) == Some(relative.as_str())
                        && set.get("type").and_then(Value::as_str) == Some("TXT")
                })
            });
        if let Some(rrset) = existing_rrset {
            let present = rrset
                .get("records")
                .and_then(Value::as_array)
                .is_some_and(|records| {
                    records.iter().any(|item| {
                        item.get("value")
                            .and_then(Value::as_str)
                            .is_some_and(|value| unquote_txt(value) == record.value)
                    })
                });
            if present {
                return Ok(TxtHandle::adopted(handle_zone, None, record));
            }
            let (status, value) = send_json(
                "hetzner",
                "add TXT record",
                self.client
                    .post(format!(
                        "{}/zones/{}/rrsets/{}/TXT/actions/add_records",
                        self.base.trim_end_matches('/'),
                        encode_segment(&zone_id),
                        encode_segment(&relative),
                    ))
                    .bearer_auth(&self.api_token)
                    .json(&json!({
                        "records": [{ "value": quote_txt(&record.value) }],
                    })),
            )
            .await?;
            ensure_success("hetzner", "add TXT record", status, &value)?;
            return Ok(TxtHandle::new(handle_zone, None, record));
        }
        let (status, value) = send_json(
            "hetzner",
            "create TXT rrset",
            self.client
                .post(format!(
                    "{}/zones/{}/rrsets",
                    self.base.trim_end_matches('/'),
                    encode_segment(&zone_id),
                ))
                .bearer_auth(&self.api_token)
                .json(&json!({
                    "name": relative,
                    "type": "TXT",
                    "ttl": clamp_ttl(self.ttl, 60, 2_147_483_647),
                    "records": [{ "value": quote_txt(&record.value) }],
                })),
        )
        .await?;
        ensure_success("hetzner", "create TXT rrset", status, &value)?;
        Ok(TxtHandle::new(handle_zone, None, record))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let (zone_id, zone_name) = handle
            .zone
            .split_once(':')
            .context("hetzner handle is missing the zone id")?;
        let relative = relative_name(&handle.fqdn, zone_name)?;
        let (status, value) = send_json(
            "hetzner",
            "remove TXT record",
            self.client
                .post(format!(
                    "{}/zones/{}/rrsets/{}/TXT/actions/remove_records",
                    self.base.trim_end_matches('/'),
                    encode_segment(zone_id),
                    encode_segment(&relative),
                ))
                .bearer_auth(&self.api_token)
                .json(&json!({
                    "records": [{ "value": quote_txt(&handle.value) }],
                })),
        )
        .await?;
        if status != StatusCode::NOT_FOUND {
            ensure_success("hetzner", "remove TXT record", status, &value)?;
        }
        Ok(())
    }
}

// ─── Gandi LiveDNS ─────────────────────────────────────────────────

pub(super) struct GandiProvider {
    client: Client,
    bearer_token: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl GandiProvider {
    fn rrset_url(&self, zone: &str, relative: &str) -> String {
        format!(
            "{}/domains/{}/records/{}/TXT",
            self.base.trim_end_matches('/'),
            encode_segment(zone),
            encode_segment(relative),
        )
    }

    async fn existing(
        &self,
        zone: &str,
        relative: &str,
    ) -> anyhow::Result<(Vec<String>, Option<u64>)> {
        let (status, value) = send_json(
            "gandi",
            "get TXT rrset",
            self.client
                .get(self.rrset_url(zone, relative))
                .bearer_auth(&self.bearer_token),
        )
        .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok((Vec::new(), None));
        }
        ensure_success("gandi", "get TXT rrset", status, &value)?;
        let values = parse_txt_values_strict("gandi", &value, "rrset_values")?;
        let ttl = value.get("rrset_ttl").and_then(Value::as_u64);
        Ok((values, ttl))
    }

    async fn replace(
        &self,
        zone: &str,
        relative: &str,
        values: &[String],
        ttl: Option<u64>,
    ) -> anyhow::Result<()> {
        // Gandi expects quoted TXT character-strings.
        let quoted: Vec<String> = values.iter().map(|value| quote_txt(value)).collect();
        let (status, value) = send_json(
            "gandi",
            "replace TXT rrset",
            self.client
                .put(self.rrset_url(zone, relative))
                .bearer_auth(&self.bearer_token)
                .json(&json!({
                    "rrset_ttl": clamp_ttl(ttl.unwrap_or(self.ttl), 300, 2_592_000),
                    "rrset_values": quoted,
                })),
        )
        .await?;
        ensure_success("gandi", "replace TXT rrset", status, &value)
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        for zone in zone_candidates(&record.fqdn, self.zone_name.as_deref()) {
            let Ok(relative) = relative_name(&record.fqdn, &zone) else {
                continue;
            };
            let (status, value) = send_json(
                "gandi",
                "get domain",
                self.client
                    .get(format!(
                        "{}/domains/{}",
                        self.base.trim_end_matches('/'),
                        encode_segment(&zone),
                    ))
                    .bearer_auth(&self.bearer_token),
            )
            .await?;
            if status == StatusCode::NOT_FOUND {
                continue;
            }
            ensure_success("gandi", "get domain", status, &value)?;
            let (existing, existing_ttl) = self.existing(&zone, &relative).await?;
            if existing.iter().any(|value| value == &record.value) {
                return Ok(TxtHandle::adopted(zone, None, record));
            }
            let values = merge_txt_values(&existing, &record.value);
            self.replace(&zone, &relative, &values, existing_ttl)
                .await?;
            return Ok(TxtHandle::new(zone, None, record));
        }
        bail!("unable to resolve gandi zone for {}", record.fqdn)
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let relative = relative_name(&handle.fqdn, &handle.zone)?;
        let (existing, existing_ttl) = self.existing(&handle.zone, &relative).await?;
        let remaining = remove_txt_value(&existing, &handle.value);
        if remaining.is_empty() {
            let (status, value) = send_json(
                "gandi",
                "delete TXT rrset",
                self.client
                    .delete(self.rrset_url(&handle.zone, &relative))
                    .bearer_auth(&self.bearer_token),
            )
            .await?;
            if status != StatusCode::NOT_FOUND {
                ensure_success("gandi", "delete TXT rrset", status, &value)?;
            }
            Ok(())
        } else {
            self.replace(&handle.zone, &relative, &remaining, existing_ttl)
                .await
        }
    }
}

// ─── Porkbun ───────────────────────────────────────────────────────

pub(super) struct PorkbunProvider {
    client: Client,
    api_key: String,
    api_secret: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl PorkbunProvider {
    fn auth_body(&self) -> Value {
        json!({
            "apikey": self.api_key,
            "secretapikey": self.api_secret,
        })
    }

    async fn call(&self, action: &str, path: &str, mut body: Value) -> anyhow::Result<Value> {
        if let (Some(object), Some(auth)) = (body.as_object_mut(), self.auth_body().as_object()) {
            for (key, value) in auth {
                object.insert(key.clone(), value.clone());
            }
        }
        let (status, value) = send_json(
            "porkbun",
            action,
            self.client
                .post(format!("{}{path}", self.base.trim_end_matches('/')))
                .json(&body),
        )
        .await?;
        let api_status = value.get("status").and_then(Value::as_str).unwrap_or("");
        if !status.is_success() || api_status != "SUCCESS" {
            let message = value
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            bail!(
                "porkbun {action} failed with HTTP {status}: {}",
                truncate(message, 300)
            );
        }
        Ok(value)
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let mut last_error = None;
        for zone in zone_candidates(&record.fqdn, self.zone_name.as_deref()) {
            let Ok(relative) = relative_name_empty_apex(&record.fqdn, &zone) else {
                continue;
            };
            match self
                .call(
                    "retrieve domain",
                    &format!("/dns/retrieve/{}", encode_segment(&zone)),
                    json!({}),
                )
                .await
            {
                Ok(_) => {
                    let value = self
                        .call(
                            "create TXT record",
                            &format!("/dns/create/{}", encode_segment(&zone)),
                            json!({
                                "name": relative,
                                "type": "TXT",
                                "content": record.value,
                                "ttl": clamp_ttl(self.ttl, 60, 604_800).to_string(),
                            }),
                        )
                        .await?;
                    let record_id = value
                        .get("id")
                        .and_then(json_id)
                        .context("porkbun create response did not include a record id")?;
                    return Ok(TxtHandle::new(zone, Some(record_id), record));
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            anyhow::anyhow!("unable to resolve porkbun zone for {}", record.fqdn)
        }))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let record_id = handle
            .record_id
            .as_deref()
            .context("porkbun handle is missing the record id")?;
        self.call(
            "delete TXT record",
            &format!(
                "/dns/delete/{}/{}",
                encode_segment(&handle.zone),
                encode_segment(record_id),
            ),
            json!({}),
        )
        .await?;
        Ok(())
    }
}

// ─── Netlify ───────────────────────────────────────────────────────

pub(super) struct NetlifyProvider {
    client: Client,
    access_token: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl NetlifyProvider {
    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let mut zones: Vec<(String, String)> = Vec::new();
        let mut page = 1u64;
        let mut _pages = 0u32;
        loop {
            _pages += 1;
            anyhow::ensure!(_pages <= 100, "dns provider pagination exceeded 100 pages");
            let (status, value) = send_json(
                "netlify",
                "list DNS zones",
                self.client
                    .get(format!(
                        "{}/dns_zones?page={page}&per_page=100",
                        self.base.trim_end_matches('/')
                    ))
                    .bearer_auth(&self.access_token),
            )
            .await?;
            ensure_success("netlify", "list DNS zones", status, &value)?;
            let items = value.as_array().cloned().unwrap_or_default();
            let count = items.len();
            for item in &items {
                if let (Some(id), Some(name)) = (
                    item.get("id").and_then(json_id),
                    item.get("name").and_then(Value::as_str),
                ) {
                    zones.push((id, name.to_string()));
                }
            }
            if count < 100 {
                break;
            }
            page += 1;
        }
        let zone_name = pick_zone_hinted(
            &record.fqdn,
            self.zone_name.as_deref(),
            zones.iter().map(|(_, name)| name.as_str()),
        )
        .with_context(|| format!("unable to resolve netlify zone for {}", record.fqdn))?;
        let zone_id = zones
            .iter()
            .find(|(_, name)| name.eq_ignore_ascii_case(&zone_name))
            .map(|(id, _)| id.clone())
            .context("netlify zone disappeared during lookup")?;
        let (status, value) = send_json(
            "netlify",
            "create TXT record",
            self.client
                .post(format!(
                    "{}/dns_zones/{}/dns_records",
                    self.base.trim_end_matches('/'),
                    encode_segment(&zone_id),
                ))
                .bearer_auth(&self.access_token)
                .json(&json!({
                    "type": "TXT",
                    "hostname": record.fqdn.trim_end_matches('.'),
                    "value": record.value,
                    "ttl": clamp_ttl(self.ttl, 60, 604_800),
                })),
        )
        .await?;
        ensure_success("netlify", "create TXT record", status, &value)?;
        let record_id = value
            .get("id")
            .and_then(json_id)
            .context("netlify create response did not include a record id")?;
        Ok(TxtHandle::new(zone_id, Some(record_id), record))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let record_id = handle
            .record_id
            .as_deref()
            .context("netlify handle is missing the record id")?;
        let (status, value) = send_json(
            "netlify",
            "delete TXT record",
            self.client
                .delete(format!(
                    "{}/dns_zones/{}/dns_records/{}",
                    self.base.trim_end_matches('/'),
                    encode_segment(&handle.zone),
                    encode_segment(record_id),
                ))
                .bearer_auth(&self.access_token),
        )
        .await?;
        if status != StatusCode::NOT_FOUND {
            ensure_success("netlify", "delete TXT record", status, &value)?;
        }
        Ok(())
    }
}

// ─── Bunny ─────────────────────────────────────────────────────────

pub(super) struct BunnyProvider {
    client: Client,
    access_key: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl BunnyProvider {
    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let mut zones: Vec<(String, String)> = Vec::new();
        let mut page = 1u64;
        let mut _pages = 0u32;
        loop {
            _pages += 1;
            anyhow::ensure!(_pages <= 100, "dns provider pagination exceeded 100 pages");
            let (status, value) = send_json(
                "bunny",
                "list DNS zones",
                self.client
                    .get(format!(
                        "{}/dnszone?page={page}&perPage=1000",
                        self.base.trim_end_matches('/')
                    ))
                    .header("AccessKey", &self.access_key),
            )
            .await?;
            ensure_success("bunny", "list DNS zones", status, &value)?;
            let items = value
                .get("Items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let count = items.len() as u64;
            for item in &items {
                if let (Some(id), Some(domain)) = (
                    item.get("Id").and_then(json_id),
                    item.get("Domain").and_then(Value::as_str),
                ) {
                    zones.push((id, domain.to_string()));
                }
            }
            let total = value
                .get("TotalItems")
                .and_then(Value::as_u64)
                .unwrap_or(count);
            if count == 0 || zones.len() as u64 >= total {
                break;
            }
            page += 1;
        }
        let zone_name = pick_zone_hinted(
            &record.fqdn,
            self.zone_name.as_deref(),
            zones.iter().map(|(_, name)| name.as_str()),
        )
        .with_context(|| format!("unable to resolve bunny zone for {}", record.fqdn))?;
        let zone_id = zones
            .iter()
            .find(|(_, name)| name.eq_ignore_ascii_case(&zone_name))
            .map(|(id, _)| id.clone())
            .context("bunny zone disappeared during lookup")?;
        let relative = relative_name_empty_apex(&record.fqdn, &zone_name)?;
        // Adopt a pre-existing identical record instead of
        // claiming it by listing after a duplicate create.
        if let Ok((status, zone_value)) = send_json(
            "bunny",
            "list zone records",
            self.client
                .get(format!(
                    "{}/dnszone/{}",
                    self.base.trim_end_matches('/'),
                    encode_segment(&zone_id),
                ))
                .header("AccessKey", &self.access_key),
        )
        .await
            && status.is_success()
            && let Some(existing_id) = zone_value
                .get("Records")
                .and_then(Value::as_array)
                .and_then(|records| {
                    records.iter().find(|item| {
                        item.get("Type").and_then(Value::as_u64) == Some(3)
                            && item.get("Name").and_then(Value::as_str) == Some(relative.as_str())
                            && item.get("Value").and_then(Value::as_str)
                                == Some(record.value.as_str())
                    })
                })
                .and_then(|item| item.get("Id"))
                .and_then(json_id)
        {
            return Ok(TxtHandle::adopted(zone_id, Some(existing_id), record));
        }
        let (status, value) = send_json(
            "bunny",
            "create TXT record",
            self.client
                .put(format!(
                    "{}/dnszone/{}/records",
                    self.base.trim_end_matches('/'),
                    encode_segment(&zone_id),
                ))
                .header("AccessKey", &self.access_key)
                .json(&json!({
                    // Bunny DnsRecordTypes: TXT = 3.
                    "Type": 3,
                    "Name": relative,
                    "Value": record.value,
                    "Ttl": clamp_ttl(self.ttl, 60, 604_800),
                })),
        )
        .await?;
        ensure_success("bunny", "create TXT record", status, &value)?;
        let record_id = match value.get("Id").and_then(json_id) {
            Some(id) => id,
            None => {
                // Some Bunny responses omit the created record;
                // find it in the zone listing instead of failing
                // after the record was already created.
                let (status, zone_value) = send_json(
                    "bunny",
                    "list zone records",
                    self.client
                        .get(format!(
                            "{}/dnszone/{}",
                            self.base.trim_end_matches('/'),
                            encode_segment(&zone_id),
                        ))
                        .header("AccessKey", &self.access_key),
                )
                .await?;
                ensure_success("bunny", "list zone records", status, &zone_value)?;
                zone_value
                    .get("Records")
                    .and_then(Value::as_array)
                    .and_then(|records| {
                        records.iter().find(|item| {
                            item.get("Type").and_then(Value::as_u64) == Some(3)
                                && item.get("Name").and_then(Value::as_str)
                                    == Some(relative.as_str())
                                && item.get("Value").and_then(Value::as_str)
                                    == Some(record.value.as_str())
                        })
                    })
                    .and_then(|item| item.get("Id"))
                    .and_then(json_id)
                    .context("bunny create response did not include a record id")?
            }
        };
        Ok(TxtHandle::new(zone_id, Some(record_id), record))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let record_id = handle
            .record_id
            .as_deref()
            .context("bunny handle is missing the record id")?;
        let (status, value) = send_json(
            "bunny",
            "delete TXT record",
            self.client
                .delete(format!(
                    "{}/dnszone/{}/records/{}",
                    self.base.trim_end_matches('/'),
                    encode_segment(&handle.zone),
                    encode_segment(record_id),
                ))
                .header("AccessKey", &self.access_key),
        )
        .await?;
        if status != StatusCode::NOT_FOUND {
            ensure_success("bunny", "delete TXT record", status, &value)?;
        }
        Ok(())
    }
}

// ─── Vultr ─────────────────────────────────────────────────────────

pub(super) struct VultrProvider {
    client: Client,
    api_token: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl VultrProvider {
    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let mut domains = Vec::new();
        let mut cursor: Option<String> = None;
        let mut _pages = 0u32;
        loop {
            _pages += 1;
            anyhow::ensure!(_pages <= 100, "dns provider pagination exceeded 100 pages");
            let mut url = format!("{}/domains?per_page=500", self.base.trim_end_matches('/'));
            if let Some(cursor) = &cursor {
                url.push_str(&format!("&cursor={}", encode_segment(cursor)));
            }
            let (status, value) = send_json(
                "vultr",
                "list domains",
                self.client.get(&url).bearer_auth(&self.api_token),
            )
            .await?;
            ensure_success("vultr", "list domains", status, &value)?;
            if let Some(items) = value.get("domains").and_then(Value::as_array) {
                for item in items {
                    if let Some(domain) = item.get("domain").and_then(Value::as_str) {
                        domains.push(domain.to_string());
                    }
                }
            }
            cursor = value
                .pointer("/meta/links/next")
                .and_then(Value::as_str)
                .filter(|next| !next.is_empty())
                .map(ToString::to_string);
            if cursor.is_none() {
                break;
            }
        }
        let zone = pick_zone_hinted(
            &record.fqdn,
            self.zone_name.as_deref(),
            domains.iter().map(String::as_str),
        )
        .with_context(|| format!("unable to resolve vultr zone for {}", record.fqdn))?;
        let relative = relative_name_empty_apex(&record.fqdn, &zone)?;
        let (status, value) = send_json(
            "vultr",
            "create TXT record",
            self.client
                .post(format!(
                    "{}/domains/{}/records",
                    self.base.trim_end_matches('/'),
                    encode_segment(&zone),
                ))
                .bearer_auth(&self.api_token)
                .json(&json!({
                    "name": relative,
                    "type": "TXT",
                    "data": record.value,
                    "ttl": clamp_ttl(self.ttl, 60, 604_800),
                })),
        )
        .await?;
        ensure_success("vultr", "create TXT record", status, &value)?;
        let record_id = value
            .pointer("/record/id")
            .and_then(json_id)
            .context("vultr create response did not include a record id")?;
        Ok(TxtHandle::new(zone, Some(record_id), record))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let record_id = handle
            .record_id
            .as_deref()
            .context("vultr handle is missing the record id")?;
        let (status, value) = send_json(
            "vultr",
            "delete TXT record",
            self.client
                .delete(format!(
                    "{}/domains/{}/records/{}",
                    self.base.trim_end_matches('/'),
                    encode_segment(&handle.zone),
                    encode_segment(record_id),
                ))
                .bearer_auth(&self.api_token),
        )
        .await?;
        if status != StatusCode::NOT_FOUND {
            ensure_success("vultr", "delete TXT record", status, &value)?;
        }
        Ok(())
    }
}

// ─── deSEC ─────────────────────────────────────────────────────────

pub(super) struct DesecProvider {
    client: Client,
    api_token: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl DesecProvider {
    fn rrset_url(&self, zone: &str, relative: &str) -> String {
        format!(
            "{}/domains/{}/rrsets/{}/TXT/",
            self.base.trim_end_matches('/'),
            encode_segment(zone),
            encode_segment(relative),
        )
    }

    async fn existing(
        &self,
        zone: &str,
        relative: &str,
    ) -> anyhow::Result<(Vec<String>, Option<u64>)> {
        let (status, value) = send_json(
            "desec",
            "get TXT rrset",
            self.client
                .get(self.rrset_url(zone, relative))
                .header("Authorization", format!("Token {}", self.api_token)),
        )
        .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok((Vec::new(), None));
        }
        ensure_success("desec", "get TXT rrset", status, &value)?;
        let values = parse_txt_values_strict("desec", &value, "records")?;
        let ttl = value.get("ttl").and_then(Value::as_u64);
        Ok((values, ttl))
    }

    async fn replace(
        &self,
        zone: &str,
        relative: &str,
        values: &[String],
        ttl: Option<u64>,
    ) -> anyhow::Result<()> {
        let quoted: Vec<String> = values.iter().map(|value| quote_txt(value)).collect();
        let (status, value) = send_json(
            "desec",
            "replace TXT rrset",
            self.client
                .put(self.rrset_url(zone, relative))
                .header("Authorization", format!("Token {}", self.api_token))
                .json(&json!({
                    "ttl": clamp_ttl(ttl.unwrap_or(self.ttl), 60, 604_800),
                    "records": quoted,
                })),
        )
        .await?;
        ensure_success("desec", "replace TXT rrset", status, &value)
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        for zone in zone_candidates(&record.fqdn, self.zone_name.as_deref()) {
            // deSEC spells the apex "@" in URL paths.
            let Ok(relative) = relative_name(&record.fqdn, &zone) else {
                continue;
            };
            let (status, value) = send_json(
                "desec",
                "get domain",
                self.client
                    .get(format!(
                        "{}/domains/{}/",
                        self.base.trim_end_matches('/'),
                        encode_segment(&zone),
                    ))
                    .header("Authorization", format!("Token {}", self.api_token)),
            )
            .await?;
            if status == StatusCode::NOT_FOUND {
                continue;
            }
            ensure_success("desec", "get domain", status, &value)?;
            let (existing, existing_ttl) = self.existing(&zone, &relative).await?;
            if existing.iter().any(|value| value == &record.value) {
                return Ok(TxtHandle::adopted(zone, None, record));
            }
            let values = merge_txt_values(&existing, &record.value);
            self.replace(&zone, &relative, &values, existing_ttl)
                .await?;
            return Ok(TxtHandle::new(zone, None, record));
        }
        bail!("unable to resolve desec zone for {}", record.fqdn)
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let relative = relative_name(&handle.fqdn, &handle.zone)?;
        let (existing, existing_ttl) = self.existing(&handle.zone, &relative).await?;
        let remaining = remove_txt_value(&existing, &handle.value);
        if remaining.is_empty() {
            let (status, value) = send_json(
                "desec",
                "delete TXT rrset",
                self.client
                    .delete(self.rrset_url(&handle.zone, &relative))
                    .header("Authorization", format!("Token {}", self.api_token)),
            )
            .await?;
            if status != StatusCode::NOT_FOUND {
                ensure_success("desec", "delete TXT rrset", status, &value)?;
            }
            Ok(())
        } else {
            self.replace(&handle.zone, &relative, &remaining, existing_ttl)
                .await
        }
    }
}

// ─── Azure DNS (OAuth2 client credentials + ARM) ───────────────────

pub(super) struct AzureProvider {
    client: Client,
    subscription_id: String,
    resource_group: String,
    tenant_id: String,
    client_id: String,
    client_secret: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
    login_base: String,
    /// Cached OAuth token with its expiry (unix seconds), so
    /// create+delete share one token request.
    token_cache: Mutex<Option<(String, u64)>>,
}

impl AzureProvider {
    async fn access_token(&self) -> anyhow::Result<String> {
        if let Some((token, expires_at)) = self
            .token_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            && expires_at > unix_now() + 60
        {
            return Ok(token);
        }
        let (status, value) = send_json(
            "azure",
            "request access token",
            self.client
                .post(format!(
                    "{}/{}/oauth2/v2.0/token",
                    self.login_base.trim_end_matches('/'),
                    encode_segment(&self.tenant_id),
                ))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(form_body(&[
                    ("grant_type", "client_credentials"),
                    ("client_id", self.client_id.as_str()),
                    ("client_secret", self.client_secret.as_str()),
                    ("scope", "https://management.azure.com/.default"),
                ])),
        )
        .await?;
        ensure_success("azure", "request access token", status, &value)?;
        let token = value
            .get("access_token")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .context("azure token response did not include access_token")?;
        let expires_in = value
            .get("expires_in")
            .and_then(|value| {
                value
                    .as_u64()
                    .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
            })
            .unwrap_or(3600);
        *self
            .token_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some((token.clone(), unix_now() + expires_in));
        Ok(token)
    }

    fn zone_url(&self, zone: &str) -> String {
        format!(
            "{}/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Network/dnsZones/{}",
            self.base.trim_end_matches('/'),
            encode_segment(&self.subscription_id),
            encode_segment(&self.resource_group),
            encode_segment(zone),
        )
    }

    /// Existing values, TTL, and the full properties object
    /// (replace must preserve tags/metadata it does not own).
    async fn existing(
        &self,
        token: &str,
        zone: &str,
        relative: &str,
    ) -> anyhow::Result<(Vec<String>, Option<u64>, Option<Value>)> {
        let (status, value) = send_json(
            "azure",
            "get TXT record set",
            self.client
                .get(format!(
                    "{}/TXT/{}?api-version=2018-05-01",
                    self.zone_url(zone),
                    encode_segment(relative),
                ))
                .bearer_auth(token),
        )
        .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok((Vec::new(), None, None));
        }
        ensure_success("azure", "get TXT record set", status, &value)?;
        // Strict: whole-set PUT rewrites from this parse, so a
        // malformed record dropped here would be deleted.
        let properties = value
            .get("properties")
            .filter(|properties| properties.is_object())
            .cloned()
            .context(
                "azure TXT response is missing the properties object; refusing whole-set replace",
            )?;
        let records = properties
            .get("TXTRecords")
            .and_then(Value::as_array)
            .context("azure TXT response is missing TXTRecords; refusing whole-set replace")?;
        let mut values = Vec::with_capacity(records.len());
        for record in records {
            let parts = record.get("value").and_then(Value::as_array).context(
                "azure TXT record is missing its value array; refusing whole-set replace",
            )?;
            let mut joined = String::new();
            for part in parts {
                joined.push_str(part.as_str().context(
                    "azure TXT record value contains a non-string chunk; refusing whole-set replace",
                )?);
            }
            ensure!(
                !joined.is_empty(),
                "azure TXT record value is empty; refusing whole-set replace"
            );
            values.push(joined);
        }
        let ttl = properties.get("TTL").and_then(Value::as_u64);
        Ok((values, ttl, Some(properties)))
    }

    async fn replace(
        &self,
        token: &str,
        zone: &str,
        relative: &str,
        values: &[String],
        ttl: Option<u64>,
        existing_properties: Option<Value>,
    ) -> anyhow::Result<()> {
        // Azure TXT records are arrays of <=255-byte strings.
        let records: Vec<Value> = values
            .iter()
            .map(|value| json!({ "value": txt_fragments(value) }))
            .collect();
        // Start from the existing properties so tags/metadata
        // survive the whole-set PUT; only TTL/TXTRecords change.
        let mut properties = existing_properties
            .and_then(|properties| properties.as_object().cloned())
            .unwrap_or_default();
        properties.insert(
            "TTL".to_string(),
            json!(clamp_ttl(ttl.unwrap_or(self.ttl), 60, 604_800)),
        );
        properties.insert("TXTRecords".to_string(), json!(records));
        let (status, value) = send_json(
            "azure",
            "replace TXT record set",
            self.client
                .put(format!(
                    "{}/TXT/{}?api-version=2018-05-01",
                    self.zone_url(zone),
                    encode_segment(relative),
                ))
                .bearer_auth(token)
                .json(&json!({ "properties": properties })),
        )
        .await?;
        ensure_success("azure", "replace TXT record set", status, &value)
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let token = self.access_token().await?;
        for zone in zone_candidates(&record.fqdn, self.zone_name.as_deref()) {
            let Ok(relative) = relative_name(&record.fqdn, &zone) else {
                continue;
            };
            let (status, value) = send_json(
                "azure",
                "get DNS zone",
                self.client
                    .get(format!("{}?api-version=2018-05-01", self.zone_url(&zone)))
                    .bearer_auth(&token),
            )
            .await?;
            if status == StatusCode::NOT_FOUND {
                continue;
            }
            ensure_success("azure", "get DNS zone", status, &value)?;
            let (existing, existing_ttl, properties) =
                self.existing(&token, &zone, &relative).await?;
            if existing.iter().any(|value| value == &record.value) {
                return Ok(TxtHandle::adopted(zone, None, record));
            }
            let values = merge_txt_values(&existing, &record.value);
            self.replace(&token, &zone, &relative, &values, existing_ttl, properties)
                .await?;
            return Ok(TxtHandle::new(zone, None, record));
        }
        bail!("unable to resolve azure zone for {}", record.fqdn)
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let token = self.access_token().await?;
        let relative = relative_name(&handle.fqdn, &handle.zone)?;
        let (existing, existing_ttl, properties) =
            self.existing(&token, &handle.zone, &relative).await?;
        let remaining = remove_txt_value(&existing, &handle.value);
        if remaining.is_empty() {
            let (status, value) = send_json(
                "azure",
                "delete TXT record set",
                self.client
                    .delete(format!(
                        "{}/TXT/{}?api-version=2018-05-01",
                        self.zone_url(&handle.zone),
                        encode_segment(&relative),
                    ))
                    .bearer_auth(&token),
            )
            .await?;
            if status != StatusCode::NOT_FOUND {
                ensure_success("azure", "delete TXT record set", status, &value)?;
            }
            Ok(())
        } else {
            self.replace(
                &token,
                &handle.zone,
                &relative,
                &remaining,
                existing_ttl,
                properties,
            )
            .await
        }
    }
}

// ─── Google Cloud DNS (service-account JWT) ────────────────────────

pub(super) struct GoogleCloudDnsProvider {
    client: Client,
    project: String,
    service_account_json: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
    token_url: String,
}

impl GoogleCloudDnsProvider {
    async fn access_token(&self) -> anyhow::Result<String> {
        // The service account's own token_uri (when present) is
        // both the endpoint and the JWT audience.
        let token_url =
            google_token_uri(&self.service_account_json).unwrap_or_else(|| self.token_url.clone());
        let jwt = google_service_account_jwt(&self.service_account_json, unix_now(), &token_url)?;
        let (status, value) = send_json(
            "googleclouddns",
            "request access token",
            self.client
                .post(&token_url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(form_body(&[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                    ("assertion", jwt.as_str()),
                ])),
        )
        .await?;
        ensure_success("googleclouddns", "request access token", status, &value)?;
        value
            .get("access_token")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .context("googleclouddns token response did not include access_token")
    }

    async fn resolve_zone(&self, token: &str, fqdn: &str) -> anyhow::Result<(String, String)> {
        let mut saw_private_only = false;
        for zone in zone_candidates(fqdn, self.zone_name.as_deref()) {
            if !zone_contains(&zone, fqdn) {
                continue;
            }
            let (status, value) = send_json(
                "googleclouddns",
                "list managed zones",
                self.client
                    .get(format!(
                        "{}/projects/{}/managedZones",
                        self.base.trim_end_matches('/'),
                        encode_segment(&self.project),
                    ))
                    .query(&[("dnsName", format!("{zone}."))])
                    .bearer_auth(token),
            )
            .await?;
            ensure_success("googleclouddns", "list managed zones", status, &value)?;
            if let Some(zones) = value.get("managedZones").and_then(Value::as_array) {
                // A private zone with the same dnsName must not
                // shadow the public one ACME validators query,
                // and a private-only match is never used silently.
                let managed = zones.iter().find(|zone| {
                    zone.get("visibility")
                        .and_then(Value::as_str)
                        .is_none_or(|visibility| visibility == "public")
                });
                if managed.is_none() && !zones.is_empty() {
                    saw_private_only = true;
                }
                if let Some(name) = managed
                    .and_then(|zone| zone.get("name"))
                    .and_then(Value::as_str)
                {
                    return Ok((name.to_string(), zone));
                }
            }
        }
        if saw_private_only {
            bail!(
                "only a private googleclouddns managed zone matches {fqdn}; ACME DNS-01 needs a public zone"
            );
        }
        bail!("unable to resolve googleclouddns zone for {fqdn}")
    }

    fn rrset_url(&self, managed_zone: &str, fqdn: &str) -> String {
        format!(
            "{}/projects/{}/managedZones/{}/rrsets/{}/TXT",
            self.base.trim_end_matches('/'),
            encode_segment(&self.project),
            encode_segment(managed_zone),
            encode_segment(&format!("{}.", fqdn.trim_end_matches('.'))),
        )
    }

    async fn existing(
        &self,
        token: &str,
        managed_zone: &str,
        fqdn: &str,
    ) -> anyhow::Result<(Vec<String>, Option<u64>)> {
        let (status, value) = send_json(
            "googleclouddns",
            "get TXT rrset",
            self.client
                .get(self.rrset_url(managed_zone, fqdn))
                .bearer_auth(token),
        )
        .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok((Vec::new(), None));
        }
        ensure_success("googleclouddns", "get TXT rrset", status, &value)?;
        let values = parse_txt_values_strict("googleclouddns", &value, "rrdatas")?;
        let ttl = value.get("ttl").and_then(Value::as_u64);
        Ok((values, ttl))
    }

    async fn replace(
        &self,
        token: &str,
        managed_zone: &str,
        fqdn: &str,
        values: &[String],
        ttl: Option<u64>,
        create: bool,
    ) -> anyhow::Result<()> {
        let quoted: Vec<String> = values.iter().map(|value| quote_txt(value)).collect();
        let body = json!({
            "name": format!("{}.", fqdn.trim_end_matches('.')),
            "type": "TXT",
            "ttl": clamp_ttl(ttl.unwrap_or(self.ttl), 60, 604_800),
            "rrdatas": quoted,
        });
        let request = if create {
            self.client.post(format!(
                "{}/projects/{}/managedZones/{}/rrsets",
                self.base.trim_end_matches('/'),
                encode_segment(&self.project),
                encode_segment(managed_zone),
            ))
        } else {
            self.client.patch(self.rrset_url(managed_zone, fqdn))
        };
        let (status, value) = send_json(
            "googleclouddns",
            "replace TXT rrset",
            request.bearer_auth(token).json(&body),
        )
        .await?;
        ensure_success("googleclouddns", "replace TXT rrset", status, &value)
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let token = self.access_token().await?;
        let (managed_zone, _zone) = self.resolve_zone(&token, &record.fqdn).await?;
        let (existing, existing_ttl) = self.existing(&token, &managed_zone, &record.fqdn).await?;
        if existing.iter().any(|value| value == &record.value) {
            return Ok(TxtHandle::adopted(managed_zone, None, record));
        }
        let values = merge_txt_values(&existing, &record.value);
        self.replace(
            &token,
            &managed_zone,
            &record.fqdn,
            &values,
            existing_ttl,
            existing.is_empty(),
        )
        .await?;
        Ok(TxtHandle::new(managed_zone, None, record))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let token = self.access_token().await?;
        let (existing, existing_ttl) = self.existing(&token, &handle.zone, &handle.fqdn).await?;
        let remaining = remove_txt_value(&existing, &handle.value);
        if remaining.is_empty() {
            let (status, value) = send_json(
                "googleclouddns",
                "delete TXT rrset",
                self.client
                    .delete(self.rrset_url(&handle.zone, &handle.fqdn))
                    .bearer_auth(&token),
            )
            .await?;
            if status != StatusCode::NOT_FOUND {
                ensure_success("googleclouddns", "delete TXT rrset", status, &value)?;
            }
            Ok(())
        } else {
            self.replace(
                &token,
                &handle.zone,
                &handle.fqdn,
                &remaining,
                existing_ttl,
                false,
            )
            .await
        }
    }
}

/// Build a signed RS256 JWT for the Google service-account flow.
/// `service_account_json` is the raw key file content (the caller
/// resolves the xbnode path-or-JSON env value).
fn google_token_uri(service_account_json: &str) -> Option<String> {
    let account: Value = serde_json::from_str(service_account_json).ok()?;
    account
        .get("token_uri")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|uri| uri.starts_with("https://"))
        .map(ToString::to_string)
}

fn google_service_account_jwt(
    service_account_json: &str,
    now: u64,
    audience: &str,
) -> anyhow::Result<String> {
    let account: Value = serde_json::from_str(service_account_json)
        .context("parse googleclouddns service account JSON")?;
    let client_email = account
        .get("client_email")
        .and_then(Value::as_str)
        .context("googleclouddns service account JSON is missing client_email")?;
    let private_key_pem = account
        .get("private_key")
        .and_then(Value::as_str)
        .context("googleclouddns service account JSON is missing private_key")?;
    let key_id = account
        .get("private_key_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|key_id| !key_id.is_empty());
    // Omit kid entirely when the key file has none; an empty
    // kid is rejected by Google's token endpoint.
    let header = match key_id {
        Some(key_id) => json!({ "alg": "RS256", "typ": "JWT", "kid": key_id }),
        None => json!({ "alg": "RS256", "typ": "JWT" }),
    };
    let claims = json!({
        "iss": client_email,
        "scope": "https://www.googleapis.com/auth/ndev.clouddns.readwrite",
        "aud": audience,
        "iat": now,
        "exp": now + 3600,
    });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).context("encode JWT header")?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).context("encode JWT claims")?),
    );
    let signature = rsa_sha256_sign(private_key_pem, signing_input.as_bytes())?;
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

fn rsa_sha256_sign(private_key_pem: &str, data: &[u8]) -> anyhow::Result<Vec<u8>> {
    use boring::hash::MessageDigest;
    use boring::pkey::PKey;
    use boring::sign::Signer;
    let key = PKey::private_key_from_pem(private_key_pem.as_bytes())
        .context("parse googleclouddns service account private key")?;
    ensure!(
        key.id() == boring::pkey::Id::RSA,
        "googleclouddns service account key is not RSA; RS256 signing requires an RSA key"
    );
    let mut signer =
        Signer::new(MessageDigest::sha256(), &key).context("initialize RS256 signer")?;
    signer.update(data).context("feed RS256 signing input")?;
    signer.sign_to_vec().context("sign RS256 JWT")
}

/// Resolve the xbnode `GCE_SERVICE_ACCOUNT_FILE` value: raw JSON or
/// a path to the key file. A path must name a regular file within
/// the service-account size cap, checked before the file is
/// chmod-tightened or read — an oversize or non-regular path is
/// refused untouched, never tightened-then-read whole. A
/// world-readable key file within the cap is tightened like
/// other key material, then read through the capped reader (the
/// cap is re-enforced against growth between stat and read).
fn resolve_service_account_json(value: &str) -> anyhow::Result<String> {
    let value = value.trim();
    if value.starts_with('{') {
        ensure!(
            value.len() <= crate::file_read::MAX_SERVICE_ACCOUNT_BYTES,
            "googleclouddns service account JSON is {} bytes, exceeding the {} byte cap",
            value.len(),
            crate::file_read::MAX_SERVICE_ACCOUNT_BYTES
        );
        return Ok(value.to_string());
    }
    let path = std::path::Path::new(value);
    let metadata = std::fs::metadata(path).with_context(|| {
        format!(
            "googleclouddns service account file {} is not readable",
            path.display()
        )
    })?;
    ensure!(
        metadata.is_file(),
        "googleclouddns service account path {} is not a regular file",
        path.display()
    );
    ensure!(
        metadata.len() <= crate::file_read::MAX_SERVICE_ACCOUNT_BYTES as u64,
        "googleclouddns service account file {} is {} bytes, exceeding the {} byte cap",
        path.display(),
        metadata.len(),
        crate::file_read::MAX_SERVICE_ACCOUNT_BYTES
    );
    super::tighten_key_file_sync(path);
    crate::file_read::read_to_string_capped_sync(path, crate::file_read::MAX_SERVICE_ACCOUNT_BYTES)
        .with_context(|| {
            format!(
                "read googleclouddns service account file {}",
                path.display()
            )
        })
}

// ─── Huawei Cloud DNS (SDK-HMAC-SHA256) ────────────────────────────

pub(super) struct HuaweiProvider {
    client: Client,
    access_key: String,
    secret_key: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
}

impl HuaweiProvider {
    async fn call(
        &self,
        action: &str,
        method: Method,
        path: &str,
        query_params: &[(String, String)],
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, Value)> {
        let host = self
            .base
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string();
        let payload = match &body {
            Some(body) => serde_json::to_vec(body).context("encode huaweicloud request")?,
            None => Vec::new(),
        };
        let timestamp = unix_now();
        let (date, time) = utc_date_time(timestamp);
        let sdk_date = format!("{date}T{time}Z");
        // Huawei canonical URI must end with a slash.
        let canonical_uri = if path.ends_with('/') {
            path.to_string()
        } else {
            format!("{path}/")
        };
        let query = canonical_query(query_params);
        let authorization = huawei_authorization(
            &self.access_key,
            &self.secret_key,
            method.as_str(),
            &host,
            &canonical_uri,
            &query,
            &sdk_date,
            &payload,
        );
        let url = if query.is_empty() {
            format!("{}{path}", self.base.trim_end_matches('/'))
        } else {
            format!("{}{path}?{query}", self.base.trim_end_matches('/'))
        };
        let mut request = self
            .client
            .request(method, url)
            .header("Authorization", authorization)
            .header("X-Sdk-Date", sdk_date)
            .header("Host", host);
        if body.is_some() {
            request = request
                .header("Content-Type", "application/json")
                .body(payload);
        }
        send_json("huaweicloud", action, request).await
    }

    fn ensure_ok(&self, action: &str, status: StatusCode, body: &Value) -> anyhow::Result<()> {
        if status.is_success() {
            return Ok(());
        }
        let code = body
            .get("error_code")
            .and_then(Value::as_str)
            .unwrap_or("Unknown");
        let message = body
            .get("error_msg")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        bail!(
            "huaweicloud {action} failed with HTTP {status} {code}: {}",
            truncate(message, 300)
        )
    }

    async fn resolve_zone_id(&self, fqdn: &str) -> anyhow::Result<String> {
        for zone in zone_candidates(fqdn, self.zone_name.as_deref()) {
            if !zone_contains(&zone, fqdn) {
                continue;
            }
            let (status, value) = self
                .call(
                    "list zones",
                    Method::GET,
                    "/v2/zones",
                    &[
                        ("type".to_string(), "public".to_string()),
                        ("name".to_string(), format!("{zone}.")),
                    ],
                    None,
                )
                .await?;
            self.ensure_ok("list zones", status, &value)?;
            if let Some(found) = value
                .get("zones")
                .and_then(Value::as_array)
                .and_then(|zones| {
                    zones.iter().find(|item| {
                        item.get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|name| {
                                name.trim_end_matches('.').eq_ignore_ascii_case(&zone)
                            })
                    })
                })
                && let Some(id) = found.get("id").and_then(json_id)
            {
                return Ok(id);
            }
        }
        bail!("unable to resolve huaweicloud zone for {fqdn}")
    }

    async fn existing_recordset(
        &self,
        zone_id: &str,
        fqdn: &str,
    ) -> anyhow::Result<Option<(String, Vec<String>, Option<u64>)>> {
        let (status, value) = self
            .call(
                "list record sets",
                Method::GET,
                &format!("/v2/zones/{}/recordsets", encode_segment(zone_id)),
                &[
                    (
                        "name".to_string(),
                        format!("{}.", fqdn.trim_end_matches('.')),
                    ),
                    ("type".to_string(), "TXT".to_string()),
                ],
                None,
            )
            .await?;
        self.ensure_ok("list record sets", status, &value)?;
        let want_name = format!("{}.", fqdn.trim_end_matches('.'));
        // Strict: a malformed recordsets list must not read as
        // "no existing set" (create would duplicate) and a
        // malformed records entry must not be dropped from the
        // whole-set update (which would delete it).
        let sets = value
            .get("recordsets")
            .and_then(Value::as_array)
            .context(
                "huaweicloud recordsets response is missing the recordsets array; refusing whole-set replace",
            )?;
        let Some(recordset) = sets.iter().find(|set| {
            set.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| name.eq_ignore_ascii_case(&want_name))
                && set
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| kind.eq_ignore_ascii_case("TXT"))
        }) else {
            return Ok(None);
        };
        let id = recordset
            .get("id")
            .and_then(json_id)
            .context("huaweicloud TXT record set has no id; refusing whole-set replace")?;
        let records = parse_txt_values_strict("huaweicloud", recordset, "records")?;
        let ttl = match recordset.get("ttl") {
            None | Some(Value::Null) => None,
            Some(ttl) => Some(ttl.as_u64().context(
                "huaweicloud TXT record set TTL is not a number; refusing whole-set replace",
            )?),
        };
        Ok(Some((id, records, ttl)))
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let zone_id = self.resolve_zone_id(&record.fqdn).await?;
        let name = format!("{}.", record.fqdn.trim_end_matches('.'));
        // Huawei v2 TTL range is 300..=2147483647.
        let ttl = clamp_ttl(self.ttl, 300, 2_147_483_647);
        if let Some((recordset_id, existing, existing_ttl)) =
            self.existing_recordset(&zone_id, &record.fqdn).await?
        {
            if existing.iter().any(|value| value == &record.value) {
                return Ok(TxtHandle::adopted(zone_id, Some(recordset_id), record));
            }
            let values = merge_txt_values(&existing, &record.value);
            let quoted: Vec<String> = values.iter().map(|value| quote_txt(value)).collect();
            // Update requires name and type in the body.
            let (status, value) = self
                .call(
                    "update record set",
                    Method::PUT,
                    &format!(
                        "/v2/zones/{}/recordsets/{}",
                        encode_segment(&zone_id),
                        encode_segment(&recordset_id)
                    ),
                    &[],
                    Some(json!({
                        "name": name,
                        "type": "TXT",
                        "records": quoted,
                        "ttl": clamp_ttl(existing_ttl.unwrap_or(ttl), 300, 2_147_483_647),
                    })),
                )
                .await?;
            self.ensure_ok("update record set", status, &value)?;
            return Ok(TxtHandle::new(zone_id, Some(recordset_id), record));
        }
        let (status, value) = self
            .call(
                "create record set",
                Method::POST,
                &format!("/v2/zones/{}/recordsets", encode_segment(&zone_id)),
                &[],
                Some(json!({
                    "name": name,
                    "type": "TXT",
                    "ttl": ttl,
                    "records": [quote_txt(&record.value)],
                })),
            )
            .await?;
        self.ensure_ok("create record set", status, &value)?;
        let recordset_id = value
            .get("id")
            .and_then(json_id)
            .context("huaweicloud create response did not include a record set id")?;
        Ok(TxtHandle::new(zone_id, Some(recordset_id), record))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let recordset_id = handle
            .record_id
            .as_deref()
            .context("huaweicloud handle is missing the record set id")?;
        let Some((_, existing, existing_ttl)) =
            self.existing_recordset(&handle.zone, &handle.fqdn).await?
        else {
            return Ok(());
        };
        let remaining = remove_txt_value(&existing, &handle.value);
        if remaining.is_empty() {
            let (status, value) = self
                .call(
                    "delete record set",
                    Method::DELETE,
                    &format!(
                        "/v2/zones/{}/recordsets/{}",
                        encode_segment(&handle.zone),
                        encode_segment(recordset_id)
                    ),
                    &[],
                    None,
                )
                .await?;
            if status != StatusCode::NOT_FOUND {
                self.ensure_ok("delete record set", status, &value)?;
            }
            Ok(())
        } else {
            let quoted: Vec<String> = remaining.iter().map(|value| quote_txt(value)).collect();
            let (status, value) = self
                .call(
                    "update record set",
                    Method::PUT,
                    &format!(
                        "/v2/zones/{}/recordsets/{}",
                        encode_segment(&handle.zone),
                        encode_segment(recordset_id)
                    ),
                    &[],
                    Some(json!({
                        "name": format!("{}.", handle.fqdn.trim_end_matches('.')),
                        "type": "TXT",
                        "records": quoted,
                        "ttl": clamp_ttl(
                            existing_ttl.unwrap_or(self.ttl),
                            300,
                            2_147_483_647
                        ),
                    })),
                )
                .await?;
            self.ensure_ok("update record set", status, &value)
        }
    }
}

// ─── DuckDNS ───────────────────────────────────────────────────────

pub(super) struct DuckDnsProvider {
    client: Client,
    api_token: String,
    override_domain: Option<String>,
    base: String,
}

/// Process-wide DuckDNS TXT claims, keyed by (base, label):
/// DuckDNS holds one TXT value per domain, and separate
/// provider instances (apex + wildcard orders, two nodes)
/// must not overwrite or clear each other's challenge. A
/// per-instance map could not see the other instance's claim.
static DUCKDNS_CLAIMS: Mutex<BTreeMap<(String, String), String>> = Mutex::new(BTreeMap::new());

impl DuckDnsProvider {
    fn label(&self, fqdn: &str) -> anyhow::Result<String> {
        if let Some(override_domain) = &self.override_domain {
            let label = override_domain
                .trim()
                .trim_end_matches('.')
                .split('.')
                .next()
                .unwrap_or_default()
                .to_string();
            ensure!(
                !label.is_empty(),
                "duckdns DUCKDNS_OVERRIDE_DOMAIN is empty"
            );
            return Ok(label);
        }
        // _acme-challenge.<label>.duckdns.org → <label>. DuckDNS
        // holds a single TXT value on the domain itself.
        let fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        let stripped = fqdn.strip_suffix(".duckdns.org").with_context(|| {
            format!(
                "duckdns can only serve *.duckdns.org names, got {fqdn}; \
                     set DUCKDNS_OVERRIDE_DOMAIN in dns_env for a custom domain"
            )
        })?;
        let label = stripped
            .strip_prefix("_acme-challenge.")
            .unwrap_or(stripped);
        ensure!(
            !label.contains('.'),
            "duckdns cannot serve TXT records below the domain label in {fqdn}"
        );
        Ok(label.to_string())
    }

    async fn update(&self, label: &str, params: &[(&str, &str)]) -> anyhow::Result<()> {
        let mut query: Vec<(&str, &str)> =
            vec![("domains", label), ("token", self.api_token.as_str())];
        query.extend(params.iter().copied());
        let (status, body) = send_text(
            "duckdns",
            "update TXT record",
            self.client
                .get(format!("{}/update", self.base.trim_end_matches('/')))
                .query(&query),
        )
        .await?;
        ensure!(
            status.is_success() && body.trim() == "OK",
            "duckdns update failed with HTTP {status}: {}",
            truncate(body.trim(), 100)
        );
        Ok(())
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let label = self.label(&record.fqdn)?;
        let claim_key = (self.base.clone(), label.clone());
        {
            let mut claims = DUCKDNS_CLAIMS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match claims.get(&claim_key) {
                Some(existing) if existing == &record.value => {
                    return Ok(TxtHandle::adopted(label, None, record));
                }
                Some(_) => bail!(
                    "duckdns holds a single TXT value per domain and {label}.duckdns.org \
                     already carries a different challenge value (apex + wildcard \
                     orders cannot share DuckDNS); use another DNS provider for \
                     one of the names"
                ),
                None => {
                    // Claim before the update so a concurrent
                    // instance cannot race a different value in.
                    claims.insert(claim_key.clone(), record.value.clone());
                }
            }
        }
        let release_claim = |claims_key: &(String, String)| {
            DUCKDNS_CLAIMS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(claims_key);
        };
        // Best-effort pre-existing TXT check against a public
        // resolver (production endpoint only, so mocks stay
        // offline): never silently overwrite someone else's TXT.
        if self.base.contains("duckdns.org") {
            match super::dns::lookup_txt_records(&format!("{label}.duckdns.org"), "1.1.1.1").await {
                Ok(existing)
                    if existing
                        .iter()
                        .any(|value| unquote_txt(value) != record.value) =>
                {
                    release_claim(&claim_key);
                    bail!(
                        "duckdns domain {label}.duckdns.org already has a TXT value \
                         this issuance did not create; refusing to overwrite it"
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "duckdns pre-existing TXT check failed; proceeding"
                    );
                }
            }
        }
        if let Err(error) = self.update(&label, &[("txt", record.value.as_str())]).await {
            release_claim(&claim_key);
            return Err(error);
        }
        Ok(TxtHandle::new(label, None, record))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let claim_key = (self.base.clone(), handle.zone.clone());
        {
            let mut claims = DUCKDNS_CLAIMS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match claims.get(&claim_key) {
                Some(value) if value == &handle.value => {
                    claims.remove(&claim_key);
                }
                _ => {
                    // Not our claim (adopted, another instance's,
                    // or already cleared): clearing would delete
                    // someone else's TXT.
                    tracing::warn!(
                        label = %handle.zone,
                        "duckdns TXT slot is not claimed by this handle; not clearing it"
                    );
                    return Ok(());
                }
            }
        }
        if let Err(error) = self
            .update(&handle.zone, &[("txt", ""), ("clear", "true")])
            .await
        {
            // Clear failed: the value is still there, restore
            // the claim so a retry/other instance stays honest.
            DUCKDNS_CLAIMS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(claim_key, handle.value.clone());
            return Err(error);
        }
        Ok(())
    }
}

// ─── OVH ───────────────────────────────────────────────────────────

fn ovh_endpoint_base(endpoint: &str) -> anyhow::Result<String> {
    let endpoint = endpoint.trim();
    let base = match endpoint {
        "" | "ovh-eu" => "https://eu.api.ovh.com/1.0",
        "ovh-ca" => "https://ca.api.ovh.com/1.0",
        "ovh-us" => "https://api.us.ovhcloud.com/1.0",
        "kimsufi-eu" => "https://eu.api.kimsufi.com/1.0",
        "kimsufi-ca" => "https://ca.api.kimsufi.com/1.0",
        "soyoustart-eu" => "https://eu.api.soyoustart.com/1.0",
        "soyoustart-ca" => "https://ca.api.soyoustart.com/1.0",
        "runabove-ca" => "https://api.runabove.com/1.0",
        other if other.starts_with("https://") => {
            return Ok(other.trim_end_matches('/').to_string());
        }
        other => bail!(
            "unsupported OVH_ENDPOINT {other:?} (expected ovh-eu, ovh-ca, ovh-us, \
             kimsufi-eu, kimsufi-ca, soyoustart-eu, soyoustart-ca, runabove-ca or an https:// URL)"
        ),
    };
    Ok(base.to_string())
}

pub(super) struct OvhProvider {
    client: Client,
    application_key: String,
    application_secret: String,
    consumer_key: String,
    zone_name: Option<String>,
    ttl: u64,
    base: String,
    /// Server clock offset (server - local), fetched once.
    time_offset: Mutex<Option<i64>>,
}

impl OvhProvider {
    async fn server_timestamp(&self) -> u64 {
        // Poison-recover: the cached value is a plain Option<i64>
        // with no invariant a panicking holder could break, so a
        // poisoned lock must not cascade into every later OVH
        // call failing.
        let cached = *self
            .time_offset
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let offset = match cached {
            Some(offset) => offset,
            None => {
                let offset = match send_text(
                    "ovh",
                    "fetch server time",
                    self.client
                        .get(format!("{}/auth/time", self.base.trim_end_matches('/'))),
                )
                .await
                {
                    Ok((status, body)) if status.is_success() => body
                        .trim()
                        .parse::<i64>()
                        .map(|server| server - unix_now() as i64)
                        .unwrap_or(0),
                    _ => 0,
                };
                *self
                    .time_offset
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = Some(offset);
                offset
            }
        };
        (unix_now() as i64 + offset).max(0) as u64
    }

    async fn call(
        &self,
        action: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, Value)> {
        let url = format!("{}{path}", self.base.trim_end_matches('/'));
        let body_text = match &body {
            Some(body) => serde_json::to_string(body).context("encode ovh request")?,
            None => String::new(),
        };
        let timestamp = self.server_timestamp().await;
        let signature = ovh_signature(
            &self.application_secret,
            &self.consumer_key,
            method.as_str(),
            &url,
            &body_text,
            timestamp,
        );
        let mut request = self
            .client
            .request(method, &url)
            .header("X-Ovh-Application", &self.application_key)
            .header("X-Ovh-Consumer", &self.consumer_key)
            .header("X-Ovh-Timestamp", timestamp.to_string())
            .header("X-Ovh-Signature", signature);
        if body.is_some() {
            request = request
                .header("Content-Type", "application/json")
                .body(body_text);
        }
        send_json("ovh", action, request).await
    }

    async fn refresh(&self, zone: &str) -> anyhow::Result<()> {
        let (status, value) = self
            .call(
                "refresh zone",
                Method::POST,
                &format!("/domain/zone/{}/refresh", encode_segment(zone)),
                None,
            )
            .await?;
        ensure_success("ovh", "refresh zone", status, &value)
    }

    async fn create(&self, record: &DnsChallengeRecord) -> anyhow::Result<TxtHandle> {
        let (status, value) = self
            .call("list zones", Method::GET, "/domain/zone", None)
            .await?;
        ensure_success("ovh", "list zones", status, &value)?;
        let zones: Vec<String> = value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let zone = pick_zone_hinted(
            &record.fqdn,
            self.zone_name.as_deref(),
            zones.iter().map(String::as_str),
        )
        .or_else(|| {
            self.zone_name
                .as_deref()
                .map(normalize_zone_name)
                .filter(|zone| zone_contains(zone, &record.fqdn))
        })
        .with_context(|| format!("unable to resolve ovh zone for {}", record.fqdn))?;
        let relative = relative_name_empty_apex(&record.fqdn, &zone)?;
        let (status, value) = self
            .call(
                "create TXT record",
                Method::POST,
                &format!("/domain/zone/{}/record", encode_segment(&zone)),
                Some(json!({
                    "fieldType": "TXT",
                    "subDomain": relative,
                    "target": record.value,
                    "ttl": clamp_ttl(self.ttl, 60, 604_800),
                })),
            )
            .await?;
        ensure_success("ovh", "create TXT record", status, &value)?;
        let record_id = value
            .get("id")
            .and_then(json_id)
            .context("ovh create response did not include a record id")?;
        // The record exists now: a refresh failure must not lose
        // the handle and leak it.
        if let Err(error) = self.refresh(&zone).await {
            tracing::warn!(%error, zone = %zone, "ovh zone refresh after TXT create failed");
        }
        Ok(TxtHandle::new(zone, Some(record_id), record))
    }

    async fn delete(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        let record_id = handle
            .record_id
            .as_deref()
            .context("ovh handle is missing the record id")?;
        let (status, value) = self
            .call(
                "delete TXT record",
                Method::DELETE,
                &format!(
                    "/domain/zone/{}/record/{}",
                    encode_segment(&handle.zone),
                    encode_segment(record_id),
                ),
                None,
            )
            .await?;
        if status != StatusCode::NOT_FOUND {
            ensure_success("ovh", "delete TXT record", status, &value)?;
        }
        if let Err(error) = self.refresh(&handle.zone).await {
            tracing::warn!(
                %error,
                zone = %handle.zone,
                "ovh zone refresh after TXT delete failed"
            );
        }
        Ok(())
    }
}

// ─── registry dispatch ─────────────────────────────────────────────

pub(super) enum RegistryProvider {
    Tencent(Box<TencentProvider>),
    Route53(Box<Route53Provider>),
    Godaddy(Box<GodaddyProvider>),
    Namecheap(Box<NamecheapProvider>),
    Namesilo(Box<NamesiloProvider>),
    DigitalOcean(Box<DigitalOceanProvider>),
    Linode(Box<LinodeProvider>),
    Hetzner(Box<HetznerProvider>),
    Gandi(Box<GandiProvider>),
    Porkbun(Box<PorkbunProvider>),
    Netlify(Box<NetlifyProvider>),
    Azure(Box<AzureProvider>),
    GoogleCloudDns(Box<GoogleCloudDnsProvider>),
    Huawei(Box<HuaweiProvider>),
    Bunny(Box<BunnyProvider>),
    DuckDns(Box<DuckDnsProvider>),
    Ovh(Box<OvhProvider>),
    Vultr(Box<VultrProvider>),
    Desec(Box<DesecProvider>),
}

impl RegistryProvider {
    /// Build from the panel `dns_env` map, mirroring xbnode's
    /// per-provider Builder (same required variables, same lookup
    /// order). Ambient credential chains (AWS profile/IAM, Azure
    /// managed identity, Google ADC) are deliberately not honored:
    /// the panel must supply explicit credentials.
    pub(super) fn build(
        client: Client,
        canonical: &str,
        env: &ProviderEnv,
        zone_name: Option<String>,
        ttl: Option<u64>,
    ) -> anyhow::Result<Self> {
        let ttl = ttl.unwrap_or(60).max(1);
        let provider = match canonical {
            "tencentcloud" => Self::Tencent(Box::new(TencentProvider {
                client,
                secret_id: env
                    .require(canonical, &["TENCENTCLOUD_SECRET_ID", "TENCENT_SECRET_ID"])?,
                secret_key: env.require(
                    canonical,
                    &["TENCENTCLOUD_SECRET_KEY", "TENCENT_SECRET_KEY"],
                )?,
                region: env.first_of(&["TENCENTCLOUD_REGION"]),
                zone_name,
                ttl,
                base: "https://dnspod.tencentcloudapi.com".to_string(),
            })),
            "route53" => {
                let access_key = env.first_of(&["AWS_ACCESS_KEY_ID"]);
                let secret_key = env.first_of(&["AWS_SECRET_ACCESS_KEY"]);
                let (access_key, secret_key) = match (access_key, secret_key) {
                    (Some(access), Some(secret)) => (access, secret),
                    _ => bail!(
                        "dns provider \"route53\" requires AWS_ACCESS_KEY_ID and \
                         AWS_SECRET_ACCESS_KEY in dns_env (ambient AWS credential \
                         chains are not used)"
                    ),
                };
                Self::Route53(Box::new(Route53Provider {
                    client,
                    access_key,
                    secret_key,
                    session_token: env.first_of(&["AWS_SESSION_TOKEN"]),
                    hosted_zone_id: env.first_of(&["AWS_HOSTED_ZONE_ID"]),
                    zone_name,
                    ttl,
                    base: "https://route53.amazonaws.com".to_string(),
                }))
            }
            "godaddy" => {
                let api_token = match env.first_of(&["GODADDY_API_TOKEN"]) {
                    Some(token) => token,
                    None => {
                        let key = env.first_of(&["GODADDY_API_KEY"]);
                        let secret = env.first_of(&["GODADDY_API_SECRET"]);
                        match (key, secret) {
                            (Some(key), Some(secret)) => format!("{key}:{secret}"),
                            _ => bail!(
                                "dns provider \"godaddy\" requires one of \
                                 GODADDY_API_TOKEN, GODADDY_API_KEY+GODADDY_API_SECRET in dns_env"
                            ),
                        }
                    }
                };
                Self::Godaddy(Box::new(GodaddyProvider {
                    client,
                    api_token,
                    zone_name,
                    ttl,
                    base: "https://api.godaddy.com".to_string(),
                }))
            }
            "namecheap" => {
                let endpoint = env
                    .first_of(&["NAMECHEAP_API_ENDPOINT"])
                    .unwrap_or_else(|| "https://api.namecheap.com/xml.response".to_string());
                ensure!(
                    endpoint.starts_with("https://"),
                    "NAMECHEAP_API_ENDPOINT must be an https:// URL"
                );
                Self::Namecheap(Box::new(NamecheapProvider {
                    client,
                    api_key: env.require(canonical, &["NAMECHEAP_API_KEY"])?,
                    api_user: env.require(canonical, &["NAMECHEAP_API_USER", "NAMECHEAP_USER"])?,
                    client_ip: env.first_of(&["NAMECHEAP_CLIENT_IP"]),
                    detected_client_ip: Mutex::new(None),
                    endpoint,
                    zone_name,
                    ttl,
                }))
            }
            "namesilo" => Self::Namesilo(Box::new(NamesiloProvider {
                client,
                api_token: env.require(canonical, &["NAMESILO_API_TOKEN"])?,
                zone_name,
                ttl,
                base: "https://www.namesilo.com/api".to_string(),
            })),
            "digitalocean" => Self::DigitalOcean(Box::new(DigitalOceanProvider {
                client,
                api_token: env.require(
                    canonical,
                    &[
                        "DO_AUTH_TOKEN",
                        "DIGITALOCEAN_TOKEN",
                        "DIGITALOCEAN_API_TOKEN",
                    ],
                )?,
                zone_name,
                ttl,
                base: "https://api.digitalocean.com".to_string(),
            })),
            "linode" => Self::Linode(Box::new(LinodeProvider {
                client,
                api_token: env.require(canonical, &["LINODE_TOKEN", "LINODE_API_TOKEN"])?,
                zone_name,
                ttl,
                base: "https://api.linode.com/v4".to_string(),
            })),
            "hetzner" => Self::Hetzner(Box::new(HetznerProvider {
                client,
                api_token: env.require(
                    canonical,
                    &[
                        "HETZNER_CLOUD_API_TOKEN",
                        "HETZNER_API_TOKEN",
                        "HETZNER_DNS_API_TOKEN",
                    ],
                )?,
                zone_name,
                ttl,
                base: "https://api.hetzner.cloud/v1".to_string(),
            })),
            "gandi" => Self::Gandi(Box::new(GandiProvider {
                client,
                bearer_token: env.require(
                    canonical,
                    &[
                        "GANDI_BEARER_TOKEN",
                        "GANDI_API_TOKEN",
                        "GANDI_PERSONAL_ACCESS_TOKEN",
                    ],
                )?,
                zone_name,
                ttl,
                base: "https://api.gandi.net/v5/livedns".to_string(),
            })),
            "porkbun" => Self::Porkbun(Box::new(PorkbunProvider {
                client,
                api_key: env.require(canonical, &["PORKBUN_API_KEY"])?,
                api_secret: env.require(
                    canonical,
                    &["PORKBUN_API_SECRET_KEY", "PORKBUN_SECRET_API_KEY"],
                )?,
                zone_name,
                ttl,
                base: "https://api.porkbun.com/api/json/v3".to_string(),
            })),
            "netlify" => Self::Netlify(Box::new(NetlifyProvider {
                client,
                access_token: env.require(
                    canonical,
                    &[
                        "NETLIFY_PERSONAL_ACCESS_TOKEN",
                        "NETLIFY_AUTH_TOKEN",
                        "NETLIFY_API_TOKEN",
                    ],
                )?,
                zone_name,
                ttl,
                base: "https://api.netlify.com/api/v1".to_string(),
            })),
            "azure" => {
                let subscription_id = env.require(canonical, &["AZURE_SUBSCRIPTION_ID"])?;
                let resource_group = env.require(
                    canonical,
                    &["AZURE_RESOURCE_GROUP_NAME", "AZURE_RESOURCE_GROUP"],
                )?;
                let tenant_id = env.first_of(&["AZURE_TENANT_ID"]);
                let client_id = env.first_of(&["AZURE_CLIENT_ID"]);
                let client_secret = env.first_of(&["AZURE_CLIENT_SECRET"]);
                let (tenant_id, client_id, client_secret) =
                    match (tenant_id, client_id, client_secret) {
                        (Some(tenant), Some(id), Some(secret)) => (tenant, id, secret),
                        _ => bail!(
                            "dns provider \"azure\" requires AZURE_TENANT_ID, \
                             AZURE_CLIENT_ID and AZURE_CLIENT_SECRET in dns_env \
                             (managed identity / CLI credential chains are not used)"
                        ),
                    };
                Self::Azure(Box::new(AzureProvider {
                    client,
                    subscription_id,
                    resource_group,
                    tenant_id,
                    client_id,
                    client_secret,
                    zone_name,
                    ttl,
                    base: "https://management.azure.com".to_string(),
                    login_base: "https://login.microsoftonline.com".to_string(),
                    token_cache: Mutex::new(None),
                }))
            }
            "googleclouddns" => {
                let project = env.require(
                    canonical,
                    &["GCE_PROJECT", "GOOGLE_PROJECT_ID", "GCP_PROJECT"],
                )?;
                let service_account = env
                    .first_of(&["GCE_SERVICE_ACCOUNT_FILE", "GOOGLE_APPLICATION_CREDENTIALS"])
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "dns provider \"googleclouddns\" requires \
                             GCE_SERVICE_ACCOUNT_FILE in dns_env (application \
                             default credentials are not used)"
                        )
                    })?;
                Self::GoogleCloudDns(Box::new(GoogleCloudDnsProvider {
                    client,
                    project,
                    service_account_json: resolve_service_account_json(&service_account)?,
                    zone_name,
                    ttl,
                    base: "https://dns.googleapis.com/dns/v1".to_string(),
                    token_url: "https://oauth2.googleapis.com/token".to_string(),
                }))
            }
            "huaweicloud" => {
                let region = env
                    .first_of(&["HUAWEICLOUD_REGION_ID", "HUAWEI_REGION"])
                    .unwrap_or_else(|| "cn-south-1".to_string());
                ensure!(
                    !region.is_empty()
                        && region
                            .chars()
                            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-'),
                    "invalid HUAWEICLOUD_REGION_ID {region:?}"
                );
                Self::Huawei(Box::new(HuaweiProvider {
                    client,
                    access_key: env.require(
                        canonical,
                        &["HUAWEICLOUD_ACCESS_KEY_ID", "HUAWEI_ACCESS_KEY_ID"],
                    )?,
                    secret_key: env.require(
                        canonical,
                        &["HUAWEICLOUD_SECRET_ACCESS_KEY", "HUAWEI_SECRET_ACCESS_KEY"],
                    )?,
                    base: format!("https://dns.{region}.myhuaweicloud.com"),
                    zone_name,
                    ttl,
                }))
            }
            "bunny" => Self::Bunny(Box::new(BunnyProvider {
                client,
                access_key: env.require(canonical, &["BUNNY_ACCESS_KEY", "BUNNY_API_KEY"])?,
                zone_name,
                ttl,
                base: "https://api.bunny.net".to_string(),
            })),
            "duckdns" => Self::DuckDns(Box::new(DuckDnsProvider {
                client,
                api_token: env.require(canonical, &["DUCKDNS_TOKEN", "DUCKDNS_API_TOKEN"])?,
                override_domain: env.first_of(&["DUCKDNS_OVERRIDE_DOMAIN"]),
                base: "https://www.duckdns.org".to_string(),
            })),
            "ovh" => Self::Ovh(Box::new(OvhProvider {
                client,
                application_key: env.require(canonical, &["OVH_APPLICATION_KEY"])?,
                application_secret: env.require(canonical, &["OVH_APPLICATION_SECRET"])?,
                consumer_key: env.require(canonical, &["OVH_CONSUMER_KEY"])?,
                zone_name,
                ttl,
                base: ovh_endpoint_base(&env.first_of(&["OVH_ENDPOINT"]).unwrap_or_default())?,
                time_offset: Mutex::new(None),
            })),
            "vultr" => Self::Vultr(Box::new(VultrProvider {
                client,
                api_token: env.require(canonical, &["VULTR_API_TOKEN", "VULTR_API_KEY"])?,
                zone_name,
                ttl,
                base: "https://api.vultr.com/v2".to_string(),
            })),
            "desec" => Self::Desec(Box::new(DesecProvider {
                client,
                api_token: env.require(canonical, &["DESEC_TOKEN", "DESEC_API_TOKEN"])?,
                zone_name,
                ttl,
                base: "https://desec.io/api/v1".to_string(),
            })),
            other => bail!(
                "unsupported dns_provider: {other:?} (supported: {})",
                canonical_names().join(", ")
            ),
        };
        Ok(provider)
    }

    pub(super) async fn create_txt_record(
        &self,
        record: &DnsChallengeRecord,
    ) -> anyhow::Result<TxtHandle> {
        match self {
            Self::Tencent(provider) => provider.create(record).await,
            Self::Route53(provider) => provider.create(record).await,
            Self::Godaddy(provider) => provider.create(record).await,
            Self::Namecheap(provider) => provider.create(record).await,
            Self::Namesilo(provider) => provider.create(record).await,
            Self::DigitalOcean(provider) => provider.create(record).await,
            Self::Linode(provider) => provider.create(record).await,
            Self::Hetzner(provider) => provider.create(record).await,
            Self::Gandi(provider) => provider.create(record).await,
            Self::Porkbun(provider) => provider.create(record).await,
            Self::Netlify(provider) => provider.create(record).await,
            Self::Azure(provider) => provider.create(record).await,
            Self::GoogleCloudDns(provider) => provider.create(record).await,
            Self::Huawei(provider) => provider.create(record).await,
            Self::Bunny(provider) => provider.create(record).await,
            Self::DuckDns(provider) => provider.create(record).await,
            Self::Ovh(provider) => provider.create(record).await,
            Self::Vultr(provider) => provider.create(record).await,
            Self::Desec(provider) => provider.create(record).await,
        }
    }

    pub(super) async fn delete_record(&self, handle: &TxtHandle) -> anyhow::Result<()> {
        if handle.adopted {
            tracing::debug!(
                fqdn = %handle.fqdn,
                "leaving adopted pre-existing TXT record in place"
            );
            return Ok(());
        }
        match self {
            Self::Tencent(provider) => provider.delete(handle).await,
            Self::Route53(provider) => provider.delete(handle).await,
            Self::Godaddy(provider) => provider.delete(handle).await,
            Self::Namecheap(provider) => provider.delete(handle).await,
            Self::Namesilo(provider) => provider.delete(handle).await,
            Self::DigitalOcean(provider) => provider.delete(handle).await,
            Self::Linode(provider) => provider.delete(handle).await,
            Self::Hetzner(provider) => provider.delete(handle).await,
            Self::Gandi(provider) => provider.delete(handle).await,
            Self::Porkbun(provider) => provider.delete(handle).await,
            Self::Netlify(provider) => provider.delete(handle).await,
            Self::Azure(provider) => provider.delete(handle).await,
            Self::GoogleCloudDns(provider) => provider.delete(handle).await,
            Self::Huawei(provider) => provider.delete(handle).await,
            Self::Bunny(provider) => provider.delete(handle).await,
            Self::DuckDns(provider) => provider.delete(handle).await,
            Self::Ovh(provider) => provider.delete(handle).await,
            Self::Vultr(provider) => provider.delete(handle).await,
            Self::Desec(provider) => provider.delete(handle).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn record() -> DnsChallengeRecord {
        DnsChallengeRecord {
            fqdn: "_acme-challenge.example.com".to_string(),
            value: "txt-value-123".to_string(),
        }
    }

    #[test]
    fn registry_matches_xbnode() {
        assert_eq!(PROVIDERS.len(), 21);
        for (name, canonical) in [
            ("cloudflare", "cloudflare"),
            ("CF", "cloudflare"),
            ("aliyun", "alidns"),
            ("tencent", "tencentcloud"),
            ("aws", "route53"),
            ("do", "digitalocean"),
            ("gcp", "googleclouddns"),
            ("gcloud", "googleclouddns"),
            ("huawei", "huaweicloud"),
            ("godaddy", "godaddy"),
            ("namecheap", "namecheap"),
            ("namesilo", "namesilo"),
            ("linode", "linode"),
            ("hetzner", "hetzner"),
            ("gandi", "gandi"),
            ("porkbun", "porkbun"),
            ("netlify", "netlify"),
            ("azure", "azure"),
            ("bunny", "bunny"),
            ("duckdns", "duckdns"),
            ("ovh", "ovh"),
            ("vultr", "vultr"),
            ("desec", "desec"),
        ] {
            assert_eq!(
                lookup_provider(name).map(|spec| spec.canonical),
                Some(canonical),
                "{name}"
            );
        }
        assert!(lookup_provider("route54").is_none());
    }

    #[test]
    fn build_requires_xbnode_env_vars() {
        for canonical in canonical_names() {
            if matches!(canonical, "cloudflare" | "alidns") {
                continue;
            }
            let error = RegistryProvider::build(
                Client::new(),
                canonical,
                &ProviderEnv::default(),
                None,
                None,
            )
            .err()
            .unwrap_or_else(|| panic!("{canonical} must require credentials"));
            assert!(
                error.to_string().contains("dns_env"),
                "{canonical}: {error}"
            );
        }
    }

    #[test]
    fn utc_date_time_vectors() {
        assert_eq!(
            utc_date_time(1_700_000_000),
            ("20231114".to_string(), "221320".to_string())
        );
        assert_eq!(
            utc_date_time(0),
            ("19700101".to_string(), "000000".to_string())
        );
        assert_eq!(
            utc_date_time(951_782_400),
            ("20000229".to_string(), "000000".to_string())
        );
    }

    #[test]
    fn tencent_tc3_signature_vector() {
        let authorization = tencent_tc3_authorization(
            "AKIDEXAMPLE",
            "secretkey",
            "dnspod",
            "dnspod.tencentcloudapi.com",
            1_700_000_000,
            br#"{"Domain":"example.com"}"#,
        );
        assert_eq!(
            authorization,
            "TC3-HMAC-SHA256 Credential=AKIDEXAMPLE/2023-11-14/dnspod/tc3_request, \
             SignedHeaders=content-type;host, \
             Signature=cfcf91f199bf0f48b08c8eadae3268ace7874381bea0a01b048f9f6a58001a0b"
        );
    }

    #[test]
    fn aws_sigv4_signature_vector() {
        let authorization = aws_sigv4_authorization(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "service",
            "GET",
            "/",
            "",
            &[
                ("host".to_string(), "example.amazonaws.com".to_string()),
                ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
            ],
            b"",
            1_440_938_160,
        );
        assert!(
            authorization.ends_with(
                "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
            ),
            "{authorization}"
        );
    }

    #[test]
    fn huawei_signature_vector() {
        let authorization = huawei_authorization(
            "huawei-ak",
            "huawei-secret",
            "POST",
            "dns.cn-south-1.myhuaweicloud.com",
            "/v2/zones/zone1/recordsets/",
            "",
            "20231114T221320Z",
            br#"{"name":"_acme-challenge.example.com."}"#,
        );
        assert_eq!(
            authorization,
            "SDK-HMAC-SHA256 Access=huawei-ak, SignedHeaders=host;x-sdk-date, \
             Signature=0f9c47588986daaf203a9022ad3b7ad0aa63230100315dd061fbf6bff42f5d19"
        );
    }

    #[test]
    fn ovh_signature_vector() {
        assert_eq!(
            ovh_signature(
                "appsecret",
                "consumerkey",
                "POST",
                "https://eu.api.ovh.com/1.0/domain/zone/example.com/record",
                r#"{"fieldType":"TXT"}"#,
                1_700_000_000,
            ),
            "$1$9b1c5250a91978a6242c94d8fc614db4ff4828aa"
        );
        assert_eq!(ovh_endpoint_base("").unwrap(), "https://eu.api.ovh.com/1.0");
        assert_eq!(
            ovh_endpoint_base("ovh-us").unwrap(),
            "https://api.us.ovhcloud.com/1.0"
        );
        assert!(ovh_endpoint_base("http://evil.example").is_err());
    }

    #[test]
    fn zone_picking_longest_suffix() {
        let zones = ["example.com", "foo.example.com.", "other.net"];
        assert_eq!(
            pick_zone("_acme-challenge.foo.example.com", zones.iter().copied()),
            Some("foo.example.com".to_string())
        );
        assert_eq!(
            pick_zone("_acme-challenge.example.com", zones.iter().copied()),
            Some("example.com".to_string())
        );
        assert_eq!(
            pick_zone("_acme-challenge.notexample.com", zones.iter().copied()),
            None
        );
        // A configured zone hint overrides longest-suffix picking.
        assert_eq!(
            pick_zone_hinted(
                "_acme-challenge.foo.example.com",
                Some("example.com"),
                zones.iter().copied()
            ),
            Some("example.com".to_string())
        );
        // An unlisted or non-containing hint is ignored, not a wedge.
        assert_eq!(
            pick_zone_hinted(
                "_acme-challenge.foo.example.com",
                Some("missing.net"),
                zones.iter().copied()
            ),
            Some("foo.example.com".to_string())
        );
        assert_eq!(
            pick_zone_hinted(
                "_acme-challenge.foo.example.com",
                Some("other.net"),
                zones.iter().copied()
            ),
            Some("foo.example.com".to_string())
        );
    }

    #[test]
    fn txt_value_merge_and_remove_preserve_existing() {
        let existing = vec!["\"other-value\"".to_string()];
        let merged = merge_txt_values(&existing, "txt-value-123");
        assert_eq!(merged, vec!["other-value", "txt-value-123"]);
        assert_eq!(merge_txt_values(&merged, "txt-value-123"), merged);
        assert_eq!(
            remove_txt_value(&merged, "txt-value-123"),
            vec!["other-value"]
        );
    }

    #[test]
    fn txt_quote_unquote_multi_string_roundtrip() {
        assert_eq!(unquote_txt(r#""part1" "part2""#), "part1part2");
        assert_eq!(unquote_txt(r#""a\"b" "c\\d""#), "a\"bc\\d");
        assert_eq!(unquote_txt("plain"), "plain");
        let long = "x".repeat(500);
        let quoted = quote_txt(&long);
        assert!(quoted.contains("\" \""), "{quoted}");
        for chunk in quoted.split(' ') {
            assert!(chunk.len() <= 255, "chunk {} bytes", chunk.len());
        }
        assert_eq!(unquote_txt(&quoted), long);
        assert_eq!(quote_txt("txt-value-123"), "\"txt-value-123\"");
        let fragments = txt_fragments(&long);
        assert_eq!(fragments.concat(), long);
        assert!(fragments.iter().all(|fragment| fragment.len() <= 255));
        let existing = vec![r#""part1" "part2""#.to_string()];
        assert_eq!(
            merge_txt_values(&existing, "part1part2"),
            vec!["part1part2".to_string()]
        );
    }

    #[test]
    fn namecheap_host_parsing_roundtrip() {
        let xml = r#"<ApiResponse Status="OK"><CommandResponse>
            <DomainDNSGetHostsResult Domain="example.com" IsUsingOurDNS="true" EmailType="FWD">
            <host HostId="1" Name="@" Type="A" Address="192.0.2.1" MXPref="10" TTL="1800" IsActive="true" FriendlyName="web"/>
            <host HostId="2" Name="@" Type="MX" Address="mail.example.com" MXPref="10" TTL="1800"/>
            <host HostId="3" Name="_acme-challenge" Type="TXT" Address="a&amp;b&quot;c" MXPref="10" TTL="60"/>
            </DomainDNSGetHostsResult></CommandResponse></ApiResponse>"#;
        let hosts = parse_namecheap_hosts(xml).expect("parse hosts");
        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts[2].address, "a&b\"c");
        assert_eq!(hosts[1].record_type, "MX");
        assert_eq!(
            hosts[0].extra_attrs,
            vec![
                ("IsActive".to_string(), "true".to_string()),
                ("FriendlyName".to_string(), "web".to_string()),
            ]
        );
        assert_eq!(parse_namecheap_email_type(xml).as_deref(), Some("FWD"));
    }

    #[test]
    fn namecheap_malformed_host_aborts_whole_zone_rewrite() {
        // Missing Address, unterminated element, bad TTL: all
        // must error instead of dropping the host from the
        // whole-zone setHosts rewrite (which would delete it).
        for xml in [
            r#"<host Name="@" Type="A" TTL="1800"/>"#,
            r#"<host Name="@" Type="A" Address="192.0.2.1" TTL="1800">"#,
            r#"<host Name="@" Type="A" Address="192.0.2.1" TTL="soon"/>"#,
        ] {
            assert!(parse_namecheap_hosts(xml).is_err(), "{xml}");
        }
        // Strict TXT whole-set parse rejects non-string entries.
        assert!(
            parse_txt_values_strict(
                "gandi",
                &json!({"rrset_values": ["\"ok\"", 42]}),
                "rrset_values"
            )
            .is_err()
        );
        assert!(parse_txt_values_strict("gandi", &json!({}), "rrset_values").is_err());
    }

    #[test]
    fn namecheap_attr_matching_hosts_and_split_zone() {
        // FriendlyName before Name must not be read as Name, and a
        // `/>` inside an attribute value must not truncate the
        // element (or drop the hosts after it).
        let xml = r#"<DomainDNSGetHostsResult Domain="example.com">
            <host HostId="1" FriendlyName="friendly" Name="_acme-challenge" Type="TXT" Address="a/>b" MXPref="10" TTL="60"/>
            <host HostId="2" Name="@" Type="A" Address="192.0.2.1" MXPref="10" TTL="1800"/>
            </DomainDNSGetHostsResult>"#;
        let hosts = parse_namecheap_hosts(xml).expect("parse hosts");
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].name, "_acme-challenge");
        assert_eq!(hosts[0].address, "a/>b");
        assert_eq!(
            hosts[0].extra_attrs,
            vec![("FriendlyName".to_string(), "friendly".to_string())]
        );
        assert_eq!(hosts[1].record_type, "A");
        assert_eq!(
            xml_attr(r#"<host FriendlyName="x" Name="y"/>"#, "Name").as_deref(),
            Some("y")
        );

        assert_eq!(
            NamecheapProvider::split_zone("example.com").unwrap(),
            ("example".to_string(), "com".to_string())
        );
        assert_eq!(
            NamecheapProvider::split_zone("example.co.uk").unwrap(),
            ("example".to_string(), "co.uk".to_string())
        );
        for delegated in ["sub.example.com", "sub.example.co.uk", "localhost"] {
            let error = NamecheapProvider::split_zone(delegated)
                .expect_err("delegated subdomain must be rejected");
            assert!(
                error.to_string().contains("registrable domain"),
                "{delegated}: {error}"
            );
        }
    }

    #[test]
    fn duckdns_label_extraction() {
        let provider = DuckDnsProvider {
            client: Client::new(),
            api_token: "token".to_string(),
            override_domain: None,
            base: "https://www.duckdns.org".to_string(),
        };
        assert_eq!(
            provider
                .label("_acme-challenge.myhost.duckdns.org")
                .unwrap(),
            "myhost"
        );
        assert!(provider.label("_acme-challenge.example.com").is_err());
        assert!(provider.label("_acme-challenge.a.b.duckdns.org").is_err());
    }

    #[test]
    fn service_account_file_is_capped_and_regular_before_chmod() {
        let dir = std::env::temp_dir().join(format!(
            "rsnode-service-account-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");

        // Oversize: refused, and the cap check runs before the
        // chmod-tighten, so a world-readable oversize file keeps
        // its mode untouched.
        let oversize = dir.join("oversize.json");
        std::fs::write(
            &oversize,
            vec![b'x'; crate::file_read::MAX_SERVICE_ACCOUNT_BYTES + 1],
        )
        .expect("write oversize");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&oversize, std::fs::Permissions::from_mode(0o644))
                .expect("chmod oversize");
        }
        let error = resolve_service_account_json(&oversize.to_string_lossy())
            .expect_err("oversize service account file must be refused");
        assert!(format!("{error:#}").contains("exceeding"), "{error:#}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&oversize)
                .expect("stat oversize")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644, "cap refusal must precede chmod-tighten");
        }

        // A directory is not a regular file: refused, not read.
        let error = resolve_service_account_json(&dir.to_string_lossy())
            .expect_err("directory must be refused");
        assert!(
            format!("{error:#}").contains("not a regular file"),
            "{error:#}"
        );

        // Within the cap: read back, and a world-readable key
        // file is tightened to 0600 as before.
        let small = dir.join("account.json");
        std::fs::write(&small, "{\"client_email\":\"svc@example.com\"}").expect("write small");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&small, std::fs::Permissions::from_mode(0o644))
                .expect("chmod small");
        }
        let resolved =
            resolve_service_account_json(&small.to_string_lossy()).expect("resolve small");
        assert!(resolved.contains("svc@example.com"), "{resolved}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&small)
                .expect("stat small")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "in-cap key file still tightened");
        }

        // Inline JSON is capped too; a normal inline value passes.
        let huge_inline = format!(
            "{{{}}}",
            "x".repeat(crate::file_read::MAX_SERVICE_ACCOUNT_BYTES)
        );
        assert!(resolve_service_account_json(&huge_inline).is_err());
        assert_eq!(
            resolve_service_account_json(" {\"a\":1} ").expect("inline"),
            "{\"a\":1}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn google_jwt_structure_and_signature() {
        // Generate a throwaway RSA key with boring and verify the
        // JWT signature against the public half.
        let rsa = boring::rsa::Rsa::generate(2048).expect("rsa key");
        let pkey = boring::pkey::PKey::from_rsa(rsa).expect("pkey");
        let pem =
            String::from_utf8(pkey.private_key_to_pem_pkcs8().expect("pem")).expect("pem utf8");
        let account = json!({
            "client_email": "svc@project.iam.gserviceaccount.com",
            "private_key": pem,
            "private_key_id": "key-id-1",
        });
        let jwt = google_service_account_jwt(
            &account.to_string(),
            1_700_000_000,
            "https://oauth2.googleapis.com/token",
        )
        .expect("jwt");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["kid"], "key-id-1");
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "svc@project.iam.gserviceaccount.com");
        assert_eq!(claims["aud"], "https://oauth2.googleapis.com/token");
        assert_eq!(claims["exp"], 1_700_003_600);
        let signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let mut verifier =
            boring::sign::Verifier::new(boring::hash::MessageDigest::sha256(), &pkey)
                .expect("verifier");
        verifier
            .update(format!("{}.{}", parts[0], parts[1]).as_bytes())
            .expect("update");
        assert!(verifier.verify(&signature).expect("verify"));
    }

    // ─── mock HTTP ─────────────────────────────────────────────────

    #[derive(Debug, Clone)]
    struct CapturedRequest {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl CapturedRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        }
    }

    /// Serves canned responses chosen by `handler(method, path)`;
    /// returns (base_url, captured requests).
    async fn mock_server<F>(handler: F) -> (String, Arc<Mutex<Vec<CapturedRequest>>>)
    where
        F: Fn(&str, &str, &str) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);
        let captured_clone = captured.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                let captured = captured_clone.clone();
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 4096];
                    // Read headers, then Content-Length body bytes.
                    let header_end = loop {
                        let read = stream.read(&mut chunk).await.unwrap_or(0);
                        if read == 0 {
                            return;
                        }
                        buffer.extend_from_slice(&chunk[..read]);
                        if let Some(position) =
                            buffer.windows(4).position(|window| window == b"\r\n\r\n")
                        {
                            break position + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
                    let content_length: usize = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buffer.len() < header_end + content_length {
                        let read = stream.read(&mut chunk).await.unwrap_or(0);
                        if read == 0 {
                            break;
                        }
                        buffer.extend_from_slice(&chunk[..read]);
                    }
                    let body = String::from_utf8_lossy(
                        &buffer[header_end
                            ..header_end + content_length.min(buffer.len() - header_end)],
                    )
                    .to_string();
                    let mut lines = head.lines();
                    let request_line = lines.next().unwrap_or_default().to_string();
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or_default().to_string();
                    let path = parts.next().unwrap_or_default().to_string();
                    let headers = lines
                        .filter_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            Some((name.trim().to_string(), value.trim().to_string()))
                        })
                        .collect();
                    captured
                        .lock()
                        .expect("captured lock")
                        .push(CapturedRequest {
                            method: method.clone(),
                            path: path.clone(),
                            headers,
                            body: body.clone(),
                        });
                    let (status, response_body) = handler(&method, &path, &body);
                    let response = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                        response_body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        (format!("http://{addr}"), captured)
    }

    fn captured(captured: &Arc<Mutex<Vec<CapturedRequest>>>) -> Vec<CapturedRequest> {
        captured.lock().expect("captured lock").clone()
    }

    #[tokio::test]
    async fn hetzner_create_delete_mock() {
        let (base, requests) = mock_server(|method, path, _| match (method, path) {
            ("GET", path) if path.starts_with("/zones?") => (
                200,
                r#"{"zones":[{"id":42,"name":"example.com"}],"meta":{"pagination":{"last_page":1}}}"#
                    .to_string(),
            ),
            ("GET", path) if path.starts_with("/zones/42/rrsets?") => {
                (200, r#"{"rrsets":[]}"#.to_string())
            }
            ("POST", "/zones/42/rrsets") => {
                (201, r#"{"rrset":{"name":"_acme-challenge"}}"#.to_string())
            }
            ("POST", "/zones/42/rrsets/_acme-challenge/TXT/actions/remove_records") => {
                (201, r#"{"action":{"status":"success"}}"#.to_string())
            }
            _ => (404, "{}".to_string()),
        })
        .await;
        let provider = HetznerProvider {
            client: Client::new(),
            api_token: "hetzner-token".to_string(),
            zone_name: None,
            ttl: 60,
            base,
        };
        let handle = provider.create(&record()).await.expect("create");
        provider.delete(&handle).await.expect("delete");
        let requests = captured(&requests);
        assert_eq!(
            requests[0].header("Authorization"),
            Some("Bearer hetzner-token")
        );
        let create = requests
            .iter()
            .find(|request| request.method == "POST" && request.path == "/zones/42/rrsets")
            .expect("create rrset");
        let body: Value = serde_json::from_str(&create.body).unwrap();
        assert_eq!(body["name"], "_acme-challenge");
        assert_eq!(body["type"], "TXT");
        assert_eq!(body["ttl"], 60);
        assert_eq!(body["records"][0]["value"], "\"txt-value-123\"");
        assert!(
            requests
                .iter()
                .any(|request| request.path.ends_with("/actions/remove_records")),
            "delete removes by value"
        );
    }

    #[tokio::test]
    async fn godaddy_first_txt_create_mock() {
        // Records 404 but the domain exists: first creation proceeds.
        let (base, requests) = mock_server(|method, path, _| match (method, path) {
            ("GET", "/v1/domains/example.com/records/TXT/_acme-challenge") => {
                (404, "{}".to_string())
            }
            ("GET", "/v1/domains/example.com") => (200, "{}".to_string()),
            ("PUT", "/v1/domains/example.com/records/TXT/_acme-challenge") => {
                (200, "{}".to_string())
            }
            _ => (404, "{}".to_string()),
        })
        .await;
        let provider = GodaddyProvider {
            client: Client::new(),
            api_token: "key:secret".to_string(),
            zone_name: None,
            ttl: 60,
            base,
        };
        let handle = provider.create(&record()).await.expect("create");
        assert_eq!(handle.zone, "example.com");
        let requests = captured(&requests);
        let put = requests
            .iter()
            .find(|request| request.method == "PUT")
            .expect("put");
        let body: Value = serde_json::from_str(&put.body).unwrap();
        assert_eq!(body[0]["data"], "txt-value-123");
    }

    #[tokio::test]
    async fn godaddy_preserves_existing_txt_mock() {
        // Includes abnormal entries (no `data`, no `ttl`): the
        // whole-set write-back must carry them verbatim instead
        // of dropping them or inventing a TTL.
        let (base, requests) = mock_server(|method, _path, _| match method {
            "GET" => (
                200,
                r#"[{"data":"other-value","ttl":600},{"ttl":3600},{"data":"no-ttl-value"}]"#
                    .to_string(),
            ),
            "PUT" => (200, "{}".to_string()),
            "DELETE" => (204, String::new()),
            _ => (404, "{}".to_string()),
        })
        .await;
        let provider = GodaddyProvider {
            client: Client::new(),
            api_token: "key:secret".to_string(),
            zone_name: None,
            ttl: 60,
            base,
        };
        let handle = provider.create(&record()).await.expect("create");
        let requests_after_create = captured(&requests);
        let put = requests_after_create
            .iter()
            .find(|request| request.method == "PUT")
            .expect("put");
        assert_eq!(put.header("Authorization"), Some("sso-key key:secret"));
        let body: Value = serde_json::from_str(&put.body).unwrap();
        assert_eq!(body.as_array().unwrap().len(), 4);
        assert_eq!(body[1], json!({ "ttl": 3600 }));
        assert_eq!(body[2], json!({ "data": "no-ttl-value" }));
        assert_eq!(body[3]["data"], "txt-value-123");
        provider.delete(&handle).await.expect("delete");
        let requests = captured(&requests);
        let last_put = requests
            .iter()
            .rev()
            .find(|request| request.method == "PUT")
            .expect("delete put");
        let body: Value = serde_json::from_str(&last_put.body).unwrap();
        assert_eq!(body.as_array().unwrap().len(), 3);
        assert_eq!(body[0]["data"], "other-value");
        assert_eq!(body[1], json!({ "ttl": 3600 }));
        assert_eq!(body[2], json!({ "data": "no-ttl-value" }));
    }

    #[tokio::test]
    async fn desec_create_delete_mock() {
        let (base, requests) = mock_server(|method, path, _| match (method, path) {
            ("GET", "/domains/example.com/") => (200, "{}".to_string()),
            ("GET", "/domains/example.com/rrsets/_acme-challenge/TXT/") => (404, "{}".to_string()),
            ("PUT", "/domains/example.com/rrsets/_acme-challenge/TXT/") => (200, "{}".to_string()),
            ("DELETE", "/domains/example.com/rrsets/_acme-challenge/TXT/") => (204, String::new()),
            _ => (404, "{}".to_string()),
        })
        .await;
        // Delete path needs the rrset to exist; handler above 404s
        // the GET, so delete removes nothing and issues DELETE.
        let provider = DesecProvider {
            client: Client::new(),
            api_token: "desec-token".to_string(),
            zone_name: None,
            ttl: 60,
            base,
        };
        let handle = provider.create(&record()).await.expect("create");
        provider.delete(&handle).await.expect("delete");
        let requests = captured(&requests);
        assert_eq!(
            requests[0].header("Authorization"),
            Some("Token desec-token")
        );
        let put = requests
            .iter()
            .find(|request| request.method == "PUT")
            .expect("put");
        let body: Value = serde_json::from_str(&put.body).unwrap();
        assert_eq!(body["records"][0], "\"txt-value-123\"");
    }

    #[tokio::test]
    async fn tencent_create_delete_mock() {
        let (base, requests) = mock_server(|_, _, body| {
            if body.contains("DescribeDomainList") || body.contains("\"Offset\"") {
                (
                    200,
                    r#"{"Response":{"DomainList":[{"Name":"example.com"}],"DomainCountInfo":{"DomainTotal":1}}}"#
                        .to_string(),
                )
            } else if body.contains("CreateRecord") || body.contains("\"SubDomain\"") {
                (
                    200,
                    r#"{"Response":{"RecordId":12345}}"#.to_string(),
                )
            } else {
                (200, r#"{"Response":{}}"#.to_string())
            }
        })
        .await;
        let provider = TencentProvider {
            client: Client::new(),
            secret_id: "AKIDEXAMPLE".to_string(),
            secret_key: "secretkey".to_string(),
            region: None,
            zone_name: None,
            ttl: 60,
            base,
        };
        let handle = provider.create(&record()).await.expect("create");
        provider.delete(&handle).await.expect("delete");
        let requests = captured(&requests);
        assert_eq!(requests.len(), 3);
        assert_eq!(
            requests[0].header("X-TC-Action"),
            Some("DescribeDomainList")
        );
        assert!(
            requests[1]
                .header("Authorization")
                .is_some_and(|auth| auth.starts_with("TC3-HMAC-SHA256 Credential=AKIDEXAMPLE/"))
        );
        let body: Value = serde_json::from_str(&requests[1].body).unwrap();
        assert_eq!(body["Domain"], "example.com");
        assert_eq!(body["SubDomain"], "_acme-challenge");
        assert_eq!(body["RecordLine"], "默认");
        let body: Value = serde_json::from_str(&requests[2].body).unwrap();
        assert_eq!(body["RecordId"], 12345);
    }

    #[tokio::test]
    async fn tencent_zone_fallback_probes_candidates_mock() {
        // Domain list comes back empty (permission-scoped) and
        // only example.com is held: probing must skip
        // sub.example.com instead of blindly taking it.
        let (base, requests) = mock_server(|_, _, body| {
            if body.contains("\"Offset\"") {
                (
                    200,
                    r#"{"Response":{"DomainList":[],"DomainCountInfo":{"DomainTotal":0}}}"#
                        .to_string(),
                )
            } else if body.contains("\"SubDomain\"") {
                (200, r#"{"Response":{"RecordId":6789}}"#.to_string())
            } else if body.contains("sub.example.com") {
                (
                    200,
                    r#"{"Response":{"Error":{"Code":"ResourceNotFound.DomainNotFound","Message":"domain not found"}}}"#
                        .to_string(),
                )
            } else {
                (
                    200,
                    r#"{"Response":{"DomainInfo":{"Name":"example.com"}}}"#.to_string(),
                )
            }
        })
        .await;
        let provider = TencentProvider {
            client: Client::new(),
            secret_id: "AKIDEXAMPLE".to_string(),
            secret_key: "secretkey".to_string(),
            region: None,
            zone_name: None,
            ttl: 60,
            base,
        };
        let record = DnsChallengeRecord {
            fqdn: "_acme-challenge.sub.example.com".to_string(),
            value: "txt-value-123".to_string(),
        };
        let handle = provider.create(&record).await.expect("create");
        assert_eq!(handle.zone, "example.com");
        let requests = captured(&requests);
        let actions: Vec<_> = requests
            .iter()
            .map(|request| request.header("X-TC-Action"))
            .collect();
        assert_eq!(
            actions,
            vec![
                Some("DescribeDomainList"),
                Some("DescribeDomain"),
                Some("DescribeDomain"),
                Some("CreateRecord"),
            ]
        );
        let body: Value = serde_json::from_str(&requests[3].body).unwrap();
        assert_eq!(body["Domain"], "example.com");
        assert_eq!(body["SubDomain"], "_acme-challenge.sub");
    }

    #[tokio::test]
    async fn route53_create_delete_mock() {
        let (base, requests) = mock_server(|method, path, _| match (method, path) {
            ("GET", path) if path.starts_with("/2013-04-01/hostedzone?") => (
                200,
                r#"<?xml version="1.0"?><ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><HostedZones><HostedZone><Id>/hostedzone/Z123</Id><Name>example.com.</Name></HostedZone></HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesResponse>"#
                    .to_string(),
            ),
            ("GET", path) if path.contains("/rrset?") => (
                200,
                // Existing TXT set with an operator-set TTL: both
                // UPSERTs (create merge, delete-remaining) must
                // keep 3600, not the provider default.
                r#"<?xml version="1.0"?><ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.example.com.</Name><Type>TXT</Type><TTL>3600</TTL><ResourceRecords><ResourceRecord><Value>&quot;other-value&quot;</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>"#
                    .to_string(),
            ),
            ("POST", "/2013-04-01/hostedzone/Z123/rrset") => {
                (200, "<ChangeResourceRecordSetsResponse/>".to_string())
            }
            _ => (404, "<Error><Code>NoSuchHostedZone</Code><Message>no</Message></Error>".to_string()),
        })
        .await;
        let provider = Route53Provider {
            client: Client::new(),
            access_key: "AKIDEXAMPLE".to_string(),
            secret_key: "secret".to_string(),
            session_token: None,
            hosted_zone_id: None,
            zone_name: None,
            ttl: 60,
            base,
        };
        let handle = provider.create(&record()).await.expect("create");
        provider.delete(&handle).await.expect("delete");
        let requests = captured(&requests);
        let posts: Vec<_> = requests
            .iter()
            .filter(|request| request.method == "POST")
            .collect();
        assert_eq!(posts.len(), 2, "create UPSERT + delete-remaining UPSERT");
        let post = posts[0];
        assert!(
            post.header("Authorization")
                .is_some_and(|auth| auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"))
        );
        assert!(post.body.contains("<Action>UPSERT</Action>"));
        assert!(post.body.contains("&quot;txt-value-123&quot;"));
        assert!(post.body.contains("&quot;other-value&quot;"));
        for post in &posts {
            assert!(
                post.body.contains("<TTL>3600</TTL>"),
                "existing TTL must be preserved: {}",
                post.body
            );
        }
        assert!(posts[1].body.contains("&quot;other-value&quot;"));
        assert!(!posts[1].body.contains("txt-value-123"));
    }

    #[tokio::test]
    async fn route53_private_zone_does_not_shadow_public_mock() {
        // Private zone listed first with the same name: resolution
        // must pick the public zone, and a private-only match must
        // fail explicitly instead of writing an invisible TXT.
        let (base, _requests) = mock_server(|method, path, _| match (method, path) {
            ("GET", path) if path.starts_with("/2013-04-01/hostedzone?") => (
                200,
                r#"<?xml version="1.0"?><ListHostedZonesResponse><HostedZones><HostedZone><Id>/hostedzone/ZPRIV</Id><Name>example.com.</Name><Config><PrivateZone>true</PrivateZone></Config></HostedZone><HostedZone><Id>/hostedzone/ZPUB</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone><HostedZone><Id>/hostedzone/ZONLY</Id><Name>private.example.org.</Name><Config><PrivateZone>true</PrivateZone></Config></HostedZone></HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesResponse>"#
                    .to_string(),
            ),
            _ => (404, "<Error><Code>No</Code><Message>no</Message></Error>".to_string()),
        })
        .await;
        let provider = Route53Provider {
            client: Client::new(),
            access_key: "AKIDEXAMPLE".to_string(),
            secret_key: "secret".to_string(),
            session_token: None,
            hosted_zone_id: None,
            zone_name: None,
            ttl: 60,
            base,
        };
        assert_eq!(
            provider
                .resolve_zone_id("_acme-challenge.example.com")
                .await
                .expect("public zone"),
            "ZPUB"
        );
        let error = provider
            .resolve_zone_id("_acme-challenge.private.example.org")
            .await
            .expect_err("private-only must fail");
        assert!(error.to_string().contains("private"), "{error}");
    }

    #[tokio::test]
    async fn namecheap_create_preserves_hosts_mock() {
        let (base, requests) = mock_server(|_, _, body| {
            if body.contains("getHosts") {
                (
                    200,
                    r#"<ApiResponse Status="OK"><CommandResponse><DomainDNSGetHostsResult Domain="example.com" EmailType="MX"><host HostId="1" Name="@" Type="A" Address="192.0.2.1" MXPref="10" TTL="1800" IsActive="true" FriendlyName="web"/><host HostId="2" Name="@" Type="MX" Address="mail.example.com" MXPref="10" TTL="1800"/></DomainDNSGetHostsResult></CommandResponse></ApiResponse>"#
                        .to_string(),
                )
            } else {
                (
                    200,
                    r#"<ApiResponse Status="OK"><CommandResponse><DomainDNSSetHostsResult Domain="example.com" IsSuccess="true"/></CommandResponse></ApiResponse>"#
                        .to_string(),
                )
            }
        })
        .await;
        let provider = NamecheapProvider {
            client: Client::new(),
            api_key: "namecheap-key".to_string(),
            api_user: "user".to_string(),
            client_ip: Some("192.0.2.55".to_string()),
            detected_client_ip: Mutex::new(None),
            endpoint: format!("{base}/xml.response"),
            zone_name: None,
            ttl: 60,
        };
        let handle = provider.create(&record()).await.expect("create");
        provider.delete(&handle).await.expect("delete");
        let requests = captured(&requests);
        // API key travels in the POST body, never the URL.
        assert!(
            requests
                .iter()
                .all(|request| !request.path.contains("namecheap-key"))
        );
        let set_hosts = requests
            .iter()
            .find(|request| request.body.contains("setHosts"))
            .expect("setHosts");
        assert!(set_hosts.body.contains("EmailType=MX"));
        assert!(set_hosts.body.contains("RecordType3=TXT"));
        assert!(set_hosts.body.contains("Address1=192.0.2.1"));
        assert!(set_hosts.body.contains("IsActive1=true"));
        assert!(set_hosts.body.contains("FriendlyName1=web"));
    }

    #[tokio::test]
    async fn azure_create_mock() {
        let (base, requests) = mock_server(|method, path, _| {
            if path.contains("/oauth2/v2.0/token") {
                (200, r#"{"access_token":"azure-token"}"#.to_string())
            } else if method == "GET" && path.contains("/TXT/") {
                (404, "{}".to_string())
            } else if method == "GET" || method == "PUT" {
                (200, "{}".to_string())
            } else {
                (404, "{}".to_string())
            }
        })
        .await;
        let provider = AzureProvider {
            client: Client::new(),
            subscription_id: "sub-1".to_string(),
            resource_group: "rg-1".to_string(),
            tenant_id: "tenant-1".to_string(),
            client_id: "client-1".to_string(),
            client_secret: "azure-secret".to_string(),
            zone_name: None,
            ttl: 60,
            base: base.clone(),
            login_base: base,
            token_cache: Mutex::new(None),
        };
        let handle = provider.create(&record()).await.expect("create");
        assert_eq!(handle.zone, "example.com");
        let requests = captured(&requests);
        let token_request = &requests[0];
        assert!(token_request.body.contains("grant_type=client_credentials"));
        assert!(token_request.body.contains("client_secret=azure-secret"));
        let put = requests
            .iter()
            .find(|request| request.method == "PUT")
            .expect("put");
        assert_eq!(put.header("Authorization"), Some("Bearer azure-token"));
        assert!(
            put.path
                .contains("/dnsZones/example.com/TXT/_acme-challenge")
        );
        let body: Value = serde_json::from_str(&put.body).unwrap();
        assert_eq!(
            body["properties"]["TXTRecords"][0]["value"][0],
            "txt-value-123"
        );
    }

    #[tokio::test]
    async fn ovh_create_delete_mock() {
        let (base, requests) = mock_server(|method, path, _| match (method, path) {
            ("GET", "/auth/time") => (200, "1700000000".to_string()),
            ("GET", "/domain/zone") => (200, r#"["example.com"]"#.to_string()),
            ("POST", "/domain/zone/example.com/record") => (200, r#"{"id":777}"#.to_string()),
            ("POST", "/domain/zone/example.com/refresh") => (204, String::new()),
            ("DELETE", "/domain/zone/example.com/record/777") => (204, String::new()),
            _ => (404, "{}".to_string()),
        })
        .await;
        let provider = OvhProvider {
            client: Client::new(),
            application_key: "appkey".to_string(),
            application_secret: "appsecret".to_string(),
            consumer_key: "consumerkey".to_string(),
            zone_name: None,
            ttl: 60,
            base,
            time_offset: Mutex::new(None),
        };
        let handle = provider.create(&record()).await.expect("create");
        provider.delete(&handle).await.expect("delete");
        let requests = captured(&requests);
        let post = requests
            .iter()
            .find(|request| request.path.ends_with("/record"))
            .expect("create record");
        assert_eq!(post.header("X-Ovh-Application"), Some("appkey"));
        assert!(
            post.header("X-Ovh-Signature")
                .is_some_and(|signature| signature.starts_with("$1$"))
        );
        let body: Value = serde_json::from_str(&post.body).unwrap();
        assert_eq!(body["fieldType"], "TXT");
        assert_eq!(body["subDomain"], "_acme-challenge");
        assert_eq!(body["target"], "txt-value-123");
        // Refresh after both create and delete.
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path.ends_with("/refresh"))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn simple_token_providers_mock() {
        // DigitalOcean / Linode / Netlify / Bunny / Vultr share the
        // list-zones → create → delete-by-id shape; exercise each
        // request construction against one mock.
        let (base, requests) = mock_server(|method, path, _| {
            let body = if path.starts_with("/v2/domains?") {
                r#"{"domains":[{"name":"example.com"}],"links":{"pages":{}}}"#
            } else if path.starts_with("/domains?") && path.contains("page_size") {
                r#"{"data":[{"id":11,"domain":"example.com"}],"pages":1}"#
            } else if path.starts_with("/dns_zones?") {
                r#"[{"id":"nz1","name":"example.com"}]"#
            } else if path.starts_with("/dnszone?") {
                r#"{"Items":[{"Id":22,"Domain":"example.com"}],"TotalItems":1}"#
            } else if path.starts_with("/domains?per_page") {
                r#"{"domains":[{"domain":"example.com"}],"meta":{"links":{"next":""}}}"#
            } else if method == "DELETE" {
                return (204, String::new());
            } else if path.contains("/records") || path.contains("/dns_records") {
                r#"{"domain_record":{"id":101},"id":102,"record":{"id":"103"},"Id":104}"#
            } else {
                "{}"
            };
            (200, body.to_string())
        })
        .await;
        let client = Client::new();

        let digitalocean = DigitalOceanProvider {
            client: client.clone(),
            api_token: "do-token".to_string(),
            zone_name: None,
            ttl: 60,
            base: base.clone(),
        };
        let handle = digitalocean.create(&record()).await.expect("do create");
        digitalocean.delete(&handle).await.expect("do delete");

        let linode = LinodeProvider {
            client: client.clone(),
            api_token: "linode-token".to_string(),
            zone_name: None,
            ttl: 60,
            base: base.clone(),
        };
        let handle = linode.create(&record()).await.expect("linode create");
        linode.delete(&handle).await.expect("linode delete");

        let netlify = NetlifyProvider {
            client: client.clone(),
            access_token: "netlify-token".to_string(),
            zone_name: None,
            ttl: 60,
            base: base.clone(),
        };
        let handle = netlify.create(&record()).await.expect("netlify create");
        netlify.delete(&handle).await.expect("netlify delete");

        let bunny = BunnyProvider {
            client: client.clone(),
            access_key: "bunny-key".to_string(),
            zone_name: None,
            ttl: 60,
            base: base.clone(),
        };
        let handle = bunny.create(&record()).await.expect("bunny create");
        bunny.delete(&handle).await.expect("bunny delete");

        let vultr = VultrProvider {
            client,
            api_token: "vultr-token".to_string(),
            zone_name: None,
            ttl: 60,
            base,
        };
        let handle = vultr.create(&record()).await.expect("vultr create");
        vultr.delete(&handle).await.expect("vultr delete");

        let requests = captured(&requests);
        let bunny_put = requests
            .iter()
            .find(|request| request.method == "PUT")
            .expect("bunny put");
        assert_eq!(bunny_put.header("AccessKey"), Some("bunny-key"));
        let body: Value = serde_json::from_str(&bunny_put.body).unwrap();
        assert_eq!(body["Type"], 3);
        assert_eq!(body["Name"], "_acme-challenge");
        // Every provider issued a DELETE.
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.method == "DELETE")
                .count(),
            5
        );
    }

    #[tokio::test]
    async fn porkbun_namesilo_duckdns_gandi_mock() {
        let (base, requests) = mock_server(|method, path, body| {
            if path.starts_with("/dns/retrieve/") {
                (200, r#"{"status":"SUCCESS","records":[]}"#.to_string())
            } else if path.starts_with("/dns/create/") {
                (200, r#"{"status":"SUCCESS","id":555}"#.to_string())
            } else if path.starts_with("/dns/delete/") {
                (200, r#"{"status":"SUCCESS"}"#.to_string())
            } else if path.starts_with("/dnsListRecords") {
                (
                    200,
                    "<namesilo><reply><code>300</code><detail>success</detail></reply></namesilo>"
                        .to_string(),
                )
            } else if path.starts_with("/dnsAddRecord") {
                (
                    200,
                    "<namesilo><reply><code>300</code><record_id>abc123</record_id></reply></namesilo>"
                        .to_string(),
                )
            } else if path.starts_with("/dnsDeleteRecord") {
                (
                    200,
                    "<namesilo><reply><code>300</code></reply></namesilo>".to_string(),
                )
            } else if path.starts_with("/update") {
                (200, "OK".to_string())
            } else if method == "GET" && path.contains("/records/") {
                (404, "{}".to_string())
            } else if method == "GET" && path.starts_with("/domains/") {
                (200, "{}".to_string())
            } else if method == "PUT" {
                (201, "{}".to_string())
            } else if method == "DELETE" {
                (204, String::new())
            } else {
                let _ = body;
                (404, "{}".to_string())
            }
        })
        .await;
        let client = Client::new();

        let porkbun = PorkbunProvider {
            client: client.clone(),
            api_key: "pk".to_string(),
            api_secret: "ps".to_string(),
            zone_name: None,
            ttl: 60,
            base: base.clone(),
        };
        let handle = porkbun.create(&record()).await.expect("porkbun create");
        porkbun.delete(&handle).await.expect("porkbun delete");

        let namesilo = NamesiloProvider {
            client: client.clone(),
            api_token: "ns-token".to_string(),
            zone_name: None,
            ttl: 60,
            base: base.clone(),
        };
        let handle = namesilo.create(&record()).await.expect("namesilo create");
        namesilo.delete(&handle).await.expect("namesilo delete");

        let duckdns = DuckDnsProvider {
            client: client.clone(),
            api_token: "duck-token".to_string(),
            override_domain: Some("myhost.duckdns.org".to_string()),
            base: base.clone(),
        };
        let handle = duckdns.create(&record()).await.expect("duckdns create");
        duckdns.delete(&handle).await.expect("duckdns delete");

        let gandi = GandiProvider {
            client,
            bearer_token: "gandi-token".to_string(),
            zone_name: None,
            ttl: 60,
            base,
        };
        let handle = gandi.create(&record()).await.expect("gandi create");
        gandi.delete(&handle).await.expect("gandi delete");

        let requests = captured(&requests);
        let porkbun_create = requests
            .iter()
            .find(|request| request.path.starts_with("/dns/create/"))
            .expect("porkbun create");
        let body: Value = serde_json::from_str(&porkbun_create.body).unwrap();
        assert_eq!(body["name"], "_acme-challenge");
        assert_eq!(body["content"], "txt-value-123");
        assert_eq!(body["apikey"], "pk");
        let duck = requests
            .iter()
            .find(|request| request.path.starts_with("/update"))
            .expect("duckdns update");
        assert!(duck.path.contains("domains=myhost"));
        assert!(duck.path.contains("txt=txt-value-123"));
        let gandi_put = requests
            .iter()
            .find(|request| request.method == "PUT")
            .expect("gandi put");
        let body: Value = serde_json::from_str(&gandi_put.body).unwrap();
        assert_eq!(body["rrset_values"][0], "\"txt-value-123\"");
    }

    #[tokio::test]
    async fn huawei_create_delete_mock() {
        let (base, requests) = mock_server(|method, path, _| {
            if path.starts_with("/v2/zones?") {
                (
                    200,
                    r#"{"zones":[{"id":"zone1","name":"example.com."}]}"#.to_string(),
                )
            } else if method == "GET" && path.contains("/recordsets?") {
                (200, r#"{"recordsets":[]}"#.to_string())
            } else if method == "POST" && path.ends_with("/recordsets") {
                (202, r#"{"id":"rs1"}"#.to_string())
            } else if method == "DELETE" {
                (204, String::new())
            } else {
                (404, "{}".to_string())
            }
        })
        .await;
        let provider = HuaweiProvider {
            client: Client::new(),
            access_key: "huawei-ak".to_string(),
            secret_key: "huawei-secret".to_string(),
            zone_name: None,
            ttl: 60,
            base,
        };
        let handle = provider.create(&record()).await.expect("create");
        // Delete re-lists record sets; the mock returns none, so
        // delete is a no-op success (already gone).
        provider.delete(&handle).await.expect("delete");
        let requests = captured(&requests);
        let post = requests
            .iter()
            .find(|request| request.method == "POST")
            .expect("post");
        assert!(
            post.header("Authorization")
                .is_some_and(|auth| auth.starts_with("SDK-HMAC-SHA256 Access=huawei-ak,"))
        );
        assert!(post.header("X-Sdk-Date").is_some());
        let body: Value = serde_json::from_str(&post.body).unwrap();
        assert_eq!(body["name"], "_acme-challenge.example.com.");
        assert_eq!(body["type"], "TXT");
        // v2 minimum TTL is 300 even when 60 was requested.
        assert_eq!(body["ttl"], 300);
        assert_eq!(body["records"][0], "\"txt-value-123\"");
    }

    #[tokio::test]
    async fn google_create_mock() {
        let rsa = boring::rsa::Rsa::generate(2048).expect("rsa key");
        let pkey = boring::pkey::PKey::from_rsa(rsa).expect("pkey");
        let pem =
            String::from_utf8(pkey.private_key_to_pem_pkcs8().expect("pem")).expect("pem utf8");
        let account = json!({
            "client_email": "svc@project.iam.gserviceaccount.com",
            "private_key": pem,
            "private_key_id": "key-id-1",
        })
        .to_string();
        let (base, requests) = mock_server(|method, path, _| {
            if path == "/token" {
                (200, r#"{"access_token":"gcp-token"}"#.to_string())
            } else if path.contains("/managedZones?") {
                (
                    200,
                    r#"{"managedZones":[{"name":"example-com","dnsName":"example.com."}]}"#
                        .to_string(),
                )
            } else if method == "GET" && path.contains("/rrsets/") {
                (404, "{}".to_string())
            } else if (method == "POST" && path.ends_with("/rrsets")) || method == "DELETE" {
                (200, "{}".to_string())
            } else {
                (404, "{}".to_string())
            }
        })
        .await;
        let provider = GoogleCloudDnsProvider {
            client: Client::new(),
            project: "my-project".to_string(),
            service_account_json: account,
            zone_name: None,
            ttl: 60,
            base: base.clone(),
            token_url: format!("{base}/token"),
        };
        let handle = provider.create(&record()).await.expect("create");
        provider.delete(&handle).await.expect("delete");
        let requests = captured(&requests);
        assert!(requests[0].body.contains("grant_type=urn%3Aietf"));
        let post = requests
            .iter()
            .find(|request| request.method == "POST" && request.path.ends_with("/rrsets"))
            .expect("create rrset");
        assert_eq!(post.header("Authorization"), Some("Bearer gcp-token"));
        let body: Value = serde_json::from_str(&post.body).unwrap();
        assert_eq!(body["name"], "_acme-challenge.example.com.");
        assert_eq!(body["rrdatas"][0], "\"txt-value-123\"");
    }

    #[tokio::test]
    async fn huawei_update_existing_mock() {
        let (base, requests) = mock_server(|method, path, _| {
            if path.starts_with("/v2/zones?") {
                (
                    200,
                    r#"{"zones":[{"id":"zone1","name":"example.com."}]}"#.to_string(),
                )
            } else if method == "GET" && path.contains("/recordsets?") {
                (
                    200,
                    r#"{"recordsets":[{"id":"rs1","name":"_acme-challenge.example.com.","type":"TXT","ttl":600,"records":["\"other-value\""]}]}"#
                        .to_string(),
                )
            } else if method == "PUT" {
                (202, "{}".to_string())
            } else {
                (404, "{}".to_string())
            }
        })
        .await;
        let provider = HuaweiProvider {
            client: Client::new(),
            access_key: "huawei-ak".to_string(),
            secret_key: "huawei-secret".to_string(),
            zone_name: None,
            ttl: 60,
            base,
        };
        let handle = provider.create(&record()).await.expect("create");
        provider.delete(&handle).await.expect("delete");
        let requests = captured(&requests);
        let puts: Vec<_> = requests
            .iter()
            .filter(|request| request.method == "PUT")
            .collect();
        assert_eq!(puts.len(), 2);
        let body: Value = serde_json::from_str(&puts[0].body).unwrap();
        assert_eq!(body["name"], "_acme-challenge.example.com.");
        assert_eq!(body["type"], "TXT");
        assert_eq!(body["ttl"], 600);
        assert_eq!(body["records"].as_array().unwrap().len(), 2);
        let body: Value = serde_json::from_str(&puts[1].body).unwrap();
        assert_eq!(body["name"], "_acme-challenge.example.com.");
        assert_eq!(body["ttl"], 600);
        assert_eq!(body["records"][0], "\"other-value\"");
    }

    #[tokio::test]
    async fn duckdns_second_different_value_rejected_mock() {
        let (base, _requests) = mock_server(|_, _, _| (200, "OK".to_string())).await;
        let provider = DuckDnsProvider {
            client: Client::new(),
            api_token: "duck-token".to_string(),
            override_domain: Some("myhost.duckdns.org".to_string()),
            base,
        };
        let handle = provider.create(&record()).await.expect("first create");
        let mut second = record();
        second.value = "different-value".to_string();
        let error = provider
            .create(&second)
            .await
            .expect_err("second different value must not overwrite the first");
        assert!(error.to_string().contains("single TXT"), "{error}");
        provider.delete(&handle).await.expect("delete first");
        provider.create(&second).await.expect("create after delete");
    }
}
