use anyhow::{Context, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::panel::{NodeConfigResponse, PanelUser};

use super::{BuiltServerConfig, ignore_unsupported_field, is_disabled, listen_addr};

#[derive(Clone, Copy)]
enum ShadowsocksCipher {
    None,
    /// Legacy AEAD with Aerion trial-decryption multi-user
    /// (aes-128/256-gcm, chacha20/xchacha20-poly1305).
    Legacy,
    /// aes-192-gcm: single-user only (no trial-decryption path).
    LegacySingleUserOnly,
    Aead2022 {
        key_len: usize,
        uses_server_key: bool,
    },
}

struct EnabledNetworks {
    tcp: bool,
    udp: bool,
}

struct UserMaterial<'a> {
    user: &'a PanelUser,
    credential: String,
}

struct ShadowsocksMaterials<'a> {
    password: String,
    server_users: Vec<String>,
    core_users: Vec<UserMaterial<'a>>,
}

pub(super) fn build_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    validate_remote(remote)?;
    let cipher = parse_cipher(remote)?;
    let networks = parse_networks(&remote.network, cipher)?;
    let materials = user_materials(cipher, remote, users)?;

    Ok(BuiltServerConfig::Shadowsocks(
        ::aerion::ShadowsocksServerConfig {
            allow_private_destinations: allow_private,
            listen: listen_addr(remote)?,
            method: canonical_cipher(remote)?,
            password: materials.password,
            users: materials.server_users,
            tcp: networks.tcp,
            udp: networks.udp,
            udp_over_tcp: shadowsocks_udp_over_tcp(remote),
        },
    ))
}

pub(super) fn core_users(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<Vec<::aerion::core::CoreUser>> {
    if users.is_empty() {
        return Ok(Vec::new());
    }
    let cipher = parse_cipher(remote)?;
    let materials = user_materials(cipher, remote, users)?;
    Ok(materials
        .core_users
        .into_iter()
        .map(|material| {
            let mut entry = ::aerion::core::CoreUser::password(
                material.user.id.to_string(),
                material.credential,
            );
            entry.speed_limit_bps = speed_limit_bytes_per_second(material.user.speed_limit);
            entry.max_online_ips = u64::try_from(material.user.device_limit)
                .ok()
                .filter(|limit| *limit > 0);
            entry.max_online_sessions = u64::try_from(material.user.connection_limit)
                .ok()
                .filter(|limit| *limit > 0);
            entry
        })
        .collect())
}

fn validate_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    const PROTOCOL: &str = "shadowsocks";
    ignore_unsupported_field(
        PROTOCOL,
        "tls",
        remote.tls_mode() != 0
            || remote.tls_settings.is_configured()
            || remote.tls_settings.has_reality_key_material()
            || remote.reality_settings.is_configured()
            || remote.cert_config.is_some(),
    );
    ignore_unsupported_field(
        PROTOCOL,
        "networkSettings",
        remote
            .network_settings
            .as_ref()
            .is_some_and(crate::panel::json_value_is_enabled),
    );
    ignore_unsupported_field(
        PROTOCOL,
        "plugin",
        !remote.plugin.trim().is_empty() || !remote.plugin_opts.trim().is_empty(),
    );
    ignore_unsupported_field(
        PROTOCOL,
        "transport",
        remote
            .transport
            .as_ref()
            .is_some_and(crate::panel::json_value_is_enabled),
    );
    Ok(())
}

fn parse_cipher(remote: &NodeConfigResponse) -> anyhow::Result<ShadowsocksCipher> {
    Ok(match normalized_cipher(remote)?.as_str() {
        "none" | "plain" => ShadowsocksCipher::None,
        "aes192gcm" | "aeadaes192gcm" => ShadowsocksCipher::LegacySingleUserOnly,
        "aes128gcm"
        | "aeadaes128gcm"
        | "aes256gcm"
        | "aeadaes256gcm"
        | "chacha20poly1305"
        | "aeadchacha20poly1305"
        | "chacha20ietfpoly1305"
        | "aeadchacha20ietfpoly1305"
        | "xchacha20poly1305"
        | "aeadxchacha20poly1305"
        | "xchacha20ietfpoly1305"
        | "aeadxchacha20ietfpoly1305" => ShadowsocksCipher::Legacy,
        "2022blake3aes128gcm" => ShadowsocksCipher::Aead2022 {
            key_len: 16,
            uses_server_key: true,
        },
        "2022blake3aes256gcm" => ShadowsocksCipher::Aead2022 {
            key_len: 32,
            uses_server_key: true,
        },
        "2022blake3chacha20poly1305" => ShadowsocksCipher::Aead2022 {
            key_len: 32,
            uses_server_key: false,
        },
        _ => bail!("unsupported Shadowsocks cipher {}", remote.cipher.trim()),
    })
}

fn canonical_cipher(remote: &NodeConfigResponse) -> anyhow::Result<String> {
    Ok(match normalized_cipher(remote)?.as_str() {
        "none" | "plain" => "none",
        "aes128gcm" | "aeadaes128gcm" => "aes-128-gcm",
        "aes192gcm" | "aeadaes192gcm" => "aes-192-gcm",
        "aes256gcm" | "aeadaes256gcm" => "aes-256-gcm",
        "chacha20poly1305"
        | "aeadchacha20poly1305"
        | "chacha20ietfpoly1305"
        | "aeadchacha20ietfpoly1305" => "chacha20-ietf-poly1305",
        "xchacha20poly1305"
        | "aeadxchacha20poly1305"
        | "xchacha20ietfpoly1305"
        | "aeadxchacha20ietfpoly1305" => "xchacha20-ietf-poly1305",
        "2022blake3aes128gcm" => "2022-blake3-aes-128-gcm",
        "2022blake3aes256gcm" => "2022-blake3-aes-256-gcm",
        "2022blake3chacha20poly1305" => "2022-blake3-chacha20-poly1305",
        _ => bail!("unsupported Shadowsocks cipher {}", remote.cipher.trim()),
    }
    .to_string())
}

fn normalized_cipher(remote: &NodeConfigResponse) -> anyhow::Result<String> {
    let cipher = remote.cipher.trim();
    ensure!(
        !cipher.is_empty(),
        "Xboard cipher is required for Shadowsocks nodes"
    );
    ensure!(
        cipher
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_')),
        "unsupported Shadowsocks cipher {cipher}"
    );
    Ok(cipher
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .collect())
}

fn parse_networks(network: &str, cipher: ShadowsocksCipher) -> anyhow::Result<EnabledNetworks> {
    let network = network.trim();
    if network.is_empty() {
        // Panel sends network=null for Shadowsocks; xbnode's
        // inbound serves TCP+UDP and subscriptions advertise UDP,
        // so both are enabled (explicit network narrows it).
        let _ = cipher;
        return Ok(EnabledNetworks {
            tcp: true,
            udp: true,
        });
    }

    let mut networks = EnabledNetworks {
        tcp: false,
        udp: false,
    };
    for item in
        network.split(|ch: char| matches!(ch, ',' | '/' | '|' | ';') || ch.is_ascii_whitespace())
    {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if item.eq_ignore_ascii_case("tcp") {
            networks.tcp = true;
        } else if item.eq_ignore_ascii_case("udp") {
            networks.udp = true;
        } else {
            bail!("unsupported Shadowsocks network {item}");
        }
    }
    ensure!(
        networks.tcp || networks.udp,
        "no Shadowsocks network enabled"
    );
    Ok(networks)
}

fn user_materials<'a>(
    cipher: ShadowsocksCipher,
    remote: &NodeConfigResponse,
    users: &'a [PanelUser],
) -> anyhow::Result<ShadowsocksMaterials<'a>> {
    ensure!(!users.is_empty(), "Shadowsocks node has no users");
    match cipher {
        ShadowsocksCipher::None | ShadowsocksCipher::LegacySingleUserOnly => {
            // `none` carries no user identity to bill and
            // aes-192-gcm has no trial-decryption path in Aerion;
            // both stay single-user with an explicit error instead
            // of silently serving only the first user.
            ensure!(
                users.len() == 1,
                "Shadowsocks {} multi-user is not supported; use a single user or an AEAD cipher with multi-user support (aes-128/256-gcm, chacha20/xchacha20-poly1305, 2022-blake3-*)",
                remote.cipher.trim()
            );
            let user = &users[0];
            let password = effective_password(user)
                .ok_or_else(|| {
                    anyhow::anyhow!("Shadowsocks user {} is missing password/uuid", user.id)
                })?
                .to_string();
            Ok(ShadowsocksMaterials {
                password: password.clone(),
                server_users: Vec::new(),
                core_users: vec![UserMaterial {
                    user,
                    credential: password,
                }],
            })
        }
        ShadowsocksCipher::Legacy => {
            // Trial-decryption multi-user: each panel user keeps
            // their own password (panel: the UUID, which is also
            // the subscription password). A single user keeps the
            // plain single-password shape.
            let mut core_users = Vec::with_capacity(users.len());
            for user in users {
                let password = effective_password(user)
                    .ok_or_else(|| {
                        anyhow::anyhow!("Shadowsocks user {} is missing password/uuid", user.id)
                    })?
                    .to_string();
                core_users.push(UserMaterial {
                    user,
                    credential: password,
                });
            }
            reject_duplicate_credentials(&core_users)?;
            if core_users.len() == 1 {
                let password = core_users[0].credential.clone();
                return Ok(ShadowsocksMaterials {
                    password,
                    server_users: Vec::new(),
                    core_users,
                });
            }
            let server_users = core_users
                .iter()
                .map(|material| format!("{}:{}", material.user.id, material.credential))
                .collect();
            Ok(ShadowsocksMaterials {
                // The multi-user runtime authenticates per user;
                // the top-level password only seeds the crate
                // config and is never a billing credential here.
                password: core_users[0].credential.clone(),
                server_users,
                core_users,
            })
        }
        ShadowsocksCipher::Aead2022 {
            key_len,
            uses_server_key,
        } => {
            let mut server_users = Vec::with_capacity(users.len());
            let mut core_users = Vec::with_capacity(users.len());
            for user in users {
                let key = shadowsocks_2022_user_key(user, key_len)?;
                server_users.push(format!("{}:{key}", user.id));
                core_users.push(UserMaterial {
                    user,
                    credential: key,
                });
            }
            reject_duplicate_credentials(&core_users)?;
            let password = if uses_server_key {
                normalize_psk(
                    &remote.server_key,
                    key_len,
                    "decode Shadowsocks 2022 server_key",
                )?
            } else if !remote.server_key.trim().is_empty() {
                // 2022 chacha has no EIH: the panel still derives a
                // server_key (subscription password is
                // `server_key:user_key`, clients present the user
                // key on the wire). Keep it as the crate-level
                // password; per-user keys do the trial decryption.
                normalize_psk(
                    &remote.server_key,
                    key_len,
                    "decode Shadowsocks 2022 server_key",
                )?
            } else {
                core_users[0].credential.clone()
            };
            if core_users.len() == 1 && !uses_server_key {
                // Single-user chacha keeps the plain shape the
                // panel has always produced.
                return Ok(ShadowsocksMaterials {
                    password: core_users[0].credential.clone(),
                    server_users: Vec::new(),
                    core_users,
                });
            }
            Ok(ShadowsocksMaterials {
                password,
                server_users,
                core_users,
            })
        }
    }
}

/// Two users sharing one credential/key are indistinguishable on
/// the wire; trial decryption / EIH would bill the first match.
/// Reject at config-apply time (ids only, never the secret).
fn reject_duplicate_credentials(materials: &[UserMaterial<'_>]) -> anyhow::Result<()> {
    let mut seen: std::collections::HashMap<&str, i64> =
        std::collections::HashMap::with_capacity(materials.len());
    for material in materials {
        if let Some(first_id) = seen.insert(material.credential.as_str(), material.user.id) {
            bail!(
                "Shadowsocks users {} and {} share the same credential; billing attribution would be ambiguous",
                first_id,
                material.user.id
            );
        }
    }
    Ok(())
}

fn shadowsocks_2022_user_key(user: &PanelUser, key_len: usize) -> anyhow::Result<String> {
    if !user.password.is_empty() {
        return normalize_psk(
            &user.password,
            key_len,
            &format!("decode Shadowsocks 2022 user {} key", user.id),
        );
    }
    if !user.uuid.trim().is_empty() {
        // Match Xboard Helper::uuidToBase64, including UUID hyphens.
        let key = user
            .uuid
            .trim()
            .as_bytes()
            .get(..key_len)
            .with_context(|| {
                format!(
                    "Shadowsocks 2022 user {} UUID must contain at least {key_len} bytes",
                    user.id
                )
            })?;
        return Ok(STANDARD.encode(key));
    }
    bail!("Shadowsocks 2022 user {} is missing password/uuid", user.id)
}

fn normalize_psk(value: &str, key_len: usize, context: &str) -> anyhow::Result<String> {
    let value = value.trim();
    ensure!(!value.is_empty(), "Shadowsocks 2022 key is required");
    // Accept standard and URL-safe alphabets, padded or not;
    // re-encode canonically.
    let trimmed = value.trim_end_matches('=');
    let decoded = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .context(context.to_string())?;
    ensure!(
        decoded.len() == key_len,
        "Shadowsocks 2022 key must be exactly {key_len} bytes"
    );
    Ok(STANDARD.encode(decoded))
}

fn effective_password(user: &PanelUser) -> Option<&str> {
    // Raw password (spaces can be significant; Aerion core also
    // accepts the unambiguous trimmed form). UUID fallback is an
    // identifier and stays trimmed. 2022 PSKs go through
    // normalize_psk, which trims base64 padding/whitespace as
    // before.
    if !user.password.is_empty() {
        return Some(user.password.as_str());
    }
    let uuid = user.uuid.trim();
    if !uuid.is_empty() {
        return Some(uuid);
    }
    None
}

fn shadowsocks_udp_over_tcp(remote: &NodeConfigResponse) -> bool {
    if remote.udp_over_stream {
        return true;
    }
    matches!(
        remote
            .udp_relay_mode
            .trim()
            .to_ascii_lowercase()
            .replace(['-', '_'], "")
            .as_str(),
        "uot" | "udpovertcp" | "stream"
    ) && !is_disabled(&remote.udp_relay_mode)
}

fn speed_limit_bytes_per_second(speed_limit: i64) -> Option<u64> {
    u64::try_from(speed_limit)
        .ok()
        .filter(|limit| *limit > 0)
        .map(|limit| limit.saturating_mul(1_000_000 / 8))
}
