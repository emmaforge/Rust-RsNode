use anyhow::{bail, ensure};

use crate::panel::{NodeConfigResponse, PanelUser};
use crate::protocols::ProtocolKind;

pub(super) fn core_users(
    protocol: ProtocolKind,
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<Vec<::aerion::core::CoreUser>> {
    if protocol == ProtocolKind::Shadowsocks {
        return super::shadowsocks::core_users(remote, users);
    }

    let mut entries = Vec::new();
    // Reject duplicate credentials / conflicting same-id entries
    // BEFORE any listener is touched: core.replace_users would
    // fail later, after the old listener was already stopped,
    // and a shared credential bills the wrong user.
    let mut credential_owner: std::collections::HashMap<String, i64> =
        std::collections::HashMap::new();
    let mut id_limits: std::collections::HashMap<i64, (i64, i64, i64)> =
        std::collections::HashMap::new();
    for user in users {
        let limits = (user.speed_limit, user.device_limit, user.connection_limit);
        if let Some(previous) = id_limits.insert(user.id, limits)
            && previous != limits
        {
            bail!(
                "user {} appears twice with different limits; refusing ambiguous user set",
                user.id
            );
        }
        for credential in credentials_for_user(protocol, user)? {
            if let Some(owner) = credential_owner.insert(credential, user.id)
                && owner != user.id
            {
                bail!(
                    "users {owner} and {} share the same credential; billing attribution would be ambiguous",
                    user.id
                );
            }
        }
    }
    for user in users {
        for credential in credentials_for_user(protocol, user)? {
            let mut entry = ::aerion::core::CoreUser::password(user.id.to_string(), credential);
            // Panel speed_limit (Mbps) is ONE bucket shared by
            // both directions (xbnode semantics), not a per-
            // direction allowance.
            entry.speed_limit_bps = speed_limit_bytes_per_second(user.speed_limit);
            entry.max_online_ips = u64::try_from(user.device_limit)
                .ok()
                .filter(|limit| *limit > 0);
            entry.max_online_sessions = u64::try_from(user.connection_limit)
                .ok()
                .filter(|limit| *limit > 0);
            entries.push(entry);
        }
    }
    Ok(entries)
}

pub(super) fn credentials_for_server(
    protocol: ProtocolKind,
    users: &[PanelUser],
) -> anyhow::Result<Vec<String>> {
    let mut credentials = Vec::new();
    for user in users {
        credentials.extend(credentials_for_user(protocol, user)?);
    }
    Ok(credentials)
}

/// Password credential exactly as the panel/operator set it.
/// Leading/trailing spaces can be part of a password, and the
/// subscription side may carry the raw form; trimming here made
/// the raw form unauthenticatable. Aerion core stores the raw
/// credential and additionally accepts the trimmed form when it
/// is unambiguous, so both spellings authenticate. UUIDs and
/// emails are identifiers, not secrets: those stay trimmed.
fn raw_password(user: &PanelUser) -> Option<&str> {
    (!user.password.is_empty()).then_some(user.password.as_str())
}

fn credentials_for_user(protocol: ProtocolKind, user: &PanelUser) -> anyhow::Result<Vec<String>> {
    let mut credentials = Vec::new();
    match protocol {
        ProtocolKind::Anytls | ProtocolKind::Vless | ProtocolKind::Vmess | ProtocolKind::Sudoku => {
            let uuid = user.uuid.trim();
            ensure!(
                !uuid.is_empty(),
                "{} user {} is missing uuid",
                protocol.as_str(),
                user.id
            );
            credentials.push(uuid.to_string());
        }
        ProtocolKind::Flux => {
            let uuid = user.uuid.trim();
            if !uuid.is_empty() {
                credentials.push(uuid.to_string());
            } else {
                let password = raw_password(user)
                    .ok_or_else(|| anyhow::anyhow!("flux user {} is missing uuid", user.id))?;
                credentials.push(password.to_string());
            }
        }
        ProtocolKind::Hysteria => {
            // Both versions authenticate with the UUID (Hy1
            // `auth_str`, Hy2 password); a distinct panel password
            // is accepted as an additional credential.
            if let Some(password) = raw_password(user) {
                push_unique_credential(&mut credentials, password);
            }
            push_unique_credential(&mut credentials, user.uuid.trim());
            ensure!(
                !credentials.is_empty(),
                "hysteria user {} is missing password/uuid",
                user.id
            );
        }
        ProtocolKind::Socks | ProtocolKind::Http => {
            // Panel shape: username == password == UUID (the
            // subscription password). A password-only user (no
            // UUID) uses the password for both halves.
            let uuid = user.uuid.trim();
            let credential = if !uuid.is_empty() {
                uuid
            } else {
                raw_password(user).unwrap_or_default()
            };
            ensure!(
                !credential.is_empty(),
                "{} user {} is missing uuid",
                protocol.as_str(),
                user.id
            );
            credentials.push(credential.to_string());
        }
        ProtocolKind::Mieru => {
            let identity = mieru_identity(user).ok_or_else(|| {
                anyhow::anyhow!("Mieru user {} is missing password/uuid", user.id)
            })?;
            credentials.push(identity.to_string());
        }
        ProtocolKind::Naive => {
            credentials.push(naive_credential(user)?);
        }
        ProtocolKind::Trojan => {
            let credential = trojan_password(user)
                .ok_or_else(|| anyhow::anyhow!("Trojan user {} is missing uuid", user.id))?;
            credentials.push(credential.to_string());
        }
        ProtocolKind::Tuic => {
            let uuid = user.uuid.trim();
            ensure!(!uuid.is_empty(), "TUIC user {} is missing uuid", user.id);
            credentials.push(uuid.to_string());
        }
        ProtocolKind::Shadowsocks => bail!("Shadowsocks users require node config"),
    }
    Ok(credentials)
}

fn push_unique_credential(credentials: &mut Vec<String>, value: &str) {
    if !value.is_empty() && !credentials.iter().any(|credential| credential == value) {
        credentials.push(value.to_string());
    }
}

pub(super) fn split_primary(mut credentials: Vec<String>) -> anyhow::Result<(String, Vec<String>)> {
    ensure!(
        !credentials.is_empty(),
        "Aerion server requires at least one user credential"
    );
    let first = credentials.remove(0);
    Ok((first, credentials))
}

fn trojan_password(user: &PanelUser) -> Option<&str> {
    let uuid = user.uuid.trim();
    (!uuid.is_empty()).then_some(uuid)
}

pub(super) fn mieru_identity(user: &PanelUser) -> Option<&str> {
    let uuid = user.uuid.trim();
    if uuid.is_empty() {
        raw_password(user)
    } else {
        Some(uuid)
    }
}

fn naive_credential(user: &PanelUser) -> anyhow::Result<String> {
    // Canonicalize like standalone validation's duplicate check
    // (trim + ASCII-lowercase): the email is the Naive username
    // clients present lowercased, so `Alice@x` stored verbatim
    // never matched a client's `alice@x` and billing attribution
    // keys on this exact string. Password stays raw.
    let username = user.email.trim().to_ascii_lowercase();
    ensure!(
        !username.is_empty(),
        "Naive user {} is missing email (Naive username cannot be inferred from uuid)",
        user.id
    );
    let password = raw_password(user)
        .ok_or_else(|| anyhow::anyhow!("Naive user {} is missing password", user.id))?;
    Ok(format!("{username}:{password}"))
}
fn speed_limit_bytes_per_second(speed_limit: i64) -> Option<u64> {
    u64::try_from(speed_limit)
        .ok()
        .filter(|limit| *limit > 0)
        .map(|limit| limit.saturating_mul(1_000_000 / 8))
}

#[cfg(test)]
mod naive_credential_tests {
    use super::*;

    #[test]
    fn naive_email_username_is_lowercased_password_stays_raw() {
        let user = PanelUser {
            id: 7,
            email: "  Alice@Example.COM ".into(),
            password: " PassWord ".into(),
            ..PanelUser::default()
        };
        assert_eq!(
            naive_credential(&user).expect("credential"),
            "alice@example.com: PassWord "
        );
        // Two spellings of one mailbox canonicalize identically,
        // matching standalone validation's duplicate check.
        let other = PanelUser {
            email: "alice@example.com".into(),
            ..user.clone()
        };
        assert_eq!(
            naive_credential(&other).expect("credential"),
            naive_credential(&user).expect("credential")
        );
    }
}
