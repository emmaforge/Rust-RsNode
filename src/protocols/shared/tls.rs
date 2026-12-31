use anyhow::{Context, ensure};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose,
};
use std::path::PathBuf;
use tracing::warn;

use crate::acme;

#[derive(Clone, PartialEq, Eq)]
pub enum TlsMaterialSource {
    Files {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    Inline {
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
    },
    SelfSigned {
        subject_alt_names: Vec<String>,
        /// Directory the generated pair is persisted to and reused
        /// from (`<cert-state-dir>/self-signed/<name>/`), so the
        /// fingerprint stays stable across restarts (xbnode parity:
        /// persisted cert reused when valid and covering the domain).
        persist_dir: PathBuf,
    },
    Acme {
        cert_path: PathBuf,
        key_path: PathBuf,
        config: Box<acme::AcmeConfig>,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub enum EchConfigSource {
    Files { key_path: PathBuf },
    Inline { key: Vec<u8> },
}

impl std::fmt::Debug for TlsMaterialSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Files {
                cert_path,
                key_path,
            } => f
                .debug_struct("Files")
                .field("cert_path", cert_path)
                .field("key_path", key_path)
                .finish(),
            Self::Inline { .. } => {
                f.write_str("Inline { cert_pem: <redacted>, key_pem: <redacted> }")
            }
            Self::SelfSigned {
                subject_alt_names,
                persist_dir,
            } => f
                .debug_struct("SelfSigned")
                .field("subject_alt_names", subject_alt_names)
                .field("persist_dir", persist_dir)
                .finish(),
            Self::Acme {
                cert_path,
                key_path,
                ..
            } => f
                .debug_struct("Acme")
                .field("cert_path", cert_path)
                .field("key_path", key_path)
                .finish_non_exhaustive(),
        }
    }
}

impl std::fmt::Debug for EchConfigSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Files { key_path } => {
                f.debug_struct("Files").field("key_path", key_path).finish()
            }
            Self::Inline { .. } => f.write_str("Inline { key: <redacted> }"),
        }
    }
}

pub(crate) async fn load_source_materials(
    source: &TlsMaterialSource,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    match source {
        TlsMaterialSource::Files {
            cert_path,
            key_path,
        } => {
            ensure_regular_file(cert_path, "certificate")?;
            ensure_regular_file(key_path, "private key")?;
            acme::tighten_key_file_sync(key_path);
            let cert_pem =
                crate::file_read::read_capped(cert_path, crate::file_read::MAX_CERT_BYTES)
                    .await
                    .with_context(|| format!("read certificate PEM {}", cert_path.display()))?;
            let key_pem = crate::file_read::read_capped(key_path, crate::file_read::MAX_KEY_BYTES)
                .await
                .with_context(|| format!("read private key PEM {}", key_path.display()))?;
            Ok((cert_pem, key_pem))
        }
        TlsMaterialSource::Inline { cert_pem, key_pem } => {
            ensure!(
                cert_pem.len() <= crate::file_read::MAX_CERT_BYTES,
                "inline certificate PEM is too large"
            );
            ensure!(
                key_pem.len() <= crate::file_read::MAX_KEY_BYTES,
                "inline private key PEM is too large"
            );
            Ok((cert_pem.clone(), key_pem.clone()))
        }
        TlsMaterialSource::SelfSigned {
            subject_alt_names,
            persist_dir,
        } => load_or_generate_self_signed(subject_alt_names, persist_dir).await,
        TlsMaterialSource::Acme {
            cert_path,
            key_path,
            config,
        } => {
            acme::ensure_certificate(config, cert_path, key_path)
                .await
                .context("ensure ACME certificate")?;
            let cert_pem =
                crate::file_read::read_capped(cert_path, crate::file_read::MAX_CERT_BYTES)
                    .await
                    .with_context(|| {
                        format!("read ACME certificate PEM {}", cert_path.display())
                    })?;
            let key_pem = crate::file_read::read_capped(key_path, crate::file_read::MAX_KEY_BYTES)
                .await
                .with_context(|| format!("read ACME private key PEM {}", key_path.display()))?;
            Ok((cert_pem, key_pem))
        }
    }
}

/// Panel-supplied file paths may point anywhere the operator put
/// certs (xbnode parity), but must name a regular file — never a
/// device, FIFO or directory. Symlinks to regular files are fine
/// (certbot layout).
pub(crate) fn ensure_regular_file(path: &std::path::Path, what: &str) -> anyhow::Result<()> {
    let metadata =
        std::fs::metadata(path).with_context(|| format!("stat {what} file {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "{what} path {} is not a regular file",
        path.display()
    );
    Ok(())
}

async fn load_or_generate_self_signed(
    subject_alt_names: &[String],
    persist_dir: &PathBuf,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    // Serialize generation per process: concurrent builds for
    // the same names must not interleave cert/key writes into a
    // mismatched pair.
    static GENERATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _generate_guard = GENERATE_LOCK.lock().await;
    let subject_alt_names: Vec<String> = if subject_alt_names.is_empty() {
        vec!["localhost".to_string()]
    } else {
        subject_alt_names.to_vec()
    };
    let subject_alt_names = &subject_alt_names;
    let cert_path = persist_dir.join("cert.pem");
    let key_path = persist_dir.join("key.pem");
    if let (Ok(cert_pem), Ok(key_pem)) = (
        crate::file_read::read_capped(&cert_path, crate::file_read::MAX_CERT_BYTES).await,
        crate::file_read::read_capped(&key_path, crate::file_read::MAX_KEY_BYTES).await,
    ) {
        match acme::validate_persisted_self_signed(&cert_pem, &key_pem, subject_alt_names) {
            Ok(true) => {
                acme::tighten_key_file_sync(&key_path);
                return Ok((cert_pem, key_pem));
            }
            Ok(false) => {
                warn!(
                    dir = %persist_dir.display(),
                    "persisted self-signed certificate does not cover the configured names or has expired; regenerating"
                );
            }
            Err(error) => {
                warn!(
                    dir = %persist_dir.display(),
                    %error,
                    "persisted self-signed certificate is invalid; regenerating"
                );
            }
        }
    }

    // xbnode shape: P-256, CN = domain, SAN DNS/IP, serverAuth,
    // 10-year validity, backdated one hour for clock skew.
    let mut params = CertificateParams::new(subject_alt_names.to_vec())
        .context("build self-signed certificate parameters")?;
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, &subject_alt_names[0]);
    params.distinguished_name = distinguished_name;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(3650);
    let signing_key = KeyPair::generate().context("generate self-signed key")?;
    let cert = params
        .self_signed(&signing_key)
        .context("generate self-signed certificate")?;
    let cert_pem = cert.pem().into_bytes();
    let key_pem = signing_key.serialize_pem().into_bytes();
    // Persistence is best-effort (xbnode semantics): a read-only
    // state dir must not take the node down, it only loses
    // fingerprint stability.
    if let Err(error) = persist_self_signed(persist_dir, &cert_pem, &key_pem).await {
        warn!(
            dir = %persist_dir.display(),
            %error,
            "could not persist self-signed certificate; fingerprint will change on restart"
        );
    }
    Ok((cert_pem, key_pem))
}

async fn persist_self_signed(
    persist_dir: &PathBuf,
    cert_pem: &[u8],
    key_pem: &[u8],
) -> anyhow::Result<()> {
    tokio::fs::create_dir_all(persist_dir)
        .await
        .with_context(|| format!("create directory {}", persist_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Do not chmod through a symlink onto some other dir.
        if std::fs::symlink_metadata(persist_dir).is_ok_and(|meta| meta.file_type().is_dir()) {
            let _ = tokio::fs::set_permissions(persist_dir, std::fs::Permissions::from_mode(0o700))
                .await;
        }
    }
    // Key first, then cert: a crash between leaves a stale cert
    // that fails validation and regenerates, never a new cert
    // paired with an old key silently accepted.
    acme::write_atomic(&persist_dir.join("key.pem"), key_pem).await?;
    acme::write_atomic(&persist_dir.join("cert.pem"), cert_pem).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rsnode-tls-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[tokio::test]
    async fn self_signed_persists_and_is_reused() {
        let dir = temp_dir("reuse");
        let source = TlsMaterialSource::SelfSigned {
            subject_alt_names: vec!["node.example.com".to_string()],
            persist_dir: dir.clone(),
        };
        let (cert1, key1) = load_source_materials(&source).await.expect("first");
        assert!(String::from_utf8_lossy(&cert1).contains("BEGIN CERTIFICATE"));
        let (cert2, key2) = load_source_materials(&source).await.expect("second");
        assert_eq!(cert1, cert2, "persisted cert must be reused");
        assert_eq!(key1, key2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("key.pem"))
                .expect("key metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn self_signed_regenerates_when_names_change() {
        let dir = temp_dir("rename");
        let first = TlsMaterialSource::SelfSigned {
            subject_alt_names: vec!["old.example.com".to_string()],
            persist_dir: dir.clone(),
        };
        let (cert1, _) = load_source_materials(&first).await.expect("first");
        let second = TlsMaterialSource::SelfSigned {
            subject_alt_names: vec!["new.example.com".to_string()],
            persist_dir: dir.clone(),
        };
        let (cert2, _) = load_source_materials(&second).await.expect("second");
        assert_ne!(cert1, cert2, "name change must regenerate");
        let (cert3, _) = load_source_materials(&second).await.expect("third");
        assert_eq!(cert2, cert3, "regenerated cert then persists");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn self_signed_ip_san_reused() {
        let dir = temp_dir("ip");
        let source = TlsMaterialSource::SelfSigned {
            subject_alt_names: vec!["192.0.2.10".to_string()],
            persist_dir: dir.clone(),
        };
        let (cert1, _) = load_source_materials(&source).await.expect("first");
        let (cert2, _) = load_source_materials(&source).await.expect("second");
        assert_eq!(cert1, cert2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
