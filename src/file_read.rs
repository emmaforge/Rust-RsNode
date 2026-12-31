//! Size-capped local file reads with a metadata pre-check.
//!
//! Several local paths are panel- or operator-influenced
//! (custom_config, local rule-set files, certificate/key paths,
//! the managed instance config and its receipt, xboard
//! traffic recovery records)
//! and were read whole with `tokio::fs::read` before any size
//! check — a multi-GB file at one of those paths would be
//! allocated in full before the existing cap rejected it (or,
//! for rule-sets and certs, with no cap at all). The pre-check
//! stats the file first and refuses oversize files without
//! reading them; the capped streaming read then enforces the
//! same limit against a file that grows between stat and read.

use std::io;
use std::path::Path;
use tokio::io::AsyncReadExt;

/// Certificate PEM cap (a full chain is tens of KiB).
pub(crate) const MAX_CERT_BYTES: usize = 1024 * 1024;
/// Private-key PEM cap (RSA-4096 PKCS#8 is ~3.2 KiB).
pub(crate) const MAX_KEY_BYTES: usize = 256 * 1024;
/// Instance/custom config cap, matching the existing YAML and
/// custom_config limits.
pub(crate) const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
/// Managed-configuration receipt cap: a panel binding plus two
/// fixed status strings, written by this process. 256 KiB is
/// orders of magnitude above any legitimate receipt.
pub(crate) const MAX_RECEIPT_BYTES: usize = 256 * 1024;
/// Google service-account JSON cap: the file is a handful of
/// fields plus one RSA private key (a few KiB total). Same
/// 256 KiB ceiling as other key material.
pub(crate) const MAX_SERVICE_ACCOUNT_BYTES: usize = 256 * 1024;

fn check_metadata(path: &Path, metadata: &std::fs::Metadata, limit: usize) -> io::Result<()> {
    if !metadata.is_file() {
        // Never open a FIFO/device here: opening one can block
        // forever, and every caller expects a regular file.
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file {} is not a regular file", path.display()),
        ));
    }
    if metadata.len() > limit as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file {} is {} bytes, exceeding the {limit} byte cap",
                path.display(),
                metadata.len()
            ),
        ));
    }
    Ok(())
}

pub(crate) async fn read_capped(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    // Pre-check: refuse before allocating anything.
    let metadata = tokio::fs::metadata(path).await?;
    check_metadata(path, &metadata, limit)?;
    // Open non-blocking and re-check the opened file: a path
    // swapped for a FIFO between stat and open must not block
    // forever (O_NONBLOCK makes FIFO open return immediately,
    // then the fstat check rejects it).
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK);
    let file = options.open(path).await?;
    check_metadata(path, &file.metadata().await?, limit)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    // limit+1 so growth after the stat is detected, not truncated.
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file {} exceeds the {limit} byte cap", path.display()),
        ));
    }
    Ok(bytes)
}

/// audit24 L06: bounded prefix read for fingerprinting --
/// regular-file check like read_capped, but an oversize file
/// returns (len, first `limit` bytes) instead of an error, so
/// two different oversize files do not both fingerprint None.
pub(crate) async fn read_prefix_capped(path: &Path, limit: usize) -> io::Result<(u64, Vec<u8>)> {
    let metadata = tokio::fs::metadata(path).await?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file {} is not a regular file", path.display()),
        ));
    }
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK);
    let file = options.open(path).await?;
    let opened = file.metadata().await?;
    if !opened.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file {} is not a regular file", path.display()),
        ));
    }
    let mut bytes = Vec::with_capacity((opened.len() as usize).min(limit));
    file.take(limit as u64).read_to_end(&mut bytes).await?;
    Ok((opened.len(), bytes))
}

pub(crate) async fn read_to_string_capped(path: &Path, limit: usize) -> io::Result<String> {
    let bytes = read_capped(path, limit).await?;
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Synchronous twin of [`read_to_string_capped`] for the few
/// sync read paths (the Google service-account key file is
/// resolved while building a DNS provider). Same guarantees:
/// regular-file + size pre-check before opening, and the
/// streaming read is capped at limit+1 so a file that grows
/// between stat and read is refused, not truncated.
pub(crate) fn read_to_string_capped_sync(path: &Path, limit: usize) -> io::Result<String> {
    use std::io::Read;
    let metadata = std::fs::metadata(path)?;
    check_metadata(path, &metadata, limit)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    check_metadata(path, &file.metadata()?, limit)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file {} exceeds the {limit} byte cap", path.display()),
        ));
    }
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversize_file_is_refused_by_precheck() {
        let dir = std::env::temp_dir().join(format!("rsnode-file-read-{}", std::process::id()));
        tokio::fs::create_dir_all(&dir).await.expect("mkdir");
        let path = dir.join("big.bin");
        tokio::fs::write(&path, vec![0u8; 4096])
            .await
            .expect("write");
        let error = read_capped(&path, 1024).await.expect_err("must refuse");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("exceeding"), "{error}");
        // At/under the cap reads normally; missing file keeps its
        // NotFound kind so callers' existing handling still works.
        assert_eq!(read_capped(&path, 4096).await.expect("read").len(), 4096);
        let missing = read_capped(&dir.join("nope"), 1024)
            .await
            .expect_err("missing");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        // A directory is not a regular file and is refused
        // without being opened.
        let dir_error = read_capped(&dir, 1024).await.expect_err("dir refused");
        assert_eq!(dir_error.kind(), io::ErrorKind::InvalidData);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn sync_capped_read_enforces_regular_file_and_cap() {
        let dir =
            std::env::temp_dir().join(format!("rsnode-file-read-sync-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("key.json");
        std::fs::write(&path, vec![b'x'; 4096]).expect("write");
        let error = read_to_string_capped_sync(&path, 1024).expect_err("must refuse oversize");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("exceeding"), "{error}");
        assert_eq!(
            read_to_string_capped_sync(&path, 4096).expect("read").len(),
            4096
        );
        let dir_error = read_to_string_capped_sync(&dir, 4096).expect_err("dir refused");
        assert_eq!(dir_error.kind(), io::ErrorKind::InvalidData);
        let missing = read_to_string_capped_sync(&dir.join("nope"), 1024).expect_err("missing");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
