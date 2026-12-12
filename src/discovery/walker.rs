use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::Sender;
use ignore::{WalkBuilder, WalkState};

use crate::config::ScanConfig;
use crate::types::DiscoveredFile;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkEvent {
    File(DiscoveredFile),
    Skipped { path: PathBuf, reason: String },
}

pub fn walk_roots(roots: &[PathBuf], config: &ScanConfig, walk_tx: Sender<WalkEvent>) {
    let config = Arc::new(config.clone());
    let self_scan_exclusions = Arc::new(build_self_scan_exclusions(&config));

    for root in roots {
        let mut builder = WalkBuilder::new(root);
        builder
            .follow_links(false)
            .hidden(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .ignore(false)
            .parents(true)
            .add_custom_ignore_filename(".scannerignore");

        if let Some(threads) = config.threads {
            builder.threads(threads);
        }

        if let Some(extra_ignore) = &config.extra_ignore_file
            && let Some(err) = builder.add_ignore(extra_ignore)
        {
            tracing::warn!(
                path = %extra_ignore.display(),
                error = %err,
                "failed to load extra ignore file"
            );
        }

        let root_for_filter = root.clone();
        let config_for_filter = Arc::clone(&config);
        let self_excl_for_filter = Arc::clone(&self_scan_exclusions);
        builder.filter_entry(move |entry| {
            if is_self_scan_target(entry.path(), &self_excl_for_filter) {
                return false;
            }
            if entry.depth() == 0 {
                return true;
            }
            !config_for_filter.is_excluded_path(&root_for_filter, entry.path())
        });

        let walker = builder.build_parallel();
        walker.run(|| {
            let tx = walk_tx.clone();
            let cfg = Arc::clone(&config);
            let self_excl = Arc::clone(&self_scan_exclusions);

            Box::new(move |entry_result| match entry_result {
                Ok(entry) => {
                    let path = entry.path();
                    if is_self_scan_target(path, &self_excl) {
                        return WalkState::Continue;
                    }

                    let Some(file_type) = entry.file_type() else {
                        return WalkState::Continue;
                    };
                    if !file_type.is_file() {
                        return WalkState::Continue;
                    }

                    let Some(ext) = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.to_ascii_lowercase())
                    else {
                        return WalkState::Continue;
                    };
                    if !cfg.is_extension_allowed(&ext) {
                        return WalkState::Continue;
                    }

                    let metadata = match entry.metadata() {
                        Ok(m) => m,
                        Err(err) => {
                            if tx
                                .send(WalkEvent::Skipped {
                                    path: path.to_path_buf(),
                                    reason: format!("metadata error: {err}"),
                                })
                                .is_err()
                            {
                                return WalkState::Quit;
                            }
                            return WalkState::Continue;
                        }
                    };

                    if !metadata.is_file() {
                        return WalkState::Continue;
                    }

                    let size = metadata.len();
                    if size == 0 || size > cfg.max_file_size {
                        return WalkState::Continue;
                    }

                    let modified_time_ns = match metadata.modified() {
                        Ok(mtime) => system_time_to_unix_ns(mtime),
                        Err(err) => {
                            if tx
                                .send(WalkEvent::Skipped {
                                    path: path.to_path_buf(),
                                    reason: format!("modified time error: {err}"),
                                })
                                .is_err()
                            {
                                return WalkState::Quit;
                            }
                            return WalkState::Continue;
                        }
                    };

                    match validate_magic_bytes(path, &ext) {
                        Ok(true) => {
                            let discovered = DiscoveredFile {
                                path: path.to_path_buf(),
                                extension: ext,
                                size,
                                modified_time_ns,
                            };
                            if tx.send(WalkEvent::File(discovered)).is_err() {
                                return WalkState::Quit;
                            }
                        }
                        Ok(false) => {}
                        Err(err) => {
                            if tx
                                .send(WalkEvent::Skipped {
                                    path: path.to_path_buf(),
                                    reason: format!("header read error: {err}"),
                                })
                                .is_err()
                            {
                                return WalkState::Quit;
                            }
                        }
                    }

                    WalkState::Continue
                }
                Err(err) => {
                    let mut extracted = Vec::new();
                    collect_error_paths(&err, &mut extracted);
                    if extracted.is_empty() {
                        tracing::warn!(error = %err, "directory traversal error");
                    } else {
                        for (path, reason) in extracted {
                            if tx.send(WalkEvent::Skipped { path, reason }).is_err() {
                                return WalkState::Quit;
                            }
                        }
                    }
                    WalkState::Continue
                }
            })
        });
    }

    drop(walk_tx);
}

pub fn validate_magic_bytes(path: &Path, ext: &str) -> std::io::Result<bool> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 512];
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let slice = &buf[..total];
    if slice.is_empty() {
        return Ok(false);
    }

    Ok(validate_magic_bytes_slice(slice, ext))
}

pub(crate) fn validate_magic_bytes_slice(slice: &[u8], ext: &str) -> bool {
    if slice.is_empty() {
        return false;
    }

    let kind = infer::get(slice);
    let ext_lower = ext.to_ascii_lowercase();

    match ext_lower.as_str() {
        "txt" | "csv" | "tsv" | "json" | "xml" | "log" | "md" | "eml" => {
            let has_utf16_bom =
                slice.starts_with(&[0xFF, 0xFE]) || slice.starts_with(&[0xFE, 0xFF]);
            if !has_utf16_bom && slice.contains(&0x00) {
                return false;
            }
            if let Some(k) = kind
                && k.matcher_type() != infer::MatcherType::Text
            {
                return false;
            }
            true
        }
        "docx" | "pptx" | "xlsx" => {
            slice.starts_with(b"PK\x03\x04")
                || kind.is_some_and(|k| {
                    k.mime_type() == "application/zip"
                        || k.mime_type()
                            .starts_with("application/vnd.openxmlformats-officedocument.")
                })
        }
        "xls" => {
            slice.starts_with(b"\xD0\xCF\x11\xE0")
                || kind.is_some_and(|k| {
                    k.mime_type() == "application/vnd.ms-excel"
                        || k.matcher_type() == infer::MatcherType::Text
                })
                || (kind.is_none() && !slice.contains(&0x00))
        }
        "pdf" => {
            slice.starts_with(b"%PDF-") || kind.is_some_and(|k| k.mime_type() == "application/pdf")
        }
        _ => false,
    }
}

fn system_time_to_unix_ns(mtime: SystemTime) -> i64 {
    match mtime.duration_since(UNIX_EPOCH) {
        Ok(dur) => dur.as_nanos().min(i64::MAX as u128) as i64,
        Err(err) => {
            let dur = err.duration();
            -(dur.as_nanos().min(i64::MAX as u128) as i64)
        }
    }
}

fn collect_error_paths(err: &ignore::Error, out: &mut Vec<(PathBuf, String)>) {
    match err {
        ignore::Error::Partial(errs) => {
            for inner in errs {
                collect_error_paths(inner, out);
            }
        }
        ignore::Error::WithPath { path, err: inner } => {
            if matches!(inner.as_ref(), ignore::Error::Partial(_)) {
                collect_error_paths(inner, out);
            } else {
                out.push((path.clone(), err.to_string()));
            }
        }
        ignore::Error::WithDepth { err: inner, .. }
        | ignore::Error::WithLineNumber { err: inner, .. } => {
            collect_error_paths(inner, out);
        }
        ignore::Error::Loop { child, .. } => {
            out.push((child.clone(), err.to_string()));
        }
        ignore::Error::Io(_)
        | ignore::Error::Glob { .. }
        | ignore::Error::UnrecognizedFileType(_)
        | ignore::Error::InvalidDefinition => {}
    }
}

fn build_self_scan_exclusions(config: &ScanConfig) -> HashSet<String> {
    let mut targets = HashSet::new();
    insert_normalized_variants(&config.output_path, &mut targets);
    insert_normalized_variants(&config.cache_db_path, &mut targets);

    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = config.cache_db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        insert_normalized_variants(Path::new(&sidecar), &mut targets);
    }

    targets
}

fn insert_normalized_variants(path: &Path, out: &mut HashSet<String>) {
    if let Some(key) = normalize_lexical_key(path) {
        out.insert(key);
    }
    if let Some(key) = normalize_canonical_key(path) {
        out.insert(key);
    }
}

fn is_self_scan_target(path: &Path, exclusions: &HashSet<String>) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    if let Some(key) = normalize_lexical_key(path)
        && exclusions.contains(&key)
    {
        return true;
    }
    if let Some(key) = normalize_canonical_key(path)
        && exclusions.contains(&key)
    {
        return true;
    }
    false
}

fn normalize_lexical_key(path: &Path) -> Option<String> {
    let abs = std::path::absolute(path).ok()?;
    Some(format_comparable_key(&abs))
}

fn normalize_canonical_key(path: &Path) -> Option<String> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(format_comparable_key(&canon));
    }

    // For not-yet-created files (e.g. output CSV or SQLite -wal/-shm/-journal sidecars),
    // canonicalize the deepest existing ancestor and append the remaining relative tail.
    let abs = std::path::absolute(path).ok()?;
    let mut tail_parts = Vec::new();
    let mut cursor = abs.as_path();

    while !cursor.exists() {
        let name = cursor.file_name()?;
        tail_parts.push(name.to_os_string());
        cursor = cursor.parent()?;
    }

    let mut resolved = std::fs::canonicalize(cursor).ok()?;
    for part in tail_parts.into_iter().rev() {
        resolved.push(part);
    }
    Some(format_comparable_key(&resolved))
}

fn format_comparable_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = if cfg!(windows) {
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{unc}")
        } else if let Some(local) = raw.strip_prefix(r"\\?\") {
            local.to_string()
        } else {
            raw.into_owned()
        }
    } else {
        raw.into_owned()
    };

    if cfg!(windows) {
        stripped.replace('/', "\\").to_ascii_lowercase()
    } else {
        stripped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn magic_bytes_rejects_pe_binary_as_txt_and_pdf_and_accepts_valid_formats() {
        let dir = TempDir::new().expect("temp dir");

        let mut pe_bytes = vec![b'M', b'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00];
        pe_bytes.resize(128, 0x00);

        let fake_txt = dir.path().join("renamed.txt");
        let fake_pdf = dir.path().join("renamed.pdf");
        fs::write(&fake_txt, &pe_bytes).expect("write fake txt");
        fs::write(&fake_pdf, &pe_bytes).expect("write fake pdf");

        assert!(!validate_magic_bytes(&fake_txt, "txt").expect("check fake txt"));
        assert!(!validate_magic_bytes(&fake_pdf, "pdf").expect("check fake pdf"));

        let real_txt = dir.path().join("notes.txt");
        fs::write(&real_txt, "Aadhaar test line\n").expect("write real txt");
        assert!(validate_magic_bytes(&real_txt, "txt").expect("check real txt"));

        let utf16_txt = dir.path().join("utf16.txt");
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend_from_slice(b"A\x00B\x00");
        fs::write(&utf16_txt, utf16).expect("write utf16 txt");
        assert!(validate_magic_bytes(&utf16_txt, "txt").expect("check utf16 txt"));

        let real_docx = dir.path().join("doc.docx");
        fs::write(&real_docx, b"PK\x03\x04\x14\x00\x00\x00").expect("write real docx");
        assert!(validate_magic_bytes(&real_docx, "docx").expect("check real docx"));
        assert!(validate_magic_bytes(&real_docx, "xlsx").expect("check real xlsx"));
        assert!(validate_magic_bytes(&real_docx, "pptx").expect("check real pptx"));

        let fake_docx = dir.path().join("bad.docx");
        fs::write(&fake_docx, b"plain text not zip").expect("write fake docx");
        assert!(!validate_magic_bytes(&fake_docx, "docx").expect("check fake docx"));

        let real_pdf = dir.path().join("doc.pdf");
        fs::write(&real_pdf, b"%PDF-1.4\n1 0 obj\n").expect("write real pdf");
        assert!(validate_magic_bytes(&real_pdf, "pdf").expect("check real pdf"));

        let ole_xls = dir.path().join("old.xls");
        fs::write(&ole_xls, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1").expect("write ole xls");
        assert!(validate_magic_bytes(&ole_xls, "xls").expect("check ole xls"));
    }

    #[test]
    fn walk_roots_respects_relative_exclusions_scannerignore_and_never_prunes_root() {
        let dir = TempDir::new().expect("temp dir");
        // Put the scan root under a subdir named AppData/Local/Temp to ensure depth==0 is never pruned
        let scan_root = dir.path().join("AppData").join("Local").join("Temp");
        fs::create_dir_all(scan_root.join(".git")).expect("create .git");
        fs::create_dir_all(scan_root.join("node_modules")).expect("create node_modules");
        fs::create_dir_all(scan_root.join("docs")).expect("create docs");

        fs::write(scan_root.join(".scannerignore"), "*.ignored.txt\nsecret_dir/\n")
            .expect("write .scannerignore");
        fs::create_dir_all(scan_root.join("secret_dir")).expect("create secret_dir");

        fs::write(scan_root.join(".git").join("config.txt"), "ignored git").expect("write git");
        fs::write(
            scan_root.join("node_modules").join("pkg.json"),
            "{\"a\":1}",
        )
        .expect("write node_modules");
        fs::write(scan_root.join("skip.ignored.txt"), "ignored pattern").expect("write ignored");
        fs::write(
            scan_root.join("secret_dir").join("hidden.txt"),
            "ignored dir",
        )
        .expect("write secret");
        fs::write(scan_root.join("empty.txt"), "").expect("write empty");
        fs::write(scan_root.join("docs").join("valid.txt"), "hello world").expect("write valid");
        fs::write(scan_root.join("docs").join("image.png"), b"\x89PNG\r\n\x1a\n")
            .expect("write png");

        let output_csv = scan_root.join("pii_findings.csv");
        let cache_db = scan_root.join(".pii_scanner_cache.db");
        let cache_wal = scan_root.join(".pii_scanner_cache.db-wal");
        fs::write(&output_csv, "header\n").expect("write output csv");
        fs::write(&cache_db, "sqlite").expect("write cache db");
        fs::write(&cache_wal, "wal").expect("write cache wal");

        let mut cfg = ScanConfig::for_roots(vec![scan_root.clone()]);
        cfg.output_path = output_csv;
        cfg.cache_db_path = cache_db;

        let (tx, rx) = crossbeam_channel::bounded(64);
        walk_roots(&[scan_root.clone()], &cfg, tx);

        let events: Vec<WalkEvent> = rx.iter().collect();
        let discovered_paths: Vec<PathBuf> = events
            .iter()
            .filter_map(|e| match e {
                WalkEvent::File(f) => Some(f.path.clone()),
                WalkEvent::Skipped { .. } => None,
            })
            .collect();

        assert_eq!(discovered_paths, vec![scan_root.join("docs").join("valid.txt")]);

        // Also test .txt-extension cache_db_path + sidecars so extension filtering alone can't mask self-exclusion
        let txt_cache = scan_root.join("self_cache.txt");
        let txt_cache_wal = scan_root.join("self_cache.txt-wal");
        let txt_cache_shm = scan_root.join("self_cache.txt-shm");
        let txt_cache_journal = scan_root.join("self_cache.txt-journal");
        fs::write(&txt_cache, "cache content").expect("write txt cache");
        fs::write(&txt_cache_wal, "wal content").expect("write txt cache wal");
        fs::write(&txt_cache_shm, "shm content").expect("write txt cache shm");
        fs::write(&txt_cache_journal, "journal content").expect("write txt cache journal");
        // Test allowed-extension sidecar exclusion using a .txt cache path (plus verify .db sidecars)
        cfg.cache_db_path = txt_cache;

        let (tx2, rx2) = crossbeam_channel::bounded(64);
        walk_roots(&[scan_root.clone()], &cfg, tx2);
        let discovered_paths2: Vec<PathBuf> = rx2
            .iter()
            .filter_map(|e| match e {
                WalkEvent::File(f) => Some(f.path),
                WalkEvent::Skipped { .. } => None,
            })
            .collect();
        assert_eq!(
            discovered_paths2,
            vec![scan_root.join("docs").join("valid.txt")]
        );
    }

    #[test]
    fn walk_roots_respects_extra_ignore_file_and_max_size() {
        let dir = TempDir::new().expect("temp dir");
        let root = dir.path().join("root");
        fs::create_dir_all(&root).expect("create root");
        fs::write(root.join("keep.txt"), "hello").expect("write keep");
        fs::write(root.join("skip_extra.txt"), "secret").expect("write skip_extra");
        fs::write(root.join("too_big.txt"), "0123456789abcdef").expect("write too_big");

        let extra_ignore = dir.path().join("custom.ignore");
        fs::write(&extra_ignore, "skip_extra.txt\n").expect("write extra ignore");

        let mut cfg = ScanConfig::for_roots(vec![root.clone()]);
        cfg.extra_ignore_file = Some(extra_ignore);
        cfg.max_file_size = 10;

        let (tx, rx) = crossbeam_channel::bounded(32);
        walk_roots(&[root.clone()], &cfg, tx);

        let discovered: Vec<PathBuf> = rx
            .iter()
            .filter_map(|e| match e {
                WalkEvent::File(f) => Some(f.path),
                WalkEvent::Skipped { .. } => None,
            })
            .collect();
        assert_eq!(discovered, vec![root.join("keep.txt")]);
    }

    #[test]
    fn walk_roots_emits_skipped_for_nonexistent_root() {
        let dir = TempDir::new().expect("temp dir");
        let missing = dir.path().join("does_not_exist");
        let cfg = ScanConfig::for_roots(vec![missing.clone()]);

        let (tx, rx) = crossbeam_channel::bounded(16);
        walk_roots(&[missing.clone()], &cfg, tx);

        let events: Vec<WalkEvent> = rx.iter().collect();
        assert!(
            events.iter().any(|e| matches!(e, WalkEvent::Skipped { path, .. } if path == &missing)),
            "expected Skipped event for missing root, got {events:?}"
        );
    }
}
