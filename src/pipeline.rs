use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow};
use indicatif::{ProgressBar, ProgressStyle};

use crate::config::ScanConfig;
use crate::detector::Detector;
use crate::discovery::{self, WalkEvent};
use crate::extractors;
use crate::report::CsvReportWriter;
use crate::state::{CacheOutcome, ScanCache};
use crate::types::{DiscoveredFile, Finding, ScanSummary};

const CHANNEL_CAPACITY: usize = 1024;
const CACHE_BATCH_SIZE: usize = 256;

#[derive(Debug)]
enum ReportEvent {
    FileScanned {
        path: PathBuf,
        mtime_ns: i64,
        size: u64,
        findings: Vec<Finding>,
    },
    FileSkipped {
        path: PathBuf,
        reason: String,
    },
    CacheHit,
}

pub fn run_scan(config: &ScanConfig) -> Result<ScanSummary> {
    if config.unmask {
        eprintln!(
            "WARNING: --unmask is enabled. Raw unmasked PII values will be written to {}",
            config.output_path.display()
        );
        tracing::warn!(
            output = %config.output_path.display(),
            "--unmask enabled: raw unmasked PII values will be written to CSV output"
        );
    }

    let mut cache = ScanCache::open(&config.cache_db_path)
        .with_context(|| format!("failed to open cache db at {}", config.cache_db_path.display()))?;
    let mut writer = CsvReportWriter::create(&config.output_path)
        .with_context(|| format!("failed to create CSV output at {}", config.output_path.display()))?;

    let scanned_index: Arc<HashMap<String, (i64, u64)>> = if config.rescan {
        Arc::new(HashMap::new())
    } else {
        Arc::new(cache.load_scanned_index().context("failed to load scanned index")?)
    };

    let roots = if !config.roots.is_empty() {
        config.roots.clone()
    } else {
        discovery::discover_drives(config)
    };

    let strict_mask = config.strict_mask;
    let unmask = config.unmask;

    run_scan_with_writer(config, roots, scanned_index, move |report_rx, pb_writer| {
        let mut summary = ScanSummary::default();
        let mut pending_cache = Vec::with_capacity(CACHE_BATCH_SIZE);

        while let Ok(event) = report_rx.recv() {
            match event {
                ReportEvent::FileScanned {
                    path,
                    mtime_ns,
                    size,
                    findings,
                } => {
                    summary.files_scanned += 1;
                    summary.findings_count += findings.len() as u64;

                    for finding in &findings {
                        writer.write_finding(&path, mtime_ns, finding, strict_mask, unmask)?;
                    }

                    pending_cache.push(CacheOutcome::Scanned {
                        path: path.to_string_lossy().into_owned(),
                        mtime_ns,
                        size,
                    });
                    pb_writer.inc(1);
                }
                ReportEvent::FileSkipped { path, reason } => {
                    summary.files_error_skipped += 1;
                    tracing::debug!(path = %path.display(), reason = %reason, "file skipped");
                    pending_cache.push(CacheOutcome::Skipped {
                        path: path.to_string_lossy().into_owned(),
                        reason,
                    });
                    pb_writer.inc(1);
                }
                ReportEvent::CacheHit => {
                    summary.files_cached_skipped += 1;
                    pb_writer.inc(1);
                }
            }

            if pending_cache.len() >= CACHE_BATCH_SIZE {
                cache.flush_batch(&pending_cache)?;
                pending_cache.clear();
            }
        }

        if !pending_cache.is_empty() {
            cache.flush_batch(&pending_cache)?;
        }
        writer.flush()?;
        Ok(summary)
    })
}

fn run_scan_with_writer<F>(
    config: &ScanConfig,
    roots: Vec<PathBuf>,
    scanned_index: Arc<HashMap<String, (i64, u64)>>,
    writer_fn: F,
) -> Result<ScanSummary>
where
    F: FnOnce(crossbeam_channel::Receiver<ReportEvent>, ProgressBar) -> Result<ScanSummary>
        + Send
        + 'static,
{
    let pb = create_progress_bar(config.show_progress);
    let files_discovered = Arc::new(AtomicU64::new(0));

    let (walk_tx, walk_rx) = crossbeam_channel::bounded::<WalkEvent>(CHANNEL_CAPACITY);
    let (report_tx, report_rx) = crossbeam_channel::bounded::<ReportEvent>(CHANNEL_CAPACITY);

    let pb_writer = pb.clone();
    let writer_handle = std::thread::Builder::new()
        .name("pii-report-writer".to_string())
        .spawn(move || writer_fn(report_rx, pb_writer))
        .context("failed to spawn report writer thread")?;

    let walker_roots = roots;
    let walker_config = config.clone();
    let walker_handle = std::thread::Builder::new()
        .name("pii-walker".to_string())
        .spawn(move || {
            discovery::walk_roots(&walker_roots, &walker_config, walk_tx);
        })
        .context("failed to spawn directory walker thread")?;

    let mut pool_builder = rayon::ThreadPoolBuilder::new();
    if let Some(threads) = config.threads {
        pool_builder = pool_builder.num_threads(threads);
    }
    let pool = pool_builder.build().context("failed to build Rayon worker pool")?;
    let worker_count = pool.current_num_threads();

    let rescan = config.rescan;
    pool.scope(|s| {
        for _ in 0..worker_count {
            let walk_rx = walk_rx.clone();
            let report_tx = report_tx.clone();
            let scanned_index = Arc::clone(&scanned_index);
            let files_discovered = Arc::clone(&files_discovered);

            s.spawn(move |_| {
                let detector = Detector::new();

                while let Ok(event) = walk_rx.recv() {
                    let report_event = match event {
                        WalkEvent::File(file) => {
                            files_discovered.fetch_add(1, Ordering::Relaxed);
                            let path_key = file.path.to_string_lossy();

                            if !rescan
                                && scanned_index.get(path_key.as_ref())
                                    == Some(&(file.modified_time_ns, file.size))
                            {
                                ReportEvent::CacheHit
                            } else {
                                process_file_isolated(&file, &detector)
                            }
                        }
                        WalkEvent::Skipped { path, reason } => {
                            ReportEvent::FileSkipped { path, reason }
                        }
                    };

                    if report_tx.send(report_event).is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Explicitly close both channels once all Rayon worker tasks have exited:
    // - `drop(report_tx)` lets the writer thread terminate cleanly on normal completion.
    // - `drop(walk_rx)` unblocks the walker thread if the writer exited early on an error.
    drop(report_tx);
    drop(walk_rx);

    let walker_res = walker_handle.join();
    let writer_res = writer_handle.join();

    pb.finish_and_clear();

    if walker_res.is_err() {
        return Err(anyhow!("directory walker thread panicked"));
    }

    let mut summary = writer_res.map_err(|_| anyhow!("report writer thread panicked"))??;
    summary.files_discovered = files_discovered.load(Ordering::Relaxed);

    Ok(summary)
}

fn process_file_isolated(file: &DiscoveredFile, detector: &Detector) -> ReportEvent {
    let outcome = catch_unwind(AssertUnwindSafe(|| scan_single_file(file, detector)));
    match outcome {
        Ok(Ok(findings)) => ReportEvent::FileScanned {
            path: file.path.clone(),
            mtime_ns: file.modified_time_ns,
            size: file.size,
            findings,
        },
        Ok(Err(err)) => ReportEvent::FileSkipped {
            path: file.path.clone(),
            reason: err.to_string(),
        },
        Err(panic_payload) => ReportEvent::FileSkipped {
            path: file.path.clone(),
            reason: format!("panic during extraction: {}", panic_message(&panic_payload)),
        },
    }
}

fn scan_single_file(file: &DiscoveredFile, detector: &Detector) -> Result<Vec<Finding>> {
    let extractor = extractors::extractor_for_extension(&file.extension)
        .ok_or_else(|| anyhow!("no extractor registered for extension '.{}'", file.extension))?;

    let mut seen = HashMap::new();
    extractor.extract_stream(&file.path, &mut |chunk| {
        detector.scan_chunk(&chunk, &file.extension, &mut seen);
        Ok(())
    })?;

    let mut findings: Vec<Finding> = seen.into_values().collect();
    findings.sort_by_key(|f| (f.stream_id, f.global_offset, f.pii_type));
    Ok(findings)
}

fn panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

fn create_progress_bar(show_progress: bool) -> ProgressBar {
    if !show_progress {
        return ProgressBar::hidden();
    }
    let pb = ProgressBar::new_spinner();
    let style = ProgressStyle::with_template("{spinner:.cyan} [{elapsed_precise}] {pos} files processed {msg}")
        .unwrap_or_else(|_| ProgressStyle::default_spinner());
    pb.set_style(style);
    pb.enable_steady_tick(std::time::Duration::from_millis(120));
    pb
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn run_scan_processes_files_caches_skips_errors_and_masks_output() {
        let dir = TempDir::new().expect("temp dir");
        let root = dir.path().join("data");
        fs::create_dir_all(&root).expect("create root");

        let valid_file = root.join("notes.txt");
        fs::write(
            &valid_file,
            "PAN: ABCPE1234F\nEmail: ananya.sharma@contoso-india.in\n",
        )
        .expect("write valid");

        // Corrupt DOCX passes PK\x03\x04 magic check, then fails ZIP parsing cleanly
        let corrupt_docx = root.join("corrupt.docx");
        fs::write(&corrupt_docx, b"PK\x03\x04corrupt_zip_payload").expect("write corrupt docx");

        let output_csv = dir.path().join("findings.csv");
        let cache_db = dir.path().join(".pii_scanner_cache.db");

        let mut cfg = ScanConfig::for_roots(vec![root.clone()]);
        cfg.output_path = output_csv.clone();
        cfg.cache_db_path = cache_db.clone();
        cfg.threads = Some(2);

        // Run 1: scans both discovered files; valid succeeds, corrupt is error-skipped
        let summary1 = run_scan(&cfg).expect("run 1");
        assert_eq!(summary1.files_discovered, 2);
        assert_eq!(summary1.files_scanned, 1);
        assert_eq!(summary1.files_cached_skipped, 0);
        assert_eq!(summary1.files_error_skipped, 1);
        assert_eq!(summary1.findings_count, 2);

        let csv1 = fs::read_to_string(&output_csv).expect("read csv1");
        assert!(csv1.contains("XXXXX1234X"));
        assert!(csv1.contains("a***@contoso-india.in"));
        assert!(!csv1.contains("ABCPE1234F"));
        assert!(!csv1.contains("ananya.sharma@contoso-india.in"));

        let cache = ScanCache::open(&cache_db).expect("open cache");
        let skipped = cache.load_skipped_index().expect("skipped index");
        assert!(skipped.contains_key(&corrupt_docx.to_string_lossy().into_owned()));
        drop(cache);

        // Run 2: valid file hits incremental cache; corrupt file still attempted and skipped
        let summary2 = run_scan(&cfg).expect("run 2");
        assert_eq!(summary2.files_discovered, 2);
        assert_eq!(summary2.files_scanned, 0);
        assert_eq!(summary2.files_cached_skipped, 1);
        assert_eq!(summary2.files_error_skipped, 1);
        assert_eq!(summary2.findings_count, 0);

        // Run 3: --rescan bypasses cache
        cfg.rescan = true;
        let summary3 = run_scan(&cfg).expect("run 3");
        assert_eq!(summary3.files_discovered, 2);
        assert_eq!(summary3.files_scanned, 1);
        assert_eq!(summary3.files_cached_skipped, 0);
        assert_eq!(summary3.files_error_skipped, 1);
        assert_eq!(summary3.findings_count, 2);
    }

    #[test]
    fn early_writer_error_closes_walk_rx_without_deadlock() {
        let dir = TempDir::new().expect("temp dir");
        let root = dir.path().join("many_files");
        fs::create_dir_all(&root).expect("create root");

        // Create > CHANNEL_CAPACITY (1024) files so walk_tx fills the bounded channel.
        for i in 0..1200 {
            let file_path = root.join(format!("file_{i:04}.txt"));
            fs::write(&file_path, "plain text").expect("write file");
        }

        let mut cfg = ScanConfig::for_roots(vec![root.clone()]);
        cfg.threads = Some(2);

        let (done_tx, done_rx) = crossbeam_channel::bounded(1);
        std::thread::spawn(move || {
            let res = run_scan_with_writer(
                &cfg,
                vec![root],
                Arc::new(HashMap::new()),
                |report_rx, _pb| {
                    let _ = report_rx.recv();
                    drop(report_rx);
                    Err(anyhow!("simulated early writer failure"))
                },
            );
            let _ = done_tx.send(res);
        });

        let result = done_rx
            .recv_timeout(std::time::Duration::from_secs(15))
            .expect("pipeline must not deadlock when writer exits early");
        let err = result.expect_err("expected simulated writer error to propagate");
        assert!(
            err.to_string().contains("simulated early writer failure"),
            "unexpected error: {err:#}"
        );
    }
}
