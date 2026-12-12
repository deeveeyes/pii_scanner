mod common;

use std::collections::HashSet;
use std::fs;
use std::process::Command;
use std::thread;
use std::time::Duration;

use pii_scanner::config::ScanConfig;
use pii_scanner::run_scan;
use pii_scanner::state::ScanCache;
use tempfile::TempDir;

#[test]
fn full_end_to_end_scan_across_all_formats_exclusions_and_magic_bytes() {
    let dir = TempDir::new().expect("temp dir");
    let root = dir.path().join("workspace");
    fs::create_dir_all(&root).expect("create root");

    let aadhaar = common::synthetic_aadhaar_spaced("23456789012");
    let aadhaar_last4 = &aadhaar[aadhaar.len() - 4..];

    // 1. Supported valid fixtures across all 7 formats
    common::write_text_file(
        &root.join("notes.txt"),
        &format!("Aadhaar: {aadhaar}\nDOB: 15/08/1995\n"),
    );
    common::write_text_file(
        &root.join("employees.csv"),
        "name,pan,mobile\nAnanya,ABCPE1234F,+91 9876501234\n",
    );
    common::write_text_file(
        &root.join("app.log"),
        "2025-01-01 INFO user=ananya.sharma@contoso-india.in\n",
    );
    common::write_synthetic_docx(
        &root.join("profile.docx"),
        &aadhaar[..5],
        &aadhaar[5..],
        "ABCPH5678K",
        "+91 9820198201",
    );
    common::write_synthetic_pptx(
        &root.join("deck.pptx"),
        "Slide One PAN ABCPF9999G",
        "Slide Two Email ops+alerts@acme.co.in",
    );
    common::write_synthetic_xlsx(&root.join("sheet.xlsx"), "ABCPA1111B", 9811223344, 34926);
    common::write_synthetic_pdf(
        &root.join("records.pdf"),
        "Page One PAN ABCPC2222D",
        "Page Two DOB 15/08/1995",
    );

    // 2. Default excluded directories (.git/, node_modules/, target/)
    common::write_text_file(&root.join(".git").join("secret.txt"), "PAN: ABCPE1234F\n");
    common::write_text_file(
        &root.join("node_modules").join("pkg").join("info.txt"),
        "Email: leaked@contoso-india.in\n",
    );
    common::write_text_file(
        &root.join("target").join("debug.log"),
        "PAN: ABCPE1234F\n",
    );

    // 3. .scannerignore exclusions
    common::write_text_file(&root.join(".scannerignore"), "*.ignored.txt\nignored_dir/\n");
    common::write_text_file(&root.join("skip.ignored.txt"), "PAN: ABCPE1234F\n");
    common::write_text_file(
        &root.join("ignored_dir").join("hidden.txt"),
        "Email: hidden@contoso-india.in\n",
    );

    // 4. Misnamed MZ PE binaries saved as .txt and .pdf
    let pe_bytes = common::dummy_pe_binary_bytes();
    fs::write(root.join("renamed.txt"), &pe_bytes).expect("write renamed.txt");
    fs::write(root.join("renamed.pdf"), &pe_bytes).expect("write renamed.pdf");

    let output_csv = dir.path().join("pii_findings.csv");
    let cache_db = dir.path().join(".pii_scanner_cache.db");

    let mut cfg = ScanConfig::for_roots(vec![root]);
    cfg.output_path = output_csv.clone();
    cfg.cache_db_path = cache_db;
    cfg.threads = Some(2);

    let summary = run_scan(&cfg).expect("run full scan");
    assert_eq!(summary.files_discovered, 7);
    assert_eq!(summary.files_scanned, 7);
    assert_eq!(summary.files_cached_skipped, 0);
    assert_eq!(summary.files_error_skipped, 0);
    assert!(summary.findings_count >= 13);

    let rows = common::read_csv_findings(&output_csv);
    assert_eq!(rows.len() as u64, summary.findings_count);

    let file_names: HashSet<&str> = rows.iter().map(|r| r.file_name.as_str()).collect();
    for expected in [
        "notes.txt",
        "employees.csv",
        "app.log",
        "profile.docx",
        "deck.pptx",
        "sheet.xlsx",
        "records.pdf",
    ] {
        assert!(file_names.contains(expected), "missing findings for {expected}");
    }
    for excluded in [
        "secret.txt",
        "info.txt",
        "debug.log",
        "skip.ignored.txt",
        "hidden.txt",
        "renamed.txt",
        "renamed.pdf",
    ] {
        assert!(!file_names.contains(excluded), "unexpected findings for {excluded}");
    }

    // Verify masked values and location tracking across formats
    assert!(rows.iter().any(|r| {
        r.file_name == "notes.txt"
            && r.pii_type == "Aadhaar"
            && r.masked_value == format!("XXXX-XXXX-{aadhaar_last4}")
            && r.location.starts_with("Lines ")
    }));
    assert!(rows.iter().any(|r| {
        r.file_name == "notes.txt"
            && r.pii_type == "DOB"
            && r.masked_value == "XX/XX/1995"
    }));
    assert!(rows.iter().any(|r| {
        r.file_name == "employees.csv"
            && r.pii_type == "PAN"
            && r.masked_value == "XXXXX1234X"
    }));
    assert!(rows.iter().any(|r| {
        r.file_name == "employees.csv"
            && r.pii_type == "Mobile"
            && r.masked_value == "XXXXXX1234"
    }));
    assert!(rows.iter().any(|r| {
        r.file_name == "app.log"
            && r.pii_type == "Email"
            && r.masked_value == "a***@contoso-india.in"
    }));
    assert!(rows.iter().any(|r| {
        r.file_name == "profile.docx" && r.location == "Document"
    }));
    assert!(rows.iter().any(|r| {
        r.file_name == "profile.docx" && r.location == "Header (word/header1.xml)"
    }));
    assert!(rows.iter().any(|r| {
        r.file_name == "deck.pptx" && r.location == "Slide 1"
    }));
    assert!(rows.iter().any(|r| {
        r.file_name == "deck.pptx" && r.location == "Slide 2"
    }));
    assert!(rows.iter().any(|r| {
        r.file_name == "sheet.xlsx" && r.location == "Sheet: Employees"
    }));
    assert!(rows.iter().any(|r| {
        r.file_name == "records.pdf" && r.location == "Page 1"
    }));
    assert!(rows.iter().any(|r| {
        r.file_name == "records.pdf" && r.location == "Page 2"
    }));

    // Raw PII must never appear in default masked CSV
    let raw_csv = fs::read_to_string(&output_csv).expect("read raw csv");
    for raw_pii in [
        aadhaar.as_str(),
        "ABCPE1234F",
        "ananya.sharma@contoso-india.in",
        "9876501234",
        "15/08/1995",
    ] {
        assert!(!raw_csv.contains(raw_pii), "raw PII leaked in masked CSV: {raw_pii}");
    }
}

#[test]
fn incremental_sqlite_cache_skips_unchanged_rescans_modified_and_honors_rescan_flag() {
    let dir = TempDir::new().expect("temp dir");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).expect("create root");

    let file_a = common::write_text_file(&root.join("a.txt"), "PAN: ABCPE1234F\n");
    let _file_b = common::write_text_file(
        &root.join("b.txt"),
        "Email: ananya.sharma@contoso-india.in\n",
    );

    let output_csv = dir.path().join("out.csv");
    let cache_db = dir.path().join(".pii_scanner_cache.db");

    let mut cfg = ScanConfig::for_roots(vec![root]);
    cfg.output_path = output_csv.clone();
    cfg.cache_db_path = cache_db.clone();
    cfg.threads = Some(2);

    // Run 1: populates scanned_files
    let s1 = run_scan(&cfg).expect("run 1");
    assert_eq!(s1.files_discovered, 2);
    assert_eq!(s1.files_scanned, 2);
    assert_eq!(s1.files_cached_skipped, 0);
    assert_eq!(s1.findings_count, 2);

    {
        let cache = ScanCache::open(&cache_db).expect("open cache");
        let scanned = cache.load_scanned_index().expect("load scanned");
        assert_eq!(scanned.len(), 2);
    }

    // Run 2 (untouched): all files skipped via cache
    let s2 = run_scan(&cfg).expect("run 2");
    assert_eq!(s2.files_discovered, 2);
    assert_eq!(s2.files_cached_skipped, s2.files_discovered);
    assert_eq!(s2.files_scanned, 0);
    assert_eq!(s2.findings_count, 0);

    // Modify one file (change both mtime and size)
    thread::sleep(Duration::from_millis(25));
    fs::write(&file_a, "PAN: ABCPE1234F\nPhone: +91 9876501234\n").expect("modify file_a");

    // Run 3: re-scans only modified file
    let s3 = run_scan(&cfg).expect("run 3");
    assert_eq!(s3.files_discovered, 2);
    assert_eq!(s3.files_scanned, 1);
    assert_eq!(s3.files_cached_skipped, 1);
    assert_eq!(s3.findings_count, 2);

    // Run 4 with rescan = true: re-scans all files
    cfg.rescan = true;
    let s4 = run_scan(&cfg).expect("run 4");
    assert_eq!(s4.files_discovered, 2);
    assert_eq!(s4.files_scanned, s4.files_discovered);
    assert_eq!(s4.files_cached_skipped, 0);
    assert_eq!(s4.findings_count, 3);
}

#[test]
fn fault_isolation_records_corrupt_docx_and_pdf_in_skipped_files_without_halting() {
    let dir = TempDir::new().expect("temp dir");
    let root = dir.path().join("mixed");
    fs::create_dir_all(&root).expect("create root");

    common::write_text_file(&root.join("valid.txt"), "PAN: ABCPE1234F\n");
    let corrupt_docx = root.join("broken.docx");
    let corrupt_pdf = root.join("broken.pdf");
    fs::write(&corrupt_docx, b"PK\x03\x04corrupt").expect("write corrupt docx");
    fs::write(&corrupt_pdf, b"%PDF-1.4\ncorrupt").expect("write corrupt pdf");

    let output_csv = dir.path().join("out.csv");
    let cache_db = dir.path().join(".pii_scanner_cache.db");

    let mut cfg = ScanConfig::for_roots(vec![root]);
    cfg.output_path = output_csv.clone();
    cfg.cache_db_path = cache_db.clone();

    let summary = run_scan(&cfg).expect("fault-isolated scan completes");
    assert_eq!(summary.files_discovered, 3);
    assert_eq!(summary.files_scanned, 1);
    assert_eq!(summary.files_error_skipped, 2);
    assert_eq!(summary.findings_count, 1);

    let rows = common::read_csv_findings(&output_csv);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].file_name, "valid.txt");
    assert_eq!(rows[0].masked_value, "XXXXX1234X");

    let cache = ScanCache::open(&cache_db).expect("open cache");
    let skipped = cache.load_skipped_index().expect("load skipped_files");
    assert_eq!(skipped.len(), 2);
    assert!(skipped.contains_key(&corrupt_docx.to_string_lossy().into_owned()));
    assert!(skipped.contains_key(&corrupt_pdf.to_string_lossy().into_owned()));
}

#[test]
fn cli_binary_supports_default_mask_unmask_warning_strict_mask_and_rescan() {
    let dir = TempDir::new().expect("temp dir");
    let root = dir.path().join("cli_data");
    fs::create_dir_all(&root).expect("create cli_data");

    let aadhaar = common::synthetic_aadhaar_spaced("23456789012");
    let aadhaar_last4 = &aadhaar[aadhaar.len() - 4..];
    common::write_text_file(
        &root.join("sample.txt"),
        &format!(
            "Aadhaar: {aadhaar}\n\
             PAN: ABCPE1234F\n\
             DOB: 15/08/1995\n\
             Email: ananya.sharma@contoso-india.in\n\
             Mobile: +91 9876501234\n"
        ),
    );

    let bin = env!("CARGO_BIN_EXE_pii_scanner");
    let cache_db = dir.path().join("cli_cache.db");

    // 1. Default run: masked CSV, raw PII absent
    let default_csv = dir.path().join("default.csv");
    let out1 = Command::new(bin)
        .arg(&root)
        .arg("--output")
        .arg(&default_csv)
        .arg("--cache-db")
        .arg(&cache_db)
        .arg("--no-progress")
        .output()
        .expect("run cli default");
    assert!(
        out1.status.success(),
        "default cli failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let csv1_text = fs::read_to_string(&default_csv).expect("read default.csv");
    assert!(csv1_text.contains(&format!("XXXX-XXXX-{aadhaar_last4}")));
    assert!(csv1_text.contains("XXXXX1234X"));
    assert!(csv1_text.contains("XX/XX/1995"));
    assert!(csv1_text.contains("a***@contoso-india.in"));
    assert!(csv1_text.contains("XXXXXX1234"));
    assert!(!csv1_text.contains(&aadhaar));
    assert!(!csv1_text.contains("ABCPE1234F"));
    assert!(!csv1_text.contains("ananya.sharma@contoso-india.in"));

    // 2. Subsequent run without --rescan hits cache (findings=0)
    let cached_csv = dir.path().join("cached.csv");
    let out_cached = Command::new(bin)
        .arg(&root)
        .arg("--output")
        .arg(&cached_csv)
        .arg("--cache-db")
        .arg(&cache_db)
        .arg("--no-progress")
        .output()
        .expect("run cli cached");
    assert!(out_cached.status.success());
    let stdout_cached = String::from_utf8_lossy(&out_cached.stdout);
    assert!(
        stdout_cached.contains("scanned=0") && stdout_cached.contains("cached_skipped=1"),
        "expected cached skip in stdout: {stdout_cached}"
    );

    // 3. --rescan + --strict-mask forces re-scan and outputs XXXX-XXXX-XXXX for Aadhaar
    let strict_csv = dir.path().join("strict.csv");
    let out_strict = Command::new(bin)
        .arg(&root)
        .arg("--output")
        .arg(&strict_csv)
        .arg("--cache-db")
        .arg(&cache_db)
        .arg("--rescan")
        .arg("--strict-mask")
        .arg("--no-progress")
        .output()
        .expect("run cli strict-mask");
    assert!(out_strict.status.success());
    let stdout_strict = String::from_utf8_lossy(&out_strict.stdout);
    assert!(
        stdout_strict.contains("scanned=1") && stdout_strict.contains("cached_skipped=0"),
        "expected forced rescan in stdout: {stdout_strict}"
    );
    let strict_rows = common::read_csv_findings(&strict_csv);
    assert!(
        strict_rows
            .iter()
            .any(|r| r.pii_type == "Aadhaar" && r.masked_value == "XXXX-XXXX-XXXX"),
        "expected strict Aadhaar mask in {strict_rows:#?}"
    );

    // 4. --unmask + --rescan emits raw PII values in CSV AND warning on stderr
    let unmask_csv = dir.path().join("unmasked.csv");
    let out_unmask = Command::new(bin)
        .arg(&root)
        .arg("--output")
        .arg(&unmask_csv)
        .arg("--cache-db")
        .arg(&cache_db)
        .arg("--rescan")
        .arg("--unmask")
        .arg("--no-progress")
        .output()
        .expect("run cli unmask");
    assert!(out_unmask.status.success());
    let stderr_unmask = String::from_utf8_lossy(&out_unmask.stderr);
    assert!(
        stderr_unmask.contains("--unmask") && stderr_unmask.contains("WARNING"),
        "expected prominent --unmask warning on stderr, got: {stderr_unmask}"
    );
    let unmask_text = fs::read_to_string(&unmask_csv).expect("read unmasked.csv");
    assert!(unmask_text.contains(&aadhaar));
    assert!(unmask_text.contains("ABCPE1234F"));
    assert!(unmask_text.contains("15/08/1995"));
    assert!(unmask_text.contains("ananya.sharma@contoso-india.in"));
    assert!(unmask_text.contains("+91 9876501234"));
}
