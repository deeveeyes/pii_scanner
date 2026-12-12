mod common;

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use pii_scanner::detector::Detector;
use pii_scanner::extractors::{CHUNK_SIZE, OVERLAP_BYTES, extractor_for_extension};
use pii_scanner::types::{Finding, PiiType};
use tempfile::TempDir;

fn extract_and_detect(path: &Path, ext: &str) -> Vec<Finding> {
    let extractor = extractor_for_extension(ext).expect("extractor for extension");
    let detector = Detector::new();
    let mut seen = HashMap::new();
    extractor
        .extract_stream(path, &mut |chunk| {
            detector.scan_chunk(&chunk, ext, &mut seen);
            Ok(())
        })
        .expect("extract stream");

    let mut findings: Vec<Finding> = seen.into_values().collect();
    findings.sort_by_key(|f| (f.stream_id, f.global_offset, f.pii_type));
    findings
}

#[test]
fn streaming_text_csv_log_detect_pii_across_1mib_boundary_and_overlap_without_duplicates() {
    let dir = TempDir::new().expect("temp dir");
    let aadhaar = common::synthetic_aadhaar_spaced("23456789012");
    let pan = "ABCPE1234F";
    let email = "ananya.sharma@contoso-india.in";

    // Case 1 (.txt):
    // - Overlap-zone PAN strictly inside overlap (>80 bytes before boundary)
    // - Overlap-zone Email within 80 chars of boundary (evaluated by both chunks, deduped)
    // - Aadhaar straddling byte 1,048,576 directly
    {
        let txt_path = dir.path().join("boundary.txt");
        let mut content = String::with_capacity(CHUNK_SIZE + 512);
        let first_line = "Header line\n";
        content.push_str(first_line);

        // Place PAN at CHUNK_SIZE - 120 (within 128-byte overlap, post-context ends before CHUNK_SIZE)
        while content.len() < CHUNK_SIZE - 120 {
            content.push('a');
        }
        content.push_str("PAN: ");
        content.push_str(pan);
        content.push(' ');

        // Place Email at CHUNK_SIZE - 55 (inside 128-byte overlap, post-context crosses CHUNK_SIZE)
        while content.len() < CHUNK_SIZE - 55 {
            content.push(' ');
        }
        content.push_str(email);
        content.push(' ');

        // Place Aadhaar directly across CHUNK_SIZE (1,048,576)
        while content.len() < CHUNK_SIZE - 6 {
            content.push(' ');
        }
        assert!(content.len() == CHUNK_SIZE - 6);
        content.push_str("Aadhaar:"); // wait: keep Aadhaar itself straddling CHUNK_SIZE!
        // Re-align so the 14-char Aadhaar itself straddles byte 1,048,576:
        content.truncate(CHUNK_SIZE - 14);
        content.push_str("Aadhaar ");
        assert_eq!(content.len(), CHUNK_SIZE - 6);
        content.push_str(&aadhaar);
        content.push_str(&" z".repeat(128));

        fs::write(&txt_path, content.as_bytes()).expect("write boundary.txt");

        let mut chunk_count = 0usize;
        let extractor = extractor_for_extension("txt").unwrap();
        extractor
            .extract_stream(&txt_path, &mut |c| {
                if chunk_count == 1 {
                    assert_eq!(c.overlap_len, OVERLAP_BYTES);
                    assert_eq!(c.byte_offset, (CHUNK_SIZE - OVERLAP_BYTES) as u64);
                }
                chunk_count += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(chunk_count, 2);

        let findings = extract_and_detect(&txt_path, "txt");
        assert_eq!(findings.len(), 3, "expected 3 unique findings: {findings:#?}");
        assert_eq!(
            findings.iter().filter(|f| f.pii_type == PiiType::Pan).count(),
            1
        );
        assert_eq!(
            findings.iter().filter(|f| f.pii_type == PiiType::Email).count(),
            1
        );
        assert_eq!(
            findings.iter().filter(|f| f.pii_type == PiiType::Aadhaar).count(),
            1
        );
    }

    // Case 2 (.csv): PAN directly straddling byte 1,048,576 + Aadhaar inside 128-byte overlap
    {
        let csv_path = dir.path().join("boundary.csv");
        let mut content = String::with_capacity(CHUNK_SIZE + 512);
        content.push_str("col1,col2\n");
        while content.len() < CHUNK_SIZE - 110 {
            content.push('b');
        }
        content.push(',');
        content.push_str(&aadhaar);
        content.push(',');
        while content.len() < CHUNK_SIZE - 5 {
            content.push(' ');
        }
        content.push_str(pan);
        content.push_str(",tail\n");
        content.push_str(&"x,".repeat(64));

        fs::write(&csv_path, content.as_bytes()).expect("write boundary.csv");
        let findings = extract_and_detect(&csv_path, "csv");
        assert_eq!(findings.len(), 2, "got: {findings:#?}");
        assert_eq!(findings[0].pii_type, PiiType::Aadhaar);
        assert_eq!(findings[0].raw_value, aadhaar);
        assert_eq!(findings[1].pii_type, PiiType::Pan);
        assert_eq!(findings[1].raw_value, pan);
    }

    // Case 3 (.log): Email directly straddling byte 1,048,576 + PAN inside 128-byte overlap
    {
        let log_path = dir.path().join("boundary.log");
        let mut content = String::with_capacity(CHUNK_SIZE + 512);
        content.push_str("INFO start\n");
        while content.len() < CHUNK_SIZE - 115 {
            content.push('c');
        }
        content.push(' ');
        content.push_str(pan);
        content.push(' ');
        while content.len() < CHUNK_SIZE - 10 {
            content.push(' ');
        }
        content.push_str(email);
        content.push('\n');
        content.push_str(&"INFO done\n".repeat(20));

        fs::write(&log_path, content.as_bytes()).expect("write boundary.log");
        let findings = extract_and_detect(&log_path, "log");
        assert_eq!(findings.len(), 2, "got: {findings:#?}");
        assert_eq!(findings[0].pii_type, PiiType::Pan);
        assert_eq!(findings[1].pii_type, PiiType::Email);
        assert_eq!(findings[1].raw_value, email);
    }
}

#[test]
fn docx_extractor_reassembles_split_runs_and_tracks_document_and_header_locations() {
    let dir = TempDir::new().expect("temp dir");
    let docx_path = dir.path().join("employee.docx");
    let aadhaar = common::synthetic_aadhaar_spaced("23456789012");
    let part1 = &aadhaar[..5];
    let part2 = &aadhaar[5..];

    common::write_synthetic_docx(&docx_path, part1, part2, "ABCPE1234F", "+91 9876501234");

    let findings = extract_and_detect(&docx_path, "docx");
    assert_eq!(findings.len(), 3, "got: {findings:#?}");

    let aadhaar_f = findings
        .iter()
        .find(|f| f.pii_type == PiiType::Aadhaar)
        .expect("Aadhaar finding");
    assert_eq!(aadhaar_f.raw_value, aadhaar);
    assert_eq!(aadhaar_f.location, "Document");

    let pan_f = findings
        .iter()
        .find(|f| f.pii_type == PiiType::Pan)
        .expect("PAN finding");
    assert_eq!(pan_f.raw_value, "ABCPE1234F");
    assert_eq!(pan_f.location, "Document");

    let mob_f = findings
        .iter()
        .find(|f| f.pii_type == PiiType::Mobile)
        .expect("Mobile finding");
    assert_eq!(mob_f.raw_value, "+91 9876501234");
    assert_eq!(mob_f.location, "Header (word/header1.xml)");
}

#[test]
fn pptx_extractor_tracks_slide_1_and_slide_2_locations() {
    let dir = TempDir::new().expect("temp dir");
    let pptx_path = dir.path().join("deck.pptx");

    common::write_synthetic_pptx(
        &pptx_path,
        "Slide One PAN ABCPE1234F",
        "Slide Two Email ananya.sharma@contoso-india.in",
    );

    let findings = extract_and_detect(&pptx_path, "pptx");
    assert_eq!(findings.len(), 2, "got: {findings:#?}");
    assert_eq!(findings[0].pii_type, PiiType::Pan);
    assert_eq!(findings[0].location, "Slide 1");
    assert_eq!(findings[1].pii_type, PiiType::Email);
    assert_eq!(findings[1].location, "Slide 2");
}

#[test]
fn xlsx_extractor_reads_employees_sheet_numeric_and_excel_date_cells() {
    let dir = TempDir::new().expect("temp dir");
    let xlsx_path = dir.path().join("staff.xlsx");

    // Excel serial 34926 = 1995-08-15
    common::write_synthetic_xlsx(&xlsx_path, "ABCPE1234F", 9876501234, 34926);

    let findings = extract_and_detect(&xlsx_path, "xlsx");
    assert_eq!(findings.len(), 3, "got: {findings:#?}");
    for f in &findings {
        assert_eq!(f.location, "Sheet: Employees");
    }
    assert!(findings.iter().any(|f| f.pii_type == PiiType::Pan && f.raw_value == "ABCPE1234F"));
    assert!(findings.iter().any(|f| f.pii_type == PiiType::Mobile && f.raw_value == "9876501234"));
    assert!(findings.iter().any(|f| f.pii_type == PiiType::Dob && f.raw_value == "1995-08-15"));
}

#[test]
fn pdf_extractor_tracks_page_1_and_page_2_locations() {
    let dir = TempDir::new().expect("temp dir");
    let pdf_path = dir.path().join("records.pdf");

    common::write_synthetic_pdf(
        &pdf_path,
        "Page One PAN ABCPE1234F",
        "Page Two DOB 15/08/1995",
    );

    let findings = extract_and_detect(&pdf_path, "pdf");
    assert_eq!(findings.len(), 2, "got: {findings:#?}");
    assert_eq!(findings[0].pii_type, PiiType::Pan);
    assert_eq!(findings[0].location, "Page 1");
    assert_eq!(findings[1].pii_type, PiiType::Dob);
    assert_eq!(findings[1].location, "Page 2");
}

#[test]
fn corrupt_office_and_pdf_files_return_err_cleanly_without_panicking() {
    let dir = TempDir::new().expect("temp dir");

    let corrupt_zip = dir.path().join("corrupt_zip.bin");
    fs::write(&corrupt_zip, b"PK\x03\x04corrupt_zip_bytes").expect("write corrupt zip");

    let corrupt_pdf = dir.path().join("corrupt.pdf");
    fs::write(&corrupt_pdf, b"%PDF-1.4\ncorrupt_pdf_payload").expect("write corrupt pdf");

    for ext in ["docx", "pptx", "xlsx"] {
        let extractor = extractor_for_extension(ext).unwrap();
        let res = extractor.extract_stream(&corrupt_zip, &mut |_| Ok(()));
        assert!(res.is_err(), "expected Err for corrupt .{ext}");
    }

    let pdf_extractor = extractor_for_extension("pdf").unwrap();
    let pdf_res = pdf_extractor.extract_stream(&corrupt_pdf, &mut |_| Ok(()));
    assert!(pdf_res.is_err(), "expected Err for corrupt .pdf");
}
