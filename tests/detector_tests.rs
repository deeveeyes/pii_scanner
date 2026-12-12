mod common;

use std::collections::HashMap;

use pii_scanner::detector::Detector;
use pii_scanner::detector::verhoeff::is_valid_verhoeff_aadhaar;
use pii_scanner::types::{Confidence, PiiType, TextChunk};

#[test]
fn aadhaar_verhoeff_accepts_generated_and_rejects_invalid_checksums() {
    let detector = Detector::new();
    let valid_spaced = common::synthetic_aadhaar_spaced("23456789012");
    let valid_hyphen = common::synthetic_aadhaar_hyphenated("34567890123");
    let valid_compact = common::synthetic_aadhaar_compact("45678901234");

    assert!(is_valid_verhoeff_aadhaar(&valid_spaced));
    assert!(is_valid_verhoeff_aadhaar(&valid_hyphen));
    assert!(is_valid_verhoeff_aadhaar(&valid_compact));

    // Mutate check digit of valid_spaced to create an invalid Verhoeff Aadhaar.
    let mut bad_chars: Vec<char> = valid_spaced.chars().collect();
    let last_idx = bad_chars.len() - 1;
    bad_chars[last_idx] = if bad_chars[last_idx] == '0' { '1' } else { '0' };
    let invalid_aadhaar: String = bad_chars.into_iter().collect();
    assert!(!is_valid_verhoeff_aadhaar(&invalid_aadhaar));
    assert!(!is_valid_verhoeff_aadhaar("2345 6789 0120"));

    let spacer = " ".repeat(100);
    let text = format!(
        "Aadhaar: {valid_spaced}\n\
         {spacer}\n\
         {valid_hyphen}\n\
         {spacer}\n\
         UIDAI Ref {valid_compact}\n\
         {spacer}\n\
         Bad: {invalid_aadhaar} and 2345 6789 0120\n"
    );

    let findings = detector.scan_text(&text, "Lines 1-7", "txt");
    let aadhaar_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.pii_type == PiiType::Aadhaar)
        .collect();
    assert_eq!(aadhaar_findings.len(), 3, "findings: {aadhaar_findings:#?}");
    assert_eq!(aadhaar_findings[0].raw_value, valid_spaced);
    assert_eq!(aadhaar_findings[0].confidence, Confidence::High);
    assert_eq!(aadhaar_findings[1].raw_value, valid_hyphen);
    assert_eq!(aadhaar_findings[1].confidence, Confidence::Medium);
    assert_eq!(aadhaar_findings[2].raw_value, valid_compact);
    assert_eq!(aadhaar_findings[2].confidence, Confidence::High);
}

#[test]
fn pan_accepts_all_valid_entity_codes_and_rejects_invalid_codes() {
    let detector = Detector::new();
    let valid_codes = ['P', 'C', 'H', 'F', 'A', 'T', 'B', 'L', 'J', 'G'];

    for code in valid_codes {
        let pan = format!("ABC{code}E1234F");
        let text = format!("PAN: {pan}");
        let findings = detector.scan_text(&text, "Lines 1-1", "txt");
        assert_eq!(findings.len(), 1, "expected PAN {pan} to match");
        assert_eq!(findings[0].pii_type, PiiType::Pan);
        assert_eq!(findings[0].raw_value, pan);
        assert_eq!(findings[0].confidence, Confidence::High);
    }

    for invalid_code in ['X', 'Z', 'D', 'E', 'K'] {
        let bad_pan = format!("ABC{invalid_code}E1234F");
        let text = format!("PAN: {bad_pan}");
        let findings = detector.scan_text(&text, "Lines 1-1", "txt");
        assert!(
            findings.is_empty(),
            "expected invalid PAN {bad_pan} to be rejected, got {findings:#?}"
        );
    }

    // Token-aware keyword matching must not treat "company" or "span" as "pan".
    let log_findings = detector.scan_text("company span ABCPE1234F", "Lines 1-1", "log");
    assert_eq!(log_findings.len(), 1);
    assert_eq!(log_findings[0].confidence, Confidence::Low);

    let txt_findings = detector.scan_text("company span ABCPE1234F", "Lines 1-1", "txt");
    assert_eq!(txt_findings.len(), 1);
    assert_eq!(txt_findings[0].confidence, Confidence::Medium);
}

#[test]
fn dob_validates_calendar_leap_year_range_and_mandatory_context() {
    let detector = Detector::new();
    let spacer = " ".repeat(100);

    let valid_text = format!(
        "DOB: 15/08/1995\n\
         {spacer}\n\
         D.O.B. 08/25/1995\n\
         {spacer}\n\
         Date of birth: 1995-08-15\n\
         {spacer}\n\
         Born: August 15, 1995\n\
         {spacer}\n\
         Birthday: 15 Aug 1995\n\
         {spacer}\n\
         Birth date: 29/02/2000\n"
    );
    let valid_findings = detector.scan_text(&valid_text, "Lines 1-11", "txt");
    assert_eq!(valid_findings.len(), 6, "got: {valid_findings:#?}");
    for f in &valid_findings {
        assert_eq!(f.pii_type, PiiType::Dob);
        assert_eq!(f.confidence, Confidence::High);
    }

    let rejected_text = format!(
        "Invoice date: 15/08/1995\n\
         {spacer}\n\
         DOB: 31/02/1995\n\
         DOB: 29/02/2001\n\
         DOB: 15/08/1910\n\
         DOB: 15/08/2099\n"
    );
    let rejected_findings = detector.scan_text(&rejected_text, "Lines 1-6", "txt");
    assert!(
        rejected_findings.is_empty(),
        "expected contextless/invalid/out-of-range DOBs to be rejected: {rejected_findings:#?}"
    );
}

#[test]
fn email_accepts_valid_and_rejects_assets_placeholders_and_bad_tlds() {
    let detector = Detector::new();

    let text = "\
        Contact: ananya.sharma@contoso-india.in\n\
        Ops: ops+alerts@acme.co.in\n\
        Asset1: logo@2x.png\n\
        Asset2: banner@3x.jpg\n\
        Placeholder1: user@example.com\n\
        Placeholder2: a@test.com\n\
        Placeholder3: admin@localhost\n\
        BadTld1: foo@bar.exe\n\
        BadTld2: report@server.pdf\n\
        BadTld3: host@domain.123\n";

    let findings = detector.scan_text(text, "Lines 1-10", "txt");
    assert_eq!(findings.len(), 2, "got: {findings:#?}");
    assert_eq!(findings[0].pii_type, PiiType::Email);
    assert_eq!(findings[0].raw_value, "ananya.sharma@contoso-india.in");
    assert_eq!(findings[0].confidence, Confidence::High);
    assert_eq!(findings[1].raw_value, "ops+alerts@acme.co.in");
    assert_eq!(findings[1].confidence, Confidence::High);

    // Comment lines in .log/.json/.xml downgrade Email to Medium, while URLs stay High.
    let log_comment = detector.scan_text("// contact ananya@contoso-india.in", "Lines 1-1", "log");
    assert_eq!(log_comment.len(), 1);
    assert_eq!(log_comment[0].confidence, Confidence::Medium);

    let log_url = detector.scan_text(
        "GET https://portal.contoso-india.in/home user=ananya@contoso-india.in",
        "Lines 1-1",
        "log",
    );
    assert_eq!(log_url.len(), 1);
    assert_eq!(log_url[0].confidence, Confidence::High);
}

#[test]
fn mobile_accepts_valid_indian_numbers_and_rejects_sequences_repeating_and_low_entropy() {
    let detector = Detector::new();
    let spacer = " ".repeat(100);

    let text = format!(
        "Phone: +91 9876501234\n\
         {spacer}\n\
         Bare: 9876501234\n\
         {spacer}\n\
         Repeating: 9999999999\n\
         AscSeq: 6789012345\n\
         DescSeq: 9876543210\n\
         LowEntropy: 9090909090\n\
         Attached: foo+919876501234\n"
    );

    let findings = detector.scan_text(&text, "Lines 1-9", "txt");
    assert_eq!(findings.len(), 2, "got: {findings:#?}");
    assert_eq!(findings[0].pii_type, PiiType::Mobile);
    assert_eq!(findings[0].raw_value, "+91 9876501234");
    assert_eq!(findings[0].confidence, Confidence::High);

    assert_eq!(findings[1].pii_type, PiiType::Mobile);
    assert_eq!(findings[1].raw_value, "9876501234");
    assert_eq!(findings[1].confidence, Confidence::Low);
}

#[test]
fn utf8_80_char_context_window_and_128_byte_overlap_upgrade_and_dedup() {
    let detector = Detector::new();
    let aadhaar = common::synthetic_aadhaar_spaced("23456789012");

    // 1. Multi-byte UTF-8 around match: 80-char window must never panic or split codepoints.
    let utf8_pre = "नमस्ते ".repeat(20); // > 80 chars, multi-byte
    let utf8_post = " जन्मदिन 😀".repeat(20);
    let utf8_text = format!("{utf8_pre}DOB: 15/08/1995{utf8_post}");
    let utf8_findings = detector.scan_text(&utf8_text, "Lines 1-1", "txt");
    assert_eq!(utf8_findings.len(), 1);
    assert_eq!(utf8_findings[0].pii_type, PiiType::Dob);
    assert_eq!(utf8_findings[0].confidence, Confidence::High);

    // 2. Boundary DOB & Aadhaar confidence upgrade across 128-byte chunk overlap.
    let mut seen = HashMap::new();
    let prefix = "x ".repeat(60);
    let chunk1_body = format!("{prefix}{aadhaar} 15/08/1995");
    let chunk1 = TextChunk {
        content: chunk1_body.clone(),
        location: "Lines 1-1".to_string(),
        stream_id: 0,
        byte_offset: 0,
        overlap_len: 0,
    };
    detector.scan_chunk(&chunk1, "txt", &mut seen);

    let aadhaar_offset = prefix.len() as u64;
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[&(PiiType::Aadhaar, 0, aadhaar_offset)].confidence,
        Confidence::Medium
    );

    let overlap_start = chunk1_body.len().saturating_sub(128);
    let overlap_slice = &chunk1_body[overlap_start..];
    let chunk2 = TextChunk {
        content: format!("{overlap_slice} (Aadhaar DOB)"),
        location: "Lines 1-1".to_string(),
        stream_id: 0,
        byte_offset: overlap_start as u64,
        overlap_len: overlap_slice.len(),
    };
    detector.scan_chunk(&chunk2, "txt", &mut seen);

    assert_eq!(seen.len(), 2);
    assert_eq!(
        seen[&(PiiType::Aadhaar, 0, aadhaar_offset)].confidence,
        Confidence::High
    );
    let dob_offset = (prefix.len() + aadhaar.len() + 1) as u64;
    assert_eq!(seen[&(PiiType::Dob, 0, dob_offset)].confidence, Confidence::High);
    assert_eq!(seen[&(PiiType::Dob, 0, dob_offset)].raw_value, "15/08/1995");

    // 3. Match whose post-context lies strictly inside overlap_len is skipped in Chunk 2.
    let mut seen_skip = HashMap::new();
    let tail_pad = " ".repeat(90);
    let overlap_only = format!("PAN: ABCPE1234F{tail_pad}");
    let skip_chunk = TextChunk {
        content: format!("{overlap_only}suffix"),
        location: "Lines 1-1".to_string(),
        stream_id: 0,
        byte_offset: 2000,
        overlap_len: overlap_only.len(),
    };
    detector.scan_chunk(&skip_chunk, "txt", &mut seen_skip);
    assert!(seen_skip.is_empty());
}
