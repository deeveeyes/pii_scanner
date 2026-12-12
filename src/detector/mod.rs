pub mod context;
pub mod patterns;
pub mod validators;
pub mod verhoeff;

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use crate::types::{Confidence, Finding, PiiType, TextChunk};

use self::context::{
    extract_context_window, score_aadhaar, score_dob, score_email, score_mobile, score_pan,
};
use self::patterns::{
    AADHAAR_REGEX, DOB_MONTH_NAME_REGEX, DOB_NUMERIC_REGEX, EMAIL_REGEX, MOBILE_REGEX, PAN_REGEX,
    is_valid_mobile_match_boundary,
};
use self::validators::{is_valid_email, is_valid_mobile, is_valid_pan, parse_dob};
use self::verhoeff::is_valid_verhoeff_aadhaar;

/// 3-stage PII detection engine:
/// 1. Pre-compiled regex matching (`patterns`)
/// 2. Algorithmic & domain validation (`verhoeff`, `validators`)
/// 3. 80-char UTF-8 safe sliding-window context scoring (`context`) + overlap deduplication
#[derive(Debug, Default, Clone, Copy)]
pub struct Detector;

impl Detector {
    pub fn new() -> Self {
        Self
    }

    /// Scans a single `TextChunk` and inserts/upgrades findings in `seen` keyed by
    /// `(PiiType, chunk.stream_id, global_offset)`.
    pub fn scan_chunk(
        &self,
        chunk: &TextChunk,
        ext: &str,
        seen: &mut HashMap<(PiiType, u32, u64), Finding>,
    ) {
        let text = chunk.content.as_str();
        let ext_lower = ext.trim_start_matches('.').to_ascii_lowercase();

        // 1. Aadhaar
        for m in AADHAAR_REGEX.find_iter(text) {
            let ctx = extract_context_window(text, m.start(), m.end());
            if should_skip_overlap(m.end(), ctx.post_window_end_byte, chunk.overlap_len) {
                continue;
            }
            if !is_valid_verhoeff_aadhaar(m.as_str()) {
                continue;
            }
            let confidence = score_aadhaar(&ctx);
            record_finding(seen, chunk, PiiType::Aadhaar, m.as_str(), m.start(), confidence);
        }

        // 2. PAN
        for m in PAN_REGEX.find_iter(text) {
            let ctx = extract_context_window(text, m.start(), m.end());
            if should_skip_overlap(m.end(), ctx.post_window_end_byte, chunk.overlap_len) {
                continue;
            }
            if !is_valid_pan(m.as_str()) {
                continue;
            }
            let confidence = score_pan(&ctx, &ext_lower);
            record_finding(seen, chunk, PiiType::Pan, m.as_str(), m.start(), confidence);
        }

        // 3. DOB (numeric + month-name, mandatory context)
        for m in DOB_NUMERIC_REGEX
            .find_iter(text)
            .chain(DOB_MONTH_NAME_REGEX.find_iter(text))
        {
            let ctx = extract_context_window(text, m.start(), m.end());
            if should_skip_overlap(m.end(), ctx.post_window_end_byte, chunk.overlap_len) {
                continue;
            }
            if parse_dob(m.as_str()).is_none() {
                continue;
            }
            let Some(confidence) = score_dob(&ctx) else {
                continue;
            };
            record_finding(seen, chunk, PiiType::Dob, m.as_str(), m.start(), confidence);
        }

        // 4. Email
        for m in EMAIL_REGEX.find_iter(text) {
            let ctx = extract_context_window(text, m.start(), m.end());
            if should_skip_overlap(m.end(), ctx.post_window_end_byte, chunk.overlap_len) {
                continue;
            }
            if !is_valid_email(m.as_str()) {
                continue;
            }
            let confidence = score_email(text, m.start(), &ext_lower);
            record_finding(seen, chunk, PiiType::Email, m.as_str(), m.start(), confidence);
        }

        // 5. Indian Mobile
        for m in MOBILE_REGEX.find_iter(text) {
            if !is_valid_mobile_match_boundary(text, m.start(), m.as_str()) {
                continue;
            }
            let ctx = extract_context_window(text, m.start(), m.end());
            if should_skip_overlap(m.end(), ctx.post_window_end_byte, chunk.overlap_len) {
                continue;
            }
            if !is_valid_mobile(m.as_str()) {
                continue;
            }
            let confidence = score_mobile(m.as_str(), &ctx, &ext_lower);
            record_finding(seen, chunk, PiiType::Mobile, m.as_str(), m.start(), confidence);
        }
    }

    /// Convenience helper for scanning an in-memory text snippet as a single chunk (`stream_id = 0`).
    pub fn scan_text(&self, text: &str, location: &str, ext: &str) -> Vec<Finding> {
        let chunk = TextChunk {
            content: text.to_string(),
            location: location.to_string(),
            stream_id: 0,
            byte_offset: 0,
            overlap_len: 0,
        };
        let mut seen = HashMap::new();
        self.scan_chunk(&chunk, ext, &mut seen);

        let mut findings: Vec<Finding> = seen.into_values().collect();
        findings.sort_by_key(|f| (f.stream_id, f.global_offset, f.pii_type));
        findings
    }
}

fn should_skip_overlap(match_end: usize, post_window_end_byte: usize, overlap_len: usize) -> bool {
    overlap_len > 0 && match_end <= overlap_len && post_window_end_byte <= overlap_len
}

fn record_finding(
    seen: &mut HashMap<(PiiType, u32, u64), Finding>,
    chunk: &TextChunk,
    pii_type: PiiType,
    raw_value: &str,
    match_start: usize,
    confidence: Confidence,
) {
    let global_offset = chunk.byte_offset + match_start as u64;
    let key = (pii_type, chunk.stream_id, global_offset);
    let finding = Finding {
        pii_type,
        raw_value: raw_value.to_string(),
        confidence,
        location: chunk.location.clone(),
        stream_id: chunk.stream_id,
        global_offset,
    };

    match seen.entry(key) {
        Entry::Vacant(v) => {
            v.insert(finding);
        }
        Entry::Occupied(mut o) => {
            let old = o.get();
            if finding.confidence > old.confidence || finding.raw_value.len() > old.raw_value.len()
            {
                o.insert(finding);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::verhoeff::compute_verhoeff_check_digit;

    fn synthetic_aadhaar(prefix11: &str) -> String {
        let check = compute_verhoeff_check_digit(prefix11).unwrap();
        format!(
            "{} {} {}{}",
            &prefix11[0..4],
            &prefix11[4..8],
            &prefix11[8..11],
            check
        )
    }

    #[test]
    fn scans_all_five_pii_types_with_expected_confidence_and_rejections() {
        let detector = Detector::new();
        let valid_aadhaar = synthetic_aadhaar("23456789012");
        let invalid_aadhaar = "2345 6789 0120";
        let spacer = " ".repeat(90);
        let sample = format!(
            "Aadhaar: {valid_aadhaar}\n\
             Bad Aadhaar: {invalid_aadhaar}\n\
             PAN: ABCPE1234F\n\
             Bad PAN entity D: ABCDE1234F\n\
             Bad PAN entity X: ABCXE1234F\n\
             DOB: 15/08/1995\n\
             Born: August 15, 1995\n\
             {spacer}\n\
             Invoice date: 15/08/1995\n\
             {spacer}\n\
             DOB: 31/02/1995\n\
             Email: ananya.sharma@contoso-india.in\n\
             Asset: logo@2x.png\n\
             Placeholder: user@example.com\n\
             Mobile: +91 9876501234\n\
             {spacer}\n\
             Bare: 9876501234\n\
             Seq1: 6789012345\n\
             Seq2: 9876543210\n\
             Repeat: 9999999999\n\
             Attached: foo+919876501234\n"
        );

        let findings = detector.scan_text(&sample, "Lines 1-21", "txt");
        assert_eq!(findings.len(), 7, "findings: {findings:#?}");

        assert_eq!(findings[0].pii_type, PiiType::Aadhaar);
        assert_eq!(findings[0].raw_value, valid_aadhaar);
        assert_eq!(findings[0].confidence, Confidence::High);

        assert_eq!(findings[1].pii_type, PiiType::Pan);
        assert_eq!(findings[1].raw_value, "ABCPE1234F");
        assert_eq!(findings[1].confidence, Confidence::High);

        assert_eq!(findings[2].pii_type, PiiType::Dob);
        assert_eq!(findings[2].raw_value, "15/08/1995");
        assert_eq!(findings[2].confidence, Confidence::High);

        assert_eq!(findings[3].pii_type, PiiType::Dob);
        assert_eq!(findings[3].raw_value, "August 15, 1995");
        assert_eq!(findings[3].confidence, Confidence::High);

        assert_eq!(findings[4].pii_type, PiiType::Email);
        assert_eq!(findings[4].raw_value, "ananya.sharma@contoso-india.in");
        assert_eq!(findings[4].confidence, Confidence::High);

        assert_eq!(findings[5].pii_type, PiiType::Mobile);
        assert_eq!(findings[5].raw_value, "+91 9876501234");
        assert_eq!(findings[5].confidence, Confidence::High);

        assert_eq!(findings[6].pii_type, PiiType::Mobile);
        assert_eq!(findings[6].raw_value, "9876501234");
        assert_eq!(findings[6].confidence, Confidence::Low);
    }

    #[test]
    fn pan_and_mobile_confidence_vary_by_extension_and_context() {
        let detector = Detector::new();

        // Bare PAN in .log -> Low; in .txt -> Medium; near "company" / "span" -> not High
        let log_pan = detector.scan_text("company code ABCPE1234F", "Lines 1-1", "log");
        assert_eq!(log_pan.len(), 1);
        assert_eq!(log_pan[0].confidence, Confidence::Low);

        let txt_pan = detector.scan_text("span value ABCPE1234F", "Lines 1-1", "txt");
        assert_eq!(txt_pan.len(), 1);
        assert_eq!(txt_pan[0].confidence, Confidence::Medium);

        // Bare mobile in .csv -> Low; in .docx -> Medium; +91 -> High
        let csv_mob = detector.scan_text("9876501234", "Lines 1-1", "csv");
        assert_eq!(csv_mob.len(), 1);
        assert_eq!(csv_mob[0].confidence, Confidence::Low);

        let docx_mob = detector.scan_text("9876501234", "Document", "docx");
        assert_eq!(docx_mob.len(), 1);
        assert_eq!(docx_mob[0].confidence, Confidence::Medium);
    }

    #[test]
    fn cross_stream_same_offset_does_not_collide() {
        let detector = Detector::new();
        let mut seen = HashMap::new();

        let chunk0 = TextChunk {
            content: "PAN: ABCPE1234F".to_string(),
            location: "Page 1".to_string(),
            stream_id: 0,
            byte_offset: 0,
            overlap_len: 0,
        };
        let chunk1 = TextChunk {
            content: "PAN: ABCPE1234F".to_string(),
            location: "Page 2".to_string(),
            stream_id: 1,
            byte_offset: 0,
            overlap_len: 0,
        };

        detector.scan_chunk(&chunk0, "pdf", &mut seen);
        detector.scan_chunk(&chunk1, "pdf", &mut seen);

        assert_eq!(seen.len(), 2);
        assert_eq!(seen[&(PiiType::Pan, 0, 5)].location, "Page 1");
        assert_eq!(seen[&(PiiType::Pan, 1, 5)].location, "Page 2");
    }

    #[test]
    fn boundary_dob_and_confidence_upgrade_across_overlap_len() {
        let detector = Detector::new();
        let mut seen = HashMap::new();

        let aadhaar = synthetic_aadhaar("23456789012");
        let pad = "x ".repeat(60);
        // Chunk 1 ends right after the DOB and Aadhaar (no context keyword yet!).
        let chunk1_body = format!("{pad}{aadhaar} 15/08/1995");
        let chunk1 = TextChunk {
            content: chunk1_body.clone(),
            location: "Lines 1-1".to_string(),
            stream_id: 0,
            byte_offset: 0,
            overlap_len: 0,
        };
        detector.scan_chunk(&chunk1, "txt", &mut seen);

        // Aadhaar is Medium; DOB was dropped because no keyword was visible in Chunk 1.
        let aadhaar_offset = pad.len() as u64;
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[&(PiiType::Aadhaar, 0, aadhaar_offset)].confidence,
            Confidence::Medium
        );

        // Chunk 2 carries the trailing 128-byte overlap (containing both Aadhaar and DOB),
        // followed immediately by the context keywords in Chunk 2's new data.
        let overlap_start = chunk1_body.len().saturating_sub(128);
        let overlap_str = &chunk1_body[overlap_start..];
        let chunk2_content = format!("{overlap_str} (Aadhaar, DOB)");
        let chunk2 = TextChunk {
            content: chunk2_content,
            location: "Lines 1-1".to_string(),
            stream_id: 0,
            byte_offset: overlap_start as u64,
            overlap_len: overlap_str.len(),
        };
        detector.scan_chunk(&chunk2, "txt", &mut seen);

        assert_eq!(seen.len(), 2);
        assert_eq!(
            seen[&(PiiType::Aadhaar, 0, aadhaar_offset)].confidence,
            Confidence::High
        );
        let dob_offset = (pad.len() + aadhaar.len() + 1) as u64;
        assert_eq!(
            seen[&(PiiType::Dob, 0, dob_offset)].confidence,
            Confidence::High
        );
        assert_eq!(seen[&(PiiType::Dob, 0, dob_offset)].raw_value, "15/08/1995");
    }

    #[test]
    fn overlap_skips_matches_whose_post_context_is_entirely_inside_overlap() {
        let detector = Detector::new();
        let mut seen = HashMap::new();

        let suffix_padding = " ".repeat(90);
        let overlap_text = format!("PAN: ABCPE1234F{suffix_padding}");
        let chunk2 = TextChunk {
            content: format!("{overlap_text}tail"),
            location: "Lines 1-1".to_string(),
            stream_id: 0,
            byte_offset: 1000,
            overlap_len: overlap_text.len(),
        };

        // Because both match_end and its 80-char post-context lie strictly within overlap_len,
        // Chunk 2 skips re-evaluating it (Chunk 1 already saw the complete match + 80-char post-window).
        detector.scan_chunk(&chunk2, "txt", &mut seen);
        assert!(seen.is_empty());
    }
}
