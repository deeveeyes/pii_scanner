use std::sync::LazyLock;

use regex::Regex;

/// Stage-1 regex for 12-digit Indian Aadhaar numbers (optional spaces or hyphens between 4-digit groups).
pub static AADHAAR_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b").expect("valid Aadhaar regex"));

/// Stage-1 regex for 10-character Indian PAN numbers.
pub static PAN_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b").expect("valid PAN regex")
});

/// Stage-1 regex for numeric Dates of Birth (`DD-MM-YYYY`, `MM-DD-YYYY`, `YYYY-MM-DD`, with `-`, `/`, or `.`).
pub static DOB_NUMERIC_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:\d{1,2}[-/.]\d{1,2}[-/.](?:19|20)\d{2}|(?:19|20)\d{2}[-/.]\d{1,2}[-/.]\d{1,2})\b")
        .expect("valid numeric DOB regex")
});

/// Stage-1 regex for month-name Dates of Birth (e.g. `15 Aug 1995`, `August 15, 1995`).
pub static DOB_MONTH_NAME_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:\d{1,2}[\s-]+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)[\s,-]+(?:19|20)\d{2}|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+(?:19|20)\d{2})\b",
    )
    .expect("valid month-name DOB regex")
});

/// Stage-1 regex for Email addresses.
pub static EMAIL_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b").expect("valid email regex")
});

/// Stage-1 regex for Indian Mobile numbers (`+91`, optional leading `0`, or bare 10 digits starting with `6..=9`).
pub static MOBILE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:(?:\+91[\s-]?)|(?:\b0)|\b)[6-9]\d{9}\b").expect("valid mobile regex")
});

/// Verifies boundary conditions for `MOBILE_REGEX` matches.
///
/// When a match starts with `+91`, the byte immediately preceding `+91` (if any) must not be
/// ASCII alphanumeric or `_` so tokens like `foo+919876543210` are rejected while
/// `"Phone: +91 9876543210"` and `"+91-9876543210"` are accepted.
pub fn is_valid_mobile_match_boundary(text: &str, match_start: usize, matched: &str) -> bool {
    if matched.starts_with("+91") && match_start > 0 {
        let prev = text.as_bytes()[match_start - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_boundary_helper_handles_plus91_context() {
        let valid_text = "Phone: +91 9876543210";
        let m = MOBILE_REGEX.find(valid_text).unwrap();
        assert_eq!(m.as_str(), "+91 9876543210");
        assert!(is_valid_mobile_match_boundary(
            valid_text,
            m.start(),
            m.as_str()
        ));

        let start_text = "+91-9876543210";
        let m = MOBILE_REGEX.find(start_text).unwrap();
        assert_eq!(m.as_str(), "+91-9876543210");
        assert!(is_valid_mobile_match_boundary(
            start_text,
            m.start(),
            m.as_str()
        ));

        let attached_text = "foo+919876543210";
        let m = MOBILE_REGEX.find(attached_text).unwrap();
        assert_eq!(m.as_str(), "+919876543210");
        assert!(!is_valid_mobile_match_boundary(
            attached_text,
            m.start(),
            m.as_str()
        ));

        let underscore_text = "id_+919876543210";
        let m = MOBILE_REGEX.find(underscore_text).unwrap();
        assert!(!is_valid_mobile_match_boundary(
            underscore_text,
            m.start(),
            m.as_str()
        ));
    }
}
