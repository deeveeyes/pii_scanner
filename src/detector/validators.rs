use chrono::{Datelike, NaiveDate, Utc};

const VALID_PAN_ENTITY_CODES: [u8; 10] = [b'P', b'C', b'H', b'F', b'A', b'T', b'B', b'L', b'J', b'G'];

const EMAIL_ASSET_EXTENSIONS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".css", ".js",
];

const PLACEHOLDER_EMAIL_DOMAINS: &[&str] = &[
    "example.com",
    "example.org",
    "example.net",
    "test.com",
    "test.org",
    "localhost",
    "localhost.localdomain",
    "invalid",
    "domain.com",
    "email.com",
    "placeholder.com",
    "sample.com",
    "foo.com",
    "bar.com",
];

const NON_EMAIL_FILE_TLDS: &[&str] = &[
    "exe", "dll", "zip", "pdf", "txt", "log", "csv", "json", "xml", "rs", "py", "js", "html",
    "htm", "css", "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp",
];

/// Validates a 10-character Indian PAN and its 4th-character entity type code.
pub fn is_valid_pan(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 10 {
        return false;
    }

    b[0..3].iter().all(|c| c.is_ascii_uppercase())
        && VALID_PAN_ENTITY_CODES.contains(&b[3])
        && b[4].is_ascii_uppercase()
        && b[5..9].iter().all(|c| c.is_ascii_digit())
        && b[9].is_ascii_uppercase()
}

/// Parses and validates a Date of Birth candidate (`1920..=current_year`).
///
/// Normalizes commas, hyphens, slashes, and whitespace (plus `"sept"` -> `"sep"`), tries
/// `DD-MM-YYYY` / `YYYY-MM-DD` first for numeric dates, falls back to `MM-DD-YYYY` only when
/// the first field `<= 12` and second field `> 12`, and parses month-name variants.
pub fn parse_dob(raw: &str) -> Option<NaiveDate> {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| match c {
            ',' | '-' | '/' | '.' => ' ',
            other => other,
        })
        .collect();

    let tokens: Vec<String> = cleaned
        .split_whitespace()
        .map(|t| {
            let lower = t.to_ascii_lowercase();
            if lower == "sept" {
                "sep".to_string()
            } else {
                lower
            }
        })
        .collect();

    if tokens.len() != 3 {
        return None;
    }

    let date = if tokens.iter().all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit())) {
        parse_numeric_dob_tokens(&tokens)?
    } else {
        parse_month_name_dob_tokens(&tokens)?
    };

    let current_year = Utc::now().date_naive().year();
    if (1920..=current_year).contains(&date.year()) {
        Some(date)
    } else {
        None
    }
}

/// Parses the 4-digit birth year from a valid DOB candidate.
pub fn parse_dob_year(raw: &str) -> Option<i32> {
    parse_dob(raw).map(|d| d.year())
}

fn parse_numeric_dob_tokens(tokens: &[String]) -> Option<NaiveDate> {
    if tokens[0].len() == 4 {
        let year: u32 = tokens[0].parse().ok()?;
        let month: u32 = tokens[1].parse().ok()?;
        let day: u32 = tokens[2].parse().ok()?;
        let normalized = format!("{year:04}-{month:02}-{day:02}");
        return NaiveDate::parse_from_str(&normalized, "%Y-%m-%d").ok();
    }

    if tokens[2].len() == 4 {
        let first: u32 = tokens[0].parse().ok()?;
        let second: u32 = tokens[1].parse().ok()?;
        let year: u32 = tokens[2].parse().ok()?;

        // Try DD-MM-YYYY first.
        let dmy = format!("{first:02}-{second:02}-{year:04}");
        if let Ok(date) = NaiveDate::parse_from_str(&dmy, "%d-%m-%Y") {
            return Some(date);
        }

        // Fall back to MM-DD-YYYY only when first field <= 12 and second field > 12.
        if first <= 12 && second > 12 {
            let mdy = format!("{first:02}-{second:02}-{year:04}");
            if let Ok(date) = NaiveDate::parse_from_str(&mdy, "%m-%d-%Y") {
                return Some(date);
            }
        }
    }

    None
}

fn parse_month_name_dob_tokens(tokens: &[String]) -> Option<NaiveDate> {
    // Variant 1: DD Mon YYYY (e.g. "15 aug 1995", "15 august 1995")
    if tokens[0].bytes().all(|b| b.is_ascii_digit())
        && tokens[1].bytes().all(|b| b.is_ascii_alphabetic())
        && tokens[2].len() == 4
        && tokens[2].bytes().all(|b| b.is_ascii_digit())
    {
        let day: u32 = tokens[0].parse().ok()?;
        let year: u32 = tokens[2].parse().ok()?;
        let normalized = format!("{day:02} {} {year:04}", tokens[1]);
        return NaiveDate::parse_from_str(&normalized, "%d %b %Y")
            .or_else(|_| NaiveDate::parse_from_str(&normalized, "%d %B %Y"))
            .ok();
    }

    // Variant 2: Mon DD YYYY (e.g. "aug 15 1995", "august 15 1995")
    if tokens[0].bytes().all(|b| b.is_ascii_alphabetic())
        && tokens[1].bytes().all(|b| b.is_ascii_digit())
        && tokens[2].len() == 4
        && tokens[2].bytes().all(|b| b.is_ascii_digit())
    {
        let day: u32 = tokens[1].parse().ok()?;
        let year: u32 = tokens[2].parse().ok()?;
        let normalized = format!("{} {day:02} {year:04}", tokens[0]);
        return NaiveDate::parse_from_str(&normalized, "%b %d %Y")
            .or_else(|_| NaiveDate::parse_from_str(&normalized, "%B %d %Y"))
            .ok();
    }

    None
}

/// Validates an email candidate, filtering asset filenames, placeholder domains, malformed dots,
/// numeric TLDs, and non-email file extension TLDs.
pub fn is_valid_email(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }

    if EMAIL_ASSET_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
        return false;
    }

    let mut parts = lower.split('@');
    let Some(local) = parts.next() else {
        return false;
    };
    let Some(domain) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return false;
    }

    if local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return false;
    }

    if PLACEHOLDER_EMAIL_DOMAINS
        .iter()
        .any(|p| domain == *p || domain.ends_with(&format!(".{p}")))
    {
        return false;
    }

    let Some(tld) = domain.rsplit('.').next() else {
        return false;
    };
    if tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if NON_EMAIL_FILE_TLDS.contains(&tld) {
        return false;
    }

    true
}

/// Normalizes an Indian mobile number candidate to its 10 digits if valid, rejecting repeating
/// digits, modulo-10 ascending/descending sequences, and numbers with `<= 2` distinct digits.
pub fn normalize_valid_mobile(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("+91") {
        s = rest.trim_start_matches([' ', '-']);
    } else if let Some(rest) = s.strip_prefix('0') {
        s = rest;
    }

    let mut digits = [0u8; 10];
    let mut len = 0usize;
    for b in s.bytes() {
        match b {
            b' ' | b'-' => continue,
            b'0'..=b'9' => {
                if len == 10 {
                    return None;
                }
                digits[len] = b - b'0';
                len += 1;
            }
            _ => return None,
        }
    }

    if len != 10 || !(6..=9).contains(&digits[0]) {
        return None;
    }

    // Reject repeating digits (e.g. 9999999999).
    if digits.iter().all(|&d| d == digits[0]) {
        return None;
    }

    // Reject modulo-10 ascending or descending sequences (e.g. 6789012345, 9876543210, 5432109876).
    let is_ascending = digits.windows(2).all(|w| (w[0] + 1) % 10 == w[1]);
    let is_descending = digits.windows(2).all(|w| (w[0] + 9) % 10 == w[1]);
    if is_ascending || is_descending {
        return None;
    }

    // Reject <= 2 distinct digits (e.g. 9090909090, 9988998899).
    let mut seen = [false; 10];
    for &d in &digits {
        seen[d as usize] = true;
    }
    let distinct = seen.iter().filter(|&&v| v).count();
    if distinct <= 2 {
        return None;
    }

    let out: String = digits.iter().map(|&d| (b'0' + d) as char).collect();
    Some(out)
}

/// Validates an Indian mobile number candidate.
pub fn is_valid_mobile(raw: &str) -> bool {
    normalize_valid_mobile(raw).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pan_validation_checks_structure_and_entity_codes() {
        for code in ['P', 'C', 'H', 'F', 'A', 'T', 'B', 'L', 'J', 'G'] {
            let pan = format!("ABC{code}E1234F");
            assert!(is_valid_pan(&pan), "expected {pan} to be valid");
        }
        assert!(!is_valid_pan("ABCXE1234F")); // invalid entity code 'X'
        assert!(!is_valid_pan("ABCPE1234")); // too short
        assert!(!is_valid_pan("abcpe1234f")); // lowercase
        assert!(!is_valid_pan("AB1PE1234F")); // digit in prefix
    }

    #[test]
    fn dob_validation_covers_numeric_month_name_leap_and_bounds() {
        assert_eq!(
            parse_dob("15/08/1995"),
            NaiveDate::from_ymd_opt(1995, 8, 15)
        );
        assert_eq!(
            parse_dob("08/25/1995"),
            NaiveDate::from_ymd_opt(1995, 8, 25)
        );
        assert_eq!(
            parse_dob("1995-08-15"),
            NaiveDate::from_ymd_opt(1995, 8, 15)
        );
        assert_eq!(
            parse_dob("15 Aug 1995"),
            NaiveDate::from_ymd_opt(1995, 8, 15)
        );
        assert_eq!(
            parse_dob("August 15, 1995"),
            NaiveDate::from_ymd_opt(1995, 8, 15)
        );
        assert_eq!(
            parse_dob("15 Sept 2001"),
            NaiveDate::from_ymd_opt(2001, 9, 15)
        );
        assert_eq!(
            parse_dob("29/02/2000"),
            NaiveDate::from_ymd_opt(2000, 2, 29)
        );
        assert_eq!(parse_dob_year("15/08/1995"), Some(1995));

        assert_eq!(parse_dob("31/02/1995"), None);
        assert_eq!(parse_dob("13/13/1995"), None);
        assert_eq!(parse_dob("29/02/2001"), None);
        assert_eq!(parse_dob("15/08/1919"), None);
        assert_eq!(parse_dob("15/08/2099"), None);
    }

    #[test]
    fn email_validation_filters_assets_placeholders_dots_and_bad_tlds() {
        assert!(is_valid_email("ananya.sharma@contoso-india.in"));
        assert!(is_valid_email("ops+alerts@acme.co.in"));

        assert!(!is_valid_email("logo@2x.png"));
        assert!(!is_valid_email("banner@3x.jpg"));
        assert!(!is_valid_email("bundle@1.0.js"));
        assert!(!is_valid_email("user@example.com"));
        assert!(!is_valid_email("sub@mail.example.org"));
        assert!(!is_valid_email("admin@localhost"));
        assert!(!is_valid_email("admin@localhost.localdomain"));
        assert!(!is_valid_email("foo@domain.com"));
        assert!(!is_valid_email("foo@bar.com"));
        assert!(!is_valid_email("a..b@contoso.in"));
        assert!(!is_valid_email(".abc@contoso.in"));
        assert!(!is_valid_email("abc.@contoso.in"));
        assert!(!is_valid_email("abc@.contoso.in"));
        assert!(!is_valid_email("abc@contoso..in"));
        assert!(!is_valid_email("abc@host.123"));
        assert!(!is_valid_email("report@server.pdf"));
        assert!(!is_valid_email("main@app.rs"));
    }

    #[test]
    fn mobile_validation_rejects_repeating_modulo10_and_low_entropy() {
        assert_eq!(
            normalize_valid_mobile("+91 9876501234").as_deref(),
            Some("9876501234")
        );
        assert_eq!(
            normalize_valid_mobile("09876501234").as_deref(),
            Some("9876501234")
        );
        assert!(is_valid_mobile("9876501234"));

        assert!(!is_valid_mobile("9999999999"));
        assert!(!is_valid_mobile("6789012345")); // modulo-10 ascending wrap
        assert!(!is_valid_mobile("9876543210")); // descending
        assert!(!is_valid_mobile("5432109876")); // starts with 5, also descending
        assert!(!is_valid_mobile("9090909090")); // <= 2 distinct digits
        assert!(!is_valid_mobile("9988998899")); // <= 2 distinct digits
        assert!(!is_valid_mobile("5876501234")); // invalid prefix 5
    }
}
