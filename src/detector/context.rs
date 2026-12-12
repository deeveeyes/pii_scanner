use crate::types::Confidence;

const WINDOW_CHARS: usize = 80;

const AADHAAR_KEYWORDS: &[&str] = &[
    "aadhaar",
    "aadhar",
    "uidai",
    "uid",
    "vid",
    "dob",
    "enrolment",
    "enrollment",
];

const PAN_KEYWORDS: &[&str] = &[
    "pan",
    "income tax",
    "permanent account",
    "taxpayer",
    "pancard",
    "pan card",
];

const DOB_KEYWORDS: &[&str] = &[
    "dob",
    "d.o.b",
    "date of birth",
    "born",
    "birth",
    "birthdate",
    "birth date",
    "birthday",
];

const MOBILE_KEYWORDS: &[&str] = &[
    "mob",
    "mobile",
    "phone",
    "contact",
    "tel",
    "telephone",
    "whatsapp",
    "cell",
    "call",
];

/// UTF-8 safe sliding context window around a match (`<= 80` chars before and after).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextWindow {
    pub pre_lower: String,
    pub post_lower: String,
    pub post_window_end_byte: usize,
}

/// Extracts up to `80` Unicode `char`s before `match_start` and up to `80` Unicode `char`s
/// after `match_end`, returning lowercased pre/post strings and `post_window_end_byte`.
pub fn extract_context_window(text: &str, match_start: usize, match_end: usize) -> ContextWindow {
    let pre_start = text[..match_start]
        .char_indices()
        .rev()
        .nth(WINDOW_CHARS - 1)
        .map_or(0, |(idx, _)| idx);

    let post_window_end_byte = text[match_end..]
        .char_indices()
        .nth(WINDOW_CHARS)
        .map_or(text.len(), |(idx, _)| match_end + idx);

    ContextWindow {
        pre_lower: text[pre_start..match_start].to_lowercase(),
        post_lower: text[match_end..post_window_end_byte].to_lowercase(),
        post_window_end_byte,
    }
}

/// Checks whether `keyword` occurs in `haystack` bounded by non-alphanumeric characters
/// (or string edges), preventing substring false positives like `"company"`/`"span"` for `"pan"`
/// or `"uuid"` for `"uid"`.
pub fn contains_keyword_token(haystack: &str, keyword: &str) -> bool {
    if keyword.is_empty() || haystack.len() < keyword.len() {
        return false;
    }

    let mut search_from = 0usize;
    while let Some(rel) = haystack[search_from..].find(keyword) {
        let start = search_from + rel;
        let end = start + keyword.len();

        let prev_ok = haystack[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let next_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());

        if prev_ok && next_ok {
            return true;
        }

        // Advance safely by one char to find subsequent occurrences.
        if let Some(ch) = haystack[start..].chars().next() {
            search_from = start + ch.len_utf8();
        } else {
            break;
        }
    }

    false
}

fn has_any_keyword(ctx: &ContextWindow, keywords: &[&str]) -> bool {
    keywords.iter().any(|kw| {
        contains_keyword_token(&ctx.pre_lower, kw) || contains_keyword_token(&ctx.post_lower, kw)
    })
}

pub fn score_aadhaar(ctx: &ContextWindow) -> Confidence {
    if has_any_keyword(ctx, AADHAAR_KEYWORDS) {
        Confidence::High
    } else {
        Confidence::Medium
    }
}

pub fn score_pan(ctx: &ContextWindow, ext_lower: &str) -> Confidence {
    if has_any_keyword(ctx, PAN_KEYWORDS) {
        Confidence::High
    } else if ext_lower == "log" {
        Confidence::Low
    } else {
        Confidence::Medium
    }
}

pub fn score_dob(ctx: &ContextWindow) -> Option<Confidence> {
    if has_any_keyword(ctx, DOB_KEYWORDS) {
        Some(Confidence::High)
    } else {
        None
    }
}

/// Returns `true` if `match_start` lies on a comment line in `.log`, `.json`, or `.xml` where
/// `//` or `#` appears at trimmed line-start or preceded by whitespace (never matching `http://`
/// or `https://`).
pub fn is_email_on_comment_line(text: &str, match_start: usize, ext_lower: &str) -> bool {
    if !matches!(ext_lower, "log" | "json" | "xml") {
        return false;
    }

    let line_start = text.as_bytes()[..match_start]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |pos| pos + 1);

    let line_prefix = &text[line_start..match_start];
    let trimmed = line_prefix.trim_start();
    if trimmed.starts_with("//") || trimmed.starts_with('#') {
        return true;
    }

    for (idx, _) in line_prefix.match_indices("//") {
        if idx == 0 {
            return true;
        }
        if line_prefix[..idx]
            .chars()
            .next_back()
            .is_some_and(char::is_whitespace)
        {
            return true;
        }
    }

    for (idx, _) in line_prefix.match_indices('#') {
        if idx == 0 {
            return true;
        }
        if line_prefix[..idx]
            .chars()
            .next_back()
            .is_some_and(char::is_whitespace)
        {
            return true;
        }
    }

    false
}

pub fn score_email(text: &str, match_start: usize, ext_lower: &str) -> Confidence {
    if is_email_on_comment_line(text, match_start, ext_lower) {
        Confidence::Medium
    } else {
        Confidence::High
    }
}

pub fn score_mobile(raw_match: &str, ctx: &ContextWindow, ext_lower: &str) -> Confidence {
    if raw_match.starts_with("+91") || has_any_keyword(ctx, MOBILE_KEYWORDS) {
        Confidence::High
    } else if matches!(ext_lower, "docx" | "xlsx" | "xls" | "pptx" | "pdf") {
        Confidence::Medium
    } else {
        Confidence::Low
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_multibyte_window_never_splits_codepoints() {
        let prefix = "नमस्ते ".repeat(20); // multi-byte Devanagari chars (>80 bytes, >80 chars)
        let target = "15/08/1995";
        let suffix = " — जन्मदिन 😀".repeat(15);
        let text = format!("{prefix}DOB: {target}{suffix}");

        let start = text.find(target).unwrap();
        let end = start + target.len();
        let ctx = extract_context_window(&text, start, end);

        assert!(ctx.pre_lower.chars().count() <= 80);
        assert!(ctx.post_lower.chars().count() <= 80);
        assert!(text.is_char_boundary(ctx.post_window_end_byte));
        assert_eq!(score_dob(&ctx), Some(Confidence::High));
    }

    #[test]
    fn token_aware_matching_avoids_substrings() {
        assert!(contains_keyword_token("pan: abcde1234f", "pan"));
        assert!(contains_keyword_token("pan_number", "pan"));
        assert!(!contains_keyword_token("company", "pan"));
        assert!(!contains_keyword_token("span", "pan"));

        assert!(contains_keyword_token("uid no", "uid"));
        assert!(!contains_keyword_token("uuid", "uid"));
        assert!(!contains_keyword_token("guid", "uid"));

        assert!(!contains_keyword_token("hotel", "tel"));
        assert!(!contains_keyword_token("telegram", "tel"));
    }

    #[test]
    fn email_comment_line_detection_ignores_http_urls() {
        let log_url = "GET https://portal.contoso.in/path user=alice@contoso.in";
        let start = log_url.find("alice@contoso.in").unwrap();
        assert_eq!(score_email(log_url, start, "log"), Confidence::High);

        let log_https_anchor = "GET http://contoso.in/page#top user=alice@contoso.in";
        let start = log_https_anchor.find("alice@contoso.in").unwrap();
        assert_eq!(
            score_email(log_https_anchor, start, "log"),
            Confidence::High
        );

        let log_comment = "  // contact alice@contoso.in";
        let start = log_comment.find("alice@contoso.in").unwrap();
        assert_eq!(score_email(log_comment, start, "log"), Confidence::Medium);

        let json_inline_comment = "{\"a\": 1} // alice@contoso.in";
        let start = json_inline_comment.find("alice@contoso.in").unwrap();
        assert_eq!(
            score_email(json_inline_comment, start, "json"),
            Confidence::Medium
        );

        let xml_hash_comment = "  # alice@contoso.in";
        let start = xml_hash_comment.find("alice@contoso.in").unwrap();
        assert_eq!(
            score_email(xml_hash_comment, start, "xml"),
            Confidence::Medium
        );

        // Plain .txt comment lines are not downgraded per spec.
        assert_eq!(score_email(log_comment, start, "txt"), Confidence::High);
    }
}
