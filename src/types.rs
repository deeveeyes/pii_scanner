use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PiiType {
    Aadhaar,
    Pan,
    Dob,
    Email,
    Mobile,
}

impl PiiType {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Aadhaar => "Aadhaar",
            Self::Pan => "PAN",
            Self::Dob => "DOB",
            Self::Email => "Email",
            Self::Mobile => "Mobile",
        }
    }
}

impl fmt::Display for PiiType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextChunk {
    pub content: String,
    pub location: String,
    /// Logical sub-stream ID within a file (0 for plain text; increments per DOCX part, PPTX slide, XLSX sheet, PDF page).
    pub stream_id: u32,
    /// Decoded UTF-8 byte offset of `content[0]` within the logical sub-stream (`stream_id`).
    pub byte_offset: u64,
    /// Number of leading UTF-8 bytes in `content` carried over from the previous chunk's <=128-byte overlap.
    pub overlap_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub pii_type: PiiType,
    pub raw_value: String,
    pub confidence: Confidence,
    pub location: String,
    pub stream_id: u32,
    pub global_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredFile {
    pub path: PathBuf,
    /// Lowercased extension without leading dot, e.g. "txt", "docx".
    pub extension: String,
    pub size: u64,
    /// Unix epoch nanoseconds (fits up to year ~2262 in i64 / SQLite INTEGER).
    pub modified_time_ns: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanSummary {
    pub files_discovered: u64,
    pub files_scanned: u64,
    pub files_cached_skipped: u64,
    pub files_error_skipped: u64,
    pub findings_count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pii_type_and_confidence_display_and_ordering() {
        assert_eq!(PiiType::Aadhaar.as_str(), "Aadhaar");
        assert_eq!(PiiType::Pan.as_str(), "PAN");
        assert_eq!(PiiType::Dob.as_str(), "DOB");
        assert_eq!(PiiType::Email.as_str(), "Email");
        assert_eq!(PiiType::Mobile.as_str(), "Mobile");
        assert_eq!(PiiType::Pan.to_string(), "PAN");

        assert_eq!(Confidence::Low.as_str(), "Low");
        assert_eq!(Confidence::Medium.as_str(), "Medium");
        assert_eq!(Confidence::High.as_str(), "High");
        assert_eq!(Confidence::High.to_string(), "High");
        assert!(Confidence::Low < Confidence::Medium);
        assert!(Confidence::Medium < Confidence::High);
    }
}
