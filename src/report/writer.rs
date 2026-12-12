use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

use anyhow::Result;
use chrono::{DateTime, Utc};

use super::masker::mask_value;
use crate::types::Finding;

pub struct CsvReportWriter {
    writer: csv::Writer<BufWriter<File>>,
}

impl CsvReportWriter {
    pub fn create(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let file = File::create(path)?;
        let mut writer = csv::Writer::from_writer(BufWriter::new(file));
        writer.write_record([
            "file_name",
            "full_path",
            "pii_type",
            "masked_value",
            "confidence",
            "location",
            "modified_time",
        ])?;

        Ok(Self { writer })
    }

    pub fn write_finding(
        &mut self,
        file_path: &Path,
        modified_time_ns: i64,
        finding: &Finding,
        strict_mask: bool,
        unmask: bool,
    ) -> Result<()> {
        let file_name = file_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let full_path = file_path.to_string_lossy().into_owned();
        let masked_value = mask_value(finding.pii_type, &finding.raw_value, strict_mask, unmask);
        let modified_time = format_modified_time_utc(modified_time_ns);

        self.writer.write_record([
            file_name.as_str(),
            full_path.as_str(),
            finding.pii_type.as_str(),
            masked_value.as_str(),
            finding.confidence.as_str(),
            finding.location.as_str(),
            modified_time.as_str(),
        ])?;

        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.writer.flush()?;
        Ok(())
    }
}

pub fn format_modified_time_utc(modified_time_ns: i64) -> String {
    let secs = modified_time_ns.div_euclid(1_000_000_000);
    DateTime::<Utc>::from_timestamp(secs, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use tempfile::NamedTempFile;

    use super::*;
    use crate::types::{Confidence, PiiType};

    #[test]
    fn formats_rfc3339_utc_timestamps() {
        assert_eq!(format_modified_time_utc(0), "1970-01-01T00:00:00Z");
        // 2024-01-15T10:30:45Z = 1705314645 seconds
        assert_eq!(
            format_modified_time_utc(1_705_314_645_123_456_789),
            "2024-01-15T10:30:45Z"
        );
        // Negative timestamp before epoch uses div_euclid cleanly
        assert_eq!(
            format_modified_time_utc(-500_000_000),
            "1969-12-31T23:59:59Z"
        );
    }

    #[test]
    fn csv_writer_emits_exact_header_quotes_and_masks_values() {
        let tmp = NamedTempFile::new().unwrap();
        let mut writer = CsvReportWriter::create(tmp.path()).unwrap();

        let finding = Finding {
            pii_type: PiiType::Dob,
            raw_value: "August 15, 1995".to_string(),
            confidence: Confidence::High,
            location: "Sheet: Employees, Row 2".to_string(),
            stream_id: 0,
            global_offset: 42,
        };
        let file_path = Path::new(r"C:\tmp\my,folder\employees.xlsx");
        writer
            .write_finding(file_path, 1_705_314_645_000_000_000, &finding, false, false)
            .unwrap();
        writer.flush().unwrap();

        let csv_text = std::fs::read_to_string(tmp.path()).unwrap();
        let mut lines = csv_text.lines();
        assert_eq!(
            lines.next().unwrap(),
            "file_name,full_path,pii_type,masked_value,confidence,location,modified_time"
        );
        let row = lines.next().unwrap();
        assert_eq!(
            row,
            r#"employees.xlsx,"C:\tmp\my,folder\employees.xlsx",DOB,XX/XX/1995,High,"Sheet: Employees, Row 2",2024-01-15T10:30:45Z"#
        );
        assert!(lines.next().is_none());
    }
}
