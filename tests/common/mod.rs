#![allow(dead_code)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use pii_scanner::detector::verhoeff::compute_verhoeff_check_digit;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Generates a Verhoeff-valid 12-digit synthetic Aadhaar formatted as `XXXX XXXX XXXX`.
pub fn synthetic_aadhaar_spaced(prefix11: &str) -> String {
    let check = compute_verhoeff_check_digit(prefix11)
        .expect("prefix11 must be 11 ASCII digits for Verhoeff check digit");
    format!(
        "{} {} {}{}",
        &prefix11[0..4],
        &prefix11[4..8],
        &prefix11[8..11],
        check
    )
}

/// Generates a Verhoeff-valid 12-digit synthetic Aadhaar formatted as `XXXX-XXXX-XXXX`.
pub fn synthetic_aadhaar_hyphenated(prefix11: &str) -> String {
    let check = compute_verhoeff_check_digit(prefix11)
        .expect("prefix11 must be 11 ASCII digits for Verhoeff check digit");
    format!(
        "{}-{}-{}{}",
        &prefix11[0..4],
        &prefix11[4..8],
        &prefix11[8..11],
        check
    )
}

/// Generates a Verhoeff-valid 12-digit synthetic Aadhaar without separators.
pub fn synthetic_aadhaar_compact(prefix11: &str) -> String {
    let check = compute_verhoeff_check_digit(prefix11)
        .expect("prefix11 must be 11 ASCII digits for Verhoeff check digit");
    format!("{prefix11}{check}")
}

/// Writes a minimal valid ZIP archive from `(entry_name, content)` pairs.
pub fn write_zip_entries(path: &Path, entries: &[(&str, &str)]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs for zip");
    }
    let file = File::create(path).expect("create zip file");
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();
    for (name, body) in entries {
        zip.start_file(*name, opts).expect("start zip entry");
        zip.write_all(body.as_bytes()).expect("write zip entry");
    }
    zip.finish().expect("finish zip archive");
}

/// Writes a synthetic `.docx` with split `<w:t>` runs in `word/document.xml` and `word/header1.xml`.
pub fn write_synthetic_docx(path: &Path, aadhaar_part1: &str, aadhaar_part2: &str, pan: &str, header_mobile: &str) {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>
</Types>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Aadhaar: {aadhaar_part1}</w:t></w:r><w:r><w:t>{aadhaar_part2}</w:t></w:r></w:p>
    <w:p><w:r><w:t>PAN: </w:t></w:r><w:r><w:t>{pan}</w:t></w:r></w:p>
  </w:body>
</w:document>"#
    );
    let header_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p><w:r><w:t>Header Contact: {header_mobile}</w:t></w:r></w:p>
</w:hdr>"#
    );

    write_zip_entries(
        path,
        &[
            ("[Content_Types].xml", content_types),
            ("_rels/.rels", rels),
            ("word/document.xml", &doc_xml),
            ("word/header1.xml", &header_xml),
        ],
    );
}

/// Writes a synthetic `.pptx` with 2 slides (`Slide 1` and `Slide 2`).
pub fn write_synthetic_pptx(path: &Path, slide1_text: &str, slide2_text: &str) {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
  <Override PartName="/ppt/slides/slide2.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
</Types>"#;
    let slide1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{slide1_text}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>"#
    );
    let slide2 = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{slide2_text}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>"#
    );

    write_zip_entries(
        path,
        &[
            ("[Content_Types].xml", content_types),
            ("ppt/slides/slide2.xml", &slide2),
            ("ppt/slides/slide1.xml", &slide1),
        ],
    );
}

/// Writes a synthetic `.xlsx` workbook with an `"Employees"` sheet containing:
/// - A shared string (e.g. `"PAN: ABCPE1234F"`)
/// - A numeric cell (e.g. `9876501234`)
/// - An Excel serial date cell (`34926` => `1995-08-15`) labeled `"DOB"` in an adjacent cell.
pub fn write_synthetic_xlsx(path: &Path, pan: &str, mobile_digits: u64, excel_serial_date: u32) {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
  <Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>
</Types>"#;
    let root_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let workbook = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Employees" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let wb_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>
</Relationships>"#;
    let styles = r#"<?xml version="1.0" encoding="UTF-8"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <numFmts count="0"/>
  <fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts>
  <fills count="1"><fill><patternFill patternType="none"/></fill></fills>
  <borders count="1"><border/></borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="2">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="14" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>
  </cellXfs>
</styleSheet>"#;
    let shared_strings = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">
  <si><t>PAN: {pan}</t></si>
  <si><t>DOB</t></si>
</sst>"#
    );
    let sheet1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="s"><v>0</v></c>
      <c r="B1"><v>{mobile_digits}</v></c>
      <c r="C1" t="s"><v>1</v></c>
      <c r="D1" s="1"><v>{excel_serial_date}</v></c>
    </row>
  </sheetData>
</worksheet>"#
    );

    write_zip_entries(
        path,
        &[
            ("[Content_Types].xml", content_types),
            ("_rels/.rels", root_rels),
            ("xl/workbook.xml", workbook),
            ("xl/_rels/workbook.xml.rels", wb_rels),
            ("xl/styles.xml", styles),
            ("xl/sharedStrings.xml", &shared_strings),
            ("xl/worksheets/sheet1.xml", &sheet1),
        ],
    );
}

fn pdf_escape_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '(' => out.push_str(r"\("),
            ')' => out.push_str(r"\)"),
            _ => out.push(ch),
        }
    }
    out
}

/// Builds a valid minimal 2-page PDF 1.4 byte stream with exact xref offsets.
pub fn build_two_page_pdf_bytes(page1_text: &str, page2_text: &str) -> Vec<u8> {
    let s1 = format!("BT /F1 12 Tf 72 720 Td ({}) Tj ET", pdf_escape_literal(page1_text));
    let s2 = format!("BT /F1 12 Tf 72 720 Td ({}) Tj ET", pdf_escape_literal(page2_text));

    let objects: Vec<String> = vec![
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>\nendobj\n".to_string(),
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 7 0 R >> >> /Contents 4 0 R >>\nendobj\n".to_string(),
        format!("4 0 obj\n<< /Length {} >>\nstream\n{s1}\nendstream\nendobj\n", s1.len()),
        "5 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 7 0 R >> >> /Contents 6 0 R >>\nendobj\n".to_string(),
        format!("6 0 obj\n<< /Length {} >>\nstream\n{s2}\nendstream\nendobj\n", s2.len()),
        "7 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
    ];

    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len() + 1);
    offsets.push(0usize);
    for obj in &objects {
        offsets.push(out.len());
        out.extend_from_slice(obj.as_bytes());
    }

    let xref_offset = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", offsets.len()).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets[1..] {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            offsets.len()
        )
        .as_bytes(),
    );
    out
}

pub fn write_synthetic_pdf(path: &Path, page1_text: &str, page2_text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs for pdf");
    }
    let bytes = build_two_page_pdf_bytes(page1_text, page2_text);
    fs::write(path, bytes).expect("write synthetic pdf");
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvFindingRow {
    pub file_name: String,
    pub full_path: String,
    pub pii_type: String,
    pub masked_value: String,
    pub confidence: String,
    pub location: String,
    pub modified_time: String,
}

/// Parses a generated CSV report and asserts the exact 7-column header.
pub fn read_csv_findings(path: &Path) -> Vec<CsvFindingRow> {
    let mut rdr = csv::Reader::from_path(path).expect("open CSV report");
    let headers = rdr.headers().expect("read CSV headers").clone();
    assert_eq!(
        headers.iter().collect::<Vec<_>>(),
        vec![
            "file_name",
            "full_path",
            "pii_type",
            "masked_value",
            "confidence",
            "location",
            "modified_time",
        ]
    );

    rdr.records()
        .map(|res| {
            let rec = res.expect("valid CSV record");
            assert_eq!(rec.len(), 7);
            CsvFindingRow {
                file_name: rec[0].to_string(),
                full_path: rec[1].to_string(),
                pii_type: rec[2].to_string(),
                masked_value: rec[3].to_string(),
                confidence: rec[4].to_string(),
                location: rec[5].to_string(),
                modified_time: rec[6].to_string(),
            }
        })
        .collect()
}

/// Builds a dummy PE/MZ executable payload (`>= 128` bytes with NULs) for magic-byte rejection tests.
pub fn dummy_pe_binary_bytes() -> Vec<u8> {
    let mut bytes = vec![b'M', b'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00];
    bytes.resize(256, 0x00);
    bytes
}

pub fn write_text_file(path: &Path, content: &str) -> PathBuf {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write text file");
    path.to_path_buf()
}
