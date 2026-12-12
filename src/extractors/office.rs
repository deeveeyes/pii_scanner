use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use anyhow::{Result, anyhow};
use calamine::{Data, Reader as CalamineReader, open_workbook_auto};
use quick_xml::Reader as XmlReader;
use quick_xml::events::Event;
use zip::ZipArchive;

use super::{ChunkEmitter, Extractor};
use crate::types::TextChunk;

pub struct DocxExtractor;
pub struct PptxExtractor;
pub struct SpreadsheetExtractor;

struct XmlPart {
    sort_group: u8,
    sort_num: u32,
    name: String,
    location: String,
}

impl Extractor for DocxExtractor {
    fn extract_stream(
        &self,
        path: &Path,
        on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>,
    ) -> Result<()> {
        let file = File::open(path)?;
        let mut archive = ZipArchive::new(BufReader::new(file))?;

        let mut parts: Vec<XmlPart> = Vec::new();
        for name in archive.file_names() {
            if name == "word/document.xml" {
                parts.push(XmlPart {
                    sort_group: 0,
                    sort_num: 0,
                    name: name.to_string(),
                    location: "Document".to_string(),
                });
            } else if let Some(num) = parse_numbered_xml(name, "word/header", ".xml") {
                parts.push(XmlPart {
                    sort_group: 1,
                    sort_num: num,
                    name: name.to_string(),
                    location: format!("Header ({name})"),
                });
            } else if name.starts_with("word/header") && name.ends_with(".xml") {
                parts.push(XmlPart {
                    sort_group: 1,
                    sort_num: u32::MAX,
                    name: name.to_string(),
                    location: format!("Header ({name})"),
                });
            } else if let Some(num) = parse_numbered_xml(name, "word/footer", ".xml") {
                parts.push(XmlPart {
                    sort_group: 2,
                    sort_num: num,
                    name: name.to_string(),
                    location: format!("Footer ({name})"),
                });
            } else if name.starts_with("word/footer") && name.ends_with(".xml") {
                parts.push(XmlPart {
                    sort_group: 2,
                    sort_num: u32::MAX,
                    name: name.to_string(),
                    location: format!("Footer ({name})"),
                });
            } else if name == "word/footnotes.xml" {
                parts.push(XmlPart {
                    sort_group: 3,
                    sort_num: 0,
                    name: name.to_string(),
                    location: "Footnotes".to_string(),
                });
            } else if name == "word/endnotes.xml" {
                parts.push(XmlPart {
                    sort_group: 4,
                    sort_num: 0,
                    name: name.to_string(),
                    location: "Endnotes".to_string(),
                });
            }
        }

        if parts.is_empty() {
            return Err(anyhow!("DOCX archive contains no readable Word XML parts"));
        }

        parts.sort_by(|a, b| {
            a.sort_group
                .cmp(&b.sort_group)
                .then_with(|| a.sort_num.cmp(&b.sort_num))
                .then_with(|| a.name.cmp(&b.name))
        });

        for (stream_idx, part) in parts.into_iter().enumerate() {
            let entry = archive.by_name(&part.name)?;
            extract_office_xml(entry, stream_idx as u32, &part.location, on_chunk)?;
        }

        Ok(())
    }
}

impl Extractor for PptxExtractor {
    fn extract_stream(
        &self,
        path: &Path,
        on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>,
    ) -> Result<()> {
        let file = File::open(path)?;
        let mut archive = ZipArchive::new(BufReader::new(file))?;

        let mut parts: Vec<XmlPart> = Vec::new();
        for name in archive.file_names() {
            if let Some(slide_num) = parse_numbered_xml(name, "ppt/slides/slide", ".xml") {
                parts.push(XmlPart {
                    sort_group: 0,
                    sort_num: slide_num,
                    name: name.to_string(),
                    location: format!("Slide {slide_num}"),
                });
            } else if let Some(note_num) =
                parse_numbered_xml(name, "ppt/notesSlides/notesSlide", ".xml")
            {
                parts.push(XmlPart {
                    sort_group: 1,
                    sort_num: note_num,
                    name: name.to_string(),
                    location: format!("Slide {note_num} Notes"),
                });
            }
        }

        if parts.is_empty() {
            return Err(anyhow!("PPTX archive contains no readable slide XML parts"));
        }

        parts.sort_by(|a, b| {
            a.sort_group
                .cmp(&b.sort_group)
                .then_with(|| a.sort_num.cmp(&b.sort_num))
                .then_with(|| a.name.cmp(&b.name))
        });

        for (stream_idx, part) in parts.into_iter().enumerate() {
            let entry = archive.by_name(&part.name)?;
            extract_office_xml(entry, stream_idx as u32, &part.location, on_chunk)?;
        }

        Ok(())
    }
}

impl Extractor for SpreadsheetExtractor {
    fn extract_stream(
        &self,
        path: &Path,
        on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>,
    ) -> Result<()> {
        let mut workbook = open_workbook_auto(path)?;
        let sheet_names = workbook.sheet_names();

        for (idx, sheet_name) in sheet_names.iter().enumerate() {
            let range = workbook.worksheet_range(sheet_name)?;
            let mut emitter = ChunkEmitter::new(idx as u32, format!("Sheet: {sheet_name}"));

            for row in range.rows() {
                if row.iter().all(|c| matches!(c, Data::Empty)) {
                    continue;
                }
                for (col_idx, cell) in row.iter().enumerate() {
                    if col_idx > 0 {
                        emitter.push_str("\t", on_chunk)?;
                    }
                    match cell {
                        Data::Empty => {}
                        Data::String(s) => emitter.push_str(s, on_chunk)?,
                        Data::Int(i) => emitter.push_str(&i.to_string(), on_chunk)?,
                        Data::Float(f) => {
                            let formatted =
                                if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e15 {
                                    format!("{f:.0}")
                                } else {
                                    f.to_string()
                                };
                            emitter.push_str(&formatted, on_chunk)?;
                        }
                        Data::Bool(b) => {
                            emitter.push_str(if *b { "true" } else { "false" }, on_chunk)?;
                        }
                        Data::DateTime(dt) => {
                            let (y, m, d, ..) = dt.to_ymd_hms_milli();
                            emitter.push_str(&format!("{y:04}-{m:02}-{d:02}"), on_chunk)?;
                        }
                        Data::DateTimeIso(s) | Data::DurationIso(s) => {
                            emitter.push_str(s, on_chunk)?;
                        }
                        Data::Error(e) => {
                            emitter.push_str(&e.to_string(), on_chunk)?;
                        }
                    }
                }
                emitter.push_str("\n", on_chunk)?;
            }

            emitter.finish(on_chunk)?;
        }

        Ok(())
    }
}

fn parse_numbered_xml(name: &str, prefix: &str, suffix: &str) -> Option<u32> {
    let inner = name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    inner.parse::<u32>().ok()
}

fn extract_office_xml<R: Read>(
    reader: R,
    stream_id: u32,
    location: &str,
    on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>,
) -> Result<()> {
    let mut xml = XmlReader::from_reader(BufReader::new(reader));
    xml.config_mut().trim_text(false);
    let mut buf = Vec::with_capacity(4096);
    let mut emitter = ChunkEmitter::new(stream_id, location);

    loop {
        match xml.read_event_into(&mut buf)? {
            Event::Text(e) => {
                let text = e.unescape()?;
                emitter.push_str(&text, on_chunk)?;
            }
            Event::CData(e) => {
                let text = e.decode()?;
                emitter.push_str(&text, on_chunk)?;
            }
            Event::End(e) => match e.local_name().as_ref() {
                b"p" | b"br" | b"tr" => emitter.push_str("\n", on_chunk)?,
                b"tc" | b"tab" => emitter.push_str("\t", on_chunk)?,
                _ => {}
            },
            Event::Empty(e) => match e.local_name().as_ref() {
                b"p" | b"br" | b"tr" => emitter.push_str("\n", on_chunk)?,
                b"tc" | b"tab" => emitter.push_str("\t", on_chunk)?,
                _ => {}
            },
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    emitter.finish(on_chunk)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::NamedTempFile;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;

    fn build_zip_file(entries: &[(&str, &str)]) -> NamedTempFile {
        let tmp = NamedTempFile::new().unwrap();
        let file = tmp.reopen().unwrap();
        let mut zip = ZipWriter::new(file);
        let opts = SimpleFileOptions::default();
        for (name, body) in entries {
            zip.start_file(*name, opts).unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        zip.finish().unwrap();
        tmp
    }

    #[test]
    fn docx_extractor_concatenates_runs_and_tracks_parts() {
        let doc_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Aadhaar: 2345 </w:t></w:r><w:r><w:t>6789 0128</w:t></w:r></w:p>
    <w:tbl><w:tr><w:tc><w:p><w:r><w:t>PAN</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>ABCDE1234F</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
  </w:body>
</w:document>"#;
        let header_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p><w:r><w:t>Header Contact: +91 9876543210</w:t></w:r></w:p>
</w:hdr>"#;

        let tmp = build_zip_file(&[
            ("word/header1.xml", header_xml),
            ("word/document.xml", doc_xml),
        ]);

        let mut chunks = Vec::new();
        DocxExtractor
            .extract_stream(tmp.path(), &mut |c| {
                chunks.push(c);
                Ok(())
            })
            .unwrap();

        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].location, "Document");
        assert_eq!(chunks[0].stream_id, 0);
        assert!(chunks[0].content.contains("Aadhaar: 2345 6789 0128"));
        assert!(chunks[0].content.contains("PAN\n\tABCDE1234F\n\t\n"));

        assert_eq!(chunks[1].location, "Header (word/header1.xml)");
        assert_eq!(chunks[1].stream_id, 1);
        assert!(chunks[1].content.contains("Header Contact: +91 9876543210"));
    }

    #[test]
    fn pptx_extractor_sorts_slides_numerically_and_reads_notes() {
        let slide1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide One PAN ABCDE1234F</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>"#;
        let slide2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide Two</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>"#;
        let slide10 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide Ten</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>"#;
        let notes1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Speaker note DOB 15/08/1995</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:notes>"#;

        let tmp = build_zip_file(&[
            ("ppt/slides/slide10.xml", slide10),
            ("ppt/slides/slide2.xml", slide2),
            ("ppt/slides/slide1.xml", slide1),
            ("ppt/notesSlides/notesSlide1.xml", notes1),
        ]);

        let mut chunks = Vec::new();
        PptxExtractor
            .extract_stream(tmp.path(), &mut |c| {
                chunks.push(c);
                Ok(())
            })
            .unwrap();

        assert_eq!(chunks.len(), 4);
        assert_eq!(chunks[0].location, "Slide 1");
        assert!(chunks[0].content.contains("Slide One PAN ABCDE1234F"));
        assert_eq!(chunks[1].location, "Slide 2");
        assert_eq!(chunks[2].location, "Slide 10");
        assert_eq!(chunks[3].location, "Slide 1 Notes");
        assert!(chunks[3].content.contains("Speaker note DOB 15/08/1995"));
    }

    #[test]
    fn spreadsheet_extractor_reads_xlsx_numbers_and_dates() {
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
        let shared_strings = r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1">
  <si><t>ABCDE1234F</t></si>
</sst>"#;
        // 34926 in 1900 Excel serial date = 1995-08-15
        let sheet1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="s"><v>0</v></c>
      <c r="B1"><v>9876543210</v></c>
      <c r="C1" s="1"><v>34926</v></c>
    </row>
  </sheetData>
</worksheet>"#;

        let tmp = tempfile::Builder::new().suffix(".xlsx").tempfile().unwrap();
        {
            let file = tmp.reopen().unwrap();
            let mut zip = ZipWriter::new(file);
            let opts = SimpleFileOptions::default();
            for (name, body) in [
                ("[Content_Types].xml", content_types),
                ("_rels/.rels", root_rels),
                ("xl/workbook.xml", workbook),
                ("xl/_rels/workbook.xml.rels", wb_rels),
                ("xl/styles.xml", styles),
                ("xl/sharedStrings.xml", shared_strings),
                ("xl/worksheets/sheet1.xml", sheet1),
            ] {
                zip.start_file(name, opts).unwrap();
                zip.write_all(body.as_bytes()).unwrap();
            }
            zip.finish().unwrap();
        }

        let mut chunks = Vec::new();
        SpreadsheetExtractor
            .extract_stream(tmp.path(), &mut |c| {
                chunks.push(c);
                Ok(())
            })
            .unwrap();

        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].location, "Sheet: Employees");
        assert_eq!(chunks[0].stream_id, 0);
        assert!(chunks[0].content.contains("ABCDE1234F"));
        assert!(chunks[0].content.contains("9876543210"));
        assert!(chunks[0].content.contains("1995-08-15"));
    }

    #[test]
    fn corrupt_office_inputs_return_err_without_panicking() {
        let mut corrupt = NamedTempFile::new().unwrap();
        corrupt.write_all(b"PK\x03\x04corrupt_not_a_real_zip").unwrap();
        corrupt.flush().unwrap();

        assert!(DocxExtractor.extract_stream(corrupt.path(), &mut |_| Ok(())).is_err());
        assert!(PptxExtractor.extract_stream(corrupt.path(), &mut |_| Ok(())).is_err());
        assert!(
            SpreadsheetExtractor
                .extract_stream(corrupt.path(), &mut |_| Ok(()))
                .is_err()
        );
    }
}
