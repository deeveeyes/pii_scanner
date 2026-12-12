use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use anyhow::{Result, anyhow};
use pdf_oxide::PdfDocument;

use super::{ChunkEmitter, Extractor};
use crate::types::TextChunk;

pub struct PdfExtractor;

impl Extractor for PdfExtractor {
    fn extract_stream(
        &self,
        path: &Path,
        on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>,
    ) -> Result<()> {
        let open_res = catch_unwind(AssertUnwindSafe(|| PdfDocument::open(path)))
            .map_err(|_| anyhow!("PDF parser panicked while opening file"))?;
        let doc = open_res.map_err(|e| anyhow!("Failed to open PDF: {e}"))?;

        if doc.is_encrypted() && !doc.is_authenticated() {
            return Err(anyhow!("PDF is encrypted and cannot be read without a password"));
        }

        let page_count_res = catch_unwind(AssertUnwindSafe(|| doc.page_count()))
            .map_err(|_| anyhow!("PDF parser panicked while reading page count"))?;
        let page_count = page_count_res.map_err(|e| anyhow!("Failed to get PDF page count: {e}"))?;

        for page_idx in 0..page_count {
            let text_res = catch_unwind(AssertUnwindSafe(|| doc.extract_text(page_idx)))
                .map_err(|_| anyhow!("PDF parser panicked while extracting page {}", page_idx + 1))?;
            let text = text_res
                .map_err(|e| anyhow!("Failed to extract PDF page {}: {e}", page_idx + 1))?;

            if text.trim().is_empty() {
                continue;
            }

            let mut emitter =
                ChunkEmitter::new(page_idx as u32, format!("Page {}", page_idx + 1));
            emitter.push_str(&text, on_chunk)?;
            emitter.finish(on_chunk)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::NamedTempFile;

    use super::*;

    fn build_two_page_pdf() -> Vec<u8> {
        let objects: Vec<String> = vec![
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 7 0 R >> >> /Contents 4 0 R >>\nendobj\n".to_string(),
            {
                let stream = "BT /F1 12 Tf 72 720 Td (Page One PAN ABCDE1234F) Tj ET";
                format!(
                    "4 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n",
                    stream.len(),
                    stream
                )
            },
            "5 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 7 0 R >> >> /Contents 6 0 R >>\nendobj\n".to_string(),
            {
                let stream = "BT /F1 12 Tf 72 720 Td (Page Two DOB 15/08/1995) Tj ET";
                format!(
                    "6 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n",
                    stream.len(),
                    stream
                )
            },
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
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
                offsets.len(),
                xref_offset
            )
            .as_bytes(),
        );
        out
    }

    #[test]
    fn pdf_extractor_extracts_multipage_text_with_page_locations() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(&build_two_page_pdf()).unwrap();
        tmp.flush().unwrap();

        let mut chunks = Vec::new();
        PdfExtractor
            .extract_stream(tmp.path(), &mut |c| {
                chunks.push(c);
                Ok(())
            })
            .unwrap();

        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].location, "Page 1");
        assert_eq!(chunks[0].stream_id, 0);
        assert!(chunks[0].content.contains("ABCDE1234F"));

        assert_eq!(chunks[1].location, "Page 2");
        assert_eq!(chunks[1].stream_id, 1);
        assert!(chunks[1].content.contains("15/08/1995"));
    }

    #[test]
    fn pdf_extractor_returns_err_on_corrupt_pdf() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"%PDF-1.4\ncorrupt_pdf_payload_without_xref").unwrap();
        tmp.flush().unwrap();

        let res = PdfExtractor.extract_stream(tmp.path(), &mut |_| Ok(()));
        assert!(res.is_err());
    }
}
