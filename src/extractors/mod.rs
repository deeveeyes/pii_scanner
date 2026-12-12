use std::path::Path;

use anyhow::Result;

use crate::types::TextChunk;

pub mod office;
pub mod pdf;
pub mod text;

pub const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB
pub const OVERLAP_BYTES: usize = 128;

pub trait Extractor: Send + Sync {
    fn extract_stream(
        &self,
        path: &Path,
        on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>,
    ) -> Result<()>;
}

pub fn extractor_for_extension(ext: &str) -> Option<Box<dyn Extractor>> {
    match ext.to_ascii_lowercase().as_str() {
        "txt" | "csv" | "tsv" | "json" | "xml" | "log" | "md" | "eml" => {
            Some(Box::new(text::TextExtractor))
        }
        "docx" => Some(Box::new(office::DocxExtractor)),
        "pptx" => Some(Box::new(office::PptxExtractor)),
        "xlsx" | "xls" => Some(Box::new(office::SpreadsheetExtractor)),
        "pdf" => Some(Box::new(pdf::PdfExtractor)),
        _ => None,
    }
}

/// Shared incremental chunk emitter for multi-part extractors (DOCX, PPTX, XLSX/XLS, PDF).
///
/// Accumulates decoded UTF-8 text and flushes 1 MiB chunks while retaining a `<= 128`-byte
/// char-boundary-aligned `String` overlap across chunks within the same `stream_id`.
pub(crate) struct ChunkEmitter {
    stream_id: u32,
    location: String,
    buffer: String,
    overlap_len: usize,
    byte_offset: u64,
    has_non_whitespace: bool,
}

impl ChunkEmitter {
    pub fn new(stream_id: u32, location: impl Into<String>) -> Self {
        Self {
            stream_id,
            location: location.into(),
            buffer: String::new(),
            overlap_len: 0,
            byte_offset: 0,
            has_non_whitespace: false,
        }
    }

    pub fn push_str(
        &mut self,
        text: &str,
        on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>,
    ) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        if !self.has_non_whitespace && text.chars().any(|c| !c.is_whitespace()) {
            self.has_non_whitespace = true;
        }

        let mut remaining = text;
        while !remaining.is_empty() {
            let new_bytes_cap = CHUNK_SIZE.saturating_sub(self.buffer.len());
            if new_bytes_cap == 0 {
                self.flush_one(on_chunk)?;
                continue;
            }

            if remaining.len() <= new_bytes_cap {
                self.buffer.push_str(remaining);
                break;
            }

            let mut take = remaining.floor_char_boundary(new_bytes_cap);
            if take == 0 {
                // Remaining starts with a multi-byte char larger than new_bytes_cap;
                // flush current buffer first if it already holds new bytes.
                if self.buffer.len() > self.overlap_len {
                    self.flush_one(on_chunk)?;
                    continue;
                }
                take = remaining.ceil_char_boundary(1);
            }
            self.buffer.push_str(&remaining[..take]);
            remaining = &remaining[take..];

            if self.buffer.len() >= CHUNK_SIZE {
                self.flush_one(on_chunk)?;
            }
        }

        if self.buffer.len() >= CHUNK_SIZE {
            self.flush_one(on_chunk)?;
        }

        Ok(())
    }

    pub fn finish(mut self, on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>) -> Result<()> {
        if !self.has_non_whitespace || self.buffer.len() <= self.overlap_len {
            return Ok(());
        }
        let content = std::mem::take(&mut self.buffer);
        on_chunk(TextChunk {
            content,
            location: self.location,
            stream_id: self.stream_id,
            byte_offset: self.byte_offset,
            overlap_len: self.overlap_len,
        })
    }

    fn flush_one(&mut self, on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>) -> Result<()> {
        if self.buffer.len() <= self.overlap_len {
            return Ok(());
        }

        let content = std::mem::take(&mut self.buffer);
        let overlap_start =
            content.ceil_char_boundary(content.len().saturating_sub(OVERLAP_BYTES));
        let next_overlap = &content[overlap_start..];
        let next_overlap_len = next_overlap.len();
        let next_byte_offset = self.byte_offset + (content.len() - next_overlap_len) as u64;

        self.buffer.reserve(next_overlap_len + 1024);
        self.buffer.push_str(next_overlap);

        let chunk = TextChunk {
            content,
            location: self.location.clone(),
            stream_id: self.stream_id,
            byte_offset: self.byte_offset,
            overlap_len: self.overlap_len,
        };

        self.byte_offset = next_byte_offset;
        self.overlap_len = next_overlap_len;

        on_chunk(chunk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extractor_for_extension_routes_all_supported_types() {
        for ext in [
            "txt", "TXT", "csv", "tsv", "json", "xml", "log", "md", "eml", "docx", "pptx", "xlsx",
            "xls", "pdf",
        ] {
            assert!(
                extractor_for_extension(ext).is_some(),
                "expected extractor for .{ext}"
            );
        }

        for unsupported in ["png", "jpg", "jpeg", "exe", "bin", "zip", ""] {
            assert!(
                extractor_for_extension(unsupported).is_none(),
                "unexpected extractor for .{unsupported}"
            );
        }
    }

    #[test]
    fn chunk_emitter_splits_with_128_byte_overlap_and_monotonic_offsets() {
        let mut emitter = ChunkEmitter::new(2, "Page 3");
        let payload = "A".repeat(CHUNK_SIZE + 500);
        let mut chunks = Vec::new();
        emitter
            .push_str(&payload, &mut |c| {
                chunks.push(c);
                Ok(())
            })
            .unwrap();
        emitter
            .finish(&mut |c| {
                chunks.push(c);
                Ok(())
            })
            .unwrap();

        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].stream_id, 2);
        assert_eq!(chunks[0].location, "Page 3");
        assert_eq!(chunks[0].byte_offset, 0);
        assert_eq!(chunks[0].overlap_len, 0);
        assert_eq!(chunks[0].content.len(), CHUNK_SIZE);

        assert_eq!(chunks[1].stream_id, 2);
        assert_eq!(chunks[1].location, "Page 3");
        assert_eq!(chunks[1].overlap_len, OVERLAP_BYTES);
        assert_eq!(chunks[1].byte_offset, (CHUNK_SIZE - OVERLAP_BYTES) as u64);
        assert_eq!(chunks[1].content.len(), OVERLAP_BYTES + 500);
        assert_eq!(
            &chunks[1].content[..OVERLAP_BYTES],
            &chunks[0].content[CHUNK_SIZE - OVERLAP_BYTES..]
        );
    }
}
