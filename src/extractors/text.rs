use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use anyhow::Result;

use super::{CHUNK_SIZE, Extractor, OVERLAP_BYTES};
use crate::types::TextChunk;

pub struct TextExtractor;

impl Extractor for TextExtractor {
    fn extract_stream(
        &self,
        path: &Path,
        on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>,
    ) -> Result<()> {
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);

        let mut probe = [0u8; 2];
        let probe_len = read_exact_or_eof(&mut reader, &mut probe)?;
        if probe_len == 0 {
            return Ok(());
        }

        if probe_len == 2 && (probe == [0xFF, 0xFE] || probe == [0xFE, 0xFF]) {
            let little_endian = probe == [0xFF, 0xFE];
            return extract_utf16_stream(&mut reader, little_endian, on_chunk);
        }

        extract_utf8_stream(&mut reader, &probe[..probe_len], on_chunk)
    }
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn extract_utf8_stream<R: Read>(
    reader: &mut R,
    initial_bytes: &[u8],
    on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>,
) -> Result<()> {
    let mut raw_carry: Vec<u8> = Vec::with_capacity(4);
    let mut prev_overlap = String::new();
    let mut total_decoded_bytes: u64 = 0;
    let mut byte_offset: u64 = 0;
    let mut current_line: usize = 1;
    let mut first_read = true;
    let mut read_buf = vec![0u8; CHUNK_SIZE];

    loop {
        let mut raw_chunk = Vec::with_capacity(raw_carry.len() + CHUNK_SIZE);
        raw_chunk.extend_from_slice(&raw_carry);
        raw_carry.clear();

        if first_read {
            raw_chunk.extend_from_slice(initial_bytes);
            first_read = false;
        }

        let target_fill = raw_chunk.len() + CHUNK_SIZE - raw_chunk.len().min(CHUNK_SIZE);
        let mut eof = false;
        while raw_chunk.len() < target_fill {
            let to_read = target_fill - raw_chunk.len();
            let n = read_exact_or_eof(reader, &mut read_buf[..to_read])?;
            if n == 0 {
                eof = true;
                break;
            }
            raw_chunk.extend_from_slice(&read_buf[..n]);
        }

        if raw_chunk.is_empty() {
            break;
        }

        let split_idx = if eof {
            raw_chunk.len()
        } else {
            let tail = incomplete_utf8_tail_len(&raw_chunk);
            raw_chunk.len() - tail
        };

        if split_idx < raw_chunk.len() {
            raw_carry.extend_from_slice(&raw_chunk[split_idx..]);
        }

        let complete_slice = &raw_chunk[..split_idx];
        if complete_slice.is_empty() {
            if eof {
                break;
            }
            continue;
        }

        let new_text = String::from_utf8_lossy(complete_slice);
        let (start_line, end_line, next_line) = advance_line_range(current_line, &new_text);
        current_line = next_line;

        let overlap_len = prev_overlap.len();
        let mut content = String::with_capacity(overlap_len + new_text.len());
        content.push_str(&prev_overlap);
        content.push_str(&new_text);

        total_decoded_bytes += new_text.len() as u64;

        let next_overlap_start =
            content.ceil_char_boundary(content.len().saturating_sub(OVERLAP_BYTES));
        prev_overlap = content[next_overlap_start..].to_string();
        let next_byte_offset = total_decoded_bytes - prev_overlap.len() as u64;

        on_chunk(TextChunk {
            content,
            location: format!("Lines {start_line}-{end_line}"),
            stream_id: 0,
            byte_offset,
            overlap_len,
        })?;

        byte_offset = next_byte_offset;

        if eof {
            break;
        }
    }

    Ok(())
}

fn extract_utf16_stream<R: Read>(
    reader: &mut R,
    little_endian: bool,
    on_chunk: &mut dyn FnMut(TextChunk) -> Result<()>,
) -> Result<()> {
    let mut byte_carry: Option<u8> = None;
    let mut surrogate_carry: Option<u16> = None;
    let mut prev_overlap = String::new();
    let mut total_decoded_bytes: u64 = 0;
    let mut byte_offset: u64 = 0;
    let mut current_line: usize = 1;
    let mut read_buf = vec![0u8; CHUNK_SIZE];

    loop {
        let mut raw = Vec::with_capacity(CHUNK_SIZE + 1);
        if let Some(b) = byte_carry.take() {
            raw.push(b);
        }

        let n = read_exact_or_eof(reader, &mut read_buf)?;
        let eof = n == 0;
        if n > 0 {
            raw.extend_from_slice(&read_buf[..n]);
        }

        if raw.is_empty() && surrogate_carry.is_none() {
            break;
        }

        let usable_bytes = if eof {
            raw.len()
        } else if raw.len() % 2 == 1 {
            byte_carry = Some(raw[raw.len() - 1]);
            raw.len() - 1
        } else {
            raw.len()
        };

        let mut units = Vec::with_capacity(usable_bytes / 2 + 1);
        if let Some(s) = surrogate_carry.take() {
            units.push(s);
        }
        for pair in raw[..usable_bytes].chunks_exact(2) {
            let code_unit = if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            };
            units.push(code_unit);
        }

        if !eof
            && let Some(&last_unit) = units.last()
            && (0xD800..=0xDBFF).contains(&last_unit)
        {
            surrogate_carry = units.pop();
        }

        let mut new_text = String::with_capacity(units.len());
        for decoded in char::decode_utf16(units) {
            match decoded {
                Ok(ch) => new_text.push(ch),
                Err(_) => new_text.push('\u{FFFD}'),
            }
        }
        if eof && usable_bytes < raw.len() {
            new_text.push('\u{FFFD}');
        }

        if new_text.is_empty() {
            if eof {
                break;
            }
            continue;
        }

        let (start_line, end_line, next_line) = advance_line_range(current_line, &new_text);
        current_line = next_line;

        let overlap_len = prev_overlap.len();
        let mut content = String::with_capacity(overlap_len + new_text.len());
        content.push_str(&prev_overlap);
        content.push_str(&new_text);

        total_decoded_bytes += new_text.len() as u64;

        let next_overlap_start =
            content.ceil_char_boundary(content.len().saturating_sub(OVERLAP_BYTES));
        prev_overlap = content[next_overlap_start..].to_string();
        let next_byte_offset = total_decoded_bytes - prev_overlap.len() as u64;

        on_chunk(TextChunk {
            content,
            location: format!("Lines {start_line}-{end_line}"),
            stream_id: 0,
            byte_offset,
            overlap_len,
        })?;

        byte_offset = next_byte_offset;

        if eof {
            break;
        }
    }

    Ok(())
}

fn advance_line_range(current_line: usize, new_text: &str) -> (usize, usize, usize) {
    let newlines = new_text.bytes().filter(|&b| b == b'\n').count();
    let start_line = current_line;
    let end_line = if new_text.ends_with('\n') {
        start_line + newlines.saturating_sub(1)
    } else {
        start_line + newlines
    };
    let next_line = start_line + newlines;
    (start_line, end_line, next_line)
}

/// Returns the number of trailing bytes (`0..=3`) that form an incomplete valid UTF-8
/// sequence at the end of `bytes`.
fn incomplete_utf8_tail_len(bytes: &[u8]) -> usize {
    let len = bytes.len();
    if len == 0 || bytes[len - 1] < 0x80 {
        return 0;
    }

    let max_back = len.min(3);
    for back in 1..=max_back {
        let idx = len - back;
        let b = bytes[idx];
        if (b & 0xC0) == 0x80 {
            continue;
        }
        let expected_len = if (b & 0xE0) == 0xC0 {
            2
        } else if (b & 0xF0) == 0xE0 {
            3
        } else if (b & 0xF8) == 0xF0 {
            4
        } else {
            return 0;
        };

        return if back < expected_len { back } else { 0 };
    }

    0
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn text_extractor_streams_1mib_chunks_with_128_byte_overlap_and_lines() {
        let mut tmp = NamedTempFile::new().unwrap();
        let line = "Employee record line with padding data 1234567890\n";
        let mut total_bytes = 0usize;
        let mut total_lines = 0usize;
        while total_bytes < CHUNK_SIZE + 10_000 {
            tmp.write_all(line.as_bytes()).unwrap();
            total_bytes += line.len();
            total_lines += 1;
        }
        tmp.flush().unwrap();

        let mut chunks = Vec::new();
        TextExtractor
            .extract_stream(tmp.path(), &mut |c| {
                chunks.push(c);
                Ok(())
            })
            .unwrap();

        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].stream_id, 0);
        assert_eq!(chunks[0].byte_offset, 0);
        assert_eq!(chunks[0].overlap_len, 0);
        assert_eq!(chunks[0].content.len(), CHUNK_SIZE);
        assert!(chunks[0].location.starts_with("Lines 1-"));

        assert_eq!(chunks[1].stream_id, 0);
        assert_eq!(chunks[1].overlap_len, OVERLAP_BYTES);
        assert_eq!(chunks[1].byte_offset, (CHUNK_SIZE - OVERLAP_BYTES) as u64);
        assert_eq!(
            &chunks[1].content[..OVERLAP_BYTES],
            &chunks[0].content[CHUNK_SIZE - OVERLAP_BYTES..]
        );
        assert!(
            chunks[1].location.ends_with(&format!("-{total_lines}")),
            "unexpected second chunk location: {}",
            chunks[1].location
        );
    }

    #[test]
    fn text_extractor_splits_multibyte_utf8_across_1mib_boundary_without_replacement_drift() {
        // Place a 4-byte emoji ('😀') straddling byte CHUNK_SIZE (2 bytes in chunk 0, 2 bytes in chunk 1),
        // plus multi-byte UTF-8 inside the 128-byte overlap zone.
        let mut tmp = NamedTempFile::new().unwrap();
        let prefix = "A".repeat(CHUNK_SIZE - 10);
        let tail_before_split = "éééé"; // 8 bytes -> CHUNK_SIZE - 2
        let split_emoji = "😀"; // 4 bytes: 2 bytes before CHUNK_SIZE, 2 bytes after CHUNK_SIZE
        let after = "₹1000\n";

        tmp.write_all(prefix.as_bytes()).unwrap();
        tmp.write_all(tail_before_split.as_bytes()).unwrap();
        tmp.write_all(split_emoji.as_bytes()).unwrap();
        tmp.write_all(after.as_bytes()).unwrap();
        tmp.flush().unwrap();

        let mut chunks = Vec::new();
        TextExtractor
            .extract_stream(tmp.path(), &mut |c| {
                chunks.push(c);
                Ok(())
            })
            .unwrap();

        assert_eq!(chunks.len(), 2);
        assert!(!chunks[0].content.contains('\u{FFFD}'));
        assert!(!chunks[1].content.contains('\u{FFFD}'));
        assert!(chunks[0].content.ends_with("éééé"));
        assert!(chunks[1].content.contains("😀₹1000"));
        assert!(chunks[1].overlap_len <= OVERLAP_BYTES);
        assert_eq!(
            chunks[1].byte_offset + chunks[1].overlap_len as u64,
            chunks[0].content.len() as u64
        );
        assert_eq!(
            &chunks[1].content[..chunks[1].overlap_len],
            &chunks[0].content[chunks[0].content.len() - chunks[1].overlap_len..]
        );
    }

    #[test]
    fn text_extractor_handles_empty_file_and_utf16_bom() {
        let empty = NamedTempFile::new().unwrap();
        let mut chunks = Vec::new();
        TextExtractor
            .extract_stream(empty.path(), &mut |c| {
                chunks.push(c);
                Ok(())
            })
            .unwrap();
        assert!(chunks.is_empty());

        let mut utf16 = NamedTempFile::new().unwrap();
        utf16.write_all(&[0xFF, 0xFE]).unwrap();
        for unit in "PAN: ABCDE1234F".encode_utf16() {
            utf16.write_all(&unit.to_le_bytes()).unwrap();
        }
        utf16.flush().unwrap();

        let mut u16_chunks = Vec::new();
        TextExtractor
            .extract_stream(utf16.path(), &mut |c| {
                u16_chunks.push(c);
                Ok(())
            })
            .unwrap();
        assert_eq!(u16_chunks.len(), 1);
        assert_eq!(u16_chunks[0].content, "PAN: ABCDE1234F");
        assert_eq!(u16_chunks[0].location, "Lines 1-1");
    }
}
