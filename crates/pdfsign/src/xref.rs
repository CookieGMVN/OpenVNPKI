//! The cross-reference chain, checked without lopdf.
//!
//! Reads the last `startxref` from the file's tail, then follows every `/Prev`
//! and `/XRefStm`. Each offset must land on the `xref` keyword or on an
//! `N G obj` holding `/Type /XRef`. Never panics, whatever the input.

use crate::{PdfError, XrefKind};
use std::collections::HashSet;

const TAIL: usize = 2048;
const MAX_SECTIONS: usize = 1024;
/// How far past a section start we look for its dictionary.
const DICT_WINDOW: usize = 256 * 1024;

pub(crate) struct Scan {
    pub kind: XrefKind,
    pub startxref: u64,
    /// `/Encrypt` appears in any trailer or xref-stream dictionary of the chain.
    pub encrypted: bool,
}

/// The kind of the last section, and the offset of the last `startxref`.
pub fn chain(pdf: &[u8]) -> Result<(XrefKind, u64), PdfError> {
    scan(pdf).map(|s| (s.kind, s.startxref))
}

fn is_ws(b: u8) -> bool {
    matches!(b, 0 | 9 | 10 | 12 | 13 | 32)
}

fn is_delim(b: u8) -> bool {
    is_ws(b) || matches!(b, b'/' | b'[' | b']' | b'<' | b'>' | b'(' | b')' | b'%')
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}

fn skip_ws(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && is_ws(s[i]) {
        i += 1;
    }
    i
}

fn read_uint(s: &[u8], i: usize) -> Option<(u64, usize)> {
    let mut j = i;
    while j < s.len() && s[j].is_ascii_digit() {
        j += 1;
    }
    if j == i || j - i > 19 {
        return None;
    }
    let n = std::str::from_utf8(&s[i..j]).ok()?.parse().ok()?;
    Some((n, j))
}

/// Position just after `key` (like `/Prev`) when it appears as a whole name.
fn find_key(text: &[u8], key: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(p) = find(&text[from..], key) {
        let end = from + p + key.len();
        if end >= text.len() || is_delim(text[end]) {
            return Some(end);
        }
        from = end;
    }
    None
}

fn uint_value(text: &[u8], key: &[u8]) -> Option<u64> {
    let at = skip_ws(text, find_key(text, key)?);
    read_uint(text, at).map(|(n, _)| n)
}

struct Section {
    is_table: bool,
    prev: Option<u64>,
    xrefstm: Option<u64>,
    encrypted: bool,
}

fn parse_section(pdf: &[u8], offset: u64) -> Result<Section, PdfError> {
    let off = usize::try_from(offset).map_err(|_| PdfError::BrokenXref)?;
    if off >= pdf.len() {
        return Err(PdfError::BrokenXref);
    }
    let at = skip_ws(pdf, off);
    let rest = &pdf[at..];
    let window = &rest[..rest.len().min(DICT_WINDOW)];
    if rest.starts_with(b"xref") {
        let t = find(window, b"trailer").ok_or(PdfError::BrokenXref)?;
        let after = &window[t + 7..];
        let end = find(after, b"startxref").unwrap_or(after.len());
        let dict = &after[..end];
        Ok(Section {
            is_table: true,
            prev: uint_value(dict, b"/Prev"),
            xrefstm: uint_value(dict, b"/XRefStm"),
            encrypted: find_key(dict, b"/Encrypt").is_some(),
        })
    } else {
        let (_num, i) = read_uint(rest, 0).ok_or(PdfError::BrokenXref)?;
        let i = skip_ws(rest, i);
        let (_gen, i) = read_uint(rest, i).ok_or(PdfError::BrokenXref)?;
        let i = skip_ws(rest, i);
        if !rest[i..].starts_with(b"obj") {
            return Err(PdfError::BrokenXref);
        }
        let body = &window[(i + 3).min(window.len())..];
        let end = find(body, b"stream").unwrap_or(body.len());
        let dict = &body[..end];
        let ty = find_key(dict, b"/Type").ok_or(PdfError::BrokenXref)?;
        let ty = skip_ws(dict, ty);
        let is_xref =
            dict[ty..].starts_with(b"/XRef") && dict.get(ty + 5).is_none_or(|b| is_delim(*b));
        if !is_xref {
            return Err(PdfError::BrokenXref);
        }
        Ok(Section {
            is_table: false,
            prev: uint_value(dict, b"/Prev"),
            xrefstm: None,
            encrypted: find_key(dict, b"/Encrypt").is_some(),
        })
    }
}

pub(crate) fn scan(pdf: &[u8]) -> Result<Scan, PdfError> {
    let tail = &pdf[pdf.len().saturating_sub(TAIL)..];
    let p = rfind(tail, b"startxref").ok_or(PdfError::BrokenXref)?;
    let at = skip_ws(tail, p + 9);
    let (startxref, _) = read_uint(tail, at).ok_or(PdfError::BrokenXref)?;

    let mut seen = HashSet::new();
    // (offset, must be an xref stream)
    let mut todo = vec![(startxref, false)];
    let mut kind = None;
    let mut encrypted = false;
    while let Some((offset, must_stream)) = todo.pop() {
        if !seen.insert(offset) || seen.len() > MAX_SECTIONS {
            return Err(PdfError::BrokenXref);
        }
        let s = parse_section(pdf, offset)?;
        if must_stream && s.is_table {
            return Err(PdfError::BrokenXref);
        }
        encrypted |= s.encrypted;
        if kind.is_none() {
            kind = Some(match (s.is_table, s.xrefstm.is_some()) {
                (true, true) => XrefKind::Hybrid,
                (true, false) => XrefKind::Table,
                _ => XrefKind::Stream,
            });
        }
        // Prev is followed after XRefStm (stack order): XRefStm is newer.
        if let Some(prev) = s.prev {
            todo.push((prev, false));
        }
        if let Some(x) = s.xrefstm {
            todo.push((x, true));
        }
    }
    Ok(Scan {
        kind: kind.ok_or(PdfError::BrokenXref)?,
        startxref,
        encrypted,
    })
}
