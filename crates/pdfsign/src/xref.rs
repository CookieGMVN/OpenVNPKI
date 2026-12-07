//! The cross-reference chain, checked without lopdf.
//!
//! Reads the last `startxref` from the file's tail, then follows every `/Prev`
//! and `/XRefStm`. Each offset must land on the `xref` keyword or on an
//! `N G obj` holding `/Type /XRef`. Never panics, whatever the input.

use crate::{PdfError, XrefKind};
use std::collections::HashSet;

const TAIL: usize = 2048;
const MAX_SECTIONS: usize = 1024;
/// Most xref entries (and `/Size`) accepted: the object limit, checked before lopdf allocates.
const MAX_ENTRIES: u64 = 500_000;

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

/// A parsed value; only what the chain check needs.
#[derive(Debug, PartialEq)]
enum Val {
    Int(u64),
    Name(Vec<u8>),
    Other,
}

const MAX_DEPTH: usize = 32;

fn skip_ws_comments(s: &[u8], mut i: usize) -> usize {
    loop {
        while i < s.len() && is_ws(s[i]) {
            i += 1;
        }
        if i < s.len() && s[i] == b'%' {
            while i < s.len() && s[i] != b'\n' && s[i] != b'\r' {
                i += 1;
            }
        } else {
            return i;
        }
    }
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Parses a name at `s[i] == '/'`, decoding `#xx`.
fn parse_name(s: &[u8], mut i: usize) -> (Vec<u8>, usize) {
    i += 1;
    let mut out = Vec::new();
    while i < s.len() && !is_delim(s[i]) {
        if s[i] == b'#'
            && let (Some(h), Some(l)) = (
                s.get(i + 1).and_then(|b| hex(*b)),
                s.get(i + 2).and_then(|b| hex(*b)),
            )
        {
            out.push(h * 16 + l);
            i += 3;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    (out, i)
}

/// Skips a literal string at `s[i] == '('`, with nesting and escapes.
fn skip_string(s: &[u8], mut i: usize) -> Option<usize> {
    let mut depth = 0usize;
    while i < s.len() {
        match s[i] {
            b'\\' => i += 1,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Parses one object; dictionaries and arrays are walked and discarded.
fn parse_value(s: &[u8], i: usize, depth: usize) -> Option<(Val, usize)> {
    if depth > MAX_DEPTH {
        return None;
    }
    let i = skip_ws_comments(s, i);
    match *s.get(i)? {
        b'<' if s.get(i + 1) == Some(&b'<') => {
            let (_, end) = parse_dict_at(s, i, depth + 1)?;
            Some((Val::Other, end))
        }
        b'<' => {
            let end = i + s[i..].iter().position(|b| *b == b'>')?;
            Some((Val::Other, end + 1))
        }
        b'[' => {
            let mut j = i + 1;
            loop {
                j = skip_ws_comments(s, j);
                if *s.get(j)? == b']' {
                    return Some((Val::Other, j + 1));
                }
                j = parse_value(s, j, depth + 1)?.1;
            }
        }
        b'(' => Some((Val::Other, skip_string(s, i)?)),
        b'/' => {
            let (n, end) = parse_name(s, i);
            Some((Val::Name(n), end))
        }
        b']' | b'>' | b')' => None,
        _ => {
            let mut j = i;
            while j < s.len() && !is_delim(s[j]) {
                j += 1;
            }
            if j == i {
                return None;
            }
            let Some((n, _)) = read_uint(&s[i..j], 0).filter(|(_, e)| *e == j - i) else {
                return Some((Val::Other, j));
            };
            // `N G R` is a reference.
            let k = skip_ws_comments(s, j);
            if let Some((_, k2)) = read_uint(s, k) {
                let k3 = skip_ws_comments(s, k2);
                if s.get(k3) == Some(&b'R') && s.get(k3 + 1).is_none_or(|b| is_delim(*b)) {
                    return Some((Val::Other, k3 + 1));
                }
            }
            Some((Val::Int(n), j))
        }
    }
}

type Dict = Vec<(Vec<u8>, Val)>;

/// Parses the dictionary at `s[i..]` (`<<`), returning its top-level entries.
fn parse_dict_at(s: &[u8], i: usize, depth: usize) -> Option<(Dict, usize)> {
    if depth > MAX_DEPTH || !s[i..].starts_with(b"<<") {
        return None;
    }
    let mut j = i + 2;
    let mut out = Vec::new();
    loop {
        j = skip_ws_comments(s, j);
        if s[j.min(s.len())..].starts_with(b">>") {
            return Some((out, j + 2));
        }
        if *s.get(j)? != b'/' {
            return None;
        }
        let (key, k) = parse_name(s, j);
        let (val, k) = parse_value(s, k, depth)?;
        out.push((key, val));
        j = k;
    }
}

fn get<'a>(d: &'a Dict, key: &[u8]) -> Option<&'a Val> {
    d.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn get_uint(d: &Dict, key: &[u8]) -> Option<u64> {
    match get(d, key) {
        Some(Val::Int(n)) => Some(*n),
        _ => None,
    }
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
    let (is_table, dict) = if rest.starts_with(b"xref") {
        // Subsections: `start count`, then `count` entry lines. Count the entries.
        let mut i = 4;
        let mut entries = 0u64;
        loop {
            i = skip_ws(rest, i);
            if rest[i.min(rest.len())..].starts_with(b"trailer") {
                i += 7;
                break;
            }
            let (_, j) = read_uint(rest, i).ok_or(PdfError::BrokenXref)?;
            let (count, j) = read_uint(rest, skip_ws(rest, j)).ok_or(PdfError::BrokenXref)?;
            entries = entries.saturating_add(count);
            if entries > MAX_ENTRIES {
                return Err(PdfError::TooBig);
            }
            i = j;
            for _ in 0..count {
                i = skip_ws(rest, i);
                let line_end = rest[i.min(rest.len())..]
                    .iter()
                    .position(|b| *b == b'\n' || *b == b'\r')
                    .ok_or(PdfError::BrokenXref)?;
                i += line_end;
            }
        }
        let start = skip_ws_comments(rest, i);
        let (d, _) = parse_dict_at(rest, start, 0).ok_or(PdfError::BrokenXref)?;
        (true, d)
    } else {
        let (_num, i) = read_uint(rest, 0).ok_or(PdfError::BrokenXref)?;
        let i = skip_ws(rest, i);
        let (_gen, i) = read_uint(rest, i).ok_or(PdfError::BrokenXref)?;
        let i = skip_ws(rest, i);
        if !rest[i..].starts_with(b"obj") {
            return Err(PdfError::BrokenXref);
        }
        let start = skip_ws_comments(rest, i + 3);
        let (d, _) = parse_dict_at(rest, start, 0).ok_or(PdfError::BrokenXref)?;
        if get(&d, b"Type") != Some(&Val::Name(b"XRef".to_vec())) {
            return Err(PdfError::BrokenXref);
        }
        (false, d)
    };
    if get_uint(&dict, b"Size").is_some_and(|n| n > MAX_ENTRIES) {
        return Err(PdfError::TooBig);
    }
    Ok(Section {
        is_table,
        prev: get_uint(&dict, b"Prev"),
        xrefstm: if is_table {
            get_uint(&dict, b"XRefStm")
        } else {
            None
        },
        encrypted: get(&dict, b"Encrypt").is_some(),
    })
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
