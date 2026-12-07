//! The cross-reference chain, checked without lopdf.
//!
//! Reads the last `startxref` from the file's tail, then follows every `/Prev`
//! and `/XRefStm`. Each offset must land on the `xref` keyword or on an
//! `N G obj` holding `/Type /XRef`. Then hands every in-use entry to
//! `objects::check`, which measures what lopdf will load. Never panics.

use crate::decode::{self, Parms, Plan};
use crate::{PdfError, XrefKind, objects};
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
    Array(Vec<Val>),
    Dict(Dict),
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
            let (d, end) = parse_dict_at(s, i, depth + 1)?;
            Some((Val::Dict(d), end))
        }
        b'<' => {
            let end = i + s[i..].iter().position(|b| *b == b'>')?;
            Some((Val::Other, end + 1))
        }
        b'[' => {
            let mut j = i + 1;
            let mut items = Vec::new();
            loop {
                j = skip_ws_comments(s, j);
                if *s.get(j)? == b']' {
                    return Some((Val::Array(items), j + 1));
                }
                let (v, k) = parse_value(s, j, depth + 1)?;
                items.push(v);
                j = k;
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
        // The scan and lopdf would pick different values for a repeated key.
        if depth == 0 && out.iter().any(|(o, _)| *o == key) {
            return None;
        }
        let (val, k) = parse_value(s, k, depth)?;
        out.push((key, val));
        j = k;
    }
}

fn get<'a>(d: &'a Dict, key: &[u8]) -> Option<&'a Val> {
    d.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

struct Section {
    is_table: bool,
    prev: Option<u64>,
    xrefstm: Option<u64>,
    encrypted: bool,
    /// Bytes of the trailer or xref-stream dictionary.
    dict_bytes: u64,
}

/// A key that must be a plain non-negative integer when present.
fn plain_uint(d: &Dict, key: &[u8]) -> Result<Option<u64>, PdfError> {
    match get(d, key) {
        None => Ok(None),
        Some(Val::Int(n)) => Ok(Some(*n)),
        Some(_) => Err(PdfError::BrokenXref),
    }
}

fn is_digits(b: &[u8]) -> bool {
    b.iter().all(u8::is_ascii_digit)
}

/// One classic xref entry is exactly 20 bytes.
fn entry_ok(e: &[u8]) -> bool {
    e.len() == 20
        && is_digits(&e[..10])
        && e[10] == b' '
        && is_digits(&e[11..16])
        && e[16] == b' '
        && matches!(e[17], b'n' | b'f')
        && matches!(&e[18..], b"\r\n" | b" \n" | b" \r")
}

/// Walks the entries of a classic table starting after `xref`; returns the
/// offset just after `trailer`. Takes the entries from the shared `budget`
/// and adds the in-use ones to `normals`.
fn skip_table(
    rest: &[u8],
    budget: &mut u64,
    normals: &mut Vec<(u32, u32)>,
) -> Result<usize, PdfError> {
    let mut i = 4;
    loop {
        i = skip_ws(rest, i);
        if rest[i.min(rest.len())..].starts_with(b"trailer") {
            return Ok(i + 7);
        }
        let (start, j) = read_uint(rest, i).ok_or(PdfError::BrokenXref)?;
        if rest.get(j) != Some(&b' ') {
            return Err(PdfError::BrokenXref);
        }
        let (count, j) = read_uint(rest, j + 1).ok_or(PdfError::BrokenXref)?;
        *budget = budget.checked_sub(count).ok_or(PdfError::TooBig)?;
        i = skip_ws(rest, j);
        let len = usize::try_from(count)
            .ok()
            .and_then(|c| c.checked_mul(20))
            .ok_or(PdfError::BrokenXref)?;
        let end = i
            .checked_add(len)
            .filter(|e| *e <= rest.len())
            .ok_or(PdfError::BrokenXref)?;
        if !rest[i..end].chunks(20).all(entry_ok) {
            return Err(PdfError::BrokenXref);
        }
        for (k, e) in rest[i..end].chunks(20).enumerate() {
            // lopdf reads offsets as u32 and numbers as start + index in u32.
            let num = start
                .checked_add(k as u64)
                .and_then(|n| u32::try_from(n).ok());
            let off = read_uint(&e[..10], 0).and_then(|(o, _)| u32::try_from(o).ok());
            if let (b'n', Some(num), Some(off)) = (e[17], num, off) {
                normals.push((num, off));
            }
        }
        i = end;
    }
}

/// Checks the xref-stream keys that size lopdf's allocations and takes the
/// entries of `/Index` (default `[0 Size]`) from the shared `budget`.
fn check_xref_stream(
    rest: &[u8],
    dict_end: usize,
    d: &Dict,
    budget: &mut u64,
    normals: &mut Vec<(u32, u32)>,
) -> Result<(), PdfError> {
    let Some(Val::Array(w)) = get(d, b"W") else {
        return Err(PdfError::BrokenXref);
    };
    let w: Vec<usize> = w
        .iter()
        .filter_map(|v| match v {
            Val::Int(n) if *n <= 8 => Some(*n as usize),
            _ => None,
        })
        .collect();
    let [w0, w1, w2] = w[..] else {
        return Err(PdfError::BrokenXref);
    };
    let width = w0 + w1 + w2;
    if width == 0 {
        return Err(PdfError::BrokenXref);
    }
    let size = plain_uint(d, b"Size")?.ok_or(PdfError::BrokenXref)?;
    let pairs: Vec<u64> = match get(d, b"Index") {
        None => vec![0, size],
        Some(Val::Array(a)) if a.len() % 2 == 0 => a
            .iter()
            .map(|v| match v {
                Val::Int(n) => Ok(*n),
                _ => Err(PdfError::BrokenXref),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(PdfError::BrokenXref),
    };
    let mut entries = 0u64;
    for p in pairs.chunks(2) {
        *budget = budget.checked_sub(p[1]).ok_or(PdfError::TooBig)?;
        entries += p[1];
    }
    // /Length must be a direct integer that fits in the file.
    let len = plain_uint(d, b"Length")?.ok_or(PdfError::BrokenXref)?;
    let at = skip_ws(rest, dict_end);
    if !rest[at..].starts_with(b"stream") {
        return Err(PdfError::BrokenXref);
    }
    let mut data = at + 6;
    while matches!(rest.get(data), Some(b' ' | b'\t')) {
        data += 1;
    }
    data += match rest.get(data..data + 2) {
        Some(b"\r\n") => 2,
        _ if matches!(rest.get(data), Some(b'\r' | b'\n')) => 1,
        _ => return Err(PdfError::BrokenXref),
    };
    let end = usize::try_from(len)
        .ok()
        .and_then(|l| data.checked_add(l))
        .filter(|e| *e <= rest.len())
        .ok_or(PdfError::BrokenXref)?;

    // The entries, decoded as lopdf will, up to what /Index asks for (which
    // the budget has bounded).
    let need = entries as usize * width;
    let raw = &rest[data..end];
    let bytes = match stream_plan(d)? {
        Plan::Raw => raw[..need.min(raw.len())].to_vec(),
        Plan::Flate(None) => {
            let mut out = decode::inflate(raw, need);
            out.truncate(need);
            out
        }
        Plan::Flate(Some(png)) => {
            let row = png.bytes_per_row() + 1;
            let mut out = decode::inflate(raw, need.div_ceil(row - 1) * row);
            out.truncate(out.len() / row * row);
            decode::unpredict(&out, png).ok_or(PdfError::BrokenXref)?
        }
    };
    if bytes.len() < need {
        return Err(PdfError::BrokenXref);
    }
    let mut pos = 0;
    let mut field = |n: usize| {
        // lopdf keeps the low 32 bits.
        let v = bytes[pos..pos + n]
            .iter()
            .fold(0u32, |v, b| (v << 8) | u32::from(*b));
        pos += n;
        v
    };
    for p in pairs.chunks(2) {
        for j in 0..p[1] {
            let kind = if w0 == 0 { 1 } else { field(w0) };
            let (f2, _) = (field(w1), field(w2));
            let num = p[0].checked_add(j).and_then(|n| u32::try_from(n).ok());
            if let (1, Some(num)) = (kind, num) {
                normals.push((num, f2));
            }
        }
    }
    Ok(())
}

/// How lopdf will decode this xref stream.
fn stream_plan(d: &Dict) -> Result<Plan, PdfError> {
    let names: Option<Vec<&[u8]>> = match get(d, b"Filter") {
        None => None,
        Some(Val::Name(n)) => Some(vec![n]),
        Some(Val::Array(a)) => a
            .iter()
            .map(|v| match v {
                Val::Name(n) => Some(n.as_slice()),
                _ => None,
            })
            .collect(),
        Some(_) => None,
    };
    // lopdf decodes `/Filter []` to nothing.
    if names.as_ref().is_some_and(Vec::is_empty) {
        return Err(PdfError::BrokenXref);
    }
    let parms = match get(d, b"DecodeParms") {
        Some(Val::Dict(p)) => Some(p),
        Some(Val::Array(a)) => match a.first() {
            Some(Val::Dict(p)) => Some(p),
            _ => None,
        },
        _ => None,
    };
    let parms = parms.map(|p| {
        // A nested dictionary may repeat a key; lopdf keeps the last.
        let int = |k: &[u8]| match p.iter().rev().find(|(key, _)| key == k) {
            Some((_, Val::Int(n))) => i64::try_from(*n).ok(),
            _ => None,
        };
        Parms {
            predictor: int(b"Predictor"),
            columns: int(b"Columns"),
            colors: int(b"Colors"),
            bits: int(b"BitsPerComponent"),
        }
    });
    decode::plan(names.as_deref(), parms)
}

fn parse_section(
    pdf: &[u8],
    offset: u64,
    budget: &mut u64,
    normals: &mut Vec<(u32, u32)>,
) -> Result<Section, PdfError> {
    let off = usize::try_from(offset).map_err(|_| PdfError::BrokenXref)?;
    if off >= pdf.len() {
        return Err(PdfError::BrokenXref);
    }
    let at = skip_ws(pdf, off);
    let rest = &pdf[at..];
    let (is_table, dict, dict_bytes) = if rest.starts_with(b"xref") {
        let i = skip_table(rest, budget, normals)?;
        let start = skip_ws_comments(rest, i);
        let (d, end) = parse_dict_at(rest, start, 0).ok_or(PdfError::BrokenXref)?;
        (true, d, end - start)
    } else {
        let (_num, i) = read_uint(rest, 0).ok_or(PdfError::BrokenXref)?;
        let i = skip_ws(rest, i);
        let (_gen, i) = read_uint(rest, i).ok_or(PdfError::BrokenXref)?;
        let i = skip_ws(rest, i);
        if !rest[i..].starts_with(b"obj") {
            return Err(PdfError::BrokenXref);
        }
        let start = skip_ws_comments(rest, i + 3);
        let (d, end) = parse_dict_at(rest, start, 0).ok_or(PdfError::BrokenXref)?;
        if get(&d, b"Type") != Some(&Val::Name(b"XRef".to_vec())) {
            return Err(PdfError::BrokenXref);
        }
        check_xref_stream(rest, end, &d, budget, normals)?;
        (false, d, end - start)
    };
    let size = plain_uint(&dict, b"Size")?;
    if size.is_some_and(|n| n > MAX_ENTRIES) {
        return Err(PdfError::TooBig);
    }
    Ok(Section {
        is_table,
        prev: plain_uint(&dict, b"Prev")?,
        // lopdf follows /XRefStm from xref streams too.
        xrefstm: plain_uint(&dict, b"XRefStm")?,
        encrypted: get(&dict, b"Encrypt").is_some(),
        dict_bytes: dict_bytes as u64,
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
    // One entry budget for the whole chain, so many sections cannot add up.
    let mut budget = MAX_ENTRIES;
    // (object number, offset) of every in-use entry of every section.
    let mut normals = Vec::new();
    // Dictionaries may overlap; their total parse stays linear in the file.
    let mut dict_room = 2 * pdf.len() as u64 + (1 << 20);
    while let Some((offset, must_stream)) = todo.pop() {
        if !seen.insert(offset) || seen.len() > MAX_SECTIONS {
            return Err(PdfError::BrokenXref);
        }
        let s = parse_section(pdf, offset, &mut budget, &mut normals)?;
        dict_room = dict_room
            .checked_sub(s.dict_bytes)
            .ok_or(PdfError::TooBig)?;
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
    // Object-stream members come out of the same budget.
    objects::check(pdf, &mut normals, &mut budget)?;
    Ok(Scan {
        kind: kind.ok_or(PdfError::BrokenXref)?,
        startxref,
        encrypted,
    })
}
